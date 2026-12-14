package client

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/config"
	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	nps_mux "github.com/Ning0v0/NPS_Rebuild/lib/mux"
	"github.com/Ning0v0/NPS_Rebuild/lib/proxy"
	"github.com/beego/beego/v2/core/logs"
	kcp "github.com/xtaci/kcp-go/v5"
)

var (
	LocalServer []*net.TCPListener
	p2pServices []proxy.Service
	p2pSessions []*p2pSession
	fileServer  []*http.Server
	lock        sync.RWMutex
	localStopCh = make(chan struct{})
)

// p2pSession isolates UDP/KCP mux state per LocalServer instance so multiple
// [p2p]/[p2ps]/[p2pt] entries never overwrite or misroute each other's traffic.
type p2pSession struct {
	mu            sync.RWMutex
	port          int
	udpConn       net.Conn
	muxSession    *nps_mux.Mux
	udpConnStatus bool
}

func newP2PSession() *p2pSession {
	return &p2pSession{}
}

// IsP2PConnected reports whether the local P2P listener on port has an active direct KCP/mux tunnel.
func IsP2PConnected(port int) bool {
	lock.RLock()
	sessions := make([]*p2pSession, len(p2pSessions))
	copy(sessions, p2pSessions)
	lock.RUnlock()
	for _, s := range sessions {
		if s.port != port {
			continue
		}
		s.mu.RLock()
		ready := s.udpConn != nil && s.muxSession != nil && !s.muxSession.IsClosed()
		s.mu.RUnlock()
		if ready {
			return true
		}
	}
	return false
}

func (b *p2pSession) close() {
	b.mu.Lock()
	oldMux := b.muxSession
	oldUDP := b.udpConn
	b.muxSession = nil
	b.udpConn = nil
	b.udpConnStatus = false
	b.mu.Unlock()
	if oldMux != nil {
		_ = oldMux.Close()
	}
	if oldUDP != nil {
		_ = oldUDP.Close()
	}
}

func isConfigCompress(cfg *config.CommonConfig) bool {
	return cfg != nil && cfg.Client != nil && cfg.Client.Cnf != nil && cfg.Client.Cnf.Compress
}

func isConfigCrypt(cfg *config.CommonConfig) bool {
	return cfg != nil && cfg.Client != nil && cfg.Client.Cnf != nil && cfg.Client.Cnf.Crypt
}

func (b *p2pSession) SendLinkInfo(clientId int, link *conn.Link, t *file.Tunnel) (target net.Conn, err error) {
	var mux *nps_mux.Mux
	for i := 0; i < 40; i++ {
		b.mu.RLock()
		mux = b.muxSession
		b.mu.RUnlock()
		if mux != nil && !mux.IsClosed() {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if mux == nil || mux.IsClosed() {
		b.mu.Lock()
		var oldUDP net.Conn
		if b.muxSession == mux {
			oldUDP = b.udpConn
			b.udpConn = nil
			b.udpConnStatus = false
		}
		b.mu.Unlock()
		if oldUDP != nil {
			_ = oldUDP.Close()
		}
		err = errors.New("p2pBridge: muxSession unavailable")
		logs.Error(err)
		return nil, err
	}
	nowConn, err := mux.NewConn()
	if err != nil {
		b.mu.Lock()
		b.udpConn = nil
		b.udpConnStatus = false
		b.mu.Unlock()
		return nil, err
	}
	if _, err := conn.NewConn(nowConn).SendInfo(link, ""); err != nil {
		_ = nowConn.Close()
		b.mu.Lock()
		b.udpConnStatus = false
		b.mu.Unlock()
		return nil, err
	}
	return nowConn, nil
}

func CloseLocalServer() {
	lock.Lock()
	listeners := LocalServer
	LocalServer = nil
	p2pSvrs := p2pServices
	p2pServices = nil
	sessions := p2pSessions
	p2pSessions = nil
	servers := fileServer
	fileServer = nil
	close(localStopCh)
	localStopCh = make(chan struct{})
	lock.Unlock()

	for _, v := range listeners {
		_ = v.Close()
	}
	for _, v := range p2pSvrs {
		_ = v.Close()
	}
	for _, s := range sessions {
		s.close()
	}
	for _, v := range servers {
		_ = v.Close()
	}
}

func startLocalFileServer(config *config.CommonConfig, t *file.Tunnel, vkey string) {
	lock.RLock()
	stopCh := localStopCh
	lock.RUnlock()
	select {
	case <-stopCh:
		return
	default:
	}
	remoteConn, err := NewConn(config.Tp, vkey, config.Server, common.WORK_FILE, config.ProxyUrl)
	if err != nil {
		logs.Error("Local connection server failed ", err.Error())
		return
	}
	srv := &http.Server{
		Handler:           http.StripPrefix(t.StripPre, http.FileServer(http.Dir(t.LocalPath))),
		ReadHeaderTimeout: 15 * time.Second,
	}
	logs.Info("start local file system, local path %s, strip prefix %s ,remote port %s ", t.LocalPath, t.StripPre, t.Ports)
	lock.Lock()
	fileServer = append(fileServer, srv)
	lock.Unlock()
	tp := config.Tp
	if tp == "" {
		tp = common.CONN_TCP
	}
	listener := nps_mux.NewMux(remoteConn.Conn, tp, config.DisconnectTime)
	defer listener.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-stopCh:
			_ = srv.Close()
			_ = listener.Close()
		case <-done:
		}
	}()
	if err := srv.Serve(listener); err != nil && err != http.ErrServerClosed {
		logs.Error(err)
	}
}

func StartLocalServer(l *config.LocalServer, config *config.CommonConfig) error {
	var sess *p2pSession
	if l.Type != "secret" {
		sess = newP2PSession()
		sess.port = l.Port
		lock.Lock()
		p2pSessions = append(p2pSessions, sess)
		stopCh := localStopCh
		lock.Unlock()
		go handleUdpMonitor(sess, config, l, stopCh)
	}
	listenIP := l.Ip
	if listenIP == "" {
		listenIP = "127.0.0.1"
	}
	ip := net.ParseIP(listenIP)
	if ip == nil {
		return errors.New("invalid local_ip: " + listenIP)
	}
	task := &file.Tunnel{
		Port:     l.Port,
		ServerIp: listenIP,
		Status:   true,
		Client: &file.Client{
			Cnf: &file.Config{
				U:        "",
				P:        "",
				Compress: isConfigCompress(config),
			},
			Status:    true,
			RateLimit: 0,
			Flow:      &file.Flow{},
		},
		Flow:   &file.Flow{},
		Target: &file.Target{},
	}
	switch l.Type {
	case "p2ps":
		logs.Info("successful start-up of local socks5 monitoring, port", l.Port)
		svr := proxy.NewSock5ModeServer(sess, task)
		lock.Lock()
		p2pServices = append(p2pServices, svr)
		lock.Unlock()
		return svr.Start()
	case "p2pt":
		logs.Info("successful start-up of local tcp trans monitoring, port", l.Port)
		svr := proxy.NewTunnelModeServer(proxy.HandleTrans, sess, task)
		lock.Lock()
		p2pServices = append(p2pServices, svr)
		lock.Unlock()
		return svr.Start()
	case "p2p", "secret":
		listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: ip, Port: l.Port})
		if err != nil {
			logs.Error("local listener startup failed port %d, error %s", l.Port, err.Error())
			return err
		}
		lock.Lock()
		LocalServer = append(LocalServer, listener)
		lock.Unlock()
		logs.Info("successful start-up of local tcp monitoring, port", l.Port)
		conn.Accept(listener, func(c net.Conn) {
			logs.Trace("new %s connection", l.Type)
			if l.Type == "secret" {
				handleSecret(c, config, l)
			} else if l.Type == "p2p" {
				handleP2PVisitor(sess, c, config, l)
			}
		})
	}
	return nil
}

func selectLocalUDPAddr(serverAddr string) (string, error) {
	if serverAddr != "" {
		host := strings.Trim(common.GetIpByAddr(serverAddr), "[]")
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			if c, err := net.Dial("udp", serverAddr); err == nil {
				addr := c.LocalAddr().String()
				_ = c.Close()
				return addr, nil
			}
		}
	}
	if tmpConn, err := common.GetLocalUdpAddr(); err == nil {
		return tmpConn.LocalAddr().String(), nil
	} else if serverAddr != "" {
		if c, dErr := net.Dial("udp", serverAddr); dErr == nil {
			addr := c.LocalAddr().String()
			_ = c.Close()
			return addr, nil
		} else {
			return "", dErr
		}
	} else {
		return "", err
	}
}

func handleUdpMonitor(sess *p2pSession, config *config.CommonConfig, l *config.LocalServer, stopCh <-chan struct{}) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			sess.mu.RLock()
			ok := sess.udpConnStatus
			sess.mu.RUnlock()
			if !ok {
				sess.mu.Lock()
				oldUDP := sess.udpConn
				sess.udpConn = nil
				sess.mu.Unlock()
				if oldUDP != nil {
					_ = oldUDP.Close()
				}
				var srvAddr string
				if config != nil {
					srvAddr = config.Server
				}
				localAddr, err := selectLocalUDPAddr(srvAddr)
				if err != nil {
					logs.Error(err)
					continue
				}
				for i := 0; i < 10; i++ {
					select {
					case <-stopCh:
						return
					default:
					}
					logs.Notice("try to connect to the server", i+1)
					newUdpConn(sess, localAddr, config, l, stopCh)
					sess.mu.RLock()
					connected := sess.udpConn != nil
					sess.mu.RUnlock()
					if connected {
						sess.mu.Lock()
						sess.udpConnStatus = true
						sess.mu.Unlock()
						break
					}
				}
			}
		}
	}
}

func handleSecret(localTcpConn net.Conn, config *config.CommonConfig, l *config.LocalServer) {
	useCrypt := isConfigCrypt(config)
	workFlag := common.WORK_SECRET
	if useCrypt {
		workFlag = common.WORK_SECRET_CRYPT
	}
	remoteConn, err := NewConn(config.Tp, config.VKey, config.Server, workFlag, config.ProxyUrl)
	if err != nil {
		logs.Error("Local connection server failed ", err.Error())
		_ = localTcpConn.Close()
		return
	}
	if _, err := remoteConn.Write([]byte(crypt.Md5(l.Password))); err != nil {
		logs.Error("Local connection server failed ", err.Error())
		_ = remoteConn.Close()
		_ = localTcpConn.Close()
		return
	}
	conn.CopyWaitGroup(remoteConn.Conn, localTcpConn, useCrypt, false, nil, nil, false, nil)
}

func handleP2PVisitor(sess *p2pSession, localTcpConn net.Conn, config *config.CommonConfig, l *config.LocalServer) {
	sess.mu.RLock()
	hasUDP := sess.udpConn != nil
	sess.mu.RUnlock()
	if !hasUDP {
		logs.Notice("new conn, P2P can not penetrate successfully, traffic will be transferred through the server")
		handleSecret(localTcpConn, config, l)
		return
	}
	compress := isConfigCompress(config)
	logs.Trace("start trying to connect with the server")
	link := conn.NewLink(common.CONN_TCP, l.Target, false, compress, localTcpConn.LocalAddr().String(), false)
	if target, err := sess.SendLinkInfo(0, link, nil); err != nil {
		logs.Error(err)
		sess.mu.Lock()
		sess.udpConnStatus = false
		sess.mu.Unlock()
		_ = localTcpConn.Close()
		return
	} else {
		conn.CopyWaitGroup(target, localTcpConn, false, compress, nil, nil, false, nil)
	}
}

func newUdpConn(sess *p2pSession, localAddr string, config *config.CommonConfig, l *config.LocalServer, stopCh <-chan struct{}) {
	select {
	case <-stopCh:
		return
	default:
	}
	useCrypt := isConfigCrypt(config)
	workFlag := common.WORK_P2P
	if useCrypt {
		workFlag = common.WORK_P2P_CRYPT
	}
	remoteConn, err := NewConn(config.Tp, config.VKey, config.Server, workFlag, config.ProxyUrl)
	if err != nil {
		logs.Error("Local connection server failed ", err.Error())
		return
	}
	defer remoteConn.Close()
	md5Pwd := crypt.Md5(l.Password)
	if _, err := remoteConn.Write([]byte(md5Pwd)); err != nil {
		logs.Error("Local connection server failed ", err.Error())
		return
	}
	rAddr, err := remoteConn.GetShortLenContent()
	if err != nil {
		logs.Error(err)
		return
	}
	var meta conn.P2PSessionMeta
	_ = remoteConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if metaBytes, mErr := remoteConn.GetShortLenContent(); mErr == nil {
		_ = json.Unmarshal(metaBytes, &meta)
	}
	_ = remoteConn.SetReadDeadline(time.Time{})
	remoteAddress, localConn, err := handleP2PUdpWithNonce(localAddr, string(rAddr), md5Pwd, common.WORK_P2P_VISITOR, meta.Nonce)
	if err != nil {
		logs.Error(err)
		return
	}
	select {
	case <-stopCh:
		_ = localConn.Close()
		return
	default:
	}
	var block kcp.BlockCrypt
	if useCrypt || meta.Crypt {
		block, err = kcp.NewAESBlockCrypt(deriveP2PKCPKey(md5Pwd, meta.Nonce))
		if err != nil {
			logs.Warn("create p2p kcp cipher error: %v", err)
			_ = localConn.Close()
			return
		}
	}
	udpTunnel, err := kcp.NewConn(remoteAddress, block, 150, 3, localConn)
	if err != nil || udpTunnel == nil {
		logs.Warn(err)
		_ = localConn.Close()
		return
	}
	logs.Trace("successful create a connection with server", remoteAddress)
	conn.SetUdpSession(udpTunnel)
	newMux := nps_mux.NewMux(udpTunnel, "kcp", config.DisconnectTime)
	select {
	case <-stopCh:
		_ = newMux.Close()
		_ = udpTunnel.Close()
		return
	default:
	}
	sess.mu.Lock()
	oldMux := sess.muxSession
	oldUDP := sess.udpConn
	sess.udpConn = udpTunnel
	sess.muxSession = newMux
	sess.mu.Unlock()
	if oldMux != nil {
		_ = oldMux.Close()
	}
	if oldUDP != nil {
		_ = oldUDP.Close()
	}
}
