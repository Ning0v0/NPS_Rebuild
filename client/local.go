package client

import (
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/config"
	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	nps_mux "github.com/Ning0v0/NPS_Rebuild/lib/mux"
	"github.com/Ning0v0/NPS_Rebuild/server/proxy"
	"github.com/beego/beego/v2/core/logs"
	kcp "github.com/xtaci/kcp-go/v5"
)

var (
	LocalServer   []*net.TCPListener
	p2pServices   []proxy.Service
	udpConn       net.Conn
	muxSession    *nps_mux.Mux
	fileServer    []*http.Server
	p2pNetBridge  = &p2pBridge{}
	lock          sync.RWMutex
	udpConnStatus bool
	localStopCh   = make(chan struct{})
)

type p2pBridge struct{}

func isConfigCompress(cfg *config.CommonConfig) bool {
	return cfg != nil && cfg.Client != nil && cfg.Client.Cnf != nil && cfg.Client.Cnf.Compress
}

func (b *p2pBridge) SendLinkInfo(clientId int, link *conn.Link, t *file.Tunnel) (target net.Conn, err error) {
	var mux *nps_mux.Mux
	for i := 0; i < 40; i++ {
		lock.RLock()
		mux = muxSession
		lock.RUnlock()
		if mux != nil && !mux.IsClosed() {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if mux == nil || mux.IsClosed() {
		lock.Lock()
		var oldUDP net.Conn
		if muxSession == mux {
			oldUDP = udpConn
			udpConn = nil
			udpConnStatus = false
		}
		lock.Unlock()
		if oldUDP != nil {
			_ = oldUDP.Close()
		}
		err = errors.New("p2pBridge: muxSession unavailable")
		logs.Error(err)
		return nil, err
	}
	nowConn, err := mux.NewConn()
	if err != nil {
		lock.Lock()
		udpConn = nil
		udpConnStatus = false
		lock.Unlock()
		return nil, err
	}
	if _, err := conn.NewConn(nowConn).SendInfo(link, ""); err != nil {
		_ = nowConn.Close()
		lock.Lock()
		udpConnStatus = false
		lock.Unlock()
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
	servers := fileServer
	fileServer = nil
	oldMux := muxSession
	muxSession = nil
	oldUDP := udpConn
	udpConn = nil
	udpConnStatus = false
	close(localStopCh)
	localStopCh = make(chan struct{})
	lock.Unlock()

	for _, v := range listeners {
		_ = v.Close()
	}
	for _, v := range p2pSvrs {
		_ = v.Close()
	}
	for _, v := range servers {
		_ = v.Close()
	}
	if oldMux != nil {
		_ = oldMux.Close()
	}
	if oldUDP != nil {
		_ = oldUDP.Close()
	}
}

func startLocalFileServer(config *config.CommonConfig, t *file.Tunnel, vkey string) {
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
	if err := srv.Serve(listener); err != nil && err != http.ErrServerClosed {
		logs.Error(err)
	}
}

func StartLocalServer(l *config.LocalServer, config *config.CommonConfig) error {
	if l.Type != "secret" {
		lock.RLock()
		stopCh := localStopCh
		lock.RUnlock()
		go handleUdpMonitor(config, l, stopCh)
	}
	listenIP := l.Ip
	if listenIP == "" {
		listenIP = "0.0.0.0"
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
		svr := proxy.NewSock5ModeServer(p2pNetBridge, task)
		lock.Lock()
		p2pServices = append(p2pServices, svr)
		lock.Unlock()
		return svr.Start()
	case "p2pt":
		logs.Info("successful start-up of local tcp trans monitoring, port", l.Port)
		svr := proxy.NewTunnelModeServer(proxy.HandleTrans, p2pNetBridge, task)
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
				handleP2PVisitor(c, config, l)
			}
		})
	}
	return nil
}

func handleUdpMonitor(config *config.CommonConfig, l *config.LocalServer, stopCh <-chan struct{}) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			lock.RLock()
			ok := udpConnStatus
			lock.RUnlock()
			if !ok {
				lock.Lock()
				udpConn = nil
				lock.Unlock()
				tmpConn, err := common.GetLocalUdpAddr()
				if err != nil {
					if config != nil && config.Server != "" {
						tmpConn, err = net.Dial("udp", config.Server)
						if err == nil {
							_ = tmpConn.Close()
						}
					}
					if err != nil {
						logs.Error(err)
						continue
					}
				}
				for i := 0; i < 10; i++ {
					select {
					case <-stopCh:
						return
					default:
					}
					logs.Notice("try to connect to the server", i+1)
					newUdpConn(tmpConn.LocalAddr().String(), config, l)
					lock.RLock()
					connected := udpConn != nil
					lock.RUnlock()
					if connected {
						lock.Lock()
						udpConnStatus = true
						lock.Unlock()
						break
					}
				}
			}
		}
	}
}

func handleSecret(localTcpConn net.Conn, config *config.CommonConfig, l *config.LocalServer) {
	remoteConn, err := NewConn(config.Tp, config.VKey, config.Server, common.WORK_SECRET, config.ProxyUrl)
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
	conn.CopyWaitGroup(remoteConn.Conn, localTcpConn, false, false, nil, nil, false, nil)
}

func handleP2PVisitor(localTcpConn net.Conn, config *config.CommonConfig, l *config.LocalServer) {
	lock.RLock()
	hasUDP := udpConn != nil
	lock.RUnlock()
	if !hasUDP {
		logs.Notice("new conn, P2P can not penetrate successfully, traffic will be transferred through the server")
		handleSecret(localTcpConn, config, l)
		return
	}
	compress := isConfigCompress(config)
	logs.Trace("start trying to connect with the server")
	link := conn.NewLink(common.CONN_TCP, l.Target, false, compress, localTcpConn.LocalAddr().String(), false)
	if target, err := p2pNetBridge.SendLinkInfo(0, link, nil); err != nil {
		logs.Error(err)
		lock.Lock()
		udpConnStatus = false
		lock.Unlock()
		_ = localTcpConn.Close()
		return
	} else {
		conn.CopyWaitGroup(target, localTcpConn, false, compress, nil, nil, false, nil)
	}
}

func newUdpConn(localAddr string, config *config.CommonConfig, l *config.LocalServer) {
	remoteConn, err := NewConn(config.Tp, config.VKey, config.Server, common.WORK_P2P, config.ProxyUrl)
	if err != nil {
		logs.Error("Local connection server failed ", err.Error())
		return
	}
	defer remoteConn.Close()
	if _, err := remoteConn.Write([]byte(crypt.Md5(l.Password))); err != nil {
		logs.Error("Local connection server failed ", err.Error())
		return
	}
	rAddr, err := remoteConn.GetShortLenContent()
	if err != nil {
		logs.Error(err)
		return
	}
	remoteAddress, localConn, err := handleP2PUdp(localAddr, string(rAddr), crypt.Md5(l.Password), common.WORK_P2P_VISITOR)
	if err != nil {
		logs.Error(err)
		return
	}
	udpTunnel, err := kcp.NewConn(remoteAddress, nil, 150, 3, localConn)
	if err != nil || udpTunnel == nil {
		logs.Warn(err)
		_ = localConn.Close()
		return
	}
	logs.Trace("successful create a connection with server", remoteAddress)
	conn.SetUdpSession(udpTunnel)
	newMux := nps_mux.NewMux(udpTunnel, "kcp", config.DisconnectTime)
	lock.Lock()
	oldMux := muxSession
	udpConn = udpTunnel
	muxSession = newMux
	lock.Unlock()
	if oldMux != nil {
		_ = oldMux.Close()
	}
}
