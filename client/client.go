package client

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	nps_mux "github.com/Ning0v0/NPS_Rebuild/lib/mux"
	"github.com/beego/beego/v2/core/logs"
	kcp "github.com/xtaci/kcp-go/v5"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/config"
	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
)

type TRPClient struct {
	mu             sync.Mutex
	svrAddr        string
	bridgeConnType string
	proxyUrl       string
	vKey           string
	p2pAddr        map[string]string
	tunnel         *nps_mux.Mux
	signal         *conn.Conn
	stopCh         chan struct{}
	closed         atomic.Bool
	cnf            *config.Config
	disconnectTime int
	once           sync.Once
}

// new client
func NewRPClient(svraddr string, vKey string, bridgeConnType string, proxyUrl string, cnf *config.Config, disconnectTime int) *TRPClient {
	return &TRPClient{
		svrAddr:        svraddr,
		p2pAddr:        make(map[string]string, 0),
		vKey:           vKey,
		bridgeConnType: bridgeConnType,
		proxyUrl:       proxyUrl,
		stopCh:         make(chan struct{}),
		cnf:            cnf,
		disconnectTime: disconnectTime,
		once:           sync.Once{},
	}
}

var nowStatus atomic.Int32

func GetNowStatus() int {
	return int(nowStatus.Load())
}

// start
func (s *TRPClient) Start() {
retry:
	if s.closed.Load() {
		return
	}
	nowStatus.Store(0)
	c, err := NewConn(s.bridgeConnType, s.vKey, s.svrAddr, common.WORK_MAIN, s.proxyUrl)
	if err != nil {
		logs.Error("The connection server failed and will be reconnected in five seconds, error", err.Error())
		select {
		case <-s.stopCh:
			return
		case <-time.After(time.Second * 5):
		}
		goto retry
	}
	if c == nil {
		logs.Error("Error data from server, and will be reconnected in five seconds")
		select {
		case <-s.stopCh:
			return
		case <-time.After(time.Second * 5):
		}
		goto retry
	}
	logs.Info("Successful connection with server %s", s.svrAddr)
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		_ = c.Close()
		return
	}
	s.signal = c
	s.mu.Unlock()
	//monitor the connection
	go s.ping()
	//start a channel connection
	go s.newChan()
	//start health check if the it's open
	if s.cnf != nil && len(s.cnf.Healths) > 0 {
		go heathCheck(s.cnf.Healths, c)
	}
	nowStatus.Store(1)
	//msg connection, eg udp
	s.handleMain()
}

// handle main connection
func (s *TRPClient) handleMain() {
	defer s.Close()
	s.mu.Lock()
	sig := s.signal
	s.mu.Unlock()
	if sig == nil {
		return
	}
	for {
		flags, err := sig.ReadFlag()
		if err != nil {
			logs.Error("Accept server data error %s, end this service", err.Error())
			break
		}
		switch flags {
		case common.NEW_UDP_CONN, common.NEW_UDP_CONN_V2:
			//read server udp addr and password
			lAddr, err := sig.GetShortLenContent()
			if err != nil {
				logs.Warn(err)
				return
			}
			pwd, err := sig.GetShortLenContent()
			if err != nil {
				logs.Warn(err)
				return
			}
			var meta conn.P2PSessionMeta
			if flags == common.NEW_UDP_CONN_V2 {
				metaBytes, err := sig.GetShortLenContent()
				if err != nil {
					logs.Warn(err)
					return
				}
				if err := json.Unmarshal(metaBytes, &meta); err != nil {
					logs.Warn("invalid p2p session metadata: %v", err)
					continue
				}
			} else {
				meta = s.buildLocalP2PPolicy(string(pwd))
			}
			var localAddr string
			key := crypt.Md5(string(pwd) + strconv.Itoa(int(time.Now().Unix()/100)))
			s.mu.Lock()
			v, ok := s.p2pAddr[key]
			s.mu.Unlock()
			if !ok {
				la, err := selectLocalUDPAddr(s.svrAddr)
				if err != nil {
					logs.Error(err)
					return
				}
				localAddr = la
			} else {
				localAddr = v
			}
			go s.newUdpConn(localAddr, string(lAddr), string(pwd), meta)
		}
	}
}

func (s *TRPClient) buildLocalP2PPolicy(md5Pwd string) conn.P2PSessionMeta {
	meta := conn.P2PSessionMeta{}
	if s.cnf != nil {
		if s.cnf.CommonConfig != nil && s.cnf.CommonConfig.Client != nil && s.cnf.CommonConfig.Client.Cnf != nil {
			meta.Crypt = s.cnf.CommonConfig.Client.Cnf.Crypt
		}
		for _, t := range s.cnf.Tasks {
			if t == nil || t.Mode != "p2p" || crypt.Md5(t.Password) != md5Pwd {
				continue
			}
			if t.Target != nil {
				for _, line := range strings.Split(strings.ReplaceAll(t.Target.TargetStr, "\r\n", "\n"), "\n") {
					line = strings.TrimSpace(line)
					if line == "" {
						continue
					}
					if line == "*" {
						meta.AllowAnyTarget = true
						continue
					}
					meta.Targets = append(meta.Targets, common.FormatAddress(line))
				}
			}
		}
	}
	return meta
}

func isP2PLinkAllowed(lk *conn.Link, policy *conn.P2PSessionMeta) bool {
	if policy == nil {
		return true
	}
	if lk == nil {
		return false
	}
	if lk.ConnType == "udp5" {
		return policy.AllowUDP5
	}
	if lk.ConnType != common.CONN_TCP && lk.ConnType != common.CONN_UDP {
		return false
	}
	if policy.AllowAnyTarget {
		return true
	}
	reqTarget := common.FormatAddress(lk.Host)
	for _, allowed := range policy.Targets {
		if strings.EqualFold(common.FormatAddress(allowed), reqTarget) {
			return true
		}
	}
	return false
}

func (s *TRPClient) newUdpConn(localAddr, rAddr string, md5Password string, meta conn.P2PSessionMeta) {
	var localConn net.PacketConn
	var err error
	var remoteAddress string
	if remoteAddress, localConn, err = handleP2PUdpWithNonce(localAddr, rAddr, md5Password, common.WORK_P2P_PROVIDER, meta.Nonce); err != nil {
		logs.Error(err)
		return
	}
	var block kcp.BlockCrypt
	if meta.Crypt {
		block, err = kcp.NewAESBlockCrypt(deriveP2PKCPKey(md5Password, meta.Nonce))
		if err != nil {
			logs.Error("create p2p kcp cipher error: %v", err)
			_ = localConn.Close()
			return
		}
	}
	l, err := kcp.ServeConn(block, 150, 3, localConn)
	if err != nil {
		logs.Error(err)
		_ = localConn.Close()
		return
	}
	defer l.Close()
	acceptDone := make(chan struct{})
	defer close(acceptDone)
	go func() {
		select {
		case <-s.stopCh:
			_ = l.Close()
		case <-acceptDone:
		}
	}()
	_ = l.SetDeadline(time.Now().Add(30 * time.Second))
	logs.Trace("start local p2p udp listen, local address", localConn.LocalAddr().String())
	for {
		udpTunnel, err := l.AcceptKCP()
		if err != nil {
			logs.Error(err)
			return
		}
		if udpTunnel.RemoteAddr().String() == string(remoteAddress) {
			_ = l.SetDeadline(time.Time{})
			conn.SetUdpSession(udpTunnel)
			logs.Trace("successful connection with client ,address %s", udpTunnel.RemoteAddr().String())
			mux := nps_mux.NewMux(udpTunnel, s.bridgeConnType, s.disconnectTime)
			defer mux.Close()
			policyCopy := meta
			conn.Accept(mux, func(c net.Conn) {
				go s.handleChanWithPolicy(c, &policyCopy)
			})
			break
		}
		_ = udpTunnel.Close()
	}
}

// pmux tunnel
func (s *TRPClient) newChan() {
	defer s.Close()
	tunnel, err := NewConn(s.bridgeConnType, s.vKey, s.svrAddr, common.WORK_CHAN, s.proxyUrl)
	if err != nil {
		logs.Error("connect to ", s.svrAddr, "error:", err)
		return
	}
	mux := nps_mux.NewMux(tunnel.Conn, s.bridgeConnType, s.disconnectTime)
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		_ = mux.Close()
		return
	}
	s.tunnel = mux
	s.mu.Unlock()
	for {
		src, err := mux.Accept()
		if err != nil {
			logs.Warn(err)
			break
		}
		go s.handleChan(src)
	}
}

func (s *TRPClient) handleChan(src net.Conn) {
	s.handleChanWithPolicy(src, nil)
}

func (s *TRPClient) handleChanWithPolicy(src net.Conn, p2pPolicy *conn.P2PSessionMeta) {
	lk, err := conn.NewConn(src).GetLinkInfo()
	if err != nil || lk == nil {
		_ = src.Close()
		logs.Error("get connection info from server error ", err)
		return
	}
	// host for target processing
	lk.Host = common.FormatAddress(lk.Host)
	if p2pPolicy != nil && !isP2PLinkAllowed(lk, p2pPolicy) {
		logs.Warn("rejected unauthorized p2p target request: type=%s host=%s remote=%s", lk.ConnType, lk.Host, lk.RemoteAddr)
		_ = src.Close()
		return
	}
	if lk.ConnType == "udp5" {
		logs.Trace("new %s connection with the goal of %s, remote address:%s", lk.ConnType, lk.Host, lk.RemoteAddr)
		s.handleUdp(src)
		return
	}
	dialType := lk.ConnType
	if dialType == "http" {
		dialType = common.CONN_TCP
	}
	// connect to target for tcp/http/udp (raw TCP copy preserves keep-alive, WebSocket, and SSE)
	timeout := lk.Option.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if targetConn, err := net.DialTimeout(dialType, lk.Host, timeout); err != nil {
		logs.Warn("connect to %s error %s", lk.Host, err.Error())
		_ = src.Close()
	} else {
		logs.Trace("new %s connection with the goal of %s, remote address:%s", lk.ConnType, lk.Host, lk.RemoteAddr)
		conn.CopyWaitGroup(src, targetConn, lk.Crypt, lk.Compress, nil, nil, false, nil)
	}
}

func (s *TRPClient) handleUdp(serverConn net.Conn) {
	// bind a local udp port
	local, err := net.ListenUDP("udp", nil)
	defer serverConn.Close()
	if err != nil {
		logs.Error("bind local udp port error ", err.Error())
		return
	}
	defer local.Close()
	go func() {
		defer serverConn.Close()
		b := common.BufPoolMax.Get().([]byte)
		defer common.PutBufPoolMax(b)
		for {
			n, raddr, err := local.ReadFrom(b)
			if err != nil {
				return
			}
			buf := bytes.Buffer{}
			dgram := common.NewUDPDatagram(common.NewUDPHeader(0, 0, common.ToSocksAddr(raddr)), b[:n])
			if err := dgram.Write(&buf); err != nil {
				continue
			}
			pkt, err := conn.GetLenBytes(buf.Bytes())
			if err != nil {
				logs.Warn("get len bytes error", err.Error())
				continue
			}
			if _, err := serverConn.Write(pkt); err != nil {
				logs.Error("write data to remote error", err.Error())
				return
			}
		}
	}()
	b := common.BufPoolMax.Get().([]byte)
	defer common.PutBufPoolMax(b)
	var pktLen int32
	for {
		if err := binary.Read(serverConn, binary.LittleEndian, &pktLen); err != nil {
			return
		}
		if pktLen <= 0 || int(pktLen) > len(b) {
			logs.Warn("invalid udp frame length: %d", pktLen)
			return
		}
		if _, err := io.ReadFull(serverConn, b[:pktLen]); err != nil {
			return
		}
		udpData, err := common.ReadUDPDatagram(bytes.NewReader(b[:pktLen]))
		if err != nil {
			logs.Error("unpack data error", err.Error())
			return
		}
		raddr, err := net.ResolveUDPAddr("udp", udpData.Header.Addr.String())
		if err != nil {
			logs.Error("build remote addr err", err.Error())
			continue // drop silently
		}
		if _, err := local.WriteTo(udpData.Data, raddr); err != nil {
			logs.Error("write data to remote ", raddr.String(), "error", err.Error())
			return
		}
	}
}

// Whether the monitor channel is closed
func (s *TRPClient) ping() {
	ticker := time.NewTicker(time.Second * 5)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.mu.Lock()
			tun := s.tunnel
			s.mu.Unlock()
			if tun != nil && tun.IsClosed() {
				s.Close()
				return
			}
		}
	}
}

func (s *TRPClient) Close() {
	s.once.Do(s.closing)
}

func (s *TRPClient) closing() {
	s.closed.Store(true)
	nowStatus.Store(0)
	close(s.stopCh)
	s.mu.Lock()
	tun := s.tunnel
	sig := s.signal
	s.tunnel = nil
	s.signal = nil
	s.mu.Unlock()
	if tun != nil {
		_ = tun.Close()
	}
	if sig != nil {
		_ = sig.Close()
	}
}
