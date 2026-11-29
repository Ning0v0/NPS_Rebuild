package proxy

import (
	"net"
	"strings"
	"sync"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/beego/beego/v2/core/logs"
)

type P2PServer struct {
	BaseServer
	p2pPort  int
	p2pMu    sync.Mutex
	p2p      map[string]*p2p
	listener *net.UDPConn
}

type p2p struct {
	mu           sync.Mutex
	visitorAddr  *net.UDPAddr
	providerAddr *net.UDPAddr
}

func NewP2PServer(p2pPort int) *P2PServer {
	return &P2PServer{
		p2pPort: p2pPort,
		p2p:     make(map[string]*p2p),
	}
}

func (s *P2PServer) Start() error {
	logs.Info("start p2p server port", s.p2pPort)
	var err error
	s.listener, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("0.0.0.0"), Port: s.p2pPort})
	if err != nil {
		return err
	}
	for {
		buf := common.BufPoolUdp.Get().([]byte)
		n, addr, err := s.listener.ReadFromUDP(buf)
		if err != nil {
			common.BufPoolUdp.Put(buf)
			if strings.Contains(err.Error(), "use of closed network connection") {
				break
			}
			continue
		}
		msg := string(buf[:n])
		common.BufPoolUdp.Put(buf)
		go s.handleP2P(addr, msg)
	}
	return nil
}

func (s *P2PServer) handleP2P(addr *net.UDPAddr, str string) {
	arr := strings.Split(str, common.CONN_DATA_SEQ)
	if len(arr) < 2 {
		return
	}
	s.p2pMu.Lock()
	v, ok := s.p2p[arr[0]]
	if !ok {
		v = new(p2p)
		s.p2p[arr[0]] = v
	}
	s.p2pMu.Unlock()

	logs.Trace("new p2p connection ,role %s , password %s ,local address %s", arr[1], arr[0], addr.String())
	if arr[1] == common.WORK_P2P_VISITOR {
		v.mu.Lock()
		v.visitorAddr = addr
		v.mu.Unlock()
		for i := 20; i > 0; i-- {
			v.mu.Lock()
			provider := v.providerAddr
			visitor := v.visitorAddr
			v.mu.Unlock()
			if provider != nil {
				_, _ = s.listener.WriteTo([]byte(provider.String()), visitor)
				_, _ = s.listener.WriteTo([]byte(visitor.String()), provider)
				break
			}
			time.Sleep(time.Second)
		}
		s.p2pMu.Lock()
		delete(s.p2p, arr[0])
		s.p2pMu.Unlock()
	} else {
		v.mu.Lock()
		v.providerAddr = addr
		v.mu.Unlock()
	}
}
