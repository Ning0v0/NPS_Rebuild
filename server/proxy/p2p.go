package proxy

import (
	"net"
	"strings"
	"sync"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/beego/beego/v2/core/logs"
)

const (
	maxP2PEntries        = 1024
	maxP2PVisitorWaiters = 256
	p2pEntryTTL          = 30 * time.Second
	p2pPacketQueue       = 1024
	p2pPacketWorkers     = 64
)

type p2pPacket struct {
	addr *net.UDPAddr
	msg  string
}

type P2PServer struct {
	BaseServer
	p2pPort    int
	p2pMu      sync.Mutex
	p2p        map[string]*p2p
	waiterSem  chan struct{}
	listenerMu sync.Mutex
	listener   *net.UDPConn
	closed     bool
	stopCh     chan struct{}
	stopOnce   sync.Once
}

type p2p struct {
	mu           sync.Mutex
	visitorAddr  *net.UDPAddr
	providerAddr *net.UDPAddr
	updatedAt    time.Time
}

func NewP2PServer(p2pPort int) *P2PServer {
	return &P2PServer{
		p2pPort:   p2pPort,
		p2p:       make(map[string]*p2p),
		waiterSem: make(chan struct{}, maxP2PVisitorWaiters),
		stopCh:    make(chan struct{}),
	}
}

func (s *P2PServer) Start() error {
	logs.Info("start p2p server port", s.p2pPort)
	l, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("0.0.0.0"), Port: s.p2pPort})
	if err != nil {
		return err
	}
	s.listenerMu.Lock()
	if s.closed {
		s.listenerMu.Unlock()
		_ = l.Close()
		return nil
	}
	s.listener = l
	s.listenerMu.Unlock()

	pktCh := make(chan p2pPacket, p2pPacketQueue)
	for i := 0; i < p2pPacketWorkers; i++ {
		go func() {
			for {
				select {
				case <-s.stopCh:
					return
				case pkt := <-pktCh:
					s.handleP2P(pkt.addr, pkt.msg)
				}
			}
		}()
	}

	for {
		buf := common.BufPoolUdp.Get().([]byte)
		n, addr, err := l.ReadFromUDP(buf)
		if err != nil {
			common.BufPoolUdp.Put(buf)
			if strings.Contains(err.Error(), "use of closed network connection") {
				break
			}
			continue
		}
		msg := string(buf[:n])
		common.BufPoolUdp.Put(buf)
		select {
		case pktCh <- p2pPacket{addr: addr, msg: msg}:
		default:
		}
	}
	return nil
}

func (s *P2PServer) Close() error {
	s.stopOnce.Do(func() {
		if s.stopCh != nil {
			close(s.stopCh)
		}
	})
	s.listenerMu.Lock()
	s.closed = true
	l := s.listener
	s.listenerMu.Unlock()
	if l != nil {
		return l.Close()
	}
	return nil
}

func (s *P2PServer) pruneExpiredLocked(now time.Time) {
	for k, v := range s.p2p {
		v.mu.Lock()
		expired := now.Sub(v.updatedAt) > p2pEntryTTL
		v.mu.Unlock()
		if expired {
			delete(s.p2p, k)
		}
	}
}

func (s *P2PServer) handleP2P(addr *net.UDPAddr, str string) {
	arr := strings.Split(str, common.CONN_DATA_SEQ)
	if len(arr) < 2 || arr[0] == "" {
		return
	}
	// Reject packets whose password digest does not match an active P2P task (prevents unauthenticated OOM/DoS).
	task := file.GetDb().GetTaskByMd5Password(arr[0])
	if task == nil || !task.Status || task.Mode != "p2p" {
		return
	}

	now := time.Now()
	s.p2pMu.Lock()
	s.pruneExpiredLocked(now)
	v, ok := s.p2p[arr[0]]
	if !ok {
		if len(s.p2p) >= maxP2PEntries {
			s.p2pMu.Unlock()
			return
		}
		v = &p2p{updatedAt: now}
		s.p2p[arr[0]] = v
	}
	s.p2pMu.Unlock()

	logs.Trace("new p2p connection ,role %s , password %s ,local address %s", arr[1], arr[0], addr.String())
	if arr[1] == common.WORK_P2P_VISITOR {
		select {
		case s.waiterSem <- struct{}{}:
			defer func() { <-s.waiterSem }()
		default:
			return
		}
		v.mu.Lock()
		v.visitorAddr = addr
		v.updatedAt = time.Now()
		v.mu.Unlock()
		for i := 20; i > 0; i-- {
			v.mu.Lock()
			provider := v.providerAddr
			visitor := v.visitorAddr
			v.mu.Unlock()
			if provider != nil {
				s.listenerMu.Lock()
				l := s.listener
				s.listenerMu.Unlock()
				if l != nil {
					_, _ = l.WriteTo([]byte(provider.String()), visitor)
					_, _ = l.WriteTo([]byte(visitor.String()), provider)
				}
				break
			}
			select {
			case <-s.stopCh:
				return
			case <-time.After(time.Second):
			}
		}
		s.p2pMu.Lock()
		delete(s.p2p, arr[0])
		s.p2pMu.Unlock()
	} else if arr[1] == common.WORK_P2P_PROVIDER {
		v.mu.Lock()
		v.providerAddr = addr
		v.updatedAt = time.Now()
		v.mu.Unlock()
	}
}
