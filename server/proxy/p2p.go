package proxy

import (
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/beego/beego/v2/core/logs"
)

const (
	maxP2PEntries        = 1024
	maxP2PVisitorWaiters = 256
	p2pEntryTTL          = 30 * time.Second
	p2pPacketQueue       = 1024
	p2pPacketWorkers     = 64
	p2pVisitorWaitTime   = 20 * time.Second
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
	readyCh    chan struct{}
	readyOnce  sync.Once
	listenErr  error
}

type p2p struct {
	mu           sync.Mutex
	visitorAddr  *net.UDPAddr
	providerAddr *net.UDPAddr
	updatedAt    time.Time
	notifyCh     chan struct{}
	// waiting is true while a waitVisitorMatch goroutine owns a waiterSem slot
	// for this entry. Guarded by mu so duplicate visitor probes cannot start
	// multiple waiters (and exhaust waiterSem) for the same key.
	waiting bool
}

func NewP2PServer(p2pPort int) *P2PServer {
	return &P2PServer{
		p2pPort:   p2pPort,
		p2p:       make(map[string]*p2p),
		waiterSem: make(chan struct{}, maxP2PVisitorWaiters),
		stopCh:    make(chan struct{}),
		readyCh:   make(chan struct{}),
	}
}

func (s *P2PServer) signalReady(err error) {
	s.readyOnce.Do(func() {
		s.listenErr = err
		close(s.readyCh)
	})
}

// WaitReady blocks until the P2P UDP socket is bound or fails to bind.
func (s *P2PServer) WaitReady() error {
	<-s.readyCh
	return s.listenErr
}

func (s *P2PServer) Start() error {
	logs.Info("start p2p server port", s.p2pPort)
	l, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("0.0.0.0"), Port: s.p2pPort})
	if err != nil {
		s.signalReady(err)
		return err
	}
	s.listenerMu.Lock()
	if s.closed {
		s.listenerMu.Unlock()
		_ = l.Close()
		s.signalReady(net.ErrClosed)
		return nil
	}
	s.listener = l
	s.listenerMu.Unlock()
	s.signalReady(nil)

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

func (s *P2PServer) sendPeerExchange(provider, visitor *net.UDPAddr) {
	if provider == nil || visitor == nil {
		return
	}
	s.listenerMu.Lock()
	l := s.listener
	s.listenerMu.Unlock()
	if l != nil {
		_, _ = l.WriteTo([]byte(provider.String()), visitor)
		_, _ = l.WriteTo([]byte(visitor.String()), provider)
	}
}

func (s *P2PServer) waitVisitorMatch(key string, v *p2p) {
	defer func() {
		// Clear the waiting flag before releasing the semaphore slot so the next
		// visitor probe can start a fresh waiter.
		v.mu.Lock()
		v.waiting = false
		v.mu.Unlock()
		<-s.waiterSem
	}()
	timer := time.NewTimer(p2pVisitorWaitTime)
	defer timer.Stop()

	for {
		v.mu.Lock()
		provider := v.providerAddr
		visitor := v.visitorAddr
		v.mu.Unlock()
		if provider != nil && visitor != nil {
			s.sendPeerExchange(provider, visitor)
			s.p2pMu.Lock()
			if cur, ok := s.p2p[key]; ok && cur == v {
				delete(s.p2p, key)
			}
			s.p2pMu.Unlock()
			return
		}
		select {
		case <-s.stopCh:
			return
		case <-timer.C:
			s.p2pMu.Lock()
			if cur, ok := s.p2p[key]; ok && cur == v {
				delete(s.p2p, key)
			}
			s.p2pMu.Unlock()
			return
		case <-v.notifyCh:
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
	if task == nil {
		return
	}
	task.RLock()
	active := task.Status && task.Mode == "p2p"
	task.RUnlock()
	if !active {
		return
	}
	// If the client includes timestamp+HMAC fields (arr[2], arr[3]), verify them strictly.
	if len(arr) >= 4 && (arr[2] != "" || arr[3] != "") {
		ts, err := strconv.ParseInt(arr[2], 10, 64)
		if err != nil || math.Abs(float64(time.Now().Unix()-ts)) > 30 {
			return
		}
		expected := crypt.HmacSha256(arr[0], arr[1]+"|"+arr[2])
		if !crypt.ConstantTimeEqual(expected, strings.ToLower(arr[3])) {
			return
		}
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
		v = &p2p{
			updatedAt: now,
			notifyCh:  make(chan struct{}, 1),
		}
		s.p2p[arr[0]] = v
	}
	s.p2pMu.Unlock()

	logs.Trace("new p2p connection ,role %s , password %s ,local address %s", arr[1], arr[0], addr.String())
	if arr[1] == common.WORK_P2P_VISITOR {
		v.mu.Lock()
		v.visitorAddr = addr
		v.updatedAt = time.Now()
		provider := v.providerAddr
		waiting := v.waiting
		nch := v.notifyCh
		startWaiter := false
		if provider == nil && !waiting {
			// Reserve a waiter slot exactly once per key; repeated visitor
			// probes must not spawn duplicate waitVisitorMatch goroutines.
			select {
			case s.waiterSem <- struct{}{}:
				v.waiting = true
				waiting = true
				startWaiter = true
			default:
			}
		}
		v.mu.Unlock()
		if provider != nil {
			if waiting {
				// An existing waiter owns the peer exchange; wake it so it
				// completes immediately instead of holding the slot until the
				// timeout, and so no duplicate exchange is sent here.
				if nch != nil {
					select {
					case nch <- struct{}{}:
					default:
					}
				}
				return
			}
			s.sendPeerExchange(provider, addr)
			s.p2pMu.Lock()
			if cur, ok := s.p2p[arr[0]]; ok && cur == v {
				delete(s.p2p, arr[0])
			}
			s.p2pMu.Unlock()
			return
		}
		if startWaiter {
			go s.waitVisitorMatch(arr[0], v)
		}
	} else if arr[1] == common.WORK_P2P_PROVIDER {
		v.mu.Lock()
		v.providerAddr = addr
		v.updatedAt = time.Now()
		nch := v.notifyCh
		v.mu.Unlock()
		if nch != nil {
			select {
			case nch <- struct{}{}:
			default:
			}
		}
	}
}
