package proxy

import (
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/beego/beego/v2/core/logs"
)

const (
	maxUdpSessions  = 4096
	udpPacketQueue  = 1024
	udpDispatchWork = 64
)

type udpPacket struct {
	addr *net.UDPAddr
	data []byte
}

type udpSession struct {
	ready   chan struct{}
	writeMu sync.Mutex
	target  io.ReadWriteCloser
	err     error
}

type UdpModeServer struct {
	BaseServer
	ReadyState
	addrMap      sync.Map
	sessionCount atomic.Int32
	mu           sync.Mutex
	listener     *net.UDPConn
	closed       bool
	stopCh       chan struct{}
	stopOnce     sync.Once
}

func NewUdpModeServer(bridge NetBridge, task *file.Tunnel) *UdpModeServer {
	s := new(UdpModeServer)
	s.Bridge = bridge
	s.Task = task
	s.stopCh = make(chan struct{})
	return s
}

func (s *UdpModeServer) ensureStopCh() <-chan struct{} {
	s.mu.Lock()
	if s.stopCh == nil {
		s.stopCh = make(chan struct{})
	}
	ch := s.stopCh
	s.mu.Unlock()
	return ch
}

// Start listens for incoming UDP datagrams and tunnels each source address through NPS.
func (s *UdpModeServer) Start() (retErr error) {
	defer func() {
		s.SignalReady(retErr)
	}()
	if s.Task == nil {
		return errors.New("udp task target or client not configured")
	}
	s.Task.RLock()
	taskClient := s.Task.Client
	taskTarget := s.Task.Target
	taskFlow := s.Task.Flow
	listenIP := s.Task.ServerIp
	port := s.Task.Port
	s.Task.RUnlock()
	if taskClient == nil || taskTarget == nil {
		return errors.New("udp task target or client not configured")
	}
	if listenIP == "" {
		listenIP = "0.0.0.0"
	}
	ip := net.ParseIP(listenIP)
	if ip == nil {
		return errors.New("invalid udp server ip: " + listenIP)
	}
	l, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip, Port: port})
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = l.Close()
		return nil
	}
	s.listener = l
	s.mu.Unlock()
	s.SignalReady(nil)

	stopCh := s.ensureStopCh()
	pktCh := make(chan udpPacket, udpPacketQueue)
	for i := 0; i < udpDispatchWork; i++ {
		go func() {
			for {
				select {
				case <-stopCh:
					return
				case pkt := <-pktCh:
					addrKey := pkt.addr.String()
					if existing, ok := s.addrMap.Load(addrKey); ok {
						ex := existing.(*udpSession)
						select {
						case <-ex.ready:
						case <-stopCh:
							return
						}
						if ex.err == nil && ex.target != nil {
							ex.writeMu.Lock()
							_, _ = ex.target.Write(pkt.data)
							ex.writeMu.Unlock()
							if taskFlow != nil {
								taskFlow.Add(int64(len(pkt.data)), 0)
							}
						}
						continue
					}
					if s.sessionCount.Load() >= maxUdpSessions {
						continue
					}
					go s.process(pkt.addr, pkt.data)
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
		pkt := append([]byte(nil), buf[:n]...)
		common.BufPoolUdp.Put(buf)
		logs.Trace("New udp connection,client %d,remote address %s", taskClient.Id, addr)
		select {
		case pktCh <- udpPacket{addr: addr, data: pkt}:
		default:
			// Drop excess packets cleanly under UDP flood rather than spawning unbounded goroutines.
		}
	}
	return nil
}

func (s *UdpModeServer) process(addr *net.UDPAddr, data []byte) {
	addrKey := addr.String()
	sess := &udpSession{ready: make(chan struct{})}
	if existing, loaded := s.addrMap.LoadOrStore(addrKey, sess); loaded {
		ex := existing.(*udpSession)
		<-ex.ready
		if ex.err == nil && ex.target != nil {
			ex.writeMu.Lock()
			_, _ = ex.target.Write(data)
			ex.writeMu.Unlock()
			if s.Task != nil {
				s.Task.RLock()
				tf := s.Task.Flow
				s.Task.RUnlock()
				if tf != nil {
					tf.Add(int64(len(data)), 0)
				}
			}
		}
		return
	}

	if s.Task == nil {
		sess.err = errors.New("udp task target or client not configured")
		close(sess.ready)
		s.addrMap.Delete(addrKey)
		return
	}
	s.Task.RLock()
	taskClient := s.Task.Client
	taskTarget := s.Task.Target
	taskFlow := s.Task.Flow
	taskID := s.Task.Id
	s.Task.RUnlock()
	if taskClient == nil || taskTarget == nil {
		sess.err = errors.New("udp task target or client not configured")
		close(sess.ready)
		s.addrMap.Delete(addrKey)
		return
	}

	if s.sessionCount.Add(1) > maxUdpSessions {
		s.sessionCount.Add(-1)
		sess.err = io.ErrShortBuffer
		close(sess.ready)
		s.addrMap.Delete(addrKey)
		return
	}
	defer s.sessionCount.Add(-1)

	if err := s.CheckFlowAndConnNum(taskClient); err != nil {
		sess.err = err
		close(sess.ready)
		s.addrMap.Delete(addrKey)
		logs.Warn("client id %d, task id %d,error %s, when udp connection", taskClient.Id, taskID, err.Error())
		return
	}
	defer taskClient.AddConn()

	targetAddr, err := taskTarget.GetRandomTarget()
	if err != nil {
		sess.err = err
		close(sess.ready)
		s.addrMap.Delete(addrKey)
		logs.Warn("client id %d, task id %d, get target error %s", taskClient.Id, taskID, err.Error())
		return
	}
	var isCrypt, isCompress bool
	taskClient.RLock()
	if taskClient.Cnf != nil {
		isCrypt = taskClient.Cnf.Crypt
		isCompress = taskClient.Cnf.Compress
	}
	clientRate := taskClient.Rate
	taskClient.RUnlock()

	taskTarget.RLock()
	localProxy := taskTarget.LocalProxy
	taskTarget.RUnlock()

	link := conn.NewLink(common.CONN_UDP, targetAddr, isCrypt, isCompress, addrKey, localProxy)
	clientConn, err := s.Bridge.SendLinkInfo(taskClient.Id, link, s.Task)
	if err != nil {
		sess.err = err
		close(sess.ready)
		s.addrMap.Delete(addrKey)
		return
	}
	stopCh := s.ensureStopCh()
	select {
	case <-stopCh:
		_ = clientConn.Close()
		sess.err = net.ErrClosed
		close(sess.ready)
		s.addrMap.Delete(addrKey)
		return
	default:
	}
	target := conn.GetConn(clientConn, link.Crypt, link.Compress, clientRate, true)
	sess.target = target
	close(sess.ready)

	sessDone := make(chan struct{})
	go func() {
		select {
		case <-stopCh:
			_ = target.Close()
		case <-sessDone:
		}
	}()
	defer func() {
		close(sessDone)
		s.addrMap.Delete(addrKey)
		_ = target.Close()
	}()

	sess.writeMu.Lock()
	_, _ = target.Write(data)
	sess.writeMu.Unlock()
	if taskFlow != nil {
		taskFlow.Add(int64(len(data)), 0)
	}

	buf := common.BufPoolUdp.Get().([]byte)
	defer common.BufPoolUdp.Put(buf)
	for {
		_ = clientConn.SetReadDeadline(time.Now().Add(time.Minute * 10))
		n, err := target.Read(buf)
		if err != nil {
			logs.Warn("udp task %d read closed: %v", taskID, err)
			return
		}
		s.mu.Lock()
		l := s.listener
		s.mu.Unlock()
		if l != nil {
			_, _ = l.WriteTo(buf[:n], addr)
		}
		if taskFlow != nil {
			taskFlow.Add(0, int64(n))
		}
	}
}

func (s *UdpModeServer) Close() error {
	s.SignalReady(net.ErrClosed)
	s.stopOnce.Do(func() {
		s.mu.Lock()
		if s.stopCh == nil {
			s.stopCh = make(chan struct{})
		}
		close(s.stopCh)
		s.mu.Unlock()
	})
	s.mu.Lock()
	s.closed = true
	l := s.listener
	s.mu.Unlock()
	s.addrMap.Range(func(key, value interface{}) bool {
		if sess, ok := value.(*udpSession); ok {
			select {
			case <-sess.ready:
				if sess.target != nil {
					_ = sess.target.Close()
				}
			default:
			}
		}
		s.addrMap.Delete(key)
		return true
	})
	if l != nil {
		return l.Close()
	}
	return nil
}
