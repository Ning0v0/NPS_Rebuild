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

const maxUdpSessions = 4096

type udpSession struct {
	ready   chan struct{}
	writeMu sync.Mutex
	target  io.ReadWriteCloser
	err     error
}

type UdpModeServer struct {
	BaseServer
	addrMap      sync.Map
	sessionCount atomic.Int32
	mu           sync.Mutex
	listener     *net.UDPConn
	closed       bool
}

func NewUdpModeServer(bridge NetBridge, task *file.Tunnel) *UdpModeServer {
	s := new(UdpModeServer)
	s.Bridge = bridge
	s.Task = task
	return s
}

// Start listens for incoming UDP datagrams and tunnels each source address through NPS.
func (s *UdpModeServer) Start() error {
	if s.Task == nil || s.Task.Client == nil || s.Task.Target == nil {
		return errors.New("udp task target or client not configured")
	}
	if s.Task.ServerIp == "" {
		s.Task.ServerIp = "0.0.0.0"
	}
	l, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(s.Task.ServerIp), Port: s.Task.Port})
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
		logs.Trace("New udp connection,client %d,remote address %s", s.Task.Client.Id, addr)
		go s.process(addr, pkt)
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
			if s.Task != nil && s.Task.Flow != nil {
				s.Task.Flow.Add(int64(len(data)), 0)
			}
		}
		return
	}

	if s.Task == nil || s.Task.Client == nil || s.Task.Target == nil {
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

	if err := s.CheckFlowAndConnNum(s.Task.Client); err != nil {
		sess.err = err
		close(sess.ready)
		s.addrMap.Delete(addrKey)
		logs.Warn("client id %d, task id %d,error %s, when udp connection", s.Task.Client.Id, s.Task.Id, err.Error())
		return
	}
	defer s.Task.Client.AddConn()

	targetAddr, err := s.Task.Target.GetRandomTarget()
	if err != nil {
		sess.err = err
		close(sess.ready)
		s.addrMap.Delete(addrKey)
		logs.Warn("client id %d, task id %d, get target error %s", s.Task.Client.Id, s.Task.Id, err.Error())
		return
	}
	var isCrypt, isCompress bool
	s.Task.Client.RLock()
	if s.Task.Client.Cnf != nil {
		isCrypt = s.Task.Client.Cnf.Crypt
		isCompress = s.Task.Client.Cnf.Compress
	}
	clientRate := s.Task.Client.Rate
	s.Task.Client.RUnlock()

	link := conn.NewLink(common.CONN_UDP, targetAddr, isCrypt, isCompress, addrKey, s.Task.Target.LocalProxy)
	clientConn, err := s.Bridge.SendLinkInfo(s.Task.Client.Id, link, s.Task)
	if err != nil {
		sess.err = err
		close(sess.ready)
		s.addrMap.Delete(addrKey)
		return
	}
	target := conn.GetConn(clientConn, isCrypt, isCompress, clientRate, true)
	sess.target = target
	close(sess.ready)
	defer func() {
		s.addrMap.Delete(addrKey)
		_ = target.Close()
	}()

	sess.writeMu.Lock()
	_, _ = target.Write(data)
	sess.writeMu.Unlock()
	if s.Task.Flow != nil {
		s.Task.Flow.Add(int64(len(data)), 0)
	}

	buf := common.BufPoolUdp.Get().([]byte)
	defer common.BufPoolUdp.Put(buf)
	for {
		_ = clientConn.SetReadDeadline(time.Now().Add(time.Minute * 10))
		n, err := target.Read(buf)
		if err != nil {
			logs.Warn(err)
			return
		}
		s.mu.Lock()
		l := s.listener
		s.mu.Unlock()
		if l != nil {
			_, _ = l.WriteTo(buf[:n], addr)
		}
		if s.Task.Flow != nil {
			s.Task.Flow.Add(0, int64(n))
		}
	}
}

func (s *UdpModeServer) Close() error {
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
