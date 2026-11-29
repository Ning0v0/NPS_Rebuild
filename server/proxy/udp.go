package proxy

import (
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/bridge"
	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/beego/beego/v2/core/logs"
)

type udpSession struct {
	ready  chan struct{}
	target io.ReadWriteCloser
	err    error
}

type UdpModeServer struct {
	BaseServer
	addrMap  sync.Map
	mu       sync.Mutex
	listener *net.UDPConn
}

func NewUdpModeServer(bridge *bridge.Bridge, task *file.Tunnel) *UdpModeServer {
	s := new(UdpModeServer)
	s.bridge = bridge
	s.task = task
	return s
}

// Start listens for incoming UDP datagrams and tunnels each source address through NPS.
func (s *UdpModeServer) Start() error {
	if s.task.ServerIp == "" {
		s.task.ServerIp = "0.0.0.0"
	}
	l, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(s.task.ServerIp), Port: s.task.Port})
	if err != nil {
		return err
	}
	s.mu.Lock()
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
		logs.Trace("New udp connection,client %d,remote address %s", s.task.Client.Id, addr)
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
			_, _ = ex.target.Write(data)
			s.task.Flow.Add(int64(len(data)), 0)
		}
		return
	}

	if err := s.CheckFlowAndConnNum(s.task.Client); err != nil {
		sess.err = err
		close(sess.ready)
		s.addrMap.Delete(addrKey)
		logs.Warn("client id %d, task id %d,error %s, when udp connection", s.task.Client.Id, s.task.Id, err.Error())
		return
	}
	defer s.task.Client.AddConn()

	link := conn.NewLink(common.CONN_UDP, s.task.Target.TargetStr, s.task.Client.Cnf.Crypt, s.task.Client.Cnf.Compress, addrKey, s.task.Target.LocalProxy)
	clientConn, err := s.bridge.SendLinkInfo(s.task.Client.Id, link, s.task)
	if err != nil {
		sess.err = err
		close(sess.ready)
		s.addrMap.Delete(addrKey)
		return
	}
	target := conn.GetConn(clientConn, s.task.Client.Cnf.Crypt, s.task.Client.Cnf.Compress, s.task.Client.Rate, true)
	sess.target = target
	close(sess.ready)
	defer func() {
		s.addrMap.Delete(addrKey)
		_ = target.Close()
	}()

	_, _ = target.Write(data)
	s.task.Flow.Add(int64(len(data)), 0)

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
		s.task.Flow.Add(0, int64(n))
	}
}

func (s *UdpModeServer) Close() error {
	s.mu.Lock()
	l := s.listener
	s.mu.Unlock()
	if l != nil {
		return l.Close()
	}
	return nil
}
