package proxy

import (
	"errors"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/beego/beego/v2/core/logs"
)

type ProcessFunc func(c *conn.Conn, s *TunnelModeServer) error

type TunnelModeServer struct {
	BaseServer
	process  ProcessFunc
	mu       sync.Mutex
	listener net.Listener
	closed   bool
}

func NewTunnelModeServer(process ProcessFunc, bridge NetBridge, task *file.Tunnel) *TunnelModeServer {
	s := new(TunnelModeServer)
	s.Bridge = bridge
	s.process = process
	s.Task = task
	return s
}

func (s *TunnelModeServer) Start() error {
	l, err := net.Listen("tcp", net.JoinHostPort(s.Task.ServerIp, strconv.Itoa(s.Task.Port)))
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
	conn.Accept(l, func(c net.Conn) {
		if err := s.CheckFlowAndConnNum(s.Task.Client); err != nil {
			logs.Warn("client id %d, task id %d,error %s, when tcp connection", s.Task.Client.Id, s.Task.Id, err.Error())
			_ = c.Close()
			return
		}
		logs.Trace("new tcp connection,local port %d,client %d,remote address %s", s.Task.Port, s.Task.Client.Id, c.RemoteAddr())
		_ = s.process(conn.NewConn(c), s)
		s.Task.Client.AddConn()
	})
	return nil
}

func (s *TunnelModeServer) Close() error {
	s.mu.Lock()
	s.closed = true
	l := s.listener
	s.mu.Unlock()
	if l != nil {
		return l.Close()
	}
	return nil
}

func ProcessTunnel(c *conn.Conn, s *TunnelModeServer) error {
	if s.Task == nil || s.Task.Target == nil || s.Task.Client == nil {
		_ = c.Close()
		return errors.New("tunnel task target or client not configured")
	}
	targetAddr, err := s.Task.Target.GetRandomTarget()
	if err != nil {
		_ = c.Close()
		logs.Warn("tcp port %d ,client id %d,task id %d connect error %s", s.Task.Port, s.Task.Client.Id, s.Task.Id, err.Error())
		return err
	}
	return s.DealClient(c, s.Task.Client, targetAddr, nil, common.CONN_TCP, nil, s.Task.Flow, s.Task.Target.LocalProxy)
}

func ProcessHttp(c *conn.Conn, s *TunnelModeServer) error {
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	_, addr, rb, err, r := c.GetHost()
	if err != nil {
		_ = c.Close()
		logs.Info(err)
		return err
	}
	_ = c.SetReadDeadline(time.Time{})
	var authUser, authPass string
	if s.Task.Client != nil && s.Task.Client.Cnf != nil {
		authUser = s.Task.Client.Cnf.U
		authPass = s.Task.Client.Cnf.P
	}
	if err := s.BaseServer.Auth(r, c, authUser, authPass); err != nil {
		return err
	}
	var onConnected func()
	if r.Method == http.MethodConnect {
		rb = nil
		onConnected = func() {
			_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		}
	}
	localProxy := s.Task.Target != nil && s.Task.Target.LocalProxy
	return s.DealClient(c, s.Task.Client, addr, rb, common.CONN_TCP, onConnected, s.Task.Flow, localProxy)
}
