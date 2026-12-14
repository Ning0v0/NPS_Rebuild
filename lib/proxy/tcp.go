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
	ReadyState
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

func (s *TunnelModeServer) Start() (retErr error) {
	defer func() {
		s.SignalReady(retErr)
	}()
	if s.Task == nil {
		return errors.New("tunnel task not configured")
	}
	s.Task.RLock()
	serverIP := s.Task.ServerIp
	port := s.Task.Port
	s.Task.RUnlock()

	l, err := net.Listen("tcp", net.JoinHostPort(serverIP, strconv.Itoa(port)))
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
	conn.Accept(l, func(c net.Conn) {
		s.Task.RLock()
		taskClient := s.Task.Client
		taskID := s.Task.Id
		taskPort := s.Task.Port
		s.Task.RUnlock()
		if taskClient == nil {
			_ = c.Close()
			return
		}
		if err := s.CheckFlowAndConnNum(taskClient); err != nil {
			logs.Warn("client id %d, task id %d,error %s, when tcp connection", taskClient.Id, taskID, err.Error())
			_ = c.Close()
			return
		}
		logs.Trace("new tcp connection,local port %d,client %d,remote address %s", taskPort, taskClient.Id, c.RemoteAddr())
		_ = s.process(conn.NewConn(c), s)
		taskClient.AddConn()
	})
	return nil
}

func (s *TunnelModeServer) Close() error {
	s.SignalReady(net.ErrClosed)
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
	if s.Task == nil {
		_ = c.Close()
		return errors.New("tunnel task target or client not configured")
	}
	// Snapshot task fields under RLock (as ProcessHttp does) so a concurrent
	// Edit/Close of the tunnel cannot race with this connection.
	s.Task.RLock()
	taskMode := s.Task.Mode
	taskClient := s.Task.Client
	taskTarget := s.Task.Target
	taskFlow := s.Task.Flow
	taskPort := s.Task.Port
	taskID := s.Task.Id
	s.Task.RUnlock()

	if taskClient == nil {
		_ = c.Close()
		return errors.New("tunnel task target or client not configured")
	}
	if taskMode == "file" {
		return s.DealClient(c, taskClient, "", nil, common.CONN_TCP, nil, taskFlow, false)
	}
	if taskTarget == nil {
		_ = c.Close()
		return errors.New("tunnel task target or client not configured")
	}
	targetAddr, err := taskTarget.GetRandomTarget()
	if err != nil {
		_ = c.Close()
		logs.Warn("tcp port %d ,client id %d,task id %d connect error %s", taskPort, taskClient.Id, taskID, err.Error())
		return err
	}
	taskTarget.RLock()
	localProxy := taskTarget.LocalProxy
	taskTarget.RUnlock()
	return s.DealClient(c, taskClient, targetAddr, nil, common.CONN_TCP, nil, taskFlow, localProxy)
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
	s.Task.RLock()
	taskClient := s.Task.Client
	taskTarget := s.Task.Target
	taskFlow := s.Task.Flow
	s.Task.RUnlock()
	if taskClient != nil {
		taskClient.RLock()
		if taskClient.Cnf != nil {
			authUser = taskClient.Cnf.U
			authPass = taskClient.Cnf.P
		}
		taskClient.RUnlock()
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
	var localProxy bool
	if taskTarget != nil {
		taskTarget.RLock()
		localProxy = taskTarget.LocalProxy
		taskTarget.RUnlock()
	}
	return s.DealClient(c, taskClient, addr, rb, common.CONN_TCP, onConnected, taskFlow, localProxy)
}
