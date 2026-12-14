package proxy

import (
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/beego/beego/v2/core/logs"
)

const (
	proxyMaxAuthFails      = 20
	proxyAuthFailWindow    = time.Minute
	proxyMaxTrackedFailIPs = 10000
	tooManyRequestsBytes   = "HTTP/1.1 429 Too Many Requests\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n429 Too Many Requests"
)

type Service interface {
	Start() error
	Close() error
}

type ReadyService interface {
	Service
	WaitReady() error
}

// ReadyState provides a zero-value-safe one-shot barrier for proxy services to
// synchronously report listener bind success or failure.
type ReadyState struct {
	mu       sync.Mutex
	readyCh  chan struct{}
	err      error
	signaled bool
}

func (r *ReadyState) ensureCh() chan struct{} {
	if r.readyCh == nil {
		r.readyCh = make(chan struct{})
	}
	return r.readyCh
}

func (r *ReadyState) SignalReady(err error) {
	r.mu.Lock()
	ch := r.ensureCh()
	if !r.signaled {
		r.err = err
		r.signaled = true
		close(ch)
	}
	r.mu.Unlock()
}

func (r *ReadyState) WaitReady() error {
	r.mu.Lock()
	ch := r.ensureCh()
	r.mu.Unlock()
	<-ch
	r.mu.Lock()
	err := r.err
	r.mu.Unlock()
	return err
}

type NetBridge interface {
	SendLinkInfo(clientId int, link *conn.Link, t *file.Tunnel) (target net.Conn, err error)
}

type BaseServer struct {
	id              int
	Bridge          NetBridge
	Task            *file.Tunnel
	ErrorContent    []byte
	authLimiterOnce sync.Once
	authLimiter     *common.IPRateLimiter
	sync.Mutex
}

func (s *BaseServer) ensureAuthLimiter() {
	s.authLimiterOnce.Do(func() {
		s.authLimiter = common.NewIPRateLimiter(proxyMaxAuthFails, proxyAuthFailWindow, proxyMaxTrackedFailIPs)
	})
}

func (s *BaseServer) isProxyAuthBlocked(remoteAddr string) bool {
	s.ensureAuthLimiter()
	return s.authLimiter.IsBlocked(common.GetIpByAddr(remoteAddr), time.Now())
}

func (s *BaseServer) recordProxyAuthFail(remoteAddr string) {
	s.ensureAuthLimiter()
	s.authLimiter.RecordFailure(common.GetIpByAddr(remoteAddr), time.Now())
}

func (s *BaseServer) clearProxyAuthFail(remoteAddr string) {
	s.ensureAuthLimiter()
	s.authLimiter.Clear(common.GetIpByAddr(remoteAddr))
}

func NewBaseServer(bridge NetBridge, task *file.Tunnel) *BaseServer {
	return &BaseServer{
		Bridge:       bridge,
		Task:         task,
		ErrorContent: nil,
		Mutex:        sync.Mutex{},
	}
}

func (s *BaseServer) FlowAdd(in, out int64) {
	if s.Task != nil && s.Task.Flow != nil {
		s.Task.Flow.Add(in, out)
	}
}

func (s *BaseServer) FlowAddHost(host *file.Host, in, out int64) {
	if host != nil && host.Flow != nil {
		host.Flow.Add(in, out)
	}
}

func (s *BaseServer) WriteConnFail(c net.Conn) {
	_, _ = c.Write([]byte(common.ConnectionFailBytes))
	_, _ = c.Write(s.ErrorContent)
}

func (s *BaseServer) Auth(r *http.Request, c *conn.Conn, u, p string) error {
	if u != "" && p != "" {
		remoteAddr := ""
		if c != nil && c.Conn != nil && c.Conn.RemoteAddr() != nil {
			remoteAddr = c.Conn.RemoteAddr().String()
		}
		if s.isProxyAuthBlocked(remoteAddr) {
			_, _ = c.Write([]byte(tooManyRequestsBytes))
			_ = c.Close()
			return errors.New("429 Too Many Requests")
		}
		if !common.CheckAuth(r, u, p) {
			s.recordProxyAuthFail(remoteAddr)
			_, _ = c.Write([]byte(common.UnauthorizedBytes))
			_ = c.Close()
			return errors.New("401 Unauthorized")
		}
		s.clearProxyAuthFail(remoteAddr)
	}
	return nil
}

func (s *BaseServer) CheckFlowAndConnNum(client *file.Client) error {
	if client == nil {
		return errors.New("client not found")
	}
	client.RLock()
	enabled := client.Status
	client.RUnlock()
	if !enabled {
		return errors.New("client is disabled")
	}
	if client.Flow != nil {
		if limit := client.Flow.Limit(); limit > 0 {
			in, out := client.Flow.Snapshot()
			if (limit << 20) < (in + out) {
				return errors.New("Traffic exceeded")
			}
		}
	}
	if !client.GetConn() {
		return errors.New("Connections exceed the current client limit")
	}
	return nil
}

func (s *BaseServer) DealClient(c *conn.Conn, client *file.Client, addr string, rb []byte, tp string, f func(), flow *file.Flow, localProxy bool) error {
	useCrypt, useCompress := client.SnapshotConfig()
	clientRate := client.GetRate()
	link := conn.NewLink(tp, addr, useCrypt, useCompress, c.Conn.RemoteAddr().String(), localProxy)
	if target, err := s.Bridge.SendLinkInfo(client.Id, link, s.Task); err != nil {
		logs.Warn("get connection from client id %d  error %s", client.Id, err.Error())
		_ = c.Close()
		return err
	} else {
		if f != nil {
			f()
		}
		conn.CopyWaitGroup(target, c.Conn, link.Crypt, link.Compress, clientRate, flow, true, rb)
	}
	return nil
}
