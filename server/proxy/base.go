package proxy

import (
	"errors"
	"net"
	"net/http"
	"sync"

	"github.com/Ning0v0/NPS_Rebuild/bridge"
	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/beego/beego/v2/core/logs"
)

type Service interface {
	Start() error
	Close() error
}

type NetBridge interface {
	SendLinkInfo(clientId int, link *conn.Link, t *file.Tunnel) (target net.Conn, err error)
}

//BaseServer struct
type BaseServer struct {
	id           int
	bridge       NetBridge
	task         *file.Tunnel
	errorContent []byte
	sync.Mutex
}

func NewBaseServer(bridge *bridge.Bridge, task *file.Tunnel) *BaseServer {
	return &BaseServer{
		bridge:       bridge,
		task:         task,
		errorContent: nil,
		Mutex:        sync.Mutex{},
	}
}

//add the flow
func (s *BaseServer) FlowAdd(in, out int64) {
	if s.task != nil && s.task.Flow != nil {
		s.task.Flow.Add(in, out)
	}
}

//change the flow
func (s *BaseServer) FlowAddHost(host *file.Host, in, out int64) {
	if host != nil && host.Flow != nil {
		host.Flow.Add(in, out)
	}
}

//write fail bytes to the connection
func (s *BaseServer) writeConnFail(c net.Conn) {
	c.Write([]byte(common.ConnectionFailBytes))
	c.Write(s.errorContent)
}

//auth check
func (s *BaseServer) auth(r *http.Request, c *conn.Conn, u, p string) error {
	if u != "" && p != "" && !common.CheckAuth(r, u, p) {
		c.Write([]byte(common.UnauthorizedBytes))
		c.Close()
		return errors.New("401 Unauthorized")
	}
	return nil
}

//check flow limit of the client ,and decrease the allow num of client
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
	if client.Flow != nil && client.Flow.FlowLimit > 0 {
		in, out := client.Flow.Snapshot()
		if (client.Flow.FlowLimit << 20) < (in + out) {
			return errors.New("Traffic exceeded")
		}
	}
	if !client.GetConn() {
		return errors.New("Connections exceed the current client limit")
	}
	return nil
}

//create a new connection and start bytes copying
func (s *BaseServer) DealClient(c *conn.Conn, client *file.Client, addr string, rb []byte, tp string, f func(), flow *file.Flow, localProxy bool) error {
	var useCrypt, useCompress bool
	if client.Cnf != nil {
		useCrypt = client.Cnf.Crypt
		useCompress = client.Cnf.Compress
	}
	link := conn.NewLink(tp, addr, useCrypt, useCompress, c.Conn.RemoteAddr().String(), localProxy)
	if target, err := s.bridge.SendLinkInfo(client.Id, link, s.task); err != nil {
		logs.Warn("get connection from client id %d  error %s", client.Id, err.Error())
		c.Close()
		return err
	} else {
		if f != nil {
			f()
		}
		conn.CopyWaitGroup(target, c.Conn, link.Crypt, link.Compress, client.Rate, flow, true, rb)
	}
	return nil
}
