package conn

import (
	"net"
	"strings"

	"github.com/beego/beego/v2/core/logs"
	kcp "github.com/xtaci/kcp-go/v5"
)

func NewTcpListenerAndProcess(addr string, f func(c net.Conn), listener *net.Listener) error {
	var err error
	*listener, err = net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	Accept(*listener, f)
	return nil
}

func NewKcpListenerAndProcess(addr string, f func(c net.Conn)) error {
	return NewKcpListenerAndProcessWithSetter(addr, nil, f)
}

func NewKcpListenerAndProcessWithSetter(addr string, onListen func(net.Listener), f func(c net.Conn)) error {
	kcpListener, err := kcp.ListenWithOptions(addr, nil, 150, 3)
	if err != nil {
		logs.Error(err)
		return err
	}
	if onListen != nil {
		onListen(kcpListener)
	}
	for {
		c, err := kcpListener.AcceptKCP()
		if err != nil {
			logs.Warn(err)
			if strings.Contains(err.Error(), "use of closed network connection") {
				return err
			}
			continue
		}
		SetUdpSession(c)
		go f(c)
	}
}

func Accept(l net.Listener, f func(c net.Conn)) {
	for {
		c, err := l.Accept()
		if err != nil {
			if strings.Contains(err.Error(), "use of closed network connection") {
				break
			}
			if strings.Contains(err.Error(), "the mux has closed") {
				break
			}
			logs.Warn(err)
			continue
		}
		if c == nil {
			logs.Warn("nil connection")
			break
		}
		go f(c)
	}
}
