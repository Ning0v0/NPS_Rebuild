package conn

import (
	"errors"
	"io"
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
			if errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) ||
				strings.Contains(err.Error(), "use of closed network connection") ||
				strings.Contains(err.Error(), "closed pipe") {
				return err
			}
			logs.Warn(err)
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
			if errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) ||
				strings.Contains(err.Error(), "use of closed network connection") ||
				strings.Contains(err.Error(), "the mux has closed") {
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
