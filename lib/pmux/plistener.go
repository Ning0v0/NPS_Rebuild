package pmux

import (
	"errors"
	"net"
	"sync/atomic"
)

type PortListener struct {
	net.Listener
	connCh  chan *PortConn
	doneCh  <-chan struct{}
	closeCh chan struct{}
	addr    net.Addr
	isClose atomic.Bool
}

func NewPortListener(connCh chan *PortConn, doneCh <-chan struct{}, addr net.Addr) *PortListener {
	return &PortListener{
		connCh:  connCh,
		doneCh:  doneCh,
		closeCh: make(chan struct{}),
		addr:    addr,
	}
}

func (pListener *PortListener) Accept() (net.Conn, error) {
	if pListener.isClose.Load() {
		return nil, errors.New("the listener has closed")
	}
	select {
	case <-pListener.closeCh:
		return nil, errors.New("the listener has closed")
	case <-pListener.doneCh:
		return nil, errors.New("the listener has closed")
	case conn, ok := <-pListener.connCh:
		if !ok || conn == nil {
			return nil, errors.New("the listener has closed")
		}
		return conn, nil
	}
}

func (pListener *PortListener) Close() error {
	if !pListener.isClose.CompareAndSwap(false, true) {
		return errors.New("the listener has closed")
	}
	close(pListener.closeCh)
	return nil
}

func (pListener *PortListener) Addr() net.Addr {
	return pListener.addr
}
