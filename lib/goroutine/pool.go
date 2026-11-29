package goroutine

import (
	"io"
	"net"
	"sync"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/panjf2000/ants/v2"
)

type connGroup struct {
	src io.ReadWriteCloser
	dst io.ReadWriteCloser
	wg  *sync.WaitGroup
	n   *int64
}

func newConnGroup(dst, src io.ReadWriteCloser, wg *sync.WaitGroup, n *int64) connGroup {
	return connGroup{
		src: src,
		dst: dst,
		wg:  wg,
		n:   n,
	}
}

func copyConnGroup(group interface{}) {
	cg, ok := group.(connGroup)
	if !ok {
		return
	}
	defer cg.wg.Done()
	var err error
	*cg.n, err = common.CopyBuffer(cg.dst, cg.src)
	if err != nil {
		_ = cg.src.Close()
		_ = cg.dst.Close()
	}
}

type Conns struct {
	conn1 io.ReadWriteCloser // mux connection
	conn2 net.Conn           // outside connection
	flow  *file.Flow
	wg    *sync.WaitGroup
}

func NewConns(c1 io.ReadWriteCloser, c2 net.Conn, flow *file.Flow, wg *sync.WaitGroup) Conns {
	return Conns{
		conn1: c1,
		conn2: c2,
		flow:  flow,
		wg:    wg,
	}
}

func copyConns(group interface{}) {
	conns := group.(Conns)
	defer conns.wg.Done()
	wg := new(sync.WaitGroup)
	wg.Add(2)
	var in, out int64
	cg1 := newConnGroup(conns.conn1, conns.conn2, wg, &in)
	if err := connCopyPool.Invoke(cg1); err != nil {
		go copyConnGroup(cg1)
	}
	cg2 := newConnGroup(conns.conn2, conns.conn1, wg, &out)
	if err := connCopyPool.Invoke(cg2); err != nil {
		go copyConnGroup(cg2)
	}
	wg.Wait()
	if conns.flow != nil {
		conns.flow.Add(in, out)
	}
}

var connCopyPool, _ = ants.NewPoolWithFunc(200000, copyConnGroup, ants.WithNonblocking(false))
var CopyConnsPool, _ = ants.NewPoolWithFunc(100000, copyConns, ants.WithNonblocking(false))
