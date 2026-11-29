package conn

import (
	"errors"
	"io"
	"sync"

	"github.com/golang/snappy"
)

type SnappyConn struct {
	wMu    sync.Mutex
	w      *snappy.Writer
	closed bool
	r      *snappy.Reader
	c      io.Closer
}

func NewSnappyConn(conn io.ReadWriteCloser) *SnappyConn {
	return &SnappyConn{
		w: snappy.NewBufferedWriter(conn),
		r: snappy.NewReader(conn),
		c: conn,
	}
}

// Write compresses and flushes bytes safely under wMu.
func (s *SnappyConn) Write(b []byte) (n int, err error) {
	s.wMu.Lock()
	defer s.wMu.Unlock()
	if s.closed {
		return 0, io.ErrClosedPipe
	}
	if n, err = s.w.Write(b); err != nil {
		return
	}
	if err = s.w.Flush(); err != nil {
		return
	}
	return
}

// Read decompresses incoming bytes.
func (s *SnappyConn) Read(b []byte) (n int, err error) {
	return s.r.Read(b)
}

func (s *SnappyConn) Close() error {
	// Close underlying conn first so blocked Read/Write unblocks promptly.
	err2 := s.c.Close()
	s.wMu.Lock()
	var err error
	if !s.closed {
		s.closed = true
		err = s.w.Close()
	}
	s.wMu.Unlock()
	if err != nil && err2 == nil {
		return err
	}
	if err == nil && err2 != nil {
		return err2
	}
	if err != nil && err2 != nil {
		return errors.New(err.Error() + "; " + err2.Error())
	}
	return nil
}
