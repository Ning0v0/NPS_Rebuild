package nps_mux

import (
	"errors"
	"io"
	"sync"
	"time"
)

const (
	dequeueBits       = 32
	maxStarving uint8 = 8
)

type priorityQueue struct {
	mu       sync.Mutex
	cond     *sync.Cond
	highest  []*muxPackager
	middle   []*muxPackager
	lowest   []*muxPackager
	starving uint8
	stop     bool
}

func (Self *priorityQueue) New() {
	Self.cond = sync.NewCond(&Self.mu)
}

func (Self *priorityQueue) Push(packager *muxPackager) bool {
	Self.mu.Lock()
	if Self.stop {
		Self.mu.Unlock()
		return false
	}
	switch packager.flag {
	case muxPingFlag, muxPingReturn:
		Self.highest = append(Self.highest, packager)
	case muxNewConn, muxNewConnOk, muxNewConnFail:
		Self.middle = append(Self.middle, packager)
	default:
		Self.lowest = append(Self.lowest, packager)
	}
	Self.cond.Signal()
	Self.mu.Unlock()
	return true
}

func (Self *priorityQueue) Pop() *muxPackager {
	Self.mu.Lock()
	defer Self.mu.Unlock()
	for {
		if pack := Self.tryPopLocked(); pack != nil {
			return pack
		}
		if Self.stop {
			return nil
		}
		Self.cond.Wait()
	}
}

func (Self *priorityQueue) TryPop() *muxPackager {
	Self.mu.Lock()
	defer Self.mu.Unlock()
	return Self.tryPopLocked()
}

func (Self *priorityQueue) tryPopLocked() *muxPackager {
	if len(Self.highest) > 0 {
		p := Self.highest[0]
		Self.highest[0] = nil
		Self.highest = Self.highest[1:]
		return p
	}
	if Self.starving < maxStarving && len(Self.middle) > 0 {
		p := Self.middle[0]
		Self.middle[0] = nil
		Self.middle = Self.middle[1:]
		Self.starving++
		return p
	}
	if len(Self.lowest) > 0 {
		p := Self.lowest[0]
		Self.lowest[0] = nil
		Self.lowest = Self.lowest[1:]
		if Self.starving > 0 {
			Self.starving /= 2
		}
		return p
	}
	if len(Self.middle) > 0 {
		p := Self.middle[0]
		Self.middle[0] = nil
		Self.middle = Self.middle[1:]
		Self.starving++
		return p
	}
	return nil
}

func (Self *priorityQueue) Stop() {
	Self.mu.Lock()
	Self.stop = true
	Self.cond.Broadcast()
	Self.mu.Unlock()
}

type connQueue struct {
	mu    sync.Mutex
	cond  *sync.Cond
	items []*conn
	stop  bool
}

func (Self *connQueue) New() {
	Self.cond = sync.NewCond(&Self.mu)
}

func (Self *connQueue) Push(connection *conn) {
	Self.mu.Lock()
	if Self.stop {
		Self.mu.Unlock()
		return
	}
	Self.items = append(Self.items, connection)
	Self.cond.Signal()
	Self.mu.Unlock()
}

func (Self *connQueue) Pop() *conn {
	Self.mu.Lock()
	defer Self.mu.Unlock()
	for {
		if len(Self.items) > 0 {
			c := Self.items[0]
			Self.items[0] = nil
			Self.items = Self.items[1:]
			return c
		}
		if Self.stop {
			return nil
		}
		Self.cond.Wait()
	}
}

func (Self *connQueue) TryPop() *conn {
	Self.mu.Lock()
	defer Self.mu.Unlock()
	if len(Self.items) == 0 {
		return nil
	}
	c := Self.items[0]
	Self.items[0] = nil
	Self.items = Self.items[1:]
	return c
}

func (Self *connQueue) Len() int {
	Self.mu.Lock()
	defer Self.mu.Unlock()
	return len(Self.items)
}

func (Self *connQueue) Contains(id int32) bool {
	Self.mu.Lock()
	defer Self.mu.Unlock()
	for _, c := range Self.items {
		if c != nil && c.connId == id {
			return true
		}
	}
	return false
}

func (Self *connQueue) Stop() {
	Self.mu.Lock()
	Self.stop = true
	Self.cond.Broadcast()
	Self.mu.Unlock()
}

type listElement struct {
	Buf  []byte
	L    uint16
	Part bool
}

func (Self *listElement) Reset() {
	Self.L = 0
	Self.Buf = nil
	Self.Part = false
}

func newListElement(buf []byte, l uint16, part bool) (*listElement, error) {
	if uint16(len(buf)) != l {
		return nil, errors.New("listElement: buf length not match")
	}
	element := listEle.Get()
	element.Buf = buf
	element.L = l
	element.Part = part
	return element, nil
}

type receiveWindowQueue struct {
	mu       sync.Mutex
	items    []*listElement
	totalLen uint32
	notifyCh chan struct{}
	stopOp   chan struct{}
	stopOnce sync.Once
	timeout  time.Time
}

func newReceiveWindowQueue() *receiveWindowQueue {
	return &receiveWindowQueue{
		notifyCh: make(chan struct{}, 1),
		stopOp:   make(chan struct{}),
	}
}

func (Self *receiveWindowQueue) Push(element *listElement) {
	Self.mu.Lock()
	Self.items = append(Self.items, element)
	Self.totalLen += uint32(element.L)
	Self.mu.Unlock()

	select {
	case Self.notifyCh <- struct{}{}:
	default:
	}
}

func (Self *receiveWindowQueue) Pop() (*listElement, error) {
	for {
		if elem := Self.TryPop(); elem != nil {
			return elem, nil
		}
		Self.mu.Lock()
		deadline := Self.timeout
		Self.mu.Unlock()

		var timerCh <-chan time.Time
		var timer *time.Timer
		if !deadline.IsZero() {
			d := time.Until(deadline)
			if d <= 0 {
				return nil, errors.New("mux.queue: read time out")
			}
			timer = time.NewTimer(d)
			timerCh = timer.C
		}

		select {
		case <-Self.notifyCh:
			if timer != nil {
				timer.Stop()
			}
		case <-Self.stopOp:
			if timer != nil {
				timer.Stop()
			}
			if elem := Self.TryPop(); elem != nil {
				return elem, nil
			}
			return nil, io.EOF
		case <-timerCh:
			return nil, errors.New("mux.queue: read time out")
		}
	}
}

func (Self *receiveWindowQueue) TryPop() *listElement {
	Self.mu.Lock()
	defer Self.mu.Unlock()
	if len(Self.items) == 0 {
		return nil
	}
	elem := Self.items[0]
	Self.items[0] = nil
	Self.items = Self.items[1:]
	if Self.totalLen >= uint32(elem.L) {
		Self.totalLen -= uint32(elem.L)
	} else {
		Self.totalLen = 0
	}
	return elem
}

func (Self *receiveWindowQueue) Len() uint32 {
	Self.mu.Lock()
	defer Self.mu.Unlock()
	return Self.totalLen
}

func (Self *receiveWindowQueue) Stop() {
	Self.stopOnce.Do(func() {
		close(Self.stopOp)
	})
}

func (Self *receiveWindowQueue) SetTimeOut(t time.Time) {
	Self.mu.Lock()
	Self.timeout = t
	Self.mu.Unlock()
}
