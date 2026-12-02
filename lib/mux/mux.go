package nps_mux

import (
	"errors"
	"io"
	"log"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	muxPingFlag uint8 = iota
	muxNewConnOk
	muxNewConnFail
	muxNewMsg
	muxNewMsgPart
	muxMsgSendOk
	muxNewConn
	muxConnClose
	muxPingReturn
	muxPing            int32 = -1
	maximumSegmentSize       = poolSizeWindow
	maximumWindowSize        = 1 << 27 // 128M max sliding window
	maxMuxStreams            = 10000
)

type Mux struct {
	latency uint64 // float64 stored in bits
	net.Listener
	conn               net.Conn
	connMap            *connMap
	newConnCh          chan *conn
	id                 int32
	closedCh           chan struct{}
	closeOnce          sync.Once
	closed             atomic.Bool
	counter            *latencyCounter
	bw                 *bandwidth
	pingCh             chan []byte
	pingCheckTime      uint32 // incremented every 5s until ping return resets it
	pingCheckThreshold uint32
	connType           string
	writeQueue         priorityQueue
	newConnQueue       connQueue
}

func NewMux(c net.Conn, connType string, pingCheckThreshold int) *Mux {
	var checkThreshold uint32
	if pingCheckThreshold <= 0 {
		if connType == "kcp" {
			checkThreshold = 20
		} else {
			checkThreshold = 60
		}
	} else {
		checkThreshold = uint32(pingCheckThreshold)
	}
	m := &Mux{
		conn:               c,
		connMap:            NewConnMap(),
		id:                 0,
		closedCh:           make(chan struct{}),
		newConnCh:          make(chan *conn),
		bw:                 NewBandwidth(c),
		connType:           connType,
		pingCh:             make(chan []byte, 4),
		pingCheckThreshold: checkThreshold,
		counter:            newLatencyCounter(),
	}
	m.writeQueue.New()
	m.newConnQueue.New()
	m.readSession()
	m.ping()
	m.writeSession()
	return m
}

func (s *Mux) IsClosed() bool {
	return s.closed.Load()
}

func (s *Mux) NewConn() (*conn, error) {
	if s.IsClosed() {
		return nil, errors.New("the mux has closed")
	}
	c := NewConn(s.getId(), s)
	s.connMap.Set(c.connId, c)
	s.sendInfo(muxNewConn, c.connId, nil)

	timer := time.NewTimer(2 * time.Minute)
	defer timer.Stop()
	select {
	case <-c.connStatusOkCh:
		return c, nil
	case <-c.connStatusFailCh:
		s.connMap.Delete(c.connId)
		return nil, errors.New("create connection fail, remote rejected")
	case <-s.closedCh:
		s.connMap.Delete(c.connId)
		return nil, errors.New("the mux has closed")
	case <-timer.C:
		s.connMap.Delete(c.connId)
		return nil, errors.New("create connection fail, timed out waiting for server")
	}
}

func (s *Mux) Accept() (net.Conn, error) {
	if s.IsClosed() {
		return nil, errors.New("accept error, the mux has closed")
	}
	select {
	case <-s.closedCh:
		return nil, errors.New("accept error, the mux has closed")
	case c, ok := <-s.newConnCh:
		if !ok || c == nil {
			return nil, errors.New("accept error, the conn has closed")
		}
		return c, nil
	}
}

func (s *Mux) Addr() net.Addr {
	return s.conn.LocalAddr()
}

func (s *Mux) sendInfo(flag uint8, id int32, data interface{}) {
	if s.IsClosed() {
		return
	}
	pack := muxPack.Get()
	if err := pack.Set(flag, id, data); err != nil {
		pack.releaseBuffers()
		muxPack.Put(pack)
		log.Println("mux: New Pack err", err)
		_ = s.Close()
		return
	}
	if !s.writeQueue.Push(pack) {
		pack.releaseBuffers()
		muxPack.Put(pack)
	}
}

func (s *Mux) writeSession() {
	go func() {
		for {
			if s.IsClosed() {
				return
			}
			pack := s.writeQueue.Pop()
			if pack == nil || s.IsClosed() {
				if pack != nil {
					pack.releaseBuffers()
					muxPack.Put(pack)
				}
				return
			}
			err := pack.Pack(s.conn)
			muxPack.Put(pack)
			if err != nil {
				_ = s.Close()
				return
			}
		}
	}()
}

func (s *Mux) ping() {
	go func() {
		now, _ := time.Now().UTC().MarshalText()
		s.sendInfo(muxPingFlag, muxPing, now)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-s.closedCh:
				return
			case <-ticker.C:
				if s.IsClosed() {
					return
				}
				if atomic.LoadUint32(&s.pingCheckTime) > s.pingCheckThreshold {
					log.Println("mux: ping time out, checktime", atomic.LoadUint32(&s.pingCheckTime), "threshold", s.pingCheckThreshold)
					_ = s.Close()
					return
				}
				now, _ = time.Now().UTC().MarshalText()
				s.sendInfo(muxPingFlag, muxPing, now)
				atomic.AddUint32(&s.pingCheckTime, 1)
			}
		}
	}()

	go func() {
		var now time.Time
		for {
			select {
			case <-s.closedCh:
				return
			case data := <-s.pingCh:
				atomic.StoreUint32(&s.pingCheckTime, 0)
				_ = now.UnmarshalText(data)
				latency := time.Now().UTC().Sub(now).Seconds()
				if latency > 0 {
					atomic.StoreUint64(&s.latency, math.Float64bits(s.counter.Latency(latency)))
				}
				if cap(data) > 0 && !s.IsClosed() {
					windowBuff.Put(data)
				}
			}
		}
	}()
}

func (s *Mux) readSession() {
	go func() {
		for {
			if s.IsClosed() {
				return
			}
			connection := s.newConnQueue.Pop()
			if connection == nil || s.IsClosed() {
				return
			}
			s.connMap.Set(connection.connId, connection)
			select {
			case <-s.closedCh:
				s.connMap.Delete(connection.connId)
				return
			case s.newConnCh <- connection:
				s.sendInfo(muxNewConnOk, connection.connId, nil)
			}
		}
	}()
	go func() {
		for {
			if s.IsClosed() {
				return
			}
			pack := muxPack.Get()
			s.bw.StartRead()
			l, err := pack.UnPack(s.conn)
			if err != nil {
				muxPack.Put(pack)
				_ = s.Close()
				return
			}
			s.bw.SetCopySize(l)
			switch pack.flag {
			case muxNewConn:
				if s.connMap.Size()+s.newConnQueue.Len() >= maxMuxStreams {
					s.sendInfo(muxNewConnFail, pack.id, nil)
					muxPack.Put(pack)
					continue
				}
				if _, exists := s.connMap.Get(pack.id); exists || s.newConnQueue.Contains(pack.id) {
					s.sendInfo(muxNewConnFail, pack.id, nil)
					muxPack.Put(pack)
					continue
				}
				connection := NewConn(pack.id, s)
				s.newConnQueue.Push(connection)
				muxPack.Put(pack)
				continue
			case muxPingFlag:
				if len(pack.content) > 0 {
					s.sendInfo(muxPingReturn, muxPing, pack.content)
				}
				pack.releaseBuffers()
				muxPack.Put(pack)
				continue
			case muxPingReturn:
				select {
				case s.pingCh <- pack.content:
					pack.content = nil
				case <-s.closedCh:
					pack.releaseBuffers()
				default:
					pack.releaseBuffers()
				}
				muxPack.Put(pack)
				continue
			}
			if connection, ok := s.connMap.Get(pack.id); ok && !connection.isClosed() {
				switch pack.flag {
				case muxNewMsg, muxNewMsgPart:
					if pack.length == 0 {
						pack.releaseBuffers()
						muxPack.Put(pack)
						continue
					}
					if err := s.newMsg(connection, pack); err != nil {
						pack.releaseBuffers()
						_ = connection.Close()
					} else {
						pack.content = nil
					}
					muxPack.Put(pack)
					continue
				case muxNewConnOk:
					select {
					case connection.connStatusOkCh <- struct{}{}:
					case <-s.closedCh:
					}
					muxPack.Put(pack)
					continue
				case muxNewConnFail:
					select {
					case connection.connStatusFailCh <- struct{}{}:
					case <-s.closedCh:
					}
					muxPack.Put(pack)
					continue
				case muxMsgSendOk:
					if !connection.isClosed() {
						connection.sendWindow.SetSize(pack.window)
					}
					muxPack.Put(pack)
					continue
				case muxConnClose:
					connection.closingFlag.Store(true)
					connection.receiveWindow.Stop()
					muxPack.Put(pack)
					continue
				}
			}
			pack.releaseBuffers()
			muxPack.Put(pack)
		}
	}()
}

func (s *Mux) newMsg(connection *conn, pack *muxPackager) (err error) {
	if connection.isClosed() {
		return io.ErrClosedPipe
	}
	if pack.length == 0 {
		return nil
	}
	if pack.flag == muxNewMsgPart {
		return connection.receiveWindow.Write(pack.content, pack.length, true, pack.id)
	}
	if pack.flag == muxNewMsg {
		return connection.receiveWindow.Write(pack.content, pack.length, false, pack.id)
	}
	return nil
}

func (s *Mux) Close() error {
	alreadyClosed := true
	s.closeOnce.Do(func() {
		alreadyClosed = false
		s.closed.Store(true)
		close(s.closedCh)
		s.connMap.Close()
		_ = s.conn.SetDeadline(time.Now())
		_ = s.conn.Close()
		s.release()
	})
	if alreadyClosed {
		return errors.New("the mux has closed")
	}
	return nil
}

func (s *Mux) release() {
	for {
		pack := s.writeQueue.TryPop()
		if pack == nil {
			break
		}
		pack.releaseBuffers()
		muxPack.Put(pack)
	}
	for {
		c := s.newConnQueue.TryPop()
		if c == nil {
			break
		}
		_ = c.Close()
	}
	s.writeQueue.Stop()
	s.newConnQueue.Stop()
}

func (s *Mux) getId() (id int32) {
	for attempts := 0; attempts < maxMuxStreams+16; attempts++ {
		cur := atomic.LoadInt32(&s.id)
		if cur >= math.MaxInt32-10000 {
			atomic.CompareAndSwapInt32(&s.id, cur, 0)
		}
		id = atomic.AddInt32(&s.id, 1)
		if id <= 0 {
			continue
		}
		if _, ok := s.connMap.Get(id); !ok {
			return id
		}
	}
	return atomic.AddInt32(&s.id, 1)
}

type bandwidth struct {
	readBandwidth uint64
	readStart     time.Time
	lastReadStart time.Time
	bufLength     uint32
	conn          net.Conn
	calcThreshold uint32
}

func NewBandwidth(c net.Conn) *bandwidth {
	return &bandwidth{conn: c}
}

func (Self *bandwidth) StartRead() {
	if Self.readStart.IsZero() {
		Self.readStart = time.Now()
	}
	if Self.bufLength >= Self.calcThreshold {
		Self.lastReadStart, Self.readStart = Self.readStart, time.Now()
		Self.calcBandWidth()
	}
}

func (Self *bandwidth) SetCopySize(n uint16) {
	Self.bufLength += uint32(n)
}

const defaultSockBufSize = 5 * 1024 * 1024

func (Self *bandwidth) calcBandWidth() {
	t := Self.readStart.Sub(Self.lastReadStart)
	bufferSize := getSockBufSize(Self.conn)
	if bufferSize <= 0 {
		bufferSize = defaultSockBufSize
	}
	if Self.bufLength >= uint32(bufferSize) && t > 0 {
		atomic.StoreUint64(&Self.readBandwidth, math.Float64bits(float64(Self.bufLength)/t.Seconds()))
	} else {
		Self.calcThreshold = uint32(bufferSize)
	}
	Self.bufLength = 0
}

func (Self *bandwidth) Get() (bw float64) {
	bw = math.Float64frombits(atomic.LoadUint64(&Self.readBandwidth))
	if bw <= 0 {
		bw = 0
	}
	return
}

const counterBits = 4
const counterMask = 1<<counterBits - 1

func newLatencyCounter() *latencyCounter {
	return &latencyCounter{
		buf:     make([]float64, 1<<counterBits),
		headMin: 0,
	}
}

type latencyCounter struct {
	buf     []float64
	headMin uint8
}

func (Self *latencyCounter) unpack(idxs uint8) (head, min uint8) {
	head = (idxs >> counterBits) & counterMask
	min = idxs & counterMask
	return
}

func (Self *latencyCounter) pack(head, min uint8) uint8 {
	return head<<counterBits | min&counterMask
}

func (Self *latencyCounter) add(value float64) {
	head, min := Self.unpack(Self.headMin)
	Self.buf[head] = value
	if head == min {
		min = Self.minimal()
	}
	if Self.buf[min] == 0 || Self.buf[min] > value {
		min = head
	}
	head = (head + 1) & counterMask
	Self.headMin = Self.pack(head, min)
}

func (Self *latencyCounter) minimal() (min uint8) {
	val := math.MaxFloat64
	for i := uint8(0); i <= counterMask; i++ {
		if Self.buf[i] > 0 && Self.buf[i] < val {
			val = Self.buf[i]
			min = i
		}
	}
	return
}

func (Self *latencyCounter) Latency(value float64) float64 {
	Self.add(value)
	return Self.countSuccess()
}

const lossRatio = 3

func (Self *latencyCounter) countSuccess() float64 {
	var success uint8
	var sum float64
	_, min := Self.unpack(Self.headMin)
	minVal := Self.buf[min]
	if minVal <= 0 {
		return 0
	}
	for i := uint8(0); i <= counterMask; i++ {
		if Self.buf[i] > 0 && Self.buf[i] <= lossRatio*minVal {
			success++
			sum += Self.buf[i]
		}
	}
	if success == 0 {
		return 0
	}
	return sum / float64(success)
}
