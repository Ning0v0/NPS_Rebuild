// This module is used for port reuse
// Distinguish client, web manager , HTTP and HTTPS according to the difference of protocol
package pmux

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/beego/beego/v2/core/logs"
	"github.com/pkg/errors"
)

const (
	HTTP_GET           = 716984
	HTTP_POST          = 807983
	HTTP_HEAD          = 726965
	HTTP_PUT           = 808585
	HTTP_DELETE        = 686976
	HTTP_CONNECT       = 677978
	HTTP_OPTIONS       = 798084
	HTTP_TRACE         = 848265
	HTTP_PATCH         = 806584
	CLIENT             = 848384
	ACCEPT_TIME_OUT    = 10 * time.Second
	maxPmuxHeaderLines = 100
	maxPmuxHeaderBytes = 16 << 10
)

type PortMux struct {
	net.Listener
	port        int
	isClose     bool
	mu          sync.Mutex
	doneCh      chan struct{}
	managerHost string
	hasHTTP     bool
	hasHTTPS    bool
	hasWeb      bool
	clientConn  chan *PortConn
	httpConn    chan *PortConn
	httpsConn   chan *PortConn
	managerConn chan *PortConn
}

func NewPortMux(port int, managerHost string) *PortMux {
	return NewPortMuxWithServices(port, managerHost, true, true, true)
}

func NewPortMuxWithServices(port int, managerHost string, hasHTTP, hasHTTPS, hasWeb bool) *PortMux {
	pMux := &PortMux{
		managerHost: managerHost,
		port:        port,
		hasHTTP:     hasHTTP,
		hasHTTPS:    hasHTTPS,
		hasWeb:      hasWeb,
		doneCh:      make(chan struct{}),
		clientConn:  make(chan *PortConn),
		httpConn:    make(chan *PortConn),
		httpsConn:   make(chan *PortConn),
		managerConn: make(chan *PortConn),
	}
	_ = pMux.Start()
	return pMux
}

func (pMux *PortMux) Start() error {
	// Port multiplexing is based on TCP only
	tcpAddr, err := net.ResolveTCPAddr("tcp", "0.0.0.0:"+strconv.Itoa(pMux.port))
	if err != nil {
		return err
	}
	l, err := net.ListenTCP("tcp", tcpAddr)
	if err != nil {
		logs.Error(err)
		return err
	}
	pMux.mu.Lock()
	if pMux.isClose {
		pMux.mu.Unlock()
		_ = l.Close()
		return nil
	}
	pMux.Listener = l
	pMux.mu.Unlock()
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				pMux.mu.Lock()
				closed := pMux.isClose
				pMux.mu.Unlock()
				if closed || errors.Is(err, net.ErrClosed) || strings.Contains(err.Error(), "use of closed network connection") {
					_ = pMux.Close()
					return
				}
				logs.Warn("pmux accept error: %v", err)
				time.Sleep(50 * time.Millisecond)
				continue
			}
			go pMux.process(conn)
		}
	}()
	return nil
}

func (pMux *PortMux) process(conn net.Conn) {
	// Guard against Slowloris / unbounded header flooding during protocol sniffing
	_ = conn.SetReadDeadline(time.Now().Add(ACCEPT_TIME_OUT))
	buf := make([]byte, 3)
	if n, err := io.ReadFull(conn, buf); err != nil || n != 3 {
		_ = conn.Close()
		return
	}
	var ch chan *PortConn
	var rs []byte
	var buffer bytes.Buffer
	var readMore = false
	switch common.BytesToNum(buf) {
	case HTTP_CONNECT, HTTP_DELETE, HTTP_GET, HTTP_HEAD, HTTP_OPTIONS, HTTP_PATCH, HTTP_POST, HTTP_PUT, HTTP_TRACE: // http and manager
		buffer.Reset()
		r := bufio.NewReader(io.LimitReader(conn, maxPmuxHeaderBytes))
		buffer.Write(buf)
		for lines := 0; lines < maxPmuxHeaderLines; lines++ {
			b, isPrefix, err := r.ReadLine()
			if err != nil || isPrefix {
				if err != nil {
					logs.Warn("read line error", err.Error())
				}
				_ = conn.Close()
				return
			}
			buffer.Write(b)
			buffer.WriteString("\r\n")
			if buffer.Len() > maxPmuxHeaderBytes {
				_ = conn.Close()
				return
			}
			if len(b) == 0 {
				// Reached end of HTTP headers without a Host header; route to httpConn (or managerConn if only Web is muxed)
				if !pMux.hasHTTP && pMux.hasWeb {
					ch = pMux.managerConn
				} else {
					ch = pMux.httpConn
				}
				if buffered, _ := r.Peek(r.Buffered()); len(buffered) > 0 {
					buffer.Write(buffered)
				}
				rs = buffer.Bytes()
				break
			}
			line := string(b)
			if len(line) >= 5 && strings.EqualFold(line[:5], "host:") {
				hostVal := strings.TrimSpace(line[5:])
				if (pMux.hasWeb && !pMux.hasHTTP) || (strings.EqualFold(common.GetIpByAddr(hostVal), common.GetIpByAddr(pMux.managerHost)) && pMux.managerHost != "") {
					ch = pMux.managerConn
				} else {
					ch = pMux.httpConn
				}
				if buffered, _ := r.Peek(r.Buffered()); len(buffered) > 0 {
					buffer.Write(buffered)
				}
				rs = buffer.Bytes()
				break
			}
		}
	case CLIENT: // client connection
		ch = pMux.clientConn
	default: // TLS (HTTPS domain proxy OR TLS Web management) or other
		if buf[0] == 0x16 {
			var remHdr [2]byte
			if _, hdrErr := io.ReadFull(conn, remHdr[:]); hdrErr != nil {
				_ = conn.Close()
				return
			}
			recLen := int(binary.BigEndian.Uint16(remHdr[:]))
			const maxTLSRecordLen = 16384
			if recLen >= 42 && recLen <= maxTLSRecordLen {
				raw := make([]byte, 5+recLen)
				copy(raw[:3], buf)
				copy(raw[3:5], remHdr[:])
				if _, bodyErr := io.ReadFull(conn, raw[5:]); bodyErr != nil {
					_ = conn.Close()
					return
				}
				payloadCopy := append([]byte(nil), raw[5:]...)
				hello := new(crypt.ClientHelloMsg)
				var sni string
				if hello.Unmarshal(payloadCopy) {
					sni = hello.GetServerName()
				}
				mgrHost := common.GetIpByAddr(pMux.managerHost)
				if pMux.hasWeb && (!pMux.hasHTTPS || (mgrHost != "" && sni != "" && strings.EqualFold(sni, mgrHost))) {
					ch = pMux.managerConn
				} else {
					ch = pMux.httpsConn
				}
				rs = raw
				readMore = false
			} else {
				raw := make([]byte, 5)
				copy(raw[:3], buf)
				copy(raw[3:5], remHdr[:])
				rs = raw
				readMore = true
				if pMux.hasWeb && !pMux.hasHTTPS {
					ch = pMux.managerConn
				} else {
					ch = pMux.httpsConn
				}
			}
		} else {
			readMore = true
			if pMux.hasWeb && !pMux.hasHTTPS {
				ch = pMux.managerConn
			} else {
				ch = pMux.httpsConn
			}
		}
	}
	if ch == nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	if len(rs) == 0 {
		rs = buf
	}
	timer := time.NewTimer(ACCEPT_TIME_OUT)
	defer timer.Stop()
	select {
	case <-pMux.doneCh:
		_ = conn.Close()
	case <-timer.C:
		_ = conn.Close()
	case ch <- newPortConn(conn, rs, readMore):
	}
}

func (pMux *PortMux) Close() error {
	pMux.mu.Lock()
	defer pMux.mu.Unlock()
	if pMux.isClose {
		return errors.New("the port pmux has closed")
	}
	pMux.isClose = true
	close(pMux.doneCh)
	if pMux.Listener != nil {
		return pMux.Listener.Close()
	}
	return nil
}

func (pMux *PortMux) listenAddr() net.Addr {
	pMux.mu.Lock()
	l := pMux.Listener
	pMux.mu.Unlock()
	if l == nil {
		return nil
	}
	return l.Addr()
}

func (pMux *PortMux) GetClientListener() net.Listener {
	return NewPortListener(pMux.clientConn, pMux.doneCh, pMux.listenAddr())
}

func (pMux *PortMux) GetHttpListener() net.Listener {
	return NewPortListener(pMux.httpConn, pMux.doneCh, pMux.listenAddr())
}

func (pMux *PortMux) GetHttpsListener() net.Listener {
	return NewPortListener(pMux.httpsConn, pMux.doneCh, pMux.listenAddr())
}

func (pMux *PortMux) GetManagerListener() net.Listener {
	return NewPortListener(pMux.managerConn, pMux.doneCh, pMux.listenAddr())
}
