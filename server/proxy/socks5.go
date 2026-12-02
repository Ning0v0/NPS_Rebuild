package proxy

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/beego/beego/v2/core/logs"
)

const (
	ipV4             = 1
	domainName       = 3
	ipV6             = 4
	connectMethod    = 1
	bindMethod       = 2
	associateMethod  = 3
	maxUDPPacketSize = 1476
)

const (
	succeeded uint8 = iota
	serverFailure
	notAllowed
	networkUnreachable
	hostUnreachable
	connectionRefused
	ttlExpired
	commandNotSupported
	addrTypeNotSupported
)

const (
	UserPassAuth    = uint8(2)
	userAuthVersion = uint8(1)
	authSuccess     = uint8(0)
	authFailure     = uint8(1)
)

type Sock5ModeServer struct {
	BaseServer
	mu       sync.Mutex
	listener net.Listener
	closed   bool
}

func readSocksAddr(c net.Conn) (string, uint16, error) {
	var addrType [1]byte
	if _, err := io.ReadFull(c, addrType[:]); err != nil {
		return "", 0, err
	}
	var host string
	switch addrType[0] {
	case ipV4:
		ipv4 := make(net.IP, net.IPv4len)
		if _, err := io.ReadFull(c, ipv4); err != nil {
			return "", 0, err
		}
		host = ipv4.String()
	case ipV6:
		ipv6 := make(net.IP, net.IPv6len)
		if _, err := io.ReadFull(c, ipv6); err != nil {
			return "", 0, err
		}
		host = ipv6.String()
	case domainName:
		var domainLen uint8
		if err := binary.Read(c, binary.BigEndian, &domainLen); err != nil {
			return "", 0, err
		}
		if domainLen == 0 {
			return "", 0, errors.New("empty domain name")
		}
		domain := make([]byte, domainLen)
		if _, err := io.ReadFull(c, domain); err != nil {
			return "", 0, err
		}
		host = string(domain)
	default:
		return "", 0, errors.New("unsupported address type")
	}
	var port uint16
	if err := binary.Read(c, binary.BigEndian, &port); err != nil {
		return "", 0, err
	}
	return host, port, nil
}

func buildSocksReply(rep uint8, host string, port int) []byte {
	ip := net.ParseIP(host)
	var atyp byte = ipV4
	var ipBytes []byte
	if ip4 := ip.To4(); ip4 != nil {
		atyp = ipV4
		ipBytes = ip4
	} else if ip16 := ip.To16(); ip16 != nil {
		atyp = ipV6
		ipBytes = ip16
	} else {
		atyp = ipV4
		ipBytes = net.IPv4zero.To4()
	}
	reply := make([]byte, 0, 4+len(ipBytes)+2)
	reply = append(reply, 5, rep, 0, atyp)
	reply = append(reply, ipBytes...)
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(port))
	reply = append(reply, portBytes[:]...)
	return reply
}

// req
func (s *Sock5ModeServer) handleRequest(c net.Conn) {
	header := make([]byte, 3)
	if _, err := io.ReadFull(c, header); err != nil {
		logs.Warn("illegal request", err)
		_ = c.Close()
		return
	}

	switch header[1] {
	case connectMethod:
		s.handleConnect(c)
	case bindMethod:
		s.handleBind(c)
	case associateMethod:
		s.handleUDP(c)
	default:
		s.sendReply(c, commandNotSupported)
		_ = c.Close()
	}
}

// reply
func (s *Sock5ModeServer) sendReply(c net.Conn, rep uint8) {
	localHost, localPort, _ := net.SplitHostPort(c.LocalAddr().String())
	nPort, _ := strconv.Atoi(localPort)
	_, _ = c.Write(buildSocksReply(rep, localHost, nPort))
}

// do conn
func (s *Sock5ModeServer) doConnect(c net.Conn, command uint8) {
	host, port, err := readSocksAddr(c)
	if err != nil || port == 0 {
		s.sendReply(c, addrTypeNotSupported)
		_ = c.Close()
		return
	}
	_ = c.SetDeadline(time.Time{})
	addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
	ltype := common.CONN_TCP
	if command == associateMethod {
		ltype = common.CONN_UDP
	}
	localProxy := s.task.Target != nil && s.task.Target.LocalProxy
	_ = s.DealClient(conn.NewConn(c), s.task.Client, addr, nil, ltype, func() {
		s.sendReply(c, succeeded)
	}, s.task.Flow, localProxy)
}

// conn
func (s *Sock5ModeServer) handleConnect(c net.Conn) {
	s.doConnect(c, connectMethod)
}

// passive mode (unsupported)
func (s *Sock5ModeServer) handleBind(c net.Conn) {
	s.sendReply(c, commandNotSupported)
	_ = c.Close()
}

func (s *Sock5ModeServer) sendUdpReply(writeConn net.Conn, c net.Conn, rep uint8, serverIp string) {
	_, localPort, _ := net.SplitHostPort(c.LocalAddr().String())
	nPort, _ := strconv.Atoi(localPort)
	_, _ = writeConn.Write(buildSocksReply(rep, serverIp, nPort))
}

func (s *Sock5ModeServer) handleUDP(c net.Conn) {
	defer c.Close()
	host, port, err := readSocksAddr(c)
	if err != nil {
		s.sendReply(c, addrTypeNotSupported)
		return
	}
	_ = c.SetDeadline(time.Time{})
	logs.Trace("socks5 udp associate request %s:%d", host, port)

	replyAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(s.task.ServerIp, "0"))
	if err != nil {
		s.sendReply(c, serverFailure)
		logs.Error("build local reply addr error", err)
		return
	}
	reply, err := net.ListenUDP("udp", replyAddr)
	if err != nil {
		s.sendReply(c, serverFailure)
		logs.Error("listen local reply udp port error", err)
		return
	}
	defer reply.Close()

	var peerIP net.IP
	if tcpAddr, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		peerIP = tcpAddr.IP
	}
	var localIP net.IP
	if tcpLocal, ok := c.LocalAddr().(*net.TCPAddr); ok {
		localIP = tcpLocal.IP
	}
	serverIP := "0.0.0.0"
	if localIP != nil && !localIP.IsUnspecified() && (!common.IsPublicIP(peerIP) || common.IsPublicIP(localIP)) {
		serverIP = localIP.String()
	} else if peerIP != nil {
		serverIP = common.GetServerIpByClientIp(peerIP)
	}
	s.sendUdpReply(c, reply, succeeded, serverIP)

	// UDP5 frames are carried over raw mux.conn without nested TLS/Snappy wrapping on client/server.
	link := conn.NewLink("udp5", "", false, false, c.RemoteAddr().String(), false)
	target, err := s.bridge.SendLinkInfo(s.task.Client.Id, link, s.task)
	if err != nil {
		logs.Warn("get connection from client id %d error %s", s.task.Client.Id, err.Error())
		return
	}
	defer target.Close()

	var clientAddrMu sync.Mutex
	var clientAddr net.Addr

	// UDP client -> tunnel target (length-framed)
	go func() {
		b := common.BufPoolMax.Get().([]byte)
		defer common.PutBufPoolMax(b)
		defer c.Close()

		for {
			n, laddr, err := reply.ReadFromUDP(b)
			if err != nil {
				return
			}
			// Restrict relay to the same IP as the authenticated TCP control peer.
			if peerIP != nil && !peerIP.Equal(laddr.IP) {
				continue
			}
			clientAddrMu.Lock()
			if clientAddr == nil {
				clientAddr = laddr
			}
			clientAddrMu.Unlock()

			framed, err := conn.GetLenBytes(b[:n])
			if err != nil {
				continue
			}
			if _, err := target.Write(framed); err != nil {
				logs.Error("write data to client error", err.Error())
				return
			}
			if s.task.Flow != nil {
				s.task.Flow.Add(int64(n), 0)
			}
		}
	}()

	// tunnel target -> UDP client (length-framed)
	go func() {
		var l int32
		b := common.BufPoolMax.Get().([]byte)
		defer common.PutBufPoolMax(b)
		defer c.Close()
		for {
			if err := binary.Read(target, binary.LittleEndian, &l); err != nil {
				logs.Warn("read len bytes error", err.Error())
				return
			}
			if l <= 0 || int(l) > len(b) {
				logs.Warn("invalid udp packet length: %d", l)
				return
			}
			if _, err := io.ReadFull(target, b[:l]); err != nil {
				logs.Warn("read data from client error", err.Error())
				return
			}
			clientAddrMu.Lock()
			dst := clientAddr
			clientAddrMu.Unlock()
			if dst == nil {
				continue
			}
			if _, err := reply.WriteTo(b[:l], dst); err != nil {
				logs.Warn("write data to user", err.Error())
				return
			}
			if s.task.Flow != nil {
				s.task.Flow.Add(0, int64(l))
			}
		}
	}()

	b := common.BufPoolUdp.Get().([]byte)
	defer common.BufPoolUdp.Put(b)
	for {
		if _, err := c.Read(b); err != nil {
			return
		}
	}
}

// new conn
func (s *Sock5ModeServer) handleConn(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil {
		logs.Warn("negotiation err", err)
		_ = c.Close()
		return
	}

	if ver := buf[0]; ver != 5 {
		logs.Warn("only support socks5, request from: ", c.RemoteAddr())
		_ = c.Close()
		return
	}
	nMethods := buf[1]
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(c, methods); err != nil {
		logs.Warn("wrong method")
		_ = c.Close()
		return
	}
	needAuth := (s.task.Client != nil && s.task.Client.Cnf != nil && s.task.Client.Cnf.U != "" && s.task.Client.Cnf.P != "") || (s.task.MultiAccount != nil && len(s.task.MultiAccount.AccountMap) > 0)
	requiredMethod := byte(0)
	if needAuth {
		requiredMethod = UserPassAuth
	}
	offered := false
	for _, m := range methods {
		if m == requiredMethod {
			offered = true
			break
		}
	}
	if !offered {
		_, _ = c.Write([]byte{5, 0xFF})
		_ = c.Close()
		return
	}
	if needAuth {
		buf[1] = UserPassAuth
		if _, err := c.Write(buf); err != nil {
			_ = c.Close()
			return
		}
		if err := s.Auth(c); err != nil {
			_ = c.Close()
			logs.Warn("Validation failed:", err)
			return
		}
	} else {
		buf[1] = 0
		if _, err := c.Write(buf); err != nil {
			_ = c.Close()
			return
		}
	}
	s.handleRequest(c)
}

// socks5 auth
func (s *Sock5ModeServer) Auth(c net.Conn) error {
	header := []byte{0, 0}
	if _, err := io.ReadFull(c, header); err != nil {
		return err
	}
	if header[0] != userAuthVersion {
		return errors.New("unsupported auth version")
	}
	userLen := int(header[1])
	user := make([]byte, userLen)
	if _, err := io.ReadFull(c, user); err != nil {
		return err
	}
	if _, err := io.ReadFull(c, header[:1]); err != nil {
		return errors.New("read password length error")
	}
	passLen := int(header[0])
	pass := make([]byte, passLen)
	if _, err := io.ReadFull(c, pass); err != nil {
		return err
	}

	var U, P string
	if s.task.MultiAccount != nil && len(s.task.MultiAccount.AccountMap) > 0 {
		U = string(user)
		var ok bool
		P, ok = s.task.MultiAccount.AccountMap[U]
		if !ok {
			_, _ = c.Write([]byte{userAuthVersion, authFailure})
			return errors.New("auth failed")
		}
	} else if s.task.Client != nil && s.task.Client.Cnf != nil {
		U = s.task.Client.Cnf.U
		P = s.task.Client.Cnf.P
	}

	if crypt.ConstantTimeEqual(string(user), U) && crypt.ConstantTimeEqual(string(pass), P) {
		if _, err := c.Write([]byte{userAuthVersion, authSuccess}); err != nil {
			return err
		}
		return nil
	}
	_, _ = c.Write([]byte{userAuthVersion, authFailure})
	return errors.New("auth failed")
}

// start
func (s *Sock5ModeServer) Start() error {
	l, err := net.Listen("tcp", net.JoinHostPort(s.task.ServerIp, strconv.Itoa(s.task.Port)))
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = l.Close()
		return nil
	}
	s.listener = l
	s.mu.Unlock()
	conn.Accept(l, func(c net.Conn) {
		if err := s.CheckFlowAndConnNum(s.task.Client); err != nil {
			logs.Warn("client id %d, task id %d, error %s, when socks5 connection", s.task.Client.Id, s.task.Id, err.Error())
			_ = c.Close()
			return
		}
		logs.Trace("New socks5 connection,client %d,remote address %s", s.task.Client.Id, c.RemoteAddr())
		s.handleConn(c)
		s.task.Client.AddConn()
	})
	return nil
}

// new
func NewSock5ModeServer(bridge NetBridge, task *file.Tunnel) *Sock5ModeServer {
	s := new(Sock5ModeServer)
	s.bridge = bridge
	s.task = task
	return s
}

// close
func (s *Sock5ModeServer) Close() error {
	s.mu.Lock()
	s.closed = true
	l := s.listener
	s.mu.Unlock()
	if l != nil {
		return l.Close()
	}
	return nil
}
