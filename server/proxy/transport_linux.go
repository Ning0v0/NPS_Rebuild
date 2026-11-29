//go:build linux

package proxy

import (
	"errors"
	"net"
	"strconv"
	"syscall"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
)

func HandleTrans(c *conn.Conn, s *TunnelModeServer) error {
	addr, err := getAddress(c.Conn)
	if err != nil {
		_ = c.Close()
		return err
	}
	return s.DealClient(c, s.task.Client, addr, nil, common.CONN_TCP, nil, s.task.Flow, s.task.Target.LocalProxy)
}

const SO_ORIGINAL_DST = 80

func getAddress(c net.Conn) (string, error) {
	sysrawconn, ok := c.(syscall.Conn)
	if !ok {
		return "", errors.New("connection does not implement syscall.Conn")
	}
	rawConn, err := sysrawconn.SyscallConn()
	if err != nil {
		return "", err
	}
	var (
		ip      string
		port    uint16
		sockErr error
	)
	if err := rawConn.Control(func(fd uintptr) {
		addr, e := syscall.GetsockoptIPv6Mreq(int(fd), syscall.IPPROTO_IP, SO_ORIGINAL_DST)
		if e != nil {
			sockErr = e
			return
		}
		ip = net.IP(addr.Multiaddr[4:8]).String()
		port = uint16(addr.Multiaddr[2])<<8 + uint16(addr.Multiaddr[3])
	}); err != nil {
		return "", err
	}
	if sockErr != nil {
		return "", sockErr
	}
	return net.JoinHostPort(ip, strconv.Itoa(int(port))), nil
}
