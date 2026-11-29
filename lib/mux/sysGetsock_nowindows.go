//go:build !windows

package nps_mux

import (
	"net"
	"syscall"
)

const defaultSockBufSize = 5 * 1024 * 1024

// getSockBufSize inspects SO_RCVBUF via SyscallConn without calling File() (which dup'd and leaked FDs).
func getSockBufSize(c net.Conn) int {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return defaultSockBufSize
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return defaultSockBufSize
	}
	bufSize := defaultSockBufSize
	_ = raw.Control(func(fd uintptr) {
		if n, e := syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF); e == nil && n > 0 {
			bufSize = n
		}
	})
	return bufSize
}
