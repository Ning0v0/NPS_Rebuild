//go:build windows

package nps_mux

import "net"

func getSockBufSize(_ net.Conn) int {
	return 15 * 1024 * 1024
}
