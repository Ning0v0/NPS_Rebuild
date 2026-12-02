//go:build !linux

package proxy

import (
	"errors"

	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
)

func HandleTrans(c *conn.Conn, _ *TunnelModeServer) error {
	_ = c.Close()
	return errors.New("transparent proxy mode (SO_ORIGINAL_DST) is only supported on Linux")
}
