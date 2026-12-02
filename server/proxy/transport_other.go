//go:build !linux

package proxy

import (
	libproxy "github.com/Ning0v0/NPS_Rebuild/lib/proxy"
)

var HandleTrans = libproxy.HandleTrans
