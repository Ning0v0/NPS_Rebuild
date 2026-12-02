package proxy

import (
	libproxy "github.com/Ning0v0/NPS_Rebuild/lib/proxy"
)

const (
	UserPassAuth        = libproxy.UserPassAuth
	authSuccess         = libproxy.AuthSuccess
	succeeded           = libproxy.Succeeded
	ipV4                = libproxy.AddrTypeIPv4
	ipV6                = libproxy.AddrTypeIPv6
	bindMethod          = libproxy.BindMethod
	commandNotSupported = libproxy.CommandNotSupported
)

type Sock5ModeServer = libproxy.Sock5ModeServer

var (
	NewSock5ModeServer = libproxy.NewSock5ModeServer
	buildSocksReply    = libproxy.BuildSocksReply
)
