package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"github.com/Ning0v0/NPS_Rebuild/client"
	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/config"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/lib/install"
	"github.com/Ning0v0/NPS_Rebuild/lib/version"
	"github.com/beego/beego/v2/core/logs"
	"github.com/ccding/go-stun/stun"
	"github.com/kardianos/service"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	serverAddr     = flag.String("server", "", "Server addr (ip:port)")
	configPath     = flag.String("config", "", "Configuration file path")
	verifyKey      = flag.String("vkey", "", "Authentication key")
	logType        = flag.String("log", "stdout", "Log output mode（stdout|file）")
	connType       = flag.String("type", "tcp", "Connection type with the server（kcp|tcp）")
	proxyUrl       = flag.String("proxy", "", "proxy socks5 url(eg:socks5://111:222@127.0.0.1:9007)")
	logLevel       = flag.String("log_level", "7", "log level 0~7")
	registerTime   = flag.Int("time", 2, "register time long /h")
	localPort      = flag.Int("local_port", 2000, "p2p local port")
	password       = flag.String("password", "", "p2p password flag")
	target         = flag.String("target", "", "p2p target")
	localType      = flag.String("local_type", "p2p", "p2p target")
	localIP        = flag.String("local_ip", "127.0.0.1", "local p2p/secret listening address")
	logPath        = flag.String("log_path", "", "npc log path")
	debug          = flag.Bool("debug", true, "npc debug")
	pprofAddr      = flag.String("pprof", "", "PProf debug addr (ip:port)")
	stunAddr       = flag.String("stun_addr", "stun.stunprotocol.org:3478", "stun server address (eg:stun.stunprotocol.org:3478)")
	ver            = flag.Bool("version", false, "show current version")
	disconnectTime     = flag.Int("disconnect_timeout", 60, "not receiving check packet times, until timeout will disconnect the client")
	tlsCAFile          = flag.String("tls_ca", "", "CA certificate PEM file to verify server TLS certificate on crypt=true tunnels")
	tlsServerName      = flag.String("tls_server_name", "", "Expected server TLS hostname/SAN when -tls_ca is configured")
	tlsCertFingerprint = flag.String("tls_cert_fingerprint", "", "Expected server TLS certificate SHA-256 fingerprint for self-signed pinning")
	bridgeTLS          = flag.Bool("bridge_tls", false, "Wrap client-to-bridge control and mux channels in TLS")
	cryptFlag          = flag.Bool("crypt", false, "Encrypt secret/p2p traffic when running in CLI mode")
)

func main() {
	flag.Parse()
	logs.Reset()
	logs.EnableFuncCallDepth(true)
	logs.SetLogFuncCallDepth(3)
	if *ver {
		common.PrintVersion()
		return
	}
	if *logPath == "" {
		*logPath = common.GetNpcLogPath()
	}
	levelInt, _ := strconv.Atoi(*logLevel)
	if *debug && *logType != "file" {
		cfgBytes, _ := json.Marshal(map[string]interface{}{
			"level": levelInt,
			"color": true,
		})
		_ = logs.SetLogger(logs.AdapterConsole, string(cfgBytes))
	} else {
		cfgBytes, _ := json.Marshal(map[string]interface{}{
			"level":    levelInt,
			"filename": *logPath,
			"daily":    false,
			"maxlines": 100000,
			"color":    true,
		})
		_ = logs.SetLogger(logs.AdapterFile, string(cfgBytes))
	}

	// init service
	options := make(service.KeyValue)
	svcConfig := &service.Config{
		Name:        "Npc",
		DisplayName: "nps内网穿透客户端",
		Description: "一款轻量级、功能强大的内网穿透代理服务器。支持tcp、udp流量转发，支持内网http代理、内网socks5代理，同时支持snappy压缩、站点保护、加密传输、多路复用、header修改等。支持web图形化管理，集成多用户模式。",
		Option:      options,
	}
	if !common.IsWindows() {
		svcConfig.Dependencies = []string{
			"Requires=network.target",
			"After=network-online.target syslog.target"}
		svcConfig.Option["SystemdScript"] = install.SystemdScript
		svcConfig.Option["SysvScript"] = install.SysvScript
	}
	for _, v := range os.Args[1:] {
		switch v {
		case "install", "start", "stop", "uninstall", "restart":
			continue
		}
		if !strings.Contains(v, "-service=") && !strings.Contains(v, "-debug=") {
			svcConfig.Arguments = append(svcConfig.Arguments, v)
		}
	}
	svcConfig.Arguments = append(svcConfig.Arguments, "-debug=false")
	prg := &npc{
		exit: make(chan struct{}),
	}
	s, err := service.New(prg, svcConfig)
	if err != nil {
		logs.Error(err, "service function disabled")
		run()
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		logs.Info("received shutdown signal, stopping npc...")
		stopActiveClient()
		client.CloseLocalServer()
		return
	}
	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "status":
			_ = flag.CommandLine.Parse(os.Args[2:])
			cfgPath := *configPath
			if cfgPath == "" {
				cfgPath = common.GetConfigPath()
			}
			client.GetTaskStatus(cfgPath)
			return
		case "register":
			_ = flag.CommandLine.Parse(os.Args[2:])
			client.RegisterLocalIp(*serverAddr, *verifyKey, *connType, *proxyUrl, *registerTime)
			return
		case "update":
			install.UpdateNpc()
			return
		case "nat":
			c := stun.NewClient()
			c.SetServerAddr(*stunAddr)
			nat, host, err := c.Discover()
			if err != nil || host == nil {
				logs.Error("get nat type error", err)
				return
			}
			fmt.Printf("nat type: %s \npublic address: %s\n", nat.String(), host.String())
			os.Exit(0)
		case "start", "stop", "restart":
			// support busyBox and sysV, for openWrt
			if service.Platform() == "unix-systemv" {
				logs.Info("unix-systemv service")
				cmd := exec.Command("/etc/init.d/"+svcConfig.Name, os.Args[1])
				err := cmd.Run()
				if err != nil {
					logs.Error(err)
				}
				return
			}
			err := service.Control(s, os.Args[1])
			if err != nil {
				logs.Error("Valid actions: %q\n%s", service.ControlAction, err.Error())
			}
			return
		case "install":
			service.Control(s, "stop")
			service.Control(s, "uninstall")
			install.InstallNpc()
			err := service.Control(s, os.Args[1])
			if err != nil {
				logs.Error("Valid actions: %q\n%s", service.ControlAction, err.Error())
			}
			if service.Platform() == "unix-systemv" {
				logs.Info("unix-systemv service")
				confPath := "/etc/init.d/" + svcConfig.Name
				os.Symlink(confPath, "/etc/rc.d/S90"+svcConfig.Name)
				os.Symlink(confPath, "/etc/rc.d/K02"+svcConfig.Name)
			}
			return
		case "uninstall":
			err := service.Control(s, os.Args[1])
			if err != nil {
				logs.Error("Valid actions: %q\n%s", service.ControlAction, err.Error())
			}
			if service.Platform() == "unix-systemv" {
				logs.Info("unix-systemv service")
				os.Remove("/etc/rc.d/S90" + svcConfig.Name)
				os.Remove("/etc/rc.d/K02" + svcConfig.Name)
			}
			return
		}
	}
	s.Run()
}

type npc struct {
	exit     chan struct{}
	exitOnce sync.Once
}

func (p *npc) Start(s service.Service) error {
	go p.run()
	return nil
}
func (p *npc) Stop(s service.Service) error {
	p.exitOnce.Do(func() {
		close(p.exit)
	})
	stopActiveClient()
	client.CloseLocalServer()
	if service.Interactive() {
		os.Exit(0)
	}
	return nil
}

func (p *npc) run() error {
	defer func() {
		if err := recover(); err != nil {
			const size = 64 << 10
			buf := make([]byte, size)
			buf = buf[:runtime.Stack(buf, false)]
			logs.Warning("npc: panic serving %v\n%s", err, string(buf))
		}
	}()
	run()
	select {
	case <-p.exit:
		logs.Warning("stop...")
	}
	return nil
}

var (
	activeCliMu sync.Mutex
	activeCli   *client.TRPClient
	cliStopCh   = make(chan struct{})
	cliStopOnce sync.Once
)

func stopActiveClient() {
	cliStopOnce.Do(func() {
		close(cliStopCh)
	})
	activeCliMu.Lock()
	c := activeCli
	activeCli = nil
	activeCliMu.Unlock()
	if c != nil {
		c.Close()
	}
}

func run() {
	common.InitPProfFromArg(*pprofAddr)
	env := common.GetEnvMap()
	if *serverAddr == "" {
		*serverAddr, _ = env["NPC_SERVER_ADDR"]
	}
	if *verifyKey == "" {
		*verifyKey, _ = env["NPC_SERVER_VKEY"]
	}
	if *bridgeTLS {
		client.SetBridgeTLS(true)
	}
	if *tlsCAFile != "" {
		srvName := crypt.EffectiveTLSServerName(*tlsServerName, *serverAddr)
		if err := crypt.InitClientTls(*tlsCAFile, srvName); err != nil {
			logs.Error("failed to initialize client TLS verification: %v", err)
			os.Exit(1)
		}
		logs.Info("strict server TLS certificate verification enabled using CA %s", *tlsCAFile)
	}
	if *tlsCertFingerprint != "" {
		if err := crypt.InitClientTlsFingerprint(*tlsCertFingerprint); err != nil {
			logs.Error("failed to initialize TLS fingerprint pinning: %v", err)
			os.Exit(1)
		}
		logs.Info("server TLS certificate SHA-256 fingerprint pinning enabled")
	}
	//p2p or secret command
	if *password != "" {
		if (*cryptFlag || client.IsBridgeTLS()) && !crypt.IsClientTlsVerifyEnabled() {
			logs.Warn("SECURITY WARNING: crypt=true or bridge_tls=true is running without strict server TLS verification; pass -tls_ca or -tls_cert_fingerprint to prevent MITM attacks")
		}
		commonConfig := new(config.CommonConfig)
		commonConfig.Server = *serverAddr
		commonConfig.VKey = *verifyKey
		commonConfig.Tp = *connType
		commonConfig.ProxyUrl = *proxyUrl
		commonConfig.DisconnectTime = *disconnectTime
		localServer := new(config.LocalServer)
		localServer.Type = *localType
		localServer.Ip = *localIP
		localServer.Password = *password
		localServer.Target = *target
		localServer.Port = *localPort
		commonConfig.Client = new(file.Client)
		commonConfig.Client.Cnf = &file.Config{Crypt: *cryptFlag}
		go client.StartLocalServer(localServer, commonConfig)
		return
	}
	logs.Info("the version of client is %s, the core version of client is %s", version.VERSION, version.GetVersion())
	if *verifyKey != "" && *serverAddr != "" && *configPath == "" {
		if !crypt.IsClientTlsVerifyEnabled() {
			logs.Warn("SECURITY WARNING: npc running without strict server TLS verification (-tls_ca / -tls_cert_fingerprint); crypt=true or bridge_tls=true connections will not verify the server certificate")
		}
		go func() {
			for {
				select {
				case <-cliStopCh:
					return
				default:
				}
				c := client.NewRPClient(*serverAddr, *verifyKey, *connType, *proxyUrl, nil, *disconnectTime)
				activeCliMu.Lock()
				activeCli = c
				activeCliMu.Unlock()
				c.Start()
				logs.Info("Client closed! It will be reconnected in five seconds")
				select {
				case <-cliStopCh:
					return
				case <-time.After(time.Second * 5):
				}
			}
		}()
	} else {
		if *configPath == "" {
			*configPath = common.GetConfigPath()
		}
		go client.StartFromFile(*configPath)
	}
}
