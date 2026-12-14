package main

import (
	"github.com/Ning0v0/NPS_Rebuild/appinit"

	"encoding/json"
	"flag"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"sync"
	"syscall"

	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/lib/install"
	"github.com/Ning0v0/NPS_Rebuild/lib/version"
	"github.com/Ning0v0/NPS_Rebuild/server"
	"github.com/Ning0v0/NPS_Rebuild/server/connection"
	"github.com/Ning0v0/NPS_Rebuild/server/tool"
	"github.com/Ning0v0/NPS_Rebuild/web/routers"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/daemon"
	"github.com/beego/beego/v2/core/logs"
	beego "github.com/beego/beego/v2/server/web"

	"github.com/kardianos/service"
)

func init() {
	appinit.RestoreStderr()
}

var (
	level        string
	ver          = flag.Bool("version", false, "show current version")
	logPathFlag  = flag.String("log_path", "", "nps log file path")
	logLevelFlag = flag.String("log_level", "", "nps log level 0~7")
	logTypeFlag  = flag.String("log", "", "nps log output mode (stdout|file)")
)

func main() {
	flag.Parse()
	// init log
	if *ver {
		common.PrintVersion()
		return
	}
	subCmd := ""
	if flag.NArg() > 0 {
		subCmd = flag.Arg(0)
		// Also accept flags placed after subcommand (e.g., "nps service -log_path=/var/log/nps.log")
		if flag.NArg() > 1 {
			_ = flag.CommandLine.Parse(flag.Args()[1:])
		}
	}
	confPath := filepath.Join(common.GetRunPath(), "conf", "nps.conf")
	common.SetActiveConfigPath(confPath)
	if err := beego.LoadAppConfig("ini", confPath); err != nil {
		log.Fatalln("load config file error", err.Error())
	}
	tool.InitPProfFromFile()
	level = *logLevelFlag
	if level == "" {
		level = beego.AppConfig.DefaultString("log_level", "")
	}
	if level == "" {
		level = "7"
	}
	logs.Reset()
	logs.EnableFuncCallDepth(true)
	logs.SetLogFuncCallDepth(3)
	logPath := *logPathFlag
	if logPath == "" {
		logPath = beego.AppConfig.DefaultString("log_path", "")
	}
	if logPath == "" {
		logPath = common.GetLogPath()
	}
	levelInt, _ := strconv.Atoi(level)
	// init service
	options := make(service.KeyValue)
	svcConfig := &service.Config{
		Name:        "Nps",
		DisplayName: "nps内网穿透代理服务器",
		Description: "一款轻量级、功能强大的内网穿透代理服务器。支持tcp、udp流量转发，支持内网http代理、内网socks5代理，同时支持snappy压缩、站点保护、加密传输、多路复用、header修改等。支持web图形化管理，集成多用户模式。",
		Option:      options,
	}
	svcConfig.Arguments = append(svcConfig.Arguments, "service")
	useFileLog := subCmd == "service" || *logTypeFlag == "file"
	if useFileLog {
		cfgBytes, _ := json.Marshal(map[string]interface{}{
			"level":    levelInt,
			"filename": logPath,
			"daily":    false,
			"maxlines": 100000,
			"color":    true,
		})
		_ = logs.SetLogger(logs.AdapterFile, string(cfgBytes))
	} else {
		cfgBytes, _ := json.Marshal(map[string]interface{}{
			"level": levelInt,
			"color": true,
		})
		_ = logs.SetLogger(logs.AdapterConsole, string(cfgBytes))
	}
	if !common.IsWindows() {
		svcConfig.Dependencies = []string{
			"Requires=network.target",
			"After=network-online.target syslog.target"}
		svcConfig.Option["SystemdScript"] = install.SystemdScript
		svcConfig.Option["SysvScript"] = install.SysvScript
	}
	prg := &nps{}
	prg.exit = make(chan struct{})
	s, err := service.New(prg, svcConfig)
	if err != nil {
		logs.Error(err, "service function disabled")
		run()
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		logs.Info("received shutdown signal, shutting down gracefully...")
		server.Shutdown()
		return
	}
	if subCmd != "" && subCmd != "service" {
		switch subCmd {
		case "reload":
			daemon.InitDaemon("nps", common.GetRunPath(), common.GetTmpPath())
			return
		case "install":
			// uninstall before
			_ = service.Control(s, "stop")
			_ = service.Control(s, "uninstall")

			binPath := install.InstallNps()
			svcConfig.Executable = binPath
			s, err := service.New(prg, svcConfig)
			if err != nil {
				logs.Error(err)
				return
			}
			err = service.Control(s, subCmd)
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
		case "start", "restart", "stop":
			if service.Platform() == "unix-systemv" {
				logs.Info("unix-systemv service")
				cmd := exec.Command("/etc/init.d/"+svcConfig.Name, subCmd)
				err := cmd.Run()
				if err != nil {
					logs.Error(err)
				}
				return
			}
			err := service.Control(s, subCmd)
			if err != nil {
				logs.Error("Valid actions: %q\n%s", service.ControlAction, err.Error())
			}
			return
		case "uninstall":
			err := service.Control(s, subCmd)
			if err != nil {
				logs.Error("Valid actions: %q\n%s", service.ControlAction, err.Error())
			}
			if service.Platform() == "unix-systemv" {
				logs.Info("unix-systemv service")
				os.Remove("/etc/rc.d/S90" + svcConfig.Name)
				os.Remove("/etc/rc.d/K02" + svcConfig.Name)
			}
			return
		case "update":
			install.UpdateNps()
			return
		default:
			logs.Error("command is not support")
			return
		}
	}
	_ = s.Run()
}

type nps struct {
	exit     chan struct{}
	stopOnce sync.Once
}

func (p *nps) Start(s service.Service) error {
	_, _ = s.Status()
	go p.run()
	return nil
}

func (p *nps) Stop(s service.Service) error {
	_, _ = s.Status()
	p.stopOnce.Do(func() {
		close(p.exit)
		server.Shutdown()
	})
	return nil
}

func (p *nps) run() error {
	defer func() {
		if err := recover(); err != nil {
			const size = 64 << 10
			buf := make([]byte, size)
			buf = buf[:runtime.Stack(buf, false)]
			logs.Warning("nps: panic serving %v\n%s", err, string(buf))
		}
	}()
	run()
	<-p.exit
	logs.Warning("nps stopped gracefully")
	return nil
}

func run() {
	routers.Init()
	task := &file.Tunnel{
		Id:   server.WebServerTaskID,
		Mode: "webServer",
	}
	bridgePort, err := beego.AppConfig.Int("bridge_port")
	if err != nil {
		logs.Error("Getting bridge_port error", err)
		os.Exit(1)
	}
	logs.Info("the version of server is %s ,allow client core version to be %s", version.VERSION, version.GetVersion())
	warnInsecureDefaults()
	connection.InitConnectionService()
	bridgeCert := common.ResolveConfigPath(beego.AppConfig.DefaultString("bridge_tls_cert_file", ""))
	bridgeKey := common.ResolveConfigPath(beego.AppConfig.DefaultString("bridge_tls_key_file", ""))
	if err := crypt.InitTlsFromFiles(bridgeCert, bridgeKey); err != nil {
		logs.Warn("load bridge TLS certificate failed (%v), falling back to ephemeral self-signed certificate", err)
		crypt.InitTls()
	}
	if fp := crypt.GetServerCertFingerprint(); fp != "" {
		logs.Info("bridge TLS certificate SHA-256 fingerprint: %s", fp)
	}
	tool.InitAllowPort()
	daemon.RegisterReloadHook(tool.InitAllowPort)
	tool.StartSystemInfo()
	timeout, err := beego.AppConfig.Int("disconnect_timeout")
	if err != nil {
		timeout = 60
	}
	go server.StartNewServer(bridgePort, task, beego.AppConfig.DefaultString("bridge_type", ""), timeout)
}

func warnInsecureDefaults() {
	if beego.AppConfig.DefaultString("web_username", "") == "admin" && beego.AppConfig.DefaultString("web_password", "") == "123" {
		logs.Warn("SECURITY WARNING: default web admin credentials (admin/123) are configured; please change web_username/web_password in conf/nps.conf")
	}
	if beego.AppConfig.DefaultString("auth_crypt_key", "") == "1234567812345678" {
		logs.Warn("SECURITY WARNING: default auth_crypt_key is configured; /auth/getauthkey is disabled until a custom 16-byte key is set")
	}
	if beego.AppConfig.DefaultString("public_vkey", "") == "123" {
		logs.Warn("SECURITY WARNING: default public_vkey (123) is active in conf/nps.conf")
	}
	if beego.AppConfig.DefaultString("web_open_ssl", "") == "true" && beego.AppConfig.DefaultString("web_cert_file", "") == "conf/server.pem" {
		logs.Warn("SECURITY WARNING: web_open_ssl is using the bundled development certificate conf/server.pem; replace it with your own certificate in production")
	}
}
