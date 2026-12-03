package connection

import (
	"fmt"
	"net"
	"strconv"
	"sync"

	"github.com/Ning0v0/NPS_Rebuild/lib/pmux"
	"github.com/beego/beego/v2/core/logs"
	beego "github.com/beego/beego/v2/server/web"
)

var (
	connMu     sync.Mutex
	pMux       *pmux.PortMux
	bridgePort string
	httpsPort  string
	httpPort   string
	webPort    string
)

func InitConnectionService() {
	connMu.Lock()
	defer connMu.Unlock()
	if pMux != nil {
		_ = pMux.Close()
		pMux = nil
	}
	bridgePort = beego.AppConfig.DefaultString("bridge_port", "")
	httpsPort = beego.AppConfig.DefaultString("https_proxy_port", "")
	httpPort = beego.AppConfig.DefaultString("http_proxy_port", "")
	webPort = beego.AppConfig.DefaultString("web_port", "")

	if bridgePort != "" && (httpPort == bridgePort || httpsPort == bridgePort || webPort == bridgePort) {
		port, err := strconv.Atoi(bridgePort)
		if err != nil {
			logs.Error("invalid bridge_port:", err)
			return
		}
		pMux = pmux.NewPortMuxWithServices(
			port,
			beego.AppConfig.DefaultString("web_host", ""),
			httpPort == bridgePort,
			httpsPort == bridgePort,
			webPort == bridgePort,
		)
	}
}

// CloseConnectionService closes the shared PortMux listener if active.
func CloseConnectionService() {
	connMu.Lock()
	pm := pMux
	pMux = nil
	connMu.Unlock()
	if pm != nil {
		_ = pm.Close()
	}
}

func GetBridgeListener(tp string) (net.Listener, error) {
	connMu.Lock()
	pm := pMux
	bp := bridgePort
	connMu.Unlock()
	logs.Info("server start, the bridge type is %s, the bridge port is %s", tp, bp)
	var p int
	var err error
	if p, err = strconv.Atoi(bp); err != nil {
		return nil, err
	}
	if pm != nil {
		return pm.GetClientListener(), nil
	}
	return net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP(beego.AppConfig.DefaultString("bridge_ip", "")), Port: p})
}

func GetHttpListener() (net.Listener, error) {
	connMu.Lock()
	pm := pMux
	hp := httpPort
	bp := bridgePort
	connMu.Unlock()
	if pm != nil && hp == bp {
		logs.Info("start http listener, port is", bp)
		return pm.GetHttpListener(), nil
	}
	logs.Info("start http listener, port is", hp)
	return getTcpListener(beego.AppConfig.DefaultString("http_proxy_ip", ""), hp)
}

func GetHttpsListener() (net.Listener, error) {
	connMu.Lock()
	pm := pMux
	hsp := httpsPort
	bp := bridgePort
	connMu.Unlock()
	if pm != nil && hsp == bp {
		logs.Info("start https listener, port is", bp)
		return pm.GetHttpsListener(), nil
	}
	logs.Info("start https listener, port is", hsp)
	return getTcpListener(beego.AppConfig.DefaultString("http_proxy_ip", ""), hsp)
}

func GetWebManagerListener() (net.Listener, error) {
	connMu.Lock()
	pm := pMux
	wp := webPort
	bp := bridgePort
	connMu.Unlock()
	if pm != nil && wp == bp {
		logs.Info("Web management start, access port is", bp)
		return pm.GetManagerListener(), nil
	}
	logs.Info("web management start, access port is", wp)
	return getTcpListener(beego.AppConfig.DefaultString("web_ip", ""), wp)
}

func getTcpListener(ip, p string) (net.Listener, error) {
	port, err := strconv.Atoi(p)
	if err != nil {
		logs.Error(err)
		return nil, fmt.Errorf("invalid tcp port %q: %w", p, err)
	}
	if ip == "" {
		ip = "0.0.0.0"
	}
	return net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP(ip), Port: port})
}
