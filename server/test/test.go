package test

import (
	"log"
	"strconv"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	beego "github.com/beego/beego/v2/server/web"
)

func TestServerConfig() {
	var postTcpArr []int
	var postUdpArr []int
	file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
		v := value.(*file.Tunnel)
		if v.Mode == "udp" {
			isInArr(&postUdpArr, v.Port, v.Remark, "udp")
		} else if v.Port != 0 {
			isInArr(&postTcpArr, v.Port, v.Remark, "tcp")
		}
		return true
	})

	bridgeType := beego.AppConfig.DefaultString("bridge_type", "")
	var bridgePort int
	if p := beego.AppConfig.DefaultString("bridge_port", ""); p != "" {
		var err error
		if bridgePort, err = strconv.Atoi(p); err != nil {
			log.Fatalln("get Server and client communication ports error:", err)
		} else if bridgeType == "kcp" {
			isInArr(&postUdpArr, bridgePort, "Server and client communication ports", "udp")
		} else if bridgePort > 0 {
			isInArr(&postTcpArr, bridgePort, "Server and client communication ports", "tcp")
		}
	}

	// PortMux shares bridge_port over TCP when bridge_type != "kcp" and bridge_port > 0.
	isSharedPmuxPort := func(port int) bool {
		return bridgeType != "kcp" && bridgePort > 0 && port == bridgePort
	}

	p, err := beego.AppConfig.Int("web_port")
	if err != nil {
		log.Fatalln("Getting web management port error :", err)
	} else if p > 0 && !isSharedPmuxPort(p) {
		isInArr(&postTcpArr, p, "Web Management port", "tcp")
	}

	if p := beego.AppConfig.DefaultString("http_proxy_port", ""); p != "" {
		if port, err := strconv.Atoi(p); err != nil {
			log.Fatalln("get http port error:", err)
		} else if port > 0 && !isSharedPmuxPort(port) {
			isInArr(&postTcpArr, port, "http port", "tcp")
		}
	}
	if p := beego.AppConfig.DefaultString("https_proxy_port", ""); p != "" {
		if port, err := strconv.Atoi(p); err != nil {
			log.Fatalln("get https port error", err)
		} else if port > 0 {
			if b, err := beego.AppConfig.Bool("https_just_proxy"); !(err == nil && b) {
				certPath := beego.AppConfig.DefaultString("https_default_cert_file", "")
				keyPath := beego.AppConfig.DefaultString("https_default_key_file", "")
				if certPath != "" && !common.FileExists(common.ResolveConfigPath(certPath)) {
					log.Fatalf("ssl certFile %s is not exist", certPath)
				}
				if keyPath != "" && !common.FileExists(common.ResolveConfigPath(keyPath)) {
					log.Fatalf("ssl keyFile %s is not exist", keyPath)
				}
			}
			if !isSharedPmuxPort(port) {
				isInArr(&postTcpArr, port, "https port", "tcp")
			}
		}
	}
}

func isInArr(arr *[]int, val int, remark string, tp string) {
	for _, v := range *arr {
		if v == val {
			log.Fatalf("the port %d is reused,remark: %s", val, remark)
		}
	}
	if tp == "tcp" {
		if !common.TestTcpPort(val) {
			log.Fatalf("open the %d port error ,remark: %s", val, remark)
		}
	} else {
		if !common.TestUdpPort(val) {
			log.Fatalf("open the %d port error ,remark: %s", val, remark)
		}
	}
	*arr = append(*arr, val)
}
