package tool

import (
	"math"
	"strconv"
	"sync"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	beego "github.com/beego/beego/v2/server/web"
	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/load"
	"github.com/shirou/gopsutil/v3/mem"
	"github.com/shirou/gopsutil/v3/net"
)

var (
	portsMu        sync.RWMutex
	ports          []int
	serverStatusMu sync.RWMutex
	ServerStatus   []map[string]interface{}
)

func StartSystemInfo() {
	if b, err := beego.AppConfig.Bool("system_info_display"); err == nil && b {
		serverStatusMu.Lock()
		ServerStatus = make([]map[string]interface{}, 0, 1500)
		serverStatusMu.Unlock()
		go getSeverStatus()
	}
}

func GetServerStatusSnapshots() []map[string]interface{} {
	serverStatusMu.RLock()
	defer serverStatusMu.RUnlock()
	if len(ServerStatus) == 0 {
		return nil
	}
	cp := make([]map[string]interface{}, len(ServerStatus))
	copy(cp, ServerStatus)
	return cp
}

func InitAllowPort() {
	p := beego.AppConfig.DefaultString("allow_ports", "")
	parsed := common.GetPorts(p)
	portsMu.Lock()
	ports = parsed
	portsMu.Unlock()
}

func TestServerPort(p int, m string) (b bool) {
	if m == "p2p" || m == "secret" {
		return true
	}
	if p > 65535 || p < 1 {
		return false
	}
	portsMu.RLock()
	allowed := ports
	portsMu.RUnlock()
	if len(allowed) != 0 {
		if !common.InIntArr(allowed, p) {
			return false
		}
	}
	if m == "udp" {
		b = common.TestUdpPort(p)
	} else {
		b = common.TestTcpPort(p)
	}
	return
}

func getSeverStatus() {
	for {
		serverStatusMu.RLock()
		nStatus := len(ServerStatus)
		serverStatusMu.RUnlock()
		if nStatus < 10 {
			time.Sleep(time.Second)
		} else {
			time.Sleep(time.Minute)
		}
		cpuPercet, _ := cpu.Percent(0, true)
		var cpuAll float64
		for _, v := range cpuPercet {
			cpuAll += v
		}
		m := make(map[string]interface{})
		if loads, err := load.Avg(); err == nil && loads != nil {
			m["load1"] = loads.Load1
			m["load5"] = loads.Load5
			m["load15"] = loads.Load15
		}
		if len(cpuPercet) > 0 {
			m["cpu"] = math.Round(cpuAll / float64(len(cpuPercet)))
		} else {
			m["cpu"] = float64(0)
		}
		if swap, err := mem.SwapMemory(); err == nil && swap != nil {
			m["swap_mem"] = math.Round(swap.UsedPercent)
		}
		if vir, err := mem.VirtualMemory(); err == nil && vir != nil {
			m["virtual_mem"] = math.Round(vir.UsedPercent)
		}
		conn, _ := net.ProtoCounters(nil)
		io1, _ := net.IOCounters(false)
		time.Sleep(time.Millisecond * 500)
		io2, _ := net.IOCounters(false)
		if len(io2) > 0 && len(io1) > 0 {
			m["io_send"] = (io2[0].BytesSent - io1[0].BytesSent) * 2
			m["io_recv"] = (io2[0].BytesRecv - io1[0].BytesRecv) * 2
		}
		t := time.Now()
		m["time"] = strconv.Itoa(t.Hour()) + ":" + strconv.Itoa(t.Minute()) + ":" + strconv.Itoa(t.Second())

		for _, v := range conn {
			m[v.Protocol] = v.Stats["CurrEstab"]
		}
		serverStatusMu.Lock()
		if len(ServerStatus) >= 1440 {
			ServerStatus = ServerStatus[1:]
		}
		ServerStatus = append(ServerStatus, m)
		serverStatusMu.Unlock()
	}
}
