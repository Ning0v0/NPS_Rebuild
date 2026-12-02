package tool

import (
	"math"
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
	sysStopMu      sync.Mutex
	sysStopCh      chan struct{}
)

func StartSystemInfo() {
	if b, err := beego.AppConfig.Bool("system_info_display"); err == nil && b {
		StopSystemInfo()
		sysStopMu.Lock()
		stop := make(chan struct{})
		sysStopCh = stop
		sysStopMu.Unlock()
		serverStatusMu.Lock()
		ServerStatus = make([]map[string]interface{}, 0, 1500)
		serverStatusMu.Unlock()
		go getSeverStatus(stop)
	}
}

func StopSystemInfo() {
	sysStopMu.Lock()
	if sysStopCh != nil {
		close(sysStopCh)
		sysStopCh = nil
	}
	sysStopMu.Unlock()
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

func getSeverStatus(stopCh <-chan struct{}) {
	for {
		serverStatusMu.RLock()
		nStatus := len(ServerStatus)
		serverStatusMu.RUnlock()
		waitDur := 5 * time.Second
		if nStatus < 10 {
			waitDur = time.Second
		}
		select {
		case <-stopCh:
			return
		case <-time.After(waitDur):
		}
		cpuPercet, _ := cpu.Percent(0, true)
		var cpuAll float64
		for _, v := range cpuPercet {
			cpuAll += v
		}
		m := map[string]interface{}{
			"load1":       float64(0),
			"load5":       float64(0),
			"load15":      float64(0),
			"cpu":         float64(0),
			"swap_mem":    float64(0),
			"virtual_mem": float64(0),
			"io_send":     uint64(0),
			"io_recv":     uint64(0),
			"tcp":         int64(0),
			"udp":         int64(0),
		}
		if loads, err := load.Avg(); err == nil && loads != nil {
			m["load1"] = loads.Load1
			m["load5"] = loads.Load5
			m["load15"] = loads.Load15
		}
		if len(cpuPercet) > 0 {
			m["cpu"] = math.Round(cpuAll / float64(len(cpuPercet)))
		}
		if swap, err := mem.SwapMemory(); err == nil && swap != nil {
			m["swap_mem"] = math.Round(swap.UsedPercent)
		}
		if vir, err := mem.VirtualMemory(); err == nil && vir != nil {
			m["virtual_mem"] = math.Round(vir.UsedPercent)
		}
		conn, _ := net.ProtoCounters(nil)
		io1, _ := net.IOCounters(false)
		select {
		case <-stopCh:
			return
		case <-time.After(time.Millisecond * 500):
		}
		io2, _ := net.IOCounters(false)
		if len(io2) > 0 && len(io1) > 0 {
			var sendDelta, recvDelta uint64
			if io2[0].BytesSent >= io1[0].BytesSent {
				sendDelta = io2[0].BytesSent - io1[0].BytesSent
			}
			if io2[0].BytesRecv >= io1[0].BytesRecv {
				recvDelta = io2[0].BytesRecv - io1[0].BytesRecv
			}
			m["io_send"] = sendDelta * 2
			m["io_recv"] = recvDelta * 2
		}
		m["time"] = time.Now().Format("15:04:05")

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
