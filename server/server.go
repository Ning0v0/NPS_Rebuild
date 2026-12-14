package server

import (
	"errors"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/bridge"
	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/lib/version"
	"github.com/Ning0v0/NPS_Rebuild/server/connection"
	"github.com/Ning0v0/NPS_Rebuild/server/proxy"
	"github.com/Ning0v0/NPS_Rebuild/server/tool"
	"github.com/beego/beego/v2/core/logs"
	beego "github.com/beego/beego/v2/server/web"
	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/load"
	"github.com/shirou/gopsutil/v3/mem"
	"github.com/shirou/gopsutil/v3/net"
)

const (
	WebServerTaskID      = -1
	HttpHostServerTaskID = -2
)

var (
	Bridge          *bridge.Bridge
	RunList         sync.Map // map[int]interface{}
	flowSessionOnce sync.Once
	stopMu          sync.Mutex
	serverStopCh    = make(chan struct{})
	p2pMu           sync.Mutex
	p2pServers      []*proxy.P2PServer
)

func getServerStopCh() <-chan struct{} {
	stopMu.Lock()
	defer stopMu.Unlock()
	return serverStopCh
}

// ResetStopSignal ensures the package-level server stop channel is open before restarting bridge loops.
func ResetStopSignal() {
	stopMu.Lock()
	select {
	case <-serverStopCh:
		serverStopCh = make(chan struct{})
	default:
	}
	stopMu.Unlock()
}

// Shutdown gracefully closes the bridge, all running proxy services, and flushes state to disk.
func Shutdown() {
	stopMu.Lock()
	select {
	case <-serverStopCh:
	default:
		close(serverStopCh)
	}
	stopMu.Unlock()

	if Bridge != nil {
		_ = Bridge.Close()
	}
	p2pMu.Lock()
	p2ps := p2pServers
	p2pServers = nil
	p2pMu.Unlock()
	for _, srv := range p2ps {
		if srv != nil {
			_ = srv.Close()
		}
	}
	RunList.Range(func(key, value interface{}) bool {
		if svr, ok := value.(proxy.Service); ok && svr != nil {
			_ = svr.Close()
		}
		RunList.Delete(key)
		return true
	})
	if db := file.Db; db != nil && db.JsonDb != nil {
		db.JsonDb.StoreHostToJsonFile()
		db.JsonDb.StoreTasksToJsonFile()
		db.JsonDb.StoreClientsToJsonFile()
	}
	connection.CloseConnectionService()
	tool.StopSystemInfo()
}

// InitFromCsv initializes tasks from database files.
func InitFromCsv() {
	if vkey := beego.AppConfig.DefaultString("public_vkey", ""); vkey != "" {
		c := file.NewClient(vkey, true, true)
		_ = file.GetDb().NewClient(c)
	}
	file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
		t := value.(*file.Tunnel)
		t.RLock()
		active := t.Status
		t.RUnlock()
		if active {
			_ = AddTask(t)
		}
		return true
	})
}

// DealBridgeTask processes events from the bridge channels.
func DealBridgeTask() {
	stopCh := getServerStopCh()
	for {
		select {
		case <-stopCh:
			return
		case t := <-Bridge.OpenTask:
			if err := AddTask(t); err != nil {
				logs.Warn("start task id %d from bridge failed: %v", t.Id, err)
				t.Lock()
				t.Status = false
				t.Unlock()
			}
		case t := <-Bridge.CloseTask:
			_ = StopServer(t.Id)
		case id := <-Bridge.CloseClient:
			DelTunnelAndHostByClientId(id, true)
			if v, ok := file.GetDb().JsonDb.Clients.Load(id); ok {
				cl := v.(*file.Client)
				cl.RLock()
				noStore := cl.NoStore
				cl.RUnlock()
				if noStore {
					_ = file.GetDb().DelClient(id)
				}
			}
		case s := <-Bridge.SecretChan:
			logs.Trace("New secret connection, addr", s.Conn.Conn.RemoteAddr())
			if t := file.GetDb().GetTaskByMd5Password(s.Password); t != nil {
				t.RLock()
				tClient := t.Client
				tTarget := t.Target
				tStatus := t.Status
				tID := t.Id
				tFlow := t.Flow
				t.RUnlock()
				if tClient != nil && tTarget != nil && tStatus {
					targetAddr, err := tTarget.GetRandomTarget()
					if err != nil {
						logs.Warn("secret task id %d target error: %v", tID, err)
						_ = s.Conn.Close()
						continue
					}
					bs := proxy.NewBaseServer(Bridge, t)
					if err := bs.CheckFlowAndConnNum(tClient); err != nil {
						logs.Warn("client id %d, task id %d, error %s, when secret connection", tClient.Id, tID, err.Error())
						_ = s.Conn.Close()
						continue
					}
					tTarget.RLock()
					localProxy := tTarget.LocalProxy
					tTarget.RUnlock()
					secretConn := s.Conn
					if s.Crypt && secretConn != nil && secretConn.Conn != nil {
						secretConn = conn.NewConn(crypt.NewTlsServerConn(secretConn.Conn))
					}
					go func(cli *file.Client, base *proxy.BaseServer, sc *conn.Conn, dst string, fl *file.Flow, lp bool) {
						defer cli.AddConn()
						_ = base.DealClient(sc, cli, dst, nil, common.CONN_TCP, nil, fl, lp)
					}(tClient, bs, secretConn, targetAddr, tFlow, localProxy)
				} else {
					_ = s.Conn.Close()
					logs.Trace("This key %s cannot be processed,status is close", s.Password)
				}
			} else {
				logs.Trace("This key %s cannot be processed", s.Password)
				_ = s.Conn.Close()
			}
		}
	}
}

// StartNewServer starts bridge, p2p listeners, and main proxy mode.
func StartNewServer(bridgePort int, cnf *file.Tunnel, bridgeType string, bridgeDisconnect int) {
	ResetStopSignal()

	Bridge = bridge.NewTunnel(bridgePort, bridgeType, common.GetBoolByStr(beego.AppConfig.DefaultString("ip_limit", "")), &RunList, bridgeDisconnect)
	go func() {
		if err := Bridge.StartTunnel(); err != nil {
			logs.Error("start server bridge error", err)
		}
	}()
	if p, err := beego.AppConfig.Int("p2p_port"); err == nil && p > 0 {
		for offset := 0; offset < 3; offset++ {
			srv := proxy.NewP2PServer(p + offset)
			p2pMu.Lock()
			p2pServers = append(p2pServers, srv)
			p2pMu.Unlock()
			go func(ps *proxy.P2PServer) {
				if err := ps.Start(); err != nil {
					logs.Warn("p2p server stopped: %v", err)
				}
			}(srv)
		}
	}
	go DealBridgeTask()
	go dealClientFlow()
	if svr := NewMode(Bridge, cnf); svr != nil {
		if cnf != nil && cnf.Mode == "webServer" && cnf.Id == 0 {
			cnf.Id = WebServerTaskID
		}
		RunList.Store(cnf.Id, svr)
		if err := svr.Start(); err != nil {
			logs.Error(err)
		}
	} else {
		logs.Error("Incorrect startup mode %s", cnf.Mode)
	}
}

func dealClientFlow() {
	stopCh := getServerStopCh()
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			dealClientData()
		}
	}
}

// NewMode constructs a proxy Service by mode name.
func NewMode(Bridge *bridge.Bridge, c *file.Tunnel) proxy.Service {
	var service proxy.Service
	switch c.Mode {
	case "tcp", "file":
		service = proxy.NewTunnelModeServer(proxy.ProcessTunnel, Bridge, c)
	case "socks5":
		service = proxy.NewSock5ModeServer(Bridge, c)
	case "httpProxy":
		service = proxy.NewTunnelModeServer(proxy.ProcessHttp, Bridge, c)
	case "tcpTrans":
		service = proxy.NewTunnelModeServer(proxy.HandleTrans, Bridge, c)
	case "udp":
		service = proxy.NewUdpModeServer(Bridge, c)
	case "webServer":
		InitFromCsv()
		t := &file.Tunnel{
			Id:     HttpHostServerTaskID,
			Port:   0,
			Mode:   "httpHostServer",
			Status: true,
		}
		_ = AddTask(t)
		service = proxy.NewWebServer(Bridge)
	case "httpHostServer":
		httpPort, _ := beego.AppConfig.Int("http_proxy_port")
		httpsPort, _ := beego.AppConfig.Int("https_proxy_port")
		useCache, _ := beego.AppConfig.Bool("http_cache")
		cacheLen, _ := beego.AppConfig.Int("http_cache_length")
		addOrigin, _ := beego.AppConfig.Bool("http_add_origin_header")
		service = proxy.NewHttp(Bridge, c, httpPort, httpsPort, useCache, cacheLen, addOrigin)
	}
	return service
}

// StopServer stops a running task server by ID.
func StopServer(id int) error {
	if v, ok := RunList.LoadAndDelete(id); ok {
		if v == nil {
			logs.Info("stop secret/p2p server id %d", id)
		} else if svr, ok := v.(proxy.Service); ok && svr != nil {
			if err := svr.Close(); err != nil {
				return err
			}
			logs.Info("stop server id %d", id)
		} else {
			logs.Warn("stop server id %d error", id)
		}
		if t, err := file.GetDb().GetTask(id); err != nil {
			return err
		} else {
			t.Lock()
			t.Status = false
			t.Unlock()
			_ = file.GetDb().UpdateTask(t)
		}
		return nil
	}
	return errors.New("task is not running")
}

// AddTask starts a tunnel task and ensures periodic flow persistence runs at most once.
func AddTask(t *file.Tunnel) error {
	if t.Mode == "secret" || t.Mode == "p2p" {
		logs.Info("secret task %s start ", t.Remark)
		RunList.Store(t.Id, nil)
		return nil
	}
	if b := tool.TestServerPort(t.Port, t.Mode); !b && t.Mode != "httpHostServer" {
		logs.Error("taskId %d start error port %d open failed", t.Id, t.Port)
		return errors.New("the port open error")
	}
	if minute, err := beego.AppConfig.Int("flow_store_interval"); err == nil && minute > 0 {
		flowSessionOnce.Do(func() {
			go flowSession(time.Minute * time.Duration(minute))
		})
	}
	if t.Mode == "httpHostServer" && t.Id == 0 {
		t.Id = HttpHostServerTaskID
	}
	if svr := NewMode(Bridge, t); svr != nil {
		t.RLock()
		tMode := t.Mode
		tPort := t.Port
		tRemark := t.Remark
		tID := t.Id
		tCli := t.Client
		t.RUnlock()
		logs.Info("tunnel task %s start mode：%s port %d", tRemark, tMode, tPort)
		RunList.Store(tID, svr)
		go func(id int, cli *file.Client) {
			if err := svr.Start(); err != nil {
				if cli != nil {
					logs.Error("clientId %d taskId %d start error %s", cli.Id, id, err)
				} else {
					logs.Error("taskId %d start error %s", id, err)
				}
				RunList.Delete(id)
				return
			}
		}(tID, tCli)
		if rs, ok := svr.(proxy.ReadyService); ok {
			if err := rs.WaitReady(); err != nil {
				RunList.Delete(tID)
				return err
			}
		}
	} else {
		return errors.New("the mode is not correct")
	}
	return nil
}

// StartTask starts a saved task by ID.
func StartTask(id int) error {
	if _, running := RunList.Load(id); running {
		return nil
	}
	t, err := file.GetDb().GetTask(id)
	if err != nil {
		return err
	}
	if err := AddTask(t); err != nil {
		return err
	}
	t.Lock()
	t.Status = true
	t.Unlock()
	_ = file.GetDb().UpdateTask(t)
	return nil
}

// DelTask stops and removes a task by ID.
func DelTask(id int) error {
	if _, ok := RunList.Load(id); ok {
		if err := StopServer(id); err != nil {
			return err
		}
	}
	return file.GetDb().DelTask(id)
}

// GetTunnel returns a paginated list of tunnels matching the filter criteria.
func GetTunnel(start, length int, typeVal string, clientId int, search string) ([]*file.Tunnel, int) {
	list := make([]*file.Tunnel, 0)
	var cnt int
	keys := file.GetMapKeys(&file.GetDb().JsonDb.Tasks, false, "", "")
	for _, key := range keys {
		if value, ok := file.GetDb().JsonDb.Tasks.Load(key); ok {
			v := value.(*file.Tunnel)
			v.RLock()
			vc := v.Client
			vmode := v.Mode
			vid := v.Id
			vport := v.Port
			vpwd := v.Password
			vremark := v.Remark
			v.RUnlock()
			if vc == nil {
				continue
			}
			if (typeVal != "" && vmode != typeVal) || (clientId != 0 && vc.Id != clientId) {
				continue
			}
			if search != "" && !(vid == common.GetIntNoErrByStr(search) || vport == common.GetIntNoErrByStr(search) || strings.Contains(vpwd, search) || strings.Contains(vremark, search)) {
				continue
			}
			cnt++
			if Bridge != nil {
				_, connected := Bridge.Client.Load(vc.Id)
				vc.Lock()
				vc.IsConnect = connected
				vc.Unlock()
			}
			if start--; start < 0 {
				if length--; length >= 0 {
					_, running := RunList.Load(v.Id)
					v.Lock()
					v.RunStatus = running
					v.Unlock()
					list = append(list, v)
				}
			}
		}
	}
	return list, cnt
}

// GetClientList returns a paginated list of clients and refreshes flow aggregates.
func GetClientList(start, length int, search, sort, order string, clientId int) (list []*file.Client, cnt int) {
	list, cnt = file.GetDb().GetClientList(start, length, search, sort, order, clientId)
	dealClientData()
	return
}

func dealClientData() {
	file.GetDb().JsonDb.Clients.Range(func(key, value interface{}) bool {
		v := value.(*file.Client)
		if Bridge != nil {
			if vv, ok := Bridge.Client.Load(v.Id); ok {
				ver := vv.(*bridge.Client).GetVersion()
				v.Lock()
				v.IsConnect = true
				v.Version = ver
				v.Unlock()
			} else {
				v.Lock()
				v.IsConnect = false
				v.Unlock()
			}
		}
		var totalIn, totalOut int64
		file.GetDb().JsonDb.Hosts.Range(func(key, value interface{}) bool {
			h := value.(*file.Host)
			h.RLock()
			hc := h.Client
			hf := h.Flow
			h.RUnlock()
			if hc != nil && hc.Id == v.Id && hf != nil {
				in, out := hf.Snapshot()
				totalIn += in
				totalOut += out
			}
			return true
		})
		file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
			t := value.(*file.Tunnel)
			t.RLock()
			tc := t.Client
			tf := t.Flow
			t.RUnlock()
			if tc != nil && tc.Id == v.Id && tf != nil {
				in, out := tf.Snapshot()
				totalIn += in
				totalOut += out
			}
			return true
		})
		if v.Flow != nil {
			v.Flow.Set(totalIn, totalOut)
		}
		return true
	})
}

// DelTunnelAndHostByClientId removes all tunnels and hosts belonging to a client.
func DelTunnelAndHostByClientId(clientId int, justDelNoStore bool) {
	var ids []int
	file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
		v := value.(*file.Tunnel)
		v.RLock()
		noStore := v.NoStore
		vc := v.Client
		vid := v.Id
		v.RUnlock()
		if justDelNoStore && !noStore {
			return true
		}
		if vc != nil && vc.Id == clientId {
			ids = append(ids, vid)
		}
		return true
	})
	for _, id := range ids {
		_ = DelTask(id)
	}
	ids = ids[:0]
	file.GetDb().JsonDb.Hosts.Range(func(key, value interface{}) bool {
		v := value.(*file.Host)
		v.RLock()
		noStore := v.NoStore
		vc := v.Client
		vid := v.Id
		v.RUnlock()
		if justDelNoStore && !noStore {
			return true
		}
		if vc != nil && vc.Id == clientId {
			ids = append(ids, vid)
		}
		return true
	})
	for _, id := range ids {
		_ = file.GetDb().DelHost(id)
	}
}

// DelClientConnect closes the active bridge connection for a client.
func DelClientConnect(clientId int) {
	if Bridge != nil {
		Bridge.DelClient(clientId)
	}
}

var (
	netIOMu        sync.Mutex
	lastIOAt       time.Time
	lastBytesSent  uint64
	lastBytesRecv  uint64
	cachedSendRate uint64
	cachedRecvRate uint64
)

func sampleNetIORates() (sendRate, recvRate uint64) {
	netIOMu.Lock()
	defer netIOMu.Unlock()
	now := time.Now()
	ioCounters, err := net.IOCounters(false)
	if err != nil || len(ioCounters) == 0 {
		return cachedSendRate, cachedRecvRate
	}
	curSent := ioCounters[0].BytesSent
	curRecv := ioCounters[0].BytesRecv
	if !lastIOAt.IsZero() {
		dt := now.Sub(lastIOAt).Seconds()
		if dt >= 0.2 {
			if curSent >= lastBytesSent {
				cachedSendRate = uint64(float64(curSent-lastBytesSent) / dt)
			}
			if curRecv >= lastBytesRecv {
				cachedRecvRate = uint64(float64(curRecv-lastBytesRecv) / dt)
			}
			lastBytesSent = curSent
			lastBytesRecv = curRecv
			lastIOAt = now
		}
	} else {
		lastBytesSent = curSent
		lastBytesRecv = curRecv
		lastIOAt = now
	}
	return cachedSendRate, cachedRecvRate
}

func emptySysSnapshot() map[string]interface{} {
	return map[string]interface{}{
		"time":        "",
		"load1":       0,
		"load5":       0,
		"load15":      0,
		"cpu":         0,
		"virtual_mem": 0,
		"swap_mem":    0,
		"tcp":         0,
		"udp":         0,
		"io_recv":     0,
		"io_send":     0,
	}
}

func GetDashboardData() map[string]interface{} {
	data := make(map[string]interface{})
	data["version"] = version.VERSION
	data["hostCount"] = common.GeSynctMapLen(&file.GetDb().JsonDb.Hosts)
	dealClientData()
	c := 0
	clientTotal := 0
	var in, out int64
	file.GetDb().JsonDb.Clients.Range(func(key, value interface{}) bool {
		v := value.(*file.Client)
		v.RLock()
		noDisplay := v.NoDisplay
		connected := v.IsConnect
		vFlow := v.Flow
		v.RUnlock()
		if !noDisplay {
			clientTotal++
		}
		if connected {
			c++
		}
		if vFlow != nil {
			cin, cout := vFlow.Snapshot()
			in += cin
			out += cout
		}
		return true
	})
	data["clientCount"] = clientTotal
	data["clientOnlineCount"] = c
	data["inletFlowCount"] = in
	data["exportFlowCount"] = out
	var tcp, udp, secret, socks5, p2p, http int
	file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
		t := value.(*file.Tunnel)
		t.RLock()
		mode := t.Mode
		t.RUnlock()
		switch mode {
		case "tcp":
			tcp++
		case "socks5":
			socks5++
		case "httpProxy":
			http++
		case "udp":
			udp++
		case "p2p":
			p2p++
		case "secret":
			secret++
		}
		return true
	})

	data["tcpC"] = tcp
	data["udpCount"] = udp
	data["socks5Count"] = socks5
	data["httpProxyCount"] = http
	data["secretCount"] = secret
	data["p2pCount"] = p2p
	data["bridgeType"] = beego.AppConfig.DefaultString("bridge_type", "")
	data["httpProxyPort"] = beego.AppConfig.DefaultString("http_proxy_port", "")
	data["httpsProxyPort"] = beego.AppConfig.DefaultString("https_proxy_port", "")
	data["ipLimit"] = strconv.FormatBool(common.GetBoolByStr(beego.AppConfig.DefaultString("ip_limit", "")))
	data["flowStoreInterval"] = beego.AppConfig.DefaultString("flow_store_interval", "")
	data["serverIp"] = beego.AppConfig.DefaultString("p2p_ip", "")
	data["p2pPort"] = beego.AppConfig.DefaultString("p2p_port", "")
	data["logLevel"] = beego.AppConfig.DefaultString("log_level", "")
	tcpCount := 0

	file.GetDb().JsonDb.Clients.Range(func(key, value interface{}) bool {
		tcpCount += int(atomic.LoadInt32(&value.(*file.Client).NowConn))
		return true
	})
	data["tcpCount"] = tcpCount
	cpuPercet, _ := cpu.Percent(0, true)
	var cpuAll float64
	for _, v := range cpuPercet {
		cpuAll += v
	}
	if loads, err := load.Avg(); err == nil && loads != nil {
		data["load"] = loads.String()
	} else {
		data["load"] = "{}"
	}
	if len(cpuPercet) > 0 {
		data["cpu"] = math.Round(cpuAll / float64(len(cpuPercet)))
	} else {
		data["cpu"] = float64(0)
	}
	data["swap_mem"] = float64(0)
	if swap, err := mem.SwapMemory(); err == nil && swap != nil {
		data["swap_mem"] = math.Round(swap.UsedPercent)
	}
	data["virtual_mem"] = float64(0)
	if vir, err := mem.VirtualMemory(); err == nil && vir != nil {
		data["virtual_mem"] = math.Round(vir.UsedPercent)
	}
	data["tcp"] = int64(0)
	data["udp"] = int64(0)
	conn, _ := net.ProtoCounters(nil)
	for _, v := range conn {
		data[v.Protocol] = v.Stats["CurrEstab"]
	}
	data["io_send"], data["io_recv"] = sampleNetIORates()
	snapshots := tool.GetServerStatusSnapshots()
	if len(snapshots) >= 10 {
		start := len(snapshots) - 10
		for i := 0; i < 10; i++ {
			data["sys"+strconv.Itoa(i+1)] = snapshots[start+i]
		}
	} else if len(snapshots) > 0 {
		pad := 10 - len(snapshots)
		for i := 0; i < pad; i++ {
			data["sys"+strconv.Itoa(i+1)] = emptySysSnapshot()
		}
		for i, snap := range snapshots {
			data["sys"+strconv.Itoa(pad+i+1)] = snap
		}
	} else {
		for i := 0; i <= 9; i++ {
			data["sys"+strconv.Itoa(i+1)] = emptySysSnapshot()
		}
	}
	return data
}

// GetUserDashboardData returns dashboard metrics scoped strictly to a single non-admin client.
func GetUserDashboardData(clientID int) map[string]interface{} {
	data := make(map[string]interface{})
	data["version"] = version.VERSION
	data["clientCount"] = 1
	data["clientOnlineCount"] = 0
	data["tcpCount"] = 0
	data["load"] = "{}"
	data["cpu"] = float64(0)
	data["swap_mem"] = float64(0)
	data["virtual_mem"] = float64(0)
	data["tcp"] = int64(0)
	data["udp"] = int64(0)
	data["io_send"] = uint64(0)
	data["io_recv"] = uint64(0)
	data["ipLimit"] = "false"
	data["flowStoreInterval"] = ""
	data["serverIp"] = ""
	data["p2pPort"] = ""
	data["logLevel"] = ""
	for i := 1; i <= 10; i++ {
		data["sys"+strconv.Itoa(i)] = emptySysSnapshot()
	}

	var in, out int64
	if c, err := file.GetDb().GetClient(clientID); err == nil && c != nil {
		if Bridge != nil {
			if _, ok := Bridge.Client.Load(c.Id); ok {
				data["clientOnlineCount"] = 1
			}
		} else if c.IsConnect {
			data["clientOnlineCount"] = 1
		}
		data["tcpCount"] = int(atomic.LoadInt32(&c.NowConn))
	}

	var hostCount, tcp, udp, secret, socks5, p2p, httpCnt int
	file.GetDb().JsonDb.Hosts.Range(func(_, value interface{}) bool {
		h := value.(*file.Host)
		h.RLock()
		hc := h.Client
		hf := h.Flow
		h.RUnlock()
		if hc != nil && hc.Id == clientID {
			hostCount++
			if hf != nil {
				hin, hout := hf.Snapshot()
				in += hin
				out += hout
			}
		}
		return true
	})
	file.GetDb().JsonDb.Tasks.Range(func(_, value interface{}) bool {
		t := value.(*file.Tunnel)
		t.RLock()
		tc := t.Client
		tf := t.Flow
		tMode := t.Mode
		t.RUnlock()
		if tc == nil || tc.Id != clientID {
			return true
		}
		if tf != nil {
			tin, tout := tf.Snapshot()
			in += tin
			out += tout
		}
		switch tMode {
		case "tcp":
			tcp++
		case "socks5":
			socks5++
		case "httpProxy":
			httpCnt++
		case "udp":
			udp++
		case "p2p":
			p2p++
		case "secret":
			secret++
		}
		return true
	})
	data["hostCount"] = hostCount
	data["inletFlowCount"] = in
	data["exportFlowCount"] = out
	data["tcpC"] = tcp
	data["udpCount"] = udp
	data["socks5Count"] = socks5
	data["httpProxyCount"] = httpCnt
	data["secretCount"] = secret
	data["p2pCount"] = p2p
	data["bridgeType"] = beego.AppConfig.DefaultString("bridge_type", "")
	data["httpProxyPort"] = beego.AppConfig.DefaultString("http_proxy_port", "")
	data["httpsProxyPort"] = beego.AppConfig.DefaultString("https_proxy_port", "")
	return data
}

func flowSession(m time.Duration) {
	stopCh := getServerStopCh()
	ticker := time.NewTicker(m)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			file.GetDb().JsonDb.StoreHostToJsonFile()
			file.GetDb().JsonDb.StoreTasksToJsonFile()
			file.GetDb().JsonDb.StoreClientsToJsonFile()
		}
	}
}
