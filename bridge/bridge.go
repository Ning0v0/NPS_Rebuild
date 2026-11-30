package bridge

import (
	nps_mux "github.com/Ning0v0/NPS_Rebuild/lib/mux"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/lib/version"
	"github.com/Ning0v0/NPS_Rebuild/server/connection"
	"github.com/Ning0v0/NPS_Rebuild/server/tool"
	beego "github.com/beego/beego/v2/server/web"
	"github.com/beego/beego/v2/core/logs"
)

type Client struct {
	mu         sync.Mutex
	sigWriteMu sync.Mutex
	tunnel     *nps_mux.Mux
	signal     *conn.Conn
	file       *nps_mux.Mux
	Version    string
	retryTime  int // incremented when ping fails; closed at 3
}

func NewClient(t, f *nps_mux.Mux, s *conn.Conn, vs string) *Client {
	return &Client{
		signal:  s,
		tunnel:  t,
		file:    f,
		Version: vs,
	}
}

func (c *Client) GetVersion() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Version
}

func (c *Client) CloseAll() {
	c.mu.Lock()
	sig, tun, fl := c.signal, c.tunnel, c.file
	c.signal, c.tunnel, c.file = nil, nil, nil
	c.mu.Unlock()
	if sig != nil {
		_ = sig.Close()
	}
	if tun != nil {
		_ = tun.Close()
	}
	if fl != nil {
		_ = fl.Close()
	}
}

type Bridge struct {
	TunnelPort     int //通信隧道端口
	Client         sync.Map
	Register       sync.Map
	tunnelType     string //bridge type kcp or tcp
	OpenTask       chan *file.Tunnel
	CloseTask      chan *file.Tunnel
	CloseClient    chan int
	SecretChan     chan *conn.Secret
	ipVerify       bool
	runList        *sync.Map //map[int]interface{}
	disconnectTime int
	stopCh         chan struct{}
	stopOnce       sync.Once
	listenerMu     sync.Mutex
	listener       net.Listener
	authFailMu     sync.Mutex
	authFails      map[string]*authFailRecord
}

const (
	bridgeMaxAuthFails      = 20
	bridgeAuthFailWindow    = time.Minute
	bridgeMaxTrackedFailIPs = 10000
)

type authFailRecord struct {
	count    int
	lastFail time.Time
}

func (s *Bridge) isBridgeIPBlocked(remoteAddr string) bool {
	ip := common.GetIpByAddr(remoteAddr)
	now := time.Now()
	s.authFailMu.Lock()
	defer s.authFailMu.Unlock()
	if s.authFails == nil {
		return false
	}
	rec, ok := s.authFails[ip]
	if !ok {
		return false
	}
	if now.Sub(rec.lastFail) >= bridgeAuthFailWindow {
		delete(s.authFails, ip)
		return false
	}
	return rec.count >= bridgeMaxAuthFails
}

func (s *Bridge) recordBridgeAuthFail(remoteAddr string) {
	ip := common.GetIpByAddr(remoteAddr)
	now := time.Now()
	s.authFailMu.Lock()
	defer s.authFailMu.Unlock()
	if s.authFails == nil {
		s.authFails = make(map[string]*authFailRecord)
	}
	if len(s.authFails) >= bridgeMaxTrackedFailIPs {
		for k, v := range s.authFails {
			if now.Sub(v.lastFail) >= bridgeAuthFailWindow {
				delete(s.authFails, k)
			}
		}
		if len(s.authFails) >= bridgeMaxTrackedFailIPs {
			return
		}
	}
	if rec, ok := s.authFails[ip]; ok {
		if now.Sub(rec.lastFail) >= bridgeAuthFailWindow {
			rec.count = 1
		} else {
			rec.count++
		}
		rec.lastFail = now
	} else {
		s.authFails[ip] = &authFailRecord{count: 1, lastFail: now}
	}
}

func (s *Bridge) clearBridgeAuthFail(remoteAddr string) {
	ip := common.GetIpByAddr(remoteAddr)
	s.authFailMu.Lock()
	delete(s.authFails, ip)
	s.authFailMu.Unlock()
}

func NewTunnel(tunnelPort int, tunnelType string, ipVerify bool, runList *sync.Map, disconnectTime int) *Bridge {
	return &Bridge{
		TunnelPort:     tunnelPort,
		tunnelType:     tunnelType,
		OpenTask:       make(chan *file.Tunnel, 64),
		CloseTask:      make(chan *file.Tunnel, 64),
		CloseClient:    make(chan int, 64),
		SecretChan:     make(chan *conn.Secret, 64),
		ipVerify:       ipVerify,
		runList:        runList,
		disconnectTime: disconnectTime,
		stopCh:         make(chan struct{}),
	}
}

func (s *Bridge) Close() error {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
	s.listenerMu.Lock()
	l := s.listener
	s.listenerMu.Unlock()
	s.Client.Range(func(key, value interface{}) bool {
		if cl, ok := value.(*Client); ok {
			cl.CloseAll()
		}
		s.Client.Delete(key)
		return true
	})
	if l != nil {
		return l.Close()
	}
	return nil
}

func (s *Bridge) StartTunnel() error {
	go s.ping()
	if s.tunnelType == "kcp" {
		logs.Info("server start, the bridge type is %s, the bridge port is %d", s.tunnelType, s.TunnelPort)
		return conn.NewKcpListenerAndProcess(net.JoinHostPort(beego.AppConfig.DefaultString("bridge_ip", ""), beego.AppConfig.DefaultString("bridge_port", "")), func(c net.Conn) {
			s.cliProcess(conn.NewConn(c))
		})
	} else {
		listener, err := connection.GetBridgeListener(s.tunnelType)
		if err != nil {
			logs.Error(err)
			return err
		}
		s.listenerMu.Lock()
		s.listener = listener
		s.listenerMu.Unlock()
		conn.Accept(listener, func(c net.Conn) {
			s.cliProcess(conn.NewConn(c))
		})
	}
	return nil
}

//get health information form client
func (s *Bridge) GetHealthFromClient(id int, c *conn.Conn) {
	for {
		if info, status, err := c.GetHealthInfo(); err != nil {
			break
		} else if !status { //the status is true , return target to the targetArr
			file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
				v := value.(*file.Tunnel)
				if v.Client.Id == id && v.Mode == "tcp" && strings.Contains(v.Target.TargetStr, info) {
					v.Lock()
					if v.Target.TargetArr == nil || (len(v.Target.TargetArr) == 0 && len(v.HealthRemoveArr) == 0) {
						v.Target.TargetArr = common.TrimArr(strings.Split(v.Target.TargetStr, "\n"))
					}
					v.Target.TargetArr = common.RemoveArrVal(v.Target.TargetArr, info)
					if v.HealthRemoveArr == nil {
						v.HealthRemoveArr = make([]string, 0)
					}
					if !common.IsArrContains(v.HealthRemoveArr, info) {
						v.HealthRemoveArr = append(v.HealthRemoveArr, info)
					}
					v.Unlock()
				}
				return true
			})
			file.GetDb().JsonDb.Hosts.Range(func(key, value interface{}) bool {
				v := value.(*file.Host)
				if v.Client.Id == id && strings.Contains(v.Target.TargetStr, info) {
					v.Lock()
					if v.Target.TargetArr == nil || (len(v.Target.TargetArr) == 0 && len(v.HealthRemoveArr) == 0) {
						v.Target.TargetArr = common.TrimArr(strings.Split(v.Target.TargetStr, "\n"))
					}
					v.Target.TargetArr = common.RemoveArrVal(v.Target.TargetArr, info)
					if v.HealthRemoveArr == nil {
						v.HealthRemoveArr = make([]string, 0)
					}
					if !common.IsArrContains(v.HealthRemoveArr, info) {
						v.HealthRemoveArr = append(v.HealthRemoveArr, info)
					}
					v.Unlock()
				}
				return true
			})
		} else { //the status is false,remove target from the targetArr
			file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
				v := value.(*file.Tunnel)
				if v.Client.Id == id && v.Mode == "tcp" && common.IsArrContains(v.HealthRemoveArr, info) && !common.IsArrContains(v.Target.TargetArr, info) {
					v.Lock()
					v.Target.TargetArr = append(v.Target.TargetArr, info)
					v.HealthRemoveArr = common.RemoveArrVal(v.HealthRemoveArr, info)
					v.Unlock()
				}
				return true
			})

			file.GetDb().JsonDb.Hosts.Range(func(key, value interface{}) bool {
				v := value.(*file.Host)
				if v.Client.Id == id && common.IsArrContains(v.HealthRemoveArr, info) && !common.IsArrContains(v.Target.TargetArr, info) {
					v.Lock()
					v.Target.TargetArr = append(v.Target.TargetArr, info)
					v.HealthRemoveArr = common.RemoveArrVal(v.HealthRemoveArr, info)
					v.Unlock()
				}
				return true
			})
		}
	}
	s.DelClient(id)
}

//验证失败，返回错误验证flag，并且关闭连接
func (s *Bridge) verifyError(c *conn.Conn) {
	_, _ = c.Write([]byte(common.VERIFY_EER))
	_ = c.Close()
}

func (s *Bridge) verifySuccess(c *conn.Conn) {
	_, _ = c.Write([]byte(common.VERIFY_SUCCESS))
}

func (s *Bridge) cliProcess(c *conn.Conn) {
	if s.isBridgeIPBlocked(c.Conn.RemoteAddr().String()) {
		logs.Warn("bridge auth rate limit exceeded for %s", c.Conn.RemoteAddr())
		s.verifyError(c)
		return
	}
	c.SetReadDeadlineBySecond(10)
	//read test flag
	if _, err := c.GetShortContent(3); err != nil {
		logs.Info("The client %s connect error", c.Conn.RemoteAddr(), err.Error())
		_ = c.Close()
		return
	}
	//version check
	if b, err := c.GetShortLenContent(); err != nil || string(b) != version.GetVersion() {
		logs.Info("The client %s version does not match", c.Conn.RemoteAddr())
		_ = c.Close()
		return
	}
	//version get
	var vs []byte
	var err error
	if vs, err = c.GetShortLenContent(); err != nil {
		logs.Info("get client %s version error", err.Error())
		_ = c.Close()
		return
	}
	//write server version to client
	_, _ = c.Write([]byte(crypt.Md5(version.GetVersion())))
	c.SetReadDeadlineBySecond(5)
	var buf []byte
	//get vKey from client
	if buf, err = c.GetShortContent(32); err != nil {
		_ = c.Close()
		return
	}
	//verify
	id, err := file.GetDb().GetIdByVerifyKey(string(buf), c.Conn.RemoteAddr().String())
	if err != nil {
		logs.Info("Current client connection validation error, close this client:", c.Conn.RemoteAddr())
		s.recordBridgeAuthFail(c.Conn.RemoteAddr().String())
		s.verifyError(c)
		return
	}
	s.clearBridgeAuthFail(c.Conn.RemoteAddr().String())
	s.verifySuccess(c)
	if flag, err := c.ReadFlag(); err == nil {
		s.typeDeal(flag, c, id, string(vs))
	} else {
		logs.Warn(err, flag)
		_ = c.Close()
	}
}

func (s *Bridge) DelClient(id int) {
	if v, ok := s.Client.LoadAndDelete(id); ok {
		v.(*Client).CloseAll()
		if file.GetDb().IsPubClient(id) {
			return
		}
		if c, err := file.GetDb().GetClient(id); err == nil {
			select {
			case s.CloseClient <- c.Id:
			case <-s.stopCh:
			default:
			}
		}
	}
}

//use different
func (s *Bridge) typeDeal(typeVal string, c *conn.Conn, id int, vs string) {
	isPub := file.GetDb().IsPubClient(id)
	switch typeVal {
	case common.WORK_MAIN:
		if isPub {
			_ = c.Close()
			return
		}
		tcpConn, ok := c.Conn.(*net.TCPConn)
		if ok {
			_ = tcpConn.SetKeepAlive(true)
			_ = tcpConn.SetKeepAlivePeriod(5 * time.Second)
		}
		if v, loaded := s.Client.LoadOrStore(id, NewClient(nil, nil, c, vs)); loaded {
			cl := v.(*Client)
			cl.mu.Lock()
			oldSig := cl.signal
			cl.signal = c
			cl.Version = vs
			cl.retryTime = 0
			cl.mu.Unlock()
			if oldSig != nil {
				_, _ = oldSig.WriteClose()
				_ = oldSig.Close()
			}
		}
		go s.GetHealthFromClient(id, c)
		logs.Info("clientId %d connection succeeded, address:%s ", id, c.Conn.RemoteAddr())
	case common.WORK_CHAN:
		muxConn := nps_mux.NewMux(c.Conn, s.tunnelType, s.disconnectTime)
		if v, loaded := s.Client.LoadOrStore(id, NewClient(muxConn, nil, nil, vs)); loaded {
			cl := v.(*Client)
			cl.mu.Lock()
			oldMux := cl.tunnel
			cl.tunnel = muxConn
			cl.retryTime = 0
			cl.mu.Unlock()
			if oldMux != nil {
				_ = oldMux.Close()
			}
		}
	case common.WORK_CONFIG:
		client, err := file.GetDb().GetClient(id)
		if err != nil || (!isPub && !client.ConfigConnAllow) {
			_ = c.Close()
			return
		}
		_ = binary.Write(c, binary.LittleEndian, isPub)
		go s.getConfig(c, isPub, client)
	case common.WORK_REGISTER:
		if isPub {
			_ = c.Close()
			return
		}
		go s.register(c)
		return
	case common.WORK_SECRET:
		if b, err := c.GetShortContent(32); err == nil {
			c.SetAlive(s.tunnelType)
			select {
			case s.SecretChan <- conn.NewSecret(string(b), c):
			case <-s.stopCh:
				_ = c.Close()
			case <-time.After(5 * time.Second):
				_ = c.Close()
			}
		} else {
			logs.Error("secret error, failed to match the key successfully")
			_ = c.Close()
		}
		return
	case common.WORK_FILE:
		muxConn := nps_mux.NewMux(c.Conn, s.tunnelType, s.disconnectTime)
		if v, loaded := s.Client.LoadOrStore(id, NewClient(nil, muxConn, nil, vs)); loaded {
			cl := v.(*Client)
			cl.mu.Lock()
			oldFile := cl.file
			cl.file = muxConn
			cl.mu.Unlock()
			if oldFile != nil {
				_ = oldFile.Close()
			}
		}
	case common.WORK_P2P:
		defer c.Close()
		if b, err := c.GetShortContent(32); err != nil {
			logs.Error("p2p error,", err.Error())
		} else if t := file.GetDb().GetTaskByMd5Password(string(b)); t == nil || t.Client == nil || !t.Status || t.Mode != "p2p" {
			logs.Error("p2p error, failed to match the key successfully")
		} else {
			if v, ok := s.Client.Load(t.Client.Id); !ok {
				return
			} else {
				cl := v.(*Client)
				cl.mu.Lock()
				sig := cl.signal
				cl.mu.Unlock()
				if sig == nil {
					return
				}
				svrAddr := net.JoinHostPort(beego.AppConfig.DefaultString("p2p_ip", ""), beego.AppConfig.DefaultString("p2p_port", ""))
				cl.sigWriteMu.Lock()
				_, _ = sig.Write([]byte(common.NEW_UDP_CONN))
				_ = sig.WriteLenContent([]byte(svrAddr))
				_ = sig.WriteLenContent(b)
				cl.sigWriteMu.Unlock()
				_ = c.WriteLenContent([]byte(svrAddr))
			}
		}
		return
	}
	c.SetAlive(s.tunnelType)
}

const (
	maxRegisteredIPs     = 10000
	maxRegisterHours     = 8760 // 1 year
	defaultRegisterHours = 2
)

// register ip
func (s *Bridge) register(c *conn.Conn) {
	defer c.Close()
	c.SetReadDeadlineBySecond(10)
	var hour int32
	if err := binary.Read(c, binary.LittleEndian, &hour); err != nil {
		return
	}
	if hour <= 0 {
		hour = defaultRegisterHours
	} else if hour > maxRegisterHours {
		hour = maxRegisterHours
	}
	now := time.Now()
	count := 0
	s.Register.Range(func(k, v interface{}) bool {
		if exp, ok := v.(time.Time); !ok || !exp.After(now) {
			s.Register.Delete(k)
			return true
		}
		count++
		return true
	})
	ip := common.GetIpByAddr(c.Conn.RemoteAddr().String())
	if _, exists := s.Register.Load(ip); !exists && count >= maxRegisteredIPs {
		return
	}
	s.Register.Store(ip, now.Add(time.Hour*time.Duration(hour)))
}

func (s *Bridge) SendLinkInfo(clientId int, link *conn.Link, t *file.Tunnel) (target net.Conn, err error) {
	if link.LocalProxy {
		target, err = net.Dial("tcp", link.Host)
		return
	}
	if v, ok := s.Client.Load(clientId); ok {
		if s.ipVerify {
			ip := common.GetIpByAddr(link.RemoteAddr)
			if v, ok := s.Register.Load(ip); !ok {
				return nil, fmt.Errorf("The ip %s is not in the validation list", ip)
			} else if !v.(time.Time).After(time.Now()) {
				return nil, fmt.Errorf("The validity of the ip %s has expired", ip)
			}
		}
		cl := v.(*Client)
		cl.mu.Lock()
		var tunnel *nps_mux.Mux
		if t != nil && t.Mode == "file" {
			tunnel = cl.file
		} else {
			tunnel = cl.tunnel
		}
		cl.mu.Unlock()
		if tunnel == nil {
			return nil, errors.New("the client connect error")
		}
		if target, err = tunnel.NewConn(); err != nil {
			return nil, err
		}
		if t != nil && t.Mode == "file" {
			link.Crypt = false
			link.Compress = false
			return target, nil
		}
		if _, err = conn.NewConn(target).SendInfo(link, ""); err != nil {
			_ = target.Close()
			logs.Info("new connect error ,the target %s refuse to connect", link.Host)
			return nil, err
		}
	} else {
		err = fmt.Errorf("the client %d is not connect", clientId)
	}
	return
}

func (s *Bridge) ping() {
	ticker := time.NewTicker(time.Second * 5)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			arr := make([]int, 0)
			s.Client.Range(func(key, value interface{}) bool {
				v := value.(*Client)
				v.mu.Lock()
				tun := v.tunnel
				sig := v.signal
				if tun == nil || sig == nil {
					v.retryTime++
					if v.retryTime >= 3 {
						arr = append(arr, key.(int))
					}
					v.mu.Unlock()
					return true
				}
				v.mu.Unlock()
				if tun.IsClosed() {
					arr = append(arr, key.(int))
				}
				return true
			})
			for _, v := range arr {
				logs.Info("the client %d closed", v)
				s.DelClient(v)
			}
		}
	}
}

const maxConfigSessionItems = 100

var allowedConfigTunnelModes = map[string]bool{
	"tcp":       true,
	"udp":       true,
	"socks5":    true,
	"httpProxy": true,
	"secret":    true,
	"p2p":       true,
	"file":      true,
}

// get config and add task from client config
func (s *Bridge) getConfig(c *conn.Conn, isPub bool, client *file.Client) {
	defer func() {
		if r := recover(); r != nil {
			logs.Error("bridge getConfig panic recovered: %v", r)
		}
	}()
	var fail bool
	var addedItems int
	allowLocalProxy, _ := beego.AppConfig.Bool("allow_local_proxy")
	allowMultiIP, _ := beego.AppConfig.Bool("allow_multi_ip")
	adminUser := beego.AppConfig.DefaultString("web_username", "")
loop:
	for {
		c.SetReadDeadlineBySecond(30)
		flag, err := c.ReadFlag()
		if err != nil {
			break
		}
		switch flag {
		case common.WORK_STATUS:
			if b, err := c.GetShortContent(32); err != nil {
				break loop
			} else {
				var str string
				id, err := file.GetDb().GetClientIdByVkey(string(b))
				if err != nil {
					break loop
				}
				if !isPub && client != nil && id != client.Id {
					break loop
				}
				file.GetDb().JsonDb.Hosts.Range(func(key, value interface{}) bool {
					v := value.(*file.Host)
					if v.Client != nil && v.Client.Id == id {
						str += v.Remark + common.CONN_DATA_SEQ
					}
					return true
				})
				file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
					v := value.(*file.Tunnel)
					if _, ok := s.runList.Load(v.Id); ok && v.Client != nil && v.Client.Id == id {
						str += v.Remark + common.CONN_DATA_SEQ
					}
					return true
				})
				_ = binary.Write(c, binary.LittleEndian, int32(len([]byte(str))))
				_ = binary.Write(c, binary.LittleEndian, []byte(str))
			}
		case common.NEW_CONF:
			if !isPub {
				fail = true
				_ = c.WriteAddFail()
				break loop
			}
			var err error
			if client, err = c.GetConfigInfo(); err != nil {
				fail = true
				_ = c.WriteAddFail()
				break loop
			}
			if client.WebUserName != "" && (client.WebUserName == adminUser || client.WebUserName == "user") {
				fail = true
				_ = c.WriteAddFail()
				break loop
			}
			if client.WebPassword != "" {
				hashed, hashErr := crypt.HashPassword(client.WebPassword)
				if hashErr != nil {
					fail = true
					_ = c.WriteAddFail()
					break loop
				}
				client.WebPassword = hashed
			}
			if err = file.GetDb().NewClient(client); err != nil {
				fail = true
				_ = c.WriteAddFail()
				break loop
			}
			_ = c.WriteAddOk()
			_, _ = c.Write([]byte(client.VerifyKey))
			s.Client.Store(client.Id, NewClient(nil, nil, nil, ""))
		case common.NEW_HOST:
			if client == nil || addedItems >= maxConfigSessionItems {
				fail = true
				_ = c.WriteAddFail()
				break loop
			}
			h, err := c.GetHostInfo()
			if err != nil {
				fail = true
				_ = c.WriteAddFail()
				break loop
			}
			if h.Target == nil {
				h.Target = new(file.Target)
			}
			// Never allow remote config clients to load arbitrary server-side TLS files or bypass allow_local_proxy.
			h.CertFilePath = ""
			h.KeyFilePath = ""
			if !allowLocalProxy {
				h.Target.LocalProxy = false
			}
			h.Client = client
			if h.Location == "" {
				h.Location = "/"
			}
			if !file.IsValidHostPattern(h.Host) || (isPub && strings.Contains(h.Host, "*")) {
				fail = true
				_ = c.WriteAddFail()
				break loop
			}
			if !client.HasHost(h) {
				if file.GetDb().IsHostExist(h) {
					fail = true
					_ = c.WriteAddFail()
					break loop
				}
				if err := file.GetDb().NewHost(h); err != nil {
					fail = true
					_ = c.WriteAddFail()
					break loop
				}
				addedItems++
				_ = c.WriteAddOk()
			} else {
				_ = c.WriteAddOk()
			}
		case common.NEW_TASK:
			if client == nil || addedItems >= maxConfigSessionItems {
				fail = true
				_ = c.WriteAddFail()
				break loop
			}
			t, err := c.GetTaskInfo()
			if err != nil {
				fail = true
				_ = c.WriteAddFail()
				break loop
			}
			if !allowedConfigTunnelModes[t.Mode] {
				fail = true
				_ = c.WriteAddFail()
				break loop
			}
			if (t.Mode == "secret" || t.Mode == "p2p") && strings.TrimSpace(t.Password) == "" {
				fail = true
				_ = c.WriteAddFail()
				break loop
			}
			if t.Target == nil {
				t.Target = new(file.Target)
			}
			if !allowLocalProxy {
				t.Target.LocalProxy = false
			}
			if !allowMultiIP {
				t.ServerIp = ""
			}
			ports := common.GetPorts(t.Ports)
			targets := common.GetPorts(t.Target.TargetStr)
			if len(ports) > 1 && (t.Mode == "tcp" || t.Mode == "udp") && (len(ports) != len(targets)) {
				fail = true
				_ = c.WriteAddFail()
				break loop
			} else if t.Mode == "secret" || t.Mode == "p2p" {
				ports = append(ports, 0)
			}
			if len(ports) == 0 || addedItems+len(ports) > maxConfigSessionItems {
				fail = true
				_ = c.WriteAddFail()
				break loop
			}
			for i := 0; i < len(ports); i++ {
				if client.MaxTunnelNum != 0 && client.GetTunnelNum() >= client.MaxTunnelNum {
					fail = true
					_ = c.WriteAddFail()
					break loop
				}
				tl := new(file.Tunnel)
				tl.Mode = t.Mode
				tl.Port = ports[i]
				tl.ServerIp = t.ServerIp
				if len(ports) == 1 {
					tl.Target = t.Target
					tl.Remark = t.Remark
				} else {
					tl.Remark = t.Remark + "_" + strconv.Itoa(tl.Port)
					tl.Target = &file.Target{LocalProxy: t.Target.LocalProxy}
					if i < len(targets) {
						if t.TargetAddr != "" {
							tl.Target.TargetStr = net.JoinHostPort(t.TargetAddr, strconv.Itoa(targets[i]))
						} else {
							tl.Target.TargetStr = strconv.Itoa(targets[i])
						}
					} else {
						tl.Target.TargetStr = t.Target.TargetStr
					}
				}
				tl.Id = int(file.GetDb().JsonDb.GetTaskId())
				tl.Status = true
				tl.Flow = new(file.Flow)
				tl.NoStore = true
				tl.Client = client
				tl.Password = t.Password
				tl.LocalPath = t.LocalPath
				tl.StripPre = t.StripPre
				tl.MultiAccount = t.MultiAccount
				if !client.HasTunnel(tl) {
					if b := tool.TestServerPort(tl.Port, tl.Mode); !b && t.Mode != "secret" && t.Mode != "p2p" {
						fail = true
						_ = c.WriteAddFail()
						break loop
					}
					if err := file.GetDb().NewTask(tl); err != nil {
						logs.Notice("Add task error ", err.Error())
						fail = true
						_ = c.WriteAddFail()
						break loop
					}
					addedItems++
					select {
					case s.OpenTask <- tl:
					case <-s.stopCh:
						fail = true
						_ = c.WriteAddFail()
						break loop
					}
				}
				_ = c.WriteAddOk()
			}
		}
	}
	if fail && isPub && client != nil {
		s.DelClient(client.Id)
	}
	_ = c.Close()
}
