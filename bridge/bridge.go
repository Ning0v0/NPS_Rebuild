package bridge

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	nps_mux "github.com/Ning0v0/NPS_Rebuild/lib/mux"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/lib/version"
	"github.com/Ning0v0/NPS_Rebuild/server/connection"
	"github.com/Ning0v0/NPS_Rebuild/server/tool"
	"github.com/beego/beego/v2/core/logs"
	beego "github.com/beego/beego/v2/server/web"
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
	clientOpMu     sync.Mutex
	closed         bool
	wg             sync.WaitGroup
	bridgeTLS      atomic.Bool
	limiterOnce    sync.Once
	vkeyLimiter    *common.IPRateLimiter
	secretLimiter  *common.IPRateLimiter
	readyCh        chan struct{}
	readyOnce      sync.Once
	readyErr       error
}

const (
	bridgeMaxAuthFails      = 20
	bridgeAuthFailWindow    = time.Minute
	bridgeMaxTrackedFailIPs = 10000
)

func (s *Bridge) ensureLimiters() {
	s.limiterOnce.Do(func() {
		s.vkeyLimiter = common.NewIPRateLimiter(bridgeMaxAuthFails, bridgeAuthFailWindow, bridgeMaxTrackedFailIPs)
		s.secretLimiter = common.NewIPRateLimiter(bridgeMaxAuthFails, bridgeAuthFailWindow, bridgeMaxTrackedFailIPs)
	})
}

func (s *Bridge) isBridgeIPBlocked(remoteAddr string) bool {
	s.ensureLimiters()
	ip := common.GetIpByAddr(remoteAddr)
	now := time.Now()
	return s.vkeyLimiter.IsBlocked(ip, now) || s.secretLimiter.IsBlocked(ip, now)
}

func (s *Bridge) recordBridgeAuthFail(remoteAddr string) {
	s.ensureLimiters()
	s.vkeyLimiter.RecordFailure(common.GetIpByAddr(remoteAddr), time.Now())
}

func (s *Bridge) clearBridgeAuthFail(remoteAddr string) {
	s.ensureLimiters()
	s.vkeyLimiter.Clear(common.GetIpByAddr(remoteAddr))
}

func (s *Bridge) isSecretIPBlocked(remoteAddr string) bool {
	s.ensureLimiters()
	return s.secretLimiter.IsBlocked(common.GetIpByAddr(remoteAddr), time.Now())
}

func (s *Bridge) recordSecretAuthFail(remoteAddr string) {
	s.ensureLimiters()
	s.secretLimiter.RecordFailure(common.GetIpByAddr(remoteAddr), time.Now())
}

func (s *Bridge) clearSecretAuthFail(remoteAddr string) {
	s.ensureLimiters()
	s.secretLimiter.Clear(common.GetIpByAddr(remoteAddr))
}

func NewTunnel(tunnelPort int, tunnelType string, ipVerify bool, runList *sync.Map, disconnectTime int) *Bridge {
	b := &Bridge{
		TunnelPort:     tunnelPort,
		tunnelType:     tunnelType,
		OpenTask:       make(chan *file.Tunnel, 64),
		CloseTask:      make(chan *file.Tunnel, 64),
		CloseClient:    make(chan int, 512),
		SecretChan:     make(chan *conn.Secret, 64),
		ipVerify:       ipVerify,
		runList:        runList,
		disconnectTime: disconnectTime,
		stopCh:         make(chan struct{}),
		readyCh:        make(chan struct{}),
	}
	if tlsOn, err := beego.AppConfig.Bool("bridge_tls"); err == nil && tlsOn {
		b.bridgeTLS.Store(true)
	}
	return b
}

// SetBridgeTLS enables or disables TLS transport wrapping on the bridge listener.
func (s *Bridge) SetBridgeTLS(enabled bool) {
	s.bridgeTLS.Store(enabled)
}

func (s *Bridge) signalReady(err error) {
	if s.readyCh == nil {
		return
	}
	s.readyOnce.Do(func() {
		s.readyErr = err
		close(s.readyCh)
	})
}

// WaitReady blocks until StartTunnel has bound its listener (or failed/closed).
func (s *Bridge) WaitReady() error {
	if s.readyCh == nil {
		return nil
	}
	<-s.readyCh
	return s.readyErr
}

func (s *Bridge) Close() error {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
	s.signalReady(net.ErrClosed)
	s.listenerMu.Lock()
	l := s.listener
	s.listenerMu.Unlock()
	s.clientOpMu.Lock()
	s.closed = true
	s.Client.Range(func(key, value interface{}) bool {
		if cl, ok := value.(*Client); ok {
			cl.CloseAll()
		}
		s.Client.Delete(key)
		return true
	})
	s.clientOpMu.Unlock()
	var err error
	if l != nil {
		err = l.Close()
	}
	s.wg.Wait()
	return err
}

func (s *Bridge) StartTunnel() error {
	s.clientOpMu.Lock()
	if s.closed {
		s.clientOpMu.Unlock()
		s.signalReady(net.ErrClosed)
		return nil
	}
	s.wg.Add(1)
	s.clientOpMu.Unlock()
	go func() {
		defer s.wg.Done()
		s.ping()
	}()
	if s.tunnelType == "kcp" {
		logs.Info("server start, the bridge type is %s, the bridge port is %d", s.tunnelType, s.TunnelPort)
		bridgePort := beego.AppConfig.DefaultString("bridge_port", "")
		if bridgePort == "" {
			bridgePort = strconv.Itoa(s.TunnelPort)
		}
		addr := net.JoinHostPort(beego.AppConfig.DefaultString("bridge_ip", ""), bridgePort)
		err := conn.NewKcpListenerAndProcessWithSetter(addr, func(l net.Listener) {
			s.listenerMu.Lock()
			s.listener = l
			s.listenerMu.Unlock()
			s.signalReady(nil)
		}, func(c net.Conn) {
			if s.bridgeTLS.Load() {
				c = crypt.NewTlsServerConn(c)
			}
			s.cliProcess(conn.NewConn(c))
		})
		s.signalReady(err)
		return err
	} else {
		listener, err := connection.GetBridgeListener(s.tunnelType)
		if err != nil {
			logs.Error(err)
			s.signalReady(err)
			return err
		}
		s.listenerMu.Lock()
		s.listener = listener
		s.listenerMu.Unlock()
		s.signalReady(nil)
		conn.Accept(listener, func(c net.Conn) {
			if s.bridgeTLS.Load() {
				c = crypt.NewTlsServerConn(c)
			}
			s.cliProcess(conn.NewConn(c))
		})
	}
	return nil
}

// get health information form client
func (s *Bridge) GetHealthFromClient(id int, c *conn.Conn) {
	for {
		if info, status, err := c.GetHealthInfo(); err != nil {
			break
		} else if !status {
			file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
				v := value.(*file.Tunnel)
				if v.Client != nil && v.Client.Id == id && v.Mode == "tcp" && v.Target != nil && v.Target.HasTarget(info) {
					v.Lock()
					v.HealthRemoveArr, _ = v.Target.RemoveHealthTarget(info, v.HealthRemoveArr)
					v.Unlock()
				}
				return true
			})
			file.GetDb().JsonDb.Hosts.Range(func(key, value interface{}) bool {
				v := value.(*file.Host)
				if v.Client != nil && v.Client.Id == id && v.Target != nil && v.Target.HasTarget(info) {
					v.Lock()
					v.HealthRemoveArr, _ = v.Target.RemoveHealthTarget(info, v.HealthRemoveArr)
					v.Unlock()
				}
				return true
			})
		} else {
			file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
				v := value.(*file.Tunnel)
				if v.Client != nil && v.Client.Id == id && v.Mode == "tcp" && v.Target != nil {
					v.Lock()
					v.HealthRemoveArr, _ = v.Target.RestoreHealthTarget(info, v.HealthRemoveArr)
					v.Unlock()
				}
				return true
			})

			file.GetDb().JsonDb.Hosts.Range(func(key, value interface{}) bool {
				v := value.(*file.Host)
				if v.Client != nil && v.Client.Id == id && v.Target != nil {
					v.Lock()
					v.HealthRemoveArr, _ = v.Target.RestoreHealthTarget(info, v.HealthRemoveArr)
					v.Unlock()
				}
				return true
			})
		}
	}
	s.delClientIfSignal(id, c)
}

// 验证失败，返回错误验证flag，并且关闭连接
func (s *Bridge) verifyError(c *conn.Conn) {
	_, _ = c.Write([]byte(common.VERIFY_EER))
	_ = c.Close()
}

func (s *Bridge) verifySuccess(c *conn.Conn) {
	_, _ = c.Write([]byte(common.VERIFY_SUCCESS))
}

func (s *Bridge) cliProcess(c *conn.Conn) {
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if s.isBridgeIPBlocked(c.Conn.RemoteAddr().String()) {
		logs.Warn("bridge auth rate limit exceeded for %s", c.Conn.RemoteAddr())
		s.verifyError(c)
		return
	}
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
	if _, err := c.Write([]byte(crypt.Md5(version.GetVersion()))); err != nil {
		_ = c.Close()
		return
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	prefix, err := c.GetShortContent(4)
	if err != nil {
		_ = c.Close()
		return
	}
	var id int
	if string(prefix) == common.BRIDGE_CHALLENGE {
		nonce := crypt.GetRandomString(32)
		if _, wErr := c.Write([]byte(nonce)); wErr != nil {
			_ = c.Close()
			return
		}
		resp, rErr := c.GetShortContent(64)
		if rErr != nil {
			_ = c.Close()
			return
		}
		id, err = file.GetDb().GetIdByChallengeResponse(string(resp), nonce, c.Conn.RemoteAddr().String())
	} else {
		allowLegacy := strings.TrimSpace(beego.AppConfig.DefaultString("allow_legacy_vkey_auth", ""))
		if strings.EqualFold(allowLegacy, "false") || allowLegacy == "0" {
			logs.Warn("rejected legacy static vkey auth from %s (allow_legacy_vkey_auth=false)", c.Conn.RemoteAddr())
			s.recordBridgeAuthFail(c.Conn.RemoteAddr().String())
			s.verifyError(c)
			return
		}
		rest, rErr := c.GetShortContent(28)
		if rErr != nil {
			_ = c.Close()
			return
		}
		id, err = file.GetDb().GetIdByVerifyKey(string(prefix)+string(rest), c.Conn.RemoteAddr().String())
	}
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

func (s *Bridge) notifyClientClosed(id int) {
	if file.GetDb().IsPubClient(id) {
		return
	}
	if c, err := file.GetDb().GetClient(id); err == nil {
		select {
		case s.CloseClient <- c.Id:
		case <-s.stopCh:
		case <-time.After(100 * time.Millisecond):
			if c.NoStore {
				_ = file.GetDb().DelClient(c.Id)
			}
		}
	}
}

func (s *Bridge) DelClient(id int) {
	s.clientOpMu.Lock()
	v, ok := s.Client.LoadAndDelete(id)
	s.clientOpMu.Unlock()
	if ok {
		v.(*Client).CloseAll()
		s.notifyClientClosed(id)
	}
}

// IsClientTunnelReady reports whether both signal and mux tunnel connections are active for client id.
func (s *Bridge) IsClientTunnelReady(id int) bool {
	v, ok := s.Client.Load(id)
	if !ok || v == nil {
		return false
	}
	cl := v.(*Client)
	cl.mu.Lock()
	ready := cl.signal != nil && cl.tunnel != nil && !cl.tunnel.IsClosed()
	cl.mu.Unlock()
	return ready
}

// delClientIfSignal deletes client id only if its current signal connection still equals sig,
// preventing an exiting reader goroutine from tearing down a newer reconnected session.
func (s *Bridge) delClientIfSignal(id int, sig *conn.Conn) {
	if sig == nil {
		s.DelClient(id)
		return
	}
	s.clientOpMu.Lock()
	v, ok := s.Client.Load(id)
	if !ok {
		s.clientOpMu.Unlock()
		return
	}
	cl := v.(*Client)
	cl.mu.Lock()
	same := cl.signal == sig
	cl.mu.Unlock()
	if !same {
		s.clientOpMu.Unlock()
		return
	}
	s.Client.Delete(id)
	s.clientOpMu.Unlock()
	cl.CloseAll()
	s.notifyClientClosed(id)
}

// use different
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
		s.clientOpMu.Lock()
		if s.closed {
			s.clientOpMu.Unlock()
			_ = c.Close()
			return
		}
		var oldSig *conn.Conn
		var oldClient *Client
		if v, loaded := s.Client.LoadOrStore(id, NewClient(nil, nil, c, vs)); loaded {
			cl := v.(*Client)
			oldClient = cl
			cl.mu.Lock()
			oldSig = cl.signal
			cl.signal = c
			cl.Version = vs
			cl.retryTime = 0
			cl.mu.Unlock()
		}
		s.wg.Add(1)
		s.clientOpMu.Unlock()
		if oldSig != nil {
			oldClient.sigWriteMu.Lock()
			_, _ = oldSig.WriteClose()
			oldClient.sigWriteMu.Unlock()
			_ = oldSig.Close()
		}
		go func() {
			defer s.wg.Done()
			s.GetHealthFromClient(id, c)
		}()
		logs.Info("clientId %d connection succeeded, address:%s ", id, c.Conn.RemoteAddr())
	case common.WORK_CHAN:
		if isPub {
			_ = c.Close()
			return
		}
		muxConn := nps_mux.NewMux(c.Conn, s.tunnelType, s.disconnectTime)
		s.clientOpMu.Lock()
		if s.closed {
			s.clientOpMu.Unlock()
			_ = muxConn.Close()
			return
		}
		var oldMux *nps_mux.Mux
		if v, loaded := s.Client.LoadOrStore(id, NewClient(muxConn, nil, nil, vs)); loaded {
			cl := v.(*Client)
			cl.mu.Lock()
			oldMux = cl.tunnel
			cl.tunnel = muxConn
			cl.retryTime = 0
			cl.mu.Unlock()
		}
		s.clientOpMu.Unlock()
		if oldMux != nil {
			_ = oldMux.Close()
		}
	case common.WORK_CONFIG:
		client, err := file.GetDb().GetClient(id)
		if err != nil || (!isPub && !client.ConfigConnAllow) {
			_ = c.Close()
			return
		}
		s.clientOpMu.Lock()
		if s.closed {
			s.clientOpMu.Unlock()
			_ = c.Close()
			return
		}
		s.wg.Add(1)
		s.clientOpMu.Unlock()
		_ = binary.Write(c, binary.LittleEndian, isPub)
		c.SetAlive(s.tunnelType)
		go func() {
			defer s.wg.Done()
			done := make(chan struct{})
			defer close(done)
			go func() {
				select {
				case <-s.stopCh:
					_ = c.Close()
				case <-done:
				}
			}()
			s.getConfig(c, isPub, client)
		}()
		return
	case common.WORK_REGISTER:
		if isPub {
			_ = c.Close()
			return
		}
		s.clientOpMu.Lock()
		if s.closed {
			s.clientOpMu.Unlock()
			_ = c.Close()
			return
		}
		s.wg.Add(1)
		s.clientOpMu.Unlock()
		go func() {
			defer s.wg.Done()
			done := make(chan struct{})
			defer close(done)
			go func() {
				select {
				case <-s.stopCh:
					_ = c.Close()
				case <-done:
				}
			}()
			s.register(c)
		}()
		return
	case common.WORK_SECRET, common.WORK_SECRET_CRYPT:
		if s.isSecretIPBlocked(c.Conn.RemoteAddr().String()) {
			_ = c.Close()
			return
		}
		if b, err := c.GetShortContent(32); err == nil {
			t := file.GetDb().GetTaskByMd5Password(string(b))
			var taskClient *file.Client
			var taskStatus bool
			var taskMode string
			if t != nil {
				t.RLock()
				taskClient = t.Client
				taskStatus = t.Status
				taskMode = t.Mode
				t.RUnlock()
			}
			if t == nil || taskClient == nil || !taskStatus || (taskMode != "secret" && taskMode != "p2p") {
				s.recordSecretAuthFail(c.Conn.RemoteAddr().String())
				_ = c.Close()
				return
			}
			s.clearSecretAuthFail(c.Conn.RemoteAddr().String())
			c.SetAlive(s.tunnelType)
			sec := conn.NewSecret(string(b), c)
			sec.Crypt = typeVal == common.WORK_SECRET_CRYPT
			select {
			case s.SecretChan <- sec:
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
		if isPub {
			_ = c.Close()
			return
		}
		muxConn := nps_mux.NewMux(c.Conn, s.tunnelType, s.disconnectTime)
		s.clientOpMu.Lock()
		if s.closed {
			s.clientOpMu.Unlock()
			_ = muxConn.Close()
			return
		}
		var oldFile *nps_mux.Mux
		if v, loaded := s.Client.LoadOrStore(id, NewClient(nil, muxConn, nil, vs)); loaded {
			cl := v.(*Client)
			cl.mu.Lock()
			oldFile = cl.file
			cl.file = muxConn
			cl.mu.Unlock()
		}
		s.clientOpMu.Unlock()
		if oldFile != nil {
			_ = oldFile.Close()
		}
	case common.WORK_P2P, common.WORK_P2P_CRYPT:
		defer c.Close()
		if s.isSecretIPBlocked(c.Conn.RemoteAddr().String()) {
			return
		}
		if b, err := c.GetShortContent(32); err != nil {
			logs.Error("p2p error,", err.Error())
		} else {
			t := file.GetDb().GetTaskByMd5Password(string(b))
			var taskClient *file.Client
			var taskStatus bool
			var taskMode string
			var taskTarget *file.Target
			if t != nil {
				t.RLock()
				taskClient = t.Client
				taskStatus = t.Status
				taskMode = t.Mode
				taskTarget = t.Target
				t.RUnlock()
			}
			if t == nil || taskClient == nil || !taskStatus || taskMode != "p2p" {
				s.recordSecretAuthFail(c.Conn.RemoteAddr().String())
				logs.Error("p2p error, failed to match the key successfully")
			} else {
				s.clearSecretAuthFail(c.Conn.RemoteAddr().String())
				if v, ok := s.Client.Load(taskClient.Id); !ok {
					return
				} else {
					cl := v.(*Client)
					cl.mu.Lock()
					sig := cl.signal
					cl.mu.Unlock()
					if sig == nil {
						return
					}
					taskCrypt, _ := taskClient.SnapshotConfig()
					useCrypt := taskCrypt || typeVal == common.WORK_P2P_CRYPT
					meta := buildP2PSessionMeta(taskTarget, useCrypt)
					providerMetaBytes, _ := json.Marshal(meta)
					visitorMetaBytes, _ := json.Marshal(conn.P2PSessionMeta{
						Crypt: meta.Crypt,
						Nonce: meta.Nonce,
					})
					svrAddr := net.JoinHostPort(beego.AppConfig.DefaultString("p2p_ip", ""), beego.AppConfig.DefaultString("p2p_port", ""))
					cl.sigWriteMu.Lock()
					_, _ = sig.Write([]byte(common.NEW_UDP_CONN_V2))
					_ = sig.WriteLenContent([]byte(svrAddr))
					_ = sig.WriteLenContent(b)
					_ = sig.WriteLenContent(providerMetaBytes)
					cl.sigWriteMu.Unlock()
					_ = c.WriteLenContent([]byte(svrAddr))
					_ = c.WriteLenContent(visitorMetaBytes)
				}
			}
		}
		return
	default:
		_ = c.Close()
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

func buildP2PSessionMeta(taskTarget *file.Target, useCrypt bool) conn.P2PSessionMeta {
	meta := conn.P2PSessionMeta{
		Crypt: useCrypt,
		Nonce: crypt.GetRandomString(16),
	}
	if allowAny, err := beego.AppConfig.Bool("p2p_allow_any_target"); err == nil && allowAny {
		meta.AllowAnyTarget = true
	}
	if allowUDP5, err := beego.AppConfig.Bool("p2p_allow_udp5"); err == nil && allowUDP5 {
		meta.AllowUDP5 = true
	}
	if taskTarget != nil {
		taskTarget.RLock()
		raw := taskTarget.TargetStr
		taskTarget.RUnlock()
		for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if line == "*" {
				meta.AllowAnyTarget = true
				if _, err := beego.AppConfig.Bool("p2p_allow_udp5"); err != nil {
					meta.AllowUDP5 = true
				}
				continue
			}
			meta.Targets = append(meta.Targets, common.FormatAddress(line))
		}
	}
	return meta
}

func (s *Bridge) SendLinkInfo(clientId int, link *conn.Link, t *file.Tunnel) (target net.Conn, err error) {
	if s.ipVerify {
		ip := common.GetIpByAddr(link.RemoteAddr)
		if v, ok := s.Register.Load(ip); !ok {
			return nil, fmt.Errorf("The ip %s is not in the validation list", ip)
		} else if !v.(time.Time).After(time.Now()) {
			return nil, fmt.Errorf("The validity of the ip %s has expired", ip)
		}
	}
	if link.LocalProxy {
		timeout := link.Option.Timeout
		if timeout <= 0 {
			timeout = 5 * time.Second
		}
		dialNet := common.CONN_TCP
		if link.ConnType == common.CONN_UDP {
			dialNet = common.CONN_UDP
		}
		// LocalProxy dials the backend directly from NPS without mux/TLS/Snappy framing.
		link.Crypt = false
		link.Compress = false
		allowSpec := beego.AppConfig.DefaultString("local_proxy_allow_cidrs", "")
		blockSpec := beego.AppConfig.DefaultString("local_proxy_block_cidrs", "")
		target, err = common.DialLocalProxy(dialNet, link.Host, timeout, allowSpec, blockSpec)
		return
	}
	if v, ok := s.Client.Load(clientId); ok {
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

const (
	maxConfigSessionItems = 100
	maxConfigClients      = 5000
)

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
					v.RLock()
					if v.Client != nil && v.Client.Id == id {
						str += v.Remark + common.CONN_DATA_SEQ
					}
					v.RUnlock()
					return true
				})
				file.GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
					v := value.(*file.Tunnel)
					v.RLock()
					if _, ok := s.runList.Load(v.Id); ok && v.Client != nil && v.Client.Id == id {
						str += v.Remark + common.CONN_DATA_SEQ
					}
					v.RUnlock()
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
			if common.GeSynctMapLen(&file.GetDb().JsonDb.Clients) >= maxConfigClients {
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
			if client.WebUserName != "" && (len(client.WebUserName) > 64 || client.WebUserName == adminUser || client.WebUserName == "user" || strings.TrimSpace(client.WebUserName) == "") {
				fail = true
				_ = c.WriteAddFail()
				break loop
			}
			if client.WebPassword != "" {
				if len(client.WebPassword) > 72 {
					fail = true
					_ = c.WriteAddFail()
					break loop
				}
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
			s.clientOpMu.Lock()
			s.Client.LoadOrStore(client.Id, NewClient(nil, nil, nil, ""))
			s.clientOpMu.Unlock()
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
			if !allowLocalProxy || isPub {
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
				if err := file.GetDb().NewHostWithQuota(h); err != nil {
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
			if !allowLocalProxy || isPub {
				t.Target.LocalProxy = false
			}
			if !allowMultiIP {
				t.ServerIp = ""
			} else {
				t.ServerIp = strings.TrimSpace(t.ServerIp)
				if t.ServerIp != "" && net.ParseIP(t.ServerIp) == nil {
					fail = true
					_ = c.WriteAddFail()
					break loop
				}
			}
			ports := common.GetPorts(t.Ports)
			targets := common.GetPorts(t.Target.TargetStr)
			if len(ports) > 1 && (t.Mode == "tcp" || t.Mode == "udp") && (len(ports) != len(targets)) {
				fail = true
				_ = c.WriteAddFail()
				break loop
			} else if t.Mode == "secret" || t.Mode == "p2p" {
				ports = []int{0}
			}
			if len(ports) == 0 || addedItems+len(ports) > maxConfigSessionItems {
				fail = true
				_ = c.WriteAddFail()
				break loop
			}
			for i := 0; i < len(ports); i++ {
				maxTun := client.GetMaxTunnelNum()
				if maxTun != 0 && (client.GetTunnelNum()+client.GetHostNum()) >= maxTun {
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
					if err := file.GetDb().NewTaskWithQuota(tl); err != nil {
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
