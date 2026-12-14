package client

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"math"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/config"
	"github.com/Ning0v0/NPS_Rebuild/lib/conn"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
	"github.com/Ning0v0/NPS_Rebuild/lib/version"
	"github.com/beego/beego/v2/core/logs"
	kcp "github.com/xtaci/kcp-go/v5"
	"golang.org/x/net/proxy"
)

func GetTaskStatus(path string) {
	cnf, err := config.NewConfig(path)
	if err != nil {
		log.Fatalln(err)
	}
	c, err := NewConn(cnf.CommonConfig.Tp, cnf.CommonConfig.VKey, cnf.CommonConfig.Server, common.WORK_CONFIG, cnf.CommonConfig.ProxyUrl)
	if err != nil {
		log.Fatalln(err)
	}
	if _, err := c.Write([]byte(common.WORK_STATUS)); err != nil {
		log.Fatalln(err)
	}
	//read now vKey and write to server
	if f, err := common.ReadAllFromFile(common.GetVkeyFilePath()); err != nil {
		log.Fatalln(err)
	} else if _, err := c.Write([]byte(crypt.Md5(string(f)))); err != nil {
		log.Fatalln(err)
	}
	var isPub bool
	if err := binary.Read(c, binary.LittleEndian, &isPub); err != nil {
		log.Fatalln(err)
	}
	if l, err := c.GetLen(); err != nil {
		log.Fatalln(err)
	} else if b, err := c.GetShortContent(l); err != nil {
		log.Fatalln(err)
	} else {
		arr := strings.Split(string(b), common.CONN_DATA_SEQ)
		for _, v := range cnf.Hosts {
			if common.InStrArr(arr, v.Remark) {
				log.Println(v.Remark, "ok")
			} else {
				log.Println(v.Remark, "not running")
			}
		}
		for _, v := range cnf.Tasks {
			ports := common.GetPorts(v.Ports)
			if v.Mode == "secret" || v.Mode == "p2p" {
				ports = []int{0}
			}
			for _, vv := range ports {
				var remark string
				if len(ports) > 1 {
					remark = v.Remark + "_" + strconv.Itoa(vv)
				} else {
					remark = v.Remark
				}
				if common.InStrArr(arr, remark) {
					log.Println(remark, "ok")
				} else {
					log.Println(remark, "not running")
				}
			}
		}
	}
	os.Exit(0)
}

var errAdd = errors.New("The server returned an error, which port or host may have been occupied or not allowed to open.")

var bridgeTLSEnabled atomic.Bool

// SetBridgeTLS enables or disables TLS transport wrapping on client-to-bridge connections.
func SetBridgeTLS(enabled bool) {
	bridgeTLSEnabled.Store(enabled)
}

// IsBridgeTLS reports whether client-to-bridge control/tunnel transport uses TLS.
func IsBridgeTLS() bool {
	return bridgeTLSEnabled.Load()
}

func StartFromFile(path string) {
	first := true
	cnf, err := config.NewConfig(path)
	if err != nil {
		logs.Error("Config file %s loading error: %v", path, err)
		os.Exit(1)
	}
	if cnf.CommonConfig == nil {
		logs.Error("Config file %s missing [common] section", path)
		os.Exit(1)
	}
	if cnf.CommonConfig.BridgeTLS {
		SetBridgeTLS(true)
	}
	if !crypt.IsClientTlsVerifyEnabled() && cnf.CommonConfig.TlsCAFile != "" {
		srvName := crypt.EffectiveTLSServerName(cnf.CommonConfig.TlsServerName, cnf.CommonConfig.Server)
		if err := crypt.InitClientTls(cnf.CommonConfig.TlsCAFile, srvName); err != nil {
			logs.Error("Config file %s TLS CA error: %v", path, err)
			os.Exit(1)
		}
		logs.Info("strict server TLS certificate verification enabled using CA %s", cnf.CommonConfig.TlsCAFile)
	}
	if cnf.CommonConfig.TlsCertFingerprint != "" {
		if err := crypt.InitClientTlsFingerprint(cnf.CommonConfig.TlsCertFingerprint); err != nil {
			logs.Error("Config file %s TLS fingerprint error: %v", path, err)
			os.Exit(1)
		}
		logs.Info("server TLS certificate SHA-256 fingerprint pinning enabled")
	}
	useCrypt := cnf.CommonConfig.Client != nil && cnf.CommonConfig.Client.Cnf != nil && cnf.CommonConfig.Client.Cnf.Crypt
	if (useCrypt || IsBridgeTLS()) && !crypt.IsClientTlsVerifyEnabled() {
		logs.Warn("SECURITY WARNING: crypt=true or bridge_tls=true is running without strict server TLS verification; configure tls_ca or tls_cert_fingerprint to prevent MITM attacks")
	}
	logs.Info("Loading configuration file %s successfully", path)

re:
	if first || cnf.CommonConfig.AutoReconnection {
		if !first {
			logs.Info("Reconnecting...")
			time.Sleep(time.Second * 5)
		}
	} else {
		return
	}
	first = false
	c, err := NewConn(cnf.CommonConfig.Tp, cnf.CommonConfig.VKey, cnf.CommonConfig.Server, common.WORK_CONFIG, cnf.CommonConfig.ProxyUrl)
	if err != nil {
		logs.Error(err)
		goto re
	}
	var isPub bool
	if err := binary.Read(c, binary.LittleEndian, &isPub); err != nil {
		_ = c.Close()
		logs.Error(err)
		goto re
	}

	// get tmp password
	var b []byte
	vkey := cnf.CommonConfig.VKey
	if isPub {
		// send global configuration to server and get status of config setting
		if _, err := c.SendInfo(cnf.CommonConfig.Client, common.NEW_CONF); err != nil {
			_ = c.Close()
			logs.Error(err)
			goto re
		}
		if !c.GetAddStatus() {
			_ = c.Close()
			logs.Error("the web_user may have been occupied!")
			goto re
		}

		if b, err = c.GetShortContent(16); err != nil {
			_ = c.Close()
			logs.Error(err)
			goto re
		}
		vkey = string(b)
	}
	_ = os.WriteFile(common.GetVkeyFilePath(), []byte(vkey), 0600)

	//send hosts to server
	for _, v := range cnf.Hosts {
		if _, err := c.SendInfo(v, common.NEW_HOST); err != nil {
			_ = c.Close()
			logs.Error(err)
			goto re
		}
		if !c.GetAddStatus() {
			_ = c.Close()
			logs.Error(errAdd, v.Host)
			goto re
		}
	}

	//send  task to server
	var fileTasks []*file.Tunnel
	for _, v := range cnf.Tasks {
		if _, err := c.SendInfo(v, common.NEW_TASK); err != nil {
			_ = c.Close()
			CloseLocalServer()
			logs.Error(err)
			goto re
		}
		if !c.GetAddStatus() {
			_ = c.Close()
			CloseLocalServer()
			logs.Error(errAdd, v.Ports, v.Remark)
			goto re
		}
		if v.Mode == "file" {
			fileTasks = append(fileTasks, v)
		}
	}
	for _, v := range fileTasks {
		//start local file server only after all tasks are accepted
		go startLocalFileServer(cnf.CommonConfig, v, vkey)
	}

	//create local server secret or p2p
	for _, v := range cnf.LocalServer {
		go StartLocalServer(v, cnf.CommonConfig)
	}

	_ = c.Close()
	if cnf.CommonConfig.Client.WebUserName == "" || cnf.CommonConfig.Client.WebPassword == "" {
		logs.Notice("web access login username:user (password configured via vkey)")
	} else {
		logs.Notice("web access login username:%s (password configured)", cnf.CommonConfig.Client.WebUserName)
	}
	NewRPClient(cnf.CommonConfig.Server, vkey, cnf.CommonConfig.Tp, cnf.CommonConfig.ProxyUrl, cnf, cnf.CommonConfig.DisconnectTime).Start()
	CloseLocalServer()
	goto re
}

// Create a new connection with the server and verify it
func NewConn(tp string, vkey string, server string, connType string, proxyUrl string) (*conn.Conn, error) {
	var err error
	var connection net.Conn
	var sess *kcp.UDPSession
	if tp == "tcp" {
		if proxyUrl != "" {
			u, er := url.Parse(proxyUrl)
			if er != nil {
				return nil, er
			}
			switch u.Scheme {
			case "socks5":
				n, er := proxy.FromURL(u, nil)
				if er != nil {
					return nil, er
				}
				connection, err = n.Dial("tcp", server)
			default:
				connection, err = NewHttpProxyConn(u, server)
			}
		} else {
			connection, err = net.DialTimeout("tcp", server, 10*time.Second)
		}
	} else {
		sess, err = kcp.DialWithOptions(server, nil, 10, 3)
		if err == nil {
			conn.SetUdpSession(sess)
			connection = sess
		}
	}
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = connection.Close()
		}
	}()
	_ = connection.SetDeadline(time.Now().Add(time.Second * 10))
	if IsBridgeTLS() {
		connection = crypt.NewTlsClientConn(connection)
	}
	c := conn.NewConn(connection)
	if _, err := c.Write([]byte(common.CONN_TEST)); err != nil {
		return nil, err
	}
	if err := c.WriteLenContent([]byte(version.GetVersion())); err != nil {
		return nil, err
	}
	if err := c.WriteLenContent([]byte(version.VERSION)); err != nil {
		return nil, err
	}
	b, err := c.GetShortContent(32)
	if err != nil {
		logs.Error(err)
		return nil, err
	}
	if crypt.Md5(version.GetVersion()) != string(b) {
		logs.Error("The client does not match the server version. The current core version of the client is", version.GetVersion())
		return nil, errors.New("client core version does not match server")
	}
	if _, err := c.Write([]byte(common.BRIDGE_CHALLENGE)); err != nil {
		return nil, err
	}
	nonce, err := c.GetShortContent(32)
	if err != nil {
		return nil, err
	}
	chalResp := crypt.HmacSha256(common.Getverifyval(vkey), string(nonce))
	if _, err := c.Write([]byte(chalResp)); err != nil {
		return nil, err
	}
	if s, err := c.ReadFlag(); err != nil {
		return nil, err
	} else if s == common.VERIFY_EER {
		return nil, fmt.Errorf("validation key %s incorrect", vkey)
	}
	if _, err := c.Write([]byte(connType)); err != nil {
		return nil, err
	}
	_ = connection.SetDeadline(time.Time{})
	c.SetAlive(tp)
	ok = true
	return c, nil
}

// http proxy connection
func NewHttpProxyConn(u *url.URL, remoteAddr string) (net.Conn, error) {
	req, err := http.NewRequest("CONNECT", "http://"+remoteAddr, nil)
	if err != nil {
		return nil, err
	}
	if u.User != nil {
		password, _ := u.User.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+basicAuth(strings.Trim(u.User.Username(), " "), password))
		req.Header.Set("Authorization", "Basic "+basicAuth(strings.Trim(u.User.Username(), " "), password))
	}
	// we make a http proxy request
	proxyConn, err := net.DialTimeout("tcp", u.Host, 10*time.Second)
	if err != nil {
		return nil, err
	}
	if err := req.Write(proxyConn); err != nil {
		_ = proxyConn.Close()
		return nil, err
	}
	res, err := http.ReadResponse(bufio.NewReader(proxyConn), req)
	if err != nil {
		_ = proxyConn.Close()
		return nil, err
	}
	_ = res.Body.Close()
	if res.StatusCode != 200 {
		_ = proxyConn.Close()
		return nil, errors.New("Proxy error " + res.Status)
	}
	return proxyConn, nil
}

// get a basic auth string
func basicAuth(username, password string) string {
	auth := username + ":" + password
	return base64.StdEncoding.EncodeToString([]byte(auth))
}

const p2pPacketSkewSeconds = 30

func buildP2PPacket(flag, md5Password, sessionNonce string, ts int64) []byte {
	tsStr := strconv.FormatInt(ts, 10)
	mac := crypt.HmacSha256(md5Password, flag+"|"+tsStr+"|"+sessionNonce)
	return []byte(flag + "|" + tsStr + "|" + mac)
}

func verifyP2PPacket(pkt []byte, md5Password, sessionNonce string, now time.Time) (string, bool) {
	parts := strings.Split(string(pkt), "|")
	if len(parts) != 3 {
		return "", false
	}
	flag := parts[0]
	switch flag {
	case common.WORK_P2P_CONNECT, common.WORK_P2P_SUCCESS, common.WORK_P2P_END:
	default:
		return "", false
	}
	ts, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return "", false
	}
	diff := now.Unix() - ts
	if diff < -p2pPacketSkewSeconds || diff > p2pPacketSkewSeconds {
		return "", false
	}
	expected := crypt.HmacSha256(md5Password, flag+"|"+parts[1]+"|"+sessionNonce)
	if !crypt.ConstantTimeEqual(expected, strings.ToLower(parts[2])) {
		return "", false
	}
	return flag, true
}

func deriveP2PKCPKey(md5Password, sessionNonce string) []byte {
	sum := sha256.Sum256([]byte("nps-p2p-kcp|" + md5Password + "|" + sessionNonce))
	return sum[:]
}

func getRemoteAddressFromServer(rAddr string, localConn *net.UDPConn, md5Password, role string, add int) error {
	rAddr, err := getNextAddr(rAddr, add)
	if err != nil {
		logs.Error(err)
		return err
	}
	addr, err := net.ResolveUDPAddr("udp", rAddr)
	if err != nil {
		return err
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	mac := crypt.HmacSha256(md5Password, role+"|"+ts)
	if _, err := localConn.WriteTo(common.GetWriteStr(md5Password, role, ts, mac), addr); err != nil {
		return err
	}
	return nil
}

func handleP2PUdp(localAddr, rAddr, md5Password, role string) (remoteAddress string, c net.PacketConn, err error) {
	return handleP2PUdpWithNonce(localAddr, rAddr, md5Password, role, "")
}

func handleP2PUdpWithNonce(localAddr, rAddr, md5Password, role, sessionNonce string) (remoteAddress string, c net.PacketConn, err error) {
	localConn, err := newUdpConnByAddr(localAddr)
	if err != nil {
		return
	}
	if err = getRemoteAddressFromServer(rAddr, localConn, md5Password, role, 0); err != nil {
		_ = localConn.Close()
		logs.Error(err)
		return
	}
	if err = getRemoteAddressFromServer(rAddr, localConn, md5Password, role, 1); err != nil {
		_ = localConn.Close()
		logs.Error(err)
		return
	}
	if err = getRemoteAddressFromServer(rAddr, localConn, md5Password, role, 2); err != nil {
		_ = localConn.Close()
		logs.Error(err)
		return
	}
	var remoteAddr1, remoteAddr2, remoteAddr3 string
	rAddr2, _ := getNextAddr(rAddr, 1)
	rAddr3, _ := getNextAddr(rAddr, 2)
	udpAddr1, err1 := net.ResolveUDPAddr("udp", rAddr)
	udpAddr2, err2 := net.ResolveUDPAddr("udp", rAddr2)
	udpAddr3, err3 := net.ResolveUDPAddr("udp", rAddr3)
	_ = localConn.SetReadDeadline(time.Now().Add(15 * time.Second))
	for {
		buf := make([]byte, 1024)
		if n, addr, er := localConn.ReadFromUDP(buf); er != nil {
			_ = localConn.Close()
			err = er
			return
		} else {
			switch {
			case err1 == nil && udpAddrEqual(addr, udpAddr1) || addr.String() == rAddr:
				remoteAddr1 = string(buf[:n])
			case err2 == nil && udpAddrEqual(addr, udpAddr2) || addr.String() == rAddr2:
				remoteAddr2 = string(buf[:n])
			case err3 == nil && udpAddrEqual(addr, udpAddr3) || addr.String() == rAddr3:
				remoteAddr3 = string(buf[:n])
			}
		}
		if remoteAddr1 != "" && remoteAddr2 != "" && remoteAddr3 != "" {
			break
		}
	}
	_ = localConn.SetReadDeadline(time.Time{})
	if remoteAddress, err = sendP2PTestMsg(localConn, remoteAddr1, remoteAddr2, remoteAddr3, md5Password, sessionNonce); err != nil {
		return
	}
	c, err = newUdpConnByAddr(localAddr)
	return
}

func udpAddrEqual(a, b *net.UDPAddr) bool {
	return a != nil && b != nil && a.Port == b.Port && a.IP.Equal(b.IP)
}

func sendP2PTestMsg(localConn *net.UDPConn, remoteAddr1, remoteAddr2, remoteAddr3, md5Password, sessionNonce string) (string, error) {
	logs.Trace(remoteAddr3, remoteAddr2, remoteAddr1)
	defer localConn.Close()
	doneCh := make(chan struct{})
	defer close(doneCh)
	interval, err := getAddrInterval(remoteAddr1, remoteAddr2, remoteAddr3)
	if err != nil {
		return "", err
	}
	go func() {
		addr, err := getNextAddr(remoteAddr3, interval)
		if err != nil {
			return
		}
		remoteUdpAddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			return
		}
		logs.Trace("try send test packet to target %s", addr)
		ticker := time.NewTicker(time.Millisecond * 500)
		defer ticker.Stop()
		for {
			select {
			case <-doneCh:
				return
			case <-ticker.C:
				pkt := buildP2PPacket(common.WORK_P2P_CONNECT, md5Password, sessionNonce, time.Now().Unix())
				if _, err := localConn.WriteTo(pkt, remoteUdpAddr); err != nil {
					return
				}
			}
		}
	}()
	if interval != 0 {
		ip := common.GetIpByAddr(remoteAddr2)
		go func() {
			ports := getRandomPortArr(common.GetPortByAddr(remoteAddr3), common.GetPortByAddr(remoteAddr3)+interval*50)
			for i := 0; i < len(ports) && i <= 50; i++ {
				go func(port int) {
					trueAddress := net.JoinHostPort(ip, strconv.Itoa(port))
					logs.Trace("try send test packet to target %s", trueAddress)
					remoteUdpAddr, err := net.ResolveUDPAddr("udp", trueAddress)
					if err != nil {
						return
					}
					ticker := time.NewTicker(time.Second * 2)
					defer ticker.Stop()
					for {
						select {
						case <-doneCh:
							return
						case <-ticker.C:
							pkt := buildP2PPacket(common.WORK_P2P_CONNECT, md5Password, sessionNonce, time.Now().Unix())
							if _, err := localConn.WriteTo(pkt, remoteUdpAddr); err != nil {
								return
							}
						}
					}
				}(ports[i])
				select {
				case <-doneCh:
					return
				case <-time.After(time.Millisecond * 10):
				}
			}
		}()
	}

	buf := make([]byte, 256)
	for {
		localConn.SetReadDeadline(time.Now().Add(time.Second * 10))
		n, addr, err := localConn.ReadFromUDP(buf)
		localConn.SetReadDeadline(time.Time{})
		if err != nil {
			break
		}
		flag, ok := verifyP2PPacket(buf[:n], md5Password, sessionNonce, time.Now())
		if !ok {
			continue
		}
		switch flag {
		case common.WORK_P2P_SUCCESS:
			pkt := buildP2PPacket(common.WORK_P2P_END, md5Password, sessionNonce, time.Now().Unix())
			for i := 20; i > 0; i-- {
				if _, err = localConn.WriteTo(pkt, addr); err != nil {
					return "", err
				}
			}
			return addr.String(), nil
		case common.WORK_P2P_END:
			logs.Trace("Remotely Address %s Reply Packet Successfully Received", addr.String())
			return addr.String(), nil
		case common.WORK_P2P_CONNECT:
			peerAddr := addr
			go func() {
				for i := 20; i > 0; i-- {
					logs.Trace("try send receive success packet to target %s", peerAddr.String())
					pkt := buildP2PPacket(common.WORK_P2P_SUCCESS, md5Password, sessionNonce, time.Now().Unix())
					if _, wErr := localConn.WriteTo(pkt, peerAddr); wErr != nil {
						return
					}
					select {
					case <-doneCh:
						return
					case <-time.After(time.Second):
					}
				}
			}()
		default:
			continue
		}
	}
	return "", errors.New("connect to the target failed, maybe the nat type is not support p2p")
}

func newUdpConnByAddr(addr string) (*net.UDPConn, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, err
	}
	return udpConn, nil
}

func getNextAddr(addr string, n int) (string, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("the format of %s incorrect: %w", addr, err)
	}
	p, err := strconv.Atoi(portStr)
	if err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(p+n)), nil
}

func getAddrInterval(addr1, addr2, addr3 string) (int, error) {
	_, port1, err := net.SplitHostPort(addr1)
	if err != nil {
		return 0, fmt.Errorf("the format of %s incorrect", addr1)
	}
	_, port2, err := net.SplitHostPort(addr2)
	if err != nil {
		return 0, fmt.Errorf("the format of %s incorrect", addr2)
	}
	_, port3, err := net.SplitHostPort(addr3)
	if err != nil {
		return 0, fmt.Errorf("the format of %s incorrect", addr3)
	}
	p1, err := strconv.Atoi(port1)
	if err != nil {
		return 0, err
	}
	p2, err := strconv.Atoi(port2)
	if err != nil {
		return 0, err
	}
	p3, err := strconv.Atoi(port3)
	if err != nil {
		return 0, err
	}
	interVal := int(math.Floor(math.Min(math.Abs(float64(p3-p2)), math.Abs(float64(p2-p1)))))
	if p3-p1 < 0 {
		return -interVal, nil
	}
	return interVal, nil
}

func getRandomPortArr(min, max int) []int {
	if min > max {
		min, max = max, min
	}
	if min < 1 {
		min = 1
	}
	if max > 65535 {
		max = 65535
	}
	if min > max {
		return nil
	}
	addrAddr := make([]int, max-min+1)
	for i := min; i <= max; i++ {
		addrAddr[max-i] = i
	}
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	var r, temp int
	for i := max - min; i > 0; i-- {
		r = rng.Int() % i
		temp = addrAddr[i]
		addrAddr[i] = addrAddr[r]
		addrAddr[r] = temp
	}
	return addrAddr
}
