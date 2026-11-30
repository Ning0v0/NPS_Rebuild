package common

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/version"
)

// GetHostByName resolves a hostname to an IPv4 address (falling back to IPv6 if no IPv4 exists).
func GetHostByName(hostname string) string {
	if !DomainCheck(hostname) {
		return hostname
	}
	ips, _ := net.LookupIP(hostname)
	if len(ips) > 0 {
		for _, v := range ips {
			if v.To4() != nil {
				return v.String()
			}
		}
		return ips[0].String()
	}
	return ""
}

var (
	domainCheckRe = regexp.MustCompile(`^(https?://)?([a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+([a-zA-Z]{2,63}|xn--[a-zA-Z0-9\-]{2,59})(/)?$`)
	extWordRe     = regexp.MustCompile(`(\w+)`)
)

// DomainCheck validates a hostname/domain including modern TLDs and punycode.
func DomainCheck(domain string) bool {
	if net.ParseIP(strings.Trim(domain, "[]")) != nil {
		return false
	}
	return domainCheckRe.MatchString(domain)
}

func checkBasicHeader(headerVal, user, passwd string) bool {
	s := strings.SplitN(strings.TrimSpace(headerVal), " ", 2)
	if len(s) != 2 || !strings.EqualFold(s[0], "Basic") {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s[1]))
	if err != nil {
		return false
	}
	pair := strings.SplitN(string(b), ":", 2)
	if len(pair) != 2 {
		return false
	}
	return crypt.ConstantTimeEqual(pair[0], user) && crypt.ConstantTimeEqual(pair[1], passwd)
}

// CheckAuth verifies HTTP Basic authentication via Authorization or Proxy-Authorization.
// If Authorization uses another scheme (e.g. Bearer), it falls back to Proxy-Authorization.
func CheckAuth(r *http.Request, user, passwd string) bool {
	if checkBasicHeader(r.Header.Get("Authorization"), user, passwd) {
		return true
	}
	return checkBasicHeader(r.Header.Get("Proxy-Authorization"), user, passwd)
}

//get bool by str
func GetBoolByStr(s string) bool {
	switch s {
	case "1", "true":
		return true
	}
	return false
}

//get str by bool
func GetStrByBool(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

//int
func GetIntNoErrByStr(str string) int {
	i, _ := strconv.Atoi(strings.TrimSpace(str))
	return i
}

//Get verify value
func Getverifyval(vkey string) string {
	return crypt.Md5(vkey)
}

func sanitizeHeaderToken(s string) string {
	return strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(s))
}

func isValidHeaderName(name string) bool {
	if name == "" {
		return false
	}
	if strings.EqualFold(name, "Content-Length") || strings.EqualFold(name, "Transfer-Encoding") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= 0x20 || c >= 0x7f || strings.ContainsRune("()<>@,;:\\\"/[]?={}", rune(c)) {
			return false
		}
	}
	return true
}

// ChangeHostAndHeader applies custom host/header overrides and optional forwarding headers (IPv4/IPv6 & CRLF safe).
func ChangeHostAndHeader(r *http.Request, host string, header string, addr string, addOrigin bool) {
	if cleanHost := sanitizeHeaderToken(host); cleanHost != "" {
		r.Host = cleanHost
	}
	if header != "" {
		for _, v := range strings.Split(header, "\n") {
			hd := strings.SplitN(v, ":", 2)
			if len(hd) == 2 {
				k := sanitizeHeaderToken(hd[0])
				val := sanitizeHeaderToken(hd[1])
				if isValidHeaderName(k) {
					r.Header.Set(k, val)
				}
			}
		}
	}
	clientIP := GetIpByAddr(addr)
	if addOrigin && clientIP != "" {
		xff := clientIP
		if prior, ok := r.Header["X-Forwarded-For"]; ok && len(prior) > 0 {
			xff = sanitizeHeaderToken(strings.Join(prior, ", ")) + ", " + clientIP
		}
		r.Header.Set("X-Forwarded-For", xff)
		r.Header.Set("X-Real-IP", clientIP)
	}
}

//Read file content by file path
func ReadAllFromFile(filePath string) ([]byte, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// FileExists reports whether the named file or directory exists and is accessible.
func FileExists(name string) bool {
	if name == "" {
		return false
	}
	_, err := os.Stat(name)
	return err == nil
}

//Judge whether the TCP port can open normally
func TestTcpPort(port int) bool {
	l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("0.0.0.0"), Port: port})
	defer func() {
		if l != nil {
			l.Close()
		}
	}()
	if err != nil {
		return false
	}
	return true
}

//Judge whether the UDP port can open normally
func TestUdpPort(port int) bool {
	l, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("0.0.0.0"), Port: port})
	defer func() {
		if l != nil {
			l.Close()
		}
	}()
	if err != nil {
		return false
	}
	return true
}

//Write length and individual byte data
//Length prevents sticking
//# Characters are used to separate data
func BinaryWrite(raw *bytes.Buffer, v ...string) {
	b := GetWriteStr(v...)
	binary.Write(raw, binary.LittleEndian, int32(len(b)))
	binary.Write(raw, binary.LittleEndian, b)
}

// get seq str
func GetWriteStr(v ...string) []byte {
	buffer := new(bytes.Buffer)
	var l int32
	for _, v := range v {
		l += int32(len([]byte(v))) + int32(len([]byte(CONN_DATA_SEQ)))
		binary.Write(buffer, binary.LittleEndian, []byte(v))
		binary.Write(buffer, binary.LittleEndian, []byte(CONN_DATA_SEQ))
	}
	return buffer.Bytes()
}

//inArray str interface
func InStrArr(arr []string, val string) bool {
	for _, v := range arr {
		if v == val {
			return true
		}
	}
	return false
}

//inArray int interface
func InIntArr(arr []int, val int) bool {
	for _, v := range arr {
		if v == val {
			return true
		}
	}
	return false
}

// GetPorts parses comma-separated ports and ranges into a deduplicated slice (bounded to valid ports 1..65535).
func GetPorts(p string) []int {
	var ps []int
	seen := make(map[int]struct{})
	for _, raw := range strings.Split(p, ",") {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		fw := strings.Split(v, "-")
		if len(fw) == 2 {
			startStr := strings.TrimSpace(fw[0])
			endStr := strings.TrimSpace(fw[1])
			if IsPort(startStr) && IsPort(endStr) {
				start, _ := strconv.Atoi(startStr)
				end, _ := strconv.Atoi(endStr)
				if start > end {
					continue
				}
				for i := start; i <= end; i++ {
					if _, dup := seen[i]; !dup {
						seen[i] = struct{}{}
						ps = append(ps, i)
					}
				}
			}
		} else if IsPort(v) {
			port, _ := strconv.Atoi(v)
			if _, dup := seen[port]; !dup {
				seen[port] = struct{}{}
				ps = append(ps, port)
			}
		}
	}
	return ps
}

//is the string a port
func IsPort(p string) bool {
	pi, err := strconv.Atoi(p)
	if err != nil {
		return false
	}
	if pi > 65535 || pi < 1 {
		return false
	}
	return true
}

// FormatAddress prepends 127.0.0.1 if s is a bare port; preserves IPv4/IPv6 host:port values.
func FormatAddress(s string) string {
	s = strings.TrimSpace(s)
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	if strings.Contains(s, ":") {
		return s
	}
	return "127.0.0.1:" + s
}

// GetIpByAddr extracts the host/IP component from IPv4 or IPv6 host:port strings safely.
func GetIpByAddr(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return strings.Trim(addr, "[]")
}

// GetPortByAddr extracts the port number from IPv4 or IPv6 host:port strings safely.
func GetPortByAddr(addr string) int {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(portStr)
	if err != nil {
		return 0
	}
	return p
}

func CopyBuffer(dst io.Writer, src io.Reader, label ...string) (written int64, err error) {
	buf := CopyBuff.Get()
	defer CopyBuff.Put(buf)
	for {
		nr, er := src.Read(buf)
		//if len(pr)>0 && pr[0] && nr > 50 {
		//	logs.Warn(string(buf[:50]))
		//}
		if nr > 0 {
			nw, ew := dst.Write(buf[0:nr])
			if nw > 0 {
				written += int64(nw)
			}
			if ew != nil {
				err = ew
				break
			}
			if nr != nw {
				err = io.ErrShortWrite
				break
			}
		}
		if er != nil {
			err = er
			break
		}
	}
	return written, err
}

//send this ip forget to get a local udp port
func GetLocalUdpAddr() (net.Conn, error) {
	tmpConn, err := net.Dial("udp", "114.114.114.114:53")
	if err != nil {
		return nil, err
	}
	return tmpConn, tmpConn.Close()
}

//parse template
func ParseStr(str string) (string, error) {
	tmp := template.New("npc")
	var err error
	w := new(bytes.Buffer)
	if tmp, err = tmp.Parse(str); err != nil {
		return "", err
	}
	if err = tmp.Execute(w, GetEnvMap()); err != nil {
		return "", err
	}
	return w.String(), nil
}

// GetEnvMap returns all process environment variables, preserving '=' inside values.
func GetEnvMap() map[string]string {
	m := make(map[string]string)
	for _, entry := range os.Environ() {
		if k, v, ok := strings.Cut(entry, "="); ok {
			m[k] = v
		}
	}
	return m
}

//throw the empty element of the string array
func TrimArr(arr []string) []string {
	newArr := make([]string, 0)
	for _, v := range arr {
		if v != "" {
			newArr = append(newArr, v)
		}
	}
	return newArr
}

//
func IsArrContains(arr []string, val string) bool {
	if arr == nil {
		return false
	}
	for _, v := range arr {
		if v == val {
			return true
		}
	}
	return false
}

//remove value from string array
func RemoveArrVal(arr []string, val string) []string {
	for k, v := range arr {
		if v == val {
			arr = append(arr[:k], arr[k+1:]...)
			return arr
		}
	}
	return arr
}

//convert bytes to num
func BytesToNum(b []byte) int {
	var str string
	for i := 0; i < len(b); i++ {
		str += strconv.Itoa(int(b[i]))
	}
	x, _ := strconv.Atoi(str)
	return int(x)
}

//get the length of the sync map
func GeSynctMapLen(m *sync.Map) int {
	var c int
	m.Range(func(key, value interface{}) bool {
		c++
		return true
	})
	return c
}

func GetExtFromPath(path string) string {
	s := strings.Split(path, ".")
	return string(extWordRe.Find([]byte(s[0])))
}

var (
	externalIpMu sync.Mutex
	externalIp   string
)

func GetExternalIp() string {
	externalIpMu.Lock()
	defer externalIpMu.Unlock()
	if externalIp != "" {
		return externalIp
	}
	client := &http.Client{Timeout: 5 * time.Second}
	for _, endpoint := range []string{"https://api.ipify.org", "https://icanhazip.com"} {
		resp, err := client.Get(endpoint)
		if err != nil {
			continue
		}
		content, readErr := io.ReadAll(io.LimitReader(resp.Body, 128))
		_ = resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		candidate := strings.TrimSpace(string(content))
		if net.ParseIP(candidate) != nil {
			externalIp = candidate
			return externalIp
		}
	}
	return ""
}

func GetIntranetIp() (error, string) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, ""
	}
	var fallbackV6 string
	for _, address := range addrs {
		// 检查ip地址判断是否回环地址
		if ipnet, ok := address.(*net.IPNet); ok && !ipnet.IP.IsLoopback() && !ipnet.IP.IsLinkLocalUnicast() {
			if ipnet.IP.To4() != nil {
				return nil, ipnet.IP.To4().String()
			}
			if fallbackV6 == "" {
				fallbackV6 = ipnet.IP.String()
			}
		}
	}
	if fallbackV6 != "" {
		return nil, fallbackV6
	}
	return errors.New("get intranet ip error"), ""
}

func IsPublicIP(IP net.IP) bool {
	if IP == nil || IP.IsUnspecified() || IP.IsLoopback() || IP.IsPrivate() || IP.IsMulticast() || IP.IsLinkLocalMulticast() || IP.IsLinkLocalUnicast() {
		return false
	}
	if ip4 := IP.To4(); ip4 != nil {
		// Block RFC 6598 CGNAT (100.64.0.0/10) and 0.0.0.0/8
		if ip4[0] == 0 || (ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127) {
			return false
		}
		return true
	}
	return IP.IsGlobalUnicast()
}

func GetServerIpByClientIp(clientIp net.IP) string {
	if IsPublicIP(clientIp) {
		return GetExternalIp()
	}
	_, ip := GetIntranetIp()
	return ip
}

func PrintVersion() {
	fmt.Printf("Version: %s\nCore version: %s\nSame core version of client and server can connect each other\n", version.VERSION, version.GetVersion())
}
