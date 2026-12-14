package file

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/rate"
)

type DbUtils struct {
	JsonDb  *JsonDb
	writeMu sync.Mutex
}

var (
	Db   *DbUtils
	once sync.Once
)

// GetDb initializes and returns the singleton DbUtils instance.
func GetDb() *DbUtils {
	once.Do(func() {
		if Db != nil {
			return
		}
		jsonDb := NewJsonDb(common.GetRunPath())
		jsonDb.LoadClientFromJsonFile()
		jsonDb.LoadTaskFromJsonFile()
		jsonDb.LoadHostFromJsonFile()
		Db = &DbUtils{JsonDb: jsonDb}
	})
	return Db
}

// InitDbForTest replaces the singleton DB with an isolated temp-dir instance for tests.
func InitDbForTest(runPath string) *DbUtils {
	_ = os.MkdirAll(filepath.Join(runPath, "conf"), 0755)
	jsonDb := NewJsonDb(runPath)
	jsonDb.LoadClientFromJsonFile()
	jsonDb.LoadTaskFromJsonFile()
	jsonDb.LoadHostFromJsonFile()
	Db = &DbUtils{JsonDb: jsonDb}
	return Db
}

func GetMapKeys(m *sync.Map, isSort bool, sortKey, order string) (keys []int) {
	if sortKey != "" && isSort {
		return sortClientByKey(m, sortKey, order)
	}
	m.Range(func(key, value interface{}) bool {
		keys = append(keys, key.(int))
		return true
	})
	sort.Ints(keys)
	return
}

func (s *DbUtils) GetClientList(start, length int, search, sort, order string, clientId int) ([]*Client, int) {
	list := make([]*Client, 0)
	var cnt int
	keys := GetMapKeys(&s.JsonDb.Clients, true, sort, order)
	for _, key := range keys {
		if value, ok := s.JsonDb.Clients.Load(key); ok {
			v := value.(*Client)
			v.RLock()
			noDisplay := v.NoDisplay
			cid := v.Id
			vkey := v.VerifyKey
			remark := v.Remark
			v.RUnlock()
			if noDisplay {
				continue
			}
			if clientId != 0 && clientId != cid {
				continue
			}
			if search != "" && !(cid == common.GetIntNoErrByStr(search) || strings.Contains(vkey, search) || strings.Contains(remark, search)) {
				continue
			}
			cnt++
			if start--; start < 0 {
				if length--; length >= 0 {
					list = append(list, v)
				}
			}
		}
	}
	return list, cnt
}

func (s *DbUtils) GetIdByVerifyKey(vKey string, addr string) (id int, err error) {
	if vKey == "" {
		return 0, errors.New("not found")
	}
	var matched *Client
	s.JsonDb.Clients.Range(func(key, value interface{}) bool {
		v := value.(*Client)
		v.RLock()
		active := v.Status && v.VerifyKey != ""
		vkey := v.VerifyKey
		cid := v.Id
		v.RUnlock()
		if active && crypt.ConstantTimeEqual(common.Getverifyval(vkey), vKey) {
			id = cid
			matched = v
			return false
		}
		return true
	})
	if matched != nil {
		remoteIP := common.GetIpByAddr(addr)
		matched.Lock()
		matched.Addr = remoteIP
		matched.Unlock()
		return id, nil
	}
	return 0, errors.New("not found")
}

// GetIdByChallengeResponse verifies HMAC-SHA256(md5(vkey), nonce) against active clients
// so the bridge never transmits reusable static md5(vkey) tokens on the wire.
func (s *DbUtils) GetIdByChallengeResponse(responseHex, nonce, addr string) (id int, err error) {
	if responseHex == "" || nonce == "" {
		return 0, errors.New("not found")
	}
	candidate := strings.ToLower(strings.TrimSpace(responseHex))
	var matched *Client
	s.JsonDb.Clients.Range(func(key, value interface{}) bool {
		v := value.(*Client)
		v.RLock()
		active := v.Status && v.VerifyKey != ""
		vkey := v.VerifyKey
		cid := v.Id
		v.RUnlock()
		if active {
			expected := crypt.HmacSha256(common.Getverifyval(vkey), nonce)
			if crypt.ConstantTimeEqual(expected, candidate) {
				id = cid
				matched = v
				return false
			}
		}
		return true
	})
	if matched != nil {
		remoteIP := common.GetIpByAddr(addr)
		matched.Lock()
		matched.Addr = remoteIP
		matched.Unlock()
		return id, nil
	}
	return 0, errors.New("not found")
}

func (s *DbUtils) NewTask(t *Tunnel) (err error) {
	return s.newTaskLocked(t, false)
}

// NewTaskWithQuota atomically enforces t.Client.MaxTunnelNum and stores t under writeMu.
func (s *DbUtils) NewTaskWithQuota(t *Tunnel) error {
	return s.newTaskLocked(t, true)
}

func (s *DbUtils) newTaskLocked(t *Tunnel, enforceQuota bool) (err error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if enforceQuota && t.Client != nil {
		maxTun := t.Client.GetMaxTunnelNum()
		if maxTun != 0 && (t.Client.GetTunnelNum()+t.Client.GetHostNum()) >= maxTun {
			return errors.New("The number of tunnels exceeds the limit")
		}
	}
	if t.Mode == "secret" || t.Mode == "p2p" {
		if strings.TrimSpace(t.Password) == "" {
			return errors.New("secret/p2p mode requires a non-empty password")
		}
		s.JsonDb.Tasks.Range(func(key, value interface{}) bool {
			v := value.(*Tunnel)
			v.RLock()
			vmode := v.Mode
			vpwd := v.Password
			v.RUnlock()
			if (vmode == "secret" || vmode == "p2p") && vpwd == t.Password {
				err = fmt.Errorf("secret mode keys %s must be unique", t.Password)
				return false
			}
			return true
		})
		if err != nil {
			return
		}
	}
	if t.Id <= 0 {
		t.Id = int(s.JsonDb.GetTaskId())
	}
	t.Flow = new(Flow)
	for {
		cur := atomic.LoadInt32(&s.JsonDb.TaskIncreaseId)
		if int32(t.Id) <= cur || atomic.CompareAndSwapInt32(&s.JsonDb.TaskIncreaseId, cur, int32(t.Id)) {
			break
		}
	}
	s.JsonDb.Tasks.Store(t.Id, t)
	s.JsonDb.IndexTask(t)
	s.JsonDb.StoreTasksToJsonFile()
	return
}

// MaxRateLimitKB caps client RateLimit (in KB/s) at 1 TiB/s so bytes/sec conversion
// never overflows signed int or int64 on 32-bit or 64-bit platforms.
const MaxRateLimitKB = 1 << 30

// ClampRateLimit clamps a client's KB/s rate limit to [0, MaxRateLimitKB].
func ClampRateLimit(rateLimitKB int) int {
	if rateLimitKB < 0 {
		return 0
	}
	if rateLimitKB > MaxRateLimitKB {
		return MaxRateLimitKB
	}
	return rateLimitKB
}

// NormalizeLocation canonicalizes a host Location path for consistent matching and deduplication.
func NormalizeLocation(loc string) string {
	loc = strings.TrimSpace(loc)
	if loc == "" || loc == "/" {
		return "/"
	}
	if !strings.HasPrefix(loc, "/") {
		loc = "/" + loc
	}
	loc = path.Clean(loc)
	if loc == "" || loc == "." {
		return "/"
	}
	return loc
}

func (s *DbUtils) UpdateTask(t *Tunnel) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.JsonDb.Tasks.Store(t.Id, t)
	s.JsonDb.IndexTask(t)
	s.JsonDb.StoreTasksToJsonFile()
	return nil
}

// EditTaskAtomic atomically validates target client quota and secret/p2p password uniqueness
// under writeMu, applies mutate under t.Lock(), re-indexes, and persists to disk.
func (s *DbUtils) EditTaskAtomic(t *Tunnel, newClient *Client, newMode, newPassword string, mutate func(*Tunnel)) error {
	if t == nil {
		return errors.New("tunnel not found")
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	t.RLock()
	oldClient := t.Client
	tid := t.Id
	t.RUnlock()
	if newClient != nil && (oldClient == nil || oldClient.Id != newClient.Id) {
		maxTun := newClient.GetMaxTunnelNum()
		if maxTun != 0 && (newClient.GetTunnelNum()+newClient.GetHostNum()) >= maxTun {
			return errors.New("The number of tunnels exceeds the limit")
		}
	}
	if (newMode == "secret" || newMode == "p2p") && !s.VerifySecretPassword(newPassword, tid) {
		return errors.New("secret/p2p password must be non-empty and unique")
	}
	t.Lock()
	mutate(t)
	t.Unlock()
	s.JsonDb.Tasks.Store(tid, t)
	s.JsonDb.IndexTask(t)
	s.JsonDb.StoreTasksToJsonFile()
	return nil
}

// EditHostAtomic atomically validates target client quota and host uniqueness under writeMu,
// applies mutate under h.Lock(), and persists to disk.
func (s *DbUtils) EditHostAtomic(h *Host, newClient *Client, newHost, newLocation, newScheme string, mutate func(*Host)) error {
	if h == nil {
		return errors.New("host not found")
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	h.RLock()
	oldClient := h.Client
	hid := h.Id
	h.RUnlock()
	if newClient != nil && (oldClient == nil || oldClient.Id != newClient.Id) {
		maxTun := newClient.GetMaxTunnelNum()
		if maxTun != 0 && (newClient.GetTunnelNum()+newClient.GetHostNum()) >= maxTun {
			return errors.New("The number of tunnels exceeds the limit")
		}
	}
	tmpHost := &Host{
		Id:       hid,
		Host:     newHost,
		Location: newLocation,
		Scheme:   newScheme,
	}
	if s.IsHostExist(tmpHost) {
		return errors.New("host has exist")
	}
	h.Lock()
	mutate(h)
	h.Unlock()
	s.JsonDb.Hosts.Store(hid, h)
	s.JsonDb.StoreHostToJsonFile()
	return nil
}

func (s *DbUtils) DelTask(id int) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.JsonDb.Tasks.Delete(id)
	s.JsonDb.UnindexTask(id)
	s.JsonDb.StoreTasksToJsonFile()
	return nil
}

// GetTaskByMd5Password looks up an active secret or p2p tunnel by MD5(password) in O(1).
// Never matches non-secret/p2p tunnels or empty passwords.
func (s *DbUtils) GetTaskByMd5Password(p string) (t *Tunnel) {
	return s.JsonDb.LookupTaskByMd5(p)
}

func (s *DbUtils) GetTask(id int) (t *Tunnel, err error) {
	if v, ok := s.JsonDb.Tasks.Load(id); ok {
		t = v.(*Tunnel)
		return
	}
	err = errors.New("not found")
	return
}

func (s *DbUtils) DelHost(id int) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.JsonDb.Hosts.Delete(id)
	s.JsonDb.StoreHostToJsonFile()
	return nil
}

func (s *DbUtils) IsHostExist(h *Host) bool {
	var exist bool
	targetLoc := NormalizeLocation(h.Location)
	s.JsonDb.Hosts.Range(func(key, value interface{}) bool {
		v := value.(*Host)
		v.RLock()
		vid := v.Id
		vhost := v.Host
		vloc := v.Location
		vscheme := v.Scheme
		v.RUnlock()
		existingLoc := NormalizeLocation(vloc)
		schemeConflict := strings.EqualFold(vscheme, "all") || strings.EqualFold(h.Scheme, "all") || strings.EqualFold(vscheme, h.Scheme)
		if vid != h.Id && strings.EqualFold(vhost, h.Host) && targetLoc == existingLoc && schemeConflict {
			exist = true
			return false
		}
		return true
	})
	return exist
}

// IsValidHostPattern rejects empty hosts and unsafe wildcard patterns such as "*" or "*a*".
// Wildcards are only permitted in standard DNS prefix form "*.example.com".
func IsValidHostPattern(pattern string) bool {
	pattern = strings.TrimSpace(strings.ToLower(pattern))
	if pattern == "" || strings.ContainsAny(pattern, " \t\r\n/\\") {
		return false
	}
	if !strings.Contains(pattern, "*") {
		return true
	}
	if !strings.HasPrefix(pattern, "*.") {
		return false
	}
	base := strings.TrimPrefix(pattern, "*.")
	if base == "" || strings.Contains(base, "*") || strings.HasPrefix(base, ".") || strings.HasSuffix(base, ".") || !strings.Contains(base, ".") {
		return false
	}
	return true
}

// MatchHost matches reqHost against an exact host or standard wildcard pattern ("*.example.com").
func MatchHost(pattern, reqHost string) bool {
	pattern = strings.TrimSpace(strings.ToLower(pattern))
	reqHost = strings.TrimSpace(strings.ToLower(reqHost))
	if pattern == "" || reqHost == "" {
		return false
	}
	if !strings.Contains(pattern, "*") {
		return pattern == reqHost
	}
	if !IsValidHostPattern(pattern) {
		return false
	}
	suffix := pattern[1:] // ".example.com"
	return len(reqHost) > len(suffix) && strings.HasSuffix(reqHost, suffix)
}

func (s *DbUtils) NewHost(t *Host) error {
	return s.newHostLocked(t, false)
}

// NewHostWithQuota atomically enforces t.Client.MaxTunnelNum across tunnels and hosts under writeMu.
func (s *DbUtils) NewHostWithQuota(t *Host) error {
	return s.newHostLocked(t, true)
}

func (s *DbUtils) newHostLocked(t *Host, enforceQuota bool) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if enforceQuota && t.Client != nil {
		maxTun := t.Client.GetMaxTunnelNum()
		if maxTun != 0 && (t.Client.GetTunnelNum()+t.Client.GetHostNum()) >= maxTun {
			return errors.New("The number of tunnels exceeds the limit")
		}
	}
	if !IsValidHostPattern(t.Host) {
		return errors.New("invalid host pattern")
	}
	t.Location = NormalizeLocation(t.Location)
	if s.IsHostExist(t) {
		return errors.New("host has exist")
	}
	if t.Id <= 0 {
		t.Id = int(s.JsonDb.GetHostId())
	}
	t.Flow = new(Flow)
	for {
		cur := atomic.LoadInt32(&s.JsonDb.HostIncreaseId)
		if int32(t.Id) <= cur || atomic.CompareAndSwapInt32(&s.JsonDb.HostIncreaseId, cur, int32(t.Id)) {
			break
		}
	}
	s.JsonDb.Hosts.Store(t.Id, t)
	s.JsonDb.StoreHostToJsonFile()
	return nil
}

func (s *DbUtils) GetHost(start, length int, id int, search string) ([]*Host, int) {
	list := make([]*Host, 0)
	var cnt int
	keys := GetMapKeys(&s.JsonDb.Hosts, false, "", "")
	for _, key := range keys {
		if value, ok := s.JsonDb.Hosts.Load(key); ok {
			v := value.(*Host)
			v.RLock()
			hid := v.Id
			vhost := v.Host
			vremark := v.Remark
			vc := v.Client
			v.RUnlock()
			if search != "" && !(hid == common.GetIntNoErrByStr(search) || strings.Contains(vhost, search) || strings.Contains(vremark, search)) {
				continue
			}
			if id == 0 || (vc != nil && vc.Id == id) {
				cnt++
				if start--; start < 0 {
					if length--; length >= 0 {
						list = append(list, v)
					}
				}
			}
		}
	}
	return list, cnt
}

func (s *DbUtils) DelClient(id int) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if val, ok := s.JsonDb.Clients.LoadAndDelete(id); ok {
		if c, ok := val.(*Client); ok && c != nil {
			c.Lock()
			r := c.Rate
			c.Rate = nil
			c.Unlock()
			if r != nil {
				r.Stop()
			}
		}
	}
	s.JsonDb.StoreClientsToJsonFile()
	return nil
}

func (s *DbUtils) NewClient(c *Client) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if c.Cnf == nil {
		c.Cnf = new(Config)
	}
	c.RateLimit = ClampRateLimit(c.RateLimit)
	if c.MaxConn < 0 {
		c.MaxConn = 0
	}
	if c.MaxTunnelNum < 0 {
		c.MaxTunnelNum = 0
	}
	if c.Flow == nil {
		c.Flow = new(Flow)
	} else if c.Flow.FlowLimit < 0 {
		c.Flow.FlowLimit = 0
	}
	var isNotSet bool
	if c.WebUserName != "" && !s.VerifyUserName(c.WebUserName, c.Id) {
		return errors.New("web login username duplicate, please reset")
	}
	if c.Id <= 0 {
		c.Id = int(s.JsonDb.GetClientId())
	} else {
		for {
			cur := atomic.LoadInt32(&s.JsonDb.ClientIncreaseId)
			if int32(c.Id) <= cur || atomic.CompareAndSwapInt32(&s.JsonDb.ClientIncreaseId, cur, int32(c.Id)) {
				break
			}
		}
	}
reset:
	if c.VerifyKey == "" || isNotSet {
		isNotSet = true
		c.VerifyKey = crypt.GetRandomString(16)
	}
	if !s.VerifyVkey(c.VerifyKey, c.Id) {
		if isNotSet {
			goto reset
		}
		return errors.New("Vkey duplicate, please reset")
	}
	if c.Rate == nil {
		if c.RateLimit == 0 {
			c.Rate = rate.NewRate(int64(2 << 23))
		} else {
			c.Rate = rate.NewRate(int64(c.RateLimit) * 1024)
		}
		c.Rate.Start()
	}
	s.JsonDb.Clients.Store(c.Id, c)
	s.JsonDb.StoreClientsToJsonFile()
	return nil
}

func (s *DbUtils) VerifySecretPassword(password string, excludeID int) bool {
	if strings.TrimSpace(password) == "" {
		return false
	}
	unique := true
	s.JsonDb.Tasks.Range(func(key, value interface{}) bool {
		v := value.(*Tunnel)
		v.RLock()
		vid := v.Id
		vmode := v.Mode
		vpwd := v.Password
		v.RUnlock()
		if vid != excludeID && (vmode == "secret" || vmode == "p2p") && vpwd == password {
			unique = false
			return false
		}
		return true
	})
	return unique
}

func (s *DbUtils) VerifyVkey(vkey string, id int) (res bool) {
	res = true
	s.JsonDb.Clients.Range(func(key, value interface{}) bool {
		v := value.(*Client)
		v.RLock()
		vk := v.VerifyKey
		v.RUnlock()
		if vk == vkey && v.Id != id {
			res = false
			return false
		}
		return true
	})
	return res
}

func (s *DbUtils) VerifyUserName(username string, id int) (res bool) {
	res = true
	s.JsonDb.Clients.Range(func(key, value interface{}) bool {
		v := value.(*Client)
		v.RLock()
		un := v.WebUserName
		v.RUnlock()
		if un == username && v.Id != id {
			res = false
			return false
		}
		return true
	})
	return res
}

func (s *DbUtils) UpdateClient(t *Client) error {
	if t == nil {
		return errors.New("nil client")
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	t.RateLimit = ClampRateLimit(t.RateLimit)
	if t.RateLimit == 0 {
		t.Lock()
		oldRate := t.Rate
		t.Rate = rate.NewRate(int64(2 << 23))
		t.Rate.Start()
		t.Unlock()
		if oldRate != nil {
			oldRate.Stop()
		}
	} else if t.Rate == nil {
		t.Lock()
		t.Rate = rate.NewRate(int64(t.RateLimit) * 1024)
		t.Rate.Start()
		t.Unlock()
	}
	s.JsonDb.Clients.Store(t.Id, t)
	s.JsonDb.StoreClientsToJsonFile()
	return nil
}

func (s *DbUtils) IsPubClient(id int) bool {
	client, err := s.GetClient(id)
	if err == nil {
		return client.NoDisplay
	}
	return false
}

func (s *DbUtils) GetClient(id int) (c *Client, err error) {
	if v, ok := s.JsonDb.Clients.Load(id); ok {
		c = v.(*Client)
		return
	}
	err = errors.New("未找到客户端")
	return
}

func (s *DbUtils) GetClientIdByVkey(vkey string) (id int, err error) {
	if vkey == "" {
		return 0, errors.New("未找到客户端")
	}
	var exist bool
	s.JsonDb.Clients.Range(func(key, value interface{}) bool {
		v := value.(*Client)
		v.RLock()
		vk := v.VerifyKey
		v.RUnlock()
		if vk != "" && crypt.ConstantTimeEqual(crypt.Md5(vk), vkey) {
			exist = true
			id = v.Id
			return false
		}
		return true
	})
	if exist {
		return
	}
	err = errors.New("未找到客户端")
	return
}

func (s *DbUtils) GetHostById(id int) (h *Host, err error) {
	if v, ok := s.JsonDb.Hosts.Load(id); ok {
		h = v.(*Host)
		return
	}
	err = errors.New("The host could not be parsed")
	return
}

// get key by host from x
func (s *DbUtils) GetInfoByHost(host string, r *http.Request) (h *Host, err error) {
	var hosts []*Host
	//Handling Ported Access
	host = common.GetIpByAddr(host)
	s.JsonDb.Hosts.Range(func(key, value interface{}) bool {
		v := value.(*Host)
		v.RLock()
		isClose := v.IsClose
		scheme := v.Scheme
		pattern := v.Host
		v.RUnlock()
		if isClose {
			return true
		}
		if scheme != "all" && scheme != r.URL.Scheme {
			return true
		}
		if MatchHost(pattern, host) {
			hosts = append(hosts, v)
		}
		return true
	})

	reqPath := "/"
	if r.URL != nil && r.URL.Path != "" {
		reqPath = path.Clean("/" + r.URL.Path)
	} else if r.RequestURI != "" {
		rawPath := r.RequestURI
		if idx := strings.IndexByte(rawPath, '?'); idx >= 0 {
			rawPath = rawPath[:idx]
		}
		reqPath = path.Clean("/" + rawPath)
	}

	bestLocLen := -1
	bestExact := false
	for _, v := range hosts {
		v.RLock()
		loc := v.Location
		pattern := v.Host
		vid := v.Id
		v.RUnlock()
		loc = NormalizeLocation(loc)
		cleanLoc := strings.TrimSuffix(loc, "/")
		if loc == "/" || reqPath == cleanLoc || strings.HasPrefix(reqPath, cleanLoc+"/") {
			isExact := !strings.Contains(pattern, "*")
			locLen := len(loc)
			if h == nil || locLen > bestLocLen || (locLen == bestLocLen && isExact && !bestExact) || (locLen == bestLocLen && isExact == bestExact && vid < h.Id) {
				h = v
				bestLocLen = locLen
				bestExact = isExact
			}
		}
	}
	if h != nil {
		return
	}
	err = errors.New("The host could not be parsed")
	return
}

// GetCertHostBySNI looks up a Host matching serverName for TLS SNI certificate selection
// regardless of Location path, preferring hosts with configured CertFilePath/KeyFilePath
// and exact host matches over wildcard matches.
func (s *DbUtils) GetCertHostBySNI(serverName string) (*Host, error) {
	host := common.GetIpByAddr(serverName)
	if host == "" {
		return nil, errors.New("The host could not be parsed")
	}
	var best *Host
	bestHasCert := false
	bestExact := false
	bestRootLoc := false
	s.JsonDb.Hosts.Range(func(key, value interface{}) bool {
		v := value.(*Host)
		v.RLock()
		isClose := v.IsClose
		scheme := v.Scheme
		pattern := v.Host
		loc := NormalizeLocation(v.Location)
		hasCert := strings.TrimSpace(v.CertFilePath) != "" && strings.TrimSpace(v.KeyFilePath) != ""
		vid := v.Id
		v.RUnlock()
		if isClose {
			return true
		}
		if !strings.EqualFold(scheme, "all") && !strings.EqualFold(scheme, "https") {
			return true
		}
		if !MatchHost(pattern, host) {
			return true
		}
		isExact := !strings.Contains(pattern, "*")
		isRoot := loc == "/"
		better := false
		if best == nil {
			better = true
		} else if hasCert != bestHasCert {
			better = hasCert
		} else if isExact != bestExact {
			better = isExact
		} else if isRoot != bestRootLoc {
			better = isRoot
		} else if vid < best.Id {
			better = true
		}
		if better {
			best = v
			bestHasCert = hasCert
			bestExact = isExact
			bestRootLoc = isRoot
		}
		return true
	})
	if best != nil {
		return best, nil
	}
	return nil, errors.New("The host could not be parsed")
}
