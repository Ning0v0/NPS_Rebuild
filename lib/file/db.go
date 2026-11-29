package file

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/rate"
)

type DbUtils struct {
	JsonDb *JsonDb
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
			if v.NoDisplay {
				continue
			}
			if clientId != 0 && clientId != v.Id {
				continue
			}
			if search != "" && !(v.Id == common.GetIntNoErrByStr(search) || strings.Contains(v.VerifyKey, search) || strings.Contains(v.Remark, search)) {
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
	var exist bool
	s.JsonDb.Clients.Range(func(key, value interface{}) bool {
		v := value.(*Client)
		if v.Status && v.VerifyKey != "" && crypt.ConstantTimeEqual(common.Getverifyval(v.VerifyKey), vKey) {
			v.Lock()
			v.Addr = common.GetIpByAddr(addr)
			v.Unlock()
			id = v.Id
			exist = true
			return false
		}
		return true
	})
	if exist {
		return
	}
	return 0, errors.New("not found")
}

func (s *DbUtils) NewTask(t *Tunnel) (err error) {
	if t.Mode == "secret" || t.Mode == "p2p" {
		if strings.TrimSpace(t.Password) == "" {
			return errors.New("secret/p2p mode requires a non-empty password")
		}
		s.JsonDb.Tasks.Range(func(key, value interface{}) bool {
			v := value.(*Tunnel)
			if (v.Mode == "secret" || v.Mode == "p2p") && v.Password == t.Password {
				err = fmt.Errorf("secret mode keys %s must be unique", t.Password)
				return false
			}
			return true
		})
		if err != nil {
			return
		}
	}
	t.Flow = new(Flow)
	s.JsonDb.Tasks.Store(t.Id, t)
	s.JsonDb.StoreTasksToJsonFile()
	return
}

func (s *DbUtils) UpdateTask(t *Tunnel) error {
	s.JsonDb.Tasks.Store(t.Id, t)
	s.JsonDb.StoreTasksToJsonFile()
	return nil
}

func (s *DbUtils) DelTask(id int) error {
	s.JsonDb.Tasks.Delete(id)
	s.JsonDb.StoreTasksToJsonFile()
	return nil
}

// GetTaskByMd5Password looks up an active secret or p2p tunnel by MD5(password).
// Never matches non-secret/p2p tunnels or empty passwords.
func (s *DbUtils) GetTaskByMd5Password(p string) (t *Tunnel) {
	if p == "" {
		return nil
	}
	s.JsonDb.Tasks.Range(func(key, value interface{}) bool {
		v := value.(*Tunnel)
		if (v.Mode == "secret" || v.Mode == "p2p") && v.Password != "" && crypt.ConstantTimeEqual(crypt.Md5(v.Password), p) {
			t = v
			return false
		}
		return true
	})
	return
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
	s.JsonDb.Hosts.Delete(id)
	s.JsonDb.StoreHostToJsonFile()
	return nil
}

func (s *DbUtils) IsHostExist(h *Host) bool {
	var exist bool
	targetLoc := h.Location
	if targetLoc == "" {
		targetLoc = "/"
	}
	s.JsonDb.Hosts.Range(func(key, value interface{}) bool {
		v := value.(*Host)
		existingLoc := v.Location
		if existingLoc == "" {
			existingLoc = "/"
		}
		schemeConflict := strings.EqualFold(v.Scheme, "all") || strings.EqualFold(h.Scheme, "all") || strings.EqualFold(v.Scheme, h.Scheme)
		if v.Id != h.Id && strings.EqualFold(v.Host, h.Host) && targetLoc == existingLoc && schemeConflict {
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
	if !IsValidHostPattern(t.Host) {
		return errors.New("invalid host pattern")
	}
	if t.Location == "" {
		t.Location = "/"
	}
	if s.IsHostExist(t) {
		return errors.New("host has exist")
	}
	t.Flow = new(Flow)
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
			if search != "" && !(v.Id == common.GetIntNoErrByStr(search) || strings.Contains(v.Host, search) || strings.Contains(v.Remark, search)) {
				continue
			}
			if id == 0 || v.Client.Id == id {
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
	s.JsonDb.Clients.Delete(id)
	s.JsonDb.StoreClientsToJsonFile()
	return nil
}

func (s *DbUtils) NewClient(c *Client) error {
	if c.RateLimit < 0 {
		c.RateLimit = 0
	}
	if c.MaxConn < 0 {
		c.MaxConn = 0
	}
	if c.MaxTunnelNum < 0 {
		c.MaxTunnelNum = 0
	}
	if c.Flow != nil && c.Flow.FlowLimit < 0 {
		c.Flow.FlowLimit = 0
	}
	var isNotSet bool
	if c.WebUserName != "" && !s.VerifyUserName(c.WebUserName, c.Id) {
		return errors.New("web login username duplicate, please reset")
	}
reset:
	if c.VerifyKey == "" || isNotSet {
		isNotSet = true
		c.VerifyKey = crypt.GetRandomString(16)
	}
	if c.RateLimit == 0 {
		c.Rate = rate.NewRate(int64(2 << 23))
	} else if c.Rate == nil {
		c.Rate = rate.NewRate(int64(c.RateLimit * 1024))
	}
	c.Rate.Start()
	if !s.VerifyVkey(c.VerifyKey, c.Id) {
		if isNotSet {
			goto reset
		}
		return errors.New("Vkey duplicate, please reset")
	}
	if c.Id == 0 {
		c.Id = int(s.JsonDb.GetClientId())
	}
	if c.Flow == nil {
		c.Flow = new(Flow)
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
		if v.Id != excludeID && (v.Mode == "secret" || v.Mode == "p2p") && v.Password == password {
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
		if v.VerifyKey == vkey && v.Id != id {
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
		if v.WebUserName == username && v.Id != id {
			res = false
			return false
		}
		return true
	})
	return res
}

func (s *DbUtils) UpdateClient(t *Client) error {
	s.JsonDb.Clients.Store(t.Id, t)
	if t.RateLimit == 0 {
		t.Rate = rate.NewRate(int64(2 << 23))
		t.Rate.Start()
	}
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
		if v.VerifyKey != "" && crypt.ConstantTimeEqual(crypt.Md5(v.VerifyKey), vkey) {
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

//get key by host from x
func (s *DbUtils) GetInfoByHost(host string, r *http.Request) (h *Host, err error) {
	var hosts []*Host
	//Handling Ported Access
	host = common.GetIpByAddr(host)
	s.JsonDb.Hosts.Range(func(key, value interface{}) bool {
		v := value.(*Host)
		if v.IsClose {
			return true
		}
		//Remove http(s) http(s)://a.proxy.com
		//*.proxy.com *.a.proxy.com  Do some pan-parsing
		if v.Scheme != "all" && v.Scheme != r.URL.Scheme {
			return true
		}
		if MatchHost(v.Host, host) {
			hosts = append(hosts, v)
		}
		return true
	})

	reqPath := r.RequestURI
	if r.URL != nil && r.URL.Path != "" {
		reqPath = r.URL.RequestURI()
	}
	for _, v := range hosts {
		//If not set, default matches all
		if v.Location == "" {
			v.Location = "/"
		}
		if strings.HasPrefix(reqPath, v.Location) {
			if h == nil || (len(v.Location) > len(h.Location)) {
				h = v
			}
		}
	}
	if h != nil {
		return
	}
	err = errors.New("The host could not be parsed")
	return
}
