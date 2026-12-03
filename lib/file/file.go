package file

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/crypt"
	"github.com/Ning0v0/NPS_Rebuild/lib/rate"
	"github.com/beego/beego/v2/core/logs"
)

func NewJsonDb(runPath string) *JsonDb {
	return &JsonDb{
		RunPath:        runPath,
		TaskFilePath:   filepath.Join(runPath, "conf", "tasks.json"),
		HostFilePath:   filepath.Join(runPath, "conf", "hosts.json"),
		ClientFilePath: filepath.Join(runPath, "conf", "clients.json"),
		md5Tasks:       make(map[string]int),
	}
}

type JsonDb struct {
	Tasks            sync.Map
	Hosts            sync.Map
	HostsTmp         sync.Map
	Clients          sync.Map
	RunPath          string
	ClientIncreaseId int32  // client increased id
	TaskIncreaseId   int32  // task increased id
	HostIncreaseId   int32  // host increased id
	TaskFilePath     string // task file path
	HostFilePath     string // host file path
	ClientFilePath   string // client file path
	md5TasksMu       sync.RWMutex
	md5Tasks         map[string]int
}

func (s *JsonDb) IndexTask(t *Tunnel) {
	if t == nil {
		return
	}
	t.RLock()
	id := t.Id
	mode := t.Mode
	pwd := t.Password
	t.RUnlock()

	s.md5TasksMu.Lock()
	if s.md5Tasks == nil {
		s.md5Tasks = make(map[string]int)
	}
	for k, existingID := range s.md5Tasks {
		if existingID == id {
			delete(s.md5Tasks, k)
		}
	}
	if (mode == "secret" || mode == "p2p") && pwd != "" {
		s.md5Tasks[crypt.Md5(pwd)] = id
	}
	s.md5TasksMu.Unlock()
}

func (s *JsonDb) UnindexTask(id int) {
	s.md5TasksMu.Lock()
	for k, existingID := range s.md5Tasks {
		if existingID == id {
			delete(s.md5Tasks, k)
		}
	}
	s.md5TasksMu.Unlock()
}

func (s *JsonDb) LookupTaskByMd5(md5Pwd string) *Tunnel {
	if md5Pwd == "" {
		return nil
	}
	s.md5TasksMu.RLock()
	id, ok := s.md5Tasks[md5Pwd]
	s.md5TasksMu.RUnlock()
	if !ok {
		return nil
	}
	v, exists := s.Tasks.Load(id)
	if !exists {
		return nil
	}
	t := v.(*Tunnel)
	t.RLock()
	mode := t.Mode
	pwd := t.Password
	t.RUnlock()
	if (mode == "secret" || mode == "p2p") && pwd != "" && crypt.ConstantTimeEqual(crypt.Md5(pwd), md5Pwd) {
		return t
	}
	return nil
}

func (s *JsonDb) LoadTaskFromJsonFile() {
	loadSyncMapFromFile(s.TaskFilePath, func(raw []byte) {
		var err error
		post := new(Tunnel)
		if json.Unmarshal(raw, post) != nil || post.Client == nil {
			return
		}
		if post.Client, err = s.GetClient(post.Client.Id); err != nil {
			return
		}
		if post.Flow == nil {
			post.Flow = new(Flow)
		}
		if post.Target == nil {
			post.Target = new(Target)
		}
		s.Tasks.Store(post.Id, post)
		s.IndexTask(post)
		if post.Id > int(s.TaskIncreaseId) {
			s.TaskIncreaseId = int32(post.Id)
		}
	})
}

// PersistedClient preserves WebPassword for disk storage and config-mode wire serialization
// while Client.WebPassword remains json:"-" for all HTTP/Web API JSON responses.
type PersistedClient struct {
	*Client
	WebPassword string `json:"WebPassword,omitempty"`
}

func (s *JsonDb) LoadClientFromJsonFile() {
	loadSyncMapFromFile(s.ClientFilePath, func(raw []byte) {
		stored := PersistedClient{Client: new(Client)}
		if json.Unmarshal(raw, &stored) != nil || stored.Client == nil {
			return
		}
		post := stored.Client
		post.WebPassword = stored.WebPassword
		if post.Cnf == nil {
			post.Cnf = new(Config)
		}
		if post.Flow == nil {
			post.Flow = new(Flow)
		} else if post.Flow.FlowLimit < 0 {
			post.Flow.FlowLimit = 0
		}
		post.RateLimit = ClampRateLimit(post.RateLimit)
		if post.MaxConn < 0 {
			post.MaxConn = 0
		}
		if post.MaxTunnelNum < 0 {
			post.MaxTunnelNum = 0
		}
		if post.RateLimit > 0 {
			post.Rate = rate.NewRate(int64(post.RateLimit) * 1024)
		} else {
			post.Rate = rate.NewRate(int64(2 << 23))
		}
		post.Rate.Start()
		post.NowConn = 0
		s.Clients.Store(post.Id, post)
		if post.Id > int(s.ClientIncreaseId) {
			s.ClientIncreaseId = int32(post.Id)
		}
	})
}

func (s *JsonDb) LoadHostFromJsonFile() {
	loadSyncMapFromFile(s.HostFilePath, func(raw []byte) {
		var err error
		post := new(Host)
		if json.Unmarshal(raw, post) != nil || post.Client == nil {
			return
		}
		if post.Client, err = s.GetClient(post.Client.Id); err != nil {
			return
		}
		if post.Flow == nil {
			post.Flow = new(Flow)
		}
		if post.Target == nil {
			post.Target = new(Target)
		}
		s.Hosts.Store(post.Id, post)
		if post.Id > int(s.HostIncreaseId) {
			s.HostIncreaseId = int32(post.Id)
		}
	})
}

func (s *JsonDb) GetClient(id int) (c *Client, err error) {
	if v, ok := s.Clients.Load(id); ok {
		c = v.(*Client)
		return
	}
	err = errors.New("未找到客户端")
	return
}

var hostLock sync.Mutex

func (s *JsonDb) StoreHostToJsonFile() {
	hostLock.Lock()
	storeSyncMapToFile(&s.Hosts, s.HostFilePath)
	hostLock.Unlock()
}

var taskLock sync.Mutex

func (s *JsonDb) StoreTasksToJsonFile() {
	taskLock.Lock()
	storeSyncMapToFile(&s.Tasks, s.TaskFilePath)
	taskLock.Unlock()
}

var clientLock sync.Mutex

func (s *JsonDb) StoreClientsToJsonFile() {
	clientLock.Lock()
	storeSyncMapToFile(&s.Clients, s.ClientFilePath)
	clientLock.Unlock()
}

func (s *JsonDb) GetClientId() int32 {
	for {
		id := atomic.AddInt32(&s.ClientIncreaseId, 1)
		if _, exists := s.Clients.Load(int(id)); !exists {
			return id
		}
	}
}

func (s *JsonDb) GetTaskId() int32 {
	for {
		id := atomic.AddInt32(&s.TaskIncreaseId, 1)
		if _, exists := s.Tasks.Load(int(id)); !exists {
			return id
		}
	}
}

func (s *JsonDb) GetHostId() int32 {
	for {
		id := atomic.AddInt32(&s.HostIncreaseId, 1)
		if _, exists := s.Hosts.Load(int(id)); !exists {
			return id
		}
	}
}

// loadSyncMapFromFile supports both modern standard JSON arrays ([...]) and legacy
// "\n*#*"-delimited NPS flat files so existing installations migrate automatically.
func loadSyncMapFromFile(filePath string, f func(raw []byte)) {
	b, err := common.ReadAllFromFile(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		logs.Error("read %s error: %v", filePath, err)
		return
	}
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) == 0 {
		return
	}
	if trimmed[0] == '[' {
		var items []json.RawMessage
		if err := json.Unmarshal(trimmed, &items); err == nil {
			for _, item := range items {
				f(item)
			}
			return
		}
	}
	for _, v := range strings.Split(string(b), "\n"+common.CONN_DATA_SEQ) {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		f([]byte(v))
	}
}

func snapshotFlow(fl *Flow) *Flow {
	if fl == nil {
		return &Flow{}
	}
	fl.RLock()
	cp := &Flow{
		ExportFlow: fl.ExportFlow,
		InletFlow:  fl.InletFlow,
		FlowLimit:  fl.FlowLimit,
	}
	fl.RUnlock()
	return cp
}

func snapshotTarget(tg *Target) *Target {
	if tg == nil {
		return &Target{}
	}
	tg.RLock()
	cp := &Target{
		TargetStr:  tg.TargetStr,
		LocalProxy: tg.LocalProxy,
	}
	tg.RUnlock()
	return cp
}

func snapshotClient(c *Client) *Client {
	if c == nil {
		return nil
	}
	c.RLock()
	defer c.RUnlock()
	var cnf *Config
	if c.Cnf != nil {
		copyCnf := *c.Cnf
		cnf = &copyCnf
	}
	return &Client{
		Cnf:             cnf,
		Id:              c.Id,
		VerifyKey:       c.VerifyKey,
		Addr:            c.Addr,
		Remark:          c.Remark,
		Status:          c.Status,
		IsConnect:       c.IsConnect,
		RateLimit:       c.RateLimit,
		Flow:            snapshotFlow(c.Flow),
		NoStore:         c.NoStore,
		NoDisplay:       c.NoDisplay,
		MaxConn:         c.MaxConn,
		NowConn:         atomic.LoadInt32(&c.NowConn),
		WebUserName:     c.WebUserName,
		WebPassword:     c.WebPassword,
		ConfigConnAllow: c.ConfigConnAllow,
		MaxTunnelNum:    c.MaxTunnelNum,
		Version:         c.Version,
	}
}

func storeSyncMapToFile(m *sync.Map, filePath string) {
	type keyedItem struct {
		id  int
		obj interface{}
	}
	items := make([]keyedItem, 0)
	m.Range(func(key, value interface{}) bool {
		id, _ := key.(int)
		switch obj := value.(type) {
		case *Tunnel:
			if obj.NoStore {
				return true
			}
			obj.RLock()
			cp := &Tunnel{
				Id:           obj.Id,
				Port:         obj.Port,
				ServerIp:     obj.ServerIp,
				Mode:         obj.Mode,
				Status:       obj.Status,
				RunStatus:    obj.RunStatus,
				Client:       snapshotClient(obj.Client),
				Ports:        obj.Ports,
				Flow:         snapshotFlow(obj.Flow),
				Password:     obj.Password,
				Remark:       obj.Remark,
				TargetAddr:   obj.TargetAddr,
				NoStore:      obj.NoStore,
				LocalPath:    obj.LocalPath,
				StripPre:     obj.StripPre,
				Target:       snapshotTarget(obj.Target),
				MultiAccount: obj.MultiAccount,
			}
			obj.RUnlock()
			items = append(items, keyedItem{id: id, obj: cp})
		case *Host:
			if obj.NoStore {
				return true
			}
			obj.RLock()
			cp := &Host{
				Id:           obj.Id,
				Host:         obj.Host,
				HeaderChange: obj.HeaderChange,
				HostChange:   obj.HostChange,
				Location:     obj.Location,
				Remark:       obj.Remark,
				Scheme:       obj.Scheme,
				CertFilePath: obj.CertFilePath,
				KeyFilePath:  obj.KeyFilePath,
				NoStore:      obj.NoStore,
				IsClose:      obj.IsClose,
				Flow:         snapshotFlow(obj.Flow),
				Client:       snapshotClient(obj.Client),
				Target:       snapshotTarget(obj.Target),
			}
			obj.RUnlock()
			items = append(items, keyedItem{id: id, obj: cp})
		case *Client:
			if obj.NoStore {
				return true
			}
			cp := snapshotClient(obj)
			items = append(items, keyedItem{id: id, obj: PersistedClient{Client: cp, WebPassword: cp.WebPassword}})
		}
		return true
	})

	sort.Slice(items, func(i, j int) bool {
		return items[i].id < items[j].id
	})
	records := make([]interface{}, len(items))
	for i, it := range items {
		records[i] = it.obj
	}

	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		logs.Error("marshal %s error: %v", filePath, err)
		return
	}
	data = append(data, '\n')

	if err := os.MkdirAll(filepath.Dir(filePath), 0750); err != nil {
		logs.Error("mkdir for %s error: %v", filePath, err)
		return
	}
	tmpPath := filePath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		logs.Error("create temp file %s error: %v", tmpPath, err)
		return
	}
	if _, err = f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		logs.Error("write to file %s error: %v", tmpPath, err)
		return
	}
	_ = f.Sync()
	if err = f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		logs.Error("close temp file %s error: %v", tmpPath, err)
		return
	}
	if err = os.Rename(tmpPath, filePath); err != nil {
		logs.Error(err, "store to file err, data will lost")
	}
}
