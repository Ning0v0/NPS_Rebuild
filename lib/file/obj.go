package file

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Ning0v0/NPS_Rebuild/lib/rate"
	"github.com/pkg/errors"
)

type Flow struct {
	ExportFlow int64
	InletFlow  int64
	FlowLimit  int64
	sync.RWMutex
}

func (s *Flow) Add(in, out int64) {
	s.Lock()
	defer s.Unlock()
	s.InletFlow += in
	s.ExportFlow += out
}

func (s *Flow) Set(in, out int64) {
	s.Lock()
	defer s.Unlock()
	s.InletFlow = in
	s.ExportFlow = out
}

func (s *Flow) Snapshot() (in, out int64) {
	s.RLock()
	defer s.RUnlock()
	return s.InletFlow, s.ExportFlow
}

func (s *Flow) Limit() int64 {
	s.RLock()
	defer s.RUnlock()
	return s.FlowLimit
}

func (s *Flow) SetLimit(limit int64) {
	s.Lock()
	s.FlowLimit = limit
	s.Unlock()
}

type Config struct {
	U        string
	P        string
	Compress bool
	Crypt    bool
}

type Client struct {
	Cnf             *Config
	Id              int        //id
	VerifyKey       string     //verify key
	Addr            string     //the ip of client
	Remark          string     //remark
	Status          bool       //is allow connect
	IsConnect       bool       //is the client connect
	RateLimit       int        //rate /kb
	Flow            *Flow      //flow setting
	Rate            *rate.Rate //rate limit
	NoStore         bool       //no store to file
	NoDisplay       bool       //no display on web
	MaxConn         int        //the max connection num of client allow
	NowConn         int32      //the connection num of now
	WebUserName     string     //the username of web login
	WebPassword     string     `json:"-"` //never serialize password hash into API/JSON responses
	ConfigConnAllow bool       //is allow connected by config file
	MaxTunnelNum    int
	Version         string
	sessionEpoch    atomic.Uint64
	sync.RWMutex
}

func (s *Client) GetSessionEpoch() uint64 {
	return s.sessionEpoch.Load()
}

func (s *Client) BumpSessionEpoch() uint64 {
	return s.sessionEpoch.Add(1)
}

func (s *Client) IsActive() bool {
	s.RLock()
	active := s.Status
	s.RUnlock()
	return active
}

func NewClient(vKey string, noStore bool, noDisplay bool) *Client {
	return &Client{
		Cnf:       new(Config),
		Id:        0,
		VerifyKey: vKey,
		Addr:      "",
		Remark:    "",
		Status:    true,
		IsConnect: false,
		RateLimit: 0,
		Flow:      new(Flow),
		Rate:      nil,
		NoStore:   noStore,
		RWMutex:   sync.RWMutex{},
		NoDisplay: noDisplay,
	}
}

func (s *Client) CutConn() {
	atomic.AddInt32(&s.NowConn, 1)
}

// AddConn decrements the active connection count, clamped at zero.
func (s *Client) AddConn() {
	for {
		cur := atomic.LoadInt32(&s.NowConn)
		if cur <= 0 {
			return
		}
		if atomic.CompareAndSwapInt32(&s.NowConn, cur, cur-1) {
			return
		}
	}
}

func (s *Client) GetConn() bool {
	s.RLock()
	maxConn := s.MaxConn
	s.RUnlock()
	if maxConn == 0 {
		s.CutConn()
		return true
	}
	for {
		cur := atomic.LoadInt32(&s.NowConn)
		if int(cur) >= maxConn {
			return false
		}
		if atomic.CompareAndSwapInt32(&s.NowConn, cur, cur+1) {
			return true
		}
	}
}

func (s *Client) SnapshotConfig() (useCrypt, useCompress bool) {
	s.RLock()
	if s.Cnf != nil {
		useCrypt = s.Cnf.Crypt
		useCompress = s.Cnf.Compress
	}
	s.RUnlock()
	return
}

func (s *Client) GetRate() *rate.Rate {
	s.RLock()
	r := s.Rate
	s.RUnlock()
	return r
}

func (s *Client) GetMaxTunnelNum() int {
	s.RLock()
	m := s.MaxTunnelNum
	s.RUnlock()
	return m
}

func (s *Client) HasTunnel(t *Tunnel) (exist bool) {
	t.RLock()
	tPort := t.Port
	tMode := t.Mode
	tPwd := t.Password
	t.RUnlock()

	GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
		v := value.(*Tunnel)
		v.RLock()
		vc := v.Client
		vport := v.Port
		vmode := v.Mode
		vpwd := v.Password
		v.RUnlock()
		if vc != nil && vc.Id == s.Id {
			if (vport == tPort && tPort != 0) || ((tMode == "secret" || tMode == "p2p") && tPwd != "" && vmode == tMode && vpwd == tPwd) {
				exist = true
				return false
			}
		}
		return true
	})
	return
}

func (s *Client) GetTunnelNum() (num int) {
	GetDb().JsonDb.Tasks.Range(func(key, value interface{}) bool {
		v := value.(*Tunnel)
		v.RLock()
		vc := v.Client
		v.RUnlock()
		if vc != nil && vc.Id == s.Id {
			num++
		}
		return true
	})
	return
}

func (s *Client) GetHostNum() (num int) {
	GetDb().JsonDb.Hosts.Range(func(key, value interface{}) bool {
		v := value.(*Host)
		v.RLock()
		vc := v.Client
		v.RUnlock()
		if vc != nil && vc.Id == s.Id {
			num++
		}
		return true
	})
	return
}

func (s *Client) HasHost(h *Host) bool {
	var has bool
	targetLoc := NormalizeLocation(h.Location)
	GetDb().JsonDb.Hosts.Range(func(key, value interface{}) bool {
		v := value.(*Host)
		v.RLock()
		vc := v.Client
		vhost := v.Host
		vloc := v.Location
		v.RUnlock()
		existingLoc := NormalizeLocation(vloc)
		if vc != nil && vc.Id == s.Id && strings.EqualFold(vhost, h.Host) && targetLoc == existingLoc {
			has = true
			return false
		}
		return true
	})
	return has
}

type Tunnel struct {
	Id           int
	Port         int
	ServerIp     string
	Mode         string
	Status       bool
	RunStatus    bool
	Client       *Client
	Ports        string
	Flow         *Flow
	Password     string
	Remark       string
	TargetAddr   string
	NoStore      bool
	LocalPath    string
	StripPre     string
	Target       *Target
	MultiAccount *MultiAccount
	Health
	sync.RWMutex
}

type Health struct {
	HealthCheckTimeout  int
	HealthMaxFail       int
	HealthCheckInterval int
	HealthNextTime      time.Time
	HealthMap           map[string]int
	HttpHealthUrl       string
	HealthRemoveArr     []string
	HealthCheckType     string
	HealthCheckTarget   string
	sync.RWMutex
}

type Host struct {
	Id           int
	Host         string //host
	HeaderChange string //header change
	HostChange   string //host change
	Location     string //url router
	Remark       string //remark
	Scheme       string //http https all
	CertFilePath string
	KeyFilePath  string
	NoStore      bool
	IsClose      bool
	Flow         *Flow
	Client       *Client
	Target       *Target //目标
	Health       `json:"-"`
	sync.RWMutex
}

type Target struct {
	nowIndex   int
	TargetStr  string
	TargetArr  []string
	LocalProxy bool
	sync.RWMutex
}

type MultiAccount struct {
	AccountMap map[string]string // multi account and pwd
}

func (s *Target) HasTarget(target string) bool {
	s.RLock()
	defer s.RUnlock()
	for _, line := range strings.Split(strings.ReplaceAll(s.TargetStr, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) == target {
			return true
		}
	}
	return false
}

func (s *Target) RemoveHealthTarget(target string, removed []string) ([]string, bool) {
	s.Lock()
	defer s.Unlock()
	if s.TargetArr == nil || (len(s.TargetArr) == 0 && len(removed) == 0) {
		raw := strings.Split(strings.ReplaceAll(s.TargetStr, "\r\n", "\n"), "\n")
		s.TargetArr = make([]string, 0, len(raw))
		for _, item := range raw {
			if trimmed := strings.TrimSpace(item); trimmed != "" {
				s.TargetArr = append(s.TargetArr, trimmed)
			}
		}
	}
	filtered := s.TargetArr[:0]
	for _, item := range s.TargetArr {
		if item != target {
			filtered = append(filtered, item)
		}
	}
	s.TargetArr = filtered
	for _, item := range removed {
		if item == target {
			return removed, false
		}
	}
	return append(removed, target), true
}

func (s *Target) RestoreHealthTarget(target string, removed []string) ([]string, bool) {
	s.Lock()
	defer s.Unlock()
	foundRemoved := false
	nextRemoved := make([]string, 0, len(removed))
	for _, item := range removed {
		if item == target && !foundRemoved {
			foundRemoved = true
			continue
		}
		nextRemoved = append(nextRemoved, item)
	}
	if !foundRemoved {
		return removed, false
	}
	for _, item := range s.TargetArr {
		if item == target {
			return nextRemoved, true
		}
	}
	s.TargetArr = append(s.TargetArr, target)
	return nextRemoved, true
}

func (s *Target) GetRandomTarget() (string, error) {
	s.Lock()
	defer s.Unlock()
	if s.TargetArr == nil {
		raw := strings.Split(s.TargetStr, "\n")
		s.TargetArr = make([]string, 0, len(raw))
		for _, item := range raw {
			if trimmed := strings.TrimSpace(item); trimmed != "" {
				s.TargetArr = append(s.TargetArr, trimmed)
			}
		}
	}
	if len(s.TargetArr) == 1 {
		return s.TargetArr[0], nil
	}
	if len(s.TargetArr) == 0 {
		return "", errors.New("all inward-bending targets are offline")
	}
	if s.nowIndex >= len(s.TargetArr)-1 {
		s.nowIndex = -1
	}
	s.nowIndex++
	return s.TargetArr[s.nowIndex], nil
}
