package config

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/Ning0v0/NPS_Rebuild/lib/file"
)

type CommonConfig struct {
	Server             string
	VKey               string
	Tp                 string // bridgeType kcp or tcp
	AutoReconnection   bool
	ProxyUrl           string
	Client             *file.Client
	DisconnectTime     int
	TlsCAFile          string
	TlsServerName      string
	TlsCertFingerprint string
	BridgeTLS          bool
}

type LocalServer struct {
	Type     string
	Port     int
	Ip       string
	Password string
	Target   string
}

type Config struct {
	content      string
	title        []string
	CommonConfig *CommonConfig
	Hosts        []*file.Host
	Tasks        []*file.Tunnel
	Healths      []*file.Health
	LocalServer  []*LocalServer
}

var sectionHeaderRe = regexp.MustCompile(`(?m)^\[[^\[\]\r\n]+\]`)

func NewConfig(path string) (c *Config, err error) {
	c = new(Config)
	b, err := common.ReadAllFromFile(path)
	if err != nil {
		return nil, err
	}
	if c.content, err = common.ParseStr(string(b)); err != nil {
		return nil, err
	}
	indices := sectionHeaderRe.FindAllStringIndex(c.content, -1)
	seen := make(map[string]bool, len(indices))
	for _, idx := range indices {
		title := c.content[idx[0]:idx[1]]
		if seen[title] {
			return nil, fmt.Errorf("Item names %s are not allowed to be duplicated", title)
		}
		seen[title] = true
		c.title = append(c.title, title)
	}

	for i, idx := range indices {
		title := c.title[i]
		start := idx[1]
		end := len(c.content)
		if i < len(indices)-1 {
			end = indices[i+1][0]
		}
		nowContent := c.content[start:end]
		titleName := getTitleContent(title)

		if strings.HasPrefix(titleName, "secret") && !sectionHasKey(nowContent, "mode") {
			local := delLocalService(nowContent)
			local.Type = "secret"
			c.LocalServer = append(c.LocalServer, local)
			continue
		}
		if strings.HasPrefix(titleName, "p2p") && !sectionHasKey(nowContent, "mode") {
			local := delLocalService(nowContent)
			local.Type = "p2p"
			c.LocalServer = append(c.LocalServer, local)
			continue
		}
		if strings.HasPrefix(titleName, "health") {
			c.Healths = append(c.Healths, dealHealth(nowContent))
			continue
		}
		switch title {
		case "[common]":
			c.CommonConfig = dealCommon(nowContent, filepath.Dir(path))
		default:
			if sectionHasKey(nowContent, "host") {
				h := dealHost(nowContent)
				h.Remark = titleName
				c.Hosts = append(c.Hosts, h)
			} else {
				t, terr := dealTunnel(nowContent, filepath.Dir(path))
				if terr != nil {
					return nil, terr
				}
				t.Remark = titleName
				c.Tasks = append(c.Tasks, t)
			}
		}
	}
	return c, nil
}

func getTitleContent(s string) string {
	return strings.Trim(strings.TrimSpace(s), "[]")
}

func sectionHasKey(sectionContent, targetKey string) bool {
	for _, line := range splitStr(sectionContent) {
		if k, _, ok := splitKeyValue(line); ok && k == targetKey {
			return true
		}
	}
	return false
}

func nonNegativeConfigInt(v int) int {
	if v < 0 {
		return 0
	}
	return v
}

func splitKeyValue(line string) (string, string, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
		return "", "", false
	}
	parts := strings.SplitN(line, "=", 2)
	k := strings.TrimSpace(parts[0])
	if k == "" {
		return "", "", false
	}
	if len(parts) == 1 {
		return k, "", true
	}
	return k, strings.TrimSpace(parts[1]), true
}

func dealCommon(s string, baseDir ...string) *CommonConfig {
	c := &CommonConfig{Tp: "tcp"}
	c.Client = file.NewClient("", true, true)
	c.Client.Cnf = new(file.Config)
	for _, v := range splitStr(s) {
		key, val, ok := splitKeyValue(v)
		if !ok {
			continue
		}
		switch key {
		case "server_addr":
			c.Server = val
		case "vkey":
			c.VKey = val
		case "conn_type":
			c.Tp = val
		case "auto_reconnection":
			c.AutoReconnection = common.GetBoolByStr(val)
		case "basic_username":
			c.Client.Cnf.U = val
		case "basic_password":
			c.Client.Cnf.P = val
		case "web_password":
			c.Client.WebPassword = val
		case "web_username":
			c.Client.WebUserName = val
		case "compress":
			c.Client.Cnf.Compress = common.GetBoolByStr(val)
		case "crypt":
			c.Client.Cnf.Crypt = common.GetBoolByStr(val)
		case "proxy_url":
			c.ProxyUrl = val
		case "rate_limit":
			c.Client.RateLimit = nonNegativeConfigInt(common.GetIntNoErrByStr(val))
		case "flow_limit":
			c.Client.Flow.FlowLimit = int64(nonNegativeConfigInt(common.GetIntNoErrByStr(val)))
		case "max_conn":
			c.Client.MaxConn = nonNegativeConfigInt(common.GetIntNoErrByStr(val))
		case "remark":
			c.Client.Remark = val
		case "pprof_addr":
			common.InitPProfFromArg(val)
		case "disconnect_timeout":
			c.DisconnectTime = nonNegativeConfigInt(common.GetIntNoErrByStr(val))
		case "tls_ca":
			caPath := val
			if caPath != "" && !common.FileExists(caPath) && len(baseDir) > 0 && baseDir[0] != "" && !filepath.IsAbs(caPath) {
				candidate := filepath.Join(baseDir[0], caPath)
				if common.FileExists(candidate) {
					caPath = candidate
				}
			}
			c.TlsCAFile = caPath
		case "tls_server_name":
			c.TlsServerName = val
		case "tls_cert_fingerprint":
			c.TlsCertFingerprint = val
		case "bridge_tls":
			c.BridgeTLS = common.GetBoolByStr(val)
		}
	}
	return c
}

func dealHost(s string) *file.Host {
	h := &file.Host{}
	h.Target = new(file.Target)
	h.Scheme = "all"
	var headerChange string
	for _, v := range splitStr(s) {
		key, val, ok := splitKeyValue(v)
		if !ok {
			continue
		}
		switch key {
		case "host":
			h.Host = val
		case "target_addr":
			h.Target.TargetStr = strings.ReplaceAll(val, ",", "\n")
		case "host_change":
			h.HostChange = val
		case "scheme":
			h.Scheme = val
		case "location":
			h.Location = val
		default:
			if strings.HasPrefix(key, "header_") {
				headerChange += strings.TrimPrefix(key, "header_") + ":" + val + "\n"
			}
			h.HeaderChange = headerChange
		}
	}
	return h
}

func dealHealth(s string) *file.Health {
	h := &file.Health{}
	for _, v := range splitStr(s) {
		key, val, ok := splitKeyValue(v)
		if !ok {
			continue
		}
		switch key {
		case "health_check_timeout":
			h.HealthCheckTimeout = common.GetIntNoErrByStr(val)
		case "health_check_max_failed":
			h.HealthMaxFail = common.GetIntNoErrByStr(val)
		case "health_check_interval":
			h.HealthCheckInterval = common.GetIntNoErrByStr(val)
		case "health_http_url":
			h.HttpHealthUrl = val
		case "health_check_type":
			h.HealthCheckType = val
		case "health_check_target":
			h.HealthCheckTarget = val
		}
	}
	return h
}

func dealTunnel(s string, baseDir ...string) (*file.Tunnel, error) {
	t := &file.Tunnel{}
	t.Target = new(file.Target)
	for _, v := range splitStr(s) {
		key, val, ok := splitKeyValue(v)
		if !ok {
			continue
		}
		switch key {
		case "server_port":
			t.Ports = val
		case "server_ip":
			t.ServerIp = val
		case "mode":
			t.Mode = val
		case "target_addr":
			t.Target.TargetStr = strings.ReplaceAll(val, ",", "\n")
		case "target_port":
			t.Target.TargetStr = val
		case "target_ip":
			t.TargetAddr = val
		case "password":
			t.Password = val
		case "local_path":
			t.LocalPath = val
		case "strip_pre":
			t.StripPre = val
		case "multi_account":
			t.MultiAccount = &file.MultiAccount{}
			acctPath := val
			if !common.FileExists(acctPath) && len(baseDir) > 0 && baseDir[0] != "" && !filepath.IsAbs(acctPath) {
				candidate := filepath.Join(baseDir[0], acctPath)
				if common.FileExists(candidate) {
					acctPath = candidate
				}
			}
			if !common.FileExists(acctPath) {
				return nil, fmt.Errorf("multi_account file %s not found", acctPath)
			}
			b, err := common.ReadAllFromFile(acctPath)
			if err != nil {
				return nil, fmt.Errorf("read multi_account file %s: %w", acctPath, err)
			}
			content, err := common.ParseStr(string(b))
			if err != nil {
				return nil, fmt.Errorf("parse multi_account file %s: %w", acctPath, err)
			}
			t.MultiAccount.AccountMap = dealMultiUser(content)
		}
	}
	return t, nil
}

func dealMultiUser(s string) map[string]string {
	multiUserMap := make(map[string]string)
	for _, v := range splitStr(s) {
		key, val, ok := splitKeyValue(v)
		if !ok {
			continue
		}
		multiUserMap[key] = val
	}
	return multiUserMap
}

func delLocalService(s string) *LocalServer {
	l := new(LocalServer)
	for _, v := range splitStr(s) {
		key, val, ok := splitKeyValue(v)
		if !ok {
			continue
		}
		switch key {
		case "local_port":
			l.Port = common.GetIntNoErrByStr(val)
		case "local_ip":
			l.Ip = val
		case "password":
			l.Password = val
		case "target_addr":
			l.Target = val
		}
	}
	return l
}

func splitStr(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.Split(s, "\n")
}
