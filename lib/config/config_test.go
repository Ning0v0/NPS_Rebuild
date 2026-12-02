package config

import (
	"log"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func TestReg(t *testing.T) {
	content := `
[common]
server=127.0.0.1:8284
tp=tcp
vkey=123
[web2]
host=www.baidu.com
host_change=www.sina.com
target=127.0.0.1:8080,127.0.0.1:8082
header_cookkile=122123
header_user-Agent=122123
[web2]
host=www.baidu.com
host_change=www.sina.com
target=127.0.0.1:8080,127.0.0.1:8082
header_cookkile="122123"
header_user-Agent=122123
[tunnel1]
type=udp
target=127.0.0.1:8080
port=9001
compress=snappy
crypt=true
u=1
p=2
[tunnel2]
type=tcp
target=127.0.0.1:8080
port=9001
compress=snappy
crypt=true
u=1
p=2
`
	re, err := regexp.Compile(`\[.+?\]`)
	if err != nil {
		t.Fail()
	}
	log.Println(re.FindAllString(content, -1))
}

func TestDealCommon(t *testing.T) {
	s := `server_addr=127.0.0.1:8284
conn_type=tcp
vkey=123`
	c := dealCommon(s)
	if c.Server != "127.0.0.1:8284" || c.Tp != "tcp" || c.VKey != "123" {
		t.Fatalf("unexpected common config: %+v", c)
	}
}

func TestGetTitleContent(t *testing.T) {
	s := "[common]"
	if getTitleContent(s) != "common" {
		t.Fail()
	}
}

func TestNewConfigPreservesEqualsAndAmpersand(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "npc.conf")
	body := `
# comment mentioning [web1] before actual section
[common]
server_addr=[::1]:8024
conn_type=tcp
vkey=abc=def==
web_password=p@ss=1&2

[web1]
host=app.example.network
target_addr=127.0.0.1:8080
header_X-Token=a=b=c&d=e
`
	if err := os.WriteFile(cfgPath, []byte(body), 0600); err != nil {
		t.Fatalf("write conf: %v", err)
	}
	cfg, err := NewConfig(cfgPath)
	if err != nil {
		t.Fatalf("NewConfig failed: %v", err)
	}
	if cfg.CommonConfig.VKey != "abc=def==" {
		t.Fatalf("VKey with '=' truncated: %q", cfg.CommonConfig.VKey)
	}
	if cfg.CommonConfig.Client.WebPassword != "p@ss=1&2" {
		t.Fatalf("WebPassword corrupted: %q", cfg.CommonConfig.Client.WebPassword)
	}
	if len(cfg.Hosts) != 1 || cfg.Hosts[0].Host != "app.example.network" {
		t.Fatalf("unexpected hosts: %+v", cfg.Hosts)
	}
	if cfg.Hosts[0].HeaderChange != "X-Token:a=b=c&d=e\n" {
		t.Fatalf("unexpected HeaderChange: %q", cfg.Hosts[0].HeaderChange)
	}
}

func TestSectionClassificationIgnoresSubstringsInValuesAndComments(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "npc_classify.conf")
	body := `
[common]
server_addr=127.0.0.1:8024
conn_type=tcp
vkey=vkey123
rate_limit=-10
flow_limit=-5
max_conn=-3
disconnect_timeout=-1

[tcp_with_host_word]
# target host comment should NOT make this a Host section
mode=tcp
server_port=19001
target_addr=myhost.internal:80

[secret_local]
# mode comment should NOT turn local secret into a remote tunnel
password=mysecret
local_port=19002
`
	if err := os.WriteFile(cfgPath, []byte(body), 0600); err != nil {
		t.Fatalf("write conf: %v", err)
	}
	cfg, err := NewConfig(cfgPath)
	if err != nil {
		t.Fatalf("NewConfig failed: %v", err)
	}
	if len(cfg.Hosts) != 0 {
		t.Fatalf("expected 0 hosts, got %d (%+v)", len(cfg.Hosts), cfg.Hosts)
	}
	if len(cfg.Tasks) != 1 || cfg.Tasks[0].Mode != "tcp" || cfg.Tasks[0].Target.TargetStr != "myhost.internal:80" {
		t.Fatalf("expected 1 tcp task, got %+v", cfg.Tasks)
	}
	if len(cfg.LocalServer) != 1 || cfg.LocalServer[0].Type != "secret" || cfg.LocalServer[0].Port != 19002 {
		t.Fatalf("expected 1 local secret server, got %+v", cfg.LocalServer)
	}
	if cfg.CommonConfig.Client.RateLimit != 0 || cfg.CommonConfig.Client.Flow.FlowLimit != 0 || cfg.CommonConfig.Client.MaxConn != 0 || cfg.CommonConfig.DisconnectTime != 0 {
		t.Fatalf("expected negative config quotas clamped to 0: %+v", cfg.CommonConfig)
	}
}

func TestMultiAccountResolvesRelativeToConfigDir(t *testing.T) {
	tmp := t.TempDir()
	acctPath := filepath.Join(tmp, "multi_account.conf")
	if err := os.WriteFile(acctPath, []byte("alice=s3cr3t\n"), 0600); err != nil {
		t.Fatalf("write multi_account: %v", err)
	}
	cfgPath := filepath.Join(tmp, "npc.conf")
	body := "[common]\nserver_addr=127.0.0.1:8024\n[socks5]\nmode=socks5\nserver_port=19009\nmulti_account=multi_account.conf\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0600); err != nil {
		t.Fatalf("write npc.conf: %v", err)
	}
	cfg, err := NewConfig(cfgPath)
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	if len(cfg.Tasks) != 1 || cfg.Tasks[0].MultiAccount == nil || cfg.Tasks[0].MultiAccount.AccountMap["alice"] != "s3cr3t" {
		t.Fatalf("expected relative multi_account.conf resolved from config dir, got %+v", cfg.Tasks)
	}
	if cfg.CommonConfig.Tp != "tcp" {
		t.Fatalf("expected omitted conn_type to default to tcp, got %q", cfg.CommonConfig.Tp)
	}
}

func TestMissingMultiAccountFileReturnsError(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "npc.conf")
	body := "[common]\nserver_addr=127.0.0.1:8024\n[socks5]\nmode=socks5\nserver_port=19010\nmulti_account=missing_accounts.conf\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0600); err != nil {
		t.Fatalf("write npc.conf: %v", err)
	}
	if _, err := NewConfig(cfgPath); err == nil {
		t.Fatal("expected NewConfig to fail when referenced multi_account file is missing")
	}
}

func TestTlsCAAndServerNameParsing(t *testing.T) {
	tmp := t.TempDir()
	caPath := filepath.Join(tmp, "ca.pem")
	if err := os.WriteFile(caPath, []byte("DUMMY-CA"), 0600); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	cfgPath := filepath.Join(tmp, "npc.conf")
	body := "[common]\nserver_addr=nps.example.com:8024\nvkey=abc\ntls_ca=ca.pem\ntls_server_name=nps.example.com\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0600); err != nil {
		t.Fatalf("write conf: %v", err)
	}
	cfg, err := NewConfig(cfgPath)
	if err != nil {
		t.Fatalf("NewConfig: %v", err)
	}
	if cfg.CommonConfig.TlsCAFile != caPath || cfg.CommonConfig.TlsServerName != "nps.example.com" {
		t.Fatalf("unexpected TLS config: ca=%q name=%q", cfg.CommonConfig.TlsCAFile, cfg.CommonConfig.TlsServerName)
	}
}
