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
