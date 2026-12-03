package common

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUpdateConfigKeyPreservesCommentsAndDeduplicates(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "nps.conf")
	orig := "# top comment\nweb_username=admin\n#web_password=commented\nweb_password = old\nweb_password=dup\n"
	if err := os.WriteFile(cfgPath, []byte(orig), 0600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := UpdateConfigKey(cfgPath, "web_password", "$2a$10$hashvalue"); err != nil {
		t.Fatalf("UpdateConfigKey: %v", err)
	}
	gotBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	got := string(gotBytes)
	if !strings.Contains(got, "# top comment") || !strings.Contains(got, "#web_password=commented") {
		t.Fatalf("comments lost:\n%s", got)
	}
	if strings.Count(got, "\nweb_password=") != 1 || !strings.Contains(got, "web_password=$2a$10$hashvalue") {
		t.Fatalf("unexpected web_password lines:\n%s", got)
	}
	if err := UpdateConfigKey(cfgPath, "new_key", "val"); err != nil {
		t.Fatalf("UpdateConfigKey append: %v", err)
	}
	gotBytes2, _ := os.ReadFile(cfgPath)
	if !strings.Contains(string(gotBytes2), "new_key=val") {
		t.Fatalf("expected appended new_key=val:\n%s", string(gotBytes2))
	}
	if err := UpdateConfigKey(cfgPath, "web_password", "bad\nline"); err == nil {
		t.Fatal("expected newline in config value to be rejected")
	}
}

func TestIPRateLimiterBoundedLRUEviction(t *testing.T) {
	lim := NewIPRateLimiter(3, time.Minute, 2)
	now := time.Now()

	lim.RecordFailure("1.1.1.1", now)
	lim.RecordFailure("2.2.2.2", now.Add(time.Second))
	// Adding a 3rd distinct IP when maxTracked=2 must evict oldest (1.1.1.1), NOT fail-open or fail-closed
	lim.RecordFailure("3.3.3.3", now.Add(2*time.Second))
	lim.RecordFailure("3.3.3.3", now.Add(3*time.Second))
	lim.RecordFailure("3.3.3.3", now.Add(4*time.Second))
	if !lim.IsBlocked("3.3.3.3", now.Add(5*time.Second)) {
		t.Fatal("expected 3.3.3.3 to be blocked even after map reached maxTracked")
	}
	if !lim.Allow("4.4.4.4", now.Add(6*time.Second)) {
		t.Fatal("expected fresh IP 4.4.4.4 to be allowed instead of failing closed")
	}
}
