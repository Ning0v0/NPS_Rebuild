package common

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

var (
	activeConfigMu   sync.RWMutex
	activeConfigPath string
)

// SetActiveConfigPath records the path of the loaded nps.conf file.
func SetActiveConfigPath(path string) {
	activeConfigMu.Lock()
	activeConfigPath = path
	activeConfigMu.Unlock()
}

// GetActiveConfigPath returns the loaded nps.conf path, defaulting to <RunPath>/conf/nps.conf.
func GetActiveConfigPath() string {
	activeConfigMu.RLock()
	p := activeConfigPath
	activeConfigMu.RUnlock()
	if p != "" {
		return p
	}
	return filepath.Join(GetRunPath(), "conf", "nps.conf")
}

// UpdateConfigKey atomically updates or appends an INI key=value entry while preserving comments.
func UpdateConfigKey(filePath, key, value string) error {
	if filePath == "" || key == "" {
		return fmt.Errorf("invalid config path or key")
	}
	if strings.ContainsAny(value, "\r\n") {
		return fmt.Errorf("config value must not contain newlines")
	}
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}
	content := string(raw)
	eol := "\n"
	if strings.Contains(content, "\r\n") {
		eol = "\r\n"
	}
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	out := make([]string, 0, len(lines)+1)
	replaced := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, ";") {
			if idx := strings.IndexByte(trimmed, '='); idx > 0 {
				k := strings.TrimSpace(trimmed[:idx])
				if k == key {
					if !replaced {
						out = append(out, key+"="+value)
						replaced = true
					}
					continue
				}
			}
		}
		out = append(out, line)
	}
	if !replaced {
		if len(out) > 0 && out[len(out)-1] == "" {
			out[len(out)-1] = key + "=" + value
			out = append(out, "")
		} else {
			out = append(out, key+"="+value)
		}
	}
	newContent := strings.Join(out, eol)
	dir := filepath.Dir(filePath)
	tmp, err := os.CreateTemp(dir, ".nps.conf.tmp.*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		return err
	}
	if _, err := tmp.WriteString(newContent); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filePath); err != nil {
		// Single-file container bind mounts (e.g. -v ./nps.conf:/conf/nps.conf) often
		// reject rename with EBUSY/EXDEV; fall back to in-place truncated write.
		f, openErr := os.OpenFile(filePath, os.O_WRONLY|os.O_TRUNC, 0600)
		if openErr != nil {
			return err
		}
		_, writeErr := f.WriteString(newContent)
		syncErr := f.Sync()
		closeErr := f.Close()
		if writeErr != nil {
			return writeErr
		}
		if syncErr != nil {
			return syncErr
		}
		if closeErr != nil {
			return closeErr
		}
		_ = os.Remove(tmpName)
		cleanup = false
		return nil
	}
	cleanup = false
	return nil
}

// Get the currently selected configuration file directory
// For non-Windows systems, select the /etc/nps as config directory if exist, or select ./
// windows system, select the C:\Program Files\nps as config directory if exist, or select ./
func GetRunPath() string {
	var path string
	if path = GetInstallPath(); !FileExists(path) {
		return GetAppPath()
	}
	return path
}

// ResolveConfigPath resolves a configured file path, falling back to GetRunPath
// for relative paths when the raw path does not exist directly.
func ResolveConfigPath(p string) string {
	if p == "" || filepath.IsAbs(p) || FileExists(p) {
		return p
	}
	candidate := filepath.Join(GetRunPath(), p)
	if FileExists(candidate) {
		return candidate
	}
	return p
}

// Different systems get different installation paths
func GetInstallPath() string {
	var path string
	if IsWindows() {
		path = `C:\Program Files\nps`
	} else {
		path = "/etc/nps"
	}
	return path
}

// Get the absolute path to the running directory
func GetAppPath() string {
	if path, err := filepath.Abs(filepath.Dir(os.Args[0])); err == nil {
		return path
	}
	return os.Args[0]
}

// Determine whether the current system is a Windows system?
func IsWindows() bool {
	if runtime.GOOS == "windows" {
		return true
	}
	return false
}

// interface log file path
func GetLogPath() string {
	var path string
	if IsWindows() {
		path = filepath.Join(GetAppPath(), "nps.log")
	} else {
		path = "/var/log/nps.log"
	}
	return path
}

// interface npc log file path
func GetNpcLogPath() string {
	var path string
	if IsWindows() {
		path = filepath.Join(GetAppPath(), "npc.log")
	} else {
		path = "/var/log/npc.log"
	}
	return path
}

// interface pid file path
func GetTmpPath() string {
	var path string
	if IsWindows() {
		path = GetAppPath()
	} else {
		path = "/tmp"
	}
	return path
}

// config file path
func GetConfigPath() string {
	var path string
	if IsWindows() {
		path = filepath.Join(GetAppPath(), "conf/npc.conf")
	} else {
		path = "conf/npc.conf"
	}
	return path
}

// GetVkeyFilePath returns a private per-user path for storing the runtime npc vkey.
func GetVkeyFilePath() string {
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		dir := filepath.Join(cfgDir, "nps")
		if err := os.MkdirAll(dir, 0700); err == nil {
			return filepath.Join(dir, "npc_vkey.txt")
		}
	}
	return filepath.Join(GetTmpPath(), "npc_vkey.txt")
}
