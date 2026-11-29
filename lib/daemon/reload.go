//go:build !windows

package daemon

import (
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/beego/beego/v2/core/logs"
	beego "github.com/beego/beego/v2/server/web"
)

var (
	reloadHooksMu sync.RWMutex
	reloadHooks   []func()
)

// RegisterReloadHook registers a callback executed after nps.conf is reloaded via SIGUSR1.
func RegisterReloadHook(fn func()) {
	if fn == nil {
		return
	}
	reloadHooksMu.Lock()
	reloadHooks = append(reloadHooks, fn)
	reloadHooksMu.Unlock()
}

func init() {
	s := make(chan os.Signal, 1)
	signal.Notify(s, syscall.SIGUSR1)
	go func() {
		for range s {
			confPath := filepath.Join(common.GetRunPath(), "conf", "nps.conf")
			if err := beego.LoadAppConfig("ini", confPath); err != nil {
				logs.Error("reload config %s failed: %v", confPath, err)
				continue
			}
			reloadHooksMu.RLock()
			hooks := append([]func(){}, reloadHooks...)
			reloadHooksMu.RUnlock()
			for _, fn := range hooks {
				fn()
			}
			logs.Info("reloaded config %s successfully", confPath)
		}
	}()
}
