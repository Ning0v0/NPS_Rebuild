//go:build !windows

package daemon

import (
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/Ning0v0/NPS_Rebuild/lib/common"
	"github.com/beego/beego/v2/core/logs"
	beego "github.com/beego/beego/v2/server/web"
)

func init() {
	s := make(chan os.Signal, 1)
	signal.Notify(s, syscall.SIGUSR1)
	go func() {
		for range s {
			confPath := filepath.Join(common.GetRunPath(), "conf", "nps.conf")
			if err := beego.LoadAppConfig("ini", confPath); err != nil {
				logs.Error("reload config %s failed: %v", confPath, err)
			} else {
				logs.Info("reloaded config %s successfully", confPath)
			}
		}
	}()
}
