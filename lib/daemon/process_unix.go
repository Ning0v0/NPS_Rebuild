//go:build !windows

package daemon

import (
	"os"
	"syscall"
	"time"
)

func isProcessAlive(pid int) bool {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return proc.Signal(syscall.Signal(0)) == nil
}

func signalReload(pid int) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return proc.Signal(syscall.SIGUSR1)
}

func signalStop(pid int, _ string) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	// Request graceful shutdown via SIGTERM first so DB state is flushed cleanly.
	if err := proc.Signal(syscall.SIGTERM); err != nil {
		return proc.Signal(syscall.SIGKILL)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !isProcessAlive(pid) {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return proc.Signal(syscall.SIGKILL)
}
