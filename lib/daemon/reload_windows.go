//go:build windows

package daemon

// RegisterReloadHook is a no-op on Windows where SIGUSR1 reload is unsupported.
func RegisterReloadHook(_ func()) {}
