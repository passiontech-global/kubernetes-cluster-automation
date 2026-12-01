//go:build linux

// group_watchdog_linux.go — Linux O_NOFOLLOW open for node-watchdog.log
// so host symlink attacks under /host/var/log cannot redirect opens.
package hostconfig

import (
	"os"
	"syscall"
)

func openWatchdogLog(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0o644)
}
