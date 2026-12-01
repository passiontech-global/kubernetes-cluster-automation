//go:build !linux

// group_watchdog_other.go — non-Linux fallback for node-watchdog.log open.
package hostconfig

import "os"

func openWatchdogLog(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
}
