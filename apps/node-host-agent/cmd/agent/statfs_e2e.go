// statfs_e2e.go — test-only StatFSFn free-ratio override for E2E sandboxes
// compiled with -tags=e2etest so backup tests pass even when host $TMPDIR
// has <=30% free space while explicit low-disk E2E tests can still override it.

//go:build e2etest

package main

import (
	"os"
	"strconv"
)

func testStatFSFreeRatio() (float64, bool) {
	v := os.Getenv("NHA_E2E_STATFS_FREE_RATIO")
	if v == "" {
		return 0, false
	}
	r, err := strconv.ParseFloat(v, 64)
	if err != nil || r < 0 || r > 1 {
		return 0, false
	}
	return r, true
}
