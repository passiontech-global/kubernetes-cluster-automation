// statfs_prod.go — production stub for the E2E statfs override hook.
// Built whenever -tags=e2etest is NOT active so production binaries never
// honor test-only filesystem headroom overrides.

//go:build !e2etest

package main

func testStatFSFreeRatio() (float64, bool) { return 0, false }
