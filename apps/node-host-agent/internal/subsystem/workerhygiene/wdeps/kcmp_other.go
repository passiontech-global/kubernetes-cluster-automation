//go:build !linux

package wdeps

func inotifyCmpOFD(_, _, _, _ int) (int, bool) { return 0, false }

func inotifySameOFD(_, _, _, _ int) bool { return false }
