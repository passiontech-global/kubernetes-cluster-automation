//go:build linux

package wdeps

import "golang.org/x/sys/unix"

const kcmpFile = 0

func inotifyCmpOFD(pid1, fd1, pid2, fd2 int) (int, bool) {
	r1, _, errno := unix.Syscall6(unix.SYS_KCMP, uintptr(pid1), uintptr(pid2),
		kcmpFile, uintptr(fd1), uintptr(fd2), 0)
	if errno != 0 {
		return 0, false
	}
	switch r1 {
	case 0:
		return 0, true
	case 1:
		return -1, true
	case 2:
		return 1, true
	default:
		return 0, false
	}
}

func inotifySameOFD(pid1, fd1, pid2, fd2 int) bool {
	cmp, ok := inotifyCmpOFD(pid1, fd1, pid2, fd2)
	return ok && cmp == 0
}
