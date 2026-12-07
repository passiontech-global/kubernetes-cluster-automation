//go:build unix

package fileconf

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// acquireHostsFlock serializes updates across both host-side callers (sibling
// lockFile -> targetPath) and DaemonSet bind-mount/read-only-dir callers (direct
// targetPath lock only). Acquiring targetPath inside the sibling lock when
// targetPath exists guarantees mutual exclusion between both paths on the same
// inode while maintaining a strict lock order (no cycle possible).
func acquireHostsFlock(ctx context.Context, targetPath, lockPath string) (func(), error) {
	if isFileBindMount(targetPath) {
		return acquireDirectHostsFlock(ctx, targetPath)
	}
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		if errors.Is(err, unix.EROFS) || errors.Is(err, unix.EACCES) {
			return acquireDirectHostsFlock(ctx, targetPath)
		}
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		if errors.Is(err, unix.EROFS) || errors.Is(err, unix.EACCES) {
			return acquireDirectHostsFlock(ctx, targetPath)
		}
		return nil, err
	}
	if err := flockWithRetry(ctx, f); err != nil {
		_ = f.Close()
		return nil, err
	}
	unlockSibling := func() {
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		_ = f.Close()
	}
	unlockTarget, err := acquireDirectHostsFlock(ctx, targetPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return unlockSibling, nil
		}
		unlockSibling()
		return nil, err
	}
	return func() {
		unlockTarget()
		unlockSibling()
	}, nil
}

// acquireDirectHostsFlock locks targetPath itself and verifies after acquiring
// LOCK_EX that the locked fd still refers to the same (dev, ino) at targetPath,
// reopening and retrying if an external atomic rename replaced it while waiting.
func acquireDirectHostsFlock(ctx context.Context, targetPath string) (func(), error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(targetPath, os.O_RDWR, 0)
		if err != nil && (errors.Is(err, unix.EROFS) || errors.Is(err, unix.EACCES)) {
			f, err = os.Open(targetPath)
		}
		if err != nil {
			return nil, err
		}
		if err := flockWithRetry(ctx, f); err != nil {
			_ = f.Close()
			return nil, err
		}
		var fst, pst unix.Stat_t
		ferr := unix.Fstat(int(f.Fd()), &fst)
		perr := unix.Stat(targetPath, &pst)
		if ferr == nil && perr == nil && fst.Dev == pst.Dev && fst.Ino == pst.Ino {
			return func() {
				_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		_ = f.Close()
	}
}

func flockWithRetry(ctx context.Context, f *os.File) error {
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			return err
		}
		t := time.NewTimer(5 * time.Millisecond)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

func isFileBindMount(targetPath string) bool {
	var fst, pst unix.Stat_t
	if unix.Stat(targetPath, &fst) == nil && unix.Stat(filepath.Dir(targetPath), &pst) == nil {
		if fst.Dev != pst.Dev {
			return true
		}
	}
	data, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	cleanTarget := filepath.Clean(targetPath)
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 5 && fields[4] == cleanTarget {
			return true
		}
	}
	return false
}
