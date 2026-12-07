//go:build unix

package fileconf

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAcquireHostsFlockMutualExclusionBetweenSiblingAndDirectPaths(t *testing.T) {
	dir := t.TempDir()
	targetPath := filepath.Join(dir, "hosts")
	lockPath := filepath.Join(dir, ".hosts.lock")
	if err := os.WriteFile(targetPath, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Direct lock (DaemonSet bind-mount path) excludes sibling+target lock (host-converge path).
	unlockDirect, err := acquireDirectHostsFlock(t.Context(), targetPath)
	if err != nil {
		t.Fatalf("acquireDirectHostsFlock: %v", err)
	}
	shortCtx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if unlockSibling, serr := acquireHostsFlock(shortCtx, targetPath, lockPath); !errors.Is(serr, context.DeadlineExceeded) {
		if unlockSibling != nil {
			unlockSibling()
		}
		unlockDirect()
		t.Fatalf("expected acquireHostsFlock to block while direct lock is held, got err=%v", serr)
	}
	unlockDirect()

	// 2. Sibling+target lock excludes direct lock.
	unlockBoth, err := acquireHostsFlock(t.Context(), targetPath, lockPath)
	if err != nil {
		t.Fatalf("acquireHostsFlock after release: %v", err)
	}
	shortCtx2, cancel2 := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel2()
	if unlockDirect2, derr := acquireDirectHostsFlock(shortCtx2, targetPath); !errors.Is(derr, context.DeadlineExceeded) {
		if unlockDirect2 != nil {
			unlockDirect2()
		}
		unlockBoth()
		t.Fatalf("expected acquireDirectHostsFlock to block while sibling+target lock is held, got err=%v", derr)
	}
	unlockBoth()

	// 3. Missing targetPath still succeeds via sibling lock without ENOENT failure.
	missingTarget := filepath.Join(dir, "missing-hosts")
	missingLock := filepath.Join(dir, ".missing-hosts.lock")
	unlockMissing, err := acquireHostsFlock(t.Context(), missingTarget, missingLock)
	if err != nil {
		t.Fatalf("acquireHostsFlock on missing targetPath: %v", err)
	}
	unlockMissing()
}
