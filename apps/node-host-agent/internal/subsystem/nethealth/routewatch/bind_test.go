// bind_test.go — the route-guard socket seam: bindRouteSocket must
// come up with a subscribed NETLINK_ROUTE socket (route+rule groups)
// and leave it closeable.
package routewatch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestBindRouteSocket(t *testing.T) {
	fd, err := bindRouteSocket()
	if err != nil {
		t.Fatalf("bindRouteSocket: %v", err)
	}
	if fd < 0 {
		t.Fatalf("fd=%d want >= 0", fd)
	}
	if err := unix.Close(fd); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// An unopenable netns path (no such file) fails BindInNetns before
// any thread is locked — the error names the path.
func TestBindInNetnsUnopenableNetns(t *testing.T) {
	_, err := BindInNetns(filepath.Join(t.TempDir(), "no-such-ns"))
	if err == nil {
		t.Fatal("BindInNetns succeeded on a missing netns path")
	}
	if !strings.Contains(err.Error(), "no such file") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestBindSameNetnsThreadLockAndMismatch(t *testing.T) {
	dir := t.TempDir()
	sameA := filepath.Join(dir, "ns-a")
	sameB := filepath.Join(dir, "ns-b")
	if err := os.WriteFile(sameA, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(sameA, sameB); err != nil {
		t.Fatal(err)
	}
	diff := filepath.Join(dir, "ns-other")
	if err := os.WriteFile(diff, []byte("b"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Same inode: invokes bindFn on the locked OS thread and captures its tid.
	var bindTid int
	fd, ok, err := bindSameNetns(func() string { return sameA }, sameB, func() (int, error) {
		bindTid = unix.Gettid()
		return 77, nil
	})
	if err != nil || !ok || fd != 77 || bindTid <= 0 {
		t.Fatalf("same netns = (%d, %v, %v, tid=%d), want (77, true, nil)", fd, ok, err, bindTid)
	}

	// Mismatched inode: returns ok=false without invoking bindFn.
	called := false
	fd2, ok2, err2 := bindSameNetns(func() string { return sameA }, diff, func() (int, error) {
		called = true
		return 88, nil
	})
	if err2 != nil || ok2 || fd2 != -1 || called {
		t.Fatalf("different netns = (%d, %v, %v, called=%v), want (-1, false, nil, false)", fd2, ok2, err2, called)
	}
}
