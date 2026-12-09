package hostexec

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestSysctlWriter_PodModeProc1AndNsenterFallback(t *testing.T) {
	root := t.TempDir()
	procRoot := filepath.Join(root, "proc")
	hostRoot := filepath.Join(root, "host")
	target := filepath.Join(procRoot, "sys", "vm", "drop_caches")
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Pod mode without /proc/1/root entry falls back to RunHostCmd and leaves
	// container-view /proc/sys untouched.
	var cmds [][]string
	w := SysctlWriter{
		HostRoot: hostRoot,
		ProcRoot: procRoot,
		RunHostCmd: func(_ context.Context, argv ...string) (string, error) {
			cmds = append(cmds, append([]string(nil), argv...))
			return "", nil
		},
	}
	if err := w.Write(context.Background(), target, "2\n"); err != nil {
		t.Fatalf("Write pod fallback err: %v", err)
	}
	if len(cmds) != 1 {
		t.Fatalf("RunHostCmd calls = %d, want 1", len(cmds))
	}
	want := []string{"sh", "-c", "printf '%s' \"$1\" > \"$2\"", "sh", "2\n", "/proc/sys/vm/drop_caches"}
	if strings.Join(cmds[0], "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("argv = %q, want %q", cmds[0], want)
	}
	if got, _ := os.ReadFile(target); string(got) != "0\n" {
		t.Fatalf("direct target mutated in pod mode: %q", got)
	}

	// 2. When /proc/1/root/... exists and is writable, it writes directly and skips RunHostCmd.
	proc1 := filepath.Join(procRoot, "1", "root", "proc", "sys", "vm", "drop_caches")
	if err := os.MkdirAll(filepath.Dir(proc1), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(proc1, []byte("0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := w.Write(context.Background(), target, "2\n"); err != nil {
		t.Fatalf("Write proc1 direct err: %v", err)
	}
	if len(cmds) != 1 {
		t.Fatalf("RunHostCmd called despite writable /proc/1/root (%d calls)", len(cmds))
	}
	if got, _ := os.ReadFile(proc1); string(got) != "2\n" {
		t.Fatalf("proc1 = %q, want %q", got, "2\n")
	}

	// 3. HostRoot-prefixed sysfs path maps to /sys/... in RunHostCmd.
	sysTarget := filepath.Join(hostRoot, "sys", "devices", "system", "clocksource", "clocksource0", "current_clocksource")
	if err := w.Write(context.Background(), sysTarget, "kvm-clock\n"); err != nil {
		t.Fatalf("Write host sysfs err: %v", err)
	}
	if len(cmds) != 2 {
		t.Fatalf("RunHostCmd calls = %d, want 2", len(cmds))
	}
	if cmds[1][5] != "/sys/devices/system/clocksource/clocksource0/current_clocksource" {
		t.Fatalf("hostTarget = %q", cmds[1][5])
	}
}

func TestSysctlWriter_StandaloneAndReadOnlyFallback(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0444 does not block root")
	}
	root := t.TempDir()
	procRoot := filepath.Join(root, "proc")
	target := filepath.Join(procRoot, "sys", "fs", "mount-max")
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("100\n"), 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(target, 0o644) })

	var cmds [][]string
	w := SysctlWriter{
		HostRoot: "/",
		ProcRoot: procRoot,
		RunHostCmd: func(_ context.Context, argv ...string) (string, error) {
			cmds = append(cmds, append([]string(nil), argv...))
			return "", nil
		},
	}
	if err := w.Write(context.Background(), target, "200\n"); err != nil {
		t.Fatalf("Write read-only fallback err: %v", err)
	}
	if len(cmds) != 1 || cmds[0][5] != "/proc/sys/fs/mount-max" {
		t.Fatalf("fallback cmds = %v", cmds)
	}

	// Failed RunHostCmd returns formatted output error.
	wErr := SysctlWriter{
		HostRoot: filepath.Join(root, "host"),
		ProcRoot: procRoot,
		RunHostCmd: func(context.Context, ...string) (string, error) {
			return "permission denied\n", errors.New("exit status 1")
		},
	}
	if err := wErr.Write(context.Background(), target, "200\n"); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("expected stderr detail in error, got %v", err)
	}
}

func TestWriteSysctlDirect_WritesTruncatesAndDoesNotCreate(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "knob")
	if err := os.WriteFile(existing, []byte("123456789\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteSysctlDirect(existing, "42\n"); err != nil {
		t.Fatalf("WriteSysctlDirect existing: %v", err)
	}
	if got, err := os.ReadFile(existing); err != nil || string(got) != "42\n" {
		t.Fatalf("existing = (%q, %v), want %q", got, err, "42\n")
	}

	if err := WriteSysctlDirect(existing, ""); err != nil {
		t.Fatalf("WriteSysctlDirect truncate: %v", err)
	}
	if got, err := os.ReadFile(existing); err != nil || len(got) != 0 {
		t.Fatalf("truncated = (%q, %v), want empty", got, err)
	}

	absent := filepath.Join(dir, "absent")
	err := WriteSysctlDirect(absent, "1\n")
	if !os.IsNotExist(err) {
		t.Fatalf("WriteSysctlDirect absent err = %v, want ENOENT", err)
	}
	if _, serr := os.Stat(absent); !os.IsNotExist(serr) {
		t.Fatalf("WriteSysctlDirect created absent file: %v", serr)
	}
}

func TestWriteSysctlFD_ReturnsEAGAINImmediatelyWithoutPoller(t *testing.T) {
	var fds [2]int
	if err := syscall.Pipe(fds[:]); err != nil {
		t.Fatalf("syscall.Pipe: %v", err)
	}
	defer func() {
		_ = syscall.Close(fds[0])
		_ = syscall.Close(fds[1])
	}()
	if err := syscall.SetNonblock(fds[1], true); err != nil {
		t.Fatalf("SetNonblock: %v", err)
	}

	buf := make([]byte, 4096)
	for {
		_, err := syscall.Write(fds[1], buf)
		if errors.Is(err, syscall.EAGAIN) {
			break
		}
		if err != nil {
			t.Fatalf("prefill pipe write: %v", err)
		}
	}

	done := make(chan error, 1)
	go func() {
		done <- writeSysctlFD(fds[1], "memory.reclaim", "1024\n")
	}()

	select {
	case err := <-done:
		if !errors.Is(err, syscall.EAGAIN) {
			t.Fatalf("writeSysctlFD err = %v, want EAGAIN", err)
		}
	case <-time.After(time.Second):
		t.Fatal("writeSysctlFD blocked on EAGAIN instead of returning immediately")
	}
}

func TestSysctlWriter_StandaloneUsesWriteSysctlDirectWithoutOCreat(t *testing.T) {
	root := t.TempDir()
	procRoot := filepath.Join(root, "proc")
	existing := filepath.Join(procRoot, "sys", "vm", "swappiness")
	if err := os.MkdirAll(filepath.Dir(existing), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(existing, []byte("60\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	w := SysctlWriter{
		HostRoot: "/",
		ProcRoot: procRoot,
	}
	if err := w.Write(context.Background(), existing, "10\n"); err != nil {
		t.Fatalf("standalone Write existing mapped sysctl: %v", err)
	}
	if got, err := os.ReadFile(existing); err != nil || string(got) != "10\n" {
		t.Fatalf("existing = (%q, %v), want %q", got, err, "10\n")
	}

	// Absent mapped /proc/sys path must return ENOENT without creating a file
	// (WriteSysctlDirect omits O_CREAT unlike os.WriteFile).
	absent := filepath.Join(procRoot, "sys", "vm", "absent_knob")
	err := w.Write(context.Background(), absent, "1\n")
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("standalone Write absent mapped sysctl err = %v, want ENOENT", err)
	}
	if _, serr := os.Stat(absent); !os.IsNotExist(serr) {
		t.Fatalf("standalone Write created absent sysctl file (used os.WriteFile O_CREAT instead of WriteSysctlDirect)")
	}
}
