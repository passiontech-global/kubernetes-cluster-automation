// sysctl.go — shared sysctl/sysfs/cgroup writer with PID-1 /proc/1/root
// and nsenter fallback. DaemonSet pods often mount /proc/sys or /host/sys
// read-only (EROFS/EACCES), so direct writes must try PID 1's mount namespace
// and fall back to RunHostCmd (`nsenter -t 1 ...`) when needed.
package hostexec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// SysctlWriter writes sysctl (/proc/sys/*), sysfs (/sys/*), and cgroup
// control files across standalone hosts and DaemonSet pods.
type SysctlWriter struct {
	HostRoot   string
	ProcRoot   string
	RunHostCmd func(ctx context.Context, argv ...string) (string, error)
}

// WriteSysctlDirect writes val to an existing kernel virtual file using raw
// blocking syscalls (O_WRONLY|O_TRUNC|O_CLOEXEC, without O_CREAT so absent
// /proc/1/root targets return ENOENT). Bypassing os.OpenFile avoids Go's
// O_NONBLOCK + epoll registration, which hangs permanently in runtime_pollWait
// when cgroupfs/kernfs files (e.g. memory.reclaim) implement .poll() and
// return EAGAIN without emitting EPOLLOUT.
func WriteSysctlDirect(path, val string) error {
	var (
		fd  int
		err error
	)
	for {
		fd, err = syscall.Open(path, syscall.O_WRONLY|syscall.O_TRUNC|syscall.O_CLOEXEC, 0)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	werr := writeSysctlFD(fd, path, val)
	if cerr := syscall.Close(fd); werr == nil && cerr != nil {
		werr = &os.PathError{Op: "close", Path: path, Err: cerr}
	}
	return werr
}

func writeSysctlFD(fd int, path, val string) error {
	rem := []byte(val)
	for len(rem) > 0 {
		n, err := syscall.Write(fd, rem)
		if n > 0 {
			rem = rem[n:]
		}
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return &os.PathError{Op: "write", Path: path, Err: err}
		}
		if n == 0 {
			return &os.PathError{Op: "write", Path: path, Err: io.ErrUnexpectedEOF}
		}
	}
	return nil
}

// Write writes value to targetPath.
//
// When HostRoot is configured for pod mode (non-empty and != "/") and
// targetPath maps to a host /proc or /sys path, Write tries
// <ProcRoot>/1/root/<hostTarget> first and falls back to RunHostCmd
// (`sh -c "printf '%s' \"$1\" > \"$2\"" sh <value> <hostTarget>`).
//
// In standalone/test mode (HostRoot == "/" or "", or targetPath is a test
// path outside ProcRoot/HostRoot), Write uses WriteSysctlDirect when targetPath
// maps to a /proc/sys/ or /sys/ path (avoiding Go's O_NONBLOCK + epoll hang
// on kernfs/cgroupfs files), and os.WriteFile for unmapped test files. If
// direct write fails with EROFS/EACCES/EPERM/ENOENT on a mapped path, it still
// tries <ProcRoot>/1/root/<hostTarget> and RunHostCmd when available.
func (w SysctlWriter) Write(ctx context.Context, targetPath, value string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	hostTarget, proc1Path, mapped := mapSysctlTarget(w.HostRoot, w.ProcRoot, targetPath)
	podMode := w.HostRoot != "" && filepath.Clean(w.HostRoot) != "/"

	if !podMode || !mapped {
		var err error
		if mapped {
			err = WriteSysctlDirect(targetPath, value)
		} else {
			err = os.WriteFile(targetPath, []byte(value), 0o644)
		}
		if err == nil || !mapped || !isSysctlFallbackErr(err) {
			return err
		}
		ferr := w.writeViaPID1(ctx, hostTarget, proc1Path, value)
		if ferr == nil {
			return nil
		}
		return fmt.Errorf("direct: %w; fallback: %w", err, ferr)
	}

	return w.writeViaPID1(ctx, hostTarget, proc1Path, value)
}

func (w SysctlWriter) writeViaPID1(ctx context.Context, hostTarget, proc1Path, value string) error {
	proc1Err := WriteSysctlDirect(proc1Path, value)
	if proc1Err == nil {
		return nil
	}
	if w.RunHostCmd == nil {
		return proc1Err
	}
	out, err := w.RunHostCmd(ctx, "sh", "-c", "printf '%s' \"$1\" > \"$2\"", "sh", value, hostTarget)
	if err != nil {
		if trimmed := strings.TrimSpace(out); trimmed != "" {
			return fmt.Errorf("%w (%s)", err, trimmed)
		}
		return err
	}
	return nil
}

func isSysctlFallbackErr(err error) bool {
	return errors.Is(err, syscall.EROFS) ||
		errors.Is(err, syscall.EACCES) ||
		errors.Is(err, syscall.EPERM) ||
		errors.Is(err, os.ErrPermission) ||
		errors.Is(err, os.ErrNotExist)
}

func mapSysctlTarget(hostRoot, procRoot, targetPath string) (hostTarget, proc1Path string, mapped bool) {
	if targetPath == "" {
		return "", "", false
	}
	if procRoot == "" {
		procRoot = "/proc"
	}
	cleanedTarget := filepath.Clean(targetPath)
	cleanedProc := filepath.Clean(procRoot)

	if rel, ok := trimPathPrefix(cleanedTarget, cleanedProc); ok {
		return "/proc/" + filepath.ToSlash(rel), filepath.Join(cleanedProc, "1", "root", "proc", rel), true
	}
	if hostRoot != "" {
		cleanedHost := filepath.Clean(hostRoot)
		if cleanedHost != "/" {
			if rel, ok := trimPathPrefix(cleanedTarget, cleanedHost); ok {
				return "/" + filepath.ToSlash(rel), filepath.Join(cleanedProc, "1", "root", rel), true
			}
		}
	}
	if strings.HasPrefix(cleanedTarget, "/proc/sys/") || strings.HasPrefix(cleanedTarget, "/sys/") {
		rel := strings.TrimPrefix(cleanedTarget, "/")
		return filepath.ToSlash(cleanedTarget), filepath.Join(cleanedProc, "1", "root", rel), true
	}
	return "", "", false
}

func trimPathPrefix(path, prefix string) (string, bool) {
	if prefix == "" || prefix == "/" {
		return "", false
	}
	p := prefix + string(filepath.Separator)
	if !strings.HasPrefix(path, p) {
		return "", false
	}
	rel := strings.TrimPrefix(path, p)
	if rel == "" {
		return "", false
	}
	return rel, true
}
