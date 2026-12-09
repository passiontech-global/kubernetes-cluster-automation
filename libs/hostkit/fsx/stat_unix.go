//go:build unix

// stat_unix.go — the unix half of the platform split: rename(2)
// errno classification and the syscall.Stat_t stat fingerprint.
// stat_other.go carries the !unix stubs so the package compiles on
// every GOOS.
package fsx

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// isBindMountRenameErr reports whether a rename failure is the
// file-level bind-mount blind spot (EBUSY — the DaemonSet's
// /host/etc/hosts shape) or a cross-filesystem EXDEV, both of which
// degrade to the direct-write fallback in WriteFileAtomic*.
func isBindMountRenameErr(err error) bool {
	return errors.Is(err, syscall.EBUSY) || errors.Is(err, syscall.EXDEV)
}

// isBindMountEBUSYErr reports specifically whether a rename failure
// is EBUSY (bind-mounted target), which WriteFileAtomic* memoizes so
// subsequent writes skip the doomed tmp+fsync+rename cycle.
func isBindMountEBUSYErr(err error) bool {
	return errors.Is(err, syscall.EBUSY)
}

// fileIdentity fingerprints one generation of the file at a path:
// dev+ino name the inode, size+mtime name the content generation.
// dev+ino ALONE are not enough — an unlink+recreate in the same
// directory can hand the new file the just-freed inode (the
// allocator reuses it), which is exactly the bind-mount replacement
// the memo must detect; size+mtime almost always differ across a
// replace, and the memo re-stamps them after every direct write so
// our own writes never read as a replacement.
type fileIdentity struct {
	dev   uint64
	ino   uint64
	size  int64
	mtime int64 // UnixNano
}

// statFileIdentity fingerprints path for the bind-mount memo — see
// fileIdentity for why the fingerprint is wider than dev+ino. Uses
// os.Lstat and requires a regular file so symlinks are never memoized.
func statFileIdentity(path string) (fileIdentity, bool) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return fileIdentity{}, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fileIdentity{}, false
	}
	return fileIdentity{
		dev:   st.Dev,
		ino:   st.Ino,
		size:  fi.Size(),
		mtime: fi.ModTime().UnixNano(),
	}, true
}

// openDirectWrite opens path for writeFileDirect without TOCTOU between
// existence detection and open, and without following symlinks (O_NOFOLLOW).
// If path is an existing symlink, it is unlinked and recreated as a regular
// file (matching rename(2) replacement semantics) without touching the
// symlink target. Returns (file, created, err).
func openDirectWrite(path string) (*os.File, bool, error) {
	return openDirectWriteWithRemove(path, os.Remove)
}

func openDirectWriteWithRemove(path string, remove func(string) error) (*os.File, bool, error) {
	const attempts = 3
	for range attempts {
		// Create new files owner-only (0o600) so restrictive callers (e.g. Mode: 0o600)
		// never expose a world-readable inode before f.Chmod(mode) runs; writeFileDirectWith
		// promotes default (Mode: 0) creations to 0o644 afterwards.
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
		if err == nil {
			return f, true, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, false, err
		}
		// Open with O_NONBLOCK so a FIFO target with no reader fails
		// immediately (ENXIO) instead of blocking indefinitely, then verify
		// via f.Stat() that the opened fd is a regular file (rejecting FIFOs
		// that already have a reader or other non-regular targets).
		f, err = os.OpenFile(path, os.O_WRONLY|os.O_TRUNC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
		if err == nil {
			fi, statErr := f.Stat()
			if statErr != nil {
				_ = f.Close()
				return nil, false, statErr
			}
			if !fi.Mode().IsRegular() {
				_ = f.Close()
				return nil, false, fmt.Errorf("open direct write %s: target is not a regular file (mode %s)", path, fi.Mode())
			}
			if rc, rcErr := f.SyscallConn(); rcErr == nil {
				_ = rc.Control(func(fd uintptr) {
					_ = syscall.SetNonblock(int(fd), false)
				})
			}
			return f, false, nil
		}
		if errors.Is(err, syscall.ELOOP) {
			// Symlink at path: rename(2) replaces symlinks rather than
			// following them. Remove only the symlink entry so the next
			// iteration creates a regular file without touching its target.
			if rerr := remove(path); rerr != nil {
				if errors.Is(rerr, fs.ErrNotExist) {
					// Symlink vanished between O_NOFOLLOW and Remove; retry create.
					continue
				}
				return nil, false, rerr
			}
			continue
		}
		if errors.Is(err, fs.ErrNotExist) {
			// Target vanished between O_EXCL and O_TRUNC; retry create.
			continue
		}
		return nil, false, err
	}
	return nil, false, fmt.Errorf("open direct write %s: concurrent target churn", path)
}

// FileStatKey fingerprints a file's identity+generation WITHOUT
// reading it: dev, inode, size and mtime. Every writer in this
// tree stages via atomic rename (WriteAtomic family), which always
// lands a NEW inode — so an unchanged key proves the bytes cannot
// have changed and callers may skip re-reading/re-parsing the file
// (CA bundles, X.509 certs, rendered confs all re-stat per cycle).
// A missing file returns the os.Stat error verbatim.
func FileStatKey(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	// os.Stat results expose *syscall.Stat_t on unix — the x/sys
	// unix.Stat_t is a distinct type and the assertion would always
	// fail.
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "", fmt.Errorf("stat %s: unexpected FileInfo.Sys type %T", path, fi.Sys())
	}
	return fmt.Sprintf("%d:%d:%d:%d",
		st.Dev, st.Ino, fi.Size(), fi.ModTime().UnixNano()), nil
}
