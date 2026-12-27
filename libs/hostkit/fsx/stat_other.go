//go:build !unix

// stat_other.go — the !unix half of the platform split: no
// EBUSY/EXDEV bind-mount semantics and no syscall.Stat_t, so the
// rename fallback never triggers and FileStatKey fails loudly
// instead of returning a bogus fingerprint.
package fsx

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// isBindMountRenameErr is always false off unix — the EBUSY/EXDEV
// fallback exists for Linux bind mounts only.
func isBindMountRenameErr(error) bool { return false }

func isBindMountEBUSYErr(error) bool { return false }

type fileIdentity struct {
	dev   uint64
	ino   uint64
	size  int64
	mtime int64
}

func statFileIdentity(string) (fileIdentity, bool) { return fileIdentity{}, false }

func openDirectWrite(path string) (*os.File, bool, error) {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, false, err
	}
	defer root.Close()

	const attempts = 3
	for range attempts {
		if fi, err := root.Lstat(base); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			if rerr := root.Remove(base); rerr != nil {
				return nil, false, rerr
			}
		}
		// Create new files owner-only (0o600) to avoid a permission TOCTOU window
		// before writeFileDirectWith applies the target mode via f.Chmod.
		f, err := root.OpenFile(base, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return f, true, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, false, err
		}
		if fi, lerr := root.Lstat(base); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			continue
		}
		f, err = root.OpenFile(base, os.O_WRONLY|os.O_TRUNC, 0o600)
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
			return f, false, nil
		}
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		return nil, false, err
	}
	return nil, false, fmt.Errorf("open direct write %s: concurrent target churn", path)
}

// FileStatKey has no syscall.Stat_t to fingerprint on this
// platform; failing loudly beats a key that cannot detect change.
func FileStatKey(path string) (string, error) {
	return "", fmt.Errorf("stat %s: FileStatKey unsupported on this platform", path)
}
