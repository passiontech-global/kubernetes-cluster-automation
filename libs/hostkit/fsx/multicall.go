// multicall.go — streaming atomic file copy and relative-symlink multi-call
// binary installation (initContainer emptyDir safe, zero os.ReadFile RAM spike).
package fsx

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const copyBufferSize = 64 << 10

// CopyFileAtomic streams srcPath into a same-dir staging file at dstPath
// using a bounded 64 KiB io.CopyBuffer (never loading the whole file into RAM)
// and promotes it atomically with perm and parent-directory fsync.
func CopyFileAtomic(srcPath, dstPath string, perm fs.FileMode) error {
	return CopyFileAtomicWith(srcPath, dstPath, AtomicOpts{Mode: perm})
}

// CopyFileAtomicWith streams srcPath into dstPath via staging+Promote using
// opts (Mode, NoSync, AfterSync, Rename). Unlike WriteFileAtomicWith, it
// never falls back to in-place truncation because overwriting a running binary
// in place fails with ETXTBSY.
func CopyFileAtomicWith(srcPath, dstPath string, opts AtomicOpts) error {
	if srcPath == "" {
		return errors.New("fsx: copy atomic: empty source path")
	}
	if dstPath == "" {
		return errors.New("fsx: copy atomic: empty destination path")
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }()

	fi, err := src.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("fsx: copy %s: not a regular file", srcPath)
	}

	cleanDst := filepath.Clean(dstPath)
	dir := filepath.Dir(cleanDst)
	tmp, err := os.CreateTemp(dir, ".tmp-"+filepath.Base(cleanDst)+"-*")
	if err != nil {
		return err
	}
	buf := make([]byte, copyBufferSize)
	if _, err := io.CopyBuffer(tmp, src, buf); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return err
	}
	return Promote(tmp, cleanDst, Opts{
		Mode:      opts.Mode,
		DirSync:   !opts.NoSync,
		NoSync:    opts.NoSync,
		AfterSync: opts.AfterSync,
		Rename:    opts.Rename,
	})
}

// InstallMultiCall streams the currently running executable (os.Executable())
// once into dstDir/primaryName via CopyFileAtomic, and then atomically creates
// relative symlinks inside dstDir for each alias pointing to primaryName.
//
// Relative symlinks (alias -> primaryName, never to os.Executable()) ensure
// initContainer shared emptyDir volumes continue resolving regardless of the
// mount point inside downstream containers. Zero perm defaults to 0755.
func InstallMultiCall(dstDir, primaryName string, aliases []string, perm fs.FileMode) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("fsx: resolve executable: %w", err)
	}
	return installMultiCallFrom(exe, dstDir, primaryName, aliases, perm)
}

func validateBaseFilename(kind, name string) error {
	if name == "" || name == "." || name == ".." ||
		strings.ContainsAny(name, `/\`) ||
		filepath.Base(name) != name {
		return fmt.Errorf("fsx: install multicall: invalid %s %q", kind, name)
	}
	return nil
}

func installMultiCallFrom(srcPath, dstDir, primaryName string, aliases []string, perm fs.FileMode) error {
	if strings.TrimSpace(dstDir) == "" {
		return errors.New("fsx: install multicall: destination directory is required")
	}
	if err := validateBaseFilename("primary name", primaryName); err != nil {
		return err
	}
	for _, alias := range aliases {
		if err := validateBaseFilename("alias", alias); err != nil {
			return err
		}
	}
	if perm == 0 {
		perm = 0o755
	}
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	primaryPath := filepath.Join(dstDir, primaryName)
	if err := CopyFileAtomic(srcPath, primaryPath, perm); err != nil {
		return fmt.Errorf("fsx: install %s: %w", primaryPath, err)
	}
	seen := map[string]bool{primaryName: true}
	createdLink := false
	for _, alias := range aliases {
		if seen[alias] {
			continue
		}
		seen[alias] = true
		linkPath := filepath.Join(dstDir, alias)
		if err := atomicSymlink(primaryName, linkPath); err != nil {
			return fmt.Errorf("fsx: symlink %s -> %s: %w", linkPath, primaryName, err)
		}
		createdLink = true
	}
	if createdLink {
		if err := syncDir(dstDir); err != nil {
			return err
		}
	}
	return nil
}

func atomicSymlink(target, linkPath string) error {
	dir := filepath.Dir(linkPath)
	base := filepath.Base(linkPath)
	rename := currentRenameFile()
	for range 16 {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return err
		}
		tmp := filepath.Join(dir, ".tmp-"+base+"-"+hex.EncodeToString(b[:]))
		if err := os.Symlink(target, tmp); err != nil {
			if errors.Is(err, fs.ErrExist) {
				continue
			}
			return err
		}
		if err := rename(tmp, linkPath); err != nil {
			_ = os.Remove(tmp)
			return err
		}
		return nil
	}
	return fmt.Errorf("atomic symlink %s: exhausted temp name attempts", linkPath)
}
