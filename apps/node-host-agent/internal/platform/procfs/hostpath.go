// hostpath.go — shared host-root symlink confinement and bounded regular-file
// reading helpers consolidated from domain/k0sconfig and
// controllerhygiene/apiserver/kmsv2_guard.
package procfs

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// ReadRegularBounded opens path non-blockingly (O_NONBLOCK so a named FIFO
// never stalls the caller), verifies via fstat that the fd refers to a regular
// file of at most maxBytes, and reads at most maxBytes+1 bytes via LimitReader.
func ReadRegularBounded(path string, maxBytes int64) ([]byte, error) {
	if path == "" || strings.ContainsRune(path, 0) {
		return nil, errors.New("empty or NUL path")
	}
	if maxBytes < 0 {
		return nil, fmt.Errorf("invalid maxBytes %d", maxBytes)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("non-regular file %s (mode %s)", path, fi.Mode())
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d bytes (%d bytes)", path, maxBytes, fi.Size())
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d bytes", path, maxBytes)
	}
	return data, nil
}

// ConfinedHostPath validates path against empty/NUL/traversal segments and,
// when hostRoot is configured (non-empty and not "/") and path is lexically
// inside hostRoot, verifies via chrooted symlink resolution that no symlink
// escapes hostRoot. Returns the lexical confined path so callers that perform
// os.Lstat anti-symlink checks (e.g. before writing) still observe leaf symlinks.
// Rejects absolute symlinks whose targets lie outside hostRoot because opening
// the lexical path from a container would resolve against container /.
// Read-only callers that should follow host absolute symlinks should use
// ResolveConfinedHostPath.
func ConfinedHostPath(hostRoot, path string) (string, error) {
	return confineHostPath(hostRoot, path, false, false)
}

// JoinConfinedHostPath joins path under hostRoot (unless already prefixed with
// hostRoot) and validates against traversal and symlink escape outside hostRoot,
// returning the lexical joined path. Rejects absolute symlinks pointing outside
// hostRoot; read-only callers that should follow host absolute symlinks should
// use JoinResolveConfinedHostPath.
func JoinConfinedHostPath(hostRoot, path string) (string, error) {
	return confineHostPath(hostRoot, path, true, false)
}

// ResolveConfinedHostPath is like ConfinedHostPath but returns the chrooted
// symlink-resolved path under hostRoot so callers opening rotating host
// absolute symlinks (e.g. kubelet-client-current.pem -> /var/lib/k0s/pki/...)
// read the real host target instead of evaluating the symlink against container /.
func ResolveConfinedHostPath(hostRoot, path string) (string, error) {
	return confineHostPath(hostRoot, path, false, true)
}

// JoinResolveConfinedHostPath is like JoinConfinedHostPath but returns the
// chrooted symlink-resolved path under hostRoot.
func JoinResolveConfinedHostPath(hostRoot, path string) (string, error) {
	return confineHostPath(hostRoot, path, true, true)
}

func confineHostPath(hostRoot, path string, join, returnResolved bool) (string, error) {
	if path == "" || strings.ContainsRune(path, 0) {
		return "", errors.New("empty or NUL path")
	}
	for _, seg := range strings.Split(filepath.ToSlash(path), "/") {
		if seg == ".." {
			return "", fmt.Errorf("path %q contains traversal segment", path)
		}
	}
	cleaned := filepath.Clean(path)
	if cleaned == "." || cleaned == ".." {
		return "", fmt.Errorf("invalid path %q", path)
	}
	if hostRoot == "" || filepath.Clean(hostRoot) == "/" {
		return cleaned, nil
	}
	hr := filepath.Clean(hostRoot)
	target := cleaned
	if join {
		if cleaned != hr && !strings.HasPrefix(cleaned, hr+string(filepath.Separator)) {
			target = filepath.Join(hr, cleaned)
		}
		if !withinDir(hr, target) {
			return "", fmt.Errorf("path %q escapes HostRoot %q", path, hr)
		}
	} else if !withinDir(hr, target) {
		return cleaned, nil
	}
	hrReal, err := filepath.EvalSymlinks(hr)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return target, nil
		}
		return "", fmt.Errorf("resolve HostRoot %q: %w", hr, err)
	}
	resolved, sawAbsSymlink, err := resolveChrootedHostPath(hrReal, hr, target, path)
	if err != nil {
		return "", err
	}
	if returnResolved {
		return resolved, nil
	}
	if sawAbsSymlink {
		return "", fmt.Errorf("path %q escapes HostRoot via absolute symlink", path)
	}
	return target, nil
}

func withinDir(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

const maxHostPathSymlinkHops = 40

// resolveChrootedHostPath iteratively walks target relative to hrReal,
// resolving symlinks as if chrooted inside hrReal: absolute symlink targets
// (such as rotating kubelet-client-current.pem -> /var/lib/k0s/pki/...) are
// re-prefixed with hrReal instead of evaluated against the container's /,
// while every hop is checked against withinDir(hrReal, ...) and capped at 40
// hops. Returns the resolved path under hrReal and whether an absolute symlink
// pointing outside hrReal was traversed so non-resolving callers reject it.
func resolveChrootedHostPath(hrReal, hr, target, orig string) (string, bool, error) {
	rel, err := filepath.Rel(hr, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false, fmt.Errorf("path %q escapes HostRoot %q", orig, hr)
	}
	parts := splitPathSegments(rel)
	cur := hrReal
	hops := 0
	pendingFromSymlink := 0
	sawAbsSymlink := false

	for len(parts) > 0 {
		seg := parts[0]
		parts = parts[1:]
		fromSymlink := pendingFromSymlink > 0
		if fromSymlink {
			pendingFromSymlink--
		}
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if cur == hrReal {
				return "", sawAbsSymlink, fmt.Errorf("path %q escapes HostRoot via symlink", orig)
			}
			next := filepath.Dir(cur)
			if !withinDir(hrReal, next) {
				return "", sawAbsSymlink, fmt.Errorf("path %q escapes HostRoot via symlink", orig)
			}
			cur = next
			continue
		}

		next := filepath.Join(cur, seg)
		if !withinDir(hrReal, next) {
			return "", sawAbsSymlink, fmt.Errorf("path %q escapes HostRoot via symlink", orig)
		}
		fi, lerr := os.Lstat(next)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				if fromSymlink || pendingFromSymlink > 0 {
					if sawAbsSymlink {
						return "", true, fmt.Errorf("path %q escapes HostRoot via symlink", orig)
					}
					return "", false, fmt.Errorf("path %q has unresolvable symlink %q: %w", orig, next, lerr)
				}
				// All preceding segments/symlinks resolved inside hrReal; only
				// a trailing non-symlink component of the original path does
				// not exist yet.
				if hops == 0 {
					return target, false, nil
				}
				tail := append([]string{seg}, parts...)
				final := filepath.Join(append([]string{cur}, tail...)...)
				if !withinDir(hrReal, final) {
					return "", sawAbsSymlink, fmt.Errorf("path %q escapes HostRoot via symlink", orig)
				}
				return final, sawAbsSymlink, nil
			}
			return "", sawAbsSymlink, fmt.Errorf("stat path %q: %w", orig, lerr)
		}

		if fi.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > maxHostPathSymlinkHops {
				return "", sawAbsSymlink, fmt.Errorf("path %q exceeds max symlink depth (%d)", orig, maxHostPathSymlinkHops)
			}
			linkTarget, rerr := os.Readlink(next)
			if rerr != nil {
				return "", sawAbsSymlink, fmt.Errorf("readlink %q: %w", next, rerr)
			}
			if linkTarget == "" || strings.ContainsRune(linkTarget, 0) {
				return "", sawAbsSymlink, fmt.Errorf("path %q has invalid symlink target %q", orig, linkTarget)
			}
			var linkSegs []string
			if filepath.IsAbs(linkTarget) {
				cur = hrReal
				if withinDir(hrReal, linkTarget) {
					r, _ := filepath.Rel(hrReal, linkTarget)
					linkSegs = splitPathSegments(r)
				} else {
					sawAbsSymlink = true
					linkSegs = splitPathSegments(strings.TrimPrefix(filepath.ToSlash(linkTarget), "/"))
				}
			} else {
				linkSegs = splitPathSegments(linkTarget)
			}
			parts = append(linkSegs, parts...)
			pendingFromSymlink += len(linkSegs)
			continue
		}

		cur = next
	}

	if !withinDir(hrReal, cur) {
		return "", sawAbsSymlink, fmt.Errorf("path %q escapes HostRoot via symlink", orig)
	}
	if hops == 0 {
		return target, false, nil
	}
	return cur, sawAbsSymlink, nil
}

func splitPathSegments(p string) []string {
	if p == "" || p == "." {
		return nil
	}
	raw := strings.Split(filepath.ToSlash(p), "/")
	out := make([]string, 0, len(raw))
	for _, seg := range raw {
		if seg == "" || seg == "." {
			continue
		}
		out = append(out, seg)
	}
	return out
}
