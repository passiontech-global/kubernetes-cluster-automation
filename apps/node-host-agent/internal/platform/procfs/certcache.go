// certcache.go — FD-pinned stat-key file cache and PEM bundle parser.
// Opening the file once, calling f.Stat() on the open descriptor, and
// reading bytes from that same descriptor eliminates the stat-then-open
// TOCTOU race across certificate and kubeconfig expiry watchers.
package procfs

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"syscall"
	"time"
)

const maxPinnedFileBytes = 16 << 20 // 16 MiB bound for cert/kubeconfig files

// ErrNoPEMCert reports that a PEM bundle contained no parseable X.509 certificate.
var ErrNoPEMCert = errors.New("no PEM certificate in bundle")

type pinnedEntry[T any] struct {
	statKey string
	val     T
}

// PinnedFileCache caches parsed values per path keyed by the open FD's
// (dev, ino, size, mtime_nsec) fingerprint. Both the stat check and any
// fallback read use the same open *os.File so an atomic rename cannot
// pair an old stat fingerprint with new file bytes.
type PinnedFileCache[T any] struct {
	mu sync.Mutex
	m  map[string]pinnedEntry[T]
}

// Get opens path once, inspects the open descriptor's stat fingerprint,
// and returns the cached entry if the fingerprint matches (and valid is
// nil or returns true). On cache miss, it reads from that same open FD
// and invokes parse(data); when cacheable is true, the returned value
// is stored under that FD's stat fingerprint. Any open/stat/read error
// clears any prior cached entry for path.
func (c *PinnedFileCache[T]) Get(
	path string,
	valid func(T) bool,
	parse func(data []byte) (val T, cacheable bool, err error),
) (T, error) {
	f, key, err := openAndStatPinned(path)
	if err != nil {
		c.delete(path)
		var zero T
		return zero, err
	}
	defer func() { _ = f.Close() }()

	c.mu.Lock()
	ent, hit := c.m[path]
	c.mu.Unlock()
	if hit && ent.statKey == key && (valid == nil || valid(ent.val)) {
		return ent.val, nil
	}

	data, err := readAllPinned(path, f)
	if err != nil {
		c.delete(path)
		var zero T
		return zero, err
	}
	val, cacheable, err := parse(data)
	if cacheable {
		c.mu.Lock()
		if c.m == nil {
			c.m = make(map[string]pinnedEntry[T])
		}
		c.m[path] = pinnedEntry[T]{statKey: key, val: val}
		c.mu.Unlock()
	}
	return val, err
}

func (c *PinnedFileCache[T]) delete(path string) {
	c.mu.Lock()
	delete(c.m, path)
	c.mu.Unlock()
}

// ReadPinned opens path once, computes its FD-pinned stat fingerprint,
// and reads the file's contents from that same descriptor.
func ReadPinned(path string) (data []byte, statKey string, err error) {
	f, key, err := openAndStatPinned(path)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = f.Close() }()

	data, err = readAllPinned(path, f)
	if err != nil {
		return nil, "", err
	}
	return data, key, nil
}

// Sha256Cached returns the lowercase hex SHA-256 digest of path, computing it
// from the open descriptor only when its (dev, ino, size, mtime_nsec) stat key
// changes. Missing or unstatable files return an error without keeping stale cache.
func Sha256Cached(cache *PinnedFileCache[string], path string) (string, error) {
	return cache.Get(path, nil, func(data []byte) (string, bool, error) {
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:]), true, nil
	})
}

// StatKey opens path without blocking on FIFOs and returns its
// dev:ino:size:mtime_nsec fingerprint from f.Stat().
func StatKey(path string) (string, error) {
	f, key, err := openAndStatPinned(path)
	if err != nil {
		return "", err
	}
	_ = f.Close()
	return key, nil
}

func openAndStatPinned(path string) (*os.File, string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, "", err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, "", err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, "", fmt.Errorf("stat %s: not a regular file", path)
	}
	if fi.Size() > maxPinnedFileBytes {
		_ = f.Close()
		return nil, "", fmt.Errorf("read %s: exceeds %d byte limit", path, maxPinnedFileBytes)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		_ = f.Close()
		return nil, "", fmt.Errorf("stat %s: unexpected FileInfo.Sys type %T", path, fi.Sys())
	}
	key := fmt.Sprintf("%d:%d:%d:%d", st.Dev, st.Ino, fi.Size(), fi.ModTime().UnixNano())
	return f, key, nil
}

func readAllPinned(path string, f *os.File) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(f, maxPinnedFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPinnedFileBytes {
		return nil, fmt.Errorf("read %s: exceeds %d byte limit", path, maxPinnedFileBytes)
	}
	return data, nil
}

// ParsePEMCertBundle parses a PEM certificate bundle, returning the first
// non-CA leaf certificate (falling back to the first parseable cert if
// only CA certificates are present) and the earliest NotAfter timestamp.
func ParsePEMCertBundle(data []byte) (leaf *x509.Certificate, minNotAfter time.Time, err error) {
	var first *x509.Certificate
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		crt, parseErr := x509.ParseCertificate(block.Bytes)
		if parseErr != nil {
			continue
		}
		if first == nil {
			first = crt
			minNotAfter = crt.NotAfter
		} else if crt.NotAfter.Before(minNotAfter) {
			minNotAfter = crt.NotAfter
		}
		if leaf == nil && !crt.IsCA {
			leaf = crt
		}
	}
	if first == nil {
		return nil, time.Time{}, ErrNoPEMCert
	}
	if leaf == nil {
		leaf = first
	}
	return leaf, minNotAfter, nil
}
