package hostexec

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestDropPageCacheOnOpenFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f.bin")
	if err := os.WriteFile(p, []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	DropPageCache(f) // must not panic / must be callable on a regular file
}

func TestReadFileNoCacheReturnsContent(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f.bin")
	want := []byte("hello pagecache")
	if err := os.WriteFile(p, want, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFileNoCache(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("ReadFileNoCache = %q, want %q", got, want)
	}
	if _, err := ReadFileNoCache(filepath.Join(t.TempDir(), "missing")); !os.IsNotExist(err) {
		t.Fatalf("ReadFileNoCache missing err = %v, want ENOENT", err)
	}
}

func TestSha256FileNoCacheMatchesDigest(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f.bin")
	payload := make([]byte, 3<<20)
	for i := range payload {
		payload[i] = byte(i)
	}
	if err := os.WriteFile(p, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	sum, err := Sha256FileNoCache(p)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256(payload)
	if sum != hex.EncodeToString(want[:]) {
		t.Fatalf("Sha256FileNoCache = %s, want %s", sum, hex.EncodeToString(want[:]))
	}
	if _, err := Sha256FileNoCache(filepath.Join(t.TempDir(), "missing")); !os.IsNotExist(err) {
		t.Fatalf("Sha256FileNoCache missing err = %v, want ENOENT", err)
	}
}
