package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/releaseglob"
)

func TestGengolangciCLI(t *testing.T) {
	root := releaseglob.RepoRoot(t)
	archPath := filepath.Join(root, "arch-layers.yml")
	golangciPath := filepath.Join(root, ".golangci.yml")

	// --check against committed .golangci.yml succeeds.
	var stdout, stderr bytes.Buffer
	if err := run([]string{"--in", archPath, "--check", golangciPath}, &stdout, &stderr); err != nil {
		t.Fatalf("run(--check synced) unexpected error: %v", err)
	}

	// --check against drifted file fails cleanly.
	stalePath := filepath.Join(t.TempDir(), "stale.golangci.yml")
	if err := os.WriteFile(stalePath, []byte("version: \"2\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"--in", archPath, "--check", stalePath}, &stdout, &stderr); err == nil || !strings.Contains(err.Error(), "out of sync") {
		t.Fatalf("run(--check stale) = %v, want out-of-sync error", err)
	}

	// --check against missing file fails cleanly.
	if err := run([]string{"--in", archPath, "--check", filepath.Join(t.TempDir(), "missing.yml")}, &stdout, &stderr); err == nil {
		t.Fatal("expected error when --check target is missing")
	}

	// --in missing fails cleanly.
	if err := run([]string{"--in", filepath.Join(t.TempDir(), "missing-arch.yml"), "--check", golangciPath}, &stdout, &stderr); err == nil {
		t.Fatal("expected error when --in file is missing")
	}

	// --write produces byte-identical output to committed .golangci.yml.
	outPath := filepath.Join(t.TempDir(), ".golangci.yml")
	if err := run([]string{"--in", archPath, "--write", outPath}, &stdout, &stderr); err != nil {
		t.Fatalf("run(--write) unexpected error: %v", err)
	}
	gotWritten, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(golangciPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotWritten, want) {
		t.Fatal("--write output differs from committed .golangci.yml")
	}

	// Default stdout mode produces identical output.
	stdout.Reset()
	if err := run([]string{"--in", archPath}, &stdout, &stderr); err != nil {
		t.Fatalf("run(stdout) unexpected error: %v", err)
	}
	if !bytes.Equal(stdout.Bytes(), want) {
		t.Fatal("stdout output differs from committed .golangci.yml")
	}
}
