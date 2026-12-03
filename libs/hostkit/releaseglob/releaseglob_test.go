package releaseglob

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestRepoRoot(t *testing.T) {
	root := RepoRoot(t)
	if _, err := os.Stat(filepath.Join(root, "go.work")); err != nil {
		t.Fatalf("RepoRoot(%q) missing go.work: %v", root, err)
	}
}

func TestDiffSets(t *testing.T) {
	want := map[string]bool{"a": true, "b": true}
	got := map[string]bool{"b": true, "c": true}
	missing, stale := diffSets(want, got)
	if !slices.Equal(missing, []string{"a"}) {
		t.Fatalf("missing = %v, want [a]", missing)
	}
	if !slices.Equal(stale, []string{"c"}) {
		t.Fatalf("stale = %v, want [c]", stale)
	}
}

func TestAllAppDockerfilesHostkitCopies(t *testing.T) {
	for _, app := range []string{
		"fence-agents",
		"holmesgpt-bridge",
		"node-automation-controller",
		"node-host-agent",
		"webhook-dispatcher",
	} {
		t.Run(app, func(t *testing.T) {
			CheckDockerfileHostkitCopies(t, app)
		})
	}
}

func TestCheckDockerfileHostkitCopiesValidation(t *testing.T) {
	imported := map[string]bool{
		"libs/hostkit/envx": true,
		"libs/hostkit/logx": true,
		"libs/jinja":        true,
	}

	valid := `
FROM golang:1.27.4-alpine AS build
COPY libs/hostkit/go.* libs/hostkit/
COPY libs/hostkit/envx/ /src/libs/hostkit/envx/
COPY libs/hostkit/logx/ /src/libs/hostkit/logx/
COPY libs/jinja/ /src/libs/jinja/
`
	if err := checkDockerfileHostkitCopies(valid, imported); err != nil {
		t.Fatalf("valid Dockerfile rejected: %v", err)
	}

	wholesale := `
COPY libs/hostkit/go.* libs/hostkit/
COPY libs/hostkit/ /src/libs/hostkit/
`
	if err := checkDockerfileHostkitCopies(wholesale, imported); err == nil {
		t.Fatal("wholesale COPY libs/hostkit/ was accepted, want error")
	}

	explicitGoSum := `
COPY libs/hostkit/go.mod libs/hostkit/go.sum libs/hostkit/
COPY libs/hostkit/envx/ /src/libs/hostkit/envx/
COPY libs/hostkit/logx/ /src/libs/hostkit/logx/
`
	if err := checkDockerfileHostkitCopies(explicitGoSum, imported); err == nil {
		t.Fatal("explicit libs/hostkit/go.sum was accepted, want error")
	}

	missingSubpkg := `
COPY libs/hostkit/go.* libs/hostkit/
COPY libs/hostkit/envx/ /src/libs/hostkit/envx/
`
	if err := checkDockerfileHostkitCopies(missingSubpkg, imported); err == nil {
		t.Fatal("missing logx COPY was accepted, want error")
	}

	staleSubpkg := `
COPY libs/hostkit/go.* libs/hostkit/
COPY libs/hostkit/envx/ /src/libs/hostkit/envx/
COPY libs/hostkit/logx/ /src/libs/hostkit/logx/
COPY libs/hostkit/fsx/ /src/libs/hostkit/fsx/
`
	if err := checkDockerfileHostkitCopies(staleSubpkg, imported); err == nil {
		t.Fatal("stale fsx COPY was accepted, want error")
	}
}
