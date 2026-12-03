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
