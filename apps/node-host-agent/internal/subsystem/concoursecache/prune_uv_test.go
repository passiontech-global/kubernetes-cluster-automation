package concoursecache

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPruneUVArchiveAtomic(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("uv-atomic"))
	uvDir := filepath.Join(sc, "uv")

	// Control files must never be deleted even when older than ToolMaxAge.
	lockFile := ccFile(t, filepath.Join(uvDir, ".lock"), 0, 30*24*time.Hour)
	tagFile := ccFile(t, filepath.Join(uvDir, "CACHEDIR.TAG"), 16, 30*24*time.Hour)
	giFile := ccFile(t, filepath.Join(uvDir, ".gitignore"), 1, 30*24*time.Hour)

	// Mixed-age archive dir: must stay completely intact (never gutted file-by-file).
	mixedDir := filepath.Join(uvDir, "archive-v0", "mixedhash")
	mixedOld := ccFile(t, filepath.Join(mixedDir, "pkg", "old.py"), 32, 20*24*time.Hour)
	mixedNew := ccFile(t, filepath.Join(mixedDir, "pkg", "new.py"), 32, 1*time.Hour)
	ccDir(t, filepath.Join(mixedDir, "pkg"), 20*24*time.Hour)
	ccDir(t, mixedDir, 20*24*time.Hour)

	// Fully stale unlinked archive dir: entire directory must be removed atomically.
	staleDir := filepath.Join(uvDir, "archive-v0", "stalehash")
	ccFile(t, filepath.Join(staleDir, "pkg", "a.py"), 32, 20*24*time.Hour)
	ccFile(t, filepath.Join(staleDir, "pkg", "b.py"), 32, 20*24*time.Hour)
	ccDir(t, filepath.Join(staleDir, "pkg"), 20*24*time.Hour)
	ccDir(t, staleDir, 20*24*time.Hour)

	// Fully stale archive dir hard-linked into a live venv: must be retained completely.
	linkedDir := filepath.Join(uvDir, "archive-v0", "linkedhash")
	linkedFile := ccFile(t, filepath.Join(linkedDir, "pkg", "mod.py"), 32, 20*24*time.Hour)
	venvFile := filepath.Join(t.TempDir(), "mod.py")
	if err := os.Link(linkedFile, venvFile); err != nil {
		t.Fatalf("hardlink: %v", err)
	}
	ccDir(t, filepath.Join(linkedDir, "pkg"), 20*24*time.Hour)
	ccDir(t, linkedDir, 20*24*time.Hour)

	// Loose subdir files still obey age pruning.
	staleWheelMeta := ccFile(t, filepath.Join(uvDir, "wheels-v8", "old.http"), 16, 20*24*time.Hour)
	freshWheelMeta := ccFile(t, filepath.Join(uvDir, "wheels-v8", "fresh.http"), 16, 2*24*time.Hour)

	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}

	ccPresent(t, lockFile)
	ccPresent(t, tagFile)
	ccPresent(t, giFile)

	ccPresent(t, mixedOld)
	ccPresent(t, mixedNew)
	ccMissing(t, staleDir)
	ccPresent(t, linkedFile)

	ccMissing(t, staleWheelMeta)
	ccPresent(t, freshWheelMeta)
}
