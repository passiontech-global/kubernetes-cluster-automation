// prune_test.go — the error paths the happy-path sweep suite cannot
// reach: unreadable dirs are skipped like the script's `2>/dev/null`,
// individual removal failures tally and warn instead of aborting the
// bucket, and a cancelled ctx stops every walk.
package concoursecache

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

// ccNoPerms skips tests that rely on filesystem permission
// enforcement — root sees through mode bits.
func ccNoPerms(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("permission checks are not enforced for root")
	}
}

// unreadableSub builds <parent>/dead as a mode-000 dir so walkers hit
// a permission error descending into it.
func unreadableSub(t *testing.T, parent string) string {
	t.Helper()
	dead := filepath.Join(parent, "dead")
	if err := os.Mkdir(dead, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dead, 0o755) })
	return dead
}

// The du/find walkers treat unreadable entries like the script's
// `2>/dev/null` — skipped, never fatal.
func TestWalkersSkipUnreadable(t *testing.T) {
	ccNoPerms(t)
	root := t.TempDir()
	ccFile(t, filepath.Join(root, "ok", "f"), 4, 0)
	unreadableSub(t, root)

	if du := diskUsage(context.Background(), root); du == 0 {
		t.Fatal("diskUsage returned 0 — the readable tree was skipped")
	}
	total, perDir := diskUsageByTopDir(context.Background(), root)
	if total == 0 || len(perDir) == 0 {
		t.Fatalf("diskUsageByTopDir = %d,%v — readable tree skipped",
			total, perDir)
	}
	if files := filesByAge(context.Background(), root); len(files) != 1 {
		t.Fatalf("filesByAge = %v want the one readable file", files)
	}
	// makeWritableDirs must survive the same dead dir (its caller
	// retries the rm anyway).
	makeWritableDirs(root)
}

// topLevelDirsByAge lists ONLY first-level dirs — a loose file next
// to them is not a cap candidate (`-type d`).
func TestTopLevelDirsByAgeSkipsFiles(t *testing.T) {
	root := t.TempDir()
	ccFile(t, filepath.Join(root, "loose"), 4, 0)
	ccDir(t, filepath.Join(root, "adir"), 0)

	got := topLevelDirsByAge(root)
	if len(got) != 1 || filepath.Base(got[0].path) != "adir" {
		t.Fatalf("topLevelDirsByAge = %v want just adir", got)
	}
}

// deleteOldFiles: ctx cancellation stops the walk before the first
// entry is evaluated.
func TestDeleteOldFilesCtxCancel(t *testing.T) {
	dir := t.TempDir()
	f := ccFile(t, filepath.Join(dir, "old"), 4, 100*time.Hour)
	p := ccPruner(t, nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p.deleteOldFiles(ctx, dir, "go-build", time.Hour, logger())
	ccPresent(t, f)
}

// deleteOldFiles: unreadable subdirs are skipped and a file that
// cannot be removed counts toward the failed tally + warn — neither
// is fatal (the script's `|| true`).
func TestDeleteOldFilesFailures(t *testing.T) {
	ccNoPerms(t)
	dir := t.TempDir()
	unreadableSub(t, dir)

	ro := filepath.Join(dir, "ro")
	ccFile(t, filepath.Join(ro, "stuck"), 4, 100*time.Hour)
	if err := os.Chmod(ro, 0o555); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(ro, 0o755) }()

	gone := ccFile(t, filepath.Join(dir, "old"), 4, 100*time.Hour)

	p := ccPruner(t, nil)
	p.deleteOldFiles(context.Background(), dir, "go-build",
		time.Hour, logger())

	ccMissing(t, gone)
	ccPresent(t, filepath.Join(ro, "stuck")) // removal failed, warn only
	if got := testutil.ToFloat64(
		p.filesDeleted.WithLabelValues("go-build")); got != 1 {
		t.Fatalf("filesDeleted=%v want 1 (only the removable file)", got)
	}
}

// deleteEmptyDirs: a dead ctx aborts the collect walk before any
// remove runs.
func TestDeleteEmptyDirsCtxCancel(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "hollow")
	ccDir(t, empty, 0)
	p := ccPruner(t, nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p.deleteEmptyDirs(ctx, dir, logger())
	ccPresent(t, empty)
}

// go-build over its high mark: a trim candidate that cannot be
// removed counts into the failed tally and the run warns — it does
// not abort the trim or re-run.
func TestGoBuildTrimRemoveFailure(t *testing.T) {
	ccNoPerms(t)
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("gbf"))
	dir := filepath.Join(sc, "go-build")
	ro := filepath.Join(dir, "ro")
	stuck := ccFile(t, filepath.Join(ro, "stuck"), 4, 3*time.Hour)
	fresh := ccFile(t, filepath.Join(dir, "fresh"), 4, 3*time.Hour)
	if err := os.Chmod(ro, 0o555); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(ro, 0o755) }()

	p := ccPruner(t, func(c *Config) {
		c.GoBuildHighMark = 1 // always over
		// LowMark must stay >0 (applyDefaults treats 0 as unset):
		// need = sz−1 exceeds the summed file footprints, so every
		// candidate is tried.
		c.GoBuildLowMark = 1
	})
	p.pruneGoBuild(context.Background(), sc, p.cfg, logger())

	ccMissing(t, fresh) // removed — the trim still proceeds past failures
	ccPresent(t, stuck) // removal failed, warn only
}

// capTopLevelDirs: a first-level dir that rm -rf cannot take warns
// but the freed accounting still accrues (the shell's unconditional
// `freed+=dsz`) — the cap loop continues to the next candidate.
func TestCapTopLevelDirsRemoveFailure(t *testing.T) {
	ccNoPerms(t)
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("capf"))
	dir := filepath.Join(sc, "build")
	stuck := filepath.Join(dir, "k-stuck")
	ccFile(t, filepath.Join(stuck, "f"), 4, 0)
	kept := filepath.Join(dir, "k-ok")
	ccFile(t, filepath.Join(kept, "f"), 4, 0)
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o755) }()

	p := ccPruner(t, nil)
	// writable=false — the build bucket's rm has no chmod fallback;
	// the warn path is the whole assertion (stuck survives).
	p.capTopLevelDirs(context.Background(), sc, "build", 1, 0,
		false, logger())

	ccPresent(t, stuck)
	ccPresent(t, kept) // cap loop did not reach it either way — dir ro
}

// node-deps on a dead ctx: every phase break is taken (cksum loop,
// lock walk, staging loop) without touching anything.
func TestNodeDepsCtxCancel(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("ndc"))
	nd := filepath.Join(sc, "node-deps")
	old := filepath.Join(nd, "cksum-old")
	ccFile(t, filepath.Join(old, "f"), 4, 0)
	ccDir(t, old, 9*24*time.Hour)
	lock := ccFile(t, filepath.Join(nd, "cksum.lock"), 4, 62*time.Minute)

	p := ccPruner(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p.pruneNodeDeps(ctx, sc, p.cfg, logger())

	ccPresent(t, old)
	ccPresent(t, lock)
}

// An unreadable node-deps dir warns on BOTH listing phases (aged
// cksum dirs + stale staging dirs) — the sweeps are best-effort.
func TestNodeDepsUnreadableDir(t *testing.T) {
	ccNoPerms(t)
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("ndu"))
	nd := filepath.Join(sc, "node-deps")
	if err := os.MkdirAll(nd, 0o000); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(nd, 0o755) }()

	p := ccPruner(t, nil)
	p.pruneNodeDeps(context.Background(), sc, p.cfg, logger())
	ccPresent(t, nd) // nothing removed, nothing panicked
}

// node-deps: a stale depth-1 lock file, aged cksum dir, and staging
// dir under a read-only node-deps dir fail their removals → warn only.
func TestNodeDepsRemoveFailures(t *testing.T) {
	ccNoPerms(t)
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("ndr"))
	nd := filepath.Join(sc, "node-deps")

	lock := ccFile(t, filepath.Join(nd, "cksum.lock"), 4, 62*time.Minute)
	aged := filepath.Join(nd, "cksum-aged")
	ccFile(t, filepath.Join(aged, "f"), 4, 0)
	ccDir(t, aged, 9*24*time.Hour)
	staging := filepath.Join(nd, "cksum.tmp-9")
	ccFile(t, filepath.Join(staging, "partial"), 4, 0)
	ccDir(t, staging, 62*time.Minute)
	if err := os.Chmod(nd, 0o555); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(nd, 0o755) }()

	p := ccPruner(t, nil)
	p.pruneNodeDeps(context.Background(), sc, p.cfg, logger())

	ccPresent(t, lock)    // remove failed → warn
	ccPresent(t, aged)    // removeTree failed → warn
	ccPresent(t, staging) // removeTree failed → warn
}

// Sweep: an unreadable openebs root aborts the pass (not a no-op —
// only a MISSING root is benign).
func TestSweepRootReadError(t *testing.T) {
	root := filepath.Join(t.TempDir(), "not-a-dir")
	ccFile(t, root, 4, 0)

	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), root); err == nil {
		t.Fatal("expected a readdir error, not a silent ok")
	}
	if got := testutil.ToFloat64(p.cycles.WithLabelValues("abort")); got != 1 {
		t.Fatalf("cycles abort=%v want 1", got)
	}
}

// enforcePerms: an unreadable shared-cache falls back to enforcing
// the root alone (the ReadDir-failure else branch) — never fatal.
func TestEnforcePermsUnreadable(t *testing.T) {
	ccNoPerms(t)
	sc := t.TempDir()
	unreadableSub(t, sc)
	if err := os.Chmod(sc, 0o000); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(sc, 0o755) }()

	p := ccPruner(t, nil)
	p.enforcePerms(sc, logger()) // must not panic; sc itself is chmod'd
	// The fd-based pass opens sc O_NOFOLLOW before fchmod — as root
	// (production) the open succeeds and the invariant lands; an
	// unprivileged run cannot open a 0000 dir at all and the pass
	// degrades to the Debug-logged skip (never a panic).
	if os.Geteuid() == 0 {
		if fi, err := os.Stat(sc); err != nil || fi.Mode().Perm() != 0o777 {
			t.Fatalf("sc perm = %v — root-level invariant not enforced", fi)
		}
	} else if fi, err := os.Stat(sc); err != nil || fi.Mode().Perm() != 0o000 {
		t.Fatalf("sc perm = %v — unprivileged run should leave it alone", fi)
	}
}

func TestDiskUsageAndFilesByAgeCtxCancel(t *testing.T) {
	root := t.TempDir()
	ccFile(t, filepath.Join(root, "a", "f"), 64, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if du := diskUsage(ctx, root); du != 0 {
		t.Fatalf("diskUsage on cancelled ctx = %d, want 0", du)
	}
	if total, perDir := diskUsageByTopDir(ctx, root); total != 0 || len(perDir) != 0 {
		t.Fatalf("diskUsageByTopDir on cancelled ctx = (%d, %v), want (0, empty)", total, perDir)
	}
	if files := filesByAge(ctx, root); len(files) != 0 {
		t.Fatalf("filesByAge on cancelled ctx = %v, want empty", files)
	}
}

func TestPruneGoBuildSingleWalkEquivalence(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("gb1"))
	dir := filepath.Join(sc, "go-build")
	expired := ccFile(t, filepath.Join(dir, "expired"), 100, 80*time.Hour)
	oldestKept := ccFile(t, filepath.Join(dir, "sub", "oldest"), 100, 30*time.Hour)
	newestKept := ccFile(t, filepath.Join(dir, "sub", "newest"), 100, 10*time.Hour)

	// Compute expected size after expired is removed (mirrors 3-walk accounting,
	// including directory entryBlocks).
	fiOldest, err := os.Lstat(oldestKept)
	if err != nil {
		t.Fatal(err)
	}
	perFile := int64(entryBlocks(fiOldest))
	fiExpired, err := os.Lstat(expired)
	if err != nil {
		t.Fatal(err)
	}
	duAll := int64(diskUsage(context.Background(), dir))
	szAfterAge := duAll - int64(entryBlocks(fiExpired))

	p := ccPruner(t, func(c *Config) {
		c.GoBuildHighMark = 1
		c.GoBuildLowMark = szAfterAge - perFile // trim exactly oldestKept
	})
	p.pruneGoBuild(context.Background(), sc, p.cfg, logger())

	ccMissing(t, expired)
	ccMissing(t, oldestKept)
	ccPresent(t, newestKept)

	// Cancelled ctx during pruneGoBuild skips both age-delete and size-trim.
	root2 := t.TempDir()
	sc2 := mkSharedCache(t, root2, ccPVCName("gb2"))
	keepExpired := ccFile(t, filepath.Join(sc2, "go-build", "old"), 100, 80*time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p2 := ccPruner(t, func(c *Config) {
		c.GoBuildHighMark = 1
		c.GoBuildLowMark = 1
	})
	p2.pruneGoBuild(ctx, sc2, p2.cfg, logger())
	ccPresent(t, keepExpired)
}

// ---------------------------------------------------------------------------
// go-build reference-aware pruning — a "-d" output a surviving "-a" index
// entry still references must never be deleted (dangling index entries
// fail in-flight go/vet/golangci-lint builds with "-d: no such file").
// ---------------------------------------------------------------------------

// ccGoIndexPair writes a well-formed Go build-cache index+output pair:
// <dir>/<aid[0:2]>/<aid>-a holding the fixed-width v1 record that
// references oid, plus the <oid>-d output file — both aged by age.
// aid/oid must be 64 lowercase-hex chars (strings.Repeat("a",64) etc.).
func ccGoIndexPair(t *testing.T, dir, aid, oid string, age time.Duration) (string, string) {
	t.Helper()
	indexPath := filepath.Join(dir, aid[:2], aid+"-a")
	outputPath := filepath.Join(dir, oid[:2], oid+"-d")
	rec := fmt.Sprintf("v1 %s %s %20d %20d\n", aid, oid, 0, time.Now().UnixNano())
	if len(rec) != goBuildIndexLen {
		t.Fatalf("index record len %d, want %d", len(rec), goBuildIndexLen)
	}
	for _, p := range []string{indexPath, outputPath} {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(indexPath, []byte(rec), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outputPath, []byte("output"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-age)
	for _, p := range []string{indexPath, outputPath} {
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	return indexPath, outputPath
}

// The size cap sorts candidates oldest-first — a referenced "-d" that
// is the OLDEST file in the cache must still survive while every
// unprotected file is trimmed away.
func TestGoBuildCapPreservesReferencedOutput(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("gbp"))
	dir := filepath.Join(sc, "go-build")
	aid := strings.Repeat("a", 64)
	oid := strings.Repeat("b", 64)
	indexPath, outputPath := ccGoIndexPair(t, dir, aid, oid, 10*time.Hour)

	// Make the protected output the oldest file in the cache — the
	// cap would kill it first without reference awareness.
	old := time.Now().Add(-50 * time.Hour)
	if err := os.Chtimes(outputPath, old, old); err != nil {
		t.Fatal(err)
	}
	stray1 := ccFile(t, filepath.Join(dir, "11", strings.Repeat("1", 64)+"-d"), 100, 30*time.Hour)
	stray2 := ccFile(t, filepath.Join(dir, "22", strings.Repeat("2", 64)+"-a"), 100, 20*time.Hour)
	plain := ccFile(t, filepath.Join(dir, "plain"), 100, 10*time.Hour)

	p := ccPruner(t, func(c *Config) {
		c.GoBuildHighMark = 1 // always over
		// LowMark must stay >0 (applyDefaults treats <=0 as unset):
		// need = sz-1 exceeds every candidate's footprint, so the trim
		// walks the whole candidate list.
		c.GoBuildLowMark = 1
	})
	p.pruneGoBuild(context.Background(), sc, p.cfg, logger())

	ccPresent(t, outputPath) // referenced by the surviving "-a" — survives
	ccMissing(t, stray1)     // unreferenced "-d" — cap fodder
	ccMissing(t, stray2)     // "-a" — cap fodder (a missing index is a miss)
	ccMissing(t, plain)
	// indexPath itself is cap fodder too — deleting an index is a
	// plain cache miss; only its "-d" was protected this pass.
	ccMissing(t, indexPath)
}

// Age prune: a fresh "-a" shields an over-age "-d" for this pass; once
// the index is gone the orphaned output is pruned normally.
func TestGoBuildAgeProtectsThenOrphansOutput(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("gba"))
	dir := filepath.Join(sc, "go-build")
	aid := strings.Repeat("c", 64)
	oid := strings.Repeat("d", 64)
	indexPath, outputPath := ccGoIndexPair(t, dir, aid, oid, 10*time.Hour)
	// Age ONLY the output past the 72h limit — the index stays fresh.
	old := time.Now().Add(-80 * time.Hour)
	if err := os.Chtimes(outputPath, old, old); err != nil {
		t.Fatal(err)
	}

	p := ccPruner(t, nil)
	p.pruneGoBuild(context.Background(), sc, p.cfg, logger())
	ccPresent(t, indexPath)
	ccPresent(t, outputPath) // protected despite >72h mtime

	// Remove the index — next pass the output is an orphan and its
	// stale mtime makes it age-prune fodder.
	if err := os.Remove(indexPath); err != nil {
		t.Fatal(err)
	}
	p.pruneGoBuild(context.Background(), sc, p.cfg, logger())
	ccMissing(t, outputPath)
}

// An unreferenced "-d" (no index points at it) prunes by the ordinary
// age rule — the deferred path must not make outputs immortal.
func TestGoBuildOrphanOutputAgePruned(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("gbo"))
	dir := filepath.Join(sc, "go-build")
	old := ccFile(t, filepath.Join(dir, "aa", strings.Repeat("e", 64)+"-d"), 4, 80*time.Hour)
	fresh := ccFile(t, filepath.Join(dir, "bb", strings.Repeat("f", 64)+"-d"), 4, 10*time.Hour)

	p := ccPruner(t, nil)
	p.pruneGoBuild(context.Background(), sc, p.cfg, logger())
	ccMissing(t, old)
	ccPresent(t, fresh)
}

// A corrupt "-a" record protects nothing — Go treats it as a miss,
// so its would-be output is just another unreferenced file.
func TestGoBuildCorruptIndexProtectsNothing(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("gbc"))
	dir := filepath.Join(sc, "go-build")
	badIndex := ccFile(t, filepath.Join(dir, "aa", strings.Repeat("0", 64)+"-a"), 100, 10*time.Hour)
	orphan := ccFile(t, filepath.Join(dir, "bb", strings.Repeat("1", 64)+"-d"), 4, 80*time.Hour)

	p := ccPruner(t, nil)
	p.pruneGoBuild(context.Background(), sc, p.cfg, logger())
	ccPresent(t, badIndex) // fresh index survives the age rule
	ccMissing(t, orphan)   // unreferenced output still age-pruned
}

// Sibling caches ("go-build-<tag>", e.g. ci-tool's per-phase isolated
// GOCACHEs) get the same pass; unrelated dirs are untouched.
func TestGoBuildSiblingCachesPruned(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("gbs"))
	sharedOld := ccFile(t, filepath.Join(sc, "go-build", "old"), 4, 80*time.Hour)
	siblingOld := ccFile(t, filepath.Join(sc, "go-build-lint-ci-main", "old"), 4, 80*time.Hour)
	otherOld := ccFile(t, filepath.Join(sc, "other-cache", "old"), 4, 80*time.Hour)

	p := ccPruner(t, nil)
	p.pruneGoBuild(context.Background(), sc, p.cfg, logger())
	ccMissing(t, sharedOld)
	ccMissing(t, siblingOld)
	ccPresent(t, otherOld)
}

// The crit-pressure age floor (5min) is sized for write-then-done
// artifacts — go-build entries a running build still reads must
// survive it. Files younger than ccGoBuildGraceAge are exempt from
// BOTH the collapsed age limit and the size cap; only older files
// prune.
func TestGoBuildInFlightGrace(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("gbg"))
	dir := filepath.Join(sc, "go-build")
	aid := strings.Repeat("a", 64)
	oid := strings.Repeat("b", 64)
	// Resolved 30min ago — mid-build. Under the crit floor both
	// files are stale; under the grace they are in-flight.
	indexPath, outputPath := ccGoIndexPair(t, dir, aid, oid, 30*time.Minute)
	plain := ccFile(t, filepath.Join(dir, "plain"), 4, 10*time.Minute)
	stale := ccFile(t, filepath.Join(dir, "stale"), 4, 3*time.Hour)

	p := ccPruner(t, func(c *Config) {
		c.GoBuildMaxAge = ccCritFloorAge // what crit escalation produces
		c.GoBuildHighMark = 1
		c.GoBuildLowMark = 1
	})
	p.pruneGoBuild(context.Background(), sc, p.cfg, logger())

	ccPresent(t, indexPath)
	ccPresent(t, outputPath)
	ccPresent(t, plain)
	ccMissing(t, stale)
}

// The grace also excludes young files from size-cap candidates: with
// a normal age limit nothing is stale, yet the cap still cannot
// touch entries younger than ccGoBuildGraceAge.
func TestGoBuildGraceSurvivesSizeCap(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("gby"))
	dir := filepath.Join(sc, "go-build")
	young := ccFile(t, filepath.Join(dir, "young"), 100, time.Hour)
	old := ccFile(t, filepath.Join(dir, "old"), 100, 3*time.Hour)

	p := ccPruner(t, func(c *Config) {
		c.GoBuildHighMark = 1 // always over
		c.GoBuildLowMark = 1  // need exceeds every candidate
	})
	p.pruneGoBuild(context.Background(), sc, p.cfg, logger())

	ccPresent(t, young) // <2h — never a cap candidate
	ccMissing(t, old)   // >2h — trimmed
}

func assertNoDuplicateJSONKeys(t *testing.T, line string) map[string]any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(line))
	tok, err := dec.Token()
	if err != nil {
		t.Fatalf("decode start token for %q: %v", line, err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		t.Fatalf("expected JSON object for %q, got %v", line, tok)
	}
	seen := make(map[string]any)
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			t.Fatalf("decode key token in %q: %v", line, err)
		}
		k, ok := ktok.(string)
		if !ok {
			t.Fatalf("expected string key in %q, got %T", line, ktok)
		}
		if _, dup := seen[k]; dup {
			t.Fatalf("duplicate JSON log key %q in line: %s", k, line)
		}
		var val any
		if err := dec.Decode(&val); err != nil {
			t.Fatalf("decode value for %q in %q: %v", k, line, err)
		}
		seen[k] = val
	}
	if _, err := dec.Token(); err != nil && err != io.EOF {
		t.Fatalf("decode closing brace in %q: %v", line, err)
	}
	return seen
}

func TestSweepJSONLogsNoDuplicateKeys(t *testing.T) {
	oldDefault := slog.Default()
	var buf bytes.Buffer
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(oldDefault) })

	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("jsonlog"))
	// Trigger empty dirs pruned + age prune in build bucket.
	ccFile(t, filepath.Join(sc, "build", "old-file"), 4, 48*time.Hour)
	ccDir(t, filepath.Join(sc, "build", "empty-sub"), 48*time.Hour)
	// Trigger node-deps aged cksum dir + stale staging dir removed.
	ccDir(t, filepath.Join(sc, "node-deps", "deadbeef"), 10*24*time.Hour)
	ccDir(t, filepath.Join(sc, "node-deps", "pkg.tmp-1234"), 2*time.Hour)

	p := ccPruner(t, func(c *Config) {
		c.statfsFn = ccStatfs(80, 0) // >= DiskHighPct (75), < DiskCritPct (85) → "high"
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatalf("Sweep (high): %v", err)
	}
	// Also exercise crit escalation (>= DiskCritPct) and enforcePerms failure path.
	pCrit := ccPruner(t, func(c *Config) {
		c.statfsFn = ccStatfs(90, 0)
	})
	if err := pCrit.Sweep(context.Background(), root); err != nil {
		t.Fatalf("Sweep (crit): %v", err)
	}
	p.enforcePerms(filepath.Join(root, "does-not-exist"), logger())

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) < 6 {
		t.Fatalf("expected multiple JSON log lines, got %d:\n%s", len(lines), buf.String())
	}
	var sawEmptyDirs, sawAgedCksum, sawStaging, sawEnforceFail, sawEscHigh, sawEscCrit bool
	for _, ln := range lines {
		obj := assertNoDuplicateJSONKeys(t, ln)
		if _, hasDir := obj["dir"]; hasDir {
			t.Fatalf("unexpected \"dir\" key in JSON log line: %s", ln)
		}
		if _, hasRoot := obj["cacheRoot"]; !hasRoot {
			t.Fatalf("missing \"cacheRoot\" key in JSON log line: %s", ln)
		}
		switch obj["msg"] {
		case "fs pressure — escalating shared-cache prune":
			if obj["level"] != "WARN" {
				t.Fatalf("escalated log level = %v, want WARN", obj["level"])
			}
			switch obj["pressureLevel"] {
			case "high":
				sawEscHigh = true
			case "crit":
				sawEscCrit = true
			default:
				t.Fatalf("unexpected pressureLevel = %v in line: %s", obj["pressureLevel"], ln)
			}
		case "empty dirs pruned":
			sawEmptyDirs = true
			if obj["bucket"] != "build" {
				t.Fatalf("empty dirs pruned bucket = %v, want build", obj["bucket"])
			}
		case "node-deps: aged cksum dir removed":
			sawAgedCksum = true
			if obj["entry"] != "deadbeef" {
				t.Fatalf("aged cksum dir entry = %v, want deadbeef", obj["entry"])
			}
		case "node-deps: stale staging dir removed":
			sawStaging = true
			if obj["entry"] != "pkg.tmp-1234" {
				t.Fatalf("stale staging dir entry = %v, want pkg.tmp-1234", obj["entry"])
			}
		case "cannot open shared-cache root — perms not enforced":
			sawEnforceFail = true
		}
	}
	if !sawEmptyDirs || !sawAgedCksum || !sawStaging || !sawEnforceFail || !sawEscHigh || !sawEscCrit {
		t.Fatalf("missing expected log lines (empty=%v aged=%v staging=%v enforceFail=%v escHigh=%v escCrit=%v):\n%s",
			sawEmptyDirs, sawAgedCksum, sawStaging, sawEnforceFail, sawEscHigh, sawEscCrit, buf.String())
	}
}

func TestGoBuildLateAgeFreedSkipsRedundantSizeTrim(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("gblate"))
	dir := filepath.Join(sc, "go-build")

	// Live surviving entry (older than 2h grace, newer than 72h MaxAge)
	// plus a much larger expired orphan -d output.
	live := ccFile(t, filepath.Join(dir, "11", strings.Repeat("1", 64)+"-a"), 4096, 10*time.Hour)
	expired := ccFile(t, filepath.Join(dir, "22", strings.Repeat("2", 64)+"-d"), 256*1024, 80*time.Hour)

	scRoot, err := openDirRootNoSymlink(sc)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = scRoot.Close() }()
	dirRoot, err := openSubRootNoSymlink(scRoot, "go-build")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = dirRoot.Close() }()

	totalBefore := diskUsage(context.Background(), dir)
	expInfo, err := os.Stat(expired)
	if err != nil {
		t.Fatal(err)
	}
	survivingWant := totalBefore - entryBlocks(expInfo)

	// Set GoBuildHighMark just above survivingWant and well below
	// totalBefore so pre-age-prune sz > HighMark while post-lateAgeFreed
	// sz <= HighMark.
	p := ccPruner(t, func(c *Config) {
		c.GoBuildHighMark = int64(survivingWant) + 1024
		c.GoBuildLowMark = 1
	})
	walked := map[string]uint64{}
	p.pruneGoBuildRoot(context.Background(), scRoot, p.cfg, walked, logger())
	gotSz, ok := walked["go-build"]
	if !ok {
		t.Fatal("pruneGoBuildRoot did not record go-build size")
	}
	ccMissing(t, expired)
	ccPresent(t, live)
	if gotSz != survivingWant {
		t.Fatalf("surviving bytes = %d, want %d (lateAgeFreed subtracted cleanly)", gotSz, survivingWant)
	}
}

func TestNodeDepsSizeCapPreservesStagingAndDotDirsAndProtectsNewestSnapshot(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("ndcap"))
	nd := filepath.Join(sc, "node-deps")

	oldSnap := filepath.Join(nd, "snap-old")
	newSnap := filepath.Join(nd, "snap-new")
	activeStaging := filepath.Join(nd, "pkg.tmp-1234")
	hiddenDot := filepath.Join(nd, ".pnpm-store")

	ccFile(t, filepath.Join(oldSnap, "a.js"), 128*1024, 48*time.Hour)
	ccDir(t, oldSnap, 48*time.Hour)

	ccFile(t, filepath.Join(newSnap, "b.js"), 128*1024, 2*time.Hour)
	ccDir(t, newSnap, 2*time.Hour)

	// Make active staging dir NEWER than newSnap and dot-dir OLDER than oldSnap:
	// neither must be evicted under cap, and activeStaging must not displace
	// newSnap as the sole protected newest snapshot.
	ccFile(t, filepath.Join(activeStaging, "c.js"), 128*1024, 5*time.Minute)
	ccDir(t, activeStaging, 5*time.Minute)

	ccFile(t, filepath.Join(hiddenDot, "d.js"), 128*1024, 10*time.Hour)
	ccDir(t, hiddenDot, 10*time.Hour)

	p := ccPruner(t, func(c *Config) {
		c.NodeDepsHighMark = 1
		c.NodeDepsLowMark = 1
	})
	p.pruneNodeDeps(context.Background(), sc, p.cfg, logger())

	ccMissing(t, oldSnap)
	ccPresent(t, newSnap)
	ccPresent(t, activeStaging)
	ccPresent(t, hiddenDot)
}

func TestGoModPruneCollapsesReadOnlyAncestorDirsWithoutCAPDACOverride(t *testing.T) {
	ccNoPerms(t)
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("gomodro"))
	goMod := filepath.Join(sc, "go-mod")
	leafDir := filepath.Join(goMod, "github.com", "org", "mod@v1.0.0", "sub")
	filePath := ccFile(t, filepath.Join(leafDir, "file.go"), 64*1024, 5*time.Hour)

	t.Cleanup(func() {
		_ = filepath.WalkDir(goMod, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	})

	for _, d := range []string{
		leafDir,
		filepath.Join(goMod, "github.com", "org", "mod@v1.0.0"),
		filepath.Join(goMod, "github.com", "org"),
		filepath.Join(goMod, "github.com"),
		goMod,
	} {
		if err := os.Chmod(d, 0o555); err != nil {
			t.Fatal(err)
		}
	}

	scRoot, err := openDirRootNoSymlink(sc)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = scRoot.Close() }()

	p := ccPruner(t, func(c *Config) {
		c.GoModHighMark = 1
		c.GoModLowMark = 1
	})
	if _, ok := p.pruneGoModRoot(context.Background(), scRoot, p.cfg, logger()); !ok {
		t.Fatal("pruneGoModRoot returned ok=false")
	}

	ccMissing(t, filePath)
	ccMissing(t, filepath.Join(goMod, "github.com"))
}

func TestApplyDefaultsOwnerUIDGIDIndependent(t *testing.T) {
	cZero := Config{}
	cZero.applyDefaults()
	if cZero.OwnerUID != ccOwner || cZero.OwnerGID != ccOwner {
		t.Fatalf("Config{} got (%d,%d), want (%d,%d)", cZero.OwnerUID, cZero.OwnerGID, ccOwner, ccOwner)
	}

	cOptOut := Config{OwnerUID: -1, OwnerGID: -1}
	cOptOut.applyDefaults()
	if cOptOut.OwnerUID != -1 || cOptOut.OwnerGID != -1 {
		t.Fatalf("opt-out got (%d,%d), want (-1,-1)", cOptOut.OwnerUID, cOptOut.OwnerGID)
	}

	cOnlyUID := Config{OwnerUID: 1000}
	cOnlyUID.applyDefaults()
	if cOnlyUID.OwnerUID != 1000 || cOnlyUID.OwnerGID != ccOwner {
		t.Fatalf("OwnerUID=1000 got (%d,%d), want (1000,%d)", cOnlyUID.OwnerUID, cOnlyUID.OwnerGID, ccOwner)
	}

	cOnlyGID := Config{OwnerGID: 1000}
	cOnlyGID.applyDefaults()
	if cOnlyGID.OwnerUID != ccOwner || cOnlyGID.OwnerGID != 1000 {
		t.Fatalf("OwnerGID=1000 got (%d,%d), want (%d,1000)", cOnlyGID.OwnerUID, cOnlyGID.OwnerGID, ccOwner)
	}
}

func TestGoBuildGraceIndexProtectsOldReferencedOutput(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("gbgi"))
	dir := filepath.Join(sc, "go-build")

	aid := strings.Repeat("a", 64)
	oid := strings.Repeat("b", 64)
	// Index "-a" is within ccGoBuildGraceAge (<2h), while its referenced "-d"
	// output exceeds GoBuildMaxAge (>72h).
	indexPath, outputPath := ccGoIndexPair(t, dir, aid, oid, 30*time.Minute)
	veryOld := time.Now().Add(-80 * time.Hour)
	if err := os.Chtimes(outputPath, veryOld, veryOld); err != nil {
		t.Fatal(err)
	}

	orphanOld := ccFile(t, filepath.Join(dir, "cc", strings.Repeat("c", 64)+"-d"), 100, 80*time.Hour)
	trimCandidate := ccFile(t, filepath.Join(dir, "dd", strings.Repeat("d", 64)+"-a"), 100, 3*time.Hour)

	p := ccPruner(t, func(c *Config) {
		c.GoBuildHighMark = 1
		c.GoBuildLowMark = 1
	})
	p.pruneGoBuild(context.Background(), sc, p.cfg, logger())

	ccPresent(t, indexPath)     // <2h grace index stays exempt from size-cap candidates
	ccPresent(t, outputPath)    // protected by the grace-window "-a" index despite >72h age & size cap
	ccMissing(t, orphanOld)     // unreferenced old "-d" still age-pruned
	ccMissing(t, trimCandidate) // non-grace "-a" trimmed by size cap
}
