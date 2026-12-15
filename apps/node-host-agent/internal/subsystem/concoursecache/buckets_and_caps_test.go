package concoursecache

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/sys/unix"
)

// node-deps: .cas-work-* and .cas-restore-* staging dirs prune after 61m,
// while manifests/ and overlays/ parent dirs survive both 8d age-prune
// and DiskCrit (5m floor) and are excluded from snapshot cap eviction;
// only individual files inside manifests/ and overlays/ are pruned.
func TestNodeDepsCasWorkAndManifestsOverlaysSurvival(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("ndcas"))
	nd := filepath.Join(sc, "node-deps")

	staleCasWork := filepath.Join(nd, ".cas-work-123")
	freshCasWork := filepath.Join(nd, ".cas-work-456")
	staleCasRestore := filepath.Join(nd, ".cas-restore-789")
	ccFile(t, filepath.Join(staleCasWork, "x"), 4, 62*time.Minute)
	ccDir(t, staleCasWork, 62*time.Minute)
	ccFile(t, filepath.Join(freshCasWork, "x"), 4, 2*time.Minute)
	ccDir(t, freshCasWork, 2*time.Minute)
	ccFile(t, filepath.Join(staleCasRestore, "x"), 4, 62*time.Minute)
	ccDir(t, staleCasRestore, 62*time.Minute)

	// Make manifests/ and overlays/ parent dirs very old (>9d), with one
	// expired file and one fresh file inside each.
	manDir := filepath.Join(nd, "manifests")
	ovDir := filepath.Join(nd, "overlays")
	manOld := ccFile(t, filepath.Join(manDir, "old.json"), 4, 9*24*time.Hour)
	manNew := ccFile(t, filepath.Join(manDir, "new.json"), 4, 2*time.Minute)
	ovOld := ccFile(t, filepath.Join(ovDir, "old.tar"), 4, 9*24*time.Hour)
	ovNew := ccFile(t, filepath.Join(ovDir, "new.tar"), 4, 2*time.Minute)
	ccDir(t, manDir, 10*24*time.Hour)
	ccDir(t, ovDir, 10*24*time.Hour)

	// Two snapshots: manifests/overlays must NOT be deleted or displace snap-new.
	snapOld := filepath.Join(nd, "snap-old")
	snapNew := filepath.Join(nd, "snap-new")
	ccFile(t, filepath.Join(snapOld, "a"), 16*1024, 2*time.Hour)
	ccDir(t, snapOld, 2*time.Hour)
	ccFile(t, filepath.Join(snapNew, "b"), 16*1024, 1*time.Minute)
	ccDir(t, snapNew, 1*time.Minute)

	// Run under DiskCrit (90% used -> 5m floor on NodeDepsDirMaxAge),
	// with tight NodeDepsHighMark so snapOld is evicted.
	p := ccPruner(t, func(c *Config) {
		c.statfsFn = ccStatfs(90, 20)
		c.NodeDepsHighMark = 1
		c.NodeDepsLowMark = 1
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}

	ccMissing(t, staleCasWork)
	ccMissing(t, staleCasRestore)
	ccPresent(t, freshCasWork)

	// Parent dirs survive even under DiskCrit!
	ccPresent(t, manDir)
	ccPresent(t, ovDir)
	ccMissing(t, manOld)
	ccMissing(t, ovOld)
	ccPresent(t, manNew)
	ccPresent(t, ovNew)

	ccMissing(t, snapOld)
	ccPresent(t, snapNew)
}

// node-deps: individual files inside manifests/ (256->128 MiB) and
// overlays/ (1 GiB->512 MiB) obey their file-level size caps while
// keeping the parent directories intact.
func TestNodeDepsManifestsOverlaysFileCaps(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("ndcap2"))
	nd := filepath.Join(sc, "node-deps")

	manOld := ccFile(t, filepath.Join(nd, "manifests", "old.json"), 4096, 2*time.Hour)
	manNew := ccFile(t, filepath.Join(nd, "manifests", "new.json"), 4096, 1*time.Hour)
	ovOld := ccFile(t, filepath.Join(nd, "overlays", "old.tar"), 4096, 2*time.Hour)
	ovNew := ccFile(t, filepath.Join(nd, "overlays", "new.tar"), 4096, 1*time.Hour)

	duMan := int64(diskUsage(context.Background(), filepath.Join(nd, "manifests")))
	duOv := int64(diskUsage(context.Background(), filepath.Join(nd, "overlays")))
	fiManOld, err := os.Stat(manOld)
	if err != nil {
		t.Fatal(err)
	}
	fiOvOld, err := os.Stat(ovOld)
	if err != nil {
		t.Fatal(err)
	}

	p := ccPruner(t, func(c *Config) {
		c.NodeDepsManifestsHighMark = duMan - 1
		c.NodeDepsManifestsLowMark = duMan - int64(entryBlocks(fiManOld))
		c.NodeDepsOverlaysHighMark = duOv - 1
		c.NodeDepsOverlaysLowMark = duOv - int64(entryBlocks(fiOvOld))
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}

	ccMissing(t, manOld)
	ccPresent(t, manNew)
	ccMissing(t, ovOld)
	ccPresent(t, ovNew)
}

// build-app shares the 48h age and 6->3 GiB top-level dir cap with build;
// sarif prunes at 48h + empty dirs; ctrf prunes <head-sha>/ subdirs at 48h
// while exempting flake-ledger.jsonl and flake-ledger.jsonl.lock; go prunes
// at 72h + size cap; ci-tool keeps latest 3 ci-tool-* and prunes excess >60m.
func TestBuildAppSarifCtrfGoAndCiToolBuckets(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("bkts"))

	// build + build-app shared cap: k-app-old (60h) in build-app is older than
	// k-build-new (10h) in build, so shared cap trims k-app-old first.
	bNew := ccFile(t, filepath.Join(sc, "build", "k-build-new", "out"), 4096, 10*time.Hour)
	ccDir(t, filepath.Join(sc, "build", "k-build-new"), 10*time.Hour)
	baOld := ccFile(t, filepath.Join(sc, "build-app", "k-app-old", "out"), 4096, 30*time.Hour)
	ccDir(t, filepath.Join(sc, "build-app", "k-app-old"), 30*time.Hour)
	baExpired := ccFile(t, filepath.Join(sc, "build-app", "k-app-expired", "out"), 4096, 50*time.Hour)

	// sarif: 48h + empty dirs.
	sarifOld := ccFile(t, filepath.Join(sc, "sarif", "sub", "old.sarif"), 4, 49*time.Hour)
	sarifNew := ccFile(t, filepath.Join(sc, "sarif", "new.sarif"), 4, 47*time.Hour)

	// ctrf: <head-sha>/ subdirs >48h pruned; flake-ledger.jsonl + .lock exempt.
	ctrfOld := ccFile(t, filepath.Join(sc, "ctrf", "deadbeef", "report.json"), 4, 49*time.Hour)
	ctrfFresh := ccFile(t, filepath.Join(sc, "ctrf", "cafebabe", "report.json"), 4, 24*time.Hour)
	ledger := ccFile(t, filepath.Join(sc, "ctrf", "flake-ledger.jsonl"), 16, 30*24*time.Hour)
	ledgerLock := ccFile(t, filepath.Join(sc, "ctrf", "flake-ledger.jsonl.lock"), 0, 30*24*time.Hour)

	// go: 72h + size cap.
	goExpired := ccFile(t, filepath.Join(sc, "go", "bin", "expired"), 4096, 73*time.Hour)
	goOld := ccFile(t, filepath.Join(sc, "go", "bin", "old"), 4096, 20*time.Hour)
	goNew := ccFile(t, filepath.Join(sc, "go", "bin", "new"), 4096, 5*time.Hour)

	// ci-tool: keep latest 3 ci-tool-* binaries; prune >60m excess, keep <=60m excess.
	ct1 := ccFile(t, filepath.Join(sc, "ci-tool", "ci-tool-v5"), 16, 10*time.Minute)
	ct2 := ccFile(t, filepath.Join(sc, "ci-tool", "ci-tool-v4"), 16, 20*time.Minute)
	ct3 := ccFile(t, filepath.Join(sc, "ci-tool", "ci-tool-v3"), 16, 30*time.Minute)
	ct4Young := ccFile(t, filepath.Join(sc, "ci-tool", "ci-tool-v2"), 16, 45*time.Minute)
	ct5Old := ccFile(t, filepath.Join(sc, "ci-tool", "ci-tool-v1"), 16, 90*time.Minute)

	duGo := int64(diskUsage(context.Background(), filepath.Join(sc, "go")))
	fiGoExp, err := os.Stat(goExpired)
	if err != nil {
		t.Fatal(err)
	}
	fiGoOld, err := os.Stat(goOld)
	if err != nil {
		t.Fatal(err)
	}
	duBuild := int64(diskUsage(context.Background(), filepath.Join(sc, "build")))
	duBuildApp := int64(diskUsage(context.Background(), filepath.Join(sc, "build-app")))
	duBaExpired := int64(diskUsage(context.Background(), filepath.Join(sc, "build-app", "k-app-expired")))
	duBaOld := int64(diskUsage(context.Background(), filepath.Join(sc, "build-app", "k-app-old")))
	buildAfterAge := duBuild + duBuildApp - duBaExpired
	goAfterAge := duGo - int64(entryBlocks(fiGoExp))

	p := ccPruner(t, func(c *Config) {
		c.BuildHighMark = buildAfterAge - 1
		c.BuildLowMark = buildAfterAge - duBaOld
		c.GoPathHighMark = goAfterAge - 1
		c.GoPathLowMark = goAfterAge - int64(entryBlocks(fiGoOld))
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}

	ccMissing(t, baExpired)
	ccMissing(t, baOld)
	ccPresent(t, bNew)

	ccMissing(t, sarifOld)
	ccMissing(t, filepath.Join(sc, "sarif", "sub"))
	ccPresent(t, sarifNew)

	ccMissing(t, ctrfOld)
	ccMissing(t, filepath.Join(sc, "ctrf", "deadbeef"))
	ccPresent(t, ctrfFresh)
	ccPresent(t, ledger)
	ccPresent(t, ledgerLock)

	ccMissing(t, goExpired)
	ccMissing(t, goOld)
	ccPresent(t, goNew)

	ccPresent(t, ct1)
	ccPresent(t, ct2)
	ccPresent(t, ct3)
	ccPresent(t, ct4Young)
	ccMissing(t, ct5Old)
}

// go-build + go-build-* share one aggregate cap per partition: each dir
// below GoBuildHighMark alone, yet combined > GoBuildHighMark trims the
// oldest entries across the partition down to <= GoBuildLowMark.
func TestGoBuildAggregateCapAcrossSiblings(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("gbagg"))

	fMainOld := ccFile(t, filepath.Join(sc, "go-build", "old-main"), 4096, 40*time.Hour)
	fLintOld := ccFile(t, filepath.Join(sc, "go-build-lint-ci", "old-lint"), 4096, 30*time.Hour)
	fMainNew := ccFile(t, filepath.Join(sc, "go-build", "new-main"), 4096, 5*time.Hour)

	duMain := int64(diskUsage(context.Background(), filepath.Join(sc, "go-build")))
	duLint := int64(diskUsage(context.Background(), filepath.Join(sc, "go-build-lint-ci")))
	// Set high mark strictly above each individual dir, below their sum.
	high := max(duMain, duLint) + 1
	if high >= duMain+duLint {
		t.Fatalf("unexpected du setup: main=%d lint=%d", duMain, duLint)
	}
	fiMainOld, err := os.Stat(fMainOld)
	if err != nil {
		t.Fatal(err)
	}
	fiLintOld, err := os.Stat(fLintOld)
	if err != nil {
		t.Fatal(err)
	}

	p := ccPruner(t, func(c *Config) {
		c.GoBuildHighMark = high
		c.GoBuildLowMark = (duMain + duLint) - int64(entryBlocks(fiMainOld)+entryBlocks(fiLintOld))
	})
	p.pruneGoBuild(context.Background(), sc, p.cfg, logger())

	ccMissing(t, fMainOld)
	ccMissing(t, fLintOld)
	ccPresent(t, fMainNew)
}

// gocacheprog L1 ref-aware pruning (flat + 2-hex sharded): live ac/
// protects referenced cas/, expired ac/ unprotects cas/, orphan ac/
// >=2h is cleaned, and <2h grace is always preserved.
func TestGocacheprogRefAwarePruning(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("gcp"))
	l1 := filepath.Join(sc, "go-build-lint-job-l1")

	acLiveHex := strings.Repeat("1", 64)
	casLiveHex := strings.Repeat("2", 64)
	acOrphanHex := strings.Repeat("3", 64)
	casMissingHex := strings.Repeat("4", 64)
	acGraceHex := strings.Repeat("5", 64)
	acExpHex := strings.Repeat("6", 64)
	casExpHex := strings.Repeat("7", 64)
	casUnrefHex := strings.Repeat("8", 64)

	// 1. Live sharded ac/<xx>/<hex> (10h) -> protects sharded cas/<xx>/<hex> (80h > MaxAge!)
	acLive := ccFile(t, filepath.Join(l1, "ac", acLiveHex[:2], acLiveHex), 0, 10*time.Hour)
	if err := os.WriteFile(acLive, []byte(fmt.Sprintf(`{"output_id":"%s","cas_id":"%s","size":16,"time_unix_nano":1}`, casLiveHex, casLiveHex)), 0o644); err != nil {
		t.Fatal(err)
	}
	old10h := time.Now().Add(-10 * time.Hour)
	if err := os.Chtimes(acLive, old10h, old10h); err != nil {
		t.Fatal(err)
	}
	casLive := ccFile(t, filepath.Join(l1, "cas", casLiveHex[:2], casLiveHex), 16, 80*time.Hour)

	// 2. Orphan flat ac/<hex> (3h >= 2h grace) pointing to missing cas/ -> cleaned!
	acOrphan := ccFile(t, filepath.Join(l1, "ac", acOrphanHex), 0, 3*time.Hour)
	if err := os.WriteFile(acOrphan, []byte(fmt.Sprintf(`{"output_id":"%s","cas_id":"%s","size":16,"time_unix_nano":1}`, casMissingHex, casMissingHex)), 0o644); err != nil {
		t.Fatal(err)
	}
	old3h := time.Now().Add(-3 * time.Hour)
	if err := os.Chtimes(acOrphan, old3h, old3h); err != nil {
		t.Fatal(err)
	}

	// 3. Young orphan ac/ (1h < 2h ccGoBuildGraceAge) -> preserved!
	acGrace := ccFile(t, filepath.Join(l1, "ac", acGraceHex[:2], acGraceHex), 0, time.Hour)
	if err := os.WriteFile(acGrace, []byte(fmt.Sprintf(`{"output_id":"%s","cas_id":"%s","size":16,"time_unix_nano":1}`, casMissingHex, casMissingHex)), 0o644); err != nil {
		t.Fatal(err)
	}
	old1h := time.Now().Add(-time.Hour)
	if err := os.Chtimes(acGrace, old1h, old1h); err != nil {
		t.Fatal(err)
	}

	// 4. Expired ac/ (80h) -> pruned, so casExp (80h) is unprotected and also pruned!
	acExp := ccFile(t, filepath.Join(l1, "ac", acExpHex), 0, 80*time.Hour)
	if err := os.WriteFile(acExp, []byte(fmt.Sprintf(`{"output_id":"%s","cas_id":"%s","size":16,"time_unix_nano":1}`, casExpHex, casExpHex)), 0o644); err != nil {
		t.Fatal(err)
	}
	old80h := time.Now().Add(-80 * time.Hour)
	if err := os.Chtimes(acExp, old80h, old80h); err != nil {
		t.Fatal(err)
	}
	casExp := ccFile(t, filepath.Join(l1, "cas", casExpHex), 16, 80*time.Hour)

	// 5. Unreferenced flat cas/ (80h) -> pruned.
	casUnref := ccFile(t, filepath.Join(l1, "cas", casUnrefHex), 16, 80*time.Hour)

	p := ccPruner(t, nil)
	p.pruneGoBuild(context.Background(), sc, p.cfg, logger())

	ccPresent(t, acLive)
	ccPresent(t, casLive) // protected by live ac/ despite 80h age
	ccMissing(t, acOrphan)
	ccPresent(t, acGrace) // protected by 2h grace
	ccMissing(t, acExp)
	ccMissing(t, casExp)
	ccMissing(t, casUnref)
}

// escalatedLimits tightens Mise/GoMod to 6->4 GiB and CasPkgs to LowMark at
// DiskHigh (>=75%), and drops MiseMaxAge to 3d and CasPkgsMaxAge to 1h at DiskCrit (>=85%).
func TestEscalatedLimitsTightening(t *testing.T) {
	pHigh := ccPruner(t, func(c *Config) { c.statfsFn = ccStatfs(76, 10) })
	effHigh := pHigh.escalatedLimits("/tmp", logger())
	if effHigh.MiseHighMark != 6<<30 || effHigh.MiseLowMark != 4<<30 {
		t.Fatalf("DiskHigh Mise marks = (%d, %d), want (6GiB, 4GiB)", effHigh.MiseHighMark, effHigh.MiseLowMark)
	}
	if effHigh.GoModHighMark != 6<<30 || effHigh.GoModLowMark != 4<<30 {
		t.Fatalf("DiskHigh GoMod marks = (%d, %d), want (6GiB, 4GiB)", effHigh.GoModHighMark, effHigh.GoModLowMark)
	}
	if effHigh.CasPkgsHighMark != effHigh.CasPkgsLowMark {
		t.Fatalf("DiskHigh CasPkgsHighMark=%d want %d", effHigh.CasPkgsHighMark, effHigh.CasPkgsLowMark)
	}
	if effHigh.MiseMaxAge != ccMiseMaxAge {
		t.Fatalf("DiskHigh MiseMaxAge=%v want %v", effHigh.MiseMaxAge, ccMiseMaxAge)
	}

	pCrit := ccPruner(t, func(c *Config) { c.statfsFn = ccStatfs(86, 10) })
	effCrit := pCrit.escalatedLimits("/tmp", logger())
	if effCrit.MiseMaxAge != 3*24*time.Hour {
		t.Fatalf("DiskCrit MiseMaxAge=%v want 72h", effCrit.MiseMaxAge)
	}
	if effCrit.CasPkgsMaxAge != time.Hour {
		t.Fatalf("DiskCrit CasPkgsMaxAge=%v want 1h", effCrit.CasPkgsMaxAge)
	}
}

// Global safety cap: even when nodefs < 75%, if main + pr > GlobalHighMark
// (45 GiB), a local DiskHigh pass trims shared-cache down toward GlobalLowMark (35 GiB);
// slow scan also populates sharedCacheBucketBytes per bounded bucket.
func TestGlobalSafetyCapAndBucketMetrics(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("glob"))

	gbOld := ccFile(t, filepath.Join(sc, "go-build", "old"), 32*1024, 10*time.Hour)
	gbLint := ccFile(t, filepath.Join(sc, "go-build-lint-ci", "lint"), 32*1024, 5*time.Hour)
	gbNew := ccFile(t, filepath.Join(sc, "go-build", "new"), 32*1024, 3*time.Hour)
	unknown := ccFile(t, filepath.Join(sc, "future-cache", "blob"), 8*1024, time.Hour)

	totalBefore := int64(diskUsage(context.Background(), sc))
	fiOld, err := os.Stat(gbOld)
	if err != nil {
		t.Fatal(err)
	}
	fiLint, err := os.Stat(gbLint)
	if err != nil {
		t.Fatal(err)
	}
	fiUnknown, err := os.Stat(unknown)
	if err != nil {
		t.Fatal(err)
	}

	// nodefs is healthy (40% < 75%), individual GoBuildHighMark is huge,
	// yet GlobalHighMark is exceeded -> local safety pass trims go-build!
	p := ccPruner(t, func(c *Config) {
		c.statfsFn = ccStatfs(40, 20)
		c.GoBuildHighMark = 1 << 30
		c.GoBuildLowMark = 512 << 20
		c.GlobalHighMark = totalBefore - 1
		c.GlobalLowMark = totalBefore - int64(entryBlocks(fiOld)+entryBlocks(fiLint))
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}

	ccMissing(t, gbOld)
	ccMissing(t, gbLint)
	ccPresent(t, gbNew)
	ccPresent(t, unknown)

	gotGoBuild := testutil.ToFloat64(p.sharedCacheBucketBytes.WithLabelValues("go-build"))
	if gotGoBuild <= 0 {
		t.Fatalf("sharedCacheBucketBytes{bucket=go-build} = %v, want > 0", gotGoBuild)
	}
	gotOther := testutil.ToFloat64(p.sharedCacheBucketBytes.WithLabelValues("other"))
	if gotOther < float64(entryBlocks(fiUnknown)) {
		t.Fatalf("sharedCacheBucketBytes{bucket=other} = %v, want >= %d", gotOther, entryBlocks(fiUnknown))
	}
}

func TestSlowScanBaggageclaimTimeoutPublishesSharedCacheAndAdvancesCycles(t *testing.T) {
	root := t.TempDir()
	pvc := ccPVCName("slowbc")
	sc := mkSharedCache(t, root, pvc)
	gb := ccFile(t, filepath.Join(sc, "go-build", "item"), 8192, time.Hour)
	fiGB, err := os.Stat(gb)
	if err != nil {
		t.Fatal(err)
	}
	ccFile(t, filepath.Join(root, pvc, "overlays", "layer1", "blob"), 4096, time.Hour)

	var bcCalls int
	p := ccPruner(t, func(c *Config) {
		c.BaggageclaimWalkTimeout = 15 * time.Millisecond
		c.baggageclaimWalkFn = func(ctx context.Context, _ *os.Root, _ uint64, _ map[uint64]struct{}) uint64 {
			bcCalls++
			<-ctx.Done()
			return 1234
		}
	})
	// Pre-seed baggageclaim gauge so we also verify timeout does not clobber with partial 1234.
	p.baggageclaimBytes.Set(99999)

	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatalf("Sweep returned error on baggageclaim sub-timeout: %v", err)
	}
	if bcCalls != 1 {
		t.Fatalf("baggageclaimWalkFn calls = %d, want 1", bcCalls)
	}
	if gotOK := testutil.ToFloat64(p.cycles.WithLabelValues("ok")); gotOK != 1 {
		t.Fatalf("cycles{ok} = %v, want 1", gotOK)
	}
	if gotAbort := testutil.ToFloat64(p.cycles.WithLabelValues("abort")); gotAbort != 0 {
		t.Fatalf("cycles{abort} = %v, want 0", gotAbort)
	}
	gotGB := testutil.ToFloat64(p.sharedCacheBucketBytes.WithLabelValues("go-build"))
	if gotGB < float64(entryBlocks(fiGB)) {
		t.Fatalf("sharedCacheBucketBytes{go-build} = %v, want >= %d", gotGB, entryBlocks(fiGB))
	}
	gotSC := testutil.ToFloat64(p.sharedCacheBytes)
	if gotSC < gotGB {
		t.Fatalf("sharedCacheBytes = %v, want >= %v", gotSC, gotGB)
	}
	if gotBC := testutil.ToFloat64(p.baggageclaimBytes); gotBC != 99999 {
		t.Fatalf("baggageclaimBytes = %v on timed-out walk, want preserved 99999", gotBC)
	}

	// Next fast sweep must NOT block on baggageclaimWalkFn because lastSlowScan advanced.
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatalf("second Sweep failed: %v", err)
	}
	if bcCalls != 1 {
		t.Fatalf("baggageclaimWalkFn re-ran on fast sweep: calls=%d", bcCalls)
	}
	if gotOK := testutil.ToFloat64(p.cycles.WithLabelValues("ok")); gotOK != 2 {
		t.Fatalf("cycles{ok} after fast sweep = %v, want 2", gotOK)
	}
}

func TestGoModAtomicModuleDirPruning(t *testing.T) {
	ccNoPerms(t)
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("gmAtom"))
	goMod := filepath.Join(sc, "go-mod")

	modAOld := filepath.Join(goMod, "example.com", "old@v1.0.0")
	modBNew := filepath.Join(goMod, "example.com", "new@v2.0.0")
	modA1 := ccFile(t, filepath.Join(modAOld, "a.go"), 16*1024, 10*time.Hour)
	modA2 := ccFile(t, filepath.Join(modAOld, "sub", "b.go"), 16*1024, 10*time.Hour)
	ccDir(t, filepath.Join(modAOld, "sub"), 10*time.Hour)
	ccDir(t, modAOld, 10*time.Hour)

	modB1 := ccFile(t, filepath.Join(modBNew, "c.go"), 16*1024, 5*time.Hour)
	modB2 := ccFile(t, filepath.Join(modBNew, "sub", "d.go"), 16*1024, 5*time.Hour)
	ccDir(t, filepath.Join(modBNew, "sub"), 5*time.Hour)
	ccDir(t, modBNew, 5*time.Hour)

	dlDir := filepath.Join(goMod, "cache", "download", "example.com", "old", "@v")
	zipOld := ccFile(t, filepath.Join(dlDir, "v1.0.0.zip"), 8*1024, 10*time.Hour)
	hashNew := ccFile(t, filepath.Join(dlDir, "v2.0.0.ziphash"), 4*1024, 5*time.Hour)
	ccDir(t, dlDir, 5*time.Hour)

	t.Cleanup(func() {
		_ = filepath.WalkDir(goMod, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	})
	for _, ro := range []string{modA1, modA2, modB1, modB2} {
		if err := os.Chmod(ro, 0o444); err != nil {
			t.Fatal(err)
		}
	}
	for _, ro := range []string{filepath.Join(modAOld, "sub"), modAOld, filepath.Join(modBNew, "sub"), modBNew} {
		if err := os.Chmod(ro, 0o555); err != nil {
			t.Fatal(err)
		}
	}

	fiZip, err := os.Lstat(zipOld)
	if err != nil {
		t.Fatal(err)
	}
	zipSz := int64(entryBlocks(fiZip))
	totalBefore := int64(diskUsage(context.Background(), goMod))

	scRoot, err := openDirRootNoSymlink(sc)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = scRoot.Close() }()

	// Phase 1: pruning zipSz trims cache/download .zip first without touching module dirs.
	p1 := ccPruner(t, func(c *Config) {
		c.GoModHighMark = totalBefore - 1
		c.GoModLowMark = totalBefore - zipSz
	})
	if _, ok := p1.pruneGoModRoot(context.Background(), scRoot, p1.cfg, logger()); !ok {
		t.Fatal("phase 1 pruneGoModRoot returned ok=false")
	}
	ccMissing(t, zipOld)
	ccPresent(t, hashNew)
	ccPresent(t, modA1)
	ccPresent(t, modA2)
	ccPresent(t, modB1)
	ccPresent(t, modB2)

	// Phase 2: tight cap drops hashNew and entire modAOld tree atomically while keeping modBNew intact.
	duModA := int64(diskUsage(context.Background(), modAOld))
	duAfterP1 := int64(diskUsage(context.Background(), goMod))
	p2 := ccPruner(t, func(c *Config) {
		c.GoModHighMark = duAfterP1 - 1
		c.GoModLowMark = duAfterP1 - duModA
	})
	if _, ok := p2.pruneGoModRoot(context.Background(), scRoot, p2.cfg, logger()); !ok {
		t.Fatal("phase 2 pruneGoModRoot returned ok=false")
	}
	ccMissing(t, modAOld)
	ccMissing(t, modA1)
	ccMissing(t, modA2)
	ccPresent(t, modB1)
	ccPresent(t, modB2)
}

func TestGoModGraceAgeAndAtimeProtection(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("gmAtm"))
	goMod := filepath.Join(sc, "go-mod")

	oldMod := filepath.Join(goMod, "example.com", "stale@v1.0.0")
	oldFile := ccFile(t, filepath.Join(oldMod, "stale.go"), 8*1024, 10*time.Hour)
	ccDir(t, oldMod, 10*time.Hour)

	hotMod := filepath.Join(goMod, "example.com", "hot@v1.0.0")
	hotFile := ccFile(t, filepath.Join(hotMod, "hot.go"), 8*1024, 10*time.Hour)
	ccDir(t, hotMod, 10*time.Hour)
	recentAtime := time.Now().Add(-30 * time.Minute)
	oldMtime := time.Now().Add(-10 * time.Hour)
	if err := os.Chtimes(hotFile, recentAtime, oldMtime); err != nil {
		t.Fatal(err)
	}

	dlDir := filepath.Join(goMod, "cache", "download", "example.com", "locked", "@v")
	ccFile(t, filepath.Join(dlDir, "v1.0.0.lock"), 0, 20*time.Minute)
	lockedZip := ccFile(t, filepath.Join(dlDir, "v1.0.0.zip"), 8*1024, 10*time.Hour)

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

	ccMissing(t, oldFile)
	ccMissing(t, oldMod)
	ccPresent(t, hotFile)
	ccPresent(t, lockedZip)
}

func TestGoModNoPartialDirOnMidStop(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("gmMid"))
	goMod := filepath.Join(sc, "go-mod")

	mkMod := func(name string, age time.Duration) (string, []string) {
		dir := filepath.Join(goMod, "example.com", name)
		files := []string{
			ccFile(t, filepath.Join(dir, "f1.go"), 16*1024, age),
			ccFile(t, filepath.Join(dir, "sub", "f2.go"), 16*1024, age),
			ccFile(t, filepath.Join(dir, "sub", "f3.go"), 16*1024, age),
		}
		ccDir(t, filepath.Join(dir, "sub"), age)
		ccDir(t, dir, age)
		return dir, files
	}

	m1Dir, _ := mkMod("m1@v1.0.0", 12*time.Hour)
	_, m2Files := mkMod("m2@v1.0.0", 8*time.Hour)
	_, m3Files := mkMod("m3@v1.0.0", 4*time.Hour)

	duM1 := int64(diskUsage(context.Background(), m1Dir))
	total := int64(diskUsage(context.Background(), goMod))

	scRoot, err := openDirRootNoSymlink(sc)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = scRoot.Close() }()

	p := ccPruner(t, func(c *Config) {
		c.GoModHighMark = total - 1
		c.GoModLowMark = total - duM1
	})
	if _, ok := p.pruneGoModRoot(context.Background(), scRoot, p.cfg, logger()); !ok {
		t.Fatal("pruneGoModRoot returned ok=false")
	}

	ccMissing(t, m1Dir)
	for _, f := range append(m2Files, m3Files...) {
		ccPresent(t, f)
	}
}

func TestGlobalSafetyCapGoModFloor(t *testing.T) {
	cfg := Config{
		GoModHighMark: ccGoModHighPressure, // 6 GiB
		GoModLowMark:  ccGoModLowPressure,  // 4 GiB
	}
	scaled := scaleMarksForTarget(cfg, 90<<30, 35<<30)
	if scaled.GoModHighMark != ccGoModGlobalHighFloor {
		t.Fatalf("scaled GoModHighMark = %d, want floor %d", scaled.GoModHighMark, ccGoModGlobalHighFloor)
	}
	if scaled.GoModLowMark != ccGoModGlobalLowFloor {
		t.Fatalf("scaled GoModLowMark = %d, want floor %d", scaled.GoModLowMark, ccGoModGlobalLowFloor)
	}

	small := Config{
		GoModHighMark: 100 << 20,
		GoModLowMark:  50 << 20,
	}
	scaledSmall := scaleMarksForTarget(small, 200<<20, 100<<20)
	if scaledSmall.GoModHighMark != 50<<20 || scaledSmall.GoModLowMark != 25<<20 {
		t.Fatalf("small marks unexpectedly clamped: (%d, %d)", scaledSmall.GoModHighMark, scaledSmall.GoModLowMark)
	}
}

func TestGocacheprogSkipsACJSONDecodeWhenUnexpiredAndUnderCap(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root reads")
	}
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("acskip"))
	l1 := filepath.Join(sc, "go-build")

	acHex := strings.Repeat("a", 64)
	casHex := strings.Repeat("b", 64)
	// Both ac/ (10h) and cas/ (10h) are past 2h grace but well under 72h MaxAge,
	// and total size is far below GoBuildHighMark.
	acPath := ccFile(t, filepath.Join(l1, "ac", acHex[:2], acHex), 0, 10*time.Hour)
	if err := os.WriteFile(acPath, []byte(fmt.Sprintf(`{"cas_id":%q}`, casHex)), 0o600); err != nil {
		t.Fatal(err)
	}
	old10h := time.Now().Add(-10 * time.Hour)
	if err := os.Chtimes(acPath, old10h, old10h); err != nil {
		t.Fatal(err)
	}
	casPath := ccFile(t, filepath.Join(l1, "cas", casHex[:2], casHex), 16, 10*time.Hour)

	// Make ac/ unreadable: because !ds.hasExpiredData && !overAggregateCap,
	// pass-1 must skip decoding ac/ JSON altogether (no error, files preserved).
	if err := os.Chmod(acPath, 0o000); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(acPath, 0o644) }()

	p := ccPruner(t, nil)
	p.pruneGoBuild(context.Background(), sc, p.cfg, logger())
	ccPresent(t, acPath)
	ccPresent(t, casPath)
}

func TestRemoveTreeRootRejectsNestedCrossDeviceMount(t *testing.T) {
	for _, allowChmod := range []bool{false, true} {
		name := "no-chmod"
		if allowChmod {
			name = "allow-chmod"
		}
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			target := filepath.Join(base, "target")
			submount := filepath.Join(target, "a", "submount")
			subfile := filepath.Join(submount, "keep.txt")
			ccFile(t, subfile, 4, 0)

			parentRoot, err := openDirRootNoSymlink(base)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = parentRoot.Close() }()
			parentDev, ok := rootDevID(parentRoot)
			if !ok {
				t.Fatal("rootDevID(parent) failed")
			}

			err = removeTreeRootWithStat(parentRoot, "target", allowChmod, func(b *dirFDBatch, rel string) (unix.Stat_t, error) {
				st, serr := b.fstatat(rel)
				if serr != nil {
					return unix.Stat_t{}, serr
				}
				if rel == "a/submount" {
					st.Dev = parentDev + 1
				}
				return st, nil
			})
			if !errors.Is(err, errCrossDeviceMount) {
				t.Fatalf("removeTreeRootWithStat err=%v, want errCrossDeviceMount", err)
			}
			ccPresent(t, subfile)
		})
	}
}

func TestSummarizePartitionUsagePass2SkipsWalkedAndEstimateAvoidsOverScale(t *testing.T) {
	scRootDir := filepath.Join(t.TempDir(), "sc")
	ccFile(t, filepath.Join(scRootDir, "extra", "f.bin"), 32, 0)
	ccFile(t, filepath.Join(scRootDir, "pr", "ignored.bin"), 16, 0)

	root, err := openDirRootNoSymlink(scRootDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	// Pass 1: "extra" is unwalked, "pr" is skipped when skipPR=true.
	pass1 := summarizePartitionUsageRoot(context.Background(), root, map[string]uint64{"pr": 0}, true, nil)
	extraSz, ok := pass1.unwalked.entries["extra"]
	if !ok || extraSz == 0 {
		t.Fatalf("expected non-zero pass1 unwalked entry for extra, got %+v", pass1.unwalked)
	}

	// Pass 2: suppose "extra" was now walked (with updated size 4096);
	// Pass 2 must NOT double-count pass1's priorUnwalked["extra"].
	pass2 := summarizePartitionUsageRoot(context.Background(), root, map[string]uint64{"pr": 0, "extra": 4096}, true, pass1.unwalked)
	wantPass2 := pass1.unwalked.rootBlocks + 4096
	if pass2.total != wantPass2 {
		t.Fatalf("pass2 total = %d, want %d (must not double-count extra)", pass2.total, wantPass2)
	}

	// estimatePartitionAfterCap: when applyPressureLimits's LowMarks already
	// bring total <= GlobalLowMark, scaleMarksForTarget must not be needed.
	cfg := Config{
		GoBuildHighMark: 8 << 30,
		GoBuildLowMark:  4 << 30,
		BuildHighMark:   4 << 30,
		BuildLowMark:    2 << 30,
		GlobalHighMark:  6 << 30,
		GlobalLowMark:   5 << 30,
	}
	trimEff := applyPressureLimits(cfg, false)
	estSufficient := estimatePartitionAfterCap(map[string]uint64{
		"go-build": 7 << 30,
	}, trimEff)
	if estSufficient != uint64(4<<30) || int64(estSufficient) > cfg.GlobalLowMark {
		t.Fatalf("estSufficient = %d, want %d (<= GlobalLowMark %d)", estSufficient, int64(4<<30), cfg.GlobalLowMark)
	}

	// When capped low marks still leave estTotal > GlobalLowMark, estimator reports excess.
	estShort := estimatePartitionAfterCap(map[string]uint64{
		"go-build": 7 << 30,
		"nx":       3 << 30, // age-only bucket keeps full size in estimate
	}, trimEff)
	if estShort != uint64(7<<30) || int64(estShort) <= cfg.GlobalLowMark {
		t.Fatalf("estShort = %d, want %d (> GlobalLowMark %d)", estShort, int64(7<<30), cfg.GlobalLowMark)
	}
}

func TestMobileBucketsClassifiedNotOther(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("mobcls"))

	ccFile(t, filepath.Join(sc, "android", "sdk-extras", "ndk", "27.1.12297006", "lib.so"), 16*1024, time.Hour)
	ccFile(t, filepath.Join(sc, "gradle", "caches", "modules-2", "a.jar"), 16*1024, time.Hour)
	ccFile(t, filepath.Join(sc, "bundle", "ruby", "3.2.0", "gems", "fastlane-2.241.2", "lib.rb"), 16*1024, time.Hour)
	unknown := ccFile(t, filepath.Join(sc, "unregistered-dir", "blob"), 8*1024, time.Hour)
	fiUnknown, err := os.Stat(unknown)
	if err != nil {
		t.Fatal(err)
	}

	p := ccPruner(t, nil)
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}

	for _, b := range []string{"android", "gradle", "bundle"} {
		if got := testutil.ToFloat64(p.sharedCacheBucketBytes.WithLabelValues(b)); got <= 0 {
			t.Fatalf("sharedCacheBucketBytes{bucket=%s} = %v, want > 0", b, got)
		}
	}
	gotOther := testutil.ToFloat64(p.sharedCacheBucketBytes.WithLabelValues("other"))
	if gotOther < float64(entryBlocks(fiUnknown)) || gotOther > float64(entryBlocks(fiUnknown)+32*1024) {
		t.Fatalf("sharedCacheBucketBytes{bucket=other} = %v, expected only unregistered-dir (~%d)", gotOther, entryBlocks(fiUnknown))
	}
}

func TestMobileAndroidAtomicNDKAndUserCapPruning(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("moband"))
	andRoot := filepath.Join(sc, "android")

	ndkOld := filepath.Join(andRoot, "sdk-extras", "ndk", "26.1.10909125")
	ndkNew := filepath.Join(andRoot, "sdk-extras", "ndk", "27.1.12297006")
	oldSo := ccFile(t, filepath.Join(ndkOld, "toolchains", "lib.so"), 16*1024, 40*24*time.Hour)
	ccDir(t, ndkOld, 40*24*time.Hour)
	newSo := ccFile(t, filepath.Join(ndkNew, "toolchains", "lib.so"), 16*1024, 2*time.Hour)
	newSub := ccFile(t, filepath.Join(ndkNew, "source.properties"), 1024, 40*24*time.Hour)
	ccDir(t, ndkNew, 2*time.Hour)

	tmpStale := ccFile(t, filepath.Join(andRoot, "sdk-extras", ".temp", "dl.tmp"), 4096, 20*24*time.Hour)
	userExpired := ccFile(t, filepath.Join(andRoot, "user", "old-cache.bin"), 8*1024, 40*24*time.Hour)
	userOld := ccFile(t, filepath.Join(andRoot, "user", "mid-cache.bin"), 16*1024, 2*time.Hour)
	userFresh := ccFile(t, filepath.Join(andRoot, "user", "new-cache.bin"), 4096, 10*time.Minute)

	duTotal := int64(diskUsage(context.Background(), andRoot))
	duNdkOld := int64(diskUsage(context.Background(), ndkOld))
	fiTmp, err := os.Stat(tmpStale)
	if err != nil {
		t.Fatal(err)
	}
	fiUserExp, err := os.Stat(userExpired)
	if err != nil {
		t.Fatal(err)
	}
	fiUserOld, err := os.Stat(userOld)
	if err != nil {
		t.Fatal(err)
	}
	duAfterAge := duTotal - duNdkOld - int64(entryBlocks(fiTmp)) - int64(entryBlocks(fiUserExp))

	p := ccPruner(t, func(c *Config) {
		c.AndroidHighMark = duAfterAge - 1
		c.AndroidLowMark = duAfterAge - int64(entryBlocks(fiUserOld))
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}

	ccMissing(t, oldSo)
	ccMissing(t, ndkOld)
	ccMissing(t, tmpStale)
	ccMissing(t, userExpired)
	ccMissing(t, userOld)
	// Even though newSub has old mtime, whole NDK 27 dir is fresh so NO files inside it are deleted.
	ccPresent(t, newSo)
	ccPresent(t, newSub)
	ccPresent(t, userFresh)
}

func TestMobileGradleAtomicWrapperAndTransformsPruning(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("mobgrd"))
	gr := filepath.Join(sc, "gradle")

	props := ccFile(t, filepath.Join(gr, "gradle.properties"), 128, 30*24*time.Hour)
	daemonOld := ccFile(t, filepath.Join(gr, "daemon", "8.14", "daemon.log"), 4096, 20*24*time.Hour)
	modOld := ccFile(t, filepath.Join(gr, "caches", "modules-2", "files-2.1", "a.jar"), 8*1024, 20*24*time.Hour)
	modLock := ccFile(t, filepath.Join(gr, "caches", "modules-2", "modules-2.lock"), 64, 20*24*time.Hour)
	modFresh := ccFile(t, filepath.Join(gr, "caches", "modules-2", "files-2.1", "b.jar"), 16*1024, 3*time.Hour)

	wrapOld := filepath.Join(gr, "wrapper", "dists", "gradle-8.10-bin", "hash1")
	wrapOldJar := ccFile(t, filepath.Join(wrapOld, "lib", "gradle.jar"), 8*1024, 20*24*time.Hour)
	wrapNew := filepath.Join(gr, "wrapper", "dists", "gradle-8.14-bin", "hash2")
	wrapNewJar := ccFile(t, filepath.Join(wrapNew, "lib", "gradle.jar"), 16*1024, time.Hour)
	wrapNewOk := ccFile(t, filepath.Join(wrapNew, "gradle-8.14-bin.zip.ok"), 8, 20*24*time.Hour)

	trOld := filepath.Join(gr, "caches", "8.14", "transforms", "tr-old")
	trOldFile := ccFile(t, filepath.Join(trOld, "transformed.jar"), 16*1024, 4*time.Hour)
	trNew := filepath.Join(gr, "caches", "8.14", "transforms", "tr-new")
	trNewFile := ccFile(t, filepath.Join(trNew, "transformed.jar"), 16*1024, 30*time.Minute)

	duTotal := int64(diskUsage(context.Background(), gr))
	duDaemon := int64(diskUsage(context.Background(), filepath.Join(gr, "daemon", "8.14")))
	duWrapOld := int64(diskUsage(context.Background(), filepath.Join(gr, "wrapper", "dists", "gradle-8.10-bin")))
	duTrOld := int64(diskUsage(context.Background(), trOld))
	fiModOld, err := os.Stat(modOld)
	if err != nil {
		t.Fatal(err)
	}
	fiModFresh, err := os.Stat(modFresh)
	if err != nil {
		t.Fatal(err)
	}
	duAfterAge := duTotal - duDaemon - duWrapOld - int64(entryBlocks(fiModOld))

	p := ccPruner(t, func(c *Config) {
		c.GradleHighMark = duAfterAge - 1
		c.GradleLowMark = duAfterAge - int64(entryBlocks(fiModFresh)) - duTrOld
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}

	ccPresent(t, props)
	ccPresent(t, modLock)
	ccMissing(t, daemonOld)
	ccMissing(t, modOld)
	ccMissing(t, modFresh)
	ccMissing(t, wrapOldJar)
	ccMissing(t, wrapOld)
	ccMissing(t, trOldFile)
	ccMissing(t, trOld)
	// Active wrapper distro (including old .ok marker) and newest transform stay intact.
	ccPresent(t, wrapNewJar)
	ccPresent(t, wrapNewOk)
	ccPresent(t, trNewFile)
}

func TestMobileBundleAtomicGemPruning(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("mobbnd"))
	abi := filepath.Join(sc, "bundle", "ruby", "3.2.0")

	cacheOld := ccFile(t, filepath.Join(abi, "cache", "old-1.0.gem"), 8*1024, 20*24*time.Hour)
	cacheFresh := ccFile(t, filepath.Join(abi, "cache", "new-2.0.gem"), 16*1024, 3*time.Hour)

	// Expired gem (>15d): gemspec + gem dir + extension all removed atomically.
	oldSpec := ccFile(t, filepath.Join(abi, "specifications", "old-1.0.gemspec"), 128, 20*24*time.Hour)
	oldLib := ccFile(t, filepath.Join(abi, "gems", "old-1.0", "lib", "old.rb"), 8*1024, 20*24*time.Hour)
	oldExt := ccFile(t, filepath.Join(abi, "extensions", "arm64", "3.2.0", "old-1.0", "ext.bundle"), 4096, 20*24*time.Hour)

	// Older unexpired gem: evicted whole under BundleHighMark.
	midSpec := ccFile(t, filepath.Join(abi, "specifications", "mid-1.0.gemspec"), 128, 5*time.Hour)
	midLib := ccFile(t, filepath.Join(abi, "gems", "mid-1.0", "lib", "mid.rb"), 16*1024, 5*time.Hour)

	// Newest gem (with an old inner file): must survive completely intact!
	newSpec := ccFile(t, filepath.Join(abi, "specifications", "new-2.0.gemspec"), 128, 10*time.Minute)
	newLib := ccFile(t, filepath.Join(abi, "gems", "new-2.0", "lib", "new.rb"), 16*1024, 10*time.Minute)
	newLegacy := ccFile(t, filepath.Join(abi, "gems", "new-2.0", "data", "ca.pem"), 1024, 20*24*time.Hour)

	duNewGem := int64(diskUsage(context.Background(), filepath.Join(abi, "gems", "new-2.0")))

	p := ccPruner(t, func(c *Config) {
		c.BundleHighMark = duNewGem + 1024
		c.BundleLowMark = duNewGem
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}

	ccMissing(t, cacheOld)
	ccMissing(t, cacheFresh)
	ccMissing(t, oldSpec)
	ccMissing(t, oldLib)
	ccMissing(t, oldExt)
	ccMissing(t, midSpec)
	ccMissing(t, midLib)
	ccPresent(t, newSpec)
	ccPresent(t, newLib)
	ccPresent(t, newLegacy)
}

func TestMobilePressureLimitsAndGlobalEstimate(t *testing.T) {
	cfg := Config{}
	cfg.applyDefaults()

	effHigh := applyPressureLimits(cfg, false)
	if effHigh.AndroidHighMark != cfg.AndroidHighMark || effHigh.AndroidLowMark != cfg.AndroidLowMark {
		t.Fatalf("DiskHigh Android collapsed unexpectedly: got (%d,%d), want (%d,%d)",
			effHigh.AndroidHighMark, effHigh.AndroidLowMark, cfg.AndroidHighMark, cfg.AndroidLowMark)
	}
	if effHigh.GradleHighMark != cfg.GradleLowMark || effHigh.BundleHighMark != cfg.BundleLowMark {
		t.Fatalf("DiskHigh gradle/bundle marks did not collapse to low marks: (%d,%d)",
			effHigh.GradleHighMark, effHigh.BundleHighMark)
	}
	if effHigh.AndroidMaxAge != cfg.AndroidMaxAge/2 ||
		effHigh.GradleMaxAge != cfg.GradleMaxAge/2 ||
		effHigh.BundleMaxAge != cfg.BundleMaxAge/2 {
		t.Fatalf("DiskHigh mobile ages did not halve: (%v,%v,%v)",
			effHigh.AndroidMaxAge, effHigh.GradleMaxAge, effHigh.BundleMaxAge)
	}
	if effHigh.AndroidSDKMaxAge != cfg.AndroidMaxAge {
		t.Fatalf("DiskHigh AndroidSDKMaxAge = %v, want %v (unhalved)", effHigh.AndroidSDKMaxAge, cfg.AndroidMaxAge)
	}

	effCrit := applyPressureLimits(cfg, true)
	if effCrit.AndroidHighMark != cfg.AndroidHighMark {
		t.Fatalf("DiskCrit AndroidHighMark collapsed unexpectedly: %d, want %d", effCrit.AndroidHighMark, cfg.AndroidHighMark)
	}
	if effCrit.AndroidMaxAge != ccCritFloorAge ||
		effCrit.GradleMaxAge != ccCritFloorAge ||
		effCrit.BundleMaxAge != ccCritFloorAge {
		t.Fatalf("DiskCrit mobile ages did not collapse to %v: (%v,%v,%v)",
			ccCritFloorAge, effCrit.AndroidMaxAge, effCrit.GradleMaxAge, effCrit.BundleMaxAge)
	}
	if effCrit.AndroidSDKMaxAge != ccAndroidSDKCritMaxAge {
		t.Fatalf("DiskCrit AndroidSDKMaxAge = %v, want %v (must not collapse to 5m)",
			effCrit.AndroidSDKMaxAge, ccAndroidSDKCritMaxAge)
	}

	// Realistic 3 GiB android stays <= 4 GiB high mark; 5 GiB trims to AndroidLowMark.
	estUnder := estimatePartitionAfterCap(map[string]uint64{
		"android": 3 << 30,
	}, effHigh)
	if estUnder != uint64(3<<30) {
		t.Fatalf("estimatePartitionAfterCap(android=3GiB) = %d, want 3GiB", estUnder)
	}
	estOver := estimatePartitionAfterCap(map[string]uint64{
		"android": 5 << 30,
		"gradle":  10 << 30,
		"bundle":  3 << 30,
	}, cfg)
	wantEst := uint64(cfg.AndroidLowMark + cfg.GradleLowMark + cfg.BundleLowMark)
	if estOver != wantEst {
		t.Fatalf("estimatePartitionAfterCap(mobile) = %d, want %d", estOver, wantEst)
	}
}

func TestMobileAndroidNDKSurvivesDiskHighAndDiskCrit(t *testing.T) {
	t.Run("DiskHigh keeps AndroidHighMark=4GiB and preserves NDK27 even over tight cap", func(t *testing.T) {
		root := t.TempDir()
		sc := mkSharedCache(t, root, ccPVCName("mobhi"))
		andRoot := filepath.Join(sc, "android")

		ndkKeep := ccFile(t, filepath.Join(andRoot, "sdk-extras", "ndk", "27.1.12297006", "lib.so"), 16*1024, 20*24*time.Hour)
		ccDir(t, filepath.Join(andRoot, "sdk-extras", "ndk", "27.1.12297006"), 20*24*time.Hour)
		cmakeKeep := ccFile(t, filepath.Join(andRoot, "sdk-extras", "cmake", "3.22.1", "bin", "cmake"), 8*1024, 20*24*time.Hour)
		ccDir(t, filepath.Join(andRoot, "sdk-extras", "cmake", "3.22.1"), 20*24*time.Hour)

		userAged := ccFile(t, filepath.Join(andRoot, "user", "aged.bin"), 4096, 16*24*time.Hour)
		userRecent := ccFile(t, filepath.Join(andRoot, "user", "recent.bin"), 4096, 2*time.Hour)

		// Default marks under DiskHigh keep AndroidHighMark at 4GiB (collapseOnPressure=false),
		// halving user/ age to 15d while keeping sdk-extras at 30d.
		pDef := ccPruner(t, func(c *Config) {
			c.statfsFn = ccStatfs(78, 10)
		})
		effDef := pDef.escalatedLimits(sc, logger())
		if effDef.AndroidHighMark != ccAndroidHigh {
			t.Fatalf("DiskHigh AndroidHighMark = %d, want %d", effDef.AndroidHighMark, ccAndroidHigh)
		}
		// Tight HighMark still cannot delete the single newest version per tool.
		pTight := ccPruner(t, func(c *Config) {
			c.statfsFn = ccStatfs(78, 10)
			c.AndroidHighMark = 1
			c.AndroidLowMark = 1
		})
		if err := pTight.Sweep(context.Background(), root); err != nil {
			t.Fatal(err)
		}
		ccMissing(t, userAged)
		ccMissing(t, userRecent) // user/ trims under AndroidHighMark=1 after NDK/CMake are spared
		ccPresent(t, ndkKeep)
		ccPresent(t, cmakeKeep)
	})

	t.Run("DiskCrit shields sdk-extras from 5m collapse and keeps newest NDK and CMake", func(t *testing.T) {
		root := t.TempDir()
		sc := mkSharedCache(t, root, ccPVCName("mobcrit"))
		andRoot := filepath.Join(sc, "android")

		// Two NDK versions both >72h old: older NDK 26 can be trimmed, newest NDK 27 MUST survive.
		ndkOldDir := filepath.Join(andRoot, "sdk-extras", "ndk", "26.1.10909125")
		ndkOld := ccFile(t, filepath.Join(ndkOldDir, "lib.so"), 16*1024, 60*24*time.Hour)
		ccDir(t, ndkOldDir, 60*24*time.Hour)
		ndkNewDir := filepath.Join(andRoot, "sdk-extras", "ndk", "27.1.12297006")
		ndkNew := ccFile(t, filepath.Join(ndkNewDir, "lib.so"), 16*1024, 40*24*time.Hour)
		ccDir(t, ndkNewDir, 40*24*time.Hour)

		// Two CMake versions both <72h old (>5m): neither may be wiped by a 5m DiskCrit collapse.
		cmakeOlder := ccFile(t, filepath.Join(andRoot, "sdk-extras", "cmake", "3.22.1", "bin", "cmake"), 8*1024, 2*time.Hour)
		ccDir(t, filepath.Join(andRoot, "sdk-extras", "cmake", "3.22.1"), 2*time.Hour)
		cmakeNewer := ccFile(t, filepath.Join(andRoot, "sdk-extras", "cmake", "3.30.5", "bin", "cmake"), 8*1024, time.Hour)
		ccDir(t, filepath.Join(andRoot, "sdk-extras", "cmake", "3.30.5"), time.Hour)

		// Ephemeral android/user and android/sdk-extras/.temp still age out at ccCritFloorAge (5m).
		tmpStale := ccFile(t, filepath.Join(andRoot, "sdk-extras", ".temp", "dl.tmp"), 4096, 10*time.Minute)
		userStale := ccFile(t, filepath.Join(andRoot, "user", "cache.bin"), 4096, 10*time.Minute)

		p := ccPruner(t, func(c *Config) {
			c.statfsFn = ccStatfs(90, 10)
			c.AndroidHighMark = 1
			c.AndroidLowMark = 1
		})
		if err := p.Sweep(context.Background(), root); err != nil {
			t.Fatal(err)
		}

		ccMissing(t, tmpStale)
		ccMissing(t, userStale)
		ccMissing(t, ndkOld)
		ccMissing(t, ndkOldDir)
		ccPresent(t, ndkNew)
		ccPresent(t, cmakeOlder)
		ccPresent(t, cmakeNewer)
	})
}

func TestMobileBundleLockFilesSurviveDiskCrit(t *testing.T) {
	root := t.TempDir()
	sc := mkSharedCache(t, root, ccPVCName("moblock"))
	bundleDir := filepath.Join(sc, "bundle")
	abi := filepath.Join(bundleDir, "ruby", "3.2.0")

	installLock := ccFile(t, filepath.Join(bundleDir, ".install.lock"), 0, 10*time.Minute)
	extraLck := ccFile(t, filepath.Join(bundleDir, "state.lck"), 64, 30*24*time.Hour)
	looseStale := ccFile(t, filepath.Join(bundleDir, "stale.tmp"), 1024, 10*time.Minute)
	cacheLock := ccFile(t, filepath.Join(abi, "cache", "install.lock"), 0, 10*time.Minute)
	cacheGem := ccFile(t, filepath.Join(abi, "cache", "old-1.0.gem"), 8*1024, 10*time.Minute)
	oldSpec := ccFile(t, filepath.Join(abi, "specifications", "old-1.0.gemspec"), 128, 10*time.Minute)
	oldLib := ccFile(t, filepath.Join(abi, "gems", "old-1.0", "lib.rb"), 16*1024, 10*time.Minute)
	gemSpec := ccFile(t, filepath.Join(abi, "specifications", "fastlane-2.242.0.gemspec"), 128, 2*time.Minute)
	gemLib := ccFile(t, filepath.Join(abi, "gems", "fastlane-2.242.0", "lib.rb"), 16*1024, 2*time.Minute)

	p := ccPruner(t, func(c *Config) {
		c.statfsFn = ccStatfs(90, 10)
		c.BundleHighMark = 1
		c.BundleLowMark = 1
	})
	if err := p.Sweep(context.Background(), root); err != nil {
		t.Fatal(err)
	}

	ccPresent(t, installLock)
	ccPresent(t, extraLck)
	ccPresent(t, cacheLock)
	ccMissing(t, looseStale)
	ccMissing(t, cacheGem)
	ccMissing(t, oldSpec)
	ccMissing(t, oldLib)
	// In-flight gem (<5m ccCritFloorAge) survives cleanly under DiskCrit.
	ccPresent(t, gemSpec)
	ccPresent(t, gemLib)
}
