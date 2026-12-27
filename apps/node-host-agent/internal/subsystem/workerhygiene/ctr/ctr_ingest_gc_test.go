// ctr_ingest_gc_test.go — the orphan-lease half of the ingest GC:
// leases without a containerd.io/gc.expire label that outlived
// IngestStaleAge pin content blobs the store prune can never drop,
// so the reaper deletes them before the prune runs.
package ctr_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/ctr"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// leaseTable renders one `ctr leases ls` output row.
func leaseTable(id, created string, labels string) string {
	return fmt.Sprintf("%-30s %s %s\n", id, created, labels)
}

func TestCtrIngestGCOrphanLeases(t *testing.T) {
	e := fixture(t)
	e.DiskUsed = 0.9 // above the high watermark -> prune branch runs
	stamp := func(ago time.Duration) string {
		return e.Now.Add(-ago).UTC().Format("2006-01-02 15:04:05") + " +0000 UTC"
	}
	e.SDReply.Set("k0s ctr -n k8s.io leases ls",
		"ID                            CREATED AT                    LABELS\n"+
			leaseTable("moby.orphan1", stamp(3*time.Hour), "")+
			leaseTable("moby.young", stamp(30*time.Minute), "")+
			leaseTable("moby.expiring", stamp(3*time.Hour), "containerd.io/gc.expire=1700000000"))

	e.H.Cycle(context.Background())

	if !e.SDRan("leases rm -- moby.orphan1") {
		t.Fatalf("orphan lease not reaped:\n%s", e.LogLines(t))
	}
	if e.SDRan("leases rm -- moby.young") {
		t.Fatal("fresh label-less lease reaped — age gate broken")
	}
	if e.SDRan("leases rm -- moby.expiring") {
		t.Fatal("lease with gc.expire label reaped — label filter broken")
	}
	if log := e.LogLines(t); !strings.Contains(log, "reaped orphan lease moby.orphan1") {
		t.Fatalf("watchdog log missing reaped-lease ACTION:\n%s", log)
	}
}

// --- scan gates, caps and prune tails ---

// staleIngestDir lays down an ingest dir with an mtime ageOld.
func staleIngestDir(t *testing.T, e *env, ref string, ageOld time.Duration) string {
	t.Helper()
	d := filepath.Join(e.IngestDir, ref)
	wdepstest.WriteFile(t, filepath.Join(d, "blob"), "x")
	old := e.Now.Add(-ageOld)
	if err := os.Chtimes(d, old, old); err != nil {
		t.Fatal(err)
	}
	return d
}

// TestCtrIngestGCDueRescanCapsAndSkipsFresh: the 6h rescan fires
// below the watermark on a fresh check, stale dirs drain at
// MaxTaskClean per cycle, fresh dirs and non-dir entries stay.
func TestCtrIngestGCDueRescanCapsAndSkipsFresh(t *testing.T) {
	e := fixture(t)
	e.DiskUsed = 0.10 // below the watermark — only `due` lets it in
	e.H.Cfg.Ctr.MaxTaskClean = 1
	stale1 := staleIngestDir(t, e, "ref-stale-1", 4*time.Hour)
	stale2 := staleIngestDir(t, e, "ref-stale-2", 4*time.Hour)
	fresh := filepath.Join(e.IngestDir, "ref-fresh")
	wdepstest.WriteFile(t, filepath.Join(fresh, "blob"), "x")
	wdepstest.WriteFile(t, filepath.Join(e.IngestDir, "a-file"), "not a dir")

	e.H.Cycle(context.Background())
	if _, err := os.Stat(stale1); !os.IsNotExist(err) {
		t.Fatal("first stale ref not reaped on the due rescan")
	}
	if _, err := os.Stat(stale2); err != nil {
		t.Fatal("second stale reaped over the per-cycle cap")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatal("fresh ingest dir reaped before its age")
	}
	if _, err := os.Stat(filepath.Join(e.IngestDir, "a-file")); err != nil {
		t.Fatal("non-dir ingest entry removed")
	}
	if !e.SDRan("content.Abort ref-stale-1") {
		t.Fatalf("no ctr content.Abort for the stale ref:\n%s", e.LogLines(t))
	}
	if !strings.Contains(e.LogLines(t), "still pending cap=1") {
		t.Fatalf("missing cap suspect line:\n%s", e.LogLines(t))
	}
}

// TestCtrIngestGCMissingDirStampsQuietly: an absent ingest dir is a
// clean walk — it stamps lastScan so the 6h cadence holds.
func TestCtrIngestGCMissingDirStampsQuietly(t *testing.T) {
	e := fixture(t)
	e.DiskUsed = 0.10
	e.H.Cfg.Ctr.IngestDir = filepath.Join(e.IngestDir, "missing")

	e.H.Cycle(context.Background())
	// The dir appears between cycles — inside the 6h cadence the
	// stamped rescan must not fire.
	wdepstest.WriteFile(t, filepath.Join(e.H.Cfg.Ctr.IngestDir, "late", "blob"), "x")
	old := e.Now.Add(-4 * time.Hour)
	if err := os.Chtimes(filepath.Join(e.H.Cfg.Ctr.IngestDir, "late"), old, old); err != nil {
		t.Fatal(err)
	}
	e.H.Cycle(context.Background())
	if strings.Contains(e.LogLines(t), "removed stale ingest") {
		t.Fatalf("scan fired inside the stamped cadence:\n%s", e.LogLines(t))
	}
}

// TestCtrIngestGCReadErrorAbortsAndRetries: a transient read failure
// must NOT stamp lastScan — the next cycle retries immediately.
func TestCtrIngestGCReadErrorAbortsAndRetries(t *testing.T) {
	e := fixture(t)
	e.DiskUsed = 0.10
	notADir := filepath.Join(e.IngestDir, "busy")
	wdepstest.WriteFile(t, notADir, "x")
	e.H.Cfg.Ctr.IngestDir = notADir

	e.H.Cycle(context.Background())
	if n := strings.Count(e.LogLines(t), "ingest GC skipped"); n != 1 {
		t.Fatalf("unreadable-dir suspect lines=%d want 1:\n%s", n, e.LogLines(t))
	}
	e.H.Cycle(context.Background()) // retried, not deferred by a stamp
	if n := strings.Count(e.LogLines(t), "ingest GC skipped"); n != 2 {
		t.Fatalf("scan was stamped by a failed walk — no retry: %d lines", n)
	}
}

// TestCtrIngestGCRmFailureFallsBackToRemoveAllOnlyWhenVerifiedAbsent:
// a failed content.Abort only falls back to os.RemoveAll when
// content.ListStatuses verifies the ingest is absent; when ListStatuses
// fails or still lists the ingest, direct removal fails closed.
func TestCtrIngestGCRmFailureFallsBackToRemoveAll(t *testing.T) {
	t.Run("verified_absent_removes_dir", func(t *testing.T) {
		e := fixture(t)
		e.DiskUsed = 0.90
		stale := staleIngestDir(t, e, "ref-stuck", 4*time.Hour)
		e.H.Cfg.Seams.Ctr.RmIngestFn = func(context.Context, string) error {
			return errors.New("ctr abort failed")
		}
		e.H.Cfg.Seams.Ctr.ListActiveIngestsFn = func(context.Context) (map[string]bool, error) {
			return map[string]bool{}, nil
		}
		e.H.Cycle(context.Background())
		if _, err := os.Stat(stale); !os.IsNotExist(err) {
			t.Fatal("stale ingest dir kept after verified absence from content.ListStatuses")
		}
		if !strings.Contains(e.LogLines(t), "verified absent from content.ListStatuses, removing dir directly") {
			t.Fatalf("missing fallback line:\n%s", e.LogLines(t))
		}
	})

	t.Run("active_or_unavailable_liststatuses_fails_closed", func(t *testing.T) {
		e := fixture(t)
		e.DiskUsed = 0.90
		staleActive := staleIngestDir(t, e, "ref-still-active", 4*time.Hour)
		e.H.Cfg.Seams.Ctr.RmIngestFn = func(context.Context, string) error {
			return errors.New("ctr abort failed")
		}
		e.H.Cfg.Seams.Ctr.ListActiveIngestsFn = func(context.Context) (map[string]bool, error) {
			return map[string]bool{"ref-still-active": true}, nil
		}
		e.H.Cycle(context.Background())
		if _, err := os.Stat(staleActive); err != nil {
			t.Fatalf("active ingest dir must NOT be removed when present in content.ListStatuses: %v", err)
		}

		e.H.Cfg.Seams.Ctr.ListActiveIngestsFn = func(context.Context) (map[string]bool, error) {
			return nil, wdeps.ErrCtrUnavailable
		}
		e.H.Cycle(context.Background())
		if _, err := os.Stat(staleActive); err != nil {
			t.Fatalf("ingest dir must NOT be removed when content.ListStatuses fails: %v", err)
		}
	})
}

// TestCtrIngestGCLeaseListErrorStillPrunes: an unreadable lease list
// is inconclusive for the reaper but must not eat the prune budget.
func TestCtrIngestGCLeaseListErrorStillPrunes(t *testing.T) {
	e := fixture(t)
	e.DiskUsed = 0.90
	e.H.Cfg.Seams.Ctr.ExecOut = func(context.Context, ...string) (string, error) {
		return "", errors.New("leases ls unavailable")
	}
	e.H.Cycle(context.Background())
	if !strings.Contains(e.LogLines(t), "lease list failed") {
		t.Fatalf("missing lease-list suspect line:\n%s", e.LogLines(t))
	}
	if !e.SDRan("leases.Delete(sync)") {
		t.Fatal("the store prune never ran — the lease outage ate the budget")
	}
}

// TestCtrIngestGCLeaseRmFailureContinues: one failing lease rm must
// not stop the reaper — the next orphan is still attempted.
func TestCtrIngestGCLeaseRmFailureContinues(t *testing.T) {
	e := fixture(t)
	e.DiskUsed = 0.90
	stamp := func(ago time.Duration) string {
		return e.Now.Add(-ago).UTC().Format("2006-01-02 15:04:05") + " +0000 UTC"
	}
	e.SDReply.Set("k0s ctr -n k8s.io leases ls",
		leaseTable("moby.first", stamp(3*time.Hour), "")+
			leaseTable("moby.second", stamp(3*time.Hour), ""))
	orig := e.H.Cfg.Seams.Ctr.Exec // records argv, answers success
	e.H.Cfg.Seams.Ctr.Exec = func(ctx context.Context, argv ...string) error {
		if err := orig(ctx, argv...); err != nil {
			return err
		}
		if strings.Contains(strings.Join(argv, " "), "leases rm -- moby.first") {
			return errors.New("lease gone")
		}
		return nil
	}
	e.H.Cycle(context.Background())
	if !strings.Contains(e.LogLines(t), "lease rm moby.first failed") {
		t.Fatalf("missing lease-rm suspect line:\n%s", e.LogLines(t))
	}
	if !e.SDRan("leases rm -- moby.second") {
		t.Fatal("reaper stopped at the first failed lease")
	}
}

// TestCtrIngestGCLeaseCapBoundsThePass: MaxTaskClean bounds the
// orphan-lease reaper like every other sweep.
func TestCtrIngestGCLeaseCapBoundsThePass(t *testing.T) {
	e := fixture(t)
	e.DiskUsed = 0.90
	e.H.Cfg.Ctr.MaxTaskClean = 1
	stamp := e.Now.Add(-3*time.Hour).UTC().Format("2006-01-02 15:04:05") + " +0000 UTC"
	e.SDReply.Set("k0s ctr -n k8s.io leases ls",
		leaseTable("moby.cap1", stamp, "")+
			leaseTable("moby.cap2", stamp, ""))
	e.H.Cycle(context.Background())
	if !e.SDRan("leases rm -- moby.cap1") {
		t.Fatal("first orphan lease not reaped")
	}
	if e.SDRan("leases rm -- moby.cap2") {
		t.Fatal("second lease reaped over the per-cycle cap")
	}
	if !strings.Contains(e.LogLines(t), "orphan leases still pending cap=1") {
		t.Fatalf("missing lease-cap line:\n%s", e.LogLines(t))
	}
}

// TestCtrIngestGCPruneFailureConsumesItsBudget: a failed prune logged
// its suspect and the 6h budget is spent — the next in-window cycle
// must not exec the prune again.
func TestCtrIngestGCPruneFailureConsumesItsBudget(t *testing.T) {
	e := fixture(t)
	e.DiskUsed = 0.90
	e.H.Cfg.Seams.Ctr.PruneContentFn = func(context.Context) error {
		return errors.New("prune failed")
	}
	e.H.Cycle(context.Background())
	if !strings.Contains(e.LogLines(t), "content prune failed") {
		t.Fatalf("missing prune-failure suspect line:\n%s", e.LogLines(t))
	}
	e.H.Cfg.Seams.Ctr.PruneContentFn = func(context.Context) error {
		t.Error("prune ran again inside its 6h budget")
		return nil
	}
	e.H.Cycle(context.Background())
}

// TestCtrIngestGCGated: the worker gate stands the GC down — no stat
// call, no scan, no prune.
func TestCtrIngestGCGated(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Seams.Host.StatfsFn = func(_ string, st *unix.Statfs_t) error {
		t.Error("statfs ran with the worker gate down")
		return nil
	}
	wdepstest.Check[*ctr.IngestGCCheck](e.H, wdeps.CheckIngestGC).
		Run(context.Background(), &wdeps.CycleEnv{})
}

func TestCtrIngestGCHoldLocalAction(t *testing.T) {
	e := fixture(t)
	e.DiskUsed = 0.90
	stale := staleIngestDir(t, e, "ref-held", 4*time.Hour)
	stamp := e.Now.Add(-3*time.Hour).UTC().Format("2006-01-02 15:04:05") + " +0000 UTC"
	e.SDReply.Set("k0s ctr -n k8s.io leases ls", leaseTable("moby.held", stamp, ""))
	e.H.Cfg.Coord = &nodecoord.Coord{
		Now: func() time.Time { return e.Now },
		GetAnnos: func(context.Context) (map[string]string, error) {
			return map[string]string{nodecond.KuredLockAnno: `{"nodeID":"node-a"}`}, nil
		},
	}

	e.H.Cycle(context.Background())
	if e.SDRan("leases rm") || e.SDRan("leases.Delete(sync)") || e.SDRan("content.Abort") {
		t.Fatalf("ingest gc acted despite HoldLocalAction: sdcmds=%v", e.SDCmds)
	}
	if _, err := os.Stat(stale); err != nil {
		t.Fatalf("stale ingest dir removed despite HoldLocalAction: %v", err)
	}
}

func TestCtrIngestGCInodeTriggeredWatermark(t *testing.T) {
	e := fixture(t)
	// Bytes are low (20% used), but inodes are high (90% used > 85% high watermark).
	e.H.Cfg.Seams.Host.StatfsFn = func(_ string, st *unix.Statfs_t) error {
		st.Blocks = 1000
		st.Bavail = 800
		st.Files = 1000
		st.Ffree = 100
		return nil
	}
	stale := staleIngestDir(t, e, "ingest-inode-stale", 4*time.Hour)
	e.H.Cycle(context.Background())

	if !e.SDRan("leases.Delete(sync)") {
		t.Fatalf("content prune did not trigger on inode watermark, sdcmds=%v", e.SDCmds)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("stale ingest dir not removed on inode watermark")
	}
}

func TestCtrIngestGCStalledActivePullUnwedge(t *testing.T) {
	t.Run("growing pull resets stall timer; unchanged >=15m unwedges with cap/cooldown/HoldLocalAction", func(t *testing.T) {
		e := fixture(t)
		e.DiskUsed = 0.10 // below disk watermark — stalled pull unwedge still tracks every cycle
		e.H.Cfg.Ctr.MaxTaskClean = 1

		held := false
		e.H.Cfg.Coord = &nodecoord.Coord{
			Now: func() time.Time { return e.Now },
			GetAnnos: func(context.Context) (map[string]string, error) {
				if held {
					return map[string]string{nodecond.KuredLockAnno: `{"nodeID":"node-a"}`}, nil
				}
				return map[string]string{}, nil
			},
		}

		activeDir := filepath.Join(e.IngestDir, "ingest-active")
		stalled1 := filepath.Join(e.IngestDir, "ingest-stalled-1")
		stalled2 := filepath.Join(e.IngestDir, "ingest-stalled-2")
		wdepstest.WriteFile(t, filepath.Join(activeDir, "data"), "part1")
		wdepstest.WriteFile(t, filepath.Join(stalled1, "data"), "stuck1")
		wdepstest.WriteFile(t, filepath.Join(stalled2, "data"), "stuck2")

		// Cycle 1 (t=0): seeds sizes for all 3.
		e.H.Cycle(context.Background())

		// Advance 10m; activeDir grows, stalled1/2 unchanged (< 15m).
		e.Now = e.Now.Add(10 * time.Minute)
		wdepstest.WriteFile(t, filepath.Join(activeDir, "data"), "part1+part2")
		e.H.Cycle(context.Background())
		for _, p := range []string{activeDir, stalled1, stalled2} {
			if _, err := os.Stat(p); err != nil {
				t.Fatalf("dir %s removed before 15m stall timeout: %v", p, err)
			}
		}

		// Advance 6m (stalled1/2 unchanged for 16m >= 15m; activeDir unchanged for 6m).
		// HoldLocalAction is active -> nothing removed and cooldown NOT burned.
		held = true
		e.Now = e.Now.Add(6 * time.Minute)
		e.H.Cycle(context.Background())
		for _, p := range []string{activeDir, stalled1, stalled2} {
			if _, err := os.Stat(p); err != nil {
				t.Fatalf("dir %s removed under HoldLocalAction: %v", p, err)
			}
		}

		// Clear maintenance hold -> Cycle unwedges stalled1 (cap=1), preserves stalled2 and activeDir.
		held = false
		e.Now = e.Now.Add(nodecoord.CacheTTL + time.Second)
		e.H.Cycle(context.Background())
		if _, err := os.Stat(stalled1); !os.IsNotExist(err) {
			t.Fatal("stalled1 not unwedged after HoldLocalAction cleared")
		}
		if _, err := os.Stat(stalled2); err != nil {
			t.Fatalf("stalled2 removed over MaxTaskClean=1 cap: %v", err)
		}
		if _, err := os.Stat(activeDir); err != nil {
			t.Fatalf("growing activeDir falsely removed (only ~7m unchanged): %v", err)
		}
		if !strings.Contains(e.LogLines(t), "ACTION: ctr-ingest-gc unwedged stalled ingest ingest-stalled-1") {
			t.Fatalf("missing unwedge ACTION log:\n%s", e.LogLines(t))
		}

		// Next cycle inside 15m cooldown must NOT unwedge stalled2 yet; keep activeDir growing.
		e.Now = e.Now.Add(5 * time.Minute)
		wdepstest.WriteFile(t, filepath.Join(activeDir, "data"), "part1+part2+part3")
		e.H.Cycle(context.Background())
		if _, err := os.Stat(stalled2); err != nil {
			t.Fatalf("stalled2 unwedged inside 15m cooldown: %v", err)
		}

		// Past 15m cooldown -> unwedges stalled2 while activeDir remains protected.
		e.Now = e.Now.Add(11 * time.Minute)
		e.H.Cycle(context.Background())
		if _, err := os.Stat(stalled2); !os.IsNotExist(err) {
			t.Fatal("stalled2 not unwedged after 15m cooldown")
		}
		if _, err := os.Stat(activeDir); err != nil {
			t.Fatalf("activeDir removed after recent growth: %v", err)
		}
	})

	t.Run("reads ref file for RmIngest, skips RemoveAll when RmIngest fails on stalledBySize, respects updatedat, and breaks cleanly on cap/hold", func(t *testing.T) {
		e := fixture(t)
		e.DiskUsed = 0.10
		e.H.Cfg.Ctr.MaxTaskClean = 1

		// 1. Stalled dir named by hash with <dir>/ref file: RmIngest fails -> must NOT os.RemoveAll.
		hashDir := filepath.Join(e.IngestDir, "0123456789abcdef")
		wdepstest.WriteFile(t, filepath.Join(hashDir, "ref"), "layer-sha256:abc123\n")
		wdepstest.WriteFile(t, filepath.Join(hashDir, "data"), "payload")

		// 2. Active dir with recent updatedat mtime -> must NOT be flagged stalled even after 20m.
		updatedDir := filepath.Join(e.IngestDir, "fedcba9876543210")
		wdepstest.WriteFile(t, filepath.Join(updatedDir, "ref"), "layer-sha256:def456\n")
		wdepstest.WriteFile(t, filepath.Join(updatedDir, "data"), "payload")
		wdepstest.WriteFile(t, filepath.Join(updatedDir, "updatedat"), "")

		// 3. Two more stalled dirs alphabetically after hashDir to test break + nextSizes preservation.
		stalledA := filepath.Join(e.IngestDir, "z-stalled-a")
		stalledB := filepath.Join(e.IngestDir, "z-stalled-b")
		wdepstest.WriteFile(t, filepath.Join(stalledA, "ref"), "ref-z-a\n")
		wdepstest.WriteFile(t, filepath.Join(stalledA, "data"), "a")
		wdepstest.WriteFile(t, filepath.Join(stalledB, "ref"), "ref-z-b\n")
		wdepstest.WriteFile(t, filepath.Join(stalledB, "data"), "b")

		var rmRefs []string
		failHashRef := true
		e.H.Cfg.Seams.Ctr.RmIngestFn = func(_ context.Context, ref string) error {
			rmRefs = append(rmRefs, ref)
			if failHashRef && ref == "layer-sha256:abc123" {
				return errors.New("ingest locked")
			}
			return nil
		}

		// Cycle 1: seed sizes.
		e.H.Cycle(context.Background())

		// Advance 20m, touching updatedDir/updatedat at t=15m so it is only 5m old.
		e.Now = e.Now.Add(15 * time.Minute)
		touchAt := e.Now
		if err := os.Chtimes(filepath.Join(updatedDir, "updatedat"), touchAt, touchAt); err != nil {
			t.Fatal(err)
		}
		e.Now = e.Now.Add(5 * time.Minute)

		// Verify HoldLocalAction is called ONCE and breaks immediately.
		holdCalls := 0
		held := true
		e.H.Cfg.Coord = &nodecoord.Coord{
			Now: func() time.Time { return e.Now },
			GetAnnos: func(context.Context) (map[string]string, error) {
				holdCalls++
				if held {
					return map[string]string{nodecond.KuredLockAnno: `{"nodeID":"node-a"}`}, nil
				}
				return map[string]string{}, nil
			},
		}
		e.H.Cycle(context.Background())
		if holdCalls != 1 {
			t.Fatalf("HoldLocalAction GetAnnos calls = %d, want 1 (break on hold)", holdCalls)
		}

		// Clear hold and advance past Coord CacheTTL; RmIngest fails for hashDir (no RemoveAll!),
		// succeeds for z-stalled-a (cap=1), and breaks cleanly on z-stalled-b with only one cap log.
		held = false
		e.Now = e.Now.Add(nodecoord.CacheTTL + time.Second)
		e.H.Cycle(context.Background())

		if _, err := os.Stat(hashDir); err != nil {
			t.Fatalf("hashDir was directly os.RemoveAll'd despite RmIngest failure on stalledBySize: %v", err)
		}
		if _, err := os.Stat(updatedDir); err != nil {
			t.Fatalf("updatedDir with recent updatedat was removed: %v", err)
		}
		if _, err := os.Stat(stalledA); !os.IsNotExist(err) {
			t.Fatal("stalledA was not removed via <dir>/ref")
		}
		if _, err := os.Stat(stalledB); err != nil {
			t.Fatalf("stalledB removed past MaxTaskClean=1: %v", err)
		}
		if !strings.Contains(strings.Join(rmRefs, ","), "layer-sha256:abc123") ||
			!strings.Contains(strings.Join(rmRefs, ","), "ref-z-a") {
			t.Fatalf("RmIngest did not receive <dir>/ref contents, got %v", rmRefs)
		}
		if strings.Contains(strings.Join(rmRefs, ","), "layer-sha256:def456") {
			t.Fatalf("RmIngest called for updatedDir with fresh updatedat: %v", rmRefs)
		}
		if cnt := strings.Count(e.LogLines(t), "still pending cap=1"); cnt != 1 {
			t.Fatalf("cap suspect lines = %d, want 1 (loop must break)", cnt)
		}

		// Verify z-stalled-b kept its unchangedSince across the break (wait past 15m cooldown -> unwedges immediately without re-seeding).
		e.Now = e.Now.Add(16 * time.Minute)
		if err := os.Chtimes(filepath.Join(updatedDir, "updatedat"), e.Now, e.Now); err != nil {
			t.Fatal(err)
		}
		failHashRef = false
		e.H.Cycle(context.Background())
		if _, err := os.Stat(hashDir); !os.IsNotExist(err) {
			t.Fatal("hashDir did not retry after preserving nextSizes")
		}
		if _, err := os.Stat(stalledB); err != nil {
			t.Fatalf("stalledB should wait for cap=1 behind hashDir, got err=%v", err)
		}

		// RmIngest rejects invalid ref values from untrusted <dir>/ref files.
		for _, bad := range []string{"", "-force", "foo\nbar"} {
			if err := e.H.Cfg.Seams.Ctr.RmIngest(context.Background(), bad); err == nil {
				t.Fatalf("RmIngest(%q) succeeded, want validation error", bad)
			}
		}
	})
}
