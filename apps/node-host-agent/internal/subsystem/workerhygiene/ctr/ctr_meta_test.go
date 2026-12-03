// ctr_meta_test.go — the meta-db-corruption check: journal-signature
// evidence, the reparented-orphan-shim channel with its exclusion
// rules, the meta.db size gauge, and the evidence streak → latch.
package ctr_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/ctr"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

// orphanShim lays down a containerd-shim process aged ageOld whose
// given argv scope flags; ppid is always 1 (reparented) unless
// ppidOverride is set.
func orphanShim(t *testing.T, e *env, pid int, id, address string, ageOld time.Duration) {
	t.Helper()
	e.MkStatProc(t, pid, "containerd-shim", "S", "")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, strconv.Itoa(pid), "cmdline"),
		"containerd-shim-runc-v2\x00-id\x00"+id+"\x00-namespace\x00k8s.io\x00-address\x00"+address+"\x00")
	old := e.Now.Add(-ageOld)
	if err := os.Chtimes(filepath.Join(e.ProcDir, strconv.Itoa(pid)), old, old); err != nil {
		t.Fatal(err)
	}
}

func TestCtrMetaJournalEvidenceLatches(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Ctr.MetaJournalFn = func(context.Context) (string, error) {
		return "Nov 10 01:00:00 node containerd: failed to loadmeta: invalid freelist page", nil
	}
	c := wdepstest.Check[*ctr.CtrMetaCheck](e.H, wdeps.CheckCtrMeta)
	cycle := &wdeps.CycleEnv{PidsOnce: func() []int { return nil }, WorkerActive: true}
	c.Run(context.Background(), cycle)
	if e.H.State.Exists("containerd-corrupt") {
		t.Fatal("corruption latch after one evidence cycle")
	}
	c.Run(context.Background(), cycle)
	if !e.H.State.Exists("containerd-corrupt") {
		t.Fatalf("state-containerd-corrupt not latched:\n%s", e.LogLines(t))
	}

	// A clean cycle clears the latch and the streak.
	e.H.Cfg.Ctr.MetaJournalFn = func(context.Context) (string, error) {
		return "all healthy", nil
	}
	c.Run(context.Background(), cycle)
	if e.H.State.Exists("containerd-corrupt") {
		t.Fatal("corruption latch kept after a clean cycle")
	}
}

func TestCtrMetaJournalErrorInconclusive(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Ctr.MetaJournalFn = func(context.Context) (string, error) {
		return "", errors.New("journal unreadable")
	}
	c := wdepstest.Check[*ctr.CtrMetaCheck](e.H, wdeps.CheckCtrMeta)
	c.Run(context.Background(), &wdeps.CycleEnv{
		PidsOnce: func() []int { return nil }, WorkerActive: true})
	if !strings.Contains(e.LogLines(t), "journal half inconclusive") {
		t.Fatalf("missing inconclusive line:\n%s", e.LogLines(t))
	}
	if e.H.State.Exists("containerd-corrupt") {
		t.Fatal("a journal outage must never read as corruption")
	}
}

// TestCtrMetaDefaultJournalViaSystemd: with no MetaJournalFn override
// and a hand-built env (no cycle snapshot), the probe falls back to
// the systemd ExecCombined seam — the SDReply fake feeds the parser
// for real.
func TestCtrMetaDefaultJournalViaSystemd(t *testing.T) {
	e := fixture(t)
	e.SDReply.Set("journalctl", "containerd: bbolt: meta.db: Somethings wrong with freelist")
	c := wdepstest.Check[*ctr.CtrMetaCheck](e.H, wdeps.CheckCtrMeta)
	c.Run(context.Background(), &wdeps.CycleEnv{
		PidsOnce: func() []int { return nil }, WorkerActive: true})
	if !strings.Contains(e.LogLines(t), "journal: ") {
		t.Fatalf("journal evidence missing through the default seam:\n%s", e.LogLines(t))
	}
}

// TestCtrMetaJournalViaCycleSnapshot: the live probe rides the
// cycle-shared k0sworker snapshot (e.JournalOnce) — the corruption
// signatures are matched from the cached snapshot without a second
// journalctl fork.
func TestCtrMetaJournalViaCycleSnapshot(t *testing.T) {
	e := fixture(t)
	snapshots := 0
	c := wdepstest.Check[*ctr.CtrMetaCheck](e.H, wdeps.CheckCtrMeta)
	cycle := &wdeps.CycleEnv{
		PidsOnce: func() []int { return nil },
		JournalOnce: func() string {
			snapshots++
			return "k0sworker: failed to loadmeta: invalid freelist page"
		},
		WorkerActive: true,
	}
	c.Run(context.Background(), cycle)
	if !strings.Contains(e.LogLines(t), "journal: failed to loadmeta") {
		t.Fatalf("journal evidence missing from the shared snapshot:\n%s", e.LogLines(t))
	}
	c.Run(context.Background(), cycle)
	if snapshots != 2 {
		t.Fatalf("snapshot built %d times across 2 cycles, want 2 (once per cycle)", snapshots)
	}
}

// TestCtrMetaProbeLatencyDial: the latency gauge times the
// containerd socket dial — the seam answers instantly and the
// reading lands; a failed dial keeps the last value.
func TestCtrMetaProbeLatencyDial(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Seams.Probe.ProbeUnixSock = func(context.Context, string, time.Duration) error {
		return nil
	}
	c := wdepstest.Check[*ctr.CtrMetaCheck](e.H, wdeps.CheckCtrMeta)
	c.Run(context.Background(), &wdeps.CycleEnv{
		PidsOnce: func() []int { return nil }, WorkerActive: true})
	if e.H.CtrMetaProbeLatencySec < 0 {
		t.Fatalf("negative dial latency %v", e.H.CtrMetaProbeLatencySec)
	}
	// A failing dial keeps the previous reading in place.
	e.H.Cfg.Seams.Probe.ProbeUnixSock = func(context.Context, string, time.Duration) error {
		return errors.New("dial unix /run/k0s/containerd.sock: connect: refused")
	}
	prev := e.H.CtrMetaProbeLatencySec
	c.Run(context.Background(), &wdeps.CycleEnv{
		PidsOnce: func() []int { return nil }, WorkerActive: true})
	if e.H.CtrMetaProbeLatencySec != prev {
		t.Fatalf("failed dial rewrote the latency: %v → %v",
			prev, e.H.CtrMetaProbeLatencySec)
	}
}

// TestCtrMetaOrphanShims: the shim evidence channel — a reparented
// in-scope shim whose task dir survives with a dead init past 15m
// counts; every deviation is excluded.
func TestCtrMetaOrphanShims(t *testing.T) {
	e := fixture(t)
	orphanID := strings.Repeat("a", 64)
	// The qualifying orphan: ppid=1, in scope, 16m old, task dir
	// under our k8s.io root with a dead init and a stale mtime.
	orphanShim(t, e, 9510, orphanID, "/run/k0s/containerd.sock", 16*time.Minute)
	dir := filepath.Join(filepath.Dir(e.CtrDir), "k8s.io", orphanID)
	wdepstest.WriteFile(t, filepath.Join(dir, "init.pid"), "99999\n")
	stale := e.Now.Add(-16 * time.Minute)
	if err := os.Chtimes(dir, stale, stale); err != nil {
		t.Fatal(err)
	}

	// Exclusions, none of which may count:
	// a foreign-daemon shim (address outside our socket set),
	orphanShim(t, e, 9511, strings.Repeat("b", 64), "/run/docker/containerd.sock", time.Hour)
	// a fresh shim (teardown in flight),
	orphanShim(t, e, 9512, strings.Repeat("c", 64), "/run/k0s/containerd.sock", time.Minute)
	// a shim whose task dir is gone (CheckCtrTasks' orphan case),
	orphanShim(t, e, 9513, strings.Repeat("d", 64), "/run/k0s/containerd.sock", time.Hour)
	// and a non-shim process.
	e.MkStatProc(t, 9514, "kubelet", "S", "")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9514", "cmdline"),
		"kubelet\x00--node-ip=10.1.2.3\x00")

	c := wdepstest.Check[*ctr.CtrMetaCheck](e.H, wdeps.CheckCtrMeta)
	cycle := &wdeps.CycleEnv{
		PidsOnce:     func() []int { return []int{9510, 9511, 9512, 9513, 9514} },
		WorkerActive: true,
	}
	c.Run(context.Background(), cycle)
	log := e.LogLines(t)
	if !strings.Contains(log, "1 orphan shim(s) ppid=1") {
		t.Fatalf("exactly one qualifying orphan expected:\n%s", log)
	}
	if !strings.Contains(log, "1/2") {
		t.Fatalf("evidence streak not visible:\n%s", log)
	}
	c.Run(context.Background(), cycle)
	if !e.H.State.Exists("containerd-corrupt") {
		t.Fatal("orphan evidence did not latch across ConsecNeeded cycles")
	}
}

// TestCtrMetaOrphanLiveInitExcluded: a task dir whose init is alive
// is a normal task — never corruption evidence.
func TestCtrMetaOrphanLiveInitExcluded(t *testing.T) {
	e := fixture(t)
	id := strings.Repeat("e", 64)
	orphanShim(t, e, 9520, id, "/run/k0s/containerd.sock", time.Hour)
	dir := filepath.Join(filepath.Dir(e.CtrDir), "k8s.io", id)
	e.MkProc(t, 9521, "S", "", "")
	wdepstest.WriteFile(t, filepath.Join(dir, "init.pid"), "9521\n")
	stale := e.Now.Add(-time.Hour)
	if err := os.Chtimes(dir, stale, stale); err != nil {
		t.Fatal(err)
	}
	c := wdepstest.Check[*ctr.CtrMetaCheck](e.H, wdeps.CheckCtrMeta)
	c.Run(context.Background(), &wdeps.CycleEnv{
		PidsOnce: func() []int { return []int{9520} }, WorkerActive: true})
	if strings.Contains(e.LogLines(t), "orphan shim") {
		t.Fatalf("live-init task counted as an orphan:\n%s", e.LogLines(t))
	}
}

// TestCtrMetaDBSizeGauge: the bbolt store's size publishes on
// node_agent_ctr_metadb_bytes; a missing file leaves the last value
// instead of faking a 0.
func TestCtrMetaDBSizeGauge(t *testing.T) {
	e := fixture(t)
	db := filepath.Join(e.H.Cfg.K0sDataDir,
		"containerd", "io.containerd.metadata.v1.bolt", "meta.db")
	wdepstest.WriteFile(t, db, strings.Repeat("x", 4096))
	c := wdepstest.Check[*ctr.CtrMetaCheck](e.H, wdeps.CheckCtrMeta)
	c.Run(context.Background(), &wdeps.CycleEnv{
		PidsOnce: func() []int { return nil }, WorkerActive: true})
	if got := e.H.CtrMetaDBBytes; got != 4096 {
		t.Fatalf("CtrMetaDBBytes=%d want 4096", got)
	}

	// Missing file → the gauge keeps its last value.
	if err := os.Remove(db); err != nil {
		t.Fatal(err)
	}
	c.Run(context.Background(), &wdeps.CycleEnv{
		PidsOnce: func() []int { return nil }, WorkerActive: true})
	if got := e.H.CtrMetaDBBytes; got != 4096 {
		t.Fatalf("CtrMetaDBBytes=%d want the last 4096, never a fake 0", got)
	}
}

// TestCtrMetaGatesAndStatlessShim: the worker gate stands the check
// down; a shim with no stat file is unparseable → excluded; a nil
// systemd client skips the journal half without touching evidence.
func TestCtrMetaGatesAndStatlessShim(t *testing.T) {
	// Worker gate down → nothing runs.
	e := fixture(t)
	e.H.Cfg.Ctr.MetaJournalFn = func(context.Context) (string, error) {
		t.Error("journal probe ran with the worker gate down")
		return "", nil
	}
	wdepstest.Check[*ctr.CtrMetaCheck](e.H, wdeps.CheckCtrMeta).
		Run(context.Background(), &wdeps.CycleEnv{})

	// A shim pid with a cmdline but no stat file — ProcStatStatePPID
	// fails → excluded from the orphan count.
	e = fixture(t)
	sid := strings.Repeat("7", 64)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9530", "cmdline"),
		"containerd-shim-runc-v2\x00-id\x00"+sid+"\x00-namespace\x00k8s.io\x00-address\x00/run/k0s/containerd.sock\x00")
	c := wdepstest.Check[*ctr.CtrMetaCheck](e.H, wdeps.CheckCtrMeta)
	c.Run(context.Background(), &wdeps.CycleEnv{
		PidsOnce:     func() []int { return []int{9530} },
		WorkerActive: true,
	})
	if strings.Contains(e.LogLines(t), "orphan shim") {
		t.Fatalf("statless shim counted as an orphan:\n%s", e.LogLines(t))
	}

	// No systemd client → the journal half is skipped entirely: the
	// inconclusive line count must not grow on the next round.
	before := strings.Count(e.LogLines(t), "journal half inconclusive")
	e.H.Cfg.HostExec = nil
	c.Run(context.Background(), &wdeps.CycleEnv{
		PidsOnce:     func() []int { return nil },
		WorkerActive: true,
	})
	if after := strings.Count(e.LogLines(t), "journal half inconclusive"); after != before {
		t.Fatalf("nil systemd still probed the journal: %d → %d lines", before, after)
	}
}

func TestCtrMetaBenignBBoltIgnored(t *testing.T) {
	benign := []string{
		"Nov 10 01:00:00 node containerd: initializing bbolt store",
		"Nov 10 01:00:00 node containerd: bbolt freelist_type=hashmap",
		"Nov 10 01:00:00 node containerd: compacting bbolt db in 12ms",
		"Nov 10 01:00:00 node containerd: opening meta.db",
		"Nov 10 01:00:00 node containerd: bbolt: checksum verified ok",
		"Nov 10 01:00:00 node containerd: meta.db integrity check: 0 corrupt pages",
		"Nov 10 01:00:00 node containerd: invalid config key ignored, using bbolt defaults",
		"Nov 10 01:00:00 node containerd: bbolt tx stats: 0 invalid pages",
		"meta.db: 0 invalid pages",
		"meta.db: no corrupt pages",
		"bbolt: 00 invalid pages",
		"containerd: bbolt: 00 corrupt pages",
		"0 invalid pages in bbolt",
		"no corrupt pages in meta.db",
		"containerd: meta.db: 0 invalid checksums",
	}
	for _, line := range benign {
		e := fixture(t)
		e.H.Cfg.Ctr.MetaJournalFn = func(context.Context) (string, error) { return line, nil }
		c := wdepstest.Check[*ctr.CtrMetaCheck](e.H, wdeps.CheckCtrMeta)
		cycle := &wdeps.CycleEnv{PidsOnce: func() []int { return nil }, WorkerActive: true}
		c.Run(context.Background(), cycle)
		c.Run(context.Background(), cycle)
		if e.H.State.Exists("containerd-corrupt") {
			t.Fatalf("benign line %q falsely latched containerd-corrupt", line)
		}
	}

	corrupt := []string{
		"containerd: bbolt: page 42: already freed",
		"containerd: bbolt: page ID (10) out of bounds",
		"panic: bbolt freelist corrupt",
		"containerd: meta.db checksum mismatch",
		"containerd: bbolt: checksum error",
		"containerd: meta.db: 2 corrupt pages",
		"Nov 10 01:00:00 node containerd: bbolt tx stats: 2 invalid pages",
		"containerd: corrupt meta.db",
		"panic: failed to open meta.db",
		"invalid freelist page",
		"containerd: bbolt: invalid page 17",
		"containerd: invalid page in meta.db",
	}
	for _, line := range corrupt {
		e := fixture(t)
		e.H.Cfg.Ctr.MetaJournalFn = func(context.Context) (string, error) { return line, nil }
		c := wdepstest.Check[*ctr.CtrMetaCheck](e.H, wdeps.CheckCtrMeta)
		cycle := &wdeps.CycleEnv{PidsOnce: func() []int { return nil }, WorkerActive: true}
		c.Run(context.Background(), cycle)
		c.Run(context.Background(), cycle)
		if !e.H.State.Exists("containerd-corrupt") {
			t.Fatalf("real corruption line %q failed to latch containerd-corrupt", line)
		}
	}
}

func TestCtrMetaNilCycleEnvDoesNotPanic(t *testing.T) {
	e := fixture(t)
	c := wdepstest.Check[*ctr.CtrMetaCheck](e.H, wdeps.CheckCtrMeta)
	c.Run(context.Background(), nil)
	if e.H.State.Exists("containerd-corrupt") {
		t.Fatal("nil CycleEnv must gate safely without latching")
	}
}

func TestCtrMetaNilPidsOnceFallsBackToProcPIDs(t *testing.T) {
	e := fixture(t)
	orphanID := strings.Repeat("f", 64)
	orphanShim(t, e, 9540, orphanID, "/run/k0s/containerd.sock", 16*time.Minute)
	dir := filepath.Join(filepath.Dir(e.CtrDir), "k8s.io", orphanID)
	wdepstest.WriteFile(t, filepath.Join(dir, "init.pid"), "99999\n")
	stale := e.Now.Add(-16 * time.Minute)
	if err := os.Chtimes(dir, stale, stale); err != nil {
		t.Fatal(err)
	}

	c := wdepstest.Check[*ctr.CtrMetaCheck](e.H, wdeps.CheckCtrMeta)
	// PidsOnce is nil (e.g. hand-built CycleEnv): must not panic and must
	// fall back to Proc.PIDs().
	c.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
	if !strings.Contains(e.LogLines(t), "1 orphan shim(s) ppid=1") {
		t.Fatalf("expected Proc.PIDs() fallback to detect orphan shim:\n%s", e.LogLines(t))
	}
}

func TestCtrMetaPidsOKFalseAndProcErrorPreserveFailsAndLatch(t *testing.T) {
	ctx := context.Background()

	t.Run("armed-latch-preserved", func(t *testing.T) {
		e := fixture(t)
		orphanID := strings.Repeat("c", 64)
		orphanShim(t, e, 9550, orphanID, "/run/k0s/containerd.sock", 16*time.Minute)
		dir := filepath.Join(filepath.Dir(e.CtrDir), "k8s.io", orphanID)
		wdepstest.WriteFile(t, filepath.Join(dir, "init.pid"), "99999\n")
		stale := e.Now.Add(-16 * time.Minute)
		if err := os.Chtimes(dir, stale, stale); err != nil {
			t.Fatal(err)
		}

		c := wdepstest.Check[*ctr.CtrMetaCheck](e.H, wdeps.CheckCtrMeta)
		validEnv := &wdeps.CycleEnv{
			PidsOnce:     func() []int { return []int{9550} },
			PidsOK:       func() bool { return true },
			WorkerActive: true,
		}
		c.Run(ctx, validEnv)
		c.Run(ctx, validEnv)
		if !e.H.State.Exists("containerd-corrupt") {
			t.Fatal("expected LatchContainerdCorrupt to be armed")
		}

		// PidsOK() == false with no journal evidence must preserve latch and record "inconclusive".
		c.Run(ctx, &wdeps.CycleEnv{
			PidsOnce:     func() []int { return nil },
			PidsOK:       func() bool { return false },
			WorkerActive: true,
		})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrMeta, "inconclusive")); got != 1 {
			t.Fatalf("inconclusive cycles=%v want 1", got)
		}
		if !e.H.State.Exists("containerd-corrupt") {
			t.Fatal("LatchContainerdCorrupt cleared on PidsOK()=false")
		}

		// Proc.PIDs() error with PidsOnce == nil must also preserve latch and record "inconclusive".
		e.H.Deps.Proc = procfs.New(filepath.Join(t.TempDir(), "missing-proc"))
		c.Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrMeta, "inconclusive")); got != 2 {
			t.Fatalf("inconclusive cycles=%v want 2", got)
		}
		if !e.H.State.Exists("containerd-corrupt") {
			t.Fatal("LatchContainerdCorrupt cleared on Proc.PIDs() error")
		}
	})

	t.Run("pending-streak-preserved-and-journal-evidence-consistent", func(t *testing.T) {
		e := fixture(t)
		orphanID := strings.Repeat("d", 64)
		orphanShim(t, e, 9551, orphanID, "/run/k0s/containerd.sock", 16*time.Minute)
		dir := filepath.Join(filepath.Dir(e.CtrDir), "k8s.io", orphanID)
		wdepstest.WriteFile(t, filepath.Join(dir, "init.pid"), "99999\n")
		stale := e.Now.Add(-16 * time.Minute)
		if err := os.Chtimes(dir, stale, stale); err != nil {
			t.Fatal(err)
		}

		c := wdepstest.Check[*ctr.CtrMetaCheck](e.H, wdeps.CheckCtrMeta)
		// Cycle 1: fails=1 (pending).
		c.Run(ctx, &wdeps.CycleEnv{
			PidsOnce:     func() []int { return []int{9551} },
			PidsOK:       func() bool { return true },
			WorkerActive: true,
		})
		if e.H.State.Exists("containerd-corrupt") {
			t.Fatal("should not latch on cycle 1")
		}

		// Inconclusive /proc scan must NOT wipe fails=1.
		c.Run(ctx, &wdeps.CycleEnv{
			PidsOnce:     func() []int { return nil },
			PidsOK:       func() bool { return false },
			WorkerActive: true,
		})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrMeta, "inconclusive")); got != 1 {
			t.Fatalf("inconclusive cycles=%v want 1", got)
		}

		// Next cycle with journal evidence even while PidsOK() == false still latches on fails=2.
		e.H.Cfg.Ctr.MetaJournalFn = func(context.Context) (string, error) {
			return "containerd: bbolt: invalid page 17", nil
		}
		c.Run(ctx, &wdeps.CycleEnv{
			PidsOnce:     func() []int { return nil },
			PidsOK:       func() bool { return false },
			WorkerActive: true,
		})
		if !e.H.State.Exists("containerd-corrupt") {
			t.Fatal("expected preserved fails=1 + journal evidence to latch containerd-corrupt")
		}
	})
}

func TestR11CtrMetaInitPidEACCESDoesNotFalseLatchAndAborts(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root")
	}
	e := fixture(t)
	id := strings.Repeat("a", 64)
	orphanShim(t, e, 9001, id, "/run/k0s/containerd.sock", 20*time.Minute)
	taskDir := filepath.Join(filepath.Dir(e.CtrDir), "k8s.io", id)
	initPidPath := filepath.Join(taskDir, "init.pid")
	e.MkProc(t, 9002, "S", "", "")
	e.Live[9002] = true
	wdepstest.WriteFile(t, initPidPath, "9002\n")
	old := e.Now.Add(-20 * time.Minute)
	if err := os.Chtimes(taskDir, old, old); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(initPidPath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(initPidPath, 0o644) })

	chk := wdepstest.Check[*ctr.CtrMetaCheck](e.H, wdeps.CheckCtrMeta)
	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		PidsOnce:     func() []int { return []int{9001, 9002} },
		PidsOK:       func() bool { return true },
		JournalOnce:  func() string { return "" },
		JournalOK:    func() bool { return true },
	}
	chk.Run(context.Background(), ce)
	chk.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchContainerdCorrupt) {
		t.Fatal("LatchContainerdCorrupt falsely armed when init.pid returned EACCES")
	}
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrMeta, "abort")); got != 2 {
		t.Fatalf("abort=%v want 2", got)
	}

	// Pre-arm latch and ensure EACCES on init.pid preserves it, then recovery clears it.
	e.H.State.Enter(latchdefs.LatchContainerdCorrupt, "prior")
	chk.Run(context.Background(), ce)
	if !e.H.State.Exists(latchdefs.LatchContainerdCorrupt) {
		t.Fatal("LatchContainerdCorrupt cleared on init.pid EACCES")
	}

	if err := os.Chmod(initPidPath, 0o644); err != nil {
		t.Fatal(err)
	}
	chk.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchContainerdCorrupt) {
		t.Fatal("LatchContainerdCorrupt did not exit when live init.pid became readable")
	}

	// Intentional ENOENT on init.pid (>15m reparented shim) still counts as orphan evidence.
	if err := os.Remove(initPidPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(taskDir, old, old); err != nil {
		t.Fatal(err)
	}
	chk.Run(context.Background(), ce)
	chk.Run(context.Background(), ce)
	if !e.H.State.Exists(latchdefs.LatchContainerdCorrupt) {
		t.Fatal("LatchContainerdCorrupt did not arm on genuinely missing (ENOENT) init.pid")
	}
}

func TestR12CtrMetaShimAndTaskDirEACCESPreservesLatch(t *testing.T) {
	setupShim := func(t *testing.T) (*env, *ctr.CtrMetaCheck, *wdeps.CycleEnv, string, string) {
		t.Helper()
		e := fixture(t)
		id := strings.Repeat("b", 64)
		orphanShim(t, e, 9010, id, "/run/k0s/containerd.sock", 20*time.Minute)
		taskDir := filepath.Join(filepath.Dir(e.CtrDir), "k8s.io", id)
		e.MkProc(t, 9011, "S", "", "")
		e.Live[9011] = true
		wdepstest.WriteFile(t, filepath.Join(taskDir, "init.pid"), "9011\n")
		old := e.Now.Add(-20 * time.Minute)
		if err := os.Chtimes(taskDir, old, old); err != nil {
			t.Fatal(err)
		}
		e.H.State.Enter(latchdefs.LatchContainerdCorrupt, "prior")
		chk := wdepstest.Check[*ctr.CtrMetaCheck](e.H, wdeps.CheckCtrMeta)
		ce := &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     func() []int { return []int{9010, 9011} },
			PidsOK:       func() bool { return true },
			JournalOnce:  func() string { return "" },
			JournalOK:    func() bool { return true },
		}
		return e, chk, ce, filepath.Join(e.ProcDir, "9010"), taskDir
	}

	t.Run("shim_cmdline_0000_preserves_latch", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e, chk, ce, shimProc, _ := setupShim(t)
		cmdPath := filepath.Join(shimProc, "cmdline")
		if err := os.Chmod(cmdPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cmdPath, 0o644) })

		chk.Run(context.Background(), ce)
		if !e.H.State.Exists(latchdefs.LatchContainerdCorrupt) {
			t.Fatal("LatchContainerdCorrupt cleared when shim cmdline returned EACCES")
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrMeta, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}

		_ = os.Chmod(cmdPath, 0o644)
		chk.Run(context.Background(), ce)
		if e.H.State.Exists(latchdefs.LatchContainerdCorrupt) {
			t.Fatal("LatchContainerdCorrupt did not exit after shim cmdline recovered")
		}
	})

	t.Run("shim_stat_0000_preserves_latch", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e, chk, ce, shimProc, _ := setupShim(t)
		statPath := filepath.Join(shimProc, "stat")
		if err := os.Chmod(statPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(statPath, 0o644) })

		chk.Run(context.Background(), ce)
		if !e.H.State.Exists(latchdefs.LatchContainerdCorrupt) {
			t.Fatal("LatchContainerdCorrupt cleared when shim stat returned EACCES")
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrMeta, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
	})

	t.Run("task_root_0444_stat_EACCES_preserves_latch", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0444 does not block root")
		}
		e, chk, ce, _, taskDir := setupShim(t)
		k8sRoot := filepath.Dir(taskDir)
		if err := os.Chmod(k8sRoot, 0o444); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(k8sRoot, 0o755) })

		chk.Run(context.Background(), ce)
		if !e.H.State.Exists(latchdefs.LatchContainerdCorrupt) {
			t.Fatal("LatchContainerdCorrupt cleared when task root 0o444 caused os.Stat(taskDir) EACCES")
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrMeta, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
	})
}

func TestR15CtrMetaDStateOrphanShimOmittedFromStatsOnce(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Ctr.MetaJournalFn = func(context.Context) (string, error) {
		return "all healthy", nil
	}
	sid := strings.Repeat("b", 64)
	metaTaskDir := filepath.Join(filepath.Dir(e.CtrDir), "k8s.io", sid)
	if err := os.MkdirAll(metaTaskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	wdepstest.WriteFile(t, filepath.Join(metaTaskDir, "init.pid"), "999999\n")
	old := e.Now.Add(-time.Hour)
	if err := os.Chtimes(metaTaskDir, old, old); err != nil {
		t.Fatal(err)
	}

	pdir := filepath.Join(e.ProcDir, "9350")
	e.MkStatProc(t, 9350, "containerd-shim", "D", "")
	fdDir := filepath.Join(pdir, "fd")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(e.CtrDir, sid, "log.json"), filepath.Join(fdDir, "9")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(pdir, old, old); err != nil {
		t.Fatal(err)
	}

	chk := wdepstest.Check[*ctr.CtrMetaCheck](e.H, wdeps.CheckCtrMeta)
	// e.StatsOnce omits PID 9350 -> countMetaOrphanShims MUST still invoke dzShimScopeChecked!
	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		PidsOnce:     func() []int { return []int{9350} },
		PidsOK:       func() bool { return true },
		StatsOnce:    func() map[int]procfs.Stat { return map[int]procfs.Stat{} },
	}
	chk.Run(context.Background(), ce)
	chk.Run(context.Background(), ce)
	if !e.H.State.Exists(latchdefs.LatchContainerdCorrupt) {
		t.Fatalf("LatchContainerdCorrupt not armed when D-state orphan shim omitted from StatsOnce:\n%s",
			e.LogLines(t))
	}

	// Subcase: fd 0o000 with StatsOnce omitting pid -> aborts and preserves LatchContainerdCorrupt.
	if os.Geteuid() == 0 {
		return
	}
	if err := os.Chmod(fdDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(fdDir, 0o755) })
	chk.Run(context.Background(), ce)
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrMeta, "abort")); got != 1 {
		t.Fatalf("abort=%v want 1", got)
	}
	if !e.H.State.Exists(latchdefs.LatchContainerdCorrupt) {
		t.Fatal("LatchContainerdCorrupt cleared when fd 0o000 on omitted D-state shim")
	}
}

func TestCtrMetaJournalErrorPreservesFailsAndLatch(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Ctr.MetaJournalFn = func(context.Context) (string, error) {
		return "Nov 10 01:00:00 node containerd: failed to loadmeta: invalid freelist page", nil
	}
	chk := wdepstest.Check[*ctr.CtrMetaCheck](e.H, wdeps.CheckCtrMeta)
	cycle := &wdeps.CycleEnv{
		PidsOnce:     func() []int { return nil },
		PidsOK:       func() bool { return true },
		WorkerActive: true,
	}
	chk.Run(context.Background(), cycle)
	chk.Run(context.Background(), cycle)
	if !e.H.State.Exists(latchdefs.LatchContainerdCorrupt) {
		t.Fatal("setup: LatchContainerdCorrupt not armed")
	}

	// Journal probe errors out while PidsOK=true and 0 orphan shims -> must abort and preserve latch.
	e.H.Cfg.Ctr.MetaJournalFn = func(context.Context) (string, error) {
		return "", errors.New("journalctl exited 1: EACCES")
	}
	chk.Run(context.Background(), cycle)
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCtrMeta, "abort")); got != 1 {
		t.Fatalf("abort=%v want 1", got)
	}
	if !e.H.State.Exists(latchdefs.LatchContainerdCorrupt) {
		t.Fatal("LatchContainerdCorrupt falsely exited on journal probe error")
	}

	// Clean journal recovers cleanly.
	e.H.Cfg.Ctr.MetaJournalFn = func(context.Context) (string, error) {
		return "all healthy", nil
	}
	chk.Run(context.Background(), cycle)
	if e.H.State.Exists(latchdefs.LatchContainerdCorrupt) {
		t.Fatal("LatchContainerdCorrupt did not exit on clean journal")
	}
}
