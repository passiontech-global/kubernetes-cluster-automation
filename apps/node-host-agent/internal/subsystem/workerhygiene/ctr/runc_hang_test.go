// runc_hang_test.go — coverage for the P1.5 hung-OCI-runtime
// reaper: comm/state/age qualification, the consecutive-cycle
// confirm streak, the per-cycle kill cap, the kill-enable gate
// (detect-only posture), and the EventNamespace-routed event.
package ctr_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/ctr"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

// ageProc backdates a fixture proc dir so FS.Age reports `d` — the
// shell `stat -c %Y` parity the check relies on.
func ageProc(t *testing.T, e *env, pid int, d time.Duration) {
	t.Helper()
	old := e.Now.Add(-d)
	if err := os.Chtimes(filepath.Join(e.ProcDir, strconv.Itoa(pid)), old, old); err != nil {
		t.Fatal(err)
	}
}

func hungEnv(t *testing.T, confirm int) *env {
	t.Helper()
	e := fixture(t)
	e.H.Cfg.Wave2.HungRuncAgeSec = 180
	e.H.Cfg.Wave2.HungRuncConfirmCycles = confirm
	e.H.Cfg.Wave2.HungRuncMaxKillsPerCycle = 4
	e.H.Cfg.Wave2.HungRuncKillEnabled = true
	return e
}

func hungCheck(e *env) *ctr.HungRuncCheck {
	return wdepstest.Check[*ctr.HungRuncCheck](e.H, wdeps.CheckHungRunc)
}

func cycleEnv() *wdeps.CycleEnv {
	return &wdeps.CycleEnv{WorkerActive: true, APIOK: true}
}

// mkHostShimParent plants a host-root (non-kubepods, UID 0) in-scope
// containerd-shim parent in ProcDir so child runc processes pass
// W0-8's shim ancestry and scope verification.
func mkHostShimParent(t *testing.T, e *env, shimPID int) {
	t.Helper()
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, strconv.Itoa(shimPID), "stat"),
		fmt.Sprintf("%d (containerd-shim) S 1 0 0\n", shimPID))
	seedHostRootShim(t, e, shimPID)
	id := strings.Repeat("a", 64)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, strconv.Itoa(shimPID), "cmdline"),
		"containerd-shim-runc-v2\x00-namespace\x00k8s.io\x00-id\x00"+id+
			"\x00-address\x00"+fsx.HostSidePath(e.H.Cfg.CtrSocket)+"\x00")
}

func mkHungRuntime(t *testing.T, e *env, pid, shimPID int, comm, state, wchan, cmdline string) {
	t.Helper()
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, strconv.Itoa(pid), "stat"),
		fmt.Sprintf("%d (%s) %s %d 0 0\n", pid, comm, state, shimPID))
	if wchan != "" {
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, strconv.Itoa(pid), "wchan"), wchan+"\n")
	}
	if cmdline != "" {
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, strconv.Itoa(pid), "cmdline"), cmdline)
	}
}

// TestHungRuncConfirmThenKill pins the detection ladder: an aged
// runc in S state is only a suspect on cycle 1, confirmed on
// cycle N, and only then does the bounded SIGKILL + event fire.
func TestHungRuncConfirmThenKill(t *testing.T) {
	e := hungEnv(t, 2)
	mkHostShimParent(t, e, 7099)
	mkHungRuntime(t, e, 7100, 7099, "runc", "S", "do_wait", "runc\x00create\x00cid\x00")
	ageProc(t, e, 7100, 10*time.Minute)
	chk := hungCheck(e)
	ctx := context.Background()

	chk.Run(ctx, cycleEnv()) // cycle 1 — suspect, no kill
	if len(e.Kills) != 0 {
		t.Fatalf("cycle-1 kills=%v want none (confirm pending)", e.Kills)
	}
	chk.Run(ctx, cycleEnv()) // cycle 2 — confirmed → kill + event
	if len(e.Kills) != 1 || e.Kills[0].PID != 7100 {
		t.Fatalf("kills=%v want one SIGKILL on 7100", e.Kills)
	}
	evs, err := e.CS.EventsV1().Events(e.H.Cfg.Host.EventNamespace).
		List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != "OCIRuntimeProcessHung" {
		t.Fatalf("events=%+v want one OCIRuntimeProcessHung", evs.Items)
	}
	if evs.Items[0].Regarding.Name != e.H.Cfg.NodeName {
		t.Fatalf("event regarding=%q want the node", evs.Items[0].Regarding.Name)
	}
	if !strings.Contains(evs.Items[0].Note, "pid=7100") {
		t.Fatalf("event note=%q missing pid identity", evs.Items[0].Note)
	}
}

// TestHungRuncQualificationFilters pins the scan filters: non-runtime
// comms, non-S states, and too-young procs never enter the streak.
func TestHungRuncQualificationFilters(t *testing.T) {
	e := hungEnv(t, 1)
	// Wrong comm — an aged S-state sleep is not a runtime.
	e.MkStatProc(t, 7200, "sleep", "S", "hrtimer_nanosleep")
	ageProc(t, e, 7200, 10*time.Minute)
	// Right comm, wrong state — a running runc is healthy.
	e.MkStatProc(t, 7201, "runc", "R", "-")
	ageProc(t, e, 7201, 10*time.Minute)
	// Right comm+state, too young — a just-spawned runc gets grace.
	e.MkStatProc(t, 7202, "runc", "S", "do_wait")
	// No wchan file at all is fine (wchan "" is recorded).
	chk := hungCheck(e)
	chk.Run(context.Background(), cycleEnv())
	if len(e.Kills) != 0 {
		t.Fatalf("kills=%v want none — nothing qualified", e.Kills)
	}
}

// TestHungRuncKillDisabledDetectOnly pins the remediation gate:
// detection + streak still run, but no SIGKILL leaves the box.
func TestHungRuncKillDisabledDetectOnly(t *testing.T) {
	e := hungEnv(t, 1)
	e.H.Cfg.Wave2.HungRuncKillEnabled = false
	mkHostShimParent(t, e, 7299)
	mkHungRuntime(t, e, 7300, 7299, "crun", "S", "futex_wait", "crun\x00create\x00cid\x00")
	ageProc(t, e, 7300, 10*time.Minute)
	chk := hungCheck(e)
	chk.Run(context.Background(), cycleEnv())
	if len(e.Kills) != 0 {
		t.Fatalf("kills=%v want none — kill gate off", e.Kills)
	}
}

// TestHungRuncKillCap pins the per-cycle blast-radius bound: five
// confirmed pids with a cap of 2 produce exactly two kills.
func TestHungRuncKillCap(t *testing.T) {
	e := hungEnv(t, 1)
	e.H.Cfg.Wave2.HungRuncMaxKillsPerCycle = 2
	mkHostShimParent(t, e, 7399)
	for i, pid := range []int{7400, 7401, 7402, 7403, 7404} {
		mkHungRuntime(t, e, pid, 7399, "runc", "S", "do_wait", "runc\x00create\x00cid\x00")
		ageProc(t, e, pid, time.Duration(10+i)*time.Minute)
	}
	chk := hungCheck(e)
	chk.Run(context.Background(), cycleEnv())
	if len(e.Kills) != 2 {
		t.Fatalf("kills=%d want 2 (cap)", len(e.Kills))
	}
}

// writeFullStatPPID plants a /proc/<pid>/stat carrying >=20 post-comm
// fields so Fields[1] (ppid) and Fields[19] (starttime) parse.
func writeFullStatPPID(t *testing.T, e *env, pid int, comm, state string,
	ppid int, starttime int64) {
	t.Helper()
	// state + ppid + 17 filler fields + starttime at index 19.
	fields := state + " " + strconv.Itoa(ppid)
	for i := 0; i < 17; i++ {
		fields += " 0"
	}
	fields += " " + strconv.FormatInt(starttime, 10)
	wdepstest.WriteFile(t,
		filepath.Join(e.ProcDir, strconv.Itoa(pid), "stat"),
		strconv.Itoa(pid)+" ("+comm+") "+fields+"\n")
}

func writeFullStat(t *testing.T, e *env, pid int, comm, state string,
	starttime int64) {
	t.Helper()
	writeFullStatPPID(t, e, pid, comm, state, 0, starttime)
}

// TestHungRuncPidReuseResetsStreak is the PID-reuse regression: the
// same pid recycled onto a NEW runtime process (different
// starttime) must not inherit the dead one's confirmation streak —
// it re-earns the full confirm window before any SIGKILL.
func TestHungRuncPidReuseResetsStreak(t *testing.T) {
	e := hungEnv(t, 2)
	mkHostShimParent(t, e, 7499)
	writeFullStatPPID(t, e, 7500, "runc", "S", 7499, 111111)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "7500", "cmdline"), "runc\x00create\x00cid\x00")
	ageProc(t, e, 7500, 10*time.Minute)
	chk := hungCheck(e)
	ctx := context.Background()

	chk.Run(ctx, cycleEnv()) // old process: streak 1
	// PID reuse: same pid dir, NEW starttime — a different process.
	writeFullStatPPID(t, e, 7500, "runc", "S", 7499, 222222)
	chk.Run(ctx, cycleEnv()) // new process: streak restarts at 1
	if len(e.Kills) != 0 {
		t.Fatalf("recycled pid killed on inherited streak: %v", e.Kills)
	}
	chk.Run(ctx, cycleEnv()) // new process: streak 2 → confirmed
	if len(e.Kills) != 1 || e.Kills[0].PID != 7500 {
		t.Fatalf("kills=%v want one SIGKILL on 7500", e.Kills)
	}
}

// TestHungRuncExcludesExecAndRunAndDState verifies Wave 1.5:
// - `runc exec` and `runc run` are never SIGKILLed
// - D-state runc processes are logged only (never SIGKILLed)
// - `runc:[2:INIT]` in S state IS SIGKILLed after confirm cycles.
func TestHungRuncExcludesExecAndRunAndDState(t *testing.T) {
	e := hungEnv(t, 1)
	mkHostShimParent(t, e, 7600)
	// PID 7601: `runc exec` in S state
	mkHungRuntime(t, e, 7601, 7600, "runc", "S", "futex_wait",
		"runc\x00--root\x00/run/runc\x00exec\x00-t\x00cid\x00sh\x00")
	ageProc(t, e, 7601, 10*time.Minute)

	// PID 7602: `runc run` in S state
	mkHungRuntime(t, e, 7602, 7600, "runc", "S", "do_wait", "runc\x00run\x00cid\x00")
	ageProc(t, e, 7602, 10*time.Minute)

	// PID 7603: `runc` lifecycle create in D state (uninterruptible)
	mkHungRuntime(t, e, 7603, 7600, "runc", "D", "ext4_sync", "runc\x00create\x00cid\x00")
	ageProc(t, e, 7603, 10*time.Minute)

	// PID 7604: `runc:[2:INIT]` in S state under host-root in-scope shim
	mkHungRuntime(t, e, 7604, 7600, "runc:[2:INIT]", "S", "pipe_read", "")
	ageProc(t, e, 7604, 10*time.Minute)

	chk := hungCheck(e)
	chk.Run(context.Background(), cycleEnv())
	if len(e.Kills) != 1 || e.Kills[0].PID != 7604 {
		t.Fatalf("kills=%v want only PID 7604 (runc:[2:INIT] S)", e.Kills)
	}
	if !strings.Contains(e.LogLines(t), "uninterruptible D-state") {
		t.Fatalf("expected D-state log entry:\n%s", e.LogLines(t))
	}
}

// TestHungRuncDStateSkipsCmdlineAndRequiresShimParent verifies P0-5:
// D-state runc processes never open /proc/<pid>/cmdline (avoiding
// mm->mmap_lock deadlock), qualify via containerd-shim ancestry, and
// ignore D-state runc under non-shim parents.
func TestHungRuncDStateSkipsCmdlineAndRequiresShimParent(t *testing.T) {
	e := hungEnv(t, 1)
	// Parent 7700: host-root in-scope containerd-shim-runc-v2.
	mkHostShimParent(t, e, 7700)
	// Child 7701: D-state runc under shim 7700 with unreadable (chmod 000) cmdline.
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "7701", "stat"),
		"7701 (runc) D 7700 0 0\n")
	cmdPath := filepath.Join(e.ProcDir, "7701", "cmdline")
	wdepstest.WriteFile(t, cmdPath, "runc\x00exec\x00cid\x00")
	if err := os.Chmod(cmdPath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(cmdPath, 0o644) })
	ageProc(t, e, 7701, 10*time.Minute)

	// Child 7702: D-state runc under shim 7700 with missing cmdline.
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "7702", "stat"),
		"7702 (runc) D 7700 0 0\n")
	ageProc(t, e, 7702, 10*time.Minute)

	// Parent 7710: non-shim bash; Child 7711: D-state runc under bash -> ignored.
	e.MkStatProc(t, 7710, "bash", "S", "")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "7711", "stat"),
		"7711 (runc) D 7710 0 0\n")
	ageProc(t, e, 7711, 10*time.Minute)

	chk := hungCheck(e)
	chk.Run(context.Background(), cycleEnv())
	if len(e.Kills) != 0 {
		t.Fatalf("kills=%v want none for D-state processes", e.Kills)
	}
	logs := e.LogLines(t)
	if !strings.Contains(logs, "pid=7701") || !strings.Contains(logs, "pid=7702") {
		t.Fatalf("expected D-state logs for 7701 and 7702:\n%s", logs)
	}
	if strings.Contains(logs, "pid=7711") {
		t.Fatalf("D-state runc under non-shim parent 7710 should be ignored:\n%s", logs)
	}
}

func TestHungRuncMidCycleTransitionToDAbortsKill(t *testing.T) {
	e := hungEnv(t, 1)
	mkHostShimParent(t, e, 7800)
	writeFullStatPPID(t, e, 7801, "runc", "S", 7800, 11111)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "7801", "cmdline"), "runc\x00create\x00cid\x00")
	ageProc(t, e, 7801, 10*time.Minute)
	e.H.Cfg.Coord = &nodecoord.Coord{
		Now: func() time.Time { return e.Now },
		GetAnnos: func(context.Context) (map[string]string, error) {
			// Simulate mid-cycle S -> D transition during HoldEmergencyHeal.
			writeFullStatPPID(t, e, 7801, "runc", "D", 7800, 11111)
			return map[string]string{}, nil
		},
	}

	hungCheck(e).Run(context.Background(), cycleEnv())
	if len(e.Kills) != 0 {
		t.Fatalf("SIGKILLed PID 7801 after mid-cycle S->D transition: %v", e.Kills)
	}
	if !strings.Contains(e.LogLines(t), "uninterruptible D-state") {
		t.Fatalf("expected uninterruptible D-state log after S->D transition:\n%s", e.LogLines(t))
	}
}

func TestHungRuncMidCyclePIDReuseAbortsKill(t *testing.T) {
	e := hungEnv(t, 1)
	mkHostShimParent(t, e, 7800)
	writeFullStatPPID(t, e, 7802, "runc", "S", 7800, 11111)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "7802", "cmdline"), "runc\x00create\x00cid\x00")
	ageProc(t, e, 7802, 10*time.Minute)
	e.H.Cfg.Coord = &nodecoord.Coord{
		Now: func() time.Time { return e.Now },
		GetAnnos: func(context.Context) (map[string]string, error) {
			// Simulate mid-cycle PID reuse (starttime changed) during HoldEmergencyHeal.
			writeFullStatPPID(t, e, 7802, "runc", "S", 7800, 99999)
			return map[string]string{}, nil
		},
	}

	hungCheck(e).Run(context.Background(), cycleEnv())
	if len(e.Kills) != 0 {
		t.Fatalf("SIGKILLed PID 7802 after mid-cycle PID reuse: %v", e.Kills)
	}
}

func TestHungRuncPidsOKFalseAndProcErrorPreserveStreak(t *testing.T) {
	e := hungEnv(t, 2)
	mkHostShimParent(t, e, 7809)
	mkHungRuntime(t, e, 7810, 7809, "runc", "S", "do_wait", "runc\x00create\x00cid\x00")
	ageProc(t, e, 7810, 10*time.Minute)
	chk := hungCheck(e)
	ctx := context.Background()

	// Cycle 1: builds confirmation streak = 1.
	chk.Run(ctx, &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		PidsOnce:     func() []int { return []int{7810} },
		PidsOK:       func() bool { return true },
	})
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckHungRunc, "ok")); got != 1 {
		t.Fatalf("ok cycles=%v want 1", got)
	}
	if len(e.Kills) != 0 {
		t.Fatalf("cycle 1 kills=%v want 0", e.Kills)
	}

	// PidsOnce() == nil + PidsOK() == false must abort "inconclusive" and preserve streak.
	chk.Run(ctx, &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		PidsOnce:     func() []int { return nil },
		PidsOK:       func() bool { return false },
	})
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckHungRunc, "inconclusive")); got != 1 {
		t.Fatalf("inconclusive cycles=%v want 1", got)
	}

	// PidsOnce == nil + Proc.PIDs() error must also abort "inconclusive" and preserve streak.
	e.H.Deps.Proc = procfs.New(filepath.Join(t.TempDir(), "missing-proc"))
	chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckHungRunc, "inconclusive")); got != 2 {
		t.Fatalf("inconclusive cycles=%v want 2", got)
	}
	if len(e.Kills) != 0 {
		t.Fatalf("kills during inconclusive cycles=%v want 0", e.Kills)
	}

	// Recovery cycle: streak=1 was preserved, so this second valid cycle immediately confirms & kills.
	e.H.Deps.Proc = procfs.New(e.ProcDir)
	chk.Run(ctx, &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		PidsOnce:     func() []int { return []int{7810} },
		PidsOK:       func() bool { return true },
	})
	if len(e.Kills) != 1 || e.Kills[0].PID != 7810 {
		t.Fatalf("kills=%v want SIGKILL on 7810 on preserved streak=2", e.Kills)
	}
}

func TestHungRuncUsesStatsOnceAndKeepsTOCTOU(t *testing.T) {
	e := hungEnv(t, 1)

	// PID 9102 is a qualifying runc on disk under shim 9100, aged 5m.
	mkHostShimParent(t, e, 9100)
	writeFullStatPPID(t, e, 9102, "runc", "S", 9100, 100)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "9102", "cmdline"), "runc\x00create\x00cid\x00")
	ageProc(t, e, 9102, 5*time.Minute)

	statsCalls := 0
	statsSnap := map[int]procfs.Stat{
		9101: {HasComm: true, Comm: "bash", Fields: []string{"S", "1"}}, // no /proc/9101/stat on disk
		9102: {HasComm: true, Comm: "runc", Fields: []string{"S", "9100", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "100"}},
	}
	chk := hungCheck(e)
	// First, test mid-cycle S->D transition caught by live TOCTOU check even when StatsOnce said "S":
	e.H.Cfg.Coord = &nodecoord.Coord{
		Now: func() time.Time { return e.Now },
		GetAnnos: func(context.Context) (map[string]string, error) {
			writeFullStatPPID(t, e, 9102, "runc", "D", 9100, 100)
			return map[string]string{}, nil
		},
	}
	chk.Run(context.Background(), &wdeps.CycleEnv{
		WorkerActive: true,
		PidsOnce:     wdepstest.PidsOf(9101, 9102),
		PidsOK:       func() bool { return true },
		StatsOnce: func() map[int]procfs.Stat {
			statsCalls++
			return statsSnap
		},
	})
	if statsCalls != 1 {
		t.Fatalf("StatsOnce called %d times, want 1", statsCalls)
	}
	if len(e.Kills) != 0 {
		t.Fatalf("live TOCTOU must abort kill on S->D even when StatsOnce reported S; kills=%v", e.Kills)
	}

	// Verify StatsOnce omitting a 0o000 stat PID still aborts via procFileReadNonENOENT.
	if os.Geteuid() != 0 {
		writeFullStat(t, e, 9103, "runc", "S", 200)
		stat9103 := filepath.Join(e.ProcDir, "9103", "stat")
		if err := os.Chmod(stat9103, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(stat9103, 0o644) })
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     wdepstest.PidsOf(9101, 9103),
			PidsOK:       func() bool { return true },
			StatsOnce: func() map[int]procfs.Stat {
				statsCalls++
				return statsSnap
			},
		})
		if statsCalls != 2 {
			t.Fatalf("StatsOnce called %d times, want 2", statsCalls)
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckHungRunc, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1 when StatsOnce omits 0o000 stat PID", got)
		}
	}
}

func TestR11HungRuncCmdlineAndStatEACCES(t *testing.T) {
	t.Run("cmdline_0000_does_not_kill_runc_exec", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := hungEnv(t, 1)
		mkHostShimParent(t, e, 7900)
		mkHungRuntime(t, e, 7901, 7900, "runc", "S", "futex_wait", "runc\x00exec\x00cid\x00sh\x00")
		cmdPath := filepath.Join(e.ProcDir, "7901", "cmdline")
		ageProc(t, e, 7901, 10*time.Minute)
		if err := os.Chmod(cmdPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cmdPath, 0o644) })

		hungCheck(e).Run(context.Background(), cycleEnv())
		if len(e.Kills) != 0 {
			t.Fatalf("SIGKILLed runc exec when cmdline returned EACCES: %+v", e.Kills)
		}
	})

	t.Run("stat_0000_aborts_and_preserves_streak", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := hungEnv(t, 2)
		mkHostShimParent(t, e, 7900)
		mkHungRuntime(t, e, 7902, 7900, "runc", "S", "do_wait", "runc\x00create\x00cid\x00")
		ageProc(t, e, 7902, 10*time.Minute)
		chk := hungCheck(e)
		ctx := context.Background()

		chk.Run(ctx, cycleEnv()) // streak=1
		if len(e.Kills) != 0 {
			t.Fatalf("unexpected kill on cycle 1: %+v", e.Kills)
		}
		statPath := filepath.Join(e.ProcDir, "7902", "stat")
		if err := os.Chmod(statPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(statPath, 0o644) })

		chk.Run(ctx, cycleEnv()) // abort, preserves streak=1
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckHungRunc, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}

		if err := os.Chmod(statPath, 0o644); err != nil {
			t.Fatal(err)
		}
		chk.Run(ctx, cycleEnv()) // streak=2 -> kills
		if len(e.Kills) != 1 || e.Kills[0].PID != 7902 {
			t.Fatalf("kills=%+v want SIGKILL on 7902 from preserved streak", e.Kills)
		}
	})
}

func TestR12HungRuncCmdlineAndPartialStatEACCES(t *testing.T) {
	t.Run("cmdline_0000_on_second_cycle_preserves_streak_and_aborts", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := hungEnv(t, 2)
		mkHostShimParent(t, e, 7909)
		mkHungRuntime(t, e, 7910, 7909, "runc", "S", "futex_wait", "runc\x00create\x00cid\x00")
		cmdPath := filepath.Join(e.ProcDir, "7910", "cmdline")
		ageProc(t, e, 7910, 10*time.Minute)

		chk := hungCheck(e)
		ctx := context.Background()
		chk.Run(ctx, cycleEnv()) // streak=1

		if err := os.Chmod(cmdPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cmdPath, 0o644) })
		chk.Run(ctx, cycleEnv()) // abort, preserves streak=1
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckHungRunc, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
		if len(e.Kills) != 0 {
			t.Fatalf("unexpected kill during cmdline EACCES: %+v", e.Kills)
		}

		if err := os.Chmod(cmdPath, 0o644); err != nil {
			t.Fatal(err)
		}
		chk.Run(ctx, cycleEnv()) // streak=2 -> kills 7910
		if len(e.Kills) != 1 || e.Kills[0].PID != 7910 {
			t.Fatalf("kills=%+v want PID 7910 killed from preserved streak", e.Kills)
		}
	})

	t.Run("partial_stat_0000_with_other_runc_readable_preserves_streak", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := hungEnv(t, 2)
		mkHostShimParent(t, e, 7909)
		for _, pid := range []int{7911, 7912} {
			mkHungRuntime(t, e, pid, 7909, "runc", "S", "futex_wait", "runc\x00create\x00cid\x00")
			ageProc(t, e, pid, 10*time.Minute)
		}
		chk := hungCheck(e)
		ctx := context.Background()
		chk.Run(ctx, cycleEnv()) // both at streak=1

		stat7911 := filepath.Join(e.ProcDir, "7911", "stat")
		if err := os.Chmod(stat7911, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(stat7911, 0o644) })
		chk.Run(ctx, cycleEnv()) // 7912 killed; 7911 unreadable -> abort & streak preserved
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckHungRunc, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
		if len(e.Kills) != 1 || e.Kills[0].PID != 7912 {
			t.Fatalf("kills=%+v want 7912 killed", e.Kills)
		}

		// Recover 7911/stat and remove 7912 -> 7911 kills on its very next cycle (streak=2 preserved).
		_ = os.RemoveAll(filepath.Join(e.ProcDir, "7912"))
		if err := os.Chmod(stat7911, 0o644); err != nil {
			t.Fatal(err)
		}
		chk.Run(ctx, cycleEnv())
		if len(e.Kills) != 2 || e.Kills[1].PID != 7911 {
			t.Fatalf("kills=%+v want 7911 killed after recovery from preserved streak", e.Kills)
		}
	})
}

func TestW08HungRuncFailClosedGuards(t *testing.T) {
	t.Run("empty_and_enoent_cmdline_fail_closed", func(t *testing.T) {
		e := hungEnv(t, 1)
		mkHostShimParent(t, e, 8100)
		mkHungRuntime(t, e, 8101, 8100, "runc", "S", "do_wait", "") // ENOENT cmdline
		ageProc(t, e, 8101, 10*time.Minute)
		mkHungRuntime(t, e, 8102, 8100, "runc", "S", "do_wait", "\x00") // empty NUL cmdline
		ageProc(t, e, 8102, 10*time.Minute)

		hungCheck(e).Run(context.Background(), cycleEnv())
		if len(e.Kills) != 0 {
			t.Fatalf("kills=%+v want none for empty/ENOENT cmdline", e.Kills)
		}
	})

	t.Run("ppid_le_1_fails_closed", func(t *testing.T) {
		e := hungEnv(t, 1)
		mkHungRuntime(t, e, 8103, 1, "runc", "S", "do_wait", "runc\x00create\x00cid\x00")
		ageProc(t, e, 8103, 10*time.Minute)
		mkHungRuntime(t, e, 8104, 1, "runc:[2:INIT]", "S", "pipe_read", "")
		ageProc(t, e, 8104, 10*time.Minute)

		hungCheck(e).Run(context.Background(), cycleEnv())
		if len(e.Kills) != 0 {
			t.Fatalf("kills=%+v want none when ppid <= 1", e.Kills)
		}
	})

	t.Run("foreign_socket_shim_fails_closed", func(t *testing.T) {
		e := hungEnv(t, 1)
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "8110", "stat"), "8110 (containerd-shim) S 1 0 0\n")
		seedHostRootShim(t, e, 8110)
		id := strings.Repeat("b", 64)
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "8110", "cmdline"),
			"containerd-shim-runc-v2\x00-namespace\x00k8s.io\x00-id\x00"+id+
				"\x00-address\x00/run/foreign/containerd.sock\x00")
		mkHungRuntime(t, e, 8111, 8110, "runc", "S", "do_wait", "runc\x00create\x00cid\x00")
		ageProc(t, e, 8111, 10*time.Minute)

		hungCheck(e).Run(context.Background(), cycleEnv())
		if len(e.Kills) != 0 {
			t.Fatalf("kills=%+v want none under foreign-socket shim", e.Kills)
		}
	})

	t.Run("spoofed_kubepods_and_nonroot_shim_fail_closed", func(t *testing.T) {
		e := hungEnv(t, 1)
		// Shim in kubepods cgroup (e.g. DinD container).
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "8120", "stat"), "8120 (containerd-shim) S 1 0 0\n")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "8120", "cgroup"), "0::/kubepods.slice/pod1/ctr1\n")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "8120", "status"), "Name:\tcontainerd-shim\nUid:\t0\t0\t0\t0\n")
		id := strings.Repeat("c", 64)
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "8120", "cmdline"),
			"containerd-shim-runc-v2\x00-namespace\x00k8s.io\x00-id\x00"+id+
				"\x00-address\x00"+fsx.HostSidePath(e.H.Cfg.CtrSocket)+"\x00")
		mkHungRuntime(t, e, 8121, 8120, "runc", "S", "do_wait", "runc\x00create\x00cid\x00")
		ageProc(t, e, 8121, 10*time.Minute)

		// Shim with non-root UID 1000.
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "8130", "stat"), "8130 (containerd-shim) S 1 0 0\n")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "8130", "cgroup"), "0::/system.slice/containerd.service\n")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "8130", "status"), "Name:\tcontainerd-shim\nUid:\t1000\t1000\t1000\t1000\n")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "8130", "cmdline"),
			"containerd-shim-runc-v2\x00-namespace\x00k8s.io\x00-id\x00"+id+
				"\x00-address\x00"+fsx.HostSidePath(e.H.Cfg.CtrSocket)+"\x00")
		mkHungRuntime(t, e, 8131, 8130, "runc", "D", "ext4_sync", "")
		ageProc(t, e, 8131, 10*time.Minute)

		hungCheck(e).Run(context.Background(), cycleEnv())
		if len(e.Kills) != 0 {
			t.Fatalf("kills=%+v want none under kubepods/non-root shim", e.Kills)
		}
		if logs := e.LogLines(t); strings.Contains(logs, "pid=8131") {
			t.Fatalf("D-state runc under non-root shim 8130 should be ignored:\n%s", logs)
		}
	})
}

func TestW08HungRuncShimVerifyInconclusiveAndXState(t *testing.T) {
	t.Run("shim_status_0000_aborts_and_preserves_streak", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := hungEnv(t, 2)
		mkHostShimParent(t, e, 8135)
		mkHungRuntime(t, e, 8136, 8135, "runc", "S", "do_wait", "runc\x00create\x00cid\x00")
		ageProc(t, e, 8136, 10*time.Minute)

		chk := hungCheck(e)
		chk.Run(context.Background(), cycleEnv()) // streak = 1

		statusPath := filepath.Join(e.ProcDir, "8135", "status")
		if err := os.Chmod(statusPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(statusPath, 0o644) })
		chk.Run(context.Background(), cycleEnv()) // abort + preserve streak=1
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckHungRunc, "abort")); got != 1 {
			t.Fatalf("abort cycles=%v want 1", got)
		}
		if len(e.Kills) != 0 {
			t.Fatalf("kills=%+v want none on unreadable shim status", e.Kills)
		}

		if err := os.Chmod(statusPath, 0o644); err != nil {
			t.Fatal(err)
		}
		chk.Run(context.Background(), cycleEnv()) // streak = 2 -> kills immediately
		if len(e.Kills) != 1 || e.Kills[0].PID != 8136 {
			t.Fatalf("kills=%+v want PID 8136 killed from preserved streak", e.Kills)
		}
	})

	t.Run("x_state_shim_skips_cmdline_fifo_without_blocking", func(t *testing.T) {
		e := hungEnv(t, 1)
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "8140", "stat"), "8140 (containerd-shim) X 1 0 0\n")
		seedHostRootShim(t, e, 8140)
		fifo := filepath.Join(e.ProcDir, "8140", "cmdline")
		if err := unix.Mkfifo(fifo, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if fp, err := os.OpenFile(fifo, os.O_RDWR, 0); err == nil {
				_ = fp.Close()
			}
		})
		mkHungRuntime(t, e, 8141, 8140, "runc", "S", "do_wait", "runc\x00create\x00cid\x00")
		ageProc(t, e, 8141, 10*time.Minute)

		done := make(chan struct{})
		go func() {
			defer close(done)
			hungCheck(e).Run(context.Background(), cycleEnv())
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("Run blocked opening FIFO cmdline of X-state shim")
		}
		if len(e.Kills) != 0 {
			t.Fatalf("kills=%+v want none under X-state shim", e.Kills)
		}
	})

	t.Run("substring_comm_not_treated_as_shim", func(t *testing.T) {
		e := hungEnv(t, 1)
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "8150", "stat"), "8150 (not-containerd-shim) S 1 0 0\n")
		seedHostRootShim(t, e, 8150)
		id := strings.Repeat("d", 64)
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "8150", "cmdline"),
			"containerd-shim-runc-v2\x00-namespace\x00k8s.io\x00-id\x00"+id+
				"\x00-address\x00"+fsx.HostSidePath(e.H.Cfg.CtrSocket)+"\x00")
		mkHungRuntime(t, e, 8151, 8150, "runc", "S", "do_wait", "runc\x00create\x00cid\x00")
		ageProc(t, e, 8151, 10*time.Minute)

		hungCheck(e).Run(context.Background(), cycleEnv())
		if len(e.Kills) != 0 {
			t.Fatalf("kills=%+v want none under non-prefix spoofed shim comm", e.Kills)
		}
	})
}
