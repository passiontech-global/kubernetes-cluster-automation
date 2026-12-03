// dstate_scopes_test.go — A2 zombie-storm latch + per-episode
// ACTION log + PID-reuse streak resets.
package guards_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

// --- A2: zombie storm ---

// mkZombieProc writes a Z-state stat for pid whose parent is ppid.
func mkZombieProc(t *testing.T, e *env, pid, ppid int) {
	t.Helper()
	d := filepath.Join(e.ProcDir, strconv.Itoa(pid))
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	stat := fmt.Sprintf("%d (defunct) Z %d 0 0 0", pid, ppid)
	if err := os.WriteFile(filepath.Join(d, "stat"), []byte(stat), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestZombieStormLatchesAndLogsAction(t *testing.T) {
	e := fixture(t)
	e.SDReply.Set("is-active k0sworker.service", "active")
	e.H.Cfg.Pressure.ZombieStormThreshold = 3 // fake proc trees are small
	uid := "11111111_2222_3333_4444_555555555555"
	parent := filepath.Join(e.ProcDir, "777")
	if err := os.MkdirAll(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	cg := "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" + uid + ".slice/cri-containerd-x.scope\n"
	if err := os.WriteFile(filepath.Join(parent, "cgroup"), []byte(cg), 0o644); err != nil {
		t.Fatal(err)
	}
	for pid := 800; pid < 805; pid++ {
		mkZombieProc(t, e, pid, 777)
	}
	for i := 0; i < 2; i++ {
		e.H.Cycle(context.Background())
	}
	if !e.H.State.Exists("zombie-storm") {
		t.Fatal("state-zombie-storm should latch after 2 storm cycles")
	}
	data, err := os.ReadFile(e.H.Cfg.WatchdogLogFile)
	if err != nil {
		t.Fatal(err)
	}
	want := "ACTION zombie-storm: pod_uid=11111111-2222-3333-4444-555555555555 zombies=5"
	if !strings.Contains(string(data), want) {
		t.Fatalf("log should contain %q; got:\n%s", want, data)
	}
}

// mkParentProc writes a LIVE parent's stat under ProcRoot with the
// given starttime (field 22) — the streak key's generation tag, so
// tests can simulate PID reuse by rewriting start.
func mkParentProc(t *testing.T, e *env, pid int, starttime string) {
	t.Helper()
	// Fields after ')' start at field 3: f[0]=state … f[19]=
	// starttime (field 22) — 20 fields total.
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, strconv.Itoa(pid), "stat"),
		fmt.Sprintf("%d (parent) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 %s",
			pid, starttime))
}

// TestZombieStormActionLoggedOncePerEpisode: while the storm
// persists the latch holds but the ACTION line must NOT repeat —
// every repeat becomes a fresh K8s Event via nodereporter.
func TestZombieStormActionLoggedOncePerEpisode(t *testing.T) {
	e := fixture(t)
	e.SDReply.Set("is-active k0sworker.service", "active")
	e.H.Cfg.Pressure.ZombieStormThreshold = 3
	mkParentProc(t, e, 777, "111111")
	for pid := 800; pid < 805; pid++ {
		mkZombieProc(t, e, pid, 777)
	}
	for i := 0; i < 4; i++ {
		e.H.Cycle(context.Background())
	}
	if !e.H.State.Exists("zombie-storm") {
		t.Fatal("storm latch should hold while the storm persists")
	}
	if n := strings.Count(e.LogLines(t), "ACTION zombie-storm:"); n != 1 {
		t.Fatalf("ACTION zombie-storm logged %d times over 4 storm cycles, want 1", n)
	}
}

// TestZombieStormPIDReuseResetsStreak: streaks key on (ppid,
// starttime) — a recycled ppid starts at 0 instead of inheriting
// the dead parent's count and holding a dead latch open.
func TestZombieStormPIDReuseResetsStreak(t *testing.T) {
	e := fixture(t)
	e.SDReply.Set("is-active k0sworker.service", "active")
	e.H.Cfg.Pressure.ZombieStormThreshold = 3
	mkParentProc(t, e, 777, "111111")
	for pid := 800; pid < 805; pid++ {
		mkZombieProc(t, e, pid, 777)
	}
	e.H.Cycle(context.Background()) // streak 1
	e.H.Cycle(context.Background()) // streak 2 → ACTION + latch
	if !e.H.State.Exists("zombie-storm") {
		t.Fatal("latch expected after 2 storm cycles")
	}
	// pid 777 is RECYCLED — same ppid, different starttime. The
	// dead parent's streak must not carry: the new generation
	// restarts at streak 1, the latch drops, no second ACTION yet.
	mkParentProc(t, e, 777, "222222")
	e.H.Cycle(context.Background())
	if e.H.State.Exists("zombie-storm") {
		t.Fatal("recycled ppid must not inherit the dead parent's streak")
	}
	if n := strings.Count(e.LogLines(t), "ACTION zombie-storm:"); n != 1 {
		t.Fatalf("ACTION zombie-storm count=%d want 1", n)
	}
	// The new generation earns its own streak — latch + ACTION
	// again on its own entry.
	e.H.Cycle(context.Background())
	if !e.H.State.Exists("zombie-storm") {
		t.Fatal("recycled parent's own streak should re-latch")
	}
	if n := strings.Count(e.LogLines(t), "ACTION zombie-storm:"); n != 2 {
		t.Fatalf("recycled parent logs its own ACTION on streak entry; count=%d want 2", n)
	}
}

// TestZombieStormLatchDropsBelowThreshold: a stored streak must be
// re-validated against THIS cycle's count before it can hold the
// latch — previously the streak loop latched on any live parent
// with ≥1 zombie, keeping the latch one extra cycle after the
// storm dropped under the threshold.
func TestZombieStormLatchDropsBelowThreshold(t *testing.T) {
	e := fixture(t)
	e.SDReply.Set("is-active k0sworker.service", "active")
	e.H.Cfg.Pressure.ZombieStormThreshold = 3
	mkParentProc(t, e, 777, "111111")
	for pid := 800; pid < 805; pid++ {
		mkZombieProc(t, e, pid, 777)
	}
	e.H.Cycle(context.Background())
	e.H.Cycle(context.Background())
	if !e.H.State.Exists("zombie-storm") {
		t.Fatal("latch expected after 2 storm cycles")
	}
	// Storm drains to 2 zombies (≤ threshold but >0) — the parent
	// still has zombie children, but the latch must drop NOW.
	for pid := 800; pid < 803; pid++ {
		if err := os.RemoveAll(filepath.Join(e.ProcDir, strconv.Itoa(pid))); err != nil {
			t.Fatal(err)
		}
	}
	e.H.Cycle(context.Background())
	if e.H.State.Exists("zombie-storm") {
		t.Fatal("latch held an extra cycle after storm dropped below threshold")
	}
}

func TestR10DstateCheckAllStatsUnreadableAbortsPreservesLatch(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root")
	}
	e := fixture(t)
	e.MkStatProc(t, 1001, "runc", "D", "")
	e.MkStatProc(t, 1002, "containerd", "D", "")

	// Cycles 1-2 via Hygiene.Cycle (uses StatsOnce) arm LatchDStateStorm.
	e.H.Cycle(context.Background())
	e.H.Cycle(context.Background())
	if !e.H.State.Exists(latchdefs.LatchDStateStorm) {
		t.Fatal("setup: LatchDStateStorm not armed")
	}

	// chmod 0o000 all /proc/<pid>/stat files -> must abort and preserve LatchDStateStorm.
	for _, pid := range []string{"1001", "1002"} {
		p := filepath.Join(e.ProcDir, pid, "stat")
		if err := os.Chmod(p, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(p, 0o644) })
	}
	e.H.Cycle(context.Background())
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckDState, "abort")); got != 1 {
		t.Fatalf("abort=%v want 1", got)
	}
	if !e.H.State.Exists(latchdefs.LatchDStateStorm) {
		t.Fatal("LatchDStateStorm falsely exited when all /proc/<pid>/stat returned EACCES")
	}

	// Restore readable healthy S-state -> exits LatchDStateStorm cleanly.
	for _, pid := range []string{"1001", "1002"} {
		if err := os.Chmod(filepath.Join(e.ProcDir, pid, "stat"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	e.MkStatProc(t, 1001, "runc", "S", "")
	e.MkStatProc(t, 1002, "containerd", "S", "")
	e.H.Cycle(context.Background())
	if e.H.State.Exists(latchdefs.LatchDStateStorm) {
		t.Fatal("LatchDStateStorm did not exit after recovery")
	}

	// ENOENT-only exited PIDs still exit cleanly when latch is armed.
	e.MkStatProc(t, 1001, "runc", "D", "")
	e.MkStatProc(t, 1002, "containerd", "D", "")
	e.H.Cycle(context.Background())
	e.H.Cycle(context.Background())
	if !e.H.State.Exists(latchdefs.LatchDStateStorm) {
		t.Fatal("re-arm failed")
	}
	_ = os.RemoveAll(filepath.Join(e.ProcDir, "1001"))
	_ = os.RemoveAll(filepath.Join(e.ProcDir, "1002"))
	e.H.Check(wdeps.CheckDState).Run(context.Background(), &wdeps.CycleEnv{
		WorkerActive: true,
		PidsOnce:     func() []int { return []int{1001, 1002} },
		PidsOK:       func() bool { return true },
	})
	if e.H.State.Exists(latchdefs.LatchDStateStorm) {
		t.Fatal("expected ENOENT-only exited PIDs to clear LatchDStateStorm")
	}
}

func TestR10ZombieStormAllStatsUnreadableAbortsPreservesLatch(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root")
	}
	e := fixture(t)
	e.H.Cfg.Pressure.ZombieStormThreshold = 1
	// Parent 2000 + two zombie children 2001, 2002.
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "2000", "stat"),
		"2000 (parent) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 111 0 0\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "2001", "stat"),
		"2001 (z1) Z 2000 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 112 0 0\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "2002", "stat"),
		"2002 (z2) Z 2000 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 113 0 0\n")

	// Cycles 1-2 arm LatchZombieStorm.
	e.H.Cycle(context.Background())
	e.H.Cycle(context.Background())
	if !e.H.State.Exists(latchdefs.LatchZombieStorm) {
		t.Fatal("setup: LatchZombieStorm not armed")
	}

	// chmod 0o000 all /proc/<pid>/stat files -> must abort without clearing LatchZombieStorm or streaks.
	for _, pid := range []string{"2000", "2001", "2002"} {
		p := filepath.Join(e.ProcDir, pid, "stat")
		if err := os.Chmod(p, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(p, 0o644) })
	}
	e.H.Cycle(context.Background())
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckZombieStorm, "abort")); got != 1 {
		t.Fatalf("abort=%v want 1", got)
	}
	if !e.H.State.Exists(latchdefs.LatchZombieStorm) {
		t.Fatal("LatchZombieStorm falsely exited when all /proc/<pid>/stat returned EACCES")
	}

	// Restore readable stats while zombies persist (with ConsecNeeded=3 check or streak preservation):
	// First verify with ConsecNeeded=2 that restoring readable stats keeps LatchZombieStorm armed,
	// and clearing zombies exits cleanly.
	for _, pid := range []string{"2000", "2001", "2002"} {
		if err := os.Chmod(filepath.Join(e.ProcDir, pid, "stat"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// While zombies still exist, no second ACTION line should be emitted (streak > ConsecNeeded, not reset to 0->2!).
	e.H.Cycle(context.Background())
	if !e.H.State.Exists(latchdefs.LatchZombieStorm) {
		t.Fatal("LatchZombieStorm exited while zombies persisted after stat recovery")
	}
	_ = os.RemoveAll(filepath.Join(e.ProcDir, "2001"))
	_ = os.RemoveAll(filepath.Join(e.ProcDir, "2002"))
	e.H.Cycle(context.Background())
	if e.H.State.Exists(latchdefs.LatchZombieStorm) {
		t.Fatal("LatchZombieStorm did not exit after recovery")
	}
}

func TestR11DstateCheckPartialEACCESWithPID1ReadablePreservesLatchAndFails(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root")
	}
	e := fixture(t)
	e.MkStatProc(t, 1, "systemd", "S", "")
	e.MkStatProc(t, 1001, "runc", "D", "")
	e.MkStatProc(t, 1002, "containerd", "D", "")

	// Cycles 1-2 arm LatchDStateStorm.
	e.H.Cycle(context.Background())
	e.H.Cycle(context.Background())
	if !e.H.State.Exists(latchdefs.LatchDStateStorm) {
		t.Fatal("setup: LatchDStateStorm not armed")
	}

	// PID 1 remains readable (readOK >= 1), while D-state PIDs return EACCES -> must abort and preserve latch.
	for _, pid := range []string{"1001", "1002"} {
		p := filepath.Join(e.ProcDir, pid, "stat")
		if err := os.Chmod(p, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(p, 0o644) })
	}
	e.H.Cycle(context.Background())
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckDState, "abort")); got != 1 {
		t.Fatalf("abort=%v want 1", got)
	}
	if !e.H.State.Exists(latchdefs.LatchDStateStorm) {
		t.Fatal("LatchDStateStorm falsely exited on partial EACCES when PID 1 was readable")
	}

	// Restore healthy S-state -> exits LatchDStateStorm cleanly.
	for _, pid := range []string{"1001", "1002"} {
		if err := os.Chmod(filepath.Join(e.ProcDir, pid, "stat"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	e.MkStatProc(t, 1001, "runc", "S", "")
	e.MkStatProc(t, 1002, "containerd", "S", "")
	e.H.Cycle(context.Background())
	if e.H.State.Exists(latchdefs.LatchDStateStorm) {
		t.Fatal("LatchDStateStorm did not exit after recovery")
	}

	// Also verify pending streak preservation across partial EACCES (fails=1 -> EACCES -> D-state arms immediately).
	e.MkStatProc(t, 1001, "runc", "D", "")
	e.MkStatProc(t, 1002, "containerd", "D", "")
	e.H.Cycle(context.Background()) // fails=1
	if e.H.State.Exists(latchdefs.LatchDStateStorm) {
		t.Fatal("unexpected latch on cycle 1")
	}
	for _, pid := range []string{"1001", "1002"} {
		if err := os.Chmod(filepath.Join(e.ProcDir, pid, "stat"), 0o000); err != nil {
			t.Fatal(err)
		}
	}
	e.H.Cycle(context.Background()) // abort=2, fails stays 1
	for _, pid := range []string{"1001", "1002"} {
		if err := os.Chmod(filepath.Join(e.ProcDir, pid, "stat"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	e.H.Cycle(context.Background()) // fails=2 -> arms
	if !e.H.State.Exists(latchdefs.LatchDStateStorm) {
		t.Fatal("pending fails streak was wiped during partial EACCES")
	}

	// ENOENT-only exited PIDs still exit cleanly when PID 1 is readable.
	_ = os.RemoveAll(filepath.Join(e.ProcDir, "1001"))
	_ = os.RemoveAll(filepath.Join(e.ProcDir, "1002"))
	e.H.Check(wdeps.CheckDState).Run(context.Background(), &wdeps.CycleEnv{
		WorkerActive: true,
		PidsOnce:     func() []int { return []int{1, 1001, 1002} },
		PidsOK:       func() bool { return true },
	})
	if e.H.State.Exists(latchdefs.LatchDStateStorm) {
		t.Fatal("expected ENOENT-only exited PIDs to clear LatchDStateStorm")
	}
}

func TestR11ZombieStormPartialEACCESWithPID1ReadablePreservesLatchAndStreaks(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root")
	}
	e := fixture(t)
	e.H.Cfg.Pressure.ZombieStormThreshold = 1
	e.MkStatProc(t, 1, "systemd", "S", "")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "2000", "stat"),
		"2000 (parent) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 111 0 0\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "2001", "stat"),
		"2001 (z1) Z 2000 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 112 0 0\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "2002", "stat"),
		"2002 (z2) Z 2000 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 113 0 0\n")

	// Cycles 1-2 arm LatchZombieStorm.
	e.H.Cycle(context.Background())
	e.H.Cycle(context.Background())
	if !e.H.State.Exists(latchdefs.LatchZombieStorm) {
		t.Fatal("setup: LatchZombieStorm not armed")
	}
	if n := strings.Count(e.LogLines(t), "ACTION zombie-storm:"); n != 1 {
		t.Fatalf("setup ACTION count=%d want 1", n)
	}

	// PID 1 remains readable (readOK >= 1), while zombie/parent PIDs return EACCES -> must abort, keep latch and streaks.
	for _, pid := range []string{"2000", "2001", "2002"} {
		p := filepath.Join(e.ProcDir, pid, "stat")
		if err := os.Chmod(p, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(p, 0o644) })
	}
	e.H.Cycle(context.Background())
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckZombieStorm, "abort")); got != 1 {
		t.Fatalf("abort=%v want 1", got)
	}
	if !e.H.State.Exists(latchdefs.LatchZombieStorm) {
		t.Fatal("LatchZombieStorm falsely exited on partial EACCES when PID 1 was readable")
	}

	// Restore stats while zombies persist: streak was preserved (> ConsecNeeded), so NO duplicate ACTION line.
	for _, pid := range []string{"2000", "2001", "2002"} {
		if err := os.Chmod(filepath.Join(e.ProcDir, pid, "stat"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	e.H.Cycle(context.Background())
	if !e.H.State.Exists(latchdefs.LatchZombieStorm) {
		t.Fatal("LatchZombieStorm exited while zombies persisted after recovery")
	}
	if n := strings.Count(e.LogLines(t), "ACTION zombie-storm:"); n != 1 {
		t.Fatalf("ACTION count=%d want 1 (streaks were wiped during partial EACCES)", n)
	}

	// Zombies exit (ENOENT) -> clears LatchZombieStorm cleanly.
	_ = os.RemoveAll(filepath.Join(e.ProcDir, "2001"))
	_ = os.RemoveAll(filepath.Join(e.ProcDir, "2002"))
	e.H.Cycle(context.Background())
	if e.H.State.Exists(latchdefs.LatchZombieStorm) {
		t.Fatal("LatchZombieStorm did not exit after zombies exited")
	}
}
