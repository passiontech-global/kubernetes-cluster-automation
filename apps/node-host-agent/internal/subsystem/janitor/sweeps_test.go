// sweeps_test.go — regression coverage for janitor sweepLatches boot-reconcile
// behavior when boot-id persistence lags on disk (H-12).
package janitor

import (
	"os"
	"path/filepath"
	"testing"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestSweepLatchesPreservesPostRebootLatchesWhenBootIDWriteFails(t *testing.T) {
	e := jfixture(t)
	testutil.WriteFile(t, filepath.Join(e.proc, "sys", "kernel", "random", "boot_id"), "boot-new\n")
	testutil.WriteFile(t, filepath.Join(e.state, "boot-id"), "boot-old\n")
	e.j.state.Enter(latchdefs.LatchKernelSoftLockup, "pre-reboot")

	// Block npd-reboot-pending atomic rename so on-disk boot-id remains boot-old.
	blocker := filepath.Join(e.state, "npd-reboot-pending")
	if err := os.MkdirAll(filepath.Join(blocker, "nested"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Sweep 1 detects reboot and clears pre-reboot latch.
	e.j.sweepLatches()
	if e.j.state.Exists(latchdefs.LatchKernelSoftLockup) {
		t.Fatal("pre-reboot latch survived first sweepLatches")
	}
	reapsAfterFirst := promtest.ToFloat64(e.j.actions.WithLabelValues(checkLatchReaper, "reap"))
	if reapsAfterFirst == 0 {
		t.Fatal("expected first sweepLatches to record cleared pre-reboot latches")
	}

	// New post-reboot boot-scoped latch enters while boot-id on disk still says boot-old.
	e.j.state.Enter(latchdefs.LatchKernelSoftLockup, "post-reboot")
	if !e.j.state.Exists(latchdefs.LatchKernelSoftLockup) {
		t.Fatal("post-reboot latch was not entered")
	}

	// Sweep 2 (10m later) still sees boot-old on disk, must NOT wipe the live
	// post-reboot latch or double-count reboot reaps.
	e.j.sweepLatches()
	if !e.j.state.Exists(latchdefs.LatchKernelSoftLockup) {
		t.Fatal("H-12 regression: second janitor sweepLatches wiped post-reboot latch")
	}
	reapsAfterSecond := promtest.ToFloat64(e.j.actions.WithLabelValues(checkLatchReaper, "reap"))
	if reapsAfterSecond != reapsAfterFirst {
		t.Fatalf("reap count changed on same-boot retry: %v -> %v", reapsAfterFirst, reapsAfterSecond)
	}

	// Disk recovers -> Sweep 3 advances boot-id to boot-new while preserving live latch.
	if err := os.RemoveAll(blocker); err != nil {
		t.Fatal(err)
	}
	e.j.sweepLatches()
	if !e.j.state.Exists(latchdefs.LatchKernelSoftLockup) {
		t.Fatal("H-12 regression: recovery sweepLatches wiped post-reboot latch")
	}
	if got := testutil.ReadFile(t, filepath.Join(e.state, "boot-id")); got != "boot-new\n" {
		t.Fatalf("boot-id=%q want boot-new\\n", got)
	}
}
