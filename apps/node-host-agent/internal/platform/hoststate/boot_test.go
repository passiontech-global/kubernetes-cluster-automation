package hoststate

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestReconcileBootEdgeCases(t *testing.T) {
	t.Run("empty currentBootID is safe no-op", func(t *testing.T) {
		s, _, _ := newTestStore(t)
		s.Enter(latchdefs.LatchKernelSoftLockup, "lockup")
		testutil.WriteFile(t, filepath.Join(s.Dir, bootIDFile), "boot-1\n")

		res := s.ReconcileBoot("")
		if res.Rebooted {
			t.Fatalf("unexpected Rebooted=true on empty boot_id")
		}
		if !s.Exists(latchdefs.LatchKernelSoftLockup) {
			t.Fatal("latch wiped on empty boot_id")
		}
		if s.IsRebootPending("") {
			t.Fatal("IsRebootPending should be false for empty boot_id")
		}
	})

	t.Run("missing boot-id marker records current boot without wiping latches", func(t *testing.T) {
		s, _, _ := newTestStore(t)
		s.Enter(latchdefs.LatchKernelSoftLockup, "lockup")
		s.Enter(latchdefs.LatchDStateStorm, "dstate")

		res := s.ReconcileBoot("boot-1")
		if res.Rebooted {
			t.Fatalf("first-upgrade missing marker treated as reboot: %+v", res)
		}
		if !s.Exists(latchdefs.LatchKernelSoftLockup) || !s.Exists(latchdefs.LatchDStateStorm) {
			t.Fatal("first-upgrade missing marker wiped live latches")
		}
		if got := strings.TrimSpace(testutil.ReadFile(t, filepath.Join(s.Dir, bootIDFile))); got != "boot-1" {
			t.Fatalf("boot-id=%q want boot-1", got)
		}
		if s.IsRebootPending("boot-1") {
			t.Fatal("first-upgrade should not set npd-reboot-pending")
		}
	})

	t.Run("empty boot-id file records current boot without wiping latches", func(t *testing.T) {
		s, _, _ := newTestStore(t)
		s.Enter(latchdefs.LatchKernelSoftLockup, "lockup")
		testutil.WriteFile(t, filepath.Join(s.Dir, bootIDFile), "  \n")

		res := s.ReconcileBoot("boot-1")
		if res.Rebooted {
			t.Fatalf("empty boot-id marker treated as reboot: %+v", res)
		}
		if !s.Exists(latchdefs.LatchKernelSoftLockup) {
			t.Fatal("empty boot-id marker wiped live latch")
		}
		if got := strings.TrimSpace(testutil.ReadFile(t, filepath.Join(s.Dir, bootIDFile))); got != "boot-1" {
			t.Fatalf("boot-id=%q want boot-1", got)
		}
	})

	t.Run("same boot_id preserves latches and permanent state", func(t *testing.T) {
		s, _, _ := newTestStore(t)
		testutil.WriteFile(t, filepath.Join(s.Dir, bootIDFile), "boot-1\n")
		s.Enter(latchdefs.LatchKernelSoftLockup, "lockup")
		s.Enter(latchdefs.LatchKernelRCUStall, "rcu")

		res := s.ReconcileBoot("boot-1")
		if res.Rebooted {
			t.Fatalf("same-boot treated as reboot: %+v", res)
		}
		if !s.Exists(latchdefs.LatchKernelSoftLockup) || !s.Exists(latchdefs.LatchKernelRCUStall) {
			t.Fatal("same-boot restart wiped latches")
		}
		if s.IsRebootPending("boot-1") {
			t.Fatal("same-boot restart should not set npd-reboot-pending")
		}
	})

	t.Run("cross-boot clears boot-scoped latches and kmsg-fs-error while preserving persistent state", func(t *testing.T) {
		s, _, logFile := newTestStore(t)
		testutil.WriteFile(t, filepath.Join(s.Dir, bootIDFile), "boot-old\n")

		for _, name := range latchdefs.BootScopedLatches() {
			s.Enter(name, "pre-reboot")
		}
		// Non-boot-scoped latches and persistent markers must survive.
		keepLatches := []string{
			latchdefs.LatchDiskPreFail,
			latchdefs.LatchHardwareCorrupted,
			latchdefs.LatchDiskBloat,
		}
		for _, name := range keepLatches {
			s.Enter(name, "persistent")
		}
		keepFiles := []string{"last-memory-compact", "last-run", "installed", "kmsg-cursor"}
		for _, f := range keepFiles {
			testutil.WriteFile(t, filepath.Join(s.Dir, f), "1\n")
		}
		fsErr := filepath.Join(s.Dir, kmsgFsErrorFile)
		testutil.WriteFile(t, fsErr, "1700000000 EXT4-fs error\n")
		hwEv := filepath.Join(s.Dir, hwEvidenceFile)
		testutil.WriteFile(t, hwEv, `{"boot_id":"boot-old","acute":{"gpu-remap:63":{"at":1700000000,"detail":"Xid 63"}}}`+"\n")
		drainLedger := NewHAProxyDrainLedgerWithBootID(s.Dir, "boot-old")
		if err := drainLedger.EnterFrom("api_local_back", "ctl-01", HAProxyOwnerAPIProber); err != nil {
			t.Fatal(err)
		}

		res := s.ReconcileBoot("boot-new")
		if !res.Rebooted {
			t.Fatal("expected Rebooted=true on boot_id change")
		}
		if res.PreviousBootID != "boot-old" || res.CurrentBootID != "boot-new" {
			t.Fatalf("unexpected boot IDs in result: %+v", res)
		}
		for _, name := range latchdefs.BootScopedLatches() {
			if s.Exists(name) {
				t.Errorf("boot-scoped latch %q survived reboot", name)
			}
			if !slices.Contains(res.ClearedLatches, name) {
				t.Errorf("cleared list missing %q: %v", name, res.ClearedLatches)
			}
		}
		if _, err := os.Stat(fsErr); !os.IsNotExist(err) {
			t.Fatalf("kmsg-fs-error survived reboot: err=%v", err)
		}
		if _, err := os.Stat(hwEv); !os.IsNotExist(err) {
			t.Fatalf("hw-evidence survived reboot: err=%v", err)
		}
		if _, err := os.Stat(filepath.Join(s.Dir, haproxyDrainLedgerFile)); !os.IsNotExist(err) {
			t.Fatalf("haproxy-drain-ledger.json survived reboot: err=%v", err)
		}
		if got := drainLedger.Owners("api_local_back", "ctl-01"); len(got) != 0 {
			t.Fatalf("in-memory drain ledger retained owners after ReconcileBoot: %v", got)
		}
		for _, bootScopedGPU := range []string{latchdefs.LatchGPURowRemapPending, latchdefs.LatchGPUHardwareError} {
			if s.Exists(bootScopedGPU) || !slices.Contains(res.ClearedLatches, bootScopedGPU) {
				t.Errorf("expected boot-scoped GPU latch %q cleared on reboot", bootScopedGPU)
			}
		}
		for _, name := range keepLatches {
			if !s.Exists(name) {
				t.Errorf("persistent latch %q was wiped on reboot", name)
			}
		}
		for _, f := range keepFiles {
			if _, err := os.Stat(filepath.Join(s.Dir, f)); err != nil {
				t.Errorf("persistent marker %q was removed on reboot: %v", f, err)
			}
		}
		if got := strings.TrimSpace(testutil.ReadFile(t, filepath.Join(s.Dir, bootIDFile))); got != "boot-new" {
			t.Fatalf("boot-id=%q want boot-new", got)
		}
		if !s.IsRebootPending("boot-new") {
			t.Fatal("expected IsRebootPending(boot-new)=true after reboot")
		}
		if s.IsRebootPending("boot-old") {
			t.Fatal("expected IsRebootPending(boot-old)=false")
		}
		logText := testutil.ReadFile(t, logFile)
		if !strings.Contains(logText, "ACTION: cleared pre-reboot latch state-kernel-softlockup (old_boot=boot-old new_boot=boot-new)") {
			t.Fatalf("missing reboot clear ACTION log:\n%s", logText)
		}

		// Subsequent same-boot reconcile on boot-new is a no-op and preserves new latches.
		s.Enter(latchdefs.LatchKernelSoftLockup, "post-reboot")
		res2 := s.ReconcileBoot("boot-new")
		if res2.Rebooted {
			t.Fatalf("second reconcile on same boot reported Rebooted=true")
		}
		if !s.Exists(latchdefs.LatchKernelSoftLockup) {
			t.Fatal("post-reboot latch wiped by same-boot reconcile")
		}
		// npd-reboot-pending remains until ClearRebootPending() is called.
		if !s.IsRebootPending("boot-new") {
			t.Fatal("npd-reboot-pending lost before ClearRebootPending")
		}
		s.ClearRebootPending()
		if s.IsRebootPending("boot-new") {
			t.Fatal("npd-reboot-pending survived ClearRebootPending")
		}
	})

	t.Run("pending marker write failure keeps RAM fallback and preserves old boot-id on disk", func(t *testing.T) {
		s, _, _ := newTestStore(t)
		testutil.WriteFile(t, filepath.Join(s.Dir, bootIDFile), "boot-old\n")
		s.Enter(latchdefs.LatchKernelSoftLockup, "pre-reboot")

		// Block atomic rename onto rebootPendingFile by placing a non-empty directory there.
		blocker := filepath.Join(s.Dir, rebootPendingFile)
		if err := os.MkdirAll(filepath.Join(blocker, "nested"), 0o755); err != nil {
			t.Fatal(err)
		}

		res := s.ReconcileBoot("boot-new")
		if !res.Rebooted {
			t.Fatal("expected Rebooted=true even when npd-reboot-pending disk write fails")
		}
		if s.Exists(latchdefs.LatchKernelSoftLockup) {
			t.Fatal("boot-scoped latch survived reboot despite disk write failure on pending marker")
		}
		// boot-id must NOT advance on disk so a crash still re-detects the reboot.
		if got := strings.TrimSpace(testutil.ReadFile(t, filepath.Join(s.Dir, bootIDFile))); got != "boot-old" {
			t.Fatalf("boot-id=%q want boot-old when npd-reboot-pending write failed", got)
		}
		// RAM fallback keeps IsRebootPending true in the current process until cleared.
		if !s.IsRebootPending("boot-new") {
			t.Fatal("expected IsRebootPending(boot-new)=true via RAM fallback")
		}
		s.ClearRebootPending()
		if s.IsRebootPending("boot-new") {
			t.Fatal("expected IsRebootPending(boot-new)=false after ClearRebootPending")
		}
	})

	t.Run("H-12 repeated ReconcileBoot under ENOSPC/EROFS does not re-wipe live post-reboot RAM latches", func(t *testing.T) {
		s, _, _ := newTestStore(t)
		testutil.WriteFile(t, filepath.Join(s.Dir, bootIDFile), "boot-old\n")
		s.Enter(latchdefs.LatchKernelSoftLockup, "pre-reboot")

		// Block atomic rename onto rebootPendingFile (simulates ENOSPC/EROFS failure).
		blocker := filepath.Join(s.Dir, rebootPendingFile)
		if err := os.MkdirAll(filepath.Join(blocker, "nested"), 0o755); err != nil {
			t.Fatal(err)
		}

		res1 := s.ReconcileBoot("boot-new")
		if !res1.Rebooted {
			t.Fatal("first ReconcileBoot expected Rebooted=true")
		}
		if s.Exists(latchdefs.LatchKernelSoftLockup) {
			t.Fatal("pre-reboot latch survived first ReconcileBoot")
		}

		// Simulate post-reboot boot-scoped latch falling back to in-RAM ramEpochs
		// while disk is still blocked/RO (remove disk write permission so Enter
		// falls back to ramEpochs, or seed ramEpochs directly via RO dir).
		s.shared.mu.Lock()
		s.shared.ramMu.Lock()
		if s.shared.ramEpochs == nil {
			s.shared.ramEpochs = map[string]int64{}
		}
		s.shared.ramEpochs[filepath.Clean(s.Path(latchdefs.LatchKernelSoftLockup))] = 1700000001
		s.shared.ramMu.Unlock()
		s.shared.mu.Unlock()
		if !s.Exists(latchdefs.LatchKernelSoftLockup) {
			t.Fatal("expected post-reboot RAM latch to exist")
		}

		// Second ReconcileBoot (e.g. janitor 10m sweep) while disk boot-id still lags
		// must NOT re-wipe live post-reboot RAM latches.
		res2 := s.ReconcileBoot("boot-new")
		if res2.Rebooted {
			t.Fatalf("second ReconcileBoot for same boot unexpectedly reported Rebooted=true: %+v", res2)
		}
		if !s.Exists(latchdefs.LatchKernelSoftLockup) {
			t.Fatal("H-12 regression: second ReconcileBoot wiped post-reboot RAM latch!")
		}

		// Simulate disk recovery (blocker removed) and ClearRebootPending already called.
		if err := os.RemoveAll(blocker); err != nil {
			t.Fatal(err)
		}
		s.ClearRebootPending()
		res3 := s.ReconcileBoot("boot-new")
		if res3.Rebooted {
			t.Fatalf("third ReconcileBoot unexpectedly reported Rebooted=true: %+v", res3)
		}
		if !s.Exists(latchdefs.LatchKernelSoftLockup) {
			t.Fatal("H-12 regression: third ReconcileBoot wiped post-reboot RAM latch!")
		}
		if got := strings.TrimSpace(testutil.ReadFile(t, filepath.Join(s.Dir, bootIDFile))); got != "boot-new" {
			t.Fatalf("boot-id=%q want boot-new after disk recovery", got)
		}
		if _, err := os.Stat(blocker); !os.IsNotExist(err) {
			t.Fatalf("npd-reboot-pending re-created after ClearRebootPending: err=%v", err)
		}
	})

	t.Run("missing state dir is created and records boot-id on fresh boot", func(t *testing.T) {
		s, _, _ := newTestStore(t)
		s.Dir = filepath.Join(t.TempDir(), "nested", "watchdog")

		res := s.ReconcileBoot("boot-fresh")
		if res.Rebooted {
			t.Fatalf("fresh boot treated as reboot: %+v", res)
		}
		if got := strings.TrimSpace(testutil.ReadFile(t, filepath.Join(s.Dir, bootIDFile))); got != "boot-fresh" {
			t.Fatalf("boot-id=%q want boot-fresh", got)
		}
		if s.IsRebootPending("boot-fresh") {
			t.Fatal("fresh boot should not set npd-reboot-pending")
		}
	})
}

func TestNilStoreAppendLogNoPanic(t *testing.T) {
	var s *Store
	s.AppendLog("safe no-op")
	s.AppendLogWarn("safe no-op warn")
}
