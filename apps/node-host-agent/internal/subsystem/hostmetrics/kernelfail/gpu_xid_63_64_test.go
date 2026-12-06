package kernelfail

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestGPUXid63And64DetectionZeroCLI(t *testing.T) {
	t.Run("xid_63_latches_gpu_row_remap_pending_without_gpu_hardware_error", func(t *testing.T) {
		f := kfixture(t)
		seedHardwareFixture(t, f)
		var st kernelScanState
		f.r.classifyKernelLine(t.Context(), "NVRM: Xid (PCI:0000:01:00): 63, pid=1234, ECC page retirement / row-remapping pending", &st)
		f.r.updateHardwareHealth()

		if !hwLatchSet(f.r, latchdefs.LatchGPURowRemapPending) {
			t.Fatal("expected Xid 63 to latch LatchGPURowRemapPending")
		}
		if hwLatchSet(f.r, latchdefs.LatchGPUHardwareError) {
			t.Fatal("Xid 63 must NOT latch LatchGPUHardwareError")
		}
	})

	t.Run("xid_64_latches_gpu_hardware_error_without_row_remap_pending", func(t *testing.T) {
		f := kfixture(t)
		seedHardwareFixture(t, f)
		var st kernelScanState
		f.r.classifyKernelLine(t.Context(), "NVRM: Xid (PCI:0000:01:00): 64, uncorrectable row-remapping failure", &st)
		f.r.updateHardwareHealth()

		if !hwLatchSet(f.r, latchdefs.LatchGPUHardwareError) {
			t.Fatal("expected Xid 64 to latch LatchGPUHardwareError")
		}
		if hwLatchSet(f.r, latchdefs.LatchGPURowRemapPending) {
			t.Fatal("Xid 64 must NOT latch LatchGPURowRemapPending")
		}
	})

	t.Run("same_boot_restart_retains_xid63_within_ttl", func(t *testing.T) {
		f := kfixture(t)
		seedHardwareFixture(t, f)
		bootIDFile := filepath.Join(f.deps.ProcRoot, "sys", "kernel", "random", "boot_id")
		testutil.WriteFile(t, bootIDFile, "boot-1\n")
		now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
		f.deps.Clock.Set(func() time.Time { return now })

		if res := f.deps.Store.ReconcileBoot("boot-1"); res.Rebooted {
			t.Fatalf("initial ReconcileBoot marked Rebooted: %+v", res)
		}
		var st kernelScanState
		f.r.classifyKernelLine(t.Context(), "NVRM: Xid (PCI:0000:01:00): 63, pid=1234, ECC page retirement / row-remapping pending", &st)
		f.r.updateHardwareHealth()
		if !hwLatchSet(f.r, latchdefs.LatchGPURowRemapPending) {
			t.Fatal("expected Xid 63 latch on boot-1")
		}

		// Agent restart on the same boot within 1h TTL preserves gpu-remap:63 and latch.
		now = now.Add(15 * time.Minute)
		if res := f.deps.Store.ReconcileBoot("boot-1"); res.Rebooted {
			t.Fatalf("same-boot restart treated as reboot: %+v", res)
		}
		r2 := New(f.deps)
		if _, ok := r2.hw.acute[gpuRowRemapAcutePrefix+"63"]; !ok {
			t.Fatal("expected same-boot restart within 1h to retain gpu-remap:63 in hw-evidence")
		}
		r2.updateHardwareHealth()
		if !hwLatchSet(r2, latchdefs.LatchGPURowRemapPending) {
			t.Fatal("expected same-boot restart within 1h to keep LatchGPURowRemapPending")
		}
	})

	t.Run("os_reboot_clears_gpu_latches_and_hw_evidence_preventing_false_rma", func(t *testing.T) {
		f := kfixture(t)
		seedHardwareFixture(t, f)
		bootIDFile := filepath.Join(f.deps.ProcRoot, "sys", "kernel", "random", "boot_id")
		testutil.WriteFile(t, bootIDFile, "boot-1\n")
		now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
		f.deps.Clock.Set(func() time.Time { return now })

		_ = f.deps.Store.ReconcileBoot("boot-1")
		var st kernelScanState
		f.r.classifyKernelLine(t.Context(), "NVRM: Xid (PCI:0000:01:00): 63, pid=1234, ECC page retirement / row-remapping pending", &st)
		f.r.classifyKernelLine(t.Context(), "NVRM: Xid (PCI:0000:01:00): 79, GPU has fallen off the bus.", &st)
		f.r.updateHardwareHealth()

		if !hwLatchSet(f.r, latchdefs.LatchGPURowRemapPending) || !hwLatchSet(f.r, latchdefs.LatchGPUHardwareError) {
			t.Fatal("expected both GPU latches set on boot-1")
		}
		if _, err := os.Stat(f.r.hwEvidencePath()); err != nil {
			t.Fatalf("expected hw-evidence persisted on boot-1: %v", err)
		}

		// Clean OS reboot 15m later (<1h TTL) into boot-2 with zero post-reboot Xid errors.
		now = now.Add(15 * time.Minute)
		testutil.WriteFile(t, bootIDFile, "boot-2\n")
		res := f.deps.Store.ReconcileBoot("boot-2")
		if !res.Rebooted {
			t.Fatal("expected Rebooted=true on boot-1 -> boot-2")
		}
		if hwLatchSet(f.r, latchdefs.LatchGPURowRemapPending) {
			t.Fatal("LatchGPURowRemapPending survived ReconcileBoot")
		}
		if hwLatchSet(f.r, latchdefs.LatchGPUHardwareError) {
			t.Fatal("LatchGPUHardwareError survived ReconcileBoot")
		}
		if !slices.Contains(res.ClearedLatches, latchdefs.LatchGPURowRemapPending) ||
			!slices.Contains(res.ClearedLatches, latchdefs.LatchGPUHardwareError) {
			t.Fatalf("expected both GPU latches in ClearedLatches, got %v", res.ClearedLatches)
		}
		if _, err := os.Stat(f.r.hwEvidencePath()); !os.IsNotExist(err) {
			t.Fatalf("expected hw-evidence removed on ReconcileBoot, err=%v", err)
		}

		// New kernelfail runner on boot-2 must NOT re-latch GPURowRemapPending or GPUHardwareError.
		r2 := New(f.deps)
		r2.updateHardwareHealth()
		if hwLatchSet(r2, latchdefs.LatchGPURowRemapPending) {
			t.Fatal("kernelfail.New on boot-2 falsely re-latched GPURowRemapPending from pre-reboot hw-evidence")
		}
		if hwLatchSet(r2, latchdefs.LatchGPUHardwareError) {
			t.Fatal("kernelfail.New on boot-2 falsely re-latched GPUHardwareError from pre-reboot hw-evidence")
		}
	})

	t.Run("load_hw_evidence_discards_mismatched_boot_id_even_without_reconcile_boot", func(t *testing.T) {
		f := kfixture(t)
		seedHardwareFixture(t, f)
		bootIDFile := filepath.Join(f.deps.ProcRoot, "sys", "kernel", "random", "boot_id")
		testutil.WriteFile(t, bootIDFile, "boot-1\n")
		now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
		f.deps.Clock.Set(func() time.Time { return now })

		var st kernelScanState
		f.r.classifyKernelLine(t.Context(), "NVRM: Xid (PCI:0000:01:00): 63, pid=1234, ECC page retirement / row-remapping pending", &st)
		f.r.updateHardwareHealth()

		// Reboot into boot-2 without invoking Store.ReconcileBoot: loadHwEvidence alone must discard boot-1 evidence.
		testutil.WriteFile(t, bootIDFile, "boot-2\n")
		f.deps.Store.Exit(latchdefs.LatchGPURowRemapPending, nil)
		r2 := New(f.deps)
		if _, ok := r2.hw.acute[gpuRowRemapAcutePrefix+"63"]; ok {
			t.Fatal("expected loadHwEvidence to discard boot-1 gpu-remap:63 on boot-2")
		}
		r2.updateHardwareHealth()
		if hwLatchSet(r2, latchdefs.LatchGPURowRemapPending) {
			t.Fatal("expected no false GPURowRemapPending re-latch on boot-2")
		}
	})
}
