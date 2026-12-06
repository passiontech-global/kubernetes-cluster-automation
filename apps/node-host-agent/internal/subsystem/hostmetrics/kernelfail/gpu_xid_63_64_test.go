package kernelfail

import (
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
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
}
