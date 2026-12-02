// gpu_pcie_test.go — the P2.12 sysfs census: HostRoot-joined PCI
// device scan (the /proc/sys-vs-/sys bug this file's first
// revision shipped), the 0x0300/0x0302 class filter, the
// GPUGuardMode dormancy, the max(GPUExpectedCount, baseline)
// loss verdict and the live/expected textfile gauges.
package kernelfail

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// seedGPUPCI writes one PCI device the way the kernel lays it out:
// the real device dir lives under sys/devices/... and
// sys/bus/pci/devices/<slot> is a SYMLINK to it — DirEntry.IsDir()
// lstats and reports false for the link, so a fixture that mkdirs
// straight into devices/ would hide the production miss this
// layout exists to pin.
func seedGPUPCI(t *testing.T, hostRoot, slot, vendor, class string,
	bound bool) {
	t.Helper()
	real := filepath.Join(hostRoot, "sys", "devices", "pci0000:00",
		slot)
	link := filepath.Join(hostRoot, "sys", "bus", "pci", "devices", slot)
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(real, "vendor"), vendor+"\n")
	testutil.WriteFile(t, filepath.Join(real, "class"), class+"\n")
	if bound {
		if err := os.Symlink("../../../bus/pci/drivers/nvidia",
			real+"/driver"); err != nil {
			t.Fatal(err)
		}
	}
	rel, err := filepath.Rel(filepath.Dir(link), real)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(rel, link); err != nil {
		t.Fatal(err)
	}
}

func gpuAcute(f *fixture, class string) (hwAcute, bool) {
	a, ok := f.r.hw.acute[class]
	return a, ok
}

func TestGPUPCIeScanHostRootNotProcRoot(t *testing.T) {
	f := kfixture(t)
	// The census must read <HostRoot>/sys — NOT <ProcRoot>/sys
	// (/proc/sys is the sysctl tree; /proc/sys/bus/pci/devices
	// never exists). Seed ONLY under hostroot.
	seedGPUPCI(t, f.deps.HostRoot, "0000:01:00.0", "0x10de", "0x030000", true)
	seedGPUPCI(t, f.deps.HostRoot, "0000:02:00.0", "0x10de", "0x030200", true)
	// Non-GPU decoys: wrong vendor, NVIDIA audio class, unbound
	// display function.
	seedGPUPCI(t, f.deps.HostRoot, "0000:03:00.0", "0x8086", "0x030000", true)
	seedGPUPCI(t, f.deps.HostRoot, "0000:04:00.0", "0x10de", "0x040300", true)
	seedGPUPCI(t, f.deps.HostRoot, "0000:05:00.0", "0x10de", "0x030000", false)

	res, ok := f.r.scanGPUPCICached(false)
	devs := res.Devices
	if !ok {
		t.Fatal("scan inconclusive with seeded sysfs")
	}
	if len(devs) != 3 {
		t.Fatalf("scan found %d devices, want 3 (2 bound + 1 unbound GPU)", len(devs))
	}
}

func TestGPUPCIeModeOffDormant(t *testing.T) {
	f := kfixture(t)
	f.r.deps.GPUGuardMode = envx.ModeOff
	seedGPUPCI(t, f.deps.HostRoot, "0000:01:00.0", "0x10de", "0x030000", false)
	f.r.updateGPUPCIe()
	if _, ok := gpuAcute(f, "gpu:pcie-unbound"); ok {
		t.Fatal("ModeOff still produced unbound evidence")
	}
	if _, ok := gpuAcute(f, "gpu:pcie-loss"); ok {
		t.Fatal("ModeOff still produced loss evidence")
	}
}

func TestGPUPCIeBaselineLearnThenLoss(t *testing.T) {
	f := kfixture(t)
	seedGPUPCI(t, f.deps.HostRoot, "0000:01:00.0", "0x10de", "0x030000", true)
	seedGPUPCI(t, f.deps.HostRoot, "0000:02:00.0", "0x10de", "0x030200", true)

	// First scan seeds the baseline at 2 — no loss verdict yet.
	f.r.updateGPUPCIe()
	if _, ok := gpuAcute(f, "gpu:pcie-loss"); ok {
		t.Fatal("first scan fired pcie-loss before a baseline existed")
	}

	// Drop one device dir → live 1 < baseline 2 → loss evidence.
	if err := os.RemoveAll(filepath.Join(f.deps.HostRoot,
		"sys", "bus", "pci", "devices", "0000:02:00.0")); err != nil {
		t.Fatal(err)
	}
	f.r.hw.acute = map[string]hwAcute{} // fresh tick — evidence re-arms per scan
	f.r.updateGPUPCIe()
	if _, ok := gpuAcute(f, "gpu:pcie-loss"); !ok {
		t.Fatal("dropped GPU produced no pcie-loss evidence")
	}
}

func TestGPUPCIeExpectedCountOverridesBaseline(t *testing.T) {
	f := kfixture(t)
	f.r.deps.GPUExpectedCount = 4
	// Operator declares 4 GPUs; hardware baseline learns 2 — the
	// configured count must win: live 2 < max(4, 2).
	seedGPUPCI(t, f.deps.HostRoot, "0000:01:00.0", "0x10de", "0x030000", true)
	seedGPUPCI(t, f.deps.HostRoot, "0000:02:00.0", "0x10de", "0x030200", true)
	f.r.updateGPUPCIe()
	if _, ok := gpuAcute(f, "gpu:pcie-loss"); !ok {
		t.Fatal("GPUExpectedCount=4 with live=2 produced no pcie-loss")
	}
}

func TestGPUPCIeZeroGPUNoFalseLoss(t *testing.T) {
	f := kfixture(t)
	// CPU-only node: empty devices dir, expected 0 → live 0 is NOT
	// below expected 0 — the auto-mode dormancy contract.
	devDir := filepath.Join(f.deps.HostRoot, "sys", "bus", "pci", "devices")
	if err := os.MkdirAll(devDir, 0o755); err != nil {
		t.Fatal(err)
	}
	seedGPUPCI(t, f.deps.HostRoot, "0000:01:00.0", "0x8086", "0x020000", true)
	f.r.updateGPUPCIe()
	if _, ok := gpuAcute(f, "gpu:pcie-loss"); ok {
		t.Fatal("CPU-only node fired pcie-loss")
	}
	if _, ok := gpuAcute(f, "gpu:pcie-unbound"); ok {
		t.Fatal("CPU-only node fired pcie-unbound")
	}
}

func TestGPUPCIPromGauges(t *testing.T) {
	f := kfixture(t)
	tfDir := t.TempDir()
	f.r.deps.TextfileDir = tfDir
	seedGPUPCI(t, f.deps.HostRoot, "0000:01:00.0", "0x10de", "0x030000", true)
	f.r.updateGPUPCIe()
	data, err := os.ReadFile(filepath.Join(tfDir, gpuPCIPromName))
	if err != nil {
		t.Fatalf("gpu-pcie prom not written: %v", err)
	}
	body := string(data)
	if !strings.Contains(body, "node_agent_gpu_pcie_devices_live 1") {
		t.Fatalf("live gauge missing/wrong:\n%s", body)
	}
	if !strings.Contains(body, "node_agent_gpu_pcie_devices_expected 1") {
		t.Fatalf("expected gauge missing/wrong:\n%s", body)
	}
}

func TestGPUPCIeZeroGPUCacheThrottleAndTTL(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1700000000, 0)
	f.r.deps.Clock.Set(func() time.Time { return now })
	devDir := filepath.Join(f.deps.HostRoot, "sys", "bus", "pci", "devices")
	if err := os.MkdirAll(devDir, 0o755); err != nil {
		t.Fatal(err)
	}
	seedGPUPCI(t, f.deps.HostRoot, "0000:00:01.0", "0x8086", "0x060000", true)

	// Tick 1: scans sysfs, finds 0 GPUs, caches result.
	f.r.updateGPUPCIe()
	if !f.r.gpuPCI.cache.OK() || len(f.r.gpuPCI.cache.CachedDevices()) != 0 {
		t.Fatalf("expected cached 0 GPUs, got ok=%v devs=%d", f.r.gpuPCI.cache.OK(), len(f.r.gpuPCI.cache.CachedDevices()))
	}

	// Add a GPU to sysfs while inside gpuPCIScanTTL: 2nd tick uses 0-GPU cache.
	seedGPUPCI(t, f.deps.HostRoot, "0000:01:00.0", "0x10de", "0x030000", false)
	now = now.Add(gpuPCIScanTTL - time.Minute)
	f.r.updateGPUPCIe()
	if _, ok := gpuAcute(f, "gpu:pcie-unbound"); ok {
		t.Fatal("expected 0-GPU cache hit within TTL to skip sysfs scan")
	}

	// Advance past gpuPCIScanTTL: 3rd tick rescans and discovers the unbound GPU.
	now = now.Add(2 * time.Minute)
	f.r.updateGPUPCIe()
	if _, ok := gpuAcute(f, "gpu:pcie-unbound"); !ok {
		t.Fatal("expected sysfs rescan after TTL expiry to discover unbound GPU")
	}
	if len(f.r.gpuPCI.cache.CachedDevices()) != 1 {
		t.Fatalf("expected cached devs len=1 after rescan, got %d", len(f.r.gpuPCI.cache.CachedDevices()))
	}
}

func TestGPUPCIeExpectedNonZeroBypassesZeroCache(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1700000000, 0)
	f.r.deps.Clock.Set(func() time.Time { return now })
	devDir := filepath.Join(f.deps.HostRoot, "sys", "bus", "pci", "devices")
	if err := os.MkdirAll(devDir, 0o755); err != nil {
		t.Fatal(err)
	}
	f.r.deps.GPUExpectedCount = 1

	f.r.updateGPUPCIe()
	if _, ok := gpuAcute(f, "gpu:pcie-loss"); !ok {
		t.Fatal("expected pcie-loss when GPUExpectedCount=1 and 0 GPUs")
	}

	// Add the GPU and run immediately (0 clock advance): GPUExpectedCount > 0 must bypass 0-cache.
	seedGPUPCI(t, f.deps.HostRoot, "0000:01:00.0", "0x10de", "0x030000", true)
	f.r.hw.acute = map[string]hwAcute{}
	f.r.updateGPUPCIe()
	if _, ok := gpuAcute(f, "gpu:pcie-loss"); ok {
		t.Fatal("expected 0-cache bypassed when GPUExpectedCount > 0")
	}
	if len(f.r.gpuPCI.cache.CachedDevices()) != 1 {
		t.Fatalf("expected devs len=1, got %d", len(f.r.gpuPCI.cache.CachedDevices()))
	}
}

func seedGPUPCIeLink(t *testing.T, hostRoot, slot, curSpeed, maxSpeed, curWidth, maxWidth string) {
	t.Helper()
	real := filepath.Join(hostRoot, "sys", "devices", "pci0000:00", slot)
	testutil.WriteFile(t, filepath.Join(real, "current_link_speed"), curSpeed+"\n")
	testutil.WriteFile(t, filepath.Join(real, "max_link_speed"), maxSpeed+"\n")
	testutil.WriteFile(t, filepath.Join(real, "current_link_width"), curWidth+"\n")
	testutil.WriteFile(t, filepath.Join(real, "max_link_width"), maxWidth+"\n")
}

func TestParsePCIeLinkSpeedAndWidth(t *testing.T) {
	speedCases := []struct {
		in      string
		wantGen int
		wantOK  bool
	}{
		{"2.5 GT/s PCIe\n", 1, true},
		{"5.0 GT/s PCIe\n", 2, true},
		{"8.0 GT/s PCIe\n", 3, true},
		{"16.0 GT/s PCIe\n", 4, true},
		{"32.0 GT/s PCIe\n", 5, true},
		{"64.0 GT/s PCIe\n", 6, true},
		{"16.0 GT/s", 4, true},
		{"Unknown speed\n", 0, false},
		{"0 GT/s\n", 0, false},
		{"", 0, false},
	}
	for _, tc := range speedCases {
		gen, _, ok := parsePCIeLinkSpeedGen(tc.in)
		if ok != tc.wantOK || gen != tc.wantGen {
			t.Fatalf("parsePCIeLinkSpeedGen(%q) = (%d, %v), want (%d, %v)",
				tc.in, gen, ok, tc.wantGen, tc.wantOK)
		}
	}

	widthCases := []struct {
		in     string
		want   int
		wantOK bool
	}{
		{"16\n", 16, true},
		{"8\n", 8, true},
		{"4\n", 4, true},
		{"1\n", 1, true},
		{"255\n", 0, false},
		{"0\n", 0, false},
		{"unknown\n", 0, false},
	}
	for _, tc := range widthCases {
		w, ok := parsePCIeLinkWidth(tc.in)
		if ok != tc.wantOK || w != tc.want {
			t.Fatalf("parsePCIeLinkWidth(%q) = (%d, %v), want (%d, %v)",
				tc.in, w, ok, tc.want, tc.wantOK)
		}
	}
}

func TestGPUPCIeLinkHealthyAndOneGenDropNoLatch(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.r.deps.Clock.Set(func() time.Time { return now })

	// Gen4x16 healthy NVIDIA GPU + Gen4->Gen3 (1-gen drop) AMD GPU.
	seedGPUPCI(t, f.deps.HostRoot, "0000:01:00.0", "0x10de", "0x030200", true)
	seedGPUPCIeLink(t, f.deps.HostRoot, "0000:01:00.0", "16.0 GT/s PCIe", "16.0 GT/s PCIe", "16", "16")
	seedGPUPCI(t, f.deps.HostRoot, "0000:02:00.0", "0x1002", "0x030000", true)
	seedGPUPCIeLink(t, f.deps.HostRoot, "0000:02:00.0", "8.0 GT/s PCIe", "16.0 GT/s PCIe", "16", "16")

	f.r.updateGPUPCIe()
	now = now.Add(6 * time.Minute)
	f.r.updateGPUPCIe()

	if f.deps.Store.Exists(latchdefs.LatchGPUPCIeDegraded) {
		t.Fatal("healthy Gen4x16 + 1-gen ASPM drop Gen3x16 must not set GPUPCIeDegraded")
	}
}

func TestGPUPCIeLinkSpeedTwoGenDropSustainedAndRecovery(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.r.deps.Clock.Set(func() time.Time { return now })

	seedGPUPCI(t, f.deps.HostRoot, "0000:01:00.0", "0x10de", "0x030200", true)
	seedGPUPCIeLink(t, f.deps.HostRoot, "0000:01:00.0", "5.0 GT/s PCIe", "16.0 GT/s PCIe", "16", "16")

	// t=0: first observation — must not latch yet.
	f.r.updateGPUPCIe()
	if f.deps.Store.Exists(latchdefs.LatchGPUPCIeDegraded) {
		t.Fatal("t=0 latched GPUPCIeDegraded before 5m sustain window")
	}

	// t=4m59s: transient <5m — still must not latch.
	now = now.Add(4*time.Minute + 59*time.Second)
	f.r.updateGPUPCIe()
	if f.deps.Store.Exists(latchdefs.LatchGPUPCIeDegraded) {
		t.Fatal("t=4m59s latched GPUPCIeDegraded before 5m sustain window")
	}

	// t=5m00s: sustained >=5m -> sets latch with clear evidence.
	now = now.Add(time.Second)
	f.r.updateGPUPCIe()
	if !f.deps.Store.Exists(latchdefs.LatchGPUPCIeDegraded) {
		t.Fatal("expected GPUPCIeDegraded latch after 5m sustained Gen4->Gen2 drop")
	}
	logBytes, err := os.ReadFile(f.deps.Store.LogFile)
	if err != nil {
		t.Fatalf("read watchdog log: %v", err)
	}
	logStr := string(logBytes)
	for _, want := range []string{
		latchdefs.StateEnterPrefix + latchdefs.LatchGPUPCIeDegraded,
		"0000:01:00.0",
		"vendor=0x10de",
		"Gen2(5.0 GT/s)x16",
		"Gen4(16.0 GT/s)x16",
	} {
		if !strings.Contains(logStr, want) {
			t.Fatalf("watchdog log missing %q:\n%s", want, logStr)
		}
	}

	// Recovery: restore Gen4x16 -> latch clears and STATE-EXIT is logged.
	seedGPUPCIeLink(t, f.deps.HostRoot, "0000:01:00.0", "16.0 GT/s PCIe", "16.0 GT/s PCIe", "16", "16")
	now = now.Add(30 * time.Second)
	f.r.updateGPUPCIe()
	if f.deps.Store.Exists(latchdefs.LatchGPUPCIeDegraded) {
		t.Fatal("GPUPCIeDegraded latch remained set after link recovered to Gen4x16")
	}
	logBytes, err = os.ReadFile(f.deps.Store.LogFile)
	if err != nil {
		t.Fatalf("read watchdog log after recovery: %v", err)
	}
	if !strings.Contains(string(logBytes), latchdefs.StateExitPrefix+latchdefs.LatchGPUPCIeDegraded) {
		t.Fatalf("watchdog log missing STATE-EXIT:\n%s", string(logBytes))
	}
}

func TestGPUPCIeLinkWidthDropAMD(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.r.deps.Clock.Set(func() time.Time { return now })

	// Gen4x16 -> Gen4x4 width drop on AMD GPU (0x1002).
	seedGPUPCI(t, f.deps.HostRoot, "0000:c1:00.0", "0x1002", "0x038000", true)
	seedGPUPCIeLink(t, f.deps.HostRoot, "0000:c1:00.0", "16.0 GT/s PCIe", "16.0 GT/s PCIe", "4", "16")

	f.r.updateGPUPCIe()
	now = now.Add(5 * time.Minute)
	f.r.updateGPUPCIe()

	if !f.deps.Store.Exists(latchdefs.LatchGPUPCIeDegraded) {
		t.Fatal("expected GPUPCIeDegraded latch for AMD Gen4x16->Gen4x4 width drop")
	}
	logBytes, err := os.ReadFile(f.deps.Store.LogFile)
	if err != nil {
		t.Fatalf("read watchdog log: %v", err)
	}
	logStr := string(logBytes)
	for _, want := range []string{
		"0000:c1:00.0",
		"vendor=0x1002",
		"Gen4(16.0 GT/s)x4",
		"Gen4(16.0 GT/s)x16",
	} {
		if !strings.Contains(logStr, want) {
			t.Fatalf("watchdog log missing %q:\n%s", want, logStr)
		}
	}
}

func TestGPUPCIeLinkTransientRecoveryResetsTimer(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.r.deps.Clock.Set(func() time.Time { return now })

	seedGPUPCI(t, f.deps.HostRoot, "0000:01:00.0", "0x10de", "0x030200", true)
	seedGPUPCIeLink(t, f.deps.HostRoot, "0000:01:00.0", "16.0 GT/s PCIe", "16.0 GT/s PCIe", "4", "16")
	f.r.updateGPUPCIe()

	// Still degraded at +3m (no latch).
	now = now.Add(3 * time.Minute)
	f.r.updateGPUPCIe()
	if f.deps.Store.Exists(latchdefs.LatchGPUPCIeDegraded) {
		t.Fatal("latched prematurely at 3m")
	}

	// Recovers at +4m -> timer resets.
	seedGPUPCIeLink(t, f.deps.HostRoot, "0000:01:00.0", "16.0 GT/s PCIe", "16.0 GT/s PCIe", "16", "16")
	now = now.Add(time.Minute)
	f.r.updateGPUPCIe()

	// Degrades again at +5m, then checked at +8m (only 3m since new onset) -> must NOT latch.
	seedGPUPCIeLink(t, f.deps.HostRoot, "0000:01:00.0", "16.0 GT/s PCIe", "16.0 GT/s PCIe", "4", "16")
	now = now.Add(time.Minute)
	f.r.updateGPUPCIe()
	now = now.Add(3 * time.Minute)
	f.r.updateGPUPCIe()
	if f.deps.Store.Exists(latchdefs.LatchGPUPCIeDegraded) {
		t.Fatal("timer did not reset after transient recovery")
	}

	// Reaches 5m from second onset (+10m total) -> latches.
	now = now.Add(2 * time.Minute)
	f.r.updateGPUPCIe()
	if !f.deps.Store.Exists(latchdefs.LatchGPUPCIeDegraded) {
		t.Fatal("expected latch after 5m sustained from second onset")
	}
}

func TestGPUPCIeLinkNoGPUNoOp(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.r.deps.Clock.Set(func() time.Time { return now })

	devDir := filepath.Join(f.deps.HostRoot, "sys", "bus", "pci", "devices")
	if err := os.MkdirAll(devDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Non-GPU Intel NIC device with "degraded" link must be ignored.
	seedGPUPCI(t, f.deps.HostRoot, "0000:00:1f.6", "0x8086", "0x020000", true)
	seedGPUPCIeLink(t, f.deps.HostRoot, "0000:00:1f.6", "2.5 GT/s PCIe", "16.0 GT/s PCIe", "1", "16")

	f.r.updateGPUPCIe()
	now = now.Add(10 * time.Minute)
	f.r.updateGPUPCIe()

	if f.deps.Store.Exists(latchdefs.LatchGPUPCIeDegraded) {
		t.Fatal("no-GPU node falsely set GPUPCIeDegraded")
	}
	if _, err := os.Stat(f.deps.Store.LogFile); !os.IsNotExist(err) {
		t.Fatalf("expected no watchdog log written on clean no-GPU node, stat err=%v", err)
	}
}

func TestGPUPCIeEvidenceWriteGatedOnChange(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.r.deps.Clock.Set(func() time.Time { return now })

	seedGPUPCI(t, f.deps.HostRoot, "0000:01:00.0", "0x10de", "0x030000", false)

	f.r.updateGPUPCIe()
	evPath := f.r.hwEvidencePath()
	fi1, err := os.Stat(evPath)
	if err != nil {
		t.Fatalf("stat hw-evidence after first fault: %v", err)
	}

	// Next 30s tick with identical unbound GPU must not rewrite hw-evidence.
	now = now.Add(30 * time.Second)
	f.r.updateGPUPCIe()
	fi2, err := os.Stat(evPath)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(fi1, fi2) {
		t.Fatal("unchanged GPU PCIe evidence rewrote hw-evidence on 30s tick")
	}

	// Changing evidence value (a second unbound GPU once PCI scan cache TTL
	// elapses, well before hwAcuteEvidenceTTL/2) must persist immediately.
	seedGPUPCI(t, f.deps.HostRoot, "0000:02:00.0", "0x10de", "0x030000", false)
	now = now.Add(gpuPCIScanTTL + time.Second)
	f.r.updateGPUPCIe()
	fi3, err := os.Stat(evPath)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(fi2, fi3) {
		t.Fatal("changed GPU PCIe evidence did not persist updated hw-evidence")
	}

	// Halfway to TTL with same evidence must refresh on disk so TTL cannot lapse.
	now = now.Add(hwAcuteEvidenceTTL / 2)
	f.r.updateGPUPCIe()
	fi4, err := os.Stat(evPath)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(fi3, fi4) {
		t.Fatal("TTL half-life refresh did not persist updated hw-evidence")
	}
}
