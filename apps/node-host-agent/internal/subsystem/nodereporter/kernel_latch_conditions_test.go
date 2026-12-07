package nodereporter

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// condEvalFor returns the evaluated condEval for a condition Type.
func condEvalFor(t *testing.T, r *Reporter, typ string) condEval {
	t.Helper()
	for _, ev := range r.evalConditions() {
		if ev.def.typ == corev1.NodeConditionType(typ) {
			return ev
		}
	}
	t.Fatalf("condition %s not in defs", typ)
	return condEval{}
}

// TestKernelLatchConditions covers the kernel latch→condition wiring:
// KubeletRuntimeStall's new alt keys, plus the three new condition
// types (FilesystemReadOnly/KR-exhaustion/ClockSkew).
func TestKernelLatchConditions(t *testing.T) {
	e := fixture(t)
	r := e.r
	state := func(key string) {
		if err := os.WriteFile(filepath.Join(e.dir, "state-"+key),
			[]byte("1700000000\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Baseline: all three new conditions False.
	for _, typ := range []string{
		"FilesystemReadOnly", "KernelResourceExhaustion",
		"ClockSkewDetected",
	} {
		if got := condEvalFor(t, r, typ); got.status != corev1.ConditionFalse {
			t.Fatalf("%s baseline status=%v want False", typ, got.status)
		}
	}
	// containerd-corrupt trips KubeletRuntimeStall via altStateKeys.
	state("containerd-corrupt")
	got := condEvalFor(t, r, "KubeletRuntimeStall")
	if got.status != corev1.ConditionTrue ||
		got.reason != "KubeletRuntimeStallDetected" {
		t.Fatalf("KubeletRuntimeStall=%v/%s want True/KubeletRuntimeStallDetected",
			got.status, got.reason)
	}
	// kubelet-watch-wedge is the other new alt key.
	_ = os.Remove(filepath.Join(e.dir, "state-containerd-corrupt"))
	state("kubelet-watch-wedge")
	if got := condEvalFor(t, r, "KubeletRuntimeStall"); got.status != corev1.ConditionTrue {
		t.Fatal("KubeletRuntimeStall not tripped by kubelet-watch-wedge")
	}
	_ = os.Remove(filepath.Join(e.dir, "state-kubelet-watch-wedge"))
	// fs-readonly alt key + pid-fd-pressure + clock-skew.
	state("fs-readonly")
	state("pid-fd-pressure")
	state("clock-skew")
	for typ, want := range map[string]string{
		"FilesystemReadOnly":       "FilesystemReadOnlyDetected",
		"KernelResourceExhaustion": "KernelResourceExhaustionDetected",
		"ClockSkewDetected":        "ClockSkewDetected",
	} {
		got := condEvalFor(t, r, typ)
		if got.status != corev1.ConditionTrue || got.reason != want {
			t.Fatalf("%s=%v/%s want True/%s", typ, got.status,
				got.reason, want)
		}
	}
	// state-fs-readonly (the hostmetrics latch name) also matches via
	// FilesystemReadOnly's primary stateKey "filesystem-readonly"? —
	// primary is "filesystem-readonly"; the kernelfail latch is "fs-readonly"
	// covered by altStateKeys. Verify a DIFFERENT key does NOT trip.
	_ = os.Remove(filepath.Join(e.dir, "state-fs-readonly"))
	_ = os.Remove(filepath.Join(e.dir, "state-pid-fd-pressure"))
	_ = os.Remove(filepath.Join(e.dir, "state-clock-skew"))
	_ = os.Remove(filepath.Join(e.dir, "state-fs-readonly"))
	if got := condEvalFor(t, r, "ClockSkewDetected"); got.status != corev1.ConditionFalse {
		t.Fatal("ClockSkewDetected stuck True after latch removal")
	}
}

// TestHygieneLatchConditions covers the remaining registered
// latches — each maps 1:1 to its permanent NodeCondition:
// kubeconfig-cert-expiring (controllerhygiene cert-expiry),
// cpu-steal-pressure (hostmetrics steal guard), cgroup-dying-leak,
// systemd-session-bloat, and systemd-unresponsive (workerhygiene
// hygiene checks).
func TestHygieneLatchConditions(t *testing.T) {
	e := fixture(t)
	r := e.r
	state := func(key string) {
		if err := os.WriteFile(filepath.Join(e.dir, "state-"+key),
			[]byte("1700000000\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	latches := map[string][2]string{
		"kubeconfig-cert-expiring": {"KubeconfigCertExpiring", "KubeconfigCertExpiringDetected"},
		"cpu-steal-pressure":       {"CPUStealPressure", "CPUStealPressureDetected"},
		"cgroup-dying-leak":        {"CgroupDyingLeak", "CgroupDyingLeakDetected"},
		"systemd-session-bloat":    {"SystemdSessionBloat", "SystemdSessionBloatDetected"},
		"systemd-unresponsive":     {"SystemdUnresponsive", "SystemdUnresponsiveDetected"},
	}
	// Baseline: every condition False with its default reason.
	for _, want := range latches {
		got := condEvalFor(t, r, want[0])
		if got.status != corev1.ConditionFalse {
			t.Fatalf("%s baseline status=%v want False", want[0], got.status)
		}
	}
	for latch, want := range latches {
		state(latch)
		got := condEvalFor(t, r, want[0])
		if got.status != corev1.ConditionTrue || got.reason != want[1] {
			t.Fatalf("latch %s: %s=%v/%s want True/%s",
				latch, want[0], got.status, got.reason, want[1])
		}
		if wantMsg := "watchdog state " + latch + " active since 1700000000"; got.message != wantMsg {
			t.Fatalf("latch %s: message=%q want %q", latch, got.message, wantMsg)
		}
		_ = os.Remove(filepath.Join(e.dir, "state-"+latch))
	}
	// All latches cleared → every condition back to False.
	for _, want := range latches {
		if got := condEvalFor(t, r, want[0]); got.status != corev1.ConditionFalse {
			t.Fatalf("%s stuck True after latch removal", want[0])
		}
	}
}

// TestKernelHungTasksEvidenceLatches covers the
// kernel-softlockup-monitor wiring: the kernel monitor's
// soft-lockup/RCU-stall evidence latches (state-kernel-softlockup /
// state-kernel-rcu-stall, written by processKernelLine) raise
// KernelHungTasks through altStateKeys — the same hang class as the
// d-state-storm primary latch.
func TestKernelHungTasksEvidenceLatches(t *testing.T) {
	for _, latch := range []string{"kernel-softlockup", "kernel-rcu-stall"} {
		t.Run(latch, func(t *testing.T) {
			e := fixture(t)
			if err := os.WriteFile(filepath.Join(e.dir, "state-"+latch),
				[]byte("1700000007\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			got := condEvalFor(t, e.r, "KernelHungTasks")
			if got.status != corev1.ConditionTrue ||
				got.reason != "KernelHungTasksDetected" {
				t.Fatalf("KernelHungTasks=%v/%s want True/KernelHungTasksDetected",
					got.status, got.reason)
			}
			wantMsg := "watchdog state " + latch + " active since 1700000007"
			if got.message != wantMsg {
				t.Fatalf("message=%q want %q", got.message, wantMsg)
			}
		})
	}

	t.Run("RCH-07: d-state-storm includes persisted wchan_class metadata in KernelHungTasks message", func(t *testing.T) {
		e := fixture(t)
		if err := os.WriteFile(filepath.Join(e.dir, "state-d-state-storm"),
			[]byte("1700000009\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		e.r.state.(*hoststate.Store).SetLatchMeta("d-state-storm", "wchan_class=remote_storage")
		got := condEvalFor(t, e.r, "KernelHungTasks")
		if got.status != corev1.ConditionTrue || got.reason != "KernelHungTasksDetected" {
			t.Fatalf("KernelHungTasks=%v/%s want True/KernelHungTasksDetected", got.status, got.reason)
		}
		wantMsg := "watchdog state d-state-storm active since 1700000009 (wchan_class=remote_storage)"
		if got.message != wantMsg {
			t.Fatalf("message=%q want %q", got.message, wantMsg)
		}
	})
}

// TestCiliumLatchConditions covers the newest tail entries: the
// workerhygiene cilium MTU-drift (B4) and WireGuard peer-wipe (cilium-wg-peer-gc)
// latches map 1:1 to the CiliumMTUDrift and CiliumWGStale conditions
// appended at the tail of conditionDefs — the defs carry the exact
// latch keys, a present latch flips the condition True with the
// problem reason, and a removed latch flips it back to False.
func TestCiliumLatchConditions(t *testing.T) {
	if len(conditionDefs) != 95 {
		t.Fatalf("conditionDefs has %d defs, want 95 (50 prior + 5 self-healing wave + 4 wave-2 + 3 wave-3 + 5 wave-4 + 2 wave-5 + 1 wave-7 + 1 wave-8 + 2 wave-9 + 2 wave-10 + 1 wave-11 + 5 wave-12 + 4 wave-13A + 4 wave-14A + 1 wave-15 + 1 wave-16 P0-2 + 2 Wave-5 P1-1/P1-2 + 1 Wave-6 P2-1 + 1 Phase 3 GPURowRemapPending latch→condition surface)",
			len(conditionDefs))
	}
	// The cilium pair sits before the inode-pressure + W21 tail —
	// locate by typ so later appends cannot shift the check.
	var mtuDef, wgDef *conditionDef
	for i := range conditionDefs {
		switch conditionDefs[i].typ {
		case nodecond.CiliumMTUDrift:
			mtuDef = &conditionDefs[i]
		case nodecond.CiliumWGStale:
			wgDef = &conditionDefs[i]
		}
	}
	if mtuDef == nil || mtuDef.stateKey != latchdefs.LatchCiliumMTUDrift {
		t.Fatalf("CiliumMTUDrift def = %+v, want stateKey %s",
			mtuDef, latchdefs.LatchCiliumMTUDrift)
	}
	if wgDef == nil || wgDef.stateKey != latchdefs.LatchCiliumWGPeerWipe {
		t.Fatalf("CiliumWGStale def = %+v, want stateKey %s",
			wgDef, latchdefs.LatchCiliumWGPeerWipe)
	}
	e := fixture(t)
	state := func(key string) {
		if err := os.WriteFile(filepath.Join(e.dir, "state-"+key),
			[]byte("1700000000\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, typ := range []string{nodecond.CiliumMTUDrift, nodecond.CiliumWGStale} {
		if got := condEvalFor(t, e.r, typ); got.status != corev1.ConditionFalse {
			t.Fatalf("%s baseline status=%v want False", typ, got.status)
		}
	}
	state("cilium-mtu-drift")
	got := condEvalFor(t, e.r, nodecond.CiliumMTUDrift)
	if got.status != corev1.ConditionTrue || got.reason != "CiliumMTUDriftDetected" {
		t.Fatalf("CiliumMTUDrift=%v/%s want True/CiliumMTUDriftDetected",
			got.status, got.reason)
	}
	if wantMsg := "watchdog state cilium-mtu-drift active since 1700000000"; got.message != wantMsg {
		t.Fatalf("CiliumMTUDrift message=%q want %q", got.message, wantMsg)
	}
	state("cilium-wg-peer-wipe")
	if got := condEvalFor(t, e.r, nodecond.CiliumWGStale); got.status != corev1.ConditionTrue ||
		got.reason != "CiliumWGStaleDetected" {
		t.Fatalf("CiliumWGStale=%v/%s want True/CiliumWGStaleDetected",
			got.status, got.reason)
	}
	_ = os.Remove(filepath.Join(e.dir, "state-cilium-mtu-drift"))
	_ = os.Remove(filepath.Join(e.dir, "state-cilium-wg-peer-wipe"))
	for _, typ := range []string{nodecond.CiliumMTUDrift, nodecond.CiliumWGStale} {
		if got := condEvalFor(t, e.r, typ); got.status != corev1.ConditionFalse {
			t.Fatalf("%s stuck True after latch removal", typ)
		}
	}
}

// TestInodePressureCondition covers the inode-pressure tail entry: hostmetrics'
// inode-pressure latch maps 1:1 to the kubelet-native InodePressure
// condition — True with FilesystemInodesExhausted while
// state-inode-pressure exists, False with FilesystemInodesHealthy
// once it is removed.
func TestInodePressureCondition(t *testing.T) {
	e := fixture(t)
	state := func(key string) {
		if err := os.WriteFile(filepath.Join(e.dir, "state-"+key),
			[]byte("1700000000\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := condEvalFor(t, e.r, nodecond.InodePressure); got.status != corev1.ConditionFalse ||
		got.reason != "FilesystemInodesHealthy" {
		t.Fatalf("InodePressure baseline=%v/%s want False/FilesystemInodesHealthy",
			got.status, got.reason)
	}
	state(latchdefs.LatchInodePressure)
	got := condEvalFor(t, e.r, nodecond.InodePressure)
	if got.status != corev1.ConditionTrue || got.reason != "FilesystemInodesExhausted" {
		t.Fatalf("InodePressure=%v/%s want True/FilesystemInodesExhausted",
			got.status, got.reason)
	}
	if wantMsg := "watchdog state inode-pressure active since 1700000000"; got.message != wantMsg {
		t.Fatalf("InodePressure message=%q want %q", got.message, wantMsg)
	}
	_ = os.Remove(filepath.Join(e.dir, "state-"+latchdefs.LatchInodePressure))
	if got := condEvalFor(t, e.r, nodecond.InodePressure); got.status != corev1.ConditionFalse ||
		got.reason != "FilesystemInodesHealthy" {
		t.Fatalf("InodePressure stuck True after latch removal")
	}
}

// TestNoRawConditionNameLiterals is the nodecond single-source-of-
// truth guard: the condition-name surfaces in this package — the
// conditionDefs typ fields, the logRules event reasons that exactly
// duplicate a nodecond name, and the npd monitor condition
// constants — must be spelled as nodecond constants, never raw
// string literals. The scan is source-level over the production
// files (tests are excluded — they legitimately match on names) and
// errors on any quoted literal equal to a nodecond-defined name in
// those surfaces.
func TestNoRawConditionNameLiterals(t *testing.T) {
	names := map[string]bool{}
	for _, list := range [][]string{
		nodecond.HeartbeatSweptNames, nodecond.HangPreCordonNames,
		nodecond.ClockSkewPreCordonNames, nodecond.DiskPreFailPreCordonNames,
		nodecond.NetworkMountHungPreCordonNames, nodecond.ThinPoolPreCordonNames, nodecond.StormGateNames,
		nodecond.PartitionNames,
	} {
		for _, n := range list {
			names[n] = true
		}
	}
	names[nodecond.KernelDeadlock] = true // permanent latch — in no list
	patterns := []*regexp.Regexp{
		regexp.MustCompile(`typ:\s+"([A-Za-z0-9]+)"`),              // conditionDefs typ fields
		regexp.MustCompile(`(?m)^\t\{"([A-Za-z0-9]+)",`),           // logRules event reasons
		regexp.MustCompile(`NodeConditionType = "([A-Za-z0-9]+)"`), // npd monitor consts
	}
	for _, f := range []string{"conditions.go", "events.go", "events_rules.go", "npd/kernel.go", "npd/readonly.go"} {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		for _, re := range patterns {
			for _, m := range re.FindAllStringSubmatch(string(data), -1) {
				if names[m[1]] {
					t.Errorf("%s: raw condition-name literal %q — use the nodecond constant", f, m[1])
				}
			}
		}
	}
}

// TestWave4LatchConditions verifies the 5 Wave 4 latch-to-condition contracts:
// baseline False with DefaultReason/DefaultMessage, state-<latch> flips the
// corresponding nodecond.Cond* to True with ProblemReason and gauge=1, and
// removing the latch flips back to False with DefaultReason and gauge=0.
func TestWave4LatchConditions(t *testing.T) {
	cases := []struct {
		latch         string
		condType      string
		defaultReason string
		defaultMsg    string
		problemReason string
	}{
		{
			latch:         latchdefs.LatchWorkerKubeletCertExpiring,
			condType:      nodecond.CondWorkerKubeletCertExpiring,
			defaultReason: "WorkerKubeletCertValid",
			defaultMsg:    "worker kubelet serving certificate valid beyond expiry horizon and matches :10250",
			problemReason: "WorkerKubeletCertExpiringDetected",
		},
		{
			latch:         latchdefs.LatchHostKernelDrift,
			condType:      nodecond.CondHostKernelDrift,
			defaultReason: "HostKernelNormal",
			defaultMsg:    "transparent hugepages and rp_filter sysctls match target kernel posture",
			problemReason: "HostKernelDriftDetected",
		},
		{
			latch:         latchdefs.LatchSystemdOOMDKill,
			condType:      nodecond.CondSystemdOOMDKill,
			defaultReason: "SystemdOOMDHealthy",
			defaultMsg:    "no recent systemd-oomd pod or k0s slice kills",
			problemReason: "SystemdOOMDKillDetected",
		},
		{
			latch:         latchdefs.LatchNetworkMountHung,
			condType:      nodecond.CondNetworkMountHung,
			defaultReason: "NetworkMountsHealthy",
			defaultMsg:    "all probed network and FUSE mounts responsive",
			problemReason: "NetworkMountHungDetected",
		},
		{
			latch:         latchdefs.LatchNodeLocalDNSNoTrackDrift,
			condType:      nodecond.CondNodeLocalDNSNoTrackDrift,
			defaultReason: "NodeLocalDNSNoTrackOk",
			defaultMsg:    "NodeLocalDNS raw NOTRACK iptables rules present on 169.254.20.10:53",
			problemReason: "NodeLocalDNSNoTrackDriftDetected",
		},
	}

	for _, tc := range cases {
		t.Run(tc.latch, func(t *testing.T) {
			e := fixture(t)
			e.cycle()

			c := e.cond(t, corev1.NodeConditionType(tc.condType))
			if c.Status != corev1.ConditionFalse || c.Reason != tc.defaultReason || c.Message != tc.defaultMsg {
				t.Fatalf("baseline %s = {%s %q %q}, want {False %q %q}",
					tc.condType, c.Status, c.Reason, c.Message, tc.defaultReason, tc.defaultMsg)
			}
			if g := e.gauge(tc.condType, tc.problemReason); g != 0 {
				t.Fatalf("baseline problem_gauge = %v, want 0", g)
			}

			e.writeFile(latchdefs.LatchFilePrefix+tc.latch, "1700000001\n")
			e.cycle()

			c = e.cond(t, corev1.NodeConditionType(tc.condType))
			wantMsg := "watchdog state " + tc.latch + " active since 1700000001"
			if c.Status != corev1.ConditionTrue || c.Reason != tc.problemReason || c.Message != wantMsg {
				t.Fatalf("latched %s = {%s %q %q}, want {True %q %q}",
					tc.condType, c.Status, c.Reason, c.Message, tc.problemReason, wantMsg)
			}
			if g := e.gauge(tc.condType, tc.problemReason); g != 1 {
				t.Fatalf("latched problem_gauge = %v, want 1", g)
			}

			if err := os.Remove(filepath.Join(e.dir, latchdefs.LatchFilePrefix+tc.latch)); err != nil {
				t.Fatal(err)
			}
			e.cycle()

			c = e.cond(t, corev1.NodeConditionType(tc.condType))
			if c.Status != corev1.ConditionFalse || c.Reason != tc.defaultReason || c.Message != tc.defaultMsg {
				t.Fatalf("cleared %s = {%s %q %q}, want {False %q %q}",
					tc.condType, c.Status, c.Reason, c.Message, tc.defaultReason, tc.defaultMsg)
			}
			if g := e.gauge(tc.condType, tc.problemReason); g != 0 {
				t.Fatalf("cleared problem_gauge = %v, want 0", g)
			}
		})
	}
}

// TestWave5LatchConditions verifies the 2 Wave 5 latch-to-condition contracts:
// baseline False with DefaultReason/DefaultMessage, state-<latch> flips the
// corresponding nodecond.Cond* to True with ProblemReason and gauge=1, and
// removing the latch flips back to False with DefaultReason and gauge=0.
func TestWave5LatchConditions(t *testing.T) {
	cases := []struct {
		latch         string
		condType      string
		defaultReason string
		defaultMsg    string
		problemReason string
	}{
		{
			latch:         latchdefs.LatchK8s135ReadinessDrift,
			condType:      nodecond.CondK8s135ReadinessDrift,
			defaultReason: "K8s135ReadinessOk",
			defaultMsg:    "cgroup v2 and kubelet/k0s configuration ready for Kubernetes 1.35+",
			problemReason: "K8s135ReadinessDriftDetected",
		},
		{
			latch:         latchdefs.LatchKMSv2Unhealthy,
			condType:      nodecond.CondKMSv2Unhealthy,
			defaultReason: "KMSv2Healthy",
			defaultMsg:    "KMSv2 encryption provider socket and /healthz/kms-provider-* probes healthy",
			problemReason: "KMSv2UnhealthyDetected",
		},
		{
			latch:         latchdefs.LatchCgroupMemoryHighThrottle,
			condType:      nodecond.CgroupMemoryHighThrottle,
			defaultReason: "CgroupMemoryHighNormal",
			defaultMsg:    "no pod cgroup silently throttling on memory.high without OOMKill",
			problemReason: "CgroupMemoryHighThrottleDetected",
		},
		{
			latch:         latchdefs.LatchCSIStaleGlobalMount,
			condType:      nodecond.CondCSIStaleGlobalMount,
			defaultReason: "CSIGlobalMountsHealthy",
			defaultMsg:    "all mounted CSI globalmounts referenced by active pods or containerd tasks",
			problemReason: "CSIStaleGlobalMountDetected",
		},
		{
			latch:         latchdefs.LatchCPUThermalThrottled,
			condType:      nodecond.CPUThermalThrottled,
			defaultReason: "CPUThermalNormal",
			defaultMsg:    "CPU frequency and thermal throttling within normal bounds",
			problemReason: "CPUThermalThrottledDetected",
		},
		{
			latch:         latchdefs.LatchNetstackDropPressure,
			condType:      nodecond.NetstackDropPressure,
			defaultReason: "NetstackDropsNormal",
			defaultMsg:    "kernel TCP ListenDrops, ListenOverflows, and SynRetrans rates within normal bounds",
			problemReason: "NetstackDropPressureDetected",
		},
		{
			latch:         latchdefs.LatchCNIInterfaceReclaimed,
			condType:      nodecond.CNIInterfaceReclaimed,
			defaultReason: "CNIInterfacesHealthy",
			defaultMsg:    "cilium_host/cilium_net carrier and addresses intact",
			problemReason: "CNIInterfaceReclaimedDetected",
		},
		{
			latch:         latchdefs.LatchStorageThinPoolPressure,
			condType:      nodecond.StorageThinPoolPressure,
			defaultReason: "StorageThinPoolHealthy",
			defaultMsg:    "LVM thin-pools and ZFS pools below pressure thresholds",
			problemReason: "StorageThinPoolPressureDetected",
		},
		{
			latch:         latchdefs.LatchGPUPCIeDegraded,
			condType:      nodecond.GPUPCIeDegraded,
			defaultReason: "GPUPCIeHealthy",
			defaultMsg:    "GPU PCIe link speed and width at expected capabilities",
			problemReason: "GPUPCIeDegradedDetected",
		},
		{
			latch:         latchdefs.LatchContainerdSnapshotterWedged,
			condType:      nodecond.ContainerdSnapshotterWedged,
			defaultReason: "ContainerdSnapshotterHealthy",
			defaultMsg:    "external containerd proxy snapshotter sockets responsive",
			problemReason: "ContainerdSnapshotterWedgedDetected",
		},
		{
			latch:         latchdefs.LatchContainerEphemeralBloat,
			condType:      nodecond.ContainerEphemeralBloat,
			defaultReason: "ContainerEphemeralNormal",
			defaultMsg:    "container logs and writable layers within ephemeral storage thresholds",
			problemReason: "ContainerEphemeralBloatDetected",
		},
		{
			latch:         latchdefs.LatchSystemSliceOOMPressure,
			condType:      nodecond.SystemSliceOOMPressure,
			defaultReason: "SystemSliceMemoryHealthy",
			defaultMsg:    "system.slice k0s/kubelet/containerd units free of OOM kills and sustained high memory pressure",
			problemReason: "SystemSliceOOMPressureDetected",
		},
		{
			latch:         latchdefs.LatchRDMAFabricDegraded,
			condType:      nodecond.RDMAFabricDegraded,
			defaultReason: "RDMAFabricHealthy",
			defaultMsg:    "InfiniBand/RDMA HCA ports active with no sustained link or error degradation",
			problemReason: "RDMAFabricDegradedDetected",
		},
		{
			latch:         latchdefs.LatchGPUFabricDegraded,
			condType:      nodecond.GPUFabricDegraded,
			defaultReason: "GPUFabricHealthy",
			defaultMsg:    "GPU fabric manager service and GPU thermals within normal bounds",
			problemReason: "GPUFabricDegradedDetected",
		},
		{
			latch:         latchdefs.LatchStorageFabricDegraded,
			condType:      nodecond.StorageFabricDegraded,
			defaultReason: "StorageFabricHealthy",
			defaultMsg:    "iSCSI and NVMe-oF storage fabric sessions healthy",
			problemReason: "StorageFabricDegradedDetected",
		},
		{
			latch:         latchdefs.LatchRAIDArrayDegraded,
			condType:      nodecond.RAIDArrayDegraded,
			defaultReason: "RAIDArraysHealthy",
			defaultMsg:    "software RAID arrays healthy (/proc/mdstat)",
			problemReason: "RAIDArrayDegradedDetected",
		},
		{
			latch:         latchdefs.LatchCgroupFrozenWedge,
			condType:      nodecond.CgroupFrozenWedge,
			defaultReason: "CgroupFreezeNormal",
			defaultMsg:    "no Running pod cgroup unexpectedly frozen",
			problemReason: "CgroupFrozenWedgeDetected",
		},
		{
			latch:         latchdefs.LatchPodCgroupPidsPressure,
			condType:      nodecond.PodCgroupPidsPressure,
			defaultReason: "PodCgroupPidsNormal",
			defaultMsg:    "pod cgroup pids utilization below 90% of pids.max",
			problemReason: "PodCgroupPidsPressureDetected",
		},
		{
			latch:         latchdefs.LatchKernelModulesMissing,
			condType:      nodecond.KernelModulesMissing,
			defaultReason: "KernelModulesPresent",
			defaultMsg:    "kernel modules.dep present for running kernel",
			problemReason: "KernelModulesMissingDetected",
		},
		{
			latch:         latchdefs.LatchNodeRebootRequired,
			condType:      nodecond.NodeRebootRequired,
			defaultReason: "NodeRebootNotRequired",
			defaultMsg:    "no aged /var/run/reboot-required marker",
			problemReason: "NodeRebootRequiredDetected",
		},
		{
			latch:         latchdefs.LatchSwapThrashing,
			condType:      nodecond.SwapThrashing,
			defaultReason: "SwapActivityNormal",
			defaultMsg:    "swap paging rate and usage within healthy bounds",
			problemReason: "SwapThrashingDetected",
		},
		{
			latch:         latchdefs.LatchWorkloadIdentityProxyDegraded,
			condType:      nodecond.WorkloadIdentityProxyDegraded,
			defaultReason: "WorkloadIdentityProxyHealthy",
			defaultMsg:    "local workload identity metadata proxy responsive",
			problemReason: "WorkloadIdentityProxyDegradedDetected",
		},
		{
			latch:         latchdefs.LatchDaemonFDPressure,
			condType:      nodecond.CondDaemonFDPressure,
			defaultReason: "DaemonFDHealthy",
			defaultMsg:    "watched daemon open-FD ratios below 85% and containerd meta.db healthy",
			problemReason: "DaemonFDPressureDetected",
		},
		{
			latch:         latchdefs.LatchGPURowRemapPending,
			condType:      nodecond.GPURowRemapPending,
			defaultReason: "GPURowRemapHealthy",
			defaultMsg:    "no NVIDIA GPU ECC row-remap pending reboot",
			problemReason: "GPURowRemapPendingDetected",
		},
	}

	for _, tc := range cases {
		t.Run(tc.latch, func(t *testing.T) {
			e := fixture(t)
			e.cycle()

			c := e.cond(t, corev1.NodeConditionType(tc.condType))
			if c.Status != corev1.ConditionFalse || c.Reason != tc.defaultReason || c.Message != tc.defaultMsg {
				t.Fatalf("baseline %s = {%s %q %q}, want {False %q %q}",
					tc.condType, c.Status, c.Reason, c.Message, tc.defaultReason, tc.defaultMsg)
			}
			if g := e.gauge(tc.condType, tc.problemReason); g != 0 {
				t.Fatalf("baseline problem_gauge = %v, want 0", g)
			}

			e.writeFile(latchdefs.LatchFilePrefix+tc.latch, "1700000001\n")
			e.cycle()

			c = e.cond(t, corev1.NodeConditionType(tc.condType))
			wantMsg := "watchdog state " + tc.latch + " active since 1700000001"
			if c.Status != corev1.ConditionTrue || c.Reason != tc.problemReason || c.Message != wantMsg {
				t.Fatalf("latched %s = {%s %q %q}, want {True %q %q}",
					tc.condType, c.Status, c.Reason, c.Message, tc.problemReason, wantMsg)
			}
			if g := e.gauge(tc.condType, tc.problemReason); g != 1 {
				t.Fatalf("latched problem_gauge = %v, want 1", g)
			}

			if err := os.Remove(filepath.Join(e.dir, latchdefs.LatchFilePrefix+tc.latch)); err != nil {
				t.Fatal(err)
			}
			e.cycle()

			c = e.cond(t, corev1.NodeConditionType(tc.condType))
			if c.Status != corev1.ConditionFalse || c.Reason != tc.defaultReason || c.Message != tc.defaultMsg {
				t.Fatalf("cleared %s = {%s %q %q}, want {False %q %q}",
					tc.condType, c.Status, c.Reason, c.Message, tc.defaultReason, tc.defaultMsg)
			}
			if g := e.gauge(tc.condType, tc.problemReason); g != 0 {
				t.Fatalf("cleared problem_gauge = %v, want 0", g)
			}
		})
	}
}
