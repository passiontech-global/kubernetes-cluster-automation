package nodereporter

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	nhatestutil "github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

// env is the shared fixture: tempdir watchdog state dir + log file, a
// fake clientset holding one Node, and a controllable clock.
type env struct {
	r      *Reporter
	cs     *fake.Clientset
	reg    *prometheus.Registry
	dir    string // WatchdogStateDir
	log    string // WatchdogLogFile
	kmsg   string // KmsgFile
	mounts string // ProcMountsFile
	uptime string // ProcUptimeFile
	proc   string // ProcRoot
	root   string // HostRoot
	now    time.Time
}

func fixture(t *testing.T, objs ...runtime.Object) *env {
	t.Helper()
	root := t.TempDir()
	e := &env{
		dir:    filepath.Join(root, "watchdog"),
		log:    filepath.Join(root, "node-watchdog.log"),
		kmsg:   filepath.Join(root, "kmsg"),
		mounts: filepath.Join(root, "mounts"),
		uptime: filepath.Join(root, "uptime"),
		proc:   filepath.Join(root, "proc"),
		root:   root,
		now:    time.Now().Truncate(time.Second),
	}
	if err := os.MkdirAll(e.dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(e.proc, 0o755); err != nil {
		t.Fatal(err)
	}
	// Keep every cycle hermetic: the kmsg tail and the journal seam
	// default to empty sources under t.TempDir, never the real host
	// /dev/kmsg or journalctl.
	for _, f := range []struct{ path, body string }{
		{e.mounts, "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n" +
			"/dev/vda1 / ext4 rw,relatime 0 0\n" +
			"/dev/vdb1 /var/lib/k0s ext4 rw,relatime 0 0\n"},
		{e.uptime, "3600.00 7200.00\n"},
		{e.kmsg, ""}, // present-but-empty → kernel monitor tails it, no journald fallback
	} {
		if err := os.WriteFile(f.path, []byte(f.body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if len(objs) == 0 {
		objs = []runtime.Object{&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "n1"},
		}}
	}
	e.cs = nhatestutil.FakeKube(objs...)
	e.reg = prometheus.NewRegistry()
	r, err := New(Config{
		Base: subframe.Base{
			WatchdogStateDir: e.dir,
			WatchdogLogFile:  e.log,
			HostRoot:         e.root,
			ProcRoot:         e.proc,
			Clock:            timex.NewCell(func() time.Time { return e.now }),
		},
		NodeName:       "n1",
		Client:         e.cs,
		KmsgFile:       e.kmsg,
		ProcMountsFile: e.mounts,
		ProcUptimeFile: e.uptime,
		journalFetch:   func(context.Context, ...string) (string, error) { return "", nil },
	}, e.reg)
	if err != nil {
		t.Fatal(err)
	}
	e.r = r
	return e
}

func (e *env) writeFile(name, content string) {
	if err := os.WriteFile(filepath.Join(e.dir, name), []byte(content), 0o644); err != nil {
		panic(err)
	}
}

func (e *env) node(t *testing.T) *corev1.Node {
	t.Helper()
	n, err := e.cs.CoreV1().Nodes().Get(context.Background(), "n1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *env) cond(t *testing.T, typ corev1.NodeConditionType) corev1.NodeCondition {
	t.Helper()
	for _, c := range e.node(t).Status.Conditions {
		if c.Type == typ {
			return c
		}
	}
	t.Fatalf("condition %s not found on node", typ)
	return corev1.NodeCondition{}
}

// patches counts node status PATCH actions recorded on the tracker.
func (e *env) patches() int {
	n := 0
	for _, a := range e.cs.Actions() {
		if a.GetVerb() == "patch" && a.GetResource().Resource == "nodes" {
			n++
		}
	}
	return n
}

func (e *env) gauge(typ, reason string) float64 {
	return testutil.ToFloat64(e.r.problemGauge.WithLabelValues(typ, reason))
}

func (e *env) counter(reason string) float64 {
	return testutil.ToFloat64(e.r.problemCounter.WithLabelValues(reason))
}

func (e *env) cycle() { e.r.Cycle(context.Background()) }

func TestNewRequiresClientAndNode(t *testing.T) {
	if _, err := New(Config{NodeName: "n1"}, nil); err == nil {
		t.Fatal("expected error for nil Client")
	}
	cs := nhatestutil.FakeKube()
	if _, err := New(Config{Client: cs}, nil); err == nil {
		t.Fatal("expected error for empty NodeName")
	}
}

// TestAllConditionDefaults: empty state dir → all conditions False
// with the exact default Reason/Message ported from the NPD JSON —
// the watchdog latches plus the two NPD monitor conditions (and the
// agent-added JournaldUnreadable).
func TestAllConditionDefaults(t *testing.T) {
	e := fixture(t)
	e.cycle()
	want := map[corev1.NodeConditionType][2]string{
		"NodeOverloaded":      {"NodeLoadNormal", "node not overloaded (load15 <= 4xCPU)"},
		"WatchdogStale":       {"WatchdogFresh", "node-watchdog ran recently (last-run < 20 min)"},
		"CiliumAgentDown":     {"CiliumAgentUp", "cilium-agent healthz OK"},
		"CiliumInitStuck":     {"CiliumEndpointsReady", "no cilium endpoint stuck in init (informer healthy)"},
		"KubeletRuntimeStall": {"KubeletRuntimeOk", "no phantom-pods wedge (ctr alive, tasks > 0)"},
		"DnsFallbackActive":   {"DnsDirectOk", "DNS via resolv.conf healthy, no /etc/hosts pin"},
		"DnsResolvStale":      {"DnsResolvFresh", "DNS pods (nld/coredns) resolv.conf matches host"},
		"PodTeardownWedged":   {"PodTeardownOk", "no long-Terminating pod with leftover task"},
		"KubeletWatchWedge":   {"KubeletWatchOk", "kubelet receives pod assignment normally (no unseen pod)"},
		"KernelDeadlock":      {"KernelHasNoDeadlock", "kernel has no deadlock"},
		"ReadonlyFilesystem":  {"FilesystemIsNotReadOnly", "Filesystem is not read-only"},
		"JournaldUnreadable":  {"JournaldReadable", "journald journal reads return entries"},
		"FilesystemReadOnly":  {"FilesystemReadWrite", "all probed filesystems are read-write"},
		"KernelHungTasks":     {"KernelTasksRunOk", "no D-state task storm (uninterruptible sleep below threshold)"},
		// infra latch→condition surface.
		"NebulaIsolated":              {"NebulaMeshHealthy", "all nebula peers handshake normally"},
		"NebulaDegraded":              {"NebulaDataplaneOk", "nebula dataplane healthy (no relay/latency degradation)"},
		"CiliumEnvoyDown":             {"CiliumEnvoyReady", "cilium-envoy admin /ready OK"},
		"CiliumIPAMExhausted":         {"CiliumIPAMOk", "cilium IPAM pool has headroom (no address leak)"},
		"CiliumBPFMapPressure":        {"CiliumBPFMapsOk", "critical cilium BPF maps below 90% capacity"},
		"SpegelMirrorDegraded":        {"SpegelMirrorReady", "spegel P2P mirror pod Ready"},
		"CalicoVethLeak":              {"CalicoVethCountOk", "cali* veth count matches pod count (no CNI DEL leak)"},
		"CalicoFelixDown":             {"CalicoFelixReady", "calico felix :9099 readiness OK"},
		"Fail2banDown":                {"Fail2banActive", "fail2ban service installed and active"},
		"ConntrackPressure":           {"ConntrackNormal", "nf_conntrack table below pressure threshold"},
		"KernelKeysPressure":          {"KernelKeysNormal", "kernel keyring quota below pressure threshold"},
		"ControlPlaneCertReloadStale": {"ControlPlaneCertReloadFresh", "control-plane cert reload markers fresh"},
		"MemoryPSIThrashing":          {"MemoryPSINormal", "memory PSI full avg60 <= 25% or free memory >= 8%"},
		// leak-pressure latch→condition surface.
		"ClockUnsynchronized": {"ClockSynchronized", "kernel clock disciplined (adjtimex synced, esterror <= 500ms)"},
		"KernelSlabLeak":      {"KernelSlabNormal", "unreclaimable kernel slab below pressure threshold"},
		"NebulaPMTUBlackhole": {"NebulaPMTUOk", "nebula overlay passes DF probes at probe size"},
		// deep-failure latch→condition surface.
		"KernelResourceExhaustion": {"KernelResourcesNormal", "kernel threads/pids and fd table below exhaustion threshold"},
		"ClockSkewDetected":        {"ClockSkewOk", "clock offset within 2.0s of NTP source"},
		// kernel/host deep-failure + hygiene latch→condition surface.
		"KubeconfigCertExpiring": {"KubeconfigCertValid", "kubeconfig client certificates valid beyond the expiry horizon"},
		"CPUStealPressure":       {"CPUStealNormal", "hypervisor CPU steal below pressure threshold"},
		"CgroupDyingLeak":        {"CgroupDyingNormal", "cgroup dying descendants below pressure threshold"},
		"SystemdSessionBloat":    {"SystemdSessionsNormal", "logind session count and D-Bus latency healthy"},
		"KubeletPLEGUnhealthy":   {"KubeletPLEGHealthy", "kubelet PLEG relist latency and last-seen lag healthy"},
		// gray-failure latch→condition surface.
		"DiskSlowIO":            {"DiskIONormal", "disk write await and io PSI within normal bounds"},
		"KernelNetShimDegraded": {"KernelNetShimNormal", "kernel socket/softnet drop rates and containerd-shim RSS within normal bounds"},
		// Clocksource latch→condition surface.
		"ClocksourceUnstable": {"ClocksourceStable", "kernel clocksource stable (tsc/kvm-clock, no instability records)"},
		// workerhygiene cilium latch→condition surface.
		"CiliumMTUDrift": {"CiliumMTUAligned", "cilium datapath MTU matches nebula overlay (no drift)"},
		"CiliumWGStale":  {"CiliumWGPeersOk", "cilium_wg0 live peers match expected encryption peers (no stale state)"},
		// inode-pressure inode-pressure latch→condition surface.
		"InodePressure": {"FilesystemInodesHealthy", "all monitored filesystems below inode-pressure thresholds"},
		// W21 latch→condition surface — the last 7 latch-backed
		// conditions (workerhygiene konnectivity/envoy-xds/disk-bloat,
		// nethealth nebula MTU/slowpath/site-edge, hostmetrics
		// page-alloc evidence).
		"KonnectivityIPMismatch": {"KonnectivityIPOk", "konnectivity-agent identifiers match node IPs"},
		"CiliumEnvoyXDSReject":   {"CiliumEnvoyXDSOk", "cilium-envoy xDS updates accepted (no update_rejected deltas)"},
		"DiskBloatRunaway":       {"DiskBloatNormal", "no target above the disk-bloat watermark"},
		"NebulaMTUBlackhole":     {"NebulaMTUOk", "nebula overlay passes DF probes at full size"},
		"NebulaSlowpath":         {"NebulaFastpathOk", "nebula dataplane on fast paths within latency bounds"},
		"NebulaSiteedge":         {"NebulaSiteedgeOk", "nebula site-edge peers reachable"},
		"KernelPageAllocFailure": {"KernelPageAllocOk", "no kernel page-allocation failure records"},
		// controllerhygiene sig13 watch-cache wedge latch→condition.
		"ApiserverWatchCacheWedged": {"APIServerWatchCacheOk", "apiserver watch-cache tracks etcd revision"},
		// workerhygiene PID1-frozen latch→condition surface.
		"SystemdUnresponsive": {"SystemdResponsive", "systemd PID1 answering manager probes"},
		// self-healing wave latch→condition surface.
		"DiskPreFail":         {"DiskHealthy", "no ext4 metadata errors or NVMe SMART pre-fail indicators"},
		"HardwareCorrupted":   {"HardwareHealthy", "no ECC/EDAC uncorrectable errors, fatal MCE, or PCIe/NVMe reset loop"},
		"GPUHardwareError":    {"GPUHealthy", "no NVIDIA GPU fatal Xid or nvidia-uvm driver hang"},
		"HostNetworkProblems": {"HostNetworkHealthy", "primary physical NIC stable (no carrier flap, CRC/frame errors, or TX timeouts)"},
		"InotifyPressure":     {"InotifyNormal", "inotify instances and watches below the sysctl ceiling"},
		// wave-2 self-healing latch→condition surface.
		"EphemeralPortPressure": {"EphemeralPortsNormal", "ephemeral port tuple ratio and CLOSE_WAIT below pressure thresholds"},
		"NeighborTablePressure": {"NeighborTableNormal", "ARP/NDISC neighbor tables below pressure ceiling after flush"},
		"NetfilterLockWedged":   {"NetfilterLockFree", "/run/xtables.lock not held across hygiene cycles"},
		"CSIRegistrationWedged": {"CSIRegistrationOk", "CSI node plugin registration matches kubelet plugins_registry / CSINode"},
		// wave-3 self-healing latch→condition surface.
		"MountTablePressure":   {"MountTableNormal", "mount table utilization and shared peer-group fan-out within bounds"},
		"EBPFResourcePressure": {"EBPFResourcesNormal", "kernel eBPF prog and map counts below ceiling"},
		"EtcdQuorumDegraded":   {"EtcdQuorumHealthy", "embedded etcd healthy (no CORRUPT alarm, stuck learner, or WAL fsync storm)"},
		// wave-4 self-healing latch→condition surface.
		nodecond.CondWorkerKubeletCertExpiring: {"WorkerKubeletCertValid", "worker kubelet serving certificate valid beyond expiry horizon and matches :10250"},
		nodecond.CondHostKernelDrift:           {"HostKernelNormal", "transparent hugepages and rp_filter sysctls match target kernel posture"},
		nodecond.CondSystemdOOMDKill:           {"SystemdOOMDHealthy", "no recent systemd-oomd pod or k0s slice kills"},
		nodecond.CondNetworkMountHung:          {"NetworkMountsHealthy", "all probed network and FUSE mounts responsive"},
		nodecond.CondNodeLocalDNSNoTrackDrift:  {"NodeLocalDNSNoTrackOk", "NodeLocalDNS raw NOTRACK iptables rules present on 169.254.20.10:53"},
		// wave-5 self-healing latch→condition surface.
		nodecond.CondK8s135ReadinessDrift: {"K8s135ReadinessOk", "cgroup v2 and kubelet/k0s configuration ready for Kubernetes 1.35+"},
		nodecond.CondKMSv2Unhealthy:       {"KMSv2Healthy", "KMSv2 encryption provider socket and /healthz/kms-provider-* probes healthy"},
		// wave-7 self-healing latch→condition surface.
		nodecond.CgroupMemoryHighThrottle: {"CgroupMemoryHighNormal", "no pod cgroup silently throttling on memory.high without OOMKill"},
		// wave-8 self-healing latch→condition surface.
		nodecond.CondCSIStaleGlobalMount: {"CSIGlobalMountsHealthy", "all mounted CSI globalmounts referenced by active pods or containerd tasks"},
		// wave-9 self-healing latch→condition surface.
		nodecond.CPUThermalThrottled:  {"CPUThermalNormal", "CPU frequency and thermal throttling within normal bounds"},
		nodecond.NetstackDropPressure: {"NetstackDropsNormal", "kernel TCP ListenDrops, ListenOverflows, and SynRetrans rates within normal bounds"},
		// wave-10 self-healing latch→condition surface.
		nodecond.CNIInterfaceReclaimed:   {"CNIInterfacesHealthy", "cilium_host/cilium_net carrier and addresses intact"},
		nodecond.StorageThinPoolPressure: {"StorageThinPoolHealthy", "LVM thin-pools and ZFS pools below pressure thresholds"},
		// wave-11 self-healing latch→condition surface.
		nodecond.GPUPCIeDegraded: {"GPUPCIeHealthy", "GPU PCIe link speed and width at expected capabilities"},
		// wave-12 self-healing latch→condition surface.
		nodecond.ContainerdSnapshotterWedged: {"ContainerdSnapshotterHealthy", "external containerd proxy snapshotter sockets responsive"},
		nodecond.ContainerEphemeralBloat:     {"ContainerEphemeralNormal", "container logs and writable layers within ephemeral storage thresholds"},
		nodecond.SystemSliceOOMPressure:      {"SystemSliceMemoryHealthy", "system.slice k0s/kubelet/containerd units free of OOM kills and sustained high memory pressure"},
		nodecond.RDMAFabricDegraded:          {"RDMAFabricHealthy", "InfiniBand/RDMA HCA ports active with no sustained link or error degradation"},
		nodecond.GPUFabricDegraded:           {"GPUFabricHealthy", "GPU fabric manager service and GPU thermals within normal bounds"},
		// wave-13A self-healing latch→condition surface.
		nodecond.StorageFabricDegraded: {"StorageFabricHealthy", "iSCSI and NVMe-oF storage fabric sessions healthy"},
		nodecond.RAIDArrayDegraded:     {"RAIDArraysHealthy", "software RAID arrays healthy (/proc/mdstat)"},
		nodecond.CgroupFrozenWedge:     {"CgroupFreezeNormal", "no Running pod cgroup unexpectedly frozen"},
		nodecond.PodCgroupPidsPressure: {"PodCgroupPidsNormal", "pod cgroup pids utilization below 90% of pids.max"},
		// wave-14A self-healing latch→condition surface.
		nodecond.KernelModulesMissing:          {"KernelModulesPresent", "kernel modules.dep present for running kernel"},
		nodecond.NodeRebootRequired:            {"NodeRebootNotRequired", "no aged /var/run/reboot-required marker"},
		nodecond.SwapThrashing:                 {"SwapActivityNormal", "swap paging rate and usage within healthy bounds"},
		nodecond.WorkloadIdentityProxyDegraded: {"WorkloadIdentityProxyHealthy", "local workload identity metadata proxy responsive"},
		// wave-15 self-healing latch→condition surface.
		nodecond.CondDaemonFDPressure: {"DaemonFDHealthy", "watched daemon open-FD ratios below 85% and containerd meta.db healthy"},
		// wave-16 / P0-2 self-healing latch→condition surface.
		corev1.NodeConditionType(latchdefs.CondNetworkMountStale): {"NetworkMountsNotStale", "no probed network or FUSE mounts returning ESTALE/ENOTCONN"},
		// Wave 5 self-healing latch→condition surface.
		corev1.NodeConditionType(latchdefs.CondKubeletCheckpointMismatch): {"KubeletCheckpointValid", "kubelet cpu_manager_state and memory_manager_state match host hardware"},
		corev1.NodeConditionType(latchdefs.CondCNIDataplaneConflict):      {"CNIDataplaneClean", "no conflicting orphan kube-proxy iptables, nftables, or IPVS state alongside Cilium KPR"},
		// Wave 6 self-healing latch→condition surface.
		corev1.NodeConditionType(latchdefs.CondXFSFragmentationPressure): {"XFSFragmentationNormal", "XFS mounts have sufficient contiguous free-space extents"},
		// Phase 3 self-healing latch→condition surface.
		nodecond.GPURowRemapPending: {"GPURowRemapHealthy", "no NVIDIA GPU ECC row-remap pending reboot"},
	}
	conds := e.node(t).Status.Conditions
	if len(conds) != len(want) {
		t.Fatalf("got %d conditions, want %d", len(conds), len(want))
	}
	for typ, wantRM := range want {
		c := e.cond(t, typ)
		if c.Status != corev1.ConditionFalse || c.Reason != wantRM[0] || c.Message != wantRM[1] {
			t.Errorf("%s = {%s %q %q}, want {False %s %q}",
				typ, c.Status, c.Reason, c.Message, wantRM[0], wantRM[1])
		}
	}
}

// TestLatchSetsConditionTrue: a state-<key> file flips its condition
// to True with the problem reason and the check-watchdog-state.sh
// message; removing it flips back to the default.
func TestLatchSetsConditionTrue(t *testing.T) {
	e := fixture(t)
	e.writeFile("state-cilium-agent-down", "1700000001\n")
	e.writeFile("state-dns-resolv-stale", "")
	e.cycle()

	c := e.cond(t, "CiliumAgentDown")
	if c.Status != corev1.ConditionTrue || c.Reason != "CiliumAgentDownDetected" {
		t.Fatalf("CiliumAgentDown = {%s %s}, want True/CiliumAgentDownDetected", c.Status, c.Reason)
	}
	if c.Message != "watchdog state cilium-agent-down active since 1700000001" {
		t.Fatalf("unexpected message %q", c.Message)
	}
	// Empty latch content → "unknown" (shell `|| echo unknown`).
	if m := e.cond(t, "DnsResolvStale").Message; m != "watchdog state dns-resolv-stale active since unknown" {
		t.Fatalf("unexpected message %q", m)
	}
	if got := e.gauge("CiliumAgentDown", "CiliumAgentDownDetected"); got != 1 {
		t.Fatalf("problem_gauge = %v, want 1", got)
	}
	if got := e.gauge("NodeOverloaded", "NodeOverloadedDetected"); got != 0 {
		t.Fatalf("problem_gauge = %v, want 0", got)
	}

	if err := os.Remove(filepath.Join(e.dir, "state-cilium-agent-down")); err != nil {
		t.Fatal(err)
	}
	e.cycle()
	c = e.cond(t, "CiliumAgentDown")
	if c.Status != corev1.ConditionFalse || c.Reason != "CiliumAgentUp" {
		t.Fatalf("cleared CiliumAgentDown = {%s %s}, want False/CiliumAgentUp", c.Status, c.Reason)
	}
	if got := e.gauge("CiliumAgentDown", "CiliumAgentDownDetected"); got != 0 {
		t.Fatalf("problem_gauge after clear = %v, want 0", got)
	}
}

// TestClockSlabPMTULatchConditions: the three leak-pressure state-* latches each
// flip their permanent NodeCondition to True with the problem
// reason — clock-unsync (nethealth H1), kernel-slab-leak
// (workerhygiene kernel-slab-leak), nebula-pmtu-blackhole (nethealth overlay-mtu-guard).
func TestClockSlabPMTULatchConditions(t *testing.T) {
	e := fixture(t)
	e.writeFile("state-clock-unsync", "1700000001\n")
	e.writeFile("state-kernel-slab-leak", "1700000002\n")
	e.writeFile("state-nebula-pmtu-blackhole", "1700000003\n")
	e.cycle()

	for _, tc := range []struct {
		typ    corev1.NodeConditionType
		reason string
	}{
		{"ClockUnsynchronized", "ClockUnsynchronizedDetected"},
		{"KernelSlabLeak", "KernelSlabLeakDetected"},
		{"NebulaPMTUBlackhole", "NebulaPMTUBlackholeDetected"},
	} {
		c := e.cond(t, tc.typ)
		if c.Status != corev1.ConditionTrue || c.Reason != tc.reason {
			t.Errorf("%s = {%s %s}, want True/%s", tc.typ, c.Status, c.Reason, tc.reason)
		}
	}
}

// TestWatchdogStaleProbe is check-watchdog-fresh.sh ported:
// installed marker gates, last-run content (or installed's as
// baseline) strictly older than 1200s → stale. It exercises
// watchdogStale() directly.
func TestWatchdogStaleProbe(t *testing.T) {
	e := fixture(t)

	// No installed marker → never stale, even with an ancient
	// last-run left behind.
	e.writeFile("last-run", strconv.FormatInt(e.now.Unix()-99999, 10))
	if stale, _ := e.r.watchdogStale(); stale {
		t.Fatal("no installed marker: stale = true")
	}

	// installed + fresh last-run → fresh.
	e.writeFile("installed", strconv.FormatInt(e.now.Unix()-3000, 10))
	e.writeFile("last-run", strconv.FormatInt(e.now.Unix()-60, 10))
	if stale, _ := e.r.watchdogStale(); stale {
		t.Fatal("fresh last-run: stale = true")
	}

	// Boundary: the shell uses -gt — age == 1200 is still fresh.
	e.writeFile("last-run", strconv.FormatInt(e.now.Unix()-1200, 10))
	if stale, age := e.r.watchdogStale(); stale || age != 1200 {
		t.Fatalf("age==1200: stale=%v age=%d, want fresh/1200", stale, age)
	}
	e.writeFile("last-run", strconv.FormatInt(e.now.Unix()-1201, 10))
	if stale, age := e.r.watchdogStale(); !stale || age != 1201 {
		t.Fatalf("age==1201: stale=%v age=%d, want stale/1201", stale, age)
	}

	// last-run missing → installed content is the baseline.
	if err := os.Remove(filepath.Join(e.dir, "last-run")); err != nil {
		t.Fatal(err)
	}
	if stale, _ := e.r.watchdogStale(); !stale {
		t.Fatal("installed-only baseline 3000s: want stale")
	}
	e.writeFile("installed", strconv.FormatInt(e.now.Unix()-60, 10))
	if stale, _ := e.r.watchdogStale(); stale {
		t.Fatal("fresh installed baseline: stale = true")
	}

	// Garbage parses to 0 (shell arithmetic parity) → stale; a
	// future timestamp clamps to fresh.
	e.writeFile("last-run", "not-a-number")
	if stale, _ := e.r.watchdogStale(); !stale {
		t.Fatal("garbage last-run: want stale (ts=0)")
	}
	e.writeFile("last-run", strconv.FormatInt(e.now.Unix()+600, 10))
	if stale, age := e.r.watchdogStale(); stale || age != 0 {
		t.Fatalf("future last-run: stale=%v age=%d, want fresh/0", stale, age)
	}
}

// TestHeartbeatFiles: the FIRST cycle seeds installed + last-run
// only when absent — the one-time initialization (BUG-H1). Later
// cycles must NOT refresh last-run: the periodic refresh belongs
// to the hygiene Cycle()s, and a reporter that refreshed its own
// staleness probe could never trip.
func TestHeartbeatFiles(t *testing.T) {
	e := fixture(t)
	e.cycle()

	read := func(name string) int64 {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(e.dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return parseEpoch(data)
	}
	installEpoch := read("installed")
	if installEpoch != e.now.Unix() {
		t.Fatalf("installed = %d, want %d", installEpoch, e.now.Unix())
	}
	if got := read("last-run"); got != e.now.Unix() {
		t.Fatalf("last-run = %d, want %d", got, e.now.Unix())
	}

	// A later cycle keeps both files untouched — installed is
	// force:false, and last-run is NOT refreshed by the reporter.
	e.now = e.now.Add(time.Minute)
	e.cycle()
	if got := read("installed"); got != installEpoch {
		t.Fatalf("installed rewritten: %d, want %d", got, installEpoch)
	}
	if got := read("last-run"); got != installEpoch {
		t.Fatalf("last-run refreshed by reporter: %d, want unchanged %d",
			got, installEpoch)
	}
}

// TestHeartbeatKeepsExistingFiles: pre-existing installed/last-run
// (written by the hygiene Cycle before the reporter started) are
// never overwritten — even when they carry the real current epoch.
func TestHeartbeatKeepsExistingFiles(t *testing.T) {
	e := fixture(t)
	e.writeFile("installed", strconv.FormatInt(e.now.Unix()-9000, 10))
	e.writeFile("last-run", strconv.FormatInt(e.now.Unix()-60, 10))
	e.cycle()
	data, err := os.ReadFile(filepath.Join(e.dir, "last-run"))
	if err != nil {
		t.Fatal(err)
	}
	if got := parseEpoch(data); got != e.now.Unix()-60 {
		t.Fatalf("existing last-run overwritten: %d, want %d",
			got, e.now.Unix()-60)
	}
}

// TestWatchdogStaleCondition exercises the stale→fresh condition
// path through full cycles: a stale last-run survives evaluation
// (the reporter never refreshes it, BUG-H1) → True on every cycle;
// a fresh last-run written by the watchdog side clears it to False.
func TestWatchdogStaleCondition(t *testing.T) {
	e := fixture(t)
	e.writeFile("installed", strconv.FormatInt(e.now.Unix()-3000, 10))
	e.writeFile("last-run", strconv.FormatInt(e.now.Unix()-1300, 10))
	e.cycle()
	c := e.cond(t, "WatchdogStale")
	if c.Status != corev1.ConditionTrue || c.Reason != "WatchdogStaleDetected" {
		t.Fatalf("stale: got {%s %s}", c.Status, c.Reason)
	}
	wantMsg := "node-watchdog missed heartbeat 1300s (timer dead or run failed)"
	if c.Message != wantMsg {
		t.Fatalf("message = %q, want %q", c.Message, wantMsg)
	}
	// A second cycle must not mask the staleness — last-run is
	// still the old epoch, so the condition stays True.
	e.now = e.now.Add(5 * time.Minute)
	e.cycle()
	if c := e.cond(t, "WatchdogStale"); c.Status != corev1.ConditionTrue {
		t.Fatalf("stale across cycles: got {%s %s}", c.Status, c.Reason)
	}

	// The watchdog side heartbeats again → next cycle clears.
	e.writeFile("last-run", strconv.FormatInt(e.now.Unix()-60, 10))
	e.cycle()
	c = e.cond(t, "WatchdogStale")
	if c.Status != corev1.ConditionFalse || c.Reason != "WatchdogFresh" {
		t.Fatalf("after watchdog heartbeat: got {%s %s}", c.Status, c.Reason)
	}
}

// TestWatchdogStaleNotRefreshedAcrossCycles is the BUG-H1
// regression: with a last-run older than the staleness threshold,
// ANY number of Cycle() calls must keep reporting
// WatchdogStale=True — the reporter must never refresh the very
// file its probe reads.
func TestWatchdogStaleNotRefreshedAcrossCycles(t *testing.T) {
	e := fixture(t)
	e.r.cfg.StaleThreshold = 600 * time.Second
	e.writeFile("installed", strconv.FormatInt(e.now.Unix()-3000, 10))
	e.writeFile("last-run", strconv.FormatInt(e.now.Unix()-700, 10))
	for i := 0; i < 3; i++ {
		e.cycle()
		if c := e.cond(t, "WatchdogStale"); c.Status != corev1.ConditionTrue {
			t.Fatalf("cycle %d: WatchdogStale = {%s %s}, want True — "+
				"the reporter refreshed last-run", i, c.Status, c.Reason)
		}
	}
	// The file itself must still hold the stale epoch.
	data, err := os.ReadFile(filepath.Join(e.dir, "last-run"))
	if err != nil {
		t.Fatal(err)
	}
	if got := parseEpoch(data); got != e.now.Unix()-700 {
		t.Fatalf("last-run = %d, want the stale %d untouched", got, e.now.Unix()-700)
	}
}

// TestZeroChurn: repeated cycles with unchanged latches must not
// PATCH the node again; a change PATCHes exactly once more. Watchdog
// and NPD conditions now ship in ONE merged patch — the first cycle
// patches once, then a watchdog latch change adds one.
func TestZeroChurn(t *testing.T) {
	e := fixture(t)
	e.cycle()
	if n := e.patches(); n != 1 {
		t.Fatalf("first cycle: %d patches, want 1", n)
	}
	e.cycle()
	e.cycle()
	if n := e.patches(); n != 1 {
		t.Fatalf("unchanged cycles: %d patches, want 1 (zero-churn)", n)
	}
	e.writeFile("state-node-overloaded", "1700000002")
	e.cycle()
	if n := e.patches(); n != 2 {
		t.Fatalf("after latch: %d patches, want 2", n)
	}
	e.cycle()
	if n := e.patches(); n != 2 {
		t.Fatalf("after stable latch: %d patches, want 2", n)
	}
}

// TestSeedFromLiveNode: when the node already carries matching
// conditions (e.g. written before an agent restart), the first cycle
// must not PATCH — restart doesn't churn the API. The seeded shapes
// carry a fresh lastHeartbeatTime: every patch the reporter writes
// includes one, so "matching" includes the stamp.
func TestSeedFromLiveNode(t *testing.T) {
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n1"}}
	for _, d := range conditionDefs {
		node.Status.Conditions = append(node.Status.Conditions, corev1.NodeCondition{
			Type:               d.typ,
			Status:             corev1.ConditionFalse,
			Reason:             d.defaultReason,
			Message:            d.defaultMessage,
			LastHeartbeatTime:  metav1.Now(),
			LastTransitionTime: metav1.Now(),
		})
	}
	node.Status.Conditions = append(node.Status.Conditions,
		corev1.NodeCondition{Type: "KernelDeadlock", Status: corev1.ConditionFalse,
			Reason: "KernelHasNoDeadlock", Message: "kernel has no deadlock",
			LastHeartbeatTime: metav1.Now(), LastTransitionTime: metav1.Now()},
		corev1.NodeCondition{Type: "ReadonlyFilesystem", Status: corev1.ConditionFalse,
			Reason: "FilesystemIsNotReadOnly", Message: "Filesystem is not read-only",
			LastHeartbeatTime: metav1.Now(), LastTransitionTime: metav1.Now()})
	e := fixture(t, node)
	e.cycle()
	if n := e.patches(); n != 0 {
		t.Fatalf("seeded node: %d patches, want 0", n)
	}
}

// TestMessageOnlyNoChurn: a latch whose content changed (new epoch →
// different message) but same Status+Reason does NOT trigger a patch
// — only Status/Reason transitions do.
func TestMessageOnlyNoChurn(t *testing.T) {
	e := fixture(t)
	e.writeFile("state-node-overloaded", "1700000001")
	e.cycle()
	if n := e.patches(); n != 1 {
		t.Fatalf("first cycle: %d patches, want 1 (merged watchdog + npd)", n)
	}
	e.writeFile("state-node-overloaded", "1700000009")
	e.cycle()
	if n := e.patches(); n != 1 {
		t.Fatalf("message-only change: %d patches, want 1", n)
	}
}

// TestKubeErrorsNeverFatal: a failing node GET skips the patch, bumps
// the error counter, and still updates problem_gauge — no panic, and
// the next cycle self-heals.
func TestKubeErrorsNeverFatal(t *testing.T) {
	e := fixture(t)
	var failGets atomic.Bool
	failGets.Store(true)
	e.cs.PrependReactor("get", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
		if failGets.Load() {
			return true, nil, errors.New("apiserver down")
		}
		return false, nil, nil // fall through to the default tracker
	})
	e.writeFile("state-node-overloaded", "1700000001")
	e.cycle() // must not panic
	if got := e.gauge("NodeOverloaded", "NodeOverloadedDetected"); got != 1 {
		t.Fatalf("gauge despite GET error = %v, want 1", got)
	}
	if got := testutil.ToFloat64(e.r.cycles.WithLabelValues("error")); got != 1 {
		t.Fatalf("cycles{error} = %v, want 1", got)
	}
	// Recover → conditions land normally.
	failGets.Store(false)
	e.cycle()
	if c := e.cond(t, "NodeOverloaded"); c.Status != corev1.ConditionTrue {
		t.Fatalf("post-recovery NodeOverloaded = %s, want True", c.Status)
	}
}

// TestTransitionTimes: LastTransitionTime moves only on a status
// flip — a reason-preserving re-patch keeps the original timestamp.
func TestTransitionTimes(t *testing.T) {
	e := fixture(t)
	e.now = time.Unix(1_700_000_000, 0)
	e.writeFile("state-node-overloaded", "1700000001")
	e.cycle()
	ltt1 := e.cond(t, "NodeOverloaded").LastTransitionTime.Time
	if !ltt1.Equal(e.now) {
		t.Fatalf("LTT at flip = %v, want %v", ltt1, e.now)
	}
	lttOther := e.cond(t, "CiliumAgentDown").LastTransitionTime.Time

	// Unlatch at a later time → LTT moves.
	e.now = e.now.Add(2 * time.Minute)
	if err := os.Remove(filepath.Join(e.dir, "state-node-overloaded")); err != nil {
		t.Fatal(err)
	}
	e.cycle()
	if ltt2 := e.cond(t, "NodeOverloaded").LastTransitionTime.Time; !ltt2.Equal(e.now) {
		t.Fatalf("LTT after clear = %v, want %v", ltt2, e.now)
	}
	// The never-touched condition kept its original LTT.
	if ltt := e.cond(t, "CiliumAgentDown").LastTransitionTime.Time; !ltt.Equal(lttOther) {
		t.Fatalf("untouched condition LTT moved: %v -> %v", lttOther, ltt)
	}
}

// TestKubeletRuntimeStallDualLatch: the T15 kubelet watchdog latches
// state-kubelet-healthz-down when the restart budget is exhausted —
// KubeletRuntimeStall must trip on it (the NHC
// k0sworker-remediate-exhausted rule) exactly as on
// state-kubelet-runtime-stall. The primary latch wins the message.
func TestKubeletRuntimeStallDualLatch(t *testing.T) {
	e := fixture(t)
	e.writeFile("state-kubelet-healthz-down", "1700000005\n")
	e.cycle()

	c := e.cond(t, "KubeletRuntimeStall")
	if c.Status != corev1.ConditionTrue || c.Reason != "KubeletRuntimeStallDetected" {
		t.Fatalf("KubeletRuntimeStall = {%s %s}, want True/KubeletRuntimeStallDetected",
			c.Status, c.Reason)
	}
	if c.Message != "watchdog state kubelet-healthz-down active since 1700000005" {
		t.Fatalf("unexpected message %q", c.Message)
	}
	if got := e.gauge("KubeletRuntimeStall", "KubeletRuntimeStallDetected"); got != 1 {
		t.Fatalf("problem_gauge = %v, want 1", got)
	}

	// Both latches → the primary key's message wins (evaluated
	// directly — the zero-churn patch gate keeps the OLD message on
	// the node while Status/Reason stay True/Detected, so the live
	// object can't observe this).
	e.writeFile("state-kubelet-runtime-stall", "1700000001\n")
	for _, ev := range e.r.evalConditions() {
		if ev.def.typ == "KubeletRuntimeStall" &&
			ev.message != "watchdog state kubelet-runtime-stall active since 1700000001" {
			t.Fatalf("primary latch lost the eval message: %q", ev.message)
		}
	}
	e.cycle()

	// Secondary latch removed but primary still latched → stays True;
	// removing both flips back to the default.
	if err := os.Remove(filepath.Join(e.dir, "state-kubelet-healthz-down")); err != nil {
		t.Fatal(err)
	}
	e.cycle()
	if c := e.cond(t, "KubeletRuntimeStall"); c.Status != corev1.ConditionTrue {
		t.Fatalf("cleared alt latch: KubeletRuntimeStall = %s, want True", c.Status)
	}
	if err := os.Remove(filepath.Join(e.dir, "state-kubelet-runtime-stall")); err != nil {
		t.Fatal(err)
	}
	e.cycle()
	c = e.cond(t, "KubeletRuntimeStall")
	if c.Status != corev1.ConditionFalse || c.Reason != "KubeletRuntimeOk" {
		t.Fatalf("all latches cleared: KubeletRuntimeStall = {%s %s}, want False/KubeletRuntimeOk",
			c.Status, c.Reason)
	}
}

// TestKubeletRuntimeStallA4Latches is the BUG-H4 pairing: the A4
// probes' latches — a frozen PLEG (state-kubelet-syncloop-down) and
// a hung containerd socket (state-containerd-sock-down) — are
// runtime stalls even though :10250 /healthz still answers; both
// must fire KubeletRuntimeStall.
func TestKubeletRuntimeStallA4Latches(t *testing.T) {
	for _, latch := range []string{
		"state-kubelet-syncloop-down",
		"state-containerd-sock-down",
	} {
		t.Run(latch, func(t *testing.T) {
			e := fixture(t)
			e.writeFile(latch, "1700000005\n")
			e.cycle()
			c := e.cond(t, "KubeletRuntimeStall")
			if c.Status != corev1.ConditionTrue || c.Reason != "KubeletRuntimeStallDetected" {
				t.Fatalf("%s latch: KubeletRuntimeStall = {%s %s}, want True/KubeletRuntimeStallDetected",
					latch, c.Status, c.Reason)
			}
			if got := e.gauge("KubeletRuntimeStall", "KubeletRuntimeStallDetected"); got != 1 {
				t.Fatalf("problem_gauge = %v, want 1", got)
			}
		})
	}
}

// TestInfraLatchConditions: every infra latch maps 1:1 to its
// permanent NodeCondition — the NHC→SNR chain and the
// problem_gauge series cover the full latch set.
func TestInfraLatchConditions(t *testing.T) {
	for latch, typ := range map[string]string{
		"state-nebula-isolated":         "NebulaIsolated",
		"state-nebula-degraded":         "NebulaDegraded",
		"state-cilium-envoy-down":       "CiliumEnvoyDown",
		"state-cilium-ipam-exhausted":   "CiliumIPAMExhausted",
		"state-cilium-bpf-map-pressure": "CiliumBPFMapPressure",
		"state-spegel-mirror-degraded":  "SpegelMirrorDegraded",
		"state-calico-veth-leak":        "CalicoVethLeak",
		"state-calico-felix-down":       "CalicoFelixDown",
		"state-fail2ban-down":           "Fail2banDown",
		"state-conntrack-pressure":      "ConntrackPressure",
		"state-kernel-keys-pressure":    "KernelKeysPressure",
		"state-cp-cert-reload-stale":    "ControlPlaneCertReloadStale",
		"state-psi-memory-thrash":       "MemoryPSIThrashing",
	} {
		t.Run(latch, func(t *testing.T) {
			e := fixture(t)
			e.writeFile(latch, "1700000005\n")
			e.cycle()
			c := e.cond(t, corev1.NodeConditionType(typ))
			if c.Status != corev1.ConditionTrue {
				t.Fatalf("latch %s: %s = {%s %s %q}, want True",
					latch, typ, c.Status, c.Reason, c.Message)
			}
			if want := "watchdog state " + strings.TrimPrefix(latch, "state-") +
				" active since 1700000005"; c.Message != want {
				t.Fatalf("message = %q, want %q", c.Message, want)
			}
		})
	}
}

// TestJournalUnreadableLatchSetsCondition: the journalwatch
// blindness latch (state-journal-unreadable, written by the hygiene
// subsystems' shared tracker) flips the agent-added
// JournaldUnreadable condition True and drops problem_gauge — the
// nodereporter-visible half of "journal checks are blind".
func TestJournalUnreadableLatchSetsCondition(t *testing.T) {
	e := fixture(t)
	e.writeFile("state-journal-unreadable", "1700000003\n")
	e.cycle()

	c := e.cond(t, "JournaldUnreadable")
	if c.Status != corev1.ConditionTrue || c.Reason != "JournaldUnreadableDetected" {
		t.Fatalf("JournaldUnreadable = {%s %s}, want True/JournaldUnreadableDetected",
			c.Status, c.Reason)
	}
	if c.Message != "watchdog state journal-unreadable active since 1700000003" {
		t.Fatalf("unexpected message %q", c.Message)
	}
	if got := e.gauge("JournaldUnreadable", "JournaldUnreadableDetected"); got != 1 {
		t.Fatalf("problem_gauge = %v, want 1", got)
	}

	if err := os.Remove(filepath.Join(e.dir, "state-journal-unreadable")); err != nil {
		t.Fatal(err)
	}
	e.cycle()
	c = e.cond(t, "JournaldUnreadable")
	if c.Status != corev1.ConditionFalse || c.Reason != "JournaldReadable" {
		t.Fatalf("cleared JournaldUnreadable = {%s %s}, want False/JournaldReadable",
			c.Status, c.Reason)
	}
}

// TestHeartbeatRefreshPatchesStaleConditions: Tier 0 delta heartbeat
// refreshes lastHeartbeatTime ONLY on WatchdogStale and active Status==True
// conditions once per HeartbeatInterval, leaving healthy Status==False
// conditions untouched (zero unnecessary Node.status patch bloat).
func TestHeartbeatRefreshPatchesStaleConditions(t *testing.T) {
	e := fixture(t)
	e.writeFile("state-kernel-slab-leak", "1700000001")
	e.cycle()
	if n := e.patches(); n != 1 {
		t.Fatalf("first cycle: %d patches, want 1", n)
	}
	initialOverloadedHB := e.cond(t, "NodeOverloaded").LastHeartbeatTime.Time
	// Inside the interval: unchanged set, still zero-churn.
	e.now = e.now.Add(time.Minute)
	e.cycle()
	if n := e.patches(); n != 1 {
		t.Fatalf("inside HeartbeatInterval: %d patches, want 1", n)
	}
	// Past the interval the stamp ages out → one delta heartbeat-only
	// patch covering ONLY WatchdogStale + active True conditions (KernelSlabLeak),
	// leaving healthy False conditions (NodeOverloaded) untouched.
	e.now = e.now.Add(defaultHeartbeatInterval + time.Second)
	lttStaleBefore := e.cond(t, "WatchdogStale").LastTransitionTime
	lttSlabBefore := e.cond(t, "KernelSlabLeak").LastTransitionTime
	e.cycle()
	if n := e.patches(); n != 2 {
		t.Fatalf("heartbeat refresh: %d patches, want 2", n)
	}

	// Inspect the second PATCH payload directly to prove delta-only patching.
	var patchActs []k8stesting.PatchAction
	for _, a := range e.cs.Actions() {
		if pa, ok := a.(k8stesting.PatchAction); ok && pa.GetResource().Resource == "nodes" {
			patchActs = append(patchActs, pa)
		}
	}
	var payload struct {
		Status struct {
			Conditions []corev1.NodeCondition `json:"conditions"`
		} `json:"status"`
	}
	if err := json.Unmarshal(patchActs[1].GetPatch(), &payload); err != nil {
		t.Fatalf("unmarshal delta heartbeat patch: %v", err)
	}
	if len(payload.Status.Conditions) != 2 {
		t.Fatalf("delta heartbeat patched %d conditions, want exactly 2 (WatchdogStale + KernelSlabLeak): %+v",
			len(payload.Status.Conditions), payload.Status.Conditions)
	}

	ws := e.cond(t, "WatchdogStale")
	if ws.Status != corev1.ConditionFalse || ws.Reason != "WatchdogFresh" {
		t.Fatalf("heartbeat patch rewrote WatchdogStale: {%s %s}", ws.Status, ws.Reason)
	}
	if !ws.LastTransitionTime.Time.Equal(lttStaleBefore.Time) {
		t.Fatalf("heartbeat patch moved WatchdogStale LTT: %v -> %v", lttStaleBefore, ws.LastTransitionTime)
	}
	if got := ws.LastHeartbeatTime.Time; !got.Equal(e.now) {
		t.Fatalf("WatchdogStale heartbeat = %v, want refreshed %v", got, e.now)
	}
	slab := e.cond(t, "KernelSlabLeak")
	if slab.Status != corev1.ConditionTrue {
		t.Fatalf("KernelSlabLeak status = %s, want True", slab.Status)
	}
	if !slab.LastTransitionTime.Time.Equal(lttSlabBefore.Time) {
		t.Fatalf("heartbeat patch moved KernelSlabLeak LTT: %v -> %v", lttSlabBefore, slab.LastTransitionTime)
	}
	if got := slab.LastHeartbeatTime.Time; !got.Equal(e.now) {
		t.Fatalf("KernelSlabLeak heartbeat = %v, want refreshed %v", got, e.now)
	}
	if got := e.cond(t, "NodeOverloaded").LastHeartbeatTime.Time; !got.Equal(initialOverloadedHB) {
		t.Fatalf("healthy False condition NodeOverloaded heartbeat changed (%v -> %v), expected delta heartbeat to omit it",
			initialOverloadedHB, got)
	}
	// The refresh re-arms the interval — no churn until it lapses again.
	e.cycle()
	if n := e.patches(); n != 2 {
		t.Fatalf("post-refresh: %d patches, want 2", n)
	}
}

// TestCycleDeadlineAbortsWedgedSync is the 2026-11-06 wedge
// regression: runCycle wraps Cycle in CycleTimeout, so a ctx-aware
// call that hangs forever aborts the cycle instead of freezing the
// reporter with subsystem_up pinned at 1. The journalFetch seam
// plays the wedge — like the real journald/kube paths it only
// releases on ctx cancel.
func TestCycleDeadlineAbortsWedgedSync(t *testing.T) {
	e := fixture(t)
	e.r.cfg.CycleTimeout = 150 * time.Millisecond
	e.r.cfg.journalFetch = func(ctx context.Context, _ ...string) (string, error) {
		<-ctx.Done() // the wedged fetch — a cancelled ctx is the only release
		return "", ctx.Err()
	}
	start := time.Now()
	e.r.runCycle(context.Background())
	if d := time.Since(start); d >= 3*time.Second {
		t.Fatalf("runCycle blocked %v — the deadline did not interrupt the wedge", d)
	}
	if got := testutil.ToFloat64(e.r.cycles.WithLabelValues("error")); got != 1 {
		t.Fatalf("cycles{error} = %v, want 1 (aborted cycle counts as error)", got)
	}
}

// TestConditionsSyncBeforeMonitorWedge is the 2026-11-07 gap: a Cycle
// wedged inside a monitor step must not starve the condition sync —
// syncConditions runs before the monitors, so a zombie True left by
// a dead reporter reconciles to False even though the same Cycle
// never reaches its end. The journalFetch seam blocks on a channel
// the Cycle never escapes (not ctx-aware — the class of wedge the
// CycleTimeout can't preempt); the condition patch must land first.
func TestConditionsSyncBeforeMonitorWedge(t *testing.T) {
	old := metav1.NewTime(time.Now().Add(-20 * time.Minute))
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "n1"},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{
			Type:               "KubeletPLEGUnhealthy",
			Status:             corev1.ConditionTrue,
			Reason:             "KubeletPLEGUnhealthyDetected",
			Message:            "watchdog state kubelet-pleg-unhealthy active since 1700000001",
			LastHeartbeatTime:  old,
			LastTransitionTime: old,
		}}}}
	e := fixture(t, node)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	e.r.cfg.journalFetch = func(context.Context, ...string) (string, error) {
		<-release // hard wedge — ignores ctx entirely
		return "", nil
	}
	go e.cycle()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if e.cond(t, "KubeletPLEGUnhealthy").Status == corev1.ConditionFalse {
			return // reconciled ahead of the wedge — pass
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("zombie condition never reconciled — monitor wedge starved syncConditions")
}

// --- Name + EnterLatch + Run contracts ---

func TestNameIdentifiesReporter(t *testing.T) {
	if got := fixture(t).r.Name(); got != "nodereporter" {
		t.Fatalf("Name()=%q want nodereporter", got)
	}
}

func TestEnterLatchWritesStateFile(t *testing.T) {
	e := fixture(t)
	npdSink{e.r}.EnterLatch("test-kernel-lockup", "evidence=1")
	data, err := os.ReadFile(filepath.Join(e.dir, "state-test-kernel-lockup"))
	if err != nil {
		t.Fatalf("latch state file missing: %v", err)
	}
	// The latch file carries the entry epoch (not the evidence — that
	// goes to the watchdog log).
	if _, err := fmt.Sscanf(strings.TrimSpace(string(data)), "%d", new(int64)); err != nil {
		t.Fatalf("state file content=%q want epoch", data)
	}
}

func TestRunSyncsOnceThenReturnsOnCancelledContext(t *testing.T) {
	e := fixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cycle.Run executes one cycle, then sees ctx done
	e.r.Run(ctx)
	if got := e.cs.Actions(); len(got) == 0 {
		// One cycle ran — syncConditions should have issued at least
		// a node GET (actions are recorded even for reads).
		t.Fatal("Run must execute one cycle before honouring cancellation")
	}
}

// TestFirstLatchAltKeys: the primary latch wins on the message,
// empty keys are skipped, and altStateKeys are the fallback order.
func TestFirstLatchAltKeys(t *testing.T) {
	e := fixture(t)
	e.writeFile("state-primary", "1700000001\n")
	e.writeFile("state-alt-b", "1700000002\n")

	key, since, ok := e.r.firstLatchIdx(nil, "primary", []string{"alt-a", "alt-b"})
	if !ok || key != "primary" || since != "1700000001" {
		t.Fatalf("firstLatchIdx=%q,%q,%v want primary,1700000001,true", key, since, ok)
	}

	// Primary gone → the first PRESENT alt wins ("alt-a" absent).
	if err := os.Remove(filepath.Join(e.dir, "state-primary")); err != nil {
		t.Fatal(err)
	}
	key, since, ok = e.r.firstLatchIdx(nil, "primary", []string{"alt-a", "alt-b"})
	if !ok || key != "alt-b" || since != "1700000002" {
		t.Fatalf("alt fallback=%q,%q,%v want alt-b,1700000002,true", key, since, ok)
	}

	// Nothing present → not ok.
	if err := os.Remove(filepath.Join(e.dir, "state-alt-b")); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := e.r.firstLatchIdx(nil, "primary", []string{"alt-a", "alt-b"}); ok {
		t.Fatal("firstLatchIdx reported a latch with no state files")
	}

	// Empty keys never match — a def with an empty primary and empty
	// alts evaluates false without touching the state dir.
	if _, _, ok := e.r.firstLatchIdx(nil, "", []string{"", ""}); ok {
		t.Fatal("empty keys matched")
	}
}

// TestReadDirFailureKeepsActiveCondition: a transient ReadDir
// failure is "no snapshot", not "nothing active" — latchIndex
// returns nil and firstLatchIdx falls back to per-key probes, so an
// ACTIVE latch keeps its condition True (the empty-map bug cleared
// live NodeConditions for a cycle). An x-only state dir fails
// os.ReadDir while per-file reads still traverse.
func TestReadDirFailureKeepsActiveCondition(t *testing.T) {
	e := fixture(t)
	e.writeFile("state-"+latchdefs.LatchNodeOverloaded, "1700000001\n")
	if err := os.Chmod(e.dir, 0o111); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(e.dir, 0o755) })
	found := false
	for _, ce := range e.r.evalConditions() {
		if ce.def.stateKey == latchdefs.LatchNodeOverloaded {
			found = true
			if ce.status != corev1.ConditionTrue {
				t.Fatalf("%s status=%v want True — ReadDir failure cleared an active condition",
					ce.def.typ, ce.status)
			}
		}
	}
	if !found {
		t.Fatal("no condition def probes " + latchdefs.LatchNodeOverloaded)
	}
}

// TestStateFileSinceContentRules: empty latch content reports the
// shell-parity "unknown" instead of an empty since.
func TestStateFileSinceContentRules(t *testing.T) {
	e := fixture(t)
	if _, ok := e.r.stateFileSince("nope"); ok {
		t.Fatal("missing state file reported present")
	}
	e.writeFile("state-empty", "\n")
	since, ok := e.r.stateFileSince("empty")
	if !ok || since != "unknown" {
		t.Fatalf("empty content since=%q ok=%v want unknown,true", since, ok)
	}
	e.writeFile("state-full", "1700000009\n")
	since, ok = e.r.stateFileSince("full")
	if !ok || since != "1700000009" {
		t.Fatalf("content since=%q ok=%v want 1700000009,true", since, ok)
	}
}

// TestCycleSurvivesBrokenSources: heartbeat-init, condition-sync and
// log-sync failures are logged into the cycle bookkeeping — the
// cycle completes and never panics; a sick monitor cannot starve the
// latch→condition critical path.
func TestCycleSurvivesBrokenSources(t *testing.T) {
	e := fixture(t)
	blocker := filepath.Join(e.root, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// State dir AND log file under regular files — heartbeat init and
	// both syncs fail inside this one cycle.
	e.r.cfg.WatchdogStateDir = filepath.Join(blocker, "wd")
	e.r.cfg.WatchdogLogFile = filepath.Join(blocker, "log")
	e.cycle() // must not panic

	if got := testutil.ToFloat64(e.r.cycles.WithLabelValues("started")); got != 1 {
		t.Fatalf("started cycles=%v want 1", got)
	}
}

// TestReadTailBytesUnreadableFile: an openable-but-unreadable path
// (a directory) degrades to nil like every other tail failure.
func TestReadTailBytesUnreadableFile(t *testing.T) {
	dir := t.TempDir()
	if got := readTailBytes(dir, 0, 1024); got != nil {
		t.Fatalf("directory tail = %q, want nil", got)
	}
}

type fakeRAMStateStore struct {
	dir    string
	epochs map[string]int64
}

func (f *fakeRAMStateStore) Path(name string) string {
	return filepath.Join(f.dir, latchdefs.LatchFilePrefix+name)
}

func (f *fakeRAMStateStore) Exists(name string) bool {
	if _, err := os.Stat(f.Path(name)); err == nil {
		return true
	}
	_, ok := f.epochs[name]
	return ok
}

func (f *fakeRAMStateStore) RAMLatches() []string {
	out := make([]string, 0, len(f.epochs))
	for k := range f.epochs {
		out = append(out, k)
	}
	return out
}

func (f *fakeRAMStateStore) Epoch(path string) int64 {
	name := strings.TrimPrefix(filepath.Base(path), latchdefs.LatchFilePrefix)
	return f.epochs[name]
}

func (f *fakeRAMStateStore) Enter(name, _ string) {
	if f.epochs == nil {
		f.epochs = map[string]int64{}
	}
	f.epochs[name] = 1700000999
}

func (f *fakeRAMStateStore) InitHeartbeatFiles() error { return nil }

func (f *fakeRAMStateStore) ReconcileBoot(currentBootID string) hoststate.BootReconcileResult {
	return hoststate.BootReconcileResult{CurrentBootID: currentBootID}
}

func (f *fakeRAMStateStore) IsRebootPending(string) bool { return false }

func (f *fakeRAMStateStore) ClearRebootPending() {}

func (f *fakeRAMStateStore) LatchMeta(string) string { return "" }

func TestRAMEpochsLatchSetsAndClearsCondition(t *testing.T) {
	e := fixture(t)
	ram := &fakeRAMStateStore{
		dir: e.dir,
		epochs: map[string]int64{
			latchdefs.LatchFilesystemReadonly: 1700000123,
			latchdefs.LatchKubeletHealthzDown: 1700000456, // altStateKey for KubeletRuntimeStall
			latchdefs.LatchKernelKeysPressure: 0,          // held in RAM with epoch 0 -> "unknown"
		},
	}
	e.r.state = ram

	e.cycle()

	fsCond := e.cond(t, corev1.NodeConditionType(nodecond.FilesystemReadOnly))
	if fsCond.Status != corev1.ConditionTrue {
		t.Fatalf("FilesystemReadOnly status=%v want True", fsCond.Status)
	}
	wantFS := "watchdog state filesystem-readonly active since 1700000123"
	if fsCond.Message != wantFS {
		t.Fatalf("FilesystemReadOnly message=%q want %q", fsCond.Message, wantFS)
	}
	if g := e.gauge(nodecond.FilesystemReadOnly, fsCond.Reason); g != 1 {
		t.Fatalf("problem_gauge(FilesystemReadOnly)=%v want 1", g)
	}

	kCond := e.cond(t, corev1.NodeConditionType(nodecond.KubeletRuntimeStall))
	if kCond.Status != corev1.ConditionTrue {
		t.Fatalf("KubeletRuntimeStall (altStateKey) status=%v want True", kCond.Status)
	}
	wantK := "watchdog state kubelet-healthz-down active since 1700000456"
	if kCond.Message != wantK {
		t.Fatalf("KubeletRuntimeStall message=%q want %q", kCond.Message, wantK)
	}

	kkCond := e.cond(t, corev1.NodeConditionType(nodecond.KernelKeysPressure))
	if kkCond.Status != corev1.ConditionTrue {
		t.Fatalf("KernelKeysPressure (epoch 0) status=%v want True", kkCond.Status)
	}
	wantKK := "watchdog state kernel-keys-pressure active since unknown"
	if kkCond.Message != wantKK {
		t.Fatalf("KernelKeysPressure message=%q want %q", kkCond.Message, wantKK)
	}

	// Clearing from RAM flips the conditions back to False and gauge to 0.
	ram.epochs = map[string]int64{}
	e.cycle()

	fsCond = e.cond(t, corev1.NodeConditionType(nodecond.FilesystemReadOnly))
	if fsCond.Status != corev1.ConditionFalse {
		t.Fatalf("FilesystemReadOnly after clear status=%v want False", fsCond.Status)
	}
	if g := e.gauge(nodecond.FilesystemReadOnly, fsCond.Reason); g != 0 {
		t.Fatalf("problem_gauge(FilesystemReadOnly) after clear=%v want 0", g)
	}
	if c := e.cond(t, corev1.NodeConditionType(nodecond.KubeletRuntimeStall)); c.Status != corev1.ConditionFalse {
		t.Fatalf("KubeletRuntimeStall after clear status=%v want False", c.Status)
	}
	if c := e.cond(t, corev1.NodeConditionType(nodecond.KernelKeysPressure)); c.Status != corev1.ConditionFalse {
		t.Fatalf("KernelKeysPressure after clear status=%v want False", c.Status)
	}
}

func TestRAMEpochsLatchSurvivesReadDirFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root — permission bits are not enforced")
	}
	e := fixture(t)
	e.r.state = &fakeRAMStateStore{
		dir: e.dir,
		epochs: map[string]int64{
			latchdefs.LatchFilesystemReadonly: 1700000789,
		},
	}
	if err := os.Chmod(e.dir, 0o111); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(e.dir, 0o755) })

	if idx := e.r.latchIndex(); idx != nil {
		t.Fatalf("latchIndex on 0o111 dir = %v, want nil", idx)
	}
	for _, ce := range e.r.evalConditions() {
		if ce.def.stateKey == latchdefs.LatchFilesystemReadonly {
			if ce.status != corev1.ConditionTrue {
				t.Fatalf("status=%v want True under ReadDir failure", ce.status)
			}
			want := "watchdog state filesystem-readonly active since 1700000789"
			if ce.message != want {
				t.Fatalf("message=%q want %q", ce.message, want)
			}
			return
		}
	}
	t.Fatal("FilesystemReadonly condition def not found")
}

func TestNilStateFallsBackToWatchdogStateDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "state-"+latchdefs.LatchNodeOverloaded),
		[]byte("1700000222\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e := fixture(t)
	r := &Reporter{
		cfg: Config{
			NodeName:         "n1",
			Client:           e.cs,
			WatchdogStateDir: dir,
			WatchdogLogFile:  e.log,
			Clock:            timex.NewCell(func() time.Time { return e.now }),
		},
		problemGauge:   e.r.problemGauge,
		problemCounter: e.r.problemCounter,
		cycles:         e.r.cycles,
		monitors:       e.r.monitors,
		emittedEvts:    map[string]*emittedEvent{},
	}
	// Must not panic when r.state == nil across npdSink.EnterLatch and Cycle.
	npdSink{r}.EnterLatch(latchdefs.LatchKernelSoftLockup, "evidence")
	r.Cycle(context.Background())

	c := e.cond(t, corev1.NodeConditionType(nodecond.NodeOverloaded))
	if c.Status != corev1.ConditionTrue {
		t.Fatalf("NodeOverloaded status=%v want True", c.Status)
	}
	want := "watchdog state node-overloaded active since 1700000222"
	if c.Message != want {
		t.Fatalf("NodeOverloaded message=%q want %q", c.Message, want)
	}
}

func TestStateFileSinceDiskAndRegressionEdges(t *testing.T) {
	e := fixture(t)
	// Non-numeric disk content is preserved verbatim; invalid UTF-8 bytes are scrubbed.
	e.writeFile("state-nonnum", "abc\xffdef\n")
	if got, ok := e.r.stateFileSince("nonnum"); !ok || got != "abcdef" {
		t.Fatalf("non-numeric sanitized since=%q ok=%v want abcdef,true", got, ok)
	}
	// Empty disk file resolves to "unknown" even if ramEpochs would otherwise have an epoch.
	e.writeFile("state-"+latchdefs.LatchDiskPreFail, "\n")
	if got, ok := e.r.stateFileSince(latchdefs.LatchDiskPreFail); !ok || got != "unknown" {
		t.Fatalf("empty disk file since=%q ok=%v want unknown,true", got, ok)
	}
	// A squatting directory (EISDIR, not ErrNotExist) must NOT trigger ramEpochs fallback.
	if err := os.Mkdir(filepath.Join(e.dir, "state-"+latchdefs.LatchFilesystemReadonly), 0o755); err != nil {
		t.Fatal(err)
	}
	e.r.state = &fakeRAMStateStore{
		dir:    e.dir,
		epochs: map[string]int64{latchdefs.LatchFilesystemReadonly: 1700000555},
	}
	if got, ok := e.r.stateFileSince(latchdefs.LatchFilesystemReadonly); ok {
		t.Fatalf("EISDIR squatting dir falsely fell back to ramEpochs: since=%q ok=%v", got, ok)
	}

	// ENOTDIR on both WatchdogStateDir and state.Dir still falls back to ramEpochs.
	blocker := filepath.Join(e.root, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	notDir := filepath.Join(blocker, "wd")
	e.r.cfg.WatchdogStateDir = notDir
	e.r.state = &fakeRAMStateStore{
		dir:    notDir,
		epochs: map[string]int64{latchdefs.LatchFilesystemReadonly: 1700000666},
	}
	if got, ok := e.r.stateFileSince(latchdefs.LatchFilesystemReadonly); !ok || got != "1700000666" {
		t.Fatalf("ENOTDIR fallback since=%q ok=%v want 1700000666,true", got, ok)
	}

	// EACCES (chmod 0o000) on state dir still falls back to ramEpochs when non-root.
	if os.Geteuid() != 0 {
		permDir := filepath.Join(e.root, "perm0000")
		if err := os.MkdirAll(permDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(permDir, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(permDir, 0o755) })
		e.r.cfg.WatchdogStateDir = permDir
		e.r.state = &fakeRAMStateStore{
			dir:    permDir,
			epochs: map[string]int64{latchdefs.LatchFilesystemReadonly: 1700000777},
		}
		if got, ok := e.r.stateFileSince(latchdefs.LatchFilesystemReadonly); !ok || got != "1700000777" {
			t.Fatalf("EACCES fallback since=%q ok=%v want 1700000777,true", got, ok)
		}
	}

	// Verify stateFileSinceFallbackErr includes syscall.EIO (without breaking EISDIR exclusion).
	if !shouldFallbackToRAMState(syscall.EIO) {
		t.Fatal("syscall.EIO must fall back to Store.Exists")
	}
	if shouldFallbackToRAMState(syscall.EISDIR) {
		t.Fatal("syscall.EISDIR squatting dir must NOT fall back to Store.Exists")
	}
}

func TestCSIVolumeReadOnlyLogRuleEmitsWarningEvent(t *testing.T) {
	e := fixture(t)
	e.cycle()
	line := e.now.Format(time.RFC3339) + " " + latchdefs.LogPrefixCSIVolumeReadOnly +
		" pod_uid=pod-123 pv=pvc-456 fstype=ext4 mount=/var/lib/k0s/kubelet/pods/pod-123/volumes/kubernetes.io~csi/pvc-456/mount\n"
	if err := os.WriteFile(e.log, []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	e.cycle()

	evs, err := e.cs.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range evs.Items {
		if ev.Reason == latchdefs.ReasonCSIVolumeReadOnly && ev.Type == corev1.EventTypeWarning &&
			strings.Contains(ev.Note, "pvc-456") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected Warning Event with Reason=%s, got %+v", latchdefs.ReasonCSIVolumeReadOnly, evs.Items)
	}
	if e.cond(t, "FilesystemReadOnly").Status != corev1.ConditionFalse {
		t.Fatalf("FilesystemReadOnly unexpectedly latched True on isolated CSI PVC event")
	}
}

type spyBootStateStore struct {
	*fakeRAMStateStore
	reconcileCalls int
	initErr        error
}

func (s *spyBootStateStore) InitHeartbeatFiles() error { return s.initErr }

func (s *spyBootStateStore) ReconcileBoot(currentBootID string) hoststate.BootReconcileResult {
	s.reconcileCalls++
	return hoststate.BootReconcileResult{CurrentBootID: currentBootID}
}

func TestLatchIndexReadsRAMLatchesAndBootReconcileDedupsPerBootID(t *testing.T) {
	e := fixture(t)
	bootDir := filepath.Join(e.dir, "proc", "sys", "kernel", "random")
	if err := os.MkdirAll(bootDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bootDir, "boot_id"), []byte("boot-uuid-1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.r.cfg.ProcRoot = filepath.Join(e.dir, "proc")

	const customRAMLatch = "custom-ram-only-latch"
	spy := &spyBootStateStore{
		fakeRAMStateStore: &fakeRAMStateStore{
			dir: e.dir,
			epochs: map[string]int64{
				latchdefs.LatchFilesystemReadonly: 1700000100,
				customRAMLatch:                    1700000200,
			},
		},
		initErr: errors.New("read-only filesystem"),
	}
	e.r.state = spy

	e.cycle()
	e.cycle()
	if spy.reconcileCalls != 1 {
		t.Fatalf("reconcileCalls = %d with persistent InitHeartbeatFiles error, want 1 per bootID", spy.reconcileCalls)
	}

	// Once InitHeartbeatFiles succeeds, bootReconciled becomes true cleanly.
	spy.initErr = nil
	e.cycle()
	if spy.reconcileCalls != 2 {
		t.Fatalf("reconcileCalls after InitHeartbeatFiles recovery = %d, want 2", spy.reconcileCalls)
	}
	e.cycle()
	if spy.reconcileCalls != 2 {
		t.Fatalf("reconcileCalls after bootReconciled=true = %d, want 2", spy.reconcileCalls)
	}

	idx := e.r.latchIndex()
	if !idx[customRAMLatch] {
		t.Fatalf("latchIndex missing RAM latch %q from RAMLatches()", customRAMLatch)
	}
}
