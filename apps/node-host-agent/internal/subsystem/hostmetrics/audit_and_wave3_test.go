// audit_and_wave3_test.go — regression tests for Wave 1 hostmetrics audit fixes
// (LocalPV shared cross-PVC budget & ctx cancellation, SecureBoot .efi.signed
// and -rcN kernel reboot ranking, duplicate Prometheus metric dedup,
// host_writes HoldLocalAction, seccomp JSON caching, standalone 60s TCP cache,
// cpu-delivered probe stop) and Wave 3 checks (cgroup v2 kubepods memory.min
// overcommit, fs.epoll.max_user_watches & user.max_user_namespaces audit).
package hostmetrics

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestLocalPVSharedBudgetAndCtxCancel(t *testing.T) {
	cfg, _ := fixture(t)
	root := t.TempDir()
	cfg.OpenEBSLocalDir = root
	cfg.localPVTotalBudget = 8 // shared cross-PVC budget across all PVCs

	for _, pvc := range []string{"pvc-001", "pvc-002", "pvc-003"} {
		dir := filepath.Join(root, pvc)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for i := range 6 {
			testutil.WriteFile(t, filepath.Join(dir, fmt.Sprintf("f%d.bin", i)), "0123456789")
		}
	}

	c := New(cfg)
	got := c.walkLocalPVDirsCtx(context.Background(), nil)
	// With budget=8 and 6 files + 1 dir = 7 entries per PVC, pvc-003 cannot be
	// walked once the shared cross-PVC budget is exhausted.
	if len(got) >= 3 {
		t.Fatalf("shared cross-PVC budget did not cap walks: got %d PVCs (%v), want < 3", len(got), got)
	}

	// Verify cursor rotation prevents permanent starvation of later PVCs (#3..#5).
	pvcRoot2 := t.TempDir()
	cfg2, _ := fixture(t)
	cfg2.OpenEBSLocalDir = pvcRoot2
	cfg2.localPVTotalBudget = 8
	allPVCs := []string{"pvc-001", "pvc-002", "pvc-003", "pvc-004", "pvc-005"}
	for _, pvc := range allPVCs {
		dir := filepath.Join(pvcRoot2, pvc)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for i := range 6 {
			testutil.WriteFile(t, filepath.Join(dir, fmt.Sprintf("f%d.bin", i)), "0123456789")
		}
	}
	c2 := New(cfg2)
	seen := map[string]bool{}
	for range 5 {
		for k := range c2.walkLocalPVDirsCtx(context.Background(), nil) {
			seen[k] = true
		}
	}
	for _, pvc := range allPVCs {
		if !seen[pvc] {
			t.Fatalf("PVC %s was permanently starved across 5 rotating scans: seen=%v", pvc, seen)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if res := c.walkLocalPVDirsCtx(ctx, nil); res != nil {
		t.Fatalf("cancelled ctx returned %v, want nil", res)
	}
}

func TestKernelRebootSecureBootAndRC(t *testing.T) {
	// Version comparator: -rcN strictly < release, numeric rc order.
	cases := []struct {
		a, b string
		want int
	}{
		{"6.8.0-rc1", "6.8.0", -1},
		{"6.8.0", "6.8.0-rc1", 1},
		{"6.8.0-rc2", "6.8.0-rc10", -1},
		{"6.8.0-rc1", "6.8.0-1-generic", -1},
		{"6.8.0-163-generic", "6.8.0-163-generic", 0},
	}
	for _, tc := range cases {
		if got := compareKernelVersions(tc.a, tc.b); got != tc.want {
			t.Fatalf("compareKernelVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}

	// SecureBoot .efi.signed, .bak, and .dpkg-* artifacts must NOT false-positive.
	root := t.TempDir()
	boot := filepath.Join(root, "boot")
	if err := os.MkdirAll(boot, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"vmlinuz-6.8.0-163-generic",
		"vmlinuz-6.8.0-163-generic.efi.signed",
		"vmlinuz-6.9.0-1-generic.bak",
		"vmlinuz-6.9.0-2-generic.dpkg-tmp",
		"vmlinuz-6.9.0-3-generic.dpkg-old",
		"vmlinuz-6.8.0-rc1",
	} {
		testutil.WriteFile(t, filepath.Join(boot, name), "k")
	}

	c := &Collector{cfg: Config{
		NodeName:        "n1",
		BootDir:         boot,
		KernelReleaseFn: func() (string, error) { return "6.8.0-163-generic", nil },
	}}
	c.cfg.HostRoot = root
	if c.kernelRebootPending() {
		t.Fatal("SecureBoot .efi.signed / .bak / .dpkg-* caused false reboot pending")
	}

	// Running -rc1 while release 6.8.0 is installed -> pending reboot.
	bootRC := filepath.Join(t.TempDir(), "boot")
	if err := os.MkdirAll(bootRC, 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(bootRC, "vmlinuz-6.8.0-rc1"), "k")
	testutil.WriteFile(t, filepath.Join(bootRC, "vmlinuz-6.8.0.efi.signed"), "k")
	cRC := &Collector{cfg: Config{
		NodeName:        "n1",
		BootDir:         bootRC,
		KernelReleaseFn: func() (string, error) { return "6.8.0-rc1", nil },
	}}
	cRC.cfg.HostRoot = t.TempDir()
	if !cRC.kernelRebootPending() {
		t.Fatal("expected reboot pending when running 6.8.0-rc1 and 6.8.0.efi.signed is installed")
	}
}

func TestDuplicateTargetsDoNotBreakGather(t *testing.T) {
	cfg, _ := fixture(t)
	cgRoot := cfg.CgroupRoot
	testutil.WriteFile(t, filepath.Join(cgRoot, "system.slice", "k0sworker.service", "pids.current"), "10\n")
	testutil.WriteFile(t, filepath.Join(cgRoot, "system.slice", "k0sworker.service", "pids.max"), "100\n")
	testutil.WriteFile(t, filepath.Join(cgRoot, "system.slice", "k0sworker.service", "memory.events"), "high 1\noom_kill 0\noom_group_kill 0\n")
	testutil.WriteFile(t, filepath.Join(cgRoot, "kubepods.slice", "memory.events"), "high 2\noom_kill 1\noom_group_kill 0\n")

	cfg.EgressRelays = []string{"1.1.1.1", "1.1.1.1"}
	cfg.FilesystemTargets = []string{"/mnt/a", "/mnt/a"}
	cfg.FSBytesTargets = []string{"/mnt/a", "/mnt/a"}
	cfg.CgroupPidsSlices = []string{"system.slice/k0sworker.service", "system.slice/k0sworker.service"}
	cfg.CgroupMemUnits = []string{"k0sworker.service", "k0sworker.service", "kubepods.slice"}
	cfg.statfsFn = func(_ string, st *unix.Statfs_t) error {
		st.Blocks = 100
		st.Bavail = 50
		st.Files = 100
		st.Ffree = 50
		return nil
	}

	c := New(cfg)
	reg := prometheus.NewRegistry()
	if err := c.Register(reg); err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Gather(); err != nil {
		t.Fatalf("Gather failed on duplicate configured targets: %v", err)
	}
}

func TestHostWritesRespectHoldLocalAction(t *testing.T) {
	cfg, _ := fixture(t)
	fc, cell := newFakeClock(time.Unix(1760000000, 0))
	cfg.Clock = cell
	cfg.ConntrackHashsizeGrowEnabled = true
	cfg.aioNrFile = filepath.Join(cfg.ProcRoot, "sys", "fs", "aio-nr")
	cfg.aioMaxFile = filepath.Join(cfg.ProcRoot, "sys", "fs", "aio-max-nr")
	cfg.MeminfoFile = filepath.Join(cfg.ProcRoot, "meminfo")
	cfg.applyDefaults()
	cfg.HostRoot = "/"

	testutil.WriteFile(t, cfg.ClocksourceCurrentFile, "hpet\n")
	testutil.WriteFile(t, cfg.ClocksourceAvailableFile, "kvm-clock hpet\n")
	testutil.WriteFile(t, cfg.aioNrFile, "900\n")
	testutil.WriteFile(t, cfg.aioMaxFile, "1000\n")
	testutil.WriteFile(t, cfg.ConntrackMaxFile, "65536\n")
	testutil.WriteFile(t, cfg.ConntrackHashsizeFile, "1024\n")
	testutil.WriteFile(t, cfg.ConntrackBucketsFile, "1024\n")
	testutil.WriteFile(t, cfg.MeminfoFile, "MemTotal:       16777216 kB\n")

	held := true
	cfg.Coord = &nodecoord.Coord{
		Now: fc.Now,
		GetAnnos: func(context.Context) (map[string]string, error) {
			if held {
				return map[string]string{nodecond.KuredLockAnno: `{"nodeID":"node-a"}`}, nil
			}
			return map[string]string{}, nil
		},
	}

	c := New(cfg)
	c.reconcileHostWritesCtx(context.Background())

	if got := strings.TrimSpace(testutil.ReadFile(t, cfg.ClocksourceCurrentFile)); got != "hpet" {
		t.Fatalf("clocksource mutated to %q despite HoldLocalAction", got)
	}
	if got := strings.TrimSpace(testutil.ReadFile(t, cfg.aioMaxFile)); got != "1000" {
		t.Fatalf("aio-max-nr mutated to %q despite HoldLocalAction", got)
	}
	if got := strings.TrimSpace(testutil.ReadFile(t, cfg.ConntrackHashsizeFile)); got != "1024" {
		t.Fatalf("conntrack hashsize mutated to %q despite HoldLocalAction", got)
	}

	// Release hold -> writes proceed immediately (cooldowns were NOT burned).
	held = false
	fc.Advance(nodecoord.CacheTTL + time.Second)
	c.reconcileHostWritesCtx(context.Background())

	if got := strings.TrimSpace(testutil.ReadFile(t, cfg.ClocksourceCurrentFile)); got != "kvm-clock" {
		t.Fatalf("clocksource=%q after hold release, want kvm-clock", got)
	}
	if got := strings.TrimSpace(testutil.ReadFile(t, cfg.aioMaxFile)); got != "2000" {
		t.Fatalf("aio-max-nr=%q after hold release, want 2000", got)
	}
	if got := strings.TrimSpace(testutil.ReadFile(t, cfg.ConntrackHashsizeFile)); got != "16384" {
		t.Fatalf("conntrack hashsize=%q after hold release, want 16384", got)
	}
}

func TestSeccompProfileValidationCachedByStatKey(t *testing.T) {
	cfg, _ := fixture(t)
	secRoot := filepath.Join(t.TempDir(), "seccomp")
	profPath := filepath.Join(secRoot, "profiles", "app.json")
	testutil.WriteFile(t, profPath, `{"defaultAction":"SCMP_ACT_ERRNO"}`)
	cfg.SeccompRootDirs = []string{secRoot}

	c := New(cfg)
	v, ok := metricValue(t, c, "node_host_agent_localhost_profile_missing",
		map[string]string{"node": "node-a", "kind": "seccomp", "profile": "profiles/app.json"})
	if !ok || v != 0 {
		t.Fatalf("initial seccomp metric = (%v, %v), want (0, true)", v, ok)
	}
	c.secProf.mu.Lock()
	cachedCount := len(c.secProf.seccompValid)
	c.secProf.mu.Unlock()
	if cachedCount != 1 {
		t.Fatalf("seccompValid cache entries = %d, want 1", cachedCount)
	}

	// Corrupt profile with different size -> cache invalidates and reports missing=1.
	testutil.WriteFile(t, profPath, `{"broken": true}`)
	v, ok = metricValue(t, c, "node_host_agent_localhost_profile_missing",
		map[string]string{"node": "node-a", "kind": "seccomp", "profile": "profiles/app.json"})
	if !ok || v != 1 {
		t.Fatalf("corrupted seccomp metric = (%v, %v), want (1, true)", v, ok)
	}
}

func TestStandaloneUses60sTCPCache(t *testing.T) {
	cfg, _ := fixture(t)
	fc, cell := newFakeClock(time.Unix(1760000000, 0))
	cfg.Clock = cell
	cfg.Standalone = true
	cfg.collectCacheTTL = collectSnapshotTTL // production caching enabled

	var calls atomic.Int32
	cfg.TCPCensusFn = func(int) (netlinkx.TCPCensus, error) {
		calls.Add(1)
		return netlinkx.TCPCensus{States: map[uint8]int{1: 42}}, nil
	}

	c := New(cfg)
	outDir := t.TempDir()
	if err := c.WriteTextfile(outDir); err != nil {
		t.Fatal(err)
	}
	fc.Advance(20 * time.Second)
	if err := c.WriteTextfile(outDir); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("TCPCensusFn calls within 60s standalone window = %d, want 1", got)
	}
	fc.Advance(defaultTCPScanInterval)
	if err := c.WriteTextfile(outDir); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("TCPCensusFn calls after 60s window = %d, want 2", got)
	}
}

func TestCPUDeliveredProbeStopsCleanly(t *testing.T) {
	cfg, _ := fixture(t)
	c := New(cfg)
	// Verify cursor rotation prevents permanent starvation of later PVCs (#3..#5).
	pvcRoot2 := t.TempDir()
	cfg2, _ := fixture(t)
	cfg2.OpenEBSLocalDir = pvcRoot2
	cfg2.localPVTotalBudget = 8
	allPVCs := []string{"pvc-001", "pvc-002", "pvc-003", "pvc-004", "pvc-005"}
	for _, pvc := range allPVCs {
		dir := filepath.Join(pvcRoot2, pvc)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for i := range 6 {
			testutil.WriteFile(t, filepath.Join(dir, fmt.Sprintf("f%d.bin", i)), "0123456789")
		}
	}
	c2 := New(cfg2)
	seen := map[string]bool{}
	for range 5 {
		for k := range c2.walkLocalPVDirsCtx(context.Background(), nil) {
			seen[k] = true
		}
	}
	for _, pvc := range allPVCs {
		if !seen[pvc] {
			t.Fatalf("PVC %s was permanently starved across 5 rotating scans: seen=%v", pvc, seen)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, ok := c.measureCPUCtx(ctx); ok {
		t.Fatal("measureCPUCtx with cancelled ctx returned ok=true")
	}
	c.stopCPUProbe()
	if _, ok := c.cpu.rearm(time.Now(), time.Minute); ok {
		t.Fatal("stopped cpuDeliveredProbe must not rearm")
	}
}

func TestKubepodsMemoryMinOvercommitObserveOnly(t *testing.T) {
	cfg, _ := fixture(t)
	cfg.MeminfoFile = filepath.Join(cfg.ProcRoot, "meminfo")
	// MemTotal = 10 GiB (10485760 kB).
	const memTotalBytes = uint64(10) << 30
	testutil.WriteFile(t, cfg.MeminfoFile, fmt.Sprintf("MemTotal: %d kB\n", memTotalBytes/1024))

	// Nested hierarchy with cgroup v2 memory.min propagation:
	// kubepods.slice (max) -> burstable (max) -> podA (4 GiB) -> ctr1 (4 GiB)
	// + podB (3 GiB) -> effective sum = 7 GiB (70%, NOT double-counted as 11 GiB!).
	kp := filepath.Join(cfg.CgroupRoot, "kubepods.slice")
	testutil.WriteFile(t, filepath.Join(kp, "memory.min"), "max\n")
	testutil.WriteFile(t, filepath.Join(kp, "kubepods-burstable.slice", "memory.min"), "max\n")
	testutil.WriteFile(t, filepath.Join(kp, "kubepods-burstable.slice", "podA.slice", "memory.min"),
		fmt.Sprintf("%d\n", uint64(4)<<30))
	testutil.WriteFile(t, filepath.Join(kp, "kubepods-burstable.slice", "podA.slice", "cri-containerd-1.scope", "memory.min"),
		fmt.Sprintf("%d\n", uint64(4)<<30))
	testutil.WriteFile(t, filepath.Join(kp, "kubepods-burstable.slice", "podB.slice", "memory.min"),
		fmt.Sprintf("%d\n", uint64(3)<<30))

	c := New(cfg)
	bytesGot, ok := metricValue(t, c, "node_host_agent_cgroup_kubepods_memory_min_bytes", map[string]string{"node": "node-a"})
	if !ok || uint64(bytesGot) != uint64(7)<<30 {
		t.Fatalf("memory_min_bytes = (%v, %v), want %d (must not double-count pod+container)", bytesGot, ok, uint64(7)<<30)
	}
	ov, ok := metricValue(t, c, "node_host_agent_cgroup_kubepods_memory_min_overcommit", map[string]string{"node": "node-a"})
	if !ok || ov != 0 {
		t.Fatalf("overcommit at 70%% = (%v, %v), want (0, true)", ov, ok)
	}

	// Add podC with 2 GiB -> effective sum = 9 GiB (90% > 80%) -> overcommit=1.
	testutil.WriteFile(t, filepath.Join(kp, "kubepods-burstable.slice", "podC.slice", "memory.min"),
		fmt.Sprintf("%d\n", uint64(2)<<30))
	ratio, ok := metricValue(t, c, "node_host_agent_cgroup_kubepods_memory_min_ratio", map[string]string{"node": "node-a"})
	if !ok || math.Abs(ratio-0.90) > 0.001 {
		t.Fatalf("memory_min_ratio = (%v, %v), want ~0.90", ratio, ok)
	}
	ov, ok = metricValue(t, c, "node_host_agent_cgroup_kubepods_memory_min_overcommit", map[string]string{"node": "node-a"})
	if !ok || ov != 1 {
		t.Fatalf("overcommit at 90%% = (%v, %v), want (1, true)", ov, ok)
	}

	// Linux cgroup v2 parent clamping: kubepods.slice capped at 5 GiB clamps
	// 9 GiB of child pod memory.min down to 5 GiB (50% -> overcommit=0).
	testutil.WriteFile(t, filepath.Join(kp, "memory.min"), fmt.Sprintf("%d\n", uint64(5)<<30))
	bytesGot, ok = metricValue(t, c, "node_host_agent_cgroup_kubepods_memory_min_bytes", map[string]string{"node": "node-a"})
	if !ok || uint64(bytesGot) != uint64(5)<<30 {
		t.Fatalf("parent-capped memory_min_bytes = (%v, %v), want %d", bytesGot, ok, uint64(5)<<30)
	}
	ov, ok = metricValue(t, c, "node_host_agent_cgroup_kubepods_memory_min_overcommit", map[string]string{"node": "node-a"})
	if !ok || ov != 0 {
		t.Fatalf("overcommit with 5GiB kubepods cap = (%v, %v), want (0, true)", ov, ok)
	}

	// kubepods.slice memory.min=0 clamps all descendants to 0 effective protection.
	testutil.WriteFile(t, filepath.Join(kp, "memory.min"), "0\n")
	bytesGot, ok = metricValue(t, c, "node_host_agent_cgroup_kubepods_memory_min_bytes", map[string]string{"node": "node-a"})
	if !ok || uint64(bytesGot) != 0 {
		t.Fatalf("zero-parent memory_min_bytes = (%v, %v), want 0", bytesGot, ok)
	}
}

func TestEpollAndUserNSAuditObserveOnly(t *testing.T) {
	cfg, _ := fixture(t)
	cfg.epollMaxWatchesFile = filepath.Join(t.TempDir(), "max_user_watches")
	cfg.maxUserNSFile = filepath.Join(t.TempDir(), "max_user_namespaces")
	testutil.WriteFile(t, cfg.epollMaxWatchesFile, "100\n")
	testutil.WriteFile(t, cfg.maxUserNSFile, "10\n")

	// Seed 2 PIDs sharing 2 distinct user namespaces, and 1 eventpoll fd with 85 tfd: lines (85% of 100).
	pid1 := filepath.Join(cfg.ProcRoot, "100")
	pid2 := filepath.Join(cfg.ProcRoot, "200")
	if err := os.MkdirAll(filepath.Join(pid1, "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pid1, "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pid1, "fdinfo"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pid2, "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("user:[4026531837]", filepath.Join(pid1, "ns", "user")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("user:[4026532200]", filepath.Join(pid2, "ns", "user")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("anon_inode:[eventpoll]", filepath.Join(pid1, "fd", "7")); err != nil {
		t.Fatal(err)
	}
	var fdinfo strings.Builder
	fdinfo.WriteString("pos:\t0\nflags:\t02000002\n")
	for i := range 85 {
		fmt.Fprintf(&fdinfo, "tfd: %d events: 19 data: 0\n", i+10)
	}
	testutil.WriteFile(t, filepath.Join(pid1, "fdinfo", "7"), fdinfo.String())

	c := New(cfg)
	gotMax, ok := metricValue(t, c, "node_host_agent_epoll_max_user_watches", map[string]string{"node": "node-a"})
	if !ok || gotMax != 100 {
		t.Fatalf("epoll_max_user_watches = (%v, %v), want 100", gotMax, ok)
	}
	gotWatches, ok := metricValue(t, c, "node_host_agent_epoll_watches_max_uid", map[string]string{"node": "node-a"})
	if !ok || gotWatches != 85 {
		t.Fatalf("epoll_watches_max_uid = (%v, %v), want 85", gotWatches, ok)
	}
	gotRatio, ok := metricValue(t, c, "node_host_agent_epoll_watches_used_ratio", map[string]string{"node": "node-a"})
	if !ok || math.Abs(gotRatio-0.85) > 0.001 {
		t.Fatalf("epoll_watches_used_ratio = (%v, %v), want 0.85", gotRatio, ok)
	}
	gotNS, ok := metricValue(t, c, "node_host_agent_user_namespaces_active", map[string]string{"node": "node-a"})
	if !ok || gotNS != 2 {
		t.Fatalf("user_namespaces_active = (%v, %v), want 2", gotNS, ok)
	}
	gotNSRatio, ok := metricValue(t, c, "node_host_agent_user_namespaces_used_ratio", map[string]string{"node": "node-a"})
	if !ok || math.Abs(gotNSRatio-0.20) > 0.001 {
		t.Fatalf("user_namespaces_used_ratio = (%v, %v), want 0.20", gotNSRatio, ok)
	}

	// Round 1 #20: epollMaxWatchesFile and maxUserNSFile must default under ProcRoot,
	// and hitting the FD scan cap must mark epollTruncated=true and epollUsedOK=false.
	cfgDef := Config{ProcRoot: filepath.Join(t.TempDir(), "custom-proc")}
	cfgDef.applyDefaults()
	wantEpoll := filepath.Join(cfgDef.ProcRoot, "sys", "fs", "epoll", "max_user_watches")
	wantUserNS := filepath.Join(cfgDef.ProcRoot, "sys", "user", "max_user_namespaces")
	if cfgDef.epollMaxWatchesFile != wantEpoll || cfgDef.maxUserNSFile != wantUserNS {
		t.Fatalf("defaults ignored ProcRoot: epoll=%q (want %q), userns=%q (want %q)",
			cfgDef.epollMaxWatchesFile, wantEpoll, cfgDef.maxUserNSFile, wantUserNS)
	}
	// Create 3 FDs under pid1 and scan with maxFDs=2 -> must truncate and leave epollUsedOK=false.
	for _, fd := range []string{"8", "9"} {
		if err := os.Symlink("/dev/null", filepath.Join(pid1, "fd", fd)); err != nil {
			t.Fatal(err)
		}
	}
	truncSnap := scanEpollAndUserNSWithCaps(cfg.ProcRoot, cfg.epollMaxWatchesFile, cfg.maxUserNSFile, 4096, 2)
	if !truncSnap.epollTruncated || truncSnap.epollUsedOK || truncSnap.epollRatioOK {
		t.Fatalf("truncated scan must set epollTruncated=true and epollUsedOK=false: %+v", truncSnap)
	}
}
