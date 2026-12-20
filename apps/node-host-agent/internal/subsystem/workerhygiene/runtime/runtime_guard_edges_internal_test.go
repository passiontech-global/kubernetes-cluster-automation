// runtime_guard_edges_internal_test.go — package-internal coverage
// for the disk-bloat eviction cycle, the dev-shm gauge branches, the
// sa-token-ttl stall/nudge path, the kernel-net-shim helpers and the
// WD_SIG gate head of every runtime check.
package runtime

import (
	"context"
	"encoding/base64"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

// rtDeps builds a minimal *wdeps.Deps over the shared fixture — the
// same shape disk_bloat_internal_test.go uses.
func rtDeps(t *testing.T) (*wdeps.Deps, *wdepstest.Fixture) {
	t.Helper()
	f := wdepstest.New(t)
	cfg := f.Cfg
	cfg.ApplyDefaults()
	d := &wdeps.Deps{
		Cfg:  cfg,
		Proc: procfs.New(cfg.ProcRoot),
		State: subframe.StoreAt(cfg.WatchdogStateDir, cfg.WatchdogLogFile,
			cfg.Seams.Host.Clock,
			func() *slog.Logger {
				return slog.New(slog.NewTextHandler(io.Discard, nil))
			}),
	}
	d.Cycles, d.Actions = subframe.Counters("runtime-edge-test",
		"test cycles", "test actions")
	f.Bind(d)
	return d, f
}

func rtLatchPath(t *testing.T, d *wdeps.Deps, name string) string {
	t.Helper()
	return filepath.Join(d.Cfg.WatchdogStateDir, "state-"+name)
}

func rtRequireLatch(t *testing.T, d *wdeps.Deps, name string, want bool) {
	t.Helper()
	_, err := os.Stat(rtLatchPath(t, d, name))
	if want && err != nil {
		t.Fatalf("state-%s latch missing: %v", name, err)
	}
	if !want && !os.IsNotExist(err) {
		t.Fatalf("state-%s latch must be absent, err=%v", name, err)
	}
}

func rtLog(t *testing.T, f *wdepstest.Fixture) string {
	t.Helper()
	return f.LogLines(t)
}

// fullStatfs answers every statfs with a 100-block fs, 2 free —
// used=0.98, above the 0.85 warn and 0.92 critical watermarks.
func fullStatfs(d *wdeps.Deps) {
	d.Cfg.Seams.Host.StatfsFn = func(_ string, st *unix.Statfs_t) error {
		st.Blocks = 100
		st.Bavail = 2
		return nil
	}
}

// --- disk_bloat.go: DiskBloatCheck.Run ---

func TestDiskBloatRunAbortAndQuiet(t *testing.T) {
	ctx := context.Background()

	// statfs garbage → inconclusive abort, latch kept.
	d, _ := rtDeps(t)
	c := NewDiskBloat(d)
	d.Cfg.Seams.Host.StatfsFn = func(_ string, st *unix.Statfs_t) error {
		return os.ErrPermission
	}
	wdepstest.WriteFile(t, rtLatchPath(t, d, latchdefs.LatchDiskBloat), "old\n")
	c.Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	rtRequireLatch(t, d, latchdefs.LatchDiskBloat, true)

	// Under the watermark → latch exited, quiet ok.
	d2, _ := rtDeps(t)
	c2 := NewDiskBloat(d2)
	d2.Cfg.Seams.Host.StatfsFn = func(_ string, st *unix.Statfs_t) error {
		st.Blocks = 100
		st.Bavail = 90
		return nil
	}
	c2.Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	rtRequireLatch(t, d2, latchdefs.LatchDiskBloat, false)

	// Blocks=0 garbage → abort.
	d2.Cfg.Seams.Host.StatfsFn = func(_ string, st *unix.Statfs_t) error {
		st.Blocks = 0
		return nil
	}
	c2.Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
}

func TestDiskBloatRunScanEvictCooldown(t *testing.T) {
	ctx := context.Background()
	d, f := rtDeps(t)
	c := NewDiskBloat(d)
	// Shrink the scan interval so every advance below re-runs the
	// walk while the 15m evict budget still gates; statfs starts at
	// 0.90 — above the warn watermark (scan + latch + ACTION lines)
	// but under the 0.92 critical band, so the first cycles never
	// spend the evict budget.
	d.Cfg.Disk.BloatScanInterval = time.Minute
	d.Cfg.Disk.BloatPodThresholdBytes = 10 // tiny: every real dir is a hit
	d.Cfg.Disk.PodLogsDir = filepath.Join(f.Cfg.K0sDataDir, "podlogs")
	d.Cfg.Seams.Host.StatfsFn = func(_ string, st *unix.Statfs_t) error {
		st.Blocks = 100
		st.Bavail = 10 // used=0.90
		return nil
	}

	// (1) emptyDir volume billed to pod uid-a (100 bytes).
	vol := filepath.Join(d.Cfg.PodsDir, wdepstest.UIDA,
		"volumes", "kubernetes.io~empty-dir", "scratch")
	wdepstest.WriteFile(t, filepath.Join(vol, "data"), strings.Repeat("x", 100))
	// (2) unresolved containerd snapshot (hits-only, no pod billing).
	snapRoot := filepath.Join(d.Cfg.K0sDataDir, "containerd",
		"io.containerd.snapshotter.v1.overlayfs", "snapshots")
	d.Cfg.Disk.WLayerSnapshotsDir = snapRoot
	snap := filepath.Join(snapRoot, "7", "fs")
	wdepstest.WriteFile(t, filepath.Join(snap, "layer"), strings.Repeat("y", 60))
	wdepstest.WriteFile(t, d.Cfg.MountinfoFile,
		"10 1 0:50 / "+d.Cfg.CtrTaskRoot+"/t-7/rootfs rw - overlay overlay rw,upperdir="+snapRoot+"/7/fs\n")
	// (3) pod stdout log dir billed to uid-b via the dir name.
	logDir := filepath.Join(d.Cfg.Disk.PodLogsDir, "default_web_"+wdepstest.UIDB)
	wdepstest.WriteFile(t, filepath.Join(logDir, "0.log"), strings.Repeat("z", 80))

	// Pods: an evictable hog plus three over-threshold protected pods.
	victim := f.AssignedPod("hog", wdepstest.UIDA, time.Hour)
	victim.Namespace = "app"
	sys := f.AssignedPod("sys", wdepstest.UIDC, time.Hour)
	sys.Namespace = "kube-system"
	sts := f.AssignedPod("sts", wdepstest.UIDD, time.Hour)
	sts.OwnerReferences = []metav1.OwnerReference{{Kind: "StatefulSet"}}
	term := f.TerminatingPod("term", "app", wdepstest.UIDE, time.Hour)
	e := &wdeps.CycleEnv{WorkerActive: true, APIOK: true,
		Pods:     []corev1.Pod{*victim, *sys, *sts, *term},
		PidsOnce: wdepstest.PidsOf()}
	// freshEnv mirrors production: workerhygiene.Cycle swaps a NEW
	// CycleEnv into the env cell every round, so the per-cycle walk
	// memoization/budget (Deps.WalkBudgeted state on the env) never
	// leaks stale sizings across cycles. This test drives several
	// Runs against evolving dirs — each Run gets its own env or the
	// walk cache would replay sizes of dirs already removed.
	freshEnv := func() *wdeps.CycleEnv {
		return &wdeps.CycleEnv{WorkerActive: true, APIOK: true,
			Pods:     []corev1.Pod{*victim, *sys, *sts, *term},
			PidsOnce: wdepstest.PidsOf()}
	}

	// First above-watermark cycle: scan runs → latch + ACTION lines.
	c.Run(ctx, e)
	rtRequireLatch(t, d, latchdefs.LatchDiskBloat, true)
	log := rtLog(t, f)
	if !strings.Contains(log, "target=pod app/hog volume scratch") ||
		!strings.Contains(log, "target=snapshot 7") ||
		!strings.Contains(log, "target=pod-logs default_web_"+wdepstest.UIDB) {
		t.Fatalf("want all three hit classes in ACTION lines, log=%q", log)
	}

	// Inside the scan interval the walk is skipped entirely.
	c.Run(ctx, freshEnv())

	// Past the interval at 0.98 used (> critical) and APIOK → the
	// hog (largest non-protected total) is evicted.
	// The eviction goes through the real clientset — seed the pods.
	for _, p := range []*corev1.Pod{victim, sys, sts, term} {
		if _, err := f.CS.CoreV1().Pods(p.Namespace).Create(
			ctx, p, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	fullStatfs(d)
	f.Now = f.Now.Add(2 * time.Minute)
	c.Run(ctx, freshEnv())
	evicted := wdepstest.EvictActions(f.CS)
	if len(evicted) == 0 {
		t.Fatal("the disk-bloat victim must be evicted")
	}
	for _, n := range evicted {
		if n != "hog" {
			t.Fatalf("evicted=%v want only hog", evicted)
		}
	}
	if !strings.Contains(rtLog(t, f),
		"ACTION: disk-bloat evicted pod app/hog") {
		t.Fatalf("want ACTION evict line, log=%q", rtLog(t, f))
	}

	// Next scan inside the evict budget → cooldown skip, no 2nd evict.
	f.Now = f.Now.Add(2 * time.Minute)
	c.Run(ctx, freshEnv())
	if got := wdepstest.EvictActions(f.CS); len(got) != len(evicted) {
		t.Fatalf("cooldown cycle evicted %v, want no second evict", got)
	}
	if !strings.Contains(rtLog(t, f), "in evict cooldown") {
		t.Fatalf("want cooldown skip line, log=%q", rtLog(t, f))
	}

	// Budget expired → evicted again.
	f.Now = f.Now.Add(20 * time.Minute)
	c.Run(ctx, freshEnv())
	if got := wdepstest.EvictActions(f.CS); len(got) <= len(evicted) {
		t.Fatalf("post-budget evicted=%v want a second evict", got)
	}

	// Churn drains the dirs → scan finds no hits → latch exited.
	if err := os.RemoveAll(vol); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(snap); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(logDir); err != nil {
		t.Fatal(err)
	}
	f.Now = f.Now.Add(2 * time.Minute)
	c.Run(ctx, freshEnv())
	rtRequireLatch(t, d, latchdefs.LatchDiskBloat, false)
}

// --- dev_shm.go: measureDevShm branches ---

func TestMeasureDevShmBranches(t *testing.T) {
	d, _ := rtDeps(t)
	c := NewDevShm(d)

	// statfs failure → keep the last gauge, never fake a 0.
	d.DevShmUsedRatio = 0.42
	d.Cfg.Seams.Host.StatfsFn = func(_ string, st *unix.Statfs_t) error {
		return os.ErrPermission
	}
	c.measureDevShm()
	if d.DevShmUsedRatio != 0.42 {
		t.Fatalf("failed statfs ratio=%v want kept 0.42", d.DevShmUsedRatio)
	}

	// Zero blocks → unmeasurable.
	d.Cfg.Seams.Host.StatfsFn = func(_ string, st *unix.Statfs_t) error {
		st.Blocks = 0
		return nil
	}
	c.measureDevShm()
	if d.DevShmUsedRatio != 0.42 {
		t.Fatalf("zero-block statfs ratio=%v want kept 0.42", d.DevShmUsedRatio)
	}

	// Byte fill 90/100 → 0.10.
	d.Cfg.Seams.Host.StatfsFn = func(_ string, st *unix.Statfs_t) error {
		st.Blocks, st.Bavail = 100, 10
		return nil
	}
	c.measureDevShm()
	if d.DevShmUsedRatio != 0.90 {
		t.Fatalf("ratio=%v want 0.90", d.DevShmUsedRatio)
	}

	// Inode exhaustion worse than byte fill → the max wins.
	d.Cfg.Seams.Host.StatfsFn = func(_ string, st *unix.Statfs_t) error {
		st.Blocks, st.Bavail = 100, 50
		st.Files, st.Ffree = 100, 5
		return nil
	}
	c.measureDevShm()
	if d.DevShmUsedRatio != 0.95 {
		t.Fatalf("inode-pressured ratio=%v want 0.95", d.DevShmUsedRatio)
	}
}

// --- runtime_sa_token_ttl.go ---

func b64JWT(t *testing.T, payload string) string {
	t.Helper()
	return "hdr." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".sig"
}

func TestJWTExpUnix(t *testing.T) {
	if _, ok := jwtExpUnix("not-a-jwt"); ok {
		t.Fatal("malformed token must not parse")
	}
	if _, ok := jwtExpUnix("a.###.c"); ok {
		t.Fatal("bad base64 payload must not parse")
	}
	if _, ok := jwtExpUnix(b64JWT(t, `{"sub":"x"}`)); ok {
		t.Fatal("missing exp must not parse")
	}
	exp, ok := jwtExpUnix(b64JWT(t, `{"exp":1770000000}`))
	if !ok || exp != 1770000000 {
		t.Fatalf("jwtExpUnix=%d,%v want 1770000000,true", exp, ok)
	}
}

func TestProjectedTokenFiles(t *testing.T) {
	dir := t.TempDir()
	if got := projectedTokenFiles(dir); len(got) != 0 {
		t.Fatalf("empty pod dir files=%v want none", got)
	}
	vol := filepath.Join(dir, "volumes", "kubernetes.io~projected", "kube-api")
	wdepstest.WriteFile(t, filepath.Join(vol, "token"), "tok")
	wdepstest.WriteFile(t, filepath.Join(vol, "namespace"), "ns")
	got := projectedTokenFiles(dir)
	if len(got) != 1 || !strings.HasSuffix(got[0], "token") {
		t.Fatalf("projectedTokenFiles=%v want the one token", got)
	}
}

func TestSATokenTTLRunStallAndDedupe(t *testing.T) {
	ctx := context.Background()
	d, f := rtDeps(t)
	c := NewSATokenTTL(d)
	now := time.Unix(1770000000, 0)
	f.Now = now

	// A Running pod on this node holding a token that expires in
	// 100s (< 600s floor) — plus a Succeeded pod with the same
	// staleness (counted in the gauge, never nudged) and a pod with
	// a garbage token (skipped).
	running := f.AssignedPod("stale", wdepstest.UIDA, time.Hour)
	if _, err := f.CS.CoreV1().Pods("default").Create(
		ctx, running, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	done := f.AssignedPod("done", wdepstest.UIDB, time.Hour)
	done.Status.Phase = corev1.PodSucceeded
	tokVol := func(uid string) string {
		return filepath.Join(d.Cfg.PodsDir, uid,
			"volumes", "kubernetes.io~projected", "kube-api")
	}
	wdepstest.WriteFile(t, filepath.Join(tokVol(wdepstest.UIDA), "token"),
		b64JWT(t, `{"exp":1770000100}`)+"\n")
	wdepstest.WriteFile(t, filepath.Join(tokVol(wdepstest.UIDB), "token"),
		b64JWT(t, `{"exp":1770000100}`))
	wdepstest.WriteFile(t, filepath.Join(tokVol(wdepstest.UIDC), "token"), "garbage")

	e := &wdeps.CycleEnv{WorkerActive: true, APIOK: true,
		Pods:     []corev1.Pod{*running, *done},
		PidsOnce: wdepstest.PidsOf()}
	c.Run(ctx, e)

	if d.SATokenMinTTLSec != 100 {
		t.Fatalf("SATokenMinTTLSec=%v want 100", d.SATokenMinTTLSec)
	}
	if !strings.Contains(rtLog(t, f),
		"ACTION: sa-token-ttl nudged default/stale") {
		t.Fatalf("want nudge ACTION line, log=%q", rtLog(t, f))
	}
	live, err := f.CS.CoreV1().Pods("default").Get(
		ctx, "stale", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	stamp := live.Annotations["passiontech.dev/token-resync-at"]
	if stamp == "" {
		t.Fatal("resync annotation missing on the nudged pod")
	}
	if _, err := f.CS.CoreV1().Events("default").List(
		ctx, metav1.ListOptions{}); err != nil {
		t.Fatal(err)
	}

	// The annotation dedupes: a second cycle inside the 15m window
	// must not nudge again (mtime of the ACTION line count stays 1).
	c.Run(ctx, e)
	if n := strings.Count(rtLog(t, f), "ACTION: sa-token-ttl nudged"); n != 1 {
		t.Fatalf("nudge lines=%d want 1 (annotation dedupe)", n)
	}

	// Past the cooldown the pod is nudged again.
	f.Now = now.Add(16 * time.Minute)
	c.Run(ctx, e)
	if n := strings.Count(rtLog(t, f), "ACTION: sa-token-ttl nudged"); n != 2 {
		t.Fatalf("nudge lines=%d want 2 after the cooldown", n)
	}
}

// --- runtime_kernel_net_shim.go helpers ---

func TestKernelShimHelpers(t *testing.T) {
	d, f := rtDeps(t)

	// isContainerdShim: comm + argv[0] basename, not substrings.
	f.MkProc(t, 700, "S",
		"/usr/bin/containerd-shim-runc-v2\x00-namespace\x00k8s.io\x00-id\x00task7", "")
	wdepstest.WriteFile(t, filepath.Join(d.Cfg.ProcRoot, "700", "comm"),
		"containerd-shim\n")
	if !isContainerdShim(d, nil, 700) {
		t.Fatal("shim comm + matching argv[0] must classify as shim")
	}
	wdepstest.WriteFile(t, filepath.Join(d.Cfg.ProcRoot, "700", "comm"),
		"containerd-shim-runc-v2\n")
	if !isContainerdShim(d, nil, 700) {
		t.Fatal("full shim comm must also classify")
	}
	// A pod process carrying the string in its argv is NOT a shim.
	f.MkProc(t, 701, "S", "pod-containerd-shim-runc-v2-simulator", "")
	wdepstest.WriteFile(t, filepath.Join(d.Cfg.ProcRoot, "701", "comm"),
		"fakeproc\n")
	if isContainerdShim(d, nil, 701) {
		t.Fatal("wrong comm must not classify")
	}
	if isContainerdShim(d, nil, 702) {
		t.Fatal("missing proc must not classify")
	}

	// shimRSSBytes: VmRSS kB → bytes; unreadable → 0, false.
	wdepstest.WriteFile(t, filepath.Join(d.Cfg.ProcRoot, "700", "status"),
		"Name:\tx\nVmRSS:\t2048 kB\n")
	if got, ok, readErr := shimRSSBytes(d, 700); !ok || readErr || got != 2048<<10 {
		t.Fatalf("shimRSSBytes=(%d,%v,%v) want (2MiB,true,false)", got, ok, readErr)
	}
	if got, ok, readErr := shimRSSBytes(d, 702); ok || readErr || got != 0 {
		t.Fatalf("missing pid shimRSSBytes=(%d,%v,%v) want (0,false,false)", got, ok, readErr)
	}

	// shimTaskID: the -id argv pair; absent → "unknown".
	if got := shimTaskID(d, 700); got != "task7" {
		t.Fatalf("shimTaskID=%q want task7", got)
	}
	if got := shimTaskID(d, 701); got != "unknown" {
		t.Fatalf("no -id shimTaskID=%q want unknown", got)
	}

	// readProcInt: readable sysctl trimmed; unreadable → "?".
	wdepstest.WriteFile(t, filepath.Join(d.Cfg.ProcRoot, "sys", "net", "ipv4", "tcp"),
		" 42 \n")
	if got := readProcInt(d.Cfg.ProcRoot, filepath.Join("sys", "net", "ipv4", "tcp")); got != "42" {
		t.Fatalf("readProcInt=%q want 42", got)
	}
	if got := readProcInt(d.Cfg.ProcRoot, "sys/nope"); got != "?" {
		t.Fatalf("unreadable readProcInt=%q want ?", got)
	}

	// parseShimArgs: supports -flag val, --flag val, -flag=val, --flag=val.
	for _, argv := range [][]string{
		{"shim", "-namespace", "concourse", "-id", "c1"},
		{"shim", "--namespace", "concourse", "--id", "c1"},
		{"shim", "-namespace=concourse", "-id=c1"},
		{"shim", "--namespace=concourse", "--id=c1"},
	} {
		ns, task := parseShimArgs(argv)
		if ns != "concourse" || task != "c1" {
			t.Fatalf("parseShimArgs(%v)=(%q,%q) want (concourse,c1)", argv, ns, task)
		}
	}

	// isKubepodsCgroup: matches kubepods hierarchy segments, rejects host units.
	for _, tc := range []struct {
		cg   string
		want bool
	}{
		{"0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podabc.slice/cri-containerd-1.scope/garden/x\n", true},
		{"0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-podabc.slice/x\n", true},
		{"0::/kubepods.slice/kubepods-podabc.slice/x\n", true},
		{"11:memory:/kubepods/burstable/podabc/x\n", true},
		{"0::/system.slice/docker.service\n", false},
		{"0::/system.slice/kubepods.service\n", false},
		{"0::/user.slice/user-1000.slice\n", false},
		{"", false},
	} {
		if got := isKubepodsCgroup(tc.cg); got != tc.want {
			t.Fatalf("isKubepodsCgroup(%q)=%v want %v", tc.cg, got, tc.want)
		}
	}

	// inspectNonK8sShimCgroup: both cgroup and stat/comm missing -> exited=true.
	inKubepods, exited, readErr := inspectNonK8sShimCgroup(d, 999999)
	if inKubepods || !exited || readErr {
		t.Fatalf("missing pid inspectNonK8sShimCgroup=(%v,%v,%v) want (false,true,false)",
			inKubepods, exited, readErr)
	}
}

// --- checks.go + every Run's gate head ---

// TestRuntimeChecksGated drives every runtime check with the worker
// down — the WD_SIG gate head each Run shares must answer
// "gated, not healthy" without touching any host state.
func TestRuntimeChecksGated(t *testing.T) {
	ctx := context.Background()
	d, _ := rtDeps(t)
	e := &wdeps.CycleEnv{WorkerActive: false}
	checks := []wdeps.Check{
		NewDiskBloat(d), NewDevShm(d), NewRunTmpfs(d),
		NewLocalPVQuota(d), NewCoredumpGC(d), NewWritableLayer(d),
		NewCgroupDying(d), NewSystemdSession(d), NewOverlayFSStale(d),
		NewIOPressure(d), NewConntrackLiberal(d), NewClockJump(d),
		NewUnlinkedOpenFiles(d), NewCgroupSwap(d), NewCgroupThrottle(d),
		NewSubprocOOM(d), NewSATokenTTL(d), NewKernelNetShim(d),
		NewHostOOM(d), NewOrphanHP(d),
	}
	for _, c := range checks {
		c.Run(ctx, e)
	}
	data, err := os.ReadFile(d.Cfg.WatchdogLogFile)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "ACTION:") {
		t.Fatalf("gated cycle must take no action, log=%q", string(data))
	}
}

// --- host_oom.go: compactMemory ---

func TestHostOOMCompactMemory(t *testing.T) {
	d, f := rtDeps(t)
	c := NewHostOOM(d)
	sysctl := filepath.Join(d.Cfg.ProcRoot, "sys", "vm", "compact_memory")

	// Latch not held → nothing happens even with the sysctl there.
	wdepstest.WriteFile(t, sysctl, "0\n")
	c.compactMemory()

	// Latch held + sysctl present → write 1, exit the latch, bump.
	wdepstest.WriteFile(t, rtLatchPath(t, d, latchdefs.LatchPageAllocFailure), "1\n")
	c.compactMemory()
	if data := readFileT(t, sysctl); data != "1" {
		t.Fatalf("compact_memory=%q want 1", data)
	}
	rtRequireLatch(t, d, latchdefs.LatchPageAllocFailure, false)
	if c.d.MemoryCompactionRuns != 1 {
		t.Fatalf("compaction runs=%d want 1", c.d.MemoryCompactionRuns)
	}

	// Budget spent → no second compaction inside 30m.
	wdepstest.WriteFile(t, rtLatchPath(t, d, latchdefs.LatchPageAllocFailure), "1\n")
	c.compactMemory()
	if c.d.MemoryCompactionRuns != 1 || readFileT(t, sysctl) != "1" {
		t.Fatal("budgeted compaction must not re-run")
	}

	// After the budget it compacts again.
	f.Now = f.Now.Add(time.Hour)
	c.compactMemory()
	if c.d.MemoryCompactionRuns != 2 {
		t.Fatalf("compaction runs=%d want 2 after the budget", c.d.MemoryCompactionRuns)
	}

	// Sysctl missing (unmounted proc) → quiet no-op.
	d2, _ := rtDeps(t)
	c2 := NewHostOOM(d2)
	wdepstest.WriteFile(t, rtLatchPath(t, d2, latchdefs.LatchPageAllocFailure), "1\n")
	c2.compactMemory()
	if c2.d.MemoryCompactionRuns != 0 {
		t.Fatal("missing sysctl must be a quiet no-op")
	}
}

func TestHostOOMCompactMemoryPreDropDentries(t *testing.T) {
	t.Run("nr_unused > 500k drops slab dentries before compact_memory", func(t *testing.T) {
		d, f := rtDeps(t)
		c := NewHostOOM(d)
		compactPath := filepath.Join(d.Cfg.ProcRoot, "sys", "vm", "compact_memory")
		dropPath := filepath.Join(d.Cfg.ProcRoot, "sys", "vm", "drop_caches")
		dentryPath := filepath.Join(d.Cfg.ProcRoot, "sys", "fs", "dentry-state")

		wdepstest.WriteFile(t, compactPath, "0\n")
		wdepstest.WriteFile(t, dropPath, "0\n")
		wdepstest.WriteFile(t, dentryPath, "900000 750000 45 0 0 0\n")
		wdepstest.WriteFile(t, rtLatchPath(t, d, latchdefs.LatchPageAllocFailure), "1\n")

		c.compactMemory()

		if got := readFileT(t, dropPath); got != "2" {
			t.Fatalf("drop_caches = %q, want 2", got)
		}
		if got := readFileT(t, compactPath); got != "1" {
			t.Fatalf("compact_memory = %q, want 1", got)
		}
		if c.d.MemoryCompactionRuns != 1 {
			t.Fatalf("MemoryCompactionRuns = %d, want 1", c.d.MemoryCompactionRuns)
		}
		rtRequireLatch(t, d, latchdefs.LatchPageAllocFailure, false)

		// Verify log ordering: drop_caches=2 ACTION must precede compact_memory ACTION.
		logData := rtLog(t, f)
		dropIdx := strings.Index(logData, "dropped slab dentries (vm.drop_caches=2, nr_unused=750000) before vm.compact_memory")
		compactIdx := strings.Index(logData, "triggered vm.compact_memory")
		if dropIdx < 0 || compactIdx < 0 || dropIdx >= compactIdx {
			t.Fatalf("expected drop_caches log before compact_memory log (dropIdx=%d compactIdx=%d):\n%s",
				dropIdx, compactIdx, logData)
		}
	})

	t.Run("drop_caches executes before compact_memory attempt even if compact_memory write fails", func(t *testing.T) {
		d, _ := rtDeps(t)
		c := NewHostOOM(d)
		compactPath := filepath.Join(d.Cfg.ProcRoot, "sys", "vm", "compact_memory")
		dropPath := filepath.Join(d.Cfg.ProcRoot, "sys", "vm", "drop_caches")
		dentryPath := filepath.Join(d.Cfg.ProcRoot, "sys", "fs", "dentry-state")

		wdepstest.WriteFile(t, compactPath, "0\n")
		wdepstest.WriteFile(t, dropPath, "0\n")
		if err := os.Chmod(compactPath, 0o444); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(compactPath, 0o644) })
		wdepstest.WriteFile(t, dentryPath, "900000 600000 45 0 0 0\n")
		wdepstest.WriteFile(t, rtLatchPath(t, d, latchdefs.LatchPageAllocFailure), "1\n")

		c.compactMemory()

		// drop_caches=2 must have landed BEFORE compact_memory failed.
		if got := readFileT(t, dropPath); got != "2" {
			t.Fatalf("drop_caches = %q, want 2 even when compact_memory fails", got)
		}
		if c.d.MemoryCompactionRuns != 0 {
			t.Fatalf("MemoryCompactionRuns = %d, want 0 after failed compact_memory write", c.d.MemoryCompactionRuns)
		}
	})

	t.Run("nr_unused <= 500k skips drop_caches and only writes compact_memory", func(t *testing.T) {
		for _, nr := range []string{"500000", "250000"} {
			t.Run("nr_unused_"+nr, func(t *testing.T) {
				d, _ := rtDeps(t)
				c := NewHostOOM(d)
				compactPath := filepath.Join(d.Cfg.ProcRoot, "sys", "vm", "compact_memory")
				dropPath := filepath.Join(d.Cfg.ProcRoot, "sys", "vm", "drop_caches")
				dentryPath := filepath.Join(d.Cfg.ProcRoot, "sys", "fs", "dentry-state")

				wdepstest.WriteFile(t, compactPath, "0\n")
				wdepstest.WriteFile(t, dropPath, "0\n")
				wdepstest.WriteFile(t, dentryPath, "800000 "+nr+" 45 0 0 0\n")
				wdepstest.WriteFile(t, rtLatchPath(t, d, latchdefs.LatchPageAllocFailure), "1\n")

				c.compactMemory()

				if got := readFileT(t, dropPath); got != "0" {
					t.Fatalf("drop_caches = %q, want 0 (unmodified) for nr_unused=%s", got, nr)
				}
				if got := readFileT(t, compactPath); got != "1" {
					t.Fatalf("compact_memory = %q, want 1", got)
				}
				if c.d.MemoryCompactionRuns != 1 {
					t.Fatalf("MemoryCompactionRuns = %d, want 1", c.d.MemoryCompactionRuns)
				}
			})
		}
	})
}

func readFileT(t *testing.T, p string) string {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(data))
}

// --- runtime_conntrack_liberal.go Run branches ---

func TestConntrackRunBranches(t *testing.T) {
	ctx := context.Background()

	// No nebula iface → kernel default left alone, quiet ok.
	d0, _ := rtDeps(t)
	NewConntrackLiberal(d0).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})

	// Nebula iface present, sysctl absent → dormant abort.
	d1, _ := rtDeps(t)
	wdepstest.WriteFile(t, filepath.Join(d1.Cfg.SysClassNet, d1.Cfg.NebulaIface), "")
	NewConntrackLiberal(d1).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})

	// sysctl already 1 → nothing to do.
	d2, _ := rtDeps(t)
	wdepstest.WriteFile(t, filepath.Join(d2.Cfg.SysClassNet, d2.Cfg.NebulaIface), "")
	wdepstest.WriteFile(t, filepath.Join(d2.Cfg.ProcRoot, "sys", "net",
		"netfilter", "nf_conntrack_tcp_be_liberal"), "1\n")
	NewConntrackLiberal(d2).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})

	// sysctl 0 → the neb1 fix is written, counted and logged.
	d3, f3 := rtDeps(t)
	wdepstest.WriteFile(t, filepath.Join(d3.Cfg.SysClassNet, d3.Cfg.NebulaIface), "")
	sysctl := filepath.Join(d3.Cfg.ProcRoot, "sys", "net", "netfilter",
		"nf_conntrack_tcp_be_liberal")
	wdepstest.WriteFile(t, sysctl, "0\n")
	NewConntrackLiberal(d3).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	if readFileT(t, sysctl) != "1" {
		t.Fatal("be_liberal=0 with a nebula iface must be fixed to 1")
	}
	if d3.ConntrackLiberalFixes != 1 ||
		!strings.Contains(rtLog(t, f3), "ACTION: conntrack-tcp-liberal-guard set") {
		t.Fatal("fix must be counted and logged")
	}

	// The write failing (read-only sysctl) logs suspect, no count.
	d4, f4 := rtDeps(t)
	wdepstest.WriteFile(t, filepath.Join(d4.Cfg.SysClassNet, d4.Cfg.NebulaIface), "")
	sysctl4 := filepath.Join(d4.Cfg.ProcRoot, "sys", "net", "netfilter",
		"nf_conntrack_tcp_be_liberal")
	wdepstest.WriteFile(t, sysctl4, "0\n")
	if err := os.Chmod(sysctl4, 0o444); err != nil {
		t.Fatal(err)
	}
	NewConntrackLiberal(d4).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	if d4.ConntrackLiberalFixes != 0 ||
		!strings.Contains(rtLog(t, f4), "suspect: conntrack-tcp-liberal-guard write") {
		t.Fatal("failed sysctl write must log suspect without counting")
	}

	// Pod mode (HostRoot != "/") falls back to HostExecFn (nsenter) when /proc/1/root absent.
	d5, f5 := rtDeps(t)
	d5.Cfg.HostRoot = "/host"
	wdepstest.WriteFile(t, filepath.Join(d5.Cfg.SysClassNet, d5.Cfg.NebulaIface), "")
	sysctl5 := filepath.Join(d5.Cfg.ProcRoot, "sys", "net", "netfilter",
		"nf_conntrack_tcp_be_liberal")
	wdepstest.WriteFile(t, sysctl5, "0\n")
	var execCalls [][]string
	d5.Cfg.Seams.Host.HostExecFn = func(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
		execCalls = append(execCalls, append([]string{name}, args...))
		return "", nil
	}
	NewConntrackLiberal(d5).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	if len(execCalls) != 1 || d5.ConntrackLiberalFixes != 1 ||
		!strings.Contains(rtLog(t, f5), "ACTION: conntrack-tcp-liberal-guard set") {
		t.Fatalf("pod-mode nsenter fallback failed: calls=%v fixes=%d", execCalls, d5.ConntrackLiberalFixes)
	}
	if readFileT(t, sysctl5) != "0" {
		t.Fatalf("direct container sysctl mutated in pod mode")
	}
}

// --- runtime_overlayfs_stale.go: pod-level failed-phase match ---

func TestOverlayFSStalePodLevelMessage(t *testing.T) {
	ctx := context.Background()
	d, f := rtDeps(t)
	c := NewOverlayFSStale(d)
	// API flake → abort before any verdict.
	d.Cfg.Seams.Host.Clock.Now() // clock wired via the fixture
	e := &wdeps.CycleEnv{WorkerActive: true, APIOK: false}
	c.Run(ctx, e)

	// A pod that exhausted retries reports the stale-mount failure at
	// pod level (Failed phase, pod Status.Message) — same remedy as
	// the container-level Waiting message.
	pod := f.AssignedPod("stale", wdepstest.UIDA, time.Hour)
	pod.Status.Phase = corev1.PodFailed
	pod.Status.Message = "failed to mount overlay: stale file handle"
	if _, err := f.CS.CoreV1().Pods("default").Create(
		ctx, pod, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	e2 := &wdeps.CycleEnv{WorkerActive: true, APIOK: true,
		Pods: []corev1.Pod{*pod}, PidsOnce: wdepstest.PidsOf()}
	c.Run(ctx, e2)
	if !strings.Contains(rtLog(t, f), "overlayfs-stale") {
		t.Fatalf("want overlayfs-stale evidence, log=%q", rtLog(t, f))
	}
}

// --- localpv_quota.go: the full over-quota throttle cycle ---

func TestLocalPVQuotaThrottleCycle(t *testing.T) {
	ctx := context.Background()
	d, f := rtDeps(t)
	c := NewLocalPVQuota(d)
	fullStatfs(d) // 98% used — above the disk-pressure watermark

	pvName := "pvc-LocalPVQuotaCycle"
	quotaDir := filepath.Join(t.TempDir(), "localpv")
	pvcDir := filepath.Join(quotaDir, pvName)
	wdepstest.WriteFile(t, filepath.Join(pvcDir, "data"),
		strings.Repeat("q", 4000))
	d.Cfg.Disk.LocalPVQuotaDir = quotaDir

	pod := f.AssignedPod("pvuser", wdepstest.UIDA, time.Hour)
	pod.Spec.Volumes = []corev1.Volume{{
		Name: "data",
		VolumeSource: corev1.VolumeSource{
			PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
				ClaimName: "claim-a",
			},
		},
	}}
	pv := &corev1.PersistentVolume{ObjectMeta: metav1.ObjectMeta{Name: pvName},
		Spec: corev1.PersistentVolumeSpec{
			Capacity: corev1.ResourceList{
				corev1.ResourceStorage: resource.MustParse("1Ki"), // 1024B cap
			},
		}}
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: "claim-a", Namespace: "default"},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: pvName},
	}
	if _, err := f.CS.CoreV1().PersistentVolumes().Create(ctx, pv, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.CS.CoreV1().PersistentVolumeClaims("default").
		Create(ctx, pvc, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.CS.CoreV1().Pods("default").Create(ctx, pod, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}

	// A live task for the pod → renice+ionice land on it; the pod
	// slice with an io.weight file gets the weight drop.
	f.Live[9001] = true
	f.MkProc(t, 9001, "S", "", "")
	d.Cfg.Runtime.CgroupRoot = t.TempDir()
	kubepods := filepath.Join(d.Cfg.Runtime.CgroupRoot, "kubepods.slice")
	podSlice := filepath.Join(kubepods, "kubepods-burstable.slice",
		"kubepods-burstable-pod"+strings.ReplaceAll(wdepstest.UIDA, "-", "_")+".slice")
	wdepstest.WriteFile(t, filepath.Join(podSlice, "io.weight"), "100\n")
	scope := filepath.Join(podSlice, "cri-containerd-x.scope")
	wdepstest.WriteFile(t, filepath.Join(scope, "io.weight"), "100\n")

	reniced := 0
	d.Cfg.Seams.Host.ReniceFn = func(pid int) error {
		if pid == 9001 {
			reniced++
		}
		return nil
	}
	d.Cfg.Seams.Host.IoniceIdleFn = func(pid int) error {
		if pid == 9001 {
			reniced++
		}
		return nil
	}

	e := &wdeps.CycleEnv{WorkerActive: true, APIOK: true,
		Pods:     []corev1.Pod{*pod},
		PidsOnce: wdepstest.PidsOf(),
		TasksOnce: func() (map[string][]wdeps.CtrTask, bool) {
			return map[string][]wdeps.CtrTask{
				wdepstest.UIDA: {{UID: wdepstest.UIDA, PID: 9001, Live: true}},
			}, true
		},
	}
	c.Run(ctx, e)
	if reniced != 2 {
		t.Fatalf("renice+ionice calls=%d want 2", reniced)
	}
	if readFileT(t, filepath.Join(podSlice, "io.weight")) != "1" ||
		readFileT(t, filepath.Join(scope, "io.weight")) != "1" {
		t.Fatal("pod + container io.weight must drop to 1")
	}
	if c.d.LocalPVQuotaThrottled != 1 {
		t.Fatalf("throttled=%d want 1", c.d.LocalPVQuotaThrottled)
	}
	if !strings.Contains(rtLog(t, f), "ACTION: LocalPVQuotaExceeded") ||
		!strings.Contains(rtLog(t, f), "1 tasks deprioritized") {
		t.Fatalf("want quota-exceeded ACTION, log=%q", rtLog(t, f))
	}

	// The throttled dir is remembered — the next cycle skips it.
	c.Run(ctx, e)
	if c.d.LocalPVQuotaThrottled != 1 {
		t.Fatalf("repeat cycle throttled=%d want still 1", c.d.LocalPVQuotaThrottled)
	}

	// No candidates on disk → the cluster-wide PV/PVC lists are skipped.
	d2, _ := rtDeps(t)
	c2 := NewLocalPVQuota(d2)
	d2.Cfg.Disk.LocalPVQuotaDir = t.TempDir()
	c2.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: true})

	// API flake → the quota scan is inconclusive, never acts.
	c2.Run(ctx, &wdeps.CycleEnv{WorkerActive: true, APIOK: false})
}

// --- run_tmpfs.go: the single-pass open-fd set ---

// runTmpfsOpenFDs builds the (dev,ino) set in ONE /proc/*/fd pass and
// runTmpfsFDHeld answers membership for every stale .tmp candidate —
// the sweep no longer rescans /proc per file.
func TestRunTmpfsOpenFDSet(t *testing.T) {
	d, _ := rtDeps(t)
	// Point the proc view at a fake root: pid 4242 holds an fd on
	// the "spool" file via the same symlink shape a real fd dir has.
	procRoot := t.TempDir()
	d.Proc = procfs.New(procRoot)
	runDir := t.TempDir()
	held := filepath.Join(runDir, "spool.tmp")
	other := filepath.Join(runDir, "other.tmp")
	wdepstest.WriteFile(t, held, "data")
	wdepstest.WriteFile(t, other, "data")
	fdDir := filepath.Join(procRoot, "4242", "fd")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(held, filepath.Join(fdDir, "3")); err != nil {
		t.Fatal(err)
	}
	c := NewRunTmpfs(d)
	set, ok := c.runTmpfsOpenFDs()
	if !ok {
		t.Fatal("open-fd census reported failure on a readable proc root")
	}
	if set == nil {
		t.Fatal("open-fd set is nil on a readable proc root")
	}
	hfi, err := os.Stat(held)
	if err != nil {
		t.Fatal(err)
	}
	ofi, err := os.Stat(other)
	if err != nil {
		t.Fatal(err)
	}
	if !runTmpfsFDHeld(hfi, set) {
		t.Fatal("held file not in the open-fd set")
	}
	if runTmpfsFDHeld(ofi, set) {
		t.Fatal("unheld file reported as fd-held")
	}
	// A nil set can't prove held — production aborts the sweep
	// before this point now (ok=false fails closed); the helper
	// itself stays fail-open for uncomparable stats.
	if runTmpfsFDHeld(hfi, nil) {
		t.Fatal("nil set must fail open")
	}
	// No pid dirs at all → empty non-nil set, still fail-open reads.
	empty := procfs.New(t.TempDir())
	d.Proc = empty
	got, ok := c.runTmpfsOpenFDs()
	if !ok || got == nil || len(got) != 0 {
		t.Fatalf("empty proc root set=%v ok=%v want empty non-nil ok", got, ok)
	}
	// A missing proc root → the census cannot run → ok=false, and
	// the sweep must fail CLOSED (remove nothing) rather than
	// delete .tmp files it cannot prove are orphaned.
	d.Proc = procfs.New(filepath.Join(t.TempDir(), "missing-proc"))
	if _, ok := c.runTmpfsOpenFDs(); ok {
		t.Fatal("unreadable proc root must report census failure")
	}

	// MemoPodCgroup path must NOT pre-filter by readlink path prefix (bind-mounted
	// /run paths inside containers expose different path prefixes) and must record
	// every open FD by (dev, ino) using a fresh scan.
	envProc := t.TempDir()
	d.Proc = procfs.New(envProc)
	d.Cfg.Disk.HostRunDir = runDir
	outside := filepath.Join(t.TempDir(), "other.log")
	wdepstest.WriteFile(t, outside, "data")
	envFDDir := filepath.Join(envProc, "5151", "fd")
	if err := os.MkdirAll(envFDDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(held, filepath.Join(envFDDir, "3")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(envFDDir, "4")); err != nil {
		t.Fatal(err)
	}
	ofi2, err := os.Stat(outside)
	if err != nil {
		t.Fatal(err)
	}
	ce := &wdeps.CycleEnv{
		MemoPodCgroup: true,
		PidsOnce:      func() []int { return []int{5151} },
		PidsOK:        func() bool { return true },
	}
	envSet, envOK := c.runTmpfsOpenFDsWithEnv(ce)
	if !envOK {
		t.Fatal("MemoPodCgroup open-fd census failed")
	}
	if !runTmpfsFDHeld(hfi, envSet) {
		t.Fatal("HostRunDir target must be recorded in open-fd set")
	}
	if !runTmpfsFDHeld(ofi2, envSet) {
		t.Fatal("non-/run FD target must also be recorded by (dev, ino) to protect bind mounts")
	}
}

// --- run_tmpfs.go: mount boundary + fail-closed fd census ---

// statFI is a minimal os.FileInfo whose Sys() returns a canned
// value — enough to drive runTmpfsForeignDev's st_dev compare
// without a real foreign mount.
type statFI struct{ sys any }

func (s statFI) Name() string       { return "d" }
func (s statFI) Size() int64        { return 0 }
func (s statFI) Mode() fs.FileMode  { return fs.ModeDir }
func (s statFI) ModTime() time.Time { return time.Time{} }
func (s statFI) IsDir() bool        { return true }
func (s statFI) Sys() any           { return s.sys }

// runTmpfsForeignDev is the find -xdev predicate: a walked dir on a
// different st_dev than the walk root is pruned outright.
func TestRunTmpfsForeignDev(t *testing.T) {
	same := statFI{sys: &syscall.Stat_t{Dev: 42}}
	if runTmpfsForeignDev(same, 42, true) {
		t.Fatal("same-st_dev dir reported foreign")
	}
	if !runTmpfsForeignDev(statFI{sys: &syscall.Stat_t{Dev: 43}}, 42, true) {
		t.Fatal("different-st_dev dir not reported foreign")
	}
	// Unknown root dev or uncomparable stat → never foreign: the
	// sweep degrades to the pre-boundary walk, never prunes blind.
	if runTmpfsForeignDev(statFI{sys: &syscall.Stat_t{Dev: 43}}, 42, false) {
		t.Fatal("unknown root dev must not mark foreign")
	}
	if runTmpfsForeignDev(statFI{sys: "junk"}, 42, true) {
		t.Fatal("uncomparable stat must not mark foreign")
	}
}

// TestRunTmpfsSweepFailsClosedOnProcError — when the /proc/*/fd
// census cannot run, the .tmp sweep must remove NOTHING: deleting
// blind could unlink a live spool file. Regression for the old
// nil-map fail-open.
func TestRunTmpfsSweepFailsClosedOnProcError(t *testing.T) {
	d, f := rtDeps(t)
	runDir := t.TempDir()
	d.Cfg.Disk.HostRunDir = runDir
	f.DiskUsed = 0.85 // above the 0.80 sweep trigger
	stale := filepath.Join(runDir, "spool.tmp")
	wdepstest.WriteFile(t, stale, "data")
	past := f.Now.Add(-3 * time.Hour)
	if err := os.Chtimes(stale, past, past); err != nil {
		t.Fatal(err)
	}
	d.Proc = procfs.New(filepath.Join(t.TempDir(), "missing-proc"))
	NewRunTmpfs(d).runTmpfsGuard(context.Background())
	if _, err := os.Stat(stale); err != nil {
		t.Fatalf("fail-closed sweep removed .tmp despite failed fd census: %v", err)
	}
}

// TestRunTmpfsSweepSkipsForeignMount — the /run sweep must prune
// directories on a different st_dev (bind-mounted container rootfs
// trees under /run): find -xdev semantics. A stale .tmp inside the
// foreign mount survives while a same-fs orphan is still removed.
// Needs CAP_SYS_ADMIN for the tmpfs mount — skips unprivileged.
func TestRunTmpfsSweepSkipsForeignMount(t *testing.T) {
	d, f := rtDeps(t)
	runDir := t.TempDir()
	d.Cfg.Disk.HostRunDir = runDir
	f.DiskUsed = 0.85
	foreign := filepath.Join(runDir, "k0s", "pods", "abc", "rootfs")
	if err := os.MkdirAll(foreign, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("tmpfs", foreign, "tmpfs", 0, "size=4m"); err != nil {
		t.Skipf("tmpfs mount needs CAP_SYS_ADMIN: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(foreign, unix.MNT_DETACH) })
	appDir := filepath.Join(foreign, "app")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(appDir, "spool.tmp")
	outside := filepath.Join(runDir, "orphan.tmp")
	wdepstest.WriteFile(t, inside, "pod data")
	wdepstest.WriteFile(t, outside, "host orphan")
	past := f.Now.Add(-3 * time.Hour)
	for _, p := range []string{inside, outside} {
		if err := os.Chtimes(p, past, past); err != nil {
			t.Fatal(err)
		}
	}
	NewRunTmpfs(d).runTmpfsGuard(context.Background())
	if _, err := os.Stat(inside); err != nil {
		t.Fatalf("foreign-mount .tmp swept across the st_dev boundary: %v", err)
	}
	if _, err := os.Stat(outside); !os.IsNotExist(err) {
		t.Fatal("same-fs orphan .tmp not removed")
	}
}

// The first /proc/stat read records a baseline only — publishing the
// since-boot cumulative idle ratio would mis-gate every heal. Only the
// first 8 jiffy columns count (guest/guest_nice are already in user/nice).
func TestHostCPUIdleRatioBaselineAndFirstEightColumns(t *testing.T) {
	d, f := rtDeps(t)
	statPath := filepath.Join(f.ProcDir, "stat")
	// 1000 jiffies total (idle 900 = 90% since boot), plus three extra
	// guest columns that must NOT inflate the total.
	wdepstest.WriteFile(t, statPath,
		"cpu  100 0 0 900 0 0 0 0 5000 6000 7000\n")
	c := &CgroupThrottleCheck{d: d}
	if ratio, ok := c.readHostCPUIdleRatio(); ok || ratio != 0 {
		t.Fatalf("first read ratio=%v ok=%v, want baseline-only (0,false)", ratio, ok)
	}
	// New delta 100 total / 50 idle -> 50% (extra columns unchanged).
	wdepstest.WriteFile(t, statPath,
		"cpu  150 0 0 950 0 0 0 0 5000 6000 7000\n")
	if ratio, ok := c.readHostCPUIdleRatio(); !ok || ratio < 0.49 || ratio > 0.51 {
		t.Fatalf("delta ratio=%v ok=%v, want ~0.5 from first 8 columns", ratio, ok)
	}
}

// Count maps lines including an unterminated final line and large >32KiB streaming reads.
func TestCountProcMapsLines(t *testing.T) {
	t.Run("unterminated_final_line", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "maps")
		wdepstest.WriteFile(t, p, "a\nb\nc") // no trailing newline
		got, err := countProcMapsLines(p)
		if err != nil || got != 3 {
			t.Fatalf("countProcMapsLines=%d,%v want 3,nil", got, err)
		}
	})

	t.Run("streams_across_32KiB_chunks_and_long_lines", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "maps")
		var b strings.Builder
		const lineCount = 1500
		line := "7f0000000000-7f0000001000 r-xp 00000000 08:01 123 /usr/lib/foo.so\n"
		for range lineCount {
			b.WriteString(line)
		}
		// Add an 80 KiB single mapping path line without trailing newline.
		b.WriteString("7f0000002000-7f0000003000 r--p 00000000 08:01 124 /" + strings.Repeat("a", 80*1024))
		wdepstest.WriteFile(t, p, b.String())
		got, err := countProcMapsLines(p)
		if err != nil || got != lineCount+1 {
			t.Fatalf("countProcMapsLines=%d,%v want %d,nil", got, err, lineCount+1)
		}
	})
}

func TestW09OrphanHostPathDaemonSetHostRootAndBoundedRemove(t *testing.T) {
	t.Run("daemonset_HostRoot_normalizes_against_mountinfo", func(t *testing.T) {
		d, _ := rtDeps(t)
		d.Cfg.HostRoot = "/host"
		wdepstest.WriteFile(t, d.Cfg.MountinfoFile, strings.Join([]string{
			"20 1 0:10 / /var/openebs/local/pvc-mounted rw - ext4 /dev/sdb rw",
			"21 1 0:11 / /var/openebs/local/pvc-sub/mnt rw - ext4 /dev/sdc rw",
		}, "\n")+"\n")
		chk := NewOrphanHP(d)
		if chk.dirUnmountedUncached("/host/var/openebs/local/pvc-mounted") {
			t.Fatal("mounted dir under HostRoot=/host reported unmounted")
		}
		if chk.dirUnmountedUncached("/host/var/openebs/local/pvc-sub") {
			t.Fatal("dir with submount under HostRoot=/host reported unmounted")
		}
		if !chk.dirUnmountedUncached("/host/var/openebs/local/pvc-free") {
			t.Fatal("unmounted dir under HostRoot=/host reported mounted")
		}
		if chk.dirUnmountedUncached("/host") {
			t.Fatal("/host normalizing to / must fail closed")
		}
	})

	t.Run("bounded_remove_handles_deleted_marker_and_refuses_symlink_or_data", func(t *testing.T) {
		root := t.TempDir()
		emptyDir := filepath.Join(root, "pvc-empty")
		if err := os.MkdirAll(emptyDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := removeOrphanHPDir(emptyDir); err != nil {
			t.Fatalf("removeOrphanHPDir(empty)=%v", err)
		}
		if _, err := os.Stat(emptyDir); !os.IsNotExist(err) {
			t.Fatalf("empty dir still exists: %v", err)
		}

		delDir := filepath.Join(root, "pvc-deleted")
		wdepstest.WriteFile(t, filepath.Join(delDir, ".deleted"), "")
		if err := removeOrphanHPDir(delDir); err != nil {
			t.Fatalf("removeOrphanHPDir(.deleted)=%v", err)
		}
		if _, err := os.Stat(delDir); !os.IsNotExist(err) {
			t.Fatalf(".deleted-only dir still exists: %v", err)
		}

		symDir := filepath.Join(root, "pvc-sym")
		target := filepath.Join(root, "important.txt")
		wdepstest.WriteFile(t, target, "keep")
		if err := os.MkdirAll(symDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(symDir, ".deleted")); err != nil {
			t.Fatal(err)
		}
		if err := removeOrphanHPDir(symDir); err == nil {
			t.Fatal("removeOrphanHPDir removed dir with symlink .deleted")
		}
		if _, err := os.Stat(target); err != nil {
			t.Fatalf("symlink target harmed: %v", err)
		}

		dataDir := filepath.Join(root, "pvc-data")
		wdepstest.WriteFile(t, filepath.Join(dataDir, "nested", "data.bin"), "keep")
		if err := removeOrphanHPDir(dataDir); err == nil {
			t.Fatal("removeOrphanHPDir removed non-empty dir")
		}
		if _, err := os.Stat(filepath.Join(dataDir, "nested", "data.bin")); err != nil {
			t.Fatalf("nested data missing: %v", err)
		}

		// Symlinked dirPath holding a real .deleted marker inside the symlink target
		// must fail Lstat dir check and leave target/.deleted untouched.
		realTarget := filepath.Join(root, "real-target")
		wdepstest.WriteFile(t, filepath.Join(realTarget, ".deleted"), "")
		symRoot := filepath.Join(root, "pvc-symdir")
		if err := os.Symlink(realTarget, symRoot); err != nil {
			t.Fatal(err)
		}
		if err := removeOrphanHPDir(symRoot); err == nil {
			t.Fatal("removeOrphanHPDir followed symlinked dirPath")
		}
		if _, err := os.Stat(filepath.Join(realTarget, ".deleted")); err != nil {
			t.Fatalf("target .deleted unlinked through symlinked dirPath: %v", err)
		}
	})

	t.Run("empty_and_unparseable_mountinfo_fail_closed", func(t *testing.T) {
		d, _ := rtDeps(t)
		chk := NewOrphanHP(d)
		for _, body := range []string{"", "not-a-valid-mountinfo-line\n"} {
			wdepstest.WriteFile(t, d.Cfg.MountinfoFile, body)
			if chk.dirUnmountedUncached("/var/openebs/local/pvc-x") {
				t.Fatalf("mountinfo body %q treated as cleanly unmounted", body)
			}
		}
	})
}
