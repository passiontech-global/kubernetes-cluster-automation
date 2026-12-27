// fd_swap_guards_test.go — coverage for the unlinked-open-files
// guard (deleted-but-open fd sweep + shipper SIGHUP) and the
// cgroup-swap-leak guard (kubepods memory.swap.max cap).
package runtime_test

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/runtime"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// mkDeletedFD links <proc>/<pid>/fd/<fd> to a " (deleted)" target —
// readlink works on the dangling symlink exactly like the real
// magic link; the DeletedFDStatFn seam supplies dev/ino/size.
func (e *env) mkDeletedFD(t *testing.T, pid, fd int, target string) {
	t.Helper()
	dir := filepath.Join(e.ProcDir, strconv.Itoa(pid), "fd")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target+" (deleted)",
		filepath.Join(dir, strconv.Itoa(fd))); err != nil {
		t.Fatal(err)
	}
}

// deletedStat is the canned DeletedFDStatFn answer — one entry per
// fd link path keyed "<pid>:<fd>".
type deletedStat struct {
	dev  uint64
	ino  uint64
	size int64
}

func (e *env) stubDeletedFDStats(stats map[string]deletedStat) {
	e.H.Cfg.Seams.Host.DeletedFDStatFn = func(path string) (uint64, uint64, int64, bool) {
		key := strings.TrimPrefix(path, e.ProcDir+"/")
		parts := strings.Split(key, "/")
		if len(parts) != 3 {
			return 0, 0, 0, false
		}
		s, ok := stats[parts[0]+":"+parts[2]]
		if !ok {
			return 0, 0, 0, false
		}
		return s.dev, s.ino, s.size, true
	}
}

func mib(n int64) int64 { return n << 20 }

// --- unlinked-open-files ---

func k0sDataDev(t *testing.T, dir string) uint64 {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("stat missing syscall.Stat_t")
	}
	return st.Dev
}

func TestUnlinkedOpenFilesSweepAndSighup(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	e.DiskUsed = 0.90 // above the 80% watermark
	dataDev := k0sDataDev(t, h.Cfg.K0sDataDir)

	// DaemonSet fluent-bit pod holds 600MiB on k0sDataDirDev, host systemd
	// vector unit holds 600MiB on k0sDataDirDev (both >=512MiB individually ->
	// SIGHUP both), an unrelated app holds a third file (counted, not signalled).
	for _, pid := range []int{4242, 4243, 4244} {
		e.MkStatProc(t, pid, "app", "S", "")
	}
	fbUID := "11111111-1111-1111-1111-111111111111"
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "4242", "comm"), "fluent-bit\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "4242", "cgroup"), "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod11111111_1111_1111_1111_111111111111.slice/cri-containerd-fb.scope\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "4243", "comm"), "vector\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "4243", "cgroup"), "0::/system.slice/vector.service\n")
	e.mkDeletedFD(t, 4242, 3, "/var/log/app.log")
	e.mkDeletedFD(t, 4243, 5, "/var/log/big.log")
	e.mkDeletedFD(t, 4244, 7, "/tmp/scratch.bin")
	// vector also holds the same inode as app — global dedup keeps
	// the total at 3 files while vector still gets its own 600MiB (300+300).
	e.mkDeletedFD(t, 4243, 9, "/tmp/scratch.bin")
	e.stubDeletedFDStats(map[string]deletedStat{
		"4242:3": {dev: dataDev, ino: 11, size: mib(600)},
		"4243:5": {dev: dataDev, ino: 22, size: mib(300)},
		"4244:7": {dev: dataDev, ino: 33, size: mib(300)},
		"4243:9": {dev: dataDev, ino: 33, size: mib(300)}, // shared inode
	})
	fbPod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "logging",
			Name:      "fluent-bit-node-a",
			UID:       types.UID(fbUID),
			OwnerReferences: []metav1.OwnerReference{{
				Kind: "DaemonSet",
				Name: "fluent-bit",
			}},
		},
	}
	env := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{fbPod}}

	wdepstest.Check[*runtime.UnlinkedOpenFilesCheck](h, wdeps.CheckUnlinkedOpenFiles).Run(ctx, env)

	if h.UnlinkedOpenFileCount != 3 {
		t.Fatalf("count=%d want 3 (shared inode deduped)",
			h.UnlinkedOpenFileCount)
	}
	if h.UnlinkedOpenFileBytes != mib(1200) {
		t.Fatalf("bytes=%d want %d", h.UnlinkedOpenFileBytes, mib(1200))
	}
	var sigs []wdepstest.KillRecord
	for _, k := range e.Kills {
		if k.Sig == syscall.SIGHUP {
			sigs = append(sigs, k)
		}
	}
	if len(sigs) != 2 {
		t.Fatalf("SIGHUPs=%v want 2 (fluent-bit + vector)", e.Kills)
	}
	got := map[int]bool{sigs[0].PID: true, sigs[1].PID: true}
	if !got[4242] || !got[4243] || got[4244] {
		t.Fatalf("SIGHUP pids=%v want {4242,4243}", got)
	}
	// The 15m scan stamp + the 30m budget both suppress a repeat:
	// advancing past the scan interval must still not re-signal.
	e.Now = e.Now.Add(16 * time.Minute)
	wdepstest.Check[*runtime.UnlinkedOpenFilesCheck](h, wdeps.CheckUnlinkedOpenFiles).Run(ctx, env)
	n := 0
	for _, k := range e.Kills {
		if k.Sig == syscall.SIGHUP {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("SIGHUP repeated inside the 30m budget: kills=%v", e.Kills)
	}
	// Shipper-held below the 512MiB per-unit floor → no signal (past
	// the 30m budget too — this is the floor, not the cooldown).
	e.Kills = nil
	e.Now = e.Now.Add(31 * time.Minute)
	e.stubDeletedFDStats(map[string]deletedStat{
		"4242:3": {dev: dataDev, ino: 11, size: mib(300)},
		"4243:5": {dev: dataDev, ino: 22, size: mib(300)},
		"4244:7": {dev: dataDev, ino: 33, size: mib(300)},
	})
	if err := os.Remove(filepath.Join(e.ProcDir, "4243", "fd", "9")); err != nil {
		t.Fatal(err)
	}
	wdepstest.Check[*runtime.UnlinkedOpenFilesCheck](h, wdeps.CheckUnlinkedOpenFiles).Run(ctx, env)
	for _, k := range e.Kills {
		if k.Sig == syscall.SIGHUP {
			t.Fatal("SIGHUP fired when each shipper held only 300MiB (<512MiB per-unit floor)")
		}
	}
}

func TestUnlinkedOpenFilesIsolatesDevTenantWorkloadsAndPerUnitThreshold(t *testing.T) {
	e := fixture(t)
	h := e.H
	e.DiskUsed = 0.90
	dataDev := k0sDataDev(t, h.Cfg.K0sDataDir)

	// 1. Tenant Deployment pod running a binary named "vector" holding 600MiB on dataDev -> NEVER SIGHUP!
	tenantUID := "22222222-2222-2222-2222-222222222222"
	e.MkStatProc(t, 5001, "vector", "S", "")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "5001", "comm"), "vector\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "5001", "cgroup"), "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod22222222_2222_2222_2222_222222222222.slice/cri-containerd-vec.scope\n")
	e.mkDeletedFD(t, 5001, 3, "/var/lib/vector/data.bin")

	// 2. Host fluent-bit holding 700MiB on an UNRELATED PVC device (dev != dataDev) -> ignored!
	e.MkStatProc(t, 5002, "fluent-bit", "S", "")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "5002", "comm"), "fluent-bit\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "5002", "cgroup"), "0::/system.slice/fluent-bit.service\n")
	e.mkDeletedFD(t, 5002, 4, "/mnt/pvc/old.log")

	e.stubDeletedFDStats(map[string]deletedStat{
		"5001:3": {dev: dataDev, ino: 101, size: mib(600)},
		"5002:4": {dev: dataDev + 999, ino: 102, size: mib(700)},
	})
	tenantPod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "tenant-ml",
			Name:      "vector-db-0",
			UID:       types.UID(tenantUID),
			OwnerReferences: []metav1.OwnerReference{{
				Kind: "ReplicaSet",
				Name: "vector-db",
			}},
		},
	}
	wdepstest.Check[*runtime.UnlinkedOpenFilesCheck](h, wdeps.CheckUnlinkedOpenFiles).Run(
		context.Background(),
		&wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{tenantPod}},
	)
	if len(e.Kills) != 0 {
		t.Fatalf("tenant Deployment vector or foreign-dev fluent-bit must NEVER receive SIGHUP, got %v", e.Kills)
	}
	if h.UnlinkedOpenFileCount != 1 || h.UnlinkedOpenFileBytes != mib(600) {
		t.Fatalf("expected only dataDev file counted (1 file, 600MiB), got count=%d bytes=%d",
			h.UnlinkedOpenFileCount, h.UnlinkedOpenFileBytes)
	}
}

func TestUnlinkedOpenFilesHoldLocalActionPreservesBudget(t *testing.T) {
	e := fixture(t)
	e.DiskUsed = 0.90
	dataDev := k0sDataDev(t, e.H.Cfg.K0sDataDir)
	e.MkStatProc(t, 4343, "app", "S", "")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "4343", "comm"), "fluent-bit\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "4343", "cgroup"), "0::/system.slice/fluent-bit.service\n")
	e.mkDeletedFD(t, 4343, 3, "/var/log/app.log")
	e.stubDeletedFDStats(map[string]deletedStat{"4343:3": {dev: dataDev, ino: 1, size: mib(600)}})
	e.H.Cfg.Coord = &nodecoord.Coord{
		Now: func() time.Time { return e.Now },
		GetAnnos: func(context.Context) (map[string]string, error) {
			return map[string]string{nodecond.KuredLockAnno: `{"nodeID":"node-a"}`}, nil
		},
	}

	wdepstest.Check[*runtime.UnlinkedOpenFilesCheck](e.H, wdeps.CheckUnlinkedOpenFiles).Run(
		context.Background(), &wdeps.CycleEnv{WorkerActive: true})

	if len(e.Kills) != 0 {
		t.Fatalf("SIGHUP fired while held: %v", e.Kills)
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "last-unlinked-fd-sighup")); !os.IsNotExist(err) {
		t.Fatal("last-unlinked-fd-sighup budget spent while held")
	}
}

func TestUnlinkedOpenFilesBelowWatermarkSkips(t *testing.T) {
	e := fixture(t)
	h := e.H
	e.DiskUsed = 0.50              // below the 80% watermark
	h.UnlinkedOpenFileBytes = 1234 // stale values must zero out
	h.UnlinkedOpenFileCount = 7
	e.mkDeletedFD(t, 4242, 3, "/var/log/app.log")
	wdepstest.Check[*runtime.UnlinkedOpenFilesCheck](h, wdeps.CheckUnlinkedOpenFiles).Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
	if h.UnlinkedOpenFileBytes != 0 || h.UnlinkedOpenFileCount != 0 {
		t.Fatalf("stale series kept below watermark: bytes=%d count=%d",
			h.UnlinkedOpenFileBytes, h.UnlinkedOpenFileCount)
	}
}

func TestUnlinkedOpenFilesSizeFloor(t *testing.T) {
	e := fixture(t)
	h := e.H
	e.DiskUsed = 0.90
	e.MkStatProc(t, 4242, "app", "S", "")
	e.mkDeletedFD(t, 4242, 3, "/var/log/tiny.log")
	e.stubDeletedFDStats(map[string]deletedStat{
		"4242:3": {dev: 100, ino: 11, size: mib(32)}, // below the 64MiB floor
	})
	wdepstest.Check[*runtime.UnlinkedOpenFilesCheck](h, wdeps.CheckUnlinkedOpenFiles).Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
	if h.UnlinkedOpenFileCount != 0 || h.UnlinkedOpenFileBytes != 0 {
		t.Fatalf("sub-floor file counted: bytes=%d count=%d",
			h.UnlinkedOpenFileBytes, h.UnlinkedOpenFileCount)
	}
}

// --- cgroup-swap-leak ---

func TestCgroupSwapLeakCapsSlices(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	cg := t.TempDir()
	h.Cfg.Runtime.CgroupRoot = cg
	kp := filepath.Join(cg, "kubepods.slice")
	wdepstest.WriteFile(t, filepath.Join(kp, "memory.swap.current"), "134217728\n") // 128MiB
	wdepstest.WriteFile(t, filepath.Join(kp, "memory.swap.max"), "max\n")
	for _, q := range []string{"kubepods-burstable.slice", "kubepods-besteffort.slice"} {
		wdepstest.WriteFile(t, filepath.Join(kp, q, "memory.swap.max"), "max\n")
	}
	env := &wdeps.CycleEnv{WorkerActive: true}

	wdepstest.Check[*runtime.CgroupSwapCheck](h, wdeps.CheckCgroupSwap).Run(ctx, env)

	if h.KubepodsSwapUsedBytes != 128<<20 {
		t.Fatalf("swapUsed=%d want 128MiB", h.KubepodsSwapUsedBytes)
	}
	for _, p := range []string{
		filepath.Join(kp, "memory.swap.max"),
		filepath.Join(kp, "kubepods-burstable.slice", "memory.swap.max"),
		filepath.Join(kp, "kubepods-besteffort.slice", "memory.swap.max"),
	} {
		if got := nhReadFile(t, p); got != "0\n" {
			t.Fatalf("%s=%q want \"0\\n\"", p, got)
		}
	}
	// Idempotent: the cap already stands — a second high cycle must
	// not rewrite or re-log the ACTION.
	wdepstest.Check[*runtime.CgroupSwapCheck](h, wdeps.CheckCgroupSwap).Run(ctx, env)
	if n := strings.Count(e.LogLines(t),
		"ACTION: cgroup-swap-leak capped pod swap"); n != 1 {
		t.Fatalf("cap ACTION logged %d times want 1", n)
	}
}

func TestCgroupSwapLeakBelowFloorAndDormant(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	cg := t.TempDir()
	h.Cfg.Runtime.CgroupRoot = cg
	kp := filepath.Join(cg, "kubepods.slice")
	wdepstest.WriteFile(t, filepath.Join(kp, "memory.swap.current"), "1024\n") // 1KiB
	wdepstest.WriteFile(t, filepath.Join(kp, "memory.swap.max"), "max\n")
	env := &wdeps.CycleEnv{WorkerActive: true}

	wdepstest.Check[*runtime.CgroupSwapCheck](h, wdeps.CheckCgroupSwap).Run(ctx, env)
	if got := nhReadFile(t, filepath.Join(kp, "memory.swap.max")); got != "max\n" {
		t.Fatalf("swap.max rewritten below the floor: %q", got)
	}
	if h.KubepodsSwapUsedBytes != 1024 {
		t.Fatalf("swapUsed=%d want 1024 (gauge still reports)", h.KubepodsSwapUsedBytes)
	}

	// No memory.swap.current at all → cgroup v1/unmounted → abort.
	h2 := fixture(t)
	h2.H.Cfg.Runtime.CgroupRoot = t.TempDir()
	wdepstest.Check[*runtime.CgroupSwapCheck](h2.H, wdeps.CheckCgroupSwap).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	if h2.H.KubepodsSwapUsedBytes != 0 {
		t.Fatal("gauge written on a dormant (no swap.current) cycle")
	}
}

func TestCgroupSwapLeakDaemonSetROCgroupUsesSysctlWriter(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	hostRoot := t.TempDir()
	h.Cfg.HostRoot = hostRoot
	cg := filepath.Join(hostRoot, "sys", "fs", "cgroup")
	h.Cfg.Runtime.CgroupRoot = cg

	kp := filepath.Join(cg, "kubepods.slice")
	swapMax := filepath.Join(kp, "memory.swap.max")
	wdepstest.WriteFile(t, filepath.Join(kp, "memory.swap.current"), "134217728\n")
	wdepstest.WriteFile(t, swapMax, "max\n")
	t.Cleanup(func() {
		_ = os.Chmod(kp, 0o755)
		_ = os.Chmod(swapMax, 0o644)
	})
	if err := os.Chmod(swapMax, 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(kp, 0o555); err != nil {
		t.Fatal(err)
	}

	var hostExecCalls [][]string
	e.HostExec = func(_ context.Context, _ time.Duration, name string, args ...string) (string, error) {
		hostExecCalls = append(hostExecCalls, append([]string{name}, args...))
		return "", nil
	}

	// 1. /proc/1/root present -> writes directly without HostExec.
	proc1Max := filepath.Join(e.ProcDir, "1", "root", "sys", "fs", "cgroup", "kubepods.slice", "memory.swap.max")
	wdepstest.WriteFile(t, proc1Max, "max\n")
	wdepstest.Check[*runtime.CgroupSwapCheck](h, wdeps.CheckCgroupSwap).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	if got := nhReadFile(t, proc1Max); got != "0\n" {
		t.Fatalf("/proc/1/root swap.max = %q, want \"0\\n\"", got)
	}
	if len(hostExecCalls) != 0 {
		t.Fatalf("unexpected HostExec fallback when /proc/1/root writable: %v", hostExecCalls)
	}

	// 2. Without /proc/1/root -> falls back to HostExec nsenter shell command.
	if err := os.Remove(proc1Max); err != nil {
		t.Fatal(err)
	}
	wdepstest.Check[*runtime.CgroupSwapCheck](h, wdeps.CheckCgroupSwap).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	if len(hostExecCalls) != 1 {
		t.Fatalf("expected 1 HostExec call on RO /host/sys without /proc/1/root, got %v", hostExecCalls)
	}
	cmdStr := strings.Join(hostExecCalls[0], " ")
	if !strings.Contains(cmdStr, "/sys/fs/cgroup/kubepods.slice/memory.swap.max") {
		t.Fatalf("HostExec args = %v, want /sys/fs/cgroup/kubepods.slice/memory.swap.max", hostExecCalls[0])
	}
}

func TestUnlinkedOpenFilesPidsOKFalseAndProcErrorPreserveGaugesAndLastScan(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	e.DiskUsed = 0.90
	h.UnlinkedOpenFileBytes = mib(256)
	h.UnlinkedOpenFileCount = 2

	chk := wdepstest.Check[*runtime.UnlinkedOpenFilesCheck](h, wdeps.CheckUnlinkedOpenFiles)

	// PidsOnce() == nil + PidsOK() == false must abort "inconclusive" without zeroing gauges or stamping lastScan.
	chk.Run(ctx, &wdeps.CycleEnv{
		WorkerActive: true,
		PidsOnce:     func() []int { return nil },
		PidsOK:       func() bool { return false },
	})
	if got := testutil.ToFloat64(h.Cycles.WithLabelValues(wdeps.CheckUnlinkedOpenFiles, "inconclusive")); got != 1 {
		t.Fatalf("inconclusive cycles=%v want 1", got)
	}
	if h.UnlinkedOpenFileBytes != mib(256) || h.UnlinkedOpenFileCount != 2 {
		t.Fatalf("gauges clobbered on PidsOK()=false: bytes=%d count=%d",
			h.UnlinkedOpenFileBytes, h.UnlinkedOpenFileCount)
	}

	// PidsOnce == nil + Proc.PIDs() error must also abort "inconclusive" without zeroing gauges or stamping lastScan.
	h.Deps.Proc = procfs.New(filepath.Join(t.TempDir(), "missing-proc"))
	chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	if got := testutil.ToFloat64(h.Cycles.WithLabelValues(wdeps.CheckUnlinkedOpenFiles, "inconclusive")); got != 2 {
		t.Fatalf("inconclusive cycles=%v want 2", got)
	}
	if h.UnlinkedOpenFileBytes != mib(256) || h.UnlinkedOpenFileCount != 2 {
		t.Fatalf("gauges clobbered on Proc.PIDs() error: bytes=%d count=%d",
			h.UnlinkedOpenFileBytes, h.UnlinkedOpenFileCount)
	}

	// Restore /proc without advancing clock: because lastScan was NOT stamped on failure,
	// the recovery sweep runs immediately and updates gauges.
	h.Deps.Proc = procfs.New(e.ProcDir)
	e.MkStatProc(t, 4245, "app", "S", "")
	e.mkDeletedFD(t, 4245, 3, "/var/log/recovered.log")
	e.stubDeletedFDStats(map[string]deletedStat{
		"4245:3": {dev: 100, ino: 44, size: mib(128)},
	})
	chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	if got := testutil.ToFloat64(h.Cycles.WithLabelValues(wdeps.CheckUnlinkedOpenFiles, "ok")); got != 1 {
		t.Fatalf("ok cycles=%v want 1 (lastScan must not suppress immediate recovery sweep)", got)
	}
	if h.UnlinkedOpenFileBytes != mib(128) || h.UnlinkedOpenFileCount != 1 {
		t.Fatalf("recovered gauges=%d/%d want %d/1",
			h.UnlinkedOpenFileBytes, h.UnlinkedOpenFileCount, mib(128))
	}
}

func TestR11UnlinkedOpenFilesPartialProcFD0000PreservesGauges(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root")
	}
	e := fixture(t)
	e.DiskUsed = 0.90
	e.MkStatProc(t, 1, "systemd", "S", "")
	if err := os.MkdirAll(filepath.Join(e.ProcDir, "1", "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.MkStatProc(t, 4001, "fluent-bit", "S", "")
	e.mkDeletedFD(t, 4001, 3, "/var/log/a.log")
	e.stubDeletedFDStats(map[string]deletedStat{"4001:3": {dev: 1, ino: 10, size: mib(128)}})

	chk := e.H.Check(wdeps.CheckUnlinkedOpenFiles)
	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		PidsOnce:     func() []int { return []int{1, 4001} },
		PidsOK:       func() bool { return true },
	}
	chk.Run(context.Background(), ce)
	if e.H.UnlinkedOpenFileBytes != mib(128) || e.H.UnlinkedOpenFileCount != 1 {
		t.Fatalf("setup gauges=%d/%d want %d/1", e.H.UnlinkedOpenFileBytes, e.H.UnlinkedOpenFileCount, mib(128))
	}

	fdDir := filepath.Join(e.ProcDir, "4001", "fd")
	if err := os.Chmod(fdDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(fdDir, 0o755) })
	e.Now = e.Now.Add(e.H.Cfg.Disk.BloatScanInterval + time.Minute)
	chk.Run(context.Background(), ce)
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckUnlinkedOpenFiles, "inconclusive")); got != 1 {
		t.Fatalf("inconclusive=%v want 1", got)
	}
	if e.H.UnlinkedOpenFileBytes != mib(128) || e.H.UnlinkedOpenFileCount != 1 {
		t.Fatalf("gauges clobbered=%d/%d want %d/1", e.H.UnlinkedOpenFileBytes, e.H.UnlinkedOpenFileCount, mib(128))
	}

	// Exited PID 4001 (ENOENT) updates gauges cleanly to 0/0.
	_ = os.Chmod(fdDir, 0o755)
	_ = os.RemoveAll(filepath.Join(e.ProcDir, "4001"))
	chk.Run(context.Background(), ce)
	if e.H.UnlinkedOpenFileBytes != 0 || e.H.UnlinkedOpenFileCount != 0 {
		t.Fatalf("recovered gauges=%d/%d want 0/0", e.H.UnlinkedOpenFileBytes, e.H.UnlinkedOpenFileCount)
	}
}

func TestUnlinkedOpenFilesProcFDUnreadablePreservesGauges(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root")
	}
	e := fixture(t)
	e.DiskUsed = 0.90
	e.MkStatProc(t, 4401, "app", "S", "")
	e.mkDeletedFD(t, 4401, 3, "/var/log/a.log")
	e.stubDeletedFDStats(map[string]deletedStat{"4401:3": {dev: 1, ino: 10, size: mib(128)}})

	chk := wdepstest.Check[*runtime.UnlinkedOpenFilesCheck](e.H, wdeps.CheckUnlinkedOpenFiles)
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
	if e.H.UnlinkedOpenFileBytes != mib(128) || e.H.UnlinkedOpenFileCount != 1 {
		t.Fatalf("setup gauges=%d/%d want %d/1", e.H.UnlinkedOpenFileBytes, e.H.UnlinkedOpenFileCount, mib(128))
	}

	fdDir := filepath.Join(e.ProcDir, "4401", "fd")
	if err := os.Chmod(fdDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(fdDir, 0o755) })

	e.Now = e.Now.Add(e.H.Cfg.Disk.BloatScanInterval + time.Minute)
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckUnlinkedOpenFiles, "inconclusive")); got != 1 {
		t.Fatalf("inconclusive=%v want 1", got)
	}
	if e.H.UnlinkedOpenFileBytes != mib(128) || e.H.UnlinkedOpenFileCount != 1 {
		t.Fatalf("gauges clobbered=%d/%d want %d/1", e.H.UnlinkedOpenFileBytes, e.H.UnlinkedOpenFileCount, mib(128))
	}

	// Restore permissions without advancing clock -> immediate recovery runs.
	if err := os.Chmod(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(fdDir, "3")); err != nil {
		t.Fatal(err)
	}
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
	if e.H.UnlinkedOpenFileBytes != 0 || e.H.UnlinkedOpenFileCount != 0 {
		t.Fatalf("recovered gauges=%d/%d want 0/0", e.H.UnlinkedOpenFileBytes, e.H.UnlinkedOpenFileCount)
	}
}

func TestW09UnlinkedOpenFilesProcIdentityFailClosed(t *testing.T) {
	e := fixture(t)
	e.DiskUsed = 0.90
	// Seed /proc/4499/comm ("fluent-bit") + deleted log fd, WITHOUT /proc/4499/stat
	// so Proc.Identity(4499) returns !ok. Must meter bytes, refuse KillPIDVerified.
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "4499", "comm"), "fluent-bit\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "4499", "cgroup"), "0::/system.slice/fluent-bit.service\n")
	e.mkDeletedFD(t, 4499, 3, "/var/log/app.log")
	e.stubDeletedFDStats(map[string]deletedStat{"4499:3": {dev: k0sDataDev(t, e.H.Cfg.K0sDataDir), ino: 77, size: mib(600)}})

	wdepstest.Check[*runtime.UnlinkedOpenFilesCheck](e.H, wdeps.CheckUnlinkedOpenFiles).Run(
		context.Background(), &wdeps.CycleEnv{WorkerActive: true})

	if e.H.UnlinkedOpenFileBytes != mib(600) || e.H.UnlinkedOpenFileCount != 1 {
		t.Fatalf("gauges=%d/%d want %d/1", e.H.UnlinkedOpenFileBytes, e.H.UnlinkedOpenFileCount, mib(600))
	}
	if len(e.Kills) != 0 {
		t.Fatalf("SIGHUP fired despite !ok Proc.Identity: %+v", e.Kills)
	}
	logs := e.LogLines(t)
	if !strings.Contains(logs, "stat identity unreadable") {
		t.Fatalf("expected stat identity unreadable log:\n%s", logs)
	}
	if strings.Contains(logs, "failed: procfs:") {
		t.Fatalf("KillPIDVerified must not be invoked when Proc.Identity returns !ok:\n%s", logs)
	}
}

func TestUnlinkedOpenFilesDedupSharedInodeAcrossSiblingPIDsInSameUnit(t *testing.T) {
	isCtrl := true
	dsPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "fluent-bit-node-a",
			Namespace: "logging",
			UID:       types.UID(wdepstest.UIDA),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "DaemonSet", Name: "fluent-bit", Controller: &isCtrl,
			}},
		},
		Spec: corev1.PodSpec{NodeName: "node-a"},
	}
	e := fixture(t, dsPod)
	e.DiskUsed = 0.90
	cgLine := "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" +
		strings.ReplaceAll(wdepstest.UIDA, "-", "_") + ".slice/cri-containerd-abc.scope\n"
	dataDev := k0sDataDev(t, e.H.Cfg.K0sDataDir)

	// Two sibling fluent-bit PIDs in the SAME DaemonSet pod hold FDs to the
	// SAME 300MiB deleted inode (dev=dataDev, ino=9001). Deduped per unitKey,
	// unitBytes is 300MiB (< 512MiB) so SIGHUP MUST NOT fire!
	for _, pid := range []int{5501, 5502} {
		e.MkStatProc(t, pid, "fluent-bit", "S", "")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, strconv.Itoa(pid), "cgroup"), cgLine)
		e.mkDeletedFD(t, pid, 3, "/var/log/containers/shared.log")
	}
	e.stubDeletedFDStats(map[string]deletedStat{
		"5501:3": {dev: dataDev, ino: 9001, size: mib(300)},
		"5502:3": {dev: dataDev, ino: 9001, size: mib(300)},
	})

	wdepstest.Check[*runtime.UnlinkedOpenFilesCheck](e.H, wdeps.CheckUnlinkedOpenFiles).Run(
		context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			Pods:         []corev1.Pod{*dsPod},
		})
	if e.H.UnlinkedOpenFileBytes != mib(300) || e.H.UnlinkedOpenFileCount != 1 {
		t.Fatalf("gauges=%d/%d want %d/1", e.H.UnlinkedOpenFileBytes, e.H.UnlinkedOpenFileCount, mib(300))
	}
	if len(e.Kills) != 0 {
		t.Fatalf("sibling PIDs sharing one 300MiB inode double-counted past 512MiB and fired SIGHUP: %+v", e.Kills)
	}
}
