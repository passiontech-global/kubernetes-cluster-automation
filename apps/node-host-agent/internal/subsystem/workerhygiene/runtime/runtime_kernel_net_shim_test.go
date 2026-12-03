// runtime_kernel_net_shim_test.go — the kernel-net-shim-hygiene
// guard: listen/softnet drops must rise for two consecutive cycles
// before the latch trips (a one-off burst is not degradation), and
// the containerd-shim RSS half trips immediately on a 200MiB shim or
// a 1.5GiB total — including the pid+task-id watchdog warning.
package runtime_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func writeNetstat(t *testing.T, procDir string, drops, ovfl int64) {
	t.Helper()
	// The check reads <ProcRoot>/1/net/netstat (init's netns, not the
	// pod's) — the fixture plants the file where the reader looks.
	dir := filepath.Join(procDir, "1", "net")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf("TcpExt: ListenDrops ListenOverflows\n"+
		"TcpExt: %d %d\n", drops, ovfl)
	wdepstest.WriteFile(t, filepath.Join(dir, "netstat"), body)
}

func writeSoftnet(t *testing.T, procDir string, lines ...string) {
	t.Helper()
	dir := filepath.Join(procDir, "net")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	wdepstest.WriteFile(t, filepath.Join(dir, "softnet_stat"),
		strings.Join(lines, "\n")+"\n")
}

func mkShim(t *testing.T, e *env, pid, rssKB int, task string) {
	t.Helper()
	// Linux TASK_COMM_LEN truncates /proc/<pid>/comm to 15 bytes:
	// "containerd-shim".
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, fmt.Sprint(pid), "comm"),
		"containerd-shim\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, fmt.Sprint(pid), "status"),
		fmt.Sprintf("Name:\tcontainerd-shim\nVmRSS:\t%d kB\n", rssKB))
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, fmt.Sprint(pid), "cmdline"),
		"/var/lib/k0s/bin/containerd-shim-runc-v2\x00-namespace\x00k8s.io\x00-id\x00"+task+
			"\x00-address\x00/run/k0s/containerd.sock")
	e.Live[pid] = true
}

func TestKernelNetShimHygieneCheck(t *testing.T) {
	e := fixture(t)
	writeNetstat(t, e.ProcDir, 10, 5)
	writeSoftnet(t, e.ProcDir,
		"00000064 00000000 00000003 00000000 00000000",
		"00000064 00000002 00000000 00000000 00000000")
	// One 250MiB shim — the individual threshold is 200MiB.
	mkShim(t, e, 777, 250*1024, "task-abc123")
	// A small healthy shim must still count toward the total.
	mkShim(t, e, 778, 20*1024, "task-ok")

	// Cycle 1: drop counters seed the baseline (no streak yet); the
	// oversized shim already degrades on its own threshold.
	e.H.Cycle(context.Background())
	latchPath := filepath.Join(e.StateDir,
		latchdefs.LatchFilePrefix+latchdefs.LatchKernelNetShim)
	if _, err := os.Stat(latchPath); err != nil {
		t.Fatal("shim over 200MiB did not enter the latch")
	}
	if log := e.LogLines(t); !strings.Contains(log, "pid=777") ||
		!strings.Contains(log, "task=task-abc123") {
		t.Fatalf("watchdog warning missing pid/task:\n%s", log)
	}
	c := e.H.Check(wdeps.CheckKernelNetShim)
	if c == nil {
		t.Fatal("kernel-net-shim-hygiene check not registered")
	}
	if got := e.H.Series.ContainerdShimMaxRSSBytes; got != 250<<20 {
		t.Fatalf("shim max rss=%d want %d", got, 250<<20)
	}
	if got := e.H.Series.ContainerdShimTotalRSSBytes; got != 270<<20 {
		t.Fatalf("shim total rss=%d want %d", got, 270<<20)
	}
	if got := e.H.Series.KernelSoftnetDrops; got != 2 {
		t.Fatalf("softnet drops=%d want 2", got)
	}
	if got := e.H.Series.KernelSoftnetTimeSqueeze; got != 3 {
		t.Fatalf("softnet time_squeeze=%d want 3", got)
	}

	// Shrink the shims and clear the drops: next cycle must exit the
	// latch — the streak never reached 2 rising cycles.
	os.Remove(filepath.Join(e.ProcDir, "777", "status"))
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "777", "status"),
		"Name:\tcontainerd-shim-runc-v2\nVmRSS:\t40960 kB\n")
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latchPath); !os.IsNotExist(err) {
		t.Fatal("latch held after shim RSS + drops cleared")
	}

	// Now drive the kernel-drop half alone: drops must RISE for two
	// consecutive cycles before the latch trips.
	writeNetstat(t, e.ProcDir, 20, 5) // rising cycle 1
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latchPath); !os.IsNotExist(err) {
		t.Fatal("latch tripped on the first rising cycle")
	}
	writeNetstat(t, e.ProcDir, 30, 5) // rising cycle 2 -> latch
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latchPath); err != nil {
		t.Fatal("latch missing after 2 rising drop cycles")
	}
	// Flat counters release the streak — but the latch exits only
	// when no half is still degraded.
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latchPath); !os.IsNotExist(err) {
		t.Fatal("latch held with drops flat and shims small")
	}

	// The node-agent textfile carries all five new series.
	td := t.TempDir()
	e.H.Cfg.TextfileDir = td
	e.H.WriteNodeAgentPromTextfile()
	prom, err := os.ReadFile(filepath.Join(
		td, "node-agent-hygiene.prom"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"node_agent_kernel_listen_drops_total ",
		"node_agent_kernel_softnet_drops_total ",
		"node_agent_kernel_softnet_time_squeeze_total ",
		"node_agent_containerd_shim_max_rss_bytes ",
		"node_agent_containerd_shim_total_rss_bytes ",
	} {
		if !strings.Contains(string(prom), want) {
			t.Fatalf("textfile missing %s:\n%s", want, prom)
		}
	}
}

func mkShimNS(t *testing.T, e *env, pid, rssKB int, ns, task string) {
	t.Helper()
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, fmt.Sprint(pid), "comm"),
		"containerd-shim\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, fmt.Sprint(pid), "status"),
		fmt.Sprintf("Name:\tcontainerd-shim\nVmRSS:\t%d kB\n", rssKB))
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, fmt.Sprint(pid), "cmdline"),
		"/usr/bin/containerd-shim-runc-v2\x00-namespace\x00"+ns+"\x00-id\x00"+task+
			"\x00-address\x00/run/containerd/containerd.sock")
	e.Live[pid] = true
}

// TestKernelNetShimHighDensityHealthyNoFalsePositive — incident 2026-11-27
// nonprod worker-06: 120 healthy k8s.io shims at 14 MiB each (1680 MiB total,
// above the 1536 MiB floor but under 120 * 20 MiB = 2400 MiB) must NOT latch.
// Pushing them to 22 MiB each (2640 MiB > 2400 MiB) must still trip the latch.
func TestKernelNetShimHighDensityHealthyNoFalsePositive(t *testing.T) {
	e := fixture(t)
	writeNetstat(t, e.ProcDir, 10, 0)
	writeSoftnet(t, e.ProcDir, "00000064 00000000 00000000 00000000 00000000")
	for i := range 120 {
		mkShim(t, e, 2000+i, 14*1024, fmt.Sprintf("pod-task-%d", i))
	}
	latchPath := filepath.Join(e.StateDir,
		latchdefs.LatchFilePrefix+latchdefs.LatchKernelNetShim)

	e.H.Cycle(context.Background())
	if _, err := os.Stat(latchPath); !os.IsNotExist(err) {
		t.Fatalf("high-density healthy k8s.io shims (120x14MiB) falsely latched")
	}

	// Now leak every shim past 20 MiB (22 MiB * 120 = 2640 MiB > 2400 MiB).
	for i := range 120 {
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, fmt.Sprint(2000+i), "status"),
			fmt.Sprintf("Name:\tcontainerd-shim\nVmRSS:\t%d kB\n", 22*1024))
	}
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latchPath); err != nil {
		t.Fatal("leaking high-density k8s.io shims (120x22MiB) failed to latch")
	}
}

// TestKernelNetShimDetectsNonK8sRogueDockerShim — incident 2026-11-27
// nonprod worker-06: a non-k8s containerd-shim (-namespace moby from a
// host Docker container outside k0s) must latch KernelNetShimDegraded
// with explicit ns=moby evidence regardless of small RSS.
func TestKernelNetShimDetectsNonK8sRogueDockerShim(t *testing.T) {
	e := fixture(t)
	writeNetstat(t, e.ProcDir, 10, 0)
	writeSoftnet(t, e.ProcDir, "00000064 00000000 00000000 00000000 00000000")
	mkShim(t, e, 3001, 14*1024, "k8s-task-1")
	mkShimNS(t, e, 3002, 11*1024, "moby", "9d2e662123e5")
	latchPath := filepath.Join(e.StateDir,
		latchdefs.LatchFilePrefix+latchdefs.LatchKernelNetShim)

	e.H.Cycle(context.Background())
	if _, err := os.Stat(latchPath); err != nil {
		t.Fatal("rogue non-k8s moby shim did not enter KernelNetShimDegraded latch")
	}
	if log := e.LogLines(t); !strings.Contains(log, "ns=moby") ||
		!strings.Contains(log, "pid=3002") || !strings.Contains(log, "task=9d2e662123e5") {
		t.Fatalf("watchdog warning missing rogue non-k8s shim details:\n%s", log)
	}
}

func mkShimNSCgroup(t *testing.T, e *env, pid, rssKB int, ns, task, cgroup string) {
	t.Helper()
	mkShimNS(t, e, pid, rssKB, ns, task)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, fmt.Sprint(pid), "cgroup"), cgroup)
}

// TestKernelNetShimAllowsEmbeddedConcourseShimsInKubepods — Concourse workers
// run embedded containerd (-namespace concourse) inside their Kubernetes pod
// cgroup (/kubepods.slice/.../garden/...). Those shims must NOT trigger the
// rogue non-k8s shim latch, must count toward k8sShimCount for the dynamic
// totalLimit budget, and must STILL trip the >200MiB individual RSS leak check.
func TestKernelNetShimAllowsEmbeddedConcourseShimsInKubepods(t *testing.T) {
	e := fixture(t)
	writeNetstat(t, e.ProcDir, 10, 0)
	writeSoftnet(t, e.ProcDir, "00000064 00000000 00000000 00000000 00000000")

	// 75 k8s.io shims at 18 MiB (1350 MiB) + 35 concourse shims at 11 MiB (385 MiB)
	// = 1735 MiB total: exceeds the 1536 MiB floor and 75*20=1500 MiB, while staying
	// under (75+35)*20 = 2200 MiB when embedded pod shims are counted.
	for i := range 75 {
		mkShim(t, e, 4000+i, 18*1024, fmt.Sprintf("k8s-task-%d", i))
	}
	cgroups := []string{
		"0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1234.slice/cri-containerd-abcd.scope/garden/handle-1\n",
		"12:pids:/kubepods/burstable/pod1234/garden/handle-2\n0::/kubepods/burstable/pod1234/garden/handle-2\n",
		"0::/kubepods.slice/kubepods-pod5678.slice/cri-containerd-ef01.scope/garden/handle-3\n",
	}
	for i := range 35 {
		mkShimNSCgroup(t, e, 5000+i, 11*1024, "concourse",
			fmt.Sprintf("concourse-step-%d", i), cgroups[i%len(cgroups)])
	}

	latchPath := filepath.Join(e.StateDir,
		latchdefs.LatchFilePrefix+latchdefs.LatchKernelNetShim)
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latchPath); !os.IsNotExist(err) {
		t.Fatalf("embedded concourse shims in kubepods falsely latched:\n%s", e.LogLines(t))
	}
	if log := e.LogLines(t); strings.Contains(log, "rogue non-k8s containerd-shim") {
		t.Fatalf("unexpected rogue-shim log for embedded concourse shims:\n%s", log)
	}

	// Individual RSS leak guard (>200 MiB) still covers embedded pod shims.
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "5000", "status"),
		fmt.Sprintf("Name:\tcontainerd-shim\nVmRSS:\t%d kB\n", 210*1024))
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latchPath); err != nil {
		t.Fatal("leaking embedded concourse shim (>200MiB) failed to latch")
	}
	if log := e.LogLines(t); !strings.Contains(log, "pid=5000") ||
		!strings.Contains(log, "task=concourse-step-0") {
		t.Fatalf("leak watchdog warning missing concourse shim pid/task:\n%s", log)
	}
}

func TestKernelNetShimDetectsRogueNonK8sShimsWithHostCgroups(t *testing.T) {
	cases := []struct {
		name   string
		ns     string
		cgroup string
	}{
		{
			name:   "host-docker",
			ns:     "moby",
			cgroup: "0::/system.slice/docker.service\n",
		},
		{
			name:   "host-concourse-outside-kubepods",
			ns:     "concourse",
			cgroup: "0::/system.slice/concourse-worker.service\n",
		},
		{
			name:   "spoofed-unit-name-kubepods.service",
			ns:     "default",
			cgroup: "0::/system.slice/kubepods.service\n",
		},
		{
			name:   "user-slice-session",
			ns:     "moby",
			cgroup: "0::/user.slice/user-1000.slice/session-1.scope\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := fixture(t)
			writeNetstat(t, e.ProcDir, 10, 0)
			writeSoftnet(t, e.ProcDir, "00000064 00000000 00000000 00000000 00000000")
			mkShim(t, e, 6001, 14*1024, "k8s-task")
			mkShimNSCgroup(t, e, 6002, 11*1024, tc.ns, "rogue-task", tc.cgroup)

			e.H.Cycle(context.Background())
			latchPath := filepath.Join(e.StateDir,
				latchdefs.LatchFilePrefix+latchdefs.LatchKernelNetShim)
			if _, err := os.Stat(latchPath); err != nil {
				t.Fatalf("%s: expected KernelNetShimDegraded latch", tc.name)
			}
			if log := e.LogLines(t); !strings.Contains(log, "ns="+tc.ns) ||
				!strings.Contains(log, "pid=6002") {
				t.Fatalf("%s: missing rogue shim evidence in log:\n%s", tc.name, log)
			}
		})
	}
}

func TestKernelNetShimUnreadableCgroupPreservesLatch(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root reads")
	}
	e := fixture(t)
	writeNetstat(t, e.ProcDir, 10, 0)
	writeSoftnet(t, e.ProcDir, "00000064 00000000 00000000 00000000 00000000")
	mkShimNS(t, e, 7001, 11*1024, "moby", "rogue-1")

	latchPath := filepath.Join(e.StateDir,
		latchdefs.LatchFilePrefix+latchdefs.LatchKernelNetShim)
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latchPath); err != nil {
		t.Fatal("initial rogue shim cycle did not latch")
	}

	// Replace rogue shim with a non-k8s shim whose cgroup file cannot be read:
	// shimInconclusive must prevent clearing the existing latch.
	delete(e.Live, 7001)
	if err := os.RemoveAll(filepath.Join(e.ProcDir, "7001")); err != nil {
		t.Fatal(err)
	}
	mkShimNSCgroup(t, e, 7002, 11*1024, "concourse", "conc-1",
		"0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1.slice/garden/conc-1\n")
	cgPath := filepath.Join(e.ProcDir, "7002", "cgroup")
	if err := os.Chmod(cgPath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(cgPath, 0o600) })

	e.H.Cycle(context.Background())
	if _, err := os.Stat(latchPath); err != nil {
		t.Fatal("unreadable cgroup cleared existing KernelNetShimDegraded latch")
	}
}

func TestR10KernelNetShimShimStatusUnreadablePreservesLatchAndGauges(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root")
	}
	e := fixture(t)
	mkShim(t, e, 5000, 250*1024, "task-shim-leak")
	e.H.Cycle(context.Background())
	if !e.H.State.Exists(latchdefs.LatchKernelNetShim) {
		t.Fatal("setup: LatchKernelNetShim not armed")
	}
	wantBytes := int64(250 * 1024 << 10)
	if e.H.Series.ContainerdShimMaxRSSBytes != wantBytes || e.H.Series.ContainerdShimTotalRSSBytes != wantBytes {
		t.Fatalf("setup gauges=%d/%d want %d", e.H.Series.ContainerdShimMaxRSSBytes, e.H.Series.ContainerdShimTotalRSSBytes, wantBytes)
	}

	statusPath := filepath.Join(e.ProcDir, "5000", "status")
	if err := os.Chmod(statusPath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(statusPath, 0o644) })

	e.H.Cycle(context.Background())
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckKernelNetShim, "abort")); got != 1 {
		t.Fatalf("abort=%v want 1", got)
	}
	if !e.H.State.Exists(latchdefs.LatchKernelNetShim) {
		t.Fatal("LatchKernelNetShim falsely exited when /proc/5000/status returned 0o000")
	}
	if e.H.Series.ContainerdShimMaxRSSBytes != wantBytes || e.H.Series.ContainerdShimTotalRSSBytes != wantBytes {
		t.Fatalf("shim RSS gauges clobbered: max=%d total=%d want %d",
			e.H.Series.ContainerdShimMaxRSSBytes, e.H.Series.ContainerdShimTotalRSSBytes, wantBytes)
	}

	// Recovery: restore status with healthy 20MiB RSS -> exits latch and updates gauges.
	if err := os.Chmod(statusPath, 0o644); err != nil {
		t.Fatal(err)
	}
	mkShim(t, e, 5000, 20*1024, "task-shim-leak")
	e.H.Cycle(context.Background())
	if e.H.State.Exists(latchdefs.LatchKernelNetShim) {
		t.Fatal("LatchKernelNetShim did not exit after shim RSS recovery")
	}
	if e.H.Series.ContainerdShimMaxRSSBytes != 20*1024<<10 {
		t.Fatalf("recovered max RSS=%d want %d", e.H.Series.ContainerdShimMaxRSSBytes, 20*1024<<10)
	}
}

func TestR12KernelNetShimStatAndComm0000PreservesLatchAndGauges(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root")
	}
	e := fixture(t)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "1", "net", "netstat"), "TcpExt: ListenDrops ListenOverflows\nTcpExt: 0 0\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "net", "softnet_stat"), "00000001 00000000 00000000\n")

	pdir := filepath.Join(e.ProcDir, "7001")
	statPath := filepath.Join(pdir, "stat")
	commPath := filepath.Join(pdir, "comm")
	statusPath := filepath.Join(pdir, "status")
	wdepstest.WriteFile(t, statPath, "7001 (containerd-shim) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")
	wdepstest.WriteFile(t, commPath, "containerd-shim\n")
	wdepstest.WriteFile(t, filepath.Join(pdir, "cmdline"), "containerd-shim-runc-v2\x00-id\x00abc\x00")
	wdepstest.WriteFile(t, statusPath, fmt.Sprintf("VmRSS:\t%d kB\n", 300*1024))

	chk := e.H.Check(wdeps.CheckKernelNetShim)
	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		PidsOnce:     func() []int { return []int{1, 7001} },
		PidsOK:       func() bool { return true },
	}
	chk.Run(context.Background(), ce)
	if !latched(e, latchdefs.LatchKernelNetShim) {
		t.Fatal("setup: LatchKernelNetShim not armed")
	}
	wantRSS := int64(300) << 20
	if e.H.ContainerdShimMaxRSSBytes != wantRSS {
		t.Fatalf("setup maxRSS=%d want %d", e.H.ContainerdShimMaxRSSBytes, wantRSS)
	}

	if err := os.Chmod(statPath, 0o000); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(commPath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Chmod(statPath, 0o644)
		_ = os.Chmod(commPath, 0o644)
	})

	chk.Run(context.Background(), ce)
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckKernelNetShim, "abort")); got != 1 {
		t.Fatalf("abort=%v want 1", got)
	}
	if !latched(e, latchdefs.LatchKernelNetShim) {
		t.Fatal("LatchKernelNetShim exited on /proc/7001/{stat,comm} 0o000")
	}
	if e.H.ContainerdShimMaxRSSBytes != wantRSS {
		t.Fatalf("ContainerdShimMaxRSSBytes clobbered=%d want %d", e.H.ContainerdShimMaxRSSBytes, wantRSS)
	}

	// Restore and drop RSS -> exits cleanly.
	_ = os.Chmod(statPath, 0o644)
	_ = os.Chmod(commPath, 0o644)
	wdepstest.WriteFile(t, statusPath, "VmRSS:\t10240 kB\n")
	chk.Run(context.Background(), ce)
	if latched(e, latchdefs.LatchKernelNetShim) {
		t.Fatal("LatchKernelNetShim did not exit after recovery")
	}
}

func runWithFIFOGuard(t *testing.T, fifoPath string, fn func()) {
	t.Helper()
	t.Cleanup(func() {
		if f, err := os.OpenFile(fifoPath, os.O_RDWR, 0); err == nil {
			_ = f.Close()
		}
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("blocked opening FIFO %s (violates D/Z/X mmBlocked safety)", fifoPath)
	}
}

func TestR14KernelNetShimAndVMADZXStateSafety(t *testing.T) {
	t.Run("kernel_net_shim_dzx_with_fifo_cmdline_never_opens_cmdline", func(t *testing.T) {
		e := fixture(t)
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "1", "net", "netstat"),
			"TcpExt: ListenDrops ListenOverflows\nTcpExt: 0 0\n")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "net", "softnet_stat"),
			"00000001 00000000 00000000\n")

		for _, tc := range []struct {
			pid   int
			state string
		}{
			{7100, "D"},
			{7101, "Z"},
			{7102, "X"},
		} {
			pdir := filepath.Join(e.ProcDir, fmt.Sprint(tc.pid))
			wdepstest.WriteFile(t, filepath.Join(pdir, "stat"),
				fmt.Sprintf("%d (containerd-shim) %s 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n",
					tc.pid, tc.state))
			wdepstest.WriteFile(t, filepath.Join(pdir, "comm"), "containerd-shim\n")
			wdepstest.WriteFile(t, filepath.Join(pdir, "status"), "VmRSS:\t1024 kB\n")
			cmdFIFO := filepath.Join(pdir, "cmdline")
			if err := unix.Mkfifo(cmdFIFO, 0o644); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if f, err := os.OpenFile(cmdFIFO, os.O_RDWR, 0); err == nil {
					_ = f.Close()
				}
			})
		}

		chk := e.H.Check(wdeps.CheckKernelNetShim)
		// Test both StatsOnce==nil and StatsOnce missing the pids (!known path).
		done := make(chan struct{})
		go func() {
			defer close(done)
			chk.Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{7100, 7101, 7102} },
				PidsOK:       func() bool { return true },
				StatsOnce:    func() map[int]procfs.Stat { return map[int]procfs.Stat{} },
			})
			chk.Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{7100, 7101, 7102} },
				PidsOK:       func() bool { return true },
			})
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("KernelNetShimCheck blocked opening FIFO cmdline on D/Z/X shim")
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckKernelNetShim, "ok")); got != 2 {
			t.Fatalf("ok=%v want 2", got)
		}
	})

	t.Run("vma_pressure_xstate_fifo_maps_never_opened", func(t *testing.T) {
		e := fixture(t)
		if err := os.MkdirAll(filepath.Join(e.H.Cfg.Runtime.CgroupRoot, "kubepods.slice"), 0o755); err != nil {
			t.Fatal(err)
		}
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "sys", "vm", "max_map_count"), "100\n")

		pdir := filepath.Join(e.ProcDir, "7105")
		fields := make([]string, 21)
		fields[0] = "X"
		for i := 1; i < 20; i++ {
			fields[i] = "0"
		}
		fields[20] = "2147483648"
		wdepstest.WriteFile(t, filepath.Join(pdir, "stat"),
			fmt.Sprintf("7105 (java) %s\n", strings.Join(fields, " ")))
		mapsFIFO := filepath.Join(pdir, "maps")
		if err := unix.Mkfifo(mapsFIFO, 0o644); err != nil {
			t.Fatal(err)
		}

		chk := e.H.Check(wdeps.CheckCgroupThrottle)
		runWithFIFOGuard(t, mapsFIFO, func() {
			chk.Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				APIOK:        true,
				PidsOnce:     func() []int { return []int{7105} },
				PidsOK:       func() bool { return true },
			})
		})
	})
}

func TestR15KernelNetShimStat0000AndStaleStatsOnce(t *testing.T) {
	setupNet := func(t *testing.T, e *env) {
		t.Helper()
		writeNetstat(t, e.ProcDir, 10, 5)
		writeSoftnet(t, e.ProcDir, "00000064 00000000 00000000 00000000 00000000")
	}

	t.Run("stat_0000_readable_comm_fifo_cmdline_aborts_and_preserves_latch_and_gauges", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		setupNet(t, e)
		// Cycle 1: healthy oversized shim arms latch and sets RSS gauges.
		mkShim(t, e, 7200, 250*1024, "task-r15-1")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "7200", "stat"),
			"7200 (containerd-shim) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")
		chk := e.H.Check(wdeps.CheckKernelNetShim)
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     func() []int { return []int{7200} },
			PidsOK:       func() bool { return true },
		})
		latchPath := filepath.Join(e.StateDir, latchdefs.LatchFilePrefix+latchdefs.LatchKernelNetShim)
		if _, err := os.Stat(latchPath); err != nil {
			t.Fatalf("setup: latch not armed: %v", err)
		}
		if e.H.Series.ContainerdShimMaxRSSBytes != 250<<20 || e.H.Series.ContainerdShimTotalRSSBytes != 250<<20 {
			t.Fatalf("setup gauges=%d/%d", e.H.Series.ContainerdShimMaxRSSBytes, e.H.Series.ContainerdShimTotalRSSBytes)
		}

		// Replace cmdline with FIFO and chmod stat 0o000 while comm remains readable.
		cmdFIFO := filepath.Join(e.ProcDir, "7200", "cmdline")
		_ = os.Remove(cmdFIFO)
		if err := unix.Mkfifo(cmdFIFO, 0o644); err != nil {
			t.Fatal(err)
		}
		statPath := filepath.Join(e.ProcDir, "7200", "stat")
		if err := os.Chmod(statPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(statPath, 0o644) })

		// Both StatsOnce==nil and StatsOnce omitting pid 7200 must abort without opening FIFO cmdline.
		runWithFIFOGuard(t, cmdFIFO, func() {
			chk.Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{7200} },
				PidsOK:       func() bool { return true },
			})
			chk.Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{7200} },
				PidsOK:       func() bool { return true },
				StatsOnce:    func() map[int]procfs.Stat { return map[int]procfs.Stat{} },
			})
		})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckKernelNetShim, "abort")); got != 2 {
			t.Fatalf("abort=%v want 2", got)
		}
		if _, err := os.Stat(latchPath); err != nil {
			t.Fatalf("LatchKernelNetShim cleared on abort: %v", err)
		}
		if e.H.Series.ContainerdShimMaxRSSBytes != 250<<20 || e.H.Series.ContainerdShimTotalRSSBytes != 250<<20 {
			t.Fatalf("RSS gauges clobbered on abort: %d/%d",
				e.H.Series.ContainerdShimMaxRSSBytes, e.H.Series.ContainerdShimTotalRSSBytes)
		}
	})

	t.Run("mkshim_enoent_stat_still_succeeds", func(t *testing.T) {
		e := fixture(t)
		setupNet(t, e)
		mkShim(t, e, 7201, 250*1024, "task-r15-enoent")
		chk := e.H.Check(wdeps.CheckKernelNetShim)
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			PidsOnce:     func() []int { return []int{7201} },
			PidsOK:       func() bool { return true },
		})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckKernelNetShim, "ok")); got != 1 {
			t.Fatalf("ok=%v want 1", got)
		}
		if e.H.Series.ContainerdShimMaxRSSBytes != 250<<20 {
			t.Fatalf("maxRSS=%d want %d", e.H.Series.ContainerdShimMaxRSSBytes, 250<<20)
		}
	})

	t.Run("stale_statsonce_s_while_live_stat_0000_or_x_never_opens_fifo", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		setupNet(t, e)
		pdir := filepath.Join(e.ProcDir, "7202")
		wdepstest.WriteFile(t, filepath.Join(pdir, "comm"), "containerd-shim\n")
		wdepstest.WriteFile(t, filepath.Join(pdir, "status"), "VmRSS:\t1024 kB\n")
		statPath := filepath.Join(pdir, "stat")
		wdepstest.WriteFile(t, statPath,
			"7202 (containerd-shim) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")
		cmdFIFO := filepath.Join(pdir, "cmdline")
		if err := unix.Mkfifo(cmdFIFO, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(statPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(statPath, 0o644) })

		staleSnap := map[int]procfs.Stat{
			7202: {Comm: "containerd-shim", HasComm: true, Fields: []string{"S", "1"}},
		}
		chk := e.H.Check(wdeps.CheckKernelNetShim)
		runWithFIFOGuard(t, cmdFIFO, func() {
			chk.Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{7202} },
				PidsOK:       func() bool { return true },
				StatsOnce:    func() map[int]procfs.Stat { return staleSnap },
			})
		})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckKernelNetShim, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}

		// Live stat transitions to X -> completes ok without opening FIFO cmdline.
		if err := os.Chmod(statPath, 0o644); err != nil {
			t.Fatal(err)
		}
		wdepstest.WriteFile(t, statPath,
			"7202 (containerd-shim) X 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n")
		runWithFIFOGuard(t, cmdFIFO, func() {
			chk.Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{7202} },
				PidsOK:       func() bool { return true },
				StatsOnce:    func() map[int]procfs.Stat { return staleSnap },
			})
		})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckKernelNetShim, "ok")); got != 1 {
			t.Fatalf("ok=%v want 1", got)
		}
	})
}

func TestR15VMAPressureStat0000AndMapsFIFOSafety(t *testing.T) {
	writeVMAProc := func(t *testing.T, e *env, pid int, state string, vsize int64, lines int, podUID string) (string, string) {
		t.Helper()
		pdir := filepath.Join(e.ProcDir, fmt.Sprint(pid))
		fields := make([]string, 21)
		fields[0] = state
		for i := 1; i < 20; i++ {
			fields[i] = "0"
		}
		fields[20] = fmt.Sprint(vsize)
		statPath := filepath.Join(pdir, "stat")
		wdepstest.WriteFile(t, statPath, fmt.Sprintf("%d (java) %s\n", pid, strings.Join(fields, " ")))
		if podUID != "" {
			wdepstest.WriteFile(t, filepath.Join(pdir, "cgroup"),
				"0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod"+
					strings.ReplaceAll(podUID, "-", "_")+".slice/cri-containerd-c1.scope\n")
		}
		var sb strings.Builder
		for i := range lines {
			fmt.Fprintf(&sb, "%08x-%08x r--p 00000000 00:00 0\n", i*4096, (i+1)*4096)
		}
		mapsPath := filepath.Join(pdir, "maps")
		wdepstest.WriteFile(t, mapsPath, sb.String())
		return statPath, mapsPath
	}

	t.Run("full_cycle_stat_0000_aborts_preserves_ratio_and_vmaEvented", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "vma-r15", UID: types.UID(wdepstest.UIDA)},
			Spec:       corev1.PodSpec{NodeName: "node-a"},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		}
		e := fixture(t, pod)
		e.H.Cfg.Wave3.VMAMaxCeiling = 100
		if err := os.MkdirAll(filepath.Join(e.H.Cfg.Runtime.CgroupRoot, "kubepods.slice"), 0o755); err != nil {
			t.Fatal(err)
		}
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "sys", "vm", "max_map_count"), "100\n")

		stat5001, _ := writeVMAProc(t, e, 5001, "S", 1<<30, 90, wdepstest.UIDA)
		writeVMAProc(t, e, 5002, "S", 1<<20, 5, "")

		// Cycle 1 via real Hygiene.Cycle (uses statsOnce): ratio=0.90, emits 1 PodVMAMapCountPressure event.
		e.H.Cycle(context.Background())
		if e.H.Series.VMAMaxUtilRatio != 0.90 {
			t.Fatalf("setup VMAMaxUtilRatio=%v want 0.90", e.H.Series.VMAMaxUtilRatio)
		}
		evs, err := e.CS.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
		if err != nil || len(evs.Items) != 1 || evs.Items[0].Reason != "PodVMAMapCountPressure" {
			t.Fatalf("setup events=%+v err=%v", evs.Items, err)
		}

		// chmod 0o000 /proc/5001/stat -> statsOnce omits 5001 while PidsOK() stays true.
		// Cycle MUST abort, preserve VMAMaxUtilRatio == 0.90, and preserve vmaEvented!
		if err := os.Chmod(stat5001, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(stat5001, 0o644) })
		prevAbort := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCgroupThrottle, "abort"))
		e.H.Cycle(context.Background())
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCgroupThrottle, "abort")); got != prevAbort+1 {
			t.Fatalf("abort=%v want %v", got, prevAbort+1)
		}
		if e.H.Series.VMAMaxUtilRatio != 0.90 {
			t.Fatalf("VMAMaxUtilRatio clobbered=%v want 0.90", e.H.Series.VMAMaxUtilRatio)
		}

		// Also verify StatsOnce==nil path with stat 0o000 preserves ratio and aborts.
		chk := e.H.Check(wdeps.CheckCgroupThrottle)
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			Pods:         []corev1.Pod{*pod},
		})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCgroupThrottle, "abort")); got != prevAbort+2 {
			t.Fatalf("StatsOnce==nil abort=%v want %v", got, prevAbort+2)
		}
		if e.H.Series.VMAMaxUtilRatio != 0.90 {
			t.Fatalf("StatsOnce==nil clobbered ratio=%v want 0.90", e.H.Series.VMAMaxUtilRatio)
		}

		// Restore 0o644 -> no duplicate PodVMAMapCountPressure event!
		if err := os.Chmod(stat5001, 0o644); err != nil {
			t.Fatal(err)
		}
		e.H.Cycle(context.Background())
		evs, err = e.CS.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
		if err != nil || len(evs.Items) != 1 {
			t.Fatalf("events=%d want 1 (vmaEvented was wiped)", len(evs.Items))
		}
	})

	t.Run("candidate_restat_0000_with_fifo_maps_aborts_without_blocking", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e := fixture(t)
		e.H.Cfg.Wave3.VMAMaxCeiling = 100
		if err := os.MkdirAll(filepath.Join(e.H.Cfg.Runtime.CgroupRoot, "kubepods.slice"), 0o755); err != nil {
			t.Fatal(err)
		}
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "sys", "vm", "max_map_count"), "100\n")

		pdir := filepath.Join(e.ProcDir, "5003")
		statPath := filepath.Join(pdir, "stat")
		wdepstest.WriteFile(t, statPath, "5003 (java) D 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 100 1073741824 0\n")
		mapsFIFO := filepath.Join(pdir, "maps")
		if err := unix.Mkfifo(mapsFIFO, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(statPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(statPath, 0o644) })

		fields := make([]string, 21)
		fields[0] = "S"
		fields[20] = "1073741824"
		staleSnap := map[int]procfs.Stat{
			5003: {Comm: "java", HasComm: true, Fields: fields},
		}
		e.H.Series.VMAMaxUtilRatio = 0.90
		chk := e.H.Check(wdeps.CheckCgroupThrottle)
		runWithFIFOGuard(t, mapsFIFO, func() {
			chk.Run(context.Background(), &wdeps.CycleEnv{
				WorkerActive: true,
				APIOK:        true,
				PidsOnce:     func() []int { return []int{5003} },
				PidsOK:       func() bool { return true },
				StatsOnce:    func() map[int]procfs.Stat { return staleSnap },
			})
		})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCgroupThrottle, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
		if e.H.Series.VMAMaxUtilRatio != 0.90 {
			t.Fatalf("VMAMaxUtilRatio=%v want 0.90", e.H.Series.VMAMaxUtilRatio)
		}
	})
}

func TestKernelNetShimNetstatUnreadableWhileSoftnetFlatPreservesLatch(t *testing.T) {
	armDropLatch := func(t *testing.T) (*env, string) {
		t.Helper()
		e := fixture(t)
		writeNetstat(t, e.ProcDir, 10, 0)
		writeSoftnet(t, e.ProcDir, "00000064 00000001 00000000 00000000 00000000")
		chk := e.H.Check(wdeps.CheckKernelNetShim)
		ce := &wdeps.CycleEnv{WorkerActive: true, PidsOnce: func() []int { return nil }, PidsOK: func() bool { return true }}
		chk.Run(context.Background(), ce) // baseline
		writeNetstat(t, e.ProcDir, 20, 0)
		chk.Run(context.Background(), ce) // rise 1
		writeNetstat(t, e.ProcDir, 30, 0)
		chk.Run(context.Background(), ce) // rise 2 -> armed
		if !e.H.State.Exists(latchdefs.LatchKernelNetShim) {
			t.Fatal("setup: LatchKernelNetShim not armed")
		}
		return e, filepath.Join(e.ProcDir, "1", "net", "netstat")
	}

	t.Run("EACCES_0000_preserves_and_recovers", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not block root")
		}
		e, netstatPath := armDropLatch(t)
		if err := os.Chmod(netstatPath, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(netstatPath, 0o644) })

		chk := e.H.Check(wdeps.CheckKernelNetShim)
		ce := &wdeps.CycleEnv{WorkerActive: true, PidsOnce: func() []int { return nil }, PidsOK: func() bool { return true }}
		chk.Run(context.Background(), ce)
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckKernelNetShim, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
		if !e.H.State.Exists(latchdefs.LatchKernelNetShim) {
			t.Fatal("LatchKernelNetShim falsely exited when netstat returned EACCES")
		}

		if err := os.Chmod(netstatPath, 0o644); err != nil {
			t.Fatal(err)
		}
		chk.Run(context.Background(), ce) // flat after recovery -> exits
		if e.H.State.Exists(latchdefs.LatchKernelNetShim) {
			t.Fatal("LatchKernelNetShim did not exit after flat recovery")
		}
	})

	t.Run("ENOENT_after_contributing_preserves_latch", func(t *testing.T) {
		e, netstatPath := armDropLatch(t)
		if err := os.Remove(netstatPath); err != nil {
			t.Fatal(err)
		}
		chk := e.H.Check(wdeps.CheckKernelNetShim)
		ce := &wdeps.CycleEnv{WorkerActive: true, PidsOnce: func() []int { return nil }, PidsOK: func() bool { return true }}
		chk.Run(context.Background(), ce)
		if !e.H.State.Exists(latchdefs.LatchKernelNetShim) {
			t.Fatal("LatchKernelNetShim falsely exited when previously readable netstat vanished")
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckKernelNetShim, "abort")); got != 1 {
			t.Fatalf("abort=%v want 1", got)
		}
	})
}
