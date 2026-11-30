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

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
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
