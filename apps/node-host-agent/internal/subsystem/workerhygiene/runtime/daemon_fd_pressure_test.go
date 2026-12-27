package runtime_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/runtime"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func seedProcDaemonFDs(t *testing.T, procRoot string, pid int, comm string, cmdline []string, softLimit uint64, targets []string) {
	t.Helper()
	pidDir := filepath.Join(procRoot, fmt.Sprintf("%d", pid))
	fdDir := filepath.Join(pidDir, "fd")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "comm"), []byte(comm+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "status"), []byte("Name:\t"+comm+"\nUid:\t0\t0\t0\t0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "cgroup"), []byte("0::/system.slice/"+comm+".service\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if len(cmdline) > 0 {
		if err := os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte(strings.Join(cmdline, "\x00")+"\x00"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	limits := fmt.Sprintf("Limit                     Soft Limit           Hard Limit           Units\nMax open files            %-20d %-20d files\n", softLimit, softLimit*2)
	if err := os.WriteFile(filepath.Join(pidDir, "limits"), []byte(limits), 0o644); err != nil {
		t.Fatal(err)
	}
	for i, tgt := range targets {
		if err := os.Symlink(tgt, filepath.Join(fdDir, fmt.Sprintf("%d", i+3))); err != nil {
			t.Fatal(err)
		}
	}
}

func makeTargets(n int, target string) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = target
	}
	return out
}

func TestDaemonFDPressureThreeTickHysteresisAndSampleCap(t *testing.T) {
	e := fixture(t)
	chk := wdepstest.Check[*runtime.DaemonFDPressureCheck](e.H, wdeps.CheckDaemonFDPressure)

	// 1200 sockets (>1024 sample cap) out of 1300 soft limit = 92.3% >= 85%.
	targets := makeTargets(1200, "socket:[12345]")
	targets[0] = "anon_inode:inotify"
	targets[1] = "pipe:[99]"
	targets[2] = "/var/log/pods/x.log (deleted)"
	seedProcDaemonFDs(t, e.ProcDir, 101, "containerd", nil, 1300, targets)
	// Also seed non-watched daemon at 99% to ensure only watched daemons count.
	seedProcDaemonFDs(t, e.ProcDir, 202, "random-app", nil, 10, makeTargets(9, "socket:[1]"))

	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		PidsOnce:     func() []int { return []int{101, 202} },
		PidsOK:       func() bool { return true },
	}

	// Ticks 1 & 2: must NOT latch yet (3-tick confirmation).
	chk.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchDaemonFDPressure) {
		t.Fatal("latched after 1 tick, want 3 consecutive >=85% ticks")
	}
	chk.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchDaemonFDPressure) {
		t.Fatal("latched after 2 ticks, want 3 consecutive >=85% ticks")
	}

	// Tick 3: latches with top FD categories sampled (capped at 1024).
	chk.Run(context.Background(), ce)
	if len(e.Kills) != 0 {
		t.Fatalf("must NEVER kill containerd or any daemon, got kills=%+v", e.Kills)
	}
	if !e.H.State.Exists(latchdefs.LatchDaemonFDPressure) {
		t.Fatal("expected state-daemon-fd-pressure latch after 3 consecutive >=85% ticks")
	}
	logs := e.LogLines(t)
	if !strings.Contains(logs, "STATE-ENTER: daemon-fd-pressure") || !strings.Contains(logs, "containerd") {
		t.Fatalf("expected STATE-ENTER log to mention containerd, got:\n%s", logs)
	}
	if !strings.Contains(logs, "top_fds=[") || !strings.Contains(logs, "socket=") {
		t.Fatalf("expected 1024-capped FD leak category breakdown in log, got:\n%s", logs)
	}
	// Bounded f.Readdirnames(1024) returns entries in filesystem order (not
	// lexically sorted like os.ReadDir), so verify the sampled counts sum to 1024.
	var sampledTotal int
	if _, after, ok := strings.Cut(logs, "top_fds=["); ok {
		if before, _, ok := strings.Cut(after, "]"); ok {
			for _, part := range strings.Split(before, ",") {
				if _, valStr, ok := strings.Cut(part, "="); ok {
					var n int
					if _, err := fmt.Sscanf(valStr, "%d", &n); err == nil {
						sampledTotal += n
					}
				}
			}
		}
	}
	if sampledTotal != 1024 {
		t.Fatalf("expected 1024-capped FD sample total, got %d in:\n%s", sampledTotal, logs)
	}

	// Drop to 80% (between 75% and 85% hysteresis band) — latch MUST stay armed.
	fdDir := filepath.Join(e.ProcDir, "101", "fd")
	for i := 1043; i < 1203; i++ {
		_ = os.Remove(filepath.Join(fdDir, fmt.Sprintf("%d", i)))
	}
	chk.Run(context.Background(), ce)
	if !e.H.State.Exists(latchdefs.LatchDaemonFDPressure) {
		t.Fatal("latch cleared in hysteresis band (80%), want hold until <75%")
	}

	// Drop to 60% (<75%) — latch MUST clear cleanly.
	for i := 783; i < 1043; i++ {
		_ = os.Remove(filepath.Join(fdDir, fmt.Sprintf("%d", i)))
	}
	chk.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchDaemonFDPressure) {
		t.Fatal("expected latch to clear below 75% hysteresis threshold")
	}
}

func TestDaemonFDPressureMetaDBBloatSustained15m(t *testing.T) {
	e := fixture(t)
	chk := wdepstest.Check[*runtime.DaemonFDPressureCheck](e.H, wdeps.CheckDaemonFDPressure)
	now := time.Unix(1_700_000_000, 0)
	e.H.Cfg.Seams.Host.Clock.Set(func() time.Time { return now })
	e.H.Cfg.Runtime.ContainerdMetaDBCeilingBytes = 1024
	e.H.Cfg.Runtime.ContainerdMetaDBLatencyFloor = 500 * time.Millisecond

	metaPath := filepath.Join(e.H.Cfg.K0sDataDir, "containerd/io.containerd.metadata.v1.bolt/meta.db")
	if err := os.MkdirAll(filepath.Dir(metaPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(metaPath, make([]byte, 2048), 0o644); err != nil {
		t.Fatal(err)
	}

	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		PidsOnce:     func() []int { return nil },
		PidsOK:       func() bool { return true },
	}

	// Elevated meta.db WITHOUT elevated CRI latency must NOT latch.
	e.H.CtrMetaProbeLatencySec = 0.05
	chk.Run(context.Background(), ce)
	now = now.Add(20 * time.Minute)
	chk.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchDaemonFDPressure) {
		t.Fatal("latched on meta.db bloat without elevated CRI latency")
	}

	// Elevated meta.db WITH elevated CRI latency: starts 15m timer, latches after 15m.
	e.H.CtrMetaProbeLatencySec = 0.75
	chk.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchDaemonFDPressure) {
		t.Fatal("latched before 15m sustained window")
	}
	now = now.Add(14 * time.Minute)
	chk.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchDaemonFDPressure) {
		t.Fatal("latched at 14m (<15m)")
	}
	now = now.Add(2 * time.Minute)
	chk.Run(context.Background(), ce)
	if !e.H.State.Exists(latchdefs.LatchDaemonFDPressure) {
		t.Fatal("expected latch after >=15m sustained meta.db bloat + elevated CRI latency")
	}
}

func TestDaemonFDPressureSkipsDAndZStateK0sWithoutReadingCmdline(t *testing.T) {
	for _, state := range []string{"D", "Z", "X", "x"} {
		t.Run("state_"+state, func(t *testing.T) {
			e := fixture(t)
			chk := wdepstest.Check[*runtime.DaemonFDPressureCheck](e.H, wdeps.CheckDaemonFDPressure)

			// Seed k0s worker at 95% FD usage, with stat in blocked state and cmdline present.
			seedProcDaemonFDs(t, e.ProcDir, 303, "k0s", []string{"/usr/local/bin/k0s", "worker"}, 100, makeTargets(95, "socket:[1]"))
			statLine := fmt.Sprintf("303 (k0s) %s 1 303 303 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n", state)
			if err := os.WriteFile(filepath.Join(e.ProcDir, "303", "stat"), []byte(statLine), 0o644); err != nil {
				t.Fatal(err)
			}
			// Also remove read permissions on cmdline if running non-root so reading cmdline would fail/differentiate,
			// and test both StatsOnce populated and StatsOnce nil paths.
			ceWithStats := &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{303} },
				PidsOK:       func() bool { return true },
				StatsOnce: func() map[int]procfs.Stat {
					st, ok := e.H.Proc.Stat(303)
					if !ok {
						t.Fatal("stat parse failed")
					}
					return map[int]procfs.Stat{303: st}
				},
			}
			ceNoStats := &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{303} },
				PidsOK:       func() bool { return true },
			}
			for range 4 {
				chk.Run(context.Background(), ceWithStats)
				chk.Run(context.Background(), ceNoStats)
			}
			if e.H.State.Exists(latchdefs.LatchDaemonFDPressure) {
				t.Fatalf("D/Z/X/x-state k0s pid must be skipped without matching cmdline")
			}
		})
	}
}

func TestDaemonFDPressureMatchesK0sControllerWithHoistedCmdline(t *testing.T) {
	e := fixture(t)
	chk := wdepstest.Check[*runtime.DaemonFDPressureCheck](e.H, wdeps.CheckDaemonFDPressure)

	seedProcDaemonFDs(t, e.ProcDir, 404, "k0s", []string{"/usr/local/bin/k0s", "controller"}, 100, makeTargets(90, "socket:[1]"))
	statLine := "404 (k0s) S 1 404 404 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n"
	if err := os.WriteFile(filepath.Join(e.ProcDir, "404", "stat"), []byte(statLine), 0o644); err != nil {
		t.Fatal(err)
	}
	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		PidsOnce:     func() []int { return []int{404} },
		PidsOK:       func() bool { return true },
	}
	for range 3 {
		chk.Run(context.Background(), ce)
	}
	if !e.H.State.Exists(latchdefs.LatchDaemonFDPressure) {
		t.Fatal("expected state-daemon-fd-pressure latch for k0scontroller")
	}
	if logs := e.LogLines(t); !strings.Contains(logs, "k0scontroller") {
		t.Fatalf("expected k0scontroller in STATE-ENTER log, got:\n%s", logs)
	}
}

func TestDaemonFDPressureFiltersSpoofedKubepodsNonRootAndRestrictsCiliumAgent(t *testing.T) {
	e := fixture(t)
	chk := wdepstest.Check[*runtime.DaemonFDPressureCheck](e.H, wdeps.CheckDaemonFDPressure)

	// (1) containerd running inside kubepods must be ignored.
	seedProcDaemonFDs(t, e.ProcDir, 501, "containerd", nil, 100, makeTargets(95, "socket:[1]"))
	_ = os.WriteFile(filepath.Join(e.ProcDir, "501", "cgroup"),
		[]byte("0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod"+strings.ReplaceAll(wdepstest.UIDA, "-", "_")+".slice/cri-containerd-1.scope\n"), 0o644)

	// (2) non-root kubelet in host cgroup must be ignored.
	seedProcDaemonFDs(t, e.ProcDir, 502, "kubelet", nil, 100, makeTargets(95, "socket:[1]"))
	_ = os.WriteFile(filepath.Join(e.ProcDir, "502", "status"), []byte("Name:\tkubelet\nUid:\t1000\t1000\t1000\t1000\n"), 0o644)

	// (3) cilium-agent outside kube-system pod UID (e.g. default ns pod) must be ignored.
	seedProcDaemonFDs(t, e.ProcDir, 503, "cilium-agent", nil, 100, makeTargets(95, "socket:[1]"))
	_ = os.WriteFile(filepath.Join(e.ProcDir, "503", "cgroup"),
		[]byte("0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod"+strings.ReplaceAll(wdepstest.UIDB, "-", "_")+".slice/cri-containerd-2.scope\n"), 0o644)

	// (4) cilium-agent inside host cgroup must be ignored.
	seedProcDaemonFDs(t, e.ProcDir, 504, "cilium-agent", nil, 100, makeTargets(95, "socket:[1]"))

	defaultPod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "fake-cilium", Namespace: "default", UID: types.UID(wdepstest.UIDB)},
	}
	kubeSysCilium := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "cilium-abc", Namespace: "kube-system", UID: types.UID(wdepstest.UIDC)},
	}
	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		Pods:         []corev1.Pod{defaultPod, kubeSysCilium},
		PidsOnce:     func() []int { return []int{501, 502, 503, 504} },
		PidsOK:       func() bool { return true },
	}
	for range 3 {
		chk.Run(context.Background(), ce)
	}
	if e.H.State.Exists(latchdefs.LatchDaemonFDPressure) {
		t.Fatal("spoofed kubepods/non-root/non-kube-system daemons must not latch")
	}

	// (5) Real Uid:0 cilium-agent inside verified kube-system pod UID MUST latch after 3 ticks.
	seedProcDaemonFDs(t, e.ProcDir, 505, "cilium-agent", nil, 100, makeTargets(95, "socket:[1]"))
	_ = os.WriteFile(filepath.Join(e.ProcDir, "505", "cgroup"),
		[]byte("0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod"+strings.ReplaceAll(wdepstest.UIDC, "-", "_")+".slice/cri-containerd-3.scope\n"), 0o644)
	ce.PidsOnce = func() []int { return []int{501, 502, 503, 504, 505} }
	for range 3 {
		chk.Run(context.Background(), ce)
	}
	if !e.H.State.Exists(latchdefs.LatchDaemonFDPressure) {
		t.Fatal("real kube-system root cilium-agent must latch daemon-fd-pressure")
	}
	if logs := e.LogLines(t); !strings.Contains(logs, "cilium-agent") {
		t.Fatalf("expected cilium-agent in log, got:\n%s", logs)
	}
}

func TestDaemonFDPressureRehydratesLatchAcrossAgentRestart(t *testing.T) {
	e := fixture(t)
	seedProcDaemonFDs(t, e.ProcDir, 606, "kubelet", nil, 100, makeTargets(90, "socket:[1]"))

	chk1 := wdepstest.Check[*runtime.DaemonFDPressureCheck](e.H, wdeps.CheckDaemonFDPressure)
	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		PidsOnce:     func() []int { return []int{606} },
		PidsOK:       func() bool { return true },
	}
	for range 3 {
		chk1.Run(context.Background(), ce)
	}
	if !e.H.State.Exists(latchdefs.LatchDaemonFDPressure) {
		t.Fatal("expected initial latch set")
	}

	// Simulate process restart with fresh DaemonFDPressureCheck instance (fdLatched=false in memory,
	// latch marker still on disk) while daemon recovers into hysteresis band 80% (< 0.85, >= 0.75):
	// rehydrated fdLatched must KEEP the latch held rather than prematurely clearing it!
	_ = os.RemoveAll(filepath.Join(e.ProcDir, "606", "fd"))
	seedProcDaemonFDs(t, e.ProcDir, 606, "kubelet", nil, 100, makeTargets(80, "socket:[1]"))
	chk2 := runtime.NewDaemonFDPressure(e.H.Deps)
	chk2.Run(context.Background(), ce)
	if !e.H.State.Exists(latchdefs.LatchDaemonFDPressure) {
		t.Fatal("expected rehydrated fdLatched to keep state-daemon-fd-pressure held in [0.75, 0.85) hysteresis band")
	}

	// Below ClearRatio (< 0.75): clears cleanly.
	_ = os.RemoveAll(filepath.Join(e.ProcDir, "606", "fd"))
	seedProcDaemonFDs(t, e.ProcDir, 606, "kubelet", nil, 100, makeTargets(70, "socket:[1]"))
	chk2.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchDaemonFDPressure) {
		t.Fatal("expected state-daemon-fd-pressure to clear below 0.75 ClearRatio")
	}
}

func TestDaemonFDPressureMetaDBLatchDoesNotContaminateFDHysteresis(t *testing.T) {
	e := fixture(t)
	chk := wdepstest.Check[*runtime.DaemonFDPressureCheck](e.H, wdeps.CheckDaemonFDPressure)
	now := time.Unix(1_700_000_000, 0)
	e.H.Cfg.Seams.Host.Clock.Set(func() time.Time { return now })
	e.H.Cfg.Runtime.ContainerdMetaDBCeilingBytes = 1024
	e.H.Cfg.Runtime.ContainerdMetaDBLatencyFloor = 500 * time.Millisecond

	metaPath := filepath.Join(e.H.Cfg.K0sDataDir, "containerd/io.containerd.metadata.v1.bolt/meta.db")
	if err := os.MkdirAll(filepath.Dir(metaPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(metaPath, make([]byte, 2048), 0o644); err != nil {
		t.Fatal(err)
	}
	// Seed kubelet at 80% FDs (in [0.75, 0.85) band, never reached >= 0.85).
	seedProcDaemonFDs(t, e.ProcDir, 707, "kubelet", nil, 100, makeTargets(80, "socket:[1]"))
	ce := &wdeps.CycleEnv{
		WorkerActive: true,
		PidsOnce:     func() []int { return []int{707} },
		PidsOK:       func() bool { return true },
	}

	// Trigger meta.db-only latch after 15m sustained elevated latency.
	e.H.CtrMetaProbeLatencySec = 0.75
	chk.Run(context.Background(), ce)
	now = now.Add(16 * time.Minute)
	chk.Run(context.Background(), ce)
	if !e.H.State.Exists(latchdefs.LatchDaemonFDPressure) {
		t.Fatal("expected meta.db latch after 15m")
	}

	// Run subsequent ticks while metaLatched holds LatchDaemonFDPressure and FDs stay at 80%:
	// c.fdLatched MUST remain false.
	chk.Run(context.Background(), ce)
	chk.Run(context.Background(), ce)

	// Recover meta.db latency while FDs remain at 80%: latch MUST clear cleanly!
	e.H.CtrMetaProbeLatencySec = 0.05
	chk.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchDaemonFDPressure) {
		t.Fatal("meta.db-only LatchDaemonFDPressure cross-contaminated fdLatched at 80% FDs")
	}
}

func TestDaemonFDPressureDoesNotClearLatchWhenAPIUnreachable(t *testing.T) {
	e := fixture(t)
	chk := wdepstest.Check[*runtime.DaemonFDPressureCheck](e.H, wdeps.CheckDaemonFDPressure)
	ciliumUID := "11111111-1111-1111-1111-111111111111"
	seedProcDaemonFDs(t, e.ProcDir, 808, "cilium-agent", nil, 100, makeTargets(90, "socket:[1]"))
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "808", "cgroup"),
		"0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod11111111_1111_1111_1111_111111111111.slice/cri-containerd-cilium.scope\n")

	ceOK := &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		Pods: []corev1.Pod{{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "cilium-x", UID: types.UID(ciliumUID)},
		}},
		PidsOnce: func() []int { return []int{808} },
		PidsOK:   func() bool { return true },
	}
	for range 3 {
		chk.Run(context.Background(), ceOK)
	}
	if !e.H.State.Exists(latchdefs.LatchDaemonFDPressure) {
		t.Fatal("setup: expected LatchDaemonFDPressure armed for cilium-agent")
	}

	// API outage (!APIOK): cilium-agent cannot be verified against kube-system ->
	// must NOT clear LatchDaemonFDPressure!
	ceDown := &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        false,
		PidsOnce:     func() []int { return []int{808} },
		PidsOK:       func() bool { return true },
	}
	chk.Run(context.Background(), ceDown)
	if !e.H.State.Exists(latchdefs.LatchDaemonFDPressure) {
		t.Fatal("LatchDaemonFDPressure was falsely cleared during !APIOK")
	}
}
