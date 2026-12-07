// runtime_resource_guards_test.go — coverage for the six
// runtime-resource guards (runtime/runtime_<name>.go) and the
// orphan-hostpath early return.
package runtime_test

import (
	"context"
	"fmt"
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

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/runtime"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// runActive invokes one check the way Cycle does on an active worker.
func runActive(c wdeps.Check, e *wdeps.CycleEnv) {
	c.Run(context.Background(), e)
}

// --- cgroup-dying-reclaim ---

func TestCgroupDyingReclaim(t *testing.T) {
	e := fixture(t)
	h := e.H
	cg := t.TempDir()
	h.Cfg.Runtime.CgroupRoot = cg
	wdepstest.WriteFile(t, filepath.Join(cg, "cgroup.stat"),
		"nr_descendants 10\nnr_dying_descendants 7000\nnr_delegate 0\n")
	wdepstest.WriteFile(t, filepath.Join(cg, "kubepods.slice", "cgroup.stat"),
		"nr_dying_descendants 300\n")
	// On a real host /proc/sys/vm always exists — the check writes
	// the sysctl, it does not mkdir it.
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "sys", "vm", "drop_caches"), "0\n")
	env := &wdeps.CycleEnv{WorkerActive: true}
	latch := filepath.Join(e.StateDir, "state-cgroup-dying-leak")

	runActive(wdepstest.Check[*runtime.CgroupDyingCheck](h, wdeps.CheckCgroupDying), env)
	if h.CgroupDyingDescendants != 7000 {
		t.Fatalf("descendants=%d want 7000 (max of the two files)",
			h.CgroupDyingDescendants)
	}
	if _, err := os.Stat(latch); !os.IsNotExist(err) {
		t.Fatal("latch set before ConsecNeeded")
	}
	runActive(wdepstest.Check[*runtime.CgroupDyingCheck](h, wdeps.CheckCgroupDying), env)
	if _, err := os.Stat(latch); err != nil {
		t.Fatal("cgroup-dying-leak latch missing after 2 high cycles")
	}
	if got := nhReadFile(t, filepath.Join(e.ProcDir, "sys", "vm", "drop_caches")); got != "2\n" {
		t.Fatalf("drop_caches=%q want \"2\\n\"", got)
	}
	for _, p := range []string{
		filepath.Join(cg, "memory.reclaim"),
		filepath.Join(cg, "kubepods.slice", "memory.reclaim"),
	} {
		if got := nhReadFile(t, p); got != "256M\n" {
			t.Fatalf("%s=%q want \"256M\\n\"", p, got)
		}
	}
	if h.CgroupReclaimRuns != 1 {
		t.Fatalf("reclaimRuns=%d want 1", h.CgroupReclaimRuns)
	}
	// Cooldown: a third high cycle must not reclaim again.
	runActive(wdepstest.Check[*runtime.CgroupDyingCheck](h, wdeps.CheckCgroupDying), env)
	if h.CgroupReclaimRuns != 1 {
		t.Fatalf("reclaimRuns=%d want 1 (30m cooldown held)", h.CgroupReclaimRuns)
	}
}

func TestCgroupDyingBelowThresholdNoLatch(t *testing.T) {
	e := fixture(t)
	h := e.H
	cg := t.TempDir()
	h.Cfg.Runtime.CgroupRoot = cg
	wdepstest.WriteFile(t, filepath.Join(cg, "cgroup.stat"), "nr_dying_descendants 10\n")
	runActive(wdepstest.Check[*runtime.CgroupDyingCheck](h, wdeps.CheckCgroupDying), &wdeps.CycleEnv{WorkerActive: true})
	runActive(wdepstest.Check[*runtime.CgroupDyingCheck](h, wdeps.CheckCgroupDying), &wdeps.CycleEnv{WorkerActive: true})
	if _, err := os.Stat(filepath.Join(e.StateDir, "state-cgroup-dying-leak")); !os.IsNotExist(err) {
		t.Fatal("latch set below threshold")
	}
	if h.CgroupReclaimRuns != 0 {
		t.Fatal("reclaim ran below threshold")
	}
}

// --- systemd-session-hygiene ---

func TestSystemdSessionReaper(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	dir := t.TempDir()
	h.Cfg.Runtime.SessionsDir = dir
	old := e.Now.Add(-3 * time.Hour)
	for i := 1; i <= 25; i++ {
		p := filepath.Join(dir, strconv.Itoa(i))
		wdepstest.WriteFile(t, p, "# This is private data\nSTATE=abandoned\n")
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	// An active session and a .ref companion must not count.
	wdepstest.WriteFile(t, filepath.Join(dir, "100"), "STATE=active\n")
	wdepstest.WriteFile(t, filepath.Join(dir, "100.ref"), "1\n")
	e.SDReply.Set("loginctl terminate-session", "")
	e.SDReply.Set("systemctl reset-failed", "")

	wdepstest.Check[*runtime.SystemdSessionCheck](h, wdeps.CheckSystemdSessions).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})

	if h.SystemdSessionsTotal != 26 {
		t.Fatalf("sessionsTotal=%d want 26 (.ref excluded)",
			h.SystemdSessionsTotal)
	}
	if h.SystemdSessionsStale != 25 {
		t.Fatalf("sessionsStale=%d want 25", h.SystemdSessionsStale)
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "state-systemd-session-bloat")); err != nil {
		t.Fatal("session-bloat latch missing")
	}
	if !e.SDRan("loginctl terminate-session") {
		t.Fatal("no terminate-session ran")
	}
	if h.SystemdSessionsReaped != 20 {
		t.Fatalf("reaped=%d want 20 (per-cycle cap)", h.SystemdSessionsReaped)
	}
	if !e.SDRan("systemctl reset-failed") {
		t.Fatal("reset-failed did not run")
	}
}

func TestSystemdSessionDbusLatencyLatch(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	h.Cfg.Runtime.SessionsDir = t.TempDir() // no stale sessions at all
	e.SDReply.Set("systemctl is-system-running", "running\n")
	// The D-Bus round trip eats 4s — above the 3s bar.
	e.SDHook = func(joined string) {
		if strings.Contains(joined, "is-system-running") {
			e.Now = e.Now.Add(4 * time.Second)
		}
	}
	e.SDReply.Set("systemctl reset-failed", "")

	wdepstest.Check[*runtime.SystemdSessionCheck](h, wdeps.CheckSystemdSessions).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})

	if h.SystemdDbusLatencySec < 3.5 {
		t.Fatalf("dbus latency=%.2f want ~4s", h.SystemdDbusLatencySec)
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "state-systemd-session-bloat")); err != nil {
		t.Fatal("session-bloat latch missing on slow D-Bus")
	}
}

// The PID1-frozen detector: an is-system-running probe that burns
// its whole budget with no answer is the SIGQUIT-freeze signature —
// distinct from the slow-but-answering D-Bus arm above. Two
// consecutive timeouts confirm the latch, SIGCONT pid1 is attempted
// once (rate-limited), and a prompt answer clears both streak and
// latch.
func TestSystemdInitUnresponsive(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	h.Cfg.Runtime.SessionsDir = t.TempDir()
	// No SDReply for is-system-running -> ENOENT; SDHook advances
	// the fake clock past the probe budget, simulating a call that
	// never answers inside systemdInitProbeBudget.
	e.SDHook = func(joined string) {
		if strings.Contains(joined, "is-system-running") {
			e.Now = e.Now.Add(11 * time.Second)
		}
	}
	e.SDReply.Set("kill -CONT 1", "")

	hasSigCont := func() bool {
		for _, k := range e.Kills {
			if k.PID == 1 && k.Sig == syscall.SIGCONT {
				return true
			}
		}
		return false
	}
	chk := wdepstest.Check[*runtime.SystemdSessionCheck](h, wdeps.CheckSystemdSessions)
	chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: false, SystemdProbeErr: true})
	if _, err := os.Stat(filepath.Join(e.StateDir, "state-systemd-unresponsive")); !os.IsNotExist(err) {
		t.Fatal("unresponsive latch set after a single probe timeout")
	}
	if hasSigCont() {
		t.Fatal("SIGCONT sent before the streak confirmed")
	}

	chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: false, SystemdProbeErr: true})
	if _, err := os.Stat(filepath.Join(e.StateDir, "state-systemd-unresponsive")); err != nil {
		t.Fatal("unresponsive latch missing after confirmed timeouts")
	}
	if !hasSigCont() {
		t.Fatal("SIGCONT pid1 not attempted on latch confirmation")
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "state-systemd-session-bloat")); !os.IsNotExist(err) {
		t.Fatal("probeTimedOut should not enter systemd-session-bloat")
	}

	// A prompt answer is a live manager — streak and latch clear.
	e.SDHook = nil
	e.SDReply.Set("systemctl is-system-running", "running\n")
	chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	if _, err := os.Stat(filepath.Join(e.StateDir, "state-systemd-unresponsive")); !os.IsNotExist(err) {
		t.Fatal("unresponsive latch stuck after systemd recovered")
	}
}

// An answered error — even a fast one — is a live manager, not a
// frozen PID1: the unresponsive streak must not advance.
func TestSystemdInitResponsiveErrorNoLatch(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	h.Cfg.Runtime.SessionsDir = t.TempDir()
	// is-system-running exits non-zero fast (degraded answer) —
	// SDReply can't express exit codes, so leave it unconfigured:
	// ENOENT returns immediately, well under the probe budget.
	chk := wdepstest.Check[*runtime.SystemdSessionCheck](h, wdeps.CheckSystemdSessions)
	for i := 0; i < 3; i++ {
		chk.Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	}
	if _, err := os.Stat(filepath.Join(e.StateDir, "state-systemd-unresponsive")); !os.IsNotExist(err) {
		t.Fatal("unresponsive latch set on fast answered errors")
	}
	if e.SDRan("kill -CONT 1") {
		t.Fatal("SIGCONT sent for a responsive manager")
	}
}

// --- overlayfs-stale-mount ---

func staleOverlayPod(e *env, name, uid string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: "default", UID: types.UID(uid),
		},
		Spec: corev1.PodSpec{NodeName: "node-a"},
		Status: corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:  "app",
				Image: "nginx:1.25",
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{
					Reason:  "CreateContainerError",
					Message: "failed to mount overlay: no such file or directory",
				}},
			}},
		},
	}
}

func TestOverlayFSStaleMount(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	p := staleOverlayPod(e, "stale-app", wdepstest.UIDA)
	env := &wdeps.CycleEnv{
		Pods:         []corev1.Pod{*p},
		APIOK:        true,
		WorkerActive: true,
	}
	wdepstest.Check[*runtime.OverlayFSStaleCheck](h, wdeps.CheckOverlayFSStale).Run(ctx, env)
	if e.SDRan("images rm") {
		t.Fatal("image rm before ConsecNeeded cycles")
	}
	wdepstest.Check[*runtime.OverlayFSStaleCheck](h, wdeps.CheckOverlayFSStale).Run(ctx, env)
	if !e.SDRan("images rm --sync -- docker.io/library/nginx:1.25") {
		t.Fatalf("expected normalized image rm, sdcmds=%v", e.SDCmds)
	}
	if h.OverlayFSStaleMounts < 1 {
		t.Fatal("stale-mount counter not incremented")
	}
}

func TestOverlayFSStaleMountSkipsUnmatched(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	p := staleOverlayPod(e, "plain-crash", wdepstest.UIDB)
	p.Status.ContainerStatuses[0].State.Waiting.Message = "back-off restarting failed container"
	env := &wdeps.CycleEnv{
		Pods:         []corev1.Pod{*p},
		APIOK:        true,
		WorkerActive: true,
	}
	wdepstest.Check[*runtime.OverlayFSStaleCheck](h, wdeps.CheckOverlayFSStale).Run(ctx, env)
	wdepstest.Check[*runtime.OverlayFSStaleCheck](h, wdeps.CheckOverlayFSStale).Run(ctx, env)
	if e.SDRan("images rm") {
		t.Fatal("image rm on a non-overlay Waiting message")
	}
	if h.OverlayFSStaleMounts != 0 {
		t.Fatal("counter incremented on unmatched pod")
	}
}

func TestOverlayFSStaleHoldRunningPodAndFailedUID(t *testing.T) {
	t.Run("hold_local_action_preserves_budget", func(t *testing.T) {
		e := fixture(t)
		hold := true
		e.H.Cfg.Coord = &nodecoord.Coord{
			Now: func() time.Time { return e.Now },
			GetAnnos: func(context.Context) (map[string]string, error) {
				if hold {
					return map[string]string{nodecond.KuredLockAnno: `{"nodeID":"node-a"}`}, nil
				}
				return nil, nil
			},
		}
		p := staleOverlayPod(e, "stale-held", wdepstest.UIDA)
		chk := wdepstest.Check[*runtime.OverlayFSStaleCheck](e.H, wdeps.CheckOverlayFSStale)
		ce := &wdeps.CycleEnv{Pods: []corev1.Pod{*p}, APIOK: true, WorkerActive: true}
		chk.Run(context.Background(), ce)
		chk.Run(context.Background(), ce)
		if e.SDRan("images rm") {
			t.Fatal("images rm ran despite HoldLocalAction")
		}
		hold = false
		e.Now = e.Now.Add(time.Minute)
		chk.Run(context.Background(), ce)
		if !e.SDRan("images rm --sync -- docker.io/library/nginx:1.25") {
			t.Fatalf("expected rm after HoldLocalAction cleared, sdcmds=%v", e.SDCmds)
		}
	})

	t.Run("skips_image_used_by_running_pod", func(t *testing.T) {
		e := fixture(t)
		stalePod := staleOverlayPod(e, "stale-app", wdepstest.UIDA)
		runningPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "live-app", Namespace: "default", UID: types.UID(wdepstest.UIDB)},
			Spec: corev1.PodSpec{
				NodeName:   "node-a",
				Containers: []corev1.Container{{Name: "app", Image: "nginx:1.25"}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		chk := wdepstest.Check[*runtime.OverlayFSStaleCheck](e.H, wdeps.CheckOverlayFSStale)
		ce := &wdeps.CycleEnv{Pods: []corev1.Pod{*stalePod, *runningPod}, APIOK: true, WorkerActive: true}
		chk.Run(context.Background(), ce)
		chk.Run(context.Background(), ce)
		if e.SDRan("images rm") {
			t.Fatalf("removed image actively referenced by Running pod, sdcmds=%v", e.SDCmds)
		}
	})

	t.Run("retained_failed_pod_heals_only_once", func(t *testing.T) {
		e := fixture(t)
		failedPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "failed-stale", Namespace: "default", UID: types.UID(wdepstest.UIDA)},
			Spec:       corev1.PodSpec{NodeName: "node-a"},
			Status: corev1.PodStatus{
				Phase:   corev1.PodFailed,
				Message: "failed to mount overlay: stale file handle",
				ContainerStatuses: []corev1.ContainerStatus{{
					Name:  "app",
					Image: "nginx:1.25",
				}},
			},
		}
		chk := wdepstest.Check[*runtime.OverlayFSStaleCheck](e.H, wdeps.CheckOverlayFSStale)
		ce := &wdeps.CycleEnv{Pods: []corev1.Pod{*failedPod}, APIOK: true, WorkerActive: true}
		chk.Run(context.Background(), ce)
		chk.Run(context.Background(), ce)
		if !e.SDRan("images rm --sync -- docker.io/library/nginx:1.25") {
			t.Fatalf("expected initial rm for PodFailed, sdcmds=%v", e.SDCmds)
		}
		e.SDCmds = nil
		e.Now = e.Now.Add(20 * time.Minute)
		chk.Run(context.Background(), ce)
		chk.Run(context.Background(), ce)
		if e.SDRan("images rm") {
			t.Fatalf("retained PodFailed re-triggered RmImage after cooldown: %v", e.SDCmds)
		}
	})
}

// --- io-pressure-throttler ---

func TestIOPressureThrottler(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	// Quiet PSI io on the baseline cycle — pressure must come from
	// the diskstats delta in the second cycle (plus a PSI bump).
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "pressure", "io"),
		"some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"+
			"full avg10=1.00 avg60=5.00 avg300=3.00 total=0\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "diskstats"),
		"   8       0 sda 1000 200 8000 500 300 100 6000 4000 0 2000 5000\n"+
			"   8       1 sda1 500 100 4000 250 50 50 3000 2000 0 1000 3000\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "4242", "comm"), "kopia\n")
	var reniced, ioniced []int
	h.Cfg.Seams.Host.ReniceFn = func(pid int) error { reniced = append(reniced, pid); return nil }
	h.Cfg.Seams.Host.IoniceIdleFn = func(pid int) error { ioniced = append(ioniced, pid); return nil }
	env := &wdeps.CycleEnv{
		WorkerActive: true,
		PidsOnce:     func() []int { return []int{4242} },
	}

	wdepstest.Check[*runtime.IOPressureCheck](h, wdeps.CheckIOPressure).Run(ctx, env) // baseline cycle — seeds diskstats
	if h.IOThrottledProcs != 0 {
		t.Fatal("throttled on the baseline cycle")
	}
	e.Now = e.Now.Add(time.Minute)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "pressure", "io"),
		"some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"+
			"full avg10=1.00 avg60=30.00 avg300=26.00 total=0\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "diskstats"),
		"   8       0 sda 1000 200 8000 500 400 100 6000 34000 0 32000 5000\n"+
			"   8       1 sda1 500 100 4000 250 60 50 3000 4000 0 2000 3000\n")
	wdepstest.Check[*runtime.IOPressureCheck](h, wdeps.CheckIOPressure).Run(ctx, env)

	if h.DiskWriteAwaitMs != 300 {
		t.Fatalf("writeAwait=%v want 300ms", h.DiskWriteAwaitMs)
	}
	if h.DiskIOUtilRatio != 0.5 {
		t.Fatalf("ioUtil=%v want 0.5", h.DiskIOUtilRatio)
	}
	if h.IOPSIFullAvg60 != 30 || h.IOPSIFullAvg300 != 26 {
		t.Fatalf("psi avgs=%v/%v want 30/26", h.IOPSIFullAvg60, h.IOPSIFullAvg300)
	}
	if len(reniced) != 1 || reniced[0] != 4242 {
		t.Fatalf("reniced=%v want [4242]", reniced)
	}
	if len(ioniced) != 1 || ioniced[0] != 4242 {
		t.Fatalf("ioniced=%v want [4242]", ioniced)
	}
	if h.IOThrottledProcs != 1 {
		t.Fatalf("throttled=%d want 1", h.IOThrottledProcs)
	}
	// The same pid must not be re-throttled while pressure persists.
	wdepstest.Check[*runtime.IOPressureCheck](h, wdeps.CheckIOPressure).Run(ctx, env)
	if len(reniced) != 1 {
		t.Fatalf("pid re-throttled: reniced=%v", reniced)
	}
	if h.IOThrottledProcs != 1 {
		t.Fatalf("throttled=%d want 1 (dedupe)", h.IOThrottledProcs)
	}
}

// TestIOPressurePSINeedsDiskActivity: the Linux <6.10 io_uring quirk
// (io_cqring_wait marks waiters in_iowait even for socket/timer
// sleeps) pins /proc/pressure/io `full` high on Dragonfly nodes
// whose disks are idle. Once a diskstats delta exists, high PSI
// alone must NOT engage the throttler — the PSI branch needs
// corroborating block activity (util >= 10%, per-disk await
// >= 15ms, or an inflight freeze). The await>200ms branch stays
// ungated.
func TestIOPressurePSINeedsDiskActivity(t *testing.T) {
	// One whole-disk row; counters are cumulative so each case's
	// second row encodes that cycle's deltas.
	const sdaRow = "   8       0 sda 1000 200 8000 500 %d 100 6000 %d %d %d 5000\n"
	psiHot := "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n" +
		"full avg10=1.00 avg60=46.50 avg300=40.00 total=0\n"
	psiQuiet := "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n" +
		"full avg10=1.00 avg60=5.00 avg300=3.00 total=0\n"
	for _, tc := range []struct {
		name      string
		psi       string
		wrIOS     uint64 // second-cycle counters
		wrTicks   uint64
		inflight  uint64
		ioTicks   uint64
		wantThrot bool
	}{
		// The Dragonfly shape: PSI full pinned at 46%/40% while
		// every diskstats counter is flat — zero deltas mean zero
		// util, zero await, zero inflight. No throttle.
		{"psi_only_idle_disk", psiHot, 300, 4000, 0, 2000, false},
		// Real activity under the 200ms await bar: +7000 ioTicks
		// over 60s = 11.7% util corroborates the PSI spike even
		// though pooled write await is only 10ms.
		{"psi_with_busy_disk", psiHot, 310, 4100, 0, 9000, true},
		// Queueing corroboration: +200 wrTicks over +10 wrIOS is a
		// 20ms per-disk await — under the 200ms pressure bar but
		// over the 15ms PSI-confirm floor.
		{"psi_with_queued_await", psiHot, 310, 4200, 0, 2000, true},
		// The ungated branch: 300ms pooled write await with quiet
		// PSI still throttles — diskstats-derived pressure needs
		// no PSI at all.
		{"await_alone_still_throttles", psiQuiet, 400, 34000, 0, 32000, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := fixture(t)
			h := e.H
			ctx := context.Background()
			wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "pressure", "io"), psiQuiet)
			wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "diskstats"),
				fmt.Sprintf(sdaRow, 300, 4000, 0, 2000))
			wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "4242", "comm"), "kopia\n")
			var reniced []int
			h.Cfg.Seams.Host.ReniceFn = func(pid int) error {
				reniced = append(reniced, pid)
				return nil
			}
			h.Cfg.Seams.Host.IoniceIdleFn = func(pid int) error { return nil }
			env := &wdeps.CycleEnv{
				WorkerActive: true,
				PidsOnce:     func() []int { return []int{4242} },
			}
			chk := wdepstest.Check[*runtime.IOPressureCheck](h, wdeps.CheckIOPressure)
			chk.Run(ctx, env) // baseline cycle — seeds diskstats
			e.Now = e.Now.Add(time.Minute)
			wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "pressure", "io"), tc.psi)
			wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "diskstats"),
				fmt.Sprintf(sdaRow, tc.wrIOS, tc.wrTicks, tc.inflight, tc.ioTicks))
			chk.Run(ctx, env)

			if got := len(reniced) > 0; got != tc.wantThrot {
				t.Fatalf("throttled=%v want throttled=%v", reniced, tc.wantThrot)
			}
			if got := h.IOThrottledProcs > 0; got != tc.wantThrot {
				t.Fatalf("IOThrottledProcs=%d want throttled=%v",
					h.IOThrottledProcs, tc.wantThrot)
			}
		})
	}
}

func TestIOPressureM14Guards(t *testing.T) {
	psiHot := "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n" +
		"full avg10=1.00 avg60=46.50 avg300=40.00 total=0\n"

	t.Run("cycle1_uncorroborated_psi_never_throttles", func(t *testing.T) {
		e := fixture(t)
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "pressure", "io"), psiHot)
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "diskstats"),
			"   8       0 sda 1000 200 8000 500 300 100 6000 4000 0 2000 5000\n")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "4242", "comm"), "kopia\n")
		reniced := 0
		e.H.Cfg.Seams.Host.ReniceFn = func(int) error { reniced++; return nil }
		e.H.Cfg.Seams.Host.IoniceIdleFn = func(int) error { return nil }
		wdepstest.Check[*runtime.IOPressureCheck](e.H, wdeps.CheckIOPressure).Run(
			context.Background(), &wdeps.CycleEnv{WorkerActive: true, PidsOnce: func() []int { return []int{4242} }})
		if reniced != 0 || e.H.IOThrottledProcs != 0 {
			t.Fatalf("cycle 1 without baseline delta throttled idle node: reniced=%d procs=%d", reniced, e.H.IOThrottledProcs)
		}
	})

	t.Run("both_renice_and_ionice_fail_no_action_and_recycled_comm_requalifies", func(t *testing.T) {
		e := fixture(t)
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "pressure", "io"), psiHot)
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "diskstats"),
			"   8       0 sda 1000 200 8000 500 300 100 6000 4000 0 2000 5000\n")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "4242", "comm"), "kopia\n")

		reniceFail := true
		ioniceFail := true
		reniceCalls := 0
		e.H.Cfg.Seams.Host.ReniceFn = func(int) error {
			reniceCalls++
			if reniceFail {
				return os.ErrPermission
			}
			return nil
		}
		e.H.Cfg.Seams.Host.IoniceIdleFn = func(int) error {
			if ioniceFail {
				return os.ErrPermission
			}
			return nil
		}
		chk := wdepstest.Check[*runtime.IOPressureCheck](e.H, wdeps.CheckIOPressure)
		env := &wdeps.CycleEnv{WorkerActive: true, PidsOnce: func() []int { return []int{4242} }}
		chk.Run(context.Background(), env) // baseline
		e.Now = e.Now.Add(time.Minute)
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "diskstats"),
			"   8       0 sda 1000 200 8000 500 400 100 6000 34000 0 32000 5000\n")
		chk.Run(context.Background(), env)
		if e.H.IOThrottledProcs != 0 || strings.Contains(e.LogLines(t), "ACTION: io-pressure-throttler") {
			t.Fatalf("failed renice+ionice still logged ACTION / counted throttled=%d", e.H.IOThrottledProcs)
		}

		// Succeed now, then recycle pid 4242 to another target comm (velero) -> re-qualifies.
		reniceFail = false
		ioniceFail = false
		e.Now = e.Now.Add(time.Minute)
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "diskstats"),
			"   8       0 sda 1000 200 8000 500 500 100 6000 64000 0 62000 5000\n")
		chk.Run(context.Background(), env)
		if e.H.IOThrottledProcs != 1 {
			t.Fatalf("throttled=%d want 1", e.H.IOThrottledProcs)
		}

		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "4242", "comm"), "velero\n")
		e.Now = e.Now.Add(time.Minute)
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "diskstats"),
			"   8       0 sda 1000 200 8000 500 600 100 6000 94000 0 92000 5000\n")
		before := reniceCalls
		chk.Run(context.Background(), env)
		if reniceCalls == before || e.H.IOThrottledProcs != 2 {
			t.Fatalf("recycled pid comm=velero was skipped by throttled[4242]: throttled=%d", e.H.IOThrottledProcs)
		}
	})
}

// --- conntrack-tcp-liberal-guard ---

func TestConntrackLiberalGuard(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	wdepstest.WriteFile(t, filepath.Join(e.SysNet, "neb1", "mtu"), "1300\n")
	sysctl := filepath.Join(e.ProcDir, "sys", "net", "netfilter",
		"nf_conntrack_tcp_be_liberal")
	wdepstest.WriteFile(t, sysctl, "0\n")

	wdepstest.Check[*runtime.ConntrackLiberalCheck](h, wdeps.CheckConntrackLiberal).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	if got := nhReadFile(t, sysctl); got != "1\n" {
		t.Fatalf("be_liberal=%q want \"1\\n\"", got)
	}
	if h.ConntrackLiberalFixes != 1 {
		t.Fatalf("fixes=%d want 1", h.ConntrackLiberalFixes)
	}
	// Idempotent: already 1 → no second fix.
	wdepstest.Check[*runtime.ConntrackLiberalCheck](h, wdeps.CheckConntrackLiberal).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	if h.ConntrackLiberalFixes != 1 {
		t.Fatalf("fixes=%d want 1 (idempotent)", h.ConntrackLiberalFixes)
	}
}

func TestConntrackLiberalGuardNeedsNeb1(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	// No neb1 under sysnet — the guard must not touch the sysctl.
	sysctl := filepath.Join(e.ProcDir, "sys", "net", "netfilter",
		"nf_conntrack_tcp_be_liberal")
	wdepstest.WriteFile(t, sysctl, "0\n")
	wdepstest.Check[*runtime.ConntrackLiberalCheck](h, wdeps.CheckConntrackLiberal).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	if got := nhReadFile(t, sysctl); got != "0\n" {
		t.Fatalf("be_liberal=%q want \"0\\n\" without neb1", got)
	}
	if h.ConntrackLiberalFixes != 0 {
		t.Fatal("fix written without neb1")
	}
}

// --- clock-jump-session-healer ---

func konnPodOnNode(uid string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: "konnectivity-agent-abc12", Namespace: "kube-system",
			UID: types.UID(uid),
		},
		Spec: corev1.PodSpec{NodeName: "node-a"},
	}
}

func TestClockJumpSessionHealer(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	konn := konnPodOnNode(wdepstest.UIDC)
	if _, err := e.CS.CoreV1().Pods("kube-system").Create(ctx, konn,
		metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	logs := t.TempDir()
	h.Cfg.Disk.PodLogsDir = logs
	wdepstest.WriteFile(t, filepath.Join(logs,
		"kube-system_konnectivity-agent-abc12_"+wdepstest.UIDC,
		"konnectivity-agent", "0.log"),
		"E0101 dial tcp: konnectivity-server: x509: certificate has expired or is not yet valid\n")
	wdepstest.WriteFile(t, filepath.Join(e.StateDir, "clock-stepped-at"),
		fmt.Sprintf("%d\n", e.Now.Unix()))
	env := &wdeps.CycleEnv{
		Pods:         []corev1.Pod{*konn},
		APIOK:        true,
		WorkerActive: true,
	}
	wdepstest.Check[*runtime.ClockJumpCheck](h, wdeps.CheckClockJump).Run(ctx, env)
	if n := len(wdepstest.DeleteActions(e.CS)); n != 1 {
		t.Fatalf("deletes=%d want 1 (konnectivity recreated)", n)
	}
	// Cooldown: same cycle evidence → still one delete.
	wdepstest.Check[*runtime.ClockJumpCheck](h, wdeps.CheckClockJump).Run(ctx, env)
	if n := len(wdepstest.DeleteActions(e.CS)); n != 1 {
		t.Fatalf("deletes=%d want 1 (30m cooldown held)", n)
	}
}

func TestClockJumpSessionHealerNeedsFreshMarker(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	konn := konnPodOnNode(wdepstest.UIDC)
	if _, err := e.CS.CoreV1().Pods("kube-system").Create(ctx, konn,
		metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	logs := t.TempDir()
	h.Cfg.Disk.PodLogsDir = logs
	wdepstest.WriteFile(t, filepath.Join(logs,
		"kube-system_konnectivity-agent-abc12_"+wdepstest.UIDC,
		"konnectivity-agent", "0.log"),
		"x509: certificate has expired\n")
	// Marker from 2h ago — outside the 10m attribution window.
	wdepstest.WriteFile(t, filepath.Join(e.StateDir, "clock-stepped-at"),
		fmt.Sprintf("%d\n", e.Now.Add(-2*time.Hour).Unix()))
	wdepstest.Check[*runtime.ClockJumpCheck](h, wdeps.CheckClockJump).Run(ctx, &wdeps.CycleEnv{
		Pods: []corev1.Pod{*konn}, APIOK: true, WorkerActive: true})
	if n := len(wdepstest.DeleteActions(e.CS)); n != 0 {
		t.Fatalf("deletes=%d want 0 on a stale marker", n)
	}
}

func TestClockJumpFutureMarkerIgnored(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	konn := konnPodOnNode(wdepstest.UIDC)
	if _, err := e.CS.CoreV1().Pods("kube-system").Create(ctx, konn, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	logs := t.TempDir()
	h.Cfg.Disk.PodLogsDir = logs
	wdepstest.WriteFile(t, filepath.Join(logs,
		"kube-system_konnectivity-agent-abc12_"+wdepstest.UIDC,
		"konnectivity-agent", "0.log"),
		"x509: certificate has expired\n")
	// Future marker > 1m ahead -> must be ignored as non-fresh.
	wdepstest.WriteFile(t, filepath.Join(e.StateDir, "clock-stepped-at"),
		fmt.Sprintf("%d\n", e.Now.Add(2*time.Hour).Unix()))
	wdepstest.Check[*runtime.ClockJumpCheck](h, wdeps.CheckClockJump).Run(ctx, &wdeps.CycleEnv{
		Pods: []corev1.Pod{*konn}, APIOK: true, WorkerActive: true,
	})
	if n := len(wdepstest.DeleteActions(e.CS)); n != 0 {
		t.Fatalf("deletes=%d want 0 on future-skewed marker", n)
	}
}

func TestClockJumpDeleteFailDoesNotEmitActionLog(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	konn := konnPodOnNode(wdepstest.UIDC)
	// Intentionally do NOT create konn in fake clientset -> Delete returns NotFound (KonnDeleteFailed).
	logs := t.TempDir()
	h.Cfg.Disk.PodLogsDir = logs
	wdepstest.WriteFile(t, filepath.Join(logs,
		"kube-system_konnectivity-agent-abc12_"+wdepstest.UIDC,
		"konnectivity-agent", "0.log"),
		"x509: certificate has expired\n")
	wdepstest.WriteFile(t, filepath.Join(e.StateDir, "clock-stepped-at"),
		fmt.Sprintf("%d\n", e.Now.Add(-1*time.Minute).Unix()))

	wdepstest.Check[*runtime.ClockJumpCheck](h, wdeps.CheckClockJump).Run(ctx, &wdeps.CycleEnv{
		Pods: []corev1.Pod{*konn}, APIOK: true, WorkerActive: true,
	})
	if strings.Contains(e.LogLines(t), "ACTION: clock-jump-session-healer") {
		t.Fatalf("emitted ACTION log even though DeleteKonnectivityPod did not delete:\n%s", e.LogLines(t))
	}
}

func TestClockJumpIgnoresPreStepCRILogLinesAndMatchesPostStep(t *testing.T) {
	e := fixture(t)
	ctx := context.Background()
	konn := konnPodOnNode(wdepstest.UIDC)
	if _, err := e.CS.CoreV1().Pods("kube-system").Create(ctx, konn, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	logs := t.TempDir()
	e.H.Cfg.Disk.PodLogsDir = logs
	logFile := filepath.Join(logs, "kube-system_konnectivity-agent-abc12_"+wdepstest.UIDC, "konnectivity-agent", "0.log")
	steppedAt := e.Now.Add(-1 * time.Minute)
	wdepstest.WriteFile(t, filepath.Join(e.StateDir, "clock-stepped-at"), fmt.Sprintf("%d\n", steppedAt.Unix()))

	// Pre-step CRI line: must NOT delete konn.
	preLine := steppedAt.Add(-2*time.Minute).UTC().Format(time.RFC3339Nano) + " stderr F E0101 401 Unauthorized\n"
	wdepstest.WriteFile(t, logFile, preLine)
	env := &wdeps.CycleEnv{Pods: []corev1.Pod{*konn}, APIOK: true, WorkerActive: true}
	chk := wdepstest.Check[*runtime.ClockJumpCheck](e.H, wdeps.CheckClockJump)
	chk.Run(ctx, env)
	if n := len(wdepstest.DeleteActions(e.CS)); n != 0 {
		t.Fatalf("pre-step CRI 401 line falsely triggered pod delete: deletes=%d", n)
	}

	// Post-step CRI line appended: MUST delete konn.
	postLine := preLine + steppedAt.Add(10*time.Second).UTC().Format(time.RFC3339Nano) + " stderr F E0101 401 Unauthorized\n"
	wdepstest.WriteFile(t, logFile, postLine)
	chk.Run(ctx, env)
	if n := len(wdepstest.DeleteActions(e.CS)); n != 1 {
		t.Fatalf("post-step CRI 401 line did not trigger pod delete: deletes=%d", n)
	}
}

// --- orphan-hostpath early return ---

func TestOrphanHostPathEarlyReturnSkipsPVList(t *testing.T) {
	e := fixture(t)
	h := e.H
	ctx := context.Background()
	h.Cfg.Disk.OrphanHostPathDirs = []string{t.TempDir()} // no pvc-* dirs
	// Pretend a previous cycle left counts behind — the early
	// return must still zero them.
	h.OrphanHostPathDirs = 7
	h.OrphanHostPathBytes = 999

	wdepstest.Check[*runtime.OrphanHPCheck](h, wdeps.CheckOrphanHP).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})

	for _, a := range e.CS.Actions() {
		if a.GetResource().Resource == "persistentvolumes" {
			t.Fatalf("PV list ran with zero candidates: %v", a)
		}
	}
	if h.OrphanHostPathDirs != 0 || h.OrphanHostPathBytes != 0 {
		t.Fatalf("stale gauges kept: dirs=%d bytes=%d",
			h.OrphanHostPathDirs, h.OrphanHostPathBytes)
	}
	// Sanity: with a real pvc-* dir the PV list must still run.
	prov := t.TempDir()
	if err := os.MkdirAll(filepath.Join(prov, "pvc-x"), 0o755); err != nil {
		t.Fatal(err)
	}
	h.Cfg.Disk.OrphanHostPathDirs = []string{prov}
	wdepstest.Check[*runtime.OrphanHPCheck](h, wdeps.CheckOrphanHP).Run(ctx, &wdeps.CycleEnv{WorkerActive: true})
	sawPVList := false
	for _, a := range e.CS.Actions() {
		if a.GetVerb() == "list" &&
			a.GetResource().Resource == "persistentvolumes" {
			sawPVList = true
		}
	}
	if !sawPVList {
		t.Fatal("PV list skipped while candidates exist")
	}
}

func TestOrphanHostPathHoldLocalAction(t *testing.T) {
	unrelatedPV := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "pvc-other"},
	}
	e := fixture(t, unrelatedPV)
	e.DiskUsed = 0.90
	wdepstest.WriteFile(t, e.H.Cfg.MountinfoFile, "10 1 0:1 / / rw - ext4 /dev/sda1 rw\n")
	prov := t.TempDir()
	orphanDir := filepath.Join(prov, "pvc-held-123")
	if err := os.MkdirAll(orphanDir, 0o755); err != nil {
		t.Fatal(err)
	}
	old := e.Now.Add(-48 * time.Hour)
	if err := os.Chtimes(orphanDir, old, old); err != nil {
		t.Fatal(err)
	}
	e.H.Cfg.Disk.OrphanHostPathDirs = []string{prov}
	e.H.Cfg.Coord = &nodecoord.Coord{
		Now: func() time.Time { return e.Now },
		GetAnnos: func(context.Context) (map[string]string, error) {
			return map[string]string{nodecond.KuredLockAnno: `{"nodeID":"node-a"}`}, nil
		},
	}

	wdepstest.Check[*runtime.OrphanHPCheck](e.H, wdeps.CheckOrphanHP).Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
	if _, err := os.Stat(orphanDir); err != nil {
		t.Fatalf("orphan hostpath dir removed despite HoldLocalAction: %v", err)
	}
}

// nhReadFile mirrors testutil.ReadFile without the import cycle risk —
// the suite already has writeFile; keep a local read helper.
func nhReadFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

func TestR11CgroupDyingPartialStat0000AbortsPreservesLatchAndGauge(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root")
	}
	e := fixture(t)
	cg := e.H.Cfg.Runtime.CgroupRoot
	wdepstest.WriteFile(t, filepath.Join(cg, "cgroup.stat"), "nr_dying_descendants 0\n")
	kpStat := filepath.Join(cg, "kubepods.slice", "cgroup.stat")
	wdepstest.WriteFile(t, kpStat, "nr_dying_descendants 6000\n")

	chk := e.H.Check(wdeps.CheckCgroupDying)
	ce := &wdeps.CycleEnv{WorkerActive: true}
	chk.Run(context.Background(), ce)
	chk.Run(context.Background(), ce)
	if !e.H.State.Exists(latchdefs.LatchCgroupDyingLeak) {
		t.Fatal("setup: LatchCgroupDyingLeak not armed")
	}
	if e.H.CgroupDyingDescendants != 6000 {
		t.Fatalf("setup dying=%d want 6000", e.H.CgroupDyingDescendants)
	}

	if err := os.Chmod(kpStat, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(kpStat, 0o644) })
	chk.Run(context.Background(), ce)
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCgroupDying, "abort")); got != 1 {
		t.Fatalf("abort=%v want 1", got)
	}
	if !e.H.State.Exists(latchdefs.LatchCgroupDyingLeak) {
		t.Fatal("LatchCgroupDyingLeak falsely exited when kubepods.slice/cgroup.stat returned 0o000")
	}
	if e.H.CgroupDyingDescendants != 6000 {
		t.Fatalf("CgroupDyingDescendants clobbered=%d want 6000", e.H.CgroupDyingDescendants)
	}

	// Restore with 0 dying descendants -> exits latch cleanly.
	if err := os.Chmod(kpStat, 0o644); err != nil {
		t.Fatal(err)
	}
	wdepstest.WriteFile(t, kpStat, "nr_dying_descendants 0\n")
	chk.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchCgroupDyingLeak) {
		t.Fatal("LatchCgroupDyingLeak did not exit after recovery")
	}
	if e.H.CgroupDyingDescendants != 0 {
		t.Fatalf("recovered dying=%d want 0", e.H.CgroupDyingDescendants)
	}
}
