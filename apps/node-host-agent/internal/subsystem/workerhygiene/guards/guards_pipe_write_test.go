// guards_pipe_write_test.go — pipe-write-freeze (A1) coverage: the
// state-S pipe_write persist window, the per-pod Warning Event
// dedupe + re-arm, the state-D exclusion (DstateCheck's class) and
// the host-process exclusion.
package guards_test

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/guards"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

// mkPipeWriteProc lays a fake process with the given state + wchan
// and its own cgroup file — inside a kubepods pod cgroup when uid
// is set (the podUIDForPID attribution the check shares with
// zombie/psi), in a host system.slice cgroup when uid is "".
func mkPipeWriteProc(t *testing.T, e *env, pid int, comm, state, wchan, uid string) {
	t.Helper()
	e.MkStatProc(t, pid, comm, state, wchan)
	cg := "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod" +
		strings.ReplaceAll(uid, "-", "_") + ".slice/cri-containerd-x.scope\n"
	if uid == "" {
		cg = "0::/system.slice/hostdaemon.service\n"
	}
	if err := os.WriteFile(filepath.Join(e.ProcDir, strconv.Itoa(pid), "cgroup"),
		[]byte(cg), 0o644); err != nil {
		t.Fatal(err)
	}
}

// pipeWriteEnv builds the hand-run CycleEnv for the fake proc tree.
func pipeWriteEnv(pod *corev1.Pod, pids ...int) *wdeps.CycleEnv {
	return &wdeps.CycleEnv{
		WorkerActive: true,
		Pods:         []corev1.Pod{*pod},
		PidsOnce:     func() []int { return pids },
	}
}

// TestPipeWriteFreezePersistsTwoCyclesAndEvents — the roadmap A1
// contract: state-S + wchan=pipe_write counts only after the
// 2-cycle persist window, then lands ONE ContainerPipeWriteBlocked
// Warning on the owning pod (deduped for the rest of the freeze).
func TestPipeWriteFreezePersistsTwoCyclesAndEvents(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "frozen", Namespace: "default",
			UID: types.UID(wdepstest.UIDA)},
		Spec:   corev1.PodSpec{NodeName: "node-a"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	e := fixture(t, pod)
	h := e.H
	ctx := context.Background()
	mkPipeWriteProc(t, e, 700, "myapp", "S", "pipe_write", wdepstest.UIDA)
	run := func() {
		wdepstest.Check[*guards.PipeWriteCheck](h, wdeps.CheckPipeWrite).
			Run(ctx, pipeWriteEnv(pod, 700))
	}

	run() // streak 1 of 2 — inside the persist window, nothing yet
	if h.PipeBlockedProcs != 0 {
		t.Fatalf("blocked=%d on the first cycle (persist window not met)",
			h.PipeBlockedProcs)
	}
	if got := e.LogLines(t); strings.Contains(got, "pipe-write-freeze") {
		t.Fatalf("suspect line inside the persist window:\n%s", got)
	}
	run() // streak 2 — frozen, suspect line + event
	if h.PipeBlockedProcs != 1 {
		t.Fatalf("blocked=%d after two stuck cycles, want 1", h.PipeBlockedProcs)
	}
	if got := e.LogLines(t); !strings.Contains(got,
		"stuck in state-S pipe_write 2 cycles") {
		t.Fatalf("suspect line missing the persist evidence:\n%s", got)
	}
	evs, err := e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != "ContainerPipeWriteBlocked" {
		t.Fatalf("events=%+v want one ContainerPipeWriteBlocked", evs.Items)
	}
	if evs.Items[0].Regarding.Name != "frozen" {
		t.Fatalf("event regarding=%q want pod frozen", evs.Items[0].Regarding.Name)
	}
	run() // dedupe: the freeze persists, no second event
	evs, _ = e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if len(evs.Items) != 1 {
		t.Fatalf("dedupe failed: %d events in one freeze", len(evs.Items))
	}
	if h.PipeBlockedProcs != 1 {
		t.Fatalf("blocked=%d while the freeze persists, want 1", h.PipeBlockedProcs)
	}

	// Recovery: the wchan drains — streak cleared, marker re-armed,
	// gauge drops without a fake 0 (it just reports this cycle).
	mkPipeWriteProc(t, e, 700, "myapp", "S", "0", wdepstest.UIDA)
	run()
	if h.PipeBlockedProcs != 0 {
		t.Fatalf("blocked=%d after recovery, want 0", h.PipeBlockedProcs)
	}

	// Re-freeze on the SAME pid: the re-armed marker must allow a
	// fresh event after the window rebuilds (a pod recovered and
	// froze again re-pages). Advance the fixture clock so the new
	// EventTime/name differs (the frozen clock would mint an
	// identical event name).
	e.Fixture.Now = e.Fixture.Now.Add(time.Minute)
	mkPipeWriteProc(t, e, 700, "myapp", "S", "pipe_write", wdepstest.UIDA)
	run()
	run()
	evs, _ = e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if len(evs.Items) != 2 {
		t.Fatalf("re-freeze events=%d, want a fresh event", len(evs.Items))
	}
}

// TestPipeWriteFreezeIgnoresDStateAndHostProcs — a "D" state
// pipe_write is the d-state-storm detector's class, not this one;
// a process outside pod cgroups (host daemon, shim) is never a
// candidate.
func TestPipeWriteFreezeIgnoresDStateAndHostProcs(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "frozen", Namespace: "default",
			UID: types.UID(wdepstest.UIDA)},
		Spec:   corev1.PodSpec{NodeName: "node-a"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	e := fixture(t, pod)
	h := e.H
	ctx := context.Background()
	// pid 701: pod process, but state D — DstateCheck's domain.
	mkPipeWriteProc(t, e, 701, "myapp", "D", "pipe_write", wdepstest.UIDA)
	// pid 702: state S + pipe_write but a host system.slice cgroup —
	// excluded by attribution, not by its own state.
	mkPipeWriteProc(t, e, 702, "hostdaemon", "S", "pipe_write", "")
	run := func() {
		wdepstest.Check[*guards.PipeWriteCheck](h, wdeps.CheckPipeWrite).
			Run(ctx, pipeWriteEnv(pod, 701, 702))
	}
	run()
	run()
	if h.PipeBlockedProcs != 0 {
		t.Fatalf("blocked=%d, want 0 (D-state and host procs excluded)",
			h.PipeBlockedProcs)
	}
	evs, err := e.CS.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 0 {
		t.Fatalf("events=%d, want 0", len(evs.Items))
	}
}

func TestR10PipeWriteCheckAPIOKFalseDefersEventUntilRecovery(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "ghost-pod",
			Namespace: "default",
			UID:       types.UID(wdepstest.UIDA),
		},
		Spec:   corev1.PodSpec{NodeName: "node-a"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	e := fixture(t, pod)
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "700", "stat"),
		"700 (myapp) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 777 0 0\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "700", "wchan"), "pipe_write\n")
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "700", "cgroup"),
		"0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod"+
			strings.ReplaceAll(wdepstest.UIDA, "-", "_")+".slice/cri-containerd-abc.scope\n")

	chk := e.H.Check(wdeps.CheckPipeWrite)
	pidsFn := func() []int { return []int{700} }
	pidsOK := func() bool { return true }

	// Cycles 1-2 with APIOK=false (pod list unavailable): must NOT mark evented[uid]=true.
	downEnv := &wdeps.CycleEnv{WorkerActive: true, APIOK: false, PidsOnce: pidsFn, PidsOK: pidsOK}
	chk.Run(context.Background(), downEnv)
	chk.Run(context.Background(), downEnv)

	evs, err := e.CS.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 0 {
		t.Fatalf("unexpected events while APIOK=false: %+v", evs.Items)
	}

	// Cycle 3: API recovers with pod present -> ContainerPipeWriteBlocked Warning Event MUST be emitted!
	upEnv := &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		Pods:         []corev1.Pod{*pod},
		PidsOnce:     pidsFn,
		PidsOK:       pidsOK,
	}
	chk.Run(context.Background(), upEnv)
	evs, err = e.CS.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != "ContainerPipeWriteBlocked" {
		t.Fatalf("events=%+v want 1 ContainerPipeWriteBlocked after API recovery", evs.Items)
	}

	// Cycle 4: still frozen -> event remains deduped (count stays 1).
	chk.Run(context.Background(), upEnv)
	evs, err = e.CS.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 {
		t.Fatalf("events=%d want 1 (deduped)", len(evs.Items))
	}
}

func TestR13PipeWriteEACCESPreservesStreakEventedAndGauge(t *testing.T) {
	setupBlockedPod := func(t *testing.T) (*env, *corev1.Pod, string) {
		t.Helper()
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "ghost-pod",
				Namespace: "default",
				UID:       types.UID(wdepstest.UIDA),
			},
			Spec:   corev1.PodSpec{NodeName: "node-a"},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		e := fixture(t, pod)
		e.MkStatProc(t, 1, "systemd", "S", "")
		pdir := filepath.Join(e.ProcDir, "700")
		wdepstest.WriteFile(t, filepath.Join(pdir, "stat"),
			"700 (myapp) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 777 0 0\n")
		wdepstest.WriteFile(t, filepath.Join(pdir, "wchan"), "pipe_write\n")
		wdepstest.WriteFile(t, filepath.Join(pdir, "cgroup"),
			"0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod"+
				strings.ReplaceAll(wdepstest.UIDA, "-", "_")+".slice/cri-containerd-abc.scope\n")
		return e, pod, pdir
	}

	assertEventCount := func(t *testing.T, e *env, want int) {
		t.Helper()
		evs, err := e.CS.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, ev := range evs.Items {
			if ev.Reason == "ContainerPipeWriteBlocked" {
				count++
			}
		}
		if count != want {
			t.Fatalf("ContainerPipeWriteBlocked events=%d want %d (all=%+v)", count, want, evs.Items)
		}
	}

	for _, tc := range []struct {
		name string
		elem string
	}{
		{name: "wchan_0000", elem: "wchan"},
		{name: "cgroup_0000", elem: "cgroup"},
		{name: "stat_0000", elem: "stat"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if os.Geteuid() == 0 {
				t.Skip("chmod 0000 does not block root")
			}
			e, _, pdir := setupBlockedPod(t)
			ctx := context.Background()
			target := filepath.Join(pdir, tc.elem)
			t.Cleanup(func() { _ = os.Chmod(target, 0o644) })

			// Cycle 1: streak=1 (pre-persist), PipeBlockedProcs=0, ok=1.
			e.H.Cycle(ctx)
			if e.H.PipeBlockedProcs != 0 {
				t.Fatalf("cycle 1 PipeBlockedProcs=%d want 0", e.H.PipeBlockedProcs)
			}
			if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckPipeWrite, "ok")); got != 1 {
				t.Fatalf("cycle 1 ok=%v want 1", got)
			}

			// Transient EACCES on target file: must abort and preserve streak=1.
			if err := os.Chmod(target, 0o000); err != nil {
				t.Fatal(err)
			}
			e.H.Cycle(ctx)
			if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckPipeWrite, "abort")); got != 1 {
				t.Fatalf("pre-persist %s EACCES abort=%v want 1", tc.elem, got)
			}
			if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckPipeWrite, "ok")); got != 1 {
				t.Fatalf("pre-persist %s EACCES ok=%v want 1", tc.elem, got)
			}
			if e.H.PipeBlockedProcs != 0 {
				t.Fatalf("pre-persist %s EACCES PipeBlockedProcs=%d want 0", tc.elem, e.H.PipeBlockedProcs)
			}
			assertEventCount(t, e, 0)

			// Restore permissions: preserved streak advances 1->2 immediately on recovery.
			if err := os.Chmod(target, 0o644); err != nil {
				t.Fatal(err)
			}
			e.H.Cycle(ctx)
			if e.H.PipeBlockedProcs != 1 {
				t.Fatalf("recovery PipeBlockedProcs=%d want 1 (streak was wiped)", e.H.PipeBlockedProcs)
			}
			if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckPipeWrite, "ok")); got != 2 {
				t.Fatalf("recovery ok=%v want 2", got)
			}
			assertEventCount(t, e, 1)

			// Post-persist EACCES: must abort, preserve PipeBlockedProcs=1, and preserve evented[uid].
			if err := os.Chmod(target, 0o000); err != nil {
				t.Fatal(err)
			}
			e.H.Cycle(ctx)
			if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckPipeWrite, "abort")); got != 2 {
				t.Fatalf("post-persist %s EACCES abort=%v want 2", tc.elem, got)
			}
			if e.H.PipeBlockedProcs != 1 {
				t.Fatalf("post-persist %s EACCES PipeBlockedProcs=%d want 1 preserved", tc.elem, e.H.PipeBlockedProcs)
			}
			assertEventCount(t, e, 1)

			// Restore permissions while still blocked: must NOT emit a duplicate Warning Event.
			if err := os.Chmod(target, 0o644); err != nil {
				t.Fatal(err)
			}
			e.Fixture.Now = e.Fixture.Now.Add(time.Minute)
			e.H.Cycle(ctx)
			if e.H.PipeBlockedProcs != 1 {
				t.Fatalf("post-recovery PipeBlockedProcs=%d want 1", e.H.PipeBlockedProcs)
			}
			if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckPipeWrite, "ok")); got != 3 {
				t.Fatalf("post-recovery ok=%v want 3", got)
			}
			assertEventCount(t, e, 1)
		})
	}

	t.Run("genuine_enoent_exited_pid_cleans_streak_evented_and_gauge", func(t *testing.T) {
		e, pod, pdir := setupBlockedPod(t)
		ctx := context.Background()

		// Cycles 1-2 arm PipeBlockedProcs=1 and emit 1 ContainerPipeWriteBlocked event.
		e.H.Cycle(ctx)
		e.H.Cycle(ctx)
		if e.H.PipeBlockedProcs != 1 {
			t.Fatalf("setup PipeBlockedProcs=%d want 1", e.H.PipeBlockedProcs)
		}
		assertEventCount(t, e, 1)

		// Simulate PID 700 exiting mid-sweep (ENOENT while PidsOnce still returns 700).
		if err := os.RemoveAll(pdir); err != nil {
			t.Fatal(err)
		}
		e.H.Check(wdeps.CheckPipeWrite).Run(ctx, &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			Pods:         []corev1.Pod{*pod},
			PidsOnce:     func() []int { return []int{1, 700} },
			PidsOK:       func() bool { return true },
		})
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckPipeWrite, "abort")); got != 0 {
			t.Fatalf("ENOENT abort=%v want 0", got)
		}
		if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckPipeWrite, "ok")); got != 3 {
			t.Fatalf("ENOENT ok=%v want 3", got)
		}
		if e.H.PipeBlockedProcs != 0 {
			t.Fatalf("ENOENT PipeBlockedProcs=%d want 0", e.H.PipeBlockedProcs)
		}

		// Re-create the frozen process on the same pod+pid: streak and evented were
		// dropped on ENOENT, so it must require 2 fresh cycles and emit a fresh event.
		e.Fixture.Now = e.Fixture.Now.Add(time.Minute)
		wdepstest.WriteFile(t, filepath.Join(pdir, "stat"),
			"700 (myapp) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 777 0 0\n")
		wdepstest.WriteFile(t, filepath.Join(pdir, "wchan"), "pipe_write\n")
		wdepstest.WriteFile(t, filepath.Join(pdir, "cgroup"),
			"0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod"+
				strings.ReplaceAll(wdepstest.UIDA, "-", "_")+".slice/cri-containerd-abc.scope\n")

		e.H.Cycle(ctx)
		if e.H.PipeBlockedProcs != 0 {
			t.Fatalf("re-freeze cycle 1 PipeBlockedProcs=%d want 0 (streak not dropped on ENOENT)", e.H.PipeBlockedProcs)
		}
		assertEventCount(t, e, 1)

		e.H.Cycle(ctx)
		if e.H.PipeBlockedProcs != 1 {
			t.Fatalf("re-freeze cycle 2 PipeBlockedProcs=%d want 1", e.H.PipeBlockedProcs)
		}
		assertEventCount(t, e, 2)
	})
}

func TestPipeWriteSkipsWchanReadForHostProcs(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root")
	}
	e := fixture(t)
	ctx := context.Background()
	mkPipeWriteProc(t, e, 710, "hostdaemon", "S", "pipe_write", "")
	wchanPath := filepath.Join(e.ProcDir, "710", "wchan")
	if err := os.Chmod(wchanPath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(wchanPath, 0o644) })

	wdepstest.Check[*guards.PipeWriteCheck](e.H, wdeps.CheckPipeWrite).
		Run(ctx, pipeWriteEnv(&corev1.Pod{}, 710))

	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckPipeWrite, "ok")); got != 1 {
		t.Fatalf("host proc with unreadable wchan must skip wchan read via cgroup filter: ok=%v want 1", got)
	}
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckPipeWrite, "abort")); got != 0 {
		t.Fatalf("host proc with unreadable wchan must not abort: abort=%v want 0", got)
	}
}
