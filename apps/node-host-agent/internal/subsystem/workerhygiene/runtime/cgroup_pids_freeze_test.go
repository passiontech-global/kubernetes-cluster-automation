package runtime_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func setupCgroupV2Root(t *testing.T, cgRoot string) {
	t.Helper()
	wdepstest.WriteFile(t, filepath.Join(cgRoot, "cgroup.controllers"), "cpu memory pids\n")
	if err := os.MkdirAll(filepath.Join(cgRoot, "kubepods.slice"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func makePodSliceDir(t *testing.T, cgRoot, uid string) string {
	t.Helper()
	escaped := strings.ReplaceAll(uid, "-", "_")
	dir := filepath.Join(cgRoot, "kubepods.slice", "kubepods-burstable.slice",
		"kubepods-burstable-pod"+escaped+".slice")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestCgroupPidsFreezePresenceGate(t *testing.T) {
	t.Run("missing_cgroup_controllers_is_noop_and_clears_stale", func(t *testing.T) {
		e := fixture(t)
		cgRoot := filepath.Join(t.TempDir(), "cgroup")
		if err := os.MkdirAll(filepath.Join(cgRoot, "kubepods.slice"), 0o755); err != nil {
			t.Fatal(err)
		}
		e.H.Cfg.Runtime.CgroupRoot = cgRoot
		e.H.State.Enter(latchdefs.LatchCgroupFrozenWedge, "stale")
		e.H.State.Enter(latchdefs.LatchPodCgroupPidsPressure, "stale")

		chk := e.H.Check(wdeps.CheckCgroupPidsFreeze)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})

		if e.H.State.Exists(latchdefs.LatchCgroupFrozenWedge) {
			t.Fatal("expected stale LatchCgroupFrozenWedge cleared when cgroup.controllers absent")
		}
		if e.H.State.Exists(latchdefs.LatchPodCgroupPidsPressure) {
			t.Fatal("expected stale LatchPodCgroupPidsPressure cleared when cgroup.controllers absent")
		}
	})

	t.Run("missing_kubepods_slice_is_noop", func(t *testing.T) {
		e := fixture(t)
		cgRoot := filepath.Join(t.TempDir(), "cgroup")
		wdepstest.WriteFile(t, filepath.Join(cgRoot, "cgroup.controllers"), "cpu memory pids\n")
		e.H.Cfg.Runtime.CgroupRoot = cgRoot

		chk := e.H.Check(wdeps.CheckCgroupPidsFreeze)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})

		if e.H.State.Exists(latchdefs.LatchCgroupFrozenWedge) || e.H.State.Exists(latchdefs.LatchPodCgroupPidsPressure) {
			t.Fatal("expected no latches when kubepods.slice is absent")
		}
	})
}

func TestCgroupFrozenWedgeDetectAndOptInThaw(t *testing.T) {
	uidRunning := "11111111-2222-3333-4444-555555555551"
	uidTerm := "11111111-2222-3333-4444-555555555552"
	uidPending := "11111111-2222-3333-4444-555555555553"
	nowMeta := metav1.NewTime(time.Unix(1700000000, 0))

	pods := []corev1.Pod{
		{
			ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api-0", UID: types.UID(uidRunning)},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "prod", Name: "terminating-0", UID: types.UID(uidTerm),
				DeletionTimestamp: &nowMeta,
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "pending-0", UID: types.UID(uidPending)},
			Status:     corev1.PodStatus{Phase: corev1.PodPending},
		},
	}

	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-a"}}
	e := fixture(t, node, &pods[0], &pods[1], &pods[2])
	cgRoot := filepath.Join(t.TempDir(), "cgroup")
	setupCgroupV2Root(t, cgRoot)
	e.H.Cfg.Runtime.CgroupRoot = cgRoot

	runSlice := makePodSliceDir(t, cgRoot, uidRunning)
	termSlice := makePodSliceDir(t, cgRoot, uidTerm)
	pendSlice := makePodSliceDir(t, cgRoot, uidPending)

	// Terminating and Pending pods are frozen, Running pod is initially normal.
	wdepstest.WriteFile(t, filepath.Join(termSlice, "cgroup.freeze"), "1\n")
	wdepstest.WriteFile(t, filepath.Join(pendSlice, "cgroup.freeze"), "1\n")
	wdepstest.WriteFile(t, filepath.Join(runSlice, "cgroup.freeze"), "0\n")
	wdepstest.WriteFile(t, filepath.Join(runSlice, "cgroup.events"), "populated 1\nfrozen 0\n")

	chk := e.H.Check(wdeps.CheckCgroupPidsFreeze)
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: pods}

	// Cycle 1 & 2: Terminating and Pending pods MUST be ignored.
	chk.Run(context.Background(), ce)
	chk.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchCgroupFrozenWedge) {
		t.Fatal("Terminating/Pending pods must not trigger LatchCgroupFrozenWedge")
	}

	// Freeze Running pod via container scope cgroup.events: frozen 1.
	scopeDir := filepath.Join(runSlice, "cri-containerd-app1.scope")
	wdepstest.WriteFile(t, filepath.Join(scopeDir, "cgroup.events"), "populated 1\nfrozen 1\n")
	wdepstest.WriteFile(t, filepath.Join(scopeDir, "cgroup.freeze"), "1\n")

	// Cycle 1 frozen -> streak=1, no latch yet.
	chk.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchCgroupFrozenWedge) {
		t.Fatal("latched CgroupFrozenWedge after 1 cycle, want >=2")
	}

	// Cycle 2 frozen -> streak=2 -> latches, emits gauge, detect-only leaves cgroup.freeze="1".
	chk.Run(context.Background(), ce)
	if !e.H.State.Exists(latchdefs.LatchCgroupFrozenWedge) {
		t.Fatal("expected LatchCgroupFrozenWedge after 2 consecutive frozen cycles")
	}
	if got := promtestutil.ToFloat64(e.H.CgroupFrozenWedgedPods); got != 1 {
		t.Fatalf("CgroupFrozenWedgedPods = %v, want 1", got)
	}
	rawFreeze, _ := os.ReadFile(filepath.Join(scopeDir, "cgroup.freeze"))
	if strings.TrimSpace(string(rawFreeze)) != "1" {
		t.Fatalf("detect-only mode unexpectedly modified cgroup.freeze: %q", string(rawFreeze))
	}

	// Opt-in thaw enabled, but HoldLocalAction active -> must NOT write "0" and must NOT burn cooldown.
	e.H.Cfg.Runtime.CgroupThawEnabled = true
	e.H.Cfg.Coord = nodecoord.NewKube("node-a", e.CS)
	e.H.Cfg.Coord.Now = func() time.Time { return e.Now }
	_, err := e.CS.CoreV1().Nodes().Update(context.Background(), &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name: "node-a",
			Annotations: map[string]string{
				nodecond.AnnoClusterMaintenanceUntil: e.Now.Add(5 * time.Minute).UTC().Format(time.RFC3339),
			},
		},
	}, metav1.UpdateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	chk.Run(context.Background(), ce)
	rawFreeze, _ = os.ReadFile(filepath.Join(scopeDir, "cgroup.freeze"))
	if strings.TrimSpace(string(rawFreeze)) != "1" {
		t.Fatalf("HoldLocalAction active: cgroup.freeze modified to %q", string(rawFreeze))
	}

	// Release HoldLocalAction -> thaw writes "0" to cgroup.freeze!
	_, err = e.CS.CoreV1().Nodes().Update(context.Background(), &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-a"},
	}, metav1.UpdateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	e.Now = e.Now.Add(time.Minute) // expire nodecoord 30s anno cache
	chk.Run(context.Background(), ce)
	rawFreeze, _ = os.ReadFile(filepath.Join(scopeDir, "cgroup.freeze"))
	if string(rawFreeze) != "0" {
		t.Fatalf("expected opt-in thaw to write \"0\" to cgroup.freeze, got %q", string(rawFreeze))
	}

	// If re-frozen inside cooldown, cooldown prevents immediate second thaw.
	wdepstest.WriteFile(t, filepath.Join(scopeDir, "cgroup.freeze"), "1\n")
	chk.Run(context.Background(), ce)
	rawFreeze, _ = os.ReadFile(filepath.Join(scopeDir, "cgroup.freeze"))
	if strings.TrimSpace(string(rawFreeze)) != "1" {
		t.Fatalf("expected cooldown to block second thaw, got %q", string(rawFreeze))
	}

	// Unfrozen -> latch clears and gauge resets to 0.
	wdepstest.WriteFile(t, filepath.Join(scopeDir, "cgroup.events"), "populated 1\nfrozen 0\n")
	wdepstest.WriteFile(t, filepath.Join(scopeDir, "cgroup.freeze"), "0\n")
	chk.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchCgroupFrozenWedge) {
		t.Fatal("expected LatchCgroupFrozenWedge cleared after thaw")
	}
	if got := promtestutil.ToFloat64(e.H.CgroupFrozenWedgedPods); got != 0 {
		t.Fatalf("CgroupFrozenWedgedPods = %v, want 0 after clear", got)
	}
}

func TestPodCgroupPidsPressureDetectGaugeAndSafeEvict(t *testing.T) {
	uidApp := "22222222-2222-3333-4444-555555555551"
	uidSys := "22222222-2222-3333-4444-555555555552"
	uidMir := "22222222-2222-3333-4444-555555555553"

	pods := []corev1.Pod{
		{
			ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "forker", UID: types.UID(uidApp)},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{
					{Name: "worker", ContainerID: "containerd://cid-worker"},
				},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "sys-pod", UID: types.UID(uidSys)},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "default", Name: "static-mirror", UID: types.UID(uidMir),
				Annotations: map[string]string{"kubernetes.io/config.mirror": "hash1"},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		},
	}

	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-a"}}
	e := fixture(t, node, &pods[0], &pods[1], &pods[2])
	cgRoot := filepath.Join(t.TempDir(), "cgroup")
	setupCgroupV2Root(t, cgRoot)
	e.H.Cfg.Runtime.CgroupRoot = cgRoot

	appSlice := makePodSliceDir(t, cgRoot, uidApp)
	sysSlice := makePodSliceDir(t, cgRoot, uidSys)
	mirSlice := makePodSliceDir(t, cgRoot, uidMir)

	// Pod-level unlimited "max" must be ignored; container scope breaches 90% (90/100).
	wdepstest.WriteFile(t, filepath.Join(appSlice, "pids.max"), "max\n")
	wdepstest.WriteFile(t, filepath.Join(appSlice, "pids.current"), "90\n")
	appScope := filepath.Join(appSlice, "cri-containerd-cid-worker.scope")
	wdepstest.WriteFile(t, filepath.Join(appScope, "pids.max"), "100\n")
	wdepstest.WriteFile(t, filepath.Join(appScope, "pids.current"), "90\n")

	// Protected kube-system & mirror pods also at 95% -> trigger latch/gauge, NEVER evicted!
	wdepstest.WriteFile(t, filepath.Join(sysSlice, "pids.max"), "100\n")
	wdepstest.WriteFile(t, filepath.Join(sysSlice, "pids.current"), "95\n")
	wdepstest.WriteFile(t, filepath.Join(mirSlice, "pids.max"), "100\n")
	wdepstest.WriteFile(t, filepath.Join(mirSlice, "pids.current"), "95\n")

	var evictUIDs []types.UID
	e.CS.PrependReactor("create", "pods", func(action k8stesting.Action) (bool, k8sruntime.Object, error) {
		if action.GetSubresource() != "eviction" {
			return false, nil, nil
		}
		if ev, ok := action.(k8stesting.CreateAction).GetObject().(*policyv1.Eviction); ok && ev.DeleteOptions != nil && ev.DeleteOptions.Preconditions != nil && ev.DeleteOptions.Preconditions.UID != nil {
			evictUIDs = append(evictUIDs, *ev.DeleteOptions.Preconditions.UID)
		}
		return false, nil, nil
	})

	chk := e.H.Check(wdeps.CheckCgroupPidsFreeze)
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: pods}

	// Cycle 1: streak=1, no latch yet.
	chk.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchPodCgroupPidsPressure) {
		t.Fatal("latched PodCgroupPidsPressure after 1 cycle, want >=2")
	}

	// Cycle 2: streak=2 -> latches + gauge, detect-only -> 0 evictions.
	chk.Run(context.Background(), ce)
	if !e.H.State.Exists(latchdefs.LatchPodCgroupPidsPressure) {
		t.Fatal("expected LatchPodCgroupPidsPressure after 2 consecutive cycles")
	}
	if got := promtestutil.ToFloat64(e.H.PodCgroupPidsPressureRatio.WithLabelValues("prod", "forker", "worker")); got != 0.90 {
		t.Fatalf("gauge ratio(prod/forker/worker) = %v, want 0.90", got)
	}
	if evs := wdepstest.EvictActions(e.CS); len(evs) != 0 {
		t.Fatalf("detect-only mode evicted pods %v, want 0", evs)
	}

	// Opt-in evict enabled, but HoldLocalAction active -> must NOT evict and must NOT burn cooldown.
	e.H.Cfg.Runtime.PidsPressureEvictEnabled = true
	e.H.Cfg.Coord = nodecoord.NewKube("node-a", e.CS)
	e.H.Cfg.Coord.Now = func() time.Time { return e.Now }
	if _, err := e.CS.CoreV1().Nodes().Update(context.Background(), &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name: "node-a",
			Annotations: map[string]string{
				nodecond.AnnoClusterMaintenanceUntil: e.Now.Add(5 * time.Minute).UTC().Format(time.RFC3339),
			},
		},
	}, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	chk.Run(context.Background(), ce)
	if evs := wdepstest.EvictActions(e.CS); len(evs) != 0 {
		t.Fatalf("HoldLocalAction active: evicted %v, want 0", evs)
	}

	// Release HoldLocalAction -> evicts ONLY non-system non-mirror pod ("forker") with UID precondition!
	if _, err := e.CS.CoreV1().Nodes().Update(context.Background(), &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-a"},
	}, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	e.Now = e.Now.Add(time.Minute)
	chk.Run(context.Background(), ce)
	evs := wdepstest.EvictActions(e.CS)
	if len(evs) != 1 || evs[0] != "forker" {
		t.Fatalf("evicted pods = %v, want [forker] (kube-system and mirror pods must never be evicted)", evs)
	}
	if len(evictUIDs) != 1 || evictUIDs[0] != types.UID(uidApp) {
		t.Fatalf("eviction UID preconditions = %v, want [%s]", evictUIDs, uidApp)
	}

	// Cooldown prevents repeat eviction on next cycle.
	chk.Run(context.Background(), ce)
	if got := len(wdepstest.EvictActions(e.CS)); got != 1 {
		t.Fatalf("eviction count after cooldown cycle = %d, want 1", got)
	}

	// Below 90% clears latch and resets gauge.
	wdepstest.WriteFile(t, filepath.Join(appScope, "pids.current"), "10\n")
	wdepstest.WriteFile(t, filepath.Join(sysSlice, "pids.current"), "10\n")
	wdepstest.WriteFile(t, filepath.Join(mirSlice, "pids.current"), "10\n")
	chk.Run(context.Background(), ce)
	if e.H.State.Exists(latchdefs.LatchPodCgroupPidsPressure) {
		t.Fatal("expected LatchPodCgroupPidsPressure cleared when pids drop below 90%")
	}
	if got := promtestutil.CollectAndCount(e.H.PodCgroupPidsPressureRatio); got != 0 {
		t.Fatalf("expected 0 pids pressure gauge series after recovery, got %d", got)
	}
}

func TestPodCgroupPidsPressureGaugeBoundedToTenAndEnvDefaults(t *testing.T) {
	cfg := wdeps.ConfigFromEnv(wdeps.EnvDeps{NodeName: "n1"})
	if !cfg.Runtime.CgroupThawEnabled {
		t.Fatal("expected CgroupThawEnabled to default true")
	}
	if cfg.Runtime.PidsPressureEvictEnabled {
		t.Fatal("expected PidsPressureEvictEnabled to default false")
	}
	t.Setenv(envnames.EnvCgroupThawEnabled, "false")
	t.Setenv(envnames.EnvPidsPressureEvictEnabled, "true")
	cfg = wdeps.ConfigFromEnv(wdeps.EnvDeps{NodeName: "n1"})
	if cfg.Runtime.CgroupThawEnabled {
		t.Fatal("expected EnvCgroupThawEnabled=\"false\" opt-out override to apply")
	}
	if !cfg.Runtime.PidsPressureEvictEnabled {
		t.Fatal("expected EnvPidsPressureEvictEnabled=\"true\" env override to apply")
	}

	var pods []corev1.Pod
	var objs []k8sruntime.Object
	for i := range 12 {
		uid := fmt.Sprintf("33333333-2222-3333-4444-%012d", i+1)
		p := corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: fmt.Sprintf("p-%02d", i), UID: types.UID(uid)},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		}
		pods = append(pods, p)
		objs = append(objs, &pods[i])
	}
	e := fixture(t, objs...)
	cgRoot := filepath.Join(t.TempDir(), "cgroup")
	setupCgroupV2Root(t, cgRoot)
	e.H.Cfg.Runtime.CgroupRoot = cgRoot

	for _, p := range pods {
		dir := makePodSliceDir(t, cgRoot, string(p.UID))
		wdepstest.WriteFile(t, filepath.Join(dir, "pids.max"), "100\n")
		wdepstest.WriteFile(t, filepath.Join(dir, "pids.current"), "95\n")
	}

	chk := e.H.Check(wdeps.CheckCgroupPidsFreeze)
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: pods}
	chk.Run(context.Background(), ce)
	chk.Run(context.Background(), ce)
	if got := promtestutil.CollectAndCount(e.H.PodCgroupPidsPressureRatio); got != 10 {
		t.Fatalf("PodCgroupPidsPressureRatio series count = %d, want bounded 10", got)
	}
}

func TestCgroupAncestorFrozenDoesNotThawOrSpendCooldown(t *testing.T) {
	uid := "44444444-2222-3333-4444-555555555551"
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "anc-frozen", UID: types.UID(uid)},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-a"}}
	e := fixture(t, node, &pod)
	cgRoot := filepath.Join(t.TempDir(), "cgroup")
	setupCgroupV2Root(t, cgRoot)
	e.H.Cfg.Runtime.CgroupRoot = cgRoot
	e.H.Cfg.Runtime.CgroupThawEnabled = true

	podSlice := makePodSliceDir(t, cgRoot, uid)
	// Ancestor slice frozen: cgroup.events reports frozen 1, but pod's own cgroup.freeze is "0".
	wdepstest.WriteFile(t, filepath.Join(podSlice, "cgroup.events"), "populated 1\nfrozen 1\n")
	wdepstest.WriteFile(t, filepath.Join(podSlice, "cgroup.freeze"), "0\n")

	chk := e.H.Check(wdeps.CheckCgroupPidsFreeze)
	ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{pod}}

	chk.Run(context.Background(), ce)
	chk.Run(context.Background(), ce)

	if !e.H.State.Exists(latchdefs.LatchCgroupFrozenWedge) {
		t.Fatal("expected LatchCgroupFrozenWedge when cgroup.events reports frozen 1")
	}
	if got := promtestutil.ToFloat64(e.H.CgroupFrozenWedgedPods); got != 1 {
		t.Fatalf("CgroupFrozenWedgedPods = %v, want 1", got)
	}
	rawFreeze, err := os.ReadFile(filepath.Join(podSlice, "cgroup.freeze"))
	if err != nil {
		t.Fatal(err)
	}
	if string(rawFreeze) != "0\n" {
		t.Fatalf("ancestor-frozen pod cgroup.freeze was unexpectedly modified: %q", string(rawFreeze))
	}
	cooldownFile := filepath.Join(e.H.Cfg.WatchdogStateDir, "last-cgroup-thaw-"+uid)
	if _, err := os.Stat(cooldownFile); !os.IsNotExist(err) {
		t.Fatalf("expected last-cgroup-thaw-%s NOT to be spent on ancestor-frozen pod, stat err=%v", uid, err)
	}
	if logs := e.LogLines(t); strings.Contains(logs, "ACTION: cgroup-pids-freeze thawed") {
		t.Fatalf("unexpected ACTION: thawed log for ancestor-frozen pod:\n%s", logs)
	}
	if got := promtestutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckCgroupPidsFreeze, "thaw")); got != 0 {
		t.Fatalf("thaw action metric = %v, want 0 for ancestor-frozen pod", got)
	}

	// Once self cgroup.freeze is "1", cooldown wasn't burned so thaw runs immediately.
	wdepstest.WriteFile(t, filepath.Join(podSlice, "cgroup.freeze"), "1\n")
	chk.Run(context.Background(), ce)
	rawFreeze, err = os.ReadFile(filepath.Join(podSlice, "cgroup.freeze"))
	if err != nil {
		t.Fatal(err)
	}
	if string(rawFreeze) != "0" {
		t.Fatalf("expected self-frozen pod to be thawed to \"0\", got %q", string(rawFreeze))
	}
	if _, err := os.Stat(cooldownFile); err != nil {
		t.Fatalf("expected last-cgroup-thaw-%s cooldown file after self-thaw: %v", uid, err)
	}
	if logs := e.LogLines(t); !strings.Contains(logs, "ACTION: cgroup-pids-freeze thawed") {
		t.Fatalf("missing ACTION: thawed log after self-thaw:\n%s", logs)
	}
	if got := promtestutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckCgroupPidsFreeze, "thaw")); got != 1 {
		t.Fatalf("thaw action metric = %v, want 1 after self-thaw", got)
	}
}
