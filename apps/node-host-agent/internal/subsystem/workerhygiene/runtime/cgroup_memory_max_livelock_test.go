package runtime_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func TestCgroupMemoryMaxLivelockObserveDefaultAndOptInEvict(t *testing.T) {
	isCtrl := true
	deployPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "web-1",
			Namespace: "app",
			UID:       types.UID(wdepstest.UIDA),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-rs", Controller: &isCtrl,
			}},
		},
		Spec:   corev1.PodSpec{NodeName: "node-a"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	readySibling := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "web-2",
			Namespace: "app",
			UID:       types.UID("33333333-3333-3333-3333-333333333333"),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-rs", Controller: &isCtrl,
			}},
		},
		Spec: corev1.PodSpec{NodeName: "node-b"},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		},
	}
	stsPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "db-0",
			Namespace: "app",
			UID:       types.UID(wdepstest.UIDB),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "StatefulSet", Name: "db", Controller: &isCtrl,
			}},
		},
		Spec:   corev1.PodSpec{NodeName: "node-a"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	e := fixture(t, deployPod, readySibling, stsPod)
	cgRoot := filepath.Join(t.TempDir(), "cgroup")
	setupCgroupV2Root(t, cgRoot)
	e.H.Cfg.Runtime.CgroupRoot = cgRoot

	// MemTotal = 10 GiB (10485760 kB); container scope under dirA has memory.min=5GiB
	// and dirB has memory.min=4GiB -> effective sum 9 GiB (ratio 0.9 > 0.80 warn).
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "meminfo"), "MemTotal:       10485760 kB\nMemAvailable:    2097152 kB\n")
	dirA := makePodSliceDir(t, cgRoot, wdepstest.UIDA)
	dirB := makePodSliceDir(t, cgRoot, wdepstest.UIDB)
	const giB = int64(1 << 30)
	// Test child container scope memory.min walk alignment with hostmetrics/collect_memory_min.go
	// under Linux cgroup v2 parent clamping semantics.
	wdepstest.WriteFile(t, filepath.Join(cgRoot, "kubepods.slice", "memory.min"), "max\n")
	wdepstest.WriteFile(t, filepath.Join(dirA, "memory.min"), fmt.Sprintf("%d\n", 5*giB))
	wdepstest.WriteFile(t, filepath.Join(dirA, "cri-containerd-app.scope", "memory.min"), fmt.Sprintf("%d\n", 5*giB))
	wdepstest.WriteFile(t, filepath.Join(dirB, "memory.min"), fmt.Sprintf("%d\n", 4*giB))

	writeMemState := func(dir string, maxEv, oomKill int64, fullAvg60 float64) {
		wdepstest.WriteFile(t, filepath.Join(dir, "memory.events"),
			fmt.Sprintf("low 0\nhigh 0\nmax %d\noom 0\noom_kill %d\n", maxEv, oomKill))
		wdepstest.WriteFile(t, filepath.Join(dir, "memory.pressure"),
			fmt.Sprintf("some avg10=50.00 avg60=%.2f avg300=40.00 total=100\nfull avg10=50.00 avg60=%.2f avg300=40.00 total=100\n", fullAvg60, fullAvg60))
	}

	chk := e.H.Check(wdeps.CheckCgroupMemoryMaxLivelock)
	runPass := func() {
		chk.Run(context.Background(), &wdeps.CycleEnv{
			WorkerActive: true,
			APIOK:        true,
			Pods:         []corev1.Pod{*deployPod, *stsPod},
		})
	}

	// Cycle 1: baseline establishes counters (dirB already has prior oom_kill=2,
	// which MUST NOT blind future livelock detection when oom_kill stays unchanged).
	writeMemState(dirA, 10, 0, 55.0)
	writeMemState(dirB, 10, 2, 55.0)
	runPass()
	if got := promtest.ToFloat64(e.H.Deps.CgroupMemoryMaxLivelockPods); got != 0 {
		t.Fatalf("baseline livelock pods=%v want 0", got)
	}
	if !strings.Contains(e.LogLines(t), "memory.min=") {
		t.Fatalf("expected memory.min overcommit suspect log from aligned container-scope walk:\n%s", e.LogLines(t))
	}

	// Cycle 2 (+1m): max grows with PSI full avg60 > 40% and oom_kill unchanged -> starts 5m sustain timer.
	e.Now = e.Now.Add(1 * time.Minute)
	writeMemState(dirA, 25, 0, 55.0)
	writeMemState(dirB, 25, 2, 55.0)
	runPass()
	if got := promtest.ToFloat64(e.H.Deps.CgroupMemoryMaxLivelockPods); got != 0 {
		t.Fatalf("livelock pods before 5m sustain=%v want 0", got)
	}

	// Cycle 3 (+6m total, >=5m sustained): default observe-only sets gauge=2 (including pod with prior oom_kill=2),
	// emits per-UID events, NEVER evicts.
	e.Now = e.Now.Add(5 * time.Minute)
	writeMemState(dirA, 50, 0, 55.0)
	writeMemState(dirB, 50, 2, 55.0)
	runPass()
	if got := promtest.ToFloat64(e.H.Deps.CgroupMemoryMaxLivelockPods); got != 2 {
		t.Fatalf("sustained livelock pods=%v want 2 (including prior oom_kill>0 pod)", got)
	}
	if evs := wdepstest.EvictActions(e.CS); len(evs) != 0 {
		t.Fatalf("observe-only default evicted pods: %v", evs)
	}

	// Enable opt-in eviction: evicts Deployment pod web-1 (has ready sibling web-2), never StatefulSet db-0.
	e.H.Cfg.Runtime.MemoryMaxLivelockEvictEnabled = true
	e.Now = e.Now.Add(1 * time.Minute)
	writeMemState(dirA, 80, 0, 55.0)
	writeMemState(dirB, 80, 2, 55.0)
	runPass()
	evs := wdepstest.EvictActions(e.CS)
	if len(evs) != 1 || evs[0] != "web-1" {
		t.Fatalf("evictions=%v want [web-1]", evs)
	}

	// Verify expired last-memmax-livelock-event-<uid> state files are pruned after 30m cooldown.
	e.Now = e.Now.Add(35 * time.Minute)
	writeMemState(dirA, 80, 0, 5.0)
	writeMemState(dirB, 80, 2, 5.0)
	runPass()
	if _, err := os.Stat(filepath.Join(e.StateDir, "last-memmax-livelock-event-"+wdepstest.UIDA)); !os.IsNotExist(err) {
		t.Fatalf("expired per-UID livelock event budget file was not pruned: err=%v", err)
	}
}

func TestCgroupMemoryMaxLivelockEnvDefaultsOff(t *testing.T) {
	t.Setenv(envnames.EnvMemoryMaxLivelockEvictEnabled, "")
	cfg := wdeps.ConfigFromEnv(wdeps.EnvDeps{})
	if cfg.Runtime.MemoryMaxLivelockEvictEnabled {
		t.Fatal("MemoryMaxLivelockEvictEnabled defaulted true, want false")
	}
	t.Setenv(envnames.EnvMemoryMaxLivelockEvictEnabled, "true")
	cfg = wdeps.ConfigFromEnv(wdeps.EnvDeps{})
	if !cfg.Runtime.MemoryMaxLivelockEvictEnabled {
		t.Fatal("MemoryMaxLivelockEvictEnabled not enabled by env")
	}
}

func TestCgroupMemoryMinParentClampingPreventsFalseOvercommit(t *testing.T) {
	e := fixture(t)
	cgRoot := filepath.Join(t.TempDir(), "cgroup")
	setupCgroupV2Root(t, cgRoot)
	e.H.Cfg.Runtime.CgroupRoot = cgRoot

	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "meminfo"), "MemTotal:       10485760 kB\nMemAvailable:    5242880 kB\n")
	dirA := makePodSliceDir(t, cgRoot, wdepstest.UIDA)
	dirB := makePodSliceDir(t, cgRoot, wdepstest.UIDB)
	const giB = int64(1 << 30)
	// kubepods.slice memory.min is 0 (or capped at 4 GiB), while child pods request 9 GiB.
	// Linux cgroup v2 clamps descendants to parent effective cap -> no overcommit warning.
	wdepstest.WriteFile(t, filepath.Join(cgRoot, "kubepods.slice", "memory.min"), "0\n")
	wdepstest.WriteFile(t, filepath.Join(dirA, "memory.min"), fmt.Sprintf("%d\n", 5*giB))
	wdepstest.WriteFile(t, filepath.Join(dirB, "memory.min"), fmt.Sprintf("%d\n", 4*giB))

	chk := e.H.Check(wdeps.CheckCgroupMemoryMaxLivelock)
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
	if strings.Contains(e.LogLines(t), "memory.min=") {
		t.Fatalf("zero kubepods.slice memory.min caused false overcommit warning:\n%s", e.LogLines(t))
	}

	t.Run("empty_max_kubepods_returns_zero_no_false_overcommit", func(t *testing.T) {
		e2 := fixture(t)
		cg2 := filepath.Join(t.TempDir(), "cgroup")
		setupCgroupV2Root(t, cg2)
		e2.H.Cfg.Runtime.CgroupRoot = cg2
		wdepstest.WriteFile(t, filepath.Join(e2.ProcDir, "meminfo"), "MemTotal:       10485760 kB\nMemAvailable:    5242880 kB\n")
		wdepstest.WriteFile(t, filepath.Join(cg2, "kubepods.slice", "memory.min"), "max\n")

		e2.H.Check(wdeps.CheckCgroupMemoryMaxLivelock).Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if strings.Contains(e2.LogLines(t), "memory.min=") {
			t.Fatalf("empty kubepods.slice with memory.min=max caused false overcommit warning:\n%s", e2.LogLines(t))
		}
	})

	t.Run("finite_parent_memory_min_not_masked_by_zero_child_container_scope", func(t *testing.T) {
		e3 := fixture(t)
		cg3 := filepath.Join(t.TempDir(), "cgroup")
		setupCgroupV2Root(t, cg3)
		e3.H.Cfg.Runtime.CgroupRoot = cg3
		wdepstest.WriteFile(t, filepath.Join(e3.ProcDir, "meminfo"), "MemTotal:       10485760 kB\nMemAvailable:    2097152 kB\n")
		podA := makePodSliceDir(t, cg3, wdepstest.UIDA)
		wdepstest.WriteFile(t, filepath.Join(cg3, "kubepods.slice", "memory.min"), "max\n")
		// Parent pod sets finite 9 GiB (>80% of 10 GiB), while child container scope carries default 0.
		wdepstest.WriteFile(t, filepath.Join(podA, "memory.min"), fmt.Sprintf("%d\n", 9*giB))
		wdepstest.WriteFile(t, filepath.Join(podA, "cri-containerd-app.scope", "memory.min"), "0\n")

		e3.H.Check(wdeps.CheckCgroupMemoryMaxLivelock).Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
		if !strings.Contains(e3.LogLines(t), "memory.min=") {
			t.Fatalf("finite parent memory.min was masked by zero child container scope:\n%s", e3.LogLines(t))
		}
	})
}
