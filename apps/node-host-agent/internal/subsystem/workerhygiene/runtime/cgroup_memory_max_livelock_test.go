package runtime_test

import (
	"context"
	"fmt"
	"path/filepath"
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

	// MemTotal = 10 GiB (10485760 kB); sum(memory.min) = 9 GiB -> ratio 0.9 (> 0.80 warn).
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "meminfo"), "MemTotal:       10485760 kB\nMemAvailable:    2097152 kB\n")
	dirA := makePodSliceDir(t, cgRoot, wdepstest.UIDA)
	dirB := makePodSliceDir(t, cgRoot, wdepstest.UIDB)
	const giB = int64(1 << 30)
	wdepstest.WriteFile(t, filepath.Join(dirA, "memory.min"), fmt.Sprintf("%d\n", 5*giB))
	wdepstest.WriteFile(t, filepath.Join(dirB, "memory.min"), fmt.Sprintf("%d\n", 4*giB))

	writeMemState := func(dir string, maxEv int64, fullAvg60 float64) {
		wdepstest.WriteFile(t, filepath.Join(dir, "memory.events"),
			fmt.Sprintf("low 0\nhigh 0\nmax %d\noom 0\noom_kill 0\n", maxEv))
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

	// Cycle 1: baseline establishes counters + memory.min ratio=0.9.
	writeMemState(dirA, 10, 55.0)
	writeMemState(dirB, 10, 55.0)
	runPass()
	if got := promtest.ToFloat64(e.H.Deps.CgroupMemoryMaxLivelockPods); got != 0 {
		t.Fatalf("baseline livelock pods=%v want 0", got)
	}
	if got := promtest.ToFloat64(e.H.Deps.KubepodsMemoryMinRatio); got < 0.89 || got > 0.91 {
		t.Fatalf("KubepodsMemoryMinRatio=%v want ~0.9", got)
	}

	// Cycle 2 (+1m): max grows with PSI full avg60 > 40% and oom_kill==0 -> starts 5m sustain timer.
	e.Now = e.Now.Add(1 * time.Minute)
	writeMemState(dirA, 25, 55.0)
	writeMemState(dirB, 25, 55.0)
	runPass()
	if got := promtest.ToFloat64(e.H.Deps.CgroupMemoryMaxLivelockPods); got != 0 {
		t.Fatalf("livelock pods before 5m sustain=%v want 0", got)
	}

	// Cycle 3 (+6m total, >=5m sustained): default observe-only sets gauge=2, emits events, NEVER evicts.
	e.Now = e.Now.Add(5 * time.Minute)
	writeMemState(dirA, 50, 55.0)
	writeMemState(dirB, 50, 55.0)
	runPass()
	if got := promtest.ToFloat64(e.H.Deps.CgroupMemoryMaxLivelockPods); got != 2 {
		t.Fatalf("sustained livelock pods=%v want 2", got)
	}
	if evs := wdepstest.EvictActions(e.CS); len(evs) != 0 {
		t.Fatalf("observe-only default evicted pods: %v", evs)
	}

	// Enable opt-in eviction: evicts Deployment pod web-1 (has ready sibling web-2), never StatefulSet db-0.
	e.H.Cfg.Runtime.MemoryMaxLivelockEvictEnabled = true
	e.Now = e.Now.Add(1 * time.Minute)
	writeMemState(dirA, 80, 55.0)
	writeMemState(dirB, 80, 55.0)
	runPass()
	evs := wdepstest.EvictActions(e.CS)
	if len(evs) != 1 || evs[0] != "web-1" {
		t.Fatalf("evictions=%v want [web-1]", evs)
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
