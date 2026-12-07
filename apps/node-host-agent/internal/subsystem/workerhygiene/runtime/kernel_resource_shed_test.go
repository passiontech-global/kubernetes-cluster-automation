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
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

func statelessPod(ns, name, uid, ownerKind, ownerName string, qos corev1.PodQOSClass) *corev1.Pod {
	ctrl := true
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: ns,
			UID:       types.UID(uid),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       ownerKind,
				Name:       ownerName,
				Controller: &ctrl,
			}},
		},
		Status: corev1.PodStatus{
			Phase:    corev1.PodRunning,
			QOSClass: qos,
		},
	}
}

func TestKernelResourceShedOptInDisabledByDefault(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Runtime.KernelResourceShedEnabled = false
	chk := wdepstest.Check[wdeps.Check](e.H, wdeps.CheckKernelResourceShed)
	chk.Run(context.Background(), &wdeps.CycleEnv{APIOK: true, WorkerActive: true})
	if len(e.CS.Actions()) != 0 {
		t.Fatalf("expected zero kube API actions when disabled, got %d", len(e.CS.Actions()))
	}
}

func TestKernelResourceShedSustainedPidsEvictsStatelessAndRespectsSafetyRails(t *testing.T) {
	now := time.Unix(1700000000, 0)
	runawayUID := "11111111-1111-1111-1111-111111111111"
	runaway := statelessPod("apps", "worker-forker-1", runawayUID, "ReplicaSet", "worker-rs", corev1.PodQOSBurstable)
	// Protected pods must never be selected even if checked.
	guaranteedUID := "22222222-2222-2222-2222-222222222222"
	guaranteed := statelessPod("apps", "guaranteed-pod", guaranteedUID, "ReplicaSet", "guar-rs", corev1.PodQOSGuaranteed)
	stsUID := "33333333-3333-3333-3333-333333333333"
	stsPod := statelessPod("apps", "db-0", stsUID, "StatefulSet", "db", corev1.PodQOSBurstable)

	e := fixture(t, runaway, guaranteed, stsPod)
	e.H.Cfg.Seams.Host.Clock.Set(func() time.Time { return now })
	e.H.Cfg.Runtime.KernelResourceShedEnabled = true

	var evicted []string
	e.CS.PrependReactor("create", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.GetSubresource() == "eviction" {
			evicted = append(evicted, a.GetNamespace())
			return true, nil, nil
		}
		return false, nil, nil
	})

	// Seed pid_max = 1000 and cgroup pod slice PIDs (runaway holds 700, total 920 -> 92%).
	cgRoot := e.H.Cfg.Runtime.CgroupRoot
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "sys", "kernel", "pid_max"), "1000\n")
	wdepstest.WriteFile(t, filepath.Join(cgRoot, "pids.current"), "920\n")
	wdepstest.WriteFile(t, filepath.Join(cgRoot, "kubepods.slice",
		"kubepods-burstable.slice",
		fmt.Sprintf("kubepods-burstable-pod%s.slice", strings.ReplaceAll(runawayUID, "-", "_")),
		"pids.current"), "700\n")

	chk := wdepstest.Check[wdeps.Check](e.H, wdeps.CheckKernelResourceShed)
	env := &wdeps.CycleEnv{
		APIOK:        true,
		WorkerActive: true,
		Pods:         []corev1.Pod{*runaway, *guaranteed, *stsPod},
		PidsOnce:     func() []int { return []int{1} },
	}

	// Cycle 1 at t=0: >90%, but <2m sustained -> no eviction yet.
	chk.Run(context.Background(), env)
	if len(evicted) != 0 {
		t.Fatalf("evicted before 2m sustain window: %v", evicted)
	}

	// Cycle 2 at t+2m10s: sustained >=2m and >90% and >50% share -> UID-evict + Event.
	now = now.Add(2*time.Minute + 10*time.Second)
	chk.Run(context.Background(), env)
	if len(evicted) != 1 || evicted[0] != "apps" {
		t.Fatalf("expected 1 eviction in apps, got %v", evicted)
	}
	evs, err := e.CS.EventsV1().Events("apps").List(context.Background(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 1 || evs.Items[0].Reason != "KernelResourceShed" {
		t.Fatalf("expected KernelResourceShed event, got %+v (err=%v)", evs.Items, err)
	}

	// Cycle 3 from same ReplicaSet owner within 30m cooldown -> rate-limited, no 2nd eviction.
	runaway2UID := "44444444-4444-4444-4444-444444444444"
	runaway2 := statelessPod("apps", "worker-forker-2", runaway2UID, "ReplicaSet", "worker-rs", corev1.PodQOSBurstable)
	_ = os.MkdirAll(filepath.Join(cgRoot, "kubepods.slice", "kubepods-burstable.slice",
		fmt.Sprintf("kubepods-burstable-pod%s.slice", strings.ReplaceAll(runaway2UID, "-", "_"))), 0o755)
	wdepstest.WriteFile(t, filepath.Join(cgRoot, "kubepods.slice", "kubepods-burstable.slice",
		fmt.Sprintf("kubepods-burstable-pod%s.slice", strings.ReplaceAll(runaway2UID, "-", "_")),
		"pids.current"), "700\n")
	wdepstest.WriteFile(t, filepath.Join(cgRoot, "kubepods.slice", "kubepods-burstable.slice",
		fmt.Sprintf("kubepods-burstable-pod%s.slice", strings.ReplaceAll(runawayUID, "-", "_")),
		"pids.current"), "0\n")
	env2 := &wdeps.CycleEnv{
		APIOK:        true,
		WorkerActive: true,
		Pods:         []corev1.Pod{*runaway2, *guaranteed, *stsPod},
		PidsOnce:     func() []int { return []int{1} },
	}
	now = now.Add(5 * time.Minute)
	chk.Run(context.Background(), env2)
	if len(evicted) != 1 {
		t.Fatalf("expected 30m per-owner cooldown to block 2nd eviction, got %v", evicted)
	}
}

func TestKernelResourceShedSkipsGuaranteedAndStatefulSet(t *testing.T) {
	now := time.Unix(1700000000, 0)
	guarUID := "22222222-2222-2222-2222-222222222222"
	guar := statelessPod("apps", "guar-pod", guarUID, "ReplicaSet", "guar-rs", corev1.PodQOSGuaranteed)
	e := fixture(t, guar)
	e.H.Cfg.Seams.Host.Clock.Set(func() time.Time { return now })
	e.H.Cfg.Runtime.KernelResourceShedEnabled = true

	var evicted int
	e.CS.PrependReactor("create", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.GetSubresource() == "eviction" {
			evicted++
			return true, nil, nil
		}
		return false, nil, nil
	})

	cgRoot := e.H.Cfg.Runtime.CgroupRoot
	wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "sys", "kernel", "pid_max"), "1000\n")
	wdepstest.WriteFile(t, filepath.Join(cgRoot, "pids.current"), "950\n")
	wdepstest.WriteFile(t, filepath.Join(cgRoot, "kubepods.slice",
		fmt.Sprintf("kubepods-pod%s.slice", strings.ReplaceAll(guarUID, "-", "_")),
		"pids.current"), "800\n")

	chk := wdepstest.Check[wdeps.Check](e.H, wdeps.CheckKernelResourceShed)
	env := &wdeps.CycleEnv{
		APIOK:        true,
		WorkerActive: true,
		Pods:         []corev1.Pod{*guar},
		PidsOnce:     func() []int { return []int{1} },
	}
	chk.Run(context.Background(), env)
	now = now.Add(3 * time.Minute)
	chk.Run(context.Background(), env)
	if evicted != 0 {
		t.Fatalf("Guaranteed pod was evicted (%d times)", evicted)
	}
}

func TestKernelResourceShedInotifyPerUIDAndKCMPDedup(t *testing.T) {
	seedInotifyProc := func(t *testing.T, procDir string, pid int, ruid int, podUID string, fdStart, count int) {
		t.Helper()
		cg := fmt.Sprintf("0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod%s.slice/cri-containerd-1.scope\n",
			strings.ReplaceAll(podUID, "-", "_"))
		wdepstest.WriteFile(t, filepath.Join(procDir, fmt.Sprintf("%d", pid), "status"),
			fmt.Sprintf("Name:\tapp\nUid:\t%d\t%d\t%d\t%d\n", ruid, ruid, ruid, ruid))
		wdepstest.WriteFile(t, filepath.Join(procDir, fmt.Sprintf("%d", pid), "cgroup"), cg)
		for i := range count {
			fd := fdStart + i
			fdDir := filepath.Join(procDir, fmt.Sprintf("%d", pid), "fd")
			_ = os.MkdirAll(fdDir, 0o755)
			_ = os.Symlink("anon_inode:inotify", filepath.Join(fdDir, fmt.Sprintf("%d", fd)))
			wdepstest.WriteFile(t, filepath.Join(procDir, fmt.Sprintf("%d", pid), "fdinfo", fmt.Sprintf("%d", fd)),
				"pos:\t0\nflags:\t02004000\n")
		}
	}

	t.Run("SUB-10: cross-UID inotify sum does not false-trigger eviction", func(t *testing.T) {
		now := time.Unix(1700000000, 0)
		podA := statelessPod("apps", "pod-a", "aaaa1111-1111-1111-1111-111111111111", "ReplicaSet", "rs-a", corev1.PodQOSBurstable)
		podB := statelessPod("apps", "pod-b", "bbbb2222-2222-2222-2222-222222222222", "ReplicaSet", "rs-b", corev1.PodQOSBurstable)
		e := fixture(t, podA, podB)
		e.H.Cfg.Seams.Host.Clock.Set(func() time.Time { return now })
		e.H.Cfg.Runtime.KernelResourceShedEnabled = true

		var evicted int
		e.CS.PrependReactor("create", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
			if a.GetSubresource() == "eviction" {
				evicted++
				return true, nil, nil
			}
			return false, nil, nil
		})

		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "sys", "fs", "inotify", "max_user_instances"), "100\n")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "sys", "fs", "inotify", "max_user_watches"), "10000\n")
		seedInotifyProc(t, e.ProcDir, 101, 1000, string(podA.UID), 10, 60)
		seedInotifyProc(t, e.ProcDir, 102, 1001, string(podB.UID), 10, 60)

		chk := wdepstest.Check[wdeps.Check](e.H, wdeps.CheckKernelResourceShed)
		env := &wdeps.CycleEnv{
			APIOK:        true,
			WorkerActive: true,
			Pods:         []corev1.Pod{*podA, *podB},
			PidsOnce:     func() []int { return []int{101, 102} },
		}
		chk.Run(context.Background(), env)
		now = now.Add(3 * time.Minute)
		chk.Run(context.Background(), env)
		if evicted != 0 {
			t.Fatalf("cross-UID inotify (60+60 vs 100 limit) falsely evicted pod %d times", evicted)
		}
	})

	t.Run("SUB-10: shared OFDs deduped via kcmp do not false-trigger eviction", func(t *testing.T) {
		now := time.Unix(1700000000, 0)
		podA := statelessPod("apps", "pod-fork", "cccc3333-3333-3333-3333-333333333333", "ReplicaSet", "rs-fork", corev1.PodQOSBurstable)
		e := fixture(t, podA)
		e.H.Cfg.Seams.Host.Clock.Set(func() time.Time { return now })
		e.H.Cfg.Runtime.KernelResourceShedEnabled = true
		// All FDs share 1 underlying OFD -> cmpOFD returns 0 (equal).
		e.H.Cfg.Seams.Host.InotifyCmpOFDFn = func(_, _, _, _ int) (int, bool) { return 0, true }

		var evicted int
		e.CS.PrependReactor("create", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
			if a.GetSubresource() == "eviction" {
				evicted++
				return true, nil, nil
			}
			return false, nil, nil
		})

		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "sys", "fs", "inotify", "max_user_instances"), "100\n")
		wdepstest.WriteFile(t, filepath.Join(e.ProcDir, "sys", "fs", "inotify", "max_user_watches"), "10000\n")
		// 2 forked worker PIDs each inheriting 50 shared FDs (100 entries total, 1 real OFD).
		seedInotifyProc(t, e.ProcDir, 201, 1000, string(podA.UID), 10, 50)
		seedInotifyProc(t, e.ProcDir, 202, 1000, string(podA.UID), 10, 50)

		chk := wdepstest.Check[wdeps.Check](e.H, wdeps.CheckKernelResourceShed)
		env := &wdeps.CycleEnv{
			APIOK:        true,
			WorkerActive: true,
			Pods:         []corev1.Pod{*podA},
			PidsOnce:     func() []int { return []int{201, 202} },
		}
		chk.Run(context.Background(), env)
		now = now.Add(3 * time.Minute)
		chk.Run(context.Background(), env)
		if evicted != 0 {
			t.Fatalf("shared-OFD inotify entries falsely evicted pod %d times", evicted)
		}
	})
}
