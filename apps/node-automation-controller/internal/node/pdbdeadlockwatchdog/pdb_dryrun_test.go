// dryrun_test.go — regression coverage for dry-run / self-heal suppression on
// PDB unhealthyPodEvictionPolicy patches without falling back to pod deletion.
package pdbdeadlockwatchdog

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestPDBReliefDryRunDoesNotFallbackToPodDelete(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	pdb := pdwBlockedPDB("apps", "api-pdb", 1, 1, 0)
	pdb.Annotations = map[string]string{kube.AnnoSelfHeal: heal.SelfHealModeDisabled}
	unhealthy := policyv1.IfHealthyBudget
	pdb.Spec.UnhealthyPodEvictionPolicy = &unhealthy

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "api-0",
			Labels: map[string]string{"pdw": "protected"},
		},
		Spec: corev1.PodSpec{NodeName: "cordoned-n1"},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			Conditions: []corev1.PodCondition{{
				Type: corev1.PodReady, Status: corev1.ConditionFalse,
				LastTransitionTime: metav1.NewTime(now.Add(-20 * time.Minute)),
			}},
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:  "app",
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
			}},
		},
	}

	cs := fake.NewSimpleClientset(pdb, pod)
	var pdbPatched, podDeleted atomic.Int32
	cs.PrependReactor("patch", "poddisruptionbudgets", func(ktesting.Action) (bool, runtime.Object, error) {
		pdbPatched.Add(1)
		return false, nil, nil
	})
	cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		podDeleted.Add(1)
		return false, nil, nil
	})

	w := &pdbDeadlockWatchdog{
		cs:    cs,
		queue: "pdb-deadlock-watchdog",
		cfg:   pdbConfig{cordonedUnhealthyRelief: true, unhealthyEvictionPolicyPatch: true},
	}
	w.relieveCordonedBlockWithPods(t.Context(), logr.Discard(), now, pdb,
		map[string]bool{"cordoned-n1": true}, []*corev1.Pod{pod}, true)

	if pdbPatched.Load() != 0 {
		t.Fatalf("expected 0 PDB patches under self-heal=disabled, got %d", pdbPatched.Load())
	}
	if podDeleted.Load() != 0 {
		t.Fatalf("dry-run suppressed PDB patch must NOT fall back to pod delete (got %d deletes)", podDeleted.Load())
	}
}

func TestPDBReliefLivePDBConfirmPodSelfHealAndAuditorDryRun(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	makeWedgedPod := func(name string, lbls, annos map[string]string) *corev1.Pod {
		isCtrl := true
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   "apps",
				Name:        name,
				UID:         "uid-" + corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name}}.UID,
				Labels:      lbls,
				Annotations: annos,
				OwnerReferences: []metav1.OwnerReference{{
					Kind:       "ReplicaSet",
					Name:       "api-rs",
					Controller: &isCtrl,
				}},
			},
			Spec: corev1.PodSpec{NodeName: "cordoned-n1"},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				Conditions: []corev1.PodCondition{{
					Type: corev1.PodReady, Status: corev1.ConditionFalse,
					LastTransitionTime: metav1.NewTime(now.Add(-45 * time.Minute)),
				}},
				ContainerStatuses: []corev1.ContainerStatus{{
					Name:  "app",
					State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
				}},
			},
		}
	}

	cordonedNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "cordoned-n1"},
		Spec:       corev1.NodeSpec{Unschedulable: true},
	}

	t.Run("live-GET PDB with DisruptionsAllowed > 0 aborts raw DeletePod and refunds grant", func(t *testing.T) {
		pol := heal.NewPolicy()
		pol.ConfigureBudget(1, time.Hour)
		ctx := heal.WithPolicy(t.Context(), pol)

		stalePDB := pdwBlockedPDB("apps", "api-pdb", 2, 2, 0)
		livePDB := pdwBlockedPDB("apps", "api-pdb", 2, 2, 1)
		livePDB.Status.DisruptionsAllowed = 1 // no longer blocking live
		pod := makeWedgedPod("api-0", map[string]string{"pdw": "protected"}, nil)
		pod.UID = "uid-api-0"

		cs := fake.NewSimpleClientset(livePDB, pod, cordonedNode)
		var deletes atomic.Int32
		cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			deletes.Add(1)
			return false, nil, nil
		})
		dyn := testutil.NewDynamicClient()
		w := &pdbDeadlockWatchdog{
			cs:    cs,
			dyn:   dyn,
			queue: "pdb-deadlock-watchdog",
			cfg:   pdbConfig{cordonedUnhealthyRelief: true, unhealthyEvictionPolicyPatch: false},
		}
		w.relieveCordonedBlockWithPods(ctx, logr.Discard(), now, stalePDB,
			map[string]bool{"cordoned-n1": true}, []*corev1.Pod{pod}, true)
		if deletes.Load() != 0 {
			t.Fatalf("expected 0 deletes when live PDB DisruptionsAllowed=1, got %d", deletes.Load())
		}
		if proceed, unverifiable := heal.Allowed(ctx, logr.Discard(), heal.GateOpts{
			Scope: heal.ScopeClusterWideOnly, CS: cs, Dyn: dyn, Key: "after-pdb", Now: now, Policy: pol,
		}); !proceed || unverifiable {
			t.Fatalf("expected fleet budget grant refunded after live PDB confirm aborted delete, got (%v, %v)", proceed, unverifiable)
		}
	})

	t.Run("live-GET PDB selector mismatch aborts raw DeletePod", func(t *testing.T) {
		stalePDB := pdwBlockedPDB("apps", "api-pdb", 2, 2, 0)
		livePDB := pdwBlockedPDB("apps", "api-pdb", 2, 2, 0)
		livePDB.Spec.Selector = &metav1.LabelSelector{MatchLabels: map[string]string{"pdw": "other"}}
		pod := makeWedgedPod("api-0", map[string]string{"pdw": "protected"}, nil)
		pod.UID = "uid-api-0"

		cs := fake.NewSimpleClientset(livePDB, pod, cordonedNode)
		var deletes atomic.Int32
		cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			deletes.Add(1)
			return false, nil, nil
		})
		w := &pdbDeadlockWatchdog{
			cs:    cs,
			dyn:   testutil.NewDynamicClient(),
			queue: "pdb-deadlock-watchdog",
			cfg:   pdbConfig{cordonedUnhealthyRelief: true, unhealthyEvictionPolicyPatch: false},
		}
		w.relieveCordonedBlockWithPods(t.Context(), logr.Discard(), now, stalePDB,
			map[string]bool{"cordoned-n1": true}, []*corev1.Pod{pod}, true)
		if deletes.Load() != 0 {
			t.Fatalf("expected 0 deletes when live PDB selector no longer matches pod, got %d", deletes.Load())
		}
	})

	t.Run("Pod self-heal=disabled and global auditor dry-run suppress DeletePod cleanly", func(t *testing.T) {
		pdb := pdwBlockedPDB("apps", "api-pdb", 2, 2, 0)
		podDisabled := makeWedgedPod("api-0", map[string]string{"pdw": "protected"}, map[string]string{
			kube.AnnoSelfHeal: heal.SelfHealModeDisabled,
		})
		podDisabled.UID = "uid-api-0"

		cs := fake.NewSimpleClientset(pdb, podDisabled, cordonedNode)
		var deletes atomic.Int32
		cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			deletes.Add(1)
			return false, nil, nil
		})
		w := &pdbDeadlockWatchdog{
			cs:    cs,
			dyn:   testutil.NewDynamicClient(),
			queue: "pdb-deadlock-watchdog",
			cfg:   pdbConfig{cordonedUnhealthyRelief: true, unhealthyEvictionPolicyPatch: false},
		}
		w.relieveCordonedBlockWithPods(t.Context(), logr.Discard(), now, pdb,
			map[string]bool{"cordoned-n1": true}, []*corev1.Pod{podDisabled}, true)
		if deletes.Load() != 0 {
			t.Fatalf("expected 0 deletes for pod with self-heal=disabled, got %d", deletes.Load())
		}

		// Auditor mode (global dry-run) suppresses both patch and delete.
		pol := heal.NewPolicy()
		pol.ConfigureDryRun(true, nil)
		podNormal := makeWedgedPod("api-1", map[string]string{"pdw": "protected"}, nil)
		podNormal.UID = "uid-api-1"
		csAud := fake.NewSimpleClientset(pdb.DeepCopy(), podNormal, cordonedNode)
		var audMut atomic.Int32
		csAud.PrependReactor("patch", "poddisruptionbudgets", func(ktesting.Action) (bool, runtime.Object, error) {
			audMut.Add(1)
			return false, nil, nil
		})
		csAud.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			audMut.Add(1)
			return false, nil, nil
		})
		wAud := &pdbDeadlockWatchdog{
			cs:    csAud,
			dyn:   testutil.NewDynamicClient(),
			queue: "pdb-deadlock-watchdog",
			cfg:   pdbConfig{cordonedUnhealthyRelief: true, unhealthyEvictionPolicyPatch: true},
		}
		wAud.relieveCordonedBlockWithPods(heal.WithPolicy(t.Context(), pol), logr.Discard(), now, pdb,
			map[string]bool{"cordoned-n1": true}, []*corev1.Pod{podNormal}, true)
		if audMut.Load() != 0 {
			t.Fatalf("expected 0 mutations under auditor dry-run, got %d", audMut.Load())
		}
	})
}
