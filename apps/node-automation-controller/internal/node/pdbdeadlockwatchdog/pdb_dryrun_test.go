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
		map[string]bool{"cordoned-n1": true}, []corev1.Pod{*pod}, true)

	if pdbPatched.Load() != 0 {
		t.Fatalf("expected 0 PDB patches under self-heal=disabled, got %d", pdbPatched.Load())
	}
	if podDeleted.Load() != 0 {
		t.Fatalf("dry-run suppressed PDB patch must NOT fall back to pod delete (got %d deletes)", podDeleted.Load())
	}
}
