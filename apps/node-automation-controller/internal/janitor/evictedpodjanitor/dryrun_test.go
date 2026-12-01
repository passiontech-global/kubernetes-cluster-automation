// dryrun_test.go — regression coverage for dry-run and self-heal enforcement in evictedpodjanitor.
package evictedpodjanitor

import (
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestEvictedPodJanitorDryRunAndSelfHealDisabled(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	readyNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w1"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
		},
	}

	t.Run("NODE_AUTOMATION_DRY_RUN_MODULES suppresses evicted and unknown pod deletes", func(t *testing.T) {
		heal.ConfigureDryRun(false, map[string]bool{"evicted-pod-janitor": true})
		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })

		evicted := epjPod("apps", "evicted-1", corev1.PodFailed, "Evicted", 2*time.Hour)
		evicted.CreationTimestamp = metav1.NewTime(now.Add(-2 * time.Hour))
		unknown := epjPod("apps", "unknown-1", corev1.PodUnknown, "ContainerStatusUnknown", 2*time.Hour)
		unknown.UID = types.UID("u-1")
		unknown.OwnerReferences = []metav1.OwnerReference{{Kind: "DaemonSet", Name: "ds-1"}}

		cs := fake.NewSimpleClientset(readyNode, evicted, unknown)
		var deletes atomic.Int32
		cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			deletes.Add(1)
			return false, nil, nil
		})
		j := &evictedPodJanitor{
			cs: cs, queue: "evicted-pod-janitor",
			now: shared.NewClock(func() time.Time { return now }),
		}
		j.unknownSeen.Observe("apps/unknown-1/u-1", now.Add(-30*time.Minute))

		if err := j.run(heal.WithModule(t.Context(), "evicted-pod-janitor")); err != nil {
			t.Fatalf("dry-run j.run: %v", err)
		}
		if deletes.Load() != 0 {
			t.Fatalf("expected 0 pod deletes under dry-run, got %d", deletes.Load())
		}
		if !testutil.PodExistsStrict(t, cs, "apps", "evicted-1") || !testutil.PodExistsStrict(t, cs, "apps", "unknown-1") {
			t.Fatal("pods deleted despite dry-run")
		}
	})

	t.Run("passiontech.dev/self-heal disabled respected on evicted and unknown pods", func(t *testing.T) {
		evictedDisabled := epjPod("apps", "evicted-dis", corev1.PodFailed, "Evicted", 2*time.Hour)
		evictedDisabled.CreationTimestamp = metav1.NewTime(now.Add(-2 * time.Hour))
		evictedDisabled.Annotations = map[string]string{kube.AnnoSelfHeal: "disabled"}

		unknownDisabled := epjPod("apps", "unknown-dis", corev1.PodUnknown, "ContainerStatusUnknown", 2*time.Hour)
		unknownDisabled.UID = types.UID("u-dis")
		unknownDisabled.OwnerReferences = []metav1.OwnerReference{{Kind: "DaemonSet", Name: "ds-1"}}
		unknownDisabled.Annotations = map[string]string{kube.AnnoSelfHeal: "disabled"}

		cs := fake.NewSimpleClientset(readyNode, evictedDisabled, unknownDisabled)
		j := &evictedPodJanitor{
			cs: cs, queue: "evicted-pod-janitor",
			now: shared.NewClock(func() time.Time { return now }),
		}
		j.unknownSeen.Observe("apps/unknown-dis/u-dis", now.Add(-30*time.Minute))

		if err := j.run(t.Context()); err != nil {
			t.Fatalf("j.run: %v", err)
		}
		if !testutil.PodExistsStrict(t, cs, "apps", "evicted-dis") {
			t.Fatal("evicted-dis deleted despite passiontech.dev/self-heal=disabled")
		}
		if !testutil.PodExistsStrict(t, cs, "apps", "unknown-dis") {
			t.Fatal("unknown-dis deleted despite passiontech.dev/self-heal=disabled")
		}
	})
}
