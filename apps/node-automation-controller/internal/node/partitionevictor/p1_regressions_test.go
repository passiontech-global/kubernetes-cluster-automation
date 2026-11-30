// p1_regressions_test.go — regression test ensuring partition-evictor with nil dyn
// never calls heal.RefundGrant and steals a sibling module's budget grant.
package partitionevictor

import (
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestPartitionEvictorNilDynDoesNotRefundUnownedGrant(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	heal.ConfigureBudget(1, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

	dyn := testutil.NewDynamicClient()
	// Sibling module spends the single fleet grant at `now`.
	if ok, _ := heal.Gate(t.Context(), logr.Discard(), nil, fake.NewSimpleClientset(), dyn, "sibling", now); !ok {
		t.Fatal("expected sibling gate grant")
	}

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "p1",
			Annotations: map[string]string{"passiontech.dev/self-heal": "disabled"},
			OwnerReferences: []metav1.OwnerReference{{
				Kind: "ReplicaSet", Name: "rs-1", Controller: func() *bool { b := true; return &b }(),
			}},
		},
		Spec:   corev1.PodSpec{NodeName: "n1"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	e := &partitionEvictor{
		cs:         fake.NewSimpleClientset(pod),
		dyn:        nil, // nil dyn skips heal.Gate -> must not call heal.RefundGrant
		queue:      "partition-pod-evictor",
		namespaces: map[string]struct{}{"apps": {}},
	}
	s := &partitionSweep{
		e:              e,
		log:            logr.Discard(),
		now:            now,
		action:         map[string]bool{"n1": true},
		taintedNode:    map[string]bool{"n1": true},
		breakerCharged: map[string]bool{},
	}
	s.evictPods(t.Context())

	// Fleet budget must still be exhausted (sibling's grant was NOT refunded by partition-evictor).
	if ok, _ := heal.Gate(t.Context(), logr.Discard(), nil, fake.NewSimpleClientset(), dyn, "other", now); ok {
		t.Fatal("partition-evictor with dyn=nil stole sibling's budget grant via RefundGrant")
	}
}
