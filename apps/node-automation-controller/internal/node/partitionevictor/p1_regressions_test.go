// p1_regressions_test.go — regression test ensuring partition-evictor with nil dyn
// never calls heal.RefundGrant and steals a sibling module's budget grant.
package partitionevictor

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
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

func TestPartitionEvictorDryRunAndSelfHealStopsTaintAndEviction(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	t.Run("dry-run suppresses node taint, untaint, pod eviction, and refunds target breaker", func(t *testing.T) {
		heal.ConfigureDryRun(false, map[string]bool{"partition-pod-evictor": true})
		heal.ConfigureTargetBreaker(1, time.Hour)
		t.Cleanup(func() {
			heal.ConfigureDryRun(false, nil)
			heal.ConfigureTargetBreaker(0, 0)
		})

		part := pePartitionedNode("w-part", "HostNetworkProblems", 20*time.Minute)
		rec := testutil.Node("w-rec", corev1.ConditionTrue, nil, corev1.Taint{
			Key: partitionTaintKey, Value: "true", Effect: corev1.TaintEffectNoSchedule,
		})
		pod := pePod("apps", "w-part", "app-0")
		objs := append([]runtime.Object{part, rec, pod}, peHealthyNodes("ok", 4)...)
		cs := fake.NewSimpleClientset(objs...)
		peEmulateEviction(cs)

		var mutations atomic.Int32
		for _, verb := range []string{"patch", "create", "delete"} {
			cs.PrependReactor(verb, "*", func(a ktesting.Action) (bool, runtime.Object, error) {
				if a.GetResource().Resource != "events" {
					mutations.Add(1)
				}
				return false, nil, nil
			})
		}

		e := &partitionEvictor{
			cs:         cs,
			dyn:        testutil.NewDynamicClient(),
			queue:      "partition-pod-evictor",
			namespaces: map[string]struct{}{"apps": {}},
		}
		if err := e.run(heal.WithModule(ctx, "partition-pod-evictor")); err != nil {
			t.Fatalf("dry-run e.run: %v", err)
		}
		if mutations.Load() != 0 {
			t.Fatalf("expected 0 mutations under dry-run, got %d", mutations.Load())
		}
		if kube.HasTaint(testutil.GetNode(t, cs, "w-part").Spec.Taints, partitionTaintKey) {
			t.Fatal("w-part was tainted despite dry-run")
		}
		if !kube.HasTaint(testutil.GetNode(t, cs, "w-rec").Spec.Taints, partitionTaintKey) {
			t.Fatal("w-rec was untainted despite dry-run")
		}

		// Target breaker grant must have been refunded on dry-run so live run still taints.
		heal.ConfigureDryRun(false, nil)
		if allowed, reason := heal.TryAcquireTarget("partition-pod-evictor", "w-part", now); !allowed {
			t.Fatalf("target breaker grant was not refunded on dry-run: %s", reason)
		}
	})

	t.Run("self-heal disabled on node suppresses taint and skips pod eviction", func(t *testing.T) {
		part := pePartitionedNode("w-part", "HostNetworkProblems", 20*time.Minute)
		part.Annotations = map[string]string{kube.AnnoSelfHeal: "disabled"}
		pod := pePod("apps", "w-part", "app-0")
		objs := append([]runtime.Object{part, pod}, peHealthyNodes("ok", 4)...)
		cs := fake.NewSimpleClientset(objs...)
		peEmulateEviction(cs)

		var mutations atomic.Int32
		for _, verb := range []string{"patch", "create", "delete"} {
			cs.PrependReactor(verb, "*", func(a ktesting.Action) (bool, runtime.Object, error) {
				if a.GetResource().Resource != "events" {
					mutations.Add(1)
				}
				return false, nil, nil
			})
		}

		e := &partitionEvictor{
			cs:         cs,
			dyn:        testutil.NewDynamicClient(),
			queue:      "partition-pod-evictor",
			namespaces: map[string]struct{}{"apps": {}},
		}
		if err := e.run(heal.WithModule(ctx, "partition-pod-evictor")); err != nil {
			t.Fatalf("self-heal=disabled e.run: %v", err)
		}
		if mutations.Load() != 0 {
			t.Fatalf("expected 0 mutations with node self-heal=disabled, got %d", mutations.Load())
		}
		if !testutil.PodExistsStrict(t, cs, "apps", "app-0") {
			t.Fatal("pod evicted even though node taint was suppressed by self-heal=disabled")
		}
	})
}
