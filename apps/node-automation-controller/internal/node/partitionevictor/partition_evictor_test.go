package partitionevictor

import (
	"context"
	"fmt"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// ---------------------------------------------------------------------------
// Builders (pe-prefixed to stay unique across sibling test files)
// ---------------------------------------------------------------------------

// pePartitionedNode builds a node whose given NWPD condition has been
// True for `age` (already exceeds partitionMinAge when age > 10m),
// carrying a fresh lastHeartbeatTime — the agent re-stamps it every
// ~2m while alive, so a sustained latch on a live agent always does
// (the zombie variants override it).
func pePartitionedNode(name string, condType corev1.NodeConditionType, age time.Duration, taints ...corev1.Taint) *corev1.Node {
	n := testutil.Node(name, corev1.ConditionTrue, nil, taints...)
	n.Status.Conditions = append(n.Status.Conditions, corev1.NodeCondition{
		Type:               condType,
		Status:             corev1.ConditionTrue,
		LastTransitionTime: metav1.NewTime(time.Now().Add(-age)),
		LastHeartbeatTime:  metav1.NewTime(time.Now()),
	})
	return n
}

func pePod(ns, nodeName, name string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns, Name: name,
			// partitionEvictable requires a controller owner —
			// standalone pods are never evicted (nothing recreates
			// them). Tests needing the bare shape clear this.
			OwnerReferences: []metav1.OwnerReference{{
				Kind: "ReplicaSet", Name: "rs-" + name,
				Controller: ptr.To(true)}},
		},
		Spec: corev1.PodSpec{NodeName: nodeName},
	}
}

// peHealthyNodes returns n plain Ready nodes named prefix-0..prefix-(n-1).
func peHealthyNodes(prefix string, n int) []runtime.Object {
	objs := make([]runtime.Object, 0, n)
	for i := range n {
		objs = append(objs, testutil.Node(fmt.Sprintf("%s-%d", prefix, i), corev1.ConditionTrue, nil))
	}
	return objs
}

func peCountTaintsWithKey(taints []corev1.Taint, key string) int {
	n := 0
	for _, t := range taints {
		if t.Key == key {
			n++
		}
	}
	return n
}

func TestPartitionEvictorHardeningM29M32R3b(t *testing.T) {
	t.Run("comma-only PARTITION_EVICT_NAMESPACES falls back to default (M32)", func(t *testing.T) {
		t.Setenv(partitionNSsEnv, " , , ")
		nss := partitionEvictNamespaces()
		if _, ok := nss[partitionPodNS]; !ok || len(nss) != 1 {
			t.Fatalf("partitionEvictNamespaces = %v, want fallback %q", nss, partitionPodNS)
		}
	})

	t.Run("actively cordoned node is not tainted with partition taint (M29)", func(t *testing.T) {
		now := time.Now()
		n := pePartitionedNode("w-cordoned", partitionCondTypes[0], 20*time.Minute)
		n.Spec.Unschedulable = true
		n.Spec.Taints = []corev1.Taint{{
			Key:       kube.UnschedulableTaintKey,
			Effect:    corev1.TaintEffectNoSchedule,
			TimeAdded: &metav1.Time{Time: now.Add(-5 * time.Minute)},
		}}
		h1 := testutil.Node("h1", corev1.ConditionTrue, nil)
		h2 := testutil.Node("h2", corev1.ConditionTrue, nil)
		cs := fake.NewSimpleClientset(n, h1, h2)
		e := &partitionEvictor{cs: cs, queue: "partition-pod-evictor", now: func() time.Time { return now }}
		if err := e.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if kube.HasTaint(testutil.GetNode(t, cs, "w-cordoned").Spec.Taints, partitionTaintKey) {
			t.Fatal("partitionevictor tainted an actively-cordoned node")
		}
	})

	t.Run("vanished 404 node decrements mesh-wide denominator (M32)", func(t *testing.T) {
		now := time.Now()
		// Cached census saw 3 nodes: w-gone (partitioned), w1 (partitioned), h1 (healthy).
		// Live Get finds w-gone 404 -> remaining fleet is 2 nodes (w1 + h1), 1/2 = 50% -> must abort!
		w1 := pePartitionedNode("w1", partitionCondTypes[0], 20*time.Minute)
		h1 := testutil.Node("h1", corev1.ConditionTrue, nil)
		cs := fake.NewSimpleClientset(w1, h1)
		s := &partitionSweep{
			e:       &partitionEvictor{cs: cs, queue: "partition-pod-evictor"},
			now:     now,
			flagged: map[string]bool{"w-gone": true, "w1": true},
			total:   3,
		}
		s.confirmLive(t.Context())
		if s.total != 2 {
			t.Fatalf("expected s.total=2 after 404 node, got %d", s.total)
		}
		if len(s.flagged) != 1 {
			t.Fatalf("expected 1 flagged node remaining, got %d", len(s.flagged))
		}
	})

	t.Run("confirmLive does not clear TargetBreaker while livePartitionTrue remains true (M32)", func(t *testing.T) {
		now := time.Now()
		heal.ConfigureTargetBreaker(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureTargetBreaker(0, 0) })
		if ok, _ := heal.TryAcquireTarget("partition-pod-evictor", "w1", now); !ok {
			t.Fatal("expected initial breaker acquire")
		}
		// Condition is still True live, just younger than 10m (so nodePartitioned=false, livePartitionTrue=true).
		w1 := pePartitionedNode("w1", partitionCondTypes[0], 2*time.Minute)
		cs := fake.NewSimpleClientset(w1)
		s := &partitionSweep{
			e:       &partitionEvictor{cs: cs, queue: "partition-pod-evictor"},
			now:     now,
			flagged: map[string]bool{"w1": true},
			total:   3,
		}
		s.confirmLive(t.Context())
		if ok, _ := heal.TryAcquireTarget("partition-pod-evictor", "w1", now); ok {
			t.Fatal("confirmLive cleared TargetBreaker while livePartitionTrue was still true")
		}
	})

	t.Run("cold SharedCensus uses node-scoped ListPodsOrCensus without full cluster list (R3b)", func(t *testing.T) {
		now := time.Now()
		w1 := pePartitionedNode("w1", partitionCondTypes[0], 20*time.Minute)
		h1 := testutil.Node("h1", corev1.ConditionTrue, nil)
		h2 := testutil.Node("h2", corev1.ConditionTrue, nil)
		pod := pePod("flux-system", "w1", "source-ctrl-0")
		cs := fake.NewSimpleClientset(w1, h1, h2, pod)
		census := kube.NewSharedCensus(time.Minute)
		e := &partitionEvictor{cs: cs, census: census, queue: "partition-pod-evictor", now: func() time.Time { return now }}
		if err := e.run(context.Background()); err != nil {
			t.Fatal(err)
		}
		if _, warm := census.WarmPods(); warm {
			t.Fatal("expected cold SharedCensus to stay cold via server-filtered ListPodsOrCensus")
		}
	})
}
