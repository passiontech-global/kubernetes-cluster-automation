// determinism_test.go — focused unit tests for P2 #13 deterministic Less
// comparators on capped reap.Sweep calls in evictedpodjanitor.
package evictedpodjanitor

import (
	"fmt"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"
)

func TestP2DeterministicCappedEvictedAndUnknownSweeps(t *testing.T) {
	now := time.Now()

	t.Run("evicted pods cap deterministically oldest-first then ns/name", func(t *testing.T) {
		var forward, reversed []runtime.Object
		for i := range evictedPodCap + 2 {
			p := epjPod("apps", fmt.Sprintf("ev-%02d", i), corev1.PodFailed, "Evicted", time.Duration(2+i)*time.Hour)
			forward = append(forward, p)
		}
		for i := len(forward) - 1; i >= 0; i-- {
			reversed = append(reversed, forward[i].DeepCopyObject())
		}

		run := func(objs []runtime.Object) []string {
			cs := fake.NewSimpleClientset(objs...)
			j := &evictedPodJanitor{cs: cs, queue: "evicted-det", now: func() time.Time { return now }}
			if err := j.run(t.Context()); err != nil {
				t.Fatalf("run: %v", err)
			}
			rem, err := cs.CoreV1().Pods("apps").List(t.Context(), metav1.ListOptions{})
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for i := range rem.Items {
				names = append(names, rem.Items[i].Name)
			}
			slices.Sort(names)
			return names
		}

		gotFwd := run(forward)
		gotRev := run(reversed)
		// Oldest 10 (ev-02..ev-11) are deleted; youngest 2 (ev-00, ev-01) survive in both orders.
		want := []string{"ev-00", "ev-01"}
		if !slices.Equal(gotFwd, want) || !slices.Equal(gotRev, want) {
			t.Fatalf("survivors fwd=%v rev=%v, want %v", gotFwd, gotRev, want)
		}
	})

	t.Run("unknown pods cap deterministically regardless of list order", func(t *testing.T) {
		node := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "n1"},
			Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
		}
		mkUnknown := func(name string) *corev1.Pod {
			return &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Namespace:       "apps",
					Name:            name,
					UID:             types.UID("uid-" + name),
					OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "rs", Controller: ptr.To(true)}},
				},
				Spec:   corev1.PodSpec{NodeName: "n1"},
				Status: corev1.PodStatus{Phase: corev1.PodUnknown, Reason: "ContainerStatusUnknown"},
			}
		}
		var forward, reversed []runtime.Object
		forward = append(forward, node)
		reversed = append(reversed, node.DeepCopy())
		for i := range unknownPodCap + 2 {
			p := mkUnknown(fmt.Sprintf("unk-%02d", i))
			forward = append(forward, p)
		}
		for i := len(forward) - 1; i >= 1; i-- {
			reversed = append(reversed, forward[i].DeepCopyObject())
		}

		run := func(objs []runtime.Object) []string {
			cs := fake.NewSimpleClientset(objs...)
			cur := now
			j := &evictedPodJanitor{cs: cs, queue: "unknown-det", now: func() time.Time { return cur }}
			if err := j.run(t.Context()); err != nil {
				t.Fatalf("sweep 1: %v", err)
			}
			cur = now.Add(unknownPodMinAge + time.Minute)
			if err := j.run(t.Context()); err != nil {
				t.Fatalf("sweep 2: %v", err)
			}
			rem, err := cs.CoreV1().Pods("apps").List(t.Context(), metav1.ListOptions{})
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for i := range rem.Items {
				names = append(names, rem.Items[i].Name)
			}
			slices.Sort(names)
			return names
		}

		gotFwd := run(forward)
		gotRev := run(reversed)
		// Same age -> lexicographically first 10 (unk-00..unk-09) deleted; unk-10, unk-11 survive.
		want := []string{"unk-10", "unk-11"}
		if !slices.Equal(gotFwd, want) || !slices.Equal(gotRev, want) {
			t.Fatalf("unknown survivors fwd=%v rev=%v, want %v", gotFwd, gotRev, want)
		}
	})
}
