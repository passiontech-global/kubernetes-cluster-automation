package deadnodesweeper

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func nodeWithClockCond(
	name string,
	ready corev1.ConditionStatus,
	readyAge time.Duration,
	cwType corev1.NodeConditionType,
	cwStatus corev1.ConditionStatus,
	cwTransition time.Time,
) *corev1.Node {
	n := testutil.Node(name, ready, nil)
	n.Status.Conditions[0].LastTransitionTime = metav1.NewTime(time.Now().Add(-readyAge))
	n.Status.Conditions = append(n.Status.Conditions, corev1.NodeCondition{
		Type:               cwType,
		Status:             cwStatus,
		LastTransitionTime: metav1.NewTime(cwTransition),
	})
	return n
}

func TestDeadNodeSweeperClockWarpGuardSkipsOutOfServiceAndEmitsDedupedWarning(t *testing.T) {
	base := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	now := base

	cases := []struct {
		name      string
		ready     corev1.ConditionStatus
		condType  corev1.NodeConditionType
		withSNRCR bool
	}{
		{
			name:      "Unknown>30m with fresh NodeClockWarpDetected and live kubelet skips taint",
			ready:     corev1.ConditionUnknown,
			condType:  "NodeClockWarpDetected",
			withSNRCR: false,
		},
		{
			name:      "NotReady with fresh ClockSkewDetected and SNR CR and live kubelet skips taint",
			ready:     corev1.ConditionFalse,
			condType:  corev1.NodeConditionType(nodecond.ClockSkewDetected),
			withSNRCR: true,
		},
		{
			name:      "Unknown>30m with fresh ClockUnsynchronized and SNR CR and live kubelet skips taint",
			ready:     corev1.ConditionUnknown,
			condType:  corev1.NodeConditionType(nodecond.ClockUnsynchronized),
			withSNRCR: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := testutil.Node("w1", tc.ready, nil)
			n.UID = "node-uid-w1"
			n.Status.Conditions[0].LastTransitionTime = metav1.NewTime(now.Add(-45 * time.Minute))
			n.Status.Conditions = append(n.Status.Conditions, corev1.NodeCondition{
				Type:               tc.condType,
				Status:             corev1.ConditionTrue,
				LastTransitionTime: metav1.NewTime(now.Add(-5 * time.Minute)),
			})

			podTS := metav1.NewTime(now.Add(-20 * time.Minute))
			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Namespace:         "apps",
					Name:              "stuck-1",
					DeletionTimestamp: &podTS,
					Finalizers:        []string{"test/stuck"},
				},
				Spec: corev1.PodSpec{NodeName: "w1"},
			}

			cs := fake.NewSimpleClientset(n, pod)
			dyn := deadNodeDynFake()
			if tc.withSNRCR {
				dyn = deadNodeDynFake(selfNodeRemediation("medik8s", "w1"))
			}

			curNow := now
			s := deadNodeSweeperFor(cs, dyn, healthyProbe)
			s.queue = "dead-node-sweeper"
			s.now = shared.NewClock(func() time.Time { return curNow })

			if err := s.run(ctx); err != nil {
				t.Fatalf("run 1: %v", err)
			}

			got, err := cs.CoreV1().Nodes().Get(ctx, "w1", metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if kube.HasTaint(got.Spec.Taints, kube.TaintNodeOutOfService) {
				t.Fatalf("expected no out-of-service taint on live clock-warped node, got taints=%+v", got.Spec.Taints)
			}

			evs, err := cs.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if len(evs.Items) != 1 {
				t.Fatalf("expected 1 Warning Event, got %d", len(evs.Items))
			}
			ev := evs.Items[0]
			if ev.Type != corev1.EventTypeWarning || ev.Reason != clockWarpEventReason {
				t.Fatalf("event = (%s, %s), want (Warning, %s)", ev.Type, ev.Reason, clockWarpEventReason)
			}
			if !strings.Contains(ev.Note, "kubernetes#113081") {
				t.Fatalf("event note missing kubernetes#113081 rationale: %q", ev.Note)
			}

			// Second sweep within cooldown (+5m, condition age 10m < 15m) must dedup Event and still skip taint.
			curNow = now.Add(5 * time.Minute)
			if err := s.run(ctx); err != nil {
				t.Fatalf("run 2: %v", err)
			}
			evs2, err := cs.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if len(evs2.Items) != 1 {
				t.Fatalf("expected Warning Event deduped to 1 within cooldown, got %d", len(evs2.Items))
			}

			// After cooldown (+31m) with a freshly transitioned warp condition, emits a new Event.
			got.Status.Conditions[1].LastTransitionTime = metav1.NewTime(now.Add(28 * time.Minute))
			if _, err := cs.CoreV1().Nodes().UpdateStatus(ctx, got, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
			curNow = now.Add(31 * time.Minute)
			if err := s.run(ctx); err != nil {
				t.Fatalf("run 3: %v", err)
			}
			evs3, err := cs.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if len(evs3.Items) != 2 {
				t.Fatalf("expected 2 Warning Events after cooldown expiry, got %d", len(evs3.Items))
			}
		})
	}
}

func TestDeadNodeSweeperClockWarpGuardAllowsFencingWhenStaleOrKubeletDeadOrFalse(t *testing.T) {
	t.Run("stale clock-warp condition >=15m does not suppress fencing", func(t *testing.T) {
		n := nodeWithClockCond(
			"w1",
			corev1.ConditionUnknown,
			45*time.Minute,
			"NodeClockWarpDetected",
			corev1.ConditionTrue,
			time.Now().Add(-16*time.Minute),
		)
		cs := fake.NewSimpleClientset(n, stuckTerminatingPod("apps", "p1", "w1", 20*time.Minute))
		dyn := deadNodeDynFake(selfNodeRemediation("medik8s", "w1"))
		s := deadNodeSweeperFor(cs, dyn, healthyProbe)

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		got, err := cs.CoreV1().Nodes().Get(ctx, "w1", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !kube.HasTaint(got.Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("expected out-of-service taint when clock-warp condition is stale (>=15m)")
		}
	})

	t.Run("fresh clock-warp condition with dead kubelet /healthz does not suppress fencing", func(t *testing.T) {
		n := nodeWithClockCond(
			"w1",
			corev1.ConditionUnknown,
			45*time.Minute,
			"NodeClockWarpDetected",
			corev1.ConditionTrue,
			time.Now().Add(-3*time.Minute),
		)
		canary := testutil.Node("w-canary", corev1.ConditionTrue, nil)
		cs := fake.NewSimpleClientset(n, canary, stuckTerminatingPod("apps", "p1", "w1", 20*time.Minute))
		dyn := deadNodeDynFake()
		w1Probes := 0
		s := deadNodeSweeperFor(cs, dyn, func(_ context.Context, node string) (bool, error) {
			if node == "w1" {
				w1Probes++
			}
			return node == "w-canary", nil
		})

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		if w1Probes != 1 {
			t.Fatalf("expected exactly 1 deduplicated kubelet /healthz probe for w1, got %d", w1Probes)
		}
		got, err := cs.CoreV1().Nodes().Get(ctx, "w1", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !kube.HasTaint(got.Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("expected out-of-service taint when kubelet /healthz confirms node is dead despite clock-warp condition")
		}
	})

	t.Run("clock-warp condition Status=False does not suppress fencing", func(t *testing.T) {
		n := nodeWithClockCond(
			"w1",
			corev1.ConditionUnknown,
			45*time.Minute,
			"NodeClockWarpDetected",
			corev1.ConditionFalse,
			time.Now().Add(-2*time.Minute),
		)
		cs := fake.NewSimpleClientset(n, stuckTerminatingPod("apps", "p1", "w1", 20*time.Minute))
		dyn := deadNodeDynFake(selfNodeRemediation("medik8s", "w1"))
		s := deadNodeSweeperFor(cs, dyn, healthyProbe)

		if err := s.run(ctx); err != nil {
			t.Fatal(err)
		}
		got, err := cs.CoreV1().Nodes().Get(ctx, "w1", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !kube.HasTaint(got.Spec.Taints, kube.TaintNodeOutOfService) {
			t.Fatal("expected out-of-service taint when clock-warp condition is False")
		}
	})

	t.Run("confirmedDead direct call returns dead=false for fresh clock-warp with live kubelet", func(t *testing.T) {
		n := nodeWithClockCond(
			"w1",
			corev1.ConditionUnknown,
			45*time.Minute,
			nodecond.ClockSkewDetected,
			corev1.ConditionTrue,
			time.Now().Add(-4*time.Minute),
		)
		cs := fake.NewSimpleClientset(n)
		dyn := deadNodeDynFake(selfNodeRemediation("medik8s", "w1"))
		s := deadNodeSweeperFor(cs, dyn, healthyProbe)

		dead, _, _, err := s.confirmedDead(ctx, n, &remediationCache{}, map[string]bool{"w1": true})
		if err != nil {
			t.Fatalf("confirmedDead: %v", err)
		}
		if dead {
			t.Fatal("confirmedDead returned dead=true for fresh clock-warp node with live kubelet")
		}
	})
}
