// preemptor_test.go — the dead-leader lease preemptor's contract:
// preempt ONLY on provably-dead holders (pod gone/terminating,
// node NotReady or unreachable-tainted) whose (renewTime,
// holderIdentity) pair stayed frozen past PreemptStaleAfter on the
// standby's own clock; preserve the 180s tolerance for a live
// leader; stay idempotent once the Lease is already shortened.
package leaderelect

import (
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

var testNow = time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)

// preemptorWith builds a Preemptor on a MUTABLE fake clock — the
// frozen-renewTime watch needs time to advance between sweeps, so
// tests hold the clock variable and bump it via the returned
// pointer. primeSweep runs the first observation that seeds the
// watch; freezeSweep advances past PreemptStaleAfter and sweeps
// again — the pair being unchanged across the gap is the
// dead-holder proof.
func preemptorWith(objs ...runtime.Object) (*Preemptor, *time.Time) {
	now := testNow
	p := &Preemptor{CS: fake.NewSimpleClientset(objs...),
		Now: timex.NewClock(func() time.Time { return now })}
	return p, &now
}

func (p *Preemptor) primeSweep(t *testing.T) {
	t.Helper()
	if _, err := p.Sweep(t.Context()); err != nil {
		t.Fatalf("prime sweep: %v", err)
	}
}

func (p *Preemptor) freezeSweep(t *testing.T, now *time.Time) (string, error) {
	t.Helper()
	*now = now.Add(PreemptStaleAfter + time.Second)
	return p.Sweep(t.Context())
}

func staleLease() *coordinationv1.Lease {
	renew := metav1.NewMicroTime(testNow.Add(-time.Minute))
	holder := "node-automation-controller-abc12_0123-uuid"
	dur := int32(180)
	return &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: DefaultNamespace, Name: DefaultLeaseName},
		Spec: coordinationv1.LeaseSpec{
			HolderIdentity:       &holder,
			LeaseDurationSeconds: &dur,
			RenewTime:            &renew,
		},
	}
}

func TestSweepLeaseMissing(t *testing.T) {
	p := &Preemptor{CS: fake.NewSimpleClientset(),
		Now: timex.NewClock(func() time.Time { return testNow })}
	reason, err := p.Sweep(t.Context())
	if err != nil || reason != "" {
		t.Fatalf("missing lease: reason=%q err=%v, want no-op", reason, err)
	}
}

func TestSweepFreshRenewNoPreempt(t *testing.T) {
	lease := staleLease()
	fresh := metav1.NewMicroTime(testNow.Add(-5 * time.Second))
	lease.Spec.RenewTime = &fresh
	p, now := preemptorWith(lease)
	p.primeSweep(t)
	// A live leader keeps renewing: bump renewTime to the advanced
	// clock between sweeps — the pair CHANGED, so the frozen watch
	// resets and no amount of elapsed standby time can prove death.
	*now = now.Add(PreemptStaleAfter + time.Second)
	got, err := p.CS.CoordinationV1().Leases(DefaultNamespace).
		Get(t.Context(), DefaultLeaseName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get lease: %v", err)
	}
	got.Spec.RenewTime = &metav1.MicroTime{Time: *now}
	if _, err := p.CS.CoordinationV1().Leases(DefaultNamespace).
		Update(t.Context(), got, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("update lease: %v", err)
	}
	reason, err := p.Sweep(t.Context())
	if err != nil || reason != "" {
		t.Fatalf("renewing leader: reason=%q err=%v, want no-op", reason, err)
	}
}

func TestSweepDeadHolderReasons(t *testing.T) {
	pod := func(nodeName string, deleting bool) *corev1.Pod {
		p := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: DefaultNamespace, Name: "node-automation-controller-abc12"},
			Spec: corev1.PodSpec{NodeName: nodeName},
		}
		if deleting {
			now := metav1.NewTime(testNow)
			p.DeletionTimestamp = &now
		}
		return p
	}
	runningPod := func(nodeName string, statuses ...corev1.ContainerStatus) *corev1.Pod {
		p := pod(nodeName, false)
		p.Status.Phase = corev1.PodRunning
		p.Status.ContainerStatuses = statuses
		return p
	}
	phasePod := func(nodeName string, phase corev1.PodPhase) *corev1.Pod {
		p := pod(nodeName, false)
		p.Status.Phase = phase
		return p
	}
	leaseNoRenew := func() *coordinationv1.Lease {
		l := staleLease()
		l.Spec.RenewTime = nil
		return l
	}
	leaseZeroRenew := func() *coordinationv1.Lease {
		l := staleLease()
		z := metav1.MicroTime{}
		l.Spec.RenewTime = &z
		return l
	}
	readyNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-a"},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{
			Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	notReadyNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-b"},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{
			Type: corev1.NodeReady, Status: corev1.ConditionFalse}}},
	}
	taintedNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-c"},
		Spec: corev1.NodeSpec{Taints: []corev1.Taint{{
			Key:    "node.kubernetes.io/unreachable",
			Effect: corev1.TaintEffectNoSchedule}}},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{
			Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	// staleLease() has RenewTime = testNow - 1m.
	oldStart := metav1.NewTime(testNow.Add(-5 * time.Minute))
	newStart := metav1.NewTime(testNow.Add(-30 * time.Second))
	equalStart := metav1.NewTime(testNow.Add(-time.Minute))
	oldFinish := metav1.NewTime(testNow.Add(-10 * time.Minute))
	newFinish := metav1.NewTime(testNow.Add(-35 * time.Second))

	podWithInit := runningPod("node-a", corev1.ContainerStatus{
		Name:  "manager",
		Ready: true,
		State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: oldStart}},
	})
	podWithInit.Status.InitContainerStatuses = []corev1.ContainerStatus{{
		Name:  "init",
		State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "Completed", FinishedAt: oldFinish}},
	}}

	cases := []struct {
		name string
		objs []runtime.Object
		want string
	}{
		{"pod missing", []runtime.Object{staleLease()}, ReasonPodMissing},
		{"pod terminating", []runtime.Object{
			staleLease(), pod("node-a", true)}, ReasonPodTerminating},
		{"node not ready", []runtime.Object{
			staleLease(), pod("node-b", false), notReadyNode}, ReasonNodeNotReady},
		{"node unreachable taint", []runtime.Object{
			staleLease(), pod("node-c", false), taintedNode}, ReasonNodeUnreachable},
		{"live leader untouched", []runtime.Object{
			staleLease(), runningPod("node-a", corev1.ContainerStatus{
				Name:  "manager",
				Ready: true,
				State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: oldStart}},
			}), readyNode}, ""},
		{"minimal pod empty status untouched", []runtime.Object{
			staleLease(), pod("node-a", false), readyNode}, ""},
		{"in-place container restart StartedAt after RenewTime", []runtime.Object{
			staleLease(), runningPod("node-a", corev1.ContainerStatus{
				Name:         "manager",
				RestartCount: 1,
				State:        corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: newStart}},
			}), readyNode}, ReasonContainerRestarted},
		{"in-place restart LastTerminationState FinishedAt after RenewTime", []runtime.Object{
			staleLease(), runningPod("node-a", corev1.ContainerStatus{
				Name:         "manager",
				RestartCount: 1,
				State:        corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: oldStart}},
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{FinishedAt: newFinish},
				},
			}), readyNode}, ReasonContainerRestarted},
		{"container waiting CrashLoopBackOff", []runtime.Object{
			staleLease(), runningPod("node-a", corev1.ContainerStatus{
				Name:  "manager",
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
			}), readyNode}, ReasonContainerRestarted},
		{"container terminated OOMKilled", []runtime.Object{
			staleLease(), runningPod("node-a", corev1.ContainerStatus{
				Name:  "manager",
				State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled"}},
			}), readyNode}, ReasonContainerRestarted},
		{"pod failed evicted", []runtime.Object{
			staleLease(), phasePod("node-a", corev1.PodFailed), readyNode}, ReasonPodNotRunning},
		{"pod succeeded", []runtime.Object{
			staleLease(), phasePod("node-a", corev1.PodSucceeded), readyNode}, ReasonPodNotRunning},
		{"pod pending scheduled", []runtime.Object{
			staleLease(), phasePod("node-a", corev1.PodPending), readyNode}, ReasonPodNotRunning},
		{"multi-container sidecar old manager restarted", []runtime.Object{
			staleLease(), runningPod("node-a",
				corev1.ContainerStatus{
					Name:  "sidecar",
					Ready: true,
					State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: oldStart}},
				},
				corev1.ContainerStatus{
					Name:         "manager",
					RestartCount: 1,
					State:        corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: newStart}},
				},
			), readyNode}, ReasonContainerRestarted},
		{"old restart before RenewTime untouched", []runtime.Object{
			staleLease(), runningPod("node-a", corev1.ContainerStatus{
				Name:         "manager",
				RestartCount: 3,
				Ready:        false, // transient readiness failure during blip must keep 180s tolerance
				State:        corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: oldStart}},
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{FinishedAt: oldFinish},
				},
			}), readyNode}, ""},
		{"completed init container untouched", []runtime.Object{
			staleLease(), podWithInit, readyNode}, ""},
		{"nil RenewTime skips timestamp check", []runtime.Object{
			leaseNoRenew(), runningPod("node-a", corev1.ContainerStatus{
				Name:  "manager",
				State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: oldStart}},
			}), readyNode}, ""},
		{"zero RenewTime skips timestamp check", []runtime.Object{
			leaseZeroRenew(), runningPod("node-a", corev1.ContainerStatus{
				Name:  "manager",
				State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: oldStart}},
			}), readyNode}, ""},
		{"StartedAt equal to RenewTime untouched", []runtime.Object{
			staleLease(), runningPod("node-a", corev1.ContainerStatus{
				Name:  "manager",
				State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: equalStart}},
			}), readyNode}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, now := preemptorWith(tc.objs...)
			p.primeSweep(t)
			reason, err := p.freezeSweep(t, now)
			if err != nil {
				t.Fatalf("sweep: %v", err)
			}
			if reason != tc.want {
				t.Fatalf("reason=%q want %q", reason, tc.want)
			}
			lease, _ := p.CS.CoordinationV1().Leases(DefaultNamespace).
				Get(t.Context(), DefaultLeaseName, metav1.GetOptions{})
			if tc.want == "" {
				if *lease.Spec.LeaseDurationSeconds != 180 {
					t.Fatalf("live leader lease mutated: %v",
						*lease.Spec.LeaseDurationSeconds)
				}
			} else if *lease.Spec.LeaseDurationSeconds != PreemptLeaseDurationSeconds {
				t.Fatalf("leaseDuration=%v want %d",
					*lease.Spec.LeaseDurationSeconds, PreemptLeaseDurationSeconds)
			}
		})
	}
}

func TestSweepFrozenWatchResetsOnChange(t *testing.T) {
	// The frozen window is measured from the LAST observed change,
	// not lease creation: a pair that changed 20s ago is healthy
	// even though the standby has watched for 40s total.
	p, now := preemptorWith(staleLease())
	p.primeSweep(t)
	*now = now.Add(20 * time.Second)
	// Holder identity changes (new leader acquired mid-window).
	got, err := p.CS.CoordinationV1().Leases(DefaultNamespace).
		Get(t.Context(), DefaultLeaseName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get lease: %v", err)
	}
	newHolder := "node-automation-controller-zzz99_new-uuid"
	got.Spec.HolderIdentity = &newHolder
	if _, err := p.CS.CoordinationV1().Leases(DefaultNamespace).
		Update(t.Context(), got, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("update lease: %v", err)
	}
	// 20s more — 40s since prime but only 20s since the change.
	*now = now.Add(20 * time.Second)
	reason, err := p.Sweep(t.Context())
	if err != nil || reason != "" {
		t.Fatalf("changed pair: reason=%q err=%v, want no-op", reason, err)
	}
}

func TestSweepIdempotentAfterPreempt(t *testing.T) {
	lease := staleLease()
	dur := int32(1)
	lease.Spec.LeaseDurationSeconds = &dur
	p := &Preemptor{CS: fake.NewSimpleClientset(lease),
		Now: timex.NewClock(func() time.Time { return testNow })}
	reason, err := p.Sweep(t.Context())
	if err != nil || reason != "" {
		t.Fatalf("already-preempted: reason=%q err=%v, want no-op", reason, err)
	}
}

func TestSweepSidecarRestartDoesNotPreemptLiveLeader(t *testing.T) {
	oldStart := metav1.NewTime(testNow.Add(-5 * time.Minute))
	newStart := metav1.NewTime(testNow.Add(-30 * time.Second))
	newFinish := metav1.NewTime(testNow.Add(-35 * time.Second))
	readyNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-a"},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{
			Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	makePod := func(statuses ...corev1.ContainerStatus) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: DefaultNamespace, Name: "node-automation-controller-abc12"},
			Spec: corev1.PodSpec{NodeName: "node-a"},
			Status: corev1.PodStatus{
				Phase:             corev1.PodRunning,
				ContainerStatuses: statuses,
			},
		}
	}

	for _, sidecar := range []string{"linkerd-proxy", "istio-proxy", "vault-agent", "envoy"} {
		t.Run("default ContainerName ignores restarted "+sidecar+" when manager is alive", func(t *testing.T) {
			pod := makePod(
				corev1.ContainerStatus{
					Name:  "manager",
					Ready: true,
					State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: oldStart}},
				},
				corev1.ContainerStatus{
					Name:         sidecar,
					RestartCount: 1,
					State:        corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: newStart}},
					LastTerminationState: corev1.ContainerState{
						Terminated: &corev1.ContainerStateTerminated{FinishedAt: newFinish},
					},
				},
			)
			p, now := preemptorWith(staleLease(), pod, readyNode)
			p.primeSweep(t)
			reason, err := p.freezeSweep(t, now)
			if err != nil || reason != "" {
				t.Fatalf("sidecar %s restart preempted live leader: reason=%q err=%v", sidecar, reason, err)
			}
		})

		t.Run("multi-container without manager ignores known sidecar "+sidecar, func(t *testing.T) {
			pod := makePod(
				corev1.ContainerStatus{
					Name:  "controller",
					Ready: true,
					State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: oldStart}},
				},
				corev1.ContainerStatus{
					Name:         sidecar,
					RestartCount: 1,
					State:        corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
				},
			)
			p, now := preemptorWith(staleLease(), pod, readyNode)
			p.primeSweep(t)
			reason, err := p.freezeSweep(t, now)
			if err != nil || reason != "" {
				t.Fatalf("sidecar %s crash preempted live leader: reason=%q err=%v", sidecar, reason, err)
			}
		})
	}

	t.Run("explicit ContainerName inspects only named container", func(t *testing.T) {
		pod := makePod(
			corev1.ContainerStatus{
				Name:  "controller",
				Ready: true,
				State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: oldStart}},
			},
			corev1.ContainerStatus{
				Name:  "helper",
				State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{StartedAt: newStart}},
			},
		)
		p, now := preemptorWith(staleLease(), pod, readyNode)
		p.ContainerName = "controller"
		p.primeSweep(t)
		reason, err := p.freezeSweep(t, now)
		if err != nil || reason != "" {
			t.Fatalf("unrelated helper container restart preempted live leader: reason=%q err=%v", reason, err)
		}

		pod.Status.ContainerStatuses[0].State.Running.StartedAt = newStart
		p2, now2 := preemptorWith(staleLease(), pod, readyNode)
		p2.ContainerName = "controller"
		p2.primeSweep(t)
		reason, err = p2.freezeSweep(t, now2)
		if err != nil || reason != ReasonContainerRestarted {
			t.Fatalf("named container restart: reason=%q err=%v, want %q", reason, err, ReasonContainerRestarted)
		}
	})
}
