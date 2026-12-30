// hardening_test.go — focused unit tests for P3 in concoursejanitor:
// uint64->int64 overflow guard in readStats and post-drain now refresh in wipe_cycle.go.
package concoursejanitor

import (
	"context"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

type stubStatsReader struct {
	used, capBytes, imgUsed int64
}

func (s stubStatsReader) Summary(context.Context, string) (int64, int64, int64, error) {
	return s.used, s.capBytes, s.imgUsed, nil
}

func TestP3ReadStatsFailsClosedWithoutProm(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: cjNamespace,
			Name:      "concourse-worker-0",
		},
		Spec: corev1.PodSpec{NodeName: "node-1"},
	}
	j := &concourseWorkdirJanitor{
		queue: "concourse-workdir-janitor",
		cfg:   cjConfig{reqTimeout: time.Second},
		stats: stubStatsReader{used: 100 * gib, capBytes: 200 * gib, imgUsed: 20 * gib},
	}
	s := j.readStats(t.Context(), pod)
	if s.workdirOK || s.fromProm {
		t.Fatalf("readStats without prom = (workdirOK=%v, fromProm=%v), want (false, false)",
			s.workdirOK, s.fromProm)
	}
}

type advancingDrainATC struct {
	landed bool
	onLand func()
}

func (a *advancingDrainATC) login(context.Context, string, string) error { return nil }
func (a *advancingDrainATC) workers(context.Context) ([]workerRef, error) {
	st := "running"
	if a.landed {
		st = "landed"
	}
	return []workerRef{
		{Name: "concourse-worker-0", State: st, ActiveTasks: 0},
		{Name: "concourse-worker-1", State: "running", ActiveTasks: 0},
	}, nil
}
func (a *advancingDrainATC) landWorker(context.Context, string) error {
	a.landed = true
	if a.onLand != nil {
		a.onLand()
	}
	return nil
}
func (a *advancingDrainATC) workerState(context.Context, string) (string, error) {
	return "landed", nil
}
func (a *advancingDrainATC) pruneWorker(context.Context, string) error { return nil }
func (a *advancingDrainATC) workerStates(context.Context) (map[string]string, error) {
	return map[string]string{"concourse-worker-1": "running"}, nil
}

func TestP3WipeCycleRefreshesNowAfterDrainAndRefundsGateNow(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	cur := t0
	pod0 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         cjNamespace,
			Name:              "concourse-worker-0",
			UID:               "uid-w0",
			CreationTimestamp: metav1.NewTime(t0.Add(-3 * time.Hour)),
		},
		Spec: corev1.PodSpec{NodeName: "n0"},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			Conditions: []corev1.PodCondition{{
				Type:               corev1.PodReady,
				Status:             corev1.ConditionTrue,
				LastTransitionTime: metav1.NewTime(t0.Add(-3 * time.Hour)),
			}},
		},
	}
	pod1 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: cjNamespace,
			Name:      "concourse-worker-1",
			UID:       "uid-w1",
		},
		Spec: corev1.PodSpec{NodeName: "n1"},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			Conditions: []corev1.PodCondition{{
				Type: corev1.PodReady, Status: corev1.ConditionTrue,
			}},
		},
	}
	cs := fake.NewSimpleClientset(pod0, pod1)
	pol := heal.NewPolicy()
	pol.ConfigureBudget(1, time.Hour)
	ctx := heal.WithPolicy(t.Context(), pol)

	// Drain advances clock by 20 minutes AND flips pod0 UID so delete aborts and refunds gateNow.
	atc := &advancingDrainATC{onLand: func() {
		cur = cur.Add(20 * time.Minute)
		p, _ := cs.CoreV1().Pods(cjNamespace).Get(t.Context(), "concourse-worker-0", metav1.GetOptions{})
		p.UID = "uid-w0-replaced"
		_, _ = cs.CoreV1().Pods(cjNamespace).Update(t.Context(), p, metav1.UpdateOptions{})
	}}

	j := &concourseWorkdirJanitor{
		cs:    cs,
		dyn:   testutil.NewDynWithCRDs(),
		atc:   atc,
		stats: stubStatsReader{used: 180 * gib, capBytes: 200 * gib, imgUsed: 10 * gib},
		prom:  &cjFakeProm{bcBytes: 70 * gib, bcOK: true},
		now:   func() time.Time { return cur },
		cfg: cjConfig{
			reqTimeout:        time.Second,
			drainTimeout:      time.Second,
			landFailWait:      time.Second,
			fastPoll:          time.Millisecond,
			slowPoll:          time.Millisecond,
			readyTimeout:      time.Minute,
			deleteTimeout:     time.Second,
			maxWorkdirGiB:     50,
			minNodefsPct:      70,
			minReclaimableGiB: 10,
		},
	}

	replaced, err := j.processPod(ctx, "concourse-worker-0", true, logr.Discard())
	if err != nil || replaced {
		t.Fatalf("processPod = (%v, %v), want (false, nil)", replaced, err)
	}
	// Budget grant acquired at t0 MUST have been refunded via gateNow despite clock advancing 20m.
	if ok, _ := heal.Allowed(t.Context(), logr.Discard(), heal.GateOpts{
		Policy: pol, CS: cs, Dyn: j.dyn, Key: "after-drain-refund", Now: cur,
	}); !ok {
		t.Fatal("budget grant from t0 was not refunded after 20m drain")
	}
}
