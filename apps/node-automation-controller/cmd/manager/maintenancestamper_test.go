// maintenancestamper_test.go — the runnable's contract: the FIRST
// convergence pass runs immediately on Start (leader acquisition
// must not wait a full 30s interval to stamp a maintenance window
// that opened during failover), and the stamp timestamp rides the
// injected shared.Clock seam.
package main

import (
	"context"
	json "encoding/json/v2"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// cordonedStampNode builds a node inside the 2h stamp horizon —
// spec.unschedulable plus a fresh unschedulable taint — so
// StampMaintenanceTargets resolves it as a target.
func cordonedStampNode(name string, taintAt time.Time) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: corev1.NodeSpec{
			Unschedulable: true,
			Taints: []corev1.Taint{{
				Key:       kube.UnschedulableTaintKey,
				TimeAdded: &metav1.Time{Time: taintAt},
			}},
		},
	}
}

// Start must run stamp() BEFORE the first ticker wait: a maintenance
// window that opened while this replica was standby has to converge
// on leader acquisition, not up to 30s later. The test cancels the
// moment the first node patch lands — if Start waited for the
// ticker, no patch would ever arrive inside the deadline.
func TestMaintenanceStamperStampsImmediately(t *testing.T) {
	now := time.Now()
	cs := fake.NewSimpleClientset(cordonedStampNode("w1", now.Add(-time.Minute)))
	patched := make(chan struct{})
	var once sync.Once
	cs.PrependReactor("patch", "nodes",
		func(ktesting.Action) (bool, runtime.Object, error) {
			once.Do(func() { close(patched) })
			return false, nil, nil
		})

	r := &maintenanceStamperRunnable{cs: cs, dyn: nil, now: shared.SystemClock}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- r.Start(ctx) }()

	select {
	case <-patched:
		// First pass converged without waiting for the ticker.
	case <-time.After(10 * time.Second):
		t.Fatal("no stamp within 10s — Start waited for the first tick")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Start returned %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not return after ctx cancel")
	}
}

// The stamp timestamp rides the runnable's clock seam — a pinned
// `now` must land in the annotation as now+TTL, proving stamp()
// reads r.now.Now() and not time.Now.
func TestMaintenanceStamperUsesClock(t *testing.T) {
	base := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	cs := fake.NewSimpleClientset(cordonedStampNode("w1", base.Add(-time.Minute)))

	var payloads [][]byte
	cs.PrependReactor("patch", "nodes",
		func(action ktesting.Action) (bool, runtime.Object, error) {
			if pa, ok := action.(ktesting.PatchAction); ok {
				payloads = append(payloads, pa.GetPatch())
			}
			return false, nil, nil
		})

	r := &maintenanceStamperRunnable{
		cs:  cs,
		dyn: nil,
		now: func() time.Time { return base },
	}
	r.stamp(t.Context())

	if len(payloads) == 0 {
		t.Fatal("stamp pass issued no node patch")
	}
	var doc struct {
		Metadata struct {
			Annotations map[string]string `json:"annotations"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(payloads[0], &doc); err != nil {
		t.Fatalf("patch payload not merge-patch JSON: %v", err)
	}
	stamp, ok := doc.Metadata.Annotations[nodecond.AnnoClusterMaintenanceUntil]
	if !ok || stamp == "" {
		t.Fatalf("patch carries no maintenance stamp: %s", payloads[0])
	}
	ts, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		t.Fatalf("stamp %q not RFC3339: %v", stamp, err)
	}
	want := base.Add(15 * time.Minute)
	if ts.Sub(want).Abs() > time.Minute {
		t.Fatalf("stamp = %v, want ~%v (pinned clock + TTL)", ts, want)
	}
}

func TestMaintenanceStamperFeedsPartitionGuardIndependentlyOfHealthProbes(t *testing.T) {
	base := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	w1 := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w1"},
		Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	w2 := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w2"},
		Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	w3 := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w3"},
		Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	cs := fake.NewSimpleClientset(w1, w2, w3)
	pol := heal.NewPolicy()
	pol.ConfigurePartitionGuard(heal.DefaultPartitionGuardConfig())

	curTime := base
	r := &maintenanceStamperRunnable{
		cs:     cs,
		dyn:    nil,
		now:    func() time.Time { return curTime },
		policy: pol,
	}
	r.stamp(t.Context())
	if frozen, _ := pol.PartitionFrozen(); frozen {
		t.Fatal("healthy cluster must not freeze PartitionGuard")
	}

	// Transition 2/3 workers NotReady within window and run stamper pass again.
	curTime = base.Add(time.Minute)
	for _, name := range []string{"w1", "w2"} {
		n, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
		n.Status.Conditions[0].Status = corev1.ConditionFalse
		n.Status.Conditions[0].LastTransitionTime = metav1.NewTime(curTime)
		_, _ = cs.CoreV1().Nodes().UpdateStatus(t.Context(), n, metav1.UpdateOptions{})
	}
	r.stamp(t.Context())
	if frozen, reason := pol.PartitionFrozen(); !frozen || reason != "not_ready" {
		t.Fatalf("expected maintenanceStamperRunnable to feed PartitionGuard freeze without cluster-health-probes, got (%v, %q)", frozen, reason)
	}
}

func TestMaintenanceStamperPropagatesEmergencyFreezeConfigMap(t *testing.T) {
	base := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	w1 := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w1"}}
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "custom-ops",
			Name:      maintenance.FreezeConfigMapName,
		},
		Data: map[string]string{
			"freeze": "true",
			"reason": "emergency",
		},
	}
	cs := fake.NewSimpleClientset(w1, cm)
	cur := base
	r := &maintenanceStamperRunnable{
		cs:      cs,
		dyn:     nil,
		now:     func() time.Time { return cur },
		tracker: maintenance.StampTracker{FreezeNamespace: "custom-ops"},
	}

	r.stamp(t.Context())
	got, err := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want := base.Add(10 * time.Minute).UTC().Format(time.RFC3339)
	if got.Annotations[nodecond.AnnoClusterMaintenanceUntil] != want {
		t.Fatalf("freeze stamp = %q, want %q", got.Annotations[nodecond.AnnoClusterMaintenanceUntil], want)
	}

	// Delete ConfigMap and verify stamp clears cleanly.
	if err := cs.CoreV1().ConfigMaps("custom-ops").Delete(t.Context(), maintenance.FreezeConfigMapName, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	// Note: dyn=nil fails maintenance targets read, so pass a minimal fake dyn for clean unstamp.
	r.dyn = testhelp.NewDynamicClient()
	cur = base.Add(time.Minute)
	r.stamp(t.Context())
	got2, err := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if val, ok := got2.Annotations[nodecond.AnnoClusterMaintenanceUntil]; ok {
		t.Fatalf("expected freeze stamp cleared after unfreeze, still %q", val)
	}
}
