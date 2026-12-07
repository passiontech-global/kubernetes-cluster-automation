package ciliumidentityauditor

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func cepWithOwner(ns, name, cepUID, podName, podUID string, id int64) *unstructured.Unstructured {
	ep := ciliumEndpoint(ns, name, id)
	ep.SetUID(types.UID(cepUID))
	if podName != "" {
		ep.SetOwnerReferences([]metav1.OwnerReference{{
			APIVersion: "v1",
			Kind:       "Pod",
			Name:       podName,
			UID:        types.UID(podUID),
		}})
	}
	return ep
}

func cepExists(t *testing.T, dyn dynamic.Interface, ns, name string) bool {
	t.Helper()
	_, err := dyn.Resource(ciliumEndpointGVR).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
	return err == nil
}

func TestCiliumEndpointGCGraceLiveConfirmCapAndGates(t *testing.T) {
	now := time.Date(2026, 12, 1, 16, 0, 0, 0, time.UTC)

	livePod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "live-pod", UID: "uid-live"}}
	recreatedPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "recreated-pod", UID: "uid-new"}}

	epLive := cepWithOwner("apps", "live-pod", "cep-live", "live-pod", "uid-live", 1001)
	epAbsent := cepWithOwner("apps", "absent-pod", "cep-absent", "absent-pod", "uid-gone", 1002)
	epMismatch := cepWithOwner("apps", "recreated-pod", "cep-mismatch", "recreated-pod", "uid-old", 1003)

	dyn := testutil.NewDynamicClient(epLive, epAbsent, epMismatch)
	cs := fake.NewSimpleClientset(readyNode("n1"), livePod, recreatedPod)
	a := newGCAuditor(cs, dyn, now)

	// Sweep 1: only observes, never deletes.
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if !cepExists(t, dyn, "apps", "absent-pod") || !cepExists(t, dyn, "apps", "recreated-pod") {
		t.Fatal("orphan CiliumEndpoints must NOT be deleted on first sweep")
	}

	// Sweep 2 at +10m: deletes absent & UID-mismatched CEPs, preserves live CEP.
	later := now.Add(ciliumEndpointOrphanGrace)
	a.now = func() time.Time { return later }
	before := promtestutil.ToFloat64(ciliumEndpointsCollectedTotal)
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if cepExists(t, dyn, "apps", "absent-pod") {
		t.Fatal("absent-pod CiliumEndpoint should have been reaped")
	}
	if cepExists(t, dyn, "apps", "recreated-pod") {
		t.Fatal("UID-mismatched CiliumEndpoint should have been reaped")
	}
	if !cepExists(t, dyn, "apps", "live-pod") {
		t.Fatal("live-pod CiliumEndpoint must NEVER be reaped")
	}
	if got := promtestutil.ToFloat64(ciliumEndpointsCollectedTotal) - before; got != 2 {
		t.Fatalf("expected 2 collected CEPs, got %v", got)
	}
}

func TestCiliumEndpointGCCap30AndStormDryRunMaintGates(t *testing.T) {
	now := time.Date(2026, 12, 1, 17, 0, 0, 0, time.UTC)

	var objs []runtime.Object
	for i := range 32 {
		objs = append(objs, cepWithOwner("apps", fmt.Sprintf("orphan-%02d", i), fmt.Sprintf("cep-%02d", i), fmt.Sprintf("p-%02d", i), "uid-gone", int64(2000+i)))
	}
	dyn := testutil.NewDynamicClient(objs...)
	cs := fake.NewSimpleClientset(notReadyNode("n1"))
	a := newGCAuditor(cs, dyn, now)
	for i := range 32 {
		a.cepOrphanFirstSeen.Observe(fmt.Sprintf("apps/orphan-%02d", i), now.Add(-15*time.Minute))
	}

	// Storm gate: NotReady node blocks deletion.
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	listAfterStorm, _ := dyn.Resource(ciliumEndpointGVR).Namespace("apps").List(ctx, metav1.ListOptions{})
	if len(listAfterStorm.Items) != 32 {
		t.Fatalf("storm gate failed: expected 32 CEPs remaining, got %d", len(listAfterStorm.Items))
	}

	// Maintenance hold blocks deletion.
	cordonedReady := readyNode("n1")
	cordonedReady.Spec.Unschedulable = true
	cordonedReady.Spec.Taints = []corev1.Taint{{
		Key:       kube.UnschedulableTaintKey,
		Effect:    corev1.TaintEffectNoSchedule,
		TimeAdded: new(metav1.NewTime(now.Add(-5 * time.Minute))),
	}}
	csHold := fake.NewSimpleClientset(cordonedReady)
	a.cs = csHold
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	listAfterHold, _ := dyn.Resource(ciliumEndpointGVR).Namespace("apps").List(ctx, metav1.ListOptions{})
	if len(listAfterHold.Items) != 32 {
		t.Fatalf("heal.Gate maintenance hold failed: expected 32 CEPs remaining, got %d", len(listAfterHold.Items))
	}

	// Dry-run blocks deletion.
	heal.ConfigureDryRun(false, map[string]bool{"cilium-identity-auditor": true})
	defer heal.ConfigureDryRun(false, nil)
	a.cs = fake.NewSimpleClientset(readyNode("n1"))
	var dryDeletes atomic.Int32
	dyn.PrependReactor("delete", "*", func(clienttesting.Action) (bool, runtime.Object, error) {
		dryDeletes.Add(1)
		return false, nil, nil
	})
	if err := a.run(heal.WithModule(ctx, "cilium-identity-auditor")); err != nil {
		t.Fatal(err)
	}
	if dryDeletes.Load() != 0 {
		t.Fatalf("dry-run issued %d deletes, want 0", dryDeletes.Load())
	}

	// Clear dry-run -> cap 30 deletes, 2 remain.
	heal.ConfigureDryRun(false, nil)
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	listAfterCap, _ := dyn.Resource(ciliumEndpointGVR).Namespace("apps").List(ctx, metav1.ListOptions{})
	if len(listAfterCap.Items) != 2 {
		t.Fatalf("expected 2 CEPs remaining after 30-item cap, got %d", len(listAfterCap.Items))
	}
}

func TestCiliumEndpointGCLiveConfirmVetoesStalePodList(t *testing.T) {
	now := time.Date(2026, 12, 1, 18, 0, 0, 0, time.UTC)
	// Pod exists live in apiserver (even if Succeeded/filtered from non-terminal list).
	liveTerminalPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "done-pod", UID: "uid-done"},
		Status:     corev1.PodStatus{Phase: corev1.PodSucceeded},
	}
	ep := cepWithOwner("apps", "done-pod", "cep-done", "done-pod", "uid-done", 1010)
	dyn := testutil.NewDynamicClient(ep)
	cs := fake.NewSimpleClientset(readyNode("n1"), liveTerminalPod)
	a := newGCAuditor(cs, dyn, now)
	a.cepOrphanFirstSeen.Observe("apps/done-pod", now.Add(-15*time.Minute))

	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if !cepExists(t, dyn, "apps", "done-pod") {
		t.Fatal("live quorum Pods.Get confirm must veto CEP delete when pod exists with matching UID")
	}
}

func TestCiliumEndpointGCListErrorPreservesFirstSeenTimers(t *testing.T) {
	now := time.Date(2026, 12, 1, 19, 0, 0, 0, time.UTC)
	ep := cepWithOwner("apps", "orphan-1", "cep-1", "orphan-pod", "uid-gone", 1020)
	dyn := testutil.NewDynamicClient(ep)
	cs := fake.NewSimpleClientset(readyNode("n1"))
	a := newGCAuditor(cs, dyn, now)

	// Sweep 1 observes orphan-1 at now.
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.cepOrphanFirstSeen.Seen("apps/orphan-1", now); !ok {
		t.Fatal("expected apps/orphan-1 tracked in cepOrphanFirstSeen")
	}

	// Transient CiliumEndpoint list error at +8m must NOT wipe cepOrphanFirstSeen!
	a.now = func() time.Time { return now.Add(8 * time.Minute) }
	failCEP := true
	dyn.PrependReactor("list", "ciliumendpoints", func(clienttesting.Action) (bool, runtime.Object, error) {
		if failCEP {
			return true, nil, fmt.Errorf("transient apiserver timeout")
		}
		return false, nil, nil
	})
	if err := a.run(ctx); err == nil {
		t.Fatal("expected error when ciliumendpoints list fails")
	}
	age, ok := a.cepOrphanFirstSeen.Seen("apps/orphan-1", now.Add(8*time.Minute))
	if !ok || age != 8*time.Minute {
		t.Fatalf("expected cepOrphanFirstSeen preserved at age=8m across list error, got (age=%v, ok=%v)", age, ok)
	}

	// Recover at +10m: orphan-1 is reaped immediately on its original grace timer.
	failCEP = false
	a.now = func() time.Time { return now.Add(ciliumEndpointOrphanGrace) }
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if cepExists(t, dyn, "apps", "orphan-1") {
		t.Fatal("expected orphan-1 reaped at original grace expiry after transient error")
	}
}
