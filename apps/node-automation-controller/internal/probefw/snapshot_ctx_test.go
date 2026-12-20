// snapshot_ctx_test.go — regression for the snapshot-poisoning bug:
// memoized LISTs must run under the captured sweep ctx (or the
// caller's ctx outside a sweep), never under the calling check's
// per-check ctx — an expired PerCheck deadline used to cache
// context.DeadlineExceeded and fail every later check in the sweep.
// Also covers InvalidatePods keeping the non-pod censuses memoized.
package probefw

import (
	"context"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
)

// ctxCaptureCS wraps a fake clientset so tests can see WHICH context
// a pod/node List ran under — the observable difference between the
// per-check ctx and the snapshot's captured sweep ctx. The Err() is
// recorded AT LIST TIME: the caller's deferred cancel fires after
// List returns, so inspecting the ctx later would misread it.
type ctxCaptureCS struct {
	kubernetes.Interface
	podListCtxErr      error
	nodeListCtxErr     error
	podListHadCtx      bool
	nodeListHadCtx     bool
	podListHadDeadline bool
}

func (c *ctxCaptureCS) CoreV1() corev1client.CoreV1Interface {
	return &ctxCaptureCore{CoreV1Interface: c.Interface.CoreV1(), cs: c}
}

type ctxCaptureCore struct {
	corev1client.CoreV1Interface
	cs *ctxCaptureCS
}

func (c *ctxCaptureCore) Pods(ns string) corev1client.PodInterface {
	return &ctxCapturePods{PodInterface: c.CoreV1Interface.Pods(ns), cs: c.cs}
}

func (c *ctxCaptureCore) Nodes() corev1client.NodeInterface {
	return &ctxCaptureNodes{NodeInterface: c.CoreV1Interface.Nodes(), cs: c.cs}
}

type ctxCapturePods struct {
	corev1client.PodInterface
	cs *ctxCaptureCS
}

func (c *ctxCapturePods) List(ctx context.Context, o metav1.ListOptions) (*corev1.PodList, error) {
	c.cs.podListHadCtx = true
	c.cs.podListCtxErr = ctx.Err()
	_, c.cs.podListHadDeadline = ctx.Deadline()
	return c.PodInterface.List(ctx, o)
}

type ctxCaptureNodes struct {
	corev1client.NodeInterface
	cs *ctxCaptureCS
}

func (c *ctxCaptureNodes) List(ctx context.Context, o metav1.ListOptions) (*corev1.NodeList, error) {
	c.cs.nodeListHadCtx = true
	c.cs.nodeListCtxErr = ctx.Err()
	return c.NodeInterface.List(ctx, o)
}

// The snapshot clock must close over the Deps pointer, not copy
// deps[0].Now at install time: probetest.FreezeNow is routinely
// called after WithSweepSnapshot and every memo's fetchedAt stamp
// must then read the new clock.
func TestWithSweepSnapshotBindsNowDynamically(t *testing.T) {
	d := &Deps{}
	ctx := WithSweepSnapshot(t.Context(), d)
	snap := ctx.Value(sweepCtxKey{}).(*sweepSnapshot)
	frozen := time.Date(2024, 5, 1, 12, 0, 0, 0, time.UTC)
	d.Now = func() time.Time { return frozen }
	if got := snap.nowFn(); !got.Equal(frozen) {
		t.Fatalf("snapshot clock = %v, want frozen %v", got, frozen)
	}
	if got := snap.pods.nowTime(); !got.Equal(frozen) {
		t.Fatalf("pod memo stamp = %v, want frozen %v", got, frozen)
	}
}

// A check whose per-check ctx cancels mid-LIST must unblock immediately
// while the shared LIST keeps running under the captured sweep ctx and
// populates the census for subsequent checks.
func TestSweepSnapshotListsUnderSweepCtx(t *testing.T) {
	listStarted := make(chan struct{})
	listRelease := make(chan struct{})
	baseCS := fake.NewSimpleClientset(
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "web-1"}})
	baseCS.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		close(listStarted)
		<-listRelease
		return false, nil, nil
	})
	cs := &ctxCaptureCS{Interface: baseCS}
	d := &Deps{CS: cs}

	sweepCtx := WithSweepSnapshot(t.Context())
	checkCtx, cancel := context.WithCancel(sweepCtx)

	errCh := make(chan error, 1)
	go func() {
		_, err := d.AllPods(checkCtx)
		errCh <- err
	}()
	<-listStarted
	cancel() // check 1's PerCheck ctx expires mid-LIST

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected check 1 AllPods to abort with context.Canceled while LIST blocked")
		}
	case <-time.After(2 * time.Second):
		close(listRelease)
		t.Fatal("check 1 AllPods ignored ctx.Done() while snapshot LIST blocked")
	}

	close(listRelease)
	// Wait for flight completion, then read cached census even with a dead ctx.
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for !sweepSnap(sweepCtx).pods.isSet() {
		select {
		case <-tick.C:
		case <-timer.C:
			t.Fatal("timed out waiting for pods snapshot flight completion")
		}
	}
	if !cs.podListHadCtx || cs.podListCtxErr != nil {
		t.Fatalf("pod LIST ran under ctx err=%v — the per-check "+
			"deadline must not poison the shared census",
			cs.podListCtxErr)
	}
	// The memoized read then serves every later check without a new LIST.
	cs.podListHadCtx = false
	pods, err := d.AllPods(checkCtx)
	if err != nil {
		t.Fatalf("memoized AllPods = %v", err)
	}
	if len(pods) != 1 {
		t.Fatalf("AllPods = %d pods, want 1", len(pods))
	}
	if cs.podListHadCtx {
		t.Fatal("memoized census issued a second LIST")
	}
}

// A slow snapshot fill must not starve a concurrent waiter past its own
// ctx.Done() deadline.
func TestMemoGetHonorsWaiterCtxDeadline(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var m memo[[]string]

	go func() {
		_, _ = m.get(context.Background(), func(bool) ([]string, error) {
			close(started)
			<-release
			return []string{"ok"}, nil
		})
	}()
	<-started

	waiterCtx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := m.get(waiterCtx, func(bool) ([]string, error) {
		t.Fatal("concurrent waiter must not invoke load twice")
		return nil, nil
	})
	close(release)
	if err == nil {
		t.Fatal("expected waiter error on ctx timeout")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("waiter blocked %s past ctx deadline", elapsed)
	}
}

// Outside a sweep there is no captured ctx: the caller's own ctx is
// the LIST deadline, preserving the legacy list-fresh-per-call
// semantics for direct check.Run invocations.
func TestDirectRunSnapshotUsesCallerCtx(t *testing.T) {
	cs := &ctxCaptureCS{Interface: fake.NewSimpleClientset()}
	d := &Deps{CS: cs}
	if _, err := d.AllPods(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !cs.podListHadCtx {
		t.Fatal("no LIST ctx captured")
	}
	if !cs.podListHadDeadline {
		t.Fatal("direct-Run LIST lost its dedicated bound")
	}
}

// A pod delete only stales the pod census: InvalidatePods must force
// a pods re-list while nodes keep their memoized read.
func TestInvalidatePodsKeepsOtherCensuses(t *testing.T) {
	cs := fake.NewSimpleClientset(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web-1"}})
	var podLists, nodeLists int
	cs.PrependReactor("list", "pods",
		func(ktesting.Action) (bool, runtime.Object, error) {
			podLists++
			return false, nil, nil
		})
	cs.PrependReactor("list", "nodes",
		func(ktesting.Action) (bool, runtime.Object, error) {
			nodeLists++
			return false, nil, nil
		})
	d := &Deps{CS: cs}
	sweepCtx := WithSweepSnapshot(t.Context())

	if _, err := d.AllPods(sweepCtx); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AllNodes(sweepCtx); err != nil {
		t.Fatal(err)
	}
	d.InvalidatePods(sweepCtx)
	if _, err := d.AllPods(sweepCtx); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AllNodes(sweepCtx); err != nil {
		t.Fatal(err)
	}
	if podLists != 2 || nodeLists != 1 {
		t.Fatalf("lists pods=%d nodes=%d, want pods=2 nodes=1 "+
			"(pod-only invalidate must not drop the node census)",
			podLists, nodeLists)
	}
	// InvalidateSweep still drops everything.
	d.InvalidateSweep(sweepCtx)
	if _, err := d.AllNodes(sweepCtx); err != nil {
		t.Fatal(err)
	}
	if nodeLists != 2 {
		t.Fatalf("lists nodes=%d after InvalidateSweep, want 2", nodeLists)
	}
}

// The placement joins memoize on the snapshot like the censuses —
// NodeZones/PodNodes each carry their own (items, err, loaded)
// triple derived from the shared node/pod LISTs — and
// InvalidatePods drops the pod-derived join alongside the pod
// census while the node join survives untouched.
func TestPlacementJoinsMemoizeAndInvalidate(t *testing.T) {
	cs := fake.NewSimpleClientset(
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web-1"},
			Spec:       corev1.PodSpec{NodeName: "w1"}},
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{
			Name:   "w1",
			Labels: map[string]string{corev1.LabelTopologyZone: "z1"}}})
	var podLists, nodeLists int
	cs.PrependReactor("list", "pods",
		func(ktesting.Action) (bool, runtime.Object, error) {
			podLists++
			return false, nil, nil
		})
	cs.PrependReactor("list", "nodes",
		func(ktesting.Action) (bool, runtime.Object, error) {
			nodeLists++
			return false, nil, nil
		})
	d := &Deps{CS: cs}
	sweepCtx := WithSweepSnapshot(t.Context())

	zones, err := d.NodeZones(sweepCtx)
	if err != nil || zones["w1"] != "z1" {
		t.Fatalf("NodeZones = %v, %v — want w1→z1", zones, err)
	}
	podNodes, err := d.PodNodes(sweepCtx)
	if err != nil || podNodes["apps/web-1"] != "w1" {
		t.Fatalf("PodNodes = %v, %v — want apps/web-1→w1", podNodes, err)
	}
	// Repeat reads serve the memoized joins — no fresh LISTs.
	if _, err := d.NodeZones(sweepCtx); err != nil {
		t.Fatal(err)
	}
	if _, err := d.PodNodes(sweepCtx); err != nil {
		t.Fatal(err)
	}
	if podLists != 1 || nodeLists != 1 {
		t.Fatalf("lists pods=%d nodes=%d, want 1 each "+
			"(joins must build on the memoized censuses)",
			podLists, nodeLists)
	}
	// A pod delete stales the pod census AND the join derived from
	// it; the node join rides the still-valid node census.
	d.InvalidatePods(sweepCtx)
	if _, err := d.PodNodes(sweepCtx); err != nil {
		t.Fatal(err)
	}
	if _, err := d.NodeZones(sweepCtx); err != nil {
		t.Fatal(err)
	}
	if podLists != 2 || nodeLists != 1 {
		t.Fatalf("lists pods=%d nodes=%d after InvalidatePods, "+
			"want pods=2 nodes=1", podLists, nodeLists)
	}
}

// InvalidateLeases drops the Lease census AND its ns/name index: a
// lease visible through the memoized Lease lookup must go stale after
// the invalidate — the index re-builds from a fresh LIST on the next
// Get and sees the object gone — while the memoized read BEFORE the
// invalidate issues no second LIST. This is the regression the
// snapshot's doc cites: a mid-sweep Lease mutation used to stay
// visible to every later check.
func TestInvalidateLeasesDropsMemoAndIndex(t *testing.T) {
	lease := &coordinationv1.Lease{ObjectMeta: metav1.ObjectMeta{
		Namespace: "kube-system", Name: "cilium-l2announce-web-lb"}}
	cs := fake.NewSimpleClientset(lease)
	var leaseLists int
	cs.PrependReactor("list", "leases",
		func(ktesting.Action) (bool, runtime.Object, error) {
			leaseLists++
			return false, nil, nil
		})
	d := &Deps{CS: cs}
	sweepCtx := WithSweepSnapshot(t.Context())

	got, err := d.Lease(sweepCtx, "kube-system", "cilium-l2announce-web-lb")
	if err != nil || got == nil {
		t.Fatalf("Lease = %v, %v — want the fixture lease", got, err)
	}
	// The memoized index serves repeat reads — no fresh LIST.
	if _, err := d.Lease(sweepCtx, "kube-system", "cilium-l2announce-web-lb"); err != nil {
		t.Fatal(err)
	}
	if leaseLists != 1 {
		t.Fatalf("lease LISTs=%d after two Gets, want 1 "+
			"(the index join must ride the memoized census)", leaseLists)
	}

	// A mid-sweep heal deletes the Lease; InvalidateLeases must drop
	// both the census and the index so the next Get re-fetches and
	// sees the object gone.
	if err := cs.CoordinationV1().Leases("kube-system").Delete(
		t.Context(), "cilium-l2announce-web-lb",
		metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	d.InvalidateLeases(sweepCtx)
	got, err = d.Lease(sweepCtx, "kube-system", "cilium-l2announce-web-lb")
	if err != nil || got != nil {
		t.Fatalf("Lease after invalidate = %v, %v — want nil,nil "+
			"(the stale memo must not serve the deleted lease)", got, err)
	}
	if leaseLists != 2 {
		t.Fatalf("lease LISTs=%d after InvalidateLeases, want 2", leaseLists)
	}
}

type blockListDyn struct {
	dynamic.Interface
	blockGVR schema.GroupVersionResource
	started  chan struct{}
	release  chan struct{}
}

func (b *blockListDyn) Resource(gvr schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	res := b.Interface.Resource(gvr)
	if gvr != b.blockGVR {
		return res
	}
	return &blockListRes{NamespaceableResourceInterface: res, b: b}
}

type blockListRes struct {
	dynamic.NamespaceableResourceInterface
	b *blockListDyn
}

func (r *blockListRes) List(ctx context.Context, opts metav1.ListOptions) (*unstructured.UnstructuredList, error) {
	close(r.b.started)
	<-r.b.release
	return r.NamespaceableResourceInterface.List(ctx, opts)
}

// resetUnstructs must release s.muUnstructs before calling m.reset()
// on each per-GVR memo so an in-flight slow LIST on gvrA does not
// block AllUnstructured(gvrB) after InvalidateUnstructured.
func TestResetUnstructsDoesNotBlockOtherGVRs(t *testing.T) {
	gvrA := k8smeta.AutopilotPlanGVR
	gvrB := k8smeta.GVRSelfNodeRemediation

	aStarted := make(chan struct{})
	aRelease := make(chan struct{})
	dyn := &blockListDyn{
		Interface: testhelp.NewDynamicClient(),
		blockGVR:  gvrA,
		started:   aStarted,
		release:   aRelease,
	}

	d := &Deps{CS: fake.NewSimpleClientset(), Dyn: dyn}
	sweepCtx := WithSweepSnapshot(t.Context(), d)

	aDone := make(chan error, 1)
	go func() {
		_, err := d.AllUnstructured(sweepCtx, gvrA)
		aDone <- err
	}()
	<-aStarted

	// InvalidateUnstructured runs concurrently with the blocked gvrA LIST.
	invDone := make(chan struct{})
	go func() {
		d.InvalidateUnstructured(sweepCtx)
		close(invDone)
	}()
	time.Sleep(20 * time.Millisecond)

	// AllUnstructured(gvrB) must acquire s.muUnstructs immediately without
	// waiting for gvrA's blocked m.reset().
	bDone := make(chan error, 1)
	go func() {
		_, err := d.AllUnstructured(sweepCtx, gvrB)
		bDone <- err
	}()

	select {
	case err := <-bDone:
		if err != nil {
			t.Fatalf("AllUnstructured(gvrB) err = %v", err)
		}
	case <-time.After(2 * time.Second):
		close(aRelease)
		t.Fatal("AllUnstructured(gvrB) blocked while resetUnstructs waited on gvrA")
	}

	close(aRelease)
	if err := <-aDone; err != nil {
		t.Fatalf("AllUnstructured(gvrA) err = %v", err)
	}
	select {
	case <-invDone:
	case <-time.After(2 * time.Second):
		t.Fatal("InvalidateUnstructured did not finish after gvrA released")
	}
}

func TestInvalidateUnstructuredGVRKeepsOtherGVRsWarm(t *testing.T) {
	gvrA := k8smeta.AutopilotPlanGVR
	gvrB := k8smeta.GVRSelfNodeRemediation

	dyn := testhelp.NewDynamicClient()
	var listsA, listsB int
	dyn.PrependReactor("list", gvrA.Resource, func(ktesting.Action) (bool, runtime.Object, error) {
		listsA++
		return false, nil, nil
	})
	dyn.PrependReactor("list", gvrB.Resource, func(ktesting.Action) (bool, runtime.Object, error) {
		listsB++
		return false, nil, nil
	})

	d := &Deps{CS: fake.NewSimpleClientset(), Dyn: dyn}
	sweepCtx := WithSweepSnapshot(t.Context(), d)

	if _, err := d.AllUnstructured(sweepCtx, gvrA); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AllUnstructured(sweepCtx, gvrB); err != nil {
		t.Fatal(err)
	}
	if listsA != 1 || listsB != 1 {
		t.Fatalf("warm-up lists = %d/%d, want 1/1", listsA, listsB)
	}

	d.InvalidateUnstructuredGVR(sweepCtx, gvrA)

	if _, err := d.AllUnstructured(sweepCtx, gvrA); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AllUnstructured(sweepCtx, gvrB); err != nil {
		t.Fatal(err)
	}
	if listsA != 2 {
		t.Fatalf("gvrA lists = %d, want 2 after InvalidateUnstructuredGVR(gvrA)", listsA)
	}
	if listsB != 1 {
		t.Fatalf("gvrB lists = %d, want 1 (must stay cached)", listsB)
	}
}

func TestAllServiceAccountsAndIndex(t *testing.T) {
	sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "worker"}}
	cs := fake.NewSimpleClientset(sa)
	var saLists int
	cs.PrependReactor("list", "serviceaccounts", func(ktesting.Action) (bool, runtime.Object, error) {
		saLists++
		return false, nil, nil
	})
	d := &Deps{CS: cs, Dyn: testhelp.NewDynamicClient()}
	sweepCtx := WithSweepSnapshot(t.Context(), d)

	gotAll, err := d.AllServiceAccounts(sweepCtx)
	if err != nil || len(gotAll) != 1 {
		t.Fatalf("AllServiceAccounts = (%d, %v), want (1, nil)", len(gotAll), err)
	}
	gotOne, err := d.ServiceAccount(sweepCtx, "apps", "worker")
	if err != nil || gotOne == nil || gotOne.Name != "worker" {
		t.Fatalf("ServiceAccount hit = (%v, %v), want worker", gotOne, err)
	}
	gotMiss, err := d.ServiceAccount(sweepCtx, "apps", "absent")
	if err != nil || gotMiss != nil {
		t.Fatalf("ServiceAccount miss = (%v, %v), want (nil, nil)", gotMiss, err)
	}
	if saLists != 1 {
		t.Fatalf("serviceaccounts listed %d times, want 1", saLists)
	}

	d.InvalidateSweep(sweepCtx)
	if _, err := d.ServiceAccount(sweepCtx, "apps", "worker"); err != nil {
		t.Fatal(err)
	}
	if saLists != 2 {
		t.Fatalf("serviceaccounts listed %d times after InvalidateSweep, want 2", saLists)
	}
}
