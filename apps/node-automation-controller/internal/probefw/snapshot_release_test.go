package probefw

import (
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

func TestSweepSnapshotReleaseAfterLastConsumer(t *testing.T) {
	gvr := schema.GroupVersionResource{Group: "example.io", Version: "v1", Resource: "widgets"}
	scheme := runtime.NewScheme()
	scheme.AddKnownTypeWithName(schema.GroupVersionKind{Group: "example.io", Version: "v1", Kind: "WidgetList"}, &unstructured.UnstructuredList{})
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		gvr: "WidgetList",
	})
	cs := fake.NewSimpleClientset(
		&corev1.Event{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "ev-1"}},
		&batchv1.Job{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "job-1"}},
		&appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "rs-1"}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "sec-1"}},
	)
	d := NewDeps("test", cs, dyn, nil, Config{})
	ctx := WithSweepSnapshot(t.Context(), d)
	snap := sweepSnap(ctx)

	if _, err := d.AllEvents(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AllJobs(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AllReplicaSets(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AllTypedReplicaSets(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AllSecretMeta(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AllUnstructured(ctx, gvr); err != nil {
		t.Fatal(err)
	}

	plan := NewSweepReleasePlan(
		[]string{"c0", "c1", "c2", "c3"},
		map[string][]SweepSliceKind{
			"c0": {SliceEvents, SliceSecretMeta},
			"c1": {SliceJobs, SliceReplicaSets},
			"c2": {SliceEvents, SliceUnstructReads},
			"c3": {},
		},
	)

	// c0 finishes: secretMeta's last consumer is c0 -> released; events also used by c2 -> kept.
	ReleaseAfterCheck(ctx, plan, 0)
	if snap.secretMeta.isSet() {
		t.Fatal("secretMeta should be released after c0")
	}
	if !snap.events.isSet() {
		t.Fatal("events must stay warm until c2 finishes")
	}

	// c1 finishes: jobs and replicaSets released.
	ReleaseAfterCheck(ctx, plan, 1)
	if snap.jobs.isSet() || snap.replicaSets.isSet() || snap.typedReplicaSets.isSet() {
		t.Fatal("jobs and replicaSets should be released after c1")
	}

	// c2 finishes: events and unstructReads released.
	ReleaseAfterCheck(ctx, plan, 2)
	if snap.events.isSet() {
		t.Fatal("events should be released after c2")
	}
	snap.muUnstructs.Lock()
	unstructCount := len(snap.unstructReads)
	snap.muUnstructs.Unlock()
	if unstructCount != 0 {
		t.Fatalf("unstructReads len = %d after c2, want 0", unstructCount)
	}
}

func TestDepsSharedCensusSharingAndInvalidation(t *testing.T) {
	var podLists, svcLists, sliceLists atomic.Int32
	cs := fake.NewSimpleClientset(
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "p1", UID: "u-1"}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "s1"}},
	)
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		podLists.Add(1)
		return false, nil, nil
	})
	cs.PrependReactor("list", "services", func(ktesting.Action) (bool, runtime.Object, error) {
		svcLists.Add(1)
		return false, nil, nil
	})
	cs.PrependReactor("list", "endpointslices", func(ktesting.Action) (bool, runtime.Object, error) {
		sliceLists.Add(1)
		return false, nil, nil
	})

	now := time.Now()
	census := kube.NewSharedCensus(time.Minute)
	census.Now = func() time.Time { return now }

	// Pre-warm SharedCensus before sweep starts.
	if _, err := census.Pods(t.Context(), cs); err != nil {
		t.Fatal(err)
	}
	if _, err := census.Services(t.Context(), cs); err != nil {
		t.Fatal(err)
	}
	if _, err := census.EndpointSlices(t.Context(), cs); err != nil {
		t.Fatal(err)
	}

	d := NewDeps("test", cs, nil, nil, Config{})
	d.Census = census
	ctx := WithSweepSnapshot(t.Context(), d)

	// Sweep reads reuse the warm SharedCensus (0 new LISTs).
	if pods, err := d.AllPods(ctx); err != nil || len(pods) != 1 {
		t.Fatalf("AllPods = (%d, %v), want 1", len(pods), err)
	}
	if _, err := d.AllServices(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AllEndpointSlices(ctx); err != nil {
		t.Fatal(err)
	}
	if podLists.Load() != 1 || svcLists.Load() != 1 || sliceLists.Load() != 1 {
		t.Fatalf("list counts = (%d,%d,%d), want (1,1,1)", podLists.Load(), svcLists.Load(), sliceLists.Load())
	}

	// InvalidatePods propagates to SharedCensus.
	d.InvalidatePods(ctx)
	if _, warm := census.WarmPods(); warm {
		t.Fatal("d.InvalidatePods must invalidate shared Census pods")
	}
}
