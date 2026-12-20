package kube

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
)

func TestSharedCensusTTLAndInvalidation(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	cs := fake.NewSimpleClientset(
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "p1"}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "s1"}},
		&discoveryv1.EndpointSlice{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "es1"}},
	)
	var podLists, svcLists, sliceLists atomic.Int32
	cs.PrependReactor("list", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		podLists.Add(1)
		if la, ok := a.(ktesting.ListAction); ok {
			if rv := la.GetListRestrictions().Fields; rv != nil && !rv.Empty() {
				t.Errorf("SharedCensus Pods should use empty FieldSelector, got %s", rv)
			}
		}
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

	census := NewSharedCensus(20 * time.Second)
	census.Now = func() time.Time { return now }

	// First calls populate cache.
	if pods, err := census.Pods(ctx, cs); err != nil || len(pods) != 1 {
		t.Fatalf("Pods 1 = (%d, %v), want (1, nil)", len(pods), err)
	}
	if svcs, err := census.Services(ctx, cs); err != nil || len(svcs) != 1 {
		t.Fatalf("Services 1 = (%d, %v), want (1, nil)", len(svcs), err)
	}
	if slices, err := census.EndpointSlices(ctx, cs); err != nil || len(slices) != 1 {
		t.Fatalf("EndpointSlices 1 = (%d, %v), want (1, nil)", len(slices), err)
	}

	// Inside TTL -> zero extra apiserver LISTs.
	now = now.Add(19 * time.Second)
	if _, err := census.Pods(ctx, cs); err != nil {
		t.Fatal(err)
	}
	if _, err := census.Services(ctx, cs); err != nil {
		t.Fatal(err)
	}
	if _, err := census.EndpointSlices(ctx, cs); err != nil {
		t.Fatal(err)
	}
	if podLists.Load() != 1 || svcLists.Load() != 1 || sliceLists.Load() != 1 {
		t.Fatalf("within TTL list counts = (%d,%d,%d), want (1,1,1)",
			podLists.Load(), svcLists.Load(), sliceLists.Load())
	}

	// Targeted invalidation drops only that resource.
	census.InvalidatePods()
	if _, err := census.Pods(ctx, cs); err != nil {
		t.Fatal(err)
	}
	if _, err := census.Services(ctx, cs); err != nil {
		t.Fatal(err)
	}
	if _, err := census.EndpointSlices(ctx, cs); err != nil {
		t.Fatal(err)
	}
	if podLists.Load() != 2 || svcLists.Load() != 1 || sliceLists.Load() != 1 {
		t.Fatalf("after InvalidatePods list counts = (%d,%d,%d), want (2,1,1)",
			podLists.Load(), svcLists.Load(), sliceLists.Load())
	}

	census.InvalidateServices()
	census.InvalidateEndpointSlices()
	if _, err := census.Services(ctx, cs); err != nil {
		t.Fatal(err)
	}
	if _, err := census.EndpointSlices(ctx, cs); err != nil {
		t.Fatal(err)
	}
	if svcLists.Load() != 2 || sliceLists.Load() != 2 {
		t.Fatalf("after InvalidateServices/Slices counts = (%d,%d), want (2,2)",
			svcLists.Load(), sliceLists.Load())
	}

	// At TTL boundary -> expires and re-lists.
	now = now.Add(20 * time.Second)
	if _, err := census.Pods(ctx, cs); err != nil {
		t.Fatal(err)
	}
	if podLists.Load() != 3 {
		t.Fatalf("after TTL expiry podLists = %d, want 3", podLists.Load())
	}
}

func TestSharedCensusErrorsNotCachedAndNilSafe(t *testing.T) {
	ctx := t.Context()
	cs := fake.NewSimpleClientset(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "p1"}})

	// Nil *SharedCensus works cleanly as a pass-through.
	var nilCensus *SharedCensus
	nilCensus.InvalidatePods()
	nilCensus.InvalidateServices()
	nilCensus.InvalidateEndpointSlices()
	if pods, err := nilCensus.Pods(ctx, cs); err != nil || len(pods) != 1 {
		t.Fatalf("nil census Pods = (%d, %v), want (1, nil)", len(pods), err)
	}

	var calls atomic.Int32
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		if calls.Add(1) == 1 {
			return true, nil, errors.New("transient apiserver 503")
		}
		return false, nil, nil
	})
	census := NewSharedCensus(20 * time.Second)
	if _, err := census.Pods(ctx, cs); err == nil {
		t.Fatal("expected transient error on first call")
	}
	if pods, err := census.Pods(ctx, cs); err != nil || len(pods) != 1 {
		t.Fatalf("retry after error = (%d, %v), want (1, nil)", len(pods), err)
	}
}

func TestSharedCensusSingleflightCoalescesAndInflightInvalidation(t *testing.T) {
	// Subtest 1: 8 concurrent callers hitting an empty slot coalesce into 1 fetch.
	t.Run("concurrent misses coalesce into one fetch", func(t *testing.T) {
		var slot censusSlot[corev1.Pod]
		var fetches atomic.Int32
		entered := make(chan struct{})
		release := make(chan struct{})

		const waiters = 8
		var wg sync.WaitGroup
		wg.Add(waiters)
		results := make([][]corev1.Pod, waiters)
		errs := make([]error, waiters)

		for i := range waiters {
			go func(idx int) {
				defer wg.Done()
				results[idx], errs[idx] = slot.get(context.Background(), 20*time.Second, time.Now, func(context.Context) ([]corev1.Pod, error) {
					if fetches.Add(1) == 1 {
						close(entered)
					}
					<-release
					return []corev1.Pod{{ObjectMeta: metav1.ObjectMeta{Name: "p1"}}}, nil
				})
			}(i)
		}

		<-entered
		// Briefly hold so all 8 goroutines park inside singleflight.DoChan before release.
		time.Sleep(25 * time.Millisecond)
		close(release)
		wg.Wait()

		for i := range waiters {
			if errs[i] != nil || len(results[i]) != 1 {
				t.Fatalf("waiter %d = (%d, %v), want (1, nil)", i, len(results[i]), errs[i])
			}
		}
		if got := fetches.Load(); got != 1 {
			t.Fatalf("concurrent fetch count = %d, want 1", got)
		}
	})

	// Subtest 2: invalidating while a fetch is in flight prevents caching stale results.
	t.Run("in-flight invalidation skips caching stale result", func(t *testing.T) {
		var slot censusSlot[corev1.Pod]
		var fetches atomic.Int32
		entered := make(chan struct{})
		release := make(chan struct{})
		done := make(chan error, 1)

		go func() {
			_, err := slot.get(context.Background(), 20*time.Second, time.Now, func(context.Context) ([]corev1.Pod, error) {
				fetches.Add(1)
				close(entered)
				<-release
				return []corev1.Pod{{ObjectMeta: metav1.ObjectMeta{Name: "p-stale"}}}, nil
			})
			done <- err
		}()

		<-entered
		slot.invalidate()
		close(release)
		if err := <-done; err != nil {
			t.Fatalf("in-flight get err = %v", err)
		}

		// Next call after in-flight invalidation must execute a fresh fetch.
		pods, err := slot.get(context.Background(), 20*time.Second, time.Now, func(context.Context) ([]corev1.Pod, error) {
			fetches.Add(1)
			return []corev1.Pod{{ObjectMeta: metav1.ObjectMeta{Name: "p2"}}}, nil
		})
		if err != nil || len(pods) != 1 || pods[0].Name != "p2" {
			t.Fatalf("post-invalidation fetch = (%v, %v), want [p2]", pods, err)
		}
		if got := fetches.Load(); got != 2 {
			t.Fatalf("total fetch count after in-flight invalidation = %d, want 2", got)
		}
	})
}

func TestSharedCensusCloseAndBaseCtxCancelInFlightFetch(t *testing.T) {
	t.Run("Close cancels in-flight singleflight fetch context", func(t *testing.T) {
		census := NewSharedCensus(20 * time.Second)
		entered := make(chan struct{})
		fetchDone := make(chan error, 1)

		cs := fake.NewSimpleClientset()
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			return false, nil, nil
		})

		go func() {
			_, err := census.pods.getWithShutdown(t.Context(), census.shutdownContext(), census.ttl(), census.now, func(fctx context.Context) ([]corev1.Pod, error) {
				close(entered)
				<-fctx.Done()
				return nil, fctx.Err()
			})
			fetchDone <- err
		}()

		<-entered
		census.Close()

		select {
		case err := <-fetchDone:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("in-flight fetch after Close = %v, want context.Canceled", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Close did not cancel in-flight singleflight fetch")
		}
	})

	t.Run("BaseCtx cancellation cancels in-flight singleflight fetch context", func(t *testing.T) {
		baseCtx, cancelBase := context.WithCancel(t.Context())
		census := &SharedCensus{TTL: 20 * time.Second, BaseCtx: baseCtx}
		entered := make(chan struct{})
		fetchDone := make(chan error, 1)

		go func() {
			_, err := census.pods.getWithShutdown(t.Context(), census.shutdownContext(), census.ttl(), census.now, func(fctx context.Context) ([]corev1.Pod, error) {
				close(entered)
				<-fctx.Done()
				return nil, fctx.Err()
			})
			fetchDone <- err
		}()

		<-entered
		cancelBase()

		select {
		case err := <-fetchDone:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("in-flight fetch after BaseCtx cancel = %v, want context.Canceled", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("BaseCtx cancel did not cancel in-flight singleflight fetch")
		}
	})
}

func TestListPodsOrCensus(t *testing.T) {
	p1 := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "p1"}}
	p2 := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "p2"}}
	var listCalls atomic.Int32
	cs := fake.NewSimpleClientset(p1, p2)
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		listCalls.Add(1)
		return false, nil, nil
	})

	// nil census falls back to ListEach.
	var names []string
	if err := ListPodsOrCensus(t.Context(), nil, cs, metav1.ListOptions{ResourceVersion: "0"}, func(page []corev1.Pod) error {
		for i := range page {
			names = append(names, page[i].Name)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(names) != 2 || listCalls.Load() != 1 {
		t.Fatalf("nil census names=%v calls=%d, want 2 pods and 1 call", names, listCalls.Load())
	}

	// Non-nil census reuses cached Pods across repeated calls.
	census := NewSharedCensus(20 * time.Second)
	for range 2 {
		var count int
		if err := ListPodsOrCensus(t.Context(), census, cs, metav1.ListOptions{}, func(page []corev1.Pod) error {
			count += len(page)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if count != 2 {
			t.Fatalf("census count = %d, want 2", count)
		}
	}
	if listCalls.Load() != 2 {
		t.Fatalf("expected 1 additional list call via SharedCensus, total=%d", listCalls.Load())
	}
}

func TestSharedCensusClockRollbackRefreshes(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	var listCalls atomic.Int32
	cs := fake.NewSimpleClientset(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "p1"}})
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		listCalls.Add(1)
		return false, nil, nil
	})
	census := &SharedCensus{
		TTL: 20 * time.Second,
		Now: func() time.Time { return now },
	}
	if _, err := census.Pods(t.Context(), cs); err != nil {
		t.Fatal(err)
	}
	// Clock steps backward -> must NOT treat cached items as fresh.
	now = now.Add(-5 * time.Minute)
	if _, err := census.Pods(t.Context(), cs); err != nil {
		t.Fatal(err)
	}
	if got := listCalls.Load(); got != 2 {
		t.Fatalf("expected re-list after clock rollback, calls = %d, want 2", got)
	}
}

func TestSharedCensusMarkPodDeletedAndFilteredColdFallback(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	p1 := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "p1", UID: "uid-1"}}
	p2 := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "p2", UID: "uid-2"}}
	var listCalls atomic.Int32
	var seenFieldSelectors []string
	cs := fake.NewSimpleClientset(p1, p2)
	cs.PrependReactor("list", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		listCalls.Add(1)
		if la, ok := a.(ktesting.ListAction); ok {
			fs := ""
			if la.GetListRestrictions().Fields != nil {
				fs = la.GetListRestrictions().Fields.String()
			}
			seenFieldSelectors = append(seenFieldSelectors, fs)
		}
		return false, nil, nil
	})

	census := NewSharedCensus(20 * time.Second)
	census.Now = func() time.Time { return now }

	// Filtered ListPodsOrCensus when census is cold must honor FieldSelector
	// and MUST NOT warm the unfiltered census.
	if err := ListPodsOrCensus(t.Context(), census, cs, metav1.ListOptions{
		FieldSelector: "status.phase=Failed",
	}, func([]corev1.Pod) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, warm := census.WarmPods(); warm {
		t.Fatal("filtered cold ListPodsOrCensus must not warm SharedCensus")
	}
	if len(seenFieldSelectors) != 1 || seenFieldSelectors[0] != "status.phase=Failed" {
		t.Fatalf("cold filtered selectors = %v, want [status.phase=Failed]", seenFieldSelectors)
	}

	// Warm census via Pods(), then filtered ListPodsOrCensus reuses warm entry (0 extra LISTs).
	pods, err := census.Pods(t.Context(), cs)
	if err != nil || len(pods) != 2 {
		t.Fatalf("Pods = (%d, %v), want 2", len(pods), err)
	}
	var visited int
	if err := ListPodsOrCensus(t.Context(), census, cs, metav1.ListOptions{
		FieldSelector: "status.phase=Failed",
	}, func(page []corev1.Pod) error {
		visited += len(page)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if visited != 2 || listCalls.Load() != 2 {
		t.Fatalf("warm filtered ListPodsOrCensus visited=%d listCalls=%d, want (2, 2)", visited, listCalls.Load())
	}

	// MarkPodDeleted tombstones UID without dropping the cached Pod slice (0 extra LISTs).
	census.MarkPodDeleted("uid-1")
	pods, err = census.Pods(t.Context(), cs)
	if err != nil {
		t.Fatal(err)
	}
	if len(pods) != 1 || pods[0].Name != "p2" {
		t.Fatalf("after MarkPodDeleted(uid-1) pods = %v, want [p2]", pods)
	}
	if listCalls.Load() != 2 {
		t.Fatalf("MarkPodDeleted must not trigger re-LIST, listCalls=%d", listCalls.Load())
	}

	// Empty UID falls back to full invalidation so UID-less fixtures stay safe.
	census.MarkPodDeleted("")
	if _, warm := census.WarmPods(); warm {
		t.Fatal("MarkPodDeleted(\"\") must invalidate warm cache")
	}
}

func TestSharedCensusWarmServicesAndListServicesOrCensus(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	s1 := &corev1.Service{ObjectMeta: metav1.ObjectMeta{
		Namespace: "apps", Name: "s1",
		Labels: map[string]string{"acme.cert-manager.io/http01-solver": "true"},
	}}
	s2 := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "s2"}}
	var listCalls atomic.Int32
	var seenLabelSelectors []string
	cs := fake.NewSimpleClientset(s1, s2)
	cs.PrependReactor("list", "services", func(a ktesting.Action) (bool, runtime.Object, error) {
		listCalls.Add(1)
		if la, ok := a.(ktesting.ListAction); ok {
			ls := ""
			if la.GetListRestrictions().Labels != nil {
				ls = la.GetListRestrictions().Labels.String()
			}
			seenLabelSelectors = append(seenLabelSelectors, ls)
		}
		return false, nil, nil
	})

	census := NewSharedCensus(20 * time.Second)
	census.Now = func() time.Time { return now }

	// Filtered ListServicesOrCensus when cold must honor LabelSelector and NOT warm census.
	if err := ListServicesOrCensus(t.Context(), census, cs, metav1.ListOptions{
		LabelSelector:   "acme.cert-manager.io/http01-solver=true",
		ResourceVersion: "0",
	}, func([]corev1.Service) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, warm := census.WarmServices(); warm {
		t.Fatal("filtered cold ListServicesOrCensus must not warm SharedCensus")
	}
	if len(seenLabelSelectors) != 1 || seenLabelSelectors[0] != "acme.cert-manager.io/http01-solver=true" {
		t.Fatalf("cold filtered selectors = %v, want [acme.cert-manager.io/http01-solver=true]", seenLabelSelectors)
	}

	// Warm census via Services(), then filtered ListServicesOrCensus reuses warm entry (0 extra LISTs).
	svcs, err := census.Services(t.Context(), cs)
	if err != nil || len(svcs) != 2 {
		t.Fatalf("Services = (%d, %v), want 2", len(svcs), err)
	}
	var visited int
	if err := ListServicesOrCensus(t.Context(), census, cs, metav1.ListOptions{
		LabelSelector:   "acme.cert-manager.io/http01-solver=true",
		ResourceVersion: "0",
	}, func(page []corev1.Service) error {
		visited += len(page)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if visited != 2 || listCalls.Load() != 2 {
		t.Fatalf("warm filtered ListServicesOrCensus visited=%d listCalls=%d, want (2, 2)", visited, listCalls.Load())
	}

	census.InvalidateServices()
	if _, warm := census.WarmServices(); warm {
		t.Fatal("InvalidateServices must clear warm cache")
	}
}
