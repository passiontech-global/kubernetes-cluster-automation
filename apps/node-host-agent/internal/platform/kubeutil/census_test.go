package kubeutil

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestClusterCensusProjectsAndWatches(t *testing.T) {
	port := int32(53)
	proto := corev1.ProtocolUDP
	serving := true

	cs := fake.NewSimpleClientset(
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "p1",
				Namespace:   "default",
				Labels:      map[string]string{"huge": "label", "k8s-app": "cilium"},
				Annotations: map[string]string{"huge": "anno"},
			},
			Spec: corev1.PodSpec{
				NodeName:    "node-a",
				HostNetwork: true,
				Containers:  []corev1.Container{{Name: "c", Image: "img"}},
			},
			Status: corev1.PodStatus{
				Phase:  corev1.PodRunning,
				PodIP:  "10.244.1.10",
				PodIPs: []corev1.PodIP{{IP: "10.244.1.10"}},
				Conditions: []corev1.PodCondition{{
					Type:               corev1.PodReady,
					Status:             corev1.ConditionTrue,
					LastTransitionTime: metav1.NewTime(time.Unix(1_700_000_000, 0)),
				}},
			},
		},
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name: "node-a",
				Labels: map[string]string{
					"node-role.kubernetes.io/control-plane": "",
					"unrelated.label/blob":                  "discarded",
				},
				Annotations: map[string]string{
					"io.cilium.network.ipv4-health-ip": "10.244.1.2",
					"projectcalico.org/IPv4Address":    "192.168.1.10/24",
					"unrelated.annotation/blob":        "discarded",
				},
			},
			Spec: corev1.NodeSpec{
				PodCIDR:  "10.244.1.0/24",
				PodCIDRs: []string{"10.244.1.0/24"},
			},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{
					{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
				},
				Addresses: []corev1.NodeAddress{
					{Type: corev1.NodeInternalIP, Address: "192.168.1.10"},
					{Type: corev1.NodeExternalIP, Address: "203.0.113.10"},
				},
			},
		},
		&discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "dns-1",
				Namespace: "kube-system",
				Labels:    map[string]string{"kubernetes.io/service-name": "kube-dns"},
			},
			Ports: []discoveryv1.EndpointPort{{Port: &port, Protocol: &proto}},
			Endpoints: []discoveryv1.Endpoint{{
				Addresses:  []string{"10.244.1.10"},
				Conditions: discoveryv1.EndpointConditions{Serving: &serving},
			}},
		},
	)

	var podLists atomic.Int32
	cs.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		podLists.Add(1)
		return false, nil, nil
	})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	census := NewClusterCensus(cs, nil)
	census.Start(ctx)

	pods, ok := census.Pods(ctx)
	if !ok || len(pods) != 1 {
		t.Fatalf("Pods = (%+v, %v), want 1 pod", pods, ok)
	}
	if pods[0].PodIP != "10.244.1.10" || !pods[0].HostNetwork || pods[0].Phase != corev1.PodRunning ||
		pods[0].NodeName != "node-a" || pods[0].K8sApp != "cilium" || !pods[0].Ready || pods[0].ReadySince.IsZero() {
		t.Fatalf("unexpected projected pod: %+v", pods[0])
	}

	nodes, ok := census.Nodes(ctx)
	if !ok || len(nodes) != 1 {
		t.Fatalf("Nodes = (%+v, %v), want 1 node", nodes, ok)
	}
	if nodes[0].Annotations["io.cilium.network.ipv4-health-ip"] != "10.244.1.2" {
		t.Fatalf("cilium annotation missing: %+v", nodes[0].Annotations)
	}
	if nodes[0].Annotations["projectcalico.org/IPv4Address"] != "192.168.1.10/24" {
		t.Fatalf("calico annotation missing: %+v", nodes[0].Annotations)
	}
	if _, kept := nodes[0].Annotations["unrelated.annotation/blob"]; kept {
		t.Fatalf("unrelated annotation was not stripped: %+v", nodes[0].Annotations)
	}
	if !nodes[0].NodeReady {
		t.Fatalf("NodeReady=false, want true: %+v", nodes[0])
	}
	if _, ok := nodes[0].Labels["node-role.kubernetes.io/control-plane"]; !ok {
		t.Fatalf("retained empty-value role label missing: %+v", nodes[0].Labels)
	}
	if _, kept := nodes[0].Labels["unrelated.label/blob"]; kept {
		t.Fatalf("unrelated label was not stripped: %+v", nodes[0].Labels)
	}
	if !slices.Equal(nodes[0].InternalIPs, []string{"192.168.1.10"}) {
		t.Fatalf("InternalIPs=%v want [192.168.1.10]", nodes[0].InternalIPs)
	}
	if !slices.Equal(nodes[0].Addresses, []string{"192.168.1.10", "203.0.113.10"}) {
		t.Fatalf("Addresses=%v want both InternalIP and ExternalIP preserved", nodes[0].Addresses)
	}

	slices, ok := census.EndpointSlices(ctx)
	if !ok || len(slices) != 1 || len(slices[0].Endpoints) != 1 || slices[0].ServiceName != "kube-dns" {
		t.Fatalf("EndpointSlices = (%+v, %v)", slices, ok)
	}

	// Multiple subsequent reads must NOT re-list pods.
	for range 5 {
		if _, ok := census.Pods(ctx); !ok {
			t.Fatal("expected synced pods on subsequent read")
		}
	}
	if got := podLists.Load(); got != 1 {
		t.Fatalf("pod list count = %d, want 1 (reflector should serve reads without re-listing)", got)
	}
}

func TestClusterCensus403ForbiddenFailsClosed(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(
			schema.GroupResource{Resource: "pods"}, "", errors.New("forbidden"))
	})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	census := NewClusterCensus(cs, func() time.Time { return now })
	census.Start(ctx)

	if pods, ok := census.Pods(ctx); ok || pods != nil {
		t.Fatalf("expected fail-closed on 403 pods, got (%+v, %v)", pods, ok)
	}
	if _, backedOff := census.pods.isForbiddenBackedOff(); !backedOff {
		t.Fatal("expected 403 forbidden backoff to be armed")
	}
}

func TestClusterCensusRestoresHealthyOnQuietWatchReconnect(t *testing.T) {
	cs := fake.NewSimpleClientset(&corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-a"},
		Status: corev1.NodeStatus{
			Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.1"}},
		},
	})
	var failWatch atomic.Bool
	failWatch.Store(true)
	watchFailed := make(chan struct{}, 4)
	watchOpened := make(chan struct{}, 4)

	cs.PrependWatchReactor("nodes", func(k8stesting.Action) (bool, watch.Interface, error) {
		if failWatch.Load() {
			select {
			case watchFailed <- struct{}{}:
			default:
			}
			return true, nil, errors.New("transient watch error")
		}
		select {
		case watchOpened <- struct{}{}:
		default:
		}
		// Quiet cluster: watch stays open with zero mutating events.
		return true, watch.NewFake(), nil
	})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	census := NewClusterCensus(cs, nil)
	census.Start(ctx)

	// Trigger initial List (succeeds) + first Watch (fails -> healthy=false).
	_, _ = census.Nodes(ctx)
	select {
	case <-watchFailed:
	case <-time.After(5 * time.Second):
		t.Fatal("initial watch never attempted")
	}
	// store.replace closes s.settled before watchFn runs and calls recordError,
	// so wait briefly for recordError to mark the census unhealthy.
	unhealthyDeadline := time.Now().Add(2 * time.Second)
	for {
		if nodes, ok := census.Nodes(ctx); !ok && nodes == nil {
			break
		}
		if time.Now().After(unhealthyDeadline) {
			t.Fatal("census did not become unhealthy after initial watch error")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Allow next watch reconnect to succeed without emitting any watch event.
	failWatch.Store(false)
	select {
	case <-watchOpened:
	case <-time.After(5 * time.Second):
		t.Fatal("watch never reconnected")
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		if nodes, ok := census.Nodes(ctx); ok && len(nodes) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("census stayed healthy=false on quiet watch reconnect")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRunReflectorShortCleanWatchCloseExponentialBackoffAndRelist(t *testing.T) {
	t.Run("exponential_backoff_and_relist_after_repeated_short_clean_closes", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		now := time.Unix(1_700_000_000, 0)
		store := newCensusStore[CensusNode](func() time.Time { return now })

		var lists int
		var sleeps []time.Duration
		runReflectorWith(
			ctx,
			store,
			func(context.Context) (map[string]CensusNode, string, error) {
				lists++
				return map[string]CensusNode{"node-a": {Name: "node-a"}}, "10", nil
			},
			func(context.Context, string) (watch.Interface, error) {
				fw := watch.NewFake()
				fw.Stop() // closed cleanly immediately with 0 events
				return fw, nil
			},
			func(runtime.Object) (string, CensusNode, bool) { return "", CensusNode{}, false },
			func(_ context.Context, d time.Duration) bool {
				sleeps = append(sleeps, d)
				now = now.Add(d)
				if len(sleeps) >= 6 {
					cancel()
					return false
				}
				return true
			},
			func() time.Time { return now },
		)

		wantSleeps := []time.Duration{
			1 * time.Second,
			2 * time.Second,
			4 * time.Second,
			8 * time.Second,
			16 * time.Second,
			30 * time.Second,
		}
		if !slices.Equal(sleeps, wantSleeps) {
			t.Fatalf("sleeps=%v want %v", sleeps, wantSleeps)
		}
		// Forced relist after every 3 short clean closes (list #1 initial + #2 after 3rd close).
		if lists != 2 {
			t.Fatalf("lists=%d want 2 (initial list + forced relist after 3rd short close)", lists)
		}
		store.mu.RLock()
		healthy := store.healthy
		store.mu.RUnlock()
		if healthy {
			t.Fatal("expected store.healthy=false on repeated immediate zero-event watch closes")
		}
	})

	t.Run("eventful_watch_resets_short_close_backoff", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		now := time.Unix(1_700_000_000, 0)
		store := newCensusStore[CensusNode](func() time.Time { return now })

		var lists, watches int
		var sleeps []time.Duration
		runReflectorWith(
			ctx,
			store,
			func(context.Context) (map[string]CensusNode, string, error) {
				lists++
				return map[string]CensusNode{"node-a": {Name: "node-a"}}, "10", nil
			},
			func(context.Context, string) (watch.Interface, error) {
				watches++
				fw := watch.NewFake()
				if watches == 3 {
					// 3rd watch delivers a bookmark event before closing -> resets backoff.
					go func() {
						fw.Action(watch.Bookmark, &corev1.Node{ObjectMeta: metav1.ObjectMeta{ResourceVersion: "11"}})
						fw.Stop()
					}()
				} else {
					fw.Stop()
				}
				return fw, nil
			},
			func(runtime.Object) (string, CensusNode, bool) { return "", CensusNode{}, false },
			func(_ context.Context, d time.Duration) bool {
				sleeps = append(sleeps, d)
				now = now.Add(d)
				if len(sleeps) >= 4 {
					cancel()
					return false
				}
				return true
			},
			func() time.Time { return now },
		)

		wantSleeps := []time.Duration{
			1 * time.Second, // short close #1
			2 * time.Second, // short close #2
			1 * time.Second, // eventful watch #3 resets retryWait to 1s
			1 * time.Second, // short close #4 starts fresh at 1s again
		}
		if !slices.Equal(sleeps, wantSleeps) {
			t.Fatalf("sleeps=%v want %v", sleeps, wantSleeps)
		}
		if lists != 1 {
			t.Fatalf("lists=%d want 1 (eventful watch resets consecutive counter)", lists)
		}
	})
}

func TestRunReflectorWatchError410GoneExponentialBackoff(t *testing.T) {
	t.Run("repeated_watch_error_410_gone_backs_off_exponentially", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		now := time.Unix(1_700_000_000, 0)
		store := newCensusStore[CensusNode](func() time.Time { return now })

		var lists int
		var sleeps []time.Duration
		runReflectorWith(
			ctx,
			store,
			func(context.Context) (map[string]CensusNode, string, error) {
				lists++
				return map[string]CensusNode{"node-a": {Name: "node-a"}}, "10", nil
			},
			func(context.Context, string) (watch.Interface, error) {
				fw := watch.NewFake()
				go func() {
					fw.Error(&metav1.Status{
						Code:    http.StatusGone,
						Reason:  metav1.StatusReasonExpired,
						Message: "too old resource version",
					})
					fw.Stop()
				}()
				return fw, nil
			},
			func(runtime.Object) (string, CensusNode, bool) { return "", CensusNode{}, false },
			func(_ context.Context, d time.Duration) bool {
				sleeps = append(sleeps, d)
				now = now.Add(d)
				if len(sleeps) >= 6 {
					cancel()
					return false
				}
				return true
			},
			func() time.Time { return now },
		)

		wantSleeps := []time.Duration{
			1 * time.Second,
			2 * time.Second,
			4 * time.Second,
			8 * time.Second,
			16 * time.Second,
			30 * time.Second,
		}
		if !slices.Equal(sleeps, wantSleeps) {
			t.Fatalf("410 watch.Error sleeps=%v want %v (no 1s LIST storm)", sleeps, wantSleeps)
		}
		if lists != 6 {
			t.Fatalf("lists=%d want 6 (one relist per backed-off 410)", lists)
		}
	})

	t.Run("watch_open_410_gone_error_backs_off_exponentially", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		now := time.Unix(1_700_000_000, 0)
		store := newCensusStore[CensusNode](func() time.Time { return now })

		var sleeps []time.Duration
		runReflectorWith(
			ctx,
			store,
			func(context.Context) (map[string]CensusNode, string, error) {
				return map[string]CensusNode{"node-a": {Name: "node-a"}}, "10", nil
			},
			func(context.Context, string) (watch.Interface, error) {
				return nil, apierrors.NewGone("too old")
			},
			func(runtime.Object) (string, CensusNode, bool) { return "", CensusNode{}, false },
			func(_ context.Context, d time.Duration) bool {
				sleeps = append(sleeps, d)
				now = now.Add(d)
				if len(sleeps) >= 4 {
					cancel()
					return false
				}
				return true
			},
			func() time.Time { return now },
		)

		wantSleeps := []time.Duration{
			1 * time.Second,
			2 * time.Second,
			4 * time.Second,
			8 * time.Second,
		}
		if !slices.Equal(sleeps, wantSleeps) {
			t.Fatalf("watchFn 410 Gone sleeps=%v want %v", sleeps, wantSleeps)
		}
	})

	t.Run("long_healthy_watch_ending_with_410_resets_backoff", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		now := time.Unix(1_700_000_000, 0)
		store := newCensusStore[CensusNode](func() time.Time { return now })

		var watches int
		var sleeps []time.Duration
		runReflectorWith(
			ctx,
			store,
			func(context.Context) (map[string]CensusNode, string, error) {
				return map[string]CensusNode{"node-a": {Name: "node-a"}}, "10", nil
			},
			func(context.Context, string) (watch.Interface, error) {
				watches++
				wNum := watches
				fw := watch.NewFake()
				go func() {
					if wNum == 3 {
						// Synchronously processed inside consumeWatch between startedAt and elapsed.
						fw.Action(watch.Added, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-a", ResourceVersion: "11"}})
					}
					fw.Error(&metav1.Status{Code: http.StatusGone})
					fw.Stop()
				}()
				return fw, nil
			},
			func(obj runtime.Object) (string, CensusNode, bool) {
				if n, ok := obj.(*corev1.Node); ok {
					now = now.Add(10 * time.Minute)
					return n.Name, CensusNode{Name: n.Name}, true
				}
				return "", CensusNode{}, false
			},
			func(_ context.Context, d time.Duration) bool {
				sleeps = append(sleeps, d)
				now = now.Add(d)
				if len(sleeps) >= 3 {
					cancel()
					return false
				}
				return true
			},
			func() time.Time { return now },
		)

		wantSleeps := []time.Duration{
			1 * time.Second, // short 410 #1
			2 * time.Second, // short 410 #2
			1 * time.Second, // short 410 #4 after healthy 10m watch #3 reset backoff
		}
		if !slices.Equal(sleeps, wantSleeps) {
			t.Fatalf("sleeps=%v want %v", sleeps, wantSleeps)
		}
	})
}

func TestCensusStoreImmutableCoWSnapshot(t *testing.T) {
	store := newCensusStore[CensusNode](nil)
	store.replace(map[string]CensusNode{
		"node-a": {Name: "node-a"},
		"node-b": {Name: "node-b"},
	})

	snap1, ok := store.snapshot(t.Context(), true)
	if !ok || len(snap1) != 2 {
		t.Fatalf("snap1 = (%+v, %v), want len 2", snap1, ok)
	}
	if cap(snap1) != len(snap1) {
		t.Fatalf("cap(snap1)=%d != len(snap1)=%d (must clip capacity)", cap(snap1), len(snap1))
	}

	snap2, ok := store.snapshot(t.Context(), true)
	if !ok || len(snap2) != 2 {
		t.Fatalf("snap2 = (%+v, %v), want len 2", snap2, ok)
	}
	if &snap1[0] != &snap2[0] {
		t.Fatal("expected repeated snapshot calls without mutations to share backing slice")
	}

	allocs := testing.AllocsPerRun(50, func() {
		got, ok := store.snapshot(t.Context(), true)
		if !ok || len(got) != 2 {
			t.Fatalf("snapshot = (%d, %v)", len(got), ok)
		}
	})
	if allocs != 0 {
		t.Fatalf("cached snapshot allocs = %v, want 0", allocs)
	}

	// Add/Update invalidates cached slice.
	store.upsert("node-c", CensusNode{Name: "node-c"})
	snap3, ok := store.snapshot(t.Context(), true)
	if !ok || len(snap3) != 3 {
		t.Fatalf("snap3 after upsert = (%+v, %v), want len 3", snap3, ok)
	}
	if &snap3[0] == &snap1[0] {
		t.Fatal("upsert must allocate a fresh snapshot instead of mutating snap1 backing array")
	}

	// Delete invalidates cached slice.
	store.remove("node-b")
	snap4, ok := store.snapshot(t.Context(), true)
	if !ok || len(snap4) != 2 {
		t.Fatalf("snap4 after remove = (%+v, %v), want len 2", snap4, ok)
	}

	// Replace with empty map caches empty non-nil slice.
	store.replace(map[string]CensusNode{})
	snap5, ok := store.snapshot(t.Context(), true)
	if !ok || len(snap5) != 0 {
		t.Fatalf("snap5 = (%+v, %v), want empty synced slice", snap5, ok)
	}

	// Concurrent readers and writers must remain race-free.
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 100 {
				if i%5 == 0 {
					store.upsert("node-x", CensusNode{Name: "node-x"})
				} else if i%7 == 0 {
					store.remove("node-x")
				}
				_, _ = store.snapshot(t.Context(), true)
			}
		}(g)
	}
	wg.Wait()
}
