package corednswatchdog

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestH32LogHitWatermarkedByTimestampsAndDNSHelpers(t *testing.T) {
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	cs := fake.NewSimpleClientset()
	logBody := fmt.Sprintf("%s Failed to watch *v1.Service: Unauthorized\n%s INFO steady\n",
		t0.Add(-2*time.Minute).Format(time.RFC3339),
		t0.Format(time.RFC3339))
	cs.PrependReactor("get", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		if a.GetSubresource() != "log" {
			return false, nil, nil
		}
		return true, &runtime.Unknown{Raw: []byte(logBody)}, nil
	})
	w := &coreDNSWatchdog{cs: cs}

	if hit := w.logHit(ctx, "coredns-0"); hit == "" {
		t.Fatal("sweep 1 expected timestamped death signature hit")
	}
	// Sweep 2 sees the same pre-watermark transient line still in the 600s tail.
	if hit := w.logHit(ctx, "coredns-0"); hit != "" {
		t.Fatalf("sweep 2 re-matched pre-watermark log line %q — double counts blip into streak=2", hit)
	}
	// Sweep 3 adds a NEW error post-dating t0 -> matches again.
	logBody += fmt.Sprintf("%s Failed to list *v1.Endpoints: Unauthorized\n",
		t0.Add(time.Minute).Format(time.RFC3339))
	if hit := w.logHit(ctx, "coredns-0"); hit == "" {
		t.Fatal("sweep 3 expected new post-watermark error hit")
	}

	if got := dnsRootedFQDN("svc.ns.svc.cluster.local"); got != "svc.ns.svc.cluster.local." {
		t.Fatalf("dnsRootedFQDN = %q, want trailing dot", got)
	}
	if got := dnsPickProto("udp", "tcp"); got != "tcp" {
		t.Fatalf("dnsPickProto(udp, tcp) = %q, want tcp on TC=1 retry", got)
	}
	if got := dnsPickProto("tcp", "udp"); got != "tcp" {
		t.Fatalf("dnsPickProto(tcp, udp) = %q, want tcp", got)
	}
}

func TestM4BoundedForEachPanicRecoversSafely(t *testing.T) {
	var okCount atomic.Int32
	boundedForEach(t.Context(), []string{"a", "b", "c"}, func(i int) {
		if i == 0 {
			panic("probe worker panic")
		}
		okCount.Add(1)
	})
	if okCount.Load() != 2 {
		t.Fatalf("completed siblings = %d, want 2", okCount.Load())
	}
}

func TestM37CoreDNSWatchdogAllSubDefects(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	t.Run("partial_eviction_under_sweep_overlay_does_not_self_deadlock", func(t *testing.T) {
		p1 := cdnsPod("cdns-a", "10.0.0.1")
		p1.UID = "uid-a"
		p1.Spec.NodeName = "node-1"
		p1.OwnerReferences = []metav1.OwnerReference{{
			Kind:       "ReplicaSet",
			Name:       "coredns-rs",
			Controller: new(true),
		}}
		p2 := cdnsPod("cdns-b", "10.0.0.2")
		p2.UID = "uid-b"
		p2.Spec.NodeName = "node-2"
		node1 := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-1"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}}}
		deploy := cdnsDeployment(2, 2, nil)
		cs := fake.NewSimpleClientset(deploy, p1, p2, node1)
		testutil.EmulateEviction(cs)
		w := newCDNSWatchdog(cs)
		w.logHitFn = nil
		w.now = func() time.Time { return now }

		overlayCtx := kube.WithSweepOverlay(ctx)
		err := w.recoverWithPods(overlayCtx, []string{"cdns-a"},
			map[string]types.UID{"cdns-a": p1.UID},
			map[string]string{"cdns-a": "node-1"},
			map[string]*corev1.Pod{"cdns-a": p1}, 2)
		if err != nil {
			t.Fatalf("recoverWithPods: %v", err)
		}
		if testutil.PodExists(t, cs, corednsNS, "cdns-a") {
			t.Fatal("partial eviction self-deadlocked on TryReserveWorkloadKey under SweepOverlay")
		}
	})

	t.Run("loop_recovery_yields_to_signal1_pod_anno_and_refunds_budget_on_error", func(t *testing.T) {
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })
		heal.ConfigureBudget(1, time.Hour)

		node1 := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-1"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}}}
		deploy := cdnsDeployment(2, 1, nil)
		loopPod := cdnsPod("cdns-loop", "")
		loopPod.UID = "uid-loop-s1"
		loopPod.Spec.NodeName = "node-1"
		loopPod.Annotations = map[string]string{
			nodecond.AnnoLastPodHealedAt: now.Add(-1 * time.Minute).UTC().Format(time.RFC3339),
		}
		cs := fake.NewSimpleClientset(deploy, node1, loopPod)
		w := newCDNSWatchdog(cs)
		w.logHitFn = nil
		w.now = func() time.Time { return now }
		err := w.recoverLoopCrashPodsWithPods(ctx, []string{"cdns-loop"},
			map[string]types.UID{"cdns-loop": loopPod.UID},
			map[string]string{"cdns-loop": "node-1"},
			map[string]*corev1.Pod{"cdns-loop": loopPod}, 2)
		if err != nil {
			t.Fatalf("recoverLoopCrashPodsWithPods: %v", err)
		}
		if !testutil.PodExists(t, cs, corednsNS, "cdns-loop") {
			t.Fatal("Signal-1 pod annotation hold was ignored by recoverLoopCrashPodsWithPods")
		}

		// With Signal-1 clear, Node Get error (holdErr) with 0 deletes must refund budget grant.
		loopPod.Annotations = nil
		cs.PrependReactor("get", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("node get error")
		})
		_ = w.recoverLoopCrashPodsWithPods(ctx, []string{"cdns-loop"},
			map[string]types.UID{"cdns-loop": loopPod.UID},
			map[string]string{"cdns-loop": "node-1"},
			map[string]*corev1.Pod{"cdns-loop": loopPod}, 2)
		if proceed, unverifiable := heal.Gate(ctx, logr.Discard(), nil, cs, w.dyn, "post-err", now.Add(time.Second)); !proceed || unverifiable {
			t.Fatalf("Gate after holdErr with deleted=0 = (%v,%v), want (true,false) — budget leaked", proceed, unverifiable)
		}
	})

	t.Run("probeFQDNFromSlices_dedupes_per_service_before_top8", func(t *testing.T) {
		ready := true
		objs := []runtime.Object{}
		// Busy ClusterIP service has 9 slices with high RVs 101..109; without dedup
		// before top-8, those 9 slices fill the top 8 and push out headless-svc at RV 50.
		busySvc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "busy-svc", Namespace: "app-ns", CreationTimestamp: metav1.NewTime(now.Add(-time.Hour))},
			Spec:       corev1.ServiceSpec{ClusterIP: "10.96.1.1"},
		}
		objs = append(objs, busySvc)
		for i := range 9 {
			objs = append(objs, &discoveryv1.EndpointSlice{
				ObjectMeta: metav1.ObjectMeta{
					Name:            fmt.Sprintf("busy-svc-%d", i),
					Namespace:       "app-ns",
					ResourceVersion: fmt.Sprintf("%d", 101+i),
					Labels:          map[string]string{discoveryv1.LabelServiceName: "busy-svc"},
				},
				Endpoints: []discoveryv1.Endpoint{{Conditions: discoveryv1.EndpointConditions{Ready: &ready}, Addresses: []string{"10.0.1.1"}}},
			})
		}
		hlSvc, hlES := headlessProbeTarget("50", "10.0.9.1", "10.0.9.2")
		hlSvc.CreationTimestamp = metav1.NewTime(now.Add(-time.Hour))
		objs = append(objs, hlSvc, hlES)
		w := newCDNSWatchdog(fake.NewSimpleClientset(objs...))
		w.now = func() time.Time { return now }
		fqdn, want, _, _, fresh := w.probeFQDNFromSlices(ctx)
		if fresh || fqdn != "headless-svc.app-ns.svc.cluster.local" || !maps.Equal(want, map[string]bool{"10.0.9.1": true, "10.0.9.2": true}) {
			t.Fatalf("probeFQDNFromSlices = (%q, %v, fresh=%v), want headless-svc after per-Service dedup", fqdn, want, fresh)
		}
	})

	t.Run("invalidateFQDNCache_headless_preserves_original_TTL", func(t *testing.T) {
		clock := now
		hlSvc, hlES := headlessProbeTarget("200", "10.0.9.1", "10.0.9.2")
		hlSvc.CreationTimestamp = metav1.NewTime(now.Add(-30 * time.Minute))
		cs := fake.NewSimpleClientset(hlSvc, hlES)
		w := newCDNSWatchdog(cs)
		w.now = func() time.Time { return clock }

		if fqdn, _, _ := w.probeFQDNState(ctx); fqdn == "" {
			t.Fatal("initial pick empty")
		}
		// Advance 6m and invalidate mid-cycle: cachedAt must stay at `now`, not advance to `now+6m`.
		clock = now.Add(6 * time.Minute)
		w.invalidateFQDNCache()
		if _, _, fromCache := w.probeFQDNState(ctx); fromCache {
			t.Fatal("mid-cycle refresh after invalidation should report fromCache=false")
		}
		// Advance another 5m (11m total from initial pick, only 5m since invalidation) ->
		// TTL must have expired so full pick runs cleanly!
		clock = now.Add(11 * time.Minute)
		if _, _, fromCache := w.probeFQDNState(ctx); fromCache {
			t.Fatal("mid-cycle invalidation reset headless TTL indefinitely")
		}
	})

	t.Run("recoverWithPods_checks_generation_updatedReplicas_and_future_skew_cooldown", func(t *testing.T) {
		deploy := cdnsDeployment(2, 2, map[string]string{
			corednsTSAnno: now.Add(5 * time.Minute).UTC().Format(time.RFC3339), // far future skew > 1m
		})
		deploy.Generation = 2
		deploy.Status.ObservedGeneration = 1 // rollout in progress!
		p1 := cdnsPod("cdns-a", "10.0.0.1")
		p1.UID = "uid-a"
		node1 := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-1"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}}}
		cs := fake.NewSimpleClientset(deploy, p1, node1)
		testutil.EmulateEviction(cs)
		w := newCDNSWatchdog(cs)
		w.logHitFn = nil
		w.now = func() time.Time { return now }

		// Should skip due to ObservedGeneration != Generation, NOT panic/mutate.
		if err := w.recoverWithPods(ctx, []string{"cdns-a"}, map[string]types.UID{"cdns-a": p1.UID}, nil, map[string]*corev1.Pod{"cdns-a": p1}, 2); err != nil {
			t.Fatalf("recoverWithPods: %v", err)
		}
		if !testutil.PodExists(t, cs, corednsNS, "cdns-a") {
			t.Fatal("recoverWithPods must defer while ObservedGeneration != Generation")
		}

		// Once ObservedGeneration & UpdatedReplicas match, far-future >1m cooldown stamp must NOT block recovery.
		deploy.Status.ObservedGeneration = 2
		deploy.Status.UpdatedReplicas = 2
		_, _ = cs.AppsV1().Deployments(corednsNS).Update(ctx, deploy, metav1.UpdateOptions{})
		if err := w.recoverWithPods(ctx, []string{"cdns-a"}, map[string]types.UID{"cdns-a": p1.UID}, nil, map[string]*corev1.Pod{"cdns-a": p1}, 2); err != nil {
			t.Fatalf("recoverWithPods after convergence: %v", err)
		}
		if testutil.PodExists(t, cs, corednsNS, "cdns-a") {
			t.Fatal("far-future >1m cooldown annotation must not permanently freeze recovery")
		}
	})
}

func TestH34AndL15CoreDNSWatchdog(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	deploy := cdnsDeployment(2, 2, map[string]string{kube.AnnoSelfHeal: "audit"})
	p1 := cdnsPod("cdns-a", "10.0.0.1")
	p1.UID = "uid-a"
	p2 := cdnsPod("cdns-b", "10.0.0.2")
	p2.UID = "uid-b"
	node1 := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-1"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}}}
	cs := fake.NewSimpleClientset(deploy, p1, p2, node1)
	testutil.EmulateEviction(cs)
	w := newCDNSWatchdog(cs)
	w.now = func() time.Time { return now }

	if err := w.recoverWithPods(ctx, []string{"cdns-a"}, map[string]types.UID{"cdns-a": p1.UID}, nil, map[string]*corev1.Pod{"cdns-a": p1}, 2); err != nil {
		t.Fatalf("recoverWithPods: %v", err)
	}
	if err := w.recoverLoopCrashPodsWithPods(ctx, []string{"cdns-b"}, map[string]types.UID{"cdns-b": p2.UID}, map[string]string{"cdns-b": "node-1"}, map[string]*corev1.Pod{"cdns-b": p2}, 2); err != nil {
		t.Fatalf("recoverLoopCrashPodsWithPods: %v", err)
	}
	if !testutil.PodExists(t, cs, corednsNS, "cdns-a") || !testutil.PodExists(t, cs, corednsNS, "cdns-b") {
		t.Fatal("parent Deployment self-heal=audit must suppress child CoreDNS pod eviction/deletion")
	}

	// L15: pod list error increments queue error counter.
	csErr := fake.NewSimpleClientset()
	csErr.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("pods list failed")
	})
	wErr := &coreDNSWatchdog{cs: csErr, queue: "coredns-stale-watchdog", now: func() time.Time { return now }}
	before := testutil.QueueErrorCount(t, wErr.queue)
	_ = wErr.run(ctx)
	if got := testutil.QueueErrorCount(t, wErr.queue) - before; got != 1 {
		t.Fatalf("ListPodsCached error delta = %v, want 1", got)
	}
	_ = strings.Contains
}

func TestH8H9M10CoreDNSWatchdogFixes(t *testing.T) {
	t.Run("H8_loop_target_breaker_resets_only_on_running_ready_or_two_absent_sweeps", func(t *testing.T) {
		now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
		t.Cleanup(func() { heal.ConfigureTargetBreaker(0, 0) })
		heal.ConfigureTargetBreaker(1, time.Hour)

		w := &coreDNSWatchdog{
			queue:          "coredns-stale-watchdog",
			loopHealedKeys: map[string]bool{"loop-node/n1": true},
		}
		key := "loop-node/n1"
		if ok, _ := heal.TryAcquireTarget(w.queue, key, now); !ok {
			t.Fatal("initial TryAcquireTarget failed")
		}
		if ok, _ := heal.TryAcquireTarget(w.queue, key, now); ok {
			t.Fatal("target breaker should be exhausted after limit=1")
		}

		// Scheduled but NOT Running+Ready (Pending/Unready) -> breaker stays OPEN.
		w.resetHealthyLoopTargets(t.Context(), nil, map[string]bool{key: true}, map[string]bool{})
		if ok, _ := heal.TryAcquireTarget(w.queue, key, now); ok {
			t.Fatal("H8: unready scheduled pod must NOT reset TargetBreaker")
		}

		// 1st sweep with no pod scheduled -> breaker still OPEN.
		w.resetHealthyLoopTargets(t.Context(), nil, map[string]bool{}, map[string]bool{})
		if ok, _ := heal.TryAcquireTarget(w.queue, key, now); ok {
			t.Fatal("H8: single absent sweep must NOT reset TargetBreaker")
		}

		// Scheduled + Running+Ready -> breaker resets!
		w.resetHealthyLoopTargets(t.Context(), nil, map[string]bool{key: true}, map[string]bool{key: true})
		if ok, _ := heal.TryAcquireTarget(w.queue, key, now); !ok {
			t.Fatal("H8: Running+Ready convergence should reset TargetBreaker")
		}
	})

	t.Run("H9_canceled_ctx_skips_layer2_streak_bump", func(t *testing.T) {
		now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
		p1 := cdnsPod("cdns-a", "10.0.0.1")
		deploy := cdnsDeployment(1, 1, nil)
		svc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: "app-svc", Namespace: "app", CreationTimestamp: metav1.NewTime(now.Add(-time.Hour))},
			Spec:       corev1.ServiceSpec{ClusterIP: "10.96.0.10"},
		}
		epReady := true
		slice := &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Name: "app-svc-1", Namespace: "app", ResourceVersion: "10",
				Labels: map[string]string{discoveryv1.LabelServiceName: "app-svc"},
			},
			Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"10.1.0.5"}, Conditions: discoveryv1.EndpointConditions{Ready: &epReady}}},
		}
		cs := fake.NewSimpleClientset(deploy, p1, svc, slice)
		cancelCtx, cancel := context.WithCancel(t.Context())
		w := newCDNSWatchdog(cs)
		w.logHitFn = nil
		w.now = func() time.Time { return now }
		w.dnsFn = func(_ context.Context, _ string, _ string) ([]string, error) {
			cancel()
			return nil, context.Canceled
		}
		w.logHitFn = func(_ context.Context, _ string) string { return "" }
		_ = w.run(cancelCtx)
		if count := w.streak.Count("cdns-a"); count != 0 {
			t.Fatalf("H9: canceled context bumped Layer-2 streak to %d, want 0", count)
		}
	})

	t.Run("M10_inconclusive_log_read_preserves_logStreak", func(t *testing.T) {
		now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
		p1 := cdnsPod("cdns-a", "10.0.0.1")
		deploy := cdnsDeployment(1, 1, nil)
		cs := fake.NewSimpleClientset(deploy, p1)
		cs.PrependReactor("get", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			if a.GetSubresource() == "log" {
				return true, nil, errors.New("log stream unavailable")
			}
			return false, nil, nil
		})
		w := newCDNSWatchdog(cs)
		w.logHitFn = nil
		w.now = func() time.Time { return now }
		w.dnsFn = func(_ context.Context, _ string, _ string) ([]string, error) { return []string{"10.96.0.1"}, nil }
		w.logStreak.Hit("cdns-a")
		if err := w.run(t.Context()); err != nil {
			t.Fatalf("run: %v", err)
		}
		if got := w.logStreak.Count("cdns-a"); got != 1 {
			t.Fatalf("M10: inconclusive log read reset logStreak to %d, want 1", got)
		}
	})
}
