package leaderelect

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
)

func waitForHealStateCond(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	if cond() {
		return
	}
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-tick.C:
			if cond() {
				return
			}
		case <-timer.C:
			if !cond() {
				t.Fatalf("timed out after %s waiting for %s", timeout, desc)
			}
			return
		}
	}
}

func TestHealStateStoreFailoverAndSiblingLeaseIsolation(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0).UTC()
	cs := fake.NewSimpleClientset()

	// Leader 1 policy.
	p1 := heal.NewPolicy()
	p1.ConfigureBudget(10, 5*time.Minute)
	p1.ConfigureTargetBreaker(3, 3*time.Hour)

	store1 := NewHealStateStore(cs, DefaultNamespace, DefaultHealStateLeaseName, p1, logr.Discard())
	store1.Debounce = 20 * time.Millisecond
	store1.Now = func() time.Time { return now }

	ctx1, cancel1 := context.WithCancel(t.Context())
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		_ = store1.Start(ctx1)
	}()

	// Wait deterministically for Start to complete initial hydrate and wire change hook.
	waitForHealStateCond(t, 2*time.Second, "store1 hydrated", store1.isHydrated)

	dyn := testhelp.NewDynamicClient()
	// Consume 4 budget grants + 1 refunded, and 2 breaker grants + 1 RecordTargetHealthy.
	for i := range 5 {
		ts := now.Add(time.Duration(i) * time.Second)
		if ok, _ := heal.Allowed(t.Context(), logr.Discard(), heal.GateOpts{
			Policy: p1, CS: cs, Dyn: dyn, Key: "b", Now: ts,
		}); !ok {
			t.Fatalf("grant %d denied", i)
		}
	}
	p1.RefundGrant(now.Add(4 * time.Second)) // 4 net grants

	p1.TryAcquireTarget("mod-x", "worker-1", now)
	p1.TryAcquireTarget("mod-x", "worker-1", now.Add(time.Minute))
	p1.TryAcquireTarget("mod-y", "worker-2", now)
	p1.RecordTargetHealthy("mod-y", "worker-2")

	// Cancel context -> triggers shutdown flush cleanly.
	cancel1()
	<-done1

	// Verify sibling Lease exists and active leader-election Lease was NEVER touched.
	sib, err := cs.CoordinationV1().Leases(DefaultNamespace).Get(t.Context(), DefaultHealStateLeaseName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get sibling heal-state lease: %v", err)
	}
	if raw := sib.Annotations[kube.AnnoHealState]; raw == "" || len(raw) >= heal.MaxPersistedStateBytes {
		t.Fatalf("unexpected heal-state annotation len=%d", len(raw))
	}
	if _, err := cs.CoordinationV1().Leases(DefaultNamespace).Get(t.Context(), DefaultLeaseName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("leader-election Lease must NEVER be touched, got err=%v", err)
	}

	// Leader 2 acquires leadership and hydrates on Start.
	p2 := heal.NewPolicy()
	p2.ConfigureBudget(10, 5*time.Minute)
	p2.ConfigureTargetBreaker(3, 3*time.Hour)
	store2 := NewHealStateStore(cs, DefaultNamespace, DefaultHealStateLeaseName, p2, logr.Discard())
	store2.Debounce = 20 * time.Millisecond
	store2.Now = func() time.Time { return now.Add(2 * time.Minute) }

	if err := store2.Hydrate(t.Context()); err != nil {
		t.Fatalf("store2 Hydrate: %v", err)
	}

	// Leader 2 should have 6 remaining budget grants (10 - 4).
	for i := range 6 {
		if ok, _ := heal.Allowed(t.Context(), logr.Discard(), heal.GateOpts{
			Policy: p2, CS: cs, Dyn: dyn, Key: "l2", Now: now.Add(2*time.Minute + time.Duration(i)*time.Second),
		}); !ok {
			t.Fatalf("leader 2 remaining grant %d denied", i)
		}
	}
	if ok, _ := heal.Allowed(t.Context(), logr.Discard(), heal.GateOpts{
		Policy: p2, CS: cs, Dyn: dyn, Key: "l2", Now: now.Add(3 * time.Minute),
	}); ok {
		t.Fatal("leader 2 7th grant should be exhausted after hydrating 4 grants")
	}

	// mod-x/worker-1 had 2 grants on Leader 1 -> only 1 left on Leader 2 before opening.
	if ok, _ := p2.TryAcquireTarget("mod-x", "worker-1", now.Add(3*time.Minute)); !ok {
		t.Fatal("mod-x/worker-1 3rd grant denied")
	}
	if ok, _ := p2.TryAcquireTarget("mod-x", "worker-1", now.Add(4*time.Minute)); ok {
		t.Fatal("mod-x/worker-1 4th grant should open circuit across leader failover")
	}
	// mod-y/worker-2 was cleared on Leader 1 -> all 3 grants available on Leader 2.
	for i := range 3 {
		if ok, _ := p2.TryAcquireTarget("mod-y", "worker-2", now.Add(3*time.Minute+time.Duration(i)*time.Second)); !ok {
			t.Fatalf("mod-y/worker-2 grant %d denied after RecordTargetHealthy", i)
		}
	}
}

func TestHealStateStoreForbiddenFallbackAndDisabledGuard(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0).UTC()
	cs := fake.NewSimpleClientset()
	var leaseCalls atomic.Int32
	cs.PrependReactor("*", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
		leaseCalls.Add(1)
		return true, nil, &apierrors.StatusError{
			ErrStatus: metav1.Status{
				Status:  metav1.StatusFailure,
				Reason:  metav1.StatusReasonForbidden,
				Code:    http.StatusForbidden,
				Message: "leases forbidden",
			},
		}
	})

	p := heal.NewPolicy()
	p.ConfigureBudget(10, 5*time.Minute)
	store := NewHealStateStore(cs, DefaultNamespace, DefaultHealStateLeaseName, p, logr.Discard())
	store.Now = func() time.Time { return now }

	if err := store.Hydrate(t.Context()); err != nil {
		t.Fatalf("403 Hydrate must fall back gracefully with nil error, got %v", err)
	}
	if !store.disabled.Load() {
		t.Fatal("expected store to disable itself after 403 Forbidden")
	}
	// Subsequent MarkDirty/Flush must not hit the API again.
	callsBefore := leaseCalls.Load()
	store.MarkDirty()
	if err := store.Flush(t.Context()); err != nil {
		t.Fatalf("disabled Flush returned error: %v", err)
	}
	if leaseCalls.Load() != callsBefore {
		t.Fatalf("expected zero further API calls after 403 disable, got %d -> %d", callsBefore, leaseCalls.Load())
	}

	// Empty lease name or leader-election lease name disables persistence.
	empty := NewHealStateStore(fake.NewSimpleClientset(), DefaultNamespace, "", p, logr.Discard())
	if !empty.isDisabled() {
		t.Fatal("empty LeaseName must disable HealStateStore")
	}
	shared := NewHealStateStore(fake.NewSimpleClientset(), DefaultNamespace, DefaultLeaseName, p, logr.Discard())
	if !shared.isDisabled() {
		t.Fatal("sharing leader-election LeaseName must disable HealStateStore")
	}
	_ = schema.GroupResource{}
}

func TestHealStateStoreFailedHydrateRefusesWipeAndMergesOnRetry(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0).UTC()
	// Pre-seed sibling Lease with 3 persisted budget grants and 2 breaker hits for mod-a/n1.
	seedPol := heal.NewPolicy()
	seedPol.ConfigureBudget(10, 5*time.Minute)
	seedPol.ConfigureTargetBreaker(3, 3*time.Hour)
	dyn := testhelp.NewDynamicClient()
	seedCS := fake.NewSimpleClientset()
	for i := range 3 {
		if ok, _ := heal.Allowed(t.Context(), logr.Discard(), heal.GateOpts{
			Policy: seedPol, CS: seedCS, Dyn: dyn, Key: "seed", Now: now.Add(-time.Duration(10+i) * time.Second),
		}); !ok {
			t.Fatalf("seed grant %d failed", i)
		}
	}
	seedPol.TryAcquireTarget("mod-a", "n1", now.Add(-20*time.Second))
	seedPol.TryAcquireTarget("mod-a", "n1", now.Add(-10*time.Second))
	seedRaw, err := seedPol.MarshalState(now)
	if err != nil {
		t.Fatalf("MarshalState seed: %v", err)
	}

	sibLease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   DefaultNamespace,
			Name:        DefaultHealStateLeaseName,
			Annotations: map[string]string{kube.AnnoHealState: string(seedRaw)},
		},
	}
	cs := fake.NewSimpleClientset(sibLease)
	var failGets atomic.Bool
	failGets.Store(true)
	var updatesWhileUnhydrated atomic.Int32
	cs.PrependReactor("get", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
		if failGets.Load() {
			return true, nil, errors.New("apiserver transient 500")
		}
		return false, nil, nil
	})
	cs.PrependReactor("update", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
		if failGets.Load() {
			updatesWhileUnhydrated.Add(1)
		}
		return false, nil, nil
	})

	p := heal.NewPolicy()
	p.ConfigureBudget(10, 5*time.Minute)
	p.ConfigureTargetBreaker(3, 3*time.Hour)
	store := NewHealStateStore(cs, DefaultNamespace, DefaultHealStateLeaseName, p, logr.Discard())
	store.Debounce = 15 * time.Millisecond
	store.Now = func() time.Time { return now }

	// Pre-start hook must already be installed: mutation before Start marks dirty.
	p.TryAcquireTarget("mod-b", "n2", now.Add(-5*time.Second))
	if !store.isDirty() {
		t.Fatal("expected pre-start SetStateChangeHook to mark store dirty before Start")
	}

	// Direct Flush while unhydrated must fail without overwriting remote Lease.
	if ferr := store.Flush(t.Context()); ferr == nil {
		t.Fatal("expected Flush before successful Hydrate to return error")
	}
	if updatesWhileUnhydrated.Load() != 0 {
		t.Fatalf("expected 0 Lease updates before Hydrate succeeds, got %d", updatesWhileUnhydrated.Load())
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = store.Start(ctx)
	}()

	// Add another local budget grant while Hydrate is still failing transiently.
	if ok, _ := heal.Allowed(t.Context(), logr.Discard(), heal.GateOpts{
		Policy: p, CS: cs, Dyn: dyn, Key: "local", Now: now,
	}); !ok {
		t.Fatal("local grant failed")
	}
	time.Sleep(40 * time.Millisecond)
	if updatesWhileUnhydrated.Load() != 0 {
		t.Fatalf("Start must not flush before initial Hydrate succeeds, got %d updates", updatesWhileUnhydrated.Load())
	}

	// Recover apiserver GETs -> retry timer hydrates remote state, merges with local, and flushes!
	failGets.Store(false)
	waitForHealStateCond(t, 2*time.Second, "store hydrated and flushed", func() bool {
		return store.isHydrated() && !store.isDirty()
	})
	cancel()
	<-done

	got, err := cs.CoordinationV1().Leases(DefaultNamespace).Get(t.Context(), DefaultHealStateLeaseName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get merged lease: %v", err)
	}
	var st heal.PersistedState
	if err := json.Unmarshal([]byte(got.Annotations[kube.AnnoHealState]), &st); err != nil {
		t.Fatalf("unmarshal merged state: %v", err)
	}
	if len(st.Budget) != 4 {
		t.Fatalf("expected merged 4 budget stamps (3 remote + 1 local), got %d", len(st.Budget))
	}
	if len(st.Breaker) != 2 {
		t.Fatalf("expected merged 2 breaker targets (mod-a/n1 + mod-b/n2), got %+v", st.Breaker)
	}
}

func TestHealStateStoreSkipsShutdownFlushOnLeadershipLoss(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_700_000_000, 0).UTC()
	const newLeaderPayload = `{"v":1,"b":[1700000001000000000]}`

	t.Run("leaseStolen flag skips shutdown flush", func(t *testing.T) {
		sibLease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   DefaultNamespace,
				Name:        DefaultHealStateLeaseName,
				Annotations: map[string]string{kube.AnnoHealState: newLeaderPayload},
			},
		}
		cs := fake.NewSimpleClientset(sibLease)
		p := heal.NewPolicy()
		p.ConfigureBudget(10, 5*time.Minute)

		var stolen atomic.Bool
		store := NewHealStateStore(cs, DefaultNamespace, DefaultHealStateLeaseName, p, logr.Discard())
		store.Debounce = time.Hour // keep dirty until shutdown
		store.Now = func() time.Time { return now }
		store.LeaseStolen = &stolen

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = store.Start(ctx)
		}()
		waitForHealStateCond(t, 2*time.Second, "store hydrated", store.isHydrated)

		// Deposed leader gets dirty local state, then loses leadership.
		p.TryAcquireTarget("x", "y", now)
		store.MarkDirty()
		stolen.Store(true)
		cancel()
		<-done

		got, _ := cs.CoordinationV1().Leases(DefaultNamespace).Get(t.Context(), DefaultHealStateLeaseName, metav1.GetOptions{})
		if got.Annotations[kube.AnnoHealState] != newLeaderPayload {
			t.Fatalf("deposed leader overwrote sibling lease: got %q, want %q", got.Annotations[kube.AnnoHealState], newLeaderPayload)
		}
	})

	t.Run("foreign leader lease HolderIdentity skips shutdown flush", func(t *testing.T) {
		leaderLease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{Namespace: DefaultNamespace, Name: DefaultLeaseName},
			Spec:       coordinationv1.LeaseSpec{HolderIdentity: ptr("pod-new-leader")},
		}
		sibLease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   DefaultNamespace,
				Name:        DefaultHealStateLeaseName,
				Annotations: map[string]string{kube.AnnoHealState: newLeaderPayload},
			},
		}
		cs := fake.NewSimpleClientset(leaderLease, sibLease)
		p := heal.NewPolicy()
		p.ConfigureBudget(10, 5*time.Minute)

		store := NewHealStateStore(cs, DefaultNamespace, DefaultHealStateLeaseName, p, logr.Discard())
		store.Debounce = time.Hour
		store.Now = func() time.Time { return now }
		store.LeaderLeaseName = DefaultLeaseName
		store.LeaderIdentity = "pod-old-leader"

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = store.Start(ctx)
		}()
		waitForHealStateCond(t, 2*time.Second, "store hydrated", store.isHydrated)

		store.MarkDirty()
		cancel()
		<-done

		got, _ := cs.CoordinationV1().Leases(DefaultNamespace).Get(t.Context(), DefaultHealStateLeaseName, metav1.GetOptions{})
		if got.Annotations[kube.AnnoHealState] != newLeaderPayload {
			t.Fatalf("old holder overwrote new leader sibling lease: got %q, want %q", got.Annotations[kube.AnnoHealState], newLeaderPayload)
		}
	})
}

func TestHealStateStoreRetriesFailedDebouncedFlushWithBackoff(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0).UTC()
	cs := fake.NewSimpleClientset()
	var writeAttempts atomic.Int32
	cs.PrependReactor("create", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
		if writeAttempts.Add(1) <= 2 {
			return true, nil, errors.New("transient 429")
		}
		return false, nil, nil
	})

	p := heal.NewPolicy()
	p.ConfigureBudget(10, 5*time.Minute)
	store := NewHealStateStore(cs, DefaultNamespace, DefaultHealStateLeaseName, p, logr.Discard())
	store.Debounce = 15 * time.Millisecond
	store.Now = func() time.Time { return now }

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = store.Start(ctx)
	}()

	// Wait for initial hydrate, then mutate ONCE.
	waitForHealStateCond(t, time.Second, "store hydrated", store.isHydrated)
	dyn := testhelp.NewDynamicClient()
	if ok, _ := heal.Allowed(t.Context(), logr.Discard(), heal.GateOpts{
		Policy: p, CS: cs, Dyn: dyn, Key: "once", Now: now,
	}); !ok {
		t.Fatal("grant failed")
	}

	// Without any second MarkDirty, timer backoff must retry failed Flush and succeed on 3rd attempt.
	waitForHealStateCond(t, 2*time.Second, "store retried and flushed", func() bool {
		return writeAttempts.Load() >= 3 && !store.isDirty()
	})
	cancel()
	<-done

	if writeAttempts.Load() < 3 {
		t.Fatalf("expected >= 3 debounced flush attempts via backoff retry, got %d", writeAttempts.Load())
	}
	got, err := cs.CoordinationV1().Leases(DefaultNamespace).Get(t.Context(), DefaultHealStateLeaseName, metav1.GetOptions{})
	if err != nil || got.Annotations[kube.AnnoHealState] == "" {
		t.Fatalf("expected persisted heal-state after backoff retry, err=%v lease=%+v", err, got)
	}
}

func TestHealStateStoreRestoresDirtyOnMarshalErrorAndSkipsDebouncedFlushOnLeadershipLoss(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_700_000_000, 0).UTC()

	t.Run("marshal error restores dirty flag", func(t *testing.T) {
		cs := fake.NewSimpleClientset()
		p := heal.NewPolicy()
		p.ConfigureBudget(5, 5*time.Minute)
		store := NewHealStateStore(cs, DefaultNamespace, DefaultHealStateLeaseName, p, logr.Discard())
		store.Now = func() time.Time { return now }
		if err := store.Hydrate(t.Context()); err != nil {
			t.Fatalf("Hydrate: %v", err)
		}
		store.MarkDirty()
		store.marshalStateFn = func(time.Time) ([]byte, error) {
			return nil, errors.New("injected marshal error")
		}
		if err := store.Flush(t.Context()); err == nil {
			t.Fatal("expected Flush to return marshal error")
		}
		if !store.isDirty() {
			t.Fatal("expected dirty=true restored after MarshalState failure")
		}
		// Clearing injected failure allows subsequent Flush to succeed.
		store.marshalStateFn = nil
		if err := store.Flush(t.Context()); err != nil {
			t.Fatalf("retry Flush failed: %v", err)
		}
		if store.isDirty() {
			t.Fatal("expected dirty=false after successful retry Flush")
		}
	})

	t.Run("debounced flush skips after LeaseStolen", func(t *testing.T) {
		const newLeaderPayload = `{"v":1,"b":[1700000001000000000]}`
		sibLease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   DefaultNamespace,
				Name:        DefaultHealStateLeaseName,
				Annotations: map[string]string{kube.AnnoHealState: newLeaderPayload},
			},
		}
		cs := fake.NewSimpleClientset(sibLease)
		p := heal.NewPolicy()
		p.ConfigureBudget(10, 5*time.Minute)

		var stolen atomic.Bool
		store := NewHealStateStore(cs, DefaultNamespace, DefaultHealStateLeaseName, p, logr.Discard())
		store.Debounce = 15 * time.Millisecond
		store.Now = func() time.Time { return now }
		store.LeaseStolen = &stolen

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = store.Start(ctx)
		}()
		waitForHealStateCond(t, time.Second, "store hydrated", store.isHydrated)

		// Lose leadership before debounced timer fires.
		stolen.Store(true)
		p.TryAcquireTarget("mod-debounced", "node-9", now)
		store.MarkDirty()
		time.Sleep(50 * time.Millisecond)
		cancel()
		<-done

		got, _ := cs.CoordinationV1().Leases(DefaultNamespace).Get(t.Context(), DefaultHealStateLeaseName, metav1.GetOptions{})
		if got.Annotations[kube.AnnoHealState] != newLeaderPayload {
			t.Fatalf("deposed leader overwrote sibling lease on debounced flush: got %q, want %q",
				got.Annotations[kube.AnnoHealState], newLeaderPayload)
		}
	})

	t.Run("LeaseStolen blocks Create when sibling lease absent", func(t *testing.T) {
		cs := fake.NewSimpleClientset()
		var creates atomic.Int32
		cs.PrependReactor("create", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
			creates.Add(1)
			return false, nil, nil
		})
		p := heal.NewPolicy()
		p.ConfigureBudget(5, 5*time.Minute)

		var stolen atomic.Bool
		store := NewHealStateStore(cs, DefaultNamespace, DefaultHealStateLeaseName, p, logr.Discard())
		store.Now = func() time.Time { return now }
		store.LeaseStolen = &stolen

		if err := store.Hydrate(t.Context()); err != nil {
			t.Fatalf("Hydrate: %v", err)
		}
		p.TryAcquireTarget("mod-create", "node-1", now)
		store.MarkDirty()
		// Flip LeaseStolen right before Flush -> must never Create sibling Lease.
		stolen.Store(true)
		if err := store.Flush(t.Context()); err != nil {
			t.Fatalf("Flush with LeaseStolen: %v", err)
		}
		if creates.Load() != 0 {
			t.Fatalf("expected 0 Lease Create calls when LeaseStolen=true, got %d", creates.Load())
		}

		// Also verify LeaseStolen flipping mid-writeLeaseAnnotation (after Get) blocks Create.
		stolen.Store(false)
		cs.PrependReactor("get", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
			stolen.Store(true)
			return false, nil, nil
		})
		if err := store.Flush(t.Context()); err != nil {
			t.Fatalf("Flush mid-flight LeaseStolen: %v", err)
		}
		if creates.Load() != 0 {
			t.Fatalf("expected 0 Lease Create calls when LeaseStolen flips before Create, got %d", creates.Load())
		}
	})

	t.Run("transient leader Lease Get error retries instead of stranding dirty state", func(t *testing.T) {
		leaderLease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{Namespace: DefaultNamespace, Name: DefaultLeaseName},
			Spec:       coordinationv1.LeaseSpec{HolderIdentity: ptr("pod-leader")},
		}
		cs := fake.NewSimpleClientset(leaderLease)
		var failLeaderGet atomic.Bool
		failLeaderGet.Store(true)
		var failedGetCount atomic.Int32
		cs.PrependReactor("get", "leases", func(a ktesting.Action) (bool, runtime.Object, error) {
			if a.(ktesting.GetAction).GetName() == DefaultLeaseName && failLeaderGet.Load() {
				failedGetCount.Add(1)
				return true, nil, errors.New("transient apiserver 500 on leader lease")
			}
			return false, nil, nil
		})

		p := heal.NewPolicy()
		p.ConfigureBudget(10, 5*time.Minute)
		store := NewHealStateStore(cs, DefaultNamespace, DefaultHealStateLeaseName, p, logr.Discard())
		store.Debounce = 15 * time.Millisecond
		store.Now = func() time.Time { return now }
		store.LeaderLeaseName = DefaultLeaseName
		store.LeaderIdentity = "pod-leader"

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = store.Start(ctx)
		}()
		waitForHealStateCond(t, time.Second, "store hydrated", store.isHydrated)

		p.TryAcquireTarget("mod-retry", "node-1", now)
		store.MarkDirty()
		// Wait deterministically for at least one failed debounced Flush attempt.
		waitForHealStateCond(t, 2*time.Second, "failed leader-Lease Get", func() bool {
			return failedGetCount.Load() >= 1
		})
		if !store.isDirty() {
			t.Fatal("dirty state must stay dirty across transient leader-Lease Get error")
		}

		// Recover leader-Lease Get -> Start backoff retry must flush dirty state.
		failLeaderGet.Store(false)
		waitForHealStateCond(t, 2*time.Second, "store flushed after recovery", func() bool {
			return !store.isDirty()
		})
		cancel()
		<-done

		if store.isDirty() {
			t.Fatal("dirty state stranded after transient leader-Lease Get recovered")
		}
		got, err := cs.CoordinationV1().Leases(DefaultNamespace).Get(t.Context(), DefaultHealStateLeaseName, metav1.GetOptions{})
		if err != nil || got.Annotations[kube.AnnoHealState] == "" {
			t.Fatalf("expected persisted heal-state after leader-Lease Get recovery, err=%v lease=%+v", err, got)
		}
	})
}
