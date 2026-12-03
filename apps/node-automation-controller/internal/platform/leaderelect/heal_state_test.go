package leaderelect

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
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

	// Allow Start to complete initial hydrate and wire change hook.
	time.Sleep(30 * time.Millisecond)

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
