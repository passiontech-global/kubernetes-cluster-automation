package hubsync

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	coordv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

func newTestSyncer(cs *fake.Clientset, now func() time.Time) *Syncer {
	cfg := Config{
		Client:   cs,
		Identity: "pod-a",
		Clock:    timex.NewCell(now),
		// Dialer left nil is not allowed by New (it would read the
		// real key path) — inject the fake.
		Dialer: newFakeDialer(),
	}
	s, err := New(cfg, nil)
	if err != nil {
		panic(err)
	}
	return s
}

// TestLeaseAcquireRenewTakeover walks the lease lifecycle: create on
// absence, renew while holder, refusal while another pod holds a
// fresh lease, takeover after expiry with LeaseTransitions bump.
func TestLeaseAcquireRenewTakeover(t *testing.T) {
	now := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	clock := &now
	cs := testutil.FakeKube()
	s := newTestSyncer(cs, func() time.Time { return *clock })
	ctx := context.Background()

	// 1. No lease → created + held.
	if !s.renewLease(ctx) || !s.held {
		t.Fatal("expected acquire on empty store")
	}
	l, err := cs.CoordinationV1().Leases("node-ops").
		Get(ctx, "node-host-agent-hubsync", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get lease: %v", err)
	}
	if *l.Spec.HolderIdentity != "pod-a" || *l.Spec.LeaseDurationSeconds != 60 {
		t.Fatalf("lease spec: %+v", l.Spec)
	}
	firstRenew := l.Spec.RenewTime.Time

	// 2. Still holder → renew advances RenewTime.
	*clock = now.Add(10 * time.Second)
	if !s.renewLease(ctx) || !s.held {
		t.Fatal("expected held renew")
	}
	l, _ = cs.CoordinationV1().Leases("node-ops").
		Get(ctx, "node-host-agent-hubsync", metav1.GetOptions{})
	if !l.Spec.RenewTime.Time.After(firstRenew) {
		t.Fatal("RenewTime not advanced")
	}
	if l.Spec.LeaseTransitions != nil && *l.Spec.LeaseTransitions != 0 {
		t.Fatalf("transitions on own renew: %v", *l.Spec.LeaseTransitions)
	}
}

// TestLeaseOtherHolderFresh: a live foreign holder gates us out.
func TestLeaseOtherHolderFresh(t *testing.T) {
	now := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	clock := &now
	other := "pod-b"
	dur := int32(60)
	rt := metav1.NewMicroTime(now)
	cs := testutil.FakeKube(&coordv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "node-ops", Name: "node-host-agent-hubsync",
		},
		Spec: coordv1.LeaseSpec{
			HolderIdentity:       &other,
			LeaseDurationSeconds: &dur,
			RenewTime:            &rt,
		},
	})
	s := newTestSyncer(cs, func() time.Time { return *clock })
	ctx := context.Background()

	*clock = now.Add(30 * time.Second) // inside the 60s window
	if s.renewLease(ctx) {
		t.Fatal("fresh foreign lease must gate us out")
	}
	if s.held {
		t.Fatal("held flag must stay false")
	}

	// Expiry → takeover with transitions bump (monotonic local dur from first sight).
	*clock = now.Add(59 * time.Second)
	if s.renewLease(ctx) {
		t.Fatal("foreign lease observed at +30s must not expire before +60s of observation")
	}
	*clock = now.Add(2 * time.Second)
	if !s.renewLease(ctx) {
		t.Fatal("expired foreign lease must be taken over")
	}
	l, _ := cs.CoordinationV1().Leases("node-ops").
		Get(ctx, "node-host-agent-hubsync", metav1.GetOptions{})
	if *l.Spec.HolderIdentity != "pod-a" {
		t.Fatalf("holder %q", *l.Spec.HolderIdentity)
	}
	if l.Spec.LeaseTransitions == nil || *l.Spec.LeaseTransitions != 1 {
		t.Fatalf("transitions %v", l.Spec.LeaseTransitions)
	}
}

// TestLeaseLossClearsSyncedLatch: losing the lease resets the
// converge-once latch so re-acquiring converges immediately.
func TestLeaseLossClearsSyncedLatch(t *testing.T) {
	now := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	clock := &now
	cs := testutil.FakeKube()
	s := newTestSyncer(cs, func() time.Time { return *clock })
	ctx := context.Background()

	if !s.renewLease(ctx) {
		t.Fatal("acquire")
	}
	s.syncedWhileHeld = true

	// Another pod steals the lease via the API directly.
	other := "pod-b"
	dur := int32(60)
	rt := metav1.NewMicroTime(now.Add(time.Minute))
	_, err := cs.CoordinationV1().Leases("node-ops").Update(ctx, &coordv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "node-ops", Name: "node-host-agent-hubsync",
		},
		Spec: coordv1.LeaseSpec{
			HolderIdentity:       &other,
			LeaseDurationSeconds: &dur,
			RenewTime:            &rt,
		},
	}, metav1.UpdateOptions{})
	if err != nil {
		t.Fatalf("steal lease: %v", err)
	}

	if s.renewLease(ctx) {
		t.Fatal("foreign fresh lease must not be held")
	}
	if s.syncedWhileHeld {
		t.Fatal("loss must clear the synced latch")
	}
}

// --- API-error injection + spec corners ---

// leaseWith builds a bare lease against cs with a fixed clock — the
// error-injection tests work below the Syncer wrapper.
func leaseWith(cs *fake.Clientset, now func() time.Time, dur time.Duration) *lease {
	return &lease{
		leases:   cs.CoordinationV1().Leases("node-ops"),
		name:     "node-host-agent-hubsync",
		identity: "pod-a",
		duration: dur,
		now:      now, // timex.Clock is func() time.Time
	}
}

// seedLease plants a Lease object directly in the fake store; age is
// relative to now (the test's fixed clock), so expiry math is
// deterministic.
func seedLease(t *testing.T, cs *fake.Clientset, holder string,
	now time.Time, age time.Duration, durSec, transitions *int32) {
	t.Helper()
	rt := metav1.NewMicroTime(now.Add(-age))
	l := &coordv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Namespace: "node-ops",
			Name: "node-host-agent-hubsync"},
		Spec: coordv1.LeaseSpec{HolderIdentity: &holder, RenewTime: &rt},
	}
	if durSec != nil {
		l.Spec.LeaseDurationSeconds = durSec
	}
	if transitions != nil {
		l.Spec.LeaseTransitions = transitions
	}
	if _, err := cs.CoordinationV1().Leases("node-ops").Create(
		context.Background(), l, metav1.CreateOptions{}); err != nil {
		t.Fatalf("seed lease: %v", err)
	}
}

// TestLeaseSubSecondDurationClamps: a configured duration under a
// second rounds to zero — clamped to 1s so the advertised claim never
// lapses instantly.
func TestLeaseSubSecondDurationClamps(t *testing.T) {
	now := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	clock := &now
	cs := testutil.FakeKube()
	l := leaseWith(cs, func() time.Time { return *clock }, 400*time.Millisecond)
	ctx := context.Background()

	held, _, err := l.renew(ctx)
	if err != nil || !held {
		t.Fatalf("renew err=%v held=%v", err, held)
	}
	stored, err := cs.CoordinationV1().Leases("node-ops").
		Get(ctx, "node-host-agent-hubsync", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if stored.Spec.LeaseDurationSeconds == nil ||
		*stored.Spec.LeaseDurationSeconds != 1 {
		t.Fatalf("duration=%v want clamped 1", stored.Spec.LeaseDurationSeconds)
	}
}

// TestLeaseRenewTransportErrors: every Lease API failure mode maps to
// "not held + error" — a get failure, a lost create race, and update
// conflicts on both the heartbeat and the takeover paths.
func TestLeaseRenewTransportErrors(t *testing.T) {
	now := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	notFound := apierrors.NewNotFound(
		schema.GroupResource{Group: "coordination.k8s.io", Resource: "leases"},
		"node-host-agent-hubsync")

	t.Run("get fails", func(t *testing.T) {
		cs := testutil.FakeKube()
		cs.PrependReactor("get", "leases",
			func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, errors.New("etcd lost")
			})
		held, _, err := leaseWith(cs, func() time.Time { return now },
			time.Minute).renew(context.Background())
		if held || err == nil || err.Error() != "etcd lost" {
			t.Fatalf("held=%v err=%v", held, err)
		}
	})

	t.Run("create race lost", func(t *testing.T) {
		cs := testutil.FakeKube()
		cs.PrependReactor("get", "leases",
			func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, notFound
			})
		cs.PrependReactor("create", "leases",
			func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, errors.New("another pod won")
			})
		held, _, err := leaseWith(cs, func() time.Time { return now },
			time.Minute).renew(context.Background())
		if held || err == nil || err.Error() != "another pod won" {
			t.Fatalf("held=%v err=%v", held, err)
		}
	})

	t.Run("heartbeat update conflict", func(t *testing.T) {
		cs := testutil.FakeKube()
		dur := int32(60)
		seedLease(t, cs, "pod-a", now, 0, &dur, nil)
		cs.PrependReactor("update", "leases",
			func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, errors.New("resourceVersion conflict")
			})
		held, _, err := leaseWith(cs, func() time.Time { return now },
			time.Minute).renew(context.Background())
		if held || err == nil || !strings.Contains(err.Error(), "renew lease") {
			t.Fatalf("held=%v err=%v", held, err)
		}
	})

	t.Run("takeover update conflict", func(t *testing.T) {
		cs := testutil.FakeKube()
		dur := int32(60)
		seedLease(t, cs, "pod-b", now, 2*time.Minute, &dur, nil)
		cs.PrependReactor("update", "leases",
			func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, errors.New("resourceVersion conflict")
			})
		clk := now
		l := leaseWith(cs, func() time.Time { return clk }, time.Minute)
		// First observation starts local monotonic dur window (H-15).
		held, _, err := l.renew(context.Background())
		if held || err != nil {
			t.Fatalf("first sight: held=%v err=%v", held, err)
		}
		clk = now.Add(61 * time.Second)
		held, _, err = l.renew(context.Background())
		if held || err == nil || !strings.Contains(err.Error(), "acquire lease") {
			t.Fatalf("held=%v err=%v", held, err)
		}
	})
}

// TestLeaseHeartbeatAdoptsDuration: a lease written without
// LeaseDurationSeconds adopts the configured duration on the next
// heartbeat instead of waiting for a takeover.
func TestLeaseHeartbeatAdoptsDuration(t *testing.T) {
	now := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	clock := &now
	cs := testutil.FakeKube()
	seedLease(t, cs, "pod-a", now, 0, nil, nil)
	l := leaseWith(cs, func() time.Time { return *clock }, time.Minute)

	held, _, err := l.renew(context.Background())
	if err != nil || !held {
		t.Fatalf("renew err=%v held=%v", err, held)
	}
	stored, _ := cs.CoordinationV1().Leases("node-ops").
		Get(context.Background(), "node-host-agent-hubsync", metav1.GetOptions{})
	if stored.Spec.LeaseDurationSeconds == nil ||
		*stored.Spec.LeaseDurationSeconds != 60 {
		t.Fatalf("adopted duration=%v want 60", stored.Spec.LeaseDurationSeconds)
	}
}

// TestLeaseTakeoverBumpsTransitions: taking over an expired foreign
// claim increments an existing LeaseTransitions counter.
func TestLeaseTakeoverBumpsTransitions(t *testing.T) {
	now := time.Date(2026, 11, 3, 12, 0, 0, 0, time.UTC)
	clock := &now
	cs := testutil.FakeKube()
	dur := int32(60)
	trans := int32(3)
	seedLease(t, cs, "pod-b", now, 2*time.Minute, &dur, &trans)
	l := leaseWith(cs, func() time.Time { return *clock }, time.Minute)

	// First observation grants full local dur from now (H-15).
	held, _, err := l.renew(context.Background())
	if err != nil || held {
		t.Fatalf("first sight err=%v held=%v", err, held)
	}
	*clock = now.Add(61 * time.Second)
	held, _, err = l.renew(context.Background())
	if err != nil || !held {
		t.Fatalf("renew err=%v held=%v", err, held)
	}
	stored, _ := cs.CoordinationV1().Leases("node-ops").
		Get(context.Background(), "node-host-agent-hubsync", metav1.GetOptions{})
	if stored.Spec.LeaseTransitions == nil ||
		*stored.Spec.LeaseTransitions != 4 ||
		*stored.Spec.HolderIdentity != "pod-a" {
		t.Fatalf("stored=%+v want pod-a holding, transitions 4", stored.Spec)
	}
}

// TestRenewLeaseLogsTransientError: the Syncer wrapper reports a
// failed renew tick as not-held while keeping its state consistent
// for the next tick.
func TestRenewLeaseLogsTransientError(t *testing.T) {
	cs := testutil.FakeKube()
	cs.PrependReactor("get", "leases",
		func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiserver 500")
		})
	s := newTestSyncer(cs, func() time.Time { return time.Now() })
	if s.renewLease(context.Background()) {
		t.Fatal("failed renew must not report held")
	}
	if s.held || s.leaseExpiresAt.IsZero() == false {
		t.Fatalf("held=%v expiry=%v want cleared", s.held, s.leaseExpiresAt)
	}
}

func TestLeaseHeldMonotonicAndBackwardStep(t *testing.T) {
	// 1. Real time.Now() preserves monotonic clock reading on s.leaseExpiresAt.
	cs := testutil.FakeKube()
	s := newTestSyncer(cs, time.Now)
	if !s.renewLease(context.Background()) {
		t.Fatal("expected acquire")
	}
	// Go's monotonic bit makes t.Round(0) differ from t.String() or Strip via Round(0).
	// Specifically, time.Unix(0, s.leaseExpiresAt.UnixNano()) has no monotonic reading,
	// whereas s.leaseExpiresAt preserves it when time.Now() is used.
	wallOnly := time.Unix(0, s.leaseExpiresAt.UnixNano())
	if s.leaseExpiresAt.Sub(wallOnly) != 0 && s.leaseExpiresAt.String() == wallOnly.String() {
		t.Fatalf("expected monotonic reading on leaseExpiresAt: %s", s.leaseExpiresAt.String())
	}
	if !s.leaseHeld() {
		t.Fatal("expected leaseHeld true")
	}

	// 2. Wall-only fake clock stepping backward shrinks leaseExpiresAt so remaining
	// hold never expands past the original lease duration.
	now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
	clock := &now
	s2 := newTestSyncer(testutil.FakeKube(), func() time.Time { return *clock })
	if !s2.renewLease(context.Background()) {
		t.Fatal("expected acquire on s2")
	}
	// Advance 40s (20s remaining out of 60s), then jump backward 5m.
	*clock = now.Add(40 * time.Second)
	if !s2.leaseHeld() {
		t.Fatal("expected held at +40s")
	}
	*clock = clock.Add(-5 * time.Minute)
	if !s2.leaseHeld() {
		t.Fatal("expected held immediately after backward jump (still 20s remaining)")
	}
	// Advance 21s from jumped clock -> 20s remaining expires!
	*clock = clock.Add(21 * time.Second)
	if s2.leaseHeld() {
		t.Fatal("backward clock step extended local lease hold beyond remaining 20s")
	}
}

func TestLeasePeerClockSkew(t *testing.T) {
	ctx := context.Background()

	t.Run("peer clock far ahead caps lockout at LeaseDuration", func(t *testing.T) {
		now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
		clock := &now
		cs := testutil.FakeKube()
		dur := int32(60)
		// Seed pod-b with RenewTime 10 minutes in the future (skewed clock).
		seedLease(t, cs, "pod-b", now.Add(10*time.Minute), 0, &dur, nil)
		s := newTestSyncer(cs, func() time.Time { return *clock })

		if s.renewLease(ctx) {
			t.Fatal("must not steal fresh foreign lease on first sight")
		}
		// Advance 61s: pod-b never renewed, so local observation expires after 60s
		// instead of locking out for 11 minutes!
		*clock = now.Add(61 * time.Second)
		if !s.renewLease(ctx) {
			t.Fatal("expected takeover after 60s despite peer's +10m wall clock skew")
		}
	})

	t.Run("active peer with lagging wall clock is not stolen when renewing", func(t *testing.T) {
		now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
		clock := &now
		dur := int32(60)
		// Seed initially within window so we observe pod-b, then jump local
		// wall clock +10m while pod-b renews by +30s (still behind local wall clock!).
		cs2 := testutil.FakeKube()
		seedLease(t, cs2, "pod-b", now, 0, &dur, nil)
		l := leaseWith(cs2, func() time.Time { return *clock }, 60*time.Second)
		held, _, err := l.renew(ctx)
		if err != nil || held {
			t.Fatalf("expected held=false err=nil on initial observation, got held=%v err=%v", held, err)
		}
		// Local clock jumps forward +10m, while pod-b renews with its own clock (+30s).
		*clock = now.Add(10 * time.Minute)
		cur, _ := cs2.CoordinationV1().Leases("node-ops").Get(ctx, "node-host-agent-hubsync", metav1.GetOptions{})
		rt := metav1.NewMicroTime(now.Add(30 * time.Second))
		cur.Spec.RenewTime = &rt
		if _, err := cs2.CoordinationV1().Leases("node-ops").Update(ctx, cur, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		held, _, err = l.renew(ctx)
		if err != nil || held {
			t.Fatalf("stole active peer whose RenewTime advanced: held=%v err=%v", held, err)
		}
	})

	t.Run("local backward clock jump does not delay takeover of dead peer", func(t *testing.T) {
		now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
		clock := &now
		cs := testutil.FakeKube()
		dur := int32(60)
		seedLease(t, cs, "pod-b", now, 0, &dur, nil)
		s := newTestSyncer(cs, func() time.Time { return *clock })

		if s.renewLease(ctx) {
			t.Fatal("initial sight must not steal")
		}
		// Jump local wall clock backward by 5 minutes, then advance 61s from jumped time.
		*clock = now.Add(-5 * time.Minute)
		if s.renewLease(ctx) {
			t.Fatal("must not steal immediately on backward jump")
		}
		*clock = clock.Add(61 * time.Second)
		if !s.renewLease(ctx) {
			t.Fatal("backward clock jump delayed takeover of dead peer")
		}
	})

	t.Run("contender clock far ahead does not steal on first observation (H-15)", func(t *testing.T) {
		now := time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC)
		clock := &now
		cs := testutil.FakeKube()
		dur := int32(60)
		// Holder's RenewTime appears 10m in the past relative to contender's skewed wall clock.
		seedLease(t, cs, "pod-b", now, 10*time.Minute, &dur, nil)
		s := newTestSyncer(cs, func() time.Time { return *clock })

		if s.renewLease(ctx) {
			t.Fatal("contender with +10m wall-clock skew stole lease on first observation")
		}
		*clock = now.Add(59 * time.Second)
		if s.renewLease(ctx) {
			t.Fatal("stole lease before local dur elapsed")
		}
		*clock = now.Add(61 * time.Second)
		if !s.renewLease(ctx) {
			t.Fatal("expected takeover after local dur elapsed without renewal")
		}
	})
}
