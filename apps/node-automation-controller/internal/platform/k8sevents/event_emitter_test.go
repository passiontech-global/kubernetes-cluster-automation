package k8sevents

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/ledger"
)

func TestEventEmitterPruneCapCooldownAndError(t *testing.T) {
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	var cd ledger.CooldownSet
	cd.Stamp("stale", now.Add(-2*time.Hour))

	cs := fake.NewSimpleClientset()
	testhelp.EmulateEventsV1Validation(cs)
	var failCreate bool
	cs.PrependReactor("create", "events", func(ktesting.Action) (bool, runtime.Object, error) {
		if failCreate {
			return true, nil, errors.New("forbidden")
		}
		return false, nil, nil
	})

	em := NewEventEmitter(cs, logr.Discard(), &cd, time.Hour, 2, "test-check", now)
	var errCalls int
	em.OnError = func() { errCalls++ }
	if cd.CooledDown("stale", time.Hour, now) {
		t.Fatal("stale key should be pruned by NewEventEmitter")
	}

	we := func(name string) WarningEvent {
		return WarningEvent{
			Namespace: "default",
			Reason:    "TestReason",
			Note:      "note",
			Regarding: corev1.ObjectReference{Kind: "Pod", Namespace: "default", Name: name},
		}
	}

	// API failure does not stamp cooldown or count toward MaxSweep, and invokes OnError.
	failCreate = true
	if em.Emit(context.Background(), "k1", we("p1")) {
		t.Fatal("expected false on create failure")
	}
	if errCalls != 1 {
		t.Fatalf("OnError calls = %d, want 1", errCalls)
	}
	if cd.CooledDown("k1", time.Hour, now) || em.Emitted() != 0 {
		t.Fatal("failed emit must not stamp cooldown or increment Emitted")
	}

	// Succeeding twice hits MaxSweep=2; duplicate key within cooldown is skipped.
	failCreate = false
	if !em.Emit(context.Background(), "k1", we("p1")) {
		t.Fatal("expected k1 emit to succeed")
	}
	if em.Emit(context.Background(), "k1", we("p1")) {
		t.Fatal("expected duplicate k1 inside cooldown to skip")
	}
	if !em.Emit(context.Background(), "k2", we("p2")) {
		t.Fatal("expected k2 emit to succeed")
	}
	if !em.Capped() || em.Emitted() != 2 {
		t.Fatalf("Capped=%v Emitted=%d, want (true, 2)", em.Capped(), em.Emitted())
	}
	if em.Emit(context.Background(), "k3", we("p3")) {
		t.Fatal("expected k3 blocked by MaxSweep cap")
	}

	evList, err := cs.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evList.Items) != 2 {
		t.Fatalf("created events = %d, want 2", len(evList.Items))
	}
	if evList.Items[0].ReportingInstance != "test-check" {
		t.Fatalf("ReportingInstance = %q, want test-check", evList.Items[0].ReportingInstance)
	}
}
