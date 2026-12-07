package probefw

import (
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/go-logr/logr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

func TestAPFBudgetGateAcquireAndRefund(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	pol := heal.NewPolicy()
	pol.ConfigureBudget(1, 10*time.Minute)
	d := &Deps{
		Name:   "apf-test",
		CS:     fake.NewClientset(),
		Dyn:    testhelp.NewDynamicClient(),
		Policy: pol,
	}

	// Acquire once -> benign 403 -> Finish refunds the grant.
	g1 := NewAPFBudgetGate(d, "apf-quarantine-breaker", now)
	if !g1.Acquire(t.Context(), logr.Discard(), "flowschema/fs-1") {
		t.Fatal("expected first Acquire to succeed")
	}
	// Second Acquire in same batch reuses cached decision without consuming a second token.
	if !g1.Acquire(t.Context(), logr.Discard(), "flowschema/fs-2") {
		t.Fatal("expected second Acquire on same gate to reuse grant")
	}
	g1.RecordWriteResult(false, apierrors.NewForbidden(schema.GroupResource{Resource: "flowschemas"}, "fs-1", errors.New("rbac")))
	g1.Finish(t.Context())

	// Because g1 refunded, a fresh gate can still acquire the 1-token budget.
	g2 := NewAPFBudgetGate(d, "apf-quarantine-breaker", now)
	if !g2.Acquire(t.Context(), logr.Discard(), "flowschema/fs-3") {
		t.Fatal("expected g2 Acquire to succeed after refund")
	}
	g2.RecordWriteResult(true, nil)
	g2.Finish(t.Context())

	// Now budget is spent; g3 must be denied.
	g3 := NewAPFBudgetGate(d, "apf-quarantine-breaker", now)
	if g3.Acquire(t.Context(), logr.Discard(), "flowschema/fs-4") {
		t.Fatal("expected g3 Acquire to be denied after budget spent")
	}
}

func TestAPFBudgetGateNonBenignErrorSpendsGrant(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	pol := heal.NewPolicy()
	pol.ConfigureBudget(1, 10*time.Minute)
	d := &Deps{
		Name:   "apf-test",
		CS:     fake.NewClientset(),
		Dyn:    testhelp.NewDynamicClient(),
		Policy: pol,
	}

	g1 := NewAPFBudgetGate(d, "apf-quarantine-breaker", now)
	if !g1.Acquire(t.Context(), logr.Discard(), "plc/selfheal-quarantine") {
		t.Fatal("expected Acquire to succeed")
	}
	g1.RecordWriteResult(false, apierrors.NewGenericServerResponse(http.StatusInternalServerError, "post", schema.GroupResource{}, "plc", "boom", 0, false))
	g1.Finish(t.Context())

	g2 := NewAPFBudgetGate(d, "apf-quarantine-breaker", now)
	if g2.Acquire(t.Context(), logr.Discard(), "flowschema/fs-1") {
		t.Fatal("expected g2 Acquire to be denied when g1 spent grant on 500 error")
	}
}

func TestSumPromSamples(t *testing.T) {
	if got := SumPromSamples(nil); got != 0 {
		t.Fatalf("SumPromSamples(nil) = %v, want 0", got)
	}
	samples := []promq.Sample{{Value: 1.5}, {Value: 2.5}}
	if got := SumPromSamples(samples); got != 4.0 {
		t.Fatalf("SumPromSamples = %v, want 4.0", got)
	}
}
