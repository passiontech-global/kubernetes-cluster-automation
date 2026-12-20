package celpolicy

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

func TestCELCircuitBreakerPatchFailureEscalatesCritical(t *testing.T) {
	var (
		mu   sync.Mutex
		evts []heal.EscalationEvent
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if json.UnmarshalRead(r.Body, &ev) == nil {
			mu.Lock()
			evts = append(evts, ev)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: srv.URL}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}

	s, g, now := newTestSweeperAndGuard(t, fake.NewSimpleClientset())
	vap := testVAP("broken-vap", ptr.To(admissionv1.Fail), nil)
	pv := &policyView{
		Kind:          "ValidatingAdmissionPolicy",
		Name:          vap.Name,
		Object:        vap,
		FailurePolicy: vap.Spec.FailurePolicy,
		patchFn: func(context.Context, []byte) (*policyView, error) {
			return nil, errors.New("apiserver write error")
		},
	}

	runCtx := heal.WithPolicy(context.Background(), pol)
	_, _, err := s.tripPolicyWithFlux(runCtx, makeSnap(runCtx, g), pv, "param_missing", "", "", *now)
	if err == nil {
		t.Fatal("expected patch error")
	}
	pol.ShutdownEscalation(context.Background())

	mu.Lock()
	defer mu.Unlock()
	if len(evts) != 1 || evts[0].Severity != "critical" || evts[0].GuardrailReason != "cel_circuit_breaker_patch_failed" {
		t.Fatalf("expected critical cel_circuit_breaker_patch_failed escalation, got %+v", evts)
	}
}
