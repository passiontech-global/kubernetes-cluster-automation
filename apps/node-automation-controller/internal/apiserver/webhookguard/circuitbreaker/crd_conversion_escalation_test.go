package circuitbreaker

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestWebhookCircuitBreakerAndCRDConversionEscalateCritical(t *testing.T) {
	t.Cleanup(metrics.CRDConversionWebhookUnhealthy.Reset)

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

	// 1. CRD conversion webhook missing_service -> critical escalation.
	missingCRD := *testutil.Unstructured(
		k8smeta.GVRCustomResourceDefinition.GroupVersion().WithKind("CustomResourceDefinition"),
		"", "missing.example.com", map[string]any{
			"spec": map[string]any{
				"conversion": map[string]any{
					"strategy": "Webhook",
					"webhook": map[string]any{
						"clientConfig": map[string]any{
							"service": map[string]any{"namespace": "apps", "name": "missing-conv"},
						},
					},
				},
			},
		},
	)
	s, _ := crdSweepFixture(&guardstate.Snapshot{
		CRDs: []unstructured.Unstructured{missingCRD},
	})
	s.b = &Breaker{}
	s.evalCRDs(heal.WithPolicy(context.Background(), pol))

	// 2. Circuit breaker patch failure -> critical escalation.
	mwc := &admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "broken-mwc"},
		Webhooks: []admissionv1.MutatingWebhook{{
			Name:          "dead.example.com",
			FailurePolicy: new(admissionv1.Fail),
			ClientConfig: admissionv1.WebhookClientConfig{
				Service: wgSvcRef("backend", "dead-svc"),
			},
		}},
	}
	cs := fake.NewSimpleClientset(
		wgNamespace("kube-system"), wgNamespace("backend"),
		wgService("backend", "dead-svc"),
		wgEndpointSlice("backend", "dead-svc", 0, 1),
		mwc,
	)
	cs.PrependReactor("patch", "mutatingwebhookconfigurations", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("apiserver timeout")
	})
	t.Setenv("WEBHOOK_CIRCUIT_BREAKER_ENABLED", "true")
	now := time.Unix(1_700_000_000, 0)
	g, b := wgBreakerGuard(cs, &now)
	b.zeroThreshold = time.Second
	runCtx := heal.WithPolicy(context.Background(), pol)
	_ = runBreaker(runCtx, g, b)
	now = now.Add(2 * time.Second)
	_ = runBreaker(runCtx, g, b)

	pol.ShutdownEscalation(context.Background())

	mu.Lock()
	defer mu.Unlock()
	reasons := map[string]string{}
	for _, ev := range evts {
		reasons[ev.GuardrailReason] = ev.Severity
	}
	if reasons[CRDReasonMissingService] != "critical" {
		t.Fatalf("expected critical missing_service escalation, got %+v", evts)
	}
	if reasons["circuit_breaker_patch_failed"] != "critical" {
		t.Fatalf("expected critical circuit_breaker_patch_failed escalation, got %+v", evts)
	}
}
