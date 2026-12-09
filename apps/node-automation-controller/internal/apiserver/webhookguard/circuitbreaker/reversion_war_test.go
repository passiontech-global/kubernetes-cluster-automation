// reversion_war_test.go — unit tests for W17-P0-4 webhook GitOps reversion-war
// detection, managedFields manager attribution, Prometheus metric, Warning
// Event, heal.Escalate, and the anti-deadlock Fail -> Ignore invariant.
package circuitbreaker

import (
	json "encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

func TestWebhookGitOpsReversionWarTelemetryAndAntiDeadlock(t *testing.T) {
	t.Cleanup(func() {
		metrics.WebhookCircuitBroken.DeleteLabelValues(guardstate.KindValidating, "war-vwc", "dead-war.example.com")
		metrics.WebhookGitOpsReversionWarTotal.Reset()
	})

	var escMu sync.Mutex
	var escEvents []heal.EscalationEvent
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var ev heal.EscalationEvent
		if err := json.Unmarshal(body, &ev); err == nil {
			escMu.Lock()
			escEvents = append(escEvents, ev)
			escMu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer escSrv.Close()

	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{
		WebhookURL: escSrv.URL,
		Cooldown:   time.Millisecond,
	}); err != nil {
		t.Fatal(err)
	}
	defer pol.ShutdownEscalation(t.Context())
	escCtx := heal.WithPolicy(ctx, pol)

	vwc := &admissionv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "war-vwc"},
		Webhooks: []admissionv1.ValidatingWebhook{{
			Name:          "dead-war.example.com",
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
		vwc)
	now := time.Unix(1_700_000_000, 0)
	g, b := wgBreakerGuard(cs, &now)

	// 1. Observe + trip past DeadThreshold (Fail -> Ignore).
	if err := runBreaker(escCtx, g, b); err != nil {
		t.Fatal(err)
	}
	now = now.Add(DeadThreshold + time.Minute)
	if err := runBreaker(escCtx, g, b); err != nil {
		t.Fatal(err)
	}
	if got := wgValidatingFP(t, cs, "war-vwc", "dead-war.example.com"); got != admissionv1.Ignore {
		t.Fatalf("expected initial trip to Ignore, got %q", got)
	}

	// 2. Simulate helm-controller reverting FailurePolicy back to Fail within <10m
	// while 0 Ready endpoints still exist, across 4 consecutive reversions
	// (exceeding fluxConflictLoopMax=3) to prove Fail->Ignore NEVER backs off.
	for iter := range 4 {
		now = now.Add(2 * time.Minute)
		cur, err := cs.AdmissionregistrationV1().ValidatingWebhookConfigurations().Get(escCtx, "war-vwc", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		cur.Webhooks[0].FailurePolicy = new(admissionv1.Fail)
		cur.ManagedFields = []metav1.ManagedFieldsEntry{
			{
				Manager:   "node-automation-controller",
				Operation: metav1.ManagedFieldsOperationUpdate,
				Time:      &metav1.Time{Time: now.Add(-2 * time.Minute)},
			},
			{
				Manager:   "helm-controller",
				Operation: metav1.ManagedFieldsOperationApply,
				Time:      &metav1.Time{Time: now.Add(-10 * time.Second)},
				FieldsV1: &metav1.FieldsV1{
					Raw: []byte(`{"f:webhooks":{"k:{\"name\":\"dead-war.example.com\"}":{"f:failurePolicy":{}}}}`),
				},
			},
		}
		if _, err := cs.AdmissionregistrationV1().ValidatingWebhookConfigurations().Update(escCtx, cur, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}

		if err := runBreaker(escCtx, g, b); err != nil {
			t.Fatalf("iter %d runBreaker: %v", iter, err)
		}
		// Anti-deadlock invariant: FailurePolicy MUST be re-asserted to Ignore every single time.
		if got := wgValidatingFP(t, cs, "war-vwc", "dead-war.example.com"); got != admissionv1.Ignore {
			t.Fatalf("iter %d: anti-deadlock invariant violated — failurePolicy=%q, want Ignore", iter, got)
		}
	}

	if got := ptestutil.ToFloat64(metrics.WebhookGitOpsReversionWarTotal.WithLabelValues("dead-war.example.com", "helm-controller")); got != 4 {
		t.Fatalf("WebhookGitOpsReversionWarTotal = %v, want 4", got)
	}

	// Warning Event emitted in default namespace for cluster-scoped VWC, and
	// rate-limited via EventEmitter cooldown (4 reversions in 8m -> 1 event).
	evs, err := cs.EventsV1().Events(metav1.NamespaceDefault).List(escCtx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	warEvents := 0
	for _, ev := range evs.Items {
		if ev.Reason == "WebhookGitOpsReversionWar" && ev.Type == corev1.EventTypeWarning &&
			ev.Regarding.Name == "war-vwc" {
			warEvents++
		}
	}
	if warEvents != 1 {
		t.Fatalf("expected 1 cooldown-deduped Warning Event with Reason=WebhookGitOpsReversionWar, got %d (%+v)", warEvents, evs.Items)
	}

	// Wait briefly for async escalation worker.
	pol.ShutdownEscalation(t.Context())
	escMu.Lock()
	defer escMu.Unlock()
	if len(escEvents) == 0 {
		t.Fatal("expected heal.Escalate POST for webhook_gitops_reversion_war")
	}
	if escEvents[0].GuardrailReason != "webhook_gitops_reversion_war" || escEvents[0].SourceModule != "admission-webhook-guard" {
		t.Fatalf("unexpected escalation event: %+v", escEvents[0])
	}
}

func TestWebhookGitOpsReversionWarManagersWindowAndStripAnno(t *testing.T) {
	t.Cleanup(func() {
		metrics.WebhookCircuitBroken.Reset()
		metrics.WebhookGitOpsReversionWarTotal.Reset()
	})

	cases := []struct {
		name        string
		mfs         []metav1.ManagedFieldsEntry
		wantManager string
	}{
		{
			name: "kustomize-controller",
			mfs: []metav1.ManagedFieldsEntry{
				{Manager: "kustomize-controller", Operation: metav1.ManagedFieldsOperationApply},
			},
			wantManager: "kustomize-controller",
		},
		{
			name: "argocd-application-controller",
			mfs: []metav1.ManagedFieldsEntry{
				{Manager: "argocd-application-controller", Operation: metav1.ManagedFieldsOperationApply},
			},
			wantManager: "argocd-application-controller",
		},
		{
			name: "FieldsV1 exact owner beats stale non-FieldsV1 manager",
			mfs: []metav1.ManagedFieldsEntry{
				{
					Manager: "kustomize-controller",
					Time:    &metav1.Time{Time: time.Unix(1_700_000_500, 0)},
				},
				{
					Manager: "helm-controller",
					Time:    &metav1.Time{Time: time.Unix(1_700_000_400, 0)},
					FieldsV1: &metav1.FieldsV1{
						Raw: []byte(`{"f:webhooks":{"k:{\"name\":\"hook.example.com\"}":{"f:failurePolicy":{}}}}`),
					},
				},
			},
			wantManager: "helm-controller",
		},
		{
			name: "FieldsV1 exact owner beats coarse webhooks['.'] owner",
			mfs: []metav1.ManagedFieldsEntry{
				{
					Manager: "kubectl-client-side-apply",
					Time:    &metav1.Time{Time: time.Unix(1_700_000_600, 0)},
					FieldsV1: &metav1.FieldsV1{
						Raw: []byte(`{"f:webhooks":{".":{}}}`),
					},
				},
				{
					Manager: "kustomize-controller",
					Time:    &metav1.Time{Time: time.Unix(1_700_000_500, 0)},
					FieldsV1: &metav1.FieldsV1{
						Raw: []byte(`{"f:webhooks":{"k:{\"name\":\"hook.example.com\"}":{"f:failurePolicy":{}}}}`),
					},
				},
			},
			wantManager: "kustomize-controller",
		},
		{
			name:        "empty managedFields falls back to unknown",
			mfs:         nil,
			wantManager: "unknown",
		},
		{
			name: "self-only managedFields falls back to unknown",
			mfs: []metav1.ManagedFieldsEntry{
				{Manager: "node-automation-controller"},
			},
			wantManager: "unknown",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mwc := &admissionv1.MutatingWebhookConfiguration{
				ObjectMeta: metav1.ObjectMeta{
					Name:          "mgr-" + tc.wantManager,
					ManagedFields: tc.mfs,
				},
			}
			if got := revertingManagerFromManagedFields(mwc, "hook.example.com"); got != tc.wantManager {
				t.Fatalf("manager = %q, want %q", got, tc.wantManager)
			}
		})
	}

	// Test 1: Stripped CircuitBrokenAnno within <10m still detects war & re-trips Ignore.
	t.Run("stripped annotation within 10m still detects war and re-trips", func(t *testing.T) {
		mwc := &admissionv1.MutatingWebhookConfiguration{
			ObjectMeta: metav1.ObjectMeta{Name: "strip-mwc"},
			Webhooks: []admissionv1.MutatingWebhook{{
				Name:          "strip.example.com",
				FailurePolicy: new(admissionv1.Fail),
				ClientConfig:  admissionv1.WebhookClientConfig{Service: wgSvcRef("backend", "dead-svc")},
			}},
		}
		cs := fake.NewSimpleClientset(
			wgNamespace("kube-system"), wgNamespace("backend"),
			wgService("backend", "dead-svc"),
			wgEndpointSlice("backend", "dead-svc", 0, 1),
			mwc)
		now := time.Unix(1_700_000_000, 0)
		g, b := wgBreakerGuard(cs, &now)

		if err := runBreaker(ctx, g, b); err != nil {
			t.Fatal(err)
		}
		now = now.Add(DeadThreshold + time.Minute)
		if err := runBreaker(ctx, g, b); err != nil {
			t.Fatal(err)
		}

		// GitOps force-replaces object stripping CircuitBrokenAnno and setting Fail.
		now = now.Add(3 * time.Minute)
		cur, _ := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(ctx, "strip-mwc", metav1.GetOptions{})
		delete(cur.Annotations, guardstate.CircuitBrokenAnno)
		cur.Webhooks[0].FailurePolicy = new(admissionv1.Fail)
		cur.ManagedFields = []metav1.ManagedFieldsEntry{{Manager: "kustomize-controller"}}
		if _, err := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Update(ctx, cur, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := runBreaker(ctx, g, b); err != nil {
			t.Fatal(err)
		}
		if got := wgMutatingFP(t, cs, "strip-mwc", "strip.example.com"); got != admissionv1.Ignore {
			t.Fatalf("expected immediate re-trip to Ignore, got %q", got)
		}
		if got := ptestutil.ToFloat64(metrics.WebhookGitOpsReversionWarTotal.WithLabelValues("strip.example.com", "kustomize-controller")); got != 1 {
			t.Fatalf("war metric = %v, want 1", got)
		}
	})

	// Test 2: Reversion >= 10m after trip does NOT increment war metric, STILL re-asserts Ignore.
	t.Run("reversion at >= 10m does not count as war but still re-asserts Ignore", func(t *testing.T) {
		vwc := &admissionv1.ValidatingWebhookConfiguration{
			ObjectMeta: metav1.ObjectMeta{Name: "late-vwc"},
			Webhooks: []admissionv1.ValidatingWebhook{{
				Name:          "late.example.com",
				FailurePolicy: new(admissionv1.Fail),
				ClientConfig:  admissionv1.WebhookClientConfig{Service: wgSvcRef("backend", "dead-svc")},
			}},
		}
		cs := fake.NewSimpleClientset(
			wgNamespace("kube-system"), wgNamespace("backend"),
			wgService("backend", "dead-svc"),
			wgEndpointSlice("backend", "dead-svc", 0, 1),
			vwc)
		now := time.Unix(1_700_000_000, 0)
		g, b := wgBreakerGuard(cs, &now)

		if err := runBreaker(ctx, g, b); err != nil {
			t.Fatal(err)
		}
		now = now.Add(DeadThreshold + time.Minute)
		if err := runBreaker(ctx, g, b); err != nil {
			t.Fatal(err)
		}

		// Revert 11m later (>= ReversionWarWindow).
		now = now.Add(11 * time.Minute)
		cur, _ := cs.AdmissionregistrationV1().ValidatingWebhookConfigurations().Get(ctx, "late-vwc", metav1.GetOptions{})
		cur.Webhooks[0].FailurePolicy = new(admissionv1.Fail)
		cur.ManagedFields = []metav1.ManagedFieldsEntry{{
			Manager: "argocd-application-controller",
			Time:    &metav1.Time{Time: now.Add(-time.Minute)},
		}}
		if _, err := cs.AdmissionregistrationV1().ValidatingWebhookConfigurations().Update(ctx, cur, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := runBreaker(ctx, g, b); err != nil {
			t.Fatal(err)
		}
		if got := wgValidatingFP(t, cs, "late-vwc", "late.example.com"); got != admissionv1.Ignore {
			t.Fatalf("must still re-assert Ignore at >=10m, got %q", got)
		}
		if got := ptestutil.ToFloat64(metrics.WebhookGitOpsReversionWarTotal.WithLabelValues("late.example.com", "argocd-application-controller")); got != 0 {
			t.Fatalf("war metric at >=10m = %v, want 0", got)
		}
	})
}
