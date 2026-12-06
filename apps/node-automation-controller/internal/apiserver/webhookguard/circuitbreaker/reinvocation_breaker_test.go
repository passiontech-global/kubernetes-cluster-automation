package circuitbreaker

import (
	"context"
	json "encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

func hookRunErrCount(t *testing.T, queue string) float64 {
	t.Helper()
	fams, err := ctrlmetrics.Registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fams {
		if f.GetName() != "shell_operator_hook_run_errors_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, lp := range m.GetLabel() {
				if lp.GetName() == "queue" && lp.GetValue() == queue {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}

func ifNeededMWC(name, svcNS, svcName, hookName string, annos map[string]string, rules []admissionv1.RuleWithOperations) *admissionv1.MutatingWebhookConfiguration {
	ifNeeded := admissionv1.IfNeededReinvocationPolicy
	if rules == nil {
		rules = []admissionv1.RuleWithOperations{{
			Operations: []admissionv1.OperationType{admissionv1.Create},
			Rule:       admissionv1.Rule{APIGroups: []string{""}, Resources: []string{"pods"}},
		}}
	}
	return &admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: name, Annotations: annos},
		Webhooks: []admissionv1.MutatingWebhook{{
			Name:               hookName,
			FailurePolicy:      ptr.To(admissionv1.Ignore),
			ReinvocationPolicy: &ifNeeded,
			Rules:              rules,
			ClientConfig:       admissionv1.WebhookClientConfig{Service: wgSvcRef(svcNS, svcName)},
		}},
	}
}

func TestReinvocationBreakerRequiresOptInAndP99CorrelationAndRestores(t *testing.T) {
	WebhookReinvocationBroken.Reset()
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "webhooks"}}
	mwcA := ifNeededMWC("mwc-a", "webhooks", "svc-a", "hook-a.example.com", nil, nil)
	mwcB := ifNeededMWC("mwc-b", "webhooks", "svc-b", "hook-b.example.com", nil, nil)
	cs := fake.NewSimpleClientset(
		ns,
		mwcA, mwcB,
		readySliceWithPod("webhooks", "svc-a", "pod-a"),
		readySliceWithPod("webhooks", "svc-b", "pod-b"),
		wgPod("webhooks", "pod-a", 30*time.Minute),
		wgPod("webhooks", "pod-b", 30*time.Minute),
	)

	var p99Val atomic.Value
	p99Val.Store("6.2")
	srv := mockPromServer(t, func(query string) []promResult {
		if strings.Contains(query, "histogram_quantile(0.99") {
			v := p99Val.Load().(string)
			if v == "" {
				return nil
			}
			return []promResult{{
				Metric: map[string]string{"name": "hook-a.example.com"},
				Value:  [2]any{1, v},
			}}
		}
		return nil
	})

	var (
		escMu sync.Mutex
		evts  []heal.EscalationEvent
	)
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		_ = json.UnmarshalRead(r.Body, &ev)
		escMu.Lock()
		evts = append(evts, ev)
		escMu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer escSrv.Close()

	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL}); err != nil {
		t.Fatal(err)
	}
	ctx := heal.WithPolicy(context.Background(), pol)

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	g, b := wgBreakerGuard(cs, &now)
	g.PromEndpoint = srv.URL + "/api/v1/query"
	g.PromClient = promq.Client{HTTP: srv.Client()}
	g.Topology = kube.NewTopologyDetector(kube.TopologyOpts{Mode: kube.TopologyModeStandalone})

	// 1. Default-off (ReinvocationBreakerEnabled=false) leaves both webhooks at IfNeeded.
	if err := b.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	gotA, _ := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(ctx, "mwc-a", metav1.GetOptions{})
	if *gotA.Webhooks[0].ReinvocationPolicy != admissionv1.IfNeededReinvocationPolicy {
		t.Fatal("default-off must not modify reinvocationPolicy")
	}

	// 2. Opt-in enabled, but p99 below threshold (0.05s) -> NO trip.
	g.ReinvocationBreakerEnabled = true
	p99Val.Store("0.05")
	if err := b.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	gotA, _ = cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(ctx, "mwc-a", metav1.GetOptions{})
	if *gotA.Webhooks[0].ReinvocationPolicy != admissionv1.IfNeededReinvocationPolicy {
		t.Fatal("overlapping IfNeeded without p99 spike must NOT trip")
	}

	// 3. Opt-in enabled + p99 spike (6.2s >= 5.0s) -> trips both overlapping unprotected webhooks to Never + escalates.
	p99Val.Store("6.2")
	if err := b.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	gotA, _ = cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(ctx, "mwc-a", metav1.GetOptions{})
	gotB, _ := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(ctx, "mwc-b", metav1.GetOptions{})
	if *gotA.Webhooks[0].ReinvocationPolicy != admissionv1.NeverReinvocationPolicy ||
		*gotB.Webhooks[0].ReinvocationPolicy != admissionv1.NeverReinvocationPolicy {
		t.Fatalf("expected both overlapping hooks tripped to Never, got A=%s B=%s",
			*gotA.Webhooks[0].ReinvocationPolicy, *gotB.Webhooks[0].ReinvocationPolicy)
	}
	if gotA.Annotations[ReinvocationBrokenAnno] != "hook-a.example.com" {
		t.Fatalf("expected ReinvocationBrokenAnno stamped, got %v", gotA.Annotations)
	}
	if v := ptestutil.ToFloat64(WebhookReinvocationBroken.WithLabelValues("mwc-a", "hook-a.example.com")); v != 1 {
		t.Fatalf("WebhookReinvocationBroken(mwc-a) = %v, want 1", v)
	}

	// 4. Latency subsides + kill-switch (RestoreOnly) -> restores after RecoverConfirmSweeps.
	p99Val.Store("0.05")
	now = now.Add(5 * time.Minute)
	if err := b.RestoreOnly(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	// Sweep #1 healthy: not restored yet (RecoverConfirmSweeps=2).
	gotA, _ = cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(ctx, "mwc-a", metav1.GetOptions{})
	if *gotA.Webhooks[0].ReinvocationPolicy != admissionv1.NeverReinvocationPolicy {
		t.Fatal("should hold through 1st healthy sweep before RecoverConfirmSweeps")
	}
	now = now.Add(5 * time.Minute)
	if err := b.RestoreOnly(ctx, g.TakeSnapshot(ctx)); err != nil {
		t.Fatal(err)
	}
	gotA, _ = cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(ctx, "mwc-a", metav1.GetOptions{})
	if *gotA.Webhooks[0].ReinvocationPolicy != admissionv1.IfNeededReinvocationPolicy {
		t.Fatalf("expected restored IfNeeded after 2 healthy sweeps, got %s", *gotA.Webhooks[0].ReinvocationPolicy)
	}
	if gotA.Annotations[ReinvocationBrokenAnno] != "" {
		t.Fatalf("expected ReinvocationBrokenAnno cleared after restore, got %q", gotA.Annotations[ReinvocationBrokenAnno])
	}
	if n := ptestutil.CollectAndCount(WebhookReinvocationBroken); n != 0 {
		t.Fatalf("expected 0 broken gauge series after restore, got %d", n)
	}

	pol.ShutdownEscalation(context.Background())
	escMu.Lock()
	defer escMu.Unlock()
	if len(evts) == 0 || evts[0].GuardrailReason != "reinvocation_ifneeded_latency_spike" {
		t.Fatalf("expected reinvocation_ifneeded_latency_spike escalation, got %+v", evts)
	}
}

func TestReinvocationBreakerProtectsSecurityAllowlistAndKMCTenants(t *testing.T) {
	WebhookReinvocationBroken.Reset()

	nsWeb := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "webhooks"}}
	nsKMC := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kmc-prod"}}
	nsK0s := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "k0smotron"}}

	neverFailOpen := ifNeededMWC("sec-mwc", "webhooks", "svc-sec", "sec.example.com",
		map[string]string{kube.AnnoWebhookNeverFailOpen: "true"}, nil)
	kmcMWC := ifNeededMWC("kmc-webhook", "kmc-prod", "svc-kmc", "kmc.example.com", nil,
		[]admissionv1.RuleWithOperations{{
			Operations: []admissionv1.OperationType{admissionv1.Create},
			Rule:       admissionv1.Rule{APIGroups: []string{"k0smotron.io"}, Resources: []string{"controlplanes"}},
		}})
	k0sSysMWC := ifNeededMWC("k0s-sys-webhook", "k0smotron", "svc-k0s", "k0s-sys.example.com", nil, nil)
	unprotected := ifNeededMWC("app-mwc", "webhooks", "svc-app", "app.example.com", nil,
		[]admissionv1.RuleWithOperations{{
			Operations: []admissionv1.OperationType{admissionv1.OperationAll},
			Rule:       admissionv1.Rule{APIGroups: []string{"*"}, Resources: []string{"*"}},
		}})

	cs := fake.NewSimpleClientset(
		nsWeb, nsKMC, nsK0s,
		neverFailOpen, kmcMWC, k0sSysMWC, unprotected,
		readySliceWithPod("webhooks", "svc-sec", "pod-s"),
		readySliceWithPod("kmc-prod", "svc-kmc", "pod-k"),
		readySliceWithPod("k0smotron", "svc-k0s", "pod-k0s"),
		readySliceWithPod("webhooks", "svc-app", "pod-a"),
	)
	srv := mockPromServer(t, func(query string) []promResult {
		if strings.Contains(query, "histogram_quantile(0.99") {
			return []promResult{
				{Metric: map[string]string{"name": "sec.example.com"}, Value: [2]any{1, "9.0"}},
				{Metric: map[string]string{"name": "kmc.example.com"}, Value: [2]any{1, "9.0"}},
				{Metric: map[string]string{"name": "k0s-sys.example.com"}, Value: [2]any{1, "9.0"}},
				{Metric: map[string]string{"name": "app.example.com"}, Value: [2]any{1, "9.0"}},
			}
		}
		return nil
	})

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	g, b := wgBreakerGuard(cs, &now)
	g.PromEndpoint = srv.URL + "/api/v1/query"
	g.PromClient = promq.Client{HTTP: srv.Client()}
	g.Topology = kube.NewTopologyDetector(kube.TopologyOpts{Mode: kube.TopologyModeStandalone})
	g.ReinvocationBreakerEnabled = true

	if err := b.Sweep(context.Background(), g.TakeSnapshot(context.Background())); err != nil {
		t.Fatal(err)
	}
	gotSec, _ := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(context.Background(), "sec-mwc", metav1.GetOptions{})
	gotKMC, _ := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(context.Background(), "kmc-webhook", metav1.GetOptions{})
	gotK0s, _ := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(context.Background(), "k0s-sys-webhook", metav1.GetOptions{})
	gotApp, _ := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(context.Background(), "app-mwc", metav1.GetOptions{})

	if *gotSec.Webhooks[0].ReinvocationPolicy != admissionv1.IfNeededReinvocationPolicy {
		t.Fatal("AnnoWebhookNeverFailOpen webhook must stay protected")
	}
	if *gotKMC.Webhooks[0].ReinvocationPolicy != admissionv1.IfNeededReinvocationPolicy {
		t.Fatal("kmc-* / k0smotron webhook must stay protected")
	}
	if *gotK0s.Webhooks[0].ReinvocationPolicy != admissionv1.IfNeededReinvocationPolicy {
		t.Fatal("k0smotron namespace webhook must stay protected")
	}
	if *gotApp.Webhooks[0].ReinvocationPolicy != admissionv1.NeverReinvocationPolicy {
		t.Fatal("unprotected overlapping partner should flip to Never")
	}
}

func TestReinvocationBreakerDegradesGracefullyOnHostedK0smotronChildWithoutAPIMetrics(t *testing.T) {
	WebhookReinvocationBroken.Reset()

	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "webhooks"}}
	mwcA := ifNeededMWC("mwc-a", "webhooks", "svc-a", "hook-a.example.com", nil, nil)
	mwcB := ifNeededMWC("mwc-b", "webhooks", "svc-b", "hook-b.example.com", nil, nil)
	cs := fake.NewSimpleClientset(ns, mwcA, mwcB,
		readySliceWithPod("webhooks", "svc-a", "pod-a"),
		readySliceWithPod("webhooks", "svc-b", "pod-b"),
	)

	var webhookPromQueries atomic.Int32
	srv := mockPromServer(t, func(query string) []promResult {
		if strings.Contains(query, "count(apiserver_request_total)") {
			// Hosted child has NO apiserver_* metrics in its Prometheus!
			return nil
		}
		if strings.Contains(query, "apiserver_admission_webhook_") {
			webhookPromQueries.Add(1)
			return []promResult{{Metric: map[string]string{"name": "hook-a.example.com"}, Value: [2]any{1, "9.5"}}}
		}
		return nil
	})

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	g, b := wgBreakerGuard(cs, &now)
	const qName = "admission-webhook-guard-reinv-hosted"
	g.Queue = qName
	beforeErr := hookRunErrCount(t, qName)
	g.PromEndpoint = srv.URL + "/api/v1/query"
	g.PromClient = promq.Client{HTTP: srv.Client()}
	g.Topology = kube.NewTopologyDetector(kube.TopologyOpts{Mode: kube.TopologyModeK0smotronChild})
	g.ReinvocationBreakerEnabled = true

	if err := b.Sweep(context.Background(), g.TakeSnapshot(context.Background())); err != nil {
		t.Fatalf("hosted child degraded sweep failed: %v", err)
	}
	if webhookPromQueries.Load() != 0 {
		t.Fatalf("expected 0 apiserver_admission_webhook_* PromQL queries on hosted child without apiserver metrics, got %d", webhookPromQueries.Load())
	}
	if got := hookRunErrCount(t, qName); got != beforeErr {
		t.Fatalf("expected 0 error counter increments on hosted child degradation, got before=%v after=%v", beforeErr, got)
	}
	gotA, _ := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(context.Background(), "mwc-a", metav1.GetOptions{})
	if *gotA.Webhooks[0].ReinvocationPolicy != admissionv1.IfNeededReinvocationPolicy {
		t.Fatal("hosted child without apiserver metrics must degrade to posture-audit-only and never trip")
	}
}

func TestReinvocationBreakerHoldsAcrossSustainedP99SpikeWithoutSawtooth(t *testing.T) {
	WebhookReinvocationBroken.Reset()

	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "webhooks"}}
	mwcA := ifNeededMWC("mwc-a", "webhooks", "svc-a", "hook-a.example.com", nil, nil)
	mwcB := ifNeededMWC("mwc-b", "webhooks", "svc-b", "hook-b.example.com", nil, nil)
	cs := fake.NewSimpleClientset(ns, mwcA, mwcB,
		readySliceWithPod("webhooks", "svc-a", "pod-a"),
		readySliceWithPod("webhooks", "svc-b", "pod-b"),
	)

	var p99Val atomic.Value
	p99Val.Store("6.5")
	srv := mockPromServer(t, func(query string) []promResult {
		if strings.Contains(query, "histogram_quantile(0.99") {
			return []promResult{{
				Metric: map[string]string{"name": "hook-a.example.com"},
				Value:  [2]any{1, p99Val.Load().(string)},
			}}
		}
		return nil
	})

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	g, b := wgBreakerGuard(cs, &now)
	g.PromEndpoint = srv.URL + "/api/v1/query"
	g.PromClient = promq.Client{HTTP: srv.Client()}
	g.Topology = kube.NewTopologyDetector(kube.TopologyOpts{Mode: kube.TopologyModeStandalone})
	g.ReinvocationBreakerEnabled = true

	// 3+ consecutive sweeps under sustained p99 spike must NEVER sawtooth Never<->IfNeeded.
	for i := 0; i < 4; i++ {
		if err := b.Sweep(context.Background(), g.TakeSnapshot(context.Background())); err != nil {
			t.Fatal(err)
		}
		gotA, _ := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(context.Background(), "mwc-a", metav1.GetOptions{})
		gotB, _ := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(context.Background(), "mwc-b", metav1.GetOptions{})
		if *gotA.Webhooks[0].ReinvocationPolicy != admissionv1.NeverReinvocationPolicy ||
			*gotB.Webhooks[0].ReinvocationPolicy != admissionv1.NeverReinvocationPolicy {
			t.Fatalf("sweep %d: expected sustained hold at Never, got A=%s B=%s",
				i+1, *gotA.Webhooks[0].ReinvocationPolicy, *gotB.Webhooks[0].ReinvocationPolicy)
		}
		now = now.Add(5 * time.Minute)
	}

	// Only after spike clears for RecoverConfirmSweeps should hooks restore.
	p99Val.Store("0.05")
	for i := 0; i < RecoverConfirmSweeps; i++ {
		if err := b.Sweep(context.Background(), g.TakeSnapshot(context.Background())); err != nil {
			t.Fatal(err)
		}
		now = now.Add(5 * time.Minute)
	}
	gotA, _ := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(context.Background(), "mwc-a", metav1.GetOptions{})
	if *gotA.Webhooks[0].ReinvocationPolicy != admissionv1.IfNeededReinvocationPolicy {
		t.Fatalf("expected restored IfNeeded after healthy sweeps, got %s", *gotA.Webhooks[0].ReinvocationPolicy)
	}
}

func TestReinvocationBreakerRestoreBypassesTrippedFluxPatchGate(t *testing.T) {
	WebhookReinvocationBroken.Reset()

	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	never := admissionv1.NeverReinvocationPolicy
	mwc := ifNeededMWC("mwc-flux-restore", "webhooks", "svc-a", "hook-a.example.com",
		map[string]string{ReinvocationBrokenAnno: "hook-a.example.com"}, nil)
	mwc.Webhooks[0].ReinvocationPolicy = &never
	mwc.ManagedFields = []metav1.ManagedFieldsEntry{{Manager: "helm-controller"}}

	cs := fake.NewSimpleClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "webhooks"}},
		mwc,
	)

	pol := heal.NewPolicy()
	pol.ConfigureFluxConflictLoop(2, 30*time.Minute)
	fluxKey := "reinvocation_breaker/mwc-flux-restore"
	_ = pol.FluxPatchGate("MutatingWebhookConfiguration", mwc, fluxKey, now)
	if pol.FluxPatchGate("MutatingWebhookConfiguration", mwc, fluxKey, now.Add(time.Minute)) {
		t.Fatal("expected FluxPatchGate to be tripped/open for test setup")
	}

	srv := mockPromServer(t, func(string) []promResult { return nil })
	ctx := heal.WithPolicy(context.Background(), pol)
	g, b := wgBreakerGuard(cs, &now)
	g.PromEndpoint = srv.URL + "/api/v1/query"
	g.ReinvocationBreakerEnabled = true

	for i := 0; i < RecoverConfirmSweeps; i++ {
		now = now.Add(5 * time.Minute)
		if err := b.Sweep(ctx, g.TakeSnapshot(ctx)); err != nil {
			t.Fatalf("sweep %d: %v", i+1, err)
		}
	}
	got, err := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().Get(ctx, "mwc-flux-restore", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get mwc: %v", err)
	}
	if *got.Webhooks[0].ReinvocationPolicy != admissionv1.IfNeededReinvocationPolicy ||
		got.Annotations[ReinvocationBrokenAnno] != "" {
		t.Fatalf("reinvocation restore blocked by open FluxPatchGate: policy=%s anno=%q",
			*got.Webhooks[0].ReinvocationPolicy, got.Annotations[ReinvocationBrokenAnno])
	}
}
