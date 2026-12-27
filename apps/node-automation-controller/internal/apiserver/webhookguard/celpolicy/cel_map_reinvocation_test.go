// cel_map_reinvocation_test.go — Wave 3 P2 #15 (global #22) unit tests for
// MutatingAdmissionPolicy reinvocationPolicy: IfNeeded overlap detection
// (policy<->policy and policy<->MWC), CEL runtime cost budget exhaustion
// correlation, observe-only defaults, and the opt-in reinvocation circuit
// breaker + auto-restore.
package celpolicy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

func testReinvocMAP(name string, reinvoc admissionv1.ReinvocationPolicyType, resource string, annos map[string]string) *admissionv1.MutatingAdmissionPolicy {
	fp := admissionv1.Fail
	return &admissionv1.MutatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			UID:         types.UID("uid-map-" + name),
			Annotations: annos,
		},
		Spec: admissionv1.MutatingAdmissionPolicySpec{
			FailurePolicy:      &fp,
			ReinvocationPolicy: reinvoc,
			MatchConstraints: &admissionv1.MatchResources{
				ResourceRules: []admissionv1.NamedRuleWithOperations{{
					RuleWithOperations: admissionv1.RuleWithOperations{
						Operations: []admissionv1.OperationType{admissionv1.Create, admissionv1.Update},
						Rule: admissionv1.Rule{
							APIGroups:   []string{""},
							APIVersions: []string{"v1"},
							Resources:   []string{resource},
						},
					},
				}},
			},
		},
	}
}

func testReinvocMAPBinding(policyName string) *admissionv1.MutatingAdmissionPolicyBinding {
	return &admissionv1.MutatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name: policyName + "-binding",
		},
		Spec: admissionv1.MutatingAdmissionPolicyBindingSpec{
			PolicyName: policyName,
		},
	}
}

func testIfNeededMWC(cfgName, hookName, resource string) *admissionv1.MutatingWebhookConfiguration {
	return &admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{
			Name: cfgName,
			UID:  types.UID("uid-mwc-" + cfgName),
		},
		Webhooks: []admissionv1.MutatingWebhook{{
			Name:               hookName,
			ReinvocationPolicy: ptr.To(admissionv1.IfNeededReinvocationPolicy),
			Rules: []admissionv1.RuleWithOperations{{
				Operations: []admissionv1.OperationType{admissionv1.Create},
				Rule: admissionv1.Rule{
					APIGroups:   []string{""},
					APIVersions: []string{"v1"},
					Resources:   []string{resource},
				},
			}},
		}},
	}
}

func TestCELMAPReinvocationOverlapObserveOnly(t *testing.T) {
	celMAPReinvocationOverlapGauge.Reset()
	celMAPReinvocationBrokenGauge.Reset()
	t.Cleanup(func() {
		celMAPReinvocationOverlapGauge.Reset()
		celMAPReinvocationBrokenGauge.Reset()
	})
	t.Setenv("CEL_POLICY_MODE", "enforce")
	t.Setenv("CEL_POLICY_CRITICAL_NS_ENFORCE_ENABLED", "false")
	t.Setenv("CEL_POLICY_CIRCUIT_BREAKER_ENABLED", "false")

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	mapA := testReinvocMAP("map-a", admissionv1.IfNeededReinvocationPolicy, "pods", nil)
	mapB := testReinvocMAP("map-b", admissionv1.IfNeededReinvocationPolicy, "pods", nil)
	mapDisjoint := testReinvocMAP("map-cm", admissionv1.IfNeededReinvocationPolicy, "configmaps", nil)
	mapNever := testReinvocMAP("map-never", admissionv1.NeverReinvocationPolicy, "pods", nil)
	mwc := testIfNeededMWC("mwc-pod", "mutate-pod.example.com", "pods")
	costEvent := &corev1.Event{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "ev-map-a-cost"},
		Type:       corev1.EventTypeWarning,
		Reason:     "FailedAdmission",
		Message:    "CEL runtime cost budget exceeded during evaluation",
		InvolvedObject: corev1.ObjectReference{
			Kind: "MutatingAdmissionPolicy",
			Name: "map-a",
		},
		LastTimestamp: metav1.NewTime(now.Add(-2 * time.Minute)),
	}

	cs := fake.NewSimpleClientset(
		mapA, testReinvocMAPBinding("map-a"),
		mapB, testReinvocMAPBinding("map-b"),
		mapDisjoint, testReinvocMAPBinding("map-cm"),
		mapNever, testReinvocMAPBinding("map-never"),
		mwc, costEvent,
	)
	g := &guardstate.Guard{
		CS:                               cs,
		Queue:                            "admission-webhook-guard",
		Now:                              func() time.Time { return now },
		CELMAPReinvocationBreakerEnabled: false, // default observe-only
	}
	var s Sweeper
	if err := s.Sweep(t.Context(), g.TakeSnapshot(t.Context())); err != nil {
		t.Fatalf("Sweep: %v", err)
	}

	// Policy <-> Policy and Policy <-> MWC gauges emitted.
	if got := promtestutil.ToFloat64(celMAPReinvocationOverlapGauge.WithLabelValues("map-a", mapPeerKindPolicy, "map-b")); got != 1 {
		t.Fatalf("map-a <-> map-b overlap gauge = %v, want 1", got)
	}
	if got := promtestutil.ToFloat64(celMAPReinvocationOverlapGauge.WithLabelValues("map-a", mapPeerKindWebhook, "mwc-pod/mutate-pod.example.com")); got != 1 {
		t.Fatalf("map-a <-> mwc overlap gauge = %v, want 1", got)
	}
	if got := promtestutil.ToFloat64(celMAPReinvocationOverlapGauge.WithLabelValues("map-cm", mapPeerKindPolicy, "map-a")); got != 0 {
		t.Fatalf("disjoint map-cm must not report overlap, got %v", got)
	}
	if got := promtestutil.ToFloat64(celMAPReinvocationOverlapGauge.WithLabelValues("map-never", mapPeerKindPolicy, "map-a")); got != 0 {
		t.Fatalf("Never policy must not report overlap, got %v", got)
	}

	// Default observe-only must NOT mutate reinvocationPolicy even with active cost-budget event.
	gotA, err := cs.AdmissionregistrationV1().MutatingAdmissionPolicies().Get(t.Context(), "map-a", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if gotA.Spec.ReinvocationPolicy != admissionv1.IfNeededReinvocationPolicy {
		t.Fatalf("observe-only default mutated reinvocationPolicy to %q", gotA.Spec.ReinvocationPolicy)
	}
	if got := promtestutil.ToFloat64(celMAPReinvocationBrokenGauge.WithLabelValues("map-a")); got != 0 {
		t.Fatalf("observe-only must not set broken gauge, got %v", got)
	}

	// Warning Event emitted mentioning overlap and cost budget exhaustion.
	evs, err := cs.EventsV1().Events("default").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	foundCostNote := false
	for _, ev := range evs.Items {
		if ev.Reason == celMAPReinvocationOverlapEventReason && ev.Regarding.Name == "map-a" {
			if strings.Contains(ev.Note, "cost budget") {
				foundCostNote = true
			}
		}
	}
	if !foundCostNote {
		t.Fatalf("expected CELMAPReinvocationOverlap Warning Event for map-a with cost budget detail, got %+v", evs.Items)
	}
}

func TestCELMAPReinvocationBreakerTripProtectAndAutoRestore(t *testing.T) {
	celMAPReinvocationOverlapGauge.Reset()
	celMAPReinvocationBrokenGauge.Reset()
	t.Cleanup(func() {
		celMAPReinvocationOverlapGauge.Reset()
		celMAPReinvocationBrokenGauge.Reset()
	})
	t.Setenv("CEL_POLICY_MODE", "enforce")
	t.Setenv("CEL_POLICY_CRITICAL_NS_ENFORCE_ENABLED", "false")
	t.Setenv("CEL_POLICY_CIRCUIT_BREAKER_ENABLED", "false")

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	promActive := true
	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		q := r.FormValue("query")
		if promActive && strings.Contains(q, "apiserver_mutating_admission_policy_check_total") {
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"policy":"map-a"},"value":[1700000000,"0.5"]}]}}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
	}))
	defer promSrv.Close()

	mapA := testReinvocMAP("map-a", admissionv1.IfNeededReinvocationPolicy, "pods", nil)
	mapProtected := testReinvocMAP("map-protected", admissionv1.IfNeededReinvocationPolicy, "pods", map[string]string{
		kube.AnnoWebhookNeverFailOpen: "true",
	})
	mapAllowlisted := testReinvocMAP("disallow-privileged-containers", admissionv1.IfNeededReinvocationPolicy, "pods", nil)
	cs := fake.NewSimpleClientset(
		mapA, testReinvocMAPBinding("map-a"),
		mapProtected, testReinvocMAPBinding("map-protected"),
		mapAllowlisted, testReinvocMAPBinding("disallow-privileged-containers"),
	)

	g := &guardstate.Guard{
		CS:                               cs,
		Queue:                            "admission-webhook-guard",
		Now:                              func() time.Time { return now },
		PromEndpoint:                     promSrv.URL + "/api/v1/query",
		PromClient:                       promq.Client{HTTP: promSrv.Client(), Timeout: 5 * time.Second},
		CELMAPReinvocationBreakerEnabled: true,
	}
	var s Sweeper

	// Sweep 1: fault first observed — must wait for tripWindow before tripping!
	if err := s.Sweep(t.Context(), g.TakeSnapshot(t.Context())); err != nil {
		t.Fatalf("Sweep 1: %v", err)
	}
	gotA, _ := cs.AdmissionregistrationV1().MutatingAdmissionPolicies().Get(t.Context(), "map-a", metav1.GetOptions{})
	if gotA.Spec.ReinvocationPolicy != admissionv1.IfNeededReinvocationPolicy {
		t.Fatalf("map-a tripped prematurely before tripWindow: got %q", gotA.Spec.ReinvocationPolicy)
	}

	// Sweep 2 (past tripWindow): map-a overlaps map-protected/map-allowlisted AND PromQL reports cost/eval errors on map-a.
	// map-a must trip IfNeeded -> Never; protected & allowlisted policies must stay IfNeeded!
	now = now.Add(s.effTripWindow() + time.Minute)
	if err := s.Sweep(t.Context(), g.TakeSnapshot(t.Context())); err != nil {
		t.Fatalf("Sweep 2: %v", err)
	}
	gotA, _ = cs.AdmissionregistrationV1().MutatingAdmissionPolicies().Get(t.Context(), "map-a", metav1.GetOptions{})
	if gotA.Spec.ReinvocationPolicy != admissionv1.NeverReinvocationPolicy {
		t.Fatalf("map-a reinvocationPolicy = %q, want Never", gotA.Spec.ReinvocationPolicy)
	}
	if gotA.Annotations[kube.AnnoCircuitBrokenCELReinvocation] == "" {
		t.Fatal("expected AnnoCircuitBrokenCELReinvocation stamped on map-a")
	}
	if got := promtestutil.ToFloat64(celMAPReinvocationBrokenGauge.WithLabelValues("map-a")); got != 1 {
		t.Fatalf("broken gauge for map-a = %v, want 1", got)
	}

	for _, name := range []string{"map-protected", "disallow-privileged-containers"} {
		got, _ := cs.AdmissionregistrationV1().MutatingAdmissionPolicies().Get(t.Context(), name, metav1.GetOptions{})
		if got.Spec.ReinvocationPolicy != admissionv1.IfNeededReinvocationPolicy {
			t.Fatalf("protected policy %s was mutated to %q", name, got.Spec.ReinvocationPolicy)
		}
	}

	// Disable breaker knob and clear PromQL errors -> RestoreOnly parity must still
	// auto-restore map-a to IfNeeded after 2 consecutive clean sweeps!
	promActive = false
	g.CELMAPReinvocationBreakerEnabled = false

	// Clean sweep 1 (streak=1 < 2): still broken.
	now = now.Add(5 * time.Minute)
	if err := s.Sweep(t.Context(), g.TakeSnapshot(t.Context())); err != nil {
		t.Fatalf("Sweep 3: %v", err)
	}
	gotA, _ = cs.AdmissionregistrationV1().MutatingAdmissionPolicies().Get(t.Context(), "map-a", metav1.GetOptions{})
	if gotA.Spec.ReinvocationPolicy != admissionv1.NeverReinvocationPolicy {
		t.Fatalf("expected map-a to wait 2 clean sweeps before restoring, got %q", gotA.Spec.ReinvocationPolicy)
	}

	// Clean sweep 2 (streak=2): restores to IfNeeded and clears annotation + broken gauge.
	now = now.Add(5 * time.Minute)
	if err := s.Sweep(t.Context(), g.TakeSnapshot(t.Context())); err != nil {
		t.Fatalf("Sweep 4: %v", err)
	}
	gotA, _ = cs.AdmissionregistrationV1().MutatingAdmissionPolicies().Get(t.Context(), "map-a", metav1.GetOptions{})
	if gotA.Spec.ReinvocationPolicy != admissionv1.IfNeededReinvocationPolicy {
		t.Fatalf("expected map-a auto-restored to IfNeeded, got %q", gotA.Spec.ReinvocationPolicy)
	}
	if gotA.Annotations[kube.AnnoCircuitBrokenCELReinvocation] != "" {
		t.Fatalf("expected AnnoCircuitBrokenCELReinvocation cleared on restore, got %q", gotA.Annotations[kube.AnnoCircuitBrokenCELReinvocation])
	}
	if got := promtestutil.ToFloat64(celMAPReinvocationBrokenGauge.WithLabelValues("map-a")); got != 0 {
		t.Fatalf("expected broken gauge pruned after restore, got %v", got)
	}
}

func TestListCELErrorEventsSkipsSelfEmittedEvents(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	mkEv := func(name, kind, target, reason, msg, reportingCtrl, srcComp string) *corev1.Event {
		return &corev1.Event{
			ObjectMeta:          metav1.ObjectMeta{Namespace: "default", Name: name},
			Type:                corev1.EventTypeWarning,
			Reason:              reason,
			Message:             msg,
			ReportingController: reportingCtrl,
			Source:              corev1.EventSource{Component: srcComp},
			InvolvedObject:      corev1.ObjectReference{Kind: kind, Name: target},
			LastTimestamp:       metav1.NewTime(now.Add(-time.Minute)),
		}
	}
	cs := fake.NewSimpleClientset(
		mkEv("ev-self-rc", "MutatingAdmissionPolicy", "map-self-rc", "FailedAdmission", "CEL runtime cost budget exceeded", "node-automation-controller", ""),
		mkEv("ev-self-src", "ValidatingAdmissionPolicy", "vap-self-src", "FailedAdmission", "evaluation error", "", "node-automation-controller"),
		mkEv("ev-self-expr", "ValidatingAdmissionPolicy", "vap-self-expr", "CELPolicyExpressionError", "evaluation error", "other", "other"),
		mkEv("ev-self-reinvoc", "MutatingAdmissionPolicy", "map-self-reinvoc", celMAPReinvocationOverlapEventReason, "CEL runtime cost budget exhaustion observed", "other", "other"),
		mkEv("ev-real-apiserver", "MutatingAdmissionPolicy", "map-real", "FailedAdmission", "CEL runtime cost budget exceeded", "kube-apiserver", "apiserver"),
	)
	g := &guardstate.Guard{CS: cs, Now: func() time.Time { return now }}
	got, unv, err := listCELErrorEvents(t.Context(), g, now)
	if err != nil || unv {
		t.Fatalf("listCELErrorEvents = (%v, %v, %v)", got, unv, err)
	}
	if len(got) != 1 || !got[KindMutatingPolicy+"/map-real"] {
		t.Fatalf("listCELErrorEvents = %v, want only map-real", got)
	}
}

func TestCELMAPReinvocationUnboundIgnoredAndBrokenAutoRestored(t *testing.T) {
	celMAPReinvocationOverlapGauge.Reset()
	celMAPReinvocationBrokenGauge.Reset()
	t.Cleanup(func() {
		celMAPReinvocationOverlapGauge.Reset()
		celMAPReinvocationBrokenGauge.Reset()
	})
	t.Setenv("CEL_POLICY_MODE", "enforce")
	t.Setenv("CEL_POLICY_CRITICAL_NS_ENFORCE_ENABLED", "false")
	t.Setenv("CEL_POLICY_CIRCUIT_BREAKER_ENABLED", "false")

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	unboundA := testReinvocMAP("map-unbound-a", admissionv1.IfNeededReinvocationPolicy, "pods", nil)
	unboundB := testReinvocMAP("map-unbound-b", admissionv1.IfNeededReinvocationPolicy, "pods", nil)
	brokenUnbound := testReinvocMAP("map-broken-unbound", admissionv1.NeverReinvocationPolicy, "pods", map[string]string{
		kube.AnnoCircuitBrokenCELReinvocation: "tripped",
	})
	cs := fake.NewSimpleClientset(unboundA, unboundB, brokenUnbound)
	g := &guardstate.Guard{
		CS:                               cs,
		Queue:                            "admission-webhook-guard",
		Now:                              func() time.Time { return now },
		CELMAPReinvocationBreakerEnabled: true,
	}
	var s Sweeper
	// Sweep 1: unbound policies emit no overlap; brokenUnbound enters recovery streak=1.
	if err := s.Sweep(t.Context(), g.TakeSnapshot(t.Context())); err != nil {
		t.Fatalf("Sweep 1: %v", err)
	}
	if got := promtestutil.ToFloat64(celMAPReinvocationOverlapGauge.WithLabelValues("map-unbound-a", mapPeerKindPolicy, "map-unbound-b")); got != 0 {
		t.Fatalf("unbound MAP overlap gauge = %v, want 0", got)
	}
	// Sweep 2: brokenUnbound reaches streak=2 and auto-restores to IfNeeded.
	now = now.Add(5 * time.Minute)
	if err := s.Sweep(t.Context(), g.TakeSnapshot(t.Context())); err != nil {
		t.Fatalf("Sweep 2: %v", err)
	}
	gotBroken, err := cs.AdmissionregistrationV1().MutatingAdmissionPolicies().Get(t.Context(), "map-broken-unbound", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if gotBroken.Spec.ReinvocationPolicy != admissionv1.IfNeededReinvocationPolicy {
		t.Fatalf("brokenUnbound reinvocationPolicy = %q, want IfNeeded (auto-restored)", gotBroken.Spec.ReinvocationPolicy)
	}
}

func TestCELMAPReinvocationUnverifiablePreservesTripTimer(t *testing.T) {
	celMAPReinvocationOverlapGauge.Reset()
	celMAPReinvocationBrokenGauge.Reset()
	t.Cleanup(func() {
		celMAPReinvocationOverlapGauge.Reset()
		celMAPReinvocationBrokenGauge.Reset()
	})
	t.Setenv("CEL_POLICY_MODE", "enforce")
	t.Setenv("CEL_POLICY_CRITICAL_NS_ENFORCE_ENABLED", "false")
	t.Setenv("CEL_POLICY_CIRCUIT_BREAKER_ENABLED", "false")

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	promFail := false
	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if promFail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.FormValue("query"), "apiserver_mutating_admission_policy_check_total") {
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"policy":"map-a"},"value":[1700000000,"0.5"]}]}}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
	}))
	defer promSrv.Close()

	mapA := testReinvocMAP("map-a", admissionv1.IfNeededReinvocationPolicy, "pods", nil)
	mapB := testReinvocMAP("map-b", admissionv1.IfNeededReinvocationPolicy, "pods", map[string]string{
		kube.AnnoWebhookNeverFailOpen: "true",
	})
	cs := fake.NewSimpleClientset(mapA, testReinvocMAPBinding("map-a"), mapB, testReinvocMAPBinding("map-b"))
	g := &guardstate.Guard{
		CS:                               cs,
		Queue:                            "admission-webhook-guard",
		Now:                              func() time.Time { return now },
		PromEndpoint:                     promSrv.URL + "/api/v1/query",
		PromClient:                       promq.Client{HTTP: promSrv.Client(), Timeout: 5 * time.Second},
		CELMAPReinvocationBreakerEnabled: true,
	}
	var s Sweeper

	// Sweep 1 at T0: fault first observed, trip timer starts.
	if err := s.Sweep(t.Context(), g.TakeSnapshot(t.Context())); err != nil {
		t.Fatalf("Sweep 1: %v", err)
	}
	// Sweep 2 at T+3m: PromQL transiently fails (unverifiable) -> must NOT wipe timer.
	promFail = true
	now = now.Add(3 * time.Minute)
	_ = s.Sweep(t.Context(), g.TakeSnapshot(t.Context()))

	// Sweep 3 at T+6m (>5m from T0, <5m from T+6m): PromQL recovers -> must trip immediately
	// using the preserved T0 timer rather than restarting from T+6m!
	promFail = false
	now = now.Add(3 * time.Minute)
	if err := s.Sweep(t.Context(), g.TakeSnapshot(t.Context())); err != nil {
		t.Fatalf("Sweep 3: %v", err)
	}
	gotA, _ := cs.AdmissionregistrationV1().MutatingAdmissionPolicies().Get(t.Context(), "map-a", metav1.GetOptions{})
	if gotA.Spec.ReinvocationPolicy != admissionv1.NeverReinvocationPolicy {
		t.Fatalf("expected preserved trip timer to fire after transient PromQL flap, got %q", gotA.Spec.ReinvocationPolicy)
	}
}
