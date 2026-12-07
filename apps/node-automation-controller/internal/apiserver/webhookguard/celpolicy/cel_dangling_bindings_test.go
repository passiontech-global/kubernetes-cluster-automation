package celpolicy

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	admissionv1alpha1 "k8s.io/api/admissionregistration/v1alpha1"
	admissionv1beta1 "k8s.io/api/admissionregistration/v1beta1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestCELPolicyDanglingBindingsDetectionAndEventDedup(t *testing.T) {
	vapLive := testVAP("vap-live", ptr.To(admissionv1.Fail), critNSExcludedSelector())
	vapbValid := &admissionv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "vapb-valid", UID: "uid-vapb-valid"},
		Spec:       admissionv1.ValidatingAdmissionPolicyBindingSpec{PolicyName: "vap-live"},
	}
	vapbDangling := &admissionv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "vapb-dangling", UID: "uid-vapb-dangling"},
		Spec:       admissionv1.ValidatingAdmissionPolicyBindingSpec{PolicyName: "missing-vap"},
	}
	mapbDangling := &admissionv1.MutatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "mapb-dangling", UID: "uid-mapb-dangling"},
		Spec:       admissionv1.MutatingAdmissionPolicyBindingSpec{PolicyName: "missing-map"},
	}

	cs := fake.NewSimpleClientset(vapLive, vapbValid, vapbDangling, mapbDangling)
	testutil.EmulateEventsV1Validation(cs)
	s, g, now := newTestSweeperAndGuard(t, cs)

	// Sweep 1: both dangling bindings gauged = 1, valid = 0, Warning Events emitted.
	if err := s.Sweep(ctx, makeSnap(ctx, g)); err != nil {
		t.Fatalf("Sweep 1: %v", err)
	}
	if got := ptestutil.ToFloat64(metrics.CELPolicyBindingDangling.WithLabelValues(KindValidatingPolicy, "vapb-valid", "vap-live")); got != 0 {
		t.Fatalf("valid binding dangling gauge = %v, want 0", got)
	}
	if got := ptestutil.ToFloat64(metrics.CELPolicyBindingDangling.WithLabelValues(KindValidatingPolicy, "vapb-dangling", "missing-vap")); got != 1 {
		t.Fatalf("dangling VAPB gauge = %v, want 1", got)
	}
	if got := ptestutil.ToFloat64(metrics.CELPolicyBindingDangling.WithLabelValues(KindMutatingPolicy, "mapb-dangling", "missing-map")); got != 1 {
		t.Fatalf("dangling MAPB gauge = %v, want 1", got)
	}
	evs, _ := cs.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if len(evs.Items) != 2 {
		t.Fatalf("Warning Events = %d, want 2", len(evs.Items))
	}

	// Sweep 2 within 1h -> deduped (still 2 events).
	*now = now.Add(20 * time.Minute)
	if err := s.Sweep(ctx, makeSnap(ctx, g)); err != nil {
		t.Fatalf("Sweep 2: %v", err)
	}
	evs, _ = cs.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if len(evs.Items) != 2 {
		t.Fatalf("expected event dedup within 1h cooldown, got %d events", len(evs.Items))
	}

	// Sweep 3 after >1h -> re-emits Warning Events.
	*now = now.Add(45 * time.Minute)
	if err := s.Sweep(ctx, makeSnap(ctx, g)); err != nil {
		t.Fatalf("Sweep 3: %v", err)
	}
	evs, _ = cs.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if len(evs.Items) != 4 {
		t.Fatalf("expected events after 1h cooldown, got %d", len(evs.Items))
	}

	// Target policies appear -> dangling gauges pruned to 0!
	if _, err := cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Create(ctx, testVAP("missing-vap", ptr.To(admissionv1.Fail), critNSExcludedSelector()), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.AdmissionregistrationV1().MutatingAdmissionPolicies().Create(ctx, testMAP("missing-map", ptr.To(admissionv1.Fail), critNSExcludedSelector()), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(15 * time.Minute)
	if err := s.Sweep(ctx, makeSnap(ctx, g)); err != nil {
		t.Fatalf("Sweep 4: %v", err)
	}
	if danglingSeriesPresent(metrics.CELPolicyBindingDangling, KindValidatingPolicy, "vapb-dangling", "missing-vap") {
		t.Fatalf("expected dangling VAPB gauge series pruned")
	}
	if danglingSeriesPresent(metrics.CELPolicyBindingDangling, KindMutatingPolicy, "mapb-dangling", "missing-map") {
		t.Fatalf("expected dangling MAPB gauge series pruned")
	}
}

func danglingSeriesPresent(vec *prometheus.GaugeVec, kind, binding, policy string) bool {
	return vec.DeleteLabelValues(kind, binding, policy)
}

func TestCELPolicyDanglingCarryForward403AndPrune404(t *testing.T) {
	vapb := &admissionv1.ValidatingAdmissionPolicyBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "vapb-dangling"},
		Spec:       admissionv1.ValidatingAdmissionPolicyBindingSpec{PolicyName: "missing-vap"},
	}
	cs := fake.NewSimpleClientset(vapb)
	s, g, now := newTestSweeperAndGuard(t, cs)

	if err := s.Sweep(ctx, makeSnap(ctx, g)); err != nil {
		t.Fatal(err)
	}

	// Simulate transient 403 on ValidatingAdmissionPolicyBindings -> carry forward gauge.
	forbidden := false
	notFound := false
	cs.PrependReactor("list", "validatingadmissionpolicybindings", func(ktesting.Action) (bool, runtime.Object, error) {
		if forbidden {
			return true, nil, apierrors.NewForbidden(admissionv1.Resource("validatingadmissionpolicybindings"), "", errors.New("rbac"))
		}
		if notFound {
			return true, nil, apierrors.NewNotFound(admissionv1.Resource("validatingadmissionpolicybindings"), "")
		}
		return false, nil, nil
	})
	forbidden = true
	*now = now.Add(5 * time.Minute)
	if err := s.Sweep(ctx, makeSnap(ctx, g)); err != nil {
		t.Fatalf("Sweep on 403: %v", err)
	}
	if got := ptestutil.ToFloat64(metrics.CELPolicyBindingDangling.WithLabelValues(KindValidatingPolicy, "vapb-dangling", "missing-vap")); got != 1 {
		t.Fatalf("expected 403 to carry forward gauge=1, got %v", got)
	}

	// Simulate 404 (API absent) -> prune gauge.
	forbidden = false
	notFound = true
	*now = now.Add(5 * time.Minute)
	if err := s.Sweep(ctx, makeSnap(ctx, g)); err != nil {
		t.Fatalf("Sweep on 404: %v", err)
	}
	if danglingSeriesPresent(metrics.CELPolicyBindingDangling, KindValidatingPolicy, "vapb-dangling", "missing-vap") {
		t.Fatalf("expected 404 absent to prune gauge series")
	}
}

func TestCELPolicyExpressionErrorsPromQLAndTypeChecking(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.FormValue("query"), "apiserver_validating_admission_policy_check_total") {
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"policy":"vap-runtime-err"},"value":[1700000000,"0.5"]}]}}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
	}))
	defer srv.Close()

	vapRuntime := testVAP("vap-runtime-err", ptr.To(admissionv1.Fail), critNSExcludedSelector())
	vapTypeWarn := testVAP("vap-type-warn", ptr.To(admissionv1.Fail), critNSExcludedSelector())
	vapTypeWarn.Status.TypeChecking = &admissionv1.TypeChecking{
		ExpressionWarnings: []admissionv1.ExpressionWarning{{
			FieldRef: "spec.validations[0].expression",
			Warning:  "type mismatch warning",
		}},
	}
	cs := fake.NewSimpleClientset(vapRuntime, vapTypeWarn)
	s, g, _ := newTestSweeperAndGuard(t, cs)
	t.Setenv("CEL_POLICY_CIRCUIT_BREAKER_ENABLED", "false") // detection must still run even when breaker trip is off
	g.PromEndpoint = srv.URL + "/api/v1/query"

	if err := s.Sweep(ctx, makeSnap(ctx, g)); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if got := ptestutil.ToFloat64(metrics.CELPolicyExpressionError.WithLabelValues(KindValidatingPolicy, "vap-runtime-err", "promql")); got != 1 {
		t.Fatalf("promql error gauge = %v, want 1", got)
	}
	if got := ptestutil.ToFloat64(metrics.CELPolicyExpressionError.WithLabelValues(KindValidatingPolicy, "vap-type-warn", "typechecking")); got != 1 {
		t.Fatalf("typechecking warning gauge = %v, want 1", got)
	}
	evs, _ := cs.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if len(evs.Items) != 2 {
		t.Fatalf("CELPolicyExpressionError events = %d, want 2", len(evs.Items))
	}
}

func TestMutatingAdmissionPolicyFallbackV1Beta1AndV1Alpha1(t *testing.T) {
	t.Cleanup(func() {
		metrics.CELPolicyBindingDangling.Reset()
		metrics.CELPolicyExpressionError.Reset()
	})

	t.Run("falls back v1 -> v1beta1 and stamps v1beta1 in Events", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.FormValue("query"), "apiserver_mutating_admission_policy_check_total") {
				_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"policy":"map-beta"},"value":[1700000000,"0.5"]}]}}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
		}))
		defer srv.Close()

		mapBeta := &admissionv1beta1.MutatingAdmissionPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "map-beta", UID: "u-map-beta"},
			Spec: admissionv1beta1.MutatingAdmissionPolicySpec{
				FailurePolicy: ptr.To(admissionv1beta1.Fail),
				MatchConstraints: &admissionv1beta1.MatchResources{
					ResourceRules: []admissionv1beta1.NamedRuleWithOperations{{
						RuleWithOperations: admissionv1beta1.RuleWithOperations{
							Operations: []admissionv1beta1.OperationType{admissionv1beta1.Create},
							Rule: admissionv1beta1.Rule{
								APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"},
							},
						},
					}},
				},
			},
		}
		mapbBetaDangling := &admissionv1beta1.MutatingAdmissionPolicyBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "mapb-beta-dangling", UID: "u-mapb-beta"},
			Spec:       admissionv1beta1.MutatingAdmissionPolicyBindingSpec{PolicyName: "missing-beta-map"},
		}
		cs := fake.NewSimpleClientset(mapBeta, mapbBetaDangling)
		cs.PrependReactor("list", "*", func(a ktesting.Action) (bool, runtime.Object, error) {
			res := a.GetResource()
			if res.Group == "admissionregistration.k8s.io" && res.Version == "v1" &&
				(res.Resource == "mutatingadmissionpolicies" || res.Resource == "mutatingadmissionpolicybindings") {
				return true, nil, &meta.NoResourceMatchError{PartialResource: res}
			}
			return false, nil, nil
		})

		s, g, _ := newTestSweeperAndGuard(t, cs)
		g.PromEndpoint = srv.URL + "/api/v1/query"
		if err := s.Sweep(ctx, makeSnap(ctx, g)); err != nil {
			t.Fatalf("Sweep v1beta1: %v", err)
		}

		// Critical-NS patch ran against v1beta1.
		got, err := cs.AdmissionregistrationV1beta1().MutatingAdmissionPolicies().Get(ctx, "map-beta", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if got.Spec.MatchConstraints == nil || got.Spec.MatchConstraints.NamespaceSelector == nil ||
			len(got.Spec.MatchConstraints.NamespaceSelector.MatchExpressions) == 0 {
			t.Fatalf("expected critical-NS NotIn selector patched on v1beta1 MAP, got %+v", got.Spec.MatchConstraints)
		}
		if _, ok := guardstate.CriticalNSMatcher(makeSnap(ctx, g)); ok {
			// Verify converted selector satisfies critical-NS exclusion.
			converted := convertViaJSON[admissionv1beta1.MatchResources, admissionv1.MatchResources](got.Spec.MatchConstraints)
			if m, _ := guardstate.CriticalNSMatcher(makeSnap(ctx, g)); m(converted.NamespaceSelector) {
				t.Fatalf("v1beta1 MAP still matches critical NS: %+v", converted.NamespaceSelector)
			}
		}

		// Dangling binding + CEL expression error gauges populated.
		if v := ptestutil.ToFloat64(metrics.CELPolicyBindingDangling.WithLabelValues(KindMutatingPolicy, "mapb-beta-dangling", "missing-beta-map")); v != 1 {
			t.Fatalf("v1beta1 dangling MAPB gauge = %v, want 1", v)
		}
		if v := ptestutil.ToFloat64(metrics.CELPolicyExpressionError.WithLabelValues(KindMutatingPolicy, "map-beta", "promql")); v != 1 {
			t.Fatalf("v1beta1 expression error gauge = %v, want 1", v)
		}

		// Events stamp matched apiVersion admissionregistration.k8s.io/v1beta1.
		evs, _ := cs.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
		if len(evs.Items) != 2 {
			t.Fatalf("expected 2 Warning events, got %d", len(evs.Items))
		}
		for _, ev := range evs.Items {
			if ev.Regarding.APIVersion != "admissionregistration.k8s.io/v1beta1" {
				t.Fatalf("Event %s Regarding.APIVersion = %q, want admissionregistration.k8s.io/v1beta1",
					ev.Reason, ev.Regarding.APIVersion)
			}
		}
	})

	t.Run("falls back v1 -> v1beta1 -> v1alpha1 and stamps v1alpha1 in Events", func(t *testing.T) {
		mapAlpha := &admissionv1alpha1.MutatingAdmissionPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "map-alpha", UID: "u-map-alpha"},
			Spec: admissionv1alpha1.MutatingAdmissionPolicySpec{
				FailurePolicy: ptr.To(admissionv1alpha1.Fail),
				MatchConstraints: &admissionv1alpha1.MatchResources{
					ResourceRules: []admissionv1alpha1.NamedRuleWithOperations{{
						RuleWithOperations: admissionv1alpha1.RuleWithOperations{
							Operations: []admissionv1alpha1.OperationType{admissionv1alpha1.Create},
							Rule: admissionv1alpha1.Rule{
								APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"},
							},
						},
					}},
				},
			},
		}
		mapbAlphaDangling := &admissionv1alpha1.MutatingAdmissionPolicyBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "mapb-alpha-dangling", UID: "u-mapb-alpha"},
			Spec:       admissionv1alpha1.MutatingAdmissionPolicyBindingSpec{PolicyName: "missing-alpha-map"},
		}
		cs := fake.NewSimpleClientset(mapAlpha, mapbAlphaDangling)
		cs.PrependReactor("list", "*", func(a ktesting.Action) (bool, runtime.Object, error) {
			res := a.GetResource()
			if res.Group == "admissionregistration.k8s.io" && (res.Version == "v1" || res.Version == "v1beta1") &&
				(res.Resource == "mutatingadmissionpolicies" || res.Resource == "mutatingadmissionpolicybindings") {
				return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: res.Group, Resource: res.Resource}, "")
			}
			return false, nil, nil
		})

		s, g, _ := newTestSweeperAndGuard(t, cs)
		if err := s.Sweep(ctx, makeSnap(ctx, g)); err != nil {
			t.Fatalf("Sweep v1alpha1: %v", err)
		}

		got, err := cs.AdmissionregistrationV1alpha1().MutatingAdmissionPolicies().Get(ctx, "map-alpha", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if got.Spec.MatchConstraints == nil || got.Spec.MatchConstraints.NamespaceSelector == nil ||
			len(got.Spec.MatchConstraints.NamespaceSelector.MatchExpressions) == 0 {
			t.Fatalf("expected critical-NS NotIn selector patched on v1alpha1 MAP, got %+v", got.Spec.MatchConstraints)
		}
		if v := ptestutil.ToFloat64(metrics.CELPolicyBindingDangling.WithLabelValues(KindMutatingPolicy, "mapb-alpha-dangling", "missing-alpha-map")); v != 1 {
			t.Fatalf("v1alpha1 dangling MAPB gauge = %v, want 1", v)
		}
		evs, _ := cs.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
		if len(evs.Items) != 1 || evs.Items[0].Regarding.APIVersion != "admissionregistration.k8s.io/v1alpha1" {
			t.Fatalf("expected 1 Event with APIVersion admissionregistration.k8s.io/v1alpha1, got %+v", evs.Items)
		}
	})
}
