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
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"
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
	s, g, now := newTestSweeperAndGuard(t, cs)

	// Sweep 1: both dangling bindings gauged = 1, valid = 0, Warning Events emitted.
	if err := s.Sweep(ctx, makeSnap(ctx, g)); err != nil {
		t.Fatalf("Sweep 1: %v", err)
	}
	if got := ptestutil.ToFloat64(celPolicyBindingDangling.WithLabelValues(KindValidatingPolicy, "vapb-valid", "vap-live")); got != 0 {
		t.Fatalf("valid binding dangling gauge = %v, want 0", got)
	}
	if got := ptestutil.ToFloat64(celPolicyBindingDangling.WithLabelValues(KindValidatingPolicy, "vapb-dangling", "missing-vap")); got != 1 {
		t.Fatalf("dangling VAPB gauge = %v, want 1", got)
	}
	if got := ptestutil.ToFloat64(celPolicyBindingDangling.WithLabelValues(KindMutatingPolicy, "mapb-dangling", "missing-map")); got != 1 {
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
	if danglingSeriesPresent(celPolicyBindingDangling, KindValidatingPolicy, "vapb-dangling", "missing-vap") {
		t.Fatalf("expected dangling VAPB gauge series pruned")
	}
	if danglingSeriesPresent(celPolicyBindingDangling, KindMutatingPolicy, "mapb-dangling", "missing-map") {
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
	if got := ptestutil.ToFloat64(celPolicyBindingDangling.WithLabelValues(KindValidatingPolicy, "vapb-dangling", "missing-vap")); got != 1 {
		t.Fatalf("expected 403 to carry forward gauge=1, got %v", got)
	}

	// Simulate 404 (API absent) -> prune gauge.
	forbidden = false
	notFound = true
	*now = now.Add(5 * time.Minute)
	if err := s.Sweep(ctx, makeSnap(ctx, g)); err != nil {
		t.Fatalf("Sweep on 404: %v", err)
	}
	if danglingSeriesPresent(celPolicyBindingDangling, KindValidatingPolicy, "vapb-dangling", "missing-vap") {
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
	if got := ptestutil.ToFloat64(celPolicyExpressionError.WithLabelValues(KindValidatingPolicy, "vap-runtime-err", "promql")); got != 1 {
		t.Fatalf("promql error gauge = %v, want 1", got)
	}
	if got := ptestutil.ToFloat64(celPolicyExpressionError.WithLabelValues(KindValidatingPolicy, "vap-type-warn", "typechecking")); got != 1 {
		t.Fatalf("typechecking warning gauge = %v, want 1", got)
	}
	evs, _ := cs.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if len(evs.Items) != 2 {
		t.Fatalf("CELPolicyExpressionError events = %d, want 2", len(evs.Items))
	}
}
