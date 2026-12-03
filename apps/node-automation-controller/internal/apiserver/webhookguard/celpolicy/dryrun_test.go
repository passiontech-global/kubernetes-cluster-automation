// dryrun_test.go — regression coverage for dry-run / self-heal enforcement in celpolicy.
package celpolicy

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

func TestCELPolicyDryRunSuppressesCriticalNSAndCircuitBreaker(t *testing.T) {
	vap := &admissionv1.ValidatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "deny-all"},
		Spec: admissionv1.ValidatingAdmissionPolicySpec{
			FailurePolicy: ptr.To(admissionv1.Fail),
			MatchConstraints: &admissionv1.MatchResources{
				ResourceRules: []admissionv1.NamedRuleWithOperations{{
					RuleWithOperations: admissionv1.RuleWithOperations{
						Rule: admissionv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"}},
					},
				}},
			},
		},
	}
	cs := fake.NewSimpleClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system"}}, vap)
	s, g, now := newTestSweeperAndGuard(t, cs)
	var patches atomic.Int32
	cs.PrependReactor("patch", "*", func(ktesting.Action) (bool, runtime.Object, error) {
		patches.Add(1)
		return false, nil, nil
	})

	heal.ConfigureDryRun(false, map[string]bool{"webhook-guard": true})
	heal.ConfigureBudget(1, time.Minute)
	t.Cleanup(func() {
		heal.ConfigureDryRun(false, nil)
		heal.ConfigureBudget(0, 0)
	})

	dctx := heal.WithModule(t.Context(), "webhook-guard")
	snap := makeSnap(dctx, g)
	if err := s.Sweep(dctx, snap); err != nil {
		t.Fatalf("dry-run Sweep: %v", err)
	}
	census := loadValidatingPolicies(dctx, g)
	if len(census.policies) != 1 {
		t.Fatalf("expected 1 validating policy, got %d", len(census.policies))
	}
	pv := census.policies[0]
	tripped, _, err := s.tripPolicy(dctx, snap, &pv, "param-missing", *now)
	if err != nil || tripped {
		t.Fatalf("tripPolicy under dry-run = (%v,%v), want (false,nil)", tripped, err)
	}
	if patches.Load() != 0 {
		t.Fatalf("expected 0 CEL policy patches under dry-run, got %d", patches.Load())
	}

	// Budget must have been refunded after dry-run suppressions: disabling dry-run lets tripPolicy execute!
	heal.ConfigureDryRun(false, nil)
	tripped, _, err = s.tripPolicy(t.Context(), snap, &pv, "param-missing", *now)
	if err != nil || !tripped {
		t.Fatalf("tripPolicy live after dry-run refund = (%v,%v), want (true,nil)", tripped, err)
	}
}

func TestCELCircuitBreaker404DoesNotDoubleRefundBudget(t *testing.T) {
	vap := &admissionv1.ValidatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "deny-all"},
		Spec:       admissionv1.ValidatingAdmissionPolicySpec{FailurePolicy: ptr.To(admissionv1.Fail)},
	}
	cs := fake.NewSimpleClientset(vap)
	s, g, now := newTestSweeperAndGuard(t, cs)
	cs.PrependReactor("patch", "*", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "admissionregistration.k8s.io", Resource: "validatingadmissionpolicies"}, "deny-all")
	})

	for _, name := range []string{"tripPolicyWithFlux_404", "restorePolicy_404"} {
		t.Run(name, func(t *testing.T) {
			heal.ConfigureBudget(2, time.Hour)
			t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

			dctx := heal.WithModule(t.Context(), "webhook-guard")
			snap := makeSnap(dctx, g)

			// Consume 1 sibling grant at the exact same `now`.
			ok, unverifiable := heal.Allowed(dctx, logr.Discard(), heal.GateOpts{Verdict: nil, CS: cs, Dyn: g.Dyn, Key: "sibling-grant", Now: *now})
			if !ok || unverifiable {
				t.Fatalf("sibling grant failed: (%v,%v)", ok, unverifiable)
			}

			census := loadValidatingPolicies(dctx, g)
			pv := census.policies[0]
			if name == "tripPolicyWithFlux_404" {
				_, vanished, err := s.tripPolicyWithFlux(dctx, snap, &pv, "param-missing", "", "", *now)
				if err != nil || !vanished {
					t.Fatalf("tripPolicyWithFlux 404 = (vanished=%v, err=%v), want (true, nil)", vanished, err)
				}
			} else {
				_, vanished, err := s.restorePolicy(dctx, snap, &pv, *now)
				if err != nil || !vanished {
					t.Fatalf("restorePolicy 404 = (vanished=%v, err=%v), want (true, nil)", vanished, err)
				}
			}

			// Exactly 1 grant must remain free (max=2 minus sibling=1); a double-refund would have popped sibling's grant and allowed 2 more.
			ok1, _ := heal.Allowed(dctx, logr.Discard(), heal.GateOpts{Verdict: nil, CS: cs, Dyn: g.Dyn, Key: "probe-1", Now: *now})
			ok2, _ := heal.Allowed(dctx, logr.Discard(), heal.GateOpts{Verdict: nil, CS: cs, Dyn: g.Dyn, Key: "probe-2", Now: *now})
			if !ok1 || ok2 {
				t.Fatalf("budget grants after 404: ok1=%v ok2=%v, want ok1=true ok2=false (double refund popped sibling grant)", ok1, ok2)
			}
		})
	}
}

func TestCELCriticalNS404DoesNotDoubleRefundBudget(t *testing.T) {
	vap := &admissionv1.ValidatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "deny-all"},
		Spec: admissionv1.ValidatingAdmissionPolicySpec{
			FailurePolicy: ptr.To(admissionv1.Fail),
			MatchConstraints: &admissionv1.MatchResources{
				ResourceRules: []admissionv1.NamedRuleWithOperations{{
					RuleWithOperations: admissionv1.RuleWithOperations{
						Rule: admissionv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"}},
					},
				}},
			},
		},
	}
	cs := fake.NewSimpleClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "kube-system"}}, vap)
	s, g, now := newTestSweeperAndGuard(t, cs)
	cs.PrependReactor("patch", "*", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "admissionregistration.k8s.io", Resource: "validatingadmissionpolicies"}, "deny-all")
	})

	t.Setenv("CEL_POLICY_CRITICAL_NS_ENFORCE_ENABLED", "true")
	heal.ConfigureBudget(2, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

	dctx := heal.WithModule(t.Context(), "webhook-guard")
	snap := makeSnap(dctx, g)
	ok, unverifiable := heal.Allowed(dctx, logr.Discard(), heal.GateOpts{Verdict: nil, CS: cs, Dyn: g.Dyn, Key: "sibling-grant", Now: *now})
	if !ok || unverifiable {
		t.Fatalf("sibling grant failed: (%v,%v)", ok, unverifiable)
	}

	census := loadValidatingPolicies(dctx, g)
	s.sweepCriticalNS(dctx, snap, []*kindCensus{&census})

	ok1, _ := heal.Allowed(dctx, logr.Discard(), heal.GateOpts{Verdict: nil, CS: cs, Dyn: g.Dyn, Key: "probe-1", Now: *now})
	ok2, _ := heal.Allowed(dctx, logr.Discard(), heal.GateOpts{Verdict: nil, CS: cs, Dyn: g.Dyn, Key: "probe-2", Now: *now})
	if !ok1 || ok2 {
		t.Fatalf("budget grants after criticalNS 404: ok1=%v ok2=%v, want ok1=true ok2=false (double refund popped sibling grant)", ok1, ok2)
	}
}
