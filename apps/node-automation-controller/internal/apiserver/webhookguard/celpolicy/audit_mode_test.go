package celpolicy

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

func TestAuditModePerformsZeroMutations(t *testing.T) {
	t.Setenv("CEL_POLICY_MODE", "audit")
	t.Setenv("CEL_POLICY_CRITICAL_NS_ENFORCE_ENABLED", "true")
	t.Setenv("CEL_POLICY_CIRCUIT_BREAKER_ENABLED", "true")

	if !AuditOnly() {
		t.Fatal("expected AuditOnly() == true")
	}
	if CriticalNSEnforceEnabled() || CircuitBreakerEnabled() {
		t.Fatal("expected enforce/breaker gates disabled in audit mode")
	}

	vap := &admissionv1.ValidatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "vap-broken",
			Annotations: map[string]string{kube.AnnoCircuitBrokenCELPolicy: "2026-12-27T00:00:00Z missing_param_ref"},
		},
		Spec: admissionv1.ValidatingAdmissionPolicySpec{
			FailurePolicy: ptr.To(admissionv1.Ignore),
			MatchConstraints: &admissionv1.MatchResources{
				ResourceRules: []admissionv1.NamedRuleWithOperations{{
					RuleWithOperations: admissionv1.RuleWithOperations{
						Operations: []admissionv1.OperationType{admissionv1.Create},
						Rule:       admissionv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"}},
					},
				}},
			},
		},
	}
	vapExposed := &admissionv1.ValidatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "vap-crit-exposed"},
		Spec: admissionv1.ValidatingAdmissionPolicySpec{
			FailurePolicy: ptr.To(admissionv1.Fail),
			MatchConstraints: &admissionv1.MatchResources{
				ResourceRules: []admissionv1.NamedRuleWithOperations{{
					RuleWithOperations: admissionv1.RuleWithOperations{
						Operations: []admissionv1.OperationType{admissionv1.Create},
						Rule:       admissionv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"}},
					},
				}},
			},
		},
	}

	cs := fake.NewSimpleClientset(vap, vapExposed)
	g := &guardstate.Guard{
		CS:    cs,
		Queue: "test-cel-audit",
		Now:   func() time.Time { return time.Date(2026, 12, 27, 1, 0, 0, 0, time.UTC) },
	}
	snap := &guardstate.Snapshot{G: g}
	metrics.CELPolicyAuditViolation.Reset()

	var sw Sweeper
	sw.recoverCycles = 1
	if err := sw.Sweep(context.Background(), snap); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if err := sw.Sweep(context.Background(), snap); err != nil {
		t.Fatalf("Sweep 2: %v", err)
	}
	for _, a := range cs.Actions() {
		if a.GetVerb() == "patch" || a.GetVerb() == "update" || a.GetVerb() == "delete" {
			t.Fatalf("unexpected mutating action in CEL_POLICY_MODE=audit: %s %s", a.GetVerb(), a.GetResource().Resource)
		}
	}
}

func TestDryRunAuditorModeEmitsCELPolicyAuditViolationWithoutEnvVar(t *testing.T) {
	// Simulate -mode=auditor forced dry-run with default CEL_POLICY_MODE=enforce.
	t.Setenv("CEL_POLICY_MODE", "")
	t.Setenv("CEL_POLICY_CRITICAL_NS_ENFORCE_ENABLED", "true")
	t.Setenv("CEL_POLICY_CIRCUIT_BREAKER_ENABLED", "true")

	pol := heal.NewPolicy()
	pol.ConfigureDryRun(true, nil)
	ctx := heal.WithPolicy(context.Background(), pol)

	vapExposed := &admissionv1.ValidatingAdmissionPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "vap-crit-auditor"},
		Spec: admissionv1.ValidatingAdmissionPolicySpec{
			FailurePolicy: ptr.To(admissionv1.Fail),
			MatchConstraints: &admissionv1.MatchResources{
				ResourceRules: []admissionv1.NamedRuleWithOperations{{
					RuleWithOperations: admissionv1.RuleWithOperations{
						Operations: []admissionv1.OperationType{admissionv1.Create},
						Rule:       admissionv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: []string{"pods"}},
					},
				}},
			},
		},
	}

	cs := fake.NewSimpleClientset(vapExposed)
	g := &guardstate.Guard{
		CS:    cs,
		Queue: "test-cel-auditor-dryrun",
		Now:   func() time.Time { return time.Date(2026, 12, 27, 2, 0, 0, 0, time.UTC) },
	}
	snap := &guardstate.Snapshot{G: g}
	metrics.CELPolicyAuditViolation.Reset()
	t.Cleanup(metrics.CELPolicyAuditViolation.Reset)

	var sw Sweeper
	if err := sw.Sweep(ctx, snap); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if got := testutil.ToFloat64(metrics.CELPolicyAuditViolation.WithLabelValues(
		KindValidatingPolicy, "vap-crit-auditor", "critical_ns_exposed",
	)); got != 1 {
		t.Fatalf("CELPolicyAuditViolation = %v, want 1 under forced dry-run without CEL_POLICY_MODE=audit", got)
	}
	for _, a := range cs.Actions() {
		if a.GetVerb() == "patch" || a.GetVerb() == "update" || a.GetVerb() == "delete" {
			t.Fatalf("unexpected mutating action in dry-run auditor mode: %s %s", a.GetVerb(), a.GetResource().Resource)
		}
	}
}
