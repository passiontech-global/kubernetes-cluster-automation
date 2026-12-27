// cel_policy.go — Sweeper entry point, typed VAP v1 / MAP v1->v1beta1->v1alpha1
// census, and hot-reloaded feature gates for the CEL Admission Policy Guard.
package celpolicy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// KindValidatingPolicy / KindMutatingPolicy are the metric "kind"
	// label values emitted by celpolicy.
	KindValidatingPolicy = "validating_admission_policy"
	KindMutatingPolicy   = "mutating_admission_policy"

	defaultTripWindow       = 5 * time.Minute
	defaultMinMissingCycles = 2
	defaultRecoverCycles    = 2
)

// PolicyMode returns "audit" when CEL_POLICY_MODE is set to "audit"
// (case-insensitive) and "enforce" otherwise. In audit mode celpolicy
// performs zero mutating calls (including critical-NS patches, breaker
// trips, and Ignore->Fail restores) and exposes violations via
// node_automation_cel_policy_audit_violation (ADR-108 Stage 2).
func PolicyMode() string {
	if strings.EqualFold(strings.TrimSpace(envx.LookupString("CEL_POLICY_MODE", "enforce")), "audit") {
		return "audit"
	}
	return "enforce"
}

// AuditOnly reports whether celpolicy is running in strictly read-only mode.
func AuditOnly() bool {
	return PolicyMode() == "audit"
}

// auditOnlyForContext reports whether celpolicy must behave as audit-only for
// ctx — either via CEL_POLICY_MODE=audit or via process/module dry-run (such
// as -mode=auditor's forced dry-run) so node_automation_cel_policy_audit_violation
// is emitted consistently without requiring CEL_POLICY_MODE=audit.
func auditOnlyForContext(ctx context.Context) bool {
	return AuditOnly() || heal.ResolvePolicy(ctx, nil).IsDryRunContext(ctx)
}

// CriticalNSEnforceEnabled reads the critical-NS auto-patch gate per
// sweep (the sanctioned webhookguard hot-reload exception). Default: true.
// Always false when CEL_POLICY_MODE=audit.
func CriticalNSEnforceEnabled() bool {
	if AuditOnly() {
		return false
	}
	return envx.Gate("CEL_POLICY_CRITICAL_NS_ENFORCE_ENABLED", true)
}

// CircuitBreakerEnabled reads the CEL circuit-breaker trip gate per
// sweep (the sanctioned webhookguard hot-reload exception). Default: true.
// Recovery (Ignore -> Fail) still runs when disabled (RestoreOnly parity),
// unless CEL_POLICY_MODE=audit.
func CircuitBreakerEnabled() bool {
	if AuditOnly() {
		return false
	}
	return envx.Gate("CEL_POLICY_CIRCUIT_BREAKER_ENABLED", true)
}

// Sweeper holds the per-sweep persistence ledgers and gauge ledgers for
// the CEL Admission Policy Guard. Zero value is ready to use.
type Sweeper struct {
	paramMissingSince             state.FirstSeenLedger
	paramMissingStreak            state.StreakLedger
	celErrorSince                 state.FirstSeenLedger
	mapReinvocationFaultSince     state.FirstSeenLedger
	recoverStreak                 state.StreakLedger
	mapReinvocationRecoverStreak  state.StreakLedger
	brokenEmitted                 state.GaugeLedger[string]
	critNSEmitted                 state.GaugeLedger[string]
	auditViolationEmitted         state.GaugeLedger[string]
	danglingBindingEmitted        state.GaugeLedger[string]
	celExprErrEmitted             state.GaugeLedger[string]
	mapReinvocationOverlapEmitted state.GaugeLedger[mapOverlapKey]
	mapReinvocationBrokenEmitted  state.GaugeLedger[string]
	psaDriftEmitted               state.GaugeLedger[string]
	heals                         state.CooldownSet
	celAuditEventCooldown         state.CooldownSet
	psaEventCooldown              state.CooldownSet

	// Test seams (zero = production defaults).
	tripWindow       time.Duration
	minMissingCycles int
	recoverCycles    int
}

func (s *Sweeper) effTripWindow() time.Duration {
	if s.tripWindow > 0 {
		return s.tripWindow
	}
	return defaultTripWindow
}

func (s *Sweeper) effMinMissingCycles() int {
	if s.minMissingCycles > 0 {
		return s.minMissingCycles
	}
	return defaultMinMissingCycles
}

func (s *Sweeper) effRecoverCycles() int {
	if s.recoverCycles > 0 {
		return s.recoverCycles
	}
	return defaultRecoverCycles
}

type policyView struct {
	Kind                 string
	APIVersion           string
	Name                 string
	UID                  types.UID
	Annotations          map[string]string
	Object               metav1.Object
	FailurePolicy        *admissionv1.FailurePolicyType
	ReinvocationPolicy   admissionv1.ReinvocationPolicyType
	MatchConstraints     *admissionv1.MatchResources
	MatchConditions      []admissionv1.MatchCondition
	ParamKind            *admissionv1.ParamKind
	TypeCheckingWarnings int
	StatusCostBudgetErr  bool
	StatusCostDetail     string
	patchFn              func(ctx context.Context, payload []byte) (*policyView, error)
}

func (p *policyView) key() string {
	return p.Kind + "/" + p.Name
}

func (p *policyView) applyPatched(next *policyView) {
	p.Annotations = next.Annotations
	p.Object = next.Object
	p.FailurePolicy = next.FailurePolicy
	p.ReinvocationPolicy = next.ReinvocationPolicy
	p.MatchConstraints = next.MatchConstraints
	p.MatchConditions = next.MatchConditions
	p.ParamKind = next.ParamKind
	p.TypeCheckingWarnings = next.TypeCheckingWarnings
	p.StatusCostBudgetErr = next.StatusCostBudgetErr
	p.StatusCostDetail = next.StatusCostDetail
}

type bindingView struct {
	APIVersion     string
	Name           string
	UID            types.UID
	PolicyName     string
	ParamRef       *admissionv1.ParamRef
	MatchResources *admissionv1.MatchResources
}

type kindCensus struct {
	kind     string
	policies []policyView
	bindings map[string][]bindingView
	skipped  bool // true when 403 Forbidden or transient error (carry gauges forward)
	absent   bool // true when 404/NoMatch (API not served on cluster; prune gauges)
	err      error
}

// Sweep audits ValidatingAdmissionPolicies and MutatingAdmissionPolicies
// (and their bindings) for critical-namespace exposure and runtime faults.
func (s *Sweeper) Sweep(ctx context.Context, snap *guardstate.Snapshot) error {
	if snap == nil || snap.G == nil || snap.G.CS == nil {
		return nil
	}
	g := snap.G
	log := logf.FromContext(ctx)

	valCensus := loadValidatingPolicies(ctx, g)
	mutCensus := loadMutatingPolicies(ctx, g)

	var errs []error
	if valCensus.err != nil {
		log.Error(valCensus.err, "list ValidatingAdmissionPolicy/Bindings failed")
		errs = append(errs, valCensus.err)
	}
	if mutCensus.err != nil {
		log.Error(mutCensus.err, "list MutatingAdmissionPolicy/Bindings failed")
		errs = append(errs, mutCensus.err)
	}

	censuses := []*kindCensus{&valCensus, &mutCensus}
	s.auditViolationEmitted.Begin()
	errPolicies, eventErrPolicies, promErrs, evErrUnverifiable, breakerErr := s.sweepCircuitBreaker(ctx, snap, censuses)
	if breakerErr != nil {
		errs = append(errs, breakerErr)
	}
	s.sweepCriticalNS(ctx, snap, censuses)
	s.auditViolationEmitted.Prune(metrics.CELPolicyAuditViolation.DeleteLabelValues)
	s.sweepDanglingAndCELErrors(ctx, snap, censuses, errPolicies, eventErrPolicies, promErrs, evErrUnverifiable)
	if reinvocErr := s.sweepMAPReinvocation(ctx, snap, &mutCensus, errPolicies, eventErrPolicies, promErrs, evErrUnverifiable); reinvocErr != nil {
		errs = append(errs, reinvocErr)
	}
	if psaErr := s.sweepPSADrift(ctx, snap); psaErr != nil {
		errs = append(errs, psaErr)
	}
	return errors.Join(errs...)
}

func loadValidatingPolicies(ctx context.Context, g *guardstate.Guard) kindCensus {
	log := logf.FromContext(ctx)
	opts := metav1.ListOptions{ResourceVersion: "0", Limit: kube.DefaultListPageSize}

	policies, err := kube.ListAll(ctx, opts, func(ctx context.Context, o metav1.ListOptions) ([]admissionv1.ValidatingAdmissionPolicy, string, error) {
		l, e := g.CS.AdmissionregistrationV1().ValidatingAdmissionPolicies().List(ctx, o)
		if e != nil {
			return nil, "", e
		}
		return l.Items, l.Continue, nil
	})
	if err != nil {
		if kube.IsCRDAbsent(err) {
			log.V(1).Info("ValidatingAdmissionPolicy API not served — skipping", "error", err)
			return kindCensus{kind: KindValidatingPolicy, absent: true}
		}
		if apierrors.IsForbidden(err) {
			log.V(1).Info("ValidatingAdmissionPolicy list forbidden (403) — skipping", "error", err)
			return kindCensus{kind: KindValidatingPolicy, skipped: true}
		}
		return kindCensus{kind: KindValidatingPolicy, skipped: true, err: fmt.Errorf("list validatingadmissionpolicies: %w", err)}
	}

	bindings, err := kube.ListAll(ctx, opts, func(ctx context.Context, o metav1.ListOptions) ([]admissionv1.ValidatingAdmissionPolicyBinding, string, error) {
		l, e := g.CS.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().List(ctx, o)
		if e != nil {
			return nil, "", e
		}
		return l.Items, l.Continue, nil
	})
	if err != nil {
		if kube.IsCRDAbsent(err) {
			log.V(1).Info("ValidatingAdmissionPolicyBinding API not served — skipping", "error", err)
			return kindCensus{kind: KindValidatingPolicy, absent: true}
		}
		if apierrors.IsForbidden(err) {
			log.V(1).Info("ValidatingAdmissionPolicyBinding list forbidden (403) — skipping", "error", err)
			return kindCensus{kind: KindValidatingPolicy, skipped: true}
		}
		return kindCensus{kind: KindValidatingPolicy, skipped: true, err: fmt.Errorf("list validatingadmissionpolicybindings: %w", err)}
	}

	out := kindCensus{
		kind:     KindValidatingPolicy,
		policies: make([]policyView, len(policies)),
		bindings: make(map[string][]bindingView),
	}
	for i := range policies {
		out.policies[i] = validatingPolicyView(g, &policies[i])
	}
	for i := range bindings {
		b := &bindings[i]
		out.bindings[b.Spec.PolicyName] = append(out.bindings[b.Spec.PolicyName], bindingView{
			APIVersion:     "admissionregistration.k8s.io/v1",
			Name:           b.Name,
			UID:            b.UID,
			PolicyName:     b.Spec.PolicyName,
			ParamRef:       b.Spec.ParamRef,
			MatchResources: b.Spec.MatchResources,
		})
	}
	return out
}

func validatingPolicyView(g *guardstate.Guard, p *admissionv1.ValidatingAdmissionPolicy) policyView {
	var warnings int
	var statusCostErr bool
	var statusCostDetail string
	if p.Status.TypeChecking != nil {
		warnings = len(p.Status.TypeChecking.ExpressionWarnings)
		for _, ew := range p.Status.TypeChecking.ExpressionWarnings {
			if hasCostBudgetOrEvalError(ew.Warning) {
				statusCostErr = true
				statusCostDetail = ew.Warning
				break
			}
		}
	}
	if !statusCostErr {
		for _, c := range p.Status.Conditions {
			if hasCostBudgetOrEvalError(c.Reason + " " + c.Message) {
				statusCostErr = true
				statusCostDetail = c.Message
				if statusCostDetail == "" {
					statusCostDetail = c.Reason
				}
				break
			}
		}
	}
	return policyView{
		Kind:                 KindValidatingPolicy,
		APIVersion:           "admissionregistration.k8s.io/v1",
		Name:                 p.Name,
		UID:                  p.UID,
		Annotations:          p.Annotations,
		Object:               p,
		FailurePolicy:        p.Spec.FailurePolicy,
		MatchConstraints:     p.Spec.MatchConstraints,
		ParamKind:            p.Spec.ParamKind,
		TypeCheckingWarnings: warnings,
		StatusCostBudgetErr:  statusCostErr,
		StatusCostDetail:     statusCostDetail,
		patchFn: func(ctx context.Context, payload []byte) (*policyView, error) {
			patched, err := g.CS.AdmissionregistrationV1().ValidatingAdmissionPolicies().
				Patch(ctx, p.Name, types.MergePatchType, payload, metav1.PatchOptions{})
			if err != nil {
				return nil, err
			}
			v := validatingPolicyView(g, patched)
			return &v, nil
		},
	}
}

func hasCostBudgetOrEvalError(text string) bool {
	if text == "" {
		return false
	}
	lower := strings.ToLower(text)
	for _, marker := range []string{
		"cost limit",
		"cost_limit",
		"cost budget",
		"cost-budget",
		"cost_budget",
		"runtime cost",
		"budget exceeded",
		"exceeded budget",
		"out of budget",
		"evaluation error",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}
