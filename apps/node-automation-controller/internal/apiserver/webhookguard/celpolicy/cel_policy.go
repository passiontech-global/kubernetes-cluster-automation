// cel_policy.go — Sweeper entry point, typed VAP v1 / MAP v1->v1beta1->v1alpha1
// census, and hot-reloaded feature gates for the CEL Admission Policy Guard.
package celpolicy

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	admissionv1alpha1 "k8s.io/api/admissionregistration/v1alpha1"
	admissionv1beta1 "k8s.io/api/admissionregistration/v1beta1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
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

// CriticalNSEnforceEnabled reads the critical-NS auto-patch gate per
// sweep (the sanctioned webhookguard hot-reload exception). Default: true.
func CriticalNSEnforceEnabled() bool {
	return envx.Gate("CEL_POLICY_CRITICAL_NS_ENFORCE_ENABLED", true)
}

// CircuitBreakerEnabled reads the CEL circuit-breaker trip gate per
// sweep (the sanctioned webhookguard hot-reload exception). Default: true.
// Recovery (Ignore -> Fail) still runs when disabled (RestoreOnly parity).
func CircuitBreakerEnabled() bool {
	return envx.Gate("CEL_POLICY_CIRCUIT_BREAKER_ENABLED", true)
}

// Sweeper holds the per-sweep persistence ledgers and gauge ledgers for
// the CEL Admission Policy Guard. Zero value is ready to use.
type Sweeper struct {
	paramMissingSince      state.FirstSeenLedger
	paramMissingStreak     state.StreakLedger
	celErrorSince          state.FirstSeenLedger
	recoverStreak          state.StreakLedger
	brokenEmitted          state.GaugeLedger[string]
	critNSEmitted          state.GaugeLedger[string]
	danglingBindingEmitted state.GaugeLedger[string]
	celExprErrEmitted      state.GaugeLedger[string]
	psaDriftEmitted        state.GaugeLedger[string]
	heals                  state.CooldownSet
	celAuditEventCooldown  state.CooldownSet
	psaEventCooldown       state.CooldownSet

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
	MatchConstraints     *admissionv1.MatchResources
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
	p.MatchConstraints = next.MatchConstraints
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
	errPolicies, eventErrPolicies, promErrs, breakerErr := s.sweepCircuitBreaker(ctx, snap, censuses)
	if breakerErr != nil {
		errs = append(errs, breakerErr)
	}
	s.sweepCriticalNS(ctx, snap, censuses)
	s.sweepDanglingAndCELErrors(ctx, snap, censuses, errPolicies, eventErrPolicies, promErrs)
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
	return strings.Contains(lower, "cost limit") ||
		strings.Contains(lower, "budget") ||
		strings.Contains(lower, "evaluation error")
}

func convertFailurePolicy[S ~string](fp *S) *admissionv1.FailurePolicyType {
	if fp == nil {
		return nil
	}
	v := admissionv1.FailurePolicyType(*fp)
	return &v
}

func convertViaJSON[Src, Dst any](src *Src) *Dst {
	if src == nil {
		return nil
	}
	raw, err := json.Marshal(src)
	if err != nil {
		return nil
	}
	var dst Dst
	if err := json.Unmarshal(raw, &dst); err != nil {
		return nil
	}
	return &dst
}

type mutatingVersionClient struct {
	apiVersion   string
	listPolicies func(context.Context, metav1.ListOptions) ([]policyView, error)
	listBindings func(context.Context, metav1.ListOptions) ([]bindingView, error)
}

func mutatingVersionClients(g *guardstate.Guard) []mutatingVersionClient {
	return []mutatingVersionClient{
		{
			apiVersion: "admissionregistration.k8s.io/v1",
			listPolicies: func(ctx context.Context, opts metav1.ListOptions) ([]policyView, error) {
				items, err := kube.ListAll(ctx, opts, func(ctx context.Context, o metav1.ListOptions) ([]admissionv1.MutatingAdmissionPolicy, string, error) {
					l, e := g.CS.AdmissionregistrationV1().MutatingAdmissionPolicies().List(ctx, o)
					if e != nil {
						return nil, "", e
					}
					return l.Items, l.Continue, nil
				})
				if err != nil {
					return nil, err
				}
				views := make([]policyView, len(items))
				for i := range items {
					views[i] = mutatingPolicyViewV1(g, &items[i])
				}
				return views, nil
			},
			listBindings: func(ctx context.Context, opts metav1.ListOptions) ([]bindingView, error) {
				items, err := kube.ListAll(ctx, opts, func(ctx context.Context, o metav1.ListOptions) ([]admissionv1.MutatingAdmissionPolicyBinding, string, error) {
					l, e := g.CS.AdmissionregistrationV1().MutatingAdmissionPolicyBindings().List(ctx, o)
					if e != nil {
						return nil, "", e
					}
					return l.Items, l.Continue, nil
				})
				if err != nil {
					return nil, err
				}
				views := make([]bindingView, len(items))
				for i := range items {
					b := &items[i]
					views[i] = bindingView{
						APIVersion:     "admissionregistration.k8s.io/v1",
						Name:           b.Name,
						UID:            b.UID,
						PolicyName:     b.Spec.PolicyName,
						ParamRef:       b.Spec.ParamRef,
						MatchResources: b.Spec.MatchResources,
					}
				}
				return views, nil
			},
		},
		{
			apiVersion: "admissionregistration.k8s.io/v1beta1",
			listPolicies: func(ctx context.Context, opts metav1.ListOptions) ([]policyView, error) {
				items, err := kube.ListAll(ctx, opts, func(ctx context.Context, o metav1.ListOptions) ([]admissionv1beta1.MutatingAdmissionPolicy, string, error) {
					l, e := g.CS.AdmissionregistrationV1beta1().MutatingAdmissionPolicies().List(ctx, o)
					if e != nil {
						return nil, "", e
					}
					return l.Items, l.Continue, nil
				})
				if err != nil {
					return nil, err
				}
				views := make([]policyView, len(items))
				for i := range items {
					views[i] = mutatingPolicyViewV1Beta1(g, &items[i])
				}
				return views, nil
			},
			listBindings: func(ctx context.Context, opts metav1.ListOptions) ([]bindingView, error) {
				items, err := kube.ListAll(ctx, opts, func(ctx context.Context, o metav1.ListOptions) ([]admissionv1beta1.MutatingAdmissionPolicyBinding, string, error) {
					l, e := g.CS.AdmissionregistrationV1beta1().MutatingAdmissionPolicyBindings().List(ctx, o)
					if e != nil {
						return nil, "", e
					}
					return l.Items, l.Continue, nil
				})
				if err != nil {
					return nil, err
				}
				views := make([]bindingView, len(items))
				for i := range items {
					b := &items[i]
					views[i] = bindingView{
						APIVersion:     "admissionregistration.k8s.io/v1beta1",
						Name:           b.Name,
						UID:            b.UID,
						PolicyName:     b.Spec.PolicyName,
						ParamRef:       convertViaJSON[admissionv1beta1.ParamRef, admissionv1.ParamRef](b.Spec.ParamRef),
						MatchResources: convertViaJSON[admissionv1beta1.MatchResources, admissionv1.MatchResources](b.Spec.MatchResources),
					}
				}
				return views, nil
			},
		},
		{
			apiVersion: "admissionregistration.k8s.io/v1alpha1",
			listPolicies: func(ctx context.Context, opts metav1.ListOptions) ([]policyView, error) {
				items, err := kube.ListAll(ctx, opts, func(ctx context.Context, o metav1.ListOptions) ([]admissionv1alpha1.MutatingAdmissionPolicy, string, error) {
					l, e := g.CS.AdmissionregistrationV1alpha1().MutatingAdmissionPolicies().List(ctx, o)
					if e != nil {
						return nil, "", e
					}
					return l.Items, l.Continue, nil
				})
				if err != nil {
					return nil, err
				}
				views := make([]policyView, len(items))
				for i := range items {
					views[i] = mutatingPolicyViewV1Alpha1(g, &items[i])
				}
				return views, nil
			},
			listBindings: func(ctx context.Context, opts metav1.ListOptions) ([]bindingView, error) {
				items, err := kube.ListAll(ctx, opts, func(ctx context.Context, o metav1.ListOptions) ([]admissionv1alpha1.MutatingAdmissionPolicyBinding, string, error) {
					l, e := g.CS.AdmissionregistrationV1alpha1().MutatingAdmissionPolicyBindings().List(ctx, o)
					if e != nil {
						return nil, "", e
					}
					return l.Items, l.Continue, nil
				})
				if err != nil {
					return nil, err
				}
				views := make([]bindingView, len(items))
				for i := range items {
					b := &items[i]
					views[i] = bindingView{
						APIVersion:     "admissionregistration.k8s.io/v1alpha1",
						Name:           b.Name,
						UID:            b.UID,
						PolicyName:     b.Spec.PolicyName,
						ParamRef:       convertViaJSON[admissionv1alpha1.ParamRef, admissionv1.ParamRef](b.Spec.ParamRef),
						MatchResources: convertViaJSON[admissionv1alpha1.MatchResources, admissionv1.MatchResources](b.Spec.MatchResources),
					}
				}
				return views, nil
			},
		},
	}
}

func loadMutatingPolicies(ctx context.Context, g *guardstate.Guard) kindCensus {
	log := logf.FromContext(ctx)
	opts := metav1.ListOptions{ResourceVersion: "0", Limit: kube.DefaultListPageSize}
	clients := mutatingVersionClients(g)

	var policies []policyView
	matchedIdx := -1
	for i, c := range clients {
		items, err := c.listPolicies(ctx, opts)
		if err == nil {
			policies = items
			matchedIdx = i
			break
		}
		if kube.IsCRDAbsent(err) {
			log.V(1).Info("MutatingAdmissionPolicy API version not served — trying fallback",
				"apiVersion", c.apiVersion, "error", err)
			continue
		}
		if apierrors.IsForbidden(err) {
			log.V(1).Info("MutatingAdmissionPolicy list forbidden (403) — skipping",
				"apiVersion", c.apiVersion, "error", err)
			return kindCensus{kind: KindMutatingPolicy, skipped: true}
		}
		return kindCensus{kind: KindMutatingPolicy, skipped: true, err: fmt.Errorf("list mutatingadmissionpolicies: %w", err)}
	}
	if matchedIdx < 0 {
		log.V(1).Info("MutatingAdmissionPolicy API not served on v1/v1beta1/v1alpha1 — skipping")
		return kindCensus{kind: KindMutatingPolicy, absent: true}
	}

	bindingOrder := make([]int, 0, len(clients))
	bindingOrder = append(bindingOrder, matchedIdx)
	for i := range clients {
		if i != matchedIdx {
			bindingOrder = append(bindingOrder, i)
		}
	}

	var bindings []bindingView
	bindingsLoaded := false
	for _, idx := range bindingOrder {
		c := clients[idx]
		items, err := c.listBindings(ctx, opts)
		if err == nil {
			bindings = items
			bindingsLoaded = true
			break
		}
		if kube.IsCRDAbsent(err) {
			log.V(1).Info("MutatingAdmissionPolicyBinding API version not served — trying fallback",
				"apiVersion", c.apiVersion, "error", err)
			continue
		}
		if apierrors.IsForbidden(err) {
			log.V(1).Info("MutatingAdmissionPolicyBinding list forbidden (403) — skipping",
				"apiVersion", c.apiVersion, "error", err)
			return kindCensus{kind: KindMutatingPolicy, skipped: true}
		}
		return kindCensus{kind: KindMutatingPolicy, skipped: true, err: fmt.Errorf("list mutatingadmissionpolicybindings: %w", err)}
	}
	if !bindingsLoaded {
		log.V(1).Info("MutatingAdmissionPolicyBinding API not served on v1/v1beta1/v1alpha1 — skipping")
		return kindCensus{kind: KindMutatingPolicy, absent: true}
	}

	out := kindCensus{
		kind:     KindMutatingPolicy,
		policies: policies,
		bindings: make(map[string][]bindingView),
	}
	for _, b := range bindings {
		out.bindings[b.PolicyName] = append(out.bindings[b.PolicyName], b)
	}
	return out
}

func mutatingPolicyViewV1(g *guardstate.Guard, p *admissionv1.MutatingAdmissionPolicy) policyView {
	return policyView{
		Kind:             KindMutatingPolicy,
		APIVersion:       "admissionregistration.k8s.io/v1",
		Name:             p.Name,
		UID:              p.UID,
		Annotations:      p.Annotations,
		Object:           p,
		FailurePolicy:    p.Spec.FailurePolicy,
		MatchConstraints: p.Spec.MatchConstraints,
		ParamKind:        p.Spec.ParamKind,
		patchFn: func(ctx context.Context, payload []byte) (*policyView, error) {
			patched, err := g.CS.AdmissionregistrationV1().MutatingAdmissionPolicies().
				Patch(ctx, p.Name, types.MergePatchType, payload, metav1.PatchOptions{})
			if err != nil {
				return nil, err
			}
			v := mutatingPolicyViewV1(g, patched)
			return &v, nil
		},
	}
}

func mutatingPolicyViewV1Beta1(g *guardstate.Guard, p *admissionv1beta1.MutatingAdmissionPolicy) policyView {
	return policyView{
		Kind:             KindMutatingPolicy,
		APIVersion:       "admissionregistration.k8s.io/v1beta1",
		Name:             p.Name,
		UID:              p.UID,
		Annotations:      p.Annotations,
		Object:           p,
		FailurePolicy:    convertFailurePolicy(p.Spec.FailurePolicy),
		MatchConstraints: convertViaJSON[admissionv1beta1.MatchResources, admissionv1.MatchResources](p.Spec.MatchConstraints),
		ParamKind:        convertViaJSON[admissionv1beta1.ParamKind, admissionv1.ParamKind](p.Spec.ParamKind),
		patchFn: func(ctx context.Context, payload []byte) (*policyView, error) {
			patched, err := g.CS.AdmissionregistrationV1beta1().MutatingAdmissionPolicies().
				Patch(ctx, p.Name, types.MergePatchType, payload, metav1.PatchOptions{})
			if err != nil {
				return nil, err
			}
			v := mutatingPolicyViewV1Beta1(g, patched)
			return &v, nil
		},
	}
}

func mutatingPolicyViewV1Alpha1(g *guardstate.Guard, p *admissionv1alpha1.MutatingAdmissionPolicy) policyView {
	return policyView{
		Kind:             KindMutatingPolicy,
		APIVersion:       "admissionregistration.k8s.io/v1alpha1",
		Name:             p.Name,
		UID:              p.UID,
		Annotations:      p.Annotations,
		Object:           p,
		FailurePolicy:    convertFailurePolicy(p.Spec.FailurePolicy),
		MatchConstraints: convertViaJSON[admissionv1alpha1.MatchResources, admissionv1.MatchResources](p.Spec.MatchConstraints),
		ParamKind:        convertViaJSON[admissionv1alpha1.ParamKind, admissionv1.ParamKind](p.Spec.ParamKind),
		patchFn: func(ctx context.Context, payload []byte) (*policyView, error) {
			patched, err := g.CS.AdmissionregistrationV1alpha1().MutatingAdmissionPolicies().
				Patch(ctx, p.Name, types.MergePatchType, payload, metav1.PatchOptions{})
			if err != nil {
				return nil, err
			}
			v := mutatingPolicyViewV1Alpha1(g, patched)
			return &v, nil
		},
	}
}
