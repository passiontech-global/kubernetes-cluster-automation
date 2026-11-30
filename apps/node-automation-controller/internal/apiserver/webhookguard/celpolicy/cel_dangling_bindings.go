// cel_dangling_bindings.go — dangling Validating/MutatingAdmissionPolicyBinding
// detection and CEL expression error observability (#15b).
//
// Flags AdmissionPolicyBindings whose spec.policyName points to a missing
// policy, and policies reporting runtime CEL evaluation errors (PromQL) or
// API server TypeChecking expression warnings. Emits colocated Prometheus
// gauges (managed via state.GaugeLedger so resolved/absent series prune cleanly
// and 403-skipped kinds carry forward) plus 1h-deduped Warning Events.
package celpolicy

import (
	"cmp"
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

const danglingEventCooldown = time.Hour

var (
	celPolicyBindingDangling = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_cel_policy_binding_dangling",
		Help: "1 for each Validating/MutatingAdmissionPolicyBinding whose spec.policyName references a missing policy.",
	}, []string{"kind", "binding", "policy"})

	celPolicyExpressionError = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_cel_policy_expression_error",
		Help: "1 for each Validating/MutatingAdmissionPolicy reporting runtime PromQL CEL errors or API TypeChecking expression warnings.",
	}, []string{"kind", "policy", "source"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(celPolicyBindingDangling, celPolicyExpressionError)
}

func (s *Sweeper) sweepDanglingAndCELErrors(ctx context.Context, snap *guardstate.Snapshot,
	censuses []*kindCensus, errPolicies, eventErrPolicies map[string]bool, promErrs map[string]error) {

	g := snap.G
	log := logf.FromContext(ctx)
	now := g.Now.Now()
	s.celAuditEventCooldown.PruneExpired(now, 2*danglingEventCooldown)

	s.danglingBindingEmitted.Begin()
	s.celExprErrEmitted.Begin()

	for _, c := range censuses {
		if c.absent {
			continue
		}
		if c.skipped {
			s.carryDanglingKind(c.kind)
			s.carryCELExprErrKind(c.kind, "")
			continue
		}

		policySet := make(map[string]bool, len(c.policies))
		for i := range c.policies {
			policySet[c.policies[i].Name] = true
		}

		var dangling []bindingView
		for policyName, bs := range c.bindings {
			if policyName != "" && policySet[policyName] {
				continue
			}
			dangling = append(dangling, bs...)
		}
		sort.Slice(dangling, func(i, j int) bool {
			return dangling[i].Name < dangling[j].Name
		})

		for _, b := range dangling {
			key := c.kind + "/" + b.Name + "/" + b.PolicyName
			s.danglingBindingEmitted.Set(celPolicyBindingDangling, 1, key, c.kind, b.Name, b.PolicyName)
			log.Info("WARN: dangling CEL admission policy binding (target policy absent)",
				"kind", c.kind, "binding", b.Name, "policy", b.PolicyName)

			cdKey := "binding/" + key
			if !s.celAuditEventCooldown.CooledDown(cdKey, danglingEventCooldown, now) {
				if err := kube.EmitWarningEvent(ctx, g.CS, kube.WarningEvent{
					Name:      kube.TruncatedEventName("dangling-cel-binding."+b.Name, cdKey, now),
					Namespace: "default",
					Regarding: corev1.ObjectReference{
						APIVersion: cmp.Or(b.APIVersion, "admissionregistration.k8s.io/v1"),
						Kind:       bindingObjectKind(c.kind),
						Name:       b.Name,
						UID:        b.UID,
					},
					Reason:            "DanglingAdmissionPolicyBinding",
					Note:              fmt.Sprintf("%s %q references missing policy %q", bindingObjectKind(c.kind), b.Name, b.PolicyName),
					ReportingInstance: g.Queue,
					Now:               now,
				}); err != nil {
					log.V(1).Info("dangling CEL binding Warning Event emit failed", "binding", b.Name, "error", err)
				} else {
					s.celAuditEventCooldown.Stamp(cdKey, now)
				}
			}
		}

		kindPromErr := promErrs[c.kind] != nil
		if kindPromErr {
			s.carryCELExprErrKind(c.kind, "promql")
		}

		for i := range c.policies {
			p := &c.policies[i]
			if !kindPromErr && errPolicies[p.key()] {
				seriesKey := p.key() + "/promql"
				s.celExprErrEmitted.Set(celPolicyExpressionError, 1, seriesKey, c.kind, p.Name, "promql")
				s.emitCELExprWarning(ctx, g, p, "promql",
					fmt.Sprintf("%s %q is reporting runtime CEL evaluation errors in apiserver metrics", policyObjectKind(c.kind), p.Name), now)
			}
			if p.TypeCheckingWarnings > 0 {
				seriesKey := p.key() + "/typechecking"
				s.celExprErrEmitted.Set(celPolicyExpressionError, 1, seriesKey, c.kind, p.Name, "typechecking")
				s.emitCELExprWarning(ctx, g, p, "typechecking",
					fmt.Sprintf("%s %q has %d status.typeChecking expression warning(s)", policyObjectKind(c.kind), p.Name, p.TypeCheckingWarnings), now)
			}
			if p.StatusCostBudgetErr {
				seriesKey := p.key() + "/cost_budget_status"
				s.celExprErrEmitted.Set(celPolicyExpressionError, 1, seriesKey, c.kind, p.Name, "cost_budget_status")
				s.emitCELExprWarning(ctx, g, p, "cost_budget_status",
					fmt.Sprintf("%s %q status reports CEL cost-budget/evaluation error: %s", policyObjectKind(c.kind), p.Name, p.StatusCostDetail), now)
			}
			if eventErrPolicies[p.key()] {
				seriesKey := p.key() + "/cost_budget_events"
				s.celExprErrEmitted.Set(celPolicyExpressionError, 1, seriesKey, c.kind, p.Name, "cost_budget_events")
				s.emitCELExprWarning(ctx, g, p, "cost_budget_events",
					fmt.Sprintf("%s %q has recent Kubernetes Events reporting CEL cost-budget/evaluation errors", policyObjectKind(c.kind), p.Name), now)
			}
		}
	}

	s.danglingBindingEmitted.Prune(celPolicyBindingDangling.DeleteLabelValues)
	s.celExprErrEmitted.Prune(celPolicyExpressionError.DeleteLabelValues)
}

func (s *Sweeper) emitCELExprWarning(ctx context.Context, g *guardstate.Guard,
	p *policyView, source, note string, now time.Time) {

	log := logf.FromContext(ctx)
	cdKey := "celexpr/" + p.key() + "/" + source
	if s.celAuditEventCooldown.CooledDown(cdKey, danglingEventCooldown, now) {
		return
	}
	if err := kube.EmitWarningEvent(ctx, g.CS, kube.WarningEvent{
		Name:      kube.TruncatedEventName("cel-expression-error."+p.Name, cdKey, now),
		Namespace: "default",
		Regarding: corev1.ObjectReference{
			APIVersion: cmp.Or(p.APIVersion, "admissionregistration.k8s.io/v1"),
			Kind:       policyObjectKind(p.Kind),
			Name:       p.Name,
			UID:        p.UID,
		},
		Reason:            "CELPolicyExpressionError",
		Note:              note,
		ReportingInstance: g.Queue,
		Now:               now,
	}); err != nil {
		log.V(1).Info("CEL expression error Warning Event emit failed", "policy", p.Name, "source", source, "error", err)
		return
	}
	s.celAuditEventCooldown.Stamp(cdKey, now)
}

func (s *Sweeper) carryDanglingKind(kind string) {
	for k, lv := range s.danglingBindingEmitted.Last() {
		if len(lv) >= 1 && lv[0] == kind {
			s.danglingBindingEmitted.Emit(k, lv...)
		}
	}
}

func (s *Sweeper) carryCELExprErrKind(kind, sourceFilter string) {
	for k, lv := range s.celExprErrEmitted.Last() {
		if len(lv) < 3 || lv[0] != kind {
			continue
		}
		if sourceFilter != "" && lv[2] != sourceFilter {
			continue
		}
		s.celExprErrEmitted.Emit(k, lv...)
	}
}

func bindingObjectKind(kind string) string {
	if kind == KindMutatingPolicy {
		return "MutatingAdmissionPolicyBinding"
	}
	return "ValidatingAdmissionPolicyBinding"
}

func policyObjectKind(kind string) string {
	if kind == KindMutatingPolicy {
		return "MutatingAdmissionPolicy"
	}
	return "ValidatingAdmissionPolicy"
}
