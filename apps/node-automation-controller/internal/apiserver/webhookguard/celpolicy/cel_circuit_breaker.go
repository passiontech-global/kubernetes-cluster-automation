// cel_circuit_breaker.go — missing paramRef and PromQL CEL evaluation
// error-storm circuit breaking + 2-clean-cycle auto-restore for CEL policies.
package celpolicy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

const (
	// Exclude both no_error (allowed) and invalid_error (normal policy
	// denial/warn violation when a CEL expression cleanly evaluates to
	// false). Only genuine CEL runtime/internal evaluation errors should
	// trip the circuit breaker — otherwise a misconfigured workload hitting
	// a working Deny policy disables security enforcement and ping-pongs
	// with Flux (cicd shipwright-build-controller incident 2026-11-26).
	celVAPErrorRateQuery = `sum by (policy) (rate(apiserver_validating_admission_policy_check_total{error_type!~"no_error|invalid_error"}[5m])) > 0`
	celMAPErrorRateQuery = `sum by (policy) (rate(apiserver_mutating_admission_policy_check_total{error_type!~"no_error|invalid_error"}[5m])) > 0`

	celEventLookback = 15 * time.Minute
)

func (s *Sweeper) sweepCircuitBreaker(ctx context.Context, snap *guardstate.Snapshot, censuses []*kindCensus) (map[string]bool, map[string]bool, map[string]error, bool, error) {
	s.brokenEmitted.Begin()
	g := snap.G
	log := logf.FromContext(ctx)
	now := g.Now.Now()
	auditOnly := auditOnlyForContext(ctx)
	allowTrips := CircuitBreakerEnabled() && !auditOnly
	var discoveryMemo state.KeyedSweepMemo[string, *metav1.APIResourceList]

	var errPolicies map[string]bool
	var promErrs map[string]error
	if allowTrips || auditOnly || hasAnyBrokenPolicy(censuses) || g.PromEndpoint != "" || g.PromUnreachable {
		errPolicies, promErrs = queryCELErrorPolicies(ctx, g)
		if joined := errors.Join(promErrs[KindValidatingPolicy], promErrs[KindMutatingPolicy]); joined != nil {
			metrics.IncError(g.Queue)
			log.Error(joined, "CEL policy evaluation error-rate Prometheus query failed")
		}
	}

	var eventErrPolicies map[string]bool
	evErrUnverifiable := false
	if hasAnyPolicy(censuses) {
		var evListErr error
		eventErrPolicies, evErrUnverifiable, evListErr = listCELErrorEvents(ctx, g, now)
		if evListErr != nil {
			metrics.IncError(g.Queue)
			log.Error(evListErr, "list Kubernetes Events for CEL cost-budget/evaluation errors failed")
		}
	}

	liveKeys := map[string]bool{}
	faultSeen := map[string]bool{}
	celErrFaultSeen := map[string]bool{}
	readableKinds := make(map[string]bool, len(censuses))
	var patchErrs []error

	for _, c := range censuses {
		if c.absent {
			readableKinds[c.kind] = true
			continue
		}
		if c.skipped {
			readableKinds[c.kind] = false
			s.carryBrokenKind(c.kind)
			continue
		}
		readableKinds[c.kind] = true

		kindPromErr := promErrs[c.kind] != nil

		for i := range c.policies {
			p := &c.policies[i]
			key := p.key()
			liveKeys[key] = true
			broken := p.Annotations[kube.AnnoCircuitBrokenCELPolicy] != ""
			allowlisted := guardstate.IsSecurityAllowlistedObject(ctx, g.SecurityAllowlist, p.Object, p.Name, key)

			if !allowTrips && !auditOnly && !broken {
				s.recoverStreak.Reset(key)
				continue
			}

			paramMissing, paramUnverifiable := checkMissingParamRef(ctx, g, p, c.bindings[p.Name], &discoveryMemo)
			promActive := errPolicies[key]
			costBudgetActive := p.StatusCostBudgetErr || eventErrPolicies[key]
			celErrActive := promActive || costBudgetActive

			var paramTripped, celErrTripped bool
			if (allowTrips || auditOnly) && !allowlisted {
				faultSeen[key] = true
				switch {
				case paramMissing:
					cycles := s.paramMissingStreak.Hit(key)
					since, _ := s.paramMissingSince.Observe(key, now)
					paramTripped = cycles >= s.effMinMissingCycles() && now.Sub(since) >= s.effTripWindow()
				case !paramUnverifiable:
					s.paramMissingSince.Forget(key)
					s.paramMissingStreak.Reset(key)
				}

				switch {
				case celErrActive:
					celErrFaultSeen[key] = true
					since, _ := s.celErrorSince.Observe(key, now)
					celErrTripped = now.Sub(since) >= s.effTripWindow()
				case !kindPromErr && !evErrUnverifiable:
					s.celErrorSince.Forget(key)
				default:
					celErrFaultSeen[key] = true
				}
			}

			if auditOnly {
				if reason := tripReason(paramMissing, promActive, costBudgetActive); reason != "" {
					s.auditViolationEmitted.Set(metrics.CELPolicyAuditViolation, 1,
						key+"/"+reason, p.Kind, p.Name, reason)
				}
				if broken {
					s.brokenEmitted.Set(metrics.CELPolicyCircuitBroken, 1, key, p.Kind, p.Name)
				}
				s.recoverStreak.Reset(key)
				continue
			}

			faultActive := paramMissing || celErrActive
			faultTripped := paramTripped || celErrTripped
			faultUnverifiable := paramUnverifiable || kindPromErr || evErrUnverifiable

			if !broken {
				s.recoverStreak.Reset(key)
				if !allowTrips || allowlisted || !guardstate.FailClosed(p.FailurePolicy) || !faultTripped {
					continue
				}
				reason := tripReason(paramTripped, promActive && celErrTripped, costBudgetActive && celErrTripped)
				var fluxKind, fluxKey string
				if costBudgetActive && !paramTripped && !promActive {
					fluxKind = p.Kind
					fluxKey = "cel_cost_breaker/" + key
				}
				tripped, vanished, err := s.tripPolicyWithFlux(ctx, snap, p, reason, fluxKind, fluxKey, now)
				if err != nil {
					patchErrs = append(patchErrs, err)
					continue
				}
				if vanished {
					delete(liveKeys, key)
					delete(faultSeen, key)
					delete(celErrFaultSeen, key)
					continue
				}
				if tripped {
					s.brokenEmitted.Set(metrics.CELPolicyCircuitBroken, 1, key, p.Kind, p.Name)
				}
				continue
			}

			// Policy currently carries AnnoCircuitBrokenCELPolicy.
			// Allowlisted policies bypass fault re-assertion and route straight to restore.
			if !allowlisted && (faultActive || faultUnverifiable) {
				s.recoverStreak.Reset(key)
				vanished := false
				if allowTrips && guardstate.FailClosed(p.FailurePolicy) {
					reason := tripReason(paramMissing, promActive, costBudgetActive)
					if reason == "" {
						reason = "fault_reassert"
					}
					var fluxKind, fluxKey string
					if costBudgetActive && !paramMissing && !promActive {
						fluxKind = p.Kind
						fluxKey = "cel_cost_breaker/" + key
					}
					var err error
					_, vanished, err = s.tripPolicyWithFlux(ctx, snap, p, reason, fluxKind, fluxKey, now)
					if err != nil {
						patchErrs = append(patchErrs, err)
					}
				}
				if vanished {
					delete(liveKeys, key)
					delete(faultSeen, key)
					delete(celErrFaultSeen, key)
					continue
				}
				s.brokenEmitted.Set(metrics.CELPolicyCircuitBroken, 1, key, p.Kind, p.Name)
				continue
			}

			// Clean cycle on a previously tripped policy (runs even when
			// CircuitBreakerEnabled() == false — RestoreOnly parity).
			cleanCycles := s.recoverStreak.Hit(key)
			if cleanCycles < s.effRecoverCycles() {
				s.brokenEmitted.Set(metrics.CELPolicyCircuitBroken, 1, key, p.Kind, p.Name)
				continue
			}
			restored, vanished, err := s.restorePolicy(ctx, snap, p, now)
			if err != nil {
				patchErrs = append(patchErrs, err)
				s.brokenEmitted.Set(metrics.CELPolicyCircuitBroken, 1, key, p.Kind, p.Name)
				continue
			}
			if vanished {
				s.recoverStreak.Reset(key)
				delete(liveKeys, key)
				continue
			}
			if !restored {
				s.brokenEmitted.Set(metrics.CELPolicyCircuitBroken, 1, key, p.Kind, p.Name)
				continue
			}
			s.recoverStreak.Reset(key)
			// Omitted from brokenEmitted so Prune deletes the gauge series.
		}
	}

	s.brokenEmitted.Prune(metrics.CELPolicyCircuitBroken.DeleteLabelValues)
	keyKindReadable := func(k string) bool {
		kind, _, _ := strings.Cut(k, "/")
		return readableKinds[kind]
	}
	trackFaults := allowTrips || auditOnly
	s.paramMissingSince.Prune(func(k string) bool {
		return trackFaults && (!keyKindReadable(k) || faultSeen[k])
	})
	s.paramMissingStreak.Prune(func(k string) bool {
		return trackFaults && (!keyKindReadable(k) || faultSeen[k])
	})
	s.celErrorSince.Prune(func(k string) bool {
		return trackFaults && (!keyKindReadable(k) || celErrFaultSeen[k])
	})
	s.recoverStreak.Prune(func(k string) bool {
		return !keyKindReadable(k) || liveKeys[k]
	})
	return errPolicies, eventErrPolicies, promErrs, evErrUnverifiable, errors.Join(patchErrs...)
}

func hasAnyPolicy(censuses []*kindCensus) bool {
	for _, c := range censuses {
		if c.absent || c.skipped {
			continue
		}
		if len(c.policies) > 0 {
			return true
		}
	}
	return false
}

func listCELErrorEvents(ctx context.Context, g *guardstate.Guard, now time.Time) (map[string]bool, bool, error) {
	if g == nil || g.CS == nil {
		return nil, false, nil
	}
	opts := metav1.ListOptions{
		FieldSelector:   "type=" + corev1.EventTypeWarning,
		ResourceVersion: "0",
		Limit:           kube.DefaultListPageSize,
	}
	out := map[string]bool{}
	// VAP and MAP are cluster-scoped, so Kubernetes emits their Events in the
	// default namespace; stream page-by-page via ListEach to bound heap (R2a).
	err := kube.ListEach(ctx, opts, kube.Events(g.CS, metav1.NamespaceDefault), func(page []corev1.Event) error {
		for i := range page {
			ev := &page[i]
			if ev.InvolvedObject.Name == "" {
				continue
			}
			// Skip self-emitted Warning Events so our own diagnostic/overlap
			// events can never form a feedback loop that trips CEL breakers.
			if ev.ReportingController == "node-automation-controller" ||
				ev.Source.Component == "node-automation-controller" ||
				ev.Reason == "CELPolicyExpressionError" ||
				ev.Reason == celMAPReinvocationOverlapEventReason {
				continue
			}
			var kind string
			switch ev.InvolvedObject.Kind {
			case "ValidatingAdmissionPolicy":
				kind = KindValidatingPolicy
			case "MutatingAdmissionPolicy":
				kind = KindMutatingPolicy
			default:
				continue
			}
			if d := now.Sub(k8sevents.EventTime(ev)); d < -time.Minute || d > celEventLookback {
				continue
			}
			if hasCostBudgetOrEvalError(ev.Reason + " " + ev.Message) {
				out[kind+"/"+ev.InvolvedObject.Name] = true
			}
		}
		return nil
	})
	if err != nil {
		if apierrors.IsForbidden(err) || kube.IsCRDAbsent(err) {
			return map[string]bool{}, false, nil
		}
		return nil, true, fmt.Errorf("list events for CEL policy errors: %w", err)
	}
	return out, false, nil
}

func hasAnyBrokenPolicy(censuses []*kindCensus) bool {
	for _, c := range censuses {
		if c.absent || c.skipped {
			continue
		}
		for i := range c.policies {
			if c.policies[i].Annotations[kube.AnnoCircuitBrokenCELPolicy] != "" {
				return true
			}
		}
	}
	return false
}

func (s *Sweeper) carryBrokenKind(kind string) {
	for k, lv := range s.brokenEmitted.Last() {
		if len(lv) >= 1 && lv[0] == kind {
			s.brokenEmitted.Emit(k, lv...)
		}
	}
}

func tripReason(paramFault, celErrFault, costBudgetFault bool) string {
	var parts []string
	if paramFault {
		parts = append(parts, "missing_param_ref")
	}
	if celErrFault {
		parts = append(parts, "cel_eval_error")
	} else if costBudgetFault {
		parts = append(parts, "cel_cost_budget")
	}
	return strings.Join(parts, "+")
}

func queryCELErrorPolicies(ctx context.Context, g *guardstate.Guard) (map[string]bool, map[string]error) {
	if g == nil {
		return nil, nil
	}
	if g.PromEndpoint == "" {
		if g.PromUnreachable {
			err := errors.New("prometheus endpoint temporarily unreachable")
			return nil, map[string]error{
				KindValidatingPolicy: err,
				KindMutatingPolicy:   err,
			}
		}
		return nil, nil
	}
	out := map[string]bool{}
	errs := map[string]error{}
	queries := []struct {
		kind  string
		query string
	}{
		{kind: KindValidatingPolicy, query: celVAPErrorRateQuery},
		{kind: KindMutatingPolicy, query: celMAPErrorRateQuery},
	}
	for _, q := range queries {
		samples, err := g.PromClient.InstantQuery(ctx, g.PromEndpoint, q.query)
		if err != nil {
			errs[q.kind] = err
			continue
		}
		for _, s := range samples {
			if s.Value <= 0 {
				continue
			}
			if name := s.Label("policy", "name"); name != "" {
				out[q.kind+"/"+name] = true
			}
		}
	}
	return out, errs
}
