// cel_circuit_breaker_ops.go — paramRef missing-resource check and
// Fail<->Ignore patch actuation for CEL admission policy circuit breaking.
// Split from cel_circuit_breaker.go.
package celpolicy

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"strings"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

func resolveParamGVR(ctx context.Context, g *guardstate.Guard,
	gv schema.GroupVersion, pk *admissionv1.ParamKind,
	discoveryMemo ...*state.KeyedSweepMemo[string, *metav1.APIResourceList]) (gvr schema.GroupVersionResource, namespaced bool, ok bool) {

	if pk.Kind == "" {
		return schema.GroupVersionResource{}, false, false
	}
	var rl *metav1.APIResourceList
	var err error
	if len(discoveryMemo) > 0 && discoveryMemo[0] != nil {
		rl, err = discoveryMemo[0].Get(pk.APIVersion, func() (*metav1.APIResourceList, error) {
			return g.CS.Discovery().ServerResourcesForGroupVersion(pk.APIVersion)
		})
	} else {
		rl, err = g.CS.Discovery().ServerResourcesForGroupVersion(pk.APIVersion)
	}
	if err != nil {
		if apierrors.IsForbidden(err) || kube.IsCRDAbsent(err) {
			logf.FromContext(ctx).V(1).Info("paramKind discovery unavailable — skipping (fail closed)",
				"apiVersion", pk.APIVersion, "kind", pk.Kind, "error", err)
			return schema.GroupVersionResource{}, false, false
		}
		metrics.IncError(g.Queue)
		logf.FromContext(ctx).Error(err, "paramKind discovery failed",
			"apiVersion", pk.APIVersion, "kind", pk.Kind)
		return schema.GroupVersionResource{}, false, false
	}
	if rl != nil {
		for _, r := range rl.APIResources {
			if strings.Contains(r.Name, "/") {
				continue
			}
			if r.Kind == pk.Kind {
				return gv.WithResource(r.Name), r.Namespaced, true
			}
		}
	}
	logf.FromContext(ctx).V(1).Info("paramKind not found in discovery — skipping (fail closed)",
		"apiVersion", pk.APIVersion, "kind", pk.Kind)
	return schema.GroupVersionResource{}, false, false
}

func checkMissingParamRef(ctx context.Context, g *guardstate.Guard,
	p *policyView, bindings []bindingView,
	discoveryMemo ...*state.KeyedSweepMemo[string, *metav1.APIResourceList]) (missing bool, unverifiable bool) {

	if p.ParamKind == nil || len(bindings) == 0 {
		return false, false
	}
	if g.Dyn == nil || g.CS == nil {
		return false, true
	}
	log := logf.FromContext(ctx)
	resolved := false
	var gvr schema.GroupVersionResource
	var namespaced bool

	for _, b := range bindings {
		if b.ParamRef == nil {
			continue
		}
		if b.ParamRef.ParameterNotFoundAction != nil &&
			*b.ParamRef.ParameterNotFoundAction == admissionv1.AllowAction {
			continue
		}
		if !resolved {
			gv, err := schema.ParseGroupVersion(p.ParamKind.APIVersion)
			if err != nil {
				log.V(1).Info("invalid paramKind apiVersion",
					"kind", p.Kind, "policy", p.Name, "apiVersion", p.ParamKind.APIVersion, "error", err)
				return false, true
			}
			var ok bool
			gvr, namespaced, ok = resolveParamGVR(ctx, g, gv, p.ParamKind, discoveryMemo...)
			if !ok {
				return false, true
			}
			resolved = true
		}
		if namespaced && b.ParamRef.Namespace == "" {
			// Per-namespace binding: Kubernetes resolves Name/Selector
			// in the admitted object's namespace per request; never
			// issue a cluster-scoped Get/List.
			continue
		}
		switch {
		case b.ParamRef.Name != "":
			ri := g.Dyn.Resource(gvr)
			var err error
			if namespaced {
				_, err = ri.Namespace(b.ParamRef.Namespace).Get(ctx, b.ParamRef.Name, metav1.GetOptions{})
			} else {
				_, err = ri.Get(ctx, b.ParamRef.Name, metav1.GetOptions{})
			}
			switch {
			case err == nil:
			case apierrors.IsNotFound(err):
				return true, false
			case meta.IsNoMatchError(err):
				log.V(1).Info("paramRef Get no-match — skipping (fail closed)",
					"kind", p.Kind, "policy", p.Name, "param", b.ParamRef.Name, "error", err)
				unverifiable = true
			case apierrors.IsForbidden(err):
				log.V(1).Info("paramRef Get forbidden (403) — skipping",
					"kind", p.Kind, "policy", p.Name, "param", b.ParamRef.Name, "error", err)
				unverifiable = true
			default:
				metrics.IncError(g.Queue)
				log.Error(err, "paramRef Get failed", "kind", p.Kind, "policy", p.Name, "param", b.ParamRef.Name)
				unverifiable = true
			}
		case b.ParamRef.Selector != nil:
			parsedSel, selErr := metav1.LabelSelectorAsSelector(b.ParamRef.Selector)
			if selErr != nil {
				log.V(1).Info("malformed paramRef.selector — skipping (fail closed)",
					"kind", p.Kind, "policy", p.Name, "error", selErr)
				unverifiable = true
				continue
			}
			sel := parsedSel.String()
			ri := g.Dyn.Resource(gvr)
			var listErr error
			var count int
			if namespaced {
				l, e := ri.Namespace(b.ParamRef.Namespace).List(ctx, metav1.ListOptions{LabelSelector: sel, Limit: 1})
				listErr = e
				if l != nil {
					count = len(l.Items)
				}
			} else {
				l, e := ri.List(ctx, metav1.ListOptions{LabelSelector: sel, Limit: 1})
				listErr = e
				if l != nil {
					count = len(l.Items)
				}
			}
			switch {
			case listErr == nil && count == 0:
				return true, false
			case listErr == nil:
			case kube.IsCRDAbsent(listErr):
				log.V(1).Info("paramRef List resource absent — skipping (fail closed)",
					"kind", p.Kind, "policy", p.Name, "selector", sel, "error", listErr)
				unverifiable = true
			case apierrors.IsForbidden(listErr):
				log.V(1).Info("paramRef List forbidden (403) — skipping",
					"kind", p.Kind, "policy", p.Name, "selector", sel, "error", listErr)
				unverifiable = true
			default:
				metrics.IncError(g.Queue)
				log.Error(listErr, "paramRef List failed", "kind", p.Kind, "policy", p.Name, "selector", sel)
				unverifiable = true
			}
		}
	}
	return false, unverifiable
}

func (s *Sweeper) tripPolicy(ctx context.Context, snap *guardstate.Snapshot,
	p *policyView, reason string, now time.Time) (tripped bool, vanished bool, err error) {
	return s.tripPolicyWithFlux(ctx, snap, p, reason, "", "", now)
}

func (s *Sweeper) tripPolicyWithFlux(ctx context.Context, snap *guardstate.Snapshot,
	p *policyView, reason, fluxKind, fluxKey string, now time.Time) (tripped bool, vanished bool, err error) {

	g := snap.G
	log := logf.FromContext(ctx)

	stamp := strings.TrimSpace(now.UTC().Format(time.RFC3339) + " " + reason)
	payload, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]any{
				kube.AnnoCircuitBrokenCELPolicy: stamp,
			},
		},
		"spec": map[string]any{
			"failurePolicy": string(admissionv1.Ignore),
		},
	})
	if err != nil {
		return false, false, fmt.Errorf("marshal CEL trip patch %s: %w", p.key(), err)
	}

	// Emergency Fail -> Ignore flip bypasses heal.Allowed maintenance and
	// fleet-budget holds (matches circuitbreaker/circuit_sweep.go emergencyPatch)
	// so a broken policy cannot deadlock cluster admission during maintenance or
	// budget exhaustion; heal.PatchObject still enforces DryRun and FluxPatchGate
	// (for cost-budget trips with non-empty fluxKind/fluxKey).
	log.Info("PATCH: circuit-breaking CEL policy to failurePolicy=Ignore",
		"kind", p.Kind, "policy", p.Name, "reason", reason)
	var patched *policyView
	tripCtx := ctx
	if fluxKind == "" {
		// Emergency Fail -> Ignore flip is a Tier-0 anti-deadlock breaker
		// exempt from managedFields revert-war enforcement.
		tripCtx = heal.WithTier0Emergency(ctx)
	}
	executed, err := heal.PatchObject(tripCtx, heal.MutationOpts{
		CS:       g.CS,
		Obj:      p.Object,
		Action:   "trip-cel-policy",
		Now:      now,
		FluxKind: fluxKind,
		FluxKey:  fluxKey,
	}, func(ctx context.Context) error {
		var perr error
		patched, perr = p.patchFn(ctx, payload)
		return perr
	})
	if err != nil {
		switch {
		case apierrors.IsForbidden(err):
			log.V(1).Info("WARN: CEL circuit-breaker trip patch forbidden (403) — skipping",
				"kind", p.Kind, "policy", p.Name, "error", err)
			return false, false, nil
		case kube.IsCRDAbsent(err):
			log.V(1).Info("WARN: CEL circuit-breaker trip patch target not found (404) — skipping",
				"kind", p.Kind, "policy", p.Name, "error", err)
			return false, true, nil
		default:
			log.Error(err, "CEL circuit-breaker trip patch failed", "kind", p.Kind, "policy", p.Name)
			heal.Escalate(ctx, heal.EscalationEvent{
				SourceModule:      "admission-webhook-guard",
				Severity:          "critical",
				GuardrailReason:   "cel_circuit_breaker_patch_failed",
				TargetKind:        p.Kind,
				TargetName:        p.Name,
				EvidenceSummary:   fmt.Sprintf("Failed to trip CEL policy %s/%s to Ignore: %v", p.Kind, p.Name, err),
				ManualRunbookHint: fmt.Sprintf("Inspect %s %s and its paramRef/webhook health immediately", p.Kind, p.Name),
			})
			return false, false, fmt.Errorf("trip CEL policy %s: %w", p.key(), err)
		}
	}
	if !executed {
		return false, false, nil
	}
	p.applyPatched(patched)
	metrics.CELPolicyActionsTotal.WithLabelValues(p.Kind, "trip").Inc()
	return true, false, nil
}

func (s *Sweeper) restorePolicy(ctx context.Context, snap *guardstate.Snapshot,
	p *policyView, now time.Time) (restored bool, vanished bool, err error) {

	g := snap.G
	log := logf.FromContext(ctx)
	gateKey := "cel_breaker_restore/" + p.key()
	// Recovery Ignore -> Fail bypasses FluxPatchGate so a Flux loop never
	// strands a healthy policy fail-open.
	proceed, unverifiable := heal.Allowed(ctx, log, heal.GateOpts{Verdict: g.Verdict, CS: g.CS, Dyn: g.Dyn, Heals: &s.heals, Key: gateKey, Now: now, SkipPartitionGuard: true})
	if unverifiable {
		metrics.IncError(g.Queue)
	}
	if !proceed {
		return false, false, nil
	}

	payload, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]any{
				kube.AnnoCircuitBrokenCELPolicy: nil,
			},
		},
		"spec": map[string]any{
			"failurePolicy": string(admissionv1.Fail),
		},
	}, json.FormatNilMapAsNull(true))
	if err != nil {
		heal.ResolvePolicy(ctx, nil).RefundFleetBudget(ctx, now)
		return false, false, fmt.Errorf("marshal CEL restore patch %s: %w", p.key(), err)
	}

	log.Info("PATCH: restoring CEL policy to failurePolicy=Fail",
		"kind", p.Kind, "policy", p.Name)
	var patched *policyView
	executed, err := heal.PatchObject(heal.WithTier0Emergency(ctx), heal.MutationOpts{
		CS:            g.CS,
		Obj:           p.Object,
		Action:        "restore-cel-policy",
		Now:           now,
		BudgetGranted: true,
	}, func(ctx context.Context) error {
		var perr error
		patched, perr = p.patchFn(ctx, payload)
		return perr
	})
	if err != nil {
		switch {
		case apierrors.IsForbidden(err):
			log.V(1).Info("WARN: CEL circuit-breaker restore patch forbidden (403) — skipping",
				"kind", p.Kind, "policy", p.Name, "error", err)
			return false, false, nil
		case kube.IsCRDAbsent(err):
			log.V(1).Info("WARN: CEL circuit-breaker restore patch target not found (404) — skipping",
				"kind", p.Kind, "policy", p.Name, "error", err)
			return false, true, nil
		default:
			log.Error(err, "CEL circuit-breaker restore patch failed", "kind", p.Kind, "policy", p.Name)
			return false, false, fmt.Errorf("restore CEL policy %s: %w", p.key(), err)
		}
	}
	if !executed {
		return false, false, nil
	}
	p.applyPatched(patched)
	metrics.CELPolicyActionsTotal.WithLabelValues(p.Kind, "restore").Inc()
	return true, false, nil
}
