// cel_map_reinvocation.go — Wave 3 P2 #15 (global #22): MutatingAdmissionPolicy
// (CEL) reinvocationPolicy: IfNeeded overlap detection (policy<->policy and
// policy<->IfNeeded MutatingWebhookConfiguration) correlated with CEL runtime
// cost budget exhaustion, plus an opt-in circuit breaker
// (NODE_AUTOMATION_CEL_MAP_REINVOCATION_BREAKER_ENABLED, default false) with
// parity to webhook_reinvocation_breaker.
//
// Default posture is strictly observe-only: emits the colocated Prometheus
// gauge node_automation_cel_map_reinvocation_overlap and a 1h-deduped Warning
// Event (CELMAPReinvocationOverlap). When the opt-in breaker is enabled and
// overlapping IfNeeded rules coincide with active CEL runtime cost budget
// exhaustion (PromQL or K8s Events), non-protected policies are flipped
// reinvocationPolicy: IfNeeded -> Never and auto-restored to IfNeeded after
// clean sweeps (restore runs even when the breaker knob is disabled so tripped
// policies are never stranded at Never).
package celpolicy

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

const (
	celMAPReinvocationOverlapEventReason = "CELMAPReinvocationOverlap"

	mapPeerKindPolicy  = "mutating_admission_policy"
	mapPeerKindWebhook = "mutating_webhook"
)

var (
	celMAPReinvocationOverlapGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_cel_map_reinvocation_overlap",
		Help: "1 while a MutatingAdmissionPolicy with reinvocationPolicy=IfNeeded overlaps another IfNeeded MutatingAdmissionPolicy or MutatingWebhookConfiguration on matching resource rules.",
	}, []string{"policy", "peer_kind", "peer"})

	celMAPReinvocationBrokenGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_cel_map_reinvocation_broken",
		Help: "1 while a MutatingAdmissionPolicy is circuit-broken from reinvocationPolicy=IfNeeded to Never due to overlapping IfNeeded rules and CEL runtime cost budget exhaustion.",
	}, []string{"policy"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		celMAPReinvocationOverlapGauge,
		celMAPReinvocationBrokenGauge,
	)
}

type mapOverlapKey struct {
	policy, peerKind, peer string
}

type mapOverlapPeer struct {
	kind       string
	name       string
	sampleRule string
}

type mapOverlapResult struct {
	peers      []mapOverlapPeer
	sampleRule string
}

func policyToIfNeededEntry(p *policyView) (guardstate.IfNeededWebhookEntry, bool) {
	if p == nil || p.MatchConstraints == nil {
		return guardstate.IfNeededWebhookEntry{}, false
	}
	rules := toRuleWithOps(p.MatchConstraints.ResourceRules)
	if len(rules) == 0 {
		return guardstate.IfNeededWebhookEntry{}, false
	}
	return guardstate.IfNeededWebhookEntry{
		CfgName:    p.Name,
		CfgUID:     p.UID,
		HookName:   p.Name,
		NSSel:      p.MatchConstraints.NamespaceSelector,
		ObjSel:     p.MatchConstraints.ObjectSelector,
		MatchConds: p.MatchConditions,
		Rules:      rules,
	}, true
}

func collectIfNeededMWCEntries(mwc *admissionv1.MutatingWebhookConfigurationList) []guardstate.IfNeededWebhookEntry {
	if mwc == nil {
		return nil
	}
	var out []guardstate.IfNeededWebhookEntry
	for i := range mwc.Items {
		cfg := &mwc.Items[i]
		if cfg.DeletionTimestamp != nil {
			continue
		}
		for j := range cfg.Webhooks {
			w := &cfg.Webhooks[j]
			if w.ReinvocationPolicy == nil || *w.ReinvocationPolicy != admissionv1.IfNeededReinvocationPolicy {
				continue
			}
			if len(w.Rules) == 0 {
				continue
			}
			svcNS, svcName := "", ""
			if w.ClientConfig.Service != nil {
				svcNS = w.ClientConfig.Service.Namespace
				svcName = w.ClientConfig.Service.Name
			}
			out = append(out, guardstate.IfNeededWebhookEntry{
				CfgName:    cfg.Name,
				CfgUID:     cfg.UID,
				HookName:   w.Name,
				SvcNS:      svcNS,
				SvcName:    svcName,
				NSSel:      w.NamespaceSelector,
				ObjSel:     w.ObjectSelector,
				MatchConds: w.MatchConditions,
				Rules:      w.Rules,
			})
		}
	}
	return out
}

func findMAPReinvocationOverlaps(
	policies []policyView,
	bindings map[string][]bindingView,
	mwcEntries []guardstate.IfNeededWebhookEntry,
	includeBroken bool,
) map[string]mapOverlapResult {
	type indexedPolicy struct {
		name  string
		entry guardstate.IfNeededWebhookEntry
	}
	var active []indexedPolicy
	for i := range policies {
		p := &policies[i]
		// Unbound MutatingAdmissionPolicies are never invoked by kube-apiserver;
		// exclude them from overlap/trip calculations (already-broken ones still
		// route through auto-restore below).
		if len(bindings[p.Name]) == 0 {
			continue
		}
		isIfNeeded := p.ReinvocationPolicy == admissionv1.IfNeededReinvocationPolicy
		isBroken := p.Annotations[kube.AnnoCircuitBrokenCELReinvocation] != ""
		if !isIfNeeded && (!includeBroken || !isBroken) {
			continue
		}
		entry, ok := policyToIfNeededEntry(p)
		if !ok {
			continue
		}
		active = append(active, indexedPolicy{name: p.Name, entry: entry})
	}
	if len(active) == 0 {
		return nil
	}

	out := map[string]mapOverlapResult{}
	addPeer := func(policyName, peerKind, peerName, sampleRule string) {
		res := out[policyName]
		for _, existing := range res.peers {
			if existing.kind == peerKind && existing.name == peerName {
				return
			}
		}
		res.peers = append(res.peers, mapOverlapPeer{
			kind:       peerKind,
			name:       peerName,
			sampleRule: sampleRule,
		})
		if res.sampleRule == "" {
			res.sampleRule = sampleRule
		}
		out[policyName] = res
	}

	// Policy <-> Policy overlaps.
	for i := 0; i < len(active); i++ {
		for j := i + 1; j < len(active); j++ {
			if active[i].name == active[j].name {
				continue
			}
			if ruleDesc, ok := guardstate.IfNeededEntriesOverlap(active[i].entry, active[j].entry); ok {
				addPeer(active[i].name, mapPeerKindPolicy, active[j].name, ruleDesc)
				addPeer(active[j].name, mapPeerKindPolicy, active[i].name, ruleDesc)
			}
		}
	}

	// Policy <-> IfNeeded MutatingWebhookConfiguration overlaps.
	for i := range active {
		for j := range mwcEntries {
			if ruleDesc, ok := guardstate.IfNeededEntriesOverlap(active[i].entry, mwcEntries[j]); ok {
				peerName := mwcEntries[j].CfgName + "/" + mwcEntries[j].HookName
				addPeer(active[i].name, mapPeerKindWebhook, peerName, ruleDesc)
			}
		}
	}

	for name, res := range out {
		slices.SortFunc(res.peers, func(a, b mapOverlapPeer) int {
			if c := cmp.Compare(a.kind, b.kind); c != 0 {
				return c
			}
			return cmp.Compare(a.name, b.name)
		})
		out[name] = res
	}
	return out
}

func (s *Sweeper) sweepMAPReinvocation(
	ctx context.Context,
	snap *guardstate.Snapshot,
	mutCensus *kindCensus,
	errPolicies map[string]bool,
	eventErrPolicies map[string]bool,
	promErrs map[string]error,
	evErrUnverifiable bool,
) error {
	s.mapReinvocationOverlapEmitted.Begin()
	s.mapReinvocationBrokenEmitted.Begin()

	g := snap.G
	log := logf.FromContext(ctx)
	now := g.Now.Now()

	if mutCensus == nil || mutCensus.absent {
		s.mapReinvocationOverlapEmitted.Prune(celMAPReinvocationOverlapGauge.DeleteLabelValues)
		s.mapReinvocationBrokenEmitted.Prune(celMAPReinvocationBrokenGauge.DeleteLabelValues)
		s.mapReinvocationFaultSince.Prune(func(string) bool { return false })
		s.mapReinvocationRecoverStreak.Prune(func(string) bool { return false })
		return nil
	}
	if mutCensus.skipped {
		for k, lv := range s.mapReinvocationOverlapEmitted.Last() {
			s.mapReinvocationOverlapEmitted.Emit(k, lv...)
		}
		for k, lv := range s.mapReinvocationBrokenEmitted.Last() {
			s.mapReinvocationBrokenEmitted.Emit(k, lv...)
		}
		return nil
	}

	var mwcEntries []guardstate.IfNeededWebhookEntry
	if snap.MWCErr == nil && snap.MWC != nil {
		mwcEntries = collectIfNeededMWCEntries(snap.MWC)
	} else {
		// MWC list unavailable: preserve prior policy<->webhook overlap series
		// rather than falsely pruning them during an MWC list flap.
		for k, lv := range s.mapReinvocationOverlapEmitted.Last() {
			if k.peerKind == mapPeerKindWebhook {
				s.mapReinvocationOverlapEmitted.Emit(k, lv...)
			}
		}
	}

	// 1. Observe-only overlap detection (active IfNeeded MAPs).
	observedOverlaps := findMAPReinvocationOverlaps(mutCensus.policies, mutCensus.bindings, mwcEntries, false)
	for i := range mutCensus.policies {
		p := &mutCensus.policies[i]
		ov, ok := observedOverlaps[p.Name]
		if !ok || len(ov.peers) == 0 {
			continue
		}
		peerDescs := make([]string, 0, len(ov.peers))
		for _, peer := range ov.peers {
			k := mapOverlapKey{policy: p.Name, peerKind: peer.kind, peer: peer.name}
			s.mapReinvocationOverlapEmitted.Set(celMAPReinvocationOverlapGauge, 1, k, p.Name, peer.kind, peer.name)
			peerDescs = append(peerDescs, peer.kind+"/"+peer.name)
		}

		costActive := mapCostBudgetActive(p, ov.peers, errPolicies, eventErrPolicies)
		cdKey := "map-reinvocation-overlap/" + p.Name
		if !s.celAuditEventCooldown.CooledDown(cdKey, danglingEventCooldown, now) {
			note := fmt.Sprintf(
				"MutatingAdmissionPolicy %q has reinvocationPolicy=IfNeeded overlapping on (%s) with [%s]",
				p.Name, ov.sampleRule, strings.Join(peerDescs, ", "),
			)
			if costActive {
				note += "; CEL runtime cost budget exhaustion observed"
			}
			if err := k8sevents.EmitWarningEvent(ctx, g.CS, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("cel-map-reinvocation."+p.Name, cdKey, now),
				Namespace: metav1.NamespaceDefault,
				Regarding: corev1.ObjectReference{
					APIVersion: cmp.Or(p.APIVersion, "admissionregistration.k8s.io/v1"),
					Kind:       "MutatingAdmissionPolicy",
					Name:       p.Name,
					UID:        p.UID,
				},
				Reason:            celMAPReinvocationOverlapEventReason,
				Note:              note,
				ReportingInstance: g.Queue,
				Now:               now,
			}); err != nil {
				log.V(1).Info("CEL MAP reinvocation overlap Warning Event emit failed",
					"policy", p.Name, "error", err)
			} else {
				s.celAuditEventCooldown.Stamp(cdKey, now)
			}
		}
	}

	// 2. Opt-in circuit breaker (IfNeeded -> Never when overlapping AND CEL
	// runtime cost budget exhaustion is active) + clean-sweep auto-restore
	// (runs even when breaker is disabled so tripped policies never strand).
	auditOnly := auditOnlyForContext(ctx)
	allowTrip := g.CELMAPReinvocationBreakerEnabled && !auditOnly
	effectiveOverlaps := findMAPReinvocationOverlaps(mutCensus.policies, mutCensus.bindings, mwcEntries, true)
	unverifiable := promErrs[KindMutatingPolicy] != nil || evErrUnverifiable || snap.MWCErr != nil

	liveNames := map[string]bool{}
	faultActiveNames := map[string]bool{}
	var patchErrs []error
	for i := range mutCensus.policies {
		p := &mutCensus.policies[i]
		liveNames[p.Name] = true
		isBroken := p.Annotations[kube.AnnoCircuitBrokenCELReinvocation] != ""
		ov, hasOverlap := effectiveOverlaps[p.Name]
		costActive := hasOverlap && mapCostBudgetActive(p, ov.peers, errPolicies, eventErrPolicies)
		protected := isProtectedMAPReinvocation(ctx, g, p)

		if auditOnly {
			if isBroken {
				s.mapReinvocationBrokenEmitted.Set(celMAPReinvocationBrokenGauge, 1, p.Name, p.Name)
			}
			s.mapReinvocationRecoverStreak.Reset(p.Name)
			continue
		}

		if !isBroken {
			s.mapReinvocationRecoverStreak.Reset(p.Name)
			if !allowTrip || protected || p.ReinvocationPolicy != admissionv1.IfNeededReinvocationPolicy ||
				len(mutCensus.bindings[p.Name]) == 0 {
				continue
			}
			if !hasOverlap || !costActive {
				// Transient PromQL/Event/MWC flap: preserve any already-maturing
				// trip timer without starting a new one.
				if unverifiable {
					faultActiveNames[p.Name] = true
				}
				continue
			}
			faultActiveNames[p.Name] = true
			first, _ := s.mapReinvocationFaultSince.Observe(p.Name, now)
			if now.Sub(first) < s.effTripWindow() {
				continue
			}
			reason := mapReinvocationTripReason(ov)
			tripped, vanished, err := s.tripMAPReinvocation(ctx, g, p, reason, now)
			if err != nil {
				patchErrs = append(patchErrs, err)
				continue
			}
			if vanished {
				delete(liveNames, p.Name)
				delete(faultActiveNames, p.Name)
				continue
			}
			if tripped {
				s.mapReinvocationBrokenEmitted.Set(celMAPReinvocationBrokenGauge, 1, p.Name, p.Name)
			}
			continue
		}

		// Policy currently carries kube.AnnoCircuitBrokenCELReinvocation.
		// Protected/allowlisted policies bypass fault re-assertion and route straight to restore.
		faultActive := hasOverlap && costActive
		if !protected && (faultActive || unverifiable) {
			s.mapReinvocationRecoverStreak.Reset(p.Name)
			if allowTrip && p.ReinvocationPolicy != admissionv1.NeverReinvocationPolicy {
				reason := "fault_reassert"
				if hasOverlap {
					reason = mapReinvocationTripReason(ov)
				}
				_, vanished, err := s.tripMAPReinvocation(ctx, g, p, reason, now)
				if err != nil {
					patchErrs = append(patchErrs, err)
				}
				if vanished {
					delete(liveNames, p.Name)
					continue
				}
			}
			s.mapReinvocationBrokenEmitted.Set(celMAPReinvocationBrokenGauge, 1, p.Name, p.Name)
			continue
		}

		// Clean sweep on a previously tripped policy (runs even when breaker is disabled).
		streak := s.mapReinvocationRecoverStreak.Hit(p.Name)
		if streak < s.effRecoverCycles() {
			s.mapReinvocationBrokenEmitted.Set(celMAPReinvocationBrokenGauge, 1, p.Name, p.Name)
			continue
		}
		restored, vanished, err := s.restoreMAPReinvocation(ctx, g, p, now)
		if err != nil {
			patchErrs = append(patchErrs, err)
			s.mapReinvocationBrokenEmitted.Set(celMAPReinvocationBrokenGauge, 1, p.Name, p.Name)
			continue
		}
		if vanished {
			s.mapReinvocationRecoverStreak.Reset(p.Name)
			delete(liveNames, p.Name)
			continue
		}
		if !restored {
			s.mapReinvocationBrokenEmitted.Set(celMAPReinvocationBrokenGauge, 1, p.Name, p.Name)
			continue
		}
		s.mapReinvocationRecoverStreak.Reset(p.Name)
	}

	s.mapReinvocationOverlapEmitted.Prune(celMAPReinvocationOverlapGauge.DeleteLabelValues)
	s.mapReinvocationBrokenEmitted.Prune(celMAPReinvocationBrokenGauge.DeleteLabelValues)
	s.mapReinvocationFaultSince.Prune(func(k string) bool { return faultActiveNames[k] })
	s.mapReinvocationRecoverStreak.Prune(func(k string) bool { return liveNames[k] })
	return errors.Join(patchErrs...)
}

func mapCostBudgetActive(p *policyView, peers []mapOverlapPeer, errPolicies, eventErrPolicies map[string]bool) bool {
	if p.StatusCostBudgetErr || errPolicies[p.key()] || eventErrPolicies[p.key()] {
		return true
	}
	for _, peer := range peers {
		if peer.kind != mapPeerKindPolicy {
			continue
		}
		peerKey := KindMutatingPolicy + "/" + peer.name
		if errPolicies[peerKey] || eventErrPolicies[peerKey] {
			return true
		}
	}
	return false
}

func isProtectedMAPReinvocation(ctx context.Context, g *guardstate.Guard, p *policyView) bool {
	if guardstate.IsSecurityAllowlistedObject(ctx, g.SecurityAllowlist, p.Object, p.Name, p.key()) {
		return true
	}
	if p.MatchConstraints != nil && guardstate.IsK0smotronOrCAPICRDOnlyRules(toRuleWithOps(p.MatchConstraints.ResourceRules)) {
		return true
	}
	return false
}

func mapReinvocationTripReason(ov mapOverlapResult) string {
	peers := make([]string, 0, len(ov.peers))
	for _, peer := range ov.peers {
		peers = append(peers, peer.kind+"/"+peer.name)
	}
	return fmt.Sprintf("reinvocation_overlap(%s)+cel_cost_budget with [%s]",
		ov.sampleRule, strings.Join(peers, ","))
}

func (s *Sweeper) tripMAPReinvocation(
	ctx context.Context,
	g *guardstate.Guard,
	p *policyView,
	reason string,
	now time.Time,
) (tripped bool, vanished bool, err error) {
	log := logf.FromContext(ctx)
	stamp := strings.TrimSpace(now.UTC().Format(time.RFC3339) + " " + reason)
	payload, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]any{
				kube.AnnoCircuitBrokenCELReinvocation: stamp,
			},
		},
		"spec": map[string]any{
			"reinvocationPolicy": string(admissionv1.NeverReinvocationPolicy),
		},
	})
	if err != nil {
		return false, false, fmt.Errorf("marshal CEL MAP reinvocation trip patch %s: %w", p.Name, err)
	}

	log.Info("CIRCUIT-TRIP: overlapping IfNeeded MutatingAdmissionPolicy with CEL cost-budget exhaustion — patching reinvocationPolicy=Never",
		"policy", p.Name, "reason", reason)
	var patched *policyView
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:       g.CS,
		Obj:      p.Object,
		Action:   "trip-cel-map-reinvocation",
		Now:      now,
		FluxKind: p.Kind,
		FluxKey:  "cel_map_reinvocation_breaker/" + p.Name,
	}, func(ctx context.Context) error {
		var perr error
		patched, perr = p.patchFn(ctx, payload)
		return perr
	})
	if err != nil {
		switch {
		case apierrors.IsForbidden(err):
			log.V(1).Info("WARN: CEL MAP reinvocation trip patch forbidden (403) — skipping",
				"policy", p.Name, "error", err)
			return false, false, nil
		case kube.IsCRDAbsent(err):
			log.V(1).Info("WARN: CEL MAP reinvocation trip patch target not found (404) — skipping",
				"policy", p.Name, "error", err)
			return false, true, nil
		default:
			log.Error(err, "CEL MAP reinvocation trip patch failed", "policy", p.Name)
			return false, false, fmt.Errorf("trip CEL MAP reinvocation %s: %w", p.Name, err)
		}
	}
	if !executed {
		return false, false, nil
	}
	p.applyPatched(patched)
	heal.Escalate(ctx, heal.EscalationEvent{
		SourceModule:      g.Queue,
		Severity:          "warning",
		GuardrailReason:   "cel_map_reinvocation_cost_budget",
		TargetKind:        "MutatingAdmissionPolicy",
		TargetName:        p.Name,
		EvidenceSummary:   fmt.Sprintf("MutatingAdmissionPolicy %s tripped reinvocationPolicy IfNeeded->Never (%s)", p.Name, reason),
		ManualRunbookHint: fmt.Sprintf("Audit MutatingAdmissionPolicy %s matchConstraints/matchConditions overlapping with other IfNeeded policies/webhooks and reduce CEL expression cost", p.Name),
	})
	return true, false, nil
}

func (s *Sweeper) restoreMAPReinvocation(
	ctx context.Context,
	g *guardstate.Guard,
	p *policyView,
	now time.Time,
) (restored bool, vanished bool, err error) {
	log := logf.FromContext(ctx)
	payload, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]any{
				kube.AnnoCircuitBrokenCELReinvocation: nil,
			},
		},
		"spec": map[string]any{
			"reinvocationPolicy": string(admissionv1.IfNeededReinvocationPolicy),
		},
	}, json.FormatNilMapAsNull(true))
	if err != nil {
		return false, false, fmt.Errorf("marshal CEL MAP reinvocation restore patch %s: %w", p.Name, err)
	}

	log.Info("RECOVER: restoring MutatingAdmissionPolicy reinvocationPolicy=IfNeeded after clean sweeps",
		"policy", p.Name)
	var patched *policyView
	// Pure restore is exempt from FluxPatchGate and revert-war enforcement so
	// a tripped Flux loop never strands a healthy policy at Never.
	executed, err := heal.PatchObject(heal.WithTier0Emergency(ctx), heal.MutationOpts{
		CS:     g.CS,
		Obj:    p.Object,
		Action: "restore-cel-map-reinvocation",
		Now:    now,
	}, func(ctx context.Context) error {
		var perr error
		patched, perr = p.patchFn(ctx, payload)
		return perr
	})
	if err != nil {
		switch {
		case apierrors.IsForbidden(err):
			log.V(1).Info("WARN: CEL MAP reinvocation restore patch forbidden (403) — skipping",
				"policy", p.Name, "error", err)
			return false, false, nil
		case kube.IsCRDAbsent(err):
			log.V(1).Info("WARN: CEL MAP reinvocation restore patch target not found (404) — skipping",
				"policy", p.Name, "error", err)
			return false, true, nil
		default:
			log.Error(err, "CEL MAP reinvocation restore patch failed", "policy", p.Name)
			return false, false, fmt.Errorf("restore CEL MAP reinvocation %s: %w", p.Name, err)
		}
	}
	if !executed {
		return false, false, nil
	}
	p.applyPatched(patched)
	return true, false, nil
}
