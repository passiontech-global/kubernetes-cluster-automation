// reinvocation_breaker.go — opt-in latency-correlated active circuit breaker
// for overlapping MutatingWebhookConfiguration entries using
// reinvocationPolicy: IfNeeded.
//
// Design invariants:
//   - Only trips when overlapping IfNeeded webhooks correlate with an active
//     apiserver_admission_webhook_* p99 latency spike.
//   - On k0smotron hosted-child clusters without apiserver_* PromQL metrics
//     (ShouldRunAPIServerPromQL == false), cleanly degrades to posture-audit-only
//     with zero false trips and zero error metric spam.
//   - Preserves security allowlist, AnnoWebhookNeverFailOpen, and kmc-* /
//     k0smotron / CAPI CRD protection from guardstate.
//   - Always runs the healthy restore path (RecoverConfirmSweeps) even when
//     disabled/kill-switched so tripped webhooks never stay stranded at Never.
package circuitbreaker

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// ReinvocationBrokenAnno records comma-separated sub-webhook names whose
// reinvocationPolicy was flipped IfNeeded -> Never by the reinvocation breaker.
const ReinvocationBrokenAnno = "passiontech.dev/circuit-broken-reinvocation"

// WebhookReinvocationBroken tracks active reinvocationPolicy: IfNeeded -> Never
// circuit-breaker trips per (config, webhook).
var WebhookReinvocationBroken = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_webhook_reinvocation_broken",
	Help: "1 while a MutatingWebhookConfiguration sub-webhook is tripped from reinvocationPolicy=IfNeeded to Never.",
}, []string{"config", "webhook"})

func init() {
	ctrlmetrics.Registry.MustRegister(WebhookReinvocationBroken)
}

type reinvocationKey struct {
	config, webhook string
}

func (s *circuitSweep) sweepReinvocationBreaker(ctx context.Context) error {
	s.b.reinvocationBrokenEmitted.Begin()
	recoverSeen := map[string]bool{}
	defer s.b.reinvocationRecoverStreak.Prune(func(k string) bool { return recoverSeen[k] })

	if s.snap.MWCErr != nil || s.snap.MWC == nil {
		return nil
	}

	g := s.g
	canTrip := s.allowTrips && g.ReinvocationBreakerEnabled &&
		!s.latency.promSuppressedByTopology && !s.latency.queryError && g.PromEndpoint != ""

	var wantTrip map[string]map[string]string
	if canTrip {
		overlaps := guardstate.FindEffectiveReinvocationOverlaps(s.snap.MWC, func(_ string, hookName string, annos map[string]string) bool {
			return guardstate.ParseCircuitAnnotation(annos[ReinvocationBrokenAnno])[hookName]
		})
		if len(overlaps) > 0 {
			wantTrip = collectLatencyCorrelatedOverlaps(ctx, s.snap, overlaps, s.latency.p99Breaches)
		}
	}

	var errs []error
	for i := range s.snap.MWC.Items {
		cfg := &s.snap.MWC.Items[i]
		if cfg.DeletionTimestamp != nil {
			continue
		}
		broken := guardstate.ParseCircuitAnnotation(cfg.Annotations[ReinvocationBrokenAnno])
		cfgTrips := wantTrip[cfg.Name]
		if len(broken) == 0 && len(cfgTrips) == 0 {
			continue
		}

		if err := s.reconcileMWCReinvocation(ctx, cfg, broken, cfgTrips, canTrip, recoverSeen); err != nil {
			errs = append(errs, err)
		}
	}

	s.b.reinvocationBrokenEmitted.Prune(WebhookReinvocationBroken.DeleteLabelValues)
	return errors.Join(errs...)
}

func collectLatencyCorrelatedOverlaps(
	ctx context.Context,
	snap *guardstate.Snapshot,
	overlaps []guardstate.IfNeededOverlapMatch,
	p99Breaches map[string]float64,
) map[string]map[string]string {
	if len(p99Breaches) == 0 {
		return nil
	}
	cfgByName := make(map[string]*admissionv1.MutatingWebhookConfiguration, len(snap.MWC.Items))
	for i := range snap.MWC.Items {
		c := &snap.MWC.Items[i]
		cfgByName[c.Name] = c
	}

	out := map[string]map[string]string{}
	for _, m := range overlaps {
		e := m.Entry
		spikedHook, p99Val, correlated := matchOverlapLatencySpike(e.HookName, m.Peers, p99Breaches)
		if !correlated {
			continue
		}
		if guardstate.IsProtectedMutatingWebhook(ctx, snap, e, cfgByName[e.CfgName]) {
			continue
		}
		if out[e.CfgName] == nil {
			out[e.CfgName] = map[string]string{}
		}
		out[e.CfgName][e.HookName] = fmt.Sprintf(
			"overlapping IfNeeded webhook with %s (%s) correlated with p99=%.3fs on %s",
			strings.Join(m.Peers, ","), m.SampleRule, p99Val, spikedHook,
		)
	}
	return out
}

func matchOverlapLatencySpike(hookName string, peers []string, p99Breaches map[string]float64) (string, float64, bool) {
	if v, ok := p99Breaches[hookName]; ok && v > 0 {
		return hookName, v, true
	}
	for _, peer := range peers {
		_, peerHook, ok := strings.Cut(peer, "/")
		if !ok {
			peerHook = peer
		}
		if v, spiked := p99Breaches[peerHook]; spiked && v > 0 {
			return peerHook, v, true
		}
	}
	return "", 0, false
}

func (s *circuitSweep) reconcileMWCReinvocation(
	ctx context.Context,
	cfg *admissionv1.MutatingWebhookConfiguration,
	broken map[string]bool,
	cfgTrips map[string]string,
	canTrip bool,
	recoverSeen map[string]bool,
) error {
	log := logf.FromContext(ctx)
	nextBroken := maps.Clone(broken)
	if nextBroken == nil {
		nextBroken = map[string]bool{}
	}
	present := make(map[string]bool, len(cfg.Webhooks))
	var hookMerges []map[string]any
	var newTrips []string
	var recovered []string
	var stillBroken []string
	var tripReasons []string

	for j := range cfg.Webhooks {
		w := &cfg.Webhooks[j]
		present[w.Name] = true
		k := cfg.Name + "/" + w.Name
		wasBroken := broken[w.Name]
		if wasBroken {
			spiking := canTrip && cfgTrips[w.Name] != ""
			held := s.latency.queryError || spiking
			if held {
				stillBroken = append(stillBroken, w.Name)
				s.b.reinvocationRecoverStreak.Reset(k)
				if w.ReinvocationPolicy == nil || *w.ReinvocationPolicy != admissionv1.NeverReinvocationPolicy {
					hookMerges = append(hookMerges, map[string]any{
						"name":               w.Name,
						"reinvocationPolicy": string(admissionv1.NeverReinvocationPolicy),
					})
				}
				continue
			}
			recoverSeen[k] = true
			streak := s.b.reinvocationRecoverStreak.Hit(k)
			if streak < RecoverConfirmSweeps {
				stillBroken = append(stillBroken, w.Name)
				continue
			}
			// Confirmed healthy recovery: restore IfNeeded and clear annotation.
			delete(nextBroken, w.Name)
			recovered = append(recovered, w.Name)
			if w.ReinvocationPolicy == nil || *w.ReinvocationPolicy != admissionv1.IfNeededReinvocationPolicy {
				hookMerges = append(hookMerges, map[string]any{
					"name":               w.Name,
					"reinvocationPolicy": string(admissionv1.IfNeededReinvocationPolicy),
				})
			}
			continue
		}

		reason := cfgTrips[w.Name]
		if canTrip && reason != "" && w.ReinvocationPolicy != nil && *w.ReinvocationPolicy == admissionv1.IfNeededReinvocationPolicy {
			nextBroken[w.Name] = true
			newTrips = append(newTrips, w.Name)
			tripReasons = append(tripReasons, reason)
			hookMerges = append(hookMerges, map[string]any{
				"name":               w.Name,
				"reinvocationPolicy": string(admissionv1.NeverReinvocationPolicy),
			})
		}
	}

	var dropped []string
	for name := range nextBroken {
		if !present[name] {
			delete(nextBroken, name)
			dropped = append(dropped, name)
		}
	}

	reemitCarryForward := func() {
		for name := range broken {
			if present[name] {
				s.b.reinvocationBrokenEmitted.Set(WebhookReinvocationBroken, 1,
					reinvocationKey{config: cfg.Name, webhook: name}, cfg.Name, name)
			}
		}
	}

	newAnno := strings.Join(slices.Sorted(maps.Keys(nextBroken)), ",")
	annoChanged := newAnno != cfg.Annotations[ReinvocationBrokenAnno]
	if len(hookMerges) == 0 && !annoChanged {
		for _, name := range stillBroken {
			s.b.reinvocationBrokenEmitted.Set(WebhookReinvocationBroken, 1,
				reinvocationKey{config: cfg.Name, webhook: name}, cfg.Name, name)
		}
		return nil
	}

	patchDoc := map[string]any{}
	if annoChanged {
		var annoVal any
		if newAnno != "" {
			annoVal = newAnno
		}
		patchDoc["metadata"] = map[string]any{
			"annotations": map[string]any{ReinvocationBrokenAnno: annoVal},
		}
	}
	if len(hookMerges) > 0 {
		patchDoc["webhooks"] = hookMerges
	}
	payload, err := json.Marshal(patchDoc)
	if err != nil {
		reemitCarryForward()
		return fmt.Errorf("marshal reinvocation patch %s: %w", cfg.Name, err)
	}

	var fluxKind, fluxKey string
	patchCtx := ctx
	// Exempt pure restore patches so a tripped FluxPatchGate never strands
	// a healthy MutatingWebhookConfiguration with reinvocationPolicy=Never.
	if !(len(newTrips) == 0 && len(stillBroken) == 0 && len(recovered) > 0) {
		fluxKind = "MutatingWebhookConfiguration"
		fluxKey = "reinvocation_breaker/" + cfg.Name
	} else {
		patchCtx = heal.WithTier0Emergency(ctx)
	}

	executed, err := heal.PatchObject(patchCtx, heal.MutationOpts{
		CS:       s.g.CS,
		Obj:      cfg,
		Action:   "reinvocation-circuit-breaker",
		Now:      s.now,
		FluxKind: fluxKind,
		FluxKey:  fluxKey,
	}, func(ctx context.Context) error {
		patched, perr := s.g.CS.AdmissionregistrationV1().MutatingWebhookConfigurations().
			Patch(ctx, cfg.Name, types.StrategicMergePatchType, payload, metav1.PatchOptions{})
		if perr != nil {
			return perr
		}
		s.snap.SetMWC(patched)
		return nil
	})
	if err != nil {
		reemitCarryForward()
		if apierrors.IsForbidden(err) || kube.IsCRDAbsent(err) {
			log.V(1).Info("WARN: reinvocation circuit breaker patch rejected (403/404) — skipping",
				"config", cfg.Name, "error", err)
			return nil
		}
		log.Error(err, "reinvocation circuit breaker patch failed", "config", cfg.Name)
		return fmt.Errorf("reinvocation patch %s: %w", cfg.Name, err)
	}
	if !executed {
		reemitCarryForward()
		return nil
	}

	for _, name := range dropped {
		WebhookReinvocationBroken.DeleteLabelValues(cfg.Name, name)
	}
	for _, name := range recovered {
		s.b.reinvocationRecoverStreak.Reset(cfg.Name + "/" + name)
		WebhookReinvocationBroken.DeleteLabelValues(cfg.Name, name)
		log.Info("RECOVER: restored reinvocationPolicy=IfNeeded after healthy sweeps",
			"config", cfg.Name, "webhook", name)
	}
	for _, name := range stillBroken {
		s.b.reinvocationBrokenEmitted.Set(WebhookReinvocationBroken, 1,
			reinvocationKey{config: cfg.Name, webhook: name}, cfg.Name, name)
	}
	for idx, name := range newTrips {
		s.b.reinvocationBrokenEmitted.Set(WebhookReinvocationBroken, 1,
			reinvocationKey{config: cfg.Name, webhook: name}, cfg.Name, name)
		log.Info("CIRCUIT-TRIP: overlapping IfNeeded webhook correlated with p99 spike — patching reinvocationPolicy=Never",
			"config", cfg.Name, "webhook", name, "reason", tripReasons[idx])
	}
	if len(newTrips) > 0 {
		slices.Sort(newTrips)
		heal.Escalate(ctx, heal.EscalationEvent{
			SourceModule:      s.g.Queue,
			Severity:          "warning",
			GuardrailReason:   "reinvocation_ifneeded_latency_spike",
			TargetKind:        "MutatingWebhookConfiguration",
			TargetName:        cfg.Name,
			EvidenceSummary:   fmt.Sprintf("MutatingWebhookConfiguration %s webhooks [%s] tripped reinvocationPolicy IfNeeded->Never (%s)", cfg.Name, strings.Join(newTrips, ","), strings.Join(tripReasons, "; ")),
			ManualRunbookHint: fmt.Sprintf("Audit MutatingWebhookConfiguration %s selectors/rules overlapping with other IfNeeded webhooks and inspect webhook pod latency", cfg.Name),
		})
	}
	return nil
}
