// circuit_sweep.go — the per-sweep phases of Breaker.sweep: the
// input census (ready-endpoint rollup + the two webhook-config
// lists), the per-config job build (the patch closures are the only
// true MWC/VWC difference — the evaluation loop is shared by both
// kinds, so a kind-specific edit lands in exactly one place) and
// the circuitPatch → patch → metrics loop. The streak-ledger prune
// defers and the brokenEmitted carry-forward contract stay in
// circuit_breaker.go's sweep.
package circuitbreaker

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
)

// circuitSweep carries one Breaker.sweep's working state — the armed
// keep-sets the deferred streak prunes read, the per-config jobs and
// the names whose patch failed (joined into the sweep's error).
type circuitSweep struct {
	b     *Breaker
	g     *guardstate.Guard
	snap  *guardstate.Snapshot
	log   logr.Logger
	now   time.Time
	ready guardstate.EndpointCensus
	// seen marks the deadSince keys still under evaluation — streaks
	// for entries gone since the last sweep are pruned below.
	seen map[string]bool
	// recoverSeen marks the recover-confirmation streaks Hit this
	// sweep — the prune's keep set (Hit and defer land together, so
	// every live streak key appears here each sweep).
	recoverSeen       map[string]bool
	latency           latencySignals
	latencySeen       map[string]bool
	latencyBounce     []string
	latencyBounceSeen map[string]bool
	allowTrips        bool
	failed            []string
	jobs              []guardstate.WebhookConfigView
	warEmitter        *k8sevents.EventEmitter
}

// loadInputs runs the sweep's census half: the shared
// ready-endpoint rollup (a census failure aborts — the breaker
// cannot tell dead from unmeasured) and the two webhook-config list
// errors the snapshot recorded.
func (s *circuitSweep) loadInputs() error {
	ready, err := s.snap.ReadyCounts()
	if err != nil {
		_ = s.snap.CountReadyErrOnce()
		return err
	}
	s.ready = ready
	if s.snap.MWCErr != nil {
		_ = s.snap.CountMWCErrOnce()
		return fmt.Errorf("list mutatingwebhookconfigurations — circuit breaker skipped: %w", s.snap.MWCErr)
	}
	if s.snap.VWCErr != nil {
		return fmt.Errorf("list validatingwebhookconfigurations — circuit breaker skipped: %w", s.snap.VWCErr)
	}
	return nil
}

// buildJobs projects both webhook-config lists into the shared job
// list — the kind-specific patch closure refreshes the snapshot's
// cached list so later duties in the same run see the patched state.
func (s *circuitSweep) buildJobs() {
	s.jobs = nil
	s.snap.ForEachWebhookConfig(func(cfg guardstate.WebhookConfigView) {
		s.jobs = append(s.jobs, cfg)
	})
}

// runJobs evaluates every config's circuitPatch verdict and lands
// the payload. A nil payload needs no write — the still-broken
// re-asserts read verified live state, so the series emits without a
// landed patch. A failed patch carries the config's last-emitted
// tuples forward (the annotation may still list them) and joins the
// sweep's error; the stale-annotation drops release their series
// only after the patch lands — the annotation is the SSOT.
func (s *circuitSweep) runJobs(ctx context.Context) {
	if s.latencyBounceSeen == nil {
		s.latencyBounceSeen = map[string]bool{}
	}
	for _, job := range s.jobs {
		lv := s.evaluateLatency(ctx, job)
		s.latencyBounce = appendUniqueServices(s.latencyBounce, s.latencyBounceSeen, lv.bounceServices)
		res := s.b.circuitPatchEval(s.log, s.g.Queue,
			job.Kind, job.Name, job.Anno, job.Object, job.Hooks, s.ready, s.now, s.seen, s.recoverSeen,
			s.allowTrips, lv)
		payload := res.payload
		if payload == nil {
			circuitMetrics(&s.b.brokenEmitted, job.Kind, job.Name, nil, nil, res.stillBroken)
			continue
		}
		// Telemetry + escalation for GitOps reversion wars run alongside
		// uninterrupted anti-deadlock protection (Fail -> Ignore NEVER backs off).
		reportReversionWars(ctx, s.g.Queue, job, res.reversionWars, s.warEmitter, s.now)
		// SSA ping-pong defense: a Git-owned config (a HelmRelease-
		// applied webhook with driftDetection) re-asserts the Git
		// failurePolicy every reconcile — re-flipping it past the
		// loop threshold is the Heal-Revert Loop. Skip + report; the
		// window drains before one probe patch re-arms. The series
		// state carries forward untouched (the annotation, the SSOT,
		// still lists whatever it listed).
		//
		// P0-4 & M3-20: the gate exempts BOTH failurePolicy flip directions
		// — Fail -> Ignore (emergencyPatch, so a dead backend cannot
		// deadlock cluster admission fail-closed) and Ignore -> Fail
		// (recoveryPatch, so a Flux loop on sibling duties or stale
		// annotations never leaves a healthy webhook stranded fail-open).
		// Annotation-only payloads (such as dropStale) and undecodable
		// payloads stay gated under the duty-prefixed circuit_sweep/
		// keyspace inside PatchObject (after dry-run checks).
		var fluxKind, fluxKey string
		patchCtx := ctx
		if !emergencyPatch(payload) && !recoveryPatch(payload) {
			fluxKind = job.Kind
			fluxKey = "circuit_sweep/" + job.Kind + "/" + job.Name
		} else {
			// Tier-0 emergency fail-open / recovery flip must never be
			// suppressed by managedFields revert-war enforcement.
			patchCtx = heal.WithTier0Emergency(ctx)
		}
		executed, err := heal.PatchObject(patchCtx, heal.MutationOpts{
			CS:       s.g.CS,
			Obj:      job.Object,
			Action:   "circuit-breaker-patch",
			Now:      s.now,
			FluxKind: fluxKind,
			FluxKey:  fluxKey,
		}, func(ctx context.Context) error {
			return job.Patch(ctx, types.StrategicMergePatchType, payload)
		})
		if err != nil {
			// The post-patch annotation state is unverifiable —
			// carry the config's last-emitted tuples forward so
			// the sweep-end prune does not flap a still-broken
			// series off (the annotation may well still list it).
			// Liveness-aware: a tuple whose sub-webhook is no
			// longer in the config's snapshot views is not
			// carried, so the sweep-end prune forgets its series
			// instead of re-pinning it while patches keep failing.
			s.b.carryBrokenForward(job.Kind, job.Name, job.Hooks)
			s.log.Error(err, "circuit breaker patch failed",
				"kind", job.Kind, "config", job.Name)
			heal.Escalate(ctx, heal.EscalationEvent{
				SourceModule:      "admission-webhook-guard",
				Severity:          "critical",
				GuardrailReason:   "circuit_breaker_patch_failed",
				TargetKind:        job.Kind,
				TargetName:        job.Name,
				EvidenceSummary:   fmt.Sprintf("Failed to patch %s %s for webhook circuit-breaker transition: %v", job.Kind, job.Name, err),
				ManualRunbookHint: fmt.Sprintf("Inspect %s/%s and its webhook backend service endpoints immediately; admission fail-closed risk", job.Kind, job.Name),
			})
			s.failed = append(s.failed, job.Name)
			continue
		}
		if !executed {
			s.b.carryBrokenForward(job.Kind, job.Name, job.Hooks)
			continue
		}
		// The patch landed — the stale-annotation drops are durable,
		// so their series are released only here (a failed patch
		// keeps the annotation, the SSOT, listing those names). The
		// recover-confirm streaks clear here too: evalRecover ran
		// BEFORE the write, and clearing inside it would let a
		// failed patch reset confirmation progress the sweep had
		// already earned.
		for _, name := range res.dropped {
			metrics.WebhookCircuitBroken.DeleteLabelValues(job.Kind, job.Name, name)
		}
		for _, name := range res.trips {
			s.b.recordTripped(job.Kind+"/"+job.Name+"/"+name, s.now)
		}
		for _, name := range res.reasserted {
			s.b.recordTripped(job.Kind+"/"+job.Name+"/"+name, s.now)
		}
		for _, name := range res.recovered {
			s.b.clearHealthyStreak(job.Kind + "/" + job.Name + "/" + name)
			s.b.clearTripped(job.Kind + "/" + job.Name + "/" + name)
		}
		circuitMetrics(&s.b.brokenEmitted, job.Kind, job.Name, res.trips, res.recovered, res.stillBroken)
	}
}

// emergencyPatch reports whether the circuit patch flips any
// sub-webhook's failurePolicy TO Ignore — the breaker's emergency
// Fail -> Ignore actuation, which bypasses the Flux heal-revert
// gate (see runJobs). Annotation-only payloads and pure
// Ignore -> Fail recoveries return false for emergencyPatch (see
// recoveryPatch for the recovery bypass). An undecodable payload
// fails closed to gated: the write is skipped either way only when
// the gate also denies, and a corrupt payload would fail the Patch
// call regardless.
func emergencyPatch(payload []byte) bool {
	return patchHasFailurePolicy(payload, admissionv1.Ignore)
}

// recoveryPatch reports whether the circuit patch flips any
// sub-webhook's failurePolicy TO Fail — the Ignore -> Fail recovery
// direction, which also bypasses the Flux heal-revert gate so a Flux
// conflict loop never leaves a recovered webhook stranded fail-open.
// Annotation-only payloads (e.g. dropStale) and undecodable payloads
// return false and remain gated under "circuit_sweep/".
func recoveryPatch(payload []byte) bool {
	return patchHasFailurePolicy(payload, admissionv1.Fail)
}

func patchHasFailurePolicy(payload []byte, want admissionv1.FailurePolicyType) bool {
	var doc struct {
		Webhooks []struct {
			FailurePolicy string `json:"failurePolicy"`
		} `json:"webhooks"`
	}
	if err := json.Unmarshal(payload, &doc); err != nil {
		return false
	}
	for _, w := range doc.Webhooks {
		if w.FailurePolicy == string(want) {
			return true
		}
	}
	return false
}
