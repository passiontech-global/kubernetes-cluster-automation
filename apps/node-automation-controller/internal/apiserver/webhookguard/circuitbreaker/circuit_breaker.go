// circuit_breaker.go — the C1 admission-webhook self-deadlock
// circuit breaker core: Breaker owns the sweep's persisted state
// (dead-backend streaks, the broken-series ledger, bounce
// cooldowns, test-seam thresholds) and Sweep is the per-sweep entry
// the facade calls — it runs every webhook config through
// circuitPatch (circuit_patch.go), lands the strategic-merge
// patches, invokes the circuit-breaker-bounce pod bounce (pod_bounce.go) and prunes
// the emitted series. The per-sweep phases (input census, job build,
// patch loop) live in circuit_sweep.go; the trip thresholds, the
// hot-reloaded Enabled() ops lever and the hookView projection
// shared with pod_bounce.go live here too; the CRD
// conversion-backend duty moved to crd_conversion.go.
package circuitbreaker

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// DeadThreshold is how long a fail-closed sub-webhook's
	// backend Service must report 0 Ready endpoints before the breaker
	// trips it to Ignore.
	DeadThreshold = 5 * time.Minute
	// PartitionedThreshold is the faster trip window used when
	// the Service still reports Ready endpoints but EVERY one sits on
	// a partitioned/unresponsive node (endpoint-census): those pods cannot serve
	// the apiserver's webhook calls, so the deadlock is real now — 90s
	// of that condition is already an outage, no need to wait out the
	// full dead-backend window.
	PartitionedThreshold = 90 * time.Second

	// circuit-breaker-bounce — one pod bounce per service per BounceCooldown so a
	// wedged pod cannot be restarted every sweep; admission and
	// conversion backends share the ledger on purpose: one hung
	// Service is one bounce per cooldown regardless of which duty
	// noticed it.
	BounceCooldown = 15 * time.Minute

	// RecoverConfirmSweeps is how many CONSECUTIVE healthy sweeps an
	// annotation-broken entry needs before its recover patch fires.
	// ONE healthy sweep is not a recovery: a backend flapping
	// 0↔1 Ready endpoint would trip and recover in alternating
	// sweeps, patching the WebhookConfiguration twice a cycle. The
	// annotation stays the SSOT for "broken" — the gate only delays
	// the Fail restore.
	RecoverConfirmSweeps = 2
)

// ---------------------------------------------------------------------------
// C1 — admission webhook self-deadlock circuit breaker.
// ---------------------------------------------------------------------------

// Enabled reads the kill-switch EVERY run — the
// sanctioned exception to the resolve-at-Setup rule: the breaker is
// an ops lever that must stay flippable mid-incident, so an env flip
// takes effect on the next sweep without an operator restart (the
// same deliberate hot reload the unmeshed remediation lever carries).
func Enabled() bool {
	return envx.Gate("WEBHOOK_CIRCUIT_BREAKER_ENABLED", true)
}

// probeBlind reports the sweep's handshake probes as monitor-blind:
// at least one backend Service was probed and NONE answered the
// TCP+TLS handshake from this pod. A webhook namespace locked down to
// kube-apiserver-only ingress (the standard NetworkPolicy posture), a
// CNI fault on the controller's node, or an egress deny reads exactly
// like every webhook pod hanging at once — from one vantage point the
// two are indistinguishable and the probe source itself is the
// likelier culprit. The unresponsive verdict (breaker trip, pod
// bounce, conversion gauge/bounce) must not act on it: tripping would
// silently disable admission enforcement cluster-wide and bouncing
// would kill healthy Ready pods. Apiserver-truth signals (Raw /
// Effective endpoint counts) are unaffected — a Service whose
// endpoints genuinely vanish still trips, and a monitor that sees at
// least one responsive backend is not blind.
func probeBlind(ready guardstate.EndpointCensus) bool {
	probed, responsive := 0, 0
	for svc, wasProbed := range ready.Probed {
		if !wasProbed {
			continue
		}
		probed++
		if ready.Responsive[svc] {
			responsive++
		}
	}
	return probed > 0 && responsive == 0
}

// Breaker owns the circuit-breaker sweep's per-sweep state — the
// facade holds one across runs so the ledgers and cooldowns persist.
// Shared deps (CS/Dyn/Now/EndpointProber/Verdict) are reached through
// snap.G; only the breaker-specific ledgers and cooldowns live here.
type Breaker struct {
	// deadSince is the first-seen ledger of each
	// kind/config/sub-webhook sighted fail-closed against a Service
	// with 0 Ready endpoints. A sighting that disappears (endpoints
	// back, entry removed) resets the streak.
	deadSince state.FirstSeenLedger
	// brokenEmitted is the ledger of WebhookCircuitBroken label tuples
	// ("kind/config/webhook") currently held at =1. Each sweep
	// re-asserts the triples still broken; a tuple not re-seen —
	// config deleted, recreated without the annotation, entry pruned
	// by the orphan sweep — gets its series deleted via
	// DeleteLabelValues instead of pinning the alert forever (same
	// seen-set hygiene as the cert drift auditor). A failed patch's
	// carry-forward re-asserts only the sub-webhooks still in the
	// config's snapshot views, so a webhook deleted from the config
	// is forgotten too instead of being carried past its death.
	brokenEmitted state.GaugeLedger[string]
	// zeroThreshold / partitionZeroThreshold override the two trip
	// windows — tests shrink them; a zero value falls back to
	// DeadThreshold / PartitionedThreshold.
	zeroThreshold          time.Duration
	partitionZeroThreshold time.Duration
	// bounceAt: webhook backend service key ("ns/name") → last pod
	// bounce — the in-memory half of the BounceCooldown per-service
	// cooldown. Admission and conversion backends share the ledger on
	// purpose: one hung Service is one bounce per cooldown regardless
	// of which duty noticed it.
	bounceAt state.CooldownSet
	// crdUnhealthyEmitted is the same GaugeLedger hygiene for
	// CRDConversionWebhookUnhealthy — tuples re-asserted each sweep,
	// stale ones (CRD gone, backend healthy, reason changed) pruned
	// via DeleteLabelValues.
	crdUnhealthyEmitted state.GaugeLedger[crdConversionKey]
	// recoverStreak counts, per kind/config/sub-webhook key, how
	// many consecutive healthy sweeps a broken entry has served —
	// the recover-confirm gate of RecoverConfirmSweeps. Hit in the
	// healthy branch (alongside its recoverSeen mark), Reset on
	// every disproving path (still-dead sweep, confirmed recover),
	// pruned at sweep end for keys no longer under evaluation so a
	// webhook removed from its config cannot inherit a stale streak
	// when it reappears. In-RAM only: an operator restart restarts
	// confirmation from one sweep — acceptable, the annotation
	// still holds the entry broken meanwhile.
	recoverStreak state.StreakLedger

	// degradedSince / degradedEmitted track Prometheus-observed
	// admission error-rate and latency breaches (>=10m degraded/bounce,
	// >=15m trip). degradedThreshold / latencyTripThreshold are test seams.
	degradedSince        state.FirstSeenLedger
	degradedEmitted      state.GaugeLedger[latencyKey]
	degradedThreshold    time.Duration
	latencyTripThreshold time.Duration

	// reinvocationBrokenEmitted / reinvocationRecoverStreak track active
	// reinvocationPolicy: IfNeeded -> Never circuit-breaker transitions.
	reinvocationBrokenEmitted state.GaugeLedger[reinvocationKey]
	reinvocationRecoverStreak state.StreakLedger

	// kyvernoBrokenEmitted / kyvernoRecoverStreak track temporary
	// Kyverno verifyImages Enforce -> Audit downgrades under Rekor/TUF outage.
	kyvernoBrokenEmitted state.GaugeLedger[kyvernoKey]
	kyvernoRecoverStreak state.StreakLedger
	kyvernoEverBroken    bool

	// lastTrippedAt records the most recent Fail -> Ignore trip/re-assertion
	// timestamp per kind/config/webhook key to detect <10m GitOps reversion wars.
	lastTrippedAt map[string]time.Time
	// reversionWarEvents rate-limits WebhookGitOpsReversionWar Warning Events.
	reversionWarEvents state.CooldownSet
}

// Sweep trips fail-closed sub-webhooks whose backend
// Service has reported 0 Ready endpoints continuously for
// DeadThreshold, and restores previously tripped entries once
// the Service has endpoints again. It runs after the orphan sweep so
// it always evaluates post-prune state; a patch failure on one config
// is logged and the sweep continues with the rest.
func (b *Breaker) Sweep(ctx context.Context, snap *guardstate.Snapshot) error {
	return b.sweep(ctx, snap, true)
}

// RestoreOnly runs the sweep's recover half with new trips and pod
// bounces disabled. The kill-switch (WEBHOOK_CIRCUIT_BREAKER_ENABLED
// =false) must not strand state: the circuit-broken annotation and
// the failurePolicy=Ignore flips live ON the config objects, so
// skipping the sweep entirely while levered off leaves every tripped
// entry enforcement-off forever — even after its backend recovers,
// and across controller restarts. Restore mode still confirms
// recoveries (RecoverConfirmSweeps), still re-asserts Ignore on
// externally reverted broken entries and still emits the broken
// series — it just never trips a new entry, never tracks a deadSince
// window and never bounces a pod.
func (b *Breaker) RestoreOnly(ctx context.Context, snap *guardstate.Snapshot) error {
	return b.sweep(ctx, snap, false)
}

func (b *Breaker) sweep(ctx context.Context, snap *guardstate.Snapshot,
	allowTrips bool) error {
	b.brokenEmitted.Begin() // drop any aborted sweep's leftover emissions
	b.degradedEmitted.Begin()
	g := snap.G
	s := &circuitSweep{
		b: b, g: g, snap: snap,
		log:         logf.FromContext(ctx),
		now:         g.Now.Now(),
		seen:        map[string]bool{},
		recoverSeen: map[string]bool{},
		latencySeen: map[string]bool{},
		allowTrips:  allowTrips,
		warEmitter:  k8sevents.NewEventEmitter(g.CS, logf.FromContext(ctx), &b.reversionWarEvents, warEventCooldown, warEventMaxPerSweep, g.Queue, g.Now.Now()),
	}
	// bounceAt keys on backend Service names that die with the
	// Service — bound the map so stale stamps cannot accumulate.
	b.bounceAt.PruneExpired(s.now, BounceCooldown)
	b.pruneTripped(s.now)

	// The two streak ledgers prune on EVERY cycle — declared up front
	// so the defers also fire on the census/config-list failures that
	// early-return below: a sweep that lost its inputs must not leave
	// streaks pinned to entries it can no longer evaluate. An empty
	// keep-set wipes the streaks, which only ever DELAYS a
	// trip/recover — the conservative direction. brokenEmitted's
	// prune is deliberately NOT deferred: its Begin/Prune pairing IS
	// the carry-forward contract — an aborted sweep re-asserts
	// nothing, so pruning it would flap live circuit_broken=1 series
	// off during an API outage.
	defer b.deadSince.Prune(func(k string) bool { return s.seen[k] })
	defer b.recoverStreak.Prune(func(k string) bool { return s.recoverSeen[k] })
	defer func() {
		// Keep breach streaks only across transient Prometheus query errors.
		// In RestoreOnly (allowTrips=false), s.latencySeen is empty so pruning
		// clears degradedSince — preventing stale pre-disable timestamps from
		// tripping immediately when the breaker is re-enabled.
		if !s.latency.queryError {
			b.degradedSince.Prune(func(k string) bool { return s.latencySeen[k] })
		}
	}()

	if err := s.loadInputs(); err != nil {
		return err
	}
	// RestoreOnly (kill-switch off) carries recoveries only — no new
	// trips, no metric-derived holds or bounces. Querying here would
	// re-arm latency holds on entries we are explicitly trying to
	// release, so the whole signal stays dark in restore mode.
	if allowTrips {
		s.latency = b.queryLatencySignals(ctx, g)
		if s.latency.queryError {
			b.carryDegradedForward()
		}
	}
	s.buildJobs()
	s.runJobs(ctx)

	reinvErr := s.sweepReinvocationBreaker(ctx)
	kyvErr := s.sweepKyvernoVerifyImages(ctx)

	// circuit-breaker-bounce stage 1 — rolling pod bounce: a webhook backend whose
	// Ready endpoints ALL fail the TCP+TLS handshake has a hung pod,
	// not a partitioned one. Bounce the oldest Ready backing pod so
	// its controller recreates it fresh — this runs even while the
	// breaker holds the entry open, because a pod that never comes
	// back would keep the webhook circuit-broken forever. Restore
	// mode (kill-switch on) is deliberately passive — no pod kills.
	if allowTrips {
		b.bounceHungWebhookPods(ctx, snap, s.ready)
		if len(s.latencyBounce) > 0 {
			b.bounceServiceKeys(ctx, snap, s.ready, s.latencyBounce, "degraded admission latency/5xx")
		}
	}

	// Prune broken series whose label tuple was not re-seen — a config
	// deleted while broken, recreated without the annotation, or an
	// entry removed must not pin circuit_broken=1 forever.
	b.brokenEmitted.Prune(metrics.WebhookCircuitBroken.DeleteLabelValues)
	b.degradedEmitted.Prune(metrics.WebhookAdmissionDegraded.DeleteLabelValues)

	// The deadSince and recoverStreak prunes run via defer (declared
	// beside their keep-sets above) so they fire on every cycle,
	// including the early-return census failures.
	var patchErr error
	if len(s.failed) > 0 {
		patchErr = fmt.Errorf("circuit breaker patches failed for: %s",
			strings.Join(s.failed, ", "))
	}
	return errors.Join(patchErr, reinvErr, kyvErr)
}

// markHealthyStreak advances key's consecutive-healthy-sweep count
// and returns it — the recover-confirm gate compares the return
// against RecoverConfirmSweeps.
func (b *Breaker) markHealthyStreak(key string) int {
	return b.recoverStreak.Hit(key)
}

// clearHealthyStreak drops key's healthy streak — the streak is
// CONSECUTIVE, so any disproving sweep (backend dead again, recover
// confirmed) re-arms the gate from zero.
func (b *Breaker) clearHealthyStreak(key string) {
	b.recoverStreak.Reset(key)
}
