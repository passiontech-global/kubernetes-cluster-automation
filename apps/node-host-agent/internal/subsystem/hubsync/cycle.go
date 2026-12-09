// cycle.go — one hubsync converge cycle: re-parse targets, fetch the
// guard secret once, fan out the serial per-target converges and keep
// the per-target metric series honest (up/last_success/cycles).
package hubsync

import (
	"context"
	"errors"
	"fmt"

	"github.com/prometheus/client_golang/prometheus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
)

// Cycle is one full converge round — the hub_converge CronJob run:
// re-parse targets (vars drift), fetch the guard credentials when an
// api-lb VM is in scope, then converge each target serially.
// hub_converge used serial:1 — two controllers/lighthouses are never
// in the restart window together, and SSH fan-out stays trivially
// debuggable in logs.
func (s *Syncer) Cycle(ctx context.Context) {
	// A cycle attempt while holding the lease counts — failures are
	// metered + logged, and the retry cadence is SyncInterval /
	// watcher edges, not the renew tick.
	s.markSynced()
	// Derive a cancellable ctx the lease renewer can kill mid-cycle:
	// lease loss (or a renew error, indistinguishable) must abort an
	// in-flight WAN converge, not just gate the next target — two
	// holders SSH-converging the same target is the split-brain the
	// Lease exists to prevent.
	cctx, ccancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.cycleCancel = ccancel
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.cycleCancel = nil
		s.mu.Unlock()
		ccancel()
	}()
	if frozen, reason := s.isFrozen(cctx); frozen {
		s.cfg.Log.Warn("hubsync: converge held by emergency freeze", "reason", reason)
		s.cycles.WithLabelValues("all", "freeze_held").Inc()
		return
	}
	targets, dropped, notes, err := loadTargets(s.cfg.VarsDir)
	if err != nil {
		s.cfg.Log.Error("hubsync: target aggregation failed", "error", err)
		s.cycles.WithLabelValues("all", "parse_error").Inc()
		s.markAllKnownDown()
		return
	}
	if len(notes) > 0 {
		// topology.Load reports non-fatal resolution notes (marker
		// dups, zone/jinja eval failures) — surface and meter them,
		// but still converge the targets that did resolve.
		s.cfg.Log.Warn("hubsync: vars resolution notes — converging anyway",
			"notes", notes)
		s.cycles.WithLabelValues("all", "parse_note").Inc()
	}
	s.pruneStaleTargets(targets, dropped)
	s.lastTargets = s.lastTargets[:0]
	for _, t := range targets {
		s.lastTargets = append(s.lastTargets, t.Name)
	}
	for _, name := range dropped {
		// Inventory entry resolved to an EMPTY ip — nothing to
		// dial, but the host is still declared: keep its series
		// (last_success stays as evidence of the last good
		// converge) and read it DOWN. Dropping it from lastTargets
		// would prune the series entirely — the old loud failure
		// mode replaced by silent disappearance.
		s.lastTargets = append(s.lastTargets, name)
		s.targetUp.WithLabelValues(name).Set(0)
		s.cycles.WithLabelValues(name, "unresolved").Inc()
		s.cfg.Log.Warn("hubsync: target resolved to no ip — marked down, series kept",
			"target", name)
	}

	var token, ca []byte
	guardOK := true
	if anyAPILB(targets) {
		token, ca, err = s.guardCreds(cctx)
		if err != nil {
			// Only api-lb targets consume the guard credentials —
			// the failure scopes to them; interdc/infra targets
			// still converge this cycle.
			s.cfg.Log.Error("hubsync: api-backend-guard secret fetch failed — api-lb targets skipped",
				"secret", s.cfg.SecretNamespace+"/"+s.cfg.SecretName, "error", err)
			s.cycles.WithLabelValues("all", "secret_error").Inc()
			guardOK = false
		}
	}

	// The local binary hash is computed ONCE per cycle — the old
	// per-target sha256File ran 10x ~15MiB disk reads per cycle on a
	// 10-target inventory (pagecache.Drop after it re-faulted the
	// same pages anyway). A hash failure aborts the whole cycle:
	// every target's binary compare needs it, same blast radius as
	// the parse error above.
	localSum, err := s.localBinarySum(s.cfg.LocalBinary)
	if err != nil {
		s.cfg.Log.Error("hubsync: local binary hash failed — cycle aborted",
			"path", s.cfg.LocalBinary, "error", err)
		s.cycles.WithLabelValues("all", "error").Inc()
		s.markAllKnownDown()
		return
	}

	converged, skipped, failed, complete := s.convergeTargets(cctx, targets, token, ca, localSum, guardOK)
	if complete {
		s.cfg.Log.Info("hubsync: converge cycle complete",
			"targets", len(targets), "converged", converged,
			"skipped", skipped, "failed", failed)
	}
}

// markAllKnownDown reads every last-known target DOWN — the shared
// abort path (parse failure, local-binary-hash failure): nothing
// converged this cycle, so every last-known target must read down
// until a good cycle runs again, otherwise target_up{...}=1 stays
// stale forever.
func (s *Syncer) markAllKnownDown() {
	for _, name := range s.lastTargets {
		s.targetUp.WithLabelValues(name).Set(0)
	}
}

// convergeTargets runs syncTarget across the cycle's targets
// serially — hub_converge used serial:1 — with the per-target
// bookkeeping: the lease re-check (split-brain guard), the api-lb
// skip when the guard credentials are unavailable, and the
// up/last_success/counter updates. It reports the tally and whether
// the loop ran to the end; a mid-cycle ctx cancellation or lost
// lease aborts silently — no summary line, same as before the split.
func (s *Syncer) convergeTargets(ctx context.Context, targets []Target,
	token, ca []byte, localSum string, guardOK bool) (converged, skipped, failed int, complete bool) {
	if s.cfg.canaryEnabled() && len(targets) > 0 {
		return s.convergeTargetsWithCanary(ctx, targets, token, ca, localSum, guardOK)
	}
	return s.convergeTargetsSerial(ctx, targets, token, ca, localSum, guardOK)
}

func (s *Syncer) convergeTargetsWithCanary(ctx context.Context, targets []Target,
	token, ca []byte, localSum string, guardOK bool) (converged, skipped, failed int, complete bool) {
	if !s.leaseHeld() {
		return
	}
	ordered := orderTargetsForCanary(targets)
	certsDir := ""
	if anyNebulaCertsTarget(ordered) {
		certsDir = s.cfg.NebulaCertsDir
	}
	varsFP := localVarsFingerprint(s.cfg.VarsDir, certsDir)

	halted, err := s.checkRolloutBreaker(ctx, localSum, varsFP)
	if err != nil {
		if ctx.Err() != nil || !s.leaseHeld() {
			return
		}
		s.cfg.Log.Error("hubsync: rollout circuit breaker check failed — halting converge (fail-closed)",
			"sha256", localSum, "error", err)
		s.cycles.WithLabelValues("all", "rollout_halted").Inc()
		s.markAllKnownDown()
		return
	}
	if halted {
		s.cfg.Log.Error("hubsync: CRITICAL rollout circuit breaker open — halting convergence until new binary, vars change, or reset",
			"sha256", localSum, "vars_fp", varsFP, "lease", s.cfg.LeaseNamespace+"/"+s.cfg.LeaseName)
		s.cycles.WithLabelValues("all", "rollout_halted").Inc()
		s.markAllKnownDown()
		complete = true
		return
	}

	driftPending := s.lastConvergedSum != localSum || s.lastVarsFP != varsFP

	// Converge Canary-1 target first.
	canary := ordered[0]
	if ctx.Err() != nil {
		return
	}
	if !s.leaseHeld() {
		s.cfg.Log.Warn("hubsync: lease lost or lapsed mid-cycle — aborting converge",
			"done", 0, "remaining", len(ordered))
		return
	}
	cycle.Heartbeat(ctx)
	interDCSoaked := false
	if canary.APILB && !guardOK {
		s.cfg.Log.Error("hubsync: api-lb canary target skipped — guard credentials unavailable",
			"target", canary.Name, "ip", canary.IP)
		s.cycles.WithLabelValues(canary.Name, "secret_error").Inc()
		s.targetUp.WithLabelValues(canary.Name).Set(0)
		skipped++
		if driftPending {
			s.cfg.Log.Error("hubsync: canary target skipped while rollout drift pending — halting targets 2..N for this cycle",
				"canary", canary.Name, "sha256", localSum, "halted_targets", len(ordered)-1)
			complete = true
			return
		}
	} else {
		outcome, cerr := s.syncTargetWithOutcome(ctx, canary, token, ca, localSum)
		if errors.Is(cerr, errCanaryAborted) || ctx.Err() != nil || !s.leaseHeld() {
			if !s.leaseHeld() {
				s.cfg.Log.Warn("hubsync: lease lost or lapsed mid-cycle — aborting converge",
					"done", 0, "remaining", len(ordered))
			}
			return
		}
		drifted := outcome.binaryUpdated || outcome.varsUpdated || outcome.certsUpdated ||
			outcome.unitUpdated || outcome.restarted ||
			outcome.binaryDrifted || outcome.varsDrifted || outcome.certsDrifted || outcome.unitDrifted
		if cerr != nil {
			s.cfg.Log.Error("hubsync: canary target converge failed",
				"target", canary.Name, "ip", canary.IP, "error", cerr)
			s.cycles.WithLabelValues(canary.Name, "error").Inc()
			s.targetUp.WithLabelValues(canary.Name).Set(0)
			failed++
			if drifted {
				binaryInvolved := outcome.binaryUpdated || outcome.binaryDrifted
				if berr := s.tripRolloutBreaker(ctx, localSum, varsFP, cerr.Error(), binaryInvolved); berr != nil {
					if errors.Is(berr, errCanaryAborted) || ctx.Err() != nil || !s.leaseHeld() {
						return
					}
					s.cfg.Log.Error("hubsync: failed to persist rollout circuit breaker on Lease",
						"sha256", localSum, "error", berr)
				}
				s.cfg.Log.Error("hubsync: CRITICAL canary converge failed — rollout halted for targets 2..N",
					"canary", canary.Name, "sha256", localSum, "halted_targets", len(ordered)-1)
				s.cycles.WithLabelValues("all", "rollout_halted").Inc()
				complete = true
				return
			}
			if driftPending {
				s.cfg.Log.Error("hubsync: canary target pre-sync failed while rollout drift pending — halting targets 2..N for this cycle",
					"canary", canary.Name, "sha256", localSum, "halted_targets", len(ordered)-1)
				complete = true
				return
			}
		} else {
			if outcome.binaryUpdated || outcome.varsUpdated || outcome.certsUpdated ||
				outcome.unitUpdated || outcome.restarted {
				if verr := s.verifyCanary(ctx, canary, outcome, localSum); verr != nil {
					if errors.Is(verr, errCanaryAborted) || ctx.Err() != nil || !s.leaseHeld() {
						if !s.leaseHeld() {
							s.cfg.Log.Warn("hubsync: lease lost or lapsed during canary soak — aborting converge",
								"target", canary.Name, "remaining", len(ordered)-1)
						}
						return
					}
					if drifted {
						binaryInvolved := outcome.binaryUpdated || outcome.binaryDrifted
						if berr := s.tripRolloutBreaker(ctx, localSum, varsFP, verr.Error(), binaryInvolved); berr != nil {
							if errors.Is(berr, errCanaryAborted) || ctx.Err() != nil || !s.leaseHeld() {
								return
							}
							s.cfg.Log.Error("hubsync: failed to persist rollout circuit breaker on Lease",
								"sha256", localSum, "error", berr)
						}
						s.cfg.Log.Error("hubsync: CRITICAL canary soak verification failed — rollout halted for targets 2..N",
							"canary", canary.Name, "ip", canary.IP, "sha256", localSum,
							"halted_targets", len(ordered)-1, "error", verr)
						s.cycles.WithLabelValues("all", "rollout_halted").Inc()
					} else {
						s.cfg.Log.Error("hubsync: canary verification failed without target drift — halting targets 2..N for this cycle",
							"canary", canary.Name, "ip", canary.IP, "sha256", localSum,
							"halted_targets", len(ordered)-1, "error", verr)
					}
					s.cycles.WithLabelValues(canary.Name, "error").Inc()
					s.targetUp.WithLabelValues(canary.Name).Set(0)
					failed++
					complete = true
					return
				}
			}
			if canary.InterDC {
				interDCSoaked = true
			}
			s.lastConvergedSum = localSum
			s.lastVarsFP = varsFP
			s.cycles.WithLabelValues(canary.Name, "ok").Inc()
			s.lastSuccess.WithLabelValues(canary.Name).SetToCurrentTime()
			s.targetUp.WithLabelValues(canary.Name).Set(1)
			s.cfg.Log.Info("hubsync: canary target converged and verified", "target", canary.Name, "ip", canary.IP)
			converged++
		}
	}

	c2, s2, f2, comp2 := s.convergeVerifiedTail(ctx, ordered[1:], token, ca, localSum, varsFP, guardOK, interDCSoaked)
	converged += c2
	skipped += s2
	failed += f2
	complete = comp2
	if complete && converged > 0 && failed == 0 {
		s.lastConvergedSum = localSum
		s.lastVarsFP = varsFP
	}
	return
}

func (s *Syncer) convergeVerifiedTail(ctx context.Context, targets []Target,
	token, ca []byte, localSum, varsFP string, guardOK, interDCSoaked bool) (converged, skipped, failed int, complete bool) {
	for i, t := range targets {
		if ctx.Err() != nil {
			return
		}
		if frozen, reason := s.isFrozen(ctx); frozen {
			s.cfg.Log.Warn("hubsync: emergency freeze activated mid-cycle — halting remaining targets",
				"reason", reason, "done", i, "remaining", len(targets)-i)
			s.cycles.WithLabelValues("all", "freeze_held").Inc()
			return
		}
		if !s.leaseHeld() {
			s.cfg.Log.Warn("hubsync: lease lost or lapsed mid-cycle — "+
				"aborting converge", "done", i+1, "remaining",
				len(targets)-i)
			return
		}
		cycle.Heartbeat(ctx)
		if t.APILB && !guardOK {
			s.cfg.Log.Error("hubsync: api-lb target skipped — guard credentials unavailable",
				"target", t.Name, "ip", t.IP)
			s.cycles.WithLabelValues(t.Name, "secret_error").Inc()
			s.targetUp.WithLabelValues(t.Name).Set(0)
			skipped++
			continue
		}
		out, cerr := s.syncAndVerifyTargetWithOutcome(ctx, t, token, ca, localSum, true)
		if errors.Is(cerr, errCanaryAborted) || ctx.Err() != nil || !s.leaseHeld() {
			if !s.leaseHeld() {
				s.cfg.Log.Warn("hubsync: lease lost or lapsed mid-cycle — "+
					"aborting converge", "done", i+1, "remaining",
					len(targets)-i)
			}
			return
		}
		if cerr == nil && t.InterDC && !interDCSoaked &&
			(out.binaryUpdated || out.unitUpdated || out.restarted || out.certsUpdated || out.varsUpdated) {
			if verr := s.verifyCanary(ctx, t, out, localSum); verr != nil {
				if errors.Is(verr, errCanaryAborted) || ctx.Err() != nil || !s.leaseHeld() {
					if !s.leaseHeld() {
						s.cfg.Log.Warn("hubsync: lease lost or lapsed during interdc soak — "+
							"aborting converge", "done", i+1, "remaining",
							len(targets)-i)
					}
					return
				}
				cerr = verr
			} else {
				interDCSoaked = true
			}
		}
		if cerr != nil {
			s.cfg.Log.Error("hubsync: target converge failed",
				"target", t.Name, "ip", t.IP, "error", cerr)
			s.cycles.WithLabelValues(t.Name, "error").Inc()
			s.targetUp.WithLabelValues(t.Name).Set(0)
			failed++
			updatedOrDrifted := out.binaryUpdated || out.varsUpdated || out.certsUpdated ||
				out.unitUpdated || out.restarted ||
				out.binaryDrifted || out.varsDrifted || out.certsDrifted || out.unitDrifted
			if updatedOrDrifted {
				binaryInvolved := out.binaryUpdated || out.binaryDrifted
				if berr := s.tripRolloutBreaker(ctx, localSum, varsFP, cerr.Error(), binaryInvolved); berr != nil {
					if errors.Is(berr, errCanaryAborted) || ctx.Err() != nil || !s.leaseHeld() {
						return
					}
					s.cfg.Log.Error("hubsync: failed to persist rollout circuit breaker on Lease",
						"sha256", localSum, "error", berr)
				}
				s.cfg.Log.Error("hubsync: CRITICAL target verification/update failed — halting remaining targets",
					"target", t.Name, "ip", t.IP, "sha256", localSum, "halted_targets", len(targets)-i-1)
				s.cycles.WithLabelValues("all", "rollout_halted").Inc()
				complete = true
				return
			}
			continue
		}
		s.cycles.WithLabelValues(t.Name, "ok").Inc()
		s.lastSuccess.WithLabelValues(t.Name).SetToCurrentTime()
		s.targetUp.WithLabelValues(t.Name).Set(1)
		s.cfg.Log.Info("hubsync: target converged", "target", t.Name, "ip", t.IP)
		converged++
	}
	complete = true
	return
}

func (s *Syncer) convergeTargetsSerial(ctx context.Context, targets []Target,
	token, ca []byte, localSum string, guardOK bool) (converged, skipped, failed int, complete bool) {
	for i, t := range targets {
		if ctx.Err() != nil {
			return
		}
		if frozen, reason := s.isFrozen(ctx); frozen {
			s.cfg.Log.Warn("hubsync: emergency freeze activated mid-cycle — halting remaining targets",
				"reason", reason, "done", i, "remaining", len(targets)-i)
			s.cycles.WithLabelValues("all", "freeze_held").Inc()
			return
		}
		// Re-check the hold before EVERY target — a multi-minute
		// WAN converge can easily outlive the 60s LeaseDuration if
		// the renewer stalls, and continuing would have two holders
		// SSH-converging the same fleet (split-brain).
		if !s.leaseHeld() {
			s.cfg.Log.Warn("hubsync: lease lost or lapsed mid-cycle — "+
				"aborting converge", "done", i, "remaining",
				len(targets)-i)
			return
		}
		// Per-target heartbeat: a long serial fan-out (SSH timeouts,
		// slow remote agents) must not look like a wedged watcher —
		// the liveness stamp proves the cycle is alive between
		// targets, not just at the outer loop's edges.
		cycle.Heartbeat(ctx)
		if t.APILB && !guardOK {
			s.cfg.Log.Error("hubsync: api-lb target skipped — guard credentials unavailable",
				"target", t.Name, "ip", t.IP)
			s.cycles.WithLabelValues(t.Name, "secret_error").Inc()
			s.targetUp.WithLabelValues(t.Name).Set(0)
			skipped++
			continue
		}
		if err := s.syncTarget(ctx, t, token, ca, localSum); err != nil {
			s.cfg.Log.Error("hubsync: target converge failed",
				"target", t.Name, "ip", t.IP, "error", err)
			s.cycles.WithLabelValues(t.Name, "error").Inc()
			s.targetUp.WithLabelValues(t.Name).Set(0)
			failed++
			continue
		}
		s.cycles.WithLabelValues(t.Name, "ok").Inc()
		s.lastSuccess.WithLabelValues(t.Name).SetToCurrentTime()
		s.targetUp.WithLabelValues(t.Name).Set(1)
		s.cfg.Log.Info("hubsync: target converged", "target", t.Name, "ip", t.IP)
		converged++
	}
	complete = true
	return
}

// pruneStaleTargets drops the metric series of targets no longer in
// the vars-derived set — a renamed/removed host would otherwise keep
// its target_up/last_success label values (and last value) on the
// registry forever. Runs only after a successful loadTargets, so a
// parse failure never prunes (the abort path zeroes instead).
// keep names hosts that ARE still in the inventory but resolved to
// no ip this cycle — they are not in targets yet their series must
// survive (they read target_up=0 as evidence, not vanish).
// (apiprober.pruneStaleBackends pattern.)
func (s *Syncer) pruneStaleTargets(targets []Target, keep []string) {
	live := make(map[string]bool, len(targets)+len(keep))
	for _, t := range targets {
		live[t.Name] = true
	}
	for _, name := range keep {
		live[name] = true
	}
	for _, name := range s.lastTargets {
		if live[name] {
			continue
		}
		s.lastSuccess.DeleteLabelValues(name)
		s.targetUp.DeleteLabelValues(name)
		// cycles carries a second label (result) — drop every series
		// whose target label matches.
		s.cycles.DeletePartialMatch(prometheus.Labels{"target": name})
		s.cfg.Log.Info("hubsync: target left vars — pruned metric series",
			"target", name)
	}
}

func anyAPILB(targets []Target) bool {
	for _, t := range targets {
		if t.APILB {
			return true
		}
	}
	return false
}

func anyNebulaCertsTarget(targets []Target) bool {
	for _, t := range targets {
		if t.InterDC && !t.NebulaDisabled {
			return true
		}
	}
	return false
}

// guardCreds reads the api-backend-guard Secret — hub_converge fetched
// the same secret via the in-cluster API to push token+ca.crt to the
// api-lb VM.
func (s *Syncer) guardCreds(ctx context.Context) (token, ca []byte, err error) {
	sec, err := s.cfg.Client.CoreV1().Secrets(s.cfg.SecretNamespace).
		Get(ctx, s.cfg.SecretName, metav1.GetOptions{})
	if err != nil {
		return nil, nil, err
	}
	token, ca = sec.Data["token"], sec.Data["ca.crt"]
	if len(token) == 0 || len(ca) == 0 {
		// A secret that exists but lacks the keys would otherwise
		// converge "ok" while pushing nothing — surface it as a
		// secret_error like a missing secret.
		return nil, nil, fmt.Errorf("secret %s/%s missing token/ca.crt data",
			s.cfg.SecretNamespace, s.cfg.SecretName)
	}
	return token, ca, nil
}
