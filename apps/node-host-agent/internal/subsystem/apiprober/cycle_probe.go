// Backend probe phase: verdict type, probe loop and per-backend probe round.
// Split out of cycle.go (pure move).

package apiprober

import (
	"context"
	"slices"
	"strings"
	"sync"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
)

// probeVerdict is one backend's probe-round outcome — the counters
// Cycle's phases consume: stale marks a wedged/dead backend (drain
// candidate), fresh marks a usable one (fence budget), and probeErr
// marks a probe-side fault (401/403/TLS/request-build) so syncVIP can
// distinguish "all fallbacks are truly wedged" from "our probe cannot
// verify them right now".
type probeVerdict struct {
	stale    bool
	fresh    bool
	probeErr bool
}

type backendProbeOutcome struct {
	updated backend
	verdict probeVerdict
}

// probeBackends runs the per-backend probe loop across non-VIP backends in
// parallel (preserving sequential cache-before-live order inside each backend)
// and returns the cycle's aggregate in deterministic backend order: the total
// fresh count, primaryFresh (strictly discovered non-VIP backends that are
// fresh), probeErrPrimary (discovered non-VIP backends failing probe-side),
// the stale set, the status snapshot every later phase reads, and aborted —
// true when ctx died mid-loop (the caller returns early, same as the old inline
// ctx.Err() check).
func (p *Prober) probeBackends(ctx context.Context, backends []backend,
	wdir string, svnameByAddr map[string]string) (fresh, primaryFresh, probeErrPrimary int,
	stale map[string]bool, statusByName map[string]backend,
	aborted bool) {

	if ctx.Err() != nil {
		return 0, 0, 0, nil, nil, true
	}
	stale = map[string]bool{}
	statusByName = make(map[string]backend, len(backends))
	states := make([]*backendState, len(backends))
	probeIdxs := make([]int, 0, len(backends))
	for i := range backends {
		b := &backends[i]
		statusByName[b.Name] = *b
		st := p.stateFor(b.Name)
		if wdir != "" && !st.loaded {
			// Restart witness: fold the persisted apibe-* counters
			// in once per backend per process lifetime — BEFORE the
			// vip() continue so a *_lb entry's drained marker
			// restores too.
			p.loadState(wdir, b.Name, st)
		}
		states[i] = st
		if !b.vip() {
			probeIdxs = append(probeIdxs, i)
		}
	}

	outcomes := make([]backendProbeOutcome, len(backends))
	if len(probeIdxs) == 1 {
		idx := probeIdxs[0]
		bCopy := backends[idx]
		st := states[idx]
		st.mu.Lock()
		v := p.probeOne(ctx, &bCopy, st, wdir, svnameByAddr)
		st.mu.Unlock()
		outcomes[idx] = backendProbeOutcome{updated: bCopy, verdict: v}
	} else if len(probeIdxs) > 1 {
		var wg sync.WaitGroup
		wg.Add(len(probeIdxs))
		for _, idx := range probeIdxs {
			go func(idx int) {
				defer wg.Done()
				bCopy := backends[idx]
				st := states[idx]
				st.mu.Lock()
				v := p.probeOne(ctx, &bCopy, st, wdir, svnameByAddr)
				st.mu.Unlock()
				outcomes[idx] = backendProbeOutcome{updated: bCopy, verdict: v}
			}(idx)
		}
		wg.Wait()
	}
	if ctx.Err() != nil {
		return 0, 0, 0, nil, nil, true
	}

	for _, idx := range probeIdxs {
		res := outcomes[idx]
		backends[idx] = res.updated
		statusByName[res.updated.Name] = res.updated
		if res.verdict.stale {
			stale[res.updated.Name] = true
		}
		if res.verdict.fresh {
			fresh++
			if res.updated.discovered && !res.updated.vip() {
				primaryFresh++
			}
		}
		if res.verdict.probeErr && res.updated.discovered && !res.updated.vip() && !states[idx].drained && res.updated.up() {
			probeErrPrimary++
		}
	}
	return fresh, primaryFresh, probeErrPrimary, stale, statusByName, false
}

// probeOne runs one backend's probe round: TCP preflight, the
// cache+live RV pair, the fail-class verdict and the streak
// bookkeeping. The recovery tail may re-enable a drained/maint
// backend through the HAProxy socket — the only action this phase
// takes; drains belong to drainStale.
func (p *Prober) probeOne(ctx context.Context, b *backend,
	st *backendState, wdir string,
	svnameByAddr map[string]string) probeVerdict {

	log := logger()
	var v probeVerdict
	if ctx.Err() != nil {
		return v
	}

	// TCP preflight: skip only when HAProxy already marked the backend
	// DOWN/NOLB via its own health check. When HAProxy has no check
	// ("no check") or still considers the backend active/UP, treat
	// persistent TCP failure as DEAD toward FailCycles so dead backends
	// are drained instead of blackholing traffic indefinitely.
	if err := p.tcpPreflight(ctx, b.Addr); err != nil {
		if ctx.Err() != nil {
			return v
		}
		p.probeFailures.WithLabelValues(b.Name, "tcp").Inc()
		if b.down() {
			log.Info("probe: unreachable — skip (haproxy already DOWN)",
				"backend", b.Name, "addr", b.Addr, "status", b.Status, "error", err)
			resetBackendFailureStreaks(st)
			st.qfail = 0
			return v
		}
		if st.probeErr != "" {
			st.probeErr = ""
			log.Info("probe: probe-side errors cleared — backend TCP-unreachable",
				"backend", b.Name, "addr", b.Addr)
		}
		st.qfail++
		resetBackendFailureStreaks(st)
		if st.qfail >= p.eff.failCycles {
			v.stale = true
			log.Info("DEAD: backend TCP-unreachable while HAProxy not DOWN — drain from VIP",
				"backend", b.Name, "addr", b.Addr, "status", b.Status,
				"qfail", st.qfail, "error", err)
		} else {
			log.Info("probe: unreachable while HAProxy not DOWN — not draining yet",
				"backend", b.Name, "addr", b.Addr, "status", b.Status,
				"qfail", st.qfail, "failCycles", p.eff.failCycles, "error", err)
		}
		return v
	}
	if ctx.Err() != nil {
		return v
	}

	rvCache, fcC, errC := p.listRV(ctx, b.Addr, p.cfg.CachePath)
	if ctx.Err() != nil || fcC == failCanceled {
		return v
	}
	rvNow, fcN, errN := p.listRV(ctx, b.Addr, p.cfg.LivePath)
	if ctx.Err() != nil || fcN == failCanceled {
		return v
	}
	okC, okN := fcC == failNone, fcN == failNone
	if !okC || !okN {
		// Split the verdict: a probe-side fault (credential
		// unreadable/rejected, TLS trust, request build) carries
		// ZERO evidence about the apiserver, so a cycle whose
		// failures are ALL probe-side is inconclusive — counts
		// neither fresh nor stale. But EITHER query failing on
		// an apiserver-side class (timeout, refused, dropped,
		// bad status, unreadable/unparseable response) feeds
		// the DEAD counter even when the other query succeeded:
		// a watch-cache read that still answers while the
		// consistent read stalls IS the wedge signature — the
		// cache serves stale hits over a dead storage path.
		apiserverSide := (!okC && !fcC.probeSide()) ||
			(!okN && !fcN.probeSide())
		if !apiserverSide {
			// Inconclusive — same treatment as TCP-unreachable:
			// counts neither fresh nor stale, never qfails
			// toward DEAD, never latches the stale file
			// (incident: a stale guard token 401ing for ~12h
			// masqueraded as a dead apiserver while HAProxy and
			// kubectl saw the backend healthy).
			v.probeErr = true
			key := string(fcC) + "|" + string(fcN)
			if st.probeErr != key {
				st.probeErr = key
				log.Warn("PROBE-ERR: backend queries failing probe-side — credential/TLS fault, verdict withheld (NOT apiserver evidence)",
					"backend", b.Name, "addr", b.Addr,
					"cacheErr", failDetail(fcC, errC),
					"liveErr", failDetail(fcN, errN),
					"tokenFile", p.eff.tokenFile,
					"caFile", p.eff.caFile)
			}
			p.probeFailures.WithLabelValues(b.Name, "probe_error").Inc()
			return v
		}
		if st.probeErr != "" {
			st.probeErr = ""
			log.Info("probe: probe-side errors cleared — failures are apiserver-side now",
				"backend", b.Name, "addr", b.Addr)
		}
		// TCP alive but queries fail = apiserver stall/wedge —
		// worse than DOWN (L7 /readyz may still pass while
		// storage is wedged, incident 2026-10-07).
		st.qfail++
		// Streaks must not span an outage: the gap counter and
		// the frozen baseline belong to the pre-outage episode —
		// carried across, a gap streak would merge two separate
		// incidents and the stale prevCache is no comparable.
		resetBackendFailureStreaks(st)
		p.probeFailures.WithLabelValues(b.Name, "query").Inc()
		if st.qfail >= p.eff.failCycles {
			v.stale = true
			log.Info("DEAD: API queries failing — apiserver stall/wedge, drain from VIP",
				"backend", b.Name, "addr", b.Addr,
				"cacheOK", okC, "liveOK", okN,
				"cacheErr", failDetail(fcC, errC),
				"liveErr", failDetail(fcN, errN),
				"qfail", st.qfail)
		} else {
			log.Info("probe: query failed — not draining yet",
				"backend", b.Name,
				"cacheOK", okC, "liveOK", okN,
				"cacheErr", failDetail(fcC, errC),
				"liveErr", failDetail(fcN, errN),
				"qfail", st.qfail,
				"failCycles", p.eff.failCycles)
		}
		return v
	}
	if st.probeErr != "" {
		st.probeErr = ""
		log.Info("probe: probe-side errors cleared — backend queries healthy again",
			"backend", b.Name, "addr", b.Addr)
	}
	st.qfail = 0
	gap := rvNow - rvCache
	p.rvGap.WithLabelValues(b.Name).Set(float64(gap))
	if wdir != "" {
		p.writeGapFile(wdir, *b, gap)
	}

	// Frozen signal: rv_cache bit-identical while rv_now advances
	// → watch-cache stopped updating (early wedge signature).
	// rv_cache advancing (cache alive) or rv_now <= rv_cache
	// (cluster idle) resets the counter.
	if st.hasPrev && rvCache == st.prevCache && rvNow > rvCache {
		st.frozen++
	} else {
		st.frozen = 0
	}
	st.prevCache = rvCache
	st.hasPrev = true

	// Gap signal: rv_now - rv_cache > GapMin accumulates.
	if gap > p.eff.gapMin {
		st.fail++
	} else {
		st.fail = 0
	}

	switch {
	case st.frozen >= p.eff.frozen || st.fail >= p.eff.failCycles:
		v.stale = true
		st.ok = 0
		st.foreignHold = ""
		if st.frozen >= p.eff.frozen {
			log.Info("FROZEN: rv_cache unchanged while rv_now advances — watch-cache wedge",
				"backend", b.Name, "rvCache", rvCache, "rvNow", rvNow,
				"frozen", st.frozen)
		} else {
			log.Info("STALE: backend serving old watch-cache",
				"backend", b.Name, "gap", gap, "fail", st.fail)
		}
	case gap > p.eff.gapMin:
		st.ok = 0
		log.Info("probe: gap above threshold — not draining yet",
			"backend", b.Name, "gap", gap, "fail", st.fail,
			"failCycles", p.eff.failCycles)
	case st.frozen > 0:
		st.ok = 0
		log.Info("probe: rv_cache frozen while rv_now advances — accumulating",
			"backend", b.Name, "rvCache", rvCache, "rvNow", rvNow,
			"frozen", st.frozen, "frozenCycles", p.eff.frozen)
	default:
		// st.ok is a RECOVERY counter — it only runs while a
		// verdict still has something to prove: a backend we
		// drained (or the admin disabled — maint is reconciled
		// the same way) earns re-enable after RecoverCycles
		// consecutive fresh probes, and a backend still
		// carrying the stale latch (FENCE kept it enabled, or
		// dry-run never drained it) earns the state_exit the
		// same way. A healthy backend with nothing to recover
		// holds ok=0 — saveState's zero-means-absent rule then
		// leaves no apibe-ok file to rewrite every cycle.
		latched := wdir != "" && p.staleLatched(wdir, *b)
		if st.drained || b.maint() || latched {
			st.ok++
		} else {
			st.ok = 0
		}
		if latched && st.ok >= p.eff.recoverC {
			// state_exit parity: the shell needed RECOVER_CYCLES
			// consecutive fully-fresh runs before clearing the
			// latch — one lucky probe must not unblock
			// 06-kubelet-watch-wedge's upstream gate. The
			// inconclusive paths above (TCP-unreachable,
			// under-threshold qfail/frozen/gap) keep whatever
			// latch exists.
			p.clearStale(wdir, *b)
		}
		if st.drained || b.maint() {
			// Re-enable only after RecoverCycles consecutive
			// fresh cycles (drained by us, or admin-disabled
			// externally — reconciled the same way). Under S1 drain
			// arbitration, release apiprober's ownership first and only
			// issue `enable server` (HAProxy MAINT->ready) when zero
			// other drain owners remain.
			if st.ok >= p.eff.recoverC {
				if p.eff.mode == ModeEnforce {
					svname, inPrimary := actionTarget(*b, svnameByAddr)
					// Skip ArbitrateEnable (flock + disk reload + log spam) when
					// foreign owner(s) hold primary MAINT and apiprober holds no claim (M-01).
					if !st.drained {
						if owners, hasForeign := p.foreignDrainOwners(svname); hasForeign {
							p.logForeignHoldOnce(st, b.Name, svname, owners)
							return v
						}
					}
					enabled, _ := p.enableMaintBackend(ctx, b, st, svname, inPrimary,
						"ACTION: enabled backend — fresh again",
						"ok", p.eff.recoverC, "gap", gap)
					if enabled && b.up() {
						v.fresh = true
					}
				} else {
					log.Info("DRY-RUN: would enable backend",
						"backend", b.Name, "ok", st.ok, "gap", gap)
					p.actions.WithLabelValues(b.Name, "dryrun_enable").Inc()
				}
			}
		} else if b.up() {
			st.foreignHold = ""
			svname, _ := actionTarget(*b, svnameByAddr)
			p.retryOwnedCompanionEnables(ctx, svname)
			v.fresh = true
		}
	}
	return v
}

func resetBackendFailureStreaks(st *backendState) {
	st.frozen = 0
	st.fail = 0
	st.ok = 0
	st.hasPrev = false
}

func (p *Prober) foreignDrainOwners(svname string) ([]string, bool) {
	if !p.drainArbitrationEnabled() || p.drainLedger == nil {
		return nil, false
	}
	owners := p.drainLedger.Owners(p.eff.backend, svname)
	for _, owner := range owners {
		if owner != hoststate.HAProxyOwnerAPIProber {
			return owners, true
		}
	}
	return nil, false
}

// ownsMaintOnlyByAPIProber reports whether apiprober owns MAINT for svname with
// zero foreign owners (never touches manual MAINT or ccm_lease_loss MAINT).
func (p *Prober) ownsMaintOnlyByAPIProber(st *backendState, svname string) bool {
	if p.drainArbitrationEnabled() && p.drainLedger != nil {
		owners := p.drainLedger.Owners(p.eff.backend, svname)
		hasAPIProber := false
		for _, owner := range owners {
			if owner != hoststate.HAProxyOwnerAPIProber {
				return false
			}
			hasAPIProber = true
		}
		return hasAPIProber || (len(owners) == 0 && st.drained)
	}
	return st.drained
}

func (p *Prober) enableMaintBackend(ctx context.Context, b *backend,
	st *backendState, svname string, inPrimary bool,
	actionMsg string, logAttrs ...any) (bool, error) {

	log := logger()
	enabled, heldByOwners, err := p.tryArbitratedEnable(ctx, svname, !inPrimary)
	switch {
	case err != nil:
		log.Error("enable via HAProxy socket failed",
			"backend", b.Name, "server", svname, "error", err)
		return false, err
	case enabled:
		st.drained = false
		st.foreignHold = ""
		st.ok = 0
		b.Status = "UP"
		p.actions.WithLabelValues(b.Name, "enable").Inc()
		attrs := append([]any{"backend", b.Name, "haproxyBackend", p.eff.backend, "server", svname}, logAttrs...)
		log.Info(actionMsg, attrs...)
		return true, nil
	default:
		// Another owner (e.g. ccm_lease_loss) still holds MAINT.
		st.drained = false
		p.logForeignHoldOnce(st, b.Name, svname, heldByOwners)
		return false, nil
	}
}

func (p *Prober) logForeignHoldOnce(st *backendState, backendName, svname string, owners []string) {
	sorted := slices.Clone(owners)
	slices.Sort(sorted)
	key := strings.Join(sorted, ",")
	if st.foreignHold == key {
		return
	}
	st.foreignHold = key
	logger().Info("drain arbitration: holding HAProxy server in MAINT — other owners remain",
		"backend", backendName, "haproxyBackend", p.eff.backend,
		"server", svname, "owners", sorted)
}
