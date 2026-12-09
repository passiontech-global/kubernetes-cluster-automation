// Drain phase: re-apply forgotten disables and drain the stale set.
// Split out of cycle.go (pure move).

package apiprober

import (
	"cmp"
	"context"
	"maps"
	"slices"
)

// reapplyDrains re-applies disables HAProxy forgot — runtime
// disables are not persistent, so after a HAProxy restart a
// previously-drained wedged backend shows UP again. This pass
// covers ALL drained backends, not just ones flagged stale: a
// probe-side outage keeps a wedged backend out of `stale`, and
// without it the backend silently rejoins traffic for the whole
// outage. The stale loop below owns re-apply for its own entries
// (skip duplicates). Only discovered rows can show UP again —
// statics are constants with no HAProxy state to forget.
func (p *Prober) reapplyDrains(ctx context.Context, backends []backend,
	idxByName map[string]int, stale map[string]bool,
	statusByName map[string]backend, svnameByAddr map[string]string,
	primaryFresh int) {

	for _, name := range slices.Sorted(maps.Keys(p.states)) {
		st := p.states[name]
		if !st.drained {
			continue
		}
		if _, inStale := stale[name]; inStale {
			continue // the stale loop below re-applies these
		}
		b := statusByName[name]
		if !b.discovered || b.vip() || !b.up() {
			continue
		}
		svname, inPrimary := actionTarget(b, svnameByAddr)
		// apiprober-last-standing-fence: same last-standing fence as the drain phase —
		// when primaryFresh < 1 a HAProxy restart may have resurrected
		// this server as the ONLY usable backend; re-disabling it
		// would take the VIP down with it.
		if primaryFresh < 1 {
			continue
		}
		if p.eff.mode == ModeEnforce {
			if p.reapplyDisable(ctx, name, svname, inPrimary) {
				if idx, ok := idxByName[name]; ok {
					backends[idx].Status = "MAINT"
				}
			}
		}
	}
}

func (p *Prober) reapplyDisable(ctx context.Context, name, svname string, inPrimary bool) bool {
	log := logger()
	if err := p.arbitratedDisable(ctx, svname, !inPrimary); err != nil {
		log.Error("re-apply disable failed",
			"backend", name, "server", svname, "error", err)
		return false
	}
	log.Info("ACTION: re-applied disable — HAProxy forgot drained server",
		"backend", name)
	p.actions.WithLabelValues(name, "disable").Inc()
	return true
}

// drainStale runs the drain phase over the stale set in name
// order: latch each stale backend's watchdog file, re-apply
// disables HAProxy forgot for entries already drained, fence on
// the last usable discovered backend (*primaryFresh < 1), then
// issue the disable. Each successful primary disable spends one
// primaryFresh slot (*primaryFresh--), so a run drains at most
// `primaryFresh` primary stale backends — the fence then still has
// a usable discovered backend to protect.
func (p *Prober) drainStale(ctx context.Context, backends []backend,
	idxByName map[string]int, stale map[string]bool,
	statusByName map[string]backend, svnameByAddr map[string]string,
	wdir string, primaryFresh *int) {

	log := logger()
	for _, name := range slices.Sorted(maps.Keys(stale)) {
		st := p.states[name]
		b := statusByName[name]
		svname, inPrimary := actionTarget(b, svnameByAddr)
		if wdir != "" {
			// Wedged/dead this cycle → state_enter parity (the latch
			// gates 06-kubelet-watch-wedge's k0sworker restart).
			p.latchStale(wdir, b)
		}
		if st.drained {
			// Already drained — but a HAProxy restart forgets runtime
			// disables (socket state is not persistent). Re-apply
			// while HAProxy reports the server usable again; the
			// recovery path above re-enables via the drained flag.
			// Only discovered rows can show UP again — a static-only
			// backend is a constant "UP" with no HAProxy state to
			// forget, so re-applying would just repeat the socket
			// command every cycle.
			// apiprober-last-standing-fence: fence on primaryFresh < 1 — same last-standing
			// protection as the drain phase below.
			if p.eff.mode == ModeEnforce && b.discovered && b.up() &&
				*primaryFresh >= 1 {
				if p.reapplyDisable(ctx, name, svname, inPrimary) {
					if idx, ok := idxByName[name]; ok {
						backends[idx].Status = "MAINT"
					}
				}
			}
			continue
		}
		// FENCE: never disable the last usable discovered backend. If
		// every other discovered backend is stale/unreachable this
		// cycle, draining more only takes the VIP down with them —
		// keep it, escalate via log. Static-only non-discovered
		// backends never authorize draining discovered servers.
		if *primaryFresh < 1 {
			log.Info("FENCE: backend wedged but no fresh primary backend remains — not draining, manual action needed",
				"backend", name)
			p.actions.WithLabelValues(name, "fence_skip").Inc()
			continue
		}
		if p.eff.mode == ModeEnforce {
			if err := p.arbitratedDisable(ctx, svname, !inPrimary); err != nil {
				log.Error("disable via HAProxy socket failed",
					"backend", name, "server", svname, "error", err)
				continue
			}
			st.drained = true
			if idx, ok := idxByName[name]; ok {
				backends[idx].Status = "MAINT"
			}
			// Staged drain (shell `fresh=$((fresh - 1))` parity):
			// every successful primary disable spends one primaryFresh
			// slot, so a run drains at most `primaryFresh` primary stale
			// backends — the fence above then still has a usable
			// discovered backend to protect.
			if inPrimary {
				*primaryFresh--
			}
			p.actions.WithLabelValues(name, "disable").Inc()
			log.Info("ACTION: disabled backend — watch-cache wedge",
				"backend", name, "server", svname,
				"haproxyBackend", p.eff.backend,
				"freshRemaining", *primaryFresh)
			if !inPrimary {
				// The name is not a svname of the primary backend
				// (static-only API_BACKENDS entry): the action was
				// issued to every configured backend but only a
				// companion could have carried it — the primary
				// "No such server" was a no-op, not a drain.
				log.Warn("backend is not a server of the primary HAProxy backend — drain reached companion backends only",
					"backend", name, "haproxyBackend", p.eff.backend)
			}
		} else {
			log.Info("DRY-RUN: would disable backend — watch-cache wedge",
				"backend", name, "freshRemaining", *primaryFresh)
			p.actions.WithLabelValues(name, "dryrun_disable").Inc()
		}
	}
}

type emergencyCand struct {
	b         *backend
	st        *backendState
	svname    string
	inPrimary bool
	stale     bool
}

// emergencyUndrain guards against HAProxy <NOSRV> breaking kubelet TokenReview/SAR:
// if every discovered HAProxy backend is down/MAINT (0 UP backends remain) while
// an apiprober-owned backend is in MAINT with zero foreign owners, immediately
// re-enable the healthiest eligible backend without waiting for RecoverCycles.
func (p *Prober) emergencyUndrain(ctx context.Context, backends []backend,
	stale map[string]bool, svnameByAddr map[string]string) {

	discoveredTotal := 0
	haproxyUP := 0
	for _, b := range backends {
		if !b.discovered {
			continue
		}
		discoveredTotal++
		if b.up() && !p.states[b.Name].drained {
			haproxyUP++
		}
	}
	if discoveredTotal == 0 || haproxyUP > 0 {
		return
	}

	var cands []emergencyCand
	for i := range backends {
		b := &backends[i]
		if !b.discovered || b.vip() || !b.maint() {
			continue
		}
		st := p.states[b.Name]
		svname, inPrimary := actionTarget(*b, svnameByAddr)
		if !p.ownsMaintOnlyByAPIProber(st, svname) {
			continue
		}
		cands = append(cands, emergencyCand{
			b:         b,
			st:        st,
			svname:    svname,
			inPrimary: inPrimary,
			stale:     stale[b.Name],
		})
	}
	if len(cands) == 0 {
		return
	}

	// Prefer non-stale backends first, then higher ok count, lower failure burden.
	slices.SortFunc(cands, func(a, b emergencyCand) int {
		if a.stale != b.stale {
			if !a.stale {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(b.st.ok, a.st.ok); c != 0 {
			return c
		}
		aErr := a.st.qfail + a.st.frozen + a.st.fail
		bErr := b.st.qfail + b.st.frozen + b.st.fail
		if c := cmp.Compare(aErr, bErr); c != 0 {
			return c
		}
		return cmp.Compare(a.b.Name, b.b.Name)
	})

	if p.eff.mode != ModeEnforce {
		cand := cands[0]
		logger().Info("DRY-RUN: would emergency un-drain backend — HAProxy UP count dropped to 0",
			"backend", cand.b.Name, "haproxyBackend", p.eff.backend)
		p.actions.WithLabelValues(cand.b.Name, "dryrun_enable").Inc()
		return
	}

	for _, cand := range cands {
		enabled, _ := p.enableMaintBackend(ctx, cand.b, cand.st, cand.svname, cand.inPrimary,
			"EMERGENCY ACTION: re-enabled apiprober-drained backend — 0 HAProxy UP backends remain",
			"stale", cand.stale, "ok", cand.st.ok)
		if enabled {
			return
		}
	}
}
