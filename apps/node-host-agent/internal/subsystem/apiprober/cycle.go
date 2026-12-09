// cycle.go — the prober cycle driver (Cycle). The phases live in same-package
// files: cycle_probe.go (probeBackends/probeOne), cycle_drain.go
// (reapplyDrains/drainStale), cycle_vip.go (syncVIP/exportEnabled).

package apiprober

import (
	"context"
	"os"
)

// Cycle runs one detection+guard round — the shell script body.
func (p *Prober) Cycle(ctx context.Context) {
	start := p.cfg.Clock.Now()
	defer func() { p.duration.Set(p.cfg.Clock.Now().Sub(start).Seconds()) }()

	// Re-read the guard conf once per cycle (and reuse its WatchdogSrc
	// snapshot for statics below so node-watchdog.conf is read once).
	wdStatics, hasWD := p.refreshGuardWithWatchdog()
	// Read the SA bearer token ONCE per cycle — the projected token
	// only rotates on pod restart, and listRV used to os.ReadFile it
	// per query (2 reads × every backend × every cycle).
	p.cycleToken, p.cycleTokenErr = p.readTokenFile()
	p.cycleTokenLoaded = true
	defer func() {
		p.cycleToken, p.cycleTokenErr, p.cycleTokenLoaded = "", nil, false
	}()
	// Resolve the merged static set once for the whole cycle:
	// discover needs it once per empty-addr `show stat` row.
	p.cycleStatics = p.staticsWithWatchdog(wdStatics, hasWD)
	// The snapshot is Cycle-scoped by contract: out-of-Cycle
	// staticAddr callers must resolve fresh via statics(), never
	// read the last cycle's (possibly conf-edited-away) snapshot.
	// Clear on EVERY return path — Cycle exits early at the socket
	// gate, on discover failure, and on ctx cancel.
	defer func() { p.cycleStatics = nil }()

	// Missing-socket gate: api-local-lb is worker-only (hostconfig
	// groupAPILB returns early on non-k0sworker hosts), so the
	// admin socket legitimately NEVER exists on controllers — a
	// missing socket is a quiet gated cycle, not a discovery
	// error. Stat-then-skip keeps the real failures loud: a socket
	// that exists but is unreadable/refused still reaches the dial
	// below and counts discover_fail. Other stat errors fall
	// through to the dial for the same reason. The DialSocket
	// seam bypasses the stat — the injected dialer IS the socket
	// contract in tests.
	if p.cfg.DialSocket == nil {
		if _, err := os.Stat(p.eff.socket); os.IsNotExist(err) {
			if !p.socketAbsent {
				logger().Info("HAProxy admin socket absent — backend discovery gated (api-local-lb is worker-only)",
					"socket", p.eff.socket)
				p.socketAbsent = true
			}
			p.cycles.WithLabelValues("no_socket").Inc()
			return
		}
		if p.socketAbsent {
			logger().Info("HAProxy admin socket present — resuming backend discovery",
				"socket", p.eff.socket)
			p.socketAbsent = false
		}
	}

	discovered, err := p.discover(ctx)
	if err != nil {
		logger().Error("cannot discover backends from HAProxy socket",
			"socket", p.eff.socket, "error", err)
		p.cycles.WithLabelValues("discover_fail").Inc()
		return
	}
	// Merge API_BACKENDS-style static entries — covers backends whose
	// `show stat` addr column is empty (external API LB VMs) and
	// apiservers the local HAProxy does not list.
	backends := mergeStatic(discovered, p.cycleStatics)
	// svnameByAddr maps a discovered addr to its HAProxy svname —
	// the socket action target must be the svname, never an addr key
	// (incident: `disable server api_local_back/147.93.159.255:6443`
	// → "No such server" retried every cycle).
	svnameByAddr := make(map[string]string, len(discovered))
	for _, d := range discovered {
		addr := withDefaultPort(d.Addr)
		if _, ok := svnameByAddr[addr]; !ok {
			svnameByAddr[addr] = d.Name
		}
	}
	p.backendCount.Set(float64(len(backends)))
	p.cycles.WithLabelValues("ok").Inc()

	// Resolved once per cycle: "" disables every watchdog file op.
	wdir := p.watchdogDir()
	// Persist every backend state at cycle end — deferred so the
	// mid-loop ctx.Err() return and every other early path still
	// flush the partial round's counters: a shutdown must not drop
	// a wedge streak that was one cycle from firing (the files are
	// the restart witness, see loadState).
	defer func() {
		if wdir != "" {
			p.flushStates(wdir)
		}
	}()

	fresh, primaryFresh, probeErrPrimary, stale, statusByName, aborted := p.probeBackends(ctx,
		backends, wdir, svnameByAddr)
	if aborted || ctx.Err() != nil {
		return
	}
	_ = fresh

	idxByName := make(map[string]int, len(backends))
	for i := range backends {
		idxByName[backends[i].Name] = i
	}

	// Re-apply drains HAProxy forgot — runtime disables are not
	// persistent, so after a HAProxy restart a previously-drained
	// wedged backend shows UP again. Runs before the drain phase:
	// the stale loop below owns re-apply for its own entries (skip
	// duplicates). Only discovered rows can show UP again — statics
	// are constants with no HAProxy state to forget.
	p.reapplyDrains(ctx, backends, idxByName, stale, statusByName, svnameByAddr, primaryFresh)

	// Drain phase — after the fresh count for this cycle is final.
	// usablePrimaryFresh snapshots the pre-drain discovered fresh
	// count: every backend in it stays enabled through the drain
	// (drains only remove stale backends), so it is the RIGHT basis
	// for the VIP bypass decision — unlike the decremented fence
	// budget below.
	usablePrimaryFresh := primaryFresh
	p.drainStale(ctx, backends, idxByName, stale, statusByName, svnameByAddr, wdir, &primaryFresh)

	// VIP phase (sig14b): *_lb entries round-robin across controllers,
	// so when any direct controller is wedged/drained AND >=1
	// discovered direct controller is fresh, disable the VIP entry so
	// traffic goes straight to the healthy controller(s). Re-enable
	// when all direct controllers are healthy again, or when
	// primaryFresh == 0 && probeErrPrimary == 0 (least-bad). When
	// probeErrPrimary > 0 prevents verifying healthy fallbacks, hold
	// the VIP's current drained state instead of routing back onto a
	// known-wedged controller (H-11).
	p.syncVIP(ctx, backends, stale, usablePrimaryFresh, primaryFresh, probeErrPrimary)

	// Emergency un-drain guard (<NOSRV> prevention): if HAProxy UP count
	// drops to 0 while an apiprober-owned backend sits in MAINT with zero
	// foreign owners, re-enable it immediately rather than starving kubelet
	// TokenReview/SAR.
	p.emergencyUndrain(ctx, backends, stale, svnameByAddr)

	// Export per-backend enabled state after all transitions.
	p.exportEnabled(backends)

	// Prune state for backends that left discovery — only when
	// discover returned rows (never on discover_fail/empty: a failed
	// or empty scan must not wipe latches/counters/metric series the
	// next good scan still needs).
	if len(backends) > 0 {
		p.pruneStaleBackends(wdir, backends)
		if wdir != "" {
			p.pruneWatchdogFiles(wdir, backends)
		}
	}
}
