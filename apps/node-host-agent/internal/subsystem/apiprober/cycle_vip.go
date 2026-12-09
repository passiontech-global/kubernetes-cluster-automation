// VIP phase and per-backend enabled-gauge export.
// Split out of cycle.go (pure move).

package apiprober

import (
	"context"
)

// syncVIP is the VIP phase: *_lb entries round-robin across
// controllers, so when any direct controller is wedged/drained
// AND >=1 discovered direct controller is fresh (usablePrimaryFresh
// — the pre-drain snapshot), disable the VIP entry so traffic goes
// straight to the healthy controller(s). Re-enable when all direct
// controllers are healthy again, or when primaryFresh == 0 and
// probeErrPrimary == 0 (least-bad). When probeErrPrimary > 0, hold
// the VIP's current drained state instead of routing back onto a
// known-wedged controller due to a probe-side auth/TLS fault (H-11).
// primaryFresh here is the post-drain remainder, used for log fields
// only — the gate reads usablePrimaryFresh.
func (p *Prober) syncVIP(ctx context.Context, backends []backend,
	stale map[string]bool, usablePrimaryFresh, primaryFresh, probeErrPrimary int) {

	log := logger()
	staleCtrlCount := 0
	for _, b := range backends {
		if b.vip() {
			continue
		}
		if stale[b.Name] || p.states[b.Name].drained {
			staleCtrlCount++
		}
	}
	wantVIPDisable := staleCtrlCount > 0 && usablePrimaryFresh > 0
	holdVIP := staleCtrlCount > 0 && usablePrimaryFresh == 0 && probeErrPrimary > 0
	for i := range backends {
		vip := &backends[i]
		if !vip.vip() {
			continue
		}
		st := p.states[vip.Name]
		switch {
		case wantVIPDisable:
			if p.eff.mode == ModeEnforce {
				st.dryRunDrained = false
				if !st.drained || vip.up() {
					if err := p.haproxyServer(ctx, "disable",
						vip.Name, false); err != nil {
						log.Error("disable VIP via HAProxy socket failed",
							"backend", vip.Name, "error", err)
						continue
					}
					st.drained = true
					vip.Status = "MAINT"
					p.actions.WithLabelValues(vip.Name, "disable").Inc()
					log.Info("ACTION: disabled VIP backend — direct controller wedged while fresh controller available",
						"backend", vip.Name, "staleCtrls", staleCtrlCount, "freshCtrls", primaryFresh)
				}
			} else if !st.drained && !st.dryRunDrained {
				st.dryRunDrained = true
				log.Info("DRY-RUN: would disable VIP backend — direct controller wedged",
					"backend", vip.Name, "staleCtrls", staleCtrlCount, "freshCtrls", primaryFresh)
				p.actions.WithLabelValues(vip.Name, "dryrun_disable").Inc()
			}
		case holdVIP:
			if st.drained && vip.up() {
				log.Info("VIP: holding without enable — VIP already UP after HAProxy restart while probe-side error prevents verifying healthy direct controllers",
					"backend", vip.Name, "staleCtrls", staleCtrlCount, "probeErrPrimary", probeErrPrimary)
			} else if st.drained || vip.maint() || (p.eff.mode != ModeEnforce && st.dryRunDrained) {
				log.Info("VIP: holding drained state — probe-side error prevents verifying healthy direct controllers",
					"backend", vip.Name, "staleCtrls", staleCtrlCount, "probeErrPrimary", probeErrPrimary)
			}
		case st.drained || vip.maint() || (p.eff.mode != ModeEnforce && st.dryRunDrained):
			if p.eff.mode == ModeEnforce {
				st.dryRunDrained = false
				if err := p.haproxyServer(ctx, "enable",
					vip.Name, false); err != nil {
					log.Error("enable VIP via HAProxy socket failed",
						"backend", vip.Name, "error", err)
					continue
				}
				st.drained = false
				vip.Status = "UP"
				p.actions.WithLabelValues(vip.Name, "enable").Inc()
				log.Info("ACTION: enabled VIP backend",
					"backend", vip.Name, "staleCtrls", staleCtrlCount, "freshCtrls", primaryFresh)
			} else if st.dryRunDrained {
				st.dryRunDrained = false
				log.Info("DRY-RUN: would enable VIP backend",
					"backend", vip.Name, "staleCtrls", staleCtrlCount, "freshCtrls", primaryFresh)
				p.actions.WithLabelValues(vip.Name, "dryrun_enable").Inc()
			}
		}
	}
}

// exportEnabled writes the per-backend enabled gauge after all
// transitions: 1 while HAProxy reports the server UP and no drain
// is tracking it.
func (p *Prober) exportEnabled(backends []backend) {
	for _, b := range backends {
		v := 0.0
		if b.up() && !p.states[b.Name].drained {
			v = 1
		}
		p.enabled.WithLabelValues(b.Name).Set(v)
	}
}
