package apiprober

import (
	"context"
	"maps"
	"slices"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/haproxy"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
)

// haproxyReplyMaxBytes caps one admin-socket reply read (shared with
// platform/haproxy — kept as an alias for existing tests).
const haproxyReplyMaxBytes = haproxy.ReplyMaxBytes

func (p *Prober) haproxyClient() haproxy.Client {
	return haproxy.Client{
		SocketPath: p.eff.socket,
		Timeout:    p.cfg.TCPTimeout,
		DialSocket: p.cfg.DialSocket,
		Log:        logger(),
	}
}

// socketCmd sends one admin command and returns the response body.
func (p *Prober) socketCmd(ctx context.Context, cmd string) (string, error) {
	return p.haproxyClient().SocketCmd(ctx, cmd)
}

// discover lists servers of the configured HAProxy backend via
// `show stat` (CSV). The first line carries the column names; rows are
// matched on pxname==BackendName with svname != BACKEND/FRONTEND.
func (p *Prober) discover(ctx context.Context) ([]backend, error) {
	rows, err := p.haproxyClient().Discover(ctx, p.eff.backend, p.staticAddr, false)
	if err != nil {
		return nil, err
	}
	backends := make([]backend, 0, len(rows))
	for _, r := range rows {
		backends = append(backends, backend{
			Name:       r.Name,
			Addr:       r.Addr,
			Status:     r.Status,
			discovered: true,
		})
	}
	return backends, nil
}

// haproxyServer issues "<action> server <backend>/<name>" on the admin
// socket for every backend in [BackendName]+CompanionBackends.
func (p *Prober) haproxyServer(ctx context.Context, action, name string,
	tolerateMissingPrimary bool) error {
	_, err := p.haproxyClient().ServerActionApplied(ctx, p.eff.backend, p.eff.companions,
		action, name, tolerateMissingPrimary)
	return err
}

// haproxyServerBackend issues "<action> server <be>/<name>" on a single backend.
func (p *Prober) haproxyServerBackend(ctx context.Context, be, action, name string,
	tolerateMissing bool) (bool, error) {
	return p.haproxyClient().ServerActionBackend(ctx, be, action, name, tolerateMissing)
}

func (p *Prober) arbitratedDisable(ctx context.Context, svname string, tolerateMissingPrimary bool) error {
	if !p.drainArbitrationEnabled() || p.drainLedger == nil {
		return p.haproxyServer(ctx, "disable", svname, tolerateMissingPrimary)
	}
	disablePrimary := func() (bool, error) {
		return p.haproxyServerBackend(ctx, p.eff.backend, "disable", svname, tolerateMissingPrimary)
	}
	if _, err := p.drainLedger.ArbitrateDrain(p.eff.backend, svname, hoststate.HAProxyOwnerAPIProber, disablePrimary); err != nil {
		return err
	}
	for _, be := range p.eff.companions {
		if be == "" {
			continue
		}
		disableComp := func() (bool, error) {
			return p.haproxyServerBackend(ctx, be, "disable", svname, true)
		}
		if _, cerr := p.drainLedger.ArbitrateDrain(be, svname, hoststate.HAProxyOwnerAPIProber, disableComp); cerr != nil {
			logger().Warn("haproxy companion backend command failed — tolerated",
				"command", "disable", "backend", be, "server", svname, "error", cerr)
		}
	}
	return nil
}

func (p *Prober) tryArbitratedEnable(ctx context.Context, svname string,
	tolerateMissingPrimary bool) (enabled bool, heldBy []string, err error) {
	if !p.drainArbitrationEnabled() || p.drainLedger == nil {
		if err := p.haproxyServer(ctx, "enable", svname, tolerateMissingPrimary); err != nil {
			return false, nil, err
		}
		return true, nil, nil
	}

	enablePrimary := func() (bool, error) {
		return p.haproxyServerBackend(ctx, p.eff.backend, "enable", svname, tolerateMissingPrimary)
	}
	res, lerr := p.drainLedger.ArbitrateEnable(p.eff.backend, svname, hoststate.HAProxyOwnerAPIProber, enablePrimary)
	if lerr != nil {
		return false, nil, lerr
	}
	var primaryHeld []string
	if len(res.RemainingOwners) > 0 {
		primaryHeld = slices.Clone(res.RemainingOwners)
	}

	if len(primaryHeld) > 0 {
		// Release apiprober's companion ledger claims without enabling
		// companions in HAProxy so the foreign owner holding primary is
		// never blocked from re-enabling companions when it recovers.
		p.releaseOwnedCompanionClaims(svname)
		return false, primaryHeld, nil
	}
	p.tryEnableCompanions(ctx, svname)
	return true, nil, nil
}

func (p *Prober) releaseOwnedCompanionClaims(svname string) {
	if p.drainLedger == nil {
		return
	}
	snap := p.drainLedger.Snapshot()
	if len(snap) == 0 {
		return
	}
	owned := make([]string, 0)
	for be, srvs := range snap {
		if be == p.eff.backend {
			continue
		}
		owners := srvs[svname]
		if !slices.Contains(owners, hoststate.HAProxyOwnerAPIProber) {
			continue
		}
		// Only release companion claims without enabling when a foreign owner
		// also holds this companion; sole-owned companions keep apiprober's
		// claim so they are never orphaned in MAINT.
		hasForeign := false
		for _, o := range owners {
			if o != hoststate.HAProxyOwnerAPIProber {
				hasForeign = true
				break
			}
		}
		if hasForeign {
			owned = append(owned, be)
		}
	}
	slices.Sort(owned)
	for _, be := range owned {
		if _, _, cerr := p.drainLedger.ExitFrom(be, svname, hoststate.HAProxyOwnerAPIProber); cerr != nil {
			logger().Warn("haproxy companion ledger release failed — tolerated",
				"backend", be, "server", svname, "error", cerr)
		}
	}
}

func (p *Prober) companionTargetsForEnable(svname string) []string {
	seen := make(map[string]struct{}, len(p.eff.companions))
	targets := make([]string, 0, len(p.eff.companions))
	for _, be := range p.eff.companions {
		if be == "" || be == p.eff.backend {
			continue
		}
		if _, dup := seen[be]; dup {
			continue
		}
		seen[be] = struct{}{}
		targets = append(targets, be)
	}
	// Also recover any stale companion claim recorded earlier (e.g. if
	// CompanionBackends changed across reload/restart).
	if snap := p.drainLedger.Snapshot(); len(snap) > 0 {
		extra := make([]string, 0)
		for be, srvs := range snap {
			if be == p.eff.backend {
				continue
			}
			if _, ok := seen[be]; ok {
				continue
			}
			if slices.Contains(srvs[svname], hoststate.HAProxyOwnerAPIProber) {
				extra = append(extra, be)
			}
		}
		slices.Sort(extra)
		targets = append(targets, extra...)
	}
	return targets
}

func (p *Prober) tryEnableCompanions(ctx context.Context, svname string) {
	for _, be := range p.companionTargetsForEnable(svname) {
		enableComp := func() (bool, error) {
			return p.haproxyServerBackend(ctx, be, "enable", svname, true)
		}
		if _, cerr := p.drainLedger.ArbitrateEnable(be, svname, hoststate.HAProxyOwnerAPIProber, enableComp); cerr != nil {
			logger().Warn("haproxy companion enable failed — tolerated",
				"backend", be, "server", svname, "error", cerr)
		}
	}
}

func (p *Prober) retryOwnedCompanionEnables(ctx context.Context, svname string) {
	if !p.drainArbitrationEnabled() || p.drainLedger == nil || p.eff.mode != ModeEnforce {
		return
	}
	snap := p.drainLedger.Snapshot()
	if len(snap) == 0 {
		return
	}
	owned := map[string]struct{}{}
	for be, srvs := range snap {
		if be == p.eff.backend {
			continue
		}
		if slices.Contains(srvs[svname], hoststate.HAProxyOwnerAPIProber) {
			owned[be] = struct{}{}
		}
	}
	for _, be := range slices.Sorted(maps.Keys(owned)) {
		enableComp := func() (bool, error) {
			return p.haproxyServerBackend(ctx, be, "enable", svname, true)
		}
		res, cerr := p.drainLedger.ArbitrateEnable(be, svname, hoststate.HAProxyOwnerAPIProber, enableComp)
		if cerr != nil {
			logger().Warn("haproxy companion enable retry failed — will retry next healthy cycle",
				"backend", be, "server", svname, "error", cerr)
			continue
		}
		if res.Enabled {
			logger().Info("ACTION: enabled companion backend — fresh again",
				"backend", be, "server", svname)
		}
	}
}

// shutdownSessions issues `shutdown sessions server <be>/<name>` on
// the admin socket.
func (p *Prober) shutdownSessions(ctx context.Context, be, name string) {
	p.haproxyClient().ShutdownSessions(ctx, be, name)
}
