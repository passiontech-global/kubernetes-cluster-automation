package apiprober

import (
	"context"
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

// haproxyServerApplied issues "<action> server <backend>/<name>" and
// returns the backends where HAProxy accepted the command.
func (p *Prober) haproxyServerApplied(ctx context.Context, action, name string,
	tolerateMissingPrimary bool) ([]string, error) {
	return p.haproxyClient().ServerActionApplied(ctx, p.eff.backend, p.eff.companions,
		action, name, tolerateMissingPrimary)
}

// haproxyServerBackend issues "<action> server <be>/<name>" on a single backend.
func (p *Prober) haproxyServerBackend(ctx context.Context, be, action, name string,
	tolerateMissing bool) (bool, error) {
	return p.haproxyClient().ServerActionBackend(ctx, be, action, name, tolerateMissing)
}

func (p *Prober) tryArbitratedEnable(ctx context.Context, svname string,
	tolerateMissingPrimary bool) (enabled bool, heldBy []string, err error) {
	if !p.drainArbitrationEnabled() || p.drainLedger == nil {
		if err := p.haproxyServer(ctx, "enable", svname, tolerateMissingPrimary); err != nil {
			return false, nil, err
		}
		return true, nil, nil
	}

	remaining, lerr := p.drainLedger.ExitFrom(p.eff.backend, svname, hoststate.HAProxyOwnerAPIProber)
	if lerr != nil {
		return false, nil, lerr
	}
	var primaryHeld []string
	if len(remaining) > 0 {
		primaryHeld = slices.Clone(remaining)
	} else {
		ok, perr := p.haproxyServerBackend(ctx, p.eff.backend, "enable", svname, tolerateMissingPrimary)
		if perr != nil {
			_ = p.drainLedger.EnterFrom(p.eff.backend, svname, hoststate.HAProxyOwnerAPIProber)
			return false, nil, perr
		}
		if !ok && !tolerateMissingPrimary {
			_ = p.drainLedger.EnterFrom(p.eff.backend, svname, hoststate.HAProxyOwnerAPIProber)
		}
	}

	for _, be := range p.eff.companions {
		if be == "" {
			continue
		}
		rem, cerr := p.drainLedger.ExitFrom(be, svname, hoststate.HAProxyOwnerAPIProber)
		if cerr != nil {
			logger().Warn("haproxy companion ledger exit failed — tolerated",
				"backend", be, "server", svname, "error", cerr)
			continue
		}
		if len(rem) > 0 {
			continue
		}
		if _, serr := p.haproxyServerBackend(ctx, be, "enable", svname, true); serr != nil {
			_ = p.drainLedger.EnterFrom(be, svname, hoststate.HAProxyOwnerAPIProber)
			logger().Warn("haproxy companion enable failed — tolerated",
				"backend", be, "server", svname, "error", serr)
		}
	}

	if len(primaryHeld) > 0 {
		return false, primaryHeld, nil
	}
	return true, nil, nil
}

// shutdownSessions issues `shutdown sessions server <be>/<name>` on
// the admin socket.
func (p *Prober) shutdownSessions(ctx context.Context, be, name string) {
	p.haproxyClient().ShutdownSessions(ctx, be, name)
}
