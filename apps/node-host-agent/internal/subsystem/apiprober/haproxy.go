package apiprober

import (
	"context"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/haproxy"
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
	return p.haproxyClient().ServerAction(ctx, p.eff.backend, p.eff.companions,
		action, name, tolerateMissingPrimary)
}

// shutdownSessions issues `shutdown sessions server <be>/<name>` on
// the admin socket.
func (p *Prober) shutdownSessions(ctx context.Context, be, name string) {
	p.haproxyClient().ShutdownSessions(ctx, be, name)
}
