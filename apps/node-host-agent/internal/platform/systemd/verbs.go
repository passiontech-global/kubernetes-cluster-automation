// verbs.go — the state-changing half of Client: Restart, Stop,
// ReloadOrRestart, Signal, ResetFailed and DaemonReload. Each tries
// the D-Bus backend first and falls back to the systemctl CLI only
// on connection-level failures (errDBusUnavailable) — a method-level
// error is returned as-is so a failed verb is never re-issued
// through a second transport. Split out of systemd.go so the
// dispatch file stays under the ~500-LOC bar; the query verbs
// (Active/Enabled/Exists/ActiveAge/MainPID/ListUnits) stay there.
package systemd

import (
	"context"
	"fmt"
	"strings"
	"time"
)

func (c *Client) runVerb(ctx context.Context, dbusFn func(context.Context) error, args ...string) error {
	if c.dbus != nil {
		dbusCtx := ctx
		var cancel context.CancelFunc
		if _, hasDeadline := ctx.Deadline(); !hasDeadline && c.cfg.Timeout > 0 {
			dbusCtx, cancel = context.WithTimeout(ctx, c.cfg.Timeout)
		}
		err := dbusFn(dbusCtx)
		if cancel != nil {
			cancel()
		}
		if err == nil {
			return nil
		}
		if ctx.Err() != nil || !c.dbusUnavailable(err) {
			return err
		}
	}
	var (
		out string
		err error
	)
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem > c.cfg.Timeout {
			out, err = c.exec(ctx, rem, false, "systemctl", args...)
		} else {
			out, err = c.systemctl(ctx, args...)
		}
	} else {
		out, err = c.systemctl(ctx, args...)
	}
	if err != nil {
		return fmt.Errorf("systemctl %s: %w (%s)",
			strings.Join(args, " "), err, strings.TrimSpace(out))
	}
	return nil
}

// Start mirrors `systemctl start <unit>`.
func (c *Client) Start(ctx context.Context, unit string) error {
	return c.runVerb(ctx, func(dctx context.Context) error { return c.dbus.dbusJob(dctx, unit, "start") }, "start", unit)
}

// Enable mirrors `systemctl enable <unit>`.
func (c *Client) Enable(ctx context.Context, unit string) error {
	return c.runVerb(ctx, func(dctx context.Context) error { return c.dbus.dbusEnable(dctx, unit) }, "enable", unit)
}

// Reload mirrors `systemctl reload <unit>`.
func (c *Client) Reload(ctx context.Context, unit string) error {
	return c.runVerb(ctx, func(dctx context.Context) error { return c.dbus.dbusJob(dctx, unit, "reload") }, "reload", unit)
}

// Restart mirrors `systemctl restart <unit>`.
func (c *Client) Restart(ctx context.Context, unit string) error {
	return c.runVerb(ctx, func(dctx context.Context) error { return c.dbus.dbusJob(dctx, unit, "restart") }, "restart", unit)
}

// Stop mirrors `systemctl stop <unit>` — the same blocking job-wait
// contract as Restart (the D-Bus StopUnit job completion is awaited,
// not just the enqueue). Fallback rules match Restart: only a
// connection-level failure retries over systemctl, never a method-
// level error (a stop that reported failure must not be re-issued
// through a second transport).
func (c *Client) Stop(ctx context.Context, unit string) error {
	return c.runVerb(ctx, func(dctx context.Context) error { return c.dbus.dbusJob(dctx, unit, "stop") }, "stop", unit)
}

// ReloadOrRestart mirrors `systemctl reload-or-restart <unit>`.
func (c *Client) ReloadOrRestart(ctx context.Context, unit string) error {
	return c.runVerb(ctx, func(dctx context.Context) error { return c.dbus.dbusJob(dctx, unit, "reload-or-restart") }, "reload-or-restart", unit)
}

// Signal mirrors `systemctl kill -s <sig> <unit>` — used to signal the
// unit's main processes (e.g. SIGUSR1 coredns reload paths) without a
// full restart.
func (c *Client) Signal(ctx context.Context, unit, sig string) error {
	return c.runVerb(ctx, func(dctx context.Context) error { return c.dbus.dbusSignal(dctx, unit, sig) }, "kill", "-s", sig, unit)
}

// ResetFailed mirrors `systemctl reset-failed <unit>` for a single
// named unit — the D-Bus ResetFailedUnit call. Callers holding a
// glob (`reset-failed cri-*.scope`) resolve the unit set via
// ListUnitsByPatterns first and call this per name, matching how
// systemctl itself expands the pattern client-side.
func (c *Client) ResetFailed(ctx context.Context, unit string) error {
	return c.runVerb(ctx, func(dctx context.Context) error { return c.dbus.dbusResetFailed(dctx, unit) }, "reset-failed", unit)
}

// DaemonReload mirrors `systemctl daemon-reload`.
func (c *Client) DaemonReload(ctx context.Context) error {
	return c.runVerb(ctx, func(dctx context.Context) error { return c.dbus.dbusDaemonReload(dctx) }, "daemon-reload")
}

// DisableNow mirrors `systemctl disable --now <units...>`.
func (c *Client) DisableNow(ctx context.Context, units ...string) error {
	if len(units) == 0 {
		return nil
	}
	args := append([]string{"disable", "--now"}, units...)
	return c.runVerb(ctx, func(dctx context.Context) error { return c.dbus.dbusDisableNow(dctx, units...) }, args...)
}

// SetProperty mirrors `systemctl set-property <unit> <assignments...>`.
func (c *Client) SetProperty(ctx context.Context, unit string, assignments ...string) error {
	if len(assignments) == 0 {
		return nil
	}
	args := append([]string{"set-property", unit}, assignments...)
	return c.runVerb(ctx, func(dctx context.Context) error { return c.dbus.dbusSetProperty(dctx, unit, assignments...) }, args...)
}
