//go:build linux

// dbus_jobs.go — the job-oriented half of the D-Bus backend: the
// blocking start-job verbs (RestartUnit/ReloadOrRestartUnit/
// StopUnit with JobRemoved completion waits), KillUnitWithTarget
// signal delivery, Manager.Reload and the signal-name table.
// Split out of dbus_linux.go so the conn-lifecycle file stays under
// the ~500-LOC bar; same package, same backend receiver.
package systemd

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	sdbus "github.com/coreos/go-systemd/v22/dbus"
	godbus "github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

// dbusJob runs a start-job verb (RestartUnit /
// ReloadOrRestartUnit) and waits for the job's completion signal —
// `systemctl restart` blocks until the job lands; the bare
// StartUnit call returns at enqueue time, so the wait channel is
// what preserves the blocking contract callers rely on.
func (b *dbusBackend) dbusJob(ctx context.Context, unit, method string) error {
	b.mu.Lock()
	conn, err := b.systemConnLocked(ctx)
	// Capture the raw transports of THIS conn generation under the
	// same lock — the job wait below watches them for death.
	rawSys, rawSig := b.rawSys, b.rawSig
	b.mu.Unlock()
	if err != nil {
		return err
	}
	unit = normalizeUnit(unit)
	ch := make(chan string, 1)
	var jobErr error
	switch method {
	case "start":
		_, jobErr = conn.StartUnitContext(ctx, unit, "replace", ch)
	case "restart":
		_, jobErr = conn.RestartUnitContext(ctx, unit, "replace", ch)
	case "reload":
		_, jobErr = conn.ReloadUnitContext(ctx, unit, "replace", ch)
	case "reload-or-restart":
		_, jobErr = conn.ReloadOrRestartUnitContext(ctx, unit, "replace", ch)
	case "stop":
		_, jobErr = conn.StopUnitContext(ctx, unit, "replace", ch)
	default:
		return fmt.Errorf("dbus job: unknown method %q", method)
	}
	if jobErr != nil {
		if isTransportDead(jobErr) {
			b.dropConn(conn)
			return fmt.Errorf("%w: dbus %s %s: %w",
				errDBusUnavailable, method, unit, jobErr)
		}
		return fmt.Errorf("dbus %s %s: %w", method, unit, jobErr)
	}
	// The completion channel is driven by JobRemoved signals on the
	// connection's signal leg; a dead transport would leave this
	// select parked until ctx timeout while the caller believed a
	// restart was still queued. Watch both raw transports — godbus
	// cancels Conn.Context() on Close or transport loss — and drop
	// the stored conn so the next call rebuilds instead of waiting
	// on signals a dead conn can never deliver.
	//
	// done closes when dbusJob returns (job landed, ctx cancelled or
	// transport death observed) — the watcher goroutines select on it
	// so a LIVE connection does not leave one parked goroutine per
	// job watching a transport that never dies.
	transportDead := make(chan struct{}, 1)
	done := make(chan struct{})
	defer close(done)
	for _, raw := range []*godbus.Conn{rawSys, rawSig} {
		if raw == nil {
			continue
		}
		go func(c *godbus.Conn) {
			select {
			case <-c.Context().Done():
				select {
				case transportDead <- struct{}{}:
				default:
				}
			case <-done:
			}
		}(raw)
	}
	select {
	case res := <-ch:
		switch res {
		case "done":
			return nil
		case "":
			// Job completed before the listener saw the removal —
			// treat as done (the enqueue itself succeeded).
			return nil
		default:
			return fmt.Errorf("dbus %s %s: job %s", method, unit, res)
		}
	case <-ctx.Done():
		// Do not drop the shared conn on a single caller's cancellation:
		// ch is buffered (cap 1) so jobListener won't block, and other
		// concurrent callers may have healthy jobs in flight.
		return ctx.Err()
	case <-transportDead:
		b.dropConn(conn)
		return fmt.Errorf("systemd dbus transport lost after enqueue during %s %s",
			method, unit)
	}
}

// dbusSignal mirrors `systemctl kill -s <sig> <unit>` via
// KillUnitWithTarget — the target is "all" (systemctl's default
// --kill-whom) and the signal name maps to its number.
func (b *dbusBackend) dbusSignal(ctx context.Context, unit, sig string) error {
	n, ok := signalNumber(sig)
	if !ok {
		return fmt.Errorf("dbus kill %s: unknown signal %q", unit, sig)
	}
	conn, err := b.systemConn(ctx)
	if err != nil {
		return err
	}
	if err := conn.KillUnitWithTarget(ctx, normalizeUnit(unit), sdbus.All, n); err != nil {
		if isTransportDead(err) {
			// daemon-reexec drops the socket mid-call — drop the
			// dead generation so the next systemConn rebuilds, and
			// surface unavailable so THIS call falls back to CLI.
			b.dropConn(conn)
			return fmt.Errorf("%w: dbus kill -s %s %s: %w",
				errDBusUnavailable, sig, unit, err)
		}
		return fmt.Errorf("dbus kill -s %s %s: %w", sig, unit, err)
	}
	return nil
}

// signalNumber maps the signal names callers pass (with or without
// the SIG prefix) to D-Bus signal numbers — the common set
// systemctl kill accepts by name.
func signalNumber(sig string) (int32, bool) {
	name := "SIG" + strings.ToUpper(strings.TrimPrefix(sig, "SIG"))
	n := unix.SignalNum(name)
	if n == 0 {
		return 0, false
	}
	return int32(n), true
}

// dbusDaemonReload mirrors `systemctl daemon-reload` —
// Manager.Reload over the private bus.
func (b *dbusBackend) dbusDaemonReload(ctx context.Context) error {
	conn, err := b.systemConn(ctx)
	if err != nil {
		return err
	}
	if err := conn.ReloadContext(ctx); err != nil {
		if isTransportDead(err) {
			b.dropConn(conn)
			return fmt.Errorf("%w: dbus daemon-reload: %w",
				errDBusUnavailable, err)
		}
		return fmt.Errorf("dbus daemon-reload: %w", err)
	}
	return nil
}

// dbusEnable mirrors `systemctl enable <unit>` — Manager.EnableUnitFiles
// over the private bus (persistent, non-forced).
func (b *dbusBackend) dbusEnable(ctx context.Context, unit string) error {
	conn, err := b.systemConn(ctx)
	if err != nil {
		return err
	}
	if _, _, err := conn.EnableUnitFilesContext(ctx, []string{normalizeUnit(unit)}, false, false); err != nil {
		if isTransportDead(err) {
			b.dropConn(conn)
			return fmt.Errorf("%w: dbus enable %s: %w",
				errDBusUnavailable, unit, err)
		}
		return fmt.Errorf("dbus enable %s: %w", unit, err)
	}
	// EnableUnitFiles only creates symlinks on disk; reload PID 1's unit
	// graph to match `systemctl enable` parity.
	if err := conn.ReloadContext(ctx); err != nil {
		if isTransportDead(err) {
			b.dropConn(conn)
		}
		return fmt.Errorf("dbus reload after enable %s: %w", unit, err)
	}
	return nil
}

// dbusResetFailed mirrors `systemctl reset-failed <unit>` —
// Manager.ResetFailedUnit clears the failed bookkeeping of one
// unit. The glob form (`reset-failed <pattern>`) has no D-Bus
// equivalent: systemctl expands the pattern client-side and issues
// one call per match, so callers that used a glob resolve the unit
// set first (ListUnitsByPatterns) and call ResetFailed per name.
func (b *dbusBackend) dbusResetFailed(ctx context.Context, unit string) error {
	conn, err := b.systemConn(ctx)
	if err != nil {
		return err
	}
	if err := conn.ResetFailedUnitContext(ctx, normalizeUnit(unit)); err != nil {
		if isTransportDead(err) {
			b.dropConn(conn)
			return fmt.Errorf("%w: dbus reset-failed %s: %w",
				errDBusUnavailable, unit, err)
		}
		return fmt.Errorf("dbus reset-failed %s: %w", unit, err)
	}
	return nil
}

// dbusDisableNow mirrors `systemctl disable --now <units...>`.
func (b *dbusBackend) dbusDisableNow(ctx context.Context, units ...string) error {
	if len(units) == 0 {
		return nil
	}
	conn, err := b.systemConn(ctx)
	if err != nil {
		return err
	}
	norm := make([]string, len(units))
	for i, u := range units {
		norm[i] = normalizeUnit(u)
	}
	if _, err := conn.DisableUnitFilesContext(ctx, norm, false); err != nil {
		if isTransportDead(err) {
			b.dropConn(conn)
			return fmt.Errorf("%w: dbus disable %v: %w",
				errDBusUnavailable, norm, err)
		}
		return fmt.Errorf("dbus disable %v: %w", norm, err)
	}
	var stopErrs []error
	// DisableUnitFiles only removes symlinks on disk; reload PID 1's unit
	// graph to match `systemctl disable --now` parity.
	if err := conn.ReloadContext(ctx); err != nil {
		if isTransportDead(err) {
			b.dropConn(conn)
		}
		stopErrs = append(stopErrs, fmt.Errorf("dbus reload after disable %v: %s", norm, err.Error()))
	}
	for _, u := range norm {
		if err := b.dbusJob(ctx, u, "stop"); err != nil {
			if isNotFoundErr(err) {
				continue
			}
			// DisableUnitFilesContext already persisted the disable; never
			// propagate errDBusUnavailable so runVerb cannot re-issue a
			// duplicate `systemctl disable --now` across all units.
			if errors.Is(err, errDBusUnavailable) {
				stopErrs = append(stopErrs, fmt.Errorf("dbus stop %s after disable: %s", u, err.Error()))
				continue
			}
			stopErrs = append(stopErrs, err)
		}
	}
	return errors.Join(stopErrs...)
}

// parsePropertyAssignments maps `systemctl set-property` KEY=VALUE strings
// onto systemd D-Bus properties. Unrecognized properties return
// errDBusUnavailable so runVerb falls back to the CLI cleanly.
func parsePropertyAssignments(assignments []string) ([]sdbus.Property, error) {
	props := make([]sdbus.Property, 0, len(assignments))
	for _, a := range assignments {
		key, val, ok := strings.Cut(a, "=")
		if !ok {
			return nil, fmt.Errorf("%w: dbus set-property malformed %q", errDBusUnavailable, a)
		}
		switch key {
		case "CPUWeight":
			if val == "" {
				props = append(props, sdbus.Property{
					Name:  "CPUWeight",
					Value: godbus.MakeVariant(uint64(math.MaxUint64)),
				})
				continue
			}
			n, err := strconv.ParseUint(val, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("%w: dbus set-property CPUWeight %q: %w", errDBusUnavailable, val, err)
			}
			props = append(props, sdbus.Property{
				Name:  "CPUWeight",
				Value: godbus.MakeVariant(n),
			})
		case "CPUQuota":
			if val == "" || strings.EqualFold(val, "infinity") {
				props = append(props, sdbus.Property{
					Name:  "CPUQuotaPerSecUSec",
					Value: godbus.MakeVariant(uint64(math.MaxUint64)),
				})
				continue
			}
			pctStr, hasPct := strings.CutSuffix(val, "%")
			if !hasPct {
				return nil, fmt.Errorf("%w: dbus set-property CPUQuota %q", errDBusUnavailable, val)
			}
			pct, err := strconv.ParseFloat(pctStr, 64)
			if err != nil || math.IsNaN(pct) || math.IsInf(pct, 0) || pct <= 0 {
				return nil, fmt.Errorf("%w: dbus set-property CPUQuota %q", errDBusUnavailable, val)
			}
			props = append(props, sdbus.Property{
				Name:  "CPUQuotaPerSecUSec",
				Value: godbus.MakeVariant(uint64(math.Round(pct * 10000))),
			})
		default:
			return nil, fmt.Errorf("%w: dbus set-property unsupported %q", errDBusUnavailable, a)
		}
	}
	return props, nil
}

// dbusSetProperty mirrors `systemctl set-property <unit> <assignments...>`.
func (b *dbusBackend) dbusSetProperty(ctx context.Context, unit string, assignments ...string) error {
	props, err := parsePropertyAssignments(assignments)
	if err != nil {
		return err
	}
	conn, err := b.systemConn(ctx)
	if err != nil {
		return err
	}
	if err := conn.SetUnitPropertiesContext(ctx, normalizeUnit(unit), false, props...); err != nil {
		if isTransportDead(err) {
			b.dropConn(conn)
			return fmt.Errorf("%w: dbus set-property %s: %w",
				errDBusUnavailable, unit, err)
		}
		return fmt.Errorf("dbus set-property %s: %w", unit, err)
	}
	return nil
}
