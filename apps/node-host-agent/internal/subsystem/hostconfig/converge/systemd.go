// systemd.go — the systemctl state verbs over a Runner: the
// enable/start/stop/restart/reload contract the ansible
// systemd_service tasks provided. Verbs return errors; callers own
// logging, metrics, and cycle attribution.
package converge

import (
	"context"
	"errors"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/systemd"
)

// Systemd drives unit control through Client (D-Bus with CLI fallback
// when configured) or wraps Runner in a temporary *systemd.Client under
// a per-command Budget when Client is nil.
type Systemd struct {
	Client *systemd.Client
	Runner Runner
	Budget time.Duration
}

func (s Systemd) withBudget(ctx context.Context) (context.Context, context.CancelFunc) {
	if _, has := ctx.Deadline(); !has && s.Budget > 0 {
		return context.WithTimeout(ctx, s.Budget)
	}
	return ctx, func() {}
}

func (s Systemd) withClient(ctx context.Context) (*systemd.Client, context.Context, context.CancelFunc) {
	bctx, cancel := s.withBudget(ctx)
	if s.Client != nil {
		return s.Client, bctx, cancel
	}
	runner := s.Runner
	budget := s.Budget
	c := systemd.New(systemd.Config{
		HostRoot: "/",
		Timeout:  budget,
		RunCmd: func(ctx context.Context, argv []string) (string, error) {
			return RunBudget(ctx, runner, budget, argv[0], argv[1:]...)
		},
	})
	return c, bctx, func() {
		c.Close()
		cancel()
	}
}

func (s Systemd) DaemonReload(ctx context.Context) error {
	c, bctx, cancel := s.withClient(ctx)
	defer cancel()
	return c.DaemonReload(bctx)
}

// Active reports `is-active` with probe failure distinguished from
// "not active" via systemd.Client.Active.
func (s Systemd) Active(ctx context.Context, unit string) (bool, error) {
	c, bctx, cancel := s.withClient(ctx)
	defer cancel()
	return c.Active(bctx, unit)
}

// ActiveEnterMonotonicUS returns the unit's ActiveEnterTimestampMonotonic
// in microseconds since boot via systemd.Client.ActiveEnterMonotonicUS.
func (s Systemd) ActiveEnterMonotonicUS(ctx context.Context, unit string) (uint64, error) {
	c, bctx, cancel := s.withClient(ctx)
	defer cancel()
	return c.ActiveEnterMonotonicUS(bctx, unit)
}

// IsActive is Active with the error folded to false.
func (s Systemd) IsActive(ctx context.Context, unit string) bool {
	c, bctx, cancel := s.withClient(ctx)
	defer cancel()
	return c.IsActive(bctx, unit)
}

// ServiceState returns the unit's ActiveState property ("" on failure).
func (s Systemd) ServiceState(ctx context.Context, unit string) string {
	c, bctx, cancel := s.withClient(ctx)
	defer cancel()
	return c.ServiceState(bctx, unit)
}

// Exists reports whether systemd has a loaded/manageable unit definition
// via D-Bus LoadState (falling back to `systemctl show -p LoadState`).
func (s Systemd) Exists(ctx context.Context, unit string) (bool, error) {
	c, bctx, cancel := s.withClient(ctx)
	defer cancel()
	return c.Exists(bctx, unit)
}

func (s Systemd) EnableService(ctx context.Context, unit string) error {
	c, bctx, cancel := s.withClient(ctx)
	defer cancel()
	return c.Enable(bctx, unit)
}

// DisableNow disables and stops units (`systemctl disable --now <units...>`).
func (s Systemd) DisableNow(ctx context.Context, units ...string) error {
	c, bctx, cancel := s.withClient(ctx)
	defer cancel()
	return c.DisableNow(bctx, units...)
}

func (s Systemd) StartService(ctx context.Context, unit string) error {
	c, bctx, cancel := s.withClient(ctx)
	defer cancel()
	return c.Start(bctx, unit)
}

func (s Systemd) StopService(ctx context.Context, unit string) error {
	c, bctx, cancel := s.withClient(ctx)
	defer cancel()
	return c.Stop(bctx, unit)
}

func (s Systemd) RestartService(ctx context.Context, unit string) error {
	c, bctx, cancel := s.withClient(ctx)
	defer cancel()
	return c.Restart(bctx, unit)
}

func (s Systemd) ReloadService(ctx context.Context, unit string) error {
	c, bctx, cancel := s.withClient(ctx)
	defer cancel()
	return c.Reload(bctx, unit)
}

// SetProperty sets runtime unit properties (`systemctl set-property <unit> ...`).
func (s Systemd) SetProperty(ctx context.Context, unit string, assignments ...string) error {
	c, bctx, cancel := s.withClient(ctx)
	defer cancel()
	return c.SetProperty(bctx, unit, assignments...)
}

// EnsureService ports systemd_service enabled+state: enable is
// applied first, then start-or-stop. Failures join — the caller
// sees every verb that failed, not just the first.
func (s Systemd) EnsureService(ctx context.Context, unit string, enable, start bool) error {
	var errs []error
	if enable {
		errs = append(errs, s.EnableService(ctx, unit))
	}
	if start {
		errs = append(errs, s.StartService(ctx, unit))
	} else {
		errs = append(errs, s.StopService(ctx, unit))
	}
	return errors.Join(errs...)
}
