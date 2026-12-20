// hostconfig_helpers.go — Reconciler host path, bounded command exec,
// dpkg-query cache, managed file, Jinja template render and systemd verb
// wrappers split out of hostconfig.go.
package hostconfig

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/topology"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/systemd"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/hostconfig/converge"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/jinja"
)

// hp joins HostRoot + host path.
func (r *Reconciler) hp(p string) string {
	return filepath.Join(r.cfg.HostRoot, p)
}

// downloadDir returns the process-visible staging dir: when
// DownloadDir is left at defaultDownloadDir, join through HostRoot
// so pod mode writes under /host/var/lib/node-watchdog/downloads;
// custom overrides (e.g. test TempDirs) are used verbatim.
func (r *Reconciler) downloadDir() string {
	if r.cfg.DownloadDir == defaultDownloadDir {
		return r.hp(defaultDownloadDir)
	}
	return r.cfg.DownloadDir
}

// host returns the managed-file seam cached at New(), falling back to
// a fresh converge.Host when tests construct &Reconciler{} directly or
// mutate cfg.HostRoot after New().
func (r *Reconciler) host() converge.Host {
	if r.hostSeam.Root == r.cfg.HostRoot && r.hostSeam.Root != "" {
		return r.hostSeam
	}
	return converge.Host{Root: r.cfg.HostRoot}
}

// sysctlWriter targets sysfs/sysctl files using HostRoot + ProcRoot
// and falls back to r.run when direct writes fail.
func (r *Reconciler) sysctlWriter() hostexec.SysctlWriter {
	return hostexec.SysctlWriter{
		HostRoot: r.cfg.HostRoot,
		ProcRoot: r.cfg.ProcRoot,
		RunHostCmd: func(ctx context.Context, argv ...string) (string, error) {
			return r.run(ctx, argv[0], argv[1:]...)
		},
	}
}

// sysd returns the systemctl verb seam: inside a cycle it reuses the
// per-cycle Systemd built at CycleWithErrors start; outside a cycle
// (New-only or post-New test mutations of cfg.Runner/cfg.CmdTimeout)
// it builds from the live cfg.
func (r *Reconciler) sysd() converge.Systemd {
	if r.cur != nil && r.cur.sysdReady {
		return r.cur.sysd
	}
	return r.buildSysd()
}

func (r *Reconciler) buildSysd() converge.Systemd {
	var client *systemd.Client
	switch r.cfg.Runner.(type) {
	case NsenterRunner, DirectRunner:
		client = r.cfg.Systemd
	}
	return converge.Systemd{
		Client: client,
		Runner: r.cfg.Runner,
		Budget: r.cfg.CmdTimeout,
	}
}

// run is a runner shorthand — failures are logged at Debug inside
// converge.RunBudget (the caller decides which deserve a Warn) and
// never fatal. Every command gets a CmdTimeout deadline: the
// converge ctx is long-lived, so a hung host binary must time out
// here.
func (r *Reconciler) run(ctx context.Context, name string, args ...string) (string, error) {
	return r.runBudget(ctx, r.cfg.CmdTimeout, name, args...)
}

// runLong is run for the slow-egress commands — apt-get
// install/purge, docker run/compose (image pulls), journalctl
// --vacuum — which legitimately run for minutes on the infra VMs and
// would die at the interactive CmdTimeout budget. Same contract,
// CmdTimeoutLong deadline.
func (r *Reconciler) runLong(ctx context.Context, name string, args ...string) (string, error) {
	return r.runBudget(ctx, r.cfg.CmdTimeoutLong, name, args...)
}

func (r *Reconciler) runBudget(ctx context.Context, budget time.Duration, name string, args ...string) (string, error) {
	if name == "apt-get" || (name == "env" && slices.Contains(args, "apt-get")) {
		r.invalidateDpkgCache()
	}
	return converge.RunBudget(ctx, r.cfg.Runner, budget, name, args...)
}

func (r *Reconciler) invalidateDpkgCache() {
	r.dpkgMu.Lock()
	r.dpkgCache = nil
	r.dpkgStamp = dpkgStatusStamp{}
	r.dpkgMu.Unlock()
}

// dpkgQuery runs `dpkg-query <args...>` cached by /var/lib/dpkg/status
// (mtime, size) when the status file exists under HostRoot. Missing status
// files (test tempdirs) skip caching, and apt-get invocations clear it.
func (r *Reconciler) dpkgQuery(ctx context.Context, args ...string) (string, error) {
	fi, serr := os.Stat(r.hp("/var/lib/dpkg/status"))
	if serr != nil {
		return r.run(ctx, "dpkg-query", args...)
	}
	stamp := dpkgStatusStamp{mtimeNano: fi.ModTime().UnixNano(), size: fi.Size()}
	key := strings.Join(args, "\x00")

	r.dpkgMu.Lock()
	if r.dpkgStamp != stamp {
		r.dpkgCache = nil
		r.dpkgStamp = stamp
	} else if res, ok := r.dpkgCache[key]; ok {
		r.dpkgMu.Unlock()
		return res.out, res.err
	}
	r.dpkgMu.Unlock()

	out, err := r.run(ctx, "dpkg-query", args...)
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return out, err
	}
	r.dpkgMu.Lock()
	if r.dpkgStamp == stamp {
		if r.dpkgCache == nil {
			r.dpkgCache = map[string]dpkgQueryResult{}
		}
		r.dpkgCache[key] = dpkgQueryResult{out: out, err: err}
	}
	r.dpkgMu.Unlock()
	return out, err
}

func (r *Reconciler) readHostKernelFile(path string) (string, bool) {
	if b, err := os.ReadFile(r.hp(path)); err == nil {
		return strings.TrimSpace(string(b)), true
	}
	if r.cfg.HostRoot == defaultHostRoot {
		if b, err := os.ReadFile(path); err == nil {
			return strings.TrimSpace(string(b)), true
		}
	}
	return "", false
}

func (r *Reconciler) hostModuleLoaded(mod string) bool {
	p := "/sys/module/" + mod
	if _, err := os.Stat(r.hp(p)); err == nil {
		return true
	}
	if r.cfg.HostRoot == defaultHostRoot {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

func (r *Reconciler) readCCAndQdisc(ctx context.Context) (string, error) {
	cc, ok1 := r.readHostKernelFile("/proc/sys/net/ipv4/tcp_congestion_control")
	qd, ok2 := r.readHostKernelFile("/proc/sys/net/core/default_qdisc")
	if ok1 && ok2 {
		return cc + "\n" + qd, nil
	}
	return r.run(ctx, "sysctl", "-n", "net.ipv4.tcp_congestion_control", "net.core.default_qdisc")
}

// writeManaged writes content to HostRoot+path atomically when it
// differs (sha256). Returns changed. Preserves the existing file's
// mode; default mode when creating. The mechanism lives in
// converge.Host — this wrapper owns hostconfig's writes metric and
// cycle-error attribution.
func (r *Reconciler) writeManaged(path string, content []byte, mode os.FileMode) (bool, error) {
	changed, err := r.host().WriteManaged(path, content, mode)
	if err != nil {
		r.noteErr(err)
		return false, err
	}
	if changed {
		r.writes.WithLabelValues(path).Inc()
	}
	return changed, nil
}

func (r *Reconciler) removeManaged(path string) (bool, error) {
	changed, err := r.host().RemoveManaged(path)
	r.noteErr(err)
	return changed, err
}

func (r *Reconciler) ensureDir(path string, mode os.FileMode) error {
	err := r.host().EnsureDir(path, mode)
	r.noteErr(err)
	return err
}

func (r *Reconciler) fileExists(path string) bool {
	return r.host().FileExists(path)
}

func (r *Reconciler) unitFileExists(unit string) bool {
	return r.fileExists("/etc/systemd/system/"+unit) ||
		r.fileExists("/etc/systemd/system/multi-user.target.wants/"+unit) ||
		r.fileExists("/etc/systemd/system/timers.target.wants/"+unit) ||
		r.fileExists("/usr/lib/systemd/system/"+unit) ||
		r.fileExists("/lib/systemd/system/"+unit)
}

// unitExists reports whether systemd has a loaded/manageable unit definition
// on the host. Checks HostRoot unit files first, then queries systemd via
// D-Bus / `systemctl show -p LoadState` so DaemonSet pods (which mount
// /host/{etc,var,sys,run,dev,usr/local} without /host/usr/lib or /host/lib)
// still detect vendor units under /usr/lib/systemd/system.
func (r *Reconciler) unitExists(ctx context.Context, unit string) bool {
	if r.unitFileExists(unit) {
		return true
	}
	if ok, err := r.sysd().Exists(ctx, unit); err == nil {
		return ok
	}
	return r.serviceState(ctx, unit) != ""
}

// watchdogStateDir is the shared latch dir every subsystem writes
// state-*/last-* files into (nethealth latches, workerhygiene rate
// budgets) — groupWatchdog ensures it on the converge path. The
// last-* rate budgets themselves go through r.state (hoststate):
// the name MUST keep the last-* prefix — the workerhygiene janitor
// only sweeps state-* latches and deliberately never touches last-*
// budget files (deleting one would silently bypass cooldowns), and
// the spend lands on the action ATTEMPT so a failing remediation
// cannot spam retries every cycle.
const watchdogStateDir = "/var/lib/node-watchdog"

// render renders an embedded .j2 template against ctx. Lookup hooks
// are rooted at VarsDir (same convention topology.Load uses for the
// vars files) so lookup('file', 'ca.crt') in a template resolves the
// mounted ConfigMap file; lookups that cannot be honoured now error
// the render instead of silently emitting "".
func (r *Reconciler) render(name string, ctx map[string]any) ([]byte, error) {
	text, err := templates.ReadFile("templates/" + name)
	if err != nil {
		return nil, err
	}
	out, err := jinja.Render(string(text), ctx,
		topology.NewEnv(r.cfg.VarsDir, r.cfg.Clock))
	if err != nil {
		return nil, fmt.Errorf("render %s: %w", name, err)
	}
	return []byte(out), nil
}

// --- systemd helpers via runner ---
//
// The verbs themselves live in converge.Systemd; these wrappers keep
// the actions metric, the Warn, and noteErr attribution on the
// hostconfig side.

func (r *Reconciler) daemonReload(ctx context.Context) {
	r.actions.WithLabelValues("daemon-reload").Inc()
	if err := r.sysd().DaemonReload(ctx); err != nil {
		logger().Warn("hostconfig: daemon-reload failed", "error", err)
		r.noteErr(err)
	}
}

func (r *Reconciler) isActive(ctx context.Context, unit string) bool {
	return r.sysd().IsActive(ctx, unit)
}

func (r *Reconciler) serviceState(ctx context.Context, unit string) string {
	return r.sysd().ServiceState(ctx, unit)
}

// ensureService ports systemd_service enabled+state. Routed through
// the per-verb wrappers (not converge.Systemd.EnsureService) so each
// failed verb keeps its own actions metric + noteErr.
func (r *Reconciler) holdEmergencyHeal(ctx context.Context) bool {
	if r.cfg.Coord == nil {
		return false
	}
	return r.cfg.Coord.HoldEmergencyHeal(ctx)
}

func (r *Reconciler) ensureService(ctx context.Context, unit string, enable, start bool) {
	_ = r.ensureServiceErr(ctx, unit, enable, start)
}

func (r *Reconciler) ensureServiceErr(ctx context.Context, unit string, enable, start bool) error {
	if enable {
		r.enableService(ctx, unit)
	}
	if start {
		return r.startServiceErr(ctx, unit)
	}
	r.stopService(ctx, unit)
	return nil
}

func (r *Reconciler) enableService(ctx context.Context, unit string) {
	r.actions.WithLabelValues("enable:" + unit).Inc()
	if err := r.sysd().EnableService(ctx, unit); err != nil {
		logger().Warn("hostconfig: enable failed", "unit", unit, "error", err)
		r.noteErr(err)
	}
}

func (r *Reconciler) startService(ctx context.Context, unit string) {
	_ = r.startServiceErr(ctx, unit)
}

func (r *Reconciler) startServiceErr(ctx context.Context, unit string) error {
	r.actions.WithLabelValues("start:" + unit).Inc()
	if err := r.sysd().StartService(ctx, unit); err != nil {
		logger().Warn("hostconfig: start failed", "unit", unit, "error", err)
		r.noteErr(err)
		return err
	}
	return nil
}

func (r *Reconciler) stopService(ctx context.Context, unit string) {
	r.actions.WithLabelValues("stop:" + unit).Inc()
	if err := r.sysd().StopService(ctx, unit); err != nil {
		logger().Warn("hostconfig: stop failed", "unit", unit, "error", err)
		r.noteErr(err)
	}
}

func (r *Reconciler) restartService(ctx context.Context, unit string) {
	_ = r.restartServiceErr(ctx, unit)
}

func (r *Reconciler) restartServiceErr(ctx context.Context, unit string) error {
	r.actions.WithLabelValues("restart:" + unit).Inc()
	if err := r.sysd().RestartService(ctx, unit); err != nil {
		logger().Warn("hostconfig: restart failed", "unit", unit, "error", err)
		r.noteErr(err)
		return err
	}
	return nil
}

func (r *Reconciler) reloadService(ctx context.Context, unit string) {
	_ = r.reloadServiceErr(ctx, unit)
}

func (r *Reconciler) reloadServiceErr(ctx context.Context, unit string) error {
	r.actions.WithLabelValues("reload:" + unit).Inc()
	if err := r.sysd().ReloadService(ctx, unit); err != nil {
		logger().Warn("hostconfig: reload failed", "unit", unit, "error", err)
		r.noteErr(err)
		return err
	}
	return nil
}
