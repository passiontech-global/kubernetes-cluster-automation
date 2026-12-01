// Package hostconfig is the declarative host converger replacing the
// node-config-agent Ansible DaemonSet + hub-converge CronJob. It runs
// at startup, every Interval, and whenever the vars/nebula-certs
// mounts change (poll-watched via sha256 of the dir listing).
//
// Every managed file is rendered to bytes, sha256-compared with the
// on-disk file, and written atomically (tmp+rename, mode preserved)
// ONLY when changed; post-change hooks run only on real changes —
// the same contract the ansible play + handlers provided.
//
// Host file paths go through Config.HostRoot (default /host); host
// commands (systemctl/nft/sshd/modprobe/sysctl/dig/ip) go through
// Runner — nsenter into host PID 1 namespaces in production, fake in
// tests.
package hostconfig

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/topology"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/systemd"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/hostconfig/converge"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/jinja"
)

const (
	defaultInterval       = 30 * time.Minute
	defaultHostRoot       = "/host"
	defaultVarsDir        = "/config/vars"
	defaultNebulaCertsDir = "/config/nebula-certs"
	defaultWatchdogDir    = "/config/watchdog"
	// defaultWatchPoll is both the DirWatcher rescan cadence (the
	// same default lives in fileconf, the watcher's new home) and
	// the hostconfig-watch loop cadence below.
	defaultWatchPoll  = 15 * time.Second
	defaultCmdTimeout = 120 * time.Second
	// defaultCycleTimeout bounds one full hostconfig converge pass
	// (matching workerhygiene/controllerhygiene/nethealth 15m).
	defaultCycleTimeout = 15 * time.Minute
	// CmdTimeoutLong budgets the slow-egress ops (apt-get
	// install/purge, docker image pulls/compose up, journalctl
	// --vacuum) routed through runLong — they legitimately run for
	// minutes on the api-lb/kine-db infra VMs and would die at the
	// interactive-command budget before finishing.
	defaultCmdTimeoutLong = 10 * time.Minute
	// matches the 120s the download helper hardcoded before
	// HTTPTimeout was wired in — nexpDownload floors at 300s for the
	// slow-egress infra VMs.
	defaultHTTPTimeout = 120 * time.Second
	defaultDownloadDir = watchdogStateDir + "/downloads"
)

// The exec contract lives in the sibling converge package (it owns the systemd
// verbs + deploys that run over it); aliased here so the Config
// surface — and ops/hostconverge's RunnerFactory — keeps the
// hostconfig.* spelling.
type (
	// Runner executes a command inside the HOST namespaces.
	Runner = converge.Runner
	// NsenterRunner enters PID 1's namespaces (agent-pod default).
	NsenterRunner = converge.NsenterRunner
	// DirectRunner runs unwrapped (standalone on-host deployment).
	DirectRunner = converge.DirectRunner
)

// Watcher detects input changes (injectable for tests). The shared
// implementation is platform/fileconf.DirWatcher — it moved out of
// this package so sibling subsystems (hubsync) can use the same
// watcher without a subsystem-cross import.
type Watcher interface {
	Changed() bool            // one-shot edge
	Poll(ctx context.Context) // internal loop updating state
}

// Config — all injectable.
type Config struct {
	// Base is the shared watchdog-subsystem block — converge
	// cadence, HostRoot (host fs paths join through hp()) and the
	// clock cell splice (subframe.FromDeps). The rest of the block
	// is carried but unused — the store is the hp()-joined
	// watchdogStateDir, not the shared WatchdogStateDir.
	subframe.Base
	NodeName           string // registry key (NODE_NAME / OS hostname)
	Hostname           string // fallback OS hostname when NodeName unset
	VarsDir            string
	NebulaCertsDir     string
	WatchdogScriptsDir string // optional: node-watchdog-scripts CM mount
	// CmdTimeout is the per-host-command deadline applied inside run —
	// a hung systemctl/apt-get/docker must fail, not wedge the
	// converge loop on Run's ctx (effectively unbounded between
	// panic-restarts).
	CmdTimeout time.Duration
	// CmdTimeoutLong is the deadline runLong applies to the
	// slow-egress commands — apt-get install/purge, docker run/compose
	// (image pulls), journalctl --vacuum. Plain systemctl/queries
	// stay on CmdTimeout.
	CmdTimeoutLong time.Duration
	// CycleTimeout bounds one full CycleWithErrors pass so a stalled
	// group cannot wedge hostconfig past liveness. <=0 -> 15m.
	CycleTimeout time.Duration
	Runner       Runner
	Watcher      Watcher
	HTTPTimeout  time.Duration
	// TCPProbe reports whether addr accepts a TCP connection within
	// timeout — the in-process replacement for the bash /dev/tcp
	// reachability probe (no fork per backend per render). addr is
	// net.JoinHostPort form. Nil → net.Dialer.
	TCPProbe func(ctx context.Context, addr string, timeout time.Duration) error
	// DNSProbe resolves name against the local stub resolver —
	// the in-process replacement for `dig @127.0.0.1`. A non-empty
	// address list is the +short "answered" signal. Nil → a Go
	// resolver pinned to 127.0.0.1:53.
	DNSProbe func(ctx context.Context, name string) ([]string, error)
	// ListenAddrs returns the bound local endpoints ("ip:port",
	// "[v6]:port") for pid's netns — the in-process `ss -lntu`
	// replacement the nodelocaldns guard uses. Nil →
	// netlinkx.ListenAddrs.
	ListenAddrsFn func(pid int) (map[string]struct{}, error)
	// RouteGetViaFn resolves the gateway IP selected for dst with
	// fwmark in host PID 1's netns — in-process replacement for
	// `ip -o route get <tgt> mark 0x1000`. Nil on production Runners
	// defaults to netlinkx.RouteGetVia(1, ...); fake Runners stay on
	// the CLI seam unless explicitly set.
	RouteGetViaFn func(dst net.IP, mark uint32) (net.IP, error)
	// DownloadDir caches fetched archives (nebula/coredns/haproxy deb).
	DownloadDir string
	// Standalone marks the on-host systemd deployment (hub/infra/API-LB
	// VMs — HostRoot "/"). Derived from HostRoot in applyDefaults; a
	// test may force it true with a sandboxed HostRoot to exercise the
	// standalone-only groups.
	Standalone bool
	// THPEnabled / THPDefrag override the transparent_hugepage target
	// posture when non-empty (precedence: env/Config > cluster vars
	// host_thp_{enabled,defrag} > compiled defaults madvise / defer+madvise).
	THPEnabled string
	THPDefrag  string
	// Coord checks cluster maintenance windows before retry heals (e.g.
	// Nebula SIGHUP reload retry). Nil in standalone mode / unit tests.
	Coord *nodecoord.Coord
}

func (c *Config) applyDefaults() {
	if c.Interval <= 0 {
		c.Interval = defaultInterval
	}
	if c.HostRoot == "" {
		c.HostRoot = defaultHostRoot
	}
	if c.VarsDir == "" {
		c.VarsDir = defaultVarsDir
	}
	if c.NebulaCertsDir == "" {
		c.NebulaCertsDir = defaultNebulaCertsDir
	}
	if c.WatchdogScriptsDir == "" {
		c.WatchdogScriptsDir = defaultWatchdogDir
	}
	if c.Runner == nil {
		c.Runner = NsenterRunner{}
	}
	if c.TCPProbe == nil {
		c.TCPProbe = func(ctx context.Context, addr string, timeout time.Duration) error {
			dial := func() error {
				var d net.Dialer
				d.Timeout = timeout
				conn, err := d.DialContext(ctx, "tcp", addr)
				if err != nil {
					return err
				}
				return conn.Close()
			}
			// Pod mode (HostRoot != "/"): 127.0.0.1 is the POD's
			// loopback, not the host's — the apilb self-check and
			// backend probes must dial inside the host netns
			// (pid 1 = host init under hostPID).
			if c.HostRoot != "/" {
				return netlinkx.InNetNS(1, func() error { return dial() })
			}
			return dial()
		}
	}
	if c.DNSProbe == nil {
		c.DNSProbe = func(ctx context.Context, name string) ([]string, error) {
			// Same netns rule as TCPProbe: the stub at
			// 127.0.0.1:53 only exists on the host.
			if c.HostRoot != "/" {
				var out []string
				err := netlinkx.InNetNS(1, func() error {
					var e error
					out, e = probeLocalDNS(ctx, name)
					return e
				})
				return out, err
			}
			return probeLocalDNS(ctx, name)
		}
	}
	if c.ListenAddrsFn == nil {
		c.ListenAddrsFn = netlinkx.ListenAddrs
	}
	if c.RouteGetViaFn == nil {
		switch c.Runner.(type) {
		case NsenterRunner, DirectRunner:
			c.RouteGetViaFn = func(dst net.IP, mark uint32) (net.IP, error) {
				return netlinkx.RouteGetVia(1, dst, mark)
			}
		}
	}
	if c.Clock == nil {
		c.Clock = timex.NewCell(nil)
	}
	if c.HTTPTimeout <= 0 {
		c.HTTPTimeout = defaultHTTPTimeout
	}
	if c.CmdTimeout <= 0 {
		c.CmdTimeout = defaultCmdTimeout
	}
	if c.CmdTimeoutLong <= 0 {
		c.CmdTimeoutLong = defaultCmdTimeoutLong
	}
	if c.CycleTimeout <= 0 {
		c.CycleTimeout = defaultCycleTimeout
	}
	if c.DownloadDir == "" {
		c.DownloadDir = defaultDownloadDir
	}
	if c.NodeName == "" {
		c.NodeName = c.Hostname
	}
	if c.HostRoot == "/" {
		c.Standalone = true
	}
}

// Reconciler is the hostconfig subsystem.
type Reconciler struct {
	cfg Config

	// state is the shared watchdog-state contract handle (hoststate)
	// for the last-* rate budgets under watchdogStateDir — Dir is
	// resolved through hp() once at New() (HostRoot never changes
	// afterwards). Now is r.cfg.Clock.Now — the method value binds
	// the shared timex.Cell, so a post-New Clock.Set lands here.
	state *hoststate.Store

	cycles  *prometheus.CounterVec // group, result
	writes  *prometheus.CounterVec // file
	actions *prometheus.CounterVec // action
	lastOK  prometheus.Gauge

	// cur is the cycle currently running (nil between cycles) — the
	// managed-op helpers below attribute their failures to it so a
	// group that hits a write/command error is marked "error" and
	// CycleWithErrors reports it. Cycles run on a single goroutine.
	cur *cyc

	// watchPoll overrides defaultWatchPoll in tests; 0 -> defaultWatchPoll.
	watchPoll time.Duration

	// cycleMu serializes converges across the RunAll goroutines —
	// Cycle mutates the shared per-cycle handle r.cur, and the old
	// single-select Run could never overlap an interval tick with a
	// watch edge.
	cycleMu sync.Mutex

	dpkgMu    sync.Mutex
	dpkgStamp dpkgStatusStamp
	dpkgCache map[string]dpkgQueryResult
}

type dpkgStatusStamp struct {
	mtimeNano int64
	size      int64
}

type dpkgQueryResult struct {
	out string
	err error
}

// noteErr attributes a managed-operation failure to the active
// cycle. No-op outside a converge (r.cur == nil) and on nil error.
func (r *Reconciler) noteErr(err error) {
	if err != nil && r.cur != nil {
		r.cur.errs++
	}
}

func New(cfg Config, reg prometheus.Registerer) (*Reconciler, error) {
	cfg.applyDefaults()
	r := &Reconciler{cfg: cfg}
	// Dir is the hp()-joined shared latch dir (resolved once —
	// HostRoot never changes afterwards), not the dep-spliced
	// WatchdogStateDir, and there is no log file.
	r.state = cfg.StoreAt(r.hp(watchdogStateDir), "", logger)
	r.cycles = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_host_agent_hostconfig_cycles_total",
		Help: "hostconfig converge cycles by group and result.",
	}, []string{"group", "result"})
	r.writes = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_host_agent_hostconfig_writes_total",
		Help: "Managed-file writes that changed on disk, by path.",
	}, []string{"path"})
	r.actions = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_host_agent_hostconfig_actions_total",
		Help: "hostconfig post-change actions (restart/reload/apply).",
	}, []string{"action"})
	r.lastOK = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_host_agent_hostconfig_last_success_seconds",
		Help: "Unix time of the last fully-successful cycle.",
	})
	if err := subframe.RegisterAll(reg,
		r.cycles, r.writes, r.actions, r.lastOK); err != nil {
		return nil, fmt.Errorf("register hostconfig metrics: %w", err)
	}
	return r, nil
}

func (r *Reconciler) Name() string { return "hostconfig" }

// watcherPollLooper adapts Watcher.Poll to cycle.Looper with Exempt liveness:
// the poller parks on ctx without heartbeating, so its child Liveness
// registry must be exempt from /healthz staleness checks.
type watcherPollLooper struct{ w Watcher }

func (l watcherPollLooper) Name() string { return "hostconfig-poll" }
func (l watcherPollLooper) Run(ctx context.Context) {
	cycle.Exempt(ctx)
	l.w.Poll(ctx)
}

// Run converges immediately, then on Interval or vars/cert changes.
func (r *Reconciler) Run(ctx context.Context) {
	watchPoll := r.watchPoll
	if watchPoll <= 0 {
		watchPoll = defaultWatchPoll
	}
	loops := []cycle.Looper{
		cycle.Every("hostconfig", r.cfg.Interval, r.runCycle),
	}
	if r.cfg.Watcher != nil {
		// Swallow the startup edge: the watch loop below calls
		// Changed() on its up-front run (cycle.Every fires fn
		// immediately), and the pre-Poll fallback reads "no baseline
		// yet" as a change — seeding here avoids a spurious second
		// converge right after the startup cycle (hubsync's Run
		// seeds the same way).
		r.cfg.Watcher.Changed()
		// Run Poll inside RunAll so every supervisor restart launches
		// a fresh Poll bound to this attempt's ctx (and tears it down
		// cleanly when RunAll exits).
		loops = append(loops,
			watcherPollLooper{w: r.cfg.Watcher},
			// The watch poller is auxiliary — a wedged fsnotify/poll
			// must never trip /healthz and kill the agent while the
			// interval converge keeps working. EveryExempt gives it a
			// child Liveness registry marked invisible to the staleness
			// check.
			cycle.EveryExempt("hostconfig-watch", watchPoll,
				func(ctx context.Context) {
					if r.cfg.Watcher.Changed() {
						logger().Info("hostconfig: vars/certs changed — converging",
							"node", r.cfg.NodeName)
						r.runCycle(ctx)
					}
				}),
		)
	}
	cycle.RunAll(ctx, loops...)
}

// runCycle serializes Cycle across the interval and watch goroutines.
// A watch edge during an in-flight converge waits, then runs the
// follow-up cycle — the old select fired the pending watch tick on
// its next pass, the same one-extra-cycle shape.
func (r *Reconciler) runCycle(ctx context.Context) {
	r.cycleMu.Lock()
	defer r.cycleMu.Unlock()
	r.Cycle(ctx)
}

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

// host is the managed-file seam the generic verbs run through —
// built per call because tests re-stub cfg.Runner/cfg.CmdTimeout
// after New().
func (r *Reconciler) host() converge.Host { return converge.Host{Root: r.cfg.HostRoot} }

// sysd is the systemctl verb seam, same lazy-build reasoning as host.
// When Runner is a production NsenterRunner/DirectRunner and Config
// carries a *systemd.Client, verbs route through Client (D-Bus first,
// CLI fallback); test Runners stay on the Runner seam.
func (r *Reconciler) sysd() converge.Systemd {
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
