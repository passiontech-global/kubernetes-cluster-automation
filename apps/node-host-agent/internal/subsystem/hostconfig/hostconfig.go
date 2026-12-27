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
	"fmt"
	"net"
	"path/filepath"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/hostconfig/converge"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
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
	// NebulaNetlink holds the netlinkx rule/route/link operations
	// nebulaRouting and groupNebula's disable path use in place of
	// `ip`/`sh -c` shells. Nil on production Runners defaults to
	// PID-1 netlinkx calls; fake Runners keep nil unless set in tests.
	NebulaNetlink *NebulaNetlink
	// ResolveHostFn resolves a hostname to IP addresses in the host
	// network namespace — the in-process replacement for `getent ahosts`.
	// Nil -> <HostRoot>/etc/hosts lookup followed by net.DefaultResolver
	// inside PID 1's netns (when HostRoot != "/").
	ResolveHostFn func(ctx context.Context, name string) ([]string, error)
	// AdjtimexFn probes kernel clock sync status (`STA_UNSYNC` /
	// `TIME_ERROR`) — in-process replacement for `timedatectl show -p NTPSynchronized`.
	// Nil on production Runners defaults to unix.Adjtimex.
	AdjtimexFn func(tx *unix.Timex) (int, error)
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
	// NICRingTuneEnabled opts in to writing the boot-time physical NIC
	// ethtool -G ring-sizing systemd unit (default false; never live-flaps
	// active worker NICs with running pods).
	NICRingTuneEnabled bool
	NICRingRxMin       int
	// LogindInhibitEnabled opts in to converging
	// /etc/systemd/logind.conf.d/50-node-host-agent-inhibit.conf so
	// InhibitDelayMaxSec >= kubelet shutdownGracePeriod + 30s (default false;
	// never auto-restarts systemd-logind during active sessions).
	LogindInhibitEnabled  bool
	LogindInhibitDelaySec int
	// Coord checks cluster maintenance windows before retry heals (e.g.
	// Nebula SIGHUP reload retry). Nil in standalone mode / unit tests.
	Coord *nodecoord.Coord
}

// NebulaNetlink parameterizes PID-1 netlink rule/route/link calls for
// nebula overlay routing and teardown so tests can swap an in-memory
// implementation.
type NebulaNetlink struct {
	WithSession           func(fn func(*NebulaNetlink) error) error
	LinkExists            func(name string) (bool, error)
	Rules                 func() ([]netlinkx.Rule, error)
	RuleAdd               func(rule netlinkx.Rule) error
	RuleDel               func(rule netlinkx.Rule) error
	RouteGetVia           func(dst net.IP, mark uint32) (net.IP, error)
	RouteDelHost          func(dst net.IP, table int) error
	RouteReplaceDefault   func(dev string, src net.IP, table int) error
	RouteReplaceCIDRDev   func(dst *net.IPNet, dev string) error
	RouteSyncOwnedCIDRDev func(dsts []*net.IPNet, dev string) error
	RouteFlushTable       func(table int) error
	RouteTablesForDev     func(dev string) ([]int, error)
}

func (c *Config) applyDefaults() {
	if c.Interval <= 0 {
		c.Interval = defaultInterval
	}
	if c.HostRoot == "" {
		c.HostRoot = defaultHostRoot
	}
	if c.NICRingRxMin <= 0 {
		c.NICRingRxMin = defaultNICRingRxMin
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
	if c.ProcRoot == "" {
		switch c.Runner.(type) {
		case NsenterRunner, DirectRunner:
			c.ProcRoot = "/proc"
		default:
			c.ProcRoot = filepath.Join(c.HostRoot, "proc")
		}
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
	customRouteGetVia := c.RouteGetViaFn != nil
	if c.RouteGetViaFn == nil {
		switch c.Runner.(type) {
		case NsenterRunner, DirectRunner:
			c.RouteGetViaFn = func(dst net.IP, mark uint32) (net.IP, error) {
				return netlinkx.RouteGetVia(1, dst, mark)
			}
		}
	}
	if c.NebulaNetlink == nil {
		switch c.Runner.(type) {
		case NsenterRunner, DirectRunner:
			c.NebulaNetlink = &NebulaNetlink{
				WithSession: func(fn func(*NebulaNetlink) error) error {
					return netlinkx.WithRouteSession(1, func(s *netlinkx.RouteSession) error {
						snl := &NebulaNetlink{
							LinkExists:            s.LinkExists,
							Rules:                 s.RulesV4,
							RuleAdd:               s.RuleAdd,
							RuleDel:               s.RuleDel,
							RouteDelHost:          s.RouteDelHost,
							RouteReplaceDefault:   s.RouteReplaceDefault,
							RouteReplaceCIDRDev:   s.RouteReplaceCIDRDev,
							RouteSyncOwnedCIDRDev: s.RouteSyncOwnedCIDRDev,
							RouteFlushTable:       s.RouteFlushTable,
							RouteTablesForDev:     s.RouteTablesForDev,
						}
						if !customRouteGetVia {
							snl.RouteGetVia = s.RouteGetVia
						}
						return fn(snl)
					})
				},
				LinkExists: func(name string) (bool, error) {
					return netlinkx.LinkExists(1, name)
				},
				Rules: func() ([]netlinkx.Rule, error) {
					return netlinkx.RulesV4(1)
				},
				RuleAdd: func(rule netlinkx.Rule) error {
					return netlinkx.RuleAdd(1, rule)
				},
				RuleDel: func(rule netlinkx.Rule) error {
					return netlinkx.RuleDel(1, rule)
				},
				RouteDelHost: func(dst net.IP, table int) error {
					return netlinkx.RouteDelHost(1, dst, table)
				},
				RouteReplaceDefault: func(dev string, src net.IP, table int) error {
					return netlinkx.RouteReplaceDefault(1, dev, src, table)
				},
				RouteReplaceCIDRDev: func(dst *net.IPNet, dev string) error {
					return netlinkx.RouteReplaceCIDRDev(1, dst, dev)
				},
				RouteSyncOwnedCIDRDev: func(dsts []*net.IPNet, dev string) error {
					return netlinkx.RouteSyncOwnedCIDRDev(1, dsts, dev)
				},
				RouteFlushTable: func(table int) error {
					return netlinkx.RouteFlushTable(1, table)
				},
				RouteTablesForDev: func(dev string) ([]int, error) {
					return netlinkx.RouteTablesForDev(1, dev)
				},
			}
		}
	}
	if c.ResolveHostFn == nil {
		hostRoot := c.HostRoot
		c.ResolveHostFn = func(ctx context.Context, name string) ([]string, error) {
			return resolveHostAHosts(ctx, hostRoot, name)
		}
	}
	if c.AdjtimexFn == nil {
		switch c.Runner.(type) {
		case NsenterRunner, DirectRunner:
			c.AdjtimexFn = unix.Adjtimex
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

	cycles      *prometheus.CounterVec // group, result
	writes      *prometheus.CounterVec // file
	actions     *prometheus.CounterVec // action
	lastOK      prometheus.Gauge
	portOverlap prometheus.Gauge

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

	hostSeam converge.Host
	sysdSeam converge.Systemd
	opsSeam  hostOps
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
	r.hostSeam = converge.Host{Root: cfg.HostRoot}
	r.sysdSeam = r.buildSysd()
	r.opsSeam = hostOps{r}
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
	r.portOverlap = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_host_agent_hostconfig_nodeport_overlap",
		Help: "1 when non-default --service-node-port-range overlaps unreserved ip_local_port_range or Cilium BPF SNAT ports (observe-only).",
	})
	if err := subframe.RegisterAll(reg,
		r.cycles, r.writes, r.actions, r.lastOK, r.portOverlap); err != nil {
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
