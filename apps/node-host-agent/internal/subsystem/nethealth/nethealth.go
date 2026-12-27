// Package nethealth ports the node-watchdog network/shared modules
// that run on BOTH worker and hub (non-agent) nodes — they depend on
// host files, host commands and the parsed node-watchdog.conf, never
// on the kube API:
//
//   - 20-dns-fallback.sh    — sig10: every nameserver in host
//     resolv.conf dead for CONSEC_NEEDED cycles → pin
//     DNS_FALLBACK_MAP names to reachable IPs in the managed
//     `# BEGIN node-watchdog-dns` block of host /etc/hosts; remove it
//     when DNS recovers.
//   - 21-coredns-stub.sh    — sig11: resolv.conf points at 127.0.0.1
//     but the coredns stub unit is down → restart it (the port adds a
//     5m cooldown — the shell had none).
//   - 12-overlay-egress.sh  — sig4: conditional egress relays. An
//     off-mesh IP routes via the overlay only while the underlay path
//     is dead: probe it under a fwmark that pins the main table, swap
//     `ip rule pref 1500 to <ip>/32 lookup <table>` in/out. Committed
//     state lives in egress-state-<ip> files (drift-healed against
//     the live rules every cycle).
//   - 13-nebula-health.sh   — nebula@NEBULA_NET health: UDP socket
//     bound, neb1 has an IPv4 addr, stats endpoint answers, and —
//     only while nebula is the ACTIVE overlay — dataplane ping
//     probes over OVERLAY_PROBE_TARGETS/MARKERS/SITE_MARKERS drive
//     the nebula-isolated/degraded/slowpath/siteedge latches and the
//     rate-limited nebula restart.
//   - 50-fail2ban.sh        — unit installed but service down →
//     state-fail2ban-down; banned counts per jail are written to
//     fail2ban-banned for hostmetrics (node_fail2ban_banned_ips).
//
// Agent-native additions (no shell-module counterpart):
//
//   - clock-sync (H1)       — kernel clock discipline via adjtimex:
//     STA_UNSYNC or esterror > 500ms for ConsecNeeded cycles →
//     clock-unsync latch + a rate-limited timesyncd/chrony restart.
//   - conntrack-guard (H2)  — nf_conntrack table pressure latch
//     (enter >0.90 used, clear <0.80) plus a best-effort stale
//     udp/53 conntrack flush after every DNS-path transition
//     (dns-fallback pin write, coredns-stub/nebula restart).
//
// Host commands (ip/ping/fail2ban-client) run through one seam —
// platform/hostexec nsenter-wraps them into host PID 1's namespaces
// when containerized, plain exec on the host — and are fully
// fakeable in tests. DNS and TCP probes are Go-native and
// injectable.
//
// The nebula checks live in the nebula subpackage (same log
// identity, deps bundle wired in nebula_bridge.go).
package nethealth

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/cycle"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/nethealth/nebula"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/ledger"
)

// Check names — prometheus `check` label + log context. The two
// nebula labels are owned by the nebula subpackage (the metric-name
// contract lives next to the code emitting them).
const (
	checkDNSFB             = "dns-fallback"
	checkCoreDNS           = "coredns-stub"
	checkEgress            = "overlay-egress"
	checkNebula            = nebula.CheckNebula
	checkF2B               = "fail2ban"
	checkClock             = "clock-sync"
	checkCT                = "conntrack-guard"
	checkNebTCP            = nebula.CheckNebTCP
	checkNLDNoTrack        = "nodelocaldns-notrack"
	checkCNIReclaim        = "cni-interface-reclaimed"
	checkCNIPMTU           = "cni-pmtu-guard"
	checkOrphanKubeProxy   = "orphan-kube-proxy"
	checkNetstackTuning    = "netstack-tuning"
	checkLBHealthCheckPort = "lb-healthcheck-port"
	checkKubeProxyNFT      = "kube-proxy-nftables"
	checkIPv6Blackhole     = "ipv6-blackhole"
)

// NetHealth runs the network checks on one ticker.
type NetHealth struct {
	cfg    Config
	kubeMu sync.Mutex

	// state is the shared hoststate Store — every state-*/last-*/
	// dnsfb-*/egress-*/fail2ban-* file and the watchdog log append
	// goes through it (the single lib.sh-parity implementation).
	state *hoststate.Store

	dnsfails ledger.StreakLedger // per DNS_FALLBACK_MAP name
	// dnsok counts consecutive successful DNS probes per name — the
	// unpin streak. The pin drops only after ConsecNeeded
	// consecutive successes (symmetric with dnsfails' pin-on gate);
	// a single lucky resolution must not tear the managed block out.
	dnsok               ledger.StreakLedger // per DNS_FALLBACK_MAP name
	clockFails          int                 // consecutive unsynced adjtimex reads
	nldNoTrackFails     int                 // consecutive missing NodeLocalDNS raw NOTRACK cycles
	egressCtr           ledger.StreakLedger // per relay probe!=committed counter
	egressProbeMu       sync.Mutex
	egressProbeInFlight map[string]int
	// ctStatPrev is the last-cycle sum of the nf_conntrack
	// insert_failed+drop+early_drop columns; ctStatSeen separates
	// "first read" (baseline only) from a real delta — the spike
	// detector must not flush on a counter jump across an agent
	// restart vs an unset baseline. ctInsertPrev/ctInsertSeen are
	// the insert_failed-ONLY twin feeding the surgical UNREPLIED
	// udp flush (conntrackInsertSpike).
	ctStatPrev   uint64
	ctStatSeen   bool
	ctInsertPrev uint64
	ctInsertSeen bool
	ctCycle      *conntrackCycleCache

	// Wave-9 #1B: dead-pod UDP conntrack DNAT consecutive-cycle streaks
	// and remembered pod IPs (for pods already deleted from apiserver).
	deadPodDNATStreak     map[string]int
	knownPodIPs           map[string]time.Time
	deadPodForbiddenUntil time.Time

	// W10-6: systemd-networkd MainPID + cilium_net IP presence tracking.
	networkdPrevPID        uint32
	ciliumNetHadRoutableIP bool
	cniPMTU                *cniPMTUState

	// neb is the nebula subpackage's deps bundle (see
	// nebula_bridge.go) — the nebula checks' counters and prober
	// state live on it, per-instance like the rest of NetHealth.
	neb *nebula.Deps

	// fail2ban state cache: skip unchanged fail2ban-banned writes,
	// skip redundant os.Remove when already known absent, and latch
	// f2bBannedUnsupported when `fail2ban-client banned` errors while
	// `fail2ban-client status` succeeds (Fail2Ban < 0.11).
	f2bLastPath          string
	f2bLastContent       string
	f2bLastKnown         bool
	f2bBannedUnsupported bool

	cycles                   *prometheus.CounterVec // check, result
	actions                  *prometheus.CounterVec // check, action
	cniPMTUBlackhole         prometheus.Gauge
	orphanKubeProxyArtifacts *prometheus.GaugeVec // kind
	orphanKPRCycles          int
	lbHealthCheckPortSkew    *prometheus.GaugeVec // namespace, service
	lbHealthCheck            *lbHealthCheckState
	kubeProxyNFTTableMissing prometheus.Gauge
	kubeProxyNFTMissingFails int
	ipv6Blackhole            *prometheus.GaugeVec // reason
	ipv6LastAudit            time.Time

	// groups is the ordered per-Cycle dispatch table — initChecks
	// fills it; the order + the uptime-gated first group preserve
	// the shell runner's module order (20/21 alone carried
	// WD_REQUIRES:uptime).
	groups []subframe.Group

	// routeGuardRunning keeps the route guard single-flight while
	// still allowing a respawn: set when the goroutine spawns,
	// cleared when it exits (clean cancel, read error unwind, or a
	// recovered panic). The old sync.Once made ANY guard death
	// permanent — a panic left route events unmonitored forever.
	// routeGuardLastExit adds a small respawn backoff so a
	// crash-looping guard can't spawn-storm.
	routeGuardRunning  atomic.Bool
	routeGuardLastExit atomic.Pointer[time.Time] // monotonic-preserving last guard exit
	// routeGuardSetnsDead latches a terminal setns failure: the
	// environment cannot enter the host netns, and every respawn
	// would lock an OS thread + open two ns fds just to fail again —
	// the guard stays dead (log line records it) until restart.
	routeGuardSetnsDead atomic.Bool
}

// New returns a NetHealth and registers its metrics on reg.
func New(cfg Config, reg prometheus.Registerer) (*NetHealth, error) {
	cfg.applyDefaults()
	n := &NetHealth{
		cfg: cfg,
	}
	// The store binds the shared timex.Cell — a post-New
	// cfg.Clock.Set is observed by it (hoststate.Store.Now
	// contract; controllerhygiene parity).
	n.state = cfg.Store(logger)
	n.cycles, n.actions = subframe.Counters("nethealth",
		"Net-health check cycles by check and result "+
			"(ok|abort|gated|disabled|uptime_gate|open_error|restore_error).",
		"Net-health remediation actions by check and action "+
			"(pin|unpin|restart|rule_add|rule_del|kill|restored).")
	n.cniPMTUBlackhole = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_host_agent_cni_pmtu_blackhole",
		Help: "1 when non-Nebula CNI overlay PMTUD blackhole or tunnel/veth MTU exceeding uplink-encap is detected (detect-only).",
	})
	n.orphanKubeProxyArtifacts = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_host_agent_orphan_kube_proxy_artifacts",
		Help: "1 when orphan kube-proxy artifacts (iptables|nftables|ipvs) persist alongside Cilium KPR=true and zero kube-proxy processes.",
	}, []string{"kind"})
	n.lbHealthCheckPortSkew = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_host_agent_lb_healthcheck_port_skew",
		Help: "1 when a LoadBalancer Service with externalTrafficPolicy=Local shows sustained skew (>=3 cycles) between local Ready endpoints and its healthCheckNodePort /healthz response (detect-only).",
	}, []string{"namespace", "service"})
	n.kubeProxyNFTTableMissing = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_host_agent_kube_proxy_nft_table_missing",
		Help: "1 when kube-proxy runs in nftables mode alongside active firewalld/ufw and table ip kube-proxy is missing for >=2 consecutive cycles.",
	})
	n.ipv6Blackhole = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_host_agent_ipv6_blackhole",
		Help: "1 when a dual-stack node detects ICMPv6 PTB/NDP firewall drop posture or IPv6 vs IPv4 egress differential failure (observe-only).",
	}, []string{"reason"})
	if err := subframe.RegisterAll(reg, n.cycles, n.actions, n.cniPMTUBlackhole, n.orphanKubeProxyArtifacts, n.lbHealthCheckPortSkew, n.kubeProxyNFTTableMissing, n.ipv6Blackhole); err != nil {
		return nil, fmt.Errorf("register nethealth metrics: %w", err)
	}
	n.neb = newNebulaDeps(n)
	n.initChecks()
	return n, nil
}

// Name identifies the subsystem for logging.
func (n *NetHealth) Name() string { return "nethealth" }

// Run checks immediately, then every Interval until ctx is cancelled.
func (n *NetHealth) Run(ctx context.Context) {
	// Route guard: netlink-driven restore of the nebula policy
	// routing (replaces nebula-route-guard.service). Single-flight
	// via spawnRouteGuard — overlapping Runs can't double-bind the
	// socket, but a guard that died (recovered panic) is re-armed
	// by the next spawn attempt instead of staying dead forever.
	// No-ops on nodes without
	// <HostRoot>/etc/nebula/<net>/nebula-up.sh (plain workers) or
	// while `systemctl is-active nebula@<net>` is down.
	n.spawnRouteGuard(ctx)
	cycle.Every("nethealth", n.cfg.Interval, func(ctx context.Context) {
		// Re-arm a dead guard every tick — a panic must not
		// leave route deletes unmonitored until the next
		// full Run restart.
		n.spawnRouteGuard(ctx)
		n.runCycle(ctx)
	}).Run(ctx)
}

func (n *NetHealth) runCycle(ctx context.Context) {
	cctx, cancel := context.WithTimeout(ctx, n.cfg.CycleTimeout)
	defer cancel()
	n.Cycle(cctx)
	if errors.Is(cctx.Err(), context.DeadlineExceeded) {
		n.state.AppendLogWarn(fmt.Sprintf(
			"nethealth: cycle deadline %s exceeded — stalled check(s) aborted",
			n.cfg.CycleTimeout))
	}
}

// initChecks builds the ordered dispatch table Cycle drives — the
// workerhygiene initChecks pattern. Order + grouping are
// load-bearing: the uptime gate covers the two DNS modules
// (20/21 carried WD_REQUIRES: uptime) and the post-boot grace on
// CNIInterfaceReclaimed; the rest run regardless, like the shell runner.
// Each entry's Name is the check* constant — the prometheus `check` label
// AND the WD_SIG_<NAME> key.
func (n *NetHealth) initChecks() {
	n.groups = []subframe.Group{
		{
			GateOK: n.uptimeOK,
			Entries: []subframe.Entry{
				{Name: checkDNSFB, Run: n.checkDNSFallback},
				{Name: checkCoreDNS, Run: n.checkCoreDNSStub},
			},
		},
		{
			Entries: []subframe.Entry{
				{Name: checkEgress, Run: n.checkOverlayEgress},
				{Name: checkNebula, Run: n.checkNebulaHealth},
				{Name: checkF2B, Run: n.checkFail2ban},
				{Name: checkClock, Run: n.checkClockSync},
				{Name: checkCT, Run: n.checkConntrack},
				{Name: checkNebTCP, Run: n.checkNebulaDirectTCP},
				{Name: checkNLDNoTrack, Run: n.checkNodeLocalDNSNoTrack},
			},
		},
		{
			GateOK: n.cniReclaimUptimeOK,
			Entries: []subframe.Entry{
				{Name: checkCNIReclaim, Run: n.checkCNIInterfaceReclaimed},
			},
		},
		{
			Entries: []subframe.Entry{
				{Name: checkCNIPMTU, Run: n.checkCNIPMTUGuard},
			},
		},
		{
			Entries: []subframe.Entry{
				{Name: checkOrphanKubeProxy, Run: n.checkOrphanKubeProxy},
			},
		},
		{
			Entries: []subframe.Entry{
				{Name: checkNetstackTuning, Run: n.checkNetstackTuning},
			},
		},
		{
			Entries: []subframe.Entry{
				{Name: checkLBHealthCheckPort, Run: n.checkLBHealthCheckPort},
				{Name: checkKubeProxyNFT, Run: n.checkKubeProxyNFT},
				{Name: checkIPv6Blackhole, Run: n.checkIPv6Blackhole},
			},
		},
	}
}

// uptimeOK is the 20/21 WD_REQUIRES:uptime group gate — a read
// error opens it (the shell's `[ $UP -lt $MIN ]` test on an empty
// UPTIME failed the same way: the modules ran).
func (n *NetHealth) uptimeOK() bool {
	up, err := procfs.UptimeSeconds(n.cfg.UptimeFile)
	return err != nil || up >= minUptimeSeconds
}

// cniReclaimUptimeOK gates CNIInterfaceReclaimed past both minUptimeSeconds
// and networkdReloadWindow so cold-boot networkd startup and cilium-agent
// initialization never false-trigger a CNI reclaim SIGKILL.
func (n *NetHealth) cniReclaimUptimeOK() bool {
	up, err := procfs.UptimeSeconds(n.cfg.UptimeFile)
	return err != nil || (up >= minUptimeSeconds && up > networkdReloadWindow.Seconds())
}

func (n *NetHealth) resolveKube() {
	n.kubeMu.Lock()
	defer n.kubeMu.Unlock()
	if n.cfg.Client == nil && n.cfg.KubeClientFn != nil {
		if cs, err := n.cfg.KubeClientFn(); err == nil && cs != nil {
			n.cfg.Client = cs
		}
	}
	if n.cfg.Census == nil && n.cfg.Client != nil && n.cfg.CensusFn != nil {
		n.cfg.Census = n.cfg.CensusFn(n.cfg.Client)
	}
}

// Cycle runs one round of all checks through the declared dispatch
// table. Each check honours the runner's per-module kill switch:
// WD_SIG_<NAME>=off in the conf skips it (SignalEnabled), and the
// conf is re-read every cycle when WatchdogSrc is wired (hostconfig
// rewrites land next cycle).
func (n *NetHealth) Cycle(ctx context.Context) {
	// Deferred so even an early-returned cycle proves the loop is
	// alive (BUG-H1 — Store.StampLastRun no-ops on an empty dir).
	defer n.state.StampLastRun()
	n.resolveKube()
	// cfg.Watchdog is owned by the Cycle goroutine alone: only
	// in-cycle checks read the field, and only when WatchdogSrc
	// is wired does BeginCycle move it. Off-Cycle goroutines
	// (routeGuard, mtuProbeLoop) NEVER read it — watchdogConf()
	// routes them through the mutexed reloader instead
	// (workerhygiene's feederWatchdogConf parity).
	_, sigOn := n.cfg.BeginCycle()
	subframe.Dispatch(ctx, sigOn, n.cycles, n.groups)
}
