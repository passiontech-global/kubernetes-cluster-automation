// config.go — the nethealth knobs: the Defaults table, the Config
// struct and applyDefaults' env→contract resolution. Split out of
// nethealth.go.
package nethealth

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/probee"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

// Defaults mirror the shell modules + DaemonSet host mounts.
const (
	defaultInterval              = 2 * time.Minute
	defaultCycleTimeout          = 15 * time.Minute
	defaultConsecNeeded          = 2
	defaultMinRestart            = 30 * time.Minute
	defaultHostRoot              = "/"
	defaultProcRoot              = "/proc"
	defaultSysClassNet           = "/sys/class/net"
	defaultCiliumSocket          = "/run/cilium/cilium.sock"
	defaultCiliumRuntimeConfig   = "/run/cilium/state/agent-runtime-config.json"
	defaultOrphanKPRBackupSubdir = "backups"
	defaultNodeLocalDNSIP        = "169.254.20.10"
	minUptimeSeconds             = 300

	// suspectLogCadence throttles repeat suspect lines so a
	// persisting cause doesn't spam the watchdog log every cycle
	// for weeks (controllerhygiene's suspectLog parity).
	suspectLogCadence = time.Hour

	defaultWatchdogStateDir = "/host/var/lib/node-watchdog"
	defaultWatchdogLogFile  = "/host/var/log/node-watchdog.log"
	// The resolv/hosts defaults hardcode the "/host" prefix — the
	// DaemonSet mount layout (config_env.go's hostPath joins are the
	// standalone-correct env defaults; applyDefaults only backstops
	// hand-rolled Configs).
	defaultHostResolvConf     = "/host/etc/resolv.conf"
	defaultHostsFile          = "/host/etc/hosts"
	defaultProcNetUDP         = "/proc/1/net/udp"
	defaultProcNetUDP6        = "/proc/1/net/udp6"
	defaultUptimeFile         = "/proc/uptime"
	defaultConntrackCountFile = "/proc/sys/net/netfilter/nf_conntrack_count"
	defaultConntrackMaxFile   = "/proc/sys/net/netfilter/nf_conntrack_max"
	// /proc/1/net/ — the host net namespace under hostPID:true
	// (same contract as the ProcNetUDP{,6} defaults above).
	defaultConntrackStatFile = "/proc/1/net/stat/nf_conntrack"
	// defaultConntrackTableFile is the live conntrack tuple table
	// used by the dead-pod UDP DNAT flush (falls back to
	// `conntrack -L -p udp` when absent).
	defaultConntrackTableFile = "/proc/1/net/nf_conntrack"
)

// defaultNebulaDirectTCPPorts is the pref-1499 Direct-Underlay TCP
// bypass set — hostconfig's nebula_direct_tcp_ports var rendered
// into /etc/nebula/<net>/nebula-up.sh + the T5b ip-rule converge;
// the guard re-adds a rule the kernel dropped.
var defaultNebulaDirectTCPPorts = []int{22, 6443, 8132, 9443, 39901}

// Config carries the nethealth knobs — all test-injectable. Per-node
// values come from Watchdog (the parsed node-watchdog.conf); nil →
// empty config (every check idles on defaults like the shell did on
// nodes without a conf file).
type Config struct {
	// Base is the shared watchdog-subsystem block — the cadence,
	// state dir/log, host root, systemd client, watchdog conf +
	// reloader and clock splice (subframe.FromDeps).
	subframe.Base
	CycleTimeout       time.Duration
	HostResolvConf     string // host resolv.conf (DNS probe source)
	HostsFile          string // host /etc/hosts (managed block)
	ProcNetUDP         string // host /proc/1/net/udp (socket check)
	ProcNetUDP6        string // host /proc/1/net/udp6
	UptimeFile         string // host /proc/uptime (20/21 gate)
	ConntrackCountFile string // nf_conntrack_count (entries used)
	ConntrackMaxFile   string // nf_conntrack_max (table size)
	// ConntrackStatFile is /proc/net/stat/nf_conntrack — the
	// per-CPU insert_failed/drop counters the conntrack-port-pressure spike
	// detector reads (module absent → no file → detector idles).
	ConntrackStatFile string
	ConsecNeeded      int
	MinRestart        time.Duration
	// NebulaDirectTCPPorts is the nebula_direct_tcp_ports list the
	// pref-1499 route guard enforces — TCP dport on these ports
	// bypasses the overlay (direct underlay). Nil → the default
	// [22 6443 8132 9443 39901].
	NebulaDirectTCPPorts []int
	// TextfileDir is the node-exporter drop dir (NODE_HOST_AGENT_
	// TEXTFILE_DIR via hostctx) — "" falls back to the HostRoot-
	// derived dir the MTU blackhole gauge used before the env
	// override existed.
	TextfileDir string
	// Coord is the L1↔L3 node coordination handle (optional; nil in
	// standalone/minimal tests).
	Coord *nodecoord.Coord
	// Client is the optional Kubernetes clientset used by
	// cluster-aware checks such as dead-pod UDP conntrack DNAT flush.
	Client kubernetes.Interface
	// Census is the shared minimal-projection ClusterCensus reflector
	// cache (OPT-1). When non-nil, confirmedDeadPodIPs reads Pods,
	// Nodes, and EndpointSlices from Census without issuing periodic
	// cluster-wide LIST calls.
	Census *kubeutil.ClusterCensus
	// KubeClientFn and CensusFn lazily recover Client and Census after a
	// transient boot-time apiserver failure when Client started nil.
	KubeClientFn func() (kubernetes.Interface, error)
	CensusFn     func(kubernetes.Interface) *kubeutil.ClusterCensus
	// ConntrackTableFile is /proc/1/net/nf_conntrack (falls back to
	// `conntrack -L -p udp` when missing).
	ConntrackTableFile string
	// ConntrackDeadPodUDPFlush enables targeted `conntrack -D -p udp
	// --reply-src <dead-ip>` flushes for confirmed dead pod DNAT entries
	// (default true via ConfigFromEnv; opt-out with "false").
	ConntrackDeadPodUDPFlush bool
	// ConntrackPodCIDRs supplements Node.Spec.PodCIDRs when identifying
	// dead pod IPs no longer present in the apiserver Pod list.
	ConntrackPodCIDRs []string

	// P2-2: Generic cross-node CNI overlay PMTUD blackhole guard (non-Nebula, detect-only).
	CNIPMTUGuardMode     envx.Mode
	CNIPMTUProbeInterval time.Duration
	CNIPMTUConsecFails   int
	CNIPMTUPeersFn       func(ctx context.Context) []string
	NodeName             string
	RouteFile            string
	// VarsDir is the host cluster/node vars directory (via hostctx) used
	// to derive the desired Nebula netlink restore spec from
	// interdc_nodes.yaml + cluster.yaml + egress-state-* before falling
	// back to rendered nebula-up.sh parsing.
	VarsDir string
	// NetlinkRouteGuard enables idempotent netlinkx restore (computing
	// only missing Nebula routes/rules instead of re-executing
	// nebula-up.sh) when enabled via env or WD_NETLINK_ROUTEGUARD=on.
	// Falls back to nebula-up.sh if the desired spec cannot be resolved.
	NetlinkRouteGuard bool
	// NetlinkConntrack enables netlinkx ctnetlink queries/deletes in place
	// of `conntrack -L/-D` CLI forks when enabled via env or
	// WD_NETLINK_CONNTRACK=on (canary opt-in; default false).
	NetlinkConntrack bool
	// P1-2: Orphan kube-proxy vs Cilium KPR conflict guard & opt-in cleanup.
	orphanKubeProxyCleanupEnabled bool
	orphanKubeProxyBackupDir      string
	ciliumRuntimeConfig           string
	ipvsFile                      string
	linkDelFn                     func(pid int, name string) error
	// Wave 3 (#11): kube-proxy nftables table-wipe check + opt-in single-node bounce.
	kubeProxyNFTBounceEnabled bool
	kubeProxyNFTActiveFn      func() bool
	// Wave 3 (#12): dual-stack IPv6 PTB/NDP firewall & differential egress audit (observe-only).
	ipv6ProbeTarget   string
	ipv6AuditInterval time.Duration
	hasGlobalIPv6Fn   func() bool
	ifInet6File       string

	// Seams — nil gets production defaults.
	// runHostCmd executes a host binary (ip, ping): hostexec NSNet —
	// nsenter -t 1 -n -- <argv> when HostRoot != "/", plain exec on
	// the host itself. Netns only — the binaries are shipped in the
	// container image.
	runHostCmd func(ctx context.Context, argv []string) (string, error)
	// runMountCmd is runHostCmd with the host mount ns (hostexec
	// NSMountNet): needed for binaries+state that only exist on the
	// host, e.g. fail2ban-client talking to
	// /run/fail2ban/fail2ban.sock.
	runMountCmd func(ctx context.Context, argv []string) (string, error)
	// dnsProbe resolves name via ONE nameserver (dig @ns A +short
	// parity) and returns the first IPv4 — direct query, never NSS
	// (the managed /etc/hosts pin would shadow it).
	dnsProbe func(ctx context.Context, nameserver, name string) (string, error)
	// tcpProbe is tcp_ok host port timeout parity.
	tcpProbe func(ctx context.Context, host, port string, timeout time.Duration) error
	// tcpProbeMarked dials host:port with SO_MARK = 0x2000 so packets hit
	// pref 1390 fwmark 0x2000 lookup main without dropping live pref-1500
	// rules. markErr is non-nil only when setsockopt(SO_MARK) itself fails
	// (e.g. EPERM without CAP_NET_ADMIN).
	tcpProbeMarked func(ctx context.Context, host, port string, timeout time.Duration) (probeErr, markErr error)
	// ping probes one IP: marked=true → SO_MARK 0x2000 underlay pin
	// (ping -m 8192); returns reachability + min RTT ms.
	ping func(ctx context.Context, ip string, count, waitSec int, marked bool) (bool, float64)
	// probeHTTP fetches url, nil on any 2xx — used for nebula stats.
	probeHTTP func(ctx context.Context, url string, timeout time.Duration) error
	// routeDebounce overrides the route guard's netlink-burst
	// debounce window (default 200ms; tests shrink it).
	routeDebounce time.Duration
	// routeMinRestore overrides the minimum interval between
	// route-guard restores (default 2s; tests shrink it) — the
	// exec-storm cap for sustained DEL-event floods.
	routeMinRestore time.Duration
	// openRouteSocket overrides the route guard's NETLINK_ROUTE
	// socket factory — default is subsystem/nethealth/routewatch.Bind: binds
	// RTMGRP_IPV4_ROUTE|RTMGRP_IPV4_RULE in the host netns, directly
	// when the pod netns IS the host's (hostNetwork, same inode as
	// /proc/1/ns/net), else setns into pid-1's netns (hostPID — no
	// /host/proc mount needed).
	openRouteSocket func() (int, error)
	// sysClassNet is the sysfs net-device dir the route guard
	// resolves the nebula dev's ifindex from — the netns the bound
	// socket watches under hostNetwork (same convention as
	// hostmetrics' SysClassNet; tests point it at a fixture).
	sysClassNet          string
	sysClassNetDefaulted bool
	// rulesFn dumps pid's policy-routing rules through netlink —
	// the Go-native replacement for the overlay-egress check's two
	// `ip rule list` nsenter forks per cycle (netlinkx.Rules binds
	// a handle inside the host netns).
	rulesFn func(pid int) ([]netlink.Rule, error)
	// ruleAddFn / ruleDelFn / linkSetTxQLenFn perform host-netns
	// netlink policy-rule and link txqueuelen mutations (pid 1 =
	// host netns) with reserved-table/protected-rule/lo guards in
	// netlinkx.
	ruleAddFn       func(pid int, rule netlinkx.Rule) error
	ruleDelFn       func(pid int, rule netlinkx.Rule) error
	linkSetTxQLenFn func(pid int, name string, qlen int) error
	// linkAddrsFn lists the addresses on one link in pid's netns —
	// the netlinkx read behind the nebula tun-address probe (the
	// `ip -o addr show dev` fork replacement). Same rulesFn
	// contract: reads only, pid 1 = host netns.
	linkAddrsFn func(pid int, name string) ([]netlink.Addr, error)
	// routesFn / routeReplaceDefaultFn / linkIndexFn / conntrack*Fn back
	// Wave-7 host-netns netlink ports (idempotent Nebula route-guard
	// restore + canary netlink conntrack table list/delete). Tests
	// inject deterministic fixtures; applyDefaults fills netlinkx seams.
	routeSessionFn          func(pid int, fn func(routeSession) error) error
	routesFn                func(pid int) ([]netlink.Route, error)
	routeReplaceDefaultFn   func(pid int, dev string, src net.IP, table int) error
	routeSyncOwnedCIDRDevFn func(pid int, dsts []*net.IPNet, dev string) error
	linkIndexFn             func(pid int, name string) (int, error)
	conntrackListFn         func(pid int, filter netlinkx.ConntrackFilter) ([]netlinkx.ConntrackFlow, error)
	conntrackDeleteFn       func(pid int, flows []netlinkx.ConntrackFlow) (int, error)
	// adjtimexFn reads the kernel clock discipline — a modes==0
	// (read-only) adjtimex(2) needs no CAP_SYS_TIME. Tests inject.
	adjtimexFn func(buf *unix.Timex) (int, error)
	// ciliumSocket is the cilium-agent Unix API socket path used to
	// check whether a CiliumLocalRedirectPolicy handles DNS locally
	// (default /run/cilium/cilium.sock; hostPath-prefixed in pod mode).
	ciliumSocket string
	// unixGet GETs path over a unix socket and returns the body —
	// default probee.UnixGet (Cilium /v1/service LRP bypass check).
	unixGet func(ctx context.Context, socket, path string) ([]byte, error)
	// nodeLocalDNSIP is the link-local IP bound on the nodelocaldns
	// interface in iptables mode (default 169.254.20.10).
	nodeLocalDNSIP string
	// procRoot is the /proc mount where cilium-agent PIDs are discovered
	// (default /proc; tests point it at a fixture).
	procRoot string
	// killFn signals a verified PID (default syscall.Kill).
	killFn procfs.KillFn
	// journalExecFn runs `journalctl <args...>` against the host journal.
	journalExecFn func(ctx context.Context, args ...string) (string, error)
	// readFileFn overrides os.ReadFile in sysfs probes (tests simulate EINVAL).
	readFileFn func(string) ([]byte, error)
	// sysCPUOnline points at <HostRoot>/sys/devices/system/cpu/online
	// for RPS mask computation (tests inject deterministic CPU counts).
	sysCPUOnline string
	// rootQdiscTypeFn / ensureRootQdiscFqFn inspect and replace an empty
	// or "noqueue" root qdisc on WireGuard overlay interfaces with fq.
	rootQdiscTypeFn     func(pid int, name string) (string, error)
	ensureRootQdiscFqFn func(pid int, name string) (bool, error)
	// writeSysfsFn writes sysfs control files (rps_cpus, rps_flow_cnt)
	// via hostexec.SysctlWriter (/proc/1/root + nsenter fallback).
	writeSysfsFn func(ctx context.Context, path, value string) error
	// inNetNSFn runs fn inside pid's network namespace (default
	// netlinkx.InNetNS). Used by dial/HTTP probes when running
	// containerized (HostRoot != "" && HostRoot != "/").
	inNetNSFn func(pid int, fn func() error) error
	// lbHealthCheckProbeFn probes http://127.0.0.1:<port>/healthz (1s timeout,
	// routed through host PID-1 netns when containerized) for Wave 19 (#10).
	lbHealthCheckProbeFn func(ctx context.Context, port int32, timeout time.Duration) (int, error)
}

func (c *Config) applyDefaults() {
	if c.Interval <= 0 {
		c.Interval = defaultInterval
	}
	if c.CycleTimeout <= 0 {
		c.CycleTimeout = defaultCycleTimeout
	}
	if c.WatchdogStateDir == "" {
		c.WatchdogStateDir = defaultWatchdogStateDir
	}
	if c.WatchdogLogFile == "" {
		c.WatchdogLogFile = defaultWatchdogLogFile
	}
	if c.HostResolvConf == "" {
		c.HostResolvConf = defaultHostResolvConf
	}
	if c.HostsFile == "" {
		c.HostsFile = defaultHostsFile
	}
	if c.ProcNetUDP == "" {
		c.ProcNetUDP = defaultProcNetUDP
	}
	if c.ProcNetUDP6 == "" {
		c.ProcNetUDP6 = defaultProcNetUDP6
	}
	if c.UptimeFile == "" {
		c.UptimeFile = defaultUptimeFile
	}
	if c.ConntrackCountFile == "" {
		c.ConntrackCountFile = defaultConntrackCountFile
	}
	if c.ConntrackMaxFile == "" {
		c.ConntrackMaxFile = defaultConntrackMaxFile
	}
	if c.ConntrackStatFile == "" {
		c.ConntrackStatFile = defaultConntrackStatFile
	}
	if c.ConntrackTableFile == "" {
		c.ConntrackTableFile = defaultConntrackTableFile
	}
	if c.HostRoot == "" {
		c.HostRoot = defaultHostRoot
	}
	if c.Watchdog == nil {
		c.Watchdog = &watchdogconf.Config{}
	}
	c.Watchdog.Normalize()
	if c.ConsecNeeded <= 0 {
		c.ConsecNeeded = defaultConsecNeeded
	}
	if c.MinRestart <= 0 {
		c.MinRestart = defaultMinRestart
	}
	if c.NebulaDirectTCPPorts == nil {
		c.NebulaDirectTCPPorts = defaultNebulaDirectTCPPorts
	}
	if c.Clock == nil {
		c.Clock = timex.NewCell(nil)
	}
	// Both host-exec defaults share one platform/hostexec Runner —
	// the single nsenter seam: NSNet for binaries shipped in the
	// container image (ip, ping — the old `-t 1 -n`), NSMountNet for
	// host-only binaries and their host state (fail2ban-client,
	// conntrack, nebula-up.sh — the old `-t 1 -m -n`). ExecCombined
	// keeps the old CombinedOutput contract — caller-visible output
	// includes stderr (trimRunErr diagnostics) — and the default
	// 30s timeout matches the previous inline bound. The Config
	// fields stay the call indirection so tests can still re-stub
	// n.cfg.runHostCmd/runMountCmd after New.
	hostRunner := hostexec.New(hostexec.Config{HostRoot: c.HostRoot,
		ScrubSystemdEnv: true})
	if c.runHostCmd == nil {
		c.runHostCmd = func(ctx context.Context, argv []string) (string, error) {
			return hostRunner.ExecCombined(ctx, hostexec.NSNet,
				argv[0], argv[1:]...)
		}
	}
	if c.runMountCmd == nil {
		c.runMountCmd = func(ctx context.Context, argv []string) (string, error) {
			return hostRunner.ExecCombined(ctx, hostexec.NSMountNet,
				argv[0], argv[1:]...)
		}
	}
	if c.inNetNSFn == nil {
		c.inNetNSFn = netlinkx.InNetNS
	}
	useHostNetNS := c.HostRoot != "" && c.HostRoot != "/"
	inNetNS := c.inNetNSFn
	if c.dnsProbe == nil {
		c.dnsProbe = func(ctx context.Context, nameserver, name string) (string, error) {
			dctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			r := &net.Resolver{
				PreferGo: true,
				// Pass the resolver's network through — the stub
				// retries TCP when a UDP answer comes back
				// truncated (TC bit); pinning UDP would downgrade
				// that retry to a second truncating query and
				// misread a healthy resolver as dead.
				Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
					d := net.Dialer{Timeout: 2 * time.Second}
					return dialInNetNS(useHostNetNS, inNetNS, &d, dctx, network, net.JoinHostPort(nameserver, "53"))
				},
			}
			ips, err := r.LookupIP(dctx, "ip4", name)
			if err != nil || len(ips) == 0 {
				if err == nil {
					err = errors.New("no A records")
				}
				return "", err
			}
			return ips[0].String(), nil
		}
	}
	if c.tcpProbe == nil {
		c.tcpProbe = func(ctx context.Context, host, port string, timeout time.Duration) error {
			dctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			d := net.Dialer{}
			conn, err := dialInNetNS(useHostNetNS, inNetNS, &d, dctx, "tcp", net.JoinHostPort(host, port))
			if err != nil {
				return err
			}
			return conn.Close()
		}
	}
	if c.tcpProbeMarked == nil {
		c.tcpProbeMarked = func(ctx context.Context, host, port string, timeout time.Duration) (probeErr, markErr error) {
			return tcpProbeMarkedWithNetNS(useHostNetNS, inNetNS, ctx, host, port, timeout)
		}
	}
	if c.ping == nil {
		run := c.runHostCmd
		c.ping = func(ctx context.Context, ip string, count, waitSec int, marked bool) (bool, float64) {
			args := []string{"ping"}
			if marked {
				// -m takes DECIMAL only — 8192 = 0x2000 (iputils
				// rejects the hex form, incident note in the shell).
				args = append(args, "-m", "8192")
			}
			args = append(args, fmt.Sprintf("-c%d", count),
				fmt.Sprintf("-W%d", waitSec), ip)
			out, err := run(ctx, args)
			if err != nil {
				return false, 0
			}
			return true, minRTT(out)
		}
	}
	if c.probeHTTP == nil {
		// probee.HTTPGet is the old probeHTTPGet verbatim — the
		// nebula stats target is plaintext http so the shared
		// insecure-TLS client is a superset with zero delta. When
		// containerized (HostRoot != "" && HostRoot != "/"), route
		// the transport's dialer through host PID 1's netns so
		// probes still target host loopback/interfaces even without
		// hostNetwork: true.
		var hostHTTPClient *http.Client
		if useHostNetNS {
			tr := httpx.PooledTransport(0, &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: true, //nolint:gosec // G402: host-netns loopback/local-interface probe parity with probee.HTTPGet
			})
			tr.DialContext = func(dctx context.Context, network, addr string) (net.Conn, error) {
				d := net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
				return dialInNetNS(true, inNetNS, &d, dctx, network, addr)
			}
			hostHTTPClient = &http.Client{Transport: tr}
		}
		c.probeHTTP = func(ctx context.Context, url string,
			timeout time.Duration) error {
			return probee.HTTPGet(ctx, url, timeout, hostHTTPClient)
		}
	}
	if c.lbHealthCheckProbeFn == nil {
		tr := httpx.PooledTransport(0, nil)
		if useHostNetNS {
			tr.DialContext = func(dctx context.Context, network, addr string) (net.Conn, error) {
				d := net.Dialer{Timeout: 2 * time.Second}
				return dialInNetNS(true, inNetNS, &d, dctx, network, addr)
			}
		}
		lbClient := &http.Client{Transport: tr}
		c.lbHealthCheckProbeFn = func(ctx context.Context, port int32, timeout time.Duration) (int, error) {
			pctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			req, err := http.NewRequestWithContext(pctx, http.MethodGet,
				fmt.Sprintf("http://127.0.0.1:%d/healthz", port), nil)
			if err != nil {
				return 0, err
			}
			resp, err := lbClient.Do(req)
			if err != nil {
				return 0, err
			}
			defer func() { _ = resp.Body.Close() }()
			code := resp.StatusCode
			httpx.DrainAndClose(resp.Body, 4<<10)
			return code, nil
		}
	}
	if c.sysClassNet == "" {
		c.sysClassNet = defaultSysClassNet
		c.sysClassNetDefaulted = true
	}
	if c.routeSessionFn == nil &&
		c.routesFn == nil && c.rulesFn == nil && c.linkIndexFn == nil &&
		c.routeReplaceDefaultFn == nil && c.routeSyncOwnedCIDRDevFn == nil && c.ruleAddFn == nil {
		c.routeSessionFn = func(pid int, fn func(routeSession) error) error {
			return netlinkx.WithRouteSession(pid, func(s *netlinkx.RouteSession) error {
				return fn(s)
			})
		}
	}
	if c.rulesFn == nil {
		c.rulesFn = netlinkx.Rules
	}
	if c.ruleAddFn == nil {
		c.ruleAddFn = netlinkx.RuleAdd
	}
	if c.ruleDelFn == nil {
		c.ruleDelFn = netlinkx.RuleDel
	}
	if c.linkSetTxQLenFn == nil {
		c.linkSetTxQLenFn = netlinkx.LinkSetTxQLen
	}
	if c.rootQdiscTypeFn == nil {
		c.rootQdiscTypeFn = netlinkx.RootQdiscType
	}
	if c.ensureRootQdiscFqFn == nil {
		c.ensureRootQdiscFqFn = netlinkx.EnsureRootQdiscFq
	}
	if c.sysCPUOnline == "" {
		c.sysCPUOnline = filepath.Join(c.HostRoot, "sys", "devices", "system", "cpu", "online")
	}
	if c.linkAddrsFn == nil {
		c.linkAddrsFn = netlinkx.LinkAddrs
	}
	if c.routesFn == nil {
		c.routesFn = netlinkx.Routes
	}
	if c.routeReplaceDefaultFn == nil {
		c.routeReplaceDefaultFn = netlinkx.RouteReplaceDefault
	}
	if c.routeSyncOwnedCIDRDevFn == nil {
		c.routeSyncOwnedCIDRDevFn = netlinkx.RouteSyncOwnedCIDRDev
	}
	if c.linkIndexFn == nil {
		c.linkIndexFn = netlinkx.LinkIndex
	}
	if c.conntrackListFn == nil {
		c.conntrackListFn = netlinkx.ConntrackListFiltered
	}
	if c.conntrackDeleteFn == nil {
		c.conntrackDeleteFn = netlinkx.ConntrackDeleteFlows
	}
	if c.adjtimexFn == nil {
		c.adjtimexFn = unix.Adjtimex
	}
	if c.ciliumSocket == "" {
		c.ciliumSocket = defaultCiliumSocket
	}
	if c.unixGet == nil {
		c.unixGet = probee.UnixGet
	}
	if c.nodeLocalDNSIP == "" {
		c.nodeLocalDNSIP = defaultNodeLocalDNSIP
	}
	if c.procRoot == "" {
		c.procRoot = defaultProcRoot
	}
	if c.CNIPMTUGuardMode == envx.ModeAuto {
		c.CNIPMTUGuardMode = envx.ModeOn
	}
	if c.CNIPMTUProbeInterval <= 0 {
		c.CNIPMTUProbeInterval = defaultCNIPMTUProbeInterval
	}
	if c.CNIPMTUConsecFails <= 0 {
		c.CNIPMTUConsecFails = defaultCNIPMTUConsecFails
	}
	if c.RouteFile == "" {
		c.RouteFile = filepath.Join(c.procRoot, "1", "net", "route")
	}
	if c.ipvsFile == "" {
		c.ipvsFile = filepath.Join(c.procRoot, "1", "net", "ip_vs")
	}
	if c.ifInet6File == "" {
		if c.HostRoot != "" && c.HostRoot != "/" {
			c.ifInet6File = filepath.Join(c.HostRoot, "proc", "1", "net", "if_inet6")
		} else {
			c.ifInet6File = filepath.Join(c.procRoot, "1", "net", "if_inet6")
		}
	}
	if c.ipv6AuditInterval <= 0 {
		c.ipv6AuditInterval = defaultIPv6AuditInterval
	}
	if c.ciliumRuntimeConfig == "" {
		c.ciliumRuntimeConfig = defaultCiliumRuntimeConfig
	}
	if c.orphanKubeProxyBackupDir == "" && c.WatchdogStateDir != "" {
		c.orphanKubeProxyBackupDir = filepath.Join(c.WatchdogStateDir, defaultOrphanKPRBackupSubdir)
	}
	if c.linkDelFn == nil {
		c.linkDelFn = netlinkx.LinkDel
	}
	if c.killFn == nil {
		c.killFn = syscall.Kill
	}
	if c.journalExecFn == nil {
		if c.HostExec != nil {
			hx := c.HostExec
			c.journalExecFn = func(ctx context.Context, args ...string) (string, error) {
				return hx.Exec(ctx, hostexec.NSAll, "journalctl", args...)
			}
		} else {
			run := c.runMountCmd
			c.journalExecFn = func(ctx context.Context, args ...string) (string, error) {
				return run(ctx, append([]string{"journalctl"}, args...))
			}
		}
	}
	if c.writeSysfsFn == nil {
		var runHostCmd func(context.Context, ...string) (string, error)
		if c.HostExec != nil {
			hx := c.HostExec
			runHostCmd = func(ctx context.Context, argv ...string) (string, error) {
				if len(argv) == 0 {
					return "", errors.New("nethealth: empty sysfs argv")
				}
				return hx.ExecCombined(ctx, hostexec.NSAll, argv[0], argv[1:]...)
			}
		} else {
			runHostCmd = func(ctx context.Context, argv ...string) (string, error) {
				if len(argv) == 0 {
					return "", errors.New("nethealth: empty sysfs argv")
				}
				return hostRunner.ExecCombined(ctx, hostexec.NSAll, argv[0], argv[1:]...)
			}
		}
		w := hostexec.SysctlWriter{
			HostRoot:   c.HostRoot,
			ProcRoot:   c.procRoot,
			RunHostCmd: runHostCmd,
		}
		c.writeSysfsFn = w.Write
	}
}

func dialInNetNS(useHostNetNS bool, inNetNS func(int, func() error) error, d *net.Dialer, ctx context.Context, network, addr string) (net.Conn, error) {
	if !useHostNetNS {
		return d.DialContext(ctx, network, addr)
	}
	// Disable Happy Eyeballs parallel racing so socket(2)+connect(2) stay
	// strictly on the OS thread locked inside inNetNS(1, ...).
	d2 := *d
	d2.FallbackDelay = -1
	var conn net.Conn
	err := inNetNS(1, func() error {
		var derr error
		conn, derr = d2.DialContext(ctx, network, addr)
		return derr
	})
	return conn, err
}

func tcpProbeMarkedWithNetNS(useHostNetNS bool, inNetNS func(int, func() error) error, ctx context.Context, host, port string, timeout time.Duration) (probeErr, markErr error) {
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var sockMarkErr error
	d := net.Dialer{
		Control: func(_, _ string, rc syscall.RawConn) error {
			var sErr error
			if cerr := rc.Control(func(fd uintptr) {
				sErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, 0x2000)
			}); cerr != nil {
				sockMarkErr = cerr
				return cerr
			}
			if sErr != nil {
				sockMarkErr = sErr
				return sErr
			}
			return nil
		},
	}
	conn, err := dialInNetNS(useHostNetNS, inNetNS, &d, dctx, "tcp", net.JoinHostPort(host, port))
	if sockMarkErr != nil {
		return nil, sockMarkErr
	}
	if err != nil {
		return err, nil
	}
	return conn.Close(), nil
}
