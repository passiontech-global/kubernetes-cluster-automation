// Package watchdogconf parses the host's /etc/node-watchdog.conf —
// the shell-style KEY=VALUE file ansible writes per node (node_tuning
// / hub_converge plays) and that every watchdog module sources
// through lib.sh. The Go agent reads the same file so per-node
// overlays, egress relays, DNS fallback maps and API backend lists
// stay identical between the shell runner and the agent.
//
// Tolerances (1:1 with `source file` in bash):
//   - `#` comments (whole-line and inline), blank lines, `export `
//     prefixes.
//   - single/double-quoted values; unquoted values keep inner spaces
//     (a list is just words).
//   - a missing file is NOT an error — Load returns an empty Config
//     (nodes without the file run on defaults exactly like the shell
//     modules did).
//   - OVERLAY_* keys fall back to their TINC_* predecessors, same as
//     lib.sh's rename migration (conf files written before the
//     2026-10 overlay-agnostic rewrite still apply).
//   - WD_SIG_<NAME>=off|0|false|disabled marks a watchdog signal
//     module disabled — same kill switch the runner reads.
package watchdogconf

import (
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/fileconf"
)

// DNSEntry is one DNS_FALLBACK_MAP element "name[:port]=ip1,ip2,..." —
// port defaults 443 when omitted.
type DNSEntry struct {
	Name       string
	Port       string
	Candidates []string
}

// APIBackend is one API_BACKENDS/API_LB_SERVERS element
// "name=ip:port" (or bare "ip:port" — Name falls back to Addr).
type APIBackend struct {
	Name string
	Addr string
}

// Config is the parsed node-watchdog.conf. Empty slices/maps are nil
// — consumers check len() so "unset" and "explicitly empty" behave
// the same, matching the shell's `${VAR:-}` defaults.
type Config struct {
	OverlayProbeTargets    []string          // OVERLAY_PROBE_TARGETS (dataplane ping targets)
	OverlayProbeMarkers    []string          // OVERLAY_PROBE_MARKERS (lighthouse/marker set)
	OverlaySlowpathMarkers []string          // OVERLAY_SLOWPATH_MARKERS (subset of markers, RTT thresholded)
	OverlaySiteMarkers     []string          // OVERLAY_SITE_MARKERS (site-mesh edges)
	OverlaySlowpathRTTms   float64           // OVERLAY_SLOWPATH_RTT_MS (default 100)
	OverlaySiteedgeRTTms   float64           // OVERLAY_SITEEDGE_RTT_MS (default 50)
	OverlayProbeCount      int               // OVERLAY_PROBE_COUNT (default 3)
	OverlayProbeWait       int               // OVERLAY_PROBE_WAIT seconds (default 4)
	OverlayEgressTCP       map[string]string // OVERLAY_EGRESS_TCP entries ip:port → ip→port
	OverlayEgressRelays    []string          // OVERLAY_EGRESS_RELAYS (egress fallback IPs)
	OverlayEgressTable     int               // OVERLAY_EGRESS_TABLE (default 100)
	OverlayActive          string            // OVERLAY_ACTIVE (nebula|tinc; default tinc)
	DNSFallback            []DNSEntry        // DNS_FALLBACK_MAP
	APIBackends            []APIBackend      // API_BACKENDS (per-controller ip:port, never via VIP)
	APILBServers           []APIBackend      // API_LB_SERVERS (name=ip:port for local HAProxy servers)
	APILBSocket            string            // API_LB_SOCKET
	APILBBackend           string            // API_LB_BACKEND
	APIProberTLSServerName string            // API_PROBER_TLS_SERVER_NAME (optional TLS SNI ServerName)
	NebulaNet              string            // NEBULA_NET (default interdc)
	NebulaDev              string            // NEBULA_DEV (default neb1)
	NebulaPort             int               // NEBULA_PORT (default 45670)
	NebulaStatsURL         string            // NEBULA_STATS_URL (empty = stats probe disabled)
	NebulaDegradedConsec   int               // NEBULA_DEGRADED_CONSEC (default 2)
	TincNet                string            // TINC_NET (default interdc)

	// --- controller-plane block (written only on hub/lighthouse
	// nodes — hostconfig's SIG13 section). Raw values are kept
	// verbatim ("off"/"dry-run"/"enforce", counts in seconds) —
	// consumers apply their own defaults on empty/0, exactly like
	// the shell's ${VAR:-def} expansions.
	APISelf                 string // API_SELF "ip:port" — first-hub ordering identity
	APIPeer                 string // API_PEER "ip:port" — empty = single-hub
	KineDBProbe             string // KINE_DB_PROBE "host:port" — pg-wire probe
	Sig13Autofix            string // SIG13_AUTOFIX (off|dry-run|enforce)
	Sig13MinRestartS        int    // SIG13_MIN_RESTART_S
	Sig13StaleMinErrs       int    // APISERVER_STALE_MIN_ERRS
	Sig13SoloCycles         int    // APISERVER_SOLO_CYCLES
	Sig13GapMin             int64  // APISERVER_GAP_MIN
	Sig13GapCycles          int    // APISERVER_GAP_CYCLES
	Sig13FrozenCycles       int    // APISERVER_FROZEN_CYCLES
	KineTTLAutofix          string // KINE_TTL_AUTOFIX
	KineTTLMinRestartS      int    // KINE_TTL_MIN_RESTART_S
	KineTTLRewedgeCycle     int    // KINE_TTL_REWEDGE_CYCLES
	KineTTLCtlRestartS      int    // KINE_TTL_CTL_RESTART_S
	KinePoolAutofix         string // KINE_POOL_AUTOFIX
	KinePoolMaxConns        int    // KINE_POOL_MAX_CONNS
	KinePoolCycles          int    // KINE_POOL_CYCLES
	KinePoolMinRestartS     int    // KINE_POOL_MIN_RESTART_S
	OOMLoopAutofix          string // K0S_OOMLOOP_AUTOFIX
	OOMLoopMinKills         int    // K0S_OOMLOOP_MIN_KILLS
	OOMLoopWindowS          int    // K0S_OOMLOOP_WINDOW_S
	CCMLeaseLossEnabled     bool   // CCM_LEASE_LOSS_ENABLED
	CCMLeaseLossWindow      string // CCM_LEASE_LOSS_WINDOW
	CCMLeaseLossMaxFailures int    // CCM_LEASE_LOSS_MAX_FAILURES
	CCMLeaseLossAutofix     string // CCM_LEASE_LOSS_AUTOFIX

	// Disabled holds normalized signal names turned off via
	// WD_SIG_<NAME> — lowercase with '-' separators ("overlay-egress").
	Disabled map[string]bool
	// Enabled holds normalized signal names explicitly turned on via
	// WD_SIG_<NAME>=on|1|true|yes|enabled for opt-in features such as
	// WD_SIG_STALE_MOUNT_UMOUNT.
	Enabled map[string]bool

	// Canary toggles for Tier-2 netlink ports in nethealth:
	// WD_NETLINK_ROUTEGUARD and WD_NETLINK_CONNTRACK ("on"|"off"|"").
	NetlinkRouteGuard string
	NetlinkConntrack  string
}

func wordList(v string) []string {
	var out []string
	out = append(out, strings.Fields(v)...)
	return out
}

// pick mirrors bash's ${A:-${B:-}}: the fallback applies when A is
// UNSET **or** empty — an explicitly empty primary does NOT win
// over a non-empty fallback.
func pick(vars map[string]string, primary, fallback string) string {
	if v, ok := vars[primary]; ok && v != "" {
		return v
	}
	return vars[fallback]
}

func parseAPIBackend(entry string) (APIBackend, bool) {
	name, addr, hasEq := strings.Cut(entry, "=")
	if !hasEq {
		// Bare "ip:port" — the addr is the name too (API_BACKENDS on
		// workers is sometimes written without haproxy names).
		entry = strings.TrimSpace(entry)
		if entry == "" {
			return APIBackend{}, false
		}
		return APIBackend{Name: entry, Addr: entry}, true
	}
	name, addr = strings.TrimSpace(name), strings.TrimSpace(addr)
	if name == "" || addr == "" {
		return APIBackend{}, false
	}
	return APIBackend{Name: name, Addr: addr}, true
}

func parseDNSEntry(entry string) (DNSEntry, bool) {
	nameport, cands, ok := strings.Cut(entry, "=")
	if !ok || nameport == "" || cands == "" {
		return DNSEntry{}, false
	}
	name, port, hasPort := strings.Cut(nameport, ":")
	if !hasPort || port == "" {
		port = "443"
	}
	var ips []string
	for c := range strings.SplitSeq(cands, ",") {
		if c = strings.TrimSpace(c); c != "" {
			ips = append(ips, c)
		}
	}
	if name == "" || len(ips) == 0 {
		return DNSEntry{}, false
	}
	return DNSEntry{Name: name, Port: port, Candidates: ips}, true
}

func num(v string, def float64) float64 {
	if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
		return f
	}
	return def
}

// Load parses the conf at path. A missing file returns an empty
// Config and nil error — the watchdog's documented behaviour
// ("node has no conf file -> every module self-skips to defaults").
// The file contract is the shared fileconf.Load — identical to the
// reloader's per-Get read.
func Load(path string) (*Config, error) {
	return fileconf.Load(path, Parse)
}

// Parse parses conf content — separated from Load so tests and the
// runner-feeder can parse embedded text.
//
// Parse is a short orchestrator: each config block (overlay, DNS
// fallback map, API backends, nebula, controller-plane, signal kill
// switches) has its own parseXxxBlock func operating on the one
// shared vars map. Sequencing them in file order keeps the outcome
// identical to the previous single-pass body.
func Parse(data []byte) (*Config, error) {
	vars := fileconf.ParseShellKV(string(data))
	c := &Config{
		Disabled: map[string]bool{},
		Enabled:  map[string]bool{},
	}
	parseOverlayBlock(vars, c)
	parseDNSBlock(vars, c)
	parseBackendsBlock(vars, c)
	parseNebulaBlock(vars, c)
	parseControllerBlock(vars, c)
	parseSigKillSwitches(vars, c)
	c.NetlinkRouteGuard = strings.TrimSpace(vars["WD_NETLINK_ROUTEGUARD"])
	c.NetlinkConntrack = strings.TrimSpace(vars["WD_NETLINK_CONNTRACK"])
	c.Normalize()
	return c, nil
}

// parseOverlayBlock fills the OVERLAY_* fields: dataplane probe
// targets/markers, slowpath/site-edge RTT thresholds, probe
// count/wait, egress relays + routing table, the egress TCP map and
// the active-overlay selector. Scalars and lists fall back to their
// TINC_* predecessors via pick — lib.sh's rename migration for conf
// files written before the 2026-10 overlay-agnostic rewrite. The
// block-local defaults here (tinc active) are re-asserted by
// Normalize for literally-constructed Configs.
func parseOverlayBlock(vars map[string]string, c *Config) {
	c.OverlayProbeTargets = wordList(pick(vars, "OVERLAY_PROBE_TARGETS", "TINC_PROBE_TARGETS"))
	c.OverlayProbeMarkers = wordList(pick(vars, "OVERLAY_PROBE_MARKERS", "TINC_PROBE_MARKERS"))
	c.OverlaySlowpathMarkers = wordList(pick(vars, "OVERLAY_SLOWPATH_MARKERS", "TINC_SLOWPATH_MARKERS"))
	c.OverlaySiteMarkers = wordList(pick(vars, "OVERLAY_SITE_MARKERS", "TINC_SITE_MARKERS"))
	c.OverlaySlowpathRTTms = num(pick(vars, "OVERLAY_SLOWPATH_RTT_MS", "TINC_SLOWPATH_RTT_MS"), 100)
	c.OverlaySiteedgeRTTms = num(pick(vars, "OVERLAY_SITEEDGE_RTT_MS", "TINC_SITEEDGE_RTT_MS"), 50)
	c.OverlayProbeCount = int(num(vars["OVERLAY_PROBE_COUNT"], 3))
	c.OverlayProbeWait = int(num(vars["OVERLAY_PROBE_WAIT"], 4))
	c.OverlayEgressRelays = wordList(pick(vars, "OVERLAY_EGRESS_RELAYS", "TINC_EGRESS_RELAYS"))
	c.OverlayEgressTable = int(num(vars["OVERLAY_EGRESS_TABLE"], 100))
	c.OverlayActive = vars["OVERLAY_ACTIVE"]
	if c.OverlayActive == "" {
		c.OverlayActive = "tinc"
	}
	for _, e := range wordList(pick(vars, "OVERLAY_EGRESS_TCP", "TINC_EGRESS_TCP")) {
		ip, port, ok := strings.Cut(e, ":")
		if !ok || ip == "" || port == "" {
			continue
		}
		if c.OverlayEgressTCP == nil {
			c.OverlayEgressTCP = map[string]string{}
		}
		c.OverlayEgressTCP[ip] = port
	}
}

// parseDNSBlock fills DNSFallback from DNS_FALLBACK_MAP — the
// "name[:port]=ip1,ip2,..." entries the resolv.conf fallback merges
// into per-node resolver views. Malformed entries are skipped (the
// shell `${DNS_FALLBACK_MAP}` word split tolerated them the same
// way).
func parseDNSBlock(vars map[string]string, c *Config) {
	for _, e := range wordList(vars["DNS_FALLBACK_MAP"]) {
		if d, ok := parseDNSEntry(e); ok {
			c.DNSFallback = append(c.DNSFallback, d)
		}
	}
}

// parseBackendsBlock fills APIBackends from API_BACKENDS — the
// per-controller "name=ip:port" list consumers hit directly, never
// via VIP. Malformed entries are skipped.
func parseBackendsBlock(vars map[string]string, c *Config) {
	for _, e := range wordList(vars["API_BACKENDS"]) {
		if b, ok := parseAPIBackend(e); ok {
			c.APIBackends = append(c.APIBackends, b)
		}
	}
	for _, e := range wordList(vars["API_LB_SERVERS"]) {
		if b, ok := parseAPIBackend(e); ok {
			c.APILBServers = append(c.APILBServers, b)
		}
	}
	c.APILBSocket = vars["API_LB_SOCKET"]
	c.APILBBackend = vars["API_LB_BACKEND"]
	c.APIProberTLSServerName = strings.TrimSpace(vars["API_PROBER_TLS_SERVER_NAME"])
}

// parseNebulaBlock fills the NEBULA_* fields (net name, tun device,
// lighthouse port, stats URL, degraded streak) plus TINC_NET — the
// shell modules kept both names and the agent reads both. Empty
// strings get the same defaults lib.sh expanded (`${NEBULA_NET:-…}`);
// Normalize re-asserts them for literally-constructed Configs.
func parseNebulaBlock(vars map[string]string, c *Config) {
	c.NebulaNet = vars["NEBULA_NET"]
	if c.NebulaNet == "" {
		c.NebulaNet = "interdc"
	}
	c.NebulaDev = vars["NEBULA_DEV"]
	if c.NebulaDev == "" {
		c.NebulaDev = "neb1"
	}
	c.NebulaPort = int(num(vars["NEBULA_PORT"], 45670))
	c.NebulaStatsURL = vars["NEBULA_STATS_URL"]
	c.NebulaDegradedConsec = int(num(vars["NEBULA_DEGRADED_CONSEC"], 2))
	c.TincNet = vars["TINC_NET"]
	if c.TincNet == "" {
		c.TincNet = "interdc"
	}
}

// parseControllerBlock copies the controller-plane block into the
// Config verbatim — raw values, no defaults applied (the hub-only
// keys API_SELF/API_PEER, the SIG13/API_SERVER knobs and the
// kine-ttl / kine-pool / k0s-oomloop autofix knobs). Consumers
// apply their own defaults on empty/0, exactly like the shell's
// ${VAR:-def} expansions.
func parseControllerBlock(vars map[string]string, c *Config) {
	c.APISelf = vars["API_SELF"]
	c.APIPeer = vars["API_PEER"]
	c.KineDBProbe = vars["KINE_DB_PROBE"]
	c.Sig13Autofix = vars["SIG13_AUTOFIX"]
	c.Sig13MinRestartS = int(num(vars["SIG13_MIN_RESTART_S"], 0))
	c.Sig13StaleMinErrs = int(num(vars["APISERVER_STALE_MIN_ERRS"], 0))
	c.Sig13SoloCycles = int(num(vars["APISERVER_SOLO_CYCLES"], 0))
	c.Sig13GapMin = int64(num(vars["APISERVER_GAP_MIN"], 0))
	c.Sig13GapCycles = int(num(vars["APISERVER_GAP_CYCLES"], 0))
	c.Sig13FrozenCycles = int(num(vars["APISERVER_FROZEN_CYCLES"], 0))
	c.KineTTLAutofix = vars["KINE_TTL_AUTOFIX"]
	c.KineTTLMinRestartS = int(num(vars["KINE_TTL_MIN_RESTART_S"], 0))
	c.KineTTLRewedgeCycle = int(num(vars["KINE_TTL_REWEDGE_CYCLES"], 0))
	c.KineTTLCtlRestartS = int(num(vars["KINE_TTL_CTL_RESTART_S"], 0))
	c.KinePoolAutofix = vars["KINE_POOL_AUTOFIX"]
	c.KinePoolMaxConns = int(num(vars["KINE_POOL_MAX_CONNS"], 0))
	c.KinePoolCycles = int(num(vars["KINE_POOL_CYCLES"], 0))
	c.KinePoolMinRestartS = int(num(vars["KINE_POOL_MIN_RESTART_S"], 0))
	c.OOMLoopAutofix = vars["K0S_OOMLOOP_AUTOFIX"]
	c.OOMLoopMinKills = int(num(vars["K0S_OOMLOOP_MIN_KILLS"], 0))
	c.OOMLoopWindowS = int(num(vars["K0S_OOMLOOP_WINDOW_S"], 0))
	switch strings.ToLower(strings.TrimSpace(vars["CCM_LEASE_LOSS_ENABLED"])) {
	case "true", "1", "yes", "on":
		c.CCMLeaseLossEnabled = true
	}
	c.CCMLeaseLossWindow = strings.TrimSpace(vars["CCM_LEASE_LOSS_WINDOW"])
	c.CCMLeaseLossMaxFailures = int(num(vars["CCM_LEASE_LOSS_MAX_FAILURES"], 0))
	c.CCMLeaseLossAutofix = strings.TrimSpace(vars["CCM_LEASE_LOSS_AUTOFIX"])
}

func parseToggleWord(v string) (on, set bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "off", "0", "false", "disabled":
		return false, true
	case "on", "1", "true", "yes", "enabled":
		return true, true
	default:
		return false, false
	}
}

// parseSigKillSwitches scans every WD_SIG_<NAME> key: a value of
// "off"/"0"/"false"/"disabled" (case/space-insensitive) records the
// normalized signal name — lowercase with '-' separators — in
// Config.Disabled, the same kill switch the shell runner reads.
// Every other value (and every non-WD_SIG_ key) leaves the signal
// enabled.
func parseSigKillSwitches(vars map[string]string, c *Config) {
	for k, v := range vars {
		name, ok := strings.CutPrefix(k, "WD_SIG_")
		if !ok {
			continue
		}
		norm := strings.ToLower(strings.ReplaceAll(name, "_", "-"))
		if on, set := parseToggleWord(v); set {
			if on {
				c.Enabled[norm] = true
			} else {
				c.Disabled[norm] = true
			}
		}
	}
}

// Normalize applies the shell defaults to unset fields — callers that
// construct a Config literally (wiring, tests) get the same baseline
// as a parsed file.
func (c *Config) Normalize() {
	if c.OverlaySlowpathRTTms <= 0 {
		c.OverlaySlowpathRTTms = 100
	}
	if c.OverlaySiteedgeRTTms <= 0 {
		c.OverlaySiteedgeRTTms = 50
	}
	if c.OverlayProbeCount <= 0 {
		c.OverlayProbeCount = 3
	}
	if c.OverlayProbeWait <= 0 {
		c.OverlayProbeWait = 4
	}
	if c.OverlayEgressTable <= 0 {
		c.OverlayEgressTable = 100
	}
	if c.OverlayActive == "" {
		c.OverlayActive = "tinc"
	}
	if c.NebulaNet == "" {
		c.NebulaNet = "interdc"
	}
	if c.NebulaDev == "" {
		c.NebulaDev = "neb1"
	}
	if c.NebulaPort <= 0 {
		c.NebulaPort = 45670
	}
	if c.NebulaDegradedConsec <= 0 {
		c.NebulaDegradedConsec = 2
	}
	if c.TincNet == "" {
		c.TincNet = "interdc"
	}
}

// SignalEnabled reports whether the named watchdog signal is enabled —
// WD_SIG_<NAME> with '-' → '_' and uppercased; "off"/"0"/"false"/
// "disabled" values disable, everything else (including unset) is on.
func (c *Config) SignalEnabled(name string) bool {
	norm := strings.ToLower(strings.ReplaceAll(name, "_", "-"))
	return !c.Disabled[norm]
}

// SignalOptInEnabled reports whether an opt-in (default-OFF) signal
// was explicitly enabled via WD_SIG_<NAME>=on|1|true|yes|enabled and
// not disabled. Unset returns false.
func (c *Config) SignalOptInEnabled(name string) bool {
	if c == nil {
		return false
	}
	norm := strings.ToLower(strings.ReplaceAll(name, "_", "-"))
	return c.Enabled[norm] && !c.Disabled[norm]
}

// OptInActive reports whether a default-OFF remediation signal is
// permitted: an explicit WD_SIG_<name>=off kill switch always wins,
// WD_SIG_<name>=on explicitly opts in, and otherwise envFallback is
// consulted.
func (c *Config) OptInActive(name string, envFallback bool) bool {
	if c != nil {
		if !c.SignalEnabled(name) {
			return false
		}
		if c.SignalOptInEnabled(name) {
			return true
		}
	}
	return envFallback
}

func (c *Config) toggleOptInActive(raw, sigName string, envFallback bool) bool {
	if c != nil {
		if on, set := parseToggleWord(raw); set {
			return on
		}
	}
	return c.OptInActive(sigName, envFallback)
}

// NetlinkRouteGuardActive reports whether the idempotent netlinkx routeguard
// restore path is enabled: WD_NETLINK_ROUTEGUARD=off (or WD_SIG_NETLINK_ROUTEGUARD=off)
// vetoes envFallback, =on enables, and unset falls back to envFallback.
func (c *Config) NetlinkRouteGuardActive(envFallback bool) bool {
	if c == nil {
		return envFallback
	}
	return c.toggleOptInActive(c.NetlinkRouteGuard, "netlink-routeguard", envFallback)
}

// NetlinkConntrackActive reports whether the netlink conntrack list/delete
// canary path is enabled: WD_NETLINK_CONNTRACK=off (or WD_SIG_NETLINK_CONNTRACK=off)
// vetoes envFallback, =on enables, and unset falls back to envFallback.
func (c *Config) NetlinkConntrackActive(envFallback bool) bool {
	if c == nil {
		return envFallback
	}
	return c.toggleOptInActive(c.NetlinkConntrack, "netlink-conntrack", envFallback)
}

// APIBackendIPs returns the host part of every configured API backend
// — module 06's upstream gate checks state-apiserver-backend-stale-
// <ip-dashed>, which keys on the bare IP.
func (c *Config) APIBackendIPs() []string {
	var out []string
	for _, b := range c.APIBackends {
		host := b.Addr
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		} else if a, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
			// Bare or bracketed IPv6/IPv4 without a port — a bare
			// "::1" must not fall through to the last-colon chop
			// below (that yields ":").
			host = a.String()
		} else if i := strings.LastIndexByte(host, ':'); i >= 0 {
			host = host[:i] // "ip:port" that SplitHostPort still rejected
		}
		out = append(out, host)
	}
	return out
}

// Reloader hands out the current conf, re-reading Path on every Get —
// hostconfig rewrites /etc/node-watchdog.conf mid-run (API_BACKENDS,
// OVERLAY_*, WD_SIG_* flips land next cycle), so consumers must not
// pin the startup parse. The file is a few KB; a plain re-read per
// cycle is the simplest correct semantics — no mtime/size window
// where a same-second rewrite is missed.
//
// A missing file yields the all-defaults config and an unparseable
// (hard-error) file keeps the last good one — the shell `source`
// semantics were "read fresh each run, defaults on absent". Get is
// safe for concurrent use.
//
// The reload skeleton (mutex, keep-last-good, failure warn) is the
// shared platform/fileconf.Reloader — embedded so Path stays the
// exported, Get-time-read field callers already use. This flavour
// keeps watchdogconf's legacy warn-on-EVERY-failed-Get (no
// edge-latch: consumers cycle once per watchdog period and the file
// is hostconfig-managed, so a persistently unreadable conf must stay
// loud) and lets an empty Path open ENOENT → parse as an absent file
// → all-defaults config.
type Reloader struct {
	*fileconf.Reloader[*Config]
}

// NewReloader seeds the reloader with initial (nil → empty baseline)
// and points it at path.
func NewReloader(path string, initial *Config) *Reloader {
	if initial == nil {
		initial, _ = Parse(nil)
	}
	return &Reloader{fileconf.New(path, Parse, initial, fileconf.Options{
		Log:          logger(),
		WarnMsg:      "watchdogconf: reload failed — keeping last good config",
		WarnEveryGet: true,
	})}
}

// Get returns the freshest parse of Path, falling back to the last
// good config on read/parse errors. The returned *Config is SHARED
// across callers and retained by the reloader — consumers must not
// mutate it.
func (r *Reloader) Get() *Config { return r.Reloader.Get() }

// LegacyUnits — the retired shell-watchdog systemd units, the single
// shared list for their two consumers: hostconfig's prune stops,
// disables and deletes the unit FILES, and the janitor's ghost-unit
// sweep resets the systemd RUNTIME records (Loaded: not-found
// entries) systemd keeps after the files are gone. One list, not two
// hand-copied mirrors: a unit added to one side's copy but not the
// other left either live unit files or un-reset ghosts behind.
// Includes the first Go port's *-restart OnFailure units and both
// node-watchdog-failed spellings (ansible-installed plain name,
// spec's @-template name). Lives in this leaf package because
// subsystem trees cannot import each other (depguard
// nha-subsystem-no-cross) and both consumers already depend on the
// watchdog contract here.
var LegacyUnits = []string{
	"node-watchdog.timer",
	"node-watchdog.service",
	"node-watchdog-failed.service",
	"node-watchdog-failed@.service",
	"k0sworker-watchdog.service",
	"k0sworker-watchdog-restart.service",
	"k0scontroller-watchdog.service",
	"k0scontroller-watchdog-restart.service",
	"k0s-apiserver-wedge-probe.timer",
	"k0s-apiserver-wedge-probe.service",
	"k0s-kine-pool-probe.timer",
	"k0s-kine-pool-probe.service",
	"k0s-oomloop-probe.timer",
	"k0s-oomloop-probe.service",
	"nebula-route-guard.service",
	"api-backend-guard.timer",
	"api-backend-guard.service",
	"kine-db-probe.timer",
	"kine-db-probe.service",
	"kine-compact-guard.timer",
	"kine-compact-guard.service",
	"kine-db-maint.timer",
	"kine-db-maint.service",
}
