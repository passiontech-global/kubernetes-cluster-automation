package watchdogconf

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/fileconf"
)

func TestParseListsAndScalars(t *testing.T) {
	c, err := Parse([]byte(`
# a comment line
OVERLAY_PROBE_TARGETS="10.8.0.1 10.8.0.2"
OVERLAY_PROBE_MARKERS='10.8.1.1 10.8.1.2'
OVERLAY_SLOWPATH_MARKERS=10.8.1.2
OVERLAY_SITE_MARKERS=10.9.0.1 # inline comment
OVERLAY_SLOWPATH_RTT_MS=120
OVERLAY_EGRESS_TCP="8.8.8.8:53 1.1.1.1:443"
OVERLAY_EGRESS_RELAYS=8.8.8.8 1.1.1.1
OVERLAY_ACTIVE=nebula
DNS_FALLBACK_MAP="api.example.internal:6443=10.0.0.1,10.0.0.2 db.example.internal=10.0.0.9"
API_BACKENDS="hub1=10.0.0.1:6443 hub2=10.0.0.2:6443"
NEBULA_NET=interdc
NEBULA_PORT=45670
NEBULA_DEV=neb1
NEBULA_STATS_URL=http://127.0.0.1:9800/metrics
export WD_SIG_OVERLAY_EGRESS=off
WD_SIG_DNS_FALLBACK=on
`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.OverlayProbeTargets, []string{"10.8.0.1", "10.8.0.2"}) {
		t.Fatalf("targets=%v", c.OverlayProbeTargets)
	}
	if !reflect.DeepEqual(c.OverlayProbeMarkers, []string{"10.8.1.1", "10.8.1.2"}) {
		t.Fatalf("markers=%v", c.OverlayProbeMarkers)
	}
	if c.OverlaySlowpathRTTms != 120 {
		t.Fatalf("slowpath rtt=%v", c.OverlaySlowpathRTTms)
	}
	if c.OverlayEgressTCP["8.8.8.8"] != "53" {
		t.Fatalf("egress tcp=%v", c.OverlayEgressTCP)
	}
	if c.OverlayActive != "nebula" {
		t.Fatalf("overlay active=%q", c.OverlayActive)
	}
	if len(c.DNSFallback) != 2 {
		t.Fatalf("dns entries=%v", c.DNSFallback)
	}
	d := c.DNSFallback[0]
	if d.Name != "api.example.internal" || d.Port != "6443" ||
		!reflect.DeepEqual(d.Candidates, []string{"10.0.0.1", "10.0.0.2"}) {
		t.Fatalf("dns entry=%+v", d)
	}
	if c.DNSFallback[1].Port != "443" {
		t.Fatalf("default port=%q want 443", c.DNSFallback[1].Port)
	}
	if len(c.APIBackends) != 2 || c.APIBackends[0].Name != "hub1" ||
		c.APIBackends[0].Addr != "10.0.0.1:6443" {
		t.Fatalf("api backends=%+v", c.APIBackends)
	}
	if got := c.APIBackendIPs(); !reflect.DeepEqual(got, []string{"10.0.0.1", "10.0.0.2"}) {
		t.Fatalf("backend ips=%v", got)
	}
	if c.NebulaPort != 45670 || c.NebulaDev != "neb1" {
		t.Fatalf("nebula=%+v", c)
	}
	if c.SignalEnabled("overlay-egress") {
		t.Fatal("WD_SIG_OVERLAY_EGRESS=off did not disable")
	}
	if !c.SignalEnabled("dns-fallback") {
		t.Fatal("WD_SIG_DNS_FALLBACK=on reported disabled")
	}
	if !c.SignalEnabled("never-configured") {
		t.Fatal("unset signal reported disabled")
	}
	if c.SignalOptInEnabled("never-configured") {
		t.Fatal("unset opt-in signal reported enabled")
	}
	if c.SignalOptInEnabled("overlay-egress") {
		t.Fatal("disabled signal reported opt-in enabled")
	}
	if !c.SignalOptInEnabled("dns-fallback") {
		t.Fatal("WD_SIG_DNS_FALLBACK=on not reported opt-in enabled")
	}
	if !c.OptInActive("never-configured", true) {
		t.Fatal("unset signal with envFallback=true must be active")
	}
	if c.OptInActive("never-configured", false) {
		t.Fatal("unset signal with envFallback=false must stay off")
	}
	if c.OptInActive("overlay-egress", true) {
		t.Fatal("WD_SIG_OVERLAY_EGRESS=off must veto envFallback=true")
	}
	if !c.OptInActive("dns-fallback", false) {
		t.Fatal("WD_SIG_DNS_FALLBACK=on must enable even with envFallback=false")
	}
}

func TestParseTincFallbackKeys(t *testing.T) {
	c, err := Parse([]byte("TINC_PROBE_TARGETS=10.8.0.9\nTINC_EGRESS_RELAYS=8.8.8.8\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.OverlayProbeTargets, []string{"10.8.0.9"}) {
		t.Fatalf("fallback targets=%v", c.OverlayProbeTargets)
	}
	// Explicit OVERLAY_* wins over TINC_*.
	c, err = Parse([]byte("TINC_PROBE_TARGETS=10.8.0.9\nOVERLAY_PROBE_TARGETS=10.8.0.1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.OverlayProbeTargets, []string{"10.8.0.1"}) {
		t.Fatalf("overlay did not win=%v", c.OverlayProbeTargets)
	}
}

func TestLoadMissingFileTolerated(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "no-such.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if c == nil || len(c.OverlayProbeTargets) != 0 {
		t.Fatalf("missing file cfg=%+v", c)
	}
	// Defaults still applied on the empty config.
	if c.NebulaNet != "interdc" || c.NebulaPort != 45670 {
		t.Fatalf("defaults=%+v", c)
	}
}

func TestLoadFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "node-watchdog.conf")
	if err := os.WriteFile(p, []byte("NEBULA_PORT=9999\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.NebulaPort != 9999 {
		t.Fatalf("port=%d", c.NebulaPort)
	}
}

func TestMalformedEntriesSkipped(t *testing.T) {
	c, err := Parse([]byte(`
no-equals-sign
=novalue
DNS_FALLBACK_MAP="broken =x y"
API_BACKENDS="=10.0.0.1:6443 ok=10.0.0.2:6443"
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.DNSFallback) != 0 {
		t.Fatalf("dns=%+v", c.DNSFallback)
	}
	if len(c.APIBackends) != 1 || c.APIBackends[0].Name != "ok" {
		t.Fatalf("backends=%+v", c.APIBackends)
	}
}

func TestParseQuotedValueWithInlineComment(t *testing.T) {
	c, err := Parse([]byte(`
FOO="a b" # note
BAR='x y' # note
BAZ=plain # note
HASH=a#b
QHASH="a#b" # trailing
`))
	if err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{
		"FOO": "a b", "BAR": "x y", "BAZ": "plain", "HASH": "a#b", "QHASH": "a#b",
	}
	// Re-parse through vars path: spot-check via new key fields and
	// a parse of the raw map.
	for k, want := range vars {
		if got := fileconf.ParseShellKV("X_" + k + "=" + map[string]string{
			"FOO":   `"a b" # note`,
			"BAR":   `'x y' # note`,
			"BAZ":   `plain # note`,
			"HASH":  `a#b`,
			"QHASH": `"a#b" # trailing`,
		}[k])["X_"+k]; got != want {
			t.Fatalf("%s=%q want %q", k, got, want)
		}
	}
	_ = c
}

func TestParseControllerBlock(t *testing.T) {
	c, err := Parse([]byte(`
API_SELF="10.0.0.1:6443"
API_PEER="10.0.0.2:6443"
KINE_DB_PROBE="10.0.0.9:6432"
SIG13_AUTOFIX="enforce"
SIG13_MIN_RESTART_S="7200"
APISERVER_SOLO_CYCLES="8"
APISERVER_STALE_MIN_ERRS="15"
APISERVER_GAP_MIN="10000"
APISERVER_GAP_CYCLES="2"
APISERVER_FROZEN_CYCLES="2"
KINE_TTL_AUTOFIX="dry-run"
KINE_TTL_MIN_RESTART_S="1800"
KINE_TTL_REWEDGE_CYCLES="2"
KINE_TTL_CTL_RESTART_S="7200"
KINE_POOL_AUTOFIX="enforce"
KINE_POOL_MAX_CONNS="72"
KINE_POOL_CYCLES="3"
KINE_POOL_MIN_RESTART_S="1200"
K0S_OOMLOOP_AUTOFIX="enforce"
K0S_OOMLOOP_MIN_KILLS="3"
K0S_OOMLOOP_WINDOW_S="3600"
CCM_LEASE_LOSS_ENABLED="true"
CCM_LEASE_LOSS_WINDOW="30m"
CCM_LEASE_LOSS_MAX_FAILURES="3"
CCM_LEASE_LOSS_AUTOFIX="enforce"
API_LB_SERVERS="api_ctrl1=10.0.0.1:6443 api_lb=10.0.0.10:6443"
API_LB_SOCKET="/run/api-local-lb-admin.sock"
API_LB_BACKEND="api_local_back"
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.APISelf != "10.0.0.1:6443" || c.APIPeer != "10.0.0.2:6443" ||
		c.KineDBProbe != "10.0.0.9:6432" {
		t.Fatalf("endpoints=%+v", c)
	}
	if c.Sig13Autofix != "enforce" || c.Sig13MinRestartS != 7200 ||
		c.Sig13SoloCycles != 8 || c.Sig13StaleMinErrs != 15 ||
		c.Sig13GapMin != 10000 || c.Sig13GapCycles != 2 || c.Sig13FrozenCycles != 2 {
		t.Fatalf("sig13=%+v", c)
	}
	if c.KineTTLAutofix != "dry-run" || c.KineTTLMinRestartS != 1800 ||
		c.KineTTLRewedgeCycle != 2 || c.KineTTLCtlRestartS != 7200 {
		t.Fatalf("ttl=%+v", c)
	}
	if c.KinePoolAutofix != "enforce" || c.KinePoolMaxConns != 72 ||
		c.KinePoolCycles != 3 || c.KinePoolMinRestartS != 1200 {
		t.Fatalf("pool=%+v", c)
	}
	if c.OOMLoopAutofix != "enforce" || c.OOMLoopMinKills != 3 ||
		c.OOMLoopWindowS != 3600 {
		t.Fatalf("oom=%+v", c)
	}
	if !c.CCMLeaseLossEnabled || c.CCMLeaseLossWindow != "30m" ||
		c.CCMLeaseLossMaxFailures != 3 || c.CCMLeaseLossAutofix != "enforce" {
		t.Fatalf("ccmLeaseLoss=%+v", c)
	}
	if len(c.APILBServers) != 2 || c.APILBSocket != "/run/api-local-lb-admin.sock" ||
		c.APILBBackend != "api_local_back" {
		t.Fatalf("apilb=%+v %q %q", c.APILBServers, c.APILBSocket, c.APILBBackend)
	}
}

func TestReloaderSeesRewrites(t *testing.T) {
	p := filepath.Join(t.TempDir(), "node-watchdog.conf")
	if err := os.WriteFile(p, []byte("NEBULA_PORT=1\nAPI_BACKENDS=\"hub1=10.0.0.1:6443\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := NewReloader(p, nil)
	if got := r.Get().APIBackendIPs(); len(got) != 1 {
		t.Fatalf("initial backends=%v", got)
	}
	// hostconfig-style rewrite lands on the next Get.
	if err := os.WriteFile(p, []byte("API_BACKENDS=\"hub1=10.0.0.1:6443 hub2=10.0.0.2:6443\"\nWD_SIG_CILIUM=off\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := r.Get()
	if len(c.APIBackends) != 2 || c.SignalEnabled("cilium") {
		t.Fatalf("rewrite not picked up: %+v", c)
	}
	// A missing file reverts to the all-defaults config (shell
	// `source` parity: absent file = defaults).
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if got := r.Get().APIBackends; len(got) != 0 {
		t.Fatalf("missing file backends=%v want empty defaults", got)
	}
}

// ${A:-B} falls back on UNSET-OR-EMPTY — an explicitly empty
// primary does NOT win over a non-empty fallback.
func TestPickFallsBackOnEmptyPrimary(t *testing.T) {
	c, err := Parse([]byte("OVERLAY_PROBE_TARGETS=\nTINC_PROBE_TARGETS=10.8.0.9\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.OverlayProbeTargets, []string{"10.8.0.9"}) {
		t.Fatalf("empty-primary targets=%v want TINC fallback", c.OverlayProbeTargets)
	}
	// Quoted empty behaves the same.
	c, err = Parse([]byte("OVERLAY_PROBE_TARGETS=\"\"\nTINC_PROBE_TARGETS=10.8.0.9\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.OverlayProbeTargets, []string{"10.8.0.9"}) {
		t.Fatalf("quoted-empty-primary targets=%v", c.OverlayProbeTargets)
	}
	// And a non-empty primary still wins.
	c, err = Parse([]byte("OVERLAY_PROBE_TARGETS=10.8.0.1\nTINC_PROBE_TARGETS=10.8.0.9\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.OverlayProbeTargets, []string{"10.8.0.1"}) {
		t.Fatalf("primary=%v", c.OverlayProbeTargets)
	}
}

// Bash quote removal happens per word: KEY="a"#tail → `a#tail`
// (mid-word '#' is literal), not the raw `"a"#tail`.
func TestParseQuotedThenHashTail(t *testing.T) {
	vars := fileconf.ParseShellKV("A=\"a\"#comment\nB=\"a\" # comment\nC=x'y'z\nD=''#x\n")
	for k, want := range map[string]string{
		"A": "a#comment", // '#' glued to the closing quote is literal
		"B": "a",         // '#' after whitespace opens the comment
		"C": "xyz",       // mid-word quote removal
		"D": "#x",        // empty quoted word + glued '#'
	} {
		if vars[k] != want {
			t.Fatalf("%s=%q want %q", k, vars[k], want)
		}
	}
}

// Bare "ip:port" entries (no '=') take the addr as the name too —
// API_BACKENDS on workers is sometimes written without haproxy
// names; empty-name and empty-addr halves are skipped.
func TestParseAPIBackendsBareAndMalformed(t *testing.T) {
	c, err := Parse([]byte(`API_BACKENDS="10.0.0.9:6443 hub3= name=  =10.0.0.4:6443 ok=10.0.0.5:6443"`))
	if err != nil {
		t.Fatal(err)
	}
	want := []APIBackend{
		{Name: "10.0.0.9:6443", Addr: "10.0.0.9:6443"},
		{Name: "ok", Addr: "10.0.0.5:6443"},
	}
	if !reflect.DeepEqual(c.APIBackends, want) {
		t.Fatalf("backends=%+v want %+v", c.APIBackends, want)
	}
}

// Normalize applies the shell defaults to a literally-constructed
// Config — wiring/tests that skip Parse get the same baseline —
// while explicit values (including deliberate non-positive→default
// resets only where the field is unset/<=0) survive.
func TestNormalizeFillsDefaults(t *testing.T) {
	c := &Config{}
	c.Normalize()
	if c.OverlaySlowpathRTTms != 100 || c.OverlaySiteedgeRTTms != 50 ||
		c.OverlayProbeCount != 3 || c.OverlayProbeWait != 4 ||
		c.OverlayEgressTable != 100 || c.OverlayActive != "tinc" ||
		c.NebulaNet != "interdc" || c.NebulaDev != "neb1" ||
		c.NebulaPort != 45670 || c.NebulaDegradedConsec != 2 ||
		c.TincNet != "interdc" {
		t.Fatalf("zero Config normalized to %+v", c)
	}

	// Explicit values survive — Normalize only fills unset/zero.
	c = &Config{NebulaPort: 1, OverlayActive: "nebula", NebulaNet: "custom"}
	c.Normalize()
	if c.NebulaPort != 1 || c.OverlayActive != "nebula" || c.NebulaNet != "custom" {
		t.Fatalf("set values clobbered: %+v", c)
	}

	// Non-positive numerics and empty strings reset to defaults.
	c = &Config{NebulaPort: -5, OverlayProbeCount: 0, OverlayActive: ""}
	c.Normalize()
	if c.NebulaPort != 45670 || c.OverlayProbeCount != 3 || c.OverlayActive != "tinc" {
		t.Fatalf("non-positive/empty not reset: %+v", c)
	}
}

// Bare/bracketed IPv6 backends must keep their full host part —
// a bare "::1" used to last-colon-chop to ":".
func TestAPIBackendIPsIPv6(t *testing.T) {
	c := &Config{APIBackends: []APIBackend{
		{Name: "b1", Addr: "::1"},
		{Name: "b2", Addr: "[::1]:6443"},
		{Name: "b3", Addr: "[fe80::1]"},
		{Name: "b4", Addr: "10.0.0.1:6443"},
		{Name: "b5", Addr: "10.0.0.2"},
	}}
	want := []string{"::1", "::1", "fe80::1", "10.0.0.1", "10.0.0.2"}
	if got := c.APIBackendIPs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("ips=%v want %v", got, want)
	}
}

// APIBackendIPs host extraction, remaining shapes: hostname:port via
// SplitHostPort, and the last-colon chop for an addr BOTH parsers
// reject (a malformed multi-colon entry still yields its head).
func TestAPIBackendIPsHostShapes(t *testing.T) {
	c := &Config{APIBackends: []APIBackend{
		{Name: "b1", Addr: "hub1:6443"},
		{Name: "b2", Addr: "10.0.0.1:6443:9090"},
	}}
	want := []string{"hub1", "10.0.0.1:6443"}
	if got := c.APIBackendIPs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("ips=%v want %v", got, want)
	}
}

func TestParseAPIProberTLSServerName(t *testing.T) {
	c, err := Parse([]byte(`
API_BACKENDS="kmc1=103.186.100.157:443 kmc2=103.186.100.158:443"
API_PROBER_TLS_SERVER_NAME="k8s-nonprod.passiontech.dev"
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.APIProberTLSServerName != "k8s-nonprod.passiontech.dev" {
		t.Fatalf("APIProberTLSServerName=%q want k8s-nonprod.passiontech.dev", c.APIProberTLSServerName)
	}
}

func TestParseNetlinkCanaryToggles(t *testing.T) {
	var nilCfg *Config
	if nilCfg.NetlinkRouteGuardActive(false) || !nilCfg.NetlinkRouteGuardActive(true) {
		t.Fatal("nil Config NetlinkRouteGuardActive did not reflect envFallback")
	}
	if nilCfg.NetlinkConntrackActive(false) || !nilCfg.NetlinkConntrackActive(true) {
		t.Fatal("nil Config NetlinkConntrackActive did not reflect envFallback")
	}

	cOn, err := Parse([]byte("WD_NETLINK_ROUTEGUARD=on\nWD_NETLINK_CONNTRACK=true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cOn.NetlinkRouteGuardActive(false) {
		t.Fatal("WD_NETLINK_ROUTEGUARD=on did not enable")
	}
	if !cOn.NetlinkConntrackActive(false) {
		t.Fatal("WD_NETLINK_CONNTRACK=true did not enable")
	}

	cOff, err := Parse([]byte("WD_NETLINK_ROUTEGUARD=off\nWD_NETLINK_CONNTRACK=0\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cOff.NetlinkRouteGuardActive(true) {
		t.Fatal("WD_NETLINK_ROUTEGUARD=off did not veto envFallback=true")
	}
	if cOff.NetlinkConntrackActive(true) {
		t.Fatal("WD_NETLINK_CONNTRACK=0 did not veto envFallback=true")
	}

	cUnset, err := Parse([]byte(""))
	if err != nil {
		t.Fatal(err)
	}
	if cUnset.NetlinkRouteGuardActive(false) || !cUnset.NetlinkRouteGuardActive(true) {
		t.Fatal("unset WD_NETLINK_ROUTEGUARD did not preserve envFallback")
	}
	if cUnset.NetlinkConntrackActive(false) || !cUnset.NetlinkConntrackActive(true) {
		t.Fatal("unset WD_NETLINK_CONNTRACK did not preserve envFallback")
	}
}
