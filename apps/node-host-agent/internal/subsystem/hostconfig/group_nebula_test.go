// group_nebula_test.go — nebula mesh converge: restart-vs-
// reload decision, hairpin route prune, version-pin install,
// routing var charset gating, and the disable-path cleanup.
package hostconfig

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

// ---------- hub hairpin route prune ----------

func TestHairpinPruneOnlyOnLighthouse(t *testing.T) {
	vars := writeVarsDir(t, "")
	// node-a (hub, site s1): only cross-site target is node-b 10.0.2.20;
	// route get says it resolves via node-c's public IP => prune.
	sr := newScripted(map[string]string{
		"ip -o route get 10.0.2.20 mark 0x1000": "10.0.2.20 via 10.0.1.30 dev eth0 src 10.0.1.10 mark 0x1000",
	}, nil)
	r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-a")
	if !c.t.AmLighthouse {
		t.Fatal("node-a should be a lighthouse")
	}
	c.nebulaRouting()
	if len(sr.CallsMatching("ip -o route get 10.0.2.20 mark 0x1000")) == 0 {
		t.Fatal("route get not issued for target")
	}
	if len(sr.CallsMatching("ip route del 10.0.2.20/32 table main")) == 0 {
		t.Fatalf("hairpin route not pruned: %v", sr.CallsMatching("route del"))
	}

	// non-lighthouse node: no hairpin probing at all
	sr2 := newScripted(nil, nil)
	r2, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c2 := loadCyc(t, r2, vars, "node-b")
	c2.nebulaRouting()
	if len(sr2.CallsMatching("route get")) > 0 {
		t.Fatalf("hairpin probe ran on non-lighthouse: %v", sr2.CallsMatching("route get"))
	}
}

// ---------- nebula restart-vs-reload decision ----------

func TestNebulaNeedsRestartDecision(t *testing.T) {
	c := &cyc{}
	base := `pki:
  ca: /etc/nebula/interdc/ca.crt
  cert: /etc/nebula/interdc/host.crt
  key: /etc/nebula/interdc/host.key
static_host_map:
  "172.29.0.10": ["10.0.1.10:4242"]
lighthouse:
  am_lighthouse: false
  hosts: ["172.29.0.10"]
tun:
  dev: neb1
  mtu: 1300
  unsafe_routes:
    - route: 10.99.0.0/24
      via: 172.29.0.10
listen:
  host: 0.0.0.0
  port: 45670
firewall:
  outbound:
    - port: any
      proto: any
      host: any
`
	rep := func(old, new string) string {
		return strings.Replace(base, old, new, 1)
	}
	for _, tc := range []struct {
		name string
		old  string
		new  string
		want bool
	}{
		{"identical", base, base, false},
		// SIGHUP-reloadable surfaces — reload only.
		{"firewall rule change", base,
			rep("- port: any\n      proto: any\n      host: any", "- port: 443\n      proto: tcp\n      host: any"), false},
		{"lighthouse.hosts change", base,
			rep(`hosts: ["172.29.0.10"]`, `hosts: ["172.29.0.10", "172.29.0.20"]`), false},
		{"tun.unsafe_routes change", base,
			rep("route: 10.99.0.0/24", "route: 10.98.0.0/24"), false},
		{"top-level key reorder",
			`firewall:
  outbound:
    - port: any
      proto: any
      host: any
` + base[:strings.Index(base, "firewall:")], base, false},
		{"nested non-reloadable key reorder and numeric formatting",
			`pki:
  key: /etc/nebula/interdc/host.key
  cert: /etc/nebula/interdc/host.crt
  ca: /etc/nebula/interdc/ca.crt
static_host_map:
  "172.29.0.10": ["10.0.1.10:4242"]
lighthouse:
  hosts: ["172.29.0.10"]
  am_lighthouse: false
tun:
  mtu: 1300
  dev: neb1
  unsafe_routes:
    - via: 172.29.0.10
      route: 10.99.0.0/24
listen:
  port: 45670
  host: 0.0.0.0
firewall:
  outbound:
    - port: any
      proto: any
      host: any
`, base, false},
		// Non-reloadable surfaces — full restart.
		{"tun.mtu change", base, rep("mtu: 1300", "mtu: 1400"), true},
		{"tun empty vs absent", strings.Replace(base, "  dev: neb1\n  mtu: 1300\n", "", 1),
			strings.Replace(base, "tun:\n  dev: neb1\n  mtu: 1300\n  unsafe_routes:\n    - route: 10.99.0.0/24\n      via: 172.29.0.10\n", "", 1), false},
		{"tun non-reloadable key removed", base, strings.Replace(base, "  mtu: 1300\n", "", 1), true},
		{"tun.dev change", base, rep("dev: neb1", "dev: neb2"), true},
		{"listen.port change", base, rep("port: 45670", "port: 45671"), true},
		{"static_host_map change", base, rep("10.0.1.10:4242", "10.0.1.11:4242"), true},
		{"pki path change", base, rep("interdc/host.key", "interdc/host2.key"), true},
		{"am_lighthouse flip", base, rep("am_lighthouse: false", "am_lighthouse: true"), true},
		{"unparseable new config", base, "{", true},
		{"unparseable old config", "{", base, true},
		{"empty old config (first install)", "", base, true},
	} {
		if got := c.nebulaNeedsRestart([]byte(tc.old), []byte(tc.new)); got != tc.want {
			t.Errorf("%s: needsRestart=%v want %v", tc.name, got, tc.want)
		}
	}
}

// nebulaConvergeFixture seeds the vars/certs/hostRoot a groupNebula
// test needs: node-b's signed cert material in NebulaCertsDir, an
// empty HostRoot with /usr/local/bin present (untarInstall does not
// create parents), and a fresh DownloadDir.
func nebulaConvergeFixture(t *testing.T) (vars, certs, hostRoot, dl string) {
	t.Helper()
	vars = writeVarsDir(t, "")
	certs = t.TempDir()
	for name, content := range map[string]string{
		"nebula-ca.crt": "-----BEGIN NEBULA CA-----\nfake\n",
		"nebula-b.crt":  "-----BEGIN NEBULA CERT-----\nfake\n",
	} {
		if err := os.WriteFile(filepath.Join(certs, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	hostRoot = t.TempDir()
	if err := os.MkdirAll(filepath.Join(hostRoot, "usr/local/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	plantTunDevice(t, hostRoot)
	return vars, certs, hostRoot, t.TempDir()
}

// TestNebulaBinarySwapRestartsService — a version-pin binary install
// must restart nebula@interdc even when cert+config are unchanged:
// SIGHUP reloads config inside the OLD image; only exec picks up the
// new binary. Phase A seeds host state with the probe reporting the
// pin; phase B flips the probe stale and serves a tarball — the
// restart must come from binChanged alone.
func TestNebulaBinarySwapRestartsService(t *testing.T) {
	url, sum := tarballServer(t, map[string]string{
		"nebula":      "#!/bin/sh\n# fake nebula\n",
		"nebula-cert": "#!/bin/sh\n# fake nebula-cert\n",
	})
	vars, certs, hostRoot, dl := nebulaConvergeFixture(t)
	dp := filepath.Join(vars, "defaults.yaml")
	db, err := os.ReadFile(dp)
	if err != nil {
		t.Fatal(err)
	}
	db = append(db, []byte(fmt.Sprintf(`
interdc_nebula_tgz_url: "%s"
interdc_nebula_tgz_sha256: "%s"
interdc_nebula_tgz_file: "nebula.tgz"
`, url, sum))...)
	if err := os.WriteFile(dp, db, 0o644); err != nil {
		t.Fatal(err)
	}

	// Phase A — steady state: probe reports the pin so nothing
	// installs; certs/config/unit land so phase B sees zero drift.
	srA := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
	}, nil)
	rA, err := New(Config{NodeName: "node-b", HostRoot: hostRoot,
		VarsDir: vars, NebulaCertsDir: certs, Runner: srA, DownloadDir: dl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cA := loadCyc(t, rA, vars, "node-b")
	cA.groupNebula()
	if !hostExists(rA, "/etc/nebula/interdc/config.yaml") {
		t.Fatal("phase A did not seed the nebula config")
	}
	if entries, _ := os.ReadDir(dl); len(entries) > 0 {
		t.Fatal("phase A downloaded despite the pin matching")
	}

	// Phase B — on-disk binary now mismatches the pin: install runs
	// while cert+config stay byte-identical and the daemon is active.
	srB := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.10.0",
		"is-active nebula@interdc":       "active",
	}, nil)
	rB, err := New(Config{NodeName: "node-b", HostRoot: hostRoot,
		VarsDir: vars, NebulaCertsDir: certs, Runner: srB, DownloadDir: dl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cB := loadCyc(t, rB, vars, "node-b")
	cB.groupNebula()
	if !hostExists(rB, "/usr/local/bin/nebula") {
		t.Fatal("nebula binary not installed under HostRoot")
	}
	if len(srB.CallsMatching("systemctl restart nebula@interdc.service")) == 0 {
		t.Fatalf("binary swap did not restart nebula@interdc: %v", srB.Calls())
	}
	if len(srB.CallsMatching("reload nebula@interdc.service")) > 0 {
		t.Fatal("binary swap took the SIGHUP reload path — old image keeps running")
	}
}

// TestNebulaSkewedBinaryRestartsService — the production incident
// shape (nebula 1.11.2 → 1.12.0): the on-disk binary already carries
// the pin — installed by a converge that never restarted the unit —
// while the daemon still runs the old image. No install runs this
// cycle, so the restart must come from the mtime-vs-active-since
// skew probe alone.
func TestNebulaSkewedBinaryRestartsService(t *testing.T) {
	vars, certs, hostRoot, dl := nebulaConvergeFixture(t)
	// The "already installed" binary: present before any converge,
	// mtime = now → newer than any plausible active-since.
	if err := os.WriteFile(filepath.Join(hostRoot, "usr/local/bin/nebula"),
		[]byte("#!/bin/sh\n# fake nebula 1.11.2\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Phase A — steady state: probe reports the pin, certs/config
	// land so phase B sees zero content drift.
	srA := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
	}, nil)
	rA, err := New(Config{NodeName: "node-b", HostRoot: hostRoot,
		VarsDir: vars, NebulaCertsDir: certs, Runner: srA, DownloadDir: dl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cA := loadCyc(t, rA, vars, "node-b")
	cA.groupNebula()
	if !hostExists(rA, "/etc/nebula/interdc/config.yaml") {
		t.Fatal("phase A did not seed the nebula config")
	}

	// Phase B — probe still reports the pin (NO install), daemon
	// active since ~boot → skew detected → restart, not reload.
	srB := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
		"is-active nebula@interdc":       "active",
		"ActiveEnterTimestampMonotonic":  "1000000\n",
	}, nil)
	rB, err := New(Config{NodeName: "node-b", HostRoot: hostRoot,
		VarsDir: vars, NebulaCertsDir: certs, Runner: srB, DownloadDir: dl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cB := loadCyc(t, rB, vars, "node-b")
	cB.groupNebula()
	if len(srB.CallsMatching("systemctl restart nebula@interdc.service")) == 0 {
		t.Fatalf("skewed binary did not restart nebula@interdc: %v", srB.Calls())
	}
	if len(srB.CallsMatching("reload nebula@interdc.service")) > 0 {
		t.Fatal("skewed binary took the SIGHUP reload path — old image keeps running")
	}
	if entries, _ := os.ReadDir(dl); len(entries) > 0 {
		t.Fatal("phase B downloaded despite the pin matching")
	}
	if got := hostRead(t, rB, "/usr/local/bin/nebula"); !strings.Contains(got, "fake nebula 1.11.2") {
		t.Fatal("phase B reinstalled over the pinned binary")
	}
}

// TestNebulaEmptyVersionPinSkips — an empty version pin is "not
// pinned": log+skip, never a vacuous version match, never download("").
func TestNebulaEmptyVersionPinSkips(t *testing.T) {
	vars := writeVarsDir(t, "interdc_nebula_version: \"\"\n")
	sr := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "nebula version 9.9.9",
	}, nil)
	dl := t.TempDir()
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr, DownloadDir: dl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	c.nebulaInstallBinary()
	if c.errs == 0 {
		t.Fatal("unpinned nebula install not counted")
	}
	if len(sr.CallsMatching("nebula -version")) > 0 {
		t.Fatal("version probe ran on an empty pin")
	}
	if entries, _ := os.ReadDir(dl); len(entries) > 0 {
		t.Fatal("download attempted without a version pin")
	}
}

// TestNebulaRoutingRefusesBadVar — a var carrying shell metachars
// must abort the routing converge before any sh -c is built.
func TestNebulaRoutingRefusesBadVar(t *testing.T) {
	vars := writeVarsDir(t, `interdc_marker_base: "172.29.0;rm -rf /"`)
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	c.nebulaRouting()
	if c.errs == 0 {
		t.Fatal("injected var not counted")
	}
	if len(sr.CallsMatching("sh -c")) > 0 {
		t.Fatalf("shell ran with injected marker_base: %v", sr.CallsMatching("sh -c"))
	}
}

// ---------- required-slot empty values ----------

// TestNebulaRoutingEmptyRequiredIPCounted — node-b has no ip, so the
// REQUIRED pub/marker slots resolve "". Empty cannot inject, but it
// emits `src <blank>`/`snat to <blank>` that only fail inside sh -c
// at Debug level — the *Req gates must count it instead.
func TestNebulaRoutingEmptyRequiredIPCounted(t *testing.T) {
	vars := writeVarsDir(t, "")
	if err := os.WriteFile(filepath.Join(vars, "interdc_nodes.yaml"), []byte(`node-a:
  name: a
  ip: 10.0.1.10
  site: s1
  hub: true
node-b:
  name: b
  site: s2
`), 0o644); err != nil {
		t.Fatal(err)
	}
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	c.nebulaRouting()
	if c.errs == 0 {
		t.Fatal("empty required ip not counted")
	}
	if len(sr.CallsMatching("sh -c")) > 0 {
		t.Fatalf("shell ran with an empty required ip: %v", sr.CallsMatching("sh -c"))
	}
}

// ---------- groupNebula disable path ----------

// TestNebulaDisableRunsUnconditionalCleanup — a charset-refused var
// must only skip the INTERPOLATED sweep; the non-interpolated
// systemctl disable cleanup still runs.
func TestNebulaDisableRunsUnconditionalCleanup(t *testing.T) {
	vars := writeVarsDir(t, "interdc_nebula_enabled: false\ninterdc_marker_base: \"172.29.0;rm -rf /\"\n")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	c.groupNebula()
	if len(sr.CallsMatching("systemctl disable --now nebula@interdc.service")) == 0 {
		t.Fatal("nebula unit not disabled on the gate-refused path")
	}
	if len(sr.CallsMatching("systemctl disable --now nebula-route-guard.service")) == 0 {
		t.Fatal("route-guard not disabled on the gate-refused path")
	}
	if len(sr.CallsMatching("sh -c")) > 0 {
		t.Fatalf("interpolated sweep ran with a refused var: %v", sr.CallsMatching("sh -c"))
	}
	if c.errs == 0 {
		t.Fatal("refused marker_base not counted")
	}
}

// ---------- nebula.yaml render ----------

// TestNebulaConfigRendersSharedCtx — nebulaConfig renders
// nebula.yaml.j2 through the shared tplCtx: the mesh identity (pki
// paths, static_host_map underlay of the lighthouse, listen port/dev,
// stats listener, lighthouse role) must come out of the vars for hub
// and spoke alike.
func TestNebulaConfigRendersSharedCtx(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-a")
	b, err := c.nebulaConfig()
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	cfg := string(b)
	for _, want := range []string{
		"ca: /etc/nebula/interdc/ca.crt",
		// node-a is the hub → am lighthouse, own marker+underlay in
		// static_host_map (marker = base + last octet of 10.0.1.10).
		"am_lighthouse: True",
		`"172.29.0.10": ["10.0.1.10:45670"]`,
		"port: 45670",
		"dev: neb1",
		"tx_queue: 4096",
		"listen: 127.0.0.1:9800",
	} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("hub config missing %q:\n%s", want, cfg)
		}
	}

	// override interdc_nebula_tx_queue via defaults/cluster vars.
	varsCustom := writeVarsDir(t, "")
	patchVarsFile(t, varsCustom, "cluster.yaml", "interdc_nebula_tx_queue: 8192\n")
	rCustom, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: varsCustom, NebulaCertsDir: t.TempDir(), Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cCustom := loadCyc(t, rCustom, varsCustom, "node-a")
	bCustom, err := cCustom.nebulaConfig()
	if err != nil {
		t.Fatalf("render custom tx_queue: %v", err)
	}
	if !strings.Contains(string(bCustom), "tx_queue: 8192") {
		t.Fatalf("custom tx_queue override not rendered:\n%s", string(bCustom))
	}

	// spoke: am_lighthouse flips and the hub marker lands in hosts.
	r2, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c2 := loadCyc(t, r2, vars, "node-b")
	b2, err := c2.nebulaConfig()
	if err != nil {
		t.Fatalf("render node-b: %v", err)
	}
	cfg2 := string(b2)
	if !strings.Contains(cfg2, "am_lighthouse: False") {
		t.Fatalf("spoke config must not be a lighthouse:\n%s", cfg2)
	}
	if !strings.Contains(cfg2, `- "172.29.0.10"`) {
		t.Fatalf("spoke hosts missing the hub marker:\n%s", cfg2)
	}
}

// TestNebulaConfigRelayBlock — the relay: section renders from the
// derived topology: am_relay flag on relay nodes, relay.relays as
// marker VPN IPs on spokes, empty list otherwise.
func TestNebulaConfigRelayBlock(t *testing.T) {
	vars := writeVarsDir(t, "")
	patchVarsFile(t, vars, "interdc_nodes.yaml", `node-a:
  name: a
  ip: 10.0.1.10
  site: s1
  hub: true
node-b:
  name: b
  ip: 10.0.2.20
  site: s2
  nebula_relays: [c]
node-c:
  name: c
  ip: 10.0.1.30
  site: s1
  nebula_am_relay: true
`)
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	b, err := c.nebulaConfig()
	if err != nil {
		t.Fatalf("render node-b: %v", err)
	}
	cfg := string(b)
	if !strings.Contains(cfg, "am_relay: False") {
		t.Fatalf("spoke must not be am_relay:\n%s", cfg)
	}
	// node-c marker = 172.29.0.30 — the quoted list item appears ONLY
	// in relay.relays (lighthouse hosts list node-a's .10; unsafe
	// routes emit `via: 172.29.0.30` unquoted).
	if !strings.Contains(cfg, `- "172.29.0.30"`) {
		t.Fatalf("spoke relays missing node-c marker:\n%s", cfg)
	}

	r2, err := New(Config{NodeName: "node-c", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c2 := loadCyc(t, r2, vars, "node-c")
	b2, err := c2.nebulaConfig()
	if err != nil {
		t.Fatalf("render node-c: %v", err)
	}
	cfg2 := string(b2)
	if !strings.Contains(cfg2, "am_relay: True") {
		t.Fatalf("relay node missing am_relay:\n%s", cfg2)
	}
	if !strings.Contains(cfg2, "relays: []") {
		t.Fatalf("relay node must render empty relays:\n%s", cfg2)
	}

	// node-a carries no relay fields → no relay: block at all, so
	// clusters not using the feature see zero config diff (and zero
	// nebula restarts) when the agent rolls out.
	r3, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c3 := loadCyc(t, r3, vars, "node-a")
	b3, err := c3.nebulaConfig()
	if err != nil {
		t.Fatalf("render node-a: %v", err)
	}
	if strings.Contains(string(b3), "am_relay") {
		t.Fatalf("plain node must not render a relay block:\n%s", b3)
	}
}

// nebulaExtraFixture — certs + empty host root + fresh download dir,
// with the tgz pins pointed at the served tarball.
func nebulaExtraFixture(t *testing.T, members map[string]string) (vars, certs, hostRoot, dl string) {
	t.Helper()
	vars = writeVarsDir(t, "")
	certs = t.TempDir()
	for name, content := range map[string]string{
		"nebula-ca.crt": "-----BEGIN NEBULA CA-----\nfake\n",
		"nebula-b.crt":  "-----BEGIN NEBULA CERT-----\nfake\n",
	} {
		if err := os.WriteFile(filepath.Join(certs, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	hostRoot = t.TempDir()
	if err := os.MkdirAll(filepath.Join(hostRoot, "usr/local/bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	plantTunDevice(t, hostRoot)
	dl = t.TempDir()
	url, sum := tarballServer(t, members)
	dp := filepath.Join(vars, "defaults.yaml")
	db, err := os.ReadFile(dp)
	if err != nil {
		t.Fatal(err)
	}
	db = append(db, []byte(fmt.Sprintf(`
interdc_nebula_tgz_url: "%s"
interdc_nebula_tgz_sha256: "%s"
interdc_nebula_tgz_file: "nebula.tgz"
`, url, sum))...)
	if err := os.WriteFile(dp, db, 0o644); err != nil {
		t.Fatal(err)
	}
	return vars, certs, hostRoot, dl
}

// TestNebulaKeygenFailureCounts — a fresh node without host.key: the
// keygen exec failing must count (nebula cannot start keyless) while
// the rest of the converge still lands.
func TestNebulaKeygenFailureCounts(t *testing.T) {
	vars, certs, hostRoot, dl := nebulaExtraFixture(t, map[string]string{"nebula": "#!/bin/sh\n"})
	sr := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
	}, nil)
	sr.FailOn("nebula-cert keygen", nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: hostRoot,
		VarsDir: vars, NebulaCertsDir: certs, Runner: sr, DownloadDir: dl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	c.groupNebula()
	if c.errs == 0 {
		t.Fatal("failed nebula-cert keygen did not count a cycle error")
	}
	if !hostExists(r, "/etc/nebula/interdc/config.yaml") {
		t.Fatal("config not rendered despite the keygen failure")
	}
}

// TestNebulaCertUnreadableFallsBackToVars — an unreadable cert in the
// certs mount must not shadow the VarsDir fallback (the warn is
// best-effort; the signed cert still lands).
func TestNebulaCertUnreadableFallsBackToVars(t *testing.T) {
	vars, certs, hostRoot, dl := nebulaExtraFixture(t, map[string]string{"nebula": "#!/bin/sh\n"})
	// Make the certs-mount copy unreadable (owner loses read).
	if err := os.Chmod(filepath.Join(certs, "nebula-b.crt"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(certs, "nebula-b.crt"), 0o644) })
	// VarsDir carries the same cert — the CM-mount fallback source.
	if err := os.WriteFile(filepath.Join(vars, "nebula-b.crt"),
		[]byte("-----BEGIN NEBULA CERT-----\nfrom-vars\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sr := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
	}, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: hostRoot,
		VarsDir: vars, NebulaCertsDir: certs, Runner: sr, DownloadDir: dl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	c.groupNebula()
	if got := hostRead(t, r, "/etc/nebula/interdc/host.crt"); !strings.Contains(got, "from-vars") {
		t.Fatalf("host.crt not sourced from the VarsDir fallback:\n%s", got)
	}
	if c.errs != 0 {
		t.Fatalf("cert fallback counted errors: %d", c.errs)
	}
}

// TestNebulaTestFailureAbortsStart — `nebula -test` failing must
// abort before ensureService: no enable/start reaches systemctl.
func TestNebulaTestFailureAbortsStart(t *testing.T) {
	vars, certs, hostRoot, dl := nebulaExtraFixture(t, map[string]string{"nebula": "#!/bin/sh\n"})
	sr := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
	}, nil)
	sr.FailOn("nebula -config", nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: hostRoot,
		VarsDir: vars, NebulaCertsDir: certs, Runner: sr, DownloadDir: dl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	c.groupNebula()
	if c.errs == 0 {
		t.Fatal("nebula -test failure did not count a cycle error")
	}
	for _, call := range sr.Calls() {
		if strings.Contains(call, "systemctl enable nebula@interdc") ||
			strings.Contains(call, "systemctl start nebula@interdc") {
			t.Fatalf("nebula started despite -test failure: %v", call)
		}
	}
}

type nebulaTestProbeRunner struct {
	*testutil.FakeRunner
	hostRoot       string
	sawTmpConfig   bool
	tmpConfigBytes []byte
}

func (n *nebulaTestProbeRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	if name == "nebula" && len(args) >= 3 && args[0] == "-config" && args[2] == "-test" {
		if !strings.HasSuffix(args[1], "/config.yaml") {
			n.sawTmpConfig = true
			n.tmpConfigBytes, _ = os.ReadFile(filepath.Join(n.hostRoot, args[1]))
		}
	}
	return n.FakeRunner.Run(ctx, name, args...)
}

// TestNebulaTestFailurePreservesLiveConfigAndCleansTemp verifies that
// `nebula -test` runs against a temp config file BEFORE touching live
// config.yaml, preserves the pre-existing config on failure, and removes
// the temp file afterwards.
func TestNebulaTestFailurePreservesLiveConfigAndCleansTemp(t *testing.T) {
	vars, certs, hostRoot, dl := nebulaExtraFixture(t, map[string]string{"nebula": "#!/bin/sh\n"})
	sr := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
	}, nil)
	sr.FailOn("nebula -config", nil)
	probe := &nebulaTestProbeRunner{FakeRunner: sr, hostRoot: hostRoot}
	r, err := New(Config{NodeName: "node-b", HostRoot: hostRoot,
		VarsDir: vars, NebulaCertsDir: certs, Runner: probe, DownloadDir: dl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	const priorLive = "# previous working nebula config\npki: {}\n"
	hostWrite(t, r, "/etc/nebula/interdc/config.yaml", priorLive)

	c := loadCyc(t, r, vars, "node-b")
	c.groupNebula()
	if c.errs == 0 {
		t.Fatal("nebula -test failure did not count a cycle error")
	}
	if !probe.sawTmpConfig || !strings.Contains(string(probe.tmpConfigBytes), "static_host_map:") {
		t.Fatalf("nebula -test did not validate rendered temp config (saw=%v len=%d)",
			probe.sawTmpConfig, len(probe.tmpConfigBytes))
	}
	if got := hostRead(t, r, "/etc/nebula/interdc/config.yaml"); got != priorLive {
		t.Fatalf("live config.yaml was overwritten despite -test failure:\ngot:\n%s", got)
	}
	entries, err := os.ReadDir(r.hp("/etc/nebula/interdc"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), ".config.yaml.tmp-") {
			t.Fatalf("temp config file lingered after -test failure: %s", ent.Name())
		}
	}
	for _, call := range sr.Calls() {
		if strings.Contains(call, "systemctl enable nebula@interdc") ||
			strings.Contains(call, "systemctl start nebula@interdc") ||
			strings.Contains(call, "systemctl restart nebula@interdc") {
			t.Fatalf("service touched despite -test failure: %v", call)
		}
	}
}

type fakeNebulaNetlinkState struct {
	rules       []netlinkx.Rule
	added       []netlinkx.Rule
	deleted     []netlinkx.Rule
	flushed     []int
	hostDel     []string
	defaultAdds []string
	ops         []string // ordered log: "add:1499", "add:1500", "del:1500", "del:1499", ...
}

func newFakeNebulaNetlink(seedRules ...netlinkx.Rule) (*NebulaNetlink, *fakeNebulaNetlinkState) {
	st := &fakeNebulaNetlinkState{rules: append([]netlinkx.Rule(nil), seedRules...)}
	nl := &NebulaNetlink{
		LinkExists: func(string) (bool, error) { return true, nil },
		Rules: func() ([]netlinkx.Rule, error) {
			return append([]netlinkx.Rule(nil), st.rules...), nil
		},
		RuleAdd: func(ru netlinkx.Rule) error {
			st.added = append(st.added, ru)
			st.ops = append(st.ops, fmt.Sprintf("add:%d", ru.Priority))
			return nil
		},
		RuleDel: func(ru netlinkx.Rule) error {
			st.deleted = append(st.deleted, ru)
			st.ops = append(st.ops, fmt.Sprintf("del:%d", ru.Priority))
			return nil
		},
		RouteDelHost: func(dst net.IP, table int) error {
			st.hostDel = append(st.hostDel, fmt.Sprintf("%s:%d", dst, table))
			return nil
		},
		RouteReplaceDefault: func(dev string, src net.IP, table int) error {
			st.defaultAdds = append(st.defaultAdds, fmt.Sprintf("%s:%s:%d", dev, src, table))
			return nil
		},
		RouteFlushTable: func(table int) error {
			st.flushed = append(st.flushed, table)
			return nil
		},
		RouteTablesForDev: func(string) ([]int, error) { return nil, nil },
	}
	return nl, st
}

// TestNebulaDisableValidMarkerSweeps — disabled nebula on a node with
// a well-formed marker base still runs the interpolated ip-rule/nft
// sweep after the unconditional systemctl cleanup.
func TestNebulaDisableValidMarkerSweeps(t *testing.T) {
	vars := writeVarsDir(t, "interdc_nebula_enabled: false\n")
	sr := newScripted(nil, nil)
	seed := newIPv4Rule(1500, 100)
	seed.Dst = parseIPv4Net("10.0.1.10")
	nl, st := newFakeNebulaNetlink(seed)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr, NebulaNetlink: nl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	c.groupNebula()
	if len(sr.CallsMatching("systemctl disable --now nebula-route-guard.service")) == 0 ||
		len(sr.CallsMatching("nft delete table ip nebnat")) == 0 {
		t.Fatalf("disabled sweep missing systemctl/nft cleanup: %v", sr.Calls())
	}
	var del1500, del1490 bool
	for _, ru := range st.deleted {
		if ru.Priority == 1500 && ru.Table == 100 {
			del1500 = true
		}
		if ru.Priority == 1490 && ru.Table == 101 && ru.Dst != nil && ru.Dst.String() == "172.29.0.0/24" {
			del1490 = true
		}
	}
	if !del1500 || !del1490 {
		t.Fatalf("missing rule deletes del1500=%v del1490=%v deleted=%v", del1500, del1490, st.deleted)
	}
	if len(st.flushed) != 2 || st.flushed[0] != 100 || st.flushed[1] != 101 {
		t.Fatalf("flushed tables = %v, want [100 101]", st.flushed)
	}
}

// TestNebulaNeedsRestartSchemaCorners — unparseable YAML restarts
// (safe default) and a tun.unsafe_routes LIST edit walks the
// deep-compare (reloadable) without tripping a restart.
func TestNebulaNeedsRestartSchemaCorners(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	if !c.nebulaNeedsRestart([]byte(":::: not yaml"), []byte("listen: {host: 0.0.0.0}")) {
		t.Fatal("unparseable old config must default to restart")
	}
	base := `pki:
  cert: /c.crt
tun:
  unsafe_routes:
    - route: 10.40.0.0/16
      via: 172.29.0.20
`
	routes := `pki:
  cert: /c.crt
tun:
  unsafe_routes:
    - route: 10.40.0.0/16
      via: 172.29.0.20
    - route: 10.50.0.0/16
      via: 172.29.0.20
`
	// unsafe_routes is reloadable via SIGHUP — a list edit must NOT
	// force a restart.
	if c.nebulaNeedsRestart([]byte(base), []byte(routes)) {
		t.Fatal("unsafe_routes list edit forced a restart (reloadable key)")
	}
	if c.nebulaNeedsRestart([]byte(base), []byte(base)) {
		t.Fatal("identical configs judged a restart")
	}
	// pki PATHS are NOT reloadable.
	moved := strings.Replace(base, "/c.crt", "/c2.crt", 1)
	if !c.nebulaNeedsRestart([]byte(base), []byte(moved)) {
		t.Fatal("pki path change judged reloadable")
	}
}

// TestNebulaInstallFlows — the shared tarball flow's failure arms at
// the nebula call site: refused staged copy, failed download, and a
// tarball missing the nebula-cert companion (warn-only).
func TestNebulaInstallFlows(t *testing.T) {
	t.Run("refused_bad_staged", func(t *testing.T) {
		vars, certs, hostRoot, dl := nebulaExtraFixture(t,
			map[string]string{"nebula": "#!/bin/sh\n", "nebula-cert": "#!/bin/sh\n"})
		// Staged copy that does NOT match the pin — tarballs refuse,
		// they never re-download over operator staging.
		if err := os.WriteFile(filepath.Join(dl, "nebula.tgz"), []byte("corrupted"), 0o644); err != nil {
			t.Fatal(err)
		}
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-b", HostRoot: hostRoot,
			VarsDir: vars, NebulaCertsDir: certs, Runner: sr, DownloadDir: dl}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := loadCyc(t, r, vars, "node-b")
		c.groupNebula()
		if hostExists(r, "/usr/local/bin/nebula") {
			t.Fatal("installed from a corrupted staged tarball")
		}
		if c.errs == 0 {
			t.Fatal("refused staged tarball did not count a cycle error")
		}
		if _, err := os.Stat(filepath.Join(dl, "nebula.tgz")); err != nil {
			t.Fatal("refused staged tarball was deleted")
		}
	})
	t.Run("download_failure", func(t *testing.T) {
		vars, certs, hostRoot, dl := nebulaExtraFixture(t,
			map[string]string{"nebula": "#!/bin/sh\n"})
		// Cluster-level pins override the tarball server with a
		// closed port — download fails fast, version pin stays.
		patchVarsFile(t, vars, "cluster.yaml",
			"interdc_nebula_tgz_url: \"http://127.0.0.1:1/nebula.tgz\"\n"+
				"interdc_nebula_tgz_sha256: \"0000\"\n")
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-b", HostRoot: hostRoot,
			VarsDir: vars, NebulaCertsDir: certs, Runner: sr, DownloadDir: dl}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := loadCyc(t, r, vars, "node-b")
		c.groupNebula()
		if c.errs == 0 {
			t.Fatal("failed nebula download did not count a cycle error")
		}
	})
	t.Run("missing_companion_member", func(t *testing.T) {
		vars, certs, hostRoot, dl := nebulaExtraFixture(t,
			map[string]string{"nebula": "#!/bin/sh\n"})
		sr := newScripted(map[string]string{
			"/usr/local/bin/nebula -version": "Version: 1.10.0",
		}, nil)
		r, err := New(Config{NodeName: "node-b", HostRoot: hostRoot,
			VarsDir: vars, NebulaCertsDir: certs, Runner: sr, DownloadDir: dl}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := loadCyc(t, r, vars, "node-b")
		c.groupNebula()
		if !hostExists(r, "/usr/local/bin/nebula") {
			t.Fatal("main nebula binary not installed")
		}
		if hostExists(r, "/usr/local/bin/nebula-cert") {
			t.Fatal("nebula-cert extracted although the member is absent")
		}
	})
}

// TestNebulaRoutingHubHairpin — the hub hairpin prune: a failed
// `ip route get` probe skips the target; a probe reporting a route
// via another mesh node's IP prunes it (delete failure warns only).
func TestNebulaRoutingHubHairpin(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-a")
	t.Run("probe_failed", func(t *testing.T) {
		sr.FailOn("ip -o route get", nil)
		c.nebulaRouting()
		if len(sr.CallsMatching("ip route del")) > 0 {
			t.Fatal("pruned a target whose probe failed")
		}
	})
	t.Run("hairpin_via_mesh_ip", func(t *testing.T) {
		sr.ClearFails()
		// node-c's public IP is a registry mesh IP — a route to the
		// cross-site target via it hairpins through that node and
		// must be pruned from main.
		sr.On("ip -o route get 10.0.2.20", "route 10.0.2.20 via 10.0.1.30 dev eth0\n")
		c.nebulaRouting()
		if len(sr.CallsMatching("ip route del 10.0.2.20/32 table main")) == 0 {
			t.Fatalf("hairpin route via mesh IP not pruned: %v", sr.CallsMatching("ip route"))
		}
	})
	t.Run("via_non_mesh_kept", func(t *testing.T) {
		// Same probe with a non-registry next-hop — kept. Clear the
		// log first: the previous subtest's prune call would match.
		sr.ClearLog()
		sr.On("ip -o route get 10.0.2.20", "route 10.0.2.20 via 192.168.7.1 dev eth0\n")
		c.nebulaRouting()
		for _, call := range sr.CallsMatching("ip route del 10.0.2.20/32") {
			t.Fatalf("non-mesh via pruned: %v", call)
		}
	})
}

// TestNebulaRoutingWorkerNodeIPNonMarker — a worker whose --node-ip
// is NOT in the marker subnet drops the pref-1490 marker rule instead
// of adding it (the marker subnet is not local to this node).
func TestNebulaRoutingWorkerNodeIPNonMarker(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	nl, st := newFakeNebulaNetlink()
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr, NebulaNetlink: nl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/etc/systemd/system/k0sworker.service",
		"[Service]\nExecStart=/usr/bin/k0s worker --node-ip=10.9.9.9\n")
	c := loadCyc(t, r, vars, "node-b")
	c.nebulaRouting()
	dropped := false
	for _, ru := range st.deleted {
		if ru.Priority == 1490 && ru.Table == 101 && ru.Dst != nil && ru.Dst.String() == "172.29.0.0/24" {
			dropped = true
		}
	}
	if !dropped {
		t.Fatalf("foreign marker subnet not dropped: deleted=%v", st.deleted)
	}
}

// TestNebulaRoutingTincRollback — overlay=tinc replaces the pref-1500
// converge with the rollback sweep and drops the pref-1499 bypass.
func TestNebulaRoutingTincRollback(t *testing.T) {
	vars := writeVarsDir(t, "interdc_overlay_default: tinc\n")
	sr := newScripted(nil, nil)
	nl, st := newFakeNebulaNetlink()
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr, NebulaNetlink: nl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	c.nebulaRouting()
	var delDport, delSport bool
	for _, ru := range st.deleted {
		if ru.Priority == 1499 && ru.Dport != nil {
			delDport = true
		}
		if ru.Priority == 1499 && ru.Sport != nil {
			delSport = true
		}
	}
	if !delDport || !delSport {
		t.Fatalf("tinc rollback kept pref-1499 bypass: deleted=%v", st.deleted)
	}
	for _, ru := range st.added {
		if ru.Priority == 1500 {
			t.Fatalf("tinc overlay added nebula pref-1500 rule: %v", ru)
		}
	}
}

// TestNebulaRoutingRelayBranches — self relay entries issue the
// relay SNAT/forward rules; a remote site's fallback relay adds
// the pref-1500 rule when egress-state-<ip> reads "relay".
func TestNebulaRoutingRelayBranches(t *testing.T) {
	vars := writeVarsDir(t, `interdc_nebula_enabled: true
`)
	patchVarsFile(t, vars, "interdc_nodes.yaml", `node-a:
  name: a
  ip: 10.0.1.10
  site: s1
  hub: true
  relay:
    - ip: 198.18.0.1
node-b:
  name: b
  ip: 10.0.2.20
  site: s2
  relay:
    - ip: 198.18.0.2
      mode: fallback
      sites: [s1]
      probe: "9800"
node-c:
  name: c
  ip: 10.0.1.30
  site: s1
`)
	sr := newScripted(nil, nil)
	nl, st := newFakeNebulaNetlink()
	r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr, NebulaNetlink: nl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/var/lib/node-watchdog/egress-state-198.18.0.2", "relay\n")
	c := loadCyc(t, r, vars, "node-a")
	c.nebulaRouting()
	// Self relay: ip_forward enabled once + atomic nebnat ruleset validated & applied.
	if calls := sr.CallsMatching("/proc/sys/net/ipv4/ip_forward"); len(calls) != 1 {
		t.Fatalf("ip_forward write count=%d want 1, calls=%v", len(calls), sr.Calls())
	}
	if len(sr.CallsMatching("nft -c -f /etc/nebula-nebnat.nft.candidate")) != 1 {
		t.Fatalf("missing candidate validation nft -c -f, calls=%v", sr.Calls())
	}
	if len(sr.CallsMatching("nft -f /etc/nebula-nebnat.nft")) != 1 {
		t.Fatalf("missing atomic nft -f apply, calls=%v", sr.Calls())
	}
	nftBody := hostRead(t, r, "/etc/nebula-nebnat.nft")
	idxReturn := strings.Index(nftBody, `oifname "neb1" ip saddr 198.18.0.1 return`)
	idxMkSnat := strings.Index(nftBody, `oifname "neb1" ip daddr 172.29.0.0/24 snat to 172.29.0.10`)
	idxPubSnat := strings.Index(nftBody, `oifname "neb1" snat to 10.0.1.10`)
	idxRelaySnat := strings.Index(nftBody, `oifname != "neb1" ip daddr 198.18.0.1 snat to 10.0.1.10`)
	if idxReturn < 0 || idxMkSnat < 0 || idxPubSnat < 0 || idxRelaySnat < 0 ||
		!(idxReturn < idxMkSnat && idxMkSnat < idxPubSnat && idxPubSnat < idxRelaySnat) {
		t.Fatalf("invalid rule ordering in /etc/nebula-nebnat.nft:\n%s", nftBody)
	}
	// Remote fallback relay for our site: gated by egress-state-<ip> == relay.
	relayAdded := false
	for _, ru := range st.added {
		if ru.Priority == 1500 && ru.Table == 100 && ru.Dst != nil && ru.Dst.IP.String() == "198.18.0.2" {
			relayAdded = true
		}
	}
	if !relayAdded {
		t.Fatalf("egress relay rule missing for 198.18.0.2: added=%v", st.added)
	}
}

// TestNebulaMissingCertCountsAndSkipsStart — neither the certs mount
// nor the vars dir carries the signed cert: counted, config+unit still
// converge, but the service is never started.
func TestNebulaMissingCertCountsAndSkipsStart(t *testing.T) {
	vars, certs, hostRoot, dl := nebulaExtraFixture(t, map[string]string{"nebula": "#!/bin/sh\n"})
	// Drop the signed cert everywhere; the CA alone is not enough.
	if err := os.Remove(filepath.Join(certs, "nebula-b.crt")); err != nil {
		t.Fatal(err)
	}
	sr := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
	}, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: hostRoot,
		VarsDir: vars, NebulaCertsDir: certs, Runner: sr, DownloadDir: dl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	c.groupNebula()
	if c.errs == 0 {
		t.Fatal("missing signed cert did not count a cycle error")
	}
	if !hostExists(r, "/etc/nebula/interdc/config.yaml") {
		t.Fatal("config not converged despite the missing cert")
	}
	for _, call := range sr.Calls() {
		if strings.Contains(call, "systemctl start nebula@interdc") {
			t.Fatalf("nebula started without a signed cert: %v", call)
		}
	}
}

// TestNebulaTarballWithoutMainMember — neither member present: the
// main extraction fails with a counted error and nothing installs.
func TestNebulaTarballWithoutMainMember(t *testing.T) {
	vars, certs, hostRoot, dl := nebulaExtraFixture(t, map[string]string{"other": "#!/bin/sh\n"})
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: hostRoot,
		VarsDir: vars, NebulaCertsDir: certs, Runner: sr, DownloadDir: dl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	c.groupNebula()
	if hostExists(r, "/usr/local/bin/nebula") || hostExists(r, "/usr/local/bin/nebula-cert") {
		t.Fatal("binaries extracted from a tarball without their members")
	}
	if c.errs == 0 {
		t.Fatal("failed nebula extraction did not count a cycle error")
	}
}

// TestNebulaHairpinDeleteFailureWarns — the stale-route delete
// failing warns only (the live ip-rule converge below still routes).
func TestNebulaHairpinDeleteFailureWarns(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	sr.On("ip -o route get 10.0.2.20", "route 10.0.2.20 via 10.0.1.30 dev eth0\n")
	sr.FailOn("ip route del 10.0.2.20/32 table main", nil)
	r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-a")
	c.nebulaRouting()
	if c.errs != 0 {
		t.Fatalf("errs = %d — the hairpin prune is best-effort", c.errs)
	}
}

func TestNebulaReloadRetryCooldownAndMaintHold(t *testing.T) {
	vars, certs, hostRoot, dl := nebulaConvergeFixture(t)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	clk := timex.NewCell(func() time.Time { return now })

	cfgFor := func(sr *testutil.FakeRunner, coord *nodecoord.Coord) Config {
		return Config{
			Base:           subframe.Base{Clock: clk, HostRoot: hostRoot},
			NodeName:       "node-b",
			VarsDir:        vars,
			NebulaCertsDir: certs,
			Runner:         sr,
			DownloadDir:    dl,
			Coord:          coord,
		}
	}

	// Phase 1: converge initially so config/unit/cert land and sha256 records.
	sr1 := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
	}, nil)
	r1, err := New(cfgFor(sr1, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r1, vars, "node-b").groupNebula()
	firstSHA := r1.state.ReadString("nebula-cert-sha256-interdc")
	if firstSHA == "" {
		t.Fatal("initial start did not record nebula-cert-sha256-interdc")
	}

	// Rotate cert while reload fails on first attempt.
	if err := os.WriteFile(filepath.Join(certs, "nebula-b.crt"), []byte("ROTATED-CERT-V2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sr2 := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
		"is-active nebula@interdc":       "active",
	}, nil)
	sr2.FailOn("systemctl reload nebula@interdc.service", nil)
	r2, err := New(cfgFor(sr2, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r2, vars, "node-b").groupNebula()
	if got := r2.state.ReadString("nebula-cert-sha256-interdc"); got != firstSHA {
		t.Fatalf("sha updated on failed reload: got %q, want %q", got, firstSHA)
	}

	// Within 15m cooldown (t+5m): retry must NOT reload.
	now = now.Add(5 * time.Minute)
	sr3 := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
		"is-active nebula@interdc":       "active",
	}, nil)
	r3, err := New(cfgFor(sr3, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r3, vars, "node-b").groupNebula()
	if len(sr3.CallsMatching("systemctl reload nebula@interdc.service")) != 0 {
		t.Fatalf("reloaded inside 15m cooldown: %v", sr3.Calls())
	}

	// Past 15m cooldown (t+16m) but maintenance held: must NOT reload or spend cooldown.
	now = now.Add(11 * time.Minute)
	maintCoord := &nodecoord.Coord{
		Now: clk.Now,
		GetAnnos: func(context.Context) (map[string]string, error) {
			return map[string]string{
				nodecond.AnnoClusterMaintenanceUntil: now.Add(time.Hour).UTC().Format(time.RFC3339),
			}, nil
		},
	}
	sr4 := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
		"is-active nebula@interdc":       "active",
	}, nil)
	r4, err := New(cfgFor(sr4, maintCoord), nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r4, vars, "node-b").groupNebula()
	if len(sr4.CallsMatching("systemctl reload nebula@interdc.service")) != 0 {
		t.Fatalf("reloaded during HoldEmergencyHeal: %v", sr4.Calls())
	}

	// Maintenance lifts: retry succeeds immediately and updates sha256.
	sr5 := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
		"is-active nebula@interdc":       "active",
	}, nil)
	r5, err := New(cfgFor(sr5, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r5, vars, "node-b").groupNebula()
	if len(sr5.CallsMatching("systemctl reload nebula@interdc.service")) != 1 {
		t.Fatalf("expected 1 reload retry, got %v", sr5.Calls())
	}
	newSHA := r5.state.ReadString("nebula-cert-sha256-interdc")
	if newSHA == "" || newSHA == firstSHA {
		t.Fatalf("sha not updated after successful reload retry: %q", newSHA)
	}

	// Subsequent steady-state cycle sees matching sha -> no extra reload.
	now = now.Add(20 * time.Minute)
	sr6 := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
		"is-active nebula@interdc":       "active",
	}, nil)
	r6, err := New(cfgFor(sr6, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r6, vars, "node-b").groupNebula()
	if len(sr6.CallsMatching("systemctl reload nebula@interdc.service")) != 0 {
		t.Fatalf("spurious reload when sha matches: %v", sr6.Calls())
	}
}

// TestNebulaPref1499OrderingAndRestartRetention verifies that:
//  1. Rendered nebula-down.sh leaves pref-1499 intact across restarts.
//  2. Rendered nebula-up.sh adds pref-1499 strictly before pref-1500.
//  3. nebulaRouting() adds pref-1499 strictly before pref-1500 on
//     overlay=nebula, and deletes pref-1500 before pref-1499 on rollback.
func TestNebulaPref1499OrderingAndRestartRetention(t *testing.T) {
	vars, certs, hostRoot, dl := nebulaConvergeFixture(t)
	sr := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
	}, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: hostRoot,
		VarsDir: vars, NebulaCertsDir: certs, Runner: sr, DownloadDir: dl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r, vars, "node-b").groupNebula()

	down := hostRead(t, r, "/etc/nebula/interdc/nebula-down.sh")
	if strings.Contains(down, "ip rule del pref 1499") {
		t.Fatalf("nebula-down.sh must leave pref 1499 intact across restarts:\n%s", down)
	}
	if !strings.Contains(down, "ip rule del pref 1500") || !strings.Contains(down, "ip rule del pref 1490") {
		t.Fatalf("nebula-down.sh missing pref 1500/1490 teardown:\n%s", down)
	}

	up := hostRead(t, r, "/etc/nebula/interdc/nebula-up.sh")
	idxUp1499 := strings.Index(up, "ip rule add pref 1499")
	idxUp1500 := strings.Index(up, "ip rule add pref 1500")
	if idxUp1499 < 0 || idxUp1500 < 0 {
		t.Fatalf("nebula-up.sh missing pref 1499 (%d) or pref 1500 (%d):\n%s", idxUp1499, idxUp1500, up)
	}
	if idxUp1499 >= idxUp1500 {
		t.Fatalf("nebula-up.sh adds pref 1500 (%d) before pref 1499 (%d)", idxUp1500, idxUp1499)
	}
	if !strings.Contains(up, `ip rule list pref 1499 | grep -q "ipproto tcp $dir $p "`) {
		t.Fatalf("nebula-up.sh missing idempotency check for pref 1499:\n%s", up)
	}

	srRouting := newScripted(nil, nil)
	nlRouting, stRouting := newFakeNebulaNetlink()
	r2, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: srRouting, NebulaNetlink: nlRouting}, nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r2, vars, "node-b").nebulaRouting()
	idxR1499, idxR1500 := -1, -1
	for i, op := range stRouting.ops {
		if op == "add:1499" && idxR1499 < 0 {
			idxR1499 = i
		}
		if op == "add:1500" && idxR1500 < 0 {
			idxR1500 = i
		}
	}
	if idxR1499 < 0 || idxR1500 < 0 || idxR1499 >= idxR1500 {
		t.Fatalf("nebulaRouting must add pref 1499 (%d) before pref 1500 (%d): ops=%v", idxR1499, idxR1500, stRouting.ops)
	}

	varsTinc := writeVarsDir(t, "interdc_overlay_default: tinc\n")
	srTinc := newScripted(nil, nil)
	seed1500 := newIPv4Rule(1500, 100)
	seed1500.Dst = parseIPv4Net("10.0.1.10")
	nlTinc, stTinc := newFakeNebulaNetlink(seed1500)
	r3, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: varsTinc, NebulaCertsDir: t.TempDir(), Runner: srTinc, NebulaNetlink: nlTinc}, nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r3, varsTinc, "node-b").nebulaRouting()
	idxDel1500, idxDel1499 := -1, -1
	for i, op := range stTinc.ops {
		if op == "del:1500" && idxDel1500 < 0 {
			idxDel1500 = i
		}
		if op == "del:1499" && idxDel1499 < 0 {
			idxDel1499 = i
		}
	}
	if idxDel1500 < 0 || idxDel1499 < 0 || idxDel1500 >= idxDel1499 {
		t.Fatalf("tinc rollback must delete pref 1500 (%d) before pref 1499 (%d): ops=%v", idxDel1500, idxDel1499, stTinc.ops)
	}
}

func TestHairpinNetlinkRouteGetAndFallback(t *testing.T) {
	vars := writeVarsDir(t, "")

	// 1. Netlink seam returns mesh IP: prunes route without forking `ip -o route get`.
	sr1 := newScripted(nil, nil)
	r1, err := New(Config{
		NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr1,
		RouteGetViaFn: func(dst net.IP, mark uint32) (net.IP, error) {
			if mark != 0x1000 || dst.String() != "10.0.2.20" {
				t.Fatalf("unexpected RouteGetViaFn(%v, %#x)", dst, mark)
			}
			return net.ParseIP("10.0.1.30"), nil
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r1, vars, "node-a").nebulaRouting()
	if got := sr1.CallsMatching("route get"); len(got) != 0 {
		t.Fatalf("ip -o route get forked despite RouteGetViaFn: %v", got)
	}
	if got := sr1.CallsMatching("ip route del 10.0.2.20/32 table main"); len(got) != 1 {
		t.Fatalf("hairpin route del = %v, want 1", got)
	}

	// 2. Netlink seam fails: falls back to `ip -o route get`.
	sr2 := newScripted(map[string]string{
		"ip -o route get 10.0.2.20 mark 0x1000": "10.0.2.20 via 10.0.1.30 dev eth0\n",
	}, nil)
	r2, err := New(Config{
		NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr2,
		RouteGetViaFn: func(net.IP, uint32) (net.IP, error) {
			return nil, errors.New("netlink unavailable")
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r2, vars, "node-a").nebulaRouting()
	if got := sr2.CallsMatching("ip -o route get 10.0.2.20 mark 0x1000"); len(got) != 1 {
		t.Fatalf("fallback ip -o route get = %v, want 1", got)
	}
	if got := sr2.CallsMatching("ip route del 10.0.2.20/32 table main"); len(got) != 1 {
		t.Fatalf("fallback hairpin route del = %v, want 1", got)
	}
}

func TestNebulaRoutingNeverFlushesKernelReservedTables(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	nl, st := newFakeNebulaNetlink()
	// Simulate kernel dumping connected routes on dev=neb1 in main(254) /
	// local(255) alongside owned tables (100/101) and one foreign overlay table (188).
	nl.RouteTablesForDev = func(string) ([]int, error) {
		return []int{0, 100, 101, 188, 252, 253, 254, 255}, nil
	}
	r, err := New(Config{
		NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr, NebulaNetlink: nl,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r, vars, "node-b").nebulaRouting()
	if len(st.flushed) != 1 || st.flushed[0] != 188 {
		t.Fatalf("flushed tables = %v, want ONLY [188] (must never flush 254/main or 255/local)", st.flushed)
	}
}

func TestNebulaRoutingRefusesReservedConfiguredTables(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  string
	}{
		{"pub=254(main)", "interdc_nebula_table_pub: \"254\"\n"},
		{"marker=255(local)", "interdc_nebula_table_marker: \"255\"\n"},
		{"pub=0(unspec)", "interdc_nebula_table_pub: \"0\"\n"},
		{"marker=253(default)", "interdc_nebula_table_marker: \"253\"\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vars := writeVarsDir(t, tc.cfg)
			sr := newScripted(nil, nil)
			nl, st := newFakeNebulaNetlink()
			r, err := New(Config{
				NodeName: "node-b", HostRoot: t.TempDir(),
				VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr, NebulaNetlink: nl,
			}, nil)
			if err != nil {
				t.Fatal(err)
			}
			c := loadCyc(t, r, vars, "node-b")
			c.nebulaRouting()
			c.sweepDisabledNebulaNetlink(c.tablePub(), c.tableMark(), c.markerBase())
			if len(st.flushed) != 0 || len(st.defaultAdds) != 0 || len(st.added) != 0 || len(st.deleted) != 0 {
				t.Fatalf("reserved table config mutated netlink: flushed=%v defaultAdds=%v added=%v deleted=%v",
					st.flushed, st.defaultAdds, st.added, st.deleted)
			}
		})
	}
}

func TestNebulaRoutingStaleRuleCleanupPreservesReservedTables(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	seedRules := []netlinkx.Rule{
		newIPv4Rule(0, 255),     // kernel local
		newIPv4Rule(32766, 254), // kernel main
		newIPv4Rule(32767, 253), // kernel default
		func() netlinkx.Rule {
			ru := newIPv4Rule(1500, 254)
			ru.Dst = parseIPv4Net("10.0.1.10")
			return ru
		}(),
		func() netlinkx.Rule {
			ru := newIPv4Rule(1490, 254)
			ru.Dst = parseIPv4Net("172.29.0.0/24")
			return ru
		}(),
		func() netlinkx.Rule {
			ru := newIPv4Rule(1500, 102)
			ru.Dst = parseIPv4Net("10.0.1.10")
			return ru
		}(),
		func() netlinkx.Rule {
			ru := newIPv4Rule(1490, 103)
			ru.Dst = parseIPv4Net("172.29.0.0/24")
			return ru
		}(),
	}
	nl, st := newFakeNebulaNetlink(seedRules...)
	r, err := New(Config{
		NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr, NebulaNetlink: nl,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r, vars, "node-b").nebulaRouting()

	var del102, del103 bool
	for _, ru := range st.deleted {
		if netlinkx.IsReservedRouteTable(ru.Table) {
			t.Fatalf("deleted rule targeting kernel reserved table: %+v", ru)
		}
		if ru.Priority == 0 || ru.Priority == 32766 || ru.Priority == 32767 {
			t.Fatalf("deleted kernel built-in rule: %+v", ru)
		}
		if ru.Priority == 1500 && ru.Table == 102 {
			del102 = true
		}
		if ru.Priority == 1490 && ru.Table == 103 {
			del103 = true
		}
	}
	if !del102 || !del103 {
		t.Fatalf("stale custom-table rules not pruned: del102=%v del103=%v deleted=%+v", del102, del103, st.deleted)
	}
}

func TestNebulaUpScriptGuardsReservedTableFlush(t *testing.T) {
	vars, certs, hostRoot, dl := nebulaConvergeFixture(t)
	sr := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
	}, nil)
	r, err := New(Config{
		NodeName: "node-b", HostRoot: hostRoot,
		VarsDir: vars, NebulaCertsDir: certs, Runner: sr, DownloadDir: dl,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r, vars, "node-b").groupNebula()
	up := hostRead(t, r, "/etc/nebula/interdc/nebula-up.sh")
	if !strings.Contains(up, `0|252|253|254|255|"$PUB"|"$MARK"`) {
		t.Fatalf("nebula-up.sh missing reserved-table flush guard:\n%s", up)
	}
	if !strings.Contains(up, `0|252|253|254|255|"$MARK"`) {
		t.Fatalf("nebula-up.sh missing pref 1490 reserved-table guard:\n%s", up)
	}
}

func TestSameTCPRuleChecksTable(t *testing.T) {
	a := tcpPortBypassRules("22")[0]
	b := a
	if !sameTCPRule(a, b) {
		t.Fatal("identical TCP bypass rules did not match")
	}
	b.Table = 100
	if sameTCPRule(a, b) {
		t.Fatal("TCP bypass rules with different tables falsely matched")
	}
	c := a
	c.Family = unix.AF_INET6
	if sameTCPRule(a, c) {
		t.Fatal("TCP bypass rules with different address families falsely matched")
	}
}

// TestGroupNebulaRefusesReservedTablesAndShellMetachars verifies C4:
// calling c.groupNebula() directly with reserved kernel tables (254/255/0/253/main)
// or shell metacharacters refuses convergence BEFORE rendering scripts
// or starting/restarting nebula@interdc.service.
func TestGroupNebulaRefusesReservedTablesAndShellMetachars(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  string
	}{
		{"pub=254(main)", "interdc_nebula_table_pub: \"254\"\n"},
		{"marker=255(local)", "interdc_nebula_table_marker: \"255\"\n"},
		{"pub=0(unspec)", "interdc_nebula_table_pub: \"0\"\n"},
		{"marker=253(default)", "interdc_nebula_table_marker: \"253\"\n"},
		{"pub=main(symbolic)", "interdc_nebula_table_pub: \"main\"\n"},
		{"pub=shell_injection", "interdc_nebula_table_pub: \"100;rm -rf /\"\n"},
		{"net=shell_injection", "interdc_nebula_net: \"interdc;id\"\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vars, certs, hostRoot, dl := nebulaConvergeFixture(t)
			dp := filepath.Join(vars, "defaults.yaml")
			db, err := os.ReadFile(dp)
			if err != nil {
				t.Fatal(err)
			}
			db = append(db, []byte("\n"+tc.cfg)...)
			if err := os.WriteFile(dp, db, 0o644); err != nil {
				t.Fatal(err)
			}
			sr := newScripted(map[string]string{
				"/usr/local/bin/nebula -version": "Version: 1.11.2",
			}, nil)
			r, err := New(Config{
				NodeName: "node-b", HostRoot: hostRoot,
				VarsDir: vars, NebulaCertsDir: certs, Runner: sr, DownloadDir: dl,
			}, nil)
			if err != nil {
				t.Fatal(err)
			}
			c := loadCyc(t, r, vars, "node-b")
			c.groupNebula()
			if c.errs == 0 {
				t.Fatal("expected cycle error for invalid/reserved nebula table or token")
			}
			if hostExists(r, "/etc/nebula/interdc/nebula-up.sh") ||
				hostExists(r, "/etc/nebula/interdc/nebula-down.sh") ||
				hostExists(r, "/etc/nebula/interdc/config.yaml") ||
				hostExists(r, "/etc/systemd/system/nebula@interdc.service") {
				t.Fatal("nebula scripts/config/unit were written despite reserved/unsafe var")
			}
			for _, call := range sr.Calls() {
				if strings.Contains(call, "nebula@") {
					t.Fatalf("systemctl touched nebula service despite reserved/unsafe var: %v", call)
				}
			}
		})
	}
}

// TestNebulaUpAndDownScriptsGuardReservedTables verifies C4 defense-in-depth:
// both rendered nebula-up.sh and nebula-down.sh explicitly reject reserved
// kernel tables (0|252|253|254|255|unspec|compat|default|main|local).
func TestNebulaUpAndDownScriptsGuardReservedTables(t *testing.T) {
	vars, certs, hostRoot, dl := nebulaConvergeFixture(t)
	sr := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
	}, nil)
	r, err := New(Config{
		NodeName: "node-b", HostRoot: hostRoot,
		VarsDir: vars, NebulaCertsDir: certs, Runner: sr, DownloadDir: dl,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r, vars, "node-b").groupNebula()
	want := `""|0|252|253|254|255|unspec|compat|default|main|local`
	for _, p := range []string{"/etc/nebula/interdc/nebula-up.sh", "/etc/nebula/interdc/nebula-down.sh"} {
		body := hostRead(t, r, p)
		if !strings.Contains(body, want) {
			t.Fatalf("%s missing reserved-table rejection guard %q:\n%s", p, want, body)
		}
	}
}

// TestNebnatNFTReaddsDeletedOifSnatAndAbortsOnListError verifies BUG-19/M1:
// missing marker-subnet SNAT triggers atomic flush+reload preserving marker SNAT
// before catch-all SNAT, and nft list error aborts without mutating rules.
func TestNebnatNFTReaddsDeletedOifSnatAndAbortsOnListError(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(map[string]string{
		"nft -a list chain ip nebnat post": `table ip nebnat {
	chain post {
		type nat hook postrouting priority srcnat - 11; policy accept;
		oifname "neb1" ip saddr 172.29.0.0/24 return # handle 5
		oifname "neb1" snat to 10.0.2.20 # handle 7
	}
}`,
	}, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	c.convergeNebnatNFT("neb1", "10.0.2.20", "172.29.0.20", "172.29.0")
	calls := sr.Calls()
	checkIdx, applyIdx := -1, -1
	for i, call := range calls {
		switch {
		case strings.Contains(call, "nft -c -f /etc/nebula-nebnat.nft.candidate"):
			checkIdx = i
		case strings.Contains(call, "nft -f /etc/nebula-nebnat.nft"):
			applyIdx = i
		}
	}
	if checkIdx < 0 || applyIdx < 0 || checkIdx >= applyIdx {
		t.Fatalf("expected nft -c -f candidate before nft -f apply, calls=%v", calls)
	}
	nftBody := hostRead(t, r, "/etc/nebula-nebnat.nft")
	flushIdx := strings.Index(nftBody, "flush chain ip nebnat post")
	markIdx := strings.Index(nftBody, `oifname "neb1" ip daddr 172.29.0.0/24 snat to 172.29.0.20`)
	oifIdx := strings.Index(nftBody, `oifname "neb1" snat to 10.0.2.20`)
	if flushIdx < 0 || markIdx < 0 || oifIdx < 0 || !(flushIdx < markIdx && markIdx < oifIdx) {
		t.Fatalf("expected atomic flush -> marker snat -> oif snat:\n%s", nftBody)
	}

	// List error must abort convergeNebnatNFT without running nft -c or nft -f.
	sr2 := newScripted(nil, map[string]bool{"nft -a list chain ip nebnat post": true})
	r2, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r2, vars, "node-b").convergeNebnatNFT("neb1", "10.0.2.20", "172.29.0.20", "172.29.0")
	if len(sr2.CallsMatching("nft -c -f")) != 0 || len(sr2.CallsMatching("nft -f")) != 0 {
		t.Fatalf("unexpected nft mutations after list error: %v", sr2.Calls())
	}
}

// TestNebulaRoutingPrunesStalePref1500Targets verifies M2.
func TestNebulaRoutingPrunesStalePref1500Targets(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	stale1 := newIPv4Rule(1500, 100)
	stale1.Dst = parseIPv4Net("10.99.99.99")
	keep1 := newIPv4Rule(1500, 100)
	keep1.Dst = parseIPv4Net("10.0.1.10")
	nl, st := newFakeNebulaNetlink(stale1, keep1)
	r, err := New(Config{
		NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr, NebulaNetlink: nl,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r, vars, "node-b").nebulaRouting()
	deletedStale := false
	for _, ru := range st.deleted {
		if ru.Priority == 1500 && ru.Table == 100 && sameIPNet(ru.Dst, stale1.Dst) {
			deletedStale = true
		}
		if ru.Priority == 1500 && ru.Table == 100 && sameIPNet(ru.Dst, keep1.Dst) {
			t.Fatalf("active target rule unexpectedly deleted: %+v", ru)
		}
	}
	if !deletedStale {
		t.Fatalf("stale pref-1500 target rule not pruned: deleted=%+v", st.deleted)
	}
}

// TestNebulaRoutingWorkerLighthousePreservesPublicNodeIP verifies that a worker
// lighthouse with public --node-ip (e.g. cicd) is not overridden to its marker
// IP in either nodeIP() or nebula-up.sh.
func TestNebulaRoutingWorkerLighthousePreservesPublicNodeIP(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	nl, st := newFakeNebulaNetlink()
	r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr, NebulaNetlink: nl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/etc/systemd/system/k0sworker.service",
		"[Service]\nExecStart=/usr/bin/k0s worker --node-ip=10.0.1.10\n")
	c := loadCyc(t, r, vars, "node-a")
	if !c.t.AmLighthouse {
		t.Fatal("expected AmLighthouse=true")
	}
	if got := nodeIP(c); got != "10.0.1.10" {
		t.Fatalf("nodeIP=%q want 10.0.1.10 from k0sworker.service", got)
	}
	c.nebulaRouting()
	dropped := false
	for _, ru := range st.deleted {
		if ru.Priority == 1490 && ru.Table == 101 && ru.Dst != nil && ru.Dst.String() == "172.29.0.0/24" {
			dropped = true
		}
	}
	if !dropped {
		t.Fatalf("marker subnet rule not dropped for public --node-ip worker lighthouse: deleted=%v", st.deleted)
	}

	rendered, err := r.render("nebula-up.sh.j2", c.tplCtx())
	if err != nil {
		t.Fatalf("render nebula-up.sh.j2: %v", err)
	}
	if !strings.Contains(string(rendered), "if [ -z \"$NODE_IP\" ]; then") {
		t.Fatalf("nebula-up.sh.j2 unconditionally overrides NODE_IP on hub:\n%s", rendered)
	}
}

func TestNebnatNFTReplacesStaleIPsAndSteadyStateNoop(t *testing.T) {
	vars := writeVarsDir(t, "interdc_nebula_enabled: true\n")
	patchVarsFile(t, vars, "interdc_nodes.yaml", `node-a:
  name: a
  ip: 10.0.1.50
  site: s1
  hub: true
  relay:
    - ip: 198.18.0.10
    - ip: 198.18.0.11
`)
	// Kernel dump still carries stale pubIP (10.0.1.10), stale mkIP (172.29.0.99),
	// and removed relay (198.18.0.99).
	staleDump := `table ip nebnat {
	chain post { # handle 1
		type nat hook postrouting priority srcnat - 11; policy accept;
		oifname "neb1" ip saddr 198.18.0.99 return # handle 2
		oifname "neb1" ip saddr 172.29.0.0/24 return # handle 3
		oifname "neb1" ip daddr 172.29.0.0/24 snat to 172.29.0.99 # handle 4
		oifname "neb1" snat to 10.0.1.10 # handle 5
		oifname != "neb1" ip daddr 198.18.0.99 snat to 10.0.1.10 # handle 6
	}
}`
	sr := newScripted(map[string]string{
		"nft -a list chain ip nebnat post": staleDump,
	}, nil)
	nl, _ := newFakeNebulaNetlink()
	r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr, NebulaNetlink: nl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r, vars, "node-a").nebulaRouting()

	// Two relays must still write ip_forward exactly once (hoisted outside relay loop).
	if fwd := sr.CallsMatching("/proc/sys/net/ipv4/ip_forward"); len(fwd) != 1 {
		t.Fatalf("ip_forward writes=%d want 1, calls=%v", len(fwd), sr.Calls())
	}
	nftBody := hostRead(t, r, "/etc/nebula-nebnat.nft")
	for _, stale := range []string{"10.0.1.10", "172.29.0.99", "198.18.0.99"} {
		if strings.Contains(nftBody, stale) {
			t.Fatalf("stale IP %q survived into /etc/nebula-nebnat.nft:\n%s", stale, nftBody)
		}
	}
	for _, want := range []string{
		`oifname "neb1" ip saddr 198.18.0.10 return`,
		`oifname "neb1" ip saddr 198.18.0.11 return`,
		`oifname "neb1" ip saddr 172.29.0.0/24 return`,
		`oifname "neb1" ip daddr 172.29.0.0/24 snat to 172.29.0.50`,
		`oifname "neb1" snat to 10.0.1.50`,
		`oifname != "neb1" ip daddr 198.18.0.10 snat to 10.0.1.50`,
		`oifname != "neb1" ip daddr 198.18.0.11 snat to 10.0.1.50`,
	} {
		if !strings.Contains(nftBody, want) {
			t.Fatalf("missing canonical rule %q in:\n%s", want, nftBody)
		}
	}

	// Steady state matching realistic kernel dump must be a complete nft -c / nft -f no-op.
	steadyDump := `table ip nebnat {
	chain post { # handle 10
		type nat hook postrouting priority srcnat - 11; policy accept;
		oifname "neb1" ip saddr 198.18.0.10 return # handle 11
		oifname "neb1" ip saddr 198.18.0.11 return # handle 12
		oifname "neb1" ip saddr 172.29.0.0/24 return # handle 13
		oifname "neb1" ip daddr 172.29.0.0/24 snat to 172.29.0.50 # handle 14
		oifname "neb1" snat to 10.0.1.50 # handle 15
		oifname != "neb1" ip daddr 198.18.0.10 snat to 10.0.1.50 # handle 16
		oifname != "neb1" ip daddr 198.18.0.11 snat to 10.0.1.50 # handle 17
	}
}`
	srSteady := newScripted(map[string]string{
		"nft -a list chain ip nebnat post": steadyDump,
	}, nil)
	r2, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: srSteady, NebulaNetlink: nl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r2, vars, "node-a").nebulaRouting()
	if len(srSteady.CallsMatching("nft -c -f")) != 0 || len(srSteady.CallsMatching("nft -f")) != 0 {
		t.Fatalf("unexpected nft apply on steady-state dump: %v", srSteady.Calls())
	}

	// If nft -c fails, nft -f must NOT run.
	srCheckFail := newScripted(
		map[string]string{"nft -a list chain ip nebnat post": staleDump},
		map[string]bool{"nft -c -f /etc/nebula-nebnat.nft.candidate": true},
	)
	r3, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: srCheckFail, NebulaNetlink: nl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c3 := loadCyc(t, r3, vars, "node-a")
	c3.nebulaRouting()
	if c3.errs == 0 {
		t.Fatal("expected nft -c failure to be counted in cyc.errs")
	}
	if len(srCheckFail.CallsMatching("nft -f")) != 0 {
		t.Fatalf("nft -f ran despite nft -c failure: %v", srCheckFail.Calls())
	}
}

func TestNebulaRoutingNetlinkRulesErrorIsFailClosed(t *testing.T) {
	// Realistic kernel rule dump fixture + erroring nl.Rules() on tinc rollback:
	// MUST preserve pref 1499 (never delete TCP bypass when pref 1500 couldn't be inspected).
	varsTinc := writeVarsDir(t, "interdc_overlay_default: tinc\n")
	sr := newScripted(nil, nil)
	nl, st := newFakeNebulaNetlink()
	nl.Rules = func() ([]netlinkx.Rule, error) {
		return nil, errors.New("netlink EBADF")
	}
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: varsTinc, NebulaCertsDir: t.TempDir(), Runner: sr, NebulaNetlink: nl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, varsTinc, "node-b")
	c.nebulaRouting()
	if len(st.added) != 0 || len(st.deleted) != 0 {
		t.Fatalf("fail-closed violation on nl.Rules() error during tinc rollback: added=%v deleted=%v", st.added, st.deleted)
	}

	// Overlay=nebula with nl.Rules() error: must NOT add pref 1400/1500 or delete any rule.
	varsNeb := writeVarsDir(t, "")
	sr2 := newScripted(nil, nil)
	r2, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: varsNeb, NebulaCertsDir: t.TempDir(), Runner: sr2, NebulaNetlink: nl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r2, varsNeb, "node-b").nebulaRouting()
	if len(st.added) != 0 || len(st.deleted) != 0 {
		t.Fatalf("fail-closed violation on nl.Rules() error during nebula converge: added=%v deleted=%v", st.added, st.deleted)
	}

	// sweepDisabledNebulaNetlink with nl.Rules() error + realistic reserved tables protection:
	c2 := loadCyc(t, r2, varsNeb, "node-b")
	c2.sweepDisabledNebulaNetlink("100", "101", "172.29.0")
	for _, ru := range st.deleted {
		if netlinkx.IsReservedRouteTable(ru.Table) || ru.Priority == 0 || ru.Priority == 32766 || ru.Priority == 32767 {
			t.Fatalf("touched reserved rule/table on nl.Rules() error: %+v", ru)
		}
	}
}

type nebulaStageTestRunner struct {
	onRun func(ctx context.Context, name string, args ...string) (string, error)
}

func (n *nebulaStageTestRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	return n.onRun(ctx, name, args...)
}

func TestNebulaStageCertsBeforeTestFailurePreservesLiveFilesAndCleansTemp(t *testing.T) {
	varsDir := writeVarsDir(t, "interdc_nebula_version: \"\"\n")
	certsDir := t.TempDir()
	hostRoot := t.TempDir()

	// Discover mesh name & net from topology cleanly before converging.
	probeR, err := New(Config{
		NodeName:       "node-b",
		HostRoot:       hostRoot,
		VarsDir:        varsDir,
		NebulaCertsDir: certsDir,
		Runner:         newScripted(nil, nil),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	probeC := loadCyc(t, probeR, varsDir, "node-b")
	net := probeC.t.Vars.Str("interdc_nebula_net")
	meshName := probeC.t.MeshName
	if net == "" || meshName == "" {
		t.Fatalf("unexpected topology net=%q mesh=%q", net, meshName)
	}

	if err := os.MkdirAll(filepath.Join(hostRoot, "dev", "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/null", filepath.Join(hostRoot, "dev", "net", "tun")); err != nil {
		t.Fatal(err)
	}
	nebDir := filepath.Join(hostRoot, "etc", "nebula", net)
	if err := os.MkdirAll(nebDir, 0o755); err != nil {
		t.Fatal(err)
	}
	liveCA := filepath.Join(nebDir, "ca.crt")
	liveHost := filepath.Join(nebDir, "host.crt")
	liveCfg := filepath.Join(nebDir, "config.yaml")
	if err := os.WriteFile(filepath.Join(nebDir, "host.key"), []byte("EXISTING-KEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(liveCA, []byte("OLD-CA\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(liveHost, []byte("OLD-HOST\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(liveCfg, []byte("OLD-CONFIG\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(certsDir, "nebula-ca.crt"), []byte("NEW-CA\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certsDir, "nebula-"+meshName+".crt"), []byte("NEW-HOST\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	failTest := true
	var testCalls int
	var systemctlCalls []string
	runner := &nebulaStageTestRunner{
		onRun: func(_ context.Context, name string, args ...string) (string, error) {
			if name == "nebula" && len(args) >= 3 && args[0] == "-config" && args[2] == "-test" {
				testCalls++
				stagedCfgBytes, rerr := os.ReadFile(filepath.Join(hostRoot, args[1]))
				if rerr != nil {
					t.Fatalf("staged config %q unreadable during -test: %v", args[1], rerr)
				}
				cfgStr := string(stagedCfgBytes)

				// Extract staged ca/cert paths and confirm live files are still OLD-* during -test.
				var stagedCAPath, stagedHostPath string
				for line := range strings.SplitSeq(cfgStr, "\n") {
					trimmed := strings.TrimSpace(line)
					if p, ok := strings.CutPrefix(trimmed, "ca: "); ok {
						stagedCAPath = strings.TrimSpace(p)
					}
					if p, ok := strings.CutPrefix(trimmed, "cert: "); ok {
						stagedHostPath = strings.TrimSpace(p)
					}
				}
				if !strings.Contains(stagedCAPath, ".ca.crt.tmp-") {
					t.Fatalf("staged config pki.ca = %q, want temp staged path", stagedCAPath)
				}
				if !strings.Contains(stagedHostPath, ".host.crt.tmp-") {
					t.Fatalf("staged config pki.cert = %q, want temp staged path", stagedHostPath)
				}
				if b, err := os.ReadFile(filepath.Join(hostRoot, stagedCAPath)); err != nil || string(b) != "NEW-CA\n" {
					t.Fatalf("staged CA = (%q, %v), want NEW-CA", string(b), err)
				}
				if b, err := os.ReadFile(filepath.Join(hostRoot, stagedHostPath)); err != nil || string(b) != "NEW-HOST\n" {
					t.Fatalf("staged host cert = (%q, %v), want NEW-HOST", string(b), err)
				}
				if b, _ := os.ReadFile(liveCA); string(b) != "OLD-CA\n" {
					t.Fatalf("live ca.crt modified before -test passed: %q", string(b))
				}
				if b, _ := os.ReadFile(liveHost); string(b) != "OLD-HOST\n" {
					t.Fatalf("live host.crt modified before -test passed: %q", string(b))
				}
				if b, _ := os.ReadFile(liveCfg); string(b) != "OLD-CONFIG\n" {
					t.Fatalf("live config.yaml modified before -test passed: %q", string(b))
				}
				if failTest {
					return "bad cert", errors.New("exit status 1")
				}
				return "", nil
			}
			if name == "systemctl" {
				systemctlCalls = append(systemctlCalls, strings.Join(args, " "))
				return "inactive", nil
			}
			return "", nil
		},
	}

	nl, _ := newFakeNebulaNetlink()
	r, err := New(Config{
		NodeName:           "node-b",
		HostRoot:           hostRoot,
		VarsDir:            varsDir,
		NebulaCertsDir:     certsDir,
		WatchdogScriptsDir: t.TempDir(),
		Runner:             runner,
		NebulaNetlink:      nl,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Run 1: nebula -test fails -> live ca.crt, host.crt, config.yaml unchanged; zero temp leftovers.
	c1 := loadCyc(t, r, varsDir, "node-b")
	c1.groupNebula()
	if testCalls != 1 {
		t.Fatalf("testCalls = %d, want 1", testCalls)
	}
	if c1.errs == 0 {
		t.Fatal("expected c.errs > 0 after failed nebula -test")
	}
	if len(systemctlCalls) != 0 {
		t.Fatalf("systemctl must not run after failed -test: %v", systemctlCalls)
	}
	for path, want := range map[string]string{liveCA: "OLD-CA\n", liveHost: "OLD-HOST\n", liveCfg: "OLD-CONFIG\n"} {
		if b, _ := os.ReadFile(path); string(b) != want {
			t.Fatalf("%s = %q, want %q preserved after failed -test", path, string(b), want)
		}
	}
	if tmps, _ := filepath.Glob(filepath.Join(nebDir, ".*.tmp-*")); len(tmps) != 0 {
		t.Fatalf("temp files leaked after failed -test: %v", tmps)
	}

	// Run 2: nebula -test passes -> live ca.crt, host.crt, config.yaml promoted atomically cleanly.
	failTest = false
	c2 := loadCyc(t, r, varsDir, "node-b")
	c2.groupNebula()
	if testCalls != 2 {
		t.Fatalf("testCalls = %d, want 2", testCalls)
	}
	if b, _ := os.ReadFile(liveCA); string(b) != "NEW-CA\n" {
		t.Fatalf("live ca.crt = %q, want NEW-CA", string(b))
	}
	if b, _ := os.ReadFile(liveHost); string(b) != "NEW-HOST\n" {
		t.Fatalf("live host.crt = %q, want NEW-HOST", string(b))
	}
	if b, _ := os.ReadFile(liveCfg); !strings.Contains(string(b), "ca: /etc/nebula/"+net+"/ca.crt") ||
		!strings.Contains(string(b), "cert: /etc/nebula/"+net+"/host.crt") {
		t.Fatalf("promoted live config.yaml missing live cert paths:\n%s", string(b))
	}
	if tmps, _ := filepath.Glob(filepath.Join(nebDir, ".*.tmp-*")); len(tmps) != 0 {
		t.Fatalf("temp files leaked after promotion: %v", tmps)
	}
}

func TestNebulaRoutingIgnoresIPv6RulesOnMixedKernelDump(t *testing.T) {
	varsNeb := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	_, mbNet, _ := net.ParseCIDR("172.29.0.0/24")
	_, tgtNet, _ := net.ParseCIDR("10.0.2.20/32")

	// Realistic mixed IPv4 + IPv6 kernel rule dump including reserved tables
	// (0=local:255, 32766=main:254, 32767=default:253) plus IPv6 rules matching
	// Nebula's priorities (1400, 1490, 1499, 1500) that must NOT mask IPv4 rules.
	nl, st := newFakeNebulaNetlink(
		netlinkx.Rule{Family: unix.AF_INET, Priority: 0, Table: unix.RT_TABLE_LOCAL},
		netlinkx.Rule{Family: unix.AF_INET6, Priority: 0, Table: unix.RT_TABLE_LOCAL},
		netlinkx.Rule{Family: unix.AF_INET6, Priority: 1400, Mark: 0x1000, Table: unix.RT_TABLE_MAIN},
		netlinkx.Rule{Family: unix.AF_INET6, Priority: 1490, Dst: mbNet, Table: 101},
		netlinkx.Rule{Family: unix.AF_INET6, Priority: 1499, IPProto: unix.IPPROTO_TCP, Table: unix.RT_TABLE_MAIN, Dport: netlinkx.NewRulePortRange(22, 22)},
		netlinkx.Rule{Family: unix.AF_INET6, Priority: 1499, IPProto: unix.IPPROTO_TCP, Table: unix.RT_TABLE_MAIN, Sport: netlinkx.NewRulePortRange(22, 22)},
		netlinkx.Rule{Family: unix.AF_INET6, Priority: 1500, Dst: tgtNet, Table: 100},
		netlinkx.Rule{Family: unix.AF_INET, Priority: 32766, Table: unix.RT_TABLE_MAIN},
		netlinkx.Rule{Family: unix.AF_INET6, Priority: 32766, Table: unix.RT_TABLE_MAIN},
		netlinkx.Rule{Family: unix.AF_INET, Priority: 32767, Table: unix.RT_TABLE_DEFAULT},
	)
	r, err := New(Config{
		NodeName:       "node-b",
		HostRoot:       t.TempDir(),
		VarsDir:        varsNeb,
		NebulaCertsDir: t.TempDir(),
		Runner:         sr,
		NebulaNetlink:  nl,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, varsNeb, "node-b")
	c.nebulaRouting()

	var saw1400, saw1490, saw1499, saw1500 int
	for _, ru := range st.added {
		if ru.Family != unix.AF_INET {
			t.Fatalf("added non-AF_INET rule: %+v", ru)
		}
		if netlinkx.IsProtectedKernelRule(ru) {
			t.Fatalf("added protected kernel rule: %+v", ru)
		}
		switch ru.Priority {
		case 1400:
			saw1400++
		case 1490:
			saw1490++
		case 1499:
			saw1499++
		case 1500:
			saw1500++
		}
	}
	if saw1400 != 1 || saw1490 != 1 || saw1499 == 0 || saw1500 == 0 {
		t.Fatalf("expected IPv4 rules added despite IPv6 lookalikes; got 1400=%d 1490=%d 1499=%d 1500=%d added=%+v",
			saw1400, saw1490, saw1499, saw1500, st.added)
	}
	for _, ru := range st.deleted {
		if ru.Family != unix.AF_INET || netlinkx.IsProtectedKernelRule(ru) {
			t.Fatalf("deleted non-AF_INET or protected rule: %+v", ru)
		}
	}

	// Verify tinc rollback & disable sweep ignore IPv6 pref-1500 rules and never touch reserved tables.
	varsTinc := writeVarsDir(t, "interdc_overlay_default: tinc\n")
	nlSweep, stSweep := newFakeNebulaNetlink(
		netlinkx.Rule{Family: unix.AF_INET, Priority: 0, Table: unix.RT_TABLE_LOCAL},
		netlinkx.Rule{Family: unix.AF_INET6, Priority: 1500, Dst: tgtNet, Table: 100},
		netlinkx.Rule{Family: unix.AF_INET, Priority: 32766, Table: unix.RT_TABLE_MAIN},
		netlinkx.Rule{Family: unix.AF_INET, Priority: 32767, Table: unix.RT_TABLE_DEFAULT},
	)
	rSweep, err := New(Config{
		NodeName:       "node-b",
		HostRoot:       t.TempDir(),
		VarsDir:        varsTinc,
		NebulaCertsDir: t.TempDir(),
		Runner:         newScripted(nil, nil),
		NebulaNetlink:  nlSweep,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cSweep := loadCyc(t, rSweep, varsTinc, "node-b")
	cSweep.sweepDisabledNebulaNetlink("100", "101", "172.29.0")
	for _, ru := range stSweep.deleted {
		if ru.Priority == 1500 || netlinkx.IsProtectedKernelRule(ru) || netlinkx.IsReservedRouteTable(ru.Table) {
			t.Fatalf("sweepDisabledNebulaNetlink deleted IPv6 pref-1500 or reserved rule: %+v", ru)
		}
	}
}

func TestNebulaRouting_UsesSingleRouteSessionAndHandlesOpenError(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	nl, st := newFakeNebulaNetlink()
	var sessionCalls int
	nl.WithSession = func(fn func(*NebulaNetlink) error) error {
		sessionCalls++
		scoped := *nl
		scoped.WithSession = nil
		return fn(&scoped)
	}

	r, err := New(Config{
		NodeName:       "node-b",
		HostRoot:       t.TempDir(),
		VarsDir:        vars,
		NebulaCertsDir: t.TempDir(),
		Runner:         sr,
		NebulaNetlink:  nl,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	c.nebulaRouting()
	if sessionCalls != 1 {
		t.Fatalf("nebulaRouting WithSession calls = %d, want 1", sessionCalls)
	}
	if len(st.added) == 0 {
		t.Fatal("expected nebulaRouting to add rules via scoped session")
	}

	c.sweepDisabledNebulaNetlink("100", "101", "172.29.0")
	if sessionCalls != 2 {
		t.Fatalf("sweepDisabledNebulaNetlink WithSession calls = %d, want 2 total", sessionCalls)
	}

	// Session open failure must still degrade gracefully without panicking or crashing.
	nlFail := &NebulaNetlink{
		WithSession: func(func(*NebulaNetlink) error) error {
			return errors.New("setns failed")
		},
	}
	rFail, err := New(Config{
		NodeName:       "node-b",
		HostRoot:       t.TempDir(),
		VarsDir:        vars,
		NebulaCertsDir: t.TempDir(),
		Runner:         newScripted(nil, nil),
		NebulaNetlink:  nlFail,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, rFail, vars, "node-b").nebulaRouting()
	loadCyc(t, rFail, vars, "node-b").sweepDisabledNebulaNetlink("100", "101", "172.29.0")
}

func TestNebulaUpScriptPref1500ReservedTableAndForeignRuleGuard(t *testing.T) {
	// M-04: nebula-up.sh.j2 must skip kernel reserved tables (0|252|253|254|255)
	// and preserve non-$PUB foreign pref-1500 rules.
	vars, certs, hostRoot, dl := nebulaConvergeFixture(t)
	sr := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
	}, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: hostRoot,
		VarsDir: vars, NebulaCertsDir: certs, Runner: sr, DownloadDir: dl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r, vars, "node-b").groupNebula()
	up := hostRead(t, r, "/etc/nebula/interdc/nebula-up.sh")
	if !strings.Contains(up, `0|252|253|254|255) continue ;;`) {
		t.Fatalf("nebula-up.sh missing reserved-table guard in pref-1500 loop:\n%s", up)
	}
	if !strings.Contains(up, `*) [ "$t" != "$PUB" ] || ip rule del pref 1500 to "$d" lookup "$t"`) {
		t.Fatalf("nebula-up.sh deleting foreign non-$PUB pref-1500 rules:\n%s", up)
	}
}

func TestNebulaConfigChangeRetriesFailedReload(t *testing.T) {
	// M-03: Failed SIGHUP reload after config.yaml/ca.crt update must be retried
	// on subsequent cycles once cooldown expires.
	vars, certs, hostRoot, dl := nebulaConvergeFixture(t)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	clk := timex.NewCell(func() time.Time { return now })
	cfgFor := func(sr *testutil.FakeRunner) Config {
		return Config{
			NodeName:       "node-b",
			HostRoot:       hostRoot,
			VarsDir:        vars,
			NebulaCertsDir: certs,
			Runner:         sr,
			DownloadDir:    dl,
			Clock:          clk,
		}
	}
	sr1 := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
	}, nil)
	r1, err := New(cfgFor(sr1), nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r1, vars, "node-b").groupNebula()

	// Rotate the CA source (same host.crt) and fail systemctl reload once.
	if err := os.WriteFile(filepath.Join(certs, "nebula-ca.crt"), []byte("-----BEGIN NEBULA CA-----\nrotated\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sr2 := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
		"is-active nebula@interdc":       "active",
	}, nil)
	sr2.FailOn("systemctl reload nebula@interdc.service", errors.New("dbus timeout"))
	r2, err := New(cfgFor(sr2), nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r2, vars, "node-b").groupNebula()
	if len(sr2.CallsMatching("systemctl reload nebula@interdc.service")) != 1 {
		t.Fatalf("expected 1 failed reload attempt, got %v", sr2.Calls())
	}

	// After cooldown, config/ca mismatch triggers retry even though files didn't change again!
	now = now.Add(20 * time.Minute)
	sr3 := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
		"is-active nebula@interdc":       "active",
	}, nil)
	r3, err := New(cfgFor(sr3), nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r3, vars, "node-b").groupNebula()
	if len(sr3.CallsMatching("systemctl reload nebula@interdc.service")) != 1 {
		t.Fatalf("expected reload retry after ca.crt failure, got %v", sr3.Calls())
	}

	// Non-reloadable config.yaml change (interdc_nebula_port -> listen.port + static_host_map)
	// whose restart fails must also retry restart after cooldown.
	if err := os.WriteFile(filepath.Join(vars, "cluster.yaml"), []byte("interdc_nebula_port: 45671\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sr4 := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
		"is-active nebula@interdc":       "active",
	}, nil)
	sr4.FailOn("systemctl restart nebula@interdc.service", errors.New("restart failed"))
	r4, err := New(cfgFor(sr4), nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r4, vars, "node-b").groupNebula()
	if len(sr4.CallsMatching("systemctl restart nebula@interdc.service")) != 1 {
		t.Fatalf("expected 1 failed restart attempt, got %v", sr4.Calls())
	}

	now = now.Add(20 * time.Minute)
	sr5 := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
		"is-active nebula@interdc":       "active",
	}, nil)
	r5, err := New(cfgFor(sr5), nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r5, vars, "node-b").groupNebula()
	if len(sr5.CallsMatching("systemctl restart nebula@interdc.service")) != 1 {
		t.Fatalf("expected restart retry after config.yaml failure, got %v", sr5.Calls())
	}
}

func TestNebulaUpScriptAnchoredGrepPreventsLookup100Collision(t *testing.T) {
	// L-03: Unanchored `grep -q "to $d lookup $PUB"` matched `lookup 100` when PUB=10.
	vars, certs, hostRoot, dl := nebulaConvergeFixture(t)
	if err := os.WriteFile(filepath.Join(vars, "cluster.yaml"), []byte("interdc_nebula_table_pub: \"10\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sr := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
	}, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: hostRoot,
		VarsDir: vars, NebulaCertsDir: certs, Runner: sr, DownloadDir: dl}, nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r, vars, "node-b").groupNebula()
	up := hostRead(t, r, "/etc/nebula/interdc/nebula-up.sh")
	for _, want := range []string{
		`grep -Eq "fwmark 0x1000($| )"`,
		`grep -Eq "to ${d} lookup ${PUB}($| )"`,
		`grep -Eq "to 172.29.0\.0/24 lookup ${MARK}($| )"`,
	} {
		if !strings.Contains(up, want) {
			t.Fatalf("nebula-up.sh missing anchored grep %q:\n%s", want, up)
		}
	}

	// Behavioral verification with real grep -E: `lookup 100` must NOT match `PUB=10`.
	cmdMismatch := exec.CommandContext(context.Background(), "sh", "-c",
		`printf '1500:\tfrom all to 10.0.1.10 lookup 100\n' | grep -Eq "to 10.0.1.10 lookup 10($| )"`)
	if cmdMismatch.Run() == nil {
		t.Fatal("anchored grep falsely matched lookup 100 for PUB=10")
	}
	cmdMatch := exec.CommandContext(context.Background(), "sh", "-c",
		`printf '1500:\tfrom all to 10.0.1.10 lookup 10\n' | grep -Eq "to 10.0.1.10 lookup 10($| )"`)
	if err := cmdMatch.Run(); err != nil {
		t.Fatalf("anchored grep failed to match exact lookup 10: %v", err)
	}
}

func TestNebulaImmediateRestartHeldDuringMaintenanceAndResumed(t *testing.T) {
	vars, certs, hostRoot, dl := nebulaConvergeFixture(t)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	clk := timex.NewCell(func() time.Time { return now })
	held := true
	coord := &nodecoord.Coord{
		Now: clk.Now,
		GetAnnos: func(context.Context) (map[string]string, error) {
			if held {
				return map[string]string{
					nodecond.AnnoClusterMaintenanceUntil: now.Add(time.Hour).UTC().Format(time.RFC3339),
				}, nil
			}
			return map[string]string{}, nil
		},
	}

	sr1 := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
		"is-active nebula@interdc":       "active",
	}, nil)
	r1, err := New(Config{
		Base:     subframe.Base{Clock: clk, HostRoot: hostRoot},
		NodeName: "node-b",
		VarsDir:  vars, NebulaCertsDir: certs, Runner: sr1, DownloadDir: dl,
		Coord: coord,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Initial change triggers needRestart (new config.yaml), but maintenance hold suppresses restart.
	loadCyc(t, r1, vars, "node-b").groupNebula()
	if len(sr1.CallsMatching("systemctl restart nebula@interdc.service")) != 0 {
		t.Fatalf("nebula restarted despite maintenance hold: %v", sr1.Calls())
	}
	if len(sr1.CallsMatching("systemctl reload nebula@interdc.service")) != 0 {
		t.Fatalf("nebula reloaded despite maintenance hold: %v", sr1.Calls())
	}
	if got := r1.state.ReadString("nebula-restart-pending-interdc"); got != "1" {
		t.Fatalf("expected restart pending flag=1 while held, got %q", got)
	}

	// Once maintenance ends, next cycle executes the deferred restart even with no further file diffs.
	held = false
	now = now.Add(2 * time.Minute) // expire coord cache
	sr2 := newScripted(map[string]string{
		"/usr/local/bin/nebula -version": "Version: 1.11.2",
		"is-active nebula@interdc":       "active",
	}, nil)
	r2, err := New(Config{
		Base:     subframe.Base{Clock: clk, HostRoot: hostRoot},
		NodeName: "node-b",
		VarsDir:  vars, NebulaCertsDir: certs, Runner: sr2, DownloadDir: dl,
		Coord: coord,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, r2, vars, "node-b").groupNebula()
	if len(sr2.CallsMatching("systemctl restart nebula@interdc.service")) != 1 {
		t.Fatalf("expected deferred restart once maintenance cleared, got %v", sr2.Calls())
	}
}

func TestNebulaRoutingNetlinkSessionErrorRecordsCycleError(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	r, err := New(Config{
		NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr,
		NebulaNetlink: &NebulaNetlink{
			WithSession: func(func(*NebulaNetlink) error) error {
				return errors.New("setns failed")
			},
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	c.nebulaRouting()
	if c.errs == 0 {
		t.Fatal("expected nebulaRouting to call noteErr when netlink session open fails")
	}
}

func TestNebulaDirectDisableRemovesPref1499AndTCPMSSPreservingKernelRules(t *testing.T) {
	t.Run("removes_owned_pref1499_after_pref1500_and_present_tcpmss_rules", func(t *testing.T) {
		vars := writeVarsDir(t, "interdc_nebula_enabled: false\n")
		sr := newScripted(nil, map[string]bool{
			// Simulate liqo+ TCPMSS absent in POSTROUTING so -D must not fire for it.
			"iptables -w 5 -t mangle -C POSTROUTING -o liqo+ -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu": true,
		})

		foreign1499 := newIPv4Rule(1499, unix.RT_TABLE_MAIN)
		foreign1499.IPProto = unix.IPPROTO_TCP
		foreign1499.Dport = netlinkx.NewRulePortRange(8080, 8080)

		ipv61499 := netlinkx.Rule{
			Family:   unix.AF_INET6,
			Priority: 1499,
			IPProto:  unix.IPPROTO_TCP,
			Table:    unix.RT_TABLE_MAIN,
			Dport:    netlinkx.NewRulePortRange(22, 22),
		}
		ipv61500 := netlinkx.Rule{
			Family:   unix.AF_INET6,
			Priority: 1500,
			Table:    100,
			Dst:      parseIPv4Net("10.0.1.10"),
		}
		seed1500 := newIPv4Rule(1500, 100)
		seed1500.Dst = parseIPv4Net("10.0.1.10")
		seed1490 := newIPv4Rule(1490, 101)
		seed1490.Dst = parseIPv4Net("172.29.0.0/24")

		seedRules := []netlinkx.Rule{
			newIPv4Rule(0, unix.RT_TABLE_LOCAL),
			{Family: unix.AF_INET6, Priority: 0, Table: unix.RT_TABLE_LOCAL},
			newIPv4Rule(32766, unix.RT_TABLE_MAIN),
			{Family: unix.AF_INET6, Priority: 32766, Table: unix.RT_TABLE_MAIN},
			newIPv4Rule(32767, unix.RT_TABLE_DEFAULT),
			ipv61499,
			ipv61500,
			foreign1499,
			seed1500,
			seed1490,
		}
		seedRules = append(seedRules, tcpPortBypassRules("22")...)
		seedRules = append(seedRules, tcpPortBypassRules("6443")...)

		nl, st := newFakeNebulaNetlink(seedRules...)
		r, err := New(Config{
			NodeName: "node-b", HostRoot: t.TempDir(),
			VarsDir: vars, Runner: sr, NebulaNetlink: nl,
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		loadCyc(t, r, vars, "node-b").groupNebula()

		// Verify pref-1500 deleted strictly before pref-1499.
		idx1500, idx1499 := -1, -1
		for i, op := range st.ops {
			if op == "del:1500" && idx1500 < 0 {
				idx1500 = i
			}
			if op == "del:1499" && idx1499 < 0 {
				idx1499 = i
			}
		}
		if idx1500 < 0 || idx1499 < 0 || idx1500 >= idx1499 {
			t.Fatalf("direct disable must delete pref-1500 (%d) before pref-1499 (%d): ops=%v", idx1500, idx1499, st.ops)
		}

		// Verify owned 22 & 6443 dport/sport removed, and kernel/IPv6/foreign rules untouched.
		var del22D, del22S, del6443D, del6443S bool
		for _, ru := range st.deleted {
			if ru.Family != unix.AF_INET || netlinkx.IsProtectedKernelRule(ru) {
				t.Fatalf("deleted non-IPv4 or protected kernel rule: %+v", ru)
			}
			if sameTCPRule(ru, foreign1499) {
				t.Fatalf("deleted foreign pref-1499 rule (port 8080): %+v", ru)
			}
			if ru.Priority == 1499 && ru.Dport != nil && ru.Dport.Start == 22 {
				del22D = true
			}
			if ru.Priority == 1499 && ru.Sport != nil && ru.Sport.Start == 22 {
				del22S = true
			}
			if ru.Priority == 1499 && ru.Dport != nil && ru.Dport.Start == 6443 {
				del6443D = true
			}
			if ru.Priority == 1499 && ru.Sport != nil && ru.Sport.Start == 6443 {
				del6443S = true
			}
		}
		if !del22D || !del22S || !del6443D || !del6443S {
			t.Fatalf("missing owned pref-1499 deletes (22d=%v 22s=%v 6443d=%v 6443s=%v) deleted=%+v",
				del22D, del22S, del6443D, del6443S, st.deleted)
		}

		// Verify TCPMSS mangle cleanup is scoped strictly to the Nebula device (neb1)
		// and NEVER deletes cilium_wg0 or liqo+ clamps owned outside Nebula.
		for _, want := range []string{
			"iptables -w 5 -t mangle -D POSTROUTING -o neb1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
			"iptables -w 5 -t mangle -D FORWARD -o neb1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		} {
			if len(sr.CallsMatching(want)) != 1 {
				t.Fatalf("missing expected Nebula TCPMSS delete %q; calls=%v", want, sr.Calls())
			}
		}
		for _, forbidden := range []string{
			"iptables -w 5 -t mangle -D POSTROUTING -o cilium_wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
			"iptables -w 5 -t mangle -D FORWARD -o cilium_wg0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
			"iptables -w 5 -t mangle -D POSTROUTING -o liqo+ -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
			"iptables -w 5 -t mangle -D FORWARD -o liqo+ -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
		} {
			if len(sr.CallsMatching(forbidden)) != 0 {
				t.Fatalf("sweepDisabledNebulaTCPMSS must not delete non-Nebula clamp %q: calls=%v", forbidden, sr.Calls())
			}
		}
	})

	t.Run("never_touches_lo_when_dev_is_lo", func(t *testing.T) {
		vars := writeVarsDir(t, "interdc_nebula_enabled: false\ninterdc_nebula_dev: lo\n")
		sr := newScripted(nil, nil)
		nl, _ := newFakeNebulaNetlink()
		syncCalled := false
		nl.RouteSyncOwnedCIDRDev = func([]*net.IPNet, string) error {
			syncCalled = true
			return nil
		}
		r, err := New(Config{
			NodeName: "node-b", HostRoot: t.TempDir(),
			VarsDir: vars, Runner: sr, NebulaNetlink: nl,
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		loadCyc(t, r, vars, "node-b").groupNebula()
		if syncCalled {
			t.Fatal("RouteSyncOwnedCIDRDev called for dev=lo")
		}
		if len(sr.CallsMatching("-o lo")) != 0 {
			t.Fatalf("iptables touched loopback interface lo: %v", sr.Calls())
		}
	})

	t.Run("fail_closed_on_rules_dump_error_preserves_pref1499", func(t *testing.T) {
		vars := writeVarsDir(t, "interdc_nebula_enabled: false\n")
		sr := newScripted(nil, nil)
		nl, st := newFakeNebulaNetlink()
		nl.Rules = func() ([]netlinkx.Rule, error) {
			return nil, errors.New("netlink EBADF")
		}
		r, err := New(Config{
			NodeName: "node-b", HostRoot: t.TempDir(),
			VarsDir: vars, Runner: sr, NebulaNetlink: nl,
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		loadCyc(t, r, vars, "node-b").groupNebula()
		for _, ru := range st.deleted {
			if ru.Priority == 1499 {
				t.Fatalf("deleted pref-1499 despite Rules() failing: %+v", ru)
			}
		}
	})
}

func TestNebulaUpScriptNebnatOrderMatchesConvergeNoReload(t *testing.T) {
	vars := writeVarsDir(t, "interdc_nebula_enabled: true\n")
	patchVarsFile(t, vars, "interdc_nodes.yaml", `node-a:
  name: a
  ip: 10.0.1.50
  site: s1
  hub: true
  pod_cidr: 10.244.1.0/24
  relay:
    - ip: 198.18.0.10
    - ip: 198.18.0.11
`)
	srRender := newScripted(nil, nil)
	rRender, err := New(Config{
		NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: srRender,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cRender := loadCyc(t, rRender, vars, "node-a")
	renderedBytes, err := rRender.render("nebula-up.sh.j2", cRender.tplCtx())
	if err != nil {
		t.Fatalf("render nebula-up.sh.j2: %v", err)
	}
	script := string(renderedBytes)

	// Simulate executing every `nft insert rule ip nebnat post ...` (prepend)
	// and `nft add rule ip nebnat post ...` (append) line in script order on
	// an empty chain.
	var chain []string
	for line := range strings.SplitSeq(script, "\n") {
		trimmed := strings.TrimSpace(line)
		var op, expr string
		if _, after, ok := strings.Cut(trimmed, "nft insert rule ip nebnat post "); ok {
			op, expr = "insert", after
		} else if _, after, ok := strings.Cut(trimmed, "nft add rule ip nebnat post "); ok {
			op, expr = "add", after
		} else {
			continue
		}
		expr = strings.ReplaceAll(expr, "$DEV", `"neb1"`)
		expr = strings.ReplaceAll(expr, "$s", "172.29.0.0")
		if op == "insert" {
			chain = append([]string{expr}, chain...)
		} else {
			chain = append(chain, expr)
		}
	}

	want := desiredNebnatRules("neb1", "10.0.1.50", "172.29.0.50", "172.29.0",
		[]string{"198.18.0.10", "198.18.0.11"}, "10.244.1.0/24")
	if !slices.Equal(chain, want) {
		t.Fatalf("nebula-up.sh nebnat chain order mismatches desiredNebnatRules:\n got: %q\nwant: %q\nscript:\n%s",
			chain, want, script)
	}

	// Feed the simulated nft list output into convergeNebnatNFT and prove
	// first-cycle convergence is a complete no-op (zero nft -c / nft -f).
	var dump strings.Builder
	dump.WriteString("table ip nebnat {\n\tchain post { # handle 1\n\t\ttype nat hook postrouting priority srcnat - 11; policy accept;\n")
	for i, ru := range chain {
		fmt.Fprintf(&dump, "\t\t%s # handle %d\n", ru, i+2)
	}
	dump.WriteString("\t}\n}\n")

	srConv := newScripted(map[string]string{
		"nft -a list chain ip nebnat post": dump.String(),
	}, nil)
	rConv, err := New(Config{
		NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: srConv,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	loadCyc(t, rConv, vars, "node-a").convergeNebnatNFT("neb1", "10.0.1.50", "172.29.0.50", "172.29.0")
	if len(srConv.CallsMatching("nft -c -f")) != 0 || len(srConv.CallsMatching("nft -f")) != 0 {
		t.Fatalf("convergeNebnatNFT reloaded redundantly on first cycle after nebula-up.sh: %v", srConv.Calls())
	}
}
