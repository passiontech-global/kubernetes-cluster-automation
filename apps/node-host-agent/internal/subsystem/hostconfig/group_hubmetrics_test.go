// group_hubmetrics_test.go — hub metrics firewall: HUBMETRICS
// iptables rebuild (incl. injected-IP refusal), node-exporter
// textfile drop-in, and the pinned deb download/verify/install.
package hostconfig

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// ---------- hub-metrics-fw ----------

func TestHubMetricsFWRendersDualStackInetAndPreservesLoopback(t *testing.T) {
	vars := writeVarsDir(t, "hub_metrics_extra_ports: [2380, 2381]\n")
	patchVarsFile(t, vars, "interdc_nodes.yaml", `node-a:
  name: a
  ip: 10.0.1.10
  ip6: fd00:10::10
  site: s1
  hub: true
node-b:
  name: b
  ip: 10.0.2.20
  ip6: fd00:10::20
  site: s2
`)
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Standalone: true, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-a")
	c.groupHubMetricsFW()
	if c.errs != 0 {
		t.Fatalf("c.errs = %d, want 0", c.errs)
	}

	di := hostRead(t, r, "/etc/systemd/system/prometheus-node-exporter.service.d/textfile.conf")
	if !strings.Contains(di, "--collector.textfile.directory=/var/lib/node-exporter/textfile") {
		t.Fatalf("bad textfile drop-in:\n%s", di)
	}
	nft := hostRead(t, r, "/etc/hubmetrics-guard.nft")
	for _, want := range []string{
		"destroy table ip6 hubmetrics_guard",
		"destroy table inet hubmetrics_guard",
		"table inet hubmetrics_guard {",
		`iifname "lo" accept`,
		"ip saddr { 10.0.1.10, 10.0.2.20, 172.29.0.0/24 } tcp dport { 9100, 9115, 2380, 2381 } accept",
		"ip6 saddr { fd00:10::10, fd00:10::20 } tcp dport { 9100, 9115, 2380, 2381 } accept",
		"tcp dport { 9100, 9115, 2380, 2381 } drop",
	} {
		if !strings.Contains(nft, want) {
			t.Fatalf("hubmetrics-guard.nft missing %q:\n%s", want, nft)
		}
	}
	// iifname "lo" accept MUST precede allow and drop rules.
	loIdx := strings.Index(nft, `iifname "lo" accept`)
	v4Idx := strings.Index(nft, "ip saddr {")
	v6Idx := strings.Index(nft, "ip6 saddr {")
	dropIdx := strings.Index(nft, "tcp dport { 9100, 9115, 2380, 2381 } drop")
	if !(loIdx > 0 && loIdx < v4Idx && v4Idx < v6Idx && v6Idx < dropIdx) {
		t.Fatalf("unexpected rule ordering in hubmetrics-guard.nft:\n%s", nft)
	}
	if len(sr.CallsMatching("nft -c -f /etc/hubmetrics-guard.nft.candidate")) != 1 {
		t.Fatalf("expected nft -c validation of candidate, calls=%v", sr.Calls())
	}
	if len(sr.CallsMatching("systemctl restart hubmetrics-guard.service")) != 1 {
		t.Fatalf("expected hubmetrics-guard.service restart on initial deploy, calls=%v", sr.Calls())
	}
	if len(sr.CallsMatching("systemctl enable prometheus-node-exporter.service")) == 0 ||
		len(sr.CallsMatching("systemctl start prometheus-node-exporter.service")) == 0 {
		t.Fatal("node-exporter not enabled+started")
	}
}

// ---------- hub-metrics-fw: node_exporter deb install ----------

func TestHubMetricsNexpSkipsWhenVersionMatches(t *testing.T) {
	vars := writeVarsDir(t, `interdc_nexp_version: "1.7.0-1ubuntu0.3"
interdc_nexp_deb_url: "http://127.0.0.1:1/never-used.deb"
interdc_nexp_deb_sha256: "deadbeef"
interdc_nexp_deb_file: "nexp.deb"
`)
	// dpkg reports the pinned version already installed → the whole
	// download/verify/install chain must be skipped (ansible `when`).
	sr := newScripted(map[string]string{
		"dpkg-query -W -f=${Status} ${Version} prometheus-node-exporter": "install ok installed 1.7.0-1ubuntu0.3",
	}, nil)
	r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Standalone: true, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-a")
	c.groupHubMetricsFW()
	if len(sr.CallsMatching("apt-get install -y /var/lib/node-watchdog/downloads/nexp.deb")) > 0 {
		t.Fatalf("deb install ran despite matching version: %v",
			sr.CallsMatching("apt-get"))
	}
	if len(sr.CallsMatching("systemctl enable prometheus-node-exporter.service")) == 0 {
		t.Fatal("node-exporter not enabled")
	}
}

// TestHubMetricsNexpSkipsNewerVersion — installed NEWER than the pin
// satisfies it (unattended-upgrades/security pocket): no download,
// no apt-get — apt would refuse the downgrade (same exit-100 loop
// class as the T12 haproxy deb fix, incident 2026-11-05).
func TestHubMetricsNexpSkipsNewerVersion(t *testing.T) {
	deb := []byte("fake-deb-payload")
	sum := sha256.Sum256(deb)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(deb)
	}))
	t.Cleanup(srv.Close)
	vars := writeVarsDir(t, fmt.Sprintf(`interdc_nexp_version: "1.7.0-1ubuntu0.3"
interdc_nexp_deb_url: "%s/nexp.deb"
interdc_nexp_deb_sha256: "%x"
`, srv.URL, sum))
	sr := newScripted(map[string]string{
		"dpkg-query -W -f=${Status} ${Version} prometheus-node-exporter": "install ok installed 1.7.0-1ubuntu0.4",
	}, nil)
	r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Standalone: true, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-a")
	c.groupHubMetricsFW()
	if len(sr.CallsMatching("apt-get install")) > 0 {
		t.Fatalf("newer node_exporter triggered deb install: %v",
			sr.CallsMatching("apt-get"))
	}
	if len(sr.CallsMatching("dpkg --compare-versions")) == 0 {
		t.Fatal("version compare not run")
	}
}

func TestHubMetricsNexpInstallsPinnedDeb(t *testing.T) {
	deb := []byte("fake-deb-payload")
	sum := sha256.Sum256(deb)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(deb)
	}))
	t.Cleanup(srv.Close)
	vars := writeVarsDir(t, fmt.Sprintf(`interdc_nexp_version: "1.7.0-1ubuntu0.3"
interdc_nexp_deb_url: "%s/nexp.deb"
interdc_nexp_deb_sha256: "%x"
`, srv.URL, sum))
	// dpkg-query empty (package absent) → download → sha256 verify →
	// apt-get install /var/lib/node-watchdog/downloads/<basename> (deb_file defaults to the URL
	// basename, ansible `| basename` parity).
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Standalone: true, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-a")
	c.groupHubMetricsFW()
	if len(sr.CallsMatching("apt-get install -y /var/lib/node-watchdog/downloads/nexp.deb")) == 0 {
		t.Fatalf("deb install not invoked: %v", sr.CallsMatching("apt"))
	}
	staged := filepath.Join(r.cfg.HostRoot, "/var/lib/node-watchdog/downloads/nexp.deb")
	got, err := os.ReadFile(staged)
	if err != nil || sha256.Sum256(got) != sum {
		t.Fatalf("staged deb missing/corrupt: %v", err)
	}
}

func TestHubMetricsNexpRejectsBadSHA(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("tampered"))
	}))
	t.Cleanup(srv.Close)
	vars := writeVarsDir(t, fmt.Sprintf(`interdc_nexp_version: "9.9.9"
interdc_nexp_deb_url: "%s/nexp.deb"
interdc_nexp_deb_sha256: "%s"
`, srv.URL, strings.Repeat("0", 64)))
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Standalone: true, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-a")
	c.groupHubMetricsFW()
	if len(sr.CallsMatching("apt-get install")) > 0 {
		t.Fatalf("install ran despite sha256 mismatch: %v", sr.CallsMatching("apt-get"))
	}
}

func TestHubMetricsNexpNoPinsNoOp(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Standalone: true, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-a")
	c.groupHubMetricsFW()
	if len(sr.CallsMatching("dpkg-query")) > 0 || len(sr.CallsMatching("apt-get")) > 0 {
		t.Fatalf("deb chain ran without pins: %v", sr.Calls())
	}
}

func TestHubMetricsFWSkipsContainer(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	c.groupHubMetricsFW()
	if len(sr.CallsMatching("HUBMETRICS")) > 0 {
		t.Fatal("HUBMETRICS touched on a non-standalone host")
	}
	if hostExists(r, "/etc/systemd/system/prometheus-node-exporter.service.d/textfile.conf") {
		t.Fatal("drop-in written on a non-standalone host")
	}
}

func TestHubMetricsFWPrunesStandaloneGuardOnClusterNode(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	sr.FailOn("nft delete table ip6 hubmetrics_guard", errors.New("Error: Could not process rule: No such file or directory"))
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/etc/systemd/system/hubmetrics-guard.service", "[Service]\n")
	hostWrite(t, r, "/etc/hubmetrics-guard.nft", "table inet hubmetrics_guard {}\n")
	hostWrite(t, r, "/etc/systemd/system/hubmetrics-v6-guard.service", "[Service]\n")
	hostWrite(t, r, "/etc/hubmetrics-v6-guard.nft", "table ip6 hubmetrics_guard {}\n")

	c := loadCyc(t, r, vars, "node-b")
	c.groupHubMetricsFW()
	if c.errs != 0 {
		t.Fatalf("unexpected errs = %d on not-found ip6 table cleanup", c.errs)
	}
	for _, want := range []string{
		"systemctl disable --now hubmetrics-guard.service",
		"systemctl disable --now hubmetrics-v6-guard.service",
		"systemctl daemon-reload",
		"nft delete table inet hubmetrics_guard",
		"nft delete table ip6 hubmetrics_guard",
	} {
		if len(sr.CallsMatching(want)) == 0 {
			t.Fatalf("missing cleanup call %q in calls=%v", want, sr.Calls())
		}
	}
	for _, p := range []string{
		"/etc/systemd/system/hubmetrics-guard.service",
		"/etc/hubmetrics-guard.nft",
		"/etc/systemd/system/hubmetrics-v6-guard.service",
		"/etc/hubmetrics-v6-guard.nft",
	} {
		if hostExists(r, p) {
			t.Fatalf("leftover standalone guard file %s not removed", p)
		}
	}

	// Idempotent second pass skips systemctl disable/daemon-reload once files are gone.
	sr.ClearLog()
	c2 := loadCyc(t, r, vars, "node-b")
	c2.groupHubMetricsFW()
	if len(sr.CallsMatching("systemctl disable")) != 0 || len(sr.CallsMatching("systemctl daemon-reload")) != 0 {
		t.Fatalf("unexpected systemctl calls after cleanup: %v", sr.Calls())
	}

	// Real nft failure increments c.errs.
	srErr := newScripted(nil, nil)
	srErr.FailOn("nft delete table inet hubmetrics_guard", errors.New("operation not permitted"))
	rErr, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(), VarsDir: vars, Runner: srErr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cErr := loadCyc(t, rErr, vars, "node-b")
	cErr.groupHubMetricsFW()
	if cErr.errs == 0 {
		t.Fatal("expected c.errs > 0 on EPERM deleting hubmetrics_guard nft table")
	}
}

// TestHubMetricsNFTRefusesBadIP — a mesh node ip with shell/nft
// metachars empties the whole ruleset (fail closed).
func TestHubMetricsNFTRefusesBadIP(t *testing.T) {
	vars := writeVarsDir(t, "")
	if err := os.WriteFile(filepath.Join(vars, "interdc_nodes.yaml"), []byte(`node-a:
  name: a
  ip: "10.0.1.10;touch /tmp/pwned"
  site: s1
  hub: true
`), 0o644); err != nil {
		t.Fatal(err)
	}
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-a")
	if s := c.hubMetricsNFT(); s != "" {
		t.Fatalf("ruleset rendered with injected ip:\n%s", s)
	}
	if c.errs == 0 {
		t.Fatal("injected node ip not counted")
	}
}

// TestHubMetricsDebInstallFailureCounts — pinned install where
// apt-get fails: counted once, the unit/nft converge continues (the
// deb failure must not skip the firewall).
func TestHubMetricsDebInstallFailureCounts(t *testing.T) {
	deb := []byte("!<arch>\ndebian-binary\n")
	url, sum := rawServer(t, deb)
	cluster := fmt.Sprintf(`interdc_nexp_version: "1.8.2"
interdc_nexp_deb_url: %q
interdc_nexp_deb_sha256: %q
interdc_nexp_deb_file: "node-exporter.deb"
`, url, sum)
	vars := writeVarsDir(t, cluster)
	sr := newScripted(nil, nil)
	sr.FailOn("apt-get install -y /var/lib/node-watchdog/downloads/node-exporter.deb", nil)
	r, err := New(Config{NodeName: "hub-vm", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Standalone: true, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "hub-vm")
	c.groupHubMetricsFW()
	if c.errs != 1 {
		t.Fatalf("errs = %d, want exactly the deb install failure", c.errs)
	}
	// The firewall converge still ran.
	if !hostExists(r, "/etc/systemd/system/prometheus-node-exporter.service.d/textfile.conf") {
		t.Fatal("textfile drop-in not converged despite the deb failure")
	}
}

// TestHubMetricsScriptScalarNode — a scalar (non-mapping) registry
// entry is skipped when collecting the whitelist IPs; the script
// still renders with the remaining mesh IPs.
func TestHubMetricsScriptScalarNode(t *testing.T) {
	vars := writeVarsDir(t, "")
	patchVarsFile(t, vars, "interdc_nodes.yaml", `node-a:
  name: a
  ip: 10.0.1.10
  site: s1
node-b:
  name: b
  ip: 10.0.2.20
  site: s2
node-c: gateway-vm
`)
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "hub-vm", HostRoot: t.TempDir(),
		VarsDir: vars, Standalone: true, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "hub-vm")
	nft := c.hubMetricsNFT()
	if nft == "" {
		t.Fatal("hub metrics nft ruleset skipped although the vars are safe")
	}
	for _, want := range []string{"10.0.1.10", "10.0.2.20", "172.29.0.0/24", `iifname "lo" accept`} {
		if !strings.Contains(nft, want) {
			t.Fatalf("whitelist nft missing %q:\n%s", want, nft)
		}
	}
	if strings.Contains(nft, "gateway-vm") {
		t.Fatal("scalar registry entry leaked into the nft ruleset")
	}
	if c.errs != 0 {
		t.Fatalf("scalar node counted errors: %d", c.errs)
	}
}

func TestHubMetricsFWIdempotentStalePortPruneAndLegacyCleanup(t *testing.T) {
	t.Run("idempotent_reconverge_skips_nft_restart", func(t *testing.T) {
		vars := writeVarsDir(t, "hub_metrics_extra_ports: [2380]\n")
		sr := newScripted(map[string]string{
			"systemctl is-active hubmetrics-guard.service": "active\n",
		}, nil)
		r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
			VarsDir: vars, NebulaCertsDir: t.TempDir(), Standalone: true, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		loadCyc(t, r, vars, "node-a").convergeHubMetricsFW()
		if n := len(sr.CallsMatching("nft -c -f")); n != 1 {
			t.Fatalf("initial nft -c calls = %d, want 1", n)
		}
		if n := len(sr.CallsMatching("systemctl restart hubmetrics-guard.service")); n != 1 {
			t.Fatalf("initial restart calls = %d, want 1", n)
		}

		// Second converge with identical vars must NOT re-validate or restart.
		loadCyc(t, r, vars, "node-a").convergeHubMetricsFW()
		if n := len(sr.CallsMatching("nft -c -f")); n != 1 {
			t.Fatalf("idempotent cycle re-ran nft -c: %d", n)
		}
		if n := len(sr.CallsMatching("systemctl restart hubmetrics-guard.service")); n != 1 {
			t.Fatalf("idempotent cycle restarted hubmetrics-guard.service: %d", n)
		}
	})

	t.Run("prunes_stale_ports_from_nft_and_legacy_iptables_and_v6_unit", func(t *testing.T) {
		vars := writeVarsDir(t, "hub_metrics_extra_ports: [2380, 2381]\n")
		hr := t.TempDir()
		// Seed legacy hubmetrics-v6-guard unit + ruleset AND legacy iptables INPUT jumps/chain.
		sr := newScripted(map[string]string{
			"iptables -w 5 -S INPUT": "-P INPUT ACCEPT\n" +
				"-A INPUT -p tcp -m tcp --dport 9100 -j HUBMETRICS\n" +
				"-A INPUT -p tcp -m tcp --dport 9115 -j HUBMETRICS\n" +
				"-A INPUT -p tcp -m tcp --dport 2380 -j HUBMETRICS\n" +
				"-A INPUT -s 10.0.0.1/32 -p tcp -m tcp --dport 22 -j ACCEPT\n",
			"iptables -w 5 -S HUBMETRICS": "-N HUBMETRICS\n" +
				"-A HUBMETRICS -s 10.0.1.10/32 -p tcp -m tcp --dport 9100 -j ACCEPT\n" +
				"-A HUBMETRICS -p tcp -m tcp --dport 9100 -j DROP\n",
		}, nil)
		r, err := New(Config{NodeName: "node-a", HostRoot: hr,
			VarsDir: vars, NebulaCertsDir: t.TempDir(), Standalone: true, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, "/etc/hubmetrics-v6-guard.nft", "table ip6 hubmetrics_guard {}\n")
		hostWrite(t, r, "/etc/systemd/system/hubmetrics-v6-guard.service", "[Service]\n")

		loadCyc(t, r, vars, "node-a").convergeHubMetricsFW()

		// Legacy iptables jumps (including stale 2380) and HUBMETRICS chain must be pruned,
		// without touching the unrelated port 22 rule.
		for _, wantDel := range []string{
			"iptables -w 5 -D INPUT -p tcp -m tcp --dport 9100 -j HUBMETRICS",
			"iptables -w 5 -D INPUT -p tcp -m tcp --dport 9115 -j HUBMETRICS",
			"iptables -w 5 -D INPUT -p tcp -m tcp --dport 2380 -j HUBMETRICS",
			"iptables -w 5 -F HUBMETRICS",
			"iptables -w 5 -X HUBMETRICS",
			"systemctl disable --now hubmetrics-v6-guard.service",
		} {
			if len(sr.CallsMatching(wantDel)) != 1 {
				t.Fatalf("missing legacy cleanup %q in calls=%v", wantDel, sr.Calls())
			}
		}
		if len(sr.CallsMatching("--dport 22")) != 0 {
			t.Fatalf("touched unrelated INPUT rule: %v", sr.Calls())
		}
		if hostExists(r, "/etc/hubmetrics-v6-guard.nft") || hostExists(r, "/etc/systemd/system/hubmetrics-v6-guard.service") {
			t.Fatal("legacy hubmetrics-v6-guard files were not removed")
		}

		// Now remove port 2380 from hub_metrics_extra_ports and re-converge -> 2380 pruned from table inet.
		if err := os.WriteFile(filepath.Join(vars, "cluster.yaml"), []byte("hub_metrics_extra_ports: [2381]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		loadCyc(t, r, vars, "node-a").convergeHubMetricsFW()
		nft := hostRead(t, r, "/etc/hubmetrics-guard.nft")
		if strings.Contains(nft, "2380") {
			t.Fatalf("stale port 2380 not pruned from hubmetrics-guard.nft:\n%s", nft)
		}
		if !strings.Contains(nft, "tcp dport { 9100, 9115, 2381 } drop") ||
			!strings.Contains(nft, `iifname "lo" accept`) {
			t.Fatalf("updated hubmetrics-guard.nft missing pruned port set or lo accept:\n%s", nft)
		}
		if n := len(sr.CallsMatching("systemctl restart hubmetrics-guard.service")); n != 2 {
			t.Fatalf("expected restart after stale port prune, calls=%d", n)
		}
	})

	t.Run("nft_check_failure_counts_error_without_promoting_or_tearing_down_legacy", func(t *testing.T) {
		vars := writeVarsDir(t, "")
		sr := newScripted(map[string]string{
			"iptables -w 5 -S INPUT":      "-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 9100 -j HUBMETRICS\n",
			"iptables -w 5 -S HUBMETRICS": "-N HUBMETRICS\n-A HUBMETRICS -p tcp -m tcp --dport 9100 -j DROP\n",
		}, nil)
		sr.FailOn("nft -c -f /etc/hubmetrics-guard.nft.candidate", nil)
		r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
			VarsDir: vars, NebulaCertsDir: t.TempDir(), Standalone: true, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, "/etc/hubmetrics-v6-guard.nft", "table ip6 hubmetrics_guard {}\n")
		hostWrite(t, r, "/etc/systemd/system/hubmetrics-v6-guard.service", "[Service]\n")

		c := loadCyc(t, r, vars, "node-a")
		c.convergeHubMetricsFW()
		if c.errs != 1 {
			t.Fatalf("c.errs = %d, want 1 on nft -c failure", c.errs)
		}
		if hostExists(r, "/etc/hubmetrics-guard.nft") {
			t.Fatal("invalid candidate was promoted despite nft -c failure")
		}
		// Legacy firewall MUST stay intact when nft -c fails.
		if !hostExists(r, "/etc/hubmetrics-v6-guard.nft") || !hostExists(r, "/etc/systemd/system/hubmetrics-v6-guard.service") {
			t.Fatal("legacy v6 firewall removed despite nft -c failure")
		}
		if len(sr.CallsMatching("iptables -w 5 -D")) != 0 || len(sr.CallsMatching("iptables -w 5 -F")) != 0 || len(sr.CallsMatching("systemctl disable")) != 0 {
			t.Fatalf("legacy firewall torn down despite nft -c failure: %v", sr.Calls())
		}
	})

	t.Run("systemctl_restart_failure_preserves_legacy_firewall", func(t *testing.T) {
		vars := writeVarsDir(t, "")
		sr := newScripted(map[string]string{
			"iptables -w 5 -S INPUT":      "-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 9100 -j HUBMETRICS\n",
			"iptables -w 5 -S HUBMETRICS": "-N HUBMETRICS\n-A HUBMETRICS -p tcp -m tcp --dport 9100 -j DROP\n",
		}, nil)
		sr.FailOn("systemctl restart hubmetrics-guard.service", nil)
		r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
			VarsDir: vars, NebulaCertsDir: t.TempDir(), Standalone: true, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, "/etc/hubmetrics-v6-guard.nft", "table ip6 hubmetrics_guard {}\n")
		hostWrite(t, r, "/etc/systemd/system/hubmetrics-v6-guard.service", "[Service]\n")

		c := loadCyc(t, r, vars, "node-a")
		c.convergeHubMetricsFW()
		if c.errs == 0 {
			t.Fatal("expected cycle error when hubmetrics-guard.service restart fails")
		}
		if !hostExists(r, "/etc/hubmetrics-v6-guard.nft") || !hostExists(r, "/etc/systemd/system/hubmetrics-v6-guard.service") {
			t.Fatal("legacy v6 firewall removed despite systemctl restart failure")
		}
		if len(sr.CallsMatching("iptables -w 5 -D")) != 0 || len(sr.CallsMatching("iptables -w 5 -F")) != 0 || len(sr.CallsMatching("systemctl disable")) != 0 {
			t.Fatalf("legacy iptables/v6 unit torn down despite systemctl restart failure: %v", sr.Calls())
		}
	})

	t.Run("collapses_overlapping_cidrs_and_single_ip_duplicates_for_nft", func(t *testing.T) {
		vars := writeVarsDir(t, "")
		patchVarsFile(t, vars, "interdc_nodes.yaml", `node-in-marker:
  name: in-marker
  ip: 172.29.0.10
  ip6: fd00:10::10
  site: s1
node-dup-bare:
  name: dup-bare
  ip: 10.0.1.10
  ip6: fd00:10::10/128
  site: s1
node-dup-cidr:
  name: dup-cidr
  ip: 10.0.1.10/32
  ip6: fd00:10::/64
  site: s1
node-supernet:
  name: supernet
  ip: 10.0.0.0/16
  site: s2
node-subnet:
  name: subnet
  ip: 10.0.2.0/24
  site: s2
`)
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-in-marker", HostRoot: t.TempDir(),
			VarsDir: vars, NebulaCertsDir: t.TempDir(), Standalone: true, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := loadCyc(t, r, vars, "node-in-marker")
		nft := c.hubMetricsNFT()
		if c.errs != 0 {
			t.Fatalf("c.errs = %d, want 0", c.errs)
		}
		if !strings.Contains(nft, "ip saddr { 10.0.0.0/16, 172.29.0.0/24 } tcp dport { 9100, 9115 } accept") {
			t.Fatalf("overlapping v4 CIDRs/marker IP not collapsed cleanly:\n%s", nft)
		}
		if !strings.Contains(nft, "ip6 saddr { fd00:10::/64 } tcp dport { 9100, 9115 } accept") {
			t.Fatalf("overlapping v6 CIDRs/single-IP duplicate not collapsed cleanly:\n%s", nft)
		}
	})

	t.Run("preserves_ipv4_mapped_ipv6_and_zoned_ipv6_without_invalid_prefix", func(t *testing.T) {
		got := collapseNFTPrefixes([]string{"::ffff:10.0.0.1", "::ffff:10.0.0.0/104", "fe80::1%eth0"})
		want := []string{"::ffff:10.0.0.0/104", "fe80::1"}
		if !slices.Equal(got, want) {
			t.Fatalf("collapseNFTPrefixes() = %v, want %v", got, want)
		}
		if single := collapseNFTPrefixes([]string{"::ffff:10.0.0.1"}); !slices.Equal(single, []string{"::ffff:10.0.0.1"}) {
			t.Fatalf("collapseNFTPrefixes(single v4-mapped v6) = %v, want [::ffff:10.0.0.1]", single)
		}

		vars := writeVarsDir(t, "")
		patchVarsFile(t, vars, "interdc_nodes.yaml", `node-a:
  name: a
  ip: 10.0.1.10
  ip6: "::ffff:10.0.0.0/104"
  site: s1
node-b:
  name: b
  ip6: "::ffff:10.0.0.1"
  site: s2
`)
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
			VarsDir: vars, NebulaCertsDir: t.TempDir(), Standalone: true, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := loadCyc(t, r, vars, "node-a")
		nft := c.hubMetricsNFT()
		if c.errs != 0 {
			t.Fatalf("c.errs = %d, want 0", c.errs)
		}
		if strings.Contains(nft, "invalid Prefix") {
			t.Fatalf("nft output contains invalid Prefix:\n%s", nft)
		}
		if !strings.Contains(nft, "ip6 saddr { ::ffff:10.0.0.0/104 } tcp dport { 9100, 9115 } accept") {
			t.Fatalf("expected IPv4-mapped IPv6 CIDR in ip6 saddr without unmapping:\n%s", nft)
		}
	})
}
