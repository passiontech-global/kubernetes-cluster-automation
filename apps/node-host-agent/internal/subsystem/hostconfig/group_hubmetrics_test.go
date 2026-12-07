// group_hubmetrics_test.go — hub metrics firewall: HUBMETRICS
// iptables rebuild (incl. injected-IP refusal), node-exporter
// textfile drop-in, and the pinned deb download/verify/install.
package hostconfig

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

// directFailRunner delegates to FakeRunner, failing direct `name` invocations
// matching failName without failing `sh -c` scripts that embed the same text.
type directFailRunner struct {
	*testutil.FakeRunner
	failName string
}

func (d *directFailRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	if name == d.failName {
		_, _ = d.FakeRunner.Run(ctx, name, args...)
		return "", fmt.Errorf("scripted %s failure", name)
	}
	return d.FakeRunner.Run(ctx, name, args...)
}

// ---------- hub-metrics-fw ----------

func TestHubMetricsFWRenders(t *testing.T) {
	vars := writeVarsDir(t, "hub_metrics_extra_ports: [2380, 2381]\n")
	sr := &directFailRunner{FakeRunner: newScripted(nil, nil), failName: "iptables"}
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
	calls := sr.CallsMatching("iptables-restore -w 5 --noflush")
	if len(calls) == 0 {
		t.Fatal("HUBMETRICS atomic iptables-restore not run")
	}
	script := calls[len(calls)-1]
	if strings.Contains(script, "iptables -w 5 -F HUBMETRICS") {
		t.Fatalf("HUBMETRICS script must not flush chain in an open window:\n%s", script)
	}
	for _, want := range []string{
		":HUBMETRICS - [0:0]",
		"-A HUBMETRICS -p tcp -s 10.0.1.10 --dport 9100 -j ACCEPT",
		"-A HUBMETRICS -p tcp -s 10.0.2.20 --dport 9100 -j ACCEPT",
		"-A HUBMETRICS -p tcp -s 172.29.0.0/24 --dport 9100 -j ACCEPT",
		"-A HUBMETRICS -p tcp --dport 9100 -j DROP",
		"-A HUBMETRICS -p tcp --dport 9115 -j DROP",
		"-A HUBMETRICS -p tcp --dport 2380 -j DROP",
		"-A HUBMETRICS -p tcp --dport 2381 -j DROP",
		"iptables -w 5 -I INPUT 1 -p tcp --dport 2380 -j HUBMETRICS",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("HUBMETRICS script missing %q:\n%s", want, script)
		}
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

// TestHubMetricsScriptRefusesBadIP — a mesh node ip with shell
// metachars empties the whole HUBMETRICS rebuild (fail closed).
func TestHubMetricsScriptRefusesBadIP(t *testing.T) {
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
	if s := c.hubMetricsScript(); s != "" {
		t.Fatalf("script rendered with injected ip:\n%s", s)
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
	script := c.hubMetricsScript()
	if script == "" {
		t.Fatal("hub metrics script skipped although the vars are safe")
	}
	for _, want := range []string{"10.0.1.10", "10.0.2.20", "172.29.0.0/24"} {
		if !strings.Contains(script, want) {
			t.Fatalf("whitelist script missing %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "gateway-vm") {
		t.Fatal("scalar registry entry leaked into the script")
	}
	if c.errs != 0 {
		t.Fatalf("scalar node counted errors: %d", c.errs)
	}
}

func TestHubMetricsFWNoOpWhenRulesMatch(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(map[string]string{
		"iptables -w 5 -S HUBMETRICS": "-N HUBMETRICS\n" +
			"-A HUBMETRICS -s 10.0.1.10/32 -p tcp -m tcp --dport 9100 -j ACCEPT\n" +
			"-A HUBMETRICS -s 10.0.2.20/32 -p tcp -m tcp --dport 9100 -j ACCEPT\n" +
			"-A HUBMETRICS -s 10.0.1.30/32 -p tcp -m tcp --dport 9100 -j ACCEPT\n" +
			"-A HUBMETRICS -s 172.29.0.0/24 -p tcp -m tcp --dport 9100 -j ACCEPT\n" +
			"-A HUBMETRICS -p tcp -m tcp --dport 9100 -j DROP\n" +
			"-A HUBMETRICS -s 10.0.1.10/32 -p tcp -m tcp --dport 9115 -j ACCEPT\n" +
			"-A HUBMETRICS -s 10.0.2.20/32 -p tcp -m tcp --dport 9115 -j ACCEPT\n" +
			"-A HUBMETRICS -s 10.0.1.30/32 -p tcp -m tcp --dport 9115 -j ACCEPT\n" +
			"-A HUBMETRICS -s 172.29.0.0/24 -p tcp -m tcp --dport 9115 -j ACCEPT\n" +
			"-A HUBMETRICS -p tcp -m tcp --dport 9115 -j DROP\n",
		"iptables -w 5 -S INPUT": "-P INPUT ACCEPT\n" +
			"-A INPUT -p tcp -m tcp --dport 9100 -j HUBMETRICS\n" +
			"-A INPUT -p tcp -m tcp --dport 9115 -j HUBMETRICS\n",
	}, nil)
	r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Standalone: true, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-a")
	c.groupHubMetricsFW()
	if got := sr.CallsMatching("iptables-restore"); len(got) > 0 {
		t.Fatalf("iptables-restore ran despite matching rules: %v", got)
	}
	if got := sr.CallsMatching("netfilter-persistent"); len(got) > 0 {
		t.Fatalf("netfilter-persistent save ran without changes: %v", got)
	}
	if got := sr.CallsMatching("iptables -w 5 -S INPUT"); len(got) != 1 {
		t.Fatalf("iptables -w 5 -S INPUT calls = %d, want 1", len(got))
	}
	if got := sr.CallsMatching("-C INPUT"); len(got) != 0 {
		t.Fatalf("legacy per-port -C INPUT probe still ran: %v", got)
	}
	if hubMetricsInputHooksMatch("-A INPUT -s 1.2.3.4/32 -p tcp --dport 9100 -j HUBMETRICS\n", []string{"9100"}) {
		t.Fatal("scoped -s rule must not match global INPUT hook")
	}
	if hubMetricsInputHooksMatch("-A INPUT -p tcp --dport 9100 -j HUBMETRICS\n", []string{"9100", "9115"}) {
		t.Fatal("missing port 9115 must not match")
	}
}

func TestHubMetricsFWChainingAndErrorReporting(t *testing.T) {
	t.Run("chains_commands_with_and_and_short_circuits_on_iptables_restore_failure", func(t *testing.T) {
		vars := writeVarsDir(t, "")
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
			VarsDir: vars, NebulaCertsDir: t.TempDir(), Standalone: true, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := loadCyc(t, r, vars, "node-a")
		script := c.hubMetricsScript()
		for _, want := range []string{
			"iptables-restore -w 5 --noflush <<'EOF' &&",
			"|| iptables -w 5 -I INPUT 1 -p tcp --dport 9100 -j HUBMETRICS; } &&",
			"{ command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save || true; }",
		} {
			if !strings.Contains(script, want) {
				t.Fatalf("rendered script missing %q:\n%s", want, script)
			}
		}

		// Execute the rendered script under sh with stubbed binaries to prove
		// iptables-restore failure aborts hooks + netfilter-persistent save and exits non-zero.
		binDir := t.TempDir()
		logFile := filepath.Join(binDir, "invocations.log")
		if err := os.WriteFile(filepath.Join(binDir, "iptables-restore"), []byte("#!/bin/sh\necho restore >>"+logFile+"\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "iptables"), []byte("#!/bin/sh\necho iptables >>"+logFile+"\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "netfilter-persistent"), []byte("#!/bin/sh\necho save >>"+logFile+"\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(context.Background(), "sh", "-c", script)
		cmd.Env = []string{"PATH=" + binDir + ":" + os.Getenv("PATH")}
		if runErr := cmd.Run(); runErr == nil {
			t.Fatal("expected sh script to fail when iptables-restore exits 1")
		}
		ran, _ := os.ReadFile(logFile)
		if strings.Contains(string(ran), "iptables") || strings.Contains(string(ran), "save") {
			t.Fatalf("subsequent commands ran after iptables-restore failed:\n%s", ran)
		}
	})

	t.Run("convergeHubMetricsFW_records_error_when_apply_script_fails", func(t *testing.T) {
		vars := writeVarsDir(t, "")
		sr := newScripted(nil, nil)
		sr.FailOn("iptables-restore -w 5 --noflush", nil)
		r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
			VarsDir: vars, NebulaCertsDir: t.TempDir(), Standalone: true, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := loadCyc(t, r, vars, "node-a")
		c.convergeHubMetricsFW()
		if c.errs != 1 {
			t.Fatalf("c.errs = %d, want 1 when sh apply script fails", c.errs)
		}
	})

	t.Run("converges_ipv6_nft_hubmetrics_guard", func(t *testing.T) {
		vars := writeVarsDir(t, "hub_metrics_extra_ports: [2380]\n")
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
			VarsDir: vars, NebulaCertsDir: t.TempDir(), Standalone: true, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := loadCyc(t, r, vars, "node-a")
		c.convergeHubMetricsFW()
		nft := hostRead(t, r, "/etc/hubmetrics-v6-guard.nft")
		for _, want := range []string{
			"table ip6 hubmetrics_guard",
			`iifname "lo" accept`,
			"tcp dport { 9100, 9115, 2380 } drop",
		} {
			if !strings.Contains(nft, want) {
				t.Fatalf("hubmetrics-v6-guard.nft missing %q:\n%s", want, nft)
			}
		}
	})
}
