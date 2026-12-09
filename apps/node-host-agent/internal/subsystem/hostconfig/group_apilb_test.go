// group_apilb_test.go — api-local-lb converge: haproxy cfg +
// api-local-dnat.nft candidate staging, /etc/hosts VIP pin,
// probe-filtered backends and extra lanes, deb version gating.
package hostconfig

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/jinja"
)

// ---------- #1: vendored haproxy template renders for...if ----------

func TestHaproxyTemplateForIfRender(t *testing.T) {
	cluster := `api_lb_vip_ip: "203.0.113.14"
api_lb_backends:
  - name: api_datahub
    addr: "10.0.1.10:6443"
  - name: api_far
    addr: "10.0.2.99:6443"
    probe: true
    backup: true
`
	vars := writeVarsDir(t, cluster)
	// api_far's probe fails until reachable flips — the LB gate
	// addr stays up so only the backend filter is exercised.
	reachable := map[string]bool{"127.0.0.1:6443": true}
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), WatchdogScriptsDir: t.TempDir(),
		Runner: sr, TCPProbe: tcpProbeFake(reachable)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	// tplCtx leaves api_lb_probe_reachable empty — groupAPILB layers
	// probe results lazily at T12 without mutating the shared view.
	tctx := c.tplCtxWithProbes(c.probeReachable())
	cfg, err := r.render("api-local-lb.haproxy.cfg.j2", tctx)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	s := string(cfg)
	if !strings.Contains(s, "server api_datahub 10.0.1.10:6443 check inter 5s fall 2 rise 2") {
		t.Fatalf("primary backend missing:\n%s", s)
	}
	if strings.Contains(s, "server api_far") {
		t.Fatalf("unreachable probe backend rendered:\n%s", s)
	}
	// and with the probe succeeding the backend shows up with ` backup`
	// — a fresh cyc: tplCtx is memoized per converge, so the second
	// render simulates the next cycle's probe.
	reachable["10.0.2.99:6443"] = true
	c = loadCyc(t, r, vars, "node-b")
	tctx = c.tplCtxWithProbes(c.probeReachable())
	if staticProbes := c.tplCtx()["api_lb_probe_reachable"].(*jinja.List); len(staticProbes.V) != 0 {
		t.Fatalf("tplCtxWithProbes mutated static tplCtx: %v", staticProbes.V)
	}
	cfg2, err := r.render("api-local-lb.haproxy.cfg.j2", tctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cfg2), "server api_far 10.0.2.99:6443 check inter 5s fall 2 rise 2 backup") {
		t.Fatalf("reachable probe backend missing backup flag:\n%s", cfg2)
	}
}

// ---------- #2 + #7 + #8 + #9: groupAPILB ----------

func lbVars(t *testing.T) string {
	return writeVarsDir(t, `api_lb_vip_ip: "203.0.113.14"
api_lb_haproxy_version: "2.8.16-0ubuntu0.24.04.3"
api_lb_backends:
  - name: api_datahub
    addr: "10.0.1.10:6443"
  - name: api_far
    addr: "10.0.2.99:6443"
    probe: true
    backup: true
`)
}

func lbRunner() *testutil.FakeRunner {
	return newScripted(map[string]string{
		"dpkg-query -W -f=${Status} ${Version} haproxy": "install ok installed 2.8.16-0ubuntu0.24.04.3",
		"/dev/tcp/10.0.2.99/6443":                       "",
	}, nil)
}

func newLBHost(t *testing.T, vars string, sr *testutil.FakeRunner) *Reconciler {
	t.Helper()
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), WatchdogScriptsDir: t.TempDir(),
		DownloadDir: t.TempDir(), Runner: sr,
		TCPProbe: tcpProbeAllOK()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/etc/systemd/system/k0sworker.service",
		"[Service]\nExecStart=/usr/bin/k0s worker --data-dir=/var/lib/k0s\n")
	hostWrite(t, r, "/var/lib/k0s/kubelet.conf",
		"clusters:\n- cluster:\n    server: https://api.test.internal:6443\n")
	hostWrite(t, r, "/etc/hosts", "127.0.0.1 localhost\n")
	return r
}

func TestAPILBPinHostsHappyPath(t *testing.T) {
	vars := lbVars(t)
	sr := lbRunner()
	r := newLBHost(t, vars, sr)
	hostWrite(t, r, "/lib/systemd/system/haproxy.service", "[Unit]\n")
	c := loadCyc(t, r, vars, "node-b")
	c.groupAPILB()

	hosts := hostRead(t, r, "/etc/hosts")
	if !strings.Contains(hosts, "# BEGIN api-local-lb managed block\n127.0.0.1 api.test.internal\n# END api-local-lb managed block") {
		t.Fatalf("hosts pin missing/ansible marker wrong:\n%s", hosts)
	}
	nft := hostRead(t, r, "/etc/api-local-dnat.nft")
	if !strings.Contains(nft, "table ip api_local_dnat") ||
		!strings.Contains(nft, `meta skuid "haproxy" accept`) ||
		!strings.Contains(nft, "ip daddr 203.0.113.14 tcp dport 6443 dnat to 127.0.0.1:6443") {
		t.Fatalf("bad dnat ruleset:\n%s", nft)
	}
	if hostExists(r, "/etc/nftables.d/api-lb-dnat.nft") ||
		hostExists(r, "/etc/systemd/system/api-lb-dnat.service") {
		t.Fatal("invented separate dnat unit/files must not exist")
	}
	if len(sr.CallsMatching("systemctl disable --now haproxy.service")) == 0 {
		t.Fatal("distro haproxy.service not disabled")
	}
	if len(sr.CallsMatching("nft -c -f /etc/api-local-dnat.nft")) == 0 {
		t.Fatal("nft ruleset not validated")
	}
}

func TestAPILBNoPinWhenProbeFails(t *testing.T) {
	vars := lbVars(t)
	sr := lbRunner()
	r := newLBHost(t, vars, sr)
	// LB never listens on 127.0.0.1:6443; the backend probe stays up.
	r.cfg.TCPProbe = tcpProbeFake(map[string]bool{"10.0.2.99:6443": true})
	c := loadCyc(t, r, vars, "node-b")
	c.groupAPILB()

	hosts := hostRead(t, r, "/etc/hosts")
	if strings.Contains(hosts, "api.test.internal") {
		t.Fatalf("hosts pinned despite dead LB (ansible assert parity):\n%s", hosts)
	}
}

// ---------- Phase 1.3 + 2: api-local-dnat.nft + haproxy extra lanes ----------

func laneVars(t *testing.T) string {
	return writeVarsDir(t, `api_lb_vip_ip: "203.0.113.14"
api_lb_haproxy_version: "2.8.16-0ubuntu0.24.04.3"
api_lb_backends:
  - name: api_datahub
    addr: "10.0.1.10:6443"
  - name: api_far
    addr: "10.0.2.99:6443"
    probe: true
    backup: true
api_lb_extra_lanes:
  - { name: konnectivity, port: 8132 }
  - { name: k0sjoin, port: 9443 }
`)
}

func TestAPILBExtraLanesNftAndCfg(t *testing.T) {
	vars := laneVars(t)
	sr := lbRunner()
	r := newLBHost(t, vars, sr)
	c := loadCyc(t, r, vars, "node-b")
	c.groupAPILB()

	nft := hostRead(t, r, "/etc/api-local-dnat.nft")
	for _, want := range []string{
		"destroy table ip api_local_dnat",
		"type nat hook output priority dstnat; policy accept;",
		`meta skuid "haproxy" accept`,
		"meta skuid 65534 accept",
		"ip daddr 203.0.113.14 tcp dport 6443 dnat to 127.0.0.1:6443",
		"ip daddr 203.0.113.14 tcp dport 8132 dnat to 127.0.0.1:8132",
		"ip daddr 203.0.113.14 tcp dport 9443 dnat to 127.0.0.1:9443",
	} {
		if !strings.Contains(nft, want) {
			t.Fatalf("dnat ruleset missing %q:\n%s", want, nft)
		}
	}
	cfg := hostRead(t, r, "/etc/haproxy/api-local-lb.cfg")
	for _, want := range []string{
		"frontend konnectivity_local",
		"bind 127.0.0.1:8132",
		"default_backend konnectivity_local_back",
		"backend konnectivity_local_back",
		"server api_datahub 10.0.1.10:8132 check inter 5s fall 2 rise 2",
		"server api_far 10.0.2.99:8132 check inter 5s fall 2 rise 2 backup",
		"frontend k0sjoin_local",
		"bind 127.0.0.1:9443",
		"backend k0sjoin_local_back",
		"server api_datahub 10.0.1.10:9443 check inter 5s fall 2 rise 2",
		"server api_far 10.0.2.99:9443 check inter 5s fall 2 rise 2 backup",
		// main lane still :6443
		"frontend api_local\n    bind 127.0.0.1:6443",
		"server api_datahub 10.0.1.10:6443 check inter 5s fall 2 rise 2",
	} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("haproxy cfg missing %q:\n%s", want, cfg)
		}
	}
}

func TestAPILBExtraLanesProbeFiltered(t *testing.T) {
	vars := laneVars(t)
	sr := lbRunner()
	r := newLBHost(t, vars, sr)
	// api_far probe fails -> filtered out of EVERY lane backend too.
	r.cfg.TCPProbe = tcpProbeFake(map[string]bool{"127.0.0.1:6443": true})
	c := loadCyc(t, r, vars, "node-b")
	cfg, err := r.render("api-local-lb.haproxy.cfg.j2", c.tplCtx())
	if err != nil {
		t.Fatal(err)
	}
	s := string(cfg)
	for _, bad := range []string{
		"server api_far 10.0.2.99:6443",
		"server api_far 10.0.2.99:8132",
		"server api_far 10.0.2.99:9443",
	} {
		if strings.Contains(s, bad) {
			t.Fatalf("unreachable probe backend rendered in a lane (%q):\n%s", bad, s)
		}
	}
	if !strings.Contains(s, "server api_datahub 10.0.1.10:8132") ||
		!strings.Contains(s, "server api_datahub 10.0.1.10:9443") {
		t.Fatalf("lane backends missing after probe filter:\n%s", s)
	}
}

// TestAPILBRestartsOnUnitDrift — a drifted unit file alone (cfg/nft
// unchanged) must restart api-local-lb; daemon-reload leaves haproxy
// on the OLD unit otherwise.
func TestAPILBRestartsOnUnitDrift(t *testing.T) {
	vars := lbVars(t)
	sr := lbRunner()
	r := newLBHost(t, vars, sr)
	c := loadCyc(t, r, vars, "node-b")
	c.groupAPILB()
	// Hand-edit the unit out-of-band; nothing else changed.
	hostWrite(t, r, "/etc/systemd/system/api-local-lb.service", "[Unit]\n# hand-edited\n")
	sr.On("is-active api-local-lb.service", "active")
	sr.ClearLog()
	c2 := loadCyc(t, r, vars, "node-b")
	c2.groupAPILB()
	if len(sr.CallsMatching("systemctl restart api-local-lb.service")) == 0 {
		t.Fatalf("unit drift did not restart api-local-lb: %v",
			sr.CallsMatching("api-local-lb"))
	}
}

// lbVarsDebStaged — lbVars plus an empty deb sha256 (any staged file
// passes sha256FileOK) so a regression reaches the apt-get call
// instead of dying in downloadFile on the dead "deadbeef" pin.
func lbVarsDebStaged(t *testing.T) string {
	return writeVarsDir(t, `api_lb_vip_ip: "203.0.113.14"
api_lb_haproxy_version: "2.8.16-0ubuntu0.24.04.3"
api_lb_haproxy_deb_sha256: ""
api_lb_backends:
  - name: api_datahub
    addr: "10.0.1.10:6443"
`)
}

func stageHaproxyDeb(t *testing.T, r *Reconciler) {
	t.Helper()
	hostWrite(t, r, "/var/lib/node-watchdog/haproxy.deb", "fake deb")
}

// TestAPILBNewerHaproxySkipsDeb — a host haproxy NEWER than the pin
// (unattended-upgrades/security pocket) satisfies it: dpkg
// --compare-versions ge passes, no deb download, no apt-get install
// (which would fail on the refused downgrade — incident
// 2026-11-05 lanit-cloud-worker-nonprod-05 exit-100 loop).
func TestAPILBNewerHaproxySkipsDeb(t *testing.T) {
	vars := lbVarsDebStaged(t)
	sr := lbRunner()
	sr.On("dpkg-query -W -f=${Status} ${Version} haproxy", "install ok installed 2.8.30-0ubuntu0.24.04.2")
	r := newLBHost(t, vars, sr)
	stageHaproxyDeb(t, r)
	c := loadCyc(t, r, vars, "node-b")
	c.groupAPILB()
	if len(sr.CallsMatching("apt-get install -y /var/lib/node-watchdog/haproxy.deb")) > 0 {
		t.Fatalf("newer haproxy triggered deb install: %v",
			sr.CallsMatching("apt-get install"))
	}
	if len(sr.CallsMatching("dpkg --compare-versions")) == 0 {
		t.Fatal("version compare not run")
	}
	if c.errs != 0 {
		t.Fatalf("cycle errors on satisfied pin: %d", c.errs)
	}
}

// TestAPILBOlderHaproxyInstallsDeb — installed OLDER than the pin
// still converges: compare-versions ge fails, the staged deb goes to
// apt-get.
func TestAPILBOlderHaproxyInstallsDeb(t *testing.T) {
	vars := lbVarsDebStaged(t)
	sr := lbRunner()
	sr.On("dpkg-query -W -f=${Status} ${Version} haproxy", "install ok installed 2.8.10-1")
	sr.FailOn("dpkg --compare-versions", nil) // ge fails: 2.8.10 < pin
	r := newLBHost(t, vars, sr)
	stageHaproxyDeb(t, r)
	c := loadCyc(t, r, vars, "node-b")
	c.groupAPILB()
	if len(sr.CallsMatching("apt-get install -y /var/lib/node-watchdog/haproxy.deb")) == 0 {
		t.Fatalf("older haproxy did not install pinned deb: %v",
			sr.CallsMatching("apt-get"))
	}
}

// TestProbeReachableRejectsBadAddr — a backend addr containing a
// quote is skipped before it can break out of the bash -c wrapper.
func TestProbeReachableRejectsBadAddr(t *testing.T) {
	vars := writeVarsDir(t, `api_lb_backends:
  - {name: api_evil, addr: "10.0.0.1';id:6443", probe: true}
  - {name: api_ok, addr: "10.0.1.10:6443", probe: true}
`)
	var dialed []string
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr,
		TCPProbe: func(_ context.Context, addr string, _ time.Duration) error {
			dialed = append(dialed, addr)
			if addr == "10.0.1.10:6443" {
				return nil
			}
			return errors.New("refused")
		}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	got := c.probeReachable()
	if len(got) != 1 || got[0] != "api_ok" {
		t.Fatalf("probeReachable = %v", got)
	}
	for _, a := range dialed {
		if strings.HasPrefix(a, "10.0.0.1") {
			t.Fatalf("injected addr reached the dialer: %v", dialed)
		}
	}
	if c.errs == 0 {
		t.Fatal("injected backend addr not counted")
	}
}

// ---------- groupAPILB candidate staging ----------

// TestAPILBStagesHaproxyCandidate — a cfg that fails haproxy -c must
// never sit at the live path the unit loads on next start.
func TestAPILBStagesHaproxyCandidate(t *testing.T) {
	vars := lbVars(t)
	sr := lbRunner()
	sr.FailOn("api-local-lb.cfg.candidate", nil)
	r := newLBHost(t, vars, sr)
	hostWrite(t, r, "/etc/haproxy/api-local-lb.cfg", "global\n# last good\n")
	c := loadCyc(t, r, vars, "node-b")
	before := c.errs
	c.groupAPILB()
	if c.errs == before {
		t.Fatal("haproxy -c failure not counted")
	}
	if got := hostRead(t, r, "/etc/haproxy/api-local-lb.cfg"); got != "global\n# last good\n" {
		t.Fatalf("deploy path clobbered by a rejected render:\n%s", got)
	}
	if hostExists(r, "/etc/haproxy/api-local-lb.cfg.candidate") {
		t.Fatal("rejected cfg candidate left behind")
	}
	if len(sr.CallsMatching("haproxy -c -f /etc/haproxy/api-local-lb.cfg.candidate")) == 0 {
		t.Fatalf("haproxy -c did not target the candidate: %v",
			sr.CallsMatching("haproxy"))
	}
}

// TestAPILBStagesNftCandidate — a ruleset that fails nft -c must
// never sit at the live path ExecStartPost loads.
func TestAPILBStagesNftCandidate(t *testing.T) {
	vars := lbVars(t)
	sr := lbRunner()
	sr.FailOn("api-local-dnat.nft.candidate", nil)
	r := newLBHost(t, vars, sr)
	hostWrite(t, r, "/etc/api-local-dnat.nft", "table ip good {}\n")
	c := loadCyc(t, r, vars, "node-b")
	before := c.errs
	c.groupAPILB()
	if c.errs == before {
		t.Fatal("nft -c failure not counted")
	}
	if got := hostRead(t, r, "/etc/api-local-dnat.nft"); got != "table ip good {}\n" {
		t.Fatalf("deploy path clobbered by a rejected ruleset:\n%s", got)
	}
	if hostExists(r, "/etc/api-local-dnat.nft.candidate") {
		t.Fatal("rejected nft candidate left behind")
	}
	// deploy aborted before the pin — /etc/hosts untouched.
	if hosts := hostRead(t, r, "/etc/hosts"); strings.Contains(hosts, "api.test.internal") {
		t.Fatalf("hosts pinned despite rejected ruleset:\n%s", hosts)
	}
}

// TestAPILBPromotesAndSweepsCandidates — valid renders promote via
// writeManaged and leave no staging files behind.
func TestAPILBPromotesAndSweepsCandidates(t *testing.T) {
	vars := lbVars(t)
	sr := lbRunner()
	r := newLBHost(t, vars, sr)
	c := loadCyc(t, r, vars, "node-b")
	c.groupAPILB()
	if hostExists(r, "/etc/haproxy/api-local-lb.cfg.candidate") ||
		hostExists(r, "/etc/api-local-dnat.nft.candidate") {
		t.Fatal("candidate lingered after promotion")
	}
	if len(sr.CallsMatching("haproxy -c -f /etc/haproxy/api-local-lb.cfg.candidate")) == 0 {
		t.Fatalf("haproxy -c did not target the candidate: %v",
			sr.CallsMatching("haproxy"))
	}
	if len(sr.CallsMatching("nft -c -f /etc/api-local-dnat.nft.candidate")) == 0 {
		t.Fatalf("nft -c did not target the candidate: %v",
			sr.CallsMatching("nft -c"))
	}
}

// ---------- probeReachable IPv6 ----------

// TestProbeReachableIPv6SplitHostPort — a bracketed IPv6 backend addr
// must parse host/port via net.SplitHostPort (first-colon Cut would
// mangle [::1]:6443).
func TestProbeReachableIPv6SplitHostPort(t *testing.T) {
	vars := writeVarsDir(t, `api_lb_backends:
  - {name: api_v6, addr: "[::1]:6443", probe: true}
`)
	var dialed []string
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr,
		TCPProbe: func(_ context.Context, addr string, _ time.Duration) error {
			dialed = append(dialed, addr)
			return nil
		}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	got := c.probeReachable()
	if len(got) != 1 || got[0] != "api_v6" {
		t.Fatalf("probeReachable = %v — bracketed IPv6 must parse", got)
	}
	if len(dialed) != 1 || dialed[0] != "[::1]:6443" {
		t.Fatalf("v6 probe not issued on the bracketed addr: %v", dialed)
	}
}

// apilbFixture — worker node + the LB VIP so the nft block runs.
func apilbFixture(t *testing.T, cluster string) (*Reconciler, *testutil.FakeRunner, *cyc) {
	t.Helper()
	vars := writeVarsDir(t, cluster)
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), WatchdogScriptsDir: t.TempDir(),
		Runner: sr, TCPProbe: tcpProbeAllOK()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/etc/systemd/system/k0sworker.service",
		"[Service]\nExecStart=/usr/bin/k0s worker\n")
	return r, sr, loadCyc(t, r, vars, "node-b")
}

// rawServer — an httptest server serving one raw body; returns its
// URL + hex sha256 for the *_url/_sha256 pins (the deb artifacts are
// plain files, not tarballs).
func rawServer(t *testing.T, body []byte) (url, sum string) {
	t.Helper()
	s := sha256.Sum256(body)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/artifact", fmt.Sprintf("%x", s)
}

// TestAPILBRollbackUnpinsAndDisables — api_lb_enabled: false stops +
// disables the unit and unpins BOTH marker styles from /etc/hosts;
// cfg/unit files stay on disk for re-enable.
func TestAPILBRollbackUnpinsAndDisables(t *testing.T) {
	vars := writeVarsDir(t, "api_lb_enabled: false\n")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/etc/systemd/system/k0sworker.service",
		"[Service]\nExecStart=/usr/bin/k0s worker\n")
	hostWrite(t, r, "/etc/hosts", "127.0.0.1 prior\n"+
		"# BEGIN api-local-lb managed block\n127.0.0.1 api.test.internal\n# END api-local-lb managed block\n")
	c := loadCyc(t, r, vars, "node-b")
	c.groupAPILB()
	if strings.Contains(hostRead(t, r, "/etc/hosts"), "api-local-lb managed block") {
		t.Fatal("managed block not unpinned on rollback")
	}
	if len(sr.CallsMatching("systemctl disable --now api-local-lb.service")) == 0 {
		t.Fatal("api-local-lb.service not disabled on rollback")
	}
}

// TestAPILBKubeletConfPreflightWarns — a kubelet.conf whose server
// host differs from cp_endpoint warns but still converges (the pin
// checks are the real signal).
func TestAPILBKubeletConfPreflightWarns(t *testing.T) {
	r, sr, c := apilbFixture(t, "")
	hostWrite(t, r, "/var/lib/k0s/kubelet.conf", "clusters:\n- cluster:\n    server: https://static-ip.example:6443\n")
	sr.On("dpkg-query -W -f=${Status} ${Version} haproxy", "install ok installed 2.8.30-0ubuntu0.24.04.2")
	sr.On("timeout 15 bash -c", "ok")
	c.groupAPILB()
	if c.errs != 0 {
		t.Fatalf("preflight mismatch counted an error: %d", c.errs)
	}
	if !hostExists(r, "/etc/haproxy/api-local-lb.cfg") {
		t.Fatal("cfg not converged despite the preflight mismatch")
	}
}

// TestAPILBDebVersionGateArms — the dpkg version gate: a NEWER
// installed haproxy skips the deb flow entirely; a compare-versions
// FAILURE falls through to install (same as mismatch); a failing
// apt-get install counts but does not abort the config converge.
func TestAPILBDebVersionGateArms(t *testing.T) {
	t.Run("newer_installed_skips", func(t *testing.T) {
		_, sr, c := apilbFixture(t, "")
		sr.On("dpkg-query -W -f=${Status} ${Version} haproxy", "install ok installed 2.8.30-0ubuntu0.24.04.2")
		sr.On("timeout 15 bash -c", "ok")
		c.groupAPILB()
		if len(sr.CallsMatching("apt-get install")) > 0 {
			t.Fatalf("deb flow ran for a newer installed haproxy: %v", sr.CallsMatching("apt-get"))
		}
	})
	t.Run("compare_failure_installs", func(t *testing.T) {
		deb := []byte("!<arch>\ndebian-binary\n")
		url, sum := rawServer(t, deb)
		_, sr, c := apilbFixture(t, "api_lb_haproxy_deb_url: \""+url+"\"\n"+
			"api_lb_haproxy_deb_sha256: \""+sum+"\"\n")
		sr.On("dpkg-query -W -f=${Status} ${Version} haproxy", "install ok installed 2.8.16-0ubuntu0.24.04.3")
		sr.FailOn("dpkg --compare-versions", nil)
		sr.On("timeout 15 bash -c", "ok")
		c.groupAPILB()
		if len(sr.CallsMatching("apt-get install -y /var/lib/node-watchdog/haproxy.deb")) == 0 {
			t.Fatal("compare-versions failure did not fall through to the deb install")
		}
		if c.errs != 0 {
			t.Fatalf("errs = %d — compare failure must not count (malformed probe falls back)", c.errs)
		}
	})
}

// TestAPILBHaproxyValidateAborts — `haproxy -c` failing on the
// candidate must abort the group: no unit, no hosts pin, error
// counted.
func TestAPILBHaproxyValidateAborts(t *testing.T) {
	r, sr, c := apilbFixture(t, `api_lb_vip_ip: "203.0.113.14"
`)
	sr.On("dpkg-query -W -f=${Status} ${Version} haproxy", "install ok installed 2.8.30-0ubuntu0.24.04.2")
	sr.FailOn("haproxy -c", nil)
	c.groupAPILB()
	if hostExists(r, "/etc/haproxy/api-local-lb.cfg") {
		t.Fatal("invalid cfg promoted to the live path")
	}
	if hostExists(r, "/etc/hosts") && strings.Contains(hostRead(t, r, "/etc/hosts"), "api-local-lb managed block") {
		t.Fatal("hosts pinned although the LB never validated")
	}
	if c.errs == 0 {
		t.Fatal("failed haproxy validation did not count a cycle error")
	}
}

// TestAPILBNftablesInstallFailure — the nftables apt-get failing
// counts but the DNAT ruleset still deploys (nft -c gate independent).
func TestAPILBNftablesInstallFailure(t *testing.T) {
	r, sr, c := apilbFixture(t, `api_lb_vip_ip: "203.0.113.14"
api_lb_extra_lanes:
  - name: konnectivity
    port: "8132"
`)
	sr.On("dpkg-query -W -f=${Status} ${Version} haproxy", "install ok installed 2.8.30-0ubuntu0.24.04.2")
	sr.FailOn("apt-get install -y nftables", nil)
	sr.On("timeout 15 bash -c", "ok")
	c.groupAPILB()
	if c.errs != 1 {
		t.Fatalf("errs = %d, want exactly the nftables install failure", c.errs)
	}
	nft := hostRead(t, r, "/etc/api-local-dnat.nft")
	for _, want := range []string{
		"ip daddr 203.0.113.14 tcp dport 6443 dnat to 127.0.0.1:6443",
		"ip daddr 203.0.113.14 tcp dport 8132 dnat to 127.0.0.1:8132",
	} {
		if !strings.Contains(nft, want) {
			t.Fatalf("dnat ruleset missing %q:\n%s", want, nft)
		}
	}
}

// TestAPILBProbeAbortKeepsHostsUnpinned — the LB not answering on
// 127.0.0.1:6443 aborts BEFORE the /etc/hosts pin (pinning against a
// dead LB kills the node's API path).
func TestAPILBProbeAbortKeepsHostsUnpinned(t *testing.T) {
	r, sr, c := apilbFixture(t, "")
	sr.On("dpkg-query -W -f=${Status} ${Version} haproxy", "install ok installed 2.8.30-0ubuntu0.24.04.2")
	r.cfg.TCPProbe = tcpProbeFake(map[string]bool{})
	c.groupAPILB()
	if c.errs == 0 {
		t.Fatal("dead-LB probe did not count a cycle error")
	}
	if hostExists(r, "/etc/hosts") &&
		strings.Contains(hostRead(t, r, "/etc/hosts"), "api-local-lb managed block") {
		t.Fatal("hosts pinned against a dead LB")
	}
}

// TestAPILBExtraLanesSkipAndDedupe — lanes missing name/port and
// non-mapping entries are skipped; a duplicate of :6443 dedupes.
func TestAPILBExtraLanesSkipAndDedupe(t *testing.T) {
	vars := writeVarsDir(t, `api_lb_extra_lanes:
  - name: konnectivity
    port: "8132"
  - name: dupmain
    port: "6443"
  - name: noport
  - port: "9999"
  - just-a-string
`)
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	got := c.apiLBDnatPorts()
	if len(got) != 2 || got[0] != "6443" || got[1] != "8132" {
		t.Fatalf("apiLBDnatPorts = %v, want [6443 8132]", got)
	}
}

// TestAPILBProbeReachableSkips — probe backends with missing
// addr/name, unsafe host chars, and bare (portless) addresses are
// handled: refused hosts count, a bare host probes on :6443.
func TestAPILBProbeReachableSkips(t *testing.T) {
	vars := writeVarsDir(t, `api_lb_backends:
  - name: no_addr
  - addr: "10.0.1.10:6443"
  - name: bad_host
    addr: "in jected:1"
    probe: true
  - name: bare
    addr: "10.0.9.9"
    probe: true
`)
	var dialed []string
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr,
		TCPProbe: func(_ context.Context, addr string, _ time.Duration) error {
			dialed = append(dialed, addr)
			if addr == "10.0.9.9:6443" {
				return nil
			}
			return errors.New("refused")
		}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	got := c.probeReachable()
	if len(got) != 1 || got[0] != "bare" {
		t.Fatalf("probeReachable = %v, want [bare]", got)
	}
	if c.errs != 1 {
		t.Fatalf("errs = %d, want the refused host counted", c.errs)
	}
	if len(dialed) != 1 || dialed[0] != "10.0.9.9:6443" {
		t.Fatalf("bare host not probed on the default :6443: %v", dialed)
	}
}

// TestAPILBDebDownloadFailureAborts — the haproxy deb download
// failing aborts the whole group (no config converge against a
// missing binary) with the site's counted line.
func TestAPILBDebDownloadFailureAborts(t *testing.T) {
	_, sr, c := apilbFixture(t, `api_lb_haproxy_deb_url: "http://127.0.0.1:1/haproxy.deb"
api_lb_haproxy_deb_sha256: "0000"
api_lb_vip_ip: "203.0.113.14"
`)
	sr.On("timeout 15 bash -c", "ok")
	c.groupAPILB()
	if c.errs == 0 {
		t.Fatal("failed haproxy deb download did not count a cycle error")
	}
	if hostExists(c.r, "/etc/haproxy/api-local-lb.cfg") {
		t.Fatal("haproxy cfg converged although the deb never landed")
	}
}

// TestAPILBDebInstallFailureSkipsSetup — apt-get failing on the
// staged deb counts and skips the LB setup entirely (return), instead
// of configuring an haproxy that never got installed.
func TestAPILBDebInstallFailureSkipsSetup(t *testing.T) {
	deb := []byte("!<arch>\ndebian-binary\n")
	url, sum := rawServer(t, deb)
	_, sr, c := apilbFixture(t, "api_lb_haproxy_deb_url: \""+url+"\"\n"+
		"api_lb_haproxy_deb_sha256: \""+sum+"\"\n")
	sr.On("timeout 15 bash -c", "ok")
	sr.FailOn("apt-get install -y /var/lib/node-watchdog/haproxy.deb", nil)
	c.groupAPILB()
	if c.errs == 0 {
		t.Fatal("failed haproxy deb install did not count a cycle error")
	}
	if hostExists(c.r, "/etc/haproxy/api-local-lb.cfg") {
		t.Fatal("haproxy setup ran although the deb install failed")
	}
}

// TestAPILBMalformedDpkgFieldsInstalls — a dpkg-query reply with fewer
// than four fields cannot carry a version: the gate falls through to
// the install flow rather than trusting the unparseable probe.
func TestAPILBMalformedDpkgFieldsInstalls(t *testing.T) {
	deb := []byte("!<arch>\ndebian-binary\n")
	url, sum := rawServer(t, deb)
	_, sr, c := apilbFixture(t, "api_lb_haproxy_deb_url: \""+url+"\"\n"+
		"api_lb_haproxy_deb_sha256: \""+sum+"\"\n")
	sr.On("dpkg-query -W -f=${Status} ${Version} haproxy", "install ok installed")
	sr.On("timeout 15 bash -c", "ok")
	c.groupAPILB()
	if len(sr.CallsMatching("apt-get install -y /var/lib/node-watchdog/haproxy.deb")) == 0 {
		t.Fatal("malformed dpkg probe did not fall through to the install")
	}
	if c.errs != 0 {
		t.Fatalf("errs = %d — the malformed probe is a fallback, not a failure", c.errs)
	}
}

// TestAPILBProbeReachableShapeSkips — probe backends that are not
// mappings, or that carry probe:true without addr/name, are skipped.
func TestAPILBProbeReachableShapeSkips(t *testing.T) {
	vars := writeVarsDir(t, `api_lb_backends:
  - just-a-string
  - name: probed_but_addrless
    probe: true
  - addr: "10.0.1.10:6443"
    probe: true
`)
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	if got := c.probeReachable(); len(got) != 0 {
		t.Fatalf("probeReachable = %v, want none", got)
	}
	if c.errs != 0 {
		t.Fatalf("shape skips counted errors: %d", c.errs)
	}
}

// TestAPILBExtraLanesStrictJinjaNoneDefined verifies that under strict Jinja2
// (`none is defined == true`), extra lanes with null name or port are skipped.
func TestAPILBExtraLanesStrictJinjaNoneDefined(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	tctx := c.tplCtx()
	tctx["api_lb_probe_reachable"] = []any{}
	tctx["api_lb_extra_lanes"] = []any{
		map[string]any{"name": nil, "port": "8132"},
		map[string]any{"name": "badport", "port": nil},
		map[string]any{"name": "konnectivity", "port": "8132"},
	}
	outBytes, err := r.render("api-local-lb.haproxy.cfg.j2", tctx)
	if err != nil {
		t.Fatalf("render failed: %v", err)
	}
	out := string(outBytes)
	if strings.Contains(out, "frontend none_local") || strings.Contains(out, "frontend badport_local") {
		t.Fatalf("null-field extra lane rendered into haproxy.cfg:\n%s", out)
	}
	if !strings.Contains(out, "frontend konnectivity_local") {
		t.Fatalf("valid konnectivity extra lane missing from haproxy.cfg:\n%s", out)
	}
}

// TestAPILBSkipsDisableNowWhenLegacyUnitsAbsent verifies OPT-3.1.9.
func TestAPILBSkipsDisableNowWhenLegacyUnitsAbsent(t *testing.T) {
	vars := lbVars(t)
	sr := lbRunner()
	r := newLBHost(t, vars, sr)
	c := loadCyc(t, r, vars, "node-b")
	c.groupAPILB()
	if len(sr.CallsMatching("systemctl disable --now haproxy.service")) != 0 {
		t.Fatalf("unexpected DisableNow for absent haproxy.service: %v", sr.CallsMatching("systemctl"))
	}
	if len(sr.CallsMatching("systemctl disable --now api-lb-dnat.service")) != 0 {
		t.Fatalf("unexpected DisableNow for absent api-lb-dnat.service: %v", sr.CallsMatching("systemctl"))
	}
}

// TestAPILBPerLaneBackendOverrides verifies per-backend `lanes: {<lane>: <addr>}`
// overrides, fallback to regex_replace when a backend or lane is absent, and
// safe rejection of unsafe lane override values.
func TestAPILBPerLaneBackendOverrides(t *testing.T) {
	vars := writeVarsDir(t, `api_lb_extra_lanes:
  - name: konnectivity
    port: "8132"
  - name: k0s_join
    port: "9443"
api_lb_backends:
  - name: api_kmc_1
    addr: "103.186.100.157:443"
    lanes:
      konnectivity: "103.186.100.157:443"
      k0s_join: "103.186.100.157:443"
  - name: api_kmc_2
    addr: "103.186.100.158:443"
    backup: true
    lanes:
      konnectivity: "103.186.100.158:443"
      bad_inject: "103.186.100.158:443\nexec evil"
      "bad lane": "103.186.100.158:443"
  - name: api_legacy
    addr: "10.0.1.10:6443"
    lanes:
      konnectivity: "10.0.1.99:443"
  - name: api_plain
    addr: "10.0.2.20:6443"
`)
	sr := lbRunner()
	r := newLBHost(t, vars, sr)
	c := loadCyc(t, r, vars, "node-b")
	c.groupAPILB()
	cfg := hostRead(t, r, "/etc/haproxy/api-local-lb.cfg")

	for _, want := range []string{
		"server api_kmc_1 103.186.100.157:443 check inter 5s fall 2 rise 2\n",
		"server api_kmc_2 103.186.100.158:443 check inter 5s fall 2 rise 2 backup\n",
		"backend konnectivity_local_back",
		"server api_kmc_1 103.186.100.157:443 check inter 5s fall 2 rise 2\n",
		"server api_kmc_2 103.186.100.158:443 check inter 5s fall 2 rise 2 backup\n",
		"server api_legacy 10.0.1.99:443 check inter 5s fall 2 rise 2\n",
		"server api_plain 10.0.2.20:8132 check inter 5s fall 2 rise 2\n",
		"backend k0s_join_local_back",
		// k0s_join uses override on api_kmc_1, fallback on api_legacy/api_plain
		"server api_legacy 10.0.1.10:9443 check inter 5s fall 2 rise 2\n",
		"server api_plain 10.0.2.20:9443 check inter 5s fall 2 rise 2\n",
	} {
		if !strings.Contains(cfg, want) {
			t.Fatalf("haproxy.cfg missing %q:\n%s", want, cfg)
		}
	}
	if strings.Contains(cfg, "exec evil") {
		t.Fatalf("unsafe lane override smuggled into haproxy.cfg:\n%s", cfg)
	}
	if c.errs != 0 {
		t.Fatalf("per-lane override converge counted errors: %d", c.errs)
	}
}

// TestAPILBRetainsDirectZonePinUntilReadyAndStripsAfterPinHosts verifies
// that an existing cp_endpoint direct pin in interdc-zone-pins survives
// groupAPILB setup/validation/probe failures and is removed only after
// groupAPILB succeeds and writes the 127.0.0.1 localhost pin via pinHosts.
func TestAPILBRetainsDirectZonePinUntilReadyAndStripsAfterPinHosts(t *testing.T) {
	initialZoneHosts := "127.0.0.1 localhost\n" +
		"# BEGIN interdc-zone-pins managed block\n" +
		"10.0.1.10 api.test.internal\n" +
		"208.87.132.131 registry.test.internal\n" +
		"# END interdc-zone-pins managed block\n"

	t.Run("validation_failure_retains_direct_pin", func(t *testing.T) {
		r, sr, c := apilbFixture(t, "")
		hostWrite(t, r, "/etc/hosts", initialZoneHosts)
		sr.On("dpkg-query -W -f=${Status} ${Version} haproxy", "install ok installed 2.8.30-0ubuntu0.24.04.2")
		sr.FailOn("haproxy -c", nil)
		c.groupAPILB()
		hosts := hostRead(t, r, "/etc/hosts")
		if !strings.Contains(hosts, "10.0.1.10 api.test.internal") {
			t.Fatalf("validation failure dropped direct zone pin:\n%s", hosts)
		}
		if strings.Contains(hosts, "api-local-lb managed block") {
			t.Fatalf("validation failure wrote api-local-lb pin:\n%s", hosts)
		}
	})

	t.Run("probe_failure_retains_direct_pin", func(t *testing.T) {
		r, sr, c := apilbFixture(t, "")
		hostWrite(t, r, "/etc/hosts", initialZoneHosts)
		sr.On("dpkg-query -W -f=${Status} ${Version} haproxy", "install ok installed 2.8.30-0ubuntu0.24.04.2")
		r.cfg.TCPProbe = tcpProbeFake(map[string]bool{})
		c.groupAPILB()
		hosts := hostRead(t, r, "/etc/hosts")
		if !strings.Contains(hosts, "10.0.1.10 api.test.internal") {
			t.Fatalf("probe failure dropped direct zone pin:\n%s", hosts)
		}
		if strings.Contains(hosts, "api-local-lb managed block") {
			t.Fatalf("probe failure wrote api-local-lb pin:\n%s", hosts)
		}
	})

	t.Run("ready_lb_strips_direct_pin_after_pinHosts", func(t *testing.T) {
		r, sr, c := apilbFixture(t, "")
		hostWrite(t, r, "/etc/hosts", initialZoneHosts)
		sr.On("dpkg-query -W -f=${Status} ${Version} haproxy", "install ok installed 2.8.30-0ubuntu0.24.04.2")
		c.groupAPILB()
		if c.errs != 0 {
			t.Fatalf("happy groupAPILB counted errors: %d", c.errs)
		}
		hosts := hostRead(t, r, "/etc/hosts")
		if strings.Contains(hosts, "10.0.1.10 api.test.internal") {
			t.Fatalf("direct zone pin still shadows 127.0.0.1 after ready LB:\n%s", hosts)
		}
		if !strings.Contains(hosts, "208.87.132.131 registry.test.internal") {
			t.Fatalf("unrelated zone pin dropped:\n%s", hosts)
		}
		if !strings.Contains(hosts, "# BEGIN api-local-lb managed block\n127.0.0.1 api.test.internal\n# END api-local-lb managed block") {
			t.Fatalf("api-local-lb localhost pin missing:\n%s", hosts)
		}
	})
}

func TestAPILBStoppedUnitStartsWithoutDoubleBounce(t *testing.T) {
	vars := lbVars(t)
	sr := lbRunner() // is-active returns "" (stopped)
	r := newLBHost(t, vars, sr)
	c := loadCyc(t, r, vars, "node-b")
	c.groupAPILB()

	if len(sr.CallsMatching("systemctl start api-local-lb.service")) != 1 {
		t.Fatalf("expected 1 start for stopped api-local-lb, calls=%v", sr.CallsMatching("api-local-lb"))
	}
	if len(sr.CallsMatching("systemctl restart api-local-lb.service")) != 0 {
		t.Fatalf("stopped api-local-lb double-bounced with restart: %v", sr.CallsMatching("api-local-lb"))
	}
}

func TestAPILBRewriteKubeletServer(t *testing.T) {
	const fallbackKubeconfig = "apiVersion: v1\n" +
		"kind: Config\n" +
		"clusters:\n" +
		"- cluster:\n" +
		"    certificate-authority-data: LS0tCg==\n" +
		"    server: https://api2.test.internal:6443\n" +
		"  name: k0s\n"

	t.Run("default_opt_in_false_does_not_rewrite", func(t *testing.T) {
		r, _, c := apilbFixture(t, "")
		hostWrite(t, r, "/var/lib/k0s/kubelet.conf", fallbackKubeconfig)
		c.groupAPILB()
		if got := hostRead(t, r, "/var/lib/k0s/kubelet.conf"); got != fallbackKubeconfig {
			t.Fatalf("unexpected rewrite when api_lb_rewrite_kubelet_server is unset:\n%s", got)
		}
	})

	t.Run("opt_in_rewrites_fallback_when_local_lb_healthy_without_k0sworker_restart", func(t *testing.T) {
		r, sr, c := apilbFixture(t, "api_lb_rewrite_kubelet_server: true\n")
		hostWrite(t, r, "/var/lib/k0s/kubelet.conf", fallbackKubeconfig)
		sr.On("dpkg-query -W -f=${Status} ${Version} haproxy", "install ok installed 2.8.30-0ubuntu0.24.04.2")
		c.groupAPILB()
		if c.errs != 0 {
			t.Fatalf("happy rewrite counted errors: %d", c.errs)
		}
		got := hostRead(t, r, "/var/lib/k0s/kubelet.conf")
		if !strings.Contains(got, "    server: https://api.test.internal:6443\n") {
			t.Fatalf("server URL not rewritten to cp_endpoint:\n%s", got)
		}
		if strings.Contains(got, "api2.test.internal") {
			t.Fatalf("fallback host remained after rewrite:\n%s", got)
		}
		if !strings.Contains(got, "certificate-authority-data: LS0tCg==") {
			t.Fatalf("CA data lost in rewrite:\n%s", got)
		}
		if calls := sr.CallsMatching("k0sworker"); len(calls) != 0 {
			t.Fatalf("kubelet rewrite must not restart k0sworker: %v", calls)
		}
	})

	t.Run("probe_failure_does_not_rewrite", func(t *testing.T) {
		r, sr, c := apilbFixture(t, "api_lb_rewrite_kubelet_server: true\n")
		hostWrite(t, r, "/var/lib/k0s/kubelet.conf", fallbackKubeconfig)
		sr.On("dpkg-query -W -f=${Status} ${Version} haproxy", "install ok installed 2.8.30-0ubuntu0.24.04.2")
		r.cfg.TCPProbe = tcpProbeFake(map[string]bool{})
		c.groupAPILB()
		if got := hostRead(t, r, "/var/lib/k0s/kubelet.conf"); got != fallbackKubeconfig {
			t.Fatalf("rewrote kubelet.conf despite dead 127.0.0.1:6443:\n%s", got)
		}
	})

	t.Run("non_fallback_static_ip_not_rewritten", func(t *testing.T) {
		staticCfg := strings.ReplaceAll(fallbackKubeconfig, "api2.test.internal", "10.0.1.50")
		r, sr, c := apilbFixture(t, "api_lb_rewrite_kubelet_server: true\n")
		hostWrite(t, r, "/var/lib/k0s/kubelet.conf", staticCfg)
		sr.On("dpkg-query -W -f=${Status} ${Version} haproxy", "install ok installed 2.8.30-0ubuntu0.24.04.2")
		c.groupAPILB()
		if got := hostRead(t, r, "/var/lib/k0s/kubelet.conf"); got != staticCfg {
			t.Fatalf("rewrote non-fallback static IP server:\n%s", got)
		}
	})

	t.Run("symlink_kubelet_conf_refused_with_error", func(t *testing.T) {
		r, sr, c := apilbFixture(t, "api_lb_rewrite_kubelet_server: true\n")
		sr.On("dpkg-query -W -f=${Status} ${Version} haproxy", "install ok installed 2.8.30-0ubuntu0.24.04.2")
		target := filepath.Join(t.TempDir(), "outside.conf")
		if err := os.WriteFile(target, []byte(fallbackKubeconfig), 0o600); err != nil {
			t.Fatal(err)
		}
		linkPath := r.hp("/var/lib/k0s/kubelet.conf")
		if err := os.MkdirAll(filepath.Dir(linkPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, linkPath); err != nil {
			t.Fatal(err)
		}
		c.groupAPILB()
		if c.errs == 0 {
			t.Fatal("expected cycle error when kubelet.conf is a symlink")
		}
		got, err := os.ReadFile(target)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != fallbackKubeconfig {
			t.Fatalf("symlink target was modified:\n%s", got)
		}
	})
}
