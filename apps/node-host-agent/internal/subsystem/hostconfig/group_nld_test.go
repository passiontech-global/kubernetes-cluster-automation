// group_nld_test.go — nodelocaldns guard converge: the refuse
// path (no resolv.conf source) and the atomic resolv.conf
// symlink repoint.
package hostconfig

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

// ---------- #5: groupNLD refuse path ----------

func TestNLDRefusePathSkipsWrite(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(map[string]string{
		"systemctl show systemd-resolved.service": "active",
	}, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr,
		ListenAddrsFn: listenAddrsFake("127.0.0.53:53")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// no /run/systemd/resolve/resolv.conf in hostroot
	c := loadCyc(t, r, vars, "node-b")
	c.groupNLD()

	if hostExists(r, "/etc/systemd/resolved.conf.d/99-nodelocal-stub.conf") {
		t.Fatal("stub-off drop-in written on the refuse path — DNS blackout risk")
	}
	if len(sr.CallsMatching("systemctl restart systemd-resolved.service")) > 0 {
		t.Fatal("systemd-resolved restarted on the refuse path")
	}
	// the nft guard still converges (independent concern)
	if !hostExists(r, "/etc/nodelocaldns-guard.nft") {
		t.Fatal("nodelocaldns guard nft not deployed")
	}
	if len(sr.CallsMatching("nft -c -f /etc/nodelocaldns-guard.nft")) == 0 {
		t.Fatal("guard ruleset not validated against the real file")
	}
}

// TestResolvConfAtomicRepoint — the T4 repoint creates the symlink
// at a temp name and renames over; no gap window and no leftover tmp.
func TestResolvConfAtomicRepoint(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(map[string]string{
		"systemctl show systemd-resolved.service": "active",
	}, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr,
		ListenAddrsFn: listenAddrsFake("127.0.0.53:53")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/run/systemd/resolve/resolv.conf", "nameserver 10.0.0.2\n")
	hostWrite(t, r, "/etc/resolv.conf", "nameserver 8.8.8.8\n")
	c := loadCyc(t, r, vars, "node-b")
	c.groupNLD()
	dst := filepath.Join(r.cfg.HostRoot, "etc/resolv.conf")
	fi, err := os.Lstat(dst)
	if err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("resolv.conf not a symlink after repoint: %v %v", fi, err)
	}
	if l, _ := os.Readlink(dst); l != "/run/systemd/resolve/resolv.conf" {
		t.Fatalf("resolv.conf -> %q", l)
	}
	if hostExists(r, "/etc/resolv.conf.hostconfig.tmp") {
		t.Fatal("temp symlink lingered after repoint")
	}
}

// nldFixture — reconciler + cyc with runner rules per test.
func nldFixture(t *testing.T) (*Reconciler, *testutil.FakeRunner, *cyc) {
	t.Helper()
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr,
		ListenAddrsFn: listenAddrsFake("127.0.0.53:53")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r, sr, loadCyc(t, r, vars, "node-b")
}

// TestNLDSSProbeFailureContinues — a failed `ss -lntu` leaves
// stubListening=false and the rest of T4 still converges (best-effort
// detection, not a gate).
func TestNLDSSProbeFailureContinues(t *testing.T) {
	r, _, c := nldFixture(t)
	r.cfg.ListenAddrsFn = listenAddrsErr(errors.New("sock_diag: permission denied"))
	c.groupNLD()
	if c.errs != 0 {
		t.Fatalf("errs = %d — the failed probe is best-effort", c.errs)
	}
	if !hostExists(r, "/etc/nodelocaldns-guard.nft") {
		t.Fatal("guard nft not deployed despite the failed probe")
	}
}

// TestNLDResolvConfAlreadyCorrect — /etc/resolv.conf already the
// resolved real-source symlink: the repoint is skipped without a
// temp symlink dance.
func TestNLDResolvConfAlreadyCorrect(t *testing.T) {
	r, sr, c := nldFixture(t)
	sr.On("systemctl show systemd-resolved.service", "active")
	sr.On("ss -lntu", "LISTEN 127.0.0.53:53")
	hostWrite(t, r, "/run/systemd/resolve/resolv.conf", "nameserver 10.0.0.2\n")
	dst := filepath.Join(r.cfg.HostRoot, "etc/resolv.conf")
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/run/systemd/resolve/resolv.conf", dst); err != nil {
		t.Fatal(err)
	}
	c.groupNLD()
	if l, err := os.Readlink(dst); err != nil || l != "/run/systemd/resolve/resolv.conf" {
		t.Fatalf("correct symlink disturbed: %q %v", l, err)
	}
	if _, err := os.Lstat(dst + ".hostconfig.tmp"); !os.IsNotExist(err) {
		t.Fatal("temp symlink created although the target was already correct")
	}
}

// TestNLDRepointFailureArms — the atomic repoint's two failure arms:
// symlink creation failing (read-only etc dir) and the rename onto a
// non-empty dir failing; each counts and never leaves a tmp behind.
func TestNLDRepointFailureArms(t *testing.T) {
	t.Run("symlink_create_failed", func(t *testing.T) {
		r, sr, c := nldFixture(t)
		sr.On("systemctl show systemd-resolved.service", "active")
		sr.On("ss -lntu", "LISTEN 127.0.0.53:53")
		hostWrite(t, r, "/run/systemd/resolve/resolv.conf", "nameserver 10.0.0.2\n")
		hostWrite(t, r, "/etc/resolv.conf", "nameserver 8.8.8.8\n")
		// Remove the owner's write bit on etc/ — symlink creation in
		// it fails with EACCES.
		etc := filepath.Join(r.cfg.HostRoot, "etc")
		if err := os.Chmod(etc, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(etc, 0o755) })
		c.groupNLD()
		if c.errs == 0 {
			t.Fatal("failed symlink creation did not count a cycle error")
		}
		if _, err := os.Lstat(filepath.Join(etc, "resolv.conf.hostconfig.tmp")); !os.IsNotExist(err) {
			t.Fatal("temp symlink lingered after the failure")
		}
		if hostExists(r, "/etc/systemd/resolved.conf.d/99-nodelocal-stub.conf") {
			t.Fatal("stub-off drop-in written despite symlink creation failure")
		}
		if len(sr.CallsMatching("systemctl restart systemd-resolved.service")) > 0 {
			t.Fatal("systemd-resolved restarted despite symlink creation failure")
		}
	})
	t.Run("rename_onto_dir_failed", func(t *testing.T) {
		r, sr, c := nldFixture(t)
		sr.On("systemctl show systemd-resolved.service", "active")
		sr.On("ss -lntu", "LISTEN 127.0.0.53:53")
		hostWrite(t, r, "/run/systemd/resolve/resolv.conf", "nameserver 10.0.0.2\n")
		// /etc/resolv.conf as a non-empty dir: the rename over it
		// fails after the temp symlink was created.
		hostWrite(t, r, "/etc/resolv.conf/inner", "x\n")
		c.groupNLD()
		if c.errs == 0 {
			t.Fatal("failed rename did not count a cycle error")
		}
		if _, err := os.Lstat(filepath.Join(r.cfg.HostRoot, "/etc/resolv.conf.hostconfig.tmp")); !os.IsNotExist(err) {
			t.Fatal("temp symlink lingered after the rename failure")
		}
		if hostExists(r, "/etc/systemd/resolved.conf.d/99-nodelocal-stub.conf") {
			t.Fatal("stub-off drop-in written despite resolv.conf rename failure")
		}
		if len(sr.CallsMatching("systemctl restart systemd-resolved.service")) > 0 {
			t.Fatal("systemd-resolved restarted despite resolv.conf rename failure")
		}
	})
}

func TestNLDListenAddrsErrorRefusesStubDisable(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(map[string]string{
		"systemctl show systemd-resolved.service": "active",
	}, nil)
	r, err := New(Config{
		NodeName:      "node-b",
		HostRoot:      t.TempDir(),
		VarsDir:       vars,
		Runner:        sr,
		ListenAddrsFn: listenAddrsErr(errors.New("sock_diag timeout")),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/run/systemd/resolve/resolv.conf", "nameserver 10.0.0.2\n")
	hostWrite(t, r, "/etc/resolv.conf", "nameserver 127.0.0.53\n")
	c := loadCyc(t, r, vars, "node-b")
	c.groupNLD()

	if hostExists(r, "/etc/systemd/resolved.conf.d/99-nodelocal-stub.conf") {
		t.Fatal("DNSStubListener=no written despite ListenAddrsFn error — host DNS blackout risk")
	}
	if len(sr.CallsMatching("systemctl restart systemd-resolved.service")) > 0 {
		t.Fatal("systemd-resolved restarted despite ListenAddrsFn error")
	}
	if !hostExists(r, "/etc/nodelocaldns-guard.nft") {
		t.Fatal("nodelocaldns guard nft not converged when ListenAddrsFn failed")
	}
	nft := hostRead(t, r, "/etc/nodelocaldns-guard.nft")
	if !strings.Contains(nft, `iifname "lo" accept`) {
		t.Fatalf("nodelocaldns guard missing loopback accept:\n%s", nft)
	}
}

// TestNLDAllowSourcesScalarNode — a scalar (non-mapping) registry
// entry is skipped when collecting the nft allow list, not a panic.
func TestNLDAllowSourcesScalarNode(t *testing.T) {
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
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	allow := c.guardAllowSources()
	// defaults fixture contributes nodelocaldns_guard_allow_private
	// (10.0.0.0/8); the scalar gateway entry contributes nothing —
	// but the two mapping nodes DO contribute their marker IPs
	// (interdc_markers join the allow set: marker-subnet sources are
	// cluster nodes too).
	want := []string{"10.0.0.0/8", "10.0.1.10", "10.0.2.20", "172.29.0.10", "172.29.0.20"}
	if len(allow) != len(want) {
		t.Fatalf("guardAllowSources = %v, want %v", allow, want)
	}
	for i := range want {
		if allow[i] != want[i] {
			t.Fatalf("guardAllowSources = %v, want %v", allow, want)
		}
	}
}

// TestNLDHostPortsGuardDisabledSweep — an explicit
// host_internal_ports_guard_enabled: false tears down the unit, the
// ruleset, and the live table; daemon-reload only when a unit file
// actually came off disk.
func TestNLDHostPortsGuardDisabledSweep(t *testing.T) {
	vars := writeVarsDir(t, "host_internal_ports_guard_enabled: false\n")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/etc/systemd/system/host-internal-ports-guard.service", "[Unit]\n")
	hostWrite(t, r, "/etc/host-internal-ports-guard.nft", "table\n")
	c := loadCyc(t, r, vars, "node-b")
	c.groupNLD()
	for _, call := range []string{
		"systemctl disable --now host-internal-ports-guard.service",
		"nft delete table inet host_internal_ports_guard",
	} {
		if len(sr.CallsMatching(call)) == 0 {
			t.Fatalf("disable sweep missing %q: %v", call, sr.Calls())
		}
	}
	if hostExists(r, "/etc/systemd/system/host-internal-ports-guard.service") ||
		hostExists(r, "/etc/host-internal-ports-guard.nft") {
		t.Fatal("guard files not removed on the explicit disable")
	}
	if len(sr.CallsMatching("systemctl daemon-reload")) == 0 {
		t.Fatal("daemon-reload missing after the unit removal")
	}

	// Idempotent second pass: no unit file → no reload this time.
	sr.ClearLog()
	c.groupNLD()
	if len(sr.CallsMatching("systemctl daemon-reload")) != 0 {
		t.Fatal("daemon-reload fired on an already-swept guard")
	}
	if !strings.Contains(strings.Join(sr.Calls(), "\n"), "nft delete table inet host_internal_ports_guard") {
		t.Fatal("live-table delete missing on the idempotent pass (disabling must reopen the ports)")
	}
}

func TestNLDHostPortsGuardDeleteTableHandlesNotFoundAndRealErrors(t *testing.T) {
	vars := writeVarsDir(t, "host_internal_ports_guard_enabled: false\n")

	// Missing table ("No such file or directory") is idempotent -> 0 errors.
	srNotFound := newScripted(nil, nil)
	srNotFound.FailOn("nft delete table inet host_internal_ports_guard", errors.New("Error: Could not process rule: No such file or directory"))
	srNotFound.FailOn("nft delete table ip host_internal_ports_guard", errors.New("Error: Could not process rule: No such file or directory"))
	r1, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(), VarsDir: vars, Runner: srNotFound}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c1 := loadCyc(t, r1, vars, "node-b")
	c1.groupNLD()
	if c1.errs != 0 {
		t.Fatalf("not-found nft delete counted %d error(s), want 0", c1.errs)
	}

	// Real nft failure (EPERM) is logged and increments c.errs.
	srErr := newScripted(nil, nil)
	srErr.FailOn("nft delete table inet host_internal_ports_guard", errors.New("operation not permitted"))
	r2, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(), VarsDir: vars, Runner: srErr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c2 := loadCyc(t, r2, vars, "node-b")
	c2.groupNLD()
	if c2.errs == 0 {
		t.Fatal("real nft delete error was swallowed (c.errs == 0)")
	}
}

func TestNLDAndHostPortsGuardCollapseOverlappingPrefixes(t *testing.T) {
	vars := writeVarsDir(t, `
nodelocaldns_guard_allow_private:
  - 172.16.0.0/12
  - 10.0.0.0/8
host_internal_ports_guard_allow_extra:
  - 172.29.0.0/24
  - 10.0.0.0/8
  - fd00::/64
`)
	patchVarsFile(t, vars, "interdc_nodes.yaml", `node-a:
  name: a
  ip: 10.0.1.10
  ip6: fd00::1
  marker_octet: 10
  site: s1
node-b:
  name: b
  ip: 203.0.113.20
  marker_octet: 20
  site: s1
`)
	sr := newScripted(nil, nil)
	r, err := New(Config{
		NodeName: "node-b",
		HostRoot: t.TempDir(),
		VarsDir:  vars,
		Runner:   sr,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	c.groupNLD()
	if c.errs != 0 {
		t.Fatalf("errs = %d, want 0", c.errs)
	}

	// nodelocaldns_guard: 172.29.0.10/20 sit inside 172.16.0.0/12 and 10.0.1.10
	// sits inside 10.0.0.0/8 — overlapping bare IPs must be collapsed out so
	// nftables never rejects with "conflicting intervals specified".
	nldNFT := hostRead(t, r, "/etc/nodelocaldns-guard.nft")
	for _, want := range []string{"10.0.0.0/8", "172.16.0.0/12", "203.0.113.20"} {
		if !strings.Contains(nldNFT, want) {
			t.Fatalf("nodelocaldns-guard.nft missing %q:\n%s", want, nldNFT)
		}
	}
	for _, overlap := range []string{"172.29.0.10", "172.29.0.20", "10.0.1.10"} {
		if strings.Contains(nldNFT, overlap) {
			t.Fatalf("nodelocaldns-guard.nft kept overlapping IP %q:\n%s", overlap, nldNFT)
		}
	}

	// host_internal_ports_guard: extra supernets must also collapse overlapping
	// v4 node/marker IPs and v6 node IPs.
	portsNFT := hostRead(t, r, "/etc/host-internal-ports-guard.nft")
	for _, want := range []string{"10.0.0.0/8", "172.29.0.0/24", "203.0.113.20", "fd00::/64"} {
		if !strings.Contains(portsNFT, want) {
			t.Fatalf("host-internal-ports-guard.nft missing %q:\n%s", want, portsNFT)
		}
	}
	for _, overlap := range []string{"172.29.0.10", "172.29.0.20", "10.0.1.10", "fd00::1"} {
		if strings.Contains(portsNFT, overlap) {
			t.Fatalf("host-internal-ports-guard.nft kept overlapping IP %q:\n%s", overlap, portsNFT)
		}
	}
}
