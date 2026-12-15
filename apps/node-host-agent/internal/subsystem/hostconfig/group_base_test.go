// group_base_test.go — groupBase converge: self-staged agent
// binary, hostname hosts pin, and journald integrity/silent
// restart remediation with its cooldown latches.
package hostconfig

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

// ---------- host-protection-drop-ins: host-level protection files ----------

func TestGroupBaseHostProtectionFilesConverge(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), WatchdogScriptsDir: t.TempDir(),
		Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/etc/hosts", "127.0.0.1 localhost\n")
	c := loadCyc(t, r, vars, "node-b")
	c.groupBase()

	networkd := hostRead(t, r, "/etc/systemd/networkd.conf.d/99-preserve-cni-routes.conf")
	for _, want := range []string{
		"[Network]", "ManageForeignRoutes=no", "ManageForeignRoutingPolicyRules=no",
	} {
		if !strings.Contains(networkd, want) {
			t.Fatalf("networkd drop-in missing %q:\n%s", want, networkd)
		}
	}
	logind := hostRead(t, r, "/etc/systemd/logind.conf.d/99-k8s-shutdown.conf")
	if !strings.Contains(logind, "[Login]") || !strings.Contains(logind, "InhibitDelayMaxSec=65") {
		t.Fatalf("bad logind drop-in:\n%s", logind)
	}
	apt := hostRead(t, r, "/etc/apt/apt.conf.d/99-k8s-unattended-safety")
	for _, want := range []string{
		`"containerd*"`, `"runc"`, `"k0s*"`, `"iptables*"`,
		`"nftables"`, `"kmod"`, `"systemd"`, `"systemd-sysv"`, `"udev"`,
		`Unattended-Upgrade::Automatic-Reboot "false";`,
	} {
		if !strings.Contains(apt, want) {
			t.Fatalf("apt safety file missing %q:\n%s", want, apt)
		}
	}
	if fi, err := os.Stat(filepath.Join(r.cfg.HostRoot,
		"/etc/apt/apt.conf.d/99-k8s-unattended-safety")); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("apt safety mode = %v want 0644", fi)
	}
	// Without /etc/needrestart on the host, the needrestart drop-in must not be created.
	if _, err := os.Stat(filepath.Join(r.cfg.HostRoot,
		"/etc/needrestart/conf.d/90-k0s-no-restart.conf")); !os.IsNotExist(err) {
		t.Fatalf("needrestart drop-in created despite missing /etc/needrestart: err=%v", err)
	}
	// Once /etc/needrestart exists, groupBase converges 90-k0s-no-restart.conf.
	if err := os.MkdirAll(filepath.Join(r.cfg.HostRoot, "/etc/needrestart"), 0o755); err != nil {
		t.Fatal(err)
	}
	c.groupBase()
	nr := hostRead(t, r, "/etc/needrestart/conf.d/90-k0s-no-restart.conf")
	for _, want := range []string{
		`$nrconf{override_rc}{qr(^k0s)} = 0;`,
		`$nrconf{override_rc}{qr(^containerd)} = 0;`,
		`$nrconf{override_rc}{qr(^nebula)} = 0;`,
	} {
		if !strings.Contains(nr, want) {
			t.Fatalf("needrestart safety drop-in missing %q:\n%s", want, nr)
		}
	}
}

// TestGroupBaseLogindInhibitTracksGraceVar — InhibitDelayMaxSec must
// derive from the SAME kubelet_shutdown_grace_period var groupPulls
// renders into shutdownGracePeriod (+5s buffer, floor 65): the old
// hardcoded 65 left a 120s kubelet window outside logind's inhibit
// delay, so systemd killed the node mid-drain. The first write must
// also reload systemd-logind — the drop-in is inert until logind
// re-parses logind.conf — and a clean second cycle must not reload
// again.
func TestGroupBaseLogindInhibitTracksGraceVar(t *testing.T) {
	vars := writeVarsDir(t, "kubelet_shutdown_grace_period: \"120s\"\n")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), WatchdogScriptsDir: t.TempDir(),
		Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/etc/hosts", "127.0.0.1 localhost\n")
	c := loadCyc(t, r, vars, "node-b")
	c.groupBase()

	logind := hostRead(t, r, "/etc/systemd/logind.conf.d/99-k8s-shutdown.conf")
	if !strings.Contains(logind, "InhibitDelayMaxSec=125") { // 120s + 5s buffer
		t.Fatalf("InhibitDelayMaxSec must track the 120s grace var (+5s):\n%s", logind)
	}
	if n := len(sr.CallsMatching("systemctl reload systemd-logind.service")); n != 1 {
		t.Fatalf("logind reload after drop-in change = %d, want 1", n)
	}
	// Second cycle: byte-identical drop-in → no rewrite, no reload.
	c.groupBase()
	if n := len(sr.CallsMatching("systemctl reload systemd-logind.service")); n != 1 {
		t.Fatalf("logind reload re-run despite identical drop-in (%d reloads)", n)
	}
}

// TestGroupBaseLogindReloadFailureWarnOnly — a failed logind reload
// must NOT count a cycle error: the declared state is already on disk
// and lands at the next reload/reboot (coredump daemon-reload
// warn-only parity; a restart would tear down sessions, so it is
// reload-or-nothing).
func TestGroupBaseLogindReloadFailureWarnOnly(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, map[string]bool{
		"systemctl reload systemd-logind.service": true,
	})
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), WatchdogScriptsDir: t.TempDir(),
		Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/etc/hosts", "127.0.0.1 localhost\n")
	c := loadCyc(t, r, vars, "node-b")
	c.groupBase()

	if c.errs != 0 {
		t.Fatalf("failed logind reload counted %d cycle errors, want warn-only", c.errs)
	}
	if logind := hostRead(t, r, "/etc/systemd/logind.conf.d/99-k8s-shutdown.conf"); logind == "" {
		t.Fatal("logind drop-in missing despite failed reload")
	}
}

// TestGroupBaseLimitNOFILEConverges — the limits drop-in renders the
// vars value verbatim plus one daemon-reload; a second cycle is
// byte-identical (no rewrite, no second reload).
func TestGroupBaseLimitNOFILEConverges(t *testing.T) {
	vars := writeVarsDir(t, "k0sworker_limit_nofile: \"1048576\"\n")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), WatchdogScriptsDir: t.TempDir(),
		Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/etc/hosts", "127.0.0.1 localhost\n")
	hostWrite(t, r, "/etc/systemd/system/k0sworker.service",
		"[Service]\nExecStart=/usr/bin/k0s worker --data-dir=/var/lib/k0s\n")
	c := loadCyc(t, r, vars, "node-b")
	c.groupBase()

	lim := hostRead(t, r, "/etc/systemd/system/k0sworker.service.d/10-limits.conf")
	if !strings.Contains(lim, "LimitNOFILE=1048576") {
		t.Fatalf("LimitNOFILE not rendered from var:\n%s", lim)
	}
	n := len(sr.CallsMatching("systemctl daemon-reload"))
	if n == 0 {
		t.Fatal("daemon-reload missing after drop-in change")
	}
	c.groupBase()
	if len(sr.CallsMatching("systemctl daemon-reload")) != n {
		t.Fatal("daemon-reload re-run despite identical drop-ins")
	}
}

// TestGroupBaseRefusesUnsafeLimitNOFILE — the drop-in value is a
// systemd assignment rendered verbatim: a newline-bearing var would
// inject a SECOND directive systemd applies (and an unparsable one is
// dropped at daemon-reload, silently keeping stock fd limits). The
// refused value must count an error and leave the drop-in unwritten.
func TestGroupBaseRefusesUnsafeLimitNOFILE(t *testing.T) {
	vars := writeVarsDir(t, "k0sworker_limit_nofile: \"1048576\nTasksMax=2\"\n")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), WatchdogScriptsDir: t.TempDir(),
		Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/etc/hosts", "127.0.0.1 localhost\n")
	hostWrite(t, r, "/etc/systemd/system/k0sworker.service",
		"[Service]\nExecStart=/usr/bin/k0s worker --data-dir=/var/lib/k0s\n")
	c := loadCyc(t, r, vars, "node-b")
	c.groupBase()

	if c.errs == 0 {
		t.Fatal("newline-bearing LimitNOFILE not counted")
	}
	if hostExists(r, "/etc/systemd/system/k0sworker.service.d/10-limits.conf") {
		t.Fatal("limits drop-in written from a refused value")
	}
}

// ---------- Coredump: coredump.conf.d disable drop-in ----------

func TestGroupBaseCoredumpDropInConverges(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), WatchdogScriptsDir: t.TempDir(),
		Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/etc/hosts", "127.0.0.1 localhost\n")

	c := loadCyc(t, r, vars, "node-b")
	c.groupBase()
	jd := hostRead(t, r, "/etc/systemd/coredump.conf.d/99-node-ops.conf")
	if !strings.Contains(jd, "[Coredump]") ||
		!strings.Contains(jd, "Storage=none") ||
		!strings.Contains(jd, "ProcessSizeMax=0") {
		t.Fatalf("bad coredump drop-in:\n%s", jd)
	}
	if len(sr.CallsMatching("systemctl daemon-reload")) != 1 {
		t.Fatalf("daemon-reloads = %d, want 1 (drop-in changed)",
			len(sr.CallsMatching("systemctl daemon-reload")))
	}
	// Second cycle: content identical → no rewrite, no reload.
	c.groupBase()
	if len(sr.CallsMatching("systemctl daemon-reload")) != 1 {
		t.Fatalf("daemon-reload re-run despite identical drop-in")
	}
	if fi, err := os.Stat(filepath.Join(r.cfg.HostRoot,
		"/etc/systemd/coredump.conf.d/99-node-ops.conf")); err != nil ||
		fi.Mode().Perm() != 0o644 {
		t.Fatalf("drop-in mode = %v want 0644", fi.Mode())
	}
}

// ---------- self-stage /usr/local/bin/node-host-agent ----------

func TestSelfStageBinaryCopiesAndIsIdempotent(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), WatchdogScriptsDir: t.TempDir(),
		Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	srcb, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	srcSum := sha256.Sum256(srcb)
	hostWrite(t, r, "/etc/hosts", "127.0.0.1 localhost\n")
	// stale/different host binary -> must be replaced by the running build
	hostWrite(t, r, "/usr/local/bin/node-host-agent", "stale-binary")

	c := loadCyc(t, r, vars, "node-b")
	c.groupBase()

	dst := filepath.Join(r.cfg.HostRoot, "/usr/local/bin/node-host-agent")
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("staged binary missing: %v", err)
	}
	if sha256.Sum256(got) != srcSum {
		t.Fatal("staged binary sha256 != running binary")
	}
	if fi, err := os.Stat(dst); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("staged binary mode = %v want 0755", fi)
	}
	// second cycle: hash matches -> writeManaged must not rewrite
	// (the staged content survives untouched).
	c.groupBase()
	got2, _ := os.ReadFile(dst)
	if string(got2) != string(got) {
		t.Fatal("staged binary rewritten despite matching sha256")
	}
}

func TestSelfStageSkippedOnStandalone(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Standalone: true, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/etc/hosts", "127.0.0.1 localhost\n")
	c := loadCyc(t, r, vars, "node-b")
	c.groupBase()
	if hostExists(r, "/usr/local/bin/node-host-agent") {
		t.Fatal("binary staged on a standalone host — /host/usr/local not mounted there")
	}
}

func TestJournaldCorruptOutputRotates(t *testing.T) {
	c, _, sr := journaldEnv(t, map[string]string{
		"journalctl -n 5": "File corruption detected at /var/log/journal/x/system.journal:0 (of 20971520 bytes, 0%)",
	}, map[string]bool{})
	// groupBase runs the probe; corrupted output must trigger the
	// rotate+vacuum remediation.
	c.groupBase()
	if len(sr.CallsMatching("journalctl --rotate --vacuum-time=3d")) == 0 {
		t.Fatalf("corrupt journal not remediated: %v", sr.CallsMatching("journalctl"))
	}
}

func TestJournaldAbnormallyEmptyRotates(t *testing.T) {
	// journalctl answers but returns nothing while journal files are
	// on disk — post-hard-reboot truncated/misindexed journal.
	c, r, sr := journaldEnv(t, map[string]string{}, map[string]bool{})
	if err := os.MkdirAll(filepath.Join(r.cfg.HostRoot, "/var/log/journal/machine-x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.cfg.HostRoot,
		"/var/log/journal/machine-x/system.journal"), []byte("journal"), 0o644); err != nil {
		t.Fatal(err)
	}
	c.groupBase()
	if len(sr.CallsMatching("journalctl --rotate --vacuum-time=3d")) == 0 {
		t.Fatalf("abnormally empty journal not remediated: %v", sr.CallsMatching("journalctl"))
	}
}

func TestJournaldHealthyNoRotate(t *testing.T) {
	c, _, sr := journaldEnv(t, map[string]string{
		"journalctl -n 5": "Oct 01 10:00:00 node-b systemd[1]: Started node-host-agent.service",
	}, map[string]bool{})
	c.groupBase()
	if len(sr.CallsMatching("journalctl --rotate")) > 0 {
		t.Fatalf("healthy journal rotated: %v", sr.CallsMatching("journalctl"))
	}
}

func TestJournaldMissingBinaryNoRotate(t *testing.T) {
	// journalctl absent → probe errors with empty output; that is not
	// corruption evidence (rotating would fail anyway) — no action.
	c, _, sr := journaldEnv(t, map[string]string{}, map[string]bool{"journalctl": true})
	c.groupBase()
	if len(sr.CallsMatching("--rotate")) > 0 {
		t.Fatalf("rotate attempted without journalctl: %v", sr.CallsMatching("journalctl"))
	}
}

func TestJournaldRotateRateLimited(t *testing.T) {
	// A persistently-corrupt probe must not re-run rotate+vacuum every
	// cycle — the last-journald-rotate latch caps it to once per
	// cooldown window (a false positive would otherwise pin errs and
	// hammer the journal on every converge).
	c, _, sr := journaldEnv(t, map[string]string{
		"journalctl -n 5": "File corruption detected at /var/log/journal/x/system.journal:0 (of 20971520 bytes, 0%)",
	}, map[string]bool{})
	c.groupBase()
	c.groupBase()
	if got := len(sr.CallsMatching("journalctl --rotate --vacuum-time=3d")); got != 1 {
		t.Fatalf("rotate ran %d times, want 1 (cooldown latch)", got)
	}
}

func TestJournaldSilentNoFilesRestarts(t *testing.T) {
	// Incident shape: journalctl answers "No journal files were
	// found." while a journal storage root exists — journald is
	// writing nowhere and must be restarted (rotate cannot create
	// files).
	c, r, sr := journaldEnv(t, map[string]string{
		"journalctl -n 5": "No journal files were found.\n",
	}, map[string]bool{})
	if err := os.MkdirAll(filepath.Join(r.cfg.HostRoot, "/var/log/journal/machine-x"), 0o755); err != nil {
		t.Fatal(err)
	}
	c.groupBase()
	if len(sr.CallsMatching("systemctl restart systemd-journald.service")) == 0 {
		t.Fatalf("silent journald not restarted: %v", sr.CallsMatching("systemctl"))
	}
	if len(sr.CallsMatching("journalctl --rotate")) > 0 {
		t.Fatal("rotate ran for a file-less journal — rotate cannot create files")
	}
}

func TestJournaldSilentEmptyNoFilesRestarts(t *testing.T) {
	// Same verdict without the notice text (suppressed/locale): a
	// literally empty read + a storage root + zero *.journal files.
	c, r, sr := journaldEnv(t, map[string]string{}, map[string]bool{})
	if err := os.MkdirAll(filepath.Join(r.cfg.HostRoot, "/var/log/journal/machine-x"), 0o755); err != nil {
		t.Fatal(err)
	}
	c.groupBase()
	if len(sr.CallsMatching("systemctl restart systemd-journald.service")) == 0 {
		t.Fatalf("empty journal with storage root not restarted: %v", sr.CallsMatching("systemctl"))
	}
}

func TestJournaldSilentNoStorageNoRestart(t *testing.T) {
	// No journal storage at all → journald legitimately absent —
	// silence is configuration, not a fault: no restart, no rotate.
	c, _, sr := journaldEnv(t, map[string]string{
		"journalctl -n 5": "No journal files were found.\n",
	}, map[string]bool{})
	c.groupBase()
	if len(sr.CallsMatching("systemctl restart systemd-journald.service")) > 0 {
		t.Fatal("journald restarted with no storage configured")
	}
	if len(sr.CallsMatching("journalctl --rotate")) > 0 {
		t.Fatal("rotate ran with no storage configured")
	}
}

func TestJournaldSilentRestartRateLimited(t *testing.T) {
	c, r, sr := journaldEnv(t, map[string]string{
		"journalctl -n 5": "No journal files were found.\n",
	}, map[string]bool{})
	if err := os.MkdirAll(filepath.Join(r.cfg.HostRoot, "/var/log/journal/machine-x"), 0o755); err != nil {
		t.Fatal(err)
	}
	c.groupBase()
	c.groupBase()
	if got := len(sr.CallsMatching("systemctl restart systemd-journald.service")); got != 1 {
		t.Fatalf("journald restarts = %d, want 1 (last-journald-restart cooldown)", got)
	}
}

// TestHostnamePinNoGlueOnMissingNewline — a hosts file without a
// trailing newline must not fuse the 127.0.1.1 pin onto the last
// existing line.
func TestHostnamePinNoGlueOnMissingNewline(t *testing.T) {
	c, r, _ := journaldEnv(t, map[string]string{
		"journalctl -n 5": "ok",
	}, map[string]bool{})
	hostWrite(t, r, "/etc/hosts", "127.0.0.1 localhost") // NO trailing \n
	c.groupBase()
	hosts := hostRead(t, r, "/etc/hosts")
	if !strings.Contains(hosts, "127.0.0.1 localhost\n127.0.1.1 node-b\n") {
		t.Fatalf("hostname pin glued onto the last line:\n%q", hosts)
	}
}

// The 127.0.1.1 pin must match the hostname as a whole field —
// "127.0.1.1 worker-10" satisfied the old substring check for
// hn="worker-1" and left the wrong pin live.
func TestHostsPinHostnameFieldExact(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "worker-1", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), WatchdogScriptsDir: t.TempDir(),
		Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/etc/hosts", "127.0.0.1 localhost\n127.0.1.1 worker-10\n")

	c := loadCyc(t, r, vars, "worker-1")
	c.groupBase()

	hosts := hostRead(t, r, "/etc/hosts")
	if !strings.Contains(hosts, "127.0.1.1 worker-1\n") {
		t.Fatalf("correct pin not written:\n%s", hosts)
	}
	if strings.Contains(hosts, "worker-10") {
		t.Fatalf("stale worker-10 pin kept:\n%s", hosts)
	}
	// Idempotent: the exact pin already present is left untouched.
	c.groupBase()
	if got := hostRead(t, r, "/etc/hosts"); got != hosts {
		t.Fatalf("hosts rewritten despite exact pin:\n%s", got)
	}
}

// TestConntrackHashsizeConverge — conntrack_max=524288 must persist
// hashsize=131072 (max(max/4, 65536)) in modprobe.d AND grow the
// live table when the running hashsize is smaller. A live value at
// or above the want is left alone (kernel shrinks are refused).
func TestConntrackHashsizeConverge(t *testing.T) {
	vars := writeVarsDir(t, "conntrack_max: \"524288\"\n")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), WatchdogScriptsDir: t.TempDir(),
		Runner: sr, Standalone: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/etc/hosts", "127.0.0.1 localhost\n")
	// Live table below the want -> must be grown in place via PID-1 Runner.
	hostWrite(t, r, "/sys/module/nf_conntrack/parameters/hashsize", "16384\n")

	c := loadCyc(t, r, vars, "node-b")
	c.conntrackHashsize()

	conf := hostRead(t, r, "/etc/modprobe.d/nf_conntrack.conf")
	if !strings.Contains(conf, "options nf_conntrack hashsize=131072") {
		t.Fatalf("modprobe.d hashsize not persisted:\n%s", conf)
	}
	if len(sr.CallsMatching("131072 /sys/module/nf_conntrack/parameters/hashsize")) != 1 {
		t.Fatalf("expected Runner write of hashsize=131072, got calls=%v", sr.Calls())
	}

	// A live table already at/above the want is never shrunk.
	sr.ClearLog()
	hostWrite(t, r, "/sys/module/nf_conntrack/parameters/hashsize", "262144\n")
	c.conntrackHashsize()
	if len(sr.CallsMatching("/sys/module/nf_conntrack/parameters/hashsize")) != 0 {
		t.Fatalf("unexpected Runner call when live hashsize >= want: %v", sr.Calls())
	}
}

// TestConntrackHashsizeDefault — no conntrack_max var keeps the
// 262144 table default, giving wantBuckets 65536 (the floor).
func TestConntrackHashsizeDefault(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), WatchdogScriptsDir: t.TempDir(),
		Runner: sr, Standalone: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/etc/hosts", "127.0.0.1 localhost\n")
	hostWrite(t, r, "/sys/module/nf_conntrack/parameters/hashsize", "16384\n")
	c := loadCyc(t, r, vars, "node-b")
	c.conntrackHashsize()
	conf := hostRead(t, r, "/etc/modprobe.d/nf_conntrack.conf")
	if !strings.Contains(conf, "hashsize=65536") {
		t.Fatalf("default hashsize want 65536:\n%s", conf)
	}
	if len(sr.CallsMatching("65536 /sys/module/nf_conntrack/parameters/hashsize")) != 1 {
		t.Fatalf("expected Runner write of hashsize=65536, got calls=%v", sr.Calls())
	}
}

// On chrony hosts systemd-timesyncd is installed but INACTIVE —
// the conf drop-in still lands but the service must NOT be
// restarted (a second NTP daemon would fight chrony for adjtimex).
func TestGroupResolvedTimesyncdRestartGatedOnActive(t *testing.T) {
	newCyc := func(t *testing.T, timesyncdState string) (*cyc, *testutil.FakeRunner, *Reconciler) {
		vars := writeVarsDir(t, "")
		sr := newScripted(map[string]string{
			"systemctl show systemd-resolved.service":  "active\n",
			"systemctl show systemd-timesyncd.service": timesyncdState,
		}, nil)
		r, err := New(Config{NodeName: "node-x", HostRoot: t.TempDir(),
			VarsDir: vars, NebulaCertsDir: t.TempDir(), WatchdogScriptsDir: t.TempDir(),
			Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return loadCyc(t, r, vars, "node-x"), sr, r
	}

	c, sr, r := newCyc(t, "inactive\n")
	c.groupResolved()
	if !r.fileExists("/etc/systemd/timesyncd.conf.d/10-fallback.conf") {
		t.Fatal("timesyncd fallback conf not written for an installed unit")
	}
	if !("10-fallback.conf" < "50-node-config-agent.conf") {
		t.Fatal("timesyncd fallback drop-in must sort before 50-node-config-agent.conf")
	}
	if len(sr.CallsMatching("systemctl restart systemd-timesyncd.service")) > 0 {
		t.Fatalf("inactive timesyncd restarted: %v",
			sr.CallsMatching("systemctl restart systemd-timesyncd.service"))
	}

	c2, sr2, r2 := newCyc(t, "active\n")
	hostWrite(t, r2, "/etc/systemd/timesyncd.conf.d/99-fallback.conf", "[Time]\nFallbackNTP=old\n")
	c2.groupResolved()
	if r2.fileExists("/etc/systemd/timesyncd.conf.d/99-fallback.conf") {
		t.Fatal("stale 99-fallback.conf not removed")
	}
	if !r2.fileExists("/etc/systemd/timesyncd.conf.d/10-fallback.conf") {
		t.Fatal("10-fallback.conf not written")
	}
	if len(sr2.CallsMatching("systemctl restart systemd-timesyncd.service")) == 0 {
		t.Fatal("active timesyncd not restarted after conf change")
	}

	// Hosts WITHOUT systemd-resolved must still receive timesyncd NTP fallbacks.
	vars3 := writeVarsDir(t, "")
	sr3 := newScripted(map[string]string{
		"systemctl show systemd-resolved.service":  "inactive\n",
		"systemctl show systemd-timesyncd.service": "active\n",
	}, nil)
	r3, err := New(Config{NodeName: "node-no-resolved", HostRoot: t.TempDir(),
		VarsDir: vars3, NebulaCertsDir: t.TempDir(), WatchdogScriptsDir: t.TempDir(),
		Runner: sr3}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c3 := loadCyc(t, r3, vars3, "node-no-resolved")
	c3.groupResolved()
	if !r3.fileExists("/etc/systemd/timesyncd.conf.d/10-fallback.conf") {
		t.Fatal("timesyncd 10-fallback.conf skipped when systemd-resolved is inactive")
	}
	if r3.fileExists("/etc/systemd/resolved.conf.d/99-fallback.conf") {
		t.Fatal("resolved fallback conf written when systemd-resolved is inactive")
	}
	if len(sr3.CallsMatching("systemctl restart systemd-timesyncd.service")) == 0 {
		t.Fatal("active timesyncd not restarted when systemd-resolved is inactive")
	}
}

// baseFixture — a reconciler + runner + cyc with the stock registry;
// seed extra files per test.
func baseFixture(t *testing.T, cluster string) (*Reconciler, *testutil.FakeRunner, *cyc) {
	t.Helper()
	vars := writeVarsDir(t, cluster)
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), WatchdogScriptsDir: t.TempDir(),
		Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r, sr, loadCyc(t, r, vars, "node-b")
}

// TestBaseInotifySysctlGates — a refused (non-printable) value skips
// its pair; a custom value renders verbatim.
func TestBaseInotifySysctlGates(t *testing.T) {
	r, _, c := baseFixture(t, `inotify_max_user_watches: "1\n2"
inotify_max_user_instances: "1024"
`)
	c.groupBase()
	f := hostRead(t, r, "/etc/sysctl.d/99-k8s-inotify.conf")
	if strings.Contains(f, "max_user_watches") {
		t.Fatalf("refused watches value rendered anyway:\n%s", f)
	}
	if !strings.Contains(f, "fs.inotify.max_user_instances = 1024") {
		t.Fatalf("custom instances value missing:\n%s", f)
	}
	if c.errs != 1 {
		t.Fatalf("errs = %d, want exactly the refused value", c.errs)
	}
}

// TestBaseModprobeAndSysctlFailures — the batched BBR/conntrack
// modprobe failure and a failed `sysctl --system` apply each count;
// the files still land for the next boot.
func TestBaseModprobeAndSysctlFailures(t *testing.T) {
	r, sr, c := baseFixture(t, "")
	sr.FailOn("modprobe -a tcp_bbr nf_conntrack", nil)
	sr.FailOn("sysctl --system", nil)
	c.groupBase()
	if c.errs != 2 {
		t.Fatalf("errs = %d, want 1 modprobe + 1 sysctl counted", c.errs)
	}
	if !hostExists(r, "/etc/modules-load.d/interdc-bbr.conf") {
		t.Fatal("bbr module-load file not converged despite the modprobe failure")
	}
}

// TestBaseAbsentLimitVarsNoError — worker/controller nodes whose vars
// lack k0sworker/k0scontroller_limit_nofile converge clean: an absent
// var is skipped like the sysctl pairs, not refused (refusing the
// empty value would count an error every cycle and fail converge-once
// on healthy nodes).
func TestBaseAbsentLimitVarsNoError(t *testing.T) {
	r, _, c := baseFixture(t, "")
	hostWrite(t, r, "/etc/systemd/system/k0sworker.service", "[Service]\n")
	hostWrite(t, r, "/etc/systemd/system/k0scontroller.service", "[Service]\n")
	c.groupBase()
	if c.errs != 0 {
		t.Fatalf("healthy node without limit vars counted %d errors", c.errs)
	}
	if hostExists(r, "/etc/systemd/system/k0sworker.service.d/10-limits.conf") ||
		hostExists(r, "/etc/systemd/system/k0scontroller.service.d/10-limits.conf") {
		t.Fatal("limits drop-in written from an absent var")
	}
}

// TestBaseControllerLimitsDropin — the controller fd-limits drop-in
// converges both ways: rendered on a valid var, refused+skipped on an
// unsafe one, daemon-reload only when it actually landed.
func TestBaseControllerLimitsDropin(t *testing.T) {
	r, sr, c := baseFixture(t, `k0scontroller_limit_nofile: "1048576"
`)
	hostWrite(t, r, "/etc/systemd/system/k0scontroller.service", "[Service]\n")
	c.groupBase()
	f := hostRead(t, r, "/etc/systemd/system/k0scontroller.service.d/10-limits.conf")
	if !strings.Contains(f, "LimitNOFILE=1048576") || !strings.Contains(f, "LimitNPROC=infinity") {
		t.Fatalf("limits drop-in wrong:\n%s", f)
	}
	if len(sr.CallsMatching("systemctl daemon-reload")) == 0 {
		t.Fatal("limits drop-in did not daemon-reload")
	}

	// Refused value: the splice-shaped var must leave no drop-in.
	vars := writeVarsDir(t, `k0scontroller_limit_nofile: "1
2"
`)
	sr2 := newScripted(nil, nil)
	r2, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r2, "/etc/systemd/system/k0scontroller.service", "[Service]\n")
	c2 := loadCyc(t, r2, vars, "node-b")
	c2.groupBase()
	if hostExists(r2, "/etc/systemd/system/k0scontroller.service.d/10-limits.conf") {
		t.Fatal("unsafe LimitNOFILE value rendered a drop-in")
	}
	if c2.errs == 0 {
		t.Fatal("refused LimitNOFILE did not count a cycle error")
	}
}

// TestBaseMultipathDropin — the multipathd blacklist only converges
// when multipath is actually present on the host.
func TestBaseMultipathDropin(t *testing.T) {
	r, _, c := baseFixture(t, "")
	c.groupBase()
	if hostExists(r, "/etc/multipath/conf.d/99-k8s-node-ops.conf") {
		t.Fatal("multipath drop-in created on a host without multipath")
	}
	hostWrite(t, r, "/etc/multipath.conf", "# defaults\n")
	c.groupBase()
	f := hostRead(t, r, "/etc/multipath/conf.d/99-k8s-node-ops.conf")
	if !strings.Contains(f, `devnode "^(sd[a-z0-9]+`) {
		t.Fatalf("multipath blacklist missing:\n%s", f)
	}
}

// TestLogindInhibitDelaySecsTable — the kubelet graceful-shutdown
// window + 5s buffer, floored at 65s; unparsable/zero falls back to
// the 60s default (+ buffer).
func TestLogindInhibitDelaySecsTable(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int64
	}{
		{"garbage", 65},
		{"0", 65},
		{"-5s", 65},
		{"45s", 65},
		{"60s", 65},
		{"70s", 75},
		{"10m", 605},
	} {
		if got := logindInhibitDelaySecs(tc.in); got != tc.want {
			t.Errorf("logindInhibitDelaySecs(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

// TestSelfStageBinaryModeRetighten — the host copy already carries
// this build but drifted to 0644: no rewrite, just the chmod back to
// 0755 (the hostPath consumer needs the exec bit).
func TestSelfStageBinaryModeRetighten(t *testing.T) {
	r, _, c := baseFixture(t, "")
	src, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	sum, err := hostexec.Sha256FileNoCache(src)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/usr/local/bin/node-host-agent", "")
	// Replace the seeded empty file with the REAL test binary content.
	bin, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.cfg.HostRoot, "/usr/local/bin/node-host-agent"), bin, 0o644); err != nil {
		t.Fatal(err)
	}
	c.selfStageBinary()
	fi, err := os.Stat(filepath.Join(r.cfg.HostRoot, "/usr/local/bin/node-host-agent"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o755 {
		t.Fatalf("staged binary mode = %v, want re-tightened 0755", fi.Mode().Perm())
	}
	got, err := hostexec.Sha256FileNoCache(filepath.Join(r.cfg.HostRoot, "/usr/local/bin/node-host-agent"))
	if err != nil || got != sum {
		t.Fatalf("staged binary content churned (sha %v err %v)", got, err)
	}
	if c.errs != 0 {
		t.Fatalf("mode re-tighten counted errors: %d", c.errs)
	}
}

// TestSelfStageBinaryInstallFailure — the host copy drifts to OTHER
// content while the destination path is a directory: the atomic
// replace fails, the failure is counted once, and the node keeps its
// (stale) target.
func TestSelfStageBinaryInstallFailure(t *testing.T) {
	r, _, c := baseFixture(t, "")
	if err := os.MkdirAll(filepath.Join(r.cfg.HostRoot, "/usr/local/bin/node-host-agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	c.selfStageBinary()
	if c.errs != 1 {
		t.Fatalf("errs = %d, want the failed install counted once", c.errs)
	}
}

func TestStreamStageBinaryVerifiesHashAndCleansStageOnMismatch(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src-bin")
	dst := filepath.Join(dir, "out", "node-host-agent")
	payload := make([]byte, 256<<10)
	for i := range payload {
		payload[i] = byte(i)
	}
	if err := os.WriteFile(src, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	sum, err := hostexec.Sha256FileNoCache(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := streamStageBinary(src, dst, "0000mismatch"); err == nil {
		t.Fatal("expected error on digest mismatch")
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatalf("dst created on mismatch: %v", err)
	}
	if matches, _ := filepath.Glob(filepath.Join(filepath.Dir(dst), "*.converge.tmp-*")); len(matches) != 0 {
		t.Fatalf("leaked stage files on mismatch: %v", matches)
	}
	if err := streamStageBinary(src, dst, sum); err != nil {
		t.Fatalf("streamStageBinary: %v", err)
	}
	gotSum, err := hostexec.Sha256FileNoCache(dst)
	if err != nil || gotSum != sum {
		t.Fatalf("dst sha=%q want %q (err=%v)", gotSum, sum, err)
	}
	fi, err := os.Stat(dst)
	if err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("dst mode=%v err=%v, want 0755", fi, err)
	}
}

// TestConntrackHashsizeArms — want = max(conntrack_max/4, 65536):
// the floor applies under a small pin, the live module parameter is
// bumped when smaller, an unparsable live file is skipped, and a
// refused write counts.
func TestConntrackHashsizeArms(t *testing.T) {
	t.Run("floor_65536", func(t *testing.T) {
		r, _, c := baseFixture(t, "conntrack_max: 100000\n")
		c.groupBase()
		f := hostRead(t, r, "/etc/modprobe.d/nf_conntrack.conf")
		if !strings.Contains(f, "hashsize=65536") {
			t.Fatalf("hashsize floor not applied:\n%s", f)
		}
	})
	t.Run("live_bump", func(t *testing.T) {
		r, sr, c := baseFixture(t, "")
		hostWrite(t, r, "/sys/module/nf_conntrack/parameters/hashsize", "1024\n")
		c.groupBase()
		if len(sr.CallsMatching("65536 /sys/module/nf_conntrack/parameters/hashsize")) != 1 {
			t.Fatalf("expected Runner write of hashsize=65536, got calls=%v", sr.Calls())
		}
	})
	t.Run("write_refused", func(t *testing.T) {
		vars := writeVarsDir(t, "")
		sr := newScripted(nil, map[string]bool{
			"/sys/module/nf_conntrack/parameters/hashsize": true,
		})
		r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
			VarsDir: vars, NebulaCertsDir: t.TempDir(), WatchdogScriptsDir: t.TempDir(),
			Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, "/sys/module/nf_conntrack/parameters/hashsize", "1024\n")
		c := loadCyc(t, r, vars, "node-b")
		c.groupBase()
		if c.errs == 0 {
			t.Fatal("refused hashsize grow did not count a cycle error")
		}
	})
}

// TestSysctlPtyMaxOverride — pty.max renders (gated on the procfs
// file the sandbox HostRoot seeds) with the vars override winning
// over the 16384 default.
func TestSysctlPtyMaxOverride(t *testing.T) {
	r, _, c := baseFixture(t, "pty_max: 4096\n")
	hostWrite(t, r, "/proc/sys/kernel/pty/max", "16384\n")
	c.groupBase()
	f := hostRead(t, r, "/etc/sysctl.d/99-k8s-network-tuning.conf")
	if !strings.Contains(f, "kernel.pty.max = 4096") {
		t.Fatalf("pty_max override missing:\n%s", f)
	}

	// Default when the var is absent.
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	r2, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r2, "/proc/sys/kernel/pty/max", "16384\n")
	c2 := loadCyc(t, r2, vars, "node-b")
	c2.groupBase()
	if f := hostRead(t, r2, "/etc/sysctl.d/99-k8s-network-tuning.conf"); !strings.Contains(f, "kernel.pty.max = 16384") {
		t.Fatalf("pty default missing:\n%s", f)
	}

	// Refused pty_max (newline injection) counts cycle error and omits kernel.pty.max.
	r3, _, c3 := baseFixture(t, "pty_max: \"4096\\nkernel.sysrq = 1\"\n")
	hostWrite(t, r3, "/proc/sys/kernel/pty/max", "16384\n")
	c3.groupBase()
	if c3.errs != 1 {
		t.Fatalf("errs = %d, want 1 for refused pty_max", c3.errs)
	}
	if f := hostRead(t, r3, "/etc/sysctl.d/99-k8s-network-tuning.conf"); strings.Contains(f, "kernel.pty.max") || strings.Contains(f, "kernel.sysrq") {
		t.Fatalf("refused pty_max rendered into sysctl drop-in:\n%s", f)
	}
}

func TestK0sControllerKillModeDropIn(t *testing.T) {
	t.Run("disabled_preserves_manual_canary", func(t *testing.T) {
		vars := writeVarsDir(t, "")
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
			VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, "/etc/systemd/system/k0scontroller.service", "[Service]\n")
		manual := "[Service]\nKillMode=control-group\n"
		hostWrite(t, r, k0scontrollerKillModeDropIn, manual)
		c := loadCyc(t, r, vars, "node-a")
		c.groupBase()
		if got := hostRead(t, r, k0scontrollerKillModeDropIn); got != manual {
			t.Fatalf("manual canary drop-in modified: %q", got)
		}
	})

	t.Run("enabled_writes_and_rollback_removes_managed", func(t *testing.T) {
		vars := writeVarsDir(t, "k0scontroller_killmode_control_group: true\n")
		sr := newScripted(nil, nil)
		hostRoot := t.TempDir()
		r, err := New(Config{NodeName: "node-a", HostRoot: hostRoot,
			VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, "/etc/systemd/system/k0scontroller.service", "[Service]\n")
		c := loadCyc(t, r, vars, "node-a")
		c.groupBase()
		got := hostRead(t, r, k0scontrollerKillModeDropIn)
		if !strings.Contains(got, "[Service]\nKillMode=control-group\n") {
			t.Fatalf("unexpected 10-killmode.conf content:\n%s", got)
		}
		if len(sr.CallsMatching("systemctl daemon-reload")) == 0 {
			t.Fatal("expected daemon-reload after writing 10-killmode.conf")
		}

		// Toggle back to false: managed file is cleanly rolled back.
		patchVarsFile(t, vars, "cluster.yaml", "k0scontroller_killmode_control_group: false\n")
		sr2 := newScripted(nil, nil)
		r2, err := New(Config{NodeName: "node-a", HostRoot: hostRoot,
			VarsDir: vars, Runner: sr2}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c2 := loadCyc(t, r2, vars, "node-a")
		c2.groupBase()
		if hostExists(r2, k0scontrollerKillModeDropIn) {
			t.Fatal("managed 10-killmode.conf was not removed on toggle to false")
		}
		if len(sr2.CallsMatching("systemctl daemon-reload")) == 0 {
			t.Fatal("expected daemon-reload after removing 10-killmode.conf")
		}
	})
}

// TestK0sworkerKillModeDropIn pins the worker half of the KillMode
// converge: k0s ships KillMode=process, so `systemctl restart
// k0sworker` leaves every containerd-shim (and container) alive and
// the new kubelet reports ContainerStatusUnknown/exit 255 on the pods
// it no longer tracks. Gated on its own var so it can be rolled out
// independently of the controller.
func TestK0sworkerKillModeDropIn(t *testing.T) {
	const path = "/etc/systemd/system/k0sworker.service.d/10-killmode.conf"

	t.Run("disabled_writes_nothing", func(t *testing.T) {
		vars := writeVarsDir(t, "")
		sr := newScripted(nil, nil)
		r, err := New(Config{NodeName: "node-a", HostRoot: t.TempDir(),
			VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, "/etc/systemd/system/k0sworker.service", "[Service]\n")
		c := loadCyc(t, r, vars, "node-a")
		c.groupBase()
		if hostExists(r, path) {
			t.Fatal("worker killmode drop-in written while the var is false")
		}
	})

	t.Run("enabled_writes_and_rollback_removes_managed", func(t *testing.T) {
		vars := writeVarsDir(t, "k0sworker_killmode_control_group: true\n")
		sr := newScripted(nil, nil)
		hostRoot := t.TempDir()
		r, err := New(Config{NodeName: "node-a", HostRoot: hostRoot,
			VarsDir: vars, Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, "/etc/systemd/system/k0sworker.service", "[Service]\n")
		c := loadCyc(t, r, vars, "node-a")
		c.groupBase()
		if got := hostRead(t, r, path); !strings.Contains(got, "[Service]\nKillMode=control-group\n") {
			t.Fatalf("unexpected worker 10-killmode.conf:\n%s", got)
		}
		if len(sr.CallsMatching("systemctl daemon-reload")) == 0 {
			t.Fatal("expected daemon-reload after writing the worker drop-in")
		}
		// The controller drop-in must not appear from the worker var.
		if hostExists(r, k0scontrollerKillModeDropIn) {
			t.Fatal("worker var wrote the controller drop-in")
		}

		patchVarsFile(t, vars, "cluster.yaml", "k0sworker_killmode_control_group: false\n")
		sr2 := newScripted(nil, nil)
		r2, err := New(Config{NodeName: "node-a", HostRoot: hostRoot,
			VarsDir: vars, Runner: sr2}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c2 := loadCyc(t, r2, vars, "node-a")
		c2.groupBase()
		if hostExists(r2, path) {
			t.Fatal("managed worker drop-in not removed on toggle to false")
		}
	})
}

func TestBaseSkipsModprobeAndSysctlWhenKernelFilesExist(t *testing.T) {
	r, sr, c := baseFixture(t, "")
	if err := os.MkdirAll(filepath.Join(r.cfg.HostRoot, "sys/module/tcp_bbr"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(r.cfg.HostRoot, "sys/module/nf_conntrack"), 0o755); err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/proc/sys/net/ipv4/tcp_congestion_control", "bbr\n")
	hostWrite(t, r, "/proc/sys/net/core/default_qdisc", "fq\n")

	c.groupBase()
	if got := sr.CallsMatching("modprobe"); len(got) != 0 {
		t.Fatalf("modprobe ran despite /sys/module entries: %v", got)
	}
	if got := sr.CallsMatching("sysctl -n"); len(got) != 0 {
		t.Fatalf("sysctl -n ran despite /proc/sys entries: %v", got)
	}
}

func TestGroupBaseCNIUnmanagedConverge(t *testing.T) {
	t.Run("absent_noop", func(t *testing.T) {
		r, _, c := baseFixture(t, "")
		c.groupBase()
		if hostExists(r, networkdCNIUnmanagedPath) {
			t.Fatalf("unexpected %s created when systemd-networkd absent", networkdCNIUnmanagedPath)
		}
		if hostExists(r, nmCNIUnmanagedPath) {
			t.Fatalf("unexpected %s created when NetworkManager absent", nmCNIUnmanagedPath)
		}
	})

	t.Run("networkd_dir_present", func(t *testing.T) {
		r, _, c := baseFixture(t, "")
		if err := os.MkdirAll(filepath.Join(r.cfg.HostRoot, "/etc/systemd/network"), 0o755); err != nil {
			t.Fatal(err)
		}
		c.groupBase()
		got := hostRead(t, r, networkdCNIUnmanagedPath)
		for _, want := range []string{
			"[Match]\nName=cilium_* lxc* cali* veth* flannel*\n",
			"[Link]\nUnmanaged=yes\n",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("10-cni-unmanaged.network missing %q:\n%s", want, got)
			}
		}
		if fi, err := os.Stat(filepath.Join(r.cfg.HostRoot, networkdCNIUnmanagedPath)); err != nil || fi.Mode().Perm() != 0o644 {
			t.Fatalf("10-cni-unmanaged.network mode = %v want 0644", fi)
		}
		if hostExists(r, nmCNIUnmanagedPath) {
			t.Fatalf("unexpected %s created when only networkd present", nmCNIUnmanagedPath)
		}
		// Idempotent on second converge.
		c.groupBase()
		if got2 := hostRead(t, r, networkdCNIUnmanagedPath); got2 != got {
			t.Fatalf("not idempotent:\n%s\nvs\n%s", got2, got)
		}
	})

	t.Run("networkd_and_nm_active_via_systemd", func(t *testing.T) {
		vars := writeVarsDir(t, "")
		sr := newScripted(map[string]string{
			"systemctl is-active systemd-networkd.service": "active\n",
			"systemctl is-active NetworkManager.service":   "active\n",
		}, nil)
		r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
			VarsDir: vars, NebulaCertsDir: t.TempDir(), WatchdogScriptsDir: t.TempDir(),
			Runner: sr}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := loadCyc(t, r, vars, "node-b")
		c.groupBase()

		gotNetd := hostRead(t, r, networkdCNIUnmanagedPath)
		if !strings.Contains(gotNetd, "[Match]\nName=cilium_* lxc* cali* veth* flannel*\n\n[Link]\nUnmanaged=yes\n") {
			t.Fatalf("unexpected networkd drop-in:\n%s", gotNetd)
		}
		gotNM := hostRead(t, r, nmCNIUnmanagedPath)
		if !strings.Contains(gotNM, "[keyfile]\nunmanaged-devices=interface-name:cilium_*;interface-name:lxc*;interface-name:cali*;interface-name:veth*;interface-name:flannel*\n") {
			t.Fatalf("unexpected NetworkManager drop-in:\n%s", gotNM)
		}
		if fi, err := os.Stat(filepath.Join(r.cfg.HostRoot, nmCNIUnmanagedPath)); err != nil || fi.Mode().Perm() != 0o644 {
			t.Fatalf("99-cni-unmanaged.conf mode = %v want 0644", fi)
		}
	})

	t.Run("nm_dir_present_only", func(t *testing.T) {
		r, _, c := baseFixture(t, "")
		if err := os.MkdirAll(filepath.Join(r.cfg.HostRoot, "/etc/NetworkManager"), 0o755); err != nil {
			t.Fatal(err)
		}
		c.groupBase()
		if hostExists(r, networkdCNIUnmanagedPath) {
			t.Fatalf("unexpected %s created when only NetworkManager present", networkdCNIUnmanagedPath)
		}
		gotNM := hostRead(t, r, nmCNIUnmanagedPath)
		if !strings.Contains(gotNM, "unmanaged-devices=interface-name:cilium_*;interface-name:lxc*;interface-name:cali*;interface-name:veth*;interface-name:flannel*\n") {
			t.Fatalf("unexpected NetworkManager drop-in:\n%s", gotNM)
		}
	})
}

func TestBaseSysctlRetriesFailedApplyAndHealsRuntimeDrift(t *testing.T) {
	t.Run("retries_sysctl_system_when_initial_apply_failed", func(t *testing.T) {
		r, sr, c := baseFixture(t, "")
		sr.FailOn("sysctl --system", nil)
		c.groupBase()
		if got := len(sr.CallsMatching("sysctl --system")); got != 1 {
			t.Fatalf("initial sysctl --system calls = %d, want 1", got)
		}
		if c.errs != 1 {
			t.Fatalf("c.errs = %d, want 1 on initial sysctl failure", c.errs)
		}

		// Clear failure: cycle 2 has no file diffs, yet must retry sysctl --system.
		sr.Clear("sysctl --system")
		c2 := loadCyc(t, r, r.cfg.VarsDir, "node-b")
		c2.groupBase()
		if got := len(sr.CallsMatching("sysctl --system")); got != 2 {
			t.Fatalf("sysctl --system was not retried after cycle-1 failure: calls=%d", got)
		}
		if c2.errs != 0 {
			t.Fatalf("c2.errs = %d, want 0 after retry succeeded", c2.errs)
		}

		// Cycle 3 with marker stamped and no drift is an idempotent no-op.
		c3 := loadCyc(t, r, r.cfg.VarsDir, "node-b")
		c3.groupBase()
		if got := len(sr.CallsMatching("sysctl --system")); got != 2 {
			t.Fatalf("sysctl --system re-ran unnecessarily on converged cycle 3: calls=%d", got)
		}
	})

	t.Run("heals_runtime_proc_sys_drift_and_normalizes_tabs", func(t *testing.T) {
		r, sr, c := baseFixture(t, "")
		// Linux /proc/sys/net/ipv4/ip_local_port_range prints tab-separated values.
		hostWrite(t, r, "/proc/sys/net/ipv4/ip_local_port_range", "10240\t65535\n")
		hostWrite(t, r, "/proc/sys/net/ipv4/conf/all/rp_filter", "0\n")
		c.groupBase()
		if got := len(sr.CallsMatching("sysctl --system")); got != 1 {
			t.Fatalf("initial sysctl --system calls = %d, want 1", got)
		}

		// Tab-normalized ip_local_port_range must NOT trigger spurious drift re-apply.
		c2 := loadCyc(t, r, r.cfg.VarsDir, "node-b")
		c2.groupBase()
		if got := len(sr.CallsMatching("sysctl --system")); got != 1 {
			t.Fatalf("spurious sysctl --system on tab-separated ip_local_port_range: calls=%d", got)
		}

		// Simulate runtime drift on rp_filter (2 instead of 0) -> must re-apply.
		hostWrite(t, r, "/proc/sys/net/ipv4/conf/all/rp_filter", "2\n")
		c3 := loadCyc(t, r, r.cfg.VarsDir, "node-b")
		c3.groupBase()
		if got := len(sr.CallsMatching("sysctl --system")); got != 2 {
			t.Fatalf("expected sysctl --system to heal runtime rp_filter drift: calls=%d", got)
		}
	})

	t.Run("write_failure_does_not_stamp_applied_hash_and_retries", func(t *testing.T) {
		r, sr, c := baseFixture(t, "")
		// Block writing 99-k8s-network-tuning.conf by placing a directory there.
		blocker := filepath.Join(r.cfg.HostRoot, "etc/sysctl.d/99-k8s-network-tuning.conf")
		if err := os.MkdirAll(blocker, 0o755); err != nil {
			t.Fatal(err)
		}
		c.groupBase()
		if c.errs == 0 {
			t.Fatal("expected cycle error when writeManaged fails")
		}
		if got := len(sr.CallsMatching("sysctl --system")); got != 1 {
			t.Fatalf("initial sysctl --system calls = %d, want 1", got)
		}

		// Remove blocker: even though sysctl --system succeeded in cycle 1,
		// writeOK=false prevented stamping sysctlApplyStateKey so cycle 2 writes and applies.
		if err := os.Remove(blocker); err != nil {
			t.Fatal(err)
		}
		c2 := loadCyc(t, r, r.cfg.VarsDir, "node-b")
		c2.groupBase()
		if c2.errs != 0 {
			t.Fatalf("c2.errs = %d, want 0 after blocker cleared", c2.errs)
		}
		if got := len(sr.CallsMatching("sysctl --system")); got != 2 {
			t.Fatalf("expected sysctl --system retry after write recovery, calls=%d", got)
		}
	})

	t.Run("effective_sysctl_pairs_uses_lexicographical_last_file_wins_and_strips_dash", func(t *testing.T) {
		eff := effectiveSysctlPairs([]sysctlFileSpec{
			{
				path:  "/etc/sysctl.d/99-tcp-keepalive.conf",
				pairs: [][2]string{{"-net.ipv4.tcp_keepalive_time", "600"}},
			},
			{
				path:  "/etc/sysctl.d/99-interdc-bbr.conf",
				pairs: [][2]string{{"net.ipv4.tcp_keepalive_time", "1200"}, {"net.core.default_qdisc", "fq"}},
			},
		})
		// 99-tcp-keepalive.conf sorts AFTER 99-interdc-bbr.conf -> 600 wins, leading '-' stripped.
		want := map[string]string{
			"net.ipv4.tcp_keepalive_time": "600",
			"net.core.default_qdisc":      "fq",
		}
		if len(eff) != len(want) {
			t.Fatalf("len(eff) = %d, want %d: %+v", len(eff), len(want), eff)
		}
		for _, kv := range eff {
			if want[kv[0]] != kv[1] {
				t.Fatalf("eff[%q] = %q, want %q", kv[0], kv[1], want[kv[0]])
			}
		}
	})
}
