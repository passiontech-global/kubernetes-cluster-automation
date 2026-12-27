package hubsync

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func makeCanaryVarsDir(t *testing.T, withCanaryFlag bool) string {
	t.Helper()
	dir := t.TempDir()
	canaryLine := ""
	if withCanaryFlag {
		canaryLine = "    hubsync_canary: true\n"
	}
	files := map[string]string{
		"defaults.yaml": "interdc_ssh_default_user: root\n",
		"cluster.yaml": "node_exporter_extra_hosts:\n" +
			"  - name: node-a\n    ip: \"10.0.1.1\"\n" +
			"  - name: node-b\n    ip: \"10.0.1.2\"\n" + canaryLine +
			"  - name: node-c\n    ip: \"10.0.1.3\"\n" +
			"api_lb_guard_vms: []\n",
		"interdc_nodes.yaml": "{}\n",
	}
	for k, v := range files {
		if err := os.WriteFile(filepath.Join(dir, k), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func installCanaryVerifyHook(fc *fakeConn, activeOut, readyzCode, journalOut string) {
	fc.runHook = func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "systemctl is-active"):
			return activeOut, nil
		case strings.Contains(cmd, "/readyz"):
			return readyzCode, nil
		case strings.Contains(cmd, "journalctl"):
			return journalOut, nil
		default:
			// Fallback to standard emulation by clearing hook temporarily.
			fc.mu.Unlock()
			defer fc.mu.Lock()
			saved := fc.runHook
			fc.runHook = nil
			out, err := fc.Run(context.Background(), cmd)
			fc.runHook = saved
			return out, err
		}
	}
}

func TestCanaryConfigFromEnvDefaults(t *testing.T) {
	cfg := ConfigFromEnv(EnvDeps{})
	if cfg.CanaryMode != envx.ModeOn {
		t.Fatalf("CanaryMode=%v want %v", cfg.CanaryMode, envx.ModeOn)
	}
	if cfg.CanarySoak != 45*time.Second {
		t.Fatalf("CanarySoak=%v want 45s", cfg.CanarySoak)
	}
	if cfg.RollbackMode != envx.ModeOn {
		t.Fatalf("RollbackMode=%v want %v", cfg.RollbackMode, envx.ModeOn)
	}

	t.Setenv(envnames.EnvHubsyncCanaryEnabled, "false")
	t.Setenv(envnames.EnvHubsyncCanarySoak, "12s")
	t.Setenv(envnames.EnvHubsyncRollbackEnabled, "false")
	cfg2 := ConfigFromEnv(EnvDeps{})
	if cfg2.CanaryMode != envx.ModeOff || cfg2.CanarySoak != 12*time.Second || cfg2.RollbackMode != envx.ModeOff {
		t.Fatalf("env overrides not applied: %+v", cfg2)
	}
}

func TestCanarySoakPassSelectsExplicitCanaryAndConvergesRest(t *testing.T) {
	varsDir := makeCanaryVarsDir(t, true) // node-b (10.0.1.2) has hubsync_canary: true
	dialer := newFakeDialer()
	for _, ip := range []string{"10.0.1.1", "10.0.1.2", "10.0.1.3"} {
		fc := newFakeConn()
		fc.seedFile("/usr/local/bin/node-host-agent", []byte("old-bin-v0"))
		installCanaryVerifyHook(fc, "active\n", "200\n",
			`time=2026-12-03T15:00:00Z level=INFO msg="hostconfig: cycle done" node=node-b errors=0 elapsed=1s`)
		dialer.conns[ip] = fc
	}

	cs := newClientsetWithSecret()
	cfg := testConfig(t, cs, dialer, []byte("new-bin-v1"))
	cfg.VarsDir = varsDir
	cfg.CanaryMode = envx.ModeAuto // verify applyDefaults() sets DefaultOn=true
	cfg.CanarySoak = 45 * time.Second
	var slept time.Duration
	cfg.SleepFn = func(_ context.Context, d time.Duration) error {
		slept = d
		return nil
	}

	reg := prometheus.NewRegistry()
	s, err := New(cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s)
	s.Cycle(context.Background())

	if slept != 45*time.Second {
		t.Fatalf("soak duration=%v want 45s", slept)
	}
	// Dial order: node-b (canary converge), node-b (fresh-SSH verify), node-a, node-c.
	wantDials := []string{"10.0.1.2", "10.0.1.2", "10.0.1.1", "10.0.1.3"}
	if got := dialer.dials(); !slices.Equal(got, wantDials) {
		t.Fatalf("dial sequence=%v want %v", got, wantDials)
	}
	// Verify .prev backup created before overwriting old binary.
	for _, ip := range []string{"10.0.1.1", "10.0.1.2", "10.0.1.3"} {
		prev, ok := dialer.conns[ip].fileContent("/usr/local/bin/node-host-agent.prev")
		if !ok || string(prev) != "old-bin-v0" {
			t.Fatalf("%s .prev=%q ok=%v want old-bin-v0", ip, string(prev), ok)
		}
		cur, _ := dialer.conns[ip].fileContent("/usr/local/bin/node-host-agent")
		if string(cur) != "new-bin-v1" {
			t.Fatalf("%s bin=%q want new-bin-v1", ip, string(cur))
		}
	}
}

func TestCanaryFailTripsPersistentLeaseBreakerAndHaltsTargets2ToN(t *testing.T) {
	for _, tc := range []struct {
		name       string
		active     string
		readyz     string
		journal    string
		freshDialE error
	}{
		{
			name:    "readyz_503",
			active:  "active",
			readyz:  "503",
			journal: `msg="hostconfig: cycle done" errors=0`,
		},
		{
			name:    "systemd_inactive",
			active:  "failed",
			readyz:  "200",
			journal: `msg="hostconfig: cycle done" errors=0`,
		},
		{
			name:    "hostconfig_nonzero_errors",
			active:  "active",
			readyz:  "200",
			journal: `msg="hostconfig: cycle done" errors=2`,
		},
		{
			name:    "fatal_error_loop",
			active:  "active",
			readyz:  "200",
			journal: "panic: netlink flushed main\nmsg=\"hostconfig: cycle done\" errors=0",
		},
		{
			name:       "fresh_ssh_dial_lost",
			freshDialE: errors.New("connection refused"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			varsDir := makeCanaryVarsDir(t, false) // deterministic first target: node-a (10.0.1.1)
			var dialsCount atomic.Int32
			baseDialer := newFakeDialer()
			for _, ip := range []string{"10.0.1.1", "10.0.1.2", "10.0.1.3"} {
				fc := newFakeConn()
				fc.seedFile("/usr/local/bin/node-host-agent", []byte("old-bin"))
				installCanaryVerifyHook(fc, tc.active, tc.readyz, tc.journal)
				baseDialer.conns[ip] = fc
			}
			dialer := &failSecondDialWrapper{
				fakeDialer: baseDialer,
				onSecond: func(ip string) error {
					if dialsCount.Add(1) == 2 && tc.freshDialE != nil {
						return tc.freshDialE
					}
					return nil
				},
			}

			var logBuf bytes.Buffer
			cs := newClientsetWithSecret()
			binBytes := []byte("broken-bin-v2")
			localSum := sha256Hex(binBytes)
			cfg := testConfig(t, cs, nil, binBytes)
			cfg.VarsDir = varsDir
			cfg.CanaryMode = envx.ModeOn
			cfg.CanarySoak = 45 * time.Second
			cfg.SleepFn = func(context.Context, time.Duration) error { return nil }
			cfg.Log = slog.New(slog.NewTextHandler(&logBuf, nil))
			cfg.Dialer = dialer

			reg := prometheus.NewRegistry()
			s, err := New(cfg, reg)
			if err != nil {
				t.Fatal(err)
			}
			holdLease(s)
			s.Cycle(context.Background())

			// Targets 2..N (10.0.1.2, 10.0.1.3) must NEVER have been dialed.
			for _, ip := range baseDialer.dials() {
				if ip != "10.0.1.1" {
					t.Fatalf("halted target %s was dialed despite canary failure: %v", ip, baseDialer.dials())
				}
			}

			// Metric node_host_agent_hubsync_rollout_halted{sha256} == 1.
			halted := gatherVec(t, reg, "node_host_agent_hubsync_rollout_halted")
			if halted[labelKey("sha256", localSum)] != 1 {
				t.Fatalf("rollout_halted=%v want sha256=%s -> 1", halted, localSum)
			}

			// Critical alert logged.
			if !strings.Contains(logBuf.String(), "CRITICAL") {
				t.Fatalf("expected CRITICAL alert in log, got:\n%s", logBuf.String())
			}

			// Breaker persisted on Lease node-ops/node-host-agent-hubsync.
			leaseObj, err := cs.CoordinationV1().Leases("node-ops").Get(context.Background(), "node-host-agent-hubsync", metav1.GetOptions{})
			if err != nil {
				t.Fatalf("get lease: %v", err)
			}
			if got := leaseObj.Annotations[breakerAnnotationKey]; got != localSum {
				t.Fatalf("lease breaker sha=%q want %q", got, localSum)
			}

			// A brand-new Syncer instance (leader failover / restart) on the same
			// Lease + same localSum must remain HALTED and dial 0 targets!
			dialer2 := newFakeDialer()
			cfg2 := testConfig(t, cs, dialer2, binBytes)
			cfg2.VarsDir = varsDir
			cfg2.CanaryMode = envx.ModeOn
			cfg2.SleepFn = func(context.Context, time.Duration) error { return nil }
			reg2 := prometheus.NewRegistry()
			s2, err := New(cfg2, reg2)
			if err != nil {
				t.Fatal(err)
			}
			holdLease(s2)
			s2.Cycle(context.Background())
			if len(dialer2.dials()) != 0 {
				t.Fatalf("new Syncer dialed %v while breaker active for %s", dialer2.dials(), localSum)
			}
			halted2 := gatherVec(t, reg2, "node_host_agent_hubsync_rollout_halted")
			if halted2[labelKey("sha256", localSum)] != 1 {
				t.Fatalf("new Syncer rollout_halted=%v want 1", halted2)
			}

			// Unblock path 1: operator sets reset annotation on Lease.
			leaseObj, _ = cs.CoordinationV1().Leases("node-ops").Get(context.Background(), "node-host-agent-hubsync", metav1.GetOptions{})
			leaseObj.Annotations[breakerResetAnnotationKey] = "true"
			if _, err := cs.CoordinationV1().Leases("node-ops").Update(context.Background(), leaseObj, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
			for _, ip := range []string{"10.0.1.1", "10.0.1.2", "10.0.1.3"} {
				fc := newFakeConn()
				installCanaryVerifyHook(fc, "active", "200", `msg="hostconfig: cycle done" errors=0`)
				dialer2.conns[ip] = fc
			}
			s2.Cycle(context.Background())
			if len(dialer2.dials()) != 4 {
				t.Fatalf("after reset expected 4 dials (canary+verify+2), got %v", dialer2.dials())
			}
		})
	}
}

func TestCanaryBreakerUnblockedByNewLocalSum(t *testing.T) {
	varsDir := makeCanaryVarsDir(t, false)
	cs := newClientsetWithSecret()
	badBin := []byte("bad-v1")
	badSum := sha256Hex(badBin)

	// Trip breaker on first Syncer.
	d1 := newFakeDialer()
	fc1 := newFakeConn()
	installCanaryVerifyHook(fc1, "active", "503", `msg="hostconfig: cycle done" errors=0`)
	d1.conns["10.0.1.1"] = fc1
	cfg1 := testConfig(t, cs, d1, badBin)
	cfg1.VarsDir = varsDir
	cfg1.CanaryMode = envx.ModeOn
	cfg1.BuildEpoch = 100
	cfg1.SleepFn = func(context.Context, time.Duration) error { return nil }
	s1, err := New(cfg1, nil)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s1)
	s1.Cycle(context.Background())

	// New Syncer with a FIXED binary (different localSum + newer BuildEpoch) unblocks automatically.
	goodBin := []byte("good-v2")
	d2 := newFakeDialer()
	for _, ip := range []string{"10.0.1.1", "10.0.1.2", "10.0.1.3"} {
		fc := newFakeConn()
		installCanaryVerifyHook(fc, "active", "200", `msg="hostconfig: cycle done" errors=0`)
		d2.conns[ip] = fc
	}
	cfg2 := testConfig(t, cs, d2, goodBin)
	cfg2.VarsDir = varsDir
	cfg2.CanaryMode = envx.ModeOn
	cfg2.BuildEpoch = 200
	cfg2.SleepFn = func(context.Context, time.Duration) error { return nil }
	reg2 := prometheus.NewRegistry()
	s2, err := New(cfg2, reg2)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s2)
	s2.Cycle(context.Background())

	if len(d2.dials()) != 4 {
		t.Fatalf("new localSum should unblock and converge all 3 targets (4 dials), got %v", d2.dials())
	}
	leaseObj, err := cs.CoordinationV1().Leases("node-ops").Get(context.Background(), "node-host-agent-hubsync", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if leaseObj.Annotations[breakerAnnotationKey] != "" {
		t.Fatalf("breaker annotation not cleared for new binary: %v", leaseObj.Annotations)
	}
	halted := gatherVec(t, reg2, "node_host_agent_hubsync_rollout_halted")
	if halted[labelKey("sha256", badSum)] != 0 {
		t.Fatalf("old sha256 halted gauge=%v want 0", halted)
	}
}

func TestCanaryBreakerNotClearedByOlderDaemonSetPod(t *testing.T) {
	varsDir := makeCanaryVarsDir(t, false)
	cs := newClientsetWithSecret()
	oldBin := []byte("old-v1")
	badBin := []byte("bad-v2")
	goodBin := []byte("good-v3")
	badSum := sha256Hex(badBin)

	// Newer pod (badBin, epoch=200) trips the rollout breaker.
	dBad := newFakeDialer()
	fcBad := newFakeConn()
	installCanaryVerifyHook(fcBad, "active", "503", `msg="hostconfig: cycle done" errors=0`)
	dBad.conns["10.0.1.1"] = fcBad
	cfgBad := testConfig(t, cs, dBad, badBin)
	cfgBad.VarsDir = varsDir
	cfgBad.CanaryMode = envx.ModeOn
	cfgBad.BuildEpoch = 200
	cfgBad.SleepFn = func(context.Context, time.Duration) error { return nil }
	sBad, err := New(cfgBad, nil)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(sBad)
	sBad.Cycle(context.Background())

	// Older DaemonSet pod (oldBin, epoch=100) acquires Lease during rolling update:
	// it must NOT clear badBin's breaker and must NOT dial any targets.
	dOld := newFakeDialer()
	cfgOld := testConfig(t, cs, dOld, oldBin)
	cfgOld.VarsDir = varsDir
	cfgOld.CanaryMode = envx.ModeOn
	cfgOld.BuildEpoch = 100
	cfgOld.SleepFn = func(context.Context, time.Duration) error { return nil }
	sOld, err := New(cfgOld, nil)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(sOld)
	sOld.Cycle(context.Background())
	if len(dOld.dials()) != 0 {
		t.Fatalf("older pod dialed %v while newer breaker active", dOld.dials())
	}
	leaseObj, err := cs.CoordinationV1().Leases("node-ops").Get(context.Background(), "node-host-agent-hubsync", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if leaseObj.Annotations[breakerAnnotationKey] != badSum {
		t.Fatalf("older pod cleared/altered breaker: annotations=%v", leaseObj.Annotations)
	}

	// Pod running goodBin (epoch=300) clears active breaker, while badBin remains blocked via halted-shas.
	dGood := newFakeDialer()
	for _, ip := range []string{"10.0.1.1", "10.0.1.2", "10.0.1.3"} {
		fc := newFakeConn()
		installCanaryVerifyHook(fc, "active", "200", `msg="hostconfig: cycle done" errors=0`)
		dGood.conns[ip] = fc
	}
	cfgGood := testConfig(t, cs, dGood, goodBin)
	cfgGood.VarsDir = varsDir
	cfgGood.CanaryMode = envx.ModeOn
	cfgGood.BuildEpoch = 300
	cfgGood.SleepFn = func(context.Context, time.Duration) error { return nil }
	sGood, err := New(cfgGood, nil)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(sGood)
	sGood.Cycle(context.Background())
	if len(dGood.dials()) != 4 {
		t.Fatalf("newer goodBin dials=%v want 4", dGood.dials())
	}
	// If badBin ever gets the Lease back later, halted-shas still blocks it!
	dBad2 := newFakeDialer()
	cfgBad2 := testConfig(t, cs, dBad2, badBin)
	cfgBad2.VarsDir = varsDir
	cfgBad2.CanaryMode = envx.ModeOn
	cfgBad2.BuildEpoch = 200
	sBad2, err := New(cfgBad2, nil)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(sBad2)
	sBad2.Cycle(context.Background())
	if len(dBad2.dials()) != 0 {
		t.Fatalf("known-bad SHA resumed rolling out after newer deploy: %v", dBad2.dials())
	}
}

func TestSystemdUnitPrevRollbackGuard(t *testing.T) {
	u, err := systemdUnit(Target{Name: "ctrl-01"},
		"/usr/local/bin/node-host-agent",
		"/etc/node-host-agent/vars",
		"/etc/node-host-agent/nebula-certs")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"RuntimeDirectory=node-host-agent",
		"ExecStartPre=/bin/sh -c",
		"TimeoutStartSec=150s",
		"ExecStartPost=/bin/sh -c",
		"ExecStopPost=/bin/sh -c",
		"--max-time 1",
		"http://127.0.0.1:9117/readyz",
		"SERVICE_RESULT",
		`prev="${bin}.prev"`,
		`cmp -s "$bin" "$prev"`,
		`date -u +%%s`,
	} {
		if !strings.Contains(u, want) {
			t.Fatalf("rendered unit missing self-rollback fragment %q:\n%s", want, u)
		}
	}
	for _, forbidden := range []string{
		"8091",
		"systemctl restart --no-block",
		"date -u +%s",
	} {
		if strings.Contains(u, forbidden) {
			t.Fatalf("rendered unit must not contain %q:\n%s", forbidden, u)
		}
	}
	if strings.Contains(readyzProbeScript, "8091") {
		t.Fatalf("readyzProbeScript must not fall back to :8091: %s", readyzProbeScript)
	}
	if !strings.Contains(readyzProbeScript, "timeout 5") || !strings.Contains(readyzProbeScript, "wget -q -T 5") {
		t.Fatalf("readyzProbeScript must bound /dev/tcp with timeout and handle BusyBox wget: %s", readyzProbeScript)
	}
	if !strings.Contains(u, "timeout 1") {
		t.Fatalf("rendered unit ExecStartPost /dev/tcp fallback must include timeout 1:\n%s", u)
	}
}

func extractUnitExecCmd(t *testing.T, unit, key string) string {
	t.Helper()
	prefix := key + "="
	for line := range strings.SplitSeq(unit, "\n") {
		if rest, ok := strings.CutPrefix(line, prefix); ok {
			return rest
		}
	}
	t.Fatalf("unit missing %s:\n%s", key, unit)
	return ""
}

func unescapeSystemdSpecifiers(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+1 < len(s) {
			switch s[i+1] {
			case '%':
				b.WriteByte('%')
				i++
				continue
			case 's':
				// Mirror systemd.unit(5) %s user-shell expansion so an unescaped %s fails the test.
				b.WriteString("/bin/sh")
				i++
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// parseSystemdExecLine splits a systemd Exec* command line into argv using
// systemd.syntax(7) quoting and C-unescaping rules (EXTRACT_UNQUOTE |
// EXTRACT_CUNESCAPE), returning an error on unknown escape sequences (such as
// `\$`) or unclosed quotes — matching systemd's unit parser and
// `systemd-analyze verify`.
func parseSystemdExecLine(line string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inWord := false
	var quote byte
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if quote == 0 && (ch == ' ' || ch == '\t') {
			if inWord {
				args = append(args, cur.String())
				cur.Reset()
				inWord = false
			}
			continue
		}
		inWord = true
		if quote == 0 && (ch == '\'' || ch == '"') {
			quote = ch
			continue
		}
		if quote != 0 && ch == quote {
			quote = 0
			continue
		}
		if ch == '\\' {
			if i+1 >= len(line) {
				return nil, fmt.Errorf("dangling trailing backslash in %q", line)
			}
			i++
			switch line[i] {
			case '\\':
				cur.WriteByte('\\')
			case '"':
				cur.WriteByte('"')
			case '\'':
				cur.WriteByte('\'')
			case 'n':
				cur.WriteByte('\n')
			case 'r':
				cur.WriteByte('\r')
			case 't':
				cur.WriteByte('\t')
			case 'a':
				cur.WriteByte('\a')
			case 'b':
				cur.WriteByte('\b')
			case 'f':
				cur.WriteByte('\f')
			case 'v':
				cur.WriteByte('\v')
			case 's':
				cur.WriteByte(' ')
			default:
				return nil, fmt.Errorf("unknown systemd C-escape sequence \\%c", line[i])
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if quote != 0 {
		return nil, fmt.Errorf("unclosed quote %q in %q", quote, line)
	}
	if inWord {
		args = append(args, cur.String())
	}
	return args, nil
}

func runExtractedUnitHook(t *testing.T, hookLine, pathEnv, stampPath, serviceResult string) error {
	t.Helper()
	// Unescape systemd %% specifiers and parse Exec* quoting/C-escapes,
	// matching systemd's real ExecStart*/ExecStop* execution semantics.
	expanded := unescapeSystemdSpecifiers(hookLine)
	argv, err := parseSystemdExecLine(expanded)
	if err != nil {
		return fmt.Errorf("systemd parse %q: %w", hookLine, err)
	}
	if len(argv) == 0 {
		return errors.New("empty systemd Exec* command")
	}
	cmd := exec.CommandContext(t.Context(), argv[0], argv[1:]...) // #nosec G204 -- test executes rendered unit hook
	cmd.Env = []string{
		"PATH=" + pathEnv,
		"HUBSYNC_READY_STAMP=" + stampPath,
		"SERVICE_RESULT=" + serviceResult,
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return errors.New(err.Error() + ": " + string(out))
	}
	return nil
}

func TestSystemdUnitExecStartPostUnescapeAndDevTCPFallback(t *testing.T) {
	u, err := systemdUnit(Target{Name: "ctrl-01"},
		"/usr/local/bin/node-host-agent",
		"/etc/node-host-agent/vars",
		"/etc/node-host-agent/nebula-certs")
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"ExecStartPre", "ExecStartPost", "ExecStopPost"} {
		raw := extractUnitExecCmd(t, u, key)
		expanded := unescapeSystemdSpecifiers(raw)
		argv, perr := parseSystemdExecLine(expanded)
		if perr != nil {
			t.Fatalf("%s failed systemd C-unescape check: %v\nline: %s", key, perr, raw)
		}
		if len(argv) < 3 || argv[0] != "/bin/sh" || argv[1] != "-c" {
			t.Fatalf("%s unexpected argv prefix: %v", key, argv)
		}
		if strings.ContainsAny(argv[2], "\r\n") {
			t.Fatalf("%s unescaped into raw CR/LF inside sh -c script (broken systemd escaping):\n%q", key, argv[2])
		}
		// Verify shell syntax of the unescaped script via `sh -n`.
		chk := exec.CommandContext(t.Context(), "/bin/sh", "-n", "-c", argv[2])
		if out, serr := chk.CombinedOutput(); serr != nil {
			t.Fatalf("%s unescaped script has shell syntax error: %v\n%s\nscript: %s", key, serr, string(out), argv[2])
		}
	}

	// Verify with systemd-analyze when installed (mirrors real host reload).
	if sa, err := exec.LookPath("systemd-analyze"); err == nil {
		dir := t.TempDir()
		unitPath := filepath.Join(dir, "node-host-agent.service")
		if werr := os.WriteFile(unitPath, []byte(u), 0o644); werr != nil {
			t.Fatal(werr)
		}
		cmd := exec.CommandContext(t.Context(), sa, "verify", unitPath)
		out, _ := cmd.CombinedOutput()
		if strings.Contains(string(out), "Ignoring unknown escape") ||
			strings.Contains(string(out), "Failed to parse") ||
			strings.Contains(string(out), "Unbalanced quoting") {
			t.Fatalf("systemd-analyze verify reported escape/parse warning:\n%s", string(out))
		}
	}

	// Exercise the unescaped /dev/tcp fallback in bash with curl/wget absent.
	bashPath, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	// Start a minimal HTTP/1.0 200 listener on loopback to validate /dev/tcp end-to-end.
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				br := bufio.NewReader(c)
				var req strings.Builder
				for {
					line, rerr := br.ReadString('\n')
					req.WriteString(line)
					if rerr != nil || line == "\r\n" || line == "\n" {
						break
					}
				}
				if strings.Contains(req.String(), "GET /readyz HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n") {
					_, _ = c.Write([]byte("HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok"))
				} else {
					_, _ = c.Write([]byte("HTTP/1.0 400 Bad Request\r\n\r\n"))
				}
			}(conn)
		}
	}()

	dir := t.TempDir()
	binDir := filepath.Join(dir, "tools")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(bashPath, filepath.Join(binDir, "bash")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "sleep"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "date"), []byte("#!/bin/sh\necho 1700000000\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if rmPath, rerr := exec.LookPath("rm"); rerr == nil {
		_ = os.Symlink(rmPath, filepath.Join(binDir, "rm"))
	}
	fakeBin := filepath.Join(dir, "node-host-agent")
	stamp := filepath.Join(dir, "ready")
	if err := os.WriteFile(fakeBin, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	uTest, err := systemdUnit(Target{Name: "ctrl-01"}, fakeBin, "/etc/vars", "/etc/certs")
	if err != nil {
		t.Fatal(err)
	}
	postLine := strings.ReplaceAll(extractUnitExecCmd(t, uTest, "ExecStartPost"), "127.0.0.1/9117", "127.0.0.1/"+port)
	// PATH has ONLY binDir (no curl, no wget), forcing the /dev/tcp bash fallback.
	if err := runExtractedUnitHook(t, postLine, binDir, stamp, ""); err != nil {
		t.Fatalf("ExecStartPost /dev/tcp fallback failed after systemd C-unescaping: %v", err)
	}
	if _, err := os.Stat(stamp); err != nil {
		t.Fatalf("ExecStartPost /dev/tcp fallback did not create ready stamp: %v", err)
	}
}

func TestSystemdUnitRollbackScriptsExecution(t *testing.T) {
	setupFakeBin := func(t *testing.T, curlScript string) (binDir, fakeBin, prevBin, stamp string) {
		t.Helper()
		dir := t.TempDir()
		binDir = filepath.Join(dir, "tools")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "sleep"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		curlBody := strings.ReplaceAll(curlScript, "__DIR__", dir)
		if err := os.WriteFile(filepath.Join(binDir, "curl"), []byte("#!/bin/sh\n"+curlBody+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		fakeBin = filepath.Join(dir, "node-host-agent")
		prevBin = fakeBin + ".prev"
		stamp = filepath.Join(dir, "ready")
		return binDir, fakeBin, prevBin, stamp
	}

	t.Run("healthy_start_stamps_ready_after_30s_soak_and_does_not_rollback", func(t *testing.T) {
		dir := t.TempDir()
		binDir := filepath.Join(dir, "tools")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		sleepLog := filepath.Join(dir, "sleep.log")
		if err := os.WriteFile(filepath.Join(binDir, "sleep"), []byte("#!/bin/sh\necho \"$1\" >> "+sleepLog+"\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "curl"), []byte(`#!/bin/sh
for arg in "$@"; do
  case "$arg" in
    *8091*) echo "unexpected 8091 probe" >&2; exit 9 ;;
  esac
done
case " $* " in
  *" --max-time 1 "*) ;;
  *) echo "missing --max-time 1: $*" >&2; exit 8 ;;
esac
count_file="`+dir+`/curl_count"
n=$(cat "$count_file" 2>/dev/null || echo 0)
n=$((n+1))
echo "$n" > "$count_file"
if [ "$n" -lt 3 ]; then exit 7; fi
exit 0
`), 0o755); err != nil {
			t.Fatal(err)
		}
		fakeBin := filepath.Join(dir, "node-host-agent")
		prevBin := fakeBin + ".prev"
		stamp := filepath.Join(dir, "ready")
		if err := os.WriteFile(fakeBin, []byte("new-healthy-bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(prevBin, []byte("old-good-bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		// Pre-existing stale stamp must be cleared by ExecStartPre.
		if err := os.WriteFile(stamp, []byte("stale"), 0o644); err != nil {
			t.Fatal(err)
		}
		armedMarker := fakeBin + ".rollback-armed"
		if err := os.WriteFile(armedMarker, []byte(fmt.Sprintf("%d\n", time.Now().UTC().Unix())), 0o644); err != nil {
			t.Fatal(err)
		}
		u, err := systemdUnit(Target{Name: "ctrl-01"}, fakeBin, "/etc/vars", "/etc/certs")
		if err != nil {
			t.Fatal(err)
		}
		pathEnv := binDir + ":" + os.Getenv("PATH")
		if err := runExtractedUnitHook(t, extractUnitExecCmd(t, u, "ExecStartPre"), pathEnv, stamp, ""); err != nil {
			t.Fatalf("ExecStartPre failed: %v", err)
		}
		if _, err := os.Stat(stamp); !os.IsNotExist(err) {
			t.Fatal("ExecStartPre did not remove stale stamp")
		}
		if err := runExtractedUnitHook(t, extractUnitExecCmd(t, u, "ExecStartPost"), pathEnv, stamp, ""); err != nil {
			t.Fatalf("ExecStartPost failed on healthy start: %v", err)
		}
		// Verify initial poll sleeps (2x 1s) + 30s soak (6x 5s).
		sleepLines, _ := os.ReadFile(sleepLog)
		var fiveSecCount int
		for ln := range strings.SplitSeq(strings.TrimSpace(string(sleepLines)), "\n") {
			if ln == "5" {
				fiveSecCount++
			}
		}
		if fiveSecCount != 6 {
			t.Fatalf("soak sleep 5 count=%d want 6 (30s soak); log:\n%s", fiveSecCount, string(sleepLines))
		}
		if _, err := os.Stat(stamp); err != nil {
			t.Fatalf("ExecStartPost did not create readiness stamp: %v", err)
		}
		if _, err := os.Stat(armedMarker); !os.IsNotExist(err) {
			t.Fatalf("ExecStartPost did not disarm rollback marker %s: err=%v", armedMarker, err)
		}
		if err := runExtractedUnitHook(t, extractUnitExecCmd(t, u, "ExecStopPost"), pathEnv, stamp, "success"); err != nil {
			t.Fatalf("ExecStopPost failed: %v", err)
		}
		got, _ := os.ReadFile(fakeBin)
		if string(got) != "new-healthy-bin" {
			t.Fatalf("binary rolled back on healthy start: %q", string(got))
		}
	})

	t.Run("soak_failure_after_initial_readyz_200_keeps_armed_and_rolls_back_prev", func(t *testing.T) {
		binDir, fakeBin, prevBin, stamp := setupFakeBin(t, `
count_file="__DIR__/curl_count"
n=$(cat "$count_file" 2>/dev/null || echo 0)
n=$((n+1))
echo "$n" > "$count_file"
# Initial /readyz returns 200 (n=1), soak check #1 succeeds (n=2), soak check #2 fails (n=3).
if [ "$n" -le 2 ]; then exit 0; fi
exit 22`)
		if err := os.WriteFile(fakeBin, []byte("soak-crash-bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(prevBin, []byte("old-good-bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		armedMarker := fakeBin + ".rollback-armed"
		if err := os.WriteFile(armedMarker, []byte(fmt.Sprintf("%d\n", time.Now().UTC().Unix())), 0o644); err != nil {
			t.Fatal(err)
		}
		u, err := systemdUnit(Target{Name: "ctrl-01"}, fakeBin, "/etc/vars", "/etc/certs")
		if err != nil {
			t.Fatal(err)
		}
		pathEnv := binDir + ":" + os.Getenv("PATH")
		if err := runExtractedUnitHook(t, extractUnitExecCmd(t, u, "ExecStartPre"), pathEnv, stamp, ""); err != nil {
			t.Fatalf("ExecStartPre failed: %v", err)
		}
		if err := runExtractedUnitHook(t, extractUnitExecCmd(t, u, "ExecStartPost"), pathEnv, stamp, ""); err == nil {
			t.Fatal("expected ExecStartPost to exit non-zero when /readyz fails during 30s soak")
		}
		if _, err := os.Stat(stamp); !os.IsNotExist(err) {
			t.Fatal("soak failure must not create readiness stamp")
		}
		if _, err := os.Stat(armedMarker); err != nil {
			t.Fatalf("soak failure must NOT disarm rollback marker: %v", err)
		}
		if err := runExtractedUnitHook(t, extractUnitExecCmd(t, u, "ExecStopPost"), pathEnv, stamp, "exit-code"); err != nil {
			t.Fatalf("ExecStopPost failed: %v", err)
		}
		got, _ := os.ReadFile(fakeBin)
		if string(got) != "old-good-bin" {
			t.Fatalf("soak failure did not roll back to .prev: got %q", string(got))
		}
	})

	t.Run("immediate_startup_crash_restores_prev_once_no_loop", func(t *testing.T) {
		binDir, fakeBin, prevBin, stamp := setupFakeBin(t, "exit 7")
		if err := os.WriteFile(fakeBin, []byte("broken-crash-bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(prevBin, []byte("old-good-bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		armedMarker := fakeBin + ".rollback-armed"
		if err := os.WriteFile(armedMarker, []byte(fmt.Sprintf("%d\n", time.Now().UTC().Unix())), 0o644); err != nil {
			t.Fatal(err)
		}
		u, err := systemdUnit(Target{Name: "ctrl-01"}, fakeBin, "/etc/vars", "/etc/certs")
		if err != nil {
			t.Fatal(err)
		}
		pathEnv := binDir + ":" + os.Getenv("PATH")
		if err := runExtractedUnitHook(t, extractUnitExecCmd(t, u, "ExecStartPre"), pathEnv, stamp, ""); err != nil {
			t.Fatalf("ExecStartPre failed: %v", err)
		}
		// Simulate immediate ExecStart crash before ExecStartPost ever stamps ready.
		if err := runExtractedUnitHook(t, extractUnitExecCmd(t, u, "ExecStopPost"), pathEnv, stamp, "exit-code"); err != nil {
			t.Fatalf("ExecStopPost failed: %v", err)
		}
		got, _ := os.ReadFile(fakeBin)
		if string(got) != "old-good-bin" {
			t.Fatalf("immediate startup crash did not restore .prev: got %q", string(got))
		}
		if _, err := os.Stat(armedMarker); !os.IsNotExist(err) {
			t.Fatalf("rollback did not consume marker %s: err=%v", armedMarker, err)
		}
		// Re-running ExecStopPost when bin == prev must be a no-op (no infinite loop).
		if err := os.WriteFile(fakeBin+".sentinel", []byte("keep"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := runExtractedUnitHook(t, extractUnitExecCmd(t, u, "ExecStopPost"), pathEnv, stamp, "exit-code"); err != nil {
			t.Fatalf("second ExecStopPost failed: %v", err)
		}
	})

	t.Run("hung_readyz_times_out_curl_and_restores_prev", func(t *testing.T) {
		binDir, fakeBin, prevBin, stamp := setupFakeBin(t, `
case " $* " in
  *" --max-time 1 "*) exit 28 ;;
  *) echo "missing --max-time 1: $*" >&2; exit 8 ;;
esac`)
		if err := os.WriteFile(fakeBin, []byte("hung-readyz-bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(prevBin, []byte("old-good-bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		armedMarker := fakeBin + ".rollback-armed"
		if err := os.WriteFile(armedMarker, []byte(fmt.Sprintf("%d\n", time.Now().UTC().Unix())), 0o644); err != nil {
			t.Fatal(err)
		}
		u, err := systemdUnit(Target{Name: "ctrl-01"}, fakeBin, "/etc/vars", "/etc/certs")
		if err != nil {
			t.Fatal(err)
		}
		pathEnv := binDir + ":" + os.Getenv("PATH")
		if err := runExtractedUnitHook(t, extractUnitExecCmd(t, u, "ExecStartPre"), pathEnv, stamp, ""); err != nil {
			t.Fatalf("ExecStartPre failed: %v", err)
		}
		if err := runExtractedUnitHook(t, extractUnitExecCmd(t, u, "ExecStartPost"), pathEnv, stamp, ""); err == nil {
			t.Fatal("expected ExecStartPost to exit non-zero on hung /readyz")
		}
		if _, err := os.Stat(stamp); !os.IsNotExist(err) {
			t.Fatal("hung /readyz must not create readiness stamp")
		}
		if err := runExtractedUnitHook(t, extractUnitExecCmd(t, u, "ExecStopPost"), pathEnv, stamp, "exit-code"); err != nil {
			t.Fatalf("ExecStopPost failed: %v", err)
		}
		got, _ := os.ReadFile(fakeBin)
		if string(got) != "old-good-bin" {
			t.Fatalf("hung /readyz did not restore .prev: got %q", string(got))
		}
	})

	t.Run("exec_start_post_wall_clock_deadline_bounds_hung_readyz_inside_45s", func(t *testing.T) {
		// Simulate each curl taking 1s + sleep 1 taking 1s (2s per iteration)
		// using a fake monotonic `date` binary; the explicit wall-clock deadline
		// must stop Loop 1 at ~44-45s (~22 iterations) instead of 45*2=90s.
		dir := t.TempDir()
		binDir := filepath.Join(dir, "tools")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		clockFile := filepath.Join(dir, "clock")
		if err := os.WriteFile(clockFile, []byte("1700000000\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "date"), []byte(`#!/bin/sh
cat "`+clockFile+`"
`), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "curl"), []byte(`#!/bin/sh
t=$(cat "`+clockFile+`")
echo $((t+1)) > "`+clockFile+`"
count_file="`+dir+`/curl_count"
n=$(cat "$count_file" 2>/dev/null || echo 0)
echo $((n+1)) > "$count_file"
exit 28
`), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "sleep"), []byte(`#!/bin/sh
t=$(cat "`+clockFile+`")
echo $((t+$1)) > "`+clockFile+`"
exit 0
`), 0o755); err != nil {
			t.Fatal(err)
		}
		fakeBin := filepath.Join(dir, "node-host-agent")
		stamp := filepath.Join(dir, "ready")
		u, err := systemdUnit(Target{Name: "ctrl-01"}, fakeBin, "/etc/vars", "/etc/certs")
		if err != nil {
			t.Fatal(err)
		}
		pathEnv := binDir + ":" + os.Getenv("PATH")
		if err := runExtractedUnitHook(t, extractUnitExecCmd(t, u, "ExecStartPost"), pathEnv, stamp, ""); err == nil {
			t.Fatal("expected ExecStartPost to exit non-zero on hung /readyz")
		}
		rawClock, _ := os.ReadFile(clockFile)
		endSec, _ := strconv.Atoi(strings.TrimSpace(string(rawClock)))
		elapsed := endSec - 1700000000
		if elapsed > 45 {
			t.Fatalf("ExecStartPost initial ready wait took %ds > 45s wall-clock cap", elapsed)
		}
		rawCount, _ := os.ReadFile(filepath.Join(dir, "curl_count"))
		count, _ := strconv.Atoi(strings.TrimSpace(string(rawCount)))
		if count < 20 || count > 24 {
			t.Fatalf("expected ~22 curl attempts inside 45s wall-clock window, got %d", count)
		}
	})

	t.Run("missing_rollback_armed_marker_blocks_stale_prev_downgrade", func(t *testing.T) {
		binDir, fakeBin, prevBin, stamp := setupFakeBin(t, "exit 7")
		if err := os.WriteFile(fakeBin, []byte("current-good-bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(prevBin, []byte("very-old-stale-prev"), 0o755); err != nil {
			t.Fatal(err)
		}
		u, err := systemdUnit(Target{Name: "ctrl-01"}, fakeBin, "/etc/vars", "/etc/certs")
		if err != nil {
			t.Fatal(err)
		}
		pathEnv := binDir + ":" + os.Getenv("PATH")
		if err := runExtractedUnitHook(t, extractUnitExecCmd(t, u, "ExecStopPost"), pathEnv, stamp, "exit-code"); err != nil {
			t.Fatalf("ExecStopPost failed: %v", err)
		}
		got, _ := os.ReadFile(fakeBin)
		if string(got) != "current-good-bin" {
			t.Fatalf("missing rollback-armed marker still downgraded to stale .prev: got %q", string(got))
		}
	})

	t.Run("expired_rollback_armed_marker_blocks_stale_prev_downgrade", func(t *testing.T) {
		binDir, fakeBin, prevBin, stamp := setupFakeBin(t, "exit 7")
		if err := os.WriteFile(fakeBin, []byte("current-good-bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(prevBin, []byte("very-old-stale-prev"), 0o755); err != nil {
			t.Fatal(err)
		}
		staleEpoch := time.Now().UTC().Add(-20 * time.Minute).Unix()
		if err := os.WriteFile(fakeBin+".rollback-armed", []byte(fmt.Sprintf("%d\n", staleEpoch)), 0o644); err != nil {
			t.Fatal(err)
		}
		u, err := systemdUnit(Target{Name: "ctrl-01"}, fakeBin, "/etc/vars", "/etc/certs")
		if err != nil {
			t.Fatal(err)
		}
		pathEnv := binDir + ":" + os.Getenv("PATH")
		if err := runExtractedUnitHook(t, extractUnitExecCmd(t, u, "ExecStopPost"), pathEnv, stamp, "exit-code"); err != nil {
			t.Fatalf("ExecStopPost failed: %v", err)
		}
		got, _ := os.ReadFile(fakeBin)
		if string(got) != "current-good-bin" {
			t.Fatalf("expired rollback-armed marker downgraded to stale .prev: got %q", string(got))
		}
	})

	t.Run("prev_absent_guard_is_clean_noop", func(t *testing.T) {
		binDir, fakeBin, _, stamp := setupFakeBin(t, "exit 7")
		if err := os.WriteFile(fakeBin, []byte("only-bin"), 0o755); err != nil {
			t.Fatal(err)
		}
		u, err := systemdUnit(Target{Name: "ctrl-01"}, fakeBin, "/etc/vars", "/etc/certs")
		if err != nil {
			t.Fatal(err)
		}
		pathEnv := binDir + ":" + os.Getenv("PATH")
		if err := runExtractedUnitHook(t, extractUnitExecCmd(t, u, "ExecStopPost"), pathEnv, stamp, "exit-code"); err != nil {
			t.Fatalf("ExecStopPost failed when .prev absent: %v", err)
		}
		got, _ := os.ReadFile(fakeBin)
		if string(got) != "only-bin" {
			t.Fatalf("binary modified when .prev absent: %q", string(got))
		}
	})

	t.Run("post_healthy_crash_does_not_rollback", func(t *testing.T) {
		binDir, fakeBin, prevBin, stamp := setupFakeBin(t, "exit 0")
		if err := os.WriteFile(fakeBin, []byte("healthy-v2"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(prevBin, []byte("old-v1"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(stamp, []byte(""), 0o644); err != nil {
			t.Fatal(err)
		}
		u, err := systemdUnit(Target{Name: "ctrl-01"}, fakeBin, "/etc/vars", "/etc/certs")
		if err != nil {
			t.Fatal(err)
		}
		pathEnv := binDir + ":" + os.Getenv("PATH")
		if err := runExtractedUnitHook(t, extractUnitExecCmd(t, u, "ExecStopPost"), pathEnv, stamp, "exit-code"); err != nil {
			t.Fatalf("ExecStopPost failed: %v", err)
		}
		got, _ := os.ReadFile(fakeBin)
		if string(got) != "healthy-v2" {
			t.Fatalf("post-healthy crash unexpectedly rolled back to .prev: %q", string(got))
		}
	})
}

func TestCanaryNoFalseBreakerOnPodRestartTransientError(t *testing.T) {
	varsDir := makeCanaryVarsDir(t, false)
	dialer := newFakeDialer()
	dialer.err = map[string]error{"10.0.1.1": errors.New("ssh dial timeout")}
	for _, ip := range []string{"10.0.1.2", "10.0.1.3"} {
		fc := newFakeConn()
		installCanaryVerifyHook(fc, "active\n", "200\n", `msg="hostconfig: cycle done" errors=0`)
		dialer.conns[ip] = fc
	}

	cs := newClientsetWithSecret()
	binBytes := []byte("steady-bin")
	localSum := sha256Hex(binBytes)
	cfg := testConfig(t, cs, dialer, binBytes)
	cfg.VarsDir = varsDir
	cfg.CanaryMode = envx.ModeOn
	cfg.SleepFn = func(context.Context, time.Duration) error { return nil }

	reg := prometheus.NewRegistry()
	s, err := New(cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s)
	// Fresh Syncer (lastConvergedSum == "") + transient SSH error on canary must NOT trip breaker.
	s.Cycle(context.Background())

	halted := gatherVec(t, reg, "node_host_agent_hubsync_rollout_halted")
	if halted[labelKey("sha256", localSum)] != 0 {
		t.Fatalf("transient SSH error on fresh pod falsely tripped breaker: %v", halted)
	}
	leaseObj, err := cs.CoordinationV1().Leases("node-ops").Get(context.Background(), "node-host-agent-hubsync", metav1.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		t.Fatal(err)
	}
	if err == nil && leaseObj.Annotations[breakerAnnotationKey] != "" {
		t.Fatalf("breaker annotation unexpectedly set: %v", leaseObj.Annotations)
	}
}

func TestCanaryRecordsConvergedSumDespiteUnreachableTail(t *testing.T) {
	varsDir := makeCanaryVarsDir(t, false)
	dialer := newFakeDialer()
	for _, ip := range []string{"10.0.1.1", "10.0.1.2"} {
		fc := newFakeConn()
		fc.seedFile("/usr/local/bin/node-host-agent", []byte("old-bin"))
		installCanaryVerifyHook(fc, "active\n", "200\n", `msg="hostconfig: cycle done" errors=0`)
		dialer.conns[ip] = fc
	}
	dialer.err = map[string]error{"10.0.1.3": errors.New("connection timed out")}

	cs := newClientsetWithSecret()
	binBytes := []byte("good-bin-v2")
	cfg := testConfig(t, cs, dialer, binBytes)
	cfg.VarsDir = varsDir
	cfg.CanaryMode = envx.ModeOn
	cfg.SleepFn = func(context.Context, time.Duration) error { return nil }

	s, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s)
	s.Cycle(context.Background())

	if s.lastConvergedSum != sha256Hex(binBytes) {
		t.Fatalf("lastConvergedSum=%q want %q even when tail target unreachable", s.lastConvergedSum, sha256Hex(binBytes))
	}
	if s.lastVarsFP == "" {
		t.Fatal("lastVarsFP remained empty when tail target unreachable")
	}
}

func TestCanarySkipsPrevOverwriteWhenTargetUnhealthyAndHaltsBadTail(t *testing.T) {
	t.Run("unhealthy_target_preserves_existing_prev", func(t *testing.T) {
		varsDir := makeCanaryVarsDir(t, false)
		dialer := newFakeDialer()
		fc1 := newFakeConn()
		fc1.seedFile("/usr/local/bin/node-host-agent", []byte("broken-v2"))
		fc1.seedFile("/usr/local/bin/node-host-agent.prev", []byte("known-good-v1"))
		// Before upgrade, existing service is NOT healthy (readyz=503); after upgrade, verifyCanary
		// sees 200 (simulated by tracking mv).
		var upgraded atomic.Bool
		fc1.runHook = func(cmd string) (string, error) {
			switch {
			case strings.Contains(cmd, "systemctl is-active"):
				if upgraded.Load() {
					return "active\n", nil
				}
				return "failed\n", nil
			case strings.Contains(cmd, "/readyz"):
				if upgraded.Load() {
					return "200\n", nil
				}
				return "503\n", nil
			case strings.Contains(cmd, "journalctl"):
				return `msg="hostconfig: cycle done" errors=0`, nil
			default:
				if strings.Contains(cmd, "mv '/usr/local/bin/.node-host-agent.tmp' '/usr/local/bin/node-host-agent'") {
					upgraded.Store(true)
				}
				fc1.mu.Unlock()
				defer fc1.mu.Lock()
				saved := fc1.runHook
				fc1.runHook = nil
				out, err := fc1.Run(context.Background(), cmd)
				fc1.runHook = saved
				return out, err
			}
		}
		dialer.conns["10.0.1.1"] = fc1
		for _, ip := range []string{"10.0.1.2", "10.0.1.3"} {
			fc := newFakeConn()
			installCanaryVerifyHook(fc, "active\n", "200\n", `msg="hostconfig: cycle done" errors=0`)
			dialer.conns[ip] = fc
		}

		cfg := testConfig(t, newClientsetWithSecret(), dialer, []byte("fixed-v3"))
		cfg.VarsDir = varsDir
		cfg.CanaryMode = envx.ModeOn
		cfg.SleepFn = func(context.Context, time.Duration) error { return nil }
		s, err := New(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		holdLease(s)
		s.Cycle(context.Background())

		prev, _ := fc1.fileContent("/usr/local/bin/node-host-agent.prev")
		if string(prev) != "known-good-v1" {
			t.Fatalf(".prev overwritten while target was unhealthy: got %q want known-good-v1", string(prev))
		}
	})

	t.Run("tail_target_verification_failure_trips_breaker_and_halts_remaining", func(t *testing.T) {
		varsDir := makeCanaryVarsDir(t, false)
		dialer := newFakeDialer()
		fc1 := newFakeConn()
		fc1.seedFile("/usr/local/bin/node-host-agent", []byte("old-v1"))
		installCanaryVerifyHook(fc1, "active\n", "200\n", `msg="hostconfig: cycle done" errors=0`)
		dialer.conns["10.0.1.1"] = fc1

		fc2 := newFakeConn()
		fc2.seedFile("/usr/local/bin/node-host-agent", []byte("old-v1"))
		// Target 2 starts out healthy before update, then fails /readyz after update.
		var fc2Updated atomic.Bool
		fc2.runHook = func(cmd string) (string, error) {
			switch {
			case strings.Contains(cmd, "systemctl is-active"):
				return "active\n", nil
			case strings.Contains(cmd, "/readyz"):
				if fc2Updated.Load() {
					return "503\n", nil
				}
				return "200\n", nil
			case strings.Contains(cmd, "journalctl"):
				return "", nil
			default:
				if strings.Contains(cmd, "mv '/usr/local/bin/.node-host-agent.tmp' '/usr/local/bin/node-host-agent'") {
					fc2Updated.Store(true)
				}
				fc2.mu.Unlock()
				defer fc2.mu.Lock()
				saved := fc2.runHook
				fc2.runHook = nil
				out, err := fc2.Run(context.Background(), cmd)
				fc2.runHook = saved
				return out, err
			}
		}
		dialer.conns["10.0.1.2"] = fc2

		fc3 := newFakeConn()
		dialer.conns["10.0.1.3"] = fc3

		cs := newClientsetWithSecret()
		binBytes := []byte("bad-tail-v2")
		cfg := testConfig(t, cs, dialer, binBytes)
		cfg.VarsDir = varsDir
		cfg.CanaryMode = envx.ModeOn
		cfg.SleepFn = func(context.Context, time.Duration) error { return nil }
		reg := prometheus.NewRegistry()
		s, err := New(cfg, reg)
		if err != nil {
			t.Fatal(err)
		}
		holdLease(s)
		s.Cycle(context.Background())

		for _, ip := range dialer.dials() {
			if ip == "10.0.1.3" {
				t.Fatalf("target 3 was dialed despite target 2 verification failure: %v", dialer.dials())
			}
		}
		halted := gatherVec(t, reg, "node_host_agent_hubsync_rollout_halted")
		if halted[labelKey("sha256", sha256Hex(binBytes))] != 1 {
			t.Fatalf("expected rollout_halted=1 on target 2 verification failure, got %v", halted)
		}
	})
}

func TestCanarySelectionPrefersInterDCAndSoaksNebulaCerts(t *testing.T) {
	t.Run("orderTargetsForCanary_prefers_InterDC_unless_explicit_canary", func(t *testing.T) {
		targets := []Target{
			{Name: "api-lb", IP: "10.0.0.1", APILB: true},
			{Name: "ctrl-01", IP: "10.0.0.2", InterDC: true},
			{Name: "db-vm", IP: "10.0.0.3"},
		}
		got := orderTargetsForCanary(targets)
		if got[0].Name != "ctrl-01" {
			t.Fatalf("first canary=%q want ctrl-01 (InterDC)", got[0].Name)
		}
		targets[2].Canary = true
		gotExplicit := orderTargetsForCanary(targets)
		if gotExplicit[0].Name != "db-vm" {
			t.Fatalf("explicit canary=%q want db-vm", gotExplicit[0].Name)
		}
	})

	t.Run("first_cycle_nebula_certs_drift_triggers_canary_soak", func(t *testing.T) {
		varsDir := t.TempDir()
		certsDir := t.TempDir()
		for k, v := range map[string]string{
			"defaults.yaml":      "interdc_ssh_default_user: root\n",
			"cluster.yaml":       "node_exporter_extra_hosts:\n  - name: db-vm\n    ip: \"10.0.2.1\"\napi_lb_guard_vms: []\n",
			"interdc_nodes.yaml": "ctrl-01:\n  ip: \"10.0.2.2\"\n  agent: false\n",
		} {
			if err := os.WriteFile(filepath.Join(varsDir, k), []byte(v), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(certsDir, "nebula-ca.crt"), []byte("new-ca-pem"), 0o644); err != nil {
			t.Fatal(err)
		}

		binBytes := []byte("steady-bin")
		dialer := newFakeDialer()
		for _, ip := range []string{"10.0.2.1", "10.0.2.2"} {
			fc := newFakeConn()
			tg := Target{Name: "db-vm", IP: ip}
			if ip == "10.0.2.2" {
				tg = Target{Name: "ctrl-01", IP: ip, InterDC: true}
				fc.seedFile("/etc/node-host-agent/nebula-certs/nebula-ca.crt", []byte("old-ca-pem"))
			}
			u, _ := systemdUnitWithOptions(tg, "/usr/local/bin/node-host-agent", "/etc/node-host-agent/vars", "/etc/node-host-agent/nebula-certs", "node-host-agent.service", true)
			fc.seedFile("/usr/local/bin/node-host-agent", binBytes)
			fc.seedFile("/etc/systemd/system/node-host-agent.service", []byte(u))
			for _, f := range []string{"defaults.yaml", "cluster.yaml", "interdc_nodes.yaml"} {
				b, _ := os.ReadFile(filepath.Join(varsDir, f))
				fc.seedFile("/etc/node-host-agent/vars/"+f, b)
			}
			installCanaryVerifyHook(fc, "active\n", "200\n", `msg="hostconfig: cycle done" errors=0`)
			dialer.conns[ip] = fc
		}

		cfg := testConfig(t, newClientsetWithSecret(), dialer, binBytes)
		cfg.VarsDir = varsDir
		cfg.NebulaCertsDir = certsDir
		cfg.CanaryMode = envx.ModeOn
		var slept time.Duration
		cfg.SleepFn = func(_ context.Context, d time.Duration) error {
			slept = d
			return nil
		}
		s, err := New(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		holdLease(s)
		// First cycle (lastVarsFP == "") with ONLY NebulaCertsDir drifted must soak ctrl-01.
		s.Cycle(context.Background())

		if slept != 45*time.Second {
			t.Fatalf("expected 45s canary soak on NebulaCertsDir drift, slept=%v", slept)
		}
		wantDials := []string{"10.0.2.2", "10.0.2.2", "10.0.2.1"}
		if got := dialer.dials(); !slices.Equal(got, wantDials) {
			t.Fatalf("dials=%v want %v", got, wantDials)
		}
	})
}

func TestCanaryUnitOnlyUpdateAndHostconfigJournalGate(t *testing.T) {
	if strings.Contains(journalProbeScript("node-host-agent.service"), "-n 200") {
		t.Fatalf("journalProbeScript must not truncate with -n 200: %s", journalProbeScript("node-host-agent.service"))
	}
	if planHasHostconfig([]string{"defaults.yaml"}, `Environment="NODE_HOST_AGENT_ENABLE_HOSTCONFIG=false"`) {
		t.Fatal("planHasHostconfig returned true when NODE_HOST_AGENT_ENABLE_HOSTCONFIG=false")
	}
	if !planHasHostconfig([]string{"defaults.yaml"}, "") {
		t.Fatal("planHasHostconfig should default to true when defaults.yaml present and env unset")
	}

	// Unit-only update on existing host must trigger verifyCanary, and remote
	// hostconfig=false via systemd Environment must not require "hostconfig: cycle done".
	varsDir := makeCanaryVarsDir(t, false)
	binBytes := []byte("steady-bin")
	dialer := newFakeDialer()
	for _, ip := range []string{"10.0.1.1", "10.0.1.2", "10.0.1.3"} {
		fc := newFakeConn()
		fc.seedFile("/usr/local/bin/node-host-agent", binBytes)
		fc.seedFile("/etc/systemd/system/node-host-agent.service", []byte("old-unit-file-content"))
		for _, f := range []string{"defaults.yaml", "cluster.yaml", "interdc_nodes.yaml"} {
			b, _ := os.ReadFile(filepath.Join(varsDir, f))
			fc.seedFile("/etc/node-host-agent/vars/"+f, b)
		}
		fc.runHook = func(cmd string) (string, error) {
			switch {
			case strings.Contains(cmd, "systemctl show -p Environment"):
				return "NODE_HOST_AGENT_ENABLE_HOSTCONFIG=false\n", nil
			case strings.Contains(cmd, "systemctl is-active"):
				return "active\n", nil
			case strings.Contains(cmd, "/readyz"):
				return "200\n", nil
			case strings.Contains(cmd, "journalctl"):
				return "", nil // no hostconfig: cycle done because hostconfig is disabled
			default:
				fc.mu.Unlock()
				defer fc.mu.Lock()
				saved := fc.runHook
				fc.runHook = nil
				out, err := fc.Run(context.Background(), cmd)
				fc.runHook = saved
				return out, err
			}
		}
		dialer.conns[ip] = fc
	}

	cfg := testConfig(t, newClientsetWithSecret(), dialer, binBytes)
	cfg.VarsDir = varsDir
	cfg.CanaryMode = envx.ModeOn
	var slept time.Duration
	cfg.SleepFn = func(_ context.Context, d time.Duration) error {
		slept = d
		return nil
	}
	s, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s)
	s.Cycle(context.Background())

	if slept != 45*time.Second {
		t.Fatalf("unit-only update did not trigger canary soak: slept=%v", slept)
	}
	wantDials := []string{"10.0.1.1", "10.0.1.1", "10.0.1.2", "10.0.1.3"}
	if got := dialer.dials(); !slices.Equal(got, wantDials) {
		t.Fatalf("dials=%v want %v", got, wantDials)
	}
}

type failSecondDialWrapper struct {
	*fakeDialer
	onSecond func(ip string) error
}

func (w *failSecondDialWrapper) Dial(ctx context.Context, t Target) (Conn, error) {
	if w.onSecond != nil {
		if err := w.onSecond(t.IP); err != nil {
			return nil, err
		}
	}
	return w.fakeDialer.Dial(ctx, t)
}

func TestJournalProbeScriptUsesInvocationIDAndFallbacks(t *testing.T) {
	script := journalProbeScript("node-host-agent.service")
	if strings.Contains(script, "ActiveEnterTimestamp") {
		t.Fatalf("journalProbeScript must not use ActiveEnterTimestamp: %s", script)
	}
	if !strings.Contains(script, "_SYSTEMD_INVOCATION_ID") {
		t.Fatalf("journalProbeScript missing _SYSTEMD_INVOCATION_ID: %s", script)
	}

	runProbe := func(t *testing.T, inv, execMainTS, journalLines string) (argsLog, out string) {
		t.Helper()
		dir := t.TempDir()
		binDir := filepath.Join(dir, "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		logPath := filepath.Join(dir, "journalctl.args")
		systemctl := fmt.Sprintf(`#!/bin/sh
case " $* " in
  *" -p InvocationID "*) printf '%%s\n' %q ;;
  *" -p ExecMainStartTimestamp "*) printf '%%s\n' %q ;;
esac
`, inv, execMainTS)
		journalctl := fmt.Sprintf(`#!/bin/sh
printf '%%s\n' "$*" > %q
cat <<'EOF'
%s
EOF
`, logPath, journalLines)
		if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte(systemctl), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "journalctl"), []byte(journalctl), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", script)
		cmd.Env = []string{"PATH=" + binDir + ":" + os.Getenv("PATH")}
		rawOut, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("journalProbeScript failed: %v\n%s", err, string(rawOut))
		}
		logged, _ := os.ReadFile(logPath)
		return strings.TrimSpace(string(logged)), string(rawOut)
	}

	t.Run("invocation_id_captures_t0_starting_line", func(t *testing.T) {
		journal := strings.Join([]string{
			`time=2026-12-03T18:00:00Z level=INFO msg="starting node-host-agent" off=["hostconfig"]`,
			`time=2026-12-03T18:00:01Z level=INFO msg="listening" addr=127.0.0.1:9117`,
		}, "\n")
		args, out := runProbe(t, "abc123def456", "Thu 2026-12-03 18:00:02 UTC", journal)
		if !strings.Contains(args, "_SYSTEMD_INVOCATION_ID=abc123def456") {
			t.Fatalf("journalctl args=%q want _SYSTEMD_INVOCATION_ID=abc123def456", args)
		}
		if !strings.Contains(out, "starting node-host-agent") {
			t.Fatalf("missing t=0 starting line in probe output:\n%s", out)
		}
		if err := verifyCanaryJournal(out, true); err != nil {
			t.Fatalf("verifyCanaryJournal rejected captured hostconfig-off startup line: %v", err)
		}
	})

	t.Run("fallback_to_ExecMainStartTimestamp_when_invocation_empty", func(t *testing.T) {
		args, _ := runProbe(t, "00000000000000000000000000000000", "2026-12-03 18:00:00 UTC", "")
		if !strings.Contains(args, "--since 2026-12-03 18:00:00 UTC") {
			t.Fatalf("expected ExecMainStartTimestamp fallback, got args=%q", args)
		}
	})

	t.Run("fallback_to_2_minutes_ago_when_both_empty", func(t *testing.T) {
		args, _ := runProbe(t, "", "", "")
		if !strings.Contains(args, "--since 2 minutes ago") {
			t.Fatalf("expected 2 minutes ago fallback, got args=%q", args)
		}
	})
}

func TestCanaryMidSoakRestartChangedInvocationOrRollbackTripsBreaker(t *testing.T) {
	for _, tc := range []struct {
		name        string
		preInv      string
		runtimeOut  string
		rollbackBin bool
		wantErrPart string
	}{
		{
			name:        "nrestarts_nonzero",
			preInv:      "inv-1111",
			runtimeOut:  "nrestarts=1\ninv=inv-1111\nexe=/usr/local/bin/node-host-agent\n",
			wantErrPart: "NRestarts=1",
		},
		{
			name:        "invocation_id_changed",
			preInv:      "inv-1111",
			runtimeOut:  "nrestarts=0\ninv=inv-2222\nexe=/usr/local/bin/node-host-agent\n",
			wantErrPart: "invocation ID changed",
		},
		{
			name:        "running_exe_sha256_mismatch_rollback",
			preInv:      "inv-1111",
			runtimeOut:  "nrestarts=0\ninv=inv-1111\nexe=/usr/local/bin/node-host-agent\nexe_sum=" + sha256Hex([]byte("old-prev-bin")) + "\n",
			wantErrPart: "possible rollback",
		},
		{
			name:        "ondisk_binary_rolled_back_to_prev",
			preInv:      "inv-1111",
			runtimeOut:  "nrestarts=0\ninv=inv-1111\nexe=/usr/local/bin/node-host-agent (deleted)\n",
			rollbackBin: true,
			wantErrPart: "unlinked binary",
		},
		{
			name:        "ondisk_bin_sum_mismatch",
			preInv:      "inv-1111",
			runtimeOut:  "nrestarts=0\ninv=inv-1111\nexe=/usr/local/bin/node-host-agent\nbin_sum=" + sha256Hex([]byte("old-prev-bin")) + "\n",
			wantErrPart: "possible rollback",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			varsDir := makeCanaryVarsDir(t, false)
			dialer := newFakeDialer()
			fc1 := newFakeConn()
			fc1.seedFile("/usr/local/bin/node-host-agent", []byte("old-prev-bin"))
			fc1.runHook = func(cmd string) (string, error) {
				switch {
				case strings.Contains(cmd, "systemctl show -p InvocationID --value 'node-host-agent.service'"):
					return tc.preInv + "\n", nil
				case strings.Contains(cmd, "NRestarts"):
					if tc.rollbackBin {
						fc1.files["/usr/local/bin/node-host-agent"] = []byte("old-prev-bin")
					}
					return tc.runtimeOut, nil
				case strings.Contains(cmd, "systemctl is-active"):
					return "active\n", nil
				case strings.Contains(cmd, "/readyz"):
					return "200\n", nil
				case strings.Contains(cmd, "_SYSTEMD_INVOCATION_ID"):
					return `msg="hostconfig: cycle done" errors=0`, nil
				default:
					fc1.mu.Unlock()
					defer fc1.mu.Lock()
					saved := fc1.runHook
					fc1.runHook = nil
					out, err := fc1.Run(context.Background(), cmd)
					fc1.runHook = saved
					return out, err
				}
			}
			dialer.conns["10.0.1.1"] = fc1
			for _, ip := range []string{"10.0.1.2", "10.0.1.3"} {
				fc := newFakeConn()
				installCanaryVerifyHook(fc, "active\n", "200\n", `msg="hostconfig: cycle done" errors=0`)
				dialer.conns[ip] = fc
			}

			cs := newClientsetWithSecret()
			binBytes := []byte("bad-midsoak-v2")
			localSum := sha256Hex(binBytes)
			cfg := testConfig(t, cs, dialer, binBytes)
			cfg.VarsDir = varsDir
			cfg.CanaryMode = envx.ModeOn
			cfg.SleepFn = func(context.Context, time.Duration) error { return nil }

			reg := prometheus.NewRegistry()
			s, err := New(cfg, reg)
			if err != nil {
				t.Fatal(err)
			}
			holdLease(s)
			s.Cycle(context.Background())

			for _, ip := range dialer.dials() {
				if ip != "10.0.1.1" {
					t.Fatalf("target %s dialed despite %s failure: %v", ip, tc.name, dialer.dials())
				}
			}
			halted := gatherVec(t, reg, "node_host_agent_hubsync_rollout_halted")
			if halted[labelKey("sha256", localSum)] != 1 {
				t.Fatalf("expected rollout_halted=1, got %v", halted)
			}
			leaseObj, err := cs.CoordinationV1().Leases("node-ops").Get(context.Background(), "node-host-agent-hubsync", metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if got := leaseObj.Annotations[breakerReasonAnnotationKey]; !strings.Contains(got, tc.wantErrPart) {
				t.Fatalf("breaker reason=%q want substring %q", got, tc.wantErrPart)
			}
		})
	}
}

func TestCanaryPreUploadTransientErrorAfterUpgradeDoesNotTripBreaker(t *testing.T) {
	varsDir := makeCanaryVarsDir(t, false)
	cs := newClientsetWithSecret()

	// Cycle 1: steady pod converges v1 cleanly.
	binV1 := []byte("good-v1")
	d1 := newFakeDialer()
	for _, ip := range []string{"10.0.1.1", "10.0.1.2", "10.0.1.3"} {
		fc := newFakeConn()
		installCanaryVerifyHook(fc, "active\n", "200\n", `msg="hostconfig: cycle done" errors=0`)
		d1.conns[ip] = fc
	}
	cfg := testConfig(t, cs, d1, binV1)
	cfg.VarsDir = varsDir
	cfg.CanaryMode = envx.ModeOn
	cfg.SleepFn = func(context.Context, time.Duration) error { return nil }
	reg := prometheus.NewRegistry()
	s, err := New(cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s)
	s.Cycle(context.Background())
	if s.lastConvergedSum != sha256Hex(binV1) {
		t.Fatalf("lastConvergedSum=%q want %q", s.lastConvergedSum, sha256Hex(binV1))
	}

	// Hub upgrades to v2, and Canary-1 suffers a transient pre-upload SSH dial timeout.
	binV2 := []byte("good-v2")
	if err := os.WriteFile(s.cfg.LocalBinary, binV2, 0o755); err != nil {
		t.Fatal(err)
	}
	d1.err = map[string]error{"10.0.1.1": errors.New("ssh dial timeout")}
	s.Cycle(context.Background())

	sumV2 := sha256Hex(binV2)
	halted := gatherVec(t, reg, "node_host_agent_hubsync_rollout_halted")
	if halted[labelKey("sha256", sumV2)] != 0 {
		t.Fatalf("pre-upload SSH timeout falsely tripped breaker: %v", halted)
	}
	leaseObj, err := cs.CoordinationV1().Leases("node-ops").Get(context.Background(), "node-host-agent-hubsync", metav1.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		t.Fatal(err)
	}
	if err == nil && leaseObj.Annotations[breakerAnnotationKey] != "" {
		t.Fatalf("breaker annotation unexpectedly set: %v", leaseObj.Annotations)
	}

	// Next cycle when Canary-1 recovers: rollout completes cleanly.
	delete(d1.err, "10.0.1.1")
	s.Cycle(context.Background())
	if cur, ok := d1.conns["10.0.1.1"].fileContent("/usr/local/bin/node-host-agent"); !ok || string(cur) != "good-v2" {
		t.Fatalf("canary did not converge to v2 after recovery: ok=%v cur=%q", ok, string(cur))
	}
}

// TestCanarySkippedAPILBHaltsRolloutWhenDriftPending verifies locked BUG-03
// fail-closed behavior: when Canary-1 (api-lb) is skipped due to missing guard
// credentials while vars/binary drift is pending, targets 2..N are halted for
// the cycle (without tripping the persistent breaker) and only converge once the
// guard secret returns and Canary-1 completes verification.
func TestCanarySkippedAPILBHaltsRolloutWhenDriftPending(t *testing.T) {
	varsDir := t.TempDir()
	for k, v := range map[string]string{
		"defaults.yaml": "interdc_ssh_default_user: root\n",
		"cluster.yaml": "node_exporter_extra_hosts: []\n" +
			"api_lb_guard_vms:\n  - name: api-lb\n    ip: \"10.0.3.1\"\n    hubsync_canary: true\n",
		"interdc_nodes.yaml": "ctrl-01:\n  ip: \"10.0.3.2\"\n  agent: false\n",
	} {
		if err := os.WriteFile(filepath.Join(varsDir, k), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	binBytes := []byte("steady-bin")
	dialer := newFakeDialer()
	for _, ip := range []string{"10.0.3.1", "10.0.3.2"} {
		fc := newFakeConn()
		installCanaryVerifyHook(fc, "active\n", "200\n", `msg="hostconfig: cycle done" errors=0`)
		dialer.conns[ip] = fc
	}

	// Cycle 1: guard secret present, baseline converges cleanly.
	cs := newClientsetWithSecret()
	reg := prometheus.NewRegistry()
	cfg := testConfig(t, cs, dialer, binBytes)
	cfg.VarsDir = varsDir
	cfg.CanaryMode = envx.ModeOn
	var soaks int
	cfg.SleepFn = func(context.Context, time.Duration) error {
		soaks++
		return nil
	}
	s, err := New(cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s)
	s.Cycle(context.Background())
	soaks = 0
	prevFP := s.lastVarsFP

	// Vars change, and guard secret disappears so api-lb canary is skipped (!guardOK).
	if err := os.WriteFile(filepath.Join(varsDir, "defaults.yaml"), []byte("interdc_ssh_default_user: root\n# v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cs.CoreV1().Secrets(s.cfg.SecretNamespace).Delete(context.Background(), s.cfg.SecretName, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}

	// Cycle 2: api-lb skipped -> fail-closed halt! ctrl-01 tail must NOT receive v2 vars or soak,
	// lastVarsFP must stay at Cycle 1's value, and persistent breaker must NOT trip.
	s.Cycle(context.Background())
	if soaks != 0 {
		t.Fatalf("Cycle 2 soaks=%d want 0 (tail halted fail-closed)", soaks)
	}
	if got, _ := dialer.conns["10.0.3.2"].fileContent("/etc/node-host-agent/vars/defaults.yaml"); strings.Contains(string(got), "# v2") {
		t.Fatalf("ctrl-01 tail received drifted vars despite skipped Canary-1: %q", string(got))
	}
	if s.lastVarsFP != prevFP {
		t.Fatalf("lastVarsFP mutated during halted Cycle 2: got %q want %q", s.lastVarsFP, prevFP)
	}
	halted := gatherVec(t, reg, "node_host_agent_hubsync_rollout_halted")
	if halted[labelKey("sha256", sha256Hex(binBytes))] != 0 {
		t.Fatalf("skipped canary falsely tripped persistent rollout_halted: %v", halted)
	}

	// Cycle 3: guard secret restored -> Canary-1 converges & verifies, ctrl-01 tail converges, lastVarsFP updates.
	sec := newClientsetWithSecret()
	guardSec, err := sec.CoreV1().Secrets(s.cfg.SecretNamespace).Get(context.Background(), s.cfg.SecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.CoreV1().Secrets(s.cfg.SecretNamespace).Create(context.Background(), guardSec, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	s.Cycle(context.Background())
	if got, _ := dialer.conns["10.0.3.2"].fileContent("/etc/node-host-agent/vars/defaults.yaml"); !strings.Contains(string(got), "# v2") {
		t.Fatalf("ctrl-01 tail did not receive v2 vars after guard recovery: %q", string(got))
	}
	wantFP := localVarsFingerprint(varsDir, s.cfg.NebulaCertsDir)
	if s.lastVarsFP != wantFP {
		t.Fatalf("lastVarsFP=%q want %q after recovery", s.lastVarsFP, wantFP)
	}
}

func TestCanaryCycleCapturesHostconfigOffViaInvocationID(t *testing.T) {
	varsDir := makeCanaryVarsDir(t, false)
	binBytes := []byte("bin-hostconfig-off")
	dialer := newFakeDialer()
	fc1 := newFakeConn()
	fc1.seedFile("/usr/local/bin/node-host-agent", []byte("old-bin"))
	fc1.runHook = func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "systemctl show -p InvocationID --value 'node-host-agent.service'"):
			return "inv-hostconfig-off\n", nil
		case strings.Contains(cmd, "NRestarts"):
			return "nrestarts=0\ninv=inv-hostconfig-off\nexe=/usr/local/bin/node-host-agent\n", nil
		case strings.Contains(cmd, "systemctl is-active"):
			return "active\n", nil
		case strings.Contains(cmd, "/readyz"):
			return "200\n", nil
		case strings.Contains(cmd, "_SYSTEMD_INVOCATION_ID"):
			return `time=2026-12-03T18:00:00Z level=INFO msg="starting node-host-agent" off=["hostconfig"]`, nil
		default:
			fc1.mu.Unlock()
			defer fc1.mu.Lock()
			saved := fc1.runHook
			fc1.runHook = nil
			out, err := fc1.Run(context.Background(), cmd)
			fc1.runHook = saved
			return out, err
		}
	}
	dialer.conns["10.0.1.1"] = fc1
	for _, ip := range []string{"10.0.1.2", "10.0.1.3"} {
		fc := newFakeConn()
		installCanaryVerifyHook(fc, "active\n", "200\n", `msg="hostconfig: cycle done" errors=0`)
		dialer.conns[ip] = fc
	}

	cfg := testConfig(t, newClientsetWithSecret(), dialer, binBytes)
	cfg.VarsDir = varsDir
	cfg.CanaryMode = envx.ModeOn
	cfg.SleepFn = func(context.Context, time.Duration) error { return nil }

	s, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s)
	s.Cycle(context.Background())

	wantDials := []string{"10.0.1.1", "10.0.1.1", "10.0.1.2", "10.0.1.3"}
	if got := dialer.dials(); !slices.Equal(got, wantDials) {
		t.Fatalf("dials=%v want %v (canary should pass when _SYSTEMD_INVOCATION_ID captures starting off=[hostconfig])", got, wantDials)
	}
}

func makeNebulaToggleVarsDir(t *testing.T, clusterOverride string) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"defaults.yaml": "interdc_nebula_enabled: true\ninterdc_ssh_default_user: root\n",
		"cluster.yaml": clusterOverride +
			"node_exporter_extra_hosts:\n  - name: db-vm\n    ip: \"10.0.0.15\"\n    kine_db: true\n" +
			"api_lb_guard_vms: []\n",
		"interdc_nodes.yaml": "ctrl-01:\n  agent: false\n  ip: \"10.0.0.25\"\n  overlay: none\n",
	}
	for k, v := range files {
		if err := os.WriteFile(filepath.Join(dir, k), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// TestCycleNebulaDisabledSkipsCertsSyncAndPrune: when
// interdc_nebula_enabled is false (e.g. passiontech-k0smotron) and
// NebulaCertsDir is empty (or absent), hubsync converges the binary and
// vars cleanly across both BatchProber and plain-Conn paths without
// tripping the empty-kept-set prune guard or the rollout breaker.
func TestCycleNebulaDisabledSkipsCertsSyncAndPrune(t *testing.T) {
	for _, useBatchProber := range []bool{false, true} {
		name := "plain_conn"
		if useBatchProber {
			name = "batch_prober"
		}
		t.Run(name, func(t *testing.T) {
			varsDir := makeNebulaToggleVarsDir(t, "interdc_nebula_enabled: false\n")
			emptyCertsDir := t.TempDir()
			binBytes := []byte("new-bin-v2")

			conns := map[string]Conn{}
			fcCtrl := newFakeConn()
			fcCtrl.seedFile("/usr/local/bin/node-host-agent", []byte("old-bin-v1"))
			fcCtrl.seedFile("/etc/node-host-agent/nebula-certs/nebula-ca.crt", []byte("stale-or-preexisting"))
			installCanaryVerifyHook(fcCtrl, "active\n", "200\n", `msg="hostconfig: cycle done" errors=0`)

			fcDB := newFakeConn()
			fcDB.seedFile("/usr/local/bin/node-host-agent", []byte("old-bin-v1"))
			installCanaryVerifyHook(fcDB, "active\n", "200\n", `msg="hostconfig: cycle done" errors=0`)

			if useBatchProber {
				conns["10.0.0.25"] = &batchedFakeConn{fakeConn: fcCtrl}
				conns["10.0.0.15"] = &batchedFakeConn{fakeConn: fcDB}
			} else {
				conns["10.0.0.25"] = fcCtrl
				conns["10.0.0.15"] = fcDB
			}

			var dialed []string
			cs := newClientsetWithSecret()
			cfg := testConfig(t, cs, newFakeDialer(), binBytes)
			cfg.VarsDir = varsDir
			cfg.NebulaCertsDir = emptyCertsDir
			cfg.CanaryMode = envx.ModeOn
			cfg.SleepFn = func(context.Context, time.Duration) error { return nil }
			cfg.Dialer = fnDialer{fn: func(tg Target) (Conn, error) {
				dialed = append(dialed, tg.IP)
				return conns[tg.IP], nil
			}}

			reg := prometheus.NewRegistry()
			s, err := New(cfg, reg)
			if err != nil {
				t.Fatal(err)
			}
			holdLease(s)
			s.Cycle(context.Background())

			up := gatherVec(t, reg, "node_host_agent_hubsync_target_up")
			if up[labelKey("target", "ctrl-01")] != 1 || up[labelKey("target", "db-vm")] != 1 {
				t.Fatalf("target_up=%v want ctrl-01=1, db-vm=1", up)
			}
			cycles := gatherVec(t, reg, "node_host_agent_hubsync_cycles_total")
			if cycles[labelKey("target", "ctrl-01", "result", "ok")] != 1 ||
				cycles[labelKey("target", "db-vm", "result", "ok")] != 1 {
				t.Fatalf("cycles=%v want ok=1 for both targets", cycles)
			}
			halted := gatherVec(t, reg, "node_host_agent_hubsync_rollout_halted")
			if halted[labelKey("sha256", sha256Hex(binBytes))] != 0 {
				t.Fatalf("rollout_halted=%v want 0", halted)
			}
			wantDials := []string{"10.0.0.25", "10.0.0.25", "10.0.0.15"}
			if !slices.Equal(dialed, wantDials) {
				t.Fatalf("dials=%v want %v", dialed, wantDials)
			}
			for _, fc := range []*fakeConn{fcCtrl, fcDB} {
				if got, ok := fc.fileContent("/usr/local/bin/node-host-agent"); !ok || string(got) != string(binBytes) {
					t.Fatalf("binary not updated: ok=%v got=%q", ok, string(got))
				}
				if _, ok := fc.fileContent("/etc/node-host-agent/vars/cluster.yaml"); !ok {
					t.Fatal("cluster.yaml not synced")
				}
			}
			if _, ok := fcCtrl.fileContent("/etc/node-host-agent/nebula-certs/nebula-ca.crt"); !ok {
				t.Fatal("existing remote cert touched when nebula disabled")
			}
			if ops := strings.Join(fcCtrl.opsLog(), "\n"); strings.Contains(ops, "nebula-certs") {
				t.Fatalf("nebula-certs referenced in remote ops when disabled:\n%s", ops)
			}
		})
	}
}

// TestCycleNebulaEnabledEmptyCertsRefusesPrune: when
// interdc_nebula_enabled is true and NebulaCertsDir is empty, hubsync
// MUST still refuse to empty remote /etc/node-host-agent/nebula-certs
// across both BatchProber and plain-Conn paths.
func TestCycleNebulaEnabledEmptyCertsRefusesPrune(t *testing.T) {
	for _, useBatchProber := range []bool{false, true} {
		name := "plain_conn"
		if useBatchProber {
			name = "batch_prober"
		}
		t.Run(name, func(t *testing.T) {
			varsDir := makeNebulaToggleVarsDir(t, "")
			emptyCertsDir := t.TempDir()
			binBytes := []byte("new-bin-v2")

			fcCtrl := newFakeConn()
			fcCtrl.seedFile("/usr/local/bin/node-host-agent", []byte("old-bin-v1"))
			fcCtrl.seedFile("/etc/node-host-agent/nebula-certs/nebula-ca.crt", []byte("live-ca-pem"))
			fcDB := newFakeConn()

			var ctrlConn Conn = fcCtrl
			var dbConn Conn = fcDB
			if useBatchProber {
				ctrlConn = &batchedFakeConn{fakeConn: fcCtrl}
				dbConn = &batchedFakeConn{fakeConn: fcDB}
			}

			var dialed []string
			cs := newClientsetWithSecret()
			cfg := testConfig(t, cs, newFakeDialer(), binBytes)
			cfg.VarsDir = varsDir
			cfg.NebulaCertsDir = emptyCertsDir
			cfg.CanaryMode = envx.ModeOn
			cfg.SleepFn = func(context.Context, time.Duration) error { return nil }
			cfg.Dialer = fnDialer{fn: func(tg Target) (Conn, error) {
				dialed = append(dialed, tg.IP)
				if tg.IP == "10.0.0.25" {
					return ctrlConn, nil
				}
				return dbConn, nil
			}}

			reg := prometheus.NewRegistry()
			s, err := New(cfg, reg)
			if err != nil {
				t.Fatal(err)
			}
			holdLease(s)
			s.Cycle(context.Background())

			up := gatherVec(t, reg, "node_host_agent_hubsync_target_up")
			if up[labelKey("target", "ctrl-01")] != 0 {
				t.Fatalf("target_up=%v want ctrl-01=0", up)
			}
			cycles := gatherVec(t, reg, "node_host_agent_hubsync_cycles_total")
			if cycles[labelKey("target", "ctrl-01", "result", "error")] != 1 ||
				cycles[labelKey("target", "all", "result", "rollout_halted")] != 1 {
				t.Fatalf("cycles=%v want ctrl-01 error=1 and all rollout_halted=1", cycles)
			}
			if !slices.Equal(dialed, []string{"10.0.0.25"}) {
				t.Fatalf("dialed=%v want only canary 10.0.0.25 before halt", dialed)
			}
			if got, ok := fcCtrl.fileContent("/etc/node-host-agent/nebula-certs/nebula-ca.crt"); !ok || string(got) != "live-ca-pem" {
				t.Fatalf("remote cert wiped or altered on empty local kept-set: ok=%v got=%q", ok, string(got))
			}
			leaseObj, err := cs.CoordinationV1().Leases("node-ops").Get(context.Background(), "node-host-agent-hubsync", metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if reason := leaseObj.Annotations[breakerReasonAnnotationKey]; !strings.Contains(reason, "refusing to empty remote dir") {
				t.Fatalf("breaker reason=%q want refusing to empty remote dir", reason)
			}
		})
	}
}

func TestVerifyCanaryJournalJSONAndLogfmt(t *testing.T) {
	for _, tc := range []struct {
		name      string
		journal   string
		wantError bool
	}{
		{
			name:    "json_slog_raw_errors_0",
			journal: `{"time":"2026-12-04T18:57:46.081292719Z","level":"INFO","msg":"hostconfig: cycle done","logger":"hostconfig","node":"controller-01","errors":0,"elapsed":"40s"}`,
		},
		{
			name:    "json_slog_syslog_prefix_errors_0",
			journal: `Dec 04 18:57:46 controller-01 node-host-agent[20479]: {"time":"2026-12-04T18:57:46Z","level":"INFO","msg":"hostconfig: cycle done","logger":"hostconfig","errors":0,"elapsed":"40s"}`,
		},
		{
			name:    "logfmt_legacy_errors_0",
			journal: `time=2026-12-03T15:00:00Z level=INFO msg="hostconfig: cycle done" node=node-b errors=0 elapsed=1s`,
		},
		{
			name:      "json_slog_errors_1",
			journal:   `{"time":"2026-12-04T18:57:46Z","level":"INFO","msg":"hostconfig: cycle done","errors":1,"elapsed":"40s"}`,
			wantError: true,
		},
		{
			name:      "json_slog_errors_10",
			journal:   `{"time":"2026-12-04T18:57:46Z","level":"INFO","msg":"hostconfig: cycle done","errors":10,"elapsed":"40s"}`,
			wantError: true,
		},
		{
			name:      "json_slog_missing_errors_field",
			journal:   `{"time":"2026-12-04T18:57:46Z","level":"INFO","msg":"hostconfig: cycle done","elapsed":"40s"}`,
			wantError: true,
		},
		{
			name:      "json_slog_wrong_msg_field",
			journal:   `{"time":"2026-12-04T18:57:46Z","level":"INFO","msg":"other event","detail":"hostconfig: cycle done","errors":0}`,
			wantError: true,
		},
		{
			name:      "logfmt_errors_10",
			journal:   `time=2026-12-03T15:00:00Z level=INFO msg="hostconfig: cycle done" errors=10`,
			wantError: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := verifyCanaryJournal(tc.journal, true)
			if tc.wantError && err == nil {
				t.Fatalf("expected error, got nil for %q", tc.journal)
			}
			if !tc.wantError && err != nil {
				t.Fatalf("unexpected error: %v for %q", err, tc.journal)
			}
		})
	}
}

func TestCanarySkippedAPILBSteadyStateConvergesTail(t *testing.T) {
	varsDir := t.TempDir()
	for k, v := range map[string]string{
		"defaults.yaml": "interdc_ssh_default_user: root\n",
		"cluster.yaml": "node_exporter_extra_hosts: []\n" +
			"api_lb_guard_vms:\n  - name: api-lb\n    ip: \"10.0.3.1\"\n    hubsync_canary: true\n",
		"interdc_nodes.yaml": "ctrl-01:\n  ip: \"10.0.3.2\"\n  agent: false\n",
	} {
		if err := os.WriteFile(filepath.Join(varsDir, k), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	binBytes := []byte("steady-bin")
	dialer := newFakeDialer()
	for _, ip := range []string{"10.0.3.1", "10.0.3.2"} {
		fc := newFakeConn()
		installCanaryVerifyHook(fc, "active\n", "200\n", `msg="hostconfig: cycle done" errors=0`)
		dialer.conns[ip] = fc
	}

	cs := newClientsetWithSecret()
	reg := prometheus.NewRegistry()
	cfg := testConfig(t, cs, dialer, binBytes)
	cfg.VarsDir = varsDir
	cfg.CanaryMode = envx.ModeOn
	cfg.SleepFn = func(context.Context, time.Duration) error { return nil }
	s, err := New(cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s)
	s.Cycle(context.Background())

	// Delete guard secret while NO binary/vars drift exists (!driftPending).
	if err := cs.CoreV1().Secrets(s.cfg.SecretNamespace).Delete(context.Background(), s.cfg.SecretName, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	s.Cycle(context.Background())

	cycles := gatherVec(t, reg, "node_host_agent_hubsync_cycles_total")
	if cycles[labelKey("target", "ctrl-01", "result", "ok")] != 2 {
		t.Fatalf("steady-state skipped canary blocked tail converge: %v", cycles)
	}
}

func TestCanaryPreSyncDialFailureWithDriftHaltsTailWithoutBreaker(t *testing.T) {
	varsDir := makeCanaryVarsDir(t, false)
	cs := newClientsetWithSecret()
	binV1 := []byte("good-v1")
	dialer := newFakeDialer()
	for _, ip := range []string{"10.0.1.1", "10.0.1.2", "10.0.1.3"} {
		fc := newFakeConn()
		installCanaryVerifyHook(fc, "active\n", "200\n", `msg="hostconfig: cycle done" errors=0`)
		dialer.conns[ip] = fc
	}
	cfg := testConfig(t, cs, dialer, binV1)
	cfg.VarsDir = varsDir
	cfg.CanaryMode = envx.ModeOn
	cfg.SleepFn = func(context.Context, time.Duration) error { return nil }
	reg := prometheus.NewRegistry()
	s, err := New(cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s)
	s.Cycle(context.Background())

	binV2 := []byte("bad-or-new-v2")
	if err := os.WriteFile(s.cfg.LocalBinary, binV2, 0o755); err != nil {
		t.Fatal(err)
	}
	dialer.err = map[string]error{"10.0.1.1": errors.New("ssh dial timeout")}
	s.Cycle(context.Background())

	// Tail targets 10.0.1.2 and 10.0.1.3 MUST still run binV1 (never updated with v2!).
	for _, ip := range []string{"10.0.1.2", "10.0.1.3"} {
		cur, _ := dialer.conns[ip].fileContent("/usr/local/bin/node-host-agent")
		if string(cur) != "good-v1" {
			t.Fatalf("target %s received %q despite Canary-1 pre-sync dial timeout", ip, string(cur))
		}
	}
	halted := gatherVec(t, reg, "node_host_agent_hubsync_rollout_halted")
	if halted[labelKey("sha256", sha256Hex(binV2))] != 0 {
		t.Fatalf("pre-sync dial timeout tripped rollout_halted: %v", halted)
	}
}

func TestCanaryInterDCTailSoaksOnBinaryUpdate(t *testing.T) {
	varsDir := t.TempDir()
	for k, v := range map[string]string{
		"defaults.yaml": "interdc_ssh_default_user: root\n",
		"cluster.yaml": "node_exporter_extra_hosts: []\n" +
			"api_lb_guard_vms:\n  - name: api-lb\n    ip: \"10.0.3.1\"\n    hubsync_canary: true\n",
		"interdc_nodes.yaml": "ctrl-01:\n  ip: \"10.0.3.2\"\n  agent: false\n",
	} {
		if err := os.WriteFile(filepath.Join(varsDir, k), []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	binV1 := []byte("v1-bin")
	dialer := newFakeDialer()
	for _, ip := range []string{"10.0.3.1", "10.0.3.2"} {
		fc := newFakeConn()
		installCanaryVerifyHook(fc, "active\n", "200\n", `{"msg":"hostconfig: cycle done","errors":0}`)
		dialer.conns[ip] = fc
	}
	cs := newClientsetWithSecret()
	cfg := testConfig(t, cs, dialer, binV1)
	cfg.VarsDir = varsDir
	cfg.CanaryMode = envx.ModeOn
	var soaks int
	cfg.SleepFn = func(context.Context, time.Duration) error {
		soaks++
		return nil
	}
	s, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s)
	s.Cycle(context.Background())

	// Upgrade binary only (varsFP unchanged) -> api-lb soaks once, then first InterDC target (ctrl-01) must ALSO soak!
	soaks = 0
	if err := os.WriteFile(s.cfg.LocalBinary, []byte("v2-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	s.Cycle(context.Background())
	if soaks != 2 {
		t.Fatalf("soaks=%d want 2 (1 non-InterDC Canary-1 + 1 InterDC tail ctrl-01 on binary update)", soaks)
	}
}

func TestCanaryContextCancelOrLeaseLossAbortsWithoutTrippingBreaker(t *testing.T) {
	for _, tc := range []struct {
		name      string
		cancelCtx bool
		dropLease bool
	}{
		{name: "context_canceled_during_soak", cancelCtx: true},
		{name: "lease_lapsed_during_soak", dropLease: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			varsDir := makeCanaryVarsDir(t, false)
			binBytes := []byte("v2-bin")
			sum := sha256Hex(binBytes)
			dialer := newFakeDialer()
			for _, ip := range []string{"10.0.1.1", "10.0.1.2"} {
				fc := newFakeConn()
				fc.seedFile("/usr/local/bin/node-host-agent", []byte("v1-bin"))
				installCanaryVerifyHook(fc, "active\n", "200\n", `{"msg":"hostconfig: cycle done","errors":0}`)
				dialer.conns[ip] = fc
			}
			cs := newClientsetWithSecret()
			reg := prometheus.NewRegistry()
			cfg := testConfig(t, cs, dialer, binBytes)
			cfg.VarsDir = varsDir
			cfg.CanaryMode = envx.ModeOn

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var s *Syncer
			cfg.SleepFn = func(sctx context.Context, _ time.Duration) error {
				if tc.cancelCtx {
					cancel()
					return sctx.Err()
				}
				if tc.dropLease {
					s.mu.Lock()
					s.held = false
					s.leaseExpiresAt = time.Time{}
					s.mu.Unlock()
				}
				return nil
			}
			var err error
			s, err = New(cfg, reg)
			if err != nil {
				t.Fatal(err)
			}
			holdLease(s)
			s.Cycle(ctx)

			halted := gatherVec(t, reg, "node_host_agent_hubsync_rollout_halted")
			if halted[labelKey("sha256", sum)] != 0 {
				t.Fatalf("rollout_halted=%v want 0 on %s", halted, tc.name)
			}
			cycles := gatherVec(t, reg, "node_host_agent_hubsync_cycles_total")
			if cycles[labelKey("target", "all", "result", "rollout_halted")] != 0 {
				t.Fatalf("all/rollout_halted incremented on %s: %v", tc.name, cycles)
			}
			leaseObj, err := cs.CoordinationV1().Leases("node-ops").Get(context.Background(), "node-host-agent-hubsync", metav1.GetOptions{})
			if err == nil && leaseObj.Annotations[breakerAnnotationKey] != "" {
				t.Fatalf("Lease mutated with breaker annotation on %s: %v", tc.name, leaseObj.Annotations)
			}
		})
	}
}

func TestCanaryNonRestartedVarsSyncCapturesPreSyncEpoch(t *testing.T) {
	varsDir := makeCanaryVarsDir(t, false)
	binBytes := []byte("steady-bin")
	dialer := newFakeDialer()
	var seenJournalCmd atomic.Value

	fc1 := newFakeConn()
	// Pre-seed binary + unit so only vars update happens without service restart.
	u, err := systemdUnit(Target{Name: "node-a"}, "/usr/local/bin/node-host-agent", "/etc/node-host-agent/vars", "/etc/node-host-agent/nebula-certs")
	if err != nil {
		t.Fatal(err)
	}
	fc1.seedFile("/usr/local/bin/node-host-agent", binBytes)
	fc1.seedFile("/etc/systemd/system/node-host-agent.service", []byte(u))
	fc1.runHook = func(cmd string) (string, error) {
		switch {
		case strings.TrimSpace(cmd) == "date -u +%s":
			return "1733400123\n", nil
		case strings.Contains(cmd, "systemctl is-active"):
			return "active\n", nil
		case strings.Contains(cmd, "/readyz"):
			return "200\n", nil
		case strings.Contains(cmd, "journalctl"):
			seenJournalCmd.Store(cmd)
			return `{"msg":"hostconfig: cycle done","errors":0}`, nil
		default:
			fc1.mu.Unlock()
			defer fc1.mu.Lock()
			saved := fc1.runHook
			fc1.runHook = nil
			out, err := fc1.Run(context.Background(), cmd)
			fc1.runHook = saved
			return out, err
		}
	}
	dialer.conns["10.0.1.1"] = fc1
	for _, ip := range []string{"10.0.1.2", "10.0.1.3"} {
		fc := newFakeConn()
		installCanaryVerifyHook(fc, "active\n", "200\n", `{"msg":"hostconfig: cycle done","errors":0}`)
		dialer.conns[ip] = fc
	}

	cs := newClientsetWithSecret()
	cfg := testConfig(t, cs, dialer, binBytes)
	cfg.VarsDir = varsDir
	cfg.CanaryMode = envx.ModeOn
	cfg.SleepFn = func(context.Context, time.Duration) error { return nil }
	s, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s)
	s.Cycle(context.Background())

	jCmd, _ := seenJournalCmd.Load().(string)
	if !strings.Contains(jCmd, "--since") || !strings.Contains(jCmd, "@1733400123") {
		t.Fatalf("expected journal probe to scope with --since '@1733400123', got cmd: %q", jCmd)
	}
}

func TestSyncAtomicPrevBackupAndRollbackMarker(t *testing.T) {
	varsDir := makeCanaryVarsDir(t, false)
	binV2 := []byte("new-bin-v2")
	fc := newFakeConn()
	fc.seedFile("/usr/local/bin/node-host-agent", []byte("old-healthy-v1"))
	installCanaryVerifyHook(fc, "active\n", "200\n", `msg="hostconfig: cycle done" errors=0`)
	dialer := newFakeDialer()
	dialer.conns["10.0.1.1"] = fc

	cfg := testConfig(t, newClientsetWithSecret(), dialer, binV2)
	cfg.VarsDir = varsDir
	cfg.RollbackMode = envx.ModeOn
	s, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.syncTarget(context.Background(), Target{Name: "node-a", IP: "10.0.1.1"}, nil, nil, ""); err != nil {
		t.Fatalf("syncTarget: %v", err)
	}
	prev, ok := fc.fileContent("/usr/local/bin/node-host-agent.prev")
	if !ok || string(prev) != "old-healthy-v1" {
		t.Fatalf(".prev=%q ok=%v want old-healthy-v1", string(prev), ok)
	}
	marker, ok := fc.fileContent("/usr/local/bin/node-host-agent.rollback-armed")
	if !ok || strings.TrimSpace(string(marker)) == "" {
		t.Fatalf(".rollback-armed marker missing or empty: ok=%v data=%q", ok, string(marker))
	}
	ops := strings.Join(fc.opsLog(), "\n")
	if !strings.Contains(ops, "mv -f") || !strings.Contains(ops, ".prev") || !strings.Contains(ops, ".tmp.$$") {
		t.Fatalf("expected atomic .prev.tmp.$$ backup script in ops:\n%s", ops)
	}
}

// R2-NHA-01: when varsFPChanged == true (e.g., InterDC nebula cert change)
// and Canary-1 (api-lb) has zero drift, Canary-1 must NOT run unbounded
// journal verification or trip the persistent rollout breaker even if
// Canary-1 has >=3 historical ERROR lines in its invocation journal; only
// targets that actually mutated/restarted soak (with bounded --since).
func TestCanaryZeroDriftVarsFPChangedSkipsUnboundedVerifyAndBreaker(t *testing.T) {
	t.Run("interdc_cert_change_skips_zero_drift_apilb_canary_and_soaks_interdc_tail", func(t *testing.T) {
		varsDir := t.TempDir()
		certsDir := t.TempDir()
		for k, v := range map[string]string{
			"defaults.yaml": "interdc_ssh_default_user: root\n",
			"cluster.yaml": "node_exporter_extra_hosts: []\n" +
				"api_lb_guard_vms:\n  - name: api-lb\n    ip: \"10.0.3.1\"\n    hubsync_canary: true\n",
			"interdc_nodes.yaml": "ctrl-01:\n  ip: \"10.0.3.2\"\n  agent: false\n",
		} {
			if err := os.WriteFile(filepath.Join(varsDir, k), []byte(v), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(certsDir, "nebula-ca.crt"), []byte("cert-v1"), 0o644); err != nil {
			t.Fatal(err)
		}

		binBytes := []byte("steady-bin")
		dialer := newFakeDialer()
		var apiLBJournalCmds, ctrlJournalCmds []string
		var apiLBJournalCalls atomic.Int32

		fcAPILB := newFakeConn()
		fcAPILB.runHook = func(cmd string) (string, error) {
			switch {
			case strings.TrimSpace(cmd) == "date -u +%s":
				return "1733400100\n", nil
			case strings.Contains(cmd, "systemctl is-active"):
				return "active\n", nil
			case strings.Contains(cmd, "/readyz"):
				return "200\n", nil
			case strings.Contains(cmd, "journalctl"):
				apiLBJournalCalls.Add(1)
				apiLBJournalCmds = append(apiLBJournalCmds, cmd)
				if !strings.Contains(cmd, "--since") {
					// Simulate >=3 historical ERROR lines in multi-day invocation journal.
					return strings.Join([]string{
						`level=ERROR msg="historical error 1"`,
						`level=ERROR msg="historical error 2"`,
						`level=ERROR msg="historical error 3"`,
					}, "\n"), nil
				}
				return `{"msg":"hostconfig: cycle done","errors":0}`, nil
			default:
				fcAPILB.mu.Unlock()
				defer fcAPILB.mu.Lock()
				saved := fcAPILB.runHook
				fcAPILB.runHook = nil
				out, err := fcAPILB.Run(context.Background(), cmd)
				fcAPILB.runHook = saved
				return out, err
			}
		}
		dialer.conns["10.0.3.1"] = fcAPILB

		fcCtrl := newFakeConn()
		fcCtrl.runHook = func(cmd string) (string, error) {
			switch {
			case strings.TrimSpace(cmd) == "date -u +%s":
				return "1733400200\n", nil
			case strings.Contains(cmd, "systemctl is-active"):
				return "active\n", nil
			case strings.Contains(cmd, "/readyz"):
				return "200\n", nil
			case strings.Contains(cmd, "journalctl"):
				ctrlJournalCmds = append(ctrlJournalCmds, cmd)
				return `{"msg":"hostconfig: cycle done","errors":0}`, nil
			default:
				fcCtrl.mu.Unlock()
				defer fcCtrl.mu.Lock()
				saved := fcCtrl.runHook
				fcCtrl.runHook = nil
				out, err := fcCtrl.Run(context.Background(), cmd)
				fcCtrl.runHook = saved
				return out, err
			}
		}
		dialer.conns["10.0.3.2"] = fcCtrl

		cs := newClientsetWithSecret()
		reg := prometheus.NewRegistry()
		cfg := testConfig(t, cs, dialer, binBytes)
		cfg.VarsDir = varsDir
		cfg.NebulaCertsDir = certsDir
		cfg.CanaryMode = envx.ModeOn
		var soaks atomic.Int32
		cfg.SleepFn = func(context.Context, time.Duration) error {
			soaks.Add(1)
			return nil
		}
		s, err := New(cfg, reg)
		if err != nil {
			t.Fatal(err)
		}
		holdLease(s)

		// Cycle 1: baseline convergence so lastVarsFP is recorded.
		s.Cycle(context.Background())
		soaks.Store(0)
		apiLBJournalCalls.Store(0)
		fcAPILB.mu.Lock()
		apiLBJournalCmds = nil
		fcAPILB.mu.Unlock()
		fcCtrl.mu.Lock()
		ctrlJournalCmds = nil
		fcCtrl.mu.Unlock()
		dialer.mu.Lock()
		dialer.dialSeq = nil
		dialer.mu.Unlock()

		// Rotate Nebula cert in certsDir -> varsFPChanged == true, while api-lb has ZERO drift.
		if err := os.WriteFile(filepath.Join(certsDir, "nebula-ca.crt"), []byte("cert-v2"), 0o644); err != nil {
			t.Fatal(err)
		}
		s.Cycle(context.Background())

		if apiLBJournalCalls.Load() != 0 {
			t.Fatalf("zero-drift Canary-1 ran journal probe unexpectedly: %v", apiLBJournalCmds)
		}
		if got := soaks.Load(); got != 1 {
			t.Fatalf("soaks=%d want 1 (only mutated InterDC tail ctrl-01)", got)
		}
		wantDials := []string{"10.0.3.1", "10.0.3.2", "10.0.3.2"}
		if got := dialer.dials(); !slices.Equal(got, wantDials) {
			t.Fatalf("dials=%v want %v", got, wantDials)
		}
		if len(ctrlJournalCmds) == 0 || !strings.Contains(ctrlJournalCmds[len(ctrlJournalCmds)-1], "@1733400200") {
			t.Fatalf("ctrl-01 journal probe missing --since '@1733400200': %v", ctrlJournalCmds)
		}
		halted := gatherVec(t, reg, "node_host_agent_hubsync_rollout_halted")
		if halted[labelKey("sha256", sha256Hex(binBytes))] != 0 {
			t.Fatalf("rollout breaker falsely tripped: %v", halted)
		}
		leaseObj, err := cs.CoordinationV1().Leases("node-ops").Get(context.Background(), "node-host-agent-hubsync", metav1.GetOptions{})
		if err == nil && leaseObj.Annotations[breakerAnnotationKey] != "" {
			t.Fatalf("breaker annotation unexpectedly set: %v", leaseObj.Annotations)
		}
	})

	t.Run("varsFPChanged_with_all_targets_already_converged_skips_soak_and_breaker", func(t *testing.T) {
		varsDir := t.TempDir()
		certsDir := t.TempDir()
		for k, v := range map[string]string{
			"defaults.yaml": "interdc_ssh_default_user: root\n",
			"cluster.yaml": "node_exporter_extra_hosts: []\n" +
				"api_lb_guard_vms:\n  - name: api-lb\n    ip: \"10.0.3.1\"\n    hubsync_canary: true\n",
			"interdc_nodes.yaml": "ctrl-01:\n  ip: \"10.0.3.2\"\n  agent: false\n",
		} {
			if err := os.WriteFile(filepath.Join(varsDir, k), []byte(v), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(certsDir, "nebula-ca.crt"), []byte("cert-v1"), 0o644); err != nil {
			t.Fatal(err)
		}

		binBytes := []byte("steady-bin")
		dialer := newFakeDialer()
		var anyJournalCalls atomic.Int32
		var simulateHistoricalErrors atomic.Bool
		for _, ip := range []string{"10.0.3.1", "10.0.3.2"} {
			fc := newFakeConn()
			fc.runHook = func(cmd string) (string, error) {
				switch {
				case strings.Contains(cmd, "systemctl is-active"):
					return "active\n", nil
				case strings.Contains(cmd, "/readyz"):
					return "200\n", nil
				case strings.Contains(cmd, "journalctl"):
					anyJournalCalls.Add(1)
					if simulateHistoricalErrors.Load() {
						return "level=ERROR err=1\nlevel=ERROR err=2\nlevel=ERROR err=3\n", nil
					}
					return `{"msg":"hostconfig: cycle done","errors":0}`, nil
				default:
					fc.mu.Unlock()
					defer fc.mu.Lock()
					saved := fc.runHook
					fc.runHook = nil
					out, err := fc.Run(context.Background(), cmd)
					fc.runHook = saved
					return out, err
				}
			}
			dialer.conns[ip] = fc
		}

		cs := newClientsetWithSecret()
		reg := prometheus.NewRegistry()
		cfg := testConfig(t, cs, dialer, binBytes)
		cfg.VarsDir = varsDir
		cfg.NebulaCertsDir = certsDir
		cfg.CanaryMode = envx.ModeOn
		var soaks atomic.Int32
		cfg.SleepFn = func(context.Context, time.Duration) error {
			soaks.Add(1)
			return nil
		}
		s, err := New(cfg, reg)
		if err != nil {
			t.Fatal(err)
		}
		holdLease(s)
		// Cycle 1: clean baseline convergence.
		s.Cycle(context.Background())

		// Pre-seed cert-v2 onto ctrl-01 and update local certsDir too -> varsFPChanged == true, zero target drift.
		if err := os.WriteFile(filepath.Join(certsDir, "nebula-ca.crt"), []byte("cert-v2"), 0o644); err != nil {
			t.Fatal(err)
		}
		dialer.conns["10.0.3.2"].seedFile("/etc/node-host-agent/nebula-certs/nebula-ca.crt", []byte("cert-v2"))
		simulateHistoricalErrors.Store(true)
		soaks.Store(0)
		anyJournalCalls.Store(0)

		s.Cycle(context.Background())
		if soaks.Load() != 0 {
			t.Fatalf("zero-drift cycle ran %d soaks, want 0", soaks.Load())
		}
		if anyJournalCalls.Load() != 0 {
			t.Fatalf("zero-drift cycle ran %d journal probes, want 0", anyJournalCalls.Load())
		}
		halted := gatherVec(t, reg, "node_host_agent_hubsync_rollout_halted")
		if halted[labelKey("sha256", sha256Hex(binBytes))] != 0 {
			t.Fatalf("rollout breaker falsely tripped: %v", halted)
		}
	})
}

// R2-NHA-01 (b): verifyTargetOnConn on !restarted MUST never execute
// journalctl without --since, even when preSyncEpoch is empty and even if
// remote date -u +%s fails/returns empty.
func TestVerifyTargetOnConnNonRestartedAlwaysBoundsJournalSince(t *testing.T) {
	runScriptArgs := func(t *testing.T, script string) string {
		t.Helper()
		dir := t.TempDir()
		binDir := filepath.Join(dir, "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		argsFile := filepath.Join(dir, "journalctl.args")
		systemctl := "#!/bin/sh\necho 'inv-steady-123'\n"
		journalctl := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$*\" > %q\nprintf '{\"msg\":\"hostconfig: cycle done\",\"errors\":0}\\n'\n", argsFile)
		if err := os.WriteFile(filepath.Join(binDir, "systemctl"), []byte(systemctl), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(binDir, "journalctl"), []byte(journalctl), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), "/bin/sh", "-c", strings.TrimPrefix(script, "sh -c "))
		// Strip outer single quotes if invoked via sh -c '...'.
		if strings.HasPrefix(script, "sh -c ") {
			if inner, ok := unshqShell(strings.TrimPrefix(script, "sh -c ")); ok {
				cmd = exec.CommandContext(t.Context(), "/bin/sh", "-c", inner)
			}
		}
		cmd.Env = []string{"PATH=" + binDir + ":" + os.Getenv("PATH")}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("journal probe script failed: %v\n%s", err, string(out))
		}
		args, _ := os.ReadFile(argsFile)
		return strings.TrimSpace(string(args))
	}

	for _, tc := range []struct {
		name         string
		preSyncEpoch string
		dateOut      string
		dateErr      error
		wantSinceSub string
	}{
		{
			name:         "uses_preSyncEpoch_when_provided",
			preSyncEpoch: "1733400111",
			wantSinceSub: "--since @1733400111",
		},
		{
			name:         "captures_remote_epoch_when_preSyncEpoch_empty",
			preSyncEpoch: "",
			dateOut:      "1733400555\n",
			wantSinceSub: "--since @1733400555",
		},
		{
			name:         "falls_back_to_2_minutes_ago_when_date_unavailable",
			preSyncEpoch: "",
			dateErr:      errors.New("date failed"),
			wantSinceSub: "--since 2 minutes ago",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fc := newFakeConn()
			var jCmd string
			fc.runHook = func(cmd string) (string, error) {
				switch {
				case strings.TrimSpace(cmd) == "date -u +%s":
					return tc.dateOut, tc.dateErr
				case strings.Contains(cmd, "systemctl is-active"):
					return "active\n", nil
				case strings.Contains(cmd, "NRestarts"):
					return "nrestarts=0\ninv=inv-steady-123\nexe=/usr/local/bin/node-host-agent\n", nil
				case strings.Contains(cmd, "/readyz"):
					return "200\n", nil
				case strings.Contains(cmd, "journalctl"):
					jCmd = cmd
					return `{"msg":"hostconfig: cycle done","errors":0}`, nil
				default:
					return "", nil
				}
			}

			err := verifyTargetOnConn(context.Background(), fc, "node-host-agent.service", true, true, canaryVerifyExpect{
				restarted:    false,
				preSyncEpoch: tc.preSyncEpoch,
			})
			if err != nil {
				t.Fatalf("verifyTargetOnConn failed: %v", err)
			}
			if !strings.Contains(jCmd, "--since") {
				t.Fatalf("journal command missing --since: %q", jCmd)
			}
			args := runScriptArgs(t, jCmd)
			if !strings.Contains(args, tc.wantSinceSub) {
				t.Fatalf("executed journalctl args=%q want %q", args, tc.wantSinceSub)
			}
		})
	}
}

// R2-NHA-03: non-restarted vars/certs soak retries polling when
// "hostconfig: cycle done" is not yet present on the first probe (two 15s
// polling loops + converge > 45s) and succeeds cleanly when it arrives on a
// subsequent poll, while remaining bounded and fast in unit tests.
func TestCanaryNonRestartedJournalGraceRetrySucceedsAndBoundsFailure(t *testing.T) {
	t.Run("succeeds_when_hostconfig_cycle_done_appears_on_retry_poll", func(t *testing.T) {
		varsDir := makeCanaryVarsDir(t, false)
		binBytes := []byte("steady-bin")
		u, err := systemdUnit(Target{Name: "node-a"}, "/usr/local/bin/node-host-agent", "/etc/node-host-agent/vars", "/etc/node-host-agent/nebula-certs")
		if err != nil {
			t.Fatal(err)
		}

		dialer := newFakeDialer()
		fc1 := newFakeConn()
		fc1.seedFile("/usr/local/bin/node-host-agent", binBytes)
		fc1.seedFile("/etc/systemd/system/node-host-agent.service", []byte(u))
		var journalPolls atomic.Int32
		fc1.runHook = func(cmd string) (string, error) {
			switch {
			case strings.TrimSpace(cmd) == "date -u +%s":
				return "1733400900\n", nil
			case strings.Contains(cmd, "systemctl is-active"):
				return "active\n", nil
			case strings.Contains(cmd, "NRestarts"):
				return "nrestarts=0\ninv=inv-1\nexe=/usr/local/bin/node-host-agent\n", nil
			case strings.Contains(cmd, "/readyz"):
				return "200\n", nil
			case strings.Contains(cmd, "journalctl"):
				n := journalPolls.Add(1)
				if n < 3 {
					// First two probes: hostconfig still mid-cycle, 1 benign error < 3.
					return `level=INFO msg="hostconfig: vars/certs changed — converging"`, nil
				}
				return `{"msg":"hostconfig: cycle done","errors":0}`, nil
			default:
				fc1.mu.Unlock()
				defer fc1.mu.Lock()
				saved := fc1.runHook
				fc1.runHook = nil
				out, err := fc1.Run(context.Background(), cmd)
				fc1.runHook = saved
				return out, err
			}
		}
		dialer.conns["10.0.1.1"] = fc1
		for _, ip := range []string{"10.0.1.2", "10.0.1.3"} {
			fc := newFakeConn()
			installCanaryVerifyHook(fc, "active\n", "200\n", `{"msg":"hostconfig: cycle done","errors":0}`)
			dialer.conns[ip] = fc
		}

		cs := newClientsetWithSecret()
		reg := prometheus.NewRegistry()
		cfg := testConfig(t, cs, dialer, binBytes)
		cfg.VarsDir = varsDir
		cfg.CanaryMode = envx.ModeOn
		cfg.CanarySoak = 45 * time.Second
		var sleeps []time.Duration
		cfg.SleepFn = func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			return nil
		}
		s, err := New(cfg, reg)
		if err != nil {
			t.Fatal(err)
		}
		holdLease(s)
		s.Cycle(context.Background())

		if got := journalPolls.Load(); got != 3 {
			t.Fatalf("journalPolls=%d want 3 (initial + 2 retries)", got)
		}
		wantSleeps := []time.Duration{45 * time.Second, 5 * time.Second, 5 * time.Second}
		if !slices.Equal(sleeps, wantSleeps) {
			t.Fatalf("sleeps=%v want %v", sleeps, wantSleeps)
		}
		wantDials := []string{"10.0.1.1", "10.0.1.1", "10.0.1.2", "10.0.1.3"}
		if got := dialer.dials(); !slices.Equal(got, wantDials) {
			t.Fatalf("dials=%v want %v", got, wantDials)
		}
		halted := gatherVec(t, reg, "node_host_agent_hubsync_rollout_halted")
		if halted[labelKey("sha256", sha256Hex(binBytes))] != 0 {
			t.Fatalf("unexpected rollout halt: %v", halted)
		}
	})

	t.Run("fails_after_bounded_grace_when_cycle_done_never_arrives_and_scales_tiny_soak", func(t *testing.T) {
		varsDir := makeCanaryVarsDir(t, false)
		binBytes := []byte("steady-bin")
		u, err := systemdUnit(Target{Name: "node-a"}, "/usr/local/bin/node-host-agent", "/etc/node-host-agent/vars", "/etc/node-host-agent/nebula-certs")
		if err != nil {
			t.Fatal(err)
		}

		dialer := newFakeDialer()
		fc1 := newFakeConn()
		fc1.seedFile("/usr/local/bin/node-host-agent", binBytes)
		fc1.seedFile("/etc/systemd/system/node-host-agent.service", []byte(u))
		var journalPolls atomic.Int32
		fc1.runHook = func(cmd string) (string, error) {
			switch {
			case strings.TrimSpace(cmd) == "date -u +%s":
				return "1733400901\n", nil
			case strings.Contains(cmd, "systemctl is-active"):
				return "active\n", nil
			case strings.Contains(cmd, "NRestarts"):
				return "nrestarts=0\ninv=inv-1\nexe=/usr/local/bin/node-host-agent\n", nil
			case strings.Contains(cmd, "/readyz"):
				return "200\n", nil
			case strings.Contains(cmd, "journalctl"):
				journalPolls.Add(1)
				return "", nil // never completes hostconfig cycle
			default:
				fc1.mu.Unlock()
				defer fc1.mu.Lock()
				saved := fc1.runHook
				fc1.runHook = nil
				out, err := fc1.Run(context.Background(), cmd)
				fc1.runHook = saved
				return out, err
			}
		}
		dialer.conns["10.0.1.1"] = fc1

		cs := newClientsetWithSecret()
		reg := prometheus.NewRegistry()
		cfg := testConfig(t, cs, dialer, binBytes)
		cfg.VarsDir = varsDir
		cfg.CanaryMode = envx.ModeOn
		// Real SleepFn (nil -> sleepWithContext) with tiny CanarySoak must remain millisecond-fast!
		cfg.CanarySoak = 15 * time.Millisecond
		start := time.Now()
		s, err := New(cfg, reg)
		if err != nil {
			t.Fatal(err)
		}
		holdLease(s)
		s.Cycle(context.Background())
		elapsed := time.Since(start)

		if elapsed > 2*time.Second {
			t.Fatalf("tiny-CanarySoak verification took %v (expected millisecond-fast scaled grace)", elapsed)
		}
		if got := journalPolls.Load(); got < 2 {
			t.Fatalf("expected bounded retry polls, got %d", got)
		}
		halted := gatherVec(t, reg, "node_host_agent_hubsync_rollout_halted")
		if halted[labelKey("sha256", sha256Hex(binBytes))] != 1 {
			t.Fatalf("expected rollout_halted=1 when hostconfig cycle never completes, got %v", halted)
		}
	})

	t.Run("does_not_retry_on_fatal_or_error_loop", func(t *testing.T) {
		fc := newFakeConn()
		var journalPolls atomic.Int32
		fc.runHook = func(cmd string) (string, error) {
			switch {
			case strings.Contains(cmd, "systemctl is-active"):
				return "active\n", nil
			case strings.Contains(cmd, "NRestarts"):
				return "nrestarts=0\ninv=inv-1\nexe=/usr/local/bin/node-host-agent\n", nil
			case strings.Contains(cmd, "/readyz"):
				return "200\n", nil
			case strings.Contains(cmd, "journalctl"):
				journalPolls.Add(1)
				return "level=ERROR e1\nlevel=ERROR e2\nlevel=ERROR e3\n", nil
			default:
				return "", nil
			}
		}
		err := verifyTargetOnConn(context.Background(), fc, "node-host-agent.service", true, true, canaryVerifyExpect{
			restarted:    false,
			preSyncEpoch: "1733400902",
			journalGrace: 30 * time.Second,
			journalPoll:  5 * time.Second,
			sleepFn:      func(context.Context, time.Duration) error { return nil },
		})
		if err == nil || !strings.Contains(err.Error(), "fatal error loop") {
			t.Fatalf("err=%v want fatal error loop", err)
		}
		if got := journalPolls.Load(); got != 1 {
			t.Fatalf("journalPolls=%d want 1 (must not retry when errorLines >= 3)", got)
		}
	})
}

func TestCanaryVarsOnlyBreakerClearedWhenVarsChange(t *testing.T) {
	varsDir := makeCanaryVarsDir(t, false)
	binBytes := []byte("steady-bin")
	localSum := sha256Hex(binBytes)

	// Pre-seed all targets with the exact same binary so only vars/ drifts.
	d1 := newFakeDialer()
	fc1 := newFakeConn()
	fc1.seedFile("/usr/local/bin/node-host-agent", binBytes)
	installCanaryVerifyHook(fc1, "active\n", "503", `{"level":"INFO","msg":"hostconfig: cycle done","errors":0}`)
	d1.conns["10.0.1.1"] = fc1

	cs := newClientsetWithSecret()
	reg1 := prometheus.NewRegistry()
	cfg1 := testConfig(t, cs, d1, binBytes)
	cfg1.VarsDir = varsDir
	cfg1.CanaryMode = envx.ModeOn
	cfg1.BuildEpoch = 100
	cfg1.SleepFn = func(context.Context, time.Duration) error { return nil }
	s1, err := New(cfg1, reg1)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s1)
	s1.Cycle(context.Background())

	badVarsFP := localVarsFingerprint(varsDir, "")
	leaseObj, err := cs.CoordinationV1().Leases("node-ops").Get(context.Background(), "node-host-agent-hubsync", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if leaseObj.Annotations[breakerAnnotationKey] != localSum {
		t.Fatalf("breaker sha=%q want %q", leaseObj.Annotations[breakerAnnotationKey], localSum)
	}
	if leaseObj.Annotations[breakerVarsFPAnnotationKey] != badVarsFP {
		t.Fatalf("breaker varsFP=%q want %q", leaseObj.Annotations[breakerVarsFPAnnotationKey], badVarsFP)
	}
	if leaseObj.Annotations[breakerHaltedSetAnnotationKey] != "" {
		t.Fatalf("vars-only trip must not pin binary sha in halted-shas: %v", leaseObj.Annotations[breakerHaltedSetAnnotationKey])
	}
	halted1 := gatherVec(t, reg1, "node_host_agent_hubsync_rollout_halted")
	if halted1[labelKey("sha256", localSum)] != 1 {
		t.Fatalf("rollout_halted=%v want 1", halted1)
	}

	// Next cycle with unchanged vars stays halted (0 dials).
	dSame := newFakeDialer()
	cfgSame := testConfig(t, cs, dSame, binBytes)
	cfgSame.VarsDir = varsDir
	cfgSame.CanaryMode = envx.ModeOn
	cfgSame.BuildEpoch = 100
	cfgSame.SleepFn = func(context.Context, time.Duration) error { return nil }
	sSame, err := New(cfgSame, nil)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(sSame)
	sSame.Cycle(context.Background())
	if len(dSame.dials()) != 0 {
		t.Fatalf("unchanged vars should remain halted, got dials=%v", dSame.dials())
	}

	// Operator fixes/reverts vars/ (SAME binary localSum + BuildEpoch) -> auto-clears breaker!
	if err := os.WriteFile(filepath.Join(varsDir, "defaults.yaml"), []byte("interdc_ssh_default_user: root\n# fixed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dFixed := newFakeDialer()
	for _, ip := range []string{"10.0.1.1", "10.0.1.2", "10.0.1.3"} {
		fc := newFakeConn()
		fc.seedFile("/usr/local/bin/node-host-agent", binBytes)
		installCanaryVerifyHook(fc, "active\n", "200", `{"level":"INFO","msg":"hostconfig: cycle done","logger":"hostconfig","errors":0}`)
		dFixed.conns[ip] = fc
	}
	regFixed := prometheus.NewRegistry()
	cfgFixed := testConfig(t, cs, dFixed, binBytes)
	cfgFixed.VarsDir = varsDir
	cfgFixed.CanaryMode = envx.ModeOn
	cfgFixed.BuildEpoch = 100
	cfgFixed.SleepFn = func(context.Context, time.Duration) error { return nil }
	sFixed, err := New(cfgFixed, regFixed)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(sFixed)
	sFixed.Cycle(context.Background())

	if len(dFixed.dials()) != 4 {
		t.Fatalf("fixed vars should auto-clear breaker and converge all targets (4 dials), got %v", dFixed.dials())
	}
	leaseObj, err = cs.CoordinationV1().Leases("node-ops").Get(context.Background(), "node-host-agent-hubsync", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if leaseObj.Annotations[breakerAnnotationKey] != "" || leaseObj.Annotations[breakerVarsFPAnnotationKey] != "" {
		t.Fatalf("breaker annotations not cleared after vars fix: %v", leaseObj.Annotations)
	}
	haltedFixed := gatherVec(t, regFixed, "node_host_agent_hubsync_rollout_halted")
	if haltedFixed[labelKey("sha256", localSum)] != 0 {
		t.Fatalf("rollout_halted after vars fix=%v want 0", haltedFixed)
	}
}

func TestVerifyCanaryJournalScopesErrorsToRollout(t *testing.T) {
	t.Run("unrelated_subsystem_ERROR_lines_do_not_trip_breaker", func(t *testing.T) {
		journal := strings.Join([]string{
			`{"time":"2026-12-08T10:00:01Z","level":"ERROR","msg":"ping timeout","logger":"nethealth"}`,
			`{"time":"2026-12-08T10:00:02Z","level":"ERROR","msg":"backend stale","logger":"apiprober"}`,
			`time=2026-12-08T10:00:03Z level=ERROR logger=kinedb msg="vacuum err"`,
			`time=2026-12-08T10:00:04Z level=ERROR msg="controllerhygiene: etcd probe failed"`,
			`{"time":"2026-12-08T10:00:05Z","level":"INFO","msg":"hostconfig: cycle done","logger":"hostconfig","errors":0}`,
		}, "\n")
		if err := verifyCanaryJournal(journal, true); err != nil {
			t.Fatalf("unrelated subsystem ERROR lines tripped canary journal check: %v", err)
		}
	})

	t.Run("hostconfig_ERROR_loop_still_trips_breaker", func(t *testing.T) {
		journal := strings.Join([]string{
			`{"time":"2026-12-08T10:00:01Z","level":"ERROR","msg":"apply failed","logger":"hostconfig"}`,
			`{"time":"2026-12-08T10:00:02Z","level":"ERROR","msg":"nft failed","logger":"hostconfig"}`,
			`time=2026-12-08T10:00:03Z level=ERROR logger=hostconfig msg="systemd failed"`,
		}, "\n")
		err := verifyCanaryJournal(journal, true)
		if err == nil || !strings.Contains(err.Error(), "fatal error loop") {
			t.Fatalf("expected hostconfig ERROR loop to fail, got: %v", err)
		}
	})
}

func TestVarsOnlyBreakerClearsOnRollbackWhenVarsChange(t *testing.T) {
	varsDir := makeCanaryVarsDir(t, true)
	cs := newClientsetWithSecret()
	// Trip vars-only breaker with SHA-A (epoch=100) and varsFP-v1 (binary already matches target).
	binA := []byte("bin-a")
	dTrip := newFakeDialer()
	for _, ip := range []string{"10.0.1.1", "10.0.1.2", "10.0.1.3"} {
		fc := newFakeConn()
		fc.seedFile("/usr/local/bin/node-host-agent", binA)
		installCanaryVerifyHook(fc, "active\n", "503", `{"level":"INFO","msg":"hostconfig: cycle done","logger":"hostconfig","errors":0}`)
		dTrip.conns[ip] = fc
	}
	cfgTrip := testConfig(t, cs, dTrip, binA)
	cfgTrip.VarsDir = varsDir
	cfgTrip.CanaryMode = envx.ModeOn
	cfgTrip.BuildEpoch = 100
	cfgTrip.SleepFn = func(context.Context, time.Duration) error { return nil }
	sTrip, err := New(cfgTrip, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	holdLease(sTrip)
	sTrip.Cycle(context.Background())

	// Fix vars AND roll back to older SHA-PREV (epoch=90 < 100): vars-only
	// breaker must auto-clear instead of staying halted on build epoch check.
	if err := os.WriteFile(filepath.Join(varsDir, "defaults.yaml"), []byte("interdc_ssh_default_user: ubuntu\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	binPrev := []byte("bin-prev")
	dPrev := newFakeDialer()
	for _, ip := range []string{"10.0.1.1", "10.0.1.2", "10.0.1.3"} {
		fc := newFakeConn()
		fc.seedFile("/usr/local/bin/node-host-agent", []byte("old-bin"))
		installCanaryVerifyHook(fc, "active\n", "200", `{"level":"INFO","msg":"hostconfig: cycle done","logger":"hostconfig","errors":0}`)
		dPrev.conns[ip] = fc
	}
	cfgPrev := testConfig(t, cs, dPrev, binPrev)
	cfgPrev.VarsDir = varsDir
	cfgPrev.CanaryMode = envx.ModeOn
	cfgPrev.BuildEpoch = 90
	cfgPrev.SleepFn = func(context.Context, time.Duration) error { return nil }
	sPrev, err := New(cfgPrev, prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	holdLease(sPrev)
	sPrev.Cycle(context.Background())
	if len(dPrev.dials()) != 4 {
		t.Fatalf("vars-only breaker did not auto-clear on vars fix + rollback (epoch 90 < 100): dials=%v", dPrev.dials())
	}
}
