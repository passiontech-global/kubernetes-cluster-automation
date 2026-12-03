package hubsync

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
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
	cfg1.SleepFn = func(context.Context, time.Duration) error { return nil }
	s1, err := New(cfg1, nil)
	if err != nil {
		t.Fatal(err)
	}
	holdLease(s1)
	s1.Cycle(context.Background())

	// New Syncer with a FIXED binary (different localSum) unblocks automatically.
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

func TestSystemdUnitPrevRollbackGuard(t *testing.T) {
	u, err := systemdUnit(Target{Name: "ctrl-01"},
		"/usr/local/bin/node-host-agent",
		"/etc/node-host-agent/vars",
		"/etc/node-host-agent/nebula-certs")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"TimeoutStartSec=90s",
		"ExecStartPost=/bin/sh -c",
		"http://127.0.0.1:9117/readyz",
		"http://127.0.0.1:8091/readyz",
		`prev="${bin}.prev"`,
		"systemctl restart --no-block",
	} {
		if !strings.Contains(u, want) {
			t.Fatalf("rendered unit missing self-rollback fragment %q:\n%s", want, u)
		}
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
