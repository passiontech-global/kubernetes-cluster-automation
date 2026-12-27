// wave1_fixes_test.go — Wave 1 unit tests for ccm_lease_loss (P1 #11),
// konnectivity_heal (P1 #12), kmsv2_guard (P2), and audit_guard (P3).
package apiserver_test

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/apiserver"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestCCMLeaseLossMarkerWriteRollbackAndLedgerSnapshotRecovery(t *testing.T) {
	t.Run("rolls_back_drain_when_marker_write_fails", func(t *testing.T) {
		e := fixture(t)
		ledger := hoststate.NewHAProxyDrainLedger(t.TempDir())
		e.H.DrainLedger = ledger

		var mu sync.Mutex
		var cmds []string
		csv := "# pxname,svname,status,addr\n" +
			"api_local_back,ctl-01,UP,10.0.0.1:6443\n" +
			"api_local_back,ctl-02,UP,10.0.0.2:6443\n"
		e.H.Cfg.HAProxyDialFn = func(_ context.Context, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer func() { _ = c2.Close() }()
				line, err := bufio.NewReader(c2).ReadString('\n')
				if err != nil {
					return
				}
				cmd := strings.TrimSpace(line)
				mu.Lock()
				cmds = append(cmds, cmd)
				mu.Unlock()
				if cmd == "show stat" {
					_, _ = c2.Write([]byte(csv))
				}
			}()
			return c1, nil
		}
		e.H.Cfg.CCMLeaseLoss = cdeps.CCMLeaseLossConfig{
			Enabled:           true,
			Window:            30 * time.Minute,
			MaxFailures:       2,
			Mode:              "enforce",
			RecoverCycles:     1,
			SocketPath:        "/unused",
			BackendName:       "api_local_back",
			CompanionBackends: []string{"konnectivity_local_back"},
			ServerName:        "ctl-01",
			DrainLedger:       ledger,
		}
		e.H.Cfg.Hub.PeerAPI = "10.0.0.2:6443"

		// Make FileCCMLeaseDrained path a directory so WriteString fails (EISDIR).
		markerPath := filepath.Join(e.State, cdeps.FileCCMLeaseDrained)
		if err := os.MkdirAll(markerPath, 0o755); err != nil {
			t.Fatal(err)
		}

		e.Journal = "cloud-controller-manager: Failed to renew lease\n" +
			"cloud-controller-manager: Failed to renew lease\n"
		cdepstest.Check[*apiserver.CCMLeaseLossCheck](e.H, cdeps.CheckCCMLeaseLoss).Run(context.Background())

		mu.Lock()
		allCmds := strings.Join(cmds, "\n")
		mu.Unlock()
		if !strings.Contains(allCmds, "disable server api_local_back/ctl-01") ||
			!strings.Contains(allCmds, "enable server api_local_back/ctl-01") {
			t.Fatalf("expected rollback enable after marker write error, got cmds:\n%s", allCmds)
		}
		if snap := ledger.Snapshot(); len(snap) != 0 {
			t.Fatalf("DrainLedger leaked ownership after rollback: %+v", snap)
		}
	})

	t.Run("recovers_ledger_owned_server_when_marker_file_absent", func(t *testing.T) {
		e := fixture(t)
		ledger := hoststate.NewHAProxyDrainLedger(t.TempDir())
		e.H.DrainLedger = ledger
		if err := ledger.EnterFrom("api_local_back", "ctl-01", hoststate.HAProxyOwnerCCMLeaseLoss); err != nil {
			t.Fatal(err)
		}

		var mu sync.Mutex
		var cmds []string
		e.H.Cfg.HAProxyDialFn = func(_ context.Context, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer func() { _ = c2.Close() }()
				line, err := bufio.NewReader(c2).ReadString('\n')
				if err != nil {
					return
				}
				mu.Lock()
				cmds = append(cmds, strings.TrimSpace(line))
				mu.Unlock()
			}()
			return c1, nil
		}
		e.H.Cfg.CCMLeaseLoss = cdeps.CCMLeaseLossConfig{
			Enabled:           true,
			Window:            30 * time.Minute,
			MaxFailures:       2,
			Mode:              "enforce",
			RecoverCycles:     1,
			SocketPath:        "/unused",
			BackendName:       "api_local_back",
			CompanionBackends: []string{"konnectivity_local_back"},
			ServerName:        "ctl-01",
			DrainLedger:       ledger,
		}
		e.Journal = "clean\n"

		// Note: FileCCMLeaseDrained is absent on disk, but DrainLedger holds ownership!
		cdepstest.Check[*apiserver.CCMLeaseLossCheck](e.H, cdeps.CheckCCMLeaseLoss).Run(context.Background())

		mu.Lock()
		allCmds := strings.Join(cmds, "\n")
		mu.Unlock()
		if !strings.Contains(allCmds, "enable server api_local_back/ctl-01") {
			t.Fatalf("expected ledger-based recovery enable despite missing marker file, got:\n%s", allCmds)
		}
		if snap := ledger.Snapshot(); len(snap) != 0 {
			t.Fatalf("DrainLedger still holds ownership after recovery: %+v", snap)
		}
	})
}

func TestKonnectivityMetricsTimeoutWithStaleUDSKillsOnCycle3(t *testing.T) {
	e := fixture(t)
	runDir := t.TempDir()
	e.H.Cfg.K0sRunDir = runDir
	// Stale UDS inode exists on disk, while :8091/metrics fails every cycle.
	if err := os.MkdirAll(filepath.Join(runDir, "konnectivity-server"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runDir, "konnectivity-server", "konnectivity-server.sock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	e.H.Cfg.KCMMetricsFn = func(_ context.Context, url string) (string, error) {
		if url == "http://127.0.0.1:8091/metrics" {
			return "", errors.New("context deadline exceeded")
		}
		return "", errors.New("unexpected url")
	}
	e.H.Client = &http.Client{Transport: nodesTransport{readyWorkers: 1}}
	e.MkProc(t, 4242, "konnectivity-se",
		[]string{"/var/lib/k0s/bin/konnectivity-server", "--uds-name=x"}, 600)

	e.H.Cycle(context.Background())
	e.H.Cycle(context.Background())
	if len(e.Kills) != 0 {
		t.Fatalf("killed early before 3 consecutive metrics failures: %v", e.Kills)
	}
	e.H.Cycle(context.Background())
	if len(e.Kills) != 1 || e.Kills[0].PID != 4242 {
		t.Fatalf("expected kill after 3 consecutive :8091/metrics failures with live PID + stale UDS, got %v", e.Kills)
	}
}

func TestKMSv2Wave1P2UnconfiguredThrottleEmptyHostRootAndSPOFSocket(t *testing.T) {
	t.Run("unconfigured_does_not_poll_healthz_every_cycle", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.K0sRunDir = t.TempDir()
		e.H.Cfg.K0sConfigFile = filepath.Join(t.TempDir(), "absent-k0s.yaml")
		var polls atomic.Int32
		setupKMSHTTP(t, e, 2, func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/healthz/kms-provider-") {
				polls.Add(1)
			}
			w.WriteHeader(http.StatusNotFound)
		})

		runKMSCheck(e)
		e.Now = e.Now.Add(time.Minute)
		runKMSCheck(e)
		e.Now = e.Now.Add(time.Minute)
		runKMSCheck(e)
		if got := polls.Load(); got != 1 {
			t.Fatalf("unconfigured KMSv2 polled /healthz/kms-provider-0 %d times in 3m, want 1", got)
		}
		// Past 30m re-probe interval, probes again once.
		e.Now = e.Now.Add(31 * time.Minute)
		runKMSCheck(e)
		if got := polls.Load(); got != 2 {
			t.Fatalf("expected re-probe after 30m, got %d", got)
		}
	})

	t.Run("k0s_yaml_fallback_works_with_empty_HostRoot", func(t *testing.T) {
		e := fixture(t)
		dir := t.TempDir()
		e.H.Cfg.HostRoot = ""
		e.H.Cfg.K0sRunDir = filepath.Join(dir, "run")
		sockPath := filepath.Join(dir, "kms.sock")
		encPath := filepath.Join(dir, "enc.yaml")
		k0sPath := filepath.Join(dir, "k0s.yaml")
		testutil.WriteFile(t, encPath, "resources:\n- providers:\n  - kms:\n      name: p0\n      endpoint: unix://"+sockPath+"\n")
		testutil.WriteFile(t, k0sPath, "spec:\n  api:\n    extraArgs:\n      encryption-provider-config: "+encPath+"\n")
		e.H.Cfg.K0sConfigFile = k0sPath

		probed := false
		e.H.Cfg.KMSProbeFn = func(_ context.Context, p string) error {
			if p == sockPath {
				probed = true
			}
			return nil
		}
		setupKMSHTTP(t, e, 2, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
		runKMSCheck(e)
		if !probed {
			t.Fatalf("k0s.yaml fallback did not discover socket %s when HostRoot==\"\"", sockPath)
		}
	})

	t.Run("spof_apiserver_not_restarted_when_external_kms_socket_dead", func(t *testing.T) {
		e := fixture(t)
		runDir := t.TempDir()
		e.H.Cfg.K0sRunDir = runDir
		e.H.Cfg.K0sConfigFile = filepath.Join(t.TempDir(), "absent.yaml")
		testutil.WriteFile(t, filepath.Join(runDir, "kms.sock"), "")
		e.H.Cfg.TotalControllers = 1
		e.H.Cfg.Hub.PeerAPI = ""
		e.H.Cfg.KMSProbeFn = func(context.Context, string) error {
			return errors.New("connection refused")
		}
		setupKMSHTTP(t, e, 1, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		})
		e.H.Cfg.Hub.PeerAPI = "" // keep SPOF after setupKMSHTTP

		for range 5 {
			runKMSCheck(e)
		}
		if !e.H.State.Exists(cdeps.StateKMSv2Unhealthy) {
			t.Fatal("expected StateKMSv2Unhealthy latch on dead external KMS socket")
		}
		if len(e.Rst) != 0 {
			t.Fatalf("SPOF apiserver restarted on dead external KMS socket: %v", e.Rst)
		}
		if got := promtest.ToFloat64(e.H.Cycles.WithLabelValues(cdeps.CheckKMSv2, "spof_external_kms_dead")); got < 1 {
			t.Fatalf("spof_external_kms_dead cycles=%v want >=1", got)
		}
	})
}

func TestAuditGuardNonStandardFilenameAndNoOAppendSkipsTruncate(t *testing.T) {
	e := fixture(t)
	hostRoot := t.TempDir()
	e.H.Cfg.HostRoot = hostRoot
	e.H.Cfg.AuditLogReliefEnabled = true
	auditDir := filepath.Join(hostRoot, "var", "log", "kubernetes")
	if err := os.MkdirAll(auditDir, 0o755); err != nil {
		t.Fatal(err)
	}
	activeLog := filepath.Join(auditDir, "kube-apiserver-audit.log")
	f, err := os.Create(activeLog)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate((2 << 30) + 4096); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	base := e.Now.Add(-time.Hour)
	for i, name := range []string{
		"kube-apiserver-audit-2026-01-01.log",
		"kube-apiserver-audit-2026-01-02.log",
		"kube-apiserver-audit-2026-01-03.log",
	} {
		p := filepath.Join(auditDir, name)
		testutil.WriteFile(t, p, strings.Repeat("x", 1024))
		mt := base.Add(time.Duration(i) * time.Minute)
		_ = os.Chtimes(p, mt, mt)
	}

	plantAuditAPIServerProc(t, e.Proc, "309",
		"kube-apiserver",
		"--audit-log-path=/var/log/kubernetes/kube-apiserver-audit.log",
	)
	// Simulate kube-apiserver holding fd 9 open WITHOUT O_APPEND (flags: 0100001).
	fdDir := filepath.Join(e.Proc, "309", "fd")
	fdInfoDir := filepath.Join(e.Proc, "309", "fdinfo")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(fdInfoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/var/log/kubernetes/kube-apiserver-audit.log", filepath.Join(fdDir, "9")); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(fdInfoDir, "9"), "pos:\t100\nflags:\t0100001\n")

	e.H.Cfg.StatFSFn = func(string) (int64, int64, error) {
		return 500, 10000, nil
	}

	cdepstest.Check[*apiserver.AuditGuardCheck](e.H, cdeps.CheckAuditGuard).Run(context.Background())

	// Oldest custom-named rotated file deleted; 2 newest kept.
	if _, err := os.Stat(filepath.Join(auditDir, "kube-apiserver-audit-2026-01-01.log")); !os.IsNotExist(err) {
		t.Fatalf("expected oldest custom-named rotated log deleted, err=%v", err)
	}
	// Active log must NOT be truncated when opened without O_APPEND.
	if fi, err := os.Stat(activeLog); err != nil || fi.Size() == 0 {
		t.Fatalf("active log opened without O_APPEND was truncated: size=%v err=%v", fi, err)
	}
}
