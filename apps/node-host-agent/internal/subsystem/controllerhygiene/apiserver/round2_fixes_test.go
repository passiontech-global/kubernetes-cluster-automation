// round2_fixes_test.go — Round 2 regression tests for controllerhygiene/apiserver
// (Items 17: KMSv2 K0sConfigFile override with HostRoot!=empty; 18: audit_guard
// fail-closed fdinfo/fdDir + anti-spoof; 20: CCMLeaseLoss retryCompanionsOnly
// companion-specific recovery log without misreporting primary enable).
package apiserver_test

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/apiserver"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestKMSv2CustomK0sConfigFileRespectedWithHostRoot(t *testing.T) {
	e := fixture(t)
	hostRoot := t.TempDir()
	e.H.Cfg.HostRoot = hostRoot
	e.H.Cfg.K0sRunDir = filepath.Join(hostRoot, "run", "k0s")

	sockPath := filepath.Join(hostRoot, "run", "custom-kms.sock")
	encPath := filepath.Join(hostRoot, "etc", "k0s", "custom-enc.yaml")
	customK0s := filepath.Join(hostRoot, "etc", "k0s", "custom-k0s.yaml")
	testutil.WriteFile(t, encPath, "resources:\n- providers:\n  - kms:\n      name: p0\n      endpoint: unix:///run/custom-kms.sock\n")
	testutil.WriteFile(t, customK0s, "spec:\n  api:\n    extraArgs:\n      encryption-provider-config: /etc/k0s/custom-enc.yaml\n")
	e.H.Cfg.K0sConfigFile = "/etc/k0s/custom-k0s.yaml"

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
		t.Fatalf("custom K0sConfigFile ignored when HostRoot=%q; expected probe on %s", hostRoot, sockPath)
	}
}

func TestAuditGuardFailClosedOnFDInfoParseErrorAndFDDirNonENOENT(t *testing.T) {
	t.Run("missing_flags_line_in_fdinfo_skips_truncate", func(t *testing.T) {
		e := fixture(t)
		hostRoot := t.TempDir()
		e.H.Cfg.HostRoot = hostRoot
		e.H.Cfg.AuditLogReliefEnabled = true
		auditDir := filepath.Join(hostRoot, "var", "log", "kubernetes")
		if err := os.MkdirAll(auditDir, 0o755); err != nil {
			t.Fatal(err)
		}
		activeLog := filepath.Join(auditDir, "audit.log")
		f, err := os.Create(activeLog)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate((2 << 30) + 4096); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		_ = f.Close()

		plantAuditAPIServerProc(t, e.Proc, "310",
			"kube-apiserver",
			"--audit-log-path=/var/log/kubernetes/audit.log",
		)
		fdDir := filepath.Join(e.Proc, "310", "fd")
		fdInfoDir := filepath.Join(e.Proc, "310", "fdinfo")
		if err := os.MkdirAll(fdDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(fdInfoDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/var/log/kubernetes/audit.log", filepath.Join(fdDir, "8")); err != nil {
			t.Fatal(err)
		}
		// Corrupt fdinfo with no flags: line -> must fail closed and refuse truncate.
		testutil.WriteFile(t, filepath.Join(fdInfoDir, "8"), "pos:\t100\n")

		e.H.Cfg.StatFSFn = func(string) (int64, int64, error) { return 500, 10000, nil }
		cdepstest.Check[*apiserver.AuditGuardCheck](e.H, cdeps.CheckAuditGuard).Run(context.Background())

		if fi, err := os.Stat(activeLog); err != nil || fi.Size() == 0 {
			t.Fatalf("audit log truncated despite unparseable fdinfo (fail-open): size=%v err=%v", fi, err)
		}
	})

	t.Run("non_enoent_fd_dir_error_skips_truncate", func(t *testing.T) {
		e := fixture(t)
		hostRoot := t.TempDir()
		e.H.Cfg.HostRoot = hostRoot
		e.H.Cfg.AuditLogReliefEnabled = true
		auditDir := filepath.Join(hostRoot, "var", "log", "kubernetes")
		if err := os.MkdirAll(auditDir, 0o755); err != nil {
			t.Fatal(err)
		}
		activeLog := filepath.Join(auditDir, "audit.log")
		f, err := os.Create(activeLog)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate((2 << 30) + 4096); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		_ = f.Close()

		plantAuditAPIServerProc(t, e.Proc, "311",
			"kube-apiserver",
			"--audit-log-path=/var/log/kubernetes/audit.log",
		)
		// Create /proc/311/fd as a regular file -> os.ReadDir returns ENOTDIR (non-ENOENT) -> fail closed.
		testutil.WriteFile(t, filepath.Join(e.Proc, "311", "fd"), "not-a-dir")
		e.H.Cfg.StatFSFn = func(string) (int64, int64, error) { return 500, 10000, nil }
		cdepstest.Check[*apiserver.AuditGuardCheck](e.H, cdeps.CheckAuditGuard).Run(context.Background())

		if fi, err := os.Stat(activeLog); err != nil || fi.Size() == 0 {
			t.Fatalf("audit log truncated despite non-ENOENT fd ReadDir error: size=%v err=%v", fi, err)
		}
	})

	t.Run("spoofed_kubepods_lower_pid_ignored_for_real_root_apiserver", func(t *testing.T) {
		e := fixture(t)
		hostRoot := t.TempDir()
		e.H.Cfg.HostRoot = hostRoot
		e.H.Cfg.AuditLogReliefEnabled = true
		auditDir := filepath.Join(hostRoot, "var", "log", "kubernetes")
		if err := os.MkdirAll(auditDir, 0o755); err != nil {
			t.Fatal(err)
		}
		activeLog := filepath.Join(auditDir, "audit.log")
		f, err := os.Create(activeLog)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate((2 << 30) + 4096); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		_ = f.Close()

		// Lower PID 100: spoofed non-root kubepods process with no fd dir.
		testutil.WriteFile(t, filepath.Join(e.Proc, "100", "stat"), "100 (kube-apiserver) S 1 0 0")
		testutil.WriteFile(t, filepath.Join(e.Proc, "100", "cgroup"), "0::/kubepods.slice/k0scontroller.service\n")
		testutil.WriteFile(t, filepath.Join(e.Proc, "100", "status"), "Name:\tkube-apiserver\nUid:\t1000\t1000\t1000\t1000\n")
		testutil.WriteFile(t, filepath.Join(e.Proc, "100", "cmdline"), "kube-apiserver\x00")

		// Real root PID 312 holds audit.log without O_APPEND.
		plantAuditAPIServerProc(t, e.Proc, "312",
			"kube-apiserver",
			"--audit-log-path=/var/log/kubernetes/audit.log",
		)
		fdDir := filepath.Join(e.Proc, "312", "fd")
		fdInfoDir := filepath.Join(e.Proc, "312", "fdinfo")
		if err := os.MkdirAll(fdDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(fdInfoDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/var/log/kubernetes/audit.log", filepath.Join(fdDir, "9")); err != nil {
			t.Fatal(err)
		}
		testutil.WriteFile(t, filepath.Join(fdInfoDir, "9"), "pos:\t0\nflags:\t0100001\n")

		e.H.Cfg.StatFSFn = func(string) (int64, int64, error) { return 500, 10000, nil }
		cdepstest.Check[*apiserver.AuditGuardCheck](e.H, cdeps.CheckAuditGuard).Run(context.Background())

		if fi, err := os.Stat(activeLog); err != nil || fi.Size() == 0 {
			t.Fatalf("spoofed lower PID masked real kube-apiserver non-O_APPEND fd: size=%v err=%v", fi, err)
		}
	})
}

func TestCCMLeaseLossRetryCompanionsOnlyLogsCompanionRecoveryWithoutPrimaryEnable(t *testing.T) {
	e := fixture(t)
	ledger := hoststate.NewHAProxyDrainLedger(e.Cfg.WatchdogStateDir)
	e.H.DrainLedger = ledger

	// Seed only companion ownership (primary already released/enabled).
	if err := ledger.EnterFrom("konn_back", "ctl-01", hoststate.HAProxyOwnerCCMLeaseLoss); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(e.State, cdeps.FileCCMLeaseDrained), "ctl-01\n")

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
		CompanionBackends: []string{"konn_back"},
		ServerName:        "ctl-01",
		DrainLedger:       ledger,
	}
	e.H.Cfg.Hub.PeerAPI = "https://10.0.0.2:6443"
	e.Journal = "2026-12-06T00:35:00Z ctl-01 k0s: clean"

	chk := cdepstest.Check[*apiserver.CCMLeaseLossCheck](e.H, cdeps.CheckCCMLeaseLoss)
	chk.Run(context.Background())

	logs := e.LogLines()
	if strings.Contains(logs, "re-enabled HAProxy server ctl-01 in api_local_back") {
		t.Fatalf("companion-only retry misreported primary enable:\n%s", logs)
	}
	if !strings.Contains(logs, "re-enabled HAProxy companion backends for server ctl-01 (konn_back)") {
		t.Fatalf("missing companion-specific recovery log:\n%s", logs)
	}
	if got := promtest.ToFloat64(e.H.Actions.WithLabelValues(cdeps.CheckCCMLeaseLoss, "enable")); got != 0 {
		t.Fatalf("primary enable counter = %v, want 0 on companion-only retry", got)
	}
}
