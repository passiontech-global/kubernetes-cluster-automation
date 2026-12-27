package apiserver_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/apiserver"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func plantAuditAPIServerProc(t *testing.T, procRoot, pid string, args ...string) {
	t.Helper()
	dir := filepath.Join(procRoot, pid)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(dir, "stat"), pid+" (kube-apiserver) S 1 0 0")
	testutil.WriteFile(t, filepath.Join(dir, "cgroup"), "0::/system.slice/k0scontroller.service\n")
	testutil.WriteFile(t, filepath.Join(dir, "status"), "Name:\tkube-apiserver\nUid:\t0\t0\t0\t0\n")
	testutil.WriteFile(t, filepath.Join(dir, "cmdline"), strings.Join(args, "\x00")+"\x00")
}

func TestParseAPIServerAuditFlags(t *testing.T) {
	f := apiserver.ParseAPIServerAuditFlags([]string{
		"kube-apiserver",
		"--audit-webhook-mode=blocking-strict",
		"--audit-log-path", "/var/log/kubernetes/audit.log",
		"--audit-log-maxsize=0",
	})
	if !f.WebhookBlocking || !f.RotationUnbounded || f.AuditLogPath != "/var/log/kubernetes/audit.log" {
		t.Fatalf("unexpected findings: %+v", f)
	}

	fOK := apiserver.ParseAPIServerAuditFlags([]string{
		"kube-apiserver",
		"--audit-webhook-mode=batch",
		"--audit-log-path=/var/log/kubernetes/audit.log",
		"--audit-log-maxsize=100",
		"--audit-log-maxbackup=10",
	})
	if fOK.WebhookBlocking || fOK.RotationUnbounded {
		t.Fatalf("unexpected drift flags for bounded batch config: %+v", fOK)
	}
}

func TestAuditGuardDetectsBlockingAndUnboundedAndStaysDefaultOff(t *testing.T) {
	e := fixture(t)
	hostRoot := t.TempDir()
	e.H.Cfg.HostRoot = hostRoot
	auditDir := filepath.Join(hostRoot, "var", "log", "kubernetes")
	if err := os.MkdirAll(auditDir, 0o755); err != nil {
		t.Fatal(err)
	}
	activeLog := filepath.Join(auditDir, "audit.log")
	testutil.WriteFile(t, activeLog, strings.Repeat("a", 1024))
	for _, rot := range []string{"audit-2026-01-01.log", "audit-2026-01-02.log", "audit-2026-01-03.log"} {
		testutil.WriteFile(t, filepath.Join(auditDir, rot), strings.Repeat("r", 2048))
	}

	plantAuditAPIServerProc(t, e.Proc, "301",
		"kube-apiserver",
		"--audit-webhook-mode=blocking",
		"--audit-log-path=/var/log/kubernetes/audit.log",
	)
	e.H.Cfg.StatFSFn = func(string) (int64, int64, error) {
		return 1000, 10000, nil // 10% free (<12%), audit dir is 7168/10000 = 71% (>20%)
	}

	cdepstest.Check[*apiserver.AuditGuardCheck](e.H, cdeps.CheckAuditGuard).Run(context.Background())

	if got := promtest.ToFloat64(e.H.AuditBlockingMode); got != 1 {
		t.Fatalf("AuditBlockingMode = %v, want 1", got)
	}
	if got := promtest.ToFloat64(e.H.AuditRotationUnbounded); got != 1 {
		t.Fatalf("AuditRotationUnbounded = %v, want 1", got)
	}
	if got := promtest.ToFloat64(e.H.Actions.WithLabelValues(cdeps.CheckAuditGuard, "relief")); got != 0 {
		t.Fatalf("relief action ran while default OFF: %v", got)
	}
	for _, rot := range []string{"audit-2026-01-01.log", "audit-2026-01-02.log", "audit-2026-01-03.log"} {
		if _, err := os.Stat(filepath.Join(auditDir, rot)); err != nil {
			t.Fatalf("rotated file %s deleted while default OFF: %v", rot, err)
		}
	}
}

func TestAuditGuardPathConfinementBlocksSymlinkEscapeAndEtcd(t *testing.T) {
	wd, err := watchdogconf.Parse([]byte("WD_SIG_AUDIT_LOG_RELIEF=on\n"))
	if err != nil {
		t.Fatal(err)
	}

	t.Run("symlink_escape_to_etcd_refused", func(t *testing.T) {
		e := fixture(t)
		hostRoot := t.TempDir()
		e.H.Cfg.HostRoot = hostRoot
		e.H.Cfg.Watchdog = wd
		if err := os.MkdirAll(filepath.Join(hostRoot, "var", "log"), 0o755); err != nil {
			t.Fatal(err)
		}
		etcdDir := filepath.Join(hostRoot, "var", "lib", "etcd")
		if err := os.MkdirAll(etcdDir, 0o755); err != nil {
			t.Fatal(err)
		}
		etcdDB := filepath.Join(etcdDir, "member.db")
		testutil.WriteFile(t, etcdDB, "etcd-data")
		testutil.WriteFile(t, filepath.Join(etcdDir, "audit-1.log"), "do-not-delete")
		testutil.WriteFile(t, filepath.Join(etcdDir, "audit-2.log"), "do-not-delete")
		testutil.WriteFile(t, filepath.Join(etcdDir, "audit-3.log"), "do-not-delete")
		if err := os.Symlink(etcdDir, filepath.Join(hostRoot, "var", "log", "evil-audit")); err != nil {
			t.Fatal(err)
		}

		plantAuditAPIServerProc(t, e.Proc, "302",
			"kube-apiserver",
			"--audit-log-path=/var/log/evil-audit/member.db",
		)
		e.H.Cfg.StatFSFn = func(string) (int64, int64, error) {
			return 50, 1000, nil
		}

		cdepstest.Check[*apiserver.AuditGuardCheck](e.H, cdeps.CheckAuditGuard).Run(context.Background())

		if got := promtest.ToFloat64(e.H.Actions.WithLabelValues(cdeps.CheckAuditGuard, "relief")); got != 0 {
			t.Fatalf("relief mutated symlinked etcd dir: %v", got)
		}
		if _, err := os.Stat(filepath.Join(etcdDir, "audit-1.log")); err != nil {
			t.Fatalf("symlink escape removed file in etcd dir: %v", err)
		}
	})
}

func TestAuditGuardOptInReliefDeletesOldestKeepsTwoTruncatesHugeAndRespectsBudget(t *testing.T) {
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
	// Create sparse >2 GiB active audit log without occupying actual RAM/disk.
	if err := f.Truncate((2 << 30) + 4096); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	base := e.Now.Add(-time.Hour)
	for i, name := range []string{
		"audit-oldest.log",
		"audit-mid.log.gz",
		"audit-new-1.log",
		"audit-new-2.log",
	} {
		p := filepath.Join(auditDir, name)
		testutil.WriteFile(t, p, strings.Repeat("x", 1024))
		mt := base.Add(time.Duration(i) * time.Minute)
		if err := os.Chtimes(p, mt, mt); err != nil {
			t.Fatal(err)
		}
	}

	plantAuditAPIServerProc(t, e.Proc, "303",
		"kube-apiserver",
		"--audit-log-path=/var/log/kubernetes/audit.log",
		"--audit-log-maxsize=100",
		"--audit-log-maxbackup=5",
	)
	e.H.Cfg.StatFSFn = func(string) (int64, int64, error) {
		return 500, 10000, nil // 5% free (<10% truncate & <12% trigger), audit dir > 2 GiB >> 20%
	}

	chk := cdepstest.Check[*apiserver.AuditGuardCheck](e.H, cdeps.CheckAuditGuard)
	chk.Run(context.Background())

	if got := promtest.ToFloat64(e.H.Actions.WithLabelValues(cdeps.CheckAuditGuard, "relief")); got != 1 {
		t.Fatalf("relief counter = %v, want 1", got)
	}
	if _, err := os.Stat(filepath.Join(auditDir, "audit-oldest.log")); !os.IsNotExist(err) {
		t.Fatalf("expected audit-oldest.log deleted, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(auditDir, "audit-mid.log.gz")); !os.IsNotExist(err) {
		t.Fatalf("expected audit-mid.log.gz deleted, err=%v", err)
	}
	for _, keep := range []string{"audit-new-1.log", "audit-new-2.log"} {
		if _, err := os.Stat(filepath.Join(auditDir, keep)); err != nil {
			t.Fatalf("expected newest rotated log %s kept: %v", keep, err)
		}
	}
	if fi, err := os.Stat(activeLog); err != nil || fi.Size() != 0 {
		t.Fatalf("expected activeLog truncated to 0 bytes, size=%v err=%v", fi, err)
	}
	if !strings.Contains(e.LogLines(), "ACTION: audit-log-relief") {
		t.Fatalf("missing ACTION log:\n%s", e.LogLines())
	}

	// Second trigger within 30m rate budget must NOT fire!
	testutil.WriteFile(t, filepath.Join(auditDir, "audit-extra-1.log"), strings.Repeat("x", 1024))
	testutil.WriteFile(t, filepath.Join(auditDir, "audit-extra-2.log"), strings.Repeat("x", 1024))
	testutil.WriteFile(t, filepath.Join(auditDir, "audit-extra-3.log"), strings.Repeat("x", 1024))
	chk.Run(context.Background())
	if got := promtest.ToFloat64(e.H.Actions.WithLabelValues(cdeps.CheckAuditGuard, "relief")); got != 1 {
		t.Fatalf("30m budget violated, counter = %v", got)
	}

	// Env default must remain false (Q10).
	t.Setenv(envnames.EnvAuditLogRelief, "")
	if cfg := cdeps.ConfigFromEnv(cdeps.EnvDeps{}); cfg.AuditLogReliefEnabled {
		t.Fatal("EnvAuditLogRelief defaulted true, want false")
	}
}

// M-20: --audit-log-path=- means stdout; RotationUnbounded must stay 0 and
// file confinement/growth checks must be skipped without suspect log spam.
func TestAuditGuardStdoutDashSkipsRotationAndConfine(t *testing.T) {
	f := apiserver.ParseAPIServerAuditFlags([]string{
		"kube-apiserver",
		"--audit-log-path=-",
	})
	if f.RotationUnbounded {
		t.Fatalf("expected RotationUnbounded=false for stdout '-', got %+v", f)
	}

	e := fixture(t)
	plantAuditAPIServerProc(t, e.Proc, "404",
		"kube-apiserver",
		"--audit-log-path=-",
	)
	chk := cdepstest.Check[*apiserver.AuditGuardCheck](e.H, cdeps.CheckAuditGuard)
	chk.Run(context.Background())

	if got := promtest.ToFloat64(e.H.AuditRotationUnbounded); got != 0 {
		t.Fatalf("AuditRotationUnbounded = %v, want 0", got)
	}
	logs := e.LogLines()
	if strings.Contains(logs, "audit-log") || strings.Contains(logs, "rotation unbounded") {
		t.Fatalf("unexpected audit suspect logs for stdout '-':\n%s", logs)
	}
}

func TestAuditGuardReliefDoesNotDeleteNonMatchingExtensionSiblings(t *testing.T) {
	e := fixture(t)
	hostRoot := t.TempDir()
	auditDir := filepath.Join(hostRoot, "var", "log", "k0s")
	if err := os.MkdirAll(auditDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeSized := func(name string, size int, age time.Duration) string {
		p := filepath.Join(auditDir, name)
		if err := os.WriteFile(p, make([]byte, size), 0o600); err != nil {
			t.Fatal(err)
		}
		ts := e.Now.Add(-age)
		if err := os.Chtimes(p, ts, ts); err != nil {
			t.Fatal(err)
		}
		return p
	}
	active := writeSized("audit.log", 2048, 1*time.Minute)
	rot1 := writeSized("audit-2026-12-27T01.log", 1024, 2*time.Minute)
	rot2 := writeSized("audit-2026-12-27T02.log.gz", 1024, 3*time.Minute)
	rot3 := writeSized("audit-2026-12-27T03.log", 1024, 4*time.Minute)
	// Static sibling configs with older mtime MUST NEVER be deleted!
	policy := writeSized("audit-policy.yaml", 512, 24*time.Hour)
	webhook := writeSized("audit-webhook.yaml", 512, 24*time.Hour)

	e.H.Cfg.HostRoot = hostRoot
	e.H.Cfg.AuditLogReliefEnabled = true
	e.H.Cfg.StatFSFn = func(string) (int64, int64, error) {
		return 1000, 10000, nil // 10% free (<12%), dirShare > 20%
	}
	plantAuditAPIServerProc(t, e.Proc, "4040",
		"/var/lib/k0s/bin/kube-apiserver",
		"--audit-log-path=/var/log/k0s/audit.log",
	)

	cdepstest.Check[*apiserver.AuditGuardCheck](e.H, cdeps.CheckAuditGuard).Run(context.Background())

	// rot3 (oldest rotated .log) deleted; active, rot1, rot2, audit-policy.yaml, audit-webhook.yaml preserved.
	if _, err := os.Stat(rot3); !os.IsNotExist(err) {
		t.Fatalf("expected oldest rotated audit log %s to be deleted, err=%v", rot3, err)
	}
	for _, keep := range []string{active, rot1, rot2, policy, webhook} {
		if _, err := os.Stat(keep); err != nil {
			t.Fatalf("expected file %s to be preserved, err=%v", keep, err)
		}
	}
}
