package drverify

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/ops/opsx"
)

func TestCmdDispatchAndFlagValidation(t *testing.T) {
	ctx := context.Background()
	if code := Cmd(ctx, []string{"-h"}); code != opsx.ExitOK {
		t.Fatalf("-h exit=%d want %d", code, opsx.ExitOK)
	}
	if code := Cmd(ctx, []string{"--unknown-flag"}); code != opsx.ExitUsage {
		t.Fatalf("unknown flag exit=%d want %d", code, opsx.ExitUsage)
	}

	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "missing.kubeconfig"))
	t.Setenv("KINE_R2_BUCKET", "")
	t.Setenv("KINE_R2_ENDPOINT", "")
	// Without K8s API connectivity, ConfigMap upsert fails -> ExitRuntime.
	code := Cmd(ctx, []string{
		"--cluster", "test-cluster",
		"--namespace", "node-ops",
		"--status-cm", "dr-verify-status",
		"--scratch-dir", t.TempDir(),
		"--status-dir", t.TempDir(),
		"--secrets-dir", t.TempDir(),
	})
	if code != opsx.ExitRuntime {
		t.Fatalf("run without kube exit=%d want %d", code, opsx.ExitRuntime)
	}

	if code := Cmd(ctx, []string{"--exporter", "--metrics-addr", "invalid::addr::"}); code != opsx.ExitRuntime {
		t.Fatalf("exporter bad addr exit=%d want %d", code, opsx.ExitRuntime)
	}
}
