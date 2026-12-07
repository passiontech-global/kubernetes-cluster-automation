package kinebackup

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
	if code := Cmd(ctx, []string{"--mode", "invalid-mode"}); code != opsx.ExitUsage {
		t.Fatalf("invalid --mode exit=%d want %d", code, opsx.ExitUsage)
	}

	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "missing.kubeconfig"))
	t.Setenv("KINE_R2_BUCKET", "")
	t.Setenv("KINE_R2_ENDPOINT", "")
	scratch := t.TempDir()
	secrets := t.TempDir()
	// Without a Kubernetes client/cluster, Run fails to upsert the status ConfigMap -> ExitRuntime.
	code := Cmd(ctx, []string{
		"--cluster", "test-cluster",
		"--namespace", "node-ops",
		"--status-cm", "kine-status",
		"--scratch-dir", scratch,
		"--secrets-dir", secrets,
		"--use-existing-dump",
	})
	if code != opsx.ExitRuntime {
		t.Fatalf("run without kube/existing dump exit=%d want %d", code, opsx.ExitRuntime)
	}

	if code := Cmd(ctx, []string{"--exporter", "--metrics-addr", "invalid::addr::"}); code != opsx.ExitRuntime {
		t.Fatalf("exporter bad addr exit=%d want %d", code, opsx.ExitRuntime)
	}
}
