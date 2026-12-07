package nebularotate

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
	dir := t.TempDir()
	code := Cmd(ctx, []string{
		"--namespace", "node-ops",
		"--secret-name", "nebula-node-certs",
		"--status-cm", "nebula-status",
		"--ca-crt", filepath.Join(dir, "ca.crt"),
		"--ca-key", filepath.Join(dir, "ca.key"),
		"--nodes-json", filepath.Join(dir, "nodes.json"),
		"--defaults-json", filepath.Join(dir, "defaults.json"),
		"--nodes-yaml", filepath.Join(dir, "nodes.yaml"),
		"--defaults-yaml", filepath.Join(dir, "defaults.yaml"),
		"--nebula-cert-bin", filepath.Join(dir, "nebula-cert"),
		"--duration", "24h",
		"--min-remaining", "1h",
	})
	if code != opsx.ExitRuntime {
		t.Fatalf("run without kube exit=%d want %d", code, opsx.ExitRuntime)
	}

	if code := Cmd(ctx, []string{"--exporter", "--metrics-addr", "invalid::addr::"}); code != opsx.ExitRuntime {
		t.Fatalf("exporter bad addr exit=%d want %d", code, opsx.ExitRuntime)
	}
}
