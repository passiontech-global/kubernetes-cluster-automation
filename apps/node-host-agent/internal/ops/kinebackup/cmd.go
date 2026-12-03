// cmd.go — the `kine-backup` subcommand entrypoint: flag parsing +
// dispatch, returning the process exit code (0 clean / 1 runtime / 2 usage).
package kinebackup

import (
	"context"
	"fmt"
	"os"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/kinebackup"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/ops/opsx"
)

// Cmd is the `kine-backup` subcommand entrypoint.
func Cmd(ctx context.Context, args []string) int {
	fs := opsx.FlagSet("kine-backup")
	exporter := fs.Bool("exporter", false, "run Prometheus /metrics exporter instead of one-shot backup")
	mode := fs.String("mode", "", "execution mode: run (default), precheck, or exporter")
	useExistingDump := fs.Bool("use-existing-dump", false, "skip pg_dump and encrypt+upload existing /scratch/kine.dump")
	cluster := fs.String("cluster", "", "override CLUSTER_NAME")
	namespace := fs.String("namespace", "", "override POD_NAMESPACE")
	statusCM := fs.String("status-cm", "", "override STATUS_CONFIGMAP")
	metricsAddr := fs.String("metrics-addr", "", "override exporter listen address (default 0.0.0.0:$METRICS_PORT or :9120)")
	scratchDir := fs.String("scratch-dir", "", "override KINE_SCRATCH_DIR")
	secretsDir := fs.String("secrets-dir", "", "override KINE_SECRETS_DIR")
	if code, ok := opsx.Parse(fs, args); !ok {
		return code
	}

	resolvedMode := *mode
	if *exporter {
		resolvedMode = "exporter"
	}
	if resolvedMode == "" {
		resolvedMode = "run"
	}

	switch resolvedMode {
	case "exporter":
		cfg := kinebackup.ExporterConfigFromEnv()
		if *cluster != "" {
			cfg.DefaultCluster = *cluster
		}
		if *namespace != "" {
			cfg.Namespace = *namespace
		}
		if *statusCM != "" {
			cfg.StatusConfigMap = *statusCM
		}
		if *metricsAddr != "" {
			cfg.ListenAddr = *metricsAddr
		}
		return opsx.Run("kine-backup", func() error {
			return kinebackup.RunExporter(ctx, cfg)
		})
	case "run", "precheck":
		cfg := kinebackup.ConfigFromEnv()
		if resolvedMode == "precheck" {
			cfg.PrecheckOnly = true
		}
		if *useExistingDump {
			cfg.UseExistingDump = true
		}
		if *cluster != "" {
			cfg.ClusterName = *cluster
		}
		if *namespace != "" {
			cfg.Namespace = *namespace
		}
		if *statusCM != "" {
			cfg.StatusConfigMap = *statusCM
		}
		if *scratchDir != "" {
			cfg.ScratchDir = *scratchDir
		}
		if *secretsDir != "" {
			cfg.SecretsDir = *secretsDir
		}
		return opsx.Run("kine-backup", func() error {
			return kinebackup.Run(ctx, cfg)
		})
	default:
		fmt.Fprintf(os.Stderr, "kine-backup: invalid --mode %q (expected run, precheck, or exporter)\n", resolvedMode)
		return opsx.ExitUsage
	}
}
