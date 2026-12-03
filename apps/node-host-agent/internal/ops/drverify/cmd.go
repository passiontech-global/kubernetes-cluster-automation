// cmd.go — the `dr-verify` subcommand entrypoint: flag parsing +
// dispatch, returning the process exit code (0 clean / 1 runtime / 2 usage).
package drverify

import (
	"context"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/drverify"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/ops/opsx"
)

// Cmd is the `dr-verify` subcommand entrypoint.
func Cmd(ctx context.Context, args []string) int {
	fs := opsx.FlagSet("dr-verify")
	exporter := fs.Bool("exporter", false, "run Prometheus /metrics exporter instead of one-shot DR verification")
	cluster := fs.String("cluster", "", "override CLUSTER_NAME")
	namespace := fs.String("namespace", "", "override POD_NAMESPACE")
	statusCM := fs.String("status-cm", "", "override STATUS_CONFIGMAP")
	metricsAddr := fs.String("metrics-addr", "", "override exporter listen address (default 0.0.0.0:$METRICS_PORT or :9119)")
	scratchDir := fs.String("scratch-dir", "", "override DR_SCRATCH_DIR")
	statusDir := fs.String("status-dir", "", "override DR_STATUS_DIR")
	secretsDir := fs.String("secrets-dir", "", "override DR_SECRETS_DIR")
	if code, ok := opsx.Parse(fs, args); !ok {
		return code
	}

	if *exporter {
		cfg := drverify.ExporterConfigFromEnv()
		if *namespace != "" {
			cfg.Namespace = *namespace
		}
		if *statusCM != "" {
			cfg.StatusConfigMap = *statusCM
		}
		if *metricsAddr != "" {
			cfg.ListenAddr = *metricsAddr
		}
		return opsx.Run("dr-verify", func() error {
			return drverify.RunExporter(ctx, cfg)
		})
	}

	cfg := drverify.ConfigFromEnv()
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
	if *statusDir != "" {
		cfg.StatusDir = *statusDir
	}
	if *secretsDir != "" {
		cfg.SecretsDir = *secretsDir
	}
	return opsx.Run("dr-verify", func() error {
		return drverify.Run(ctx, cfg)
	})
}
