// cmd.go — the `nebula-rotate` subcommand entrypoint: flag parsing +
// dispatch, returning the process exit code (0 clean / 1 runtime / 2 usage).
package nebularotate

import (
	"context"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/nebulapki"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/ops/opsx"
)

// Cmd is the `nebula-rotate` subcommand entrypoint.
func Cmd(ctx context.Context, args []string) int {
	fs := opsx.FlagSet("nebula-rotate")
	exporter := fs.Bool("exporter", false, "run Prometheus /metrics exporter instead of one-shot cert rotation")
	namespace := fs.String("namespace", "", "override POD_NAMESPACE")
	secretName := fs.String("secret-name", "", "override target Secret name (default nebula-node-certs)")
	statusCM := fs.String("status-cm", "", "override STATUS_CONFIGMAP (default nebula-cert-rotator-status)")
	caCrt := fs.String("ca-crt", "", "override NEBULA_CA_CRT (default /ca/ca.crt)")
	caKey := fs.String("ca-key", "", "override NEBULA_CA_KEY (default /ca/ca.key)")
	nodesJSON := fs.String("nodes-json", "", "override NEBULA_NODES_JSON (default /work/nodes.json)")
	defaultsJSON := fs.String("defaults-json", "", "override NEBULA_DEFAULTS_JSON (default /work/defaults.json)")
	nodesYAML := fs.String("nodes-yaml", "", "override NEBULA_NODES_YAML (default /config/vars/interdc_nodes.yaml)")
	defaultsYAML := fs.String("defaults-yaml", "", "override NEBULA_DEFAULTS_YAML (default /config/defaults/defaults.yaml)")
	nebulaCertBin := fs.String("nebula-cert-bin", "", "override NEBULA_CERT_BIN (default /work/bin/nebula-cert)")
	duration := fs.String("duration", "", "signed cert duration (default 2160h)")
	minRemaining := fs.Duration("min-remaining", 0, "minimum remaining validity before re-sign (default 720h)")
	metricsAddr := fs.String("metrics-addr", "", "override exporter listen address (default 0.0.0.0:$METRICS_PORT or :9120)")
	if code, ok := opsx.Parse(fs, args); !ok {
		return code
	}

	if *exporter {
		cfg := nebulapki.ExporterConfigFromEnv()
		if *namespace != "" {
			cfg.Namespace = *namespace
		}
		if *statusCM != "" {
			cfg.StatusConfigMap = *statusCM
		}
		if *metricsAddr != "" {
			cfg.ListenAddr = *metricsAddr
		}
		return opsx.Run("nebula-rotate", func() error {
			return nebulapki.RunExporter(ctx, cfg)
		})
	}

	cfg := nebulapki.RotateConfigFromEnv()
	if *namespace != "" {
		cfg.Namespace = *namespace
	}
	if *secretName != "" {
		cfg.SecretName = *secretName
	}
	if *statusCM != "" {
		cfg.StatusConfigMap = *statusCM
	}
	if *caCrt != "" {
		cfg.CaCrtPath = *caCrt
	}
	if *caKey != "" {
		cfg.CaKeyPath = *caKey
	}
	if *nodesJSON != "" {
		cfg.NodesJSONPath = *nodesJSON
	}
	if *defaultsJSON != "" {
		cfg.DefaultsJSONPath = *defaultsJSON
	}
	if *nodesYAML != "" {
		cfg.NodesYAMLPath = *nodesYAML
	}
	if *defaultsYAML != "" {
		cfg.DefaultsYAMLPath = *defaultsYAML
	}
	if *nebulaCertBin != "" {
		cfg.NebulaCertBin = *nebulaCertBin
	}
	if *duration != "" {
		cfg.Duration = *duration
	}
	if *minRemaining > 0 {
		cfg.MinRemaining = *minRemaining
	}
	return opsx.Run("nebula-rotate", func() error {
		return nebulapki.RunRotation(ctx, cfg)
	})
}
