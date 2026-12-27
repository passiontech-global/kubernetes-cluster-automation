// env.go — the NODE_HOST_AGENT_* env contract kinedb reads, resolved
// beside the Config defaults it fills (the cdeps/env.go role). Was
// the flat package's config_env.go.
package kdeps

import (
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostctx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// EnvDeps carries the non-env inputs ConfigFromEnv needs — the values
// cmd/agent used to splice into Config directly. It embeds the shared
// hostctx.Deps watchdog/host-context bundle; this subsystem consumes
// the hostPath join (prefixes host-fs paths with the host root —
// "/host" in the DaemonSet, identity standalone) and the shared
// node-exporter textfile dir via field promotion.
type EnvDeps struct {
	hostctx.Deps
	Client       kubernetes.Interface
	KubeClientFn func() (kubernetes.Interface, error)
}

// ConfigFromEnv resolves every NODE_HOST_AGENT_* knob kinedb reads
// and returns a Config ready for New — the env contract lives in the
// package, not in cmd/agent. The caller only builds the config after
// the enable gate (NODE_HOST_AGENT_ENABLE_KINEDB=true|auto + Detect)
// passed.
func ConfigFromEnv(d EnvDeps) Config {
	cfg := Config{
		TextfileDir:  d.TextfileDir,
		Clock:        d.Clock,
		Escalate:     d.Escalate,
		NodeName:     d.NodeName,
		Client:       d.Client,
		KubeClientFn: d.KubeClientFn,
	}
	// The env surface, one row per knob in declaration order.
	envx.Apply([]envx.Knob{
		// PathJoin(DefaultEnvFile) keeps the Detect() probe path and
		// the configured EnvFile on the same file.
		envx.StringKnob(envnames.EnvKinedbEnvFile, &cfg.EnvFile,
			d.PathJoin(DefaultEnvFile)),
		envx.StringKnob(envnames.EnvKinedbGuardStateDir, &cfg.GuardStateDir,
			d.PathJoin(defaultGuardStateDir)),
		// kinedb-maintenance: in-container postgres data dir for the repack
		// headroom gate; empty → package default.
		envx.StringKnob(envnames.EnvKinedbPgDataDir, &cfg.PGDataDir, ""),
		// Explicit container runtime override ("podman"|"docker"); empty → auto-detect.
		envx.StringKnob(envnames.EnvKinedbRuntime, &cfg.Runtime, ""),
		// backup-health: the physical-backup verifier dir + cadence.
		envx.StringKnob(envnames.EnvKinedbBackupDir, &cfg.BackupDir,
			d.PathJoin(defaultBackupDir)),
		envx.DurationKnob(envnames.EnvKinedbBackupInterval,
			&cfg.BackupInterval, defaultBackupInterval),
		// compact-step-cap: the compact-guard step cap — 0/unset = disabled
		// (the unbounded head-Tail step); ApplyDefaults re-applies
		// the same rule for a directly-constructed Config.
		envx.Int64Knob(envnames.EnvKinedbGuardMaxStepRevisions,
			&cfg.MaxStepRevisions, 0),
		// Wave-3 #1: auto-widen narrow sequence when kine.id is already bigint.
		envx.BoolKnob(envnames.EnvKineSeqWidenEnabled,
			&cfg.SeqWidenEnabled, true),
		// Cross-host KineSequenceHoleBurnStorm Event namespace when standalone
		// DB VMs provision an optional KUBECONFIG for event emission.
		envx.StringKnob(envnames.EnvEventNamespace,
			&cfg.EventNamespace, "default"),
	})
	return cfg
}
