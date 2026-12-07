// config_env.go — env resolution for the P13 rebootexec subsystem.
package rebootexec

import (
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostctx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// EnvDeps carries non-env runtime inputs for rebootexec.
type EnvDeps struct {
	hostctx.Deps
	Client kubernetes.Interface
	Coord  *nodecoord.Coord
}

// ConfigFromEnv builds Config from NODE_HOST_AGENT_REBOOT_EXEC_* knobs and d.
func ConfigFromEnv(d EnvDeps) Config {
	cfg := Config{
		Base:     subframe.FromDeps(d.Deps),
		Client:   d.Client,
		Coord:    d.Coord,
		NodeName: d.NodeName,
	}
	envx.Apply([]envx.Knob{
		envx.BoolKnob(envnames.EnvRebootExecEnabled, &cfg.Enabled, false),
		envx.BoolKnob(envnames.EnvRebootExecAllowCP, &cfg.AllowCP, false),
		envx.BoolKnob(envnames.EnvRebootExecDryRun, &cfg.DryRun, false),
		envx.DurationKnob(envnames.EnvRebootExecInterval, &cfg.Interval, defaultInterval),
	})
	return cfg
}
