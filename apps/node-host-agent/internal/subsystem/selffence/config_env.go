// config_env.go — env resolution for the P15 peer-consensus selffence subsystem.
package selffence

import (
	"strings"

	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostctx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// EnvDeps carries non-env runtime inputs for selffence.
type EnvDeps struct {
	hostctx.Deps
	Client       kubernetes.Interface
	Coord        *nodecoord.Coord
	KubeClientFn func() (kubernetes.Interface, error)
}

// ConfigFromEnv builds Config from NODE_HOST_AGENT_SELF_FENCE_* knobs and d.
func ConfigFromEnv(d EnvDeps) Config {
	cfg := Config{
		Base:         subframe.FromDeps(d.Deps),
		Client:       d.Client,
		Coord:        d.Coord,
		KubeClientFn: d.KubeClientFn,
		NodeName:     d.NodeName,
	}
	var peersRaw string
	envx.Apply([]envx.Knob{
		envx.BoolKnob(envnames.EnvSelfFenceEnabled, &cfg.Enabled, false),
		envx.StringKnob(envnames.EnvSelfFenceListenAddr, &cfg.ListenAddr, ""),
		envx.StringKnob(envnames.EnvSelfFenceToken, &cfg.Token, ""),
		envx.StringKnob(envnames.EnvSelfFencePeers, &peersRaw, ""),
		envx.BoolKnob(envnames.EnvSelfFenceDryRun, &cfg.DryRun, true),
		envx.DurationKnob(envnames.EnvSelfFenceInterval, &cfg.Interval, defaultInterval),
		envx.DurationKnob(envnames.EnvSelfFenceLossThreshold, &cfg.LossThreshold, defaultLossThreshold),
		envx.DurationKnob(envnames.EnvSelfFenceGracePeriod, &cfg.GracePeriod, defaultGracePeriod),
	})
	cfg.Peers = parsePeerList(peersRaw)
	return cfg
}

func parsePeerList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		p := strings.TrimSpace(part)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
