package nethealth

import (
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostctx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// EnvDeps carries the non-env inputs ConfigFromEnv needs — the values
// cmd/agent used to splice into Config directly. It embeds the shared
// hostctx.Deps watchdog/host-context bundle — this subsystem consumes
// the shared watchdog state dir/log, the host root (nsenter decision
// + Config field), the parsed watchdog conf + its per-cycle reloader,
// the systemd client, and the hostPath join — all via field
// promotion.
type EnvDeps struct {
	hostctx.Deps
	Coord        *nodecoord.Coord
	Client       kubernetes.Interface
	Census       *kubeutil.ClusterCensus
	KubeClientFn func() (kubernetes.Interface, error)
	CensusFn     func(kubernetes.Interface) *kubeutil.ClusterCensus
	NodeName     string
}

// ConfigFromEnv resolves every NODE_HOST_AGENT_* knob nethealth reads
// and returns a Config ready for New — the env contract lives in the
// package, not in cmd/agent. The enable gate
// (NODE_HOST_AGENT_ENABLE_NETHEALTH) stays in the caller.
func ConfigFromEnv(d EnvDeps) Config {
	cfg := Config{
		Base: subframe.FromDeps(d.Deps),
		// hostctx already resolved NODE_HOST_AGENT_TEXTFILE_DIR with
		// the shared hostPath default — the MTU gauge must honor the
		// same override, not re-derive the dir from HostRoot.
		TextfileDir:  d.TextfileDir,
		Coord:        d.Coord,
		Client:       d.Client,
		Census:       d.Census,
		KubeClientFn: d.KubeClientFn,
		CensusFn:     d.CensusFn,
		NodeName:     d.NodeName,
		VarsDir:      d.VarsDir,
	}
	// The env surface, one row per knob in declaration order.
	envx.Apply([]envx.Knob{
		envx.DurationKnob(envnames.EnvNethealthInterval, &cfg.Interval, defaultInterval),
		// hostPath defaults — NOT defaultHostResolvConf/defaultHostsFile,
		// which hardcode the "/host" prefix and would be wrong on a
		// standalone host (hostRoot "/").
		envx.StringKnob(envnames.EnvHostResolvConf, &cfg.HostResolvConf,
			d.PathJoin("/etc/resolv.conf")),
		envx.StringKnob(envnames.EnvHostsFile, &cfg.HostsFile,
			d.PathJoin("/etc/hosts")),
		envx.StringKnob(envnames.EnvProcNetUDP, &cfg.ProcNetUDP, defaultProcNetUDP),
		envx.StringKnob(envnames.EnvProcNetUDP6, &cfg.ProcNetUDP6, defaultProcNetUDP6),
		envx.StringKnob(envnames.EnvUptimeFile, &cfg.UptimeFile, defaultUptimeFile),
		envx.IntKnob(envnames.EnvNethealthConsecNeeded, &cfg.ConsecNeeded, defaultConsecNeeded),
		envx.DurationKnob(envnames.EnvNethealthMinRestart, &cfg.MinRestart, defaultMinRestart),
		// pref-1499 direct-underlay TCP bypass; empty env → nil →
		// applyDefaults' package default [22 6443 8132 9443 39901].
		envx.IntListKnob(envnames.EnvNebulaDirectTCPPorts, &cfg.NebulaDirectTCPPorts),
		envx.StringKnob(envnames.EnvCiliumSocket, &cfg.ciliumSocket,
			d.PathJoin(defaultCiliumSocket)),
		envx.StringKnob(envnames.EnvSysClassNet, &cfg.sysClassNet,
			d.PathJoin(defaultSysClassNet)),
		// Wave-9 #1B dead-pod UDP conntrack DNAT flush (default true, opt-out with "false").
		envx.BoolKnob(envnames.EnvConntrackDeadPodUDPFlush,
			&cfg.ConntrackDeadPodUDPFlush, true),
		envx.ListKnob(envnames.EnvConntrackPodCIDRs, &cfg.ConntrackPodCIDRs),
		{Name: envnames.EnvCNIPMTUGuardEnabled, Resolve: func(name string) {
			cfg.CNIPMTUGuardMode = envx.ModeEnv(name, envx.ModeOn)
		}},
		envx.DurationKnob(envnames.EnvCNIPMTUProbeInterval,
			&cfg.CNIPMTUProbeInterval, defaultCNIPMTUProbeInterval),
		envx.IntKnob(envnames.EnvCNIPMTUConsecFails,
			&cfg.CNIPMTUConsecFails, defaultCNIPMTUConsecFails),
		envx.BoolKnob(envnames.EnvOrphanKubeProxyCleanup,
			&cfg.orphanKubeProxyCleanupEnabled, false),
		envx.StringKnob(envnames.EnvOrphanKubeProxyBackupDir,
			&cfg.orphanKubeProxyBackupDir, d.PathJoin("/var/lib/node-watchdog/backups")),
		envx.StringKnob(envnames.EnvCiliumRuntimeConfig,
			&cfg.ciliumRuntimeConfig, d.PathJoin(defaultCiliumRuntimeConfig)),
		envx.BoolKnob(envnames.EnvNetlinkRouteGuard,
			&cfg.NetlinkRouteGuard, false),
		envx.BoolKnob(envnames.EnvNetlinkConntrack,
			&cfg.NetlinkConntrack, false),
		envx.BoolKnob(envnames.EnvKubeProxyNFTBounceEnabled,
			&cfg.kubeProxyNFTBounceEnabled, false),
		envx.StringKnob(envnames.EnvIPv6ProbeTarget,
			&cfg.ipv6ProbeTarget, ""),
	})
	return cfg
}
