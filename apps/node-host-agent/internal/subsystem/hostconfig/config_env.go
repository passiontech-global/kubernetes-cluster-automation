package hostconfig

import (
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/fileconf"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostctx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// EnvDeps carries the non-env inputs ConfigFromEnv needs — the values
// cmd/agent used to splice into Config directly. It embeds the shared
// hostctx.Deps watchdog/host-context bundle (node identity, the host
// root and the shared vars dir — also a watcher dir — promote out of
// it); Hostname is the hostconfig-only input (the os.Hostname()
// fallback identity); Coord holds maintenance-window state for retries.
type EnvDeps struct {
	hostctx.Deps
	Hostname string
	Coord    *nodecoord.Coord
}

// ConfigFromEnv resolves every NODE_HOST_AGENT_* knob hostconfig
// reads and returns a Config ready for New — the env contract lives
// in the package, not in cmd/agent. Two wiring concerns moved in with
// it, keyed on HostRoot: the Runner selection ("/" = the standalone
// systemd binary already sits inside the host namespaces →
// DirectRunner; anything else nsenters into PID 1 like the retired
// ansible pod did) and the DirWatcher construction (vars dir +
// nebula certs mount — vars/cert changes converge on the next poll
// instead of waiting out the full interval). The caller only builds
// the config after the enable gate
// (NODE_HOST_AGENT_ENABLE_HOSTCONFIG=true|auto + the vars-dir
// defaults.yaml probe) passed.
func ConfigFromEnv(d EnvDeps) Config {
	var runner Runner = NsenterRunner{}
	if d.HostRoot == "/" {
		runner = DirectRunner{}
	}
	cfg := Config{
		Base:     subframe.FromDeps(d.Deps),
		NodeName: d.NodeName,
		Hostname: d.Hostname,
		VarsDir:  d.VarsDir,
		Runner:   runner,
		Coord:    d.Coord,
	}
	// The env surface, one row per knob in declaration order.
	envx.Apply([]envx.Knob{
		envx.StringKnob(envnames.EnvNebulaCertsDir, &cfg.NebulaCertsDir,
			defaultNebulaCertsDir),
		envx.StringKnob(envnames.EnvWatchdogScriptsDir, &cfg.WatchdogScriptsDir,
			defaultWatchdogDir),
		envx.DurationKnob(envnames.EnvHostconfigInterval, &cfg.Interval,
			defaultInterval),
		envx.StringKnob(envnames.EnvTHPEnabled, &cfg.THPEnabled, ""),
		envx.StringKnob(envnames.EnvTHPDefrag, &cfg.THPDefrag, ""),
		envx.BoolKnob(envnames.EnvHostconfigNICRingTuneEnabled, &cfg.NICRingTuneEnabled, false),
		envx.IntKnob(envnames.EnvHostconfigNICRingRxMin, &cfg.NICRingRxMin, defaultNICRingRxMin),
		envx.BoolKnob(envnames.EnvHostconfigLogindInhibitEnabled, &cfg.LogindInhibitEnabled, false),
		envx.IntKnob(envnames.EnvHostconfigLogindInhibitDelaySec, &cfg.LogindInhibitDelaySec, 0),
	})
	// vars dir + nebula certs mount — vars/cert changes converge on
	// the next poll instead of waiting out the full interval. The
	// watcher's debug texts stay hostconfig-prefixed (grep contract),
	// so it logs under this package's logger.
	cfg.Watcher = &fileconf.DirWatcher{
		Dirs: []string{d.VarsDir, cfg.NebulaCertsDir},
		Log:  logger(),
	}
	return cfg
}
