package hostmetrics

import (
	"strconv"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/k0sconfig"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostctx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/hostmetrics/kernelfail"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// EnvDeps carries the non-env inputs ConfigFromEnv needs — the values
// cmd/agent used to splice into Config directly. It embeds the shared
// hostctx.Deps watchdog/host-context bundle (node identity, the
// shared watchdog state dir/log file and the hostPath join promote
// out of it — the promoted WatchdogLogFile is the shared appended
// watchdog log the latch ticker's STATE-ENTER lines must reach for
// nodereporter's Event rules); the named fields below are the
// hostmetrics-only inputs: the standalone flag and the
// watchdogconf-derived egress relays + nebula net name (path
// defaults — extracted off Watchdog by the caller because the knobs
// read differently here).
type EnvDeps struct {
	hostctx.Deps
	Coord               *nodecoord.Coord
	Standalone          bool
	OverlayEgressRelays []string // watchdogconf OVERLAY_EGRESS_RELAYS
	NebulaNet           string   // watchdogconf NEBULA_NET — cert path default
}

// ConfigFromEnv resolves every NODE_HOST_AGENT_* knob the collector
// reads and returns a Config ready for New — the env contract lives in
// the package, not in cmd/agent. The enable gate
// (NODE_HOST_AGENT_ENABLE_HOSTMETRICS) and the standalone textfile
// ticker stay in the caller; HostRoot is left unset so applyDefaults
// keeps its "/host"-or-"/" auto-detect.
func ConfigFromEnv(d EnvDeps) Config {
	hostPath := d.HostPath
	if hostPath == nil {
		hostPath = func(p string) string { return p }
	}
	cfg := Config{
		Base:         subframe.FromDeps(d.Deps),
		NodeName:     d.NodeName,
		VarsDir:      d.VarsDir,
		Coord:        d.Coord,
		Standalone:   d.Standalone,
		EgressRelays: d.OverlayEgressRelays,
	}
	// The env surface, one row per knob in declaration order.
	envx.Apply([]envx.Knob{
		envx.StringKnob(envnames.EnvWatchdogLogFile, &cfg.WatchdogLogFile,
			d.WatchdogLogFile),
		envx.StringKnob(envnames.EnvKeyUsersFile, &cfg.KeyUsersFile,
			defaultKeyUsersFile),
		envx.DurationKnob(envnames.EnvLatchInterval, &cfg.LatchInterval,
			defaultLatchInterval),
		envx.StringKnob(envnames.EnvSysClassNet, &cfg.SysClassNet, defaultSysClassNet),
		envx.StringKnob(envnames.EnvNebulaIface, &cfg.NebulaIface, defaultNebulaIface),
		envx.StringKnob(envnames.EnvHostRouteFile, &cfg.RouteFile, defaultRouteFile),
		envx.StringKnob(envnames.EnvK0sConfig, &cfg.K0sConfigFile,
			hostPath(k0sconfig.DefaultConfigFile)),
		envx.StringKnob(envnames.EnvK0sUnit, &cfg.K0sUnitFile,
			hostPath(k0sconfig.DefaultUnitFile)),
		envx.StringKnob(envnames.EnvNebulaCert, &cfg.NebulaCertFile,
			hostPath("/etc/nebula/"+d.NebulaNet+"/host.crt")),
		// empty env → nil → applyDefaults' expected key set.
		envx.ListKnob(envnames.EnvK0sExpectedKcmArgs, &cfg.ExpectedKCMArgs),
		envx.StringKnob(envnames.EnvPsiFile, &cfg.PSIFile, defaultPSIFile),
		envx.DurationKnob(envnames.EnvCPUDeliveredInterval,
			&cfg.CPUDeliveredInterval, defaultCPUDeliveredIn),
		envx.DurationKnob(envnames.EnvLocalPVScanInterval,
			&cfg.LocalPVScanInterval, defaultLocalPVScanEvery),
		// conntrack-arp-pressure/memory-events-reclaim telemetry files.
		envx.StringKnob(envnames.EnvConntrackStatFile, &cfg.ConntrackStatFile,
			defaultConntrackStatFile),
		envx.StringKnob(envnames.EnvArpTableFile, &cfg.ARPTableFile,
			defaultARPTableFile),
		// Clocksource files — hostPath-wrapped like K0sConfig so the
		// env DEFAULT lands under HostRoot in pod mode; an explicit
		// env value is taken verbatim (operator override).
		envx.StringKnob(envnames.EnvClocksourceCurrentFile,
			&cfg.ClocksourceCurrentFile,
			hostPath(defaultClocksourceCurrentFile)),
		envx.StringKnob(envnames.EnvClocksourceAvailableFile,
			&cfg.ClocksourceAvailableFile,
			hostPath(defaultClocksourceAvailableFile)),
		envx.StringKnob(envnames.EnvMountinfoFile, &cfg.MountinfoFile,
			defaultMountinfoFile),
		envx.StringKnob(envnames.EnvCgroupRoot, &cfg.CgroupRoot,
			hostPath(defaultCgroupRoot)),
		envx.ListKnob(envnames.EnvCgroupMemUnits, &cfg.CgroupMemUnits),
		// envList → default-closure: a set env wins verbatim (even an
		// empty-looking parse is nil → defaults); unset falls back to
		// the hostPath-joined mount set — NOT defaultFilesystemTargets,
		// which assumes the "/host" prefix literally.
		{Name: envnames.EnvFilesystemTargets, Resolve: func(k string) {
			if l := envx.List(k); l != nil {
				cfg.FilesystemTargets = l
			} else {
				cfg.FilesystemTargets = []string{
					hostPath("/etc"), hostPath("/var/lib/k0s"), "/var/openebs/local",
				}
			}
		}},
		// Self-healing wave — neighbor gc_thresh ceilings + physical-
		// NIC flap thresholds, all consumed by the kernelfail engine.
		// The defs are kernelfail's exported compiled defaults so the
		// env surface and the bare-New fallback can never drift.
		envx.IntKnob(envnames.EnvNeighGCThresh1Ceiling,
			&cfg.NeighGCThresh1Ceiling, kernelfail.DefaultNeighGCThresh1Ceiling),
		envx.IntKnob(envnames.EnvNeighGCThresh2Ceiling,
			&cfg.NeighGCThresh2Ceiling, kernelfail.DefaultNeighGCThresh2Ceiling),
		envx.IntKnob(envnames.EnvNeighGCThresh3Ceiling,
			&cfg.NeighGCThresh3Ceiling, kernelfail.DefaultNeighGCThresh3Ceiling),
		// P0.4 neighbor flush guard — default-on eviction of
		// nud-failed/stale (reachable stays off unless asked) plus
		// the table_fulls overflow evidence and per-family
		// gc_thresh3 overrides.
		envx.BoolKnob(envnames.EnvNeighborFlushGuardEnabled,
			&cfg.NeighFlushGuard, true),
		envx.BoolKnob(envnames.EnvNeighborFlushEvictStale,
			&cfg.NeighFlushEvictStale, true),
		envx.BoolKnob(envnames.EnvNeighborFlushEvictNudFailed,
			&cfg.NeighFlushEvictNudFailed, true),
		envx.BoolKnob(envnames.EnvNeighborFlushEvictReachable,
			&cfg.NeighFlushEvictReachable, false),
		{Name: envnames.EnvNeighborFlushCooldownMin, Resolve: func(name string) {
			// Minutes knob (the *_MIN naming contract) — bare int
			// minutes, <=0/unparseable → kernelfail's 30m default.
			if n, err := strconv.Atoi(envx.String(name, "")); err == nil && n > 0 {
				cfg.NeighFlushCooldown = time.Duration(n) * time.Minute
			} else {
				cfg.NeighFlushCooldown = kernelfail.DefaultNeighFlushCooldown
			}
		}},
		// Default to 0 ("fall back to NeighGCThresh3Ceiling") so
		// NODE_HOST_AGENT_NEIGH_GC_THRESH3_CEILING remains effective
		// unless a per-family override is explicitly set.
		envx.IntKnob(envnames.EnvNeighborFlushArpCeiling,
			&cfg.NeighFlushArpCeiling, 0),
		envx.IntKnob(envnames.EnvNeighborFlushNdiscCeiling,
			&cfg.NeighFlushNdiscCeiling, 0),
		envx.BoolKnob(envnames.EnvNeighborFlushTableFulls,
			&cfg.NeighFlushTableFulls, true),
		envx.IntKnob(envnames.EnvNICCarrierFlapThreshold,
			&cfg.NICCarrierFlapThreshold, kernelfail.DefaultNICCarrierFlapThreshold),
		envx.IntKnob(envnames.EnvNICTxTimeoutThreshold,
			&cfg.NICTxTimeoutThreshold, kernelfail.DefaultNICTxTimeoutThreshold),
		envx.IntKnob(envnames.EnvNICCRErrorThreshold,
			&cfg.NICCRErrorThreshold, kernelfail.DefaultNICCRErrorThreshold),
		// P2.12 GPU PCIe census — the mode knob is shared with
		// workerhygiene's GPU guard (one env contract); auto is the
		// zero value so bare Configs stay on the cheap scan.
		{Name: envnames.EnvGPUGuardMode, Resolve: func(name string) {
			cfg.GPUGuardMode = envx.ModeEnv(name, envx.ModeAuto)
		}},
		envx.IntKnob(envnames.EnvGPUExpectedCount,
			&cfg.GPUExpectedCount, 0),
		// Wave-3 #10: kernel eBPF prog/map resource leak latch ceilings.
		envx.IntKnob(envnames.EnvEBPFProgsMax,
			&cfg.EBPFProgsMax, kernelfail.DefaultEBPFProgsMax),
		envx.IntKnob(envnames.EnvEBPFMapsMax,
			&cfg.EBPFMapsMax, kernelfail.DefaultEBPFMapsMax),
		// Wave-4 #9: host kernel drift (THP + rp_filter) auto-heal gate
		// and target THP posture (EnvTHPEnabled/EnvTHPDefrag shared with hostconfig;
		// empty when unset so VarsDir host_thp_* can take effect).
		envx.BoolKnob(envnames.EnvKernelDriftHeal,
			&cfg.KernelDriftHeal, true),
		envx.StringKnob(envnames.EnvTHPEnabled,
			&cfg.THPEnabled, ""),
		envx.StringKnob(envnames.EnvTHPDefrag,
			&cfg.THPDefrag, ""),
		// Wave-9 #16A: CPU thermal throttling / frequency-pinning guard.
		envx.DurationKnob(envnames.EnvCPUThermalThrottleWindow,
			&cfg.CPUThermalThrottleWindow, kernelfail.DefaultCPUThermalThrottleWindow),
		envx.Float64RatioKnob(envnames.EnvCPUThermalFreqMinRatio,
			&cfg.CPUThermalFreqMinRatio, kernelfail.DefaultCPUThermalFreqMinRatio),
		// Wave-9 #16B: Proactive memory fragmentation compaction guard and
		// netstack drop-pressure surge thresholds.
		envx.BoolKnob(envnames.EnvProactiveMemoryCompact,
			&cfg.ProactiveMemoryCompact, true),
		envx.IntKnob(envnames.EnvNetstackListenDropsSurge,
			&cfg.NetstackListenDropsSurge, kernelfail.DefaultNetstackListenDropsSurge),
		envx.IntKnob(envnames.EnvNetstackSynRetransSurge,
			&cfg.NetstackSynRetransSurge, kernelfail.DefaultNetstackSynRetransSurge),
		// Wave-14A: /var/run/reboot-required age threshold.
		envx.DurationKnob(envnames.EnvRebootRequiredMaxAge,
			&cfg.RebootRequiredMaxAge, kernelfail.DefaultRebootRequiredMaxAge),
		// Wave-15: P0-2 kubelet posture, P1-3 orphan RBD + dm-multipath, P1-4 conntrack/IPVS.
		{Name: envnames.EnvKubeletPostureEnabled, Resolve: func(name string) {
			cfg.KubeletPostureMode = envx.ModeEnv(name, envx.ModeOn)
		}},
		{Name: envnames.EnvOrphanRBDEnabled, Resolve: func(name string) {
			cfg.OrphanRBDMode = envx.ModeEnv(name, envx.ModeOn)
		}},
		envx.DurationKnob(envnames.EnvOrphanRBDMinAge,
			&cfg.OrphanRBDMinAge, kernelfail.DefaultOrphanRBDMinAge),
		{Name: envnames.EnvMultipathGuardEnabled, Resolve: func(name string) {
			cfg.MultipathGuardMode = envx.ModeEnv(name, envx.ModeOn)
		}},
		{Name: envnames.EnvConntrackHashsizeGuardEnabled, Resolve: func(name string) {
			cfg.ConntrackHashsizeGuardMode = envx.ModeEnv(name, envx.ModeOn)
		}},
		envx.BoolKnob(envnames.EnvConntrackHashsizeGrowEnabled,
			&cfg.ConntrackHashsizeGrowEnabled, false),
		{Name: envnames.EnvIPVSConnReuseGuardEnabled, Resolve: func(name string) {
			cfg.IPVSConnReuseGuardMode = envx.ModeEnv(name, envx.ModeOn)
		}},
		envx.ListKnob(envnames.EnvKernelModuleAllowlist, &cfg.KernelModuleAllowlist),
		envx.Int64Knob(envnames.EnvVMMaxMapCountFloor,
			&cfg.MaxMapCountFloor, kernelfail.DefaultMaxMapCountFloor),
	})
	return cfg
}
