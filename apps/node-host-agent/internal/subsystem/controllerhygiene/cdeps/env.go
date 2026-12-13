package cdeps

import (
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/k0sconfig"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostctx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/sdnotify"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// EnvDeps carries the non-env inputs ConfigFromEnv needs — the values
// cmd/agent used to splice into Config directly. It embeds the shared
// hostctx.Deps watchdog/host-context bundle: the parsed
// node-watchdog.conf the env → conf → package-default chains fall
// through to (may be nil, treated as an empty conf), its per-cycle
// reloader (Config.WatchdogSrc), the shared watchdog state dir/log
// file, the systemd client, the shared journal-unreadable detector
// inputs, and the HostPath join — all via field promotion. HostRoot
// itself is NOT consumed: every host-fs path in the config is
// PathJoin()-derived, and the ShouldRun(hostRoot) enable-gate stays
// in the caller.
type EnvDeps struct {
	hostctx.Deps
	// Coord is the optional L1↔L3 nodecoord handle — cmd/agent
	// builds it via nodecoord.NewKube; nil leaves the maintenance
	// hold disabled (tests, minimal wiring).
	Coord *nodecoord.Coord
	// Client / ClientFn provide typed Kubernetes API access for HA
	// etcd defrag Lease serialization.
	Client       kubernetes.Interface
	KubeClientFn func() (kubernetes.Interface, error)
}

// ConfigFromEnv resolves every NODE_HOST_AGENT_* knob controllerhygiene
// reads and returns a Config ready for New — the env contract lives in
// the package, not in cmd/agent. The enable gate
// (NODE_HOST_AGENT_ENABLE_CONTROLLERHYGIENE "auto"/ShouldRun) plus the
// New error path stay in the caller. Fields wiring never set
// (Hub.SelfEndpoint, KineTTL.MinProcAge, KinePool.DBPortFallback,
// OOMLoop shield adjs, the Feeder probe/remediate cadence knobs,
// EtcdGuard.MinRun, the CPFreeze/PKIDrift knobs, …) stay zero —
// New's applyDefaults fills them exactly as before.
//
// d.PathJoin (the nil-safe HostPath join) — NOT the package
// defaults — supplies the host-fs paths: defaultKubeconfig &
// friends hardcode the "/host" prefix and would be wrong on a
// standalone host (hostRoot "/").
func ConfigFromEnv(d EnvDeps) Config {
	// wd is the watchdogconf middle layer of the env → conf →
	// package-default chains; a nil Watchdog dep is an empty conf.
	var wd watchdogconf.Config
	if d.Watchdog != nil {
		wd = *d.Watchdog
	}
	cfg := Config{
		Base:            subframe.FromDeps(d.Deps),
		StartupWatchdog: d.Watchdog,
		Coord:           d.Coord,
		NodeName:        d.NodeName,
		KubeClient:      d.Client,
		KubeClientFn:    d.KubeClientFn,
		// No env knob — PathJoin-derived like the Admin* paths.
		K0sControllerUnitFile: d.PathJoin("/etc/systemd/system/k0scontroller.service"),
		// The snapshot verifier's second default dir is a host path —
		// PathJoin-derived or the DaemonSet would scan the pod's
		// (empty) /var/backups/etcd instead of the host's.
		EtcdBackupDir: d.PathJoin("/var/backups/etcd"),
		OOMLoop: OOMLoopConfig{
			// No env knob — PathJoin-derived.
			CGroupEventsFile: d.PathJoin("/sys/fs/cgroup/system.slice/" +
				"k0scontroller.service/memory.events"),
		},
		// Admin* paths derive from cfg.K0sDir below (post-envx) so
		// NODE_HOST_AGENT_K0S_DIR overrides relocate admin.conf / PKI too.
		// Same contract for the konnectivity UDS root and the kine
		// cert dir — defaultK0sRunDir ("/host/run/k0s") and the
		// applyPKIDriftDefaults prefix ("/host/etc/kine/pki") would
		// 404 a standalone host (hostRoot "/").
		K0sRunDir:     d.PathJoin("/run/k0s"),
		K0sConfigFile: d.PathJoin(k0sconfig.DefaultConfigFile),
		KineSeqHole: KineSeqHoleConfig{
			GuardStateDir: d.PathJoin("/var/lib/kine-compact-guard"),
		},
		PKIDrift: PKIDriftConfig{
			KinePKIDir: d.PathJoin("/etc/kine/pki"),
		},
		// hostctx already resolved NODE_HOST_AGENT_TEXTFILE_DIR with
		// the shared hostPath default — the prom writers must honor
		// the same override, not re-derive the dir.
		TextfileDir: d.TextfileDir,
		Feeder: FeederConfig{
			RemediatePeerFile: d.PathJoin("/etc/default/k0scontroller-watchdog"),
		},
		JournalDirs:             d.JournalDirs,
		JournalUnreadableNeeded: d.JournalUnreadableNeeded,
	}
	// The env surface, one row per knob in declaration order.
	var haproxyDrainArb bool
	envx.Apply([]envx.Knob{
		envx.DurationKnob(envnames.EnvControllerInterval, &cfg.Interval, defaultInterval),
		envx.StringKnob(envnames.EnvProcRoot, &cfg.ProcRoot, defaultProcRoot),
		// env → wdCfg → package defaults; SelfAPI stays EMPTY when
		// neither is set (the solo/dead-fallback fences gate on
		// non-empty — a made-up identity would crown every
		// unconfigured controller first-hub).
		envx.OrKnob(envnames.EnvAPISelf, &cfg.Hub.SelfAPI, wd.APISelf),
		envx.OrKnob(envnames.EnvAPIPeer, &cfg.Hub.PeerAPI, wd.APIPeer),
		envx.OrKnob(envnames.EnvKineDBProbe, &cfg.Hub.KineDBProbe, wd.KineDBProbe),
		envx.OrKnob(envnames.EnvSig13Autofix, &cfg.Sig13.Mode, wd.Sig13Autofix),
		envx.IntOrKnob(envnames.EnvStaleMinErrs, &cfg.Sig13.StaleMinErrs,
			wd.Sig13StaleMinErrs, defaultStaleMinErrs),
		envx.Int64OrKnob(envnames.EnvGapMin, &cfg.Sig13.GapMin,
			wd.Sig13GapMin, defaultGapMin),
		envx.IntOrKnob(envnames.EnvGapCycles, &cfg.Sig13.GapCycles,
			wd.Sig13GapCycles, defaultGapCycles),
		envx.IntOrKnob(envnames.EnvFrozenCycles, &cfg.Sig13.FrozenCycles,
			wd.Sig13FrozenCycles, defaultFrozenCycles),
		envx.IntOrKnob(envnames.EnvSoloCycles, &cfg.Sig13.SoloCycles,
			wd.Sig13SoloCycles, defaultSoloCycles),
		envx.DurOrKnob(envnames.EnvSig13MinRestartS, &cfg.Sig13.MinRestart,
			wd.Sig13MinRestartS, defaultMinRestart),
		envx.OrKnob(envnames.EnvKineTTLAutofix, &cfg.KineTTL.Mode, wd.KineTTLAutofix),
		envx.DurOrKnob(envnames.EnvKineTTLMinRestartS, &cfg.KineTTL.MinRestart,
			wd.KineTTLMinRestartS, defaultTTLMinRestart),
		envx.DurOrKnob(envnames.EnvKineTTLCtlRestartS, &cfg.KineTTL.CtlRestart,
			wd.KineTTLCtlRestartS, defaultTTLCtlRestart),
		envx.IntOrKnob(envnames.EnvKineTTLRewedgeCycles, &cfg.KineTTL.RewedgeCycles,
			wd.KineTTLRewedgeCycle, defaultTTLRewedgeCycles),
		envx.OrKnob(envnames.EnvKinePoolAutofix, &cfg.KinePool.Mode, wd.KinePoolAutofix),
		envx.IntOrKnob(envnames.EnvKinePoolMaxConns, &cfg.KinePool.MaxConns,
			wd.KinePoolMaxConns, defaultPoolMaxConns),
		envx.IntOrKnob(envnames.EnvKinePoolCycles, &cfg.KinePool.Cycles,
			wd.KinePoolCycles, defaultPoolCycles),
		envx.DurOrKnob(envnames.EnvKinePoolMinRestartS, &cfg.KinePool.MinRestart,
			wd.KinePoolMinRestartS, defaultPoolMinRestart),
		envx.OrKnob(envnames.EnvOomloopAutofix, &cfg.OOMLoop.Mode, wd.OOMLoopAutofix),
		envx.IntOrKnob(envnames.EnvOomloopMinKills, &cfg.OOMLoop.MinKills,
			wd.OOMLoopMinKills, DefaultOOMMinKills),
		envx.DurOrKnob(envnames.EnvOomloopWindowS, &cfg.OOMLoop.Window,
			wd.OOMLoopWindowS, defaultOOMWindow),
		envx.BoolKnob(envnames.EnvControllerInsecureTLS, &cfg.InsecureTLS, true),
		envx.BoolKnob(envnames.EnvEnableFeeder, &cfg.Feeder.Enabled, true),
		// NOTIFY_SOCKET is a systemd contract, not a
		// NODE_HOST_AGENT_* knob — the const lives in
		// platform/sdnotify; read it directly.
		{Name: sdnotify.SocketEnv, Resolve: func(k string) {
			cfg.Feeder.NotifySocket = os.Getenv(k)
		}},
		// PathJoin default — NOT defaultK0sDir, which hardcodes "/host".
		envx.StringKnob(envnames.EnvK0sDir, &cfg.K0sDir,
			d.PathJoin("/var/lib/k0s")),
		envx.StringKnob(envnames.EnvEtcdEndpoint, &cfg.EtcdGuard.Endpoint, DefaultEtcdEndpoint),
		envx.Int64Knob(envnames.EnvEtcdDBSizeLimit, &cfg.EtcdGuard.DBSizeLimit, 0),
		envx.DurationKnob(envnames.EnvEtcdLearnerMaxAge, &cfg.EtcdGuard.LearnerMaxAge, defaultEtcdLearnerMaxAge),
		{Name: envnames.EnvEtcdFsyncP99MaxSeconds, Resolve: func(name string) {
			cfg.EtcdGuard.FsyncP99MaxSeconds = defaultEtcdFsyncP99MaxSec
			if v := envx.String(name, ""); v != "" {
				if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 &&
					!math.IsNaN(f) && !math.IsInf(f, 0) && f <= 1.0 {
					cfg.EtcdGuard.FsyncP99MaxSeconds = f
				} else {
					envx.Warnf("invalid %s (want 0 < f <= 1): %q — using default", name, v)
				}
			}
		}},
		envx.StringKnob(envnames.EnvEtcdMetricsURL, &cfg.EtcdGuard.MetricsURL, DefaultEtcdMetricsURL),
		// embedded etcd fragmentation-ratio auto-defrag knobs.
		{Name: envnames.EnvEtcdDefragMinSizeMiB, Resolve: func(name string) {
			cfg.EtcdGuard.DefragMinSizeMiB = DefaultEtcdDefragMinSizeMiB
			cfg.EtcdGuard.defragMinSizeSet = true
			if v := envx.String(name, ""); v != "" {
				if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
					cfg.EtcdGuard.DefragMinSizeMiB = n
				}
			}
		}},
		{Name: envnames.EnvEtcdDefragFragRatio, Resolve: func(name string) {
			cfg.EtcdGuard.DefragFragRatio = DefaultEtcdDefragFragRatio
			if v := envx.String(name, ""); v != "" {
				if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 &&
					!math.IsNaN(f) && !math.IsInf(f, 0) && f <= 1.0 {
					cfg.EtcdGuard.DefragFragRatio = f
				} else {
					envx.Warnf("invalid %s (want 0 < f <= 1): %q — using default", name, v)
				}
			}
		}},
		envx.DurationKnob(envnames.EnvEtcdDefragCooldown, &cfg.EtcdGuard.DefragCooldown, DefaultEtcdDefragCooldown),
		envx.BoolKnob(envnames.EnvEtcdDeadLearnerRemoveEnabled, &cfg.EtcdGuard.DeadLearnerRemoveEnabled, false),
		// konnectivity-server goroutine & RSS leak guard knobs.
		{Name: envnames.EnvKonnectivityMaxGoroutines, Resolve: func(name string) {
			cfg.CPFreeze.KonnectivityMaxGoroutines = DefaultKonnectivityMaxGoroutines
			cfg.CPFreeze.konnMaxGoroutinesSet = true
			if v := envx.String(name, ""); v != "" {
				if n, err := strconv.Atoi(v); err == nil && n >= 0 {
					cfg.CPFreeze.KonnectivityMaxGoroutines = n
				}
			}
		}},
		{Name: envnames.EnvKonnectivityMaxRSSMiB, Resolve: func(name string) {
			cfg.CPFreeze.KonnectivityMaxRSSMiB = DefaultKonnectivityMaxRSSMiB
			cfg.CPFreeze.konnMaxRSSMiBSet = true
			if v := envx.String(name, ""); v != "" {
				if n, err := strconv.Atoi(v); err == nil && n >= 0 {
					cfg.CPFreeze.KonnectivityMaxRSSMiB = n
				}
			}
		}},
		// HA-gated kine RSS leak guard knobs.
		{Name: envnames.EnvKineMaxRSSMiB, Resolve: func(name string) {
			cfg.KineRSS.MaxRSSMiB = DefaultKineMaxRSSMiB
			cfg.KineRSS.maxRSSMiBSet = true
			if v := envx.String(name, ""); v != "" {
				if n, err := strconv.Atoi(v); err == nil && n >= 0 {
					cfg.KineRSS.MaxRSSMiB = n
				}
			}
		}},
		envx.DurationKnob(envnames.EnvKineRSSCooldown, &cfg.KineRSS.Cooldown, DefaultKineRSSCooldown),
		envx.BoolKnob(envnames.EnvKineSeqHoleRecoverEnabled, &cfg.KineSeqHole.RecoverEnabled, false),
		// spof-streak + backup-health: the single-controller SPOF override
		// (0 = auto — an unset PeerAPI means single-controller) and
		// the etcd snapshot verifier dir ("" = the k0s defaults).
		envx.IntKnob(envnames.EnvTotalControllers, &cfg.TotalControllers, 0),
		envx.StringKnob(envnames.EnvEtcdSnapshotDir, &cfg.EtcdSnapshotDir, ""),
		envx.DurationKnob(envnames.EnvEtcdBackupMaxAge, &cfg.EtcdGuard.BackupMaxAge, DefaultEtcdBackupMaxAge),
		envx.StringKnob(envnames.EnvEtcdBackupOffNodeMarker, &cfg.EtcdGuard.BackupOffNodeMarker, ""),
		// ccm-lease-loss guard knobs (env > watchdogconf > defaults).
		{Name: envnames.EnvCCMLeaseLossEnabled, Resolve: func(name string) {
			cfg.CCMLeaseLoss.Enabled = wd.CCMLeaseLossEnabled
			if v := strings.TrimSpace(envx.String(name, "")); v != "" {
				if b, err := strconv.ParseBool(v); err == nil {
					cfg.CCMLeaseLoss.Enabled = b
					cfg.CCMLeaseLoss.enabledEnvSet = true
				} else {
					envx.Warnf("invalid %s (want bool): %q — using conf/default", name, v)
				}
			}
		}},
		{Name: envnames.EnvCCMLeaseLossWindow, Resolve: func(name string) {
			cfg.CCMLeaseLoss.Window = defaultCCMLeaseLossWindow
			if wd.CCMLeaseLossWindow != "" {
				if dur, err := time.ParseDuration(wd.CCMLeaseLossWindow); err == nil && dur > 0 {
					cfg.CCMLeaseLoss.Window = dur
				}
			}
			if v := strings.TrimSpace(envx.String(name, "")); v != "" {
				if dur, err := time.ParseDuration(v); err == nil && dur > 0 {
					cfg.CCMLeaseLoss.Window = dur
					cfg.CCMLeaseLoss.windowEnvSet = true
				} else {
					envx.Warnf("invalid %s (want duration > 0): %q — using conf/default", name, v)
				}
			}
		}},
		{Name: envnames.EnvCCMLeaseLossMaxFailures, Resolve: func(name string) {
			cfg.CCMLeaseLoss.MaxFailures = defaultCCMLeaseLossMaxFailures
			if wd.CCMLeaseLossMaxFailures > 0 {
				cfg.CCMLeaseLoss.MaxFailures = wd.CCMLeaseLossMaxFailures
			}
			if v := strings.TrimSpace(envx.String(name, "")); v != "" {
				if n, err := strconv.Atoi(v); err == nil && n > 0 {
					cfg.CCMLeaseLoss.MaxFailures = n
					cfg.CCMLeaseLoss.maxFailuresEnvSet = true
				} else {
					envx.Warnf("invalid %s (want int > 0): %q — using conf/default", name, v)
				}
			}
		}},
		{Name: envnames.EnvCCMLeaseLossAutofix, Resolve: func(name string) {
			cfg.CCMLeaseLoss.Mode = ModeObserve
			if wd.CCMLeaseLossAutofix != "" {
				cfg.CCMLeaseLoss.Mode = wd.CCMLeaseLossAutofix
			}
			if v := strings.TrimSpace(envx.String(name, "")); v != "" {
				cfg.CCMLeaseLoss.Mode = v
				cfg.CCMLeaseLoss.modeEnvSet = true
			}
		}},
		envx.BoolKnob(envnames.EnvAuditLogRelief, &cfg.AuditLogReliefEnabled, false),
		envx.StringKnob(envnames.EnvAuditLogDir, &cfg.AuditLogDir, ""),
		envx.BoolKnob(envnames.EnvHaproxyDrainArbitrationEnabled, &haproxyDrainArb, true),
	})
	cfg.CCMLeaseLoss.DrainArbitrationEnabled = &haproxyDrainArb
	sockPath := "/run/api-local-lb-admin.sock"
	if wd.APILBSocket != "" {
		sockPath = wd.APILBSocket
	}
	cfg.CCMLeaseLoss.SocketPath = d.PathJoin(sockPath)
	cfg.CCMLeaseLoss.BackendName = defaultCCMLeaseLossBackend
	if wd.APILBBackend != "" {
		cfg.CCMLeaseLoss.BackendName = wd.APILBBackend
	}
	if len(wd.APILBServers) > 0 {
		cfg.CCMLeaseLoss.Servers = append([]watchdogconf.APIBackend(nil), wd.APILBServers...)
	} else if len(wd.APIBackends) > 0 {
		cfg.CCMLeaseLoss.Servers = append([]watchdogconf.APIBackend(nil), wd.APIBackends...)
	}
	cfg.AdminKubeconfig = filepath.Join(cfg.K0sDir, "pki", "admin.conf")
	cfg.AdminCert = filepath.Join(cfg.K0sDir, "pki", "admin.crt")
	cfg.AdminKey = filepath.Join(cfg.K0sDir, "pki", "admin.key")
	cfg.AdminCA = filepath.Join(cfg.K0sDir, "pki", "ca.crt")
	return cfg
}
