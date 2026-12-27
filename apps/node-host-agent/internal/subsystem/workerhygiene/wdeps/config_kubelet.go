// config_kubelet.go — the kubelet-domain knobs: KubeletConfig, its
// defaults and its NODE_HOST_AGENT_* env rows (secure-port probes,
// the T15 watchdog-feeder cadence/gates and host list). The pods dir
// promoted to the top-level Config (kubelet + runtime both read it).
package wdeps

import (
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// KubeletConfig groups the kubelet-side knobs: the 05/06 stall and
// watch-wedge probes, the A4 syncloop probe auth, and the T15
// watchdog-feeder cadence/gates.
type KubeletConfig struct {
	HealthzURL  string        // kubelet :10250 probe (05)
	WatchMinAge time.Duration // pod age without pod dir → watch wedge (06)
	// WatchdogHosts is the cluster var systemd_watchdog_hosts —
	// the T15 opt-in host list the shell feeder unit gated on (wired
	// by main from the vars dir / env). The feeder activates when this
	// node is listed here OR by default on any worker node
	// (K0sWorkerUnitFile present) — in the agent port the T15 pilot
	// graduated fleet-wide, so an empty list never disables it.
	WatchdogHosts []string
	WdInterval    time.Duration // feeder probe cadence (15s)
	WdMaxFail     int           // consecutive fails → remediate gates (4 = ~60s)
	WdProbeURL    string        // kubelet :10248 healthz — body must be "ok"
	// WdReprobeGap is the sleep between the remediate Gate-0
	// re-probes — the shell's "probe twice 3s apart" self-correct
	// window before any gate runs.
	WdReprobeGap time.Duration
	// APIFallbackURL is the G4 last-resort /livez target when no
	// API backends are configured (worker-local api-local-lb :7443).
	APIFallbackURL string
	SyncloopURL    string // kubelet :10250 /healthz/syncloop (PLEG)
	// TokenPath is the bearer-token file attached to kubelet's
	// secure-port probes — kubelet denies anonymous /healthz access,
	// so the syncloop probe authenticates with the pod SA token
	// (requires get on nonResourceURL /healthz/syncloop). Empty or
	// unreadable → the probe runs unauthenticated and 401/403
	// answers mark the check inconclusive, not down.
	TokenPath string
	// MetricsURL is the kubelet :10250 /metrics endpoint the
	// syncloop check scrapes for the PLEG relist/last-seen series —
	// same bearer auth as the syncloop probe. No env row (the URL
	// is a wiring constant like APIFallbackURL).
	MetricsURL string
	// ServeAddr is the kubelet serving TLS endpoint for cert expiry
	// and reload-drift comparison against PKIDir (127.0.0.1:10250).
	ServeAddr string
	// PKIDir holds kubelet-client-current.pem and
	// kubelet-server-current.pem on k0s workers.
	PKIDir string
	// CertMinDays is the minimum days remaining before
	// worker-kubelet-cert-expiring latches (default 14).
	CertMinDays int
	// KubeletDir is the host kubelet state directory holding
	// cpu_manager_state and memory_manager_state checkpoints.
	KubeletDir string
	// CheckpointHealEnabled enables opt-in (default OFF) atomic backup,
	// unlink, and k0sworker restart when kubelet manager checkpoint state
	// mismatches host hardware and 0 live Guaranteed containers exist
	// (also controllable via WD_SIG_KUBELET_CHECKPOINT_HEAL=on|off).
	CheckpointHealEnabled bool
	// KubeletConfigPath is the host kubelet configuration YAML read by
	// Wave 3 shutdownGracePeriod and resolvConf posture checks.
	KubeletConfigPath string
	// LogindConfDir is the host /etc/systemd directory holding logind.conf
	// and logind.conf.d/*.conf (default /host/etc/systemd in DaemonSet).
	LogindConfDir string
}

func (k *KubeletConfig) applyDefaults() {
	if k.HealthzURL == "" {
		k.HealthzURL = DefaultKubeletHealthzURL
	}
	if k.WatchMinAge <= 0 {
		k.WatchMinAge = defaultKubeletWatchMinAge
	}
	if k.WdInterval <= 0 {
		k.WdInterval = defaultKubeletWdInterval
	}
	if k.WdMaxFail <= 0 {
		k.WdMaxFail = DefaultKubeletWdMaxFail
	}
	if k.WdProbeURL == "" {
		k.WdProbeURL = defaultKubeletWdProbeURL
	}
	if k.WdReprobeGap <= 0 {
		k.WdReprobeGap = defaultKubeletWdReprobeGap
	}
	if k.APIFallbackURL == "" {
		k.APIFallbackURL = defaultAPIFallbackURL
	}
	if k.SyncloopURL == "" {
		k.SyncloopURL = defaultKubeletSyncloopURL
	}
	if k.MetricsURL == "" {
		k.MetricsURL = defaultKubeletMetricsURL
	}
	if k.TokenPath == "" {
		k.TokenPath = DefaultKubeletTokenPath
	}
	if k.ServeAddr == "" {
		k.ServeAddr = defaultKubeletServeAddr
	}
	if k.PKIDir == "" {
		k.PKIDir = defaultKubeletPKIDir
	}
	if k.KubeletDir == "" {
		k.KubeletDir = defaultKubeletDir
	}
	if k.CertMinDays <= 0 {
		k.CertMinDays = defaultKubeletCertMinDays
	}
	if k.KubeletConfigPath == "" {
		k.KubeletConfigPath = "/host/var/lib/k0s/kubelet-config.yaml"
	}
	if k.LogindConfDir == "" {
		k.LogindConfDir = "/host/etc/systemd"
	}
}

// envKnobs returns the kubelet domain's NODE_HOST_AGENT_* env rows —
// the secure-port probe auth and the T15 watchdog-hosts resolution,
// which needs the EnvDeps vars dir / node name for the cluster.yaml
// fallback.
func (k *KubeletConfig) envKnobs(d EnvDeps) []envx.Knob {
	return []envx.Knob{
		// A4 probes: kubelet :10250 denies anonymous healthz, so
		// the syncloop probe authenticates with the pod SA token.
		envx.StringKnob(envnames.EnvKubeletSyncloopURL, &k.SyncloopURL, ""),
		envx.OrKnob(envnames.EnvKubeletTokenFile, &k.TokenPath,
			DefaultKubeletTokenPath),
		// T15 opt-in host list: env override →
		// systemd_watchdog_hosts out of the vars dir
		// (cluster.yaml) — resolved by KubeletWatchdogHosts (env.go).
		// Absent vars dir is not an error — the feeder self-gates on
		// k0sworker.service anyway.
		{Name: envnames.EnvKubeletWatchdogHosts, Resolve: func(string) {
			k.WatchdogHosts = KubeletWatchdogHosts(d.VarsDir, d.NodeName)
		}},
		envx.StringKnob(envnames.EnvKubeletPKIDir, &k.PKIDir,
			d.PathJoin("/var/lib/k0s/kubelet/pki")),
		envx.IntKnob(envnames.EnvKubeletCertMinDays, &k.CertMinDays,
			defaultKubeletCertMinDays),
		envx.StringKnob(envnames.EnvKubeletDir, &k.KubeletDir,
			d.PathJoin("/var/lib/k0s/kubelet")),
		envx.BoolKnob(envnames.EnvKubeletCheckpointHeal, &k.CheckpointHealEnabled, false),
		envx.StringKnob(envnames.EnvKubeletConfigPath, &k.KubeletConfigPath,
			d.PathJoin("/var/lib/k0s/kubelet-config.yaml")),
		envx.StringKnob(envnames.EnvLogindConfDir, &k.LogindConfDir,
			d.PathJoin("/etc/systemd")),
	}
}
