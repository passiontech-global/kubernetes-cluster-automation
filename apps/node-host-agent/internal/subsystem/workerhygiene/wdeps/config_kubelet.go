// config_kubelet.go — the kubelet-domain knobs: KubeletConfig, its
// defaults and its NODE_HOST_AGENT_* env rows (secure-port probes,
// the T15 watchdog-feeder cadence/gates and host list). The pods dir
// promoted to the top-level Config (kubelet + runtime both read it).
package wdeps

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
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
		envx.StringKnob(envnames.EnvKubeletConfigPath, &k.KubeletConfigPath, ""),
		envx.StringKnob(envnames.EnvLogindConfDir, &k.LogindConfDir,
			d.PathJoin("/etc/systemd")),
	}
}

// KubeletCmdlineInfo holds kubelet CLI flags relevant to Wave 3 posture
// checks (--config and --resolv-conf).
type KubeletCmdlineInfo struct {
	ConfigPath    string
	HasResolvConf bool
	ResolvConf    string
}

var defaultKubeletConfigCandidates = []string{
	"/run/k0s/kubelet-config.yaml",
	"/var/lib/k0s/kubelet-config.yaml",
	"/run/k0s/kubelet/config.yaml",
	"/var/lib/k0s/kubelet/config.yaml",
}

// InspectKubeletCmdline scans live /proc/<pid> entries for the host kubelet
// process and extracts its --config and --resolv-conf flags.
func (d *Deps) InspectKubeletCmdline(e *CycleEnv) KubeletCmdlineInfo {
	pids, ok := d.CyclePIDs(e)
	if !ok || len(pids) == 0 {
		return KubeletCmdlineInfo{}
	}
	sorted := slices.Clone(pids)
	slices.Sort(sorted)

	var fallbackArgv []string
	parseFlags := func(argv []string) KubeletCmdlineInfo {
		var info KubeletCmdlineInfo
		for i := 0; i < len(argv); i++ {
			arg := argv[i]
			switch {
			case strings.HasPrefix(arg, "--config="):
				info.ConfigPath = strings.TrimSpace(strings.TrimPrefix(arg, "--config="))
			case arg == "--config" && i+1 < len(argv):
				i++
				info.ConfigPath = strings.TrimSpace(argv[i])
			case strings.HasPrefix(arg, "--resolv-conf="):
				info.HasResolvConf = true
				info.ResolvConf = strings.TrimSpace(strings.TrimPrefix(arg, "--resolv-conf="))
			case arg == "--resolv-conf" && i+1 < len(argv):
				i++
				info.HasResolvConf = true
				info.ResolvConf = strings.TrimSpace(argv[i])
			}
		}
		return info
	}

	for _, pid := range sorted {
		st, sok := d.Proc.Stat(pid)
		if !sok || !st.HasComm || st.Comm != "kubelet" {
			continue
		}
		if cg, cerr := os.ReadFile(d.Proc.File(pid, "cgroup")); cerr == nil {
			s := string(cg)
			if strings.Contains(s, "kubepods") {
				continue
			}
			argv := d.Proc.CmdlineIfUnblocked(pid, st, true)
			if len(argv) == 0 {
				continue
			}
			if strings.Contains(s, "k0sworker.service") || strings.Contains(s, "k0scontroller.service") {
				return parseFlags(argv)
			}
			if fallbackArgv == nil {
				fallbackArgv = argv
			}
			continue
		}
		argv := d.Proc.CmdlineIfUnblocked(pid, st, true)
		if len(argv) > 0 && fallbackArgv == nil {
			fallbackArgv = argv
		}
	}
	if fallbackArgv != nil {
		return parseFlags(fallbackArgv)
	}
	return KubeletCmdlineInfo{}
}

func resolveKubeletHostPath(hostRoot, hostPath string) string {
	if hostPath == "" || strings.ContainsRune(hostPath, 0) || !filepath.IsAbs(hostPath) {
		return ""
	}
	for _, seg := range strings.Split(filepath.ToSlash(hostPath), "/") {
		if seg == ".." {
			return ""
		}
	}
	cleaned := filepath.Clean(hostPath)
	if hostRoot == "" || filepath.Clean(hostRoot) == "/" {
		return cleaned
	}
	hr := filepath.Clean(hostRoot)
	if cleaned == hr || strings.HasPrefix(cleaned, hr+string(filepath.Separator)) {
		return cleaned
	}
	return filepath.Join(hr, strings.TrimPrefix(cleaned, "/"))
}

// KubeletConfigCandidates returns the kubelet config YAML paths to probe.
// When KubeletConfigPath is explicitly configured, only that path is returned.
// When unset, live kubelet `--config=` (resolved under HostRoot) is tried first,
// followed by standard k0s kubelet-config.yaml paths under HostRoot.
func (d *Deps) KubeletConfigCandidates(e *CycleEnv) []string {
	if p := d.Cfg.Kubelet.KubeletConfigPath; p != "" {
		return []string{p}
	}
	var out []string
	add := func(p string) {
		if p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	info := d.InspectKubeletCmdline(e)
	if info.ConfigPath != "" {
		add(resolveKubeletHostPath(d.Cfg.HostRoot, info.ConfigPath))
	}
	for _, cand := range defaultKubeletConfigCandidates {
		add(resolveKubeletHostPath(d.Cfg.HostRoot, cand))
	}
	return out
}
