// envnames_hostconfig.go — the hostconfig subsystem's env
// contract. The shared EnvHostconfigVarsDir and EnvNebulaCertsDir
// live in envnames.go.
package envnames

const (
	EnvHostconfigInterval = "NODE_HOST_AGENT_HOSTCONFIG_INTERVAL"
	EnvWatchdogScriptsDir = "NODE_HOST_AGENT_WATCHDOG_SCRIPTS_DIR"

	// Wave-4 #9: transparent_hugepage convergence target overrides
	// (shared with hostmetrics/kernelfail kernel-drift detection).
	EnvTHPEnabled = "NODE_HOST_AGENT_THP_ENABLED"
	EnvTHPDefrag  = "NODE_HOST_AGENT_THP_DEFRAG"

	// P14 opt-in boot-time physical NIC RX ring sizing guard.
	EnvHostconfigNICRingTuneEnabled = "NODE_HOST_AGENT_NIC_RING_TUNE_ENABLED"
	EnvHostconfigNICRingRxMin       = "NODE_HOST_AGENT_NIC_RING_RX_MIN"

	// Wave 3 (#4): opt-in systemd-logind InhibitDelayMaxSec drop-in so
	// kubelet GracefulNodeShutdown can acquire its shutdown inhibitor lock.
	EnvHostconfigLogindInhibitEnabled  = "NODE_HOST_AGENT_LOGIND_INHIBIT_ENABLED"
	EnvHostconfigLogindInhibitDelaySec = "NODE_HOST_AGENT_LOGIND_INHIBIT_DELAY_SEC"
)
