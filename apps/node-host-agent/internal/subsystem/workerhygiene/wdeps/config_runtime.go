// config_runtime.go — the runtime-resource guard paths:
// RuntimeConfig, its defaults and its NODE_HOST_AGENT_CGROUP_ROOT /
// NODE_HOST_AGENT_SYSTEMD_SESSIONS_DIR env rows (the cgroup-v2
// unified hierarchy root and the logind session dir the six
// runtime-resource guards scan).
package wdeps

import (
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// RuntimeConfig groups the runtime-resource guard paths — the
// cgroup-v2 unified hierarchy root (dying-descendant guard +
// memory.reclaim writes) and the logind session dir the session
// janitor scans. Everything else the guards touch lives under
// already-shared roots (ProcRoot for diskstats/PSI/sysctls,
// WatchdogStateDir for markers, SysClassNet for the neb1 gate).
type RuntimeConfig struct {
	// Both paths default through ConfigFromEnv: hostPath-joined
	// defaults behind NODE_HOST_AGENT_CGROUP_ROOT /
	// NODE_HOST_AGENT_SYSTEMD_SESSIONS_DIR; a direct-New caller
	// gets the unprefixed host paths from applyDefaults.
	CgroupRoot  string // cgroup v2 root ("/host/sys/fs/cgroup" in-pod)
	SessionsDir string // /run/systemd/sessions on the host
	// SATokenMinTTLSec is the sa-token-ttl floor: a Running pod whose
	// projected SA token expires in less than this many seconds
	// gets a SATokenRotationStalled event + a resync nudge.
	SATokenMinTTLSec int64
	// Wave-13A remediation switches: CgroupThawEnabled defaults true (opt-out
	// with "false"); PidsPressureEvictEnabled remains opt-in (default false).
	CgroupThawEnabled        bool
	PidsPressureEvictEnabled bool

	// Wave-15 guards: P0-5 daemon FD / containerd meta.db pressure (DefaultOn=true)
	// and P2-1 emptyDir {medium: Memory} tmpfs usage (DefaultOn=true).
	DaemonFDPressureMode         envx.Mode
	ContainerdMetaDBCeilingBytes int64
	ContainerdMetaDBLatencyFloor time.Duration
	EmptyDirMemoryMode           envx.Mode
	EmptyDirMemoryUnboundedBytes int64
	// P0-2: opt-in lazy unmount of confirmed orphaned stale network/FUSE mounts (default false).
	StaleMountUmountEnabled bool
	// P14: strictly opt-in runaway-stateless pod PID/inotify shedder (default false).
	KernelResourceShedEnabled bool
	// Wave 3 (#6/#14): strictly opt-in PDB-safe pod eviction for sustained cgroup v2
	// memory.max file-backed page-cache direct-reclaim livelock (default false).
	MemoryMaxLivelockEvictEnabled bool
}

const (
	defaultContainerdMetaDBCeilingBytes = int64(1 << 30) // 1 GiB
	defaultContainerdMetaDBLatencyFloor = 500 * time.Millisecond
	defaultEmptyDirMemoryUnboundedBytes = int64(1 << 30) // 1 GiB
)

// applyDefaults fills the unprefixed host paths for direct-New
// callers — ConfigFromEnv already resolved both knobs through
// hostPath, so a non-empty field is never touched.
func (r *RuntimeConfig) applyDefaults() {
	if r.CgroupRoot == "" {
		r.CgroupRoot = defaultCgroupRoot
	}
	if r.SessionsDir == "" {
		r.SessionsDir = defaultSystemdSessionsDir
	}
	if r.SATokenMinTTLSec <= 0 {
		r.SATokenMinTTLSec = defaultSATokenMinTTLSec
	}
	if r.DaemonFDPressureMode == envx.ModeAuto {
		r.DaemonFDPressureMode = envx.ModeOn
	}
	if r.ContainerdMetaDBCeilingBytes <= 0 {
		r.ContainerdMetaDBCeilingBytes = defaultContainerdMetaDBCeilingBytes
	}
	if r.ContainerdMetaDBLatencyFloor <= 0 {
		r.ContainerdMetaDBLatencyFloor = defaultContainerdMetaDBLatencyFloor
	}
	if r.EmptyDirMemoryMode == envx.ModeAuto {
		r.EmptyDirMemoryMode = envx.ModeOn
	}
	if r.EmptyDirMemoryUnboundedBytes <= 0 {
		r.EmptyDirMemoryUnboundedBytes = defaultEmptyDirMemoryUnboundedBytes
	}
}

// envKnobs returns the runtime-resource guard env rows —
// hostPath defaults like the wiring block (the package defaults are
// unprefixed host-absolute paths; the "/host" prefix is the
// DaemonSet's, not the constant's).
func (r *RuntimeConfig) envKnobs(hostPath func(string) string) []envx.Knob {
	return []envx.Knob{
		envx.StringKnob(envnames.EnvCgroupRoot, &r.CgroupRoot,
			hostPath("/sys/fs/cgroup")),
		envx.StringKnob(envnames.EnvSystemdSessionsDir, &r.SessionsDir,
			hostPath("/run/systemd/sessions")),
		envx.Int64Knob(envnames.EnvSATokenMinTTLSec, &r.SATokenMinTTLSec,
			defaultSATokenMinTTLSec),
		envx.BoolKnob(envnames.EnvCgroupThawEnabled, &r.CgroupThawEnabled, true),
		envx.BoolKnob(envnames.EnvPidsPressureEvictEnabled, &r.PidsPressureEvictEnabled, false),
		{Name: envnames.EnvDaemonFDPressureEnabled, Resolve: func(name string) {
			r.DaemonFDPressureMode = envx.ModeEnv(name, envx.ModeOn)
		}},
		envx.Int64Knob(envnames.EnvContainerdMetaDBCeilingBytes, &r.ContainerdMetaDBCeilingBytes,
			defaultContainerdMetaDBCeilingBytes),
		envx.DurationKnob(envnames.EnvContainerdMetaDBLatencyFloor, &r.ContainerdMetaDBLatencyFloor,
			defaultContainerdMetaDBLatencyFloor),
		{Name: envnames.EnvEmptyDirMemoryEnabled, Resolve: func(name string) {
			r.EmptyDirMemoryMode = envx.ModeEnv(name, envx.ModeOn)
		}},
		envx.Int64Knob(envnames.EnvEmptyDirMemoryUnboundedBytes, &r.EmptyDirMemoryUnboundedBytes,
			defaultEmptyDirMemoryUnboundedBytes),
		envx.BoolKnob(envnames.EnvStaleMountUmountEnabled, &r.StaleMountUmountEnabled, false),
		envx.BoolKnob(envnames.EnvKernelResourceShedEnabled, &r.KernelResourceShedEnabled, false),
		envx.BoolKnob(envnames.EnvMemoryMaxLivelockEvictEnabled, &r.MemoryMaxLivelockEvictEnabled, false),
	}
}
