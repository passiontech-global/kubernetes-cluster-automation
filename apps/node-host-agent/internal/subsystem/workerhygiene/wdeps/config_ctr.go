// config_ctr.go — the containerd knobs: CtrConfig and its defaults
// (the 31-ctr-tasks caps, the A3 ingest GC, the content-store prune budget and
// the KR3 meta.db probe all read this group). The socket itself
// promoted to the top-level Config (ctr + kubelet both read it) —
// its NODE_HOST_AGENT_CONTAINERD_SOCKET env row moved to
// wiringEnvKnobs with it.
package wdeps

import (
	"context"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// CtrConfig groups the containerd knobs: the 31-ctr-tasks per-cycle
// cleanup caps, the A3 ingest GC, the content prune budget and
// the KR3 meta.db journal probe.
type CtrConfig struct {
	IngestDir          string        // containerd content ingest dir (39)
	IngestMaxAge       time.Duration // ingest dir mtime older than → stale (3h)
	IngestScanInterval time.Duration // periodic rescan even under disk WM (6h)
	// IngestStaleAge is the orphan-lease age gate — a containerd
	// lease carrying no containerd.io/gc.expire label that is older
	// than this is a leaked pin on content blobs and gets reaped
	// before the store-wide prune runs (2h).
	IngestStaleAge time.Duration
	MaxTaskClean   int // wedged ctr task dir cap per cycle (31)
	MaxShimKill    int // orphan shim kill cap per cycle (31)
	// OrphanPodVolsMinAge is the orphan-pod-volumes confirm age —
	// a kubelet pod dir must be this old (dir mtime AND the
	// opv-seen-<uid> marker) before its volumes tree is reaped.
	OrphanPodVolsMinAge time.Duration
	// CSIGlobalMountUnmountEnabled opts in lazy umount -l for confirmed
	// stale CSI globalmounts (default false = detect/latch only).
	CSIGlobalMountUnmountEnabled bool
	// ImageGC* configures preemptive containerd image GC when /var/lib/k0s
	// reaches ImageGCWatermark (default 0.78, below kubelet 0.92 eviction),
	// plus optional periodic sweeps (ImageGCInterval > 0), per-repo tag
	// retention (ImageGCMaxTagsPerRepo > 0), and per-pass cap (default 20).
	ImageGCWatermark      float64
	ImageGCMinAge         time.Duration
	ImageGCCooldown       time.Duration
	ImageGCInterval       time.Duration
	ImageGCMaxTagsPerRepo int
	ImageGCMaxRemove      int
	// DetachedSnapshotGC* configures opt-in conservative cleanup of detached
	// Active containerd snapshots via Snapshots.Remove / `k0s ctr snapshots rm`.
	DetachedSnapshotGCEnabled  bool
	DetachedSnapshotGCMinAge   time.Duration
	DetachedSnapshotGCCooldown time.Duration
	// SnapshotterSockDir overrides the run dir scanned for external
	// proxy snapshotter sockets (empty falls back to Disk.HostRunDir).
	SnapshotterSockDir string
	// SysRBDDevicesDir is the host /sys/bus/rbd/devices dir (default
	// /sys/bus/rbd/devices; /host/sys/bus/rbd/devices in DaemonSet).
	SysRBDDevicesDir string
	// OrphanRBDUnmapEnabled opts in guarded graceful `rbd unmap` for
	// confirmed orphan RBD devices (default false; also controllable via
	// WD_SIG_ORPHAN_RBD_UNMAP=on).
	OrphanRBDUnmapEnabled bool
	// ConfigPath overrides the primary containerd config.toml inspected by
	// Wave 3 upgrade-readiness and RuntimeClass handler audits.
	ConfigPath string
	// MetaJournalFn is the KR3 journal probe — the cycle-shared
	// journal snapshot (`journalctl -u k0sworker -u containerd`,
	// fetched once per cycle through e.JournalOnce). nil → the
	// cycle-shared snapshot default; a nil Systemd leaves the journal
	// half of the check inconclusive (the orphan-shim half still runs).
	MetaJournalFn func(ctx context.Context) (string, error)
}

func (g *CtrConfig) applyDefaults() {
	if g.IngestDir == "" {
		g.IngestDir = defaultCtrIngestDir
	}
	if g.IngestMaxAge <= 0 {
		g.IngestMaxAge = ctrIngestMaxAge
	}
	if g.IngestScanInterval <= 0 {
		g.IngestScanInterval = ctrIngestScanInterval
	}
	if g.IngestStaleAge <= 0 {
		g.IngestStaleAge = ctrIngestStaleAge
	}
	if g.MaxTaskClean <= 0 {
		g.MaxTaskClean = defaultMaxCtrTaskClean
	}
	if g.MaxShimKill <= 0 {
		g.MaxShimKill = defaultMaxShimKill
	}
	if g.OrphanPodVolsMinAge <= 0 {
		g.OrphanPodVolsMinAge = defaultOrphanPodVolsMinAge
	}
	if g.ImageGCWatermark <= 0 {
		g.ImageGCWatermark = defaultImageGCWatermark
	}
	if g.ImageGCMinAge <= 0 {
		g.ImageGCMinAge = defaultImageGCMinAge
	}
	if g.ImageGCCooldown <= 0 {
		g.ImageGCCooldown = defaultImageGCCooldown
	}
	if g.ImageGCInterval < 0 {
		g.ImageGCInterval = defaultImageGCInterval
	}
	if g.ImageGCMaxTagsPerRepo < 0 {
		g.ImageGCMaxTagsPerRepo = defaultImageGCMaxTagsPerRepo
	}
	if g.ImageGCMaxRemove <= 0 {
		g.ImageGCMaxRemove = defaultImageGCMaxRemove
	}
	if g.DetachedSnapshotGCMinAge <= 0 {
		g.DetachedSnapshotGCMinAge = defaultDetachedSnapshotGCMinAge
	}
	if g.DetachedSnapshotGCCooldown <= 0 {
		g.DetachedSnapshotGCCooldown = defaultDetachedSnapshotGCCooldown
	}
	if g.SysRBDDevicesDir == "" {
		g.SysRBDDevicesDir = defaultSysRBDDevicesDir
	}
	if g.ConfigPath == "" {
		g.ConfigPath = "/host/etc/containerd/config.toml"
	}
}

// envKnobs returns the ctr domain's env rows — the orphan-pod-
// volumes confirm age (the socket row lives in wiringEnvKnobs).
func (g *CtrConfig) envKnobs(hostPath func(string) string) []envx.Knob {
	if g.SysRBDDevicesDir == "" {
		g.SysRBDDevicesDir = hostPath("/sys/bus/rbd/devices")
	}
	return []envx.Knob{
		envx.DurationKnob(envnames.EnvOrphanPodVolsMinAge, &g.OrphanPodVolsMinAge, defaultOrphanPodVolsMinAge),
		envx.BoolKnob(envnames.EnvCSIGlobalMountUnmountEnabled, &g.CSIGlobalMountUnmountEnabled, false),
		envx.Float64RatioKnob(envnames.EnvImageGCWatermark, &g.ImageGCWatermark, defaultImageGCWatermark),
		envx.DurationKnob(envnames.EnvImageGCMinAge, &g.ImageGCMinAge, defaultImageGCMinAge),
		envx.DurationKnob(envnames.EnvImageGCCooldown, &g.ImageGCCooldown, defaultImageGCCooldown),
		{Name: envnames.EnvImageGCInterval, Resolve: func(k string) {
			g.ImageGCInterval = parseOptionalDurationEnv(k, defaultImageGCInterval)
		}},
		{Name: envnames.EnvImageGCMaxTagsPerRepo, Resolve: func(k string) {
			g.ImageGCMaxTagsPerRepo = parseNonNegativeIntEnv(k, defaultImageGCMaxTagsPerRepo)
		}},
		{Name: envnames.EnvImageGCMaxRemove, Resolve: func(k string) {
			g.ImageGCMaxRemove = parsePositiveIntEnv(k, defaultImageGCMaxRemove)
		}},
		envx.BoolKnob(envnames.EnvCtrDetachedSnapshotGCEnabled, &g.DetachedSnapshotGCEnabled, false),
		envx.DurationKnob(envnames.EnvCtrDetachedSnapshotGCMinAge, &g.DetachedSnapshotGCMinAge, defaultDetachedSnapshotGCMinAge),
		envx.DurationKnob(envnames.EnvCtrDetachedSnapshotGCCooldown, &g.DetachedSnapshotGCCooldown, defaultDetachedSnapshotGCCooldown),
		envx.StringKnob(envnames.EnvCtrSnapshotterSockDir, &g.SnapshotterSockDir, ""),
		envx.BoolKnob(envnames.EnvOrphanRBDUnmapEnabled, &g.OrphanRBDUnmapEnabled, false),
		envx.StringKnob(envnames.EnvContainerdConfigPath, &g.ConfigPath,
			hostPath("/etc/containerd/config.toml")),
	}
}

// parseOptionalDurationEnv parses a non-negative duration where "0"/"0s"
// explicitly disables the feature without emitting a warning. Unset/empty,
// negative, overflowing, or unparseable values fall back to def.
func parseOptionalDurationEnv(key string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	if d, err := time.ParseDuration(v); err == nil {
		if d < 0 {
			envx.Warnf("negative env duration ignored — using default",
				"env", key, "value", v, "default", def)
			return def
		}
		return d
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		envx.Warnf("unparseable env duration ignored — using default",
			"env", key, "value", v, "default", def)
		return def
	}
	if n < 0 {
		envx.Warnf("negative env duration ignored — using default",
			"env", key, "value", v, "default", def)
		return def
	}
	const maxSec = int64(math.MaxInt64 / time.Second)
	if int64(n) > maxSec {
		envx.Warnf("env duration overflows int64 — using default",
			"env", key, "value", v, "default", def)
		return def
	}
	return time.Duration(n) * time.Second
}

func parseNonNegativeIntEnv(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		envx.Warnf("invalid non-negative int env value — using default",
			"env", key, "value", v, "default", def)
		return def
	}
	return n
}

func parsePositiveIntEnv(key string, def int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		envx.Warnf("invalid positive int env value — using default",
			"env", key, "value", v, "default", def)
		return def
	}
	return n
}
