// concourse_cache.go — native Go port of the prune.sh ConfigMap the
// concourse-workdir-janitor component used to run inside every
// concourse-worker pod via pods/exec SPDY
// (infrastructure/components/node-ops/concourse-workdir-janitor/
// script-cm.yaml — deleted by the same change).
//
// node-host-agent already runs on every node with the openebs hostdir
// mounted, so the shared-cache inside each worker PVC —
// <openebsRoot>/pvc-*/shared-cache — is pruned directly on the host:
// no pods/exec grant, no script ConfigMap, no bash inside the worker.
// The caller should schedule Sweep every
// DefaultInterval (30m — matching the original janitor cadence so
// multi-million-inode worker PVCs are not re-walked every 15m).
//
// The bucket rules are the script's 1:1 — same ages, same size caps,
// same dir-first ordering (see pruneSharedCache) — with one deliberate
// deviation: go-build (and its "go-build-*" sibling caches) never
// deletes a "-d" output a surviving "-a" index entry still references,
// because file-level deletion of a live Go build cache leaves dangling
// index entries that fail in-flight builds. Safety notes kept
// from the script:
//   - The ownership/perm invariant is enforced on shared-cache + ONE
//     level only. Files deeper in the tree are always created by uid
//     4294967294 (only unprivileged task containers see /shared-cache),
//     so a recursive chown of ~500k files is wasted I/O.
//   - NEVER touch go-mod/mise/ci-tool — they are scaffolded by
//     init-rm and cost real money to rebuild; the script deliberately
//     had no bucket for them and neither does this port.
//   - Size caps free oldest-first exactly like
//     `find -printf '%T@' | sort -n`; du -sk semantics are kept via
//     allocated blocks (st_blocks), not apparent size.
//
// This file holds the pruner's constants, Config and construction;
// the sweep orchestration lives in sweep.go, the bucket mechanics in
// prune.go and the du/find fs helpers in fsutil.go.
package concoursecache

import (
	"context"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/concourse"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/fileconf"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

// pvcNameRe is the last-deletion-belt name check — shared via kubeutil.PVCNameRe.
var pvcNameRe = kubeutil.PVCNameRe

// DefaultInterval is the cadence the caller should schedule — 30m to
// limit steady-state filesystem-walk CPU on large Concourse worker PVCs
// (tunable via NODE_HOST_AGENT_CONCOURSE_CACHE_INTERVAL).
const DefaultInterval = 30 * time.Minute

// DefaultTrashInterval is the fast background cadence for draining
// .trash-* directories created by zero-downtime worker wipes.
const DefaultTrashInterval = 30 * time.Second

// prune.sh constants. Size thresholds were KiB (du -sk); here bytes.
const (
	ccOwner                 = concourse.CacheOwner
	ccPerm                  = concourse.CachePerm
	ccGlobalHigh            = 45 << 30
	ccGlobalLow             = 35 << 30
	ccGoBuildHigh           = 12 << 30
	ccGoBuildLow            = 6 << 30
	ccBuildHigh             = 6 << 30 //  6291456 KiB
	ccBuildLow              = 3 << 30 //  3145728 KiB
	ccTurboHigh             = 4 << 30
	ccTurboLow              = 2 << 30
	ccNodeDepsHi            = 6 << 30 //  6291456 KiB
	ccNodeDepsLow           = 4 << 30 //  4194304 KiB
	ccNodeDepsManifestsHigh = 256 << 20
	ccNodeDepsManifestsLow  = 128 << 20
	ccNodeDepsOverlaysHigh  = 1 << 30
	ccNodeDepsOverlaysLow   = 512 << 20
	ccCasPkgsHigh           = 6 << 30
	ccCasPkgsLow            = 4 << 30
	ccCasPkgsMaxAge         = 8 * 24 * time.Hour // -mtime +7
	ccCasPkgsCritMaxAge     = time.Hour
	ccMiseHigh              = 10 << 30
	ccMiseLow               = 6 << 30
	ccMiseHighPressure      = 6 << 30
	ccMiseLowPressure       = 4 << 30
	ccMiseMaxAge            = 30 * 24 * time.Hour
	ccMiseCritMaxAge        = 3 * 24 * time.Hour
	ccGoModHigh             = 10 << 30
	ccGoModLow              = 6 << 30
	ccGoModHighPressure     = 6 << 30
	ccGoModLowPressure      = 4 << 30
	ccGoModGlobalHighFloor  = 4 << 30
	ccGoModGlobalLowFloor   = 3 << 30
	ccGoPathHigh            = 2 << 30
	ccGoPathLow             = 1 << 30
	ccGoPathMaxAge          = 72 * time.Hour // -mtime +2
	ccBunHigh               = 5 << 30
	ccBunLow                = 3 << 30
	ccBunMaxAge             = 15 * 24 * time.Hour // -mtime +14
	ccBunGraceAge           = 15 * time.Minute
	ccAndroidHigh           = 4 << 30
	ccAndroidLow            = 2 << 30
	ccAndroidMaxAge         = 30 * 24 * time.Hour // -mtime +29 (720h)
	ccAndroidSDKCritMaxAge  = ccMiseCritMaxAge    // 72h DiskCrit floor for sdk-extras/<tool>/<ver>
	ccGradleHigh            = 8 << 30
	ccGradleLow             = 4 << 30
	ccGradleMaxAge          = 15 * 24 * time.Hour // -mtime +14 (360h)
	ccBundleHigh            = 2 << 30
	ccBundleLow             = 1 << 30
	ccBundleMaxAge          = 15 * 24 * time.Hour // -mtime +14 (360h)
	ccCiToolKeepCount       = 3
	ccCiToolMinAge          = 60 * time.Minute
	ccCtrfLedgerMaxBytes    = 8 << 20

	ccTrashMinAge     = 5 * time.Second
	ccTrashWorkers    = ccTrashPressureWorkers
	ccTrashYieldEvery = 64
	ccTrashYieldSleep = 20 * time.Millisecond

	// Heavy full-tree scans (mise/go-mod bounded GC, PVC disk-usage
	// gauges) run at most once per SlowScanInterval while disk/inode
	// pressure stays below SlowScanPressurePct, avoiding 500k-inode
	// walks every 15m that inflate page-cache/dentry slab RAM.
	ccSlowScanInterval        = time.Hour
	ccSlowScanPressurePct     = 75.0
	ccBaggageclaimWalkTimeout = 2 * time.Minute

	// Filesystem-pressure thresholds (used percent) for the H3 early
	// trigger — see Config.DiskHighPct/DiskCritPct.
	ccDiskHighPct = 75
	ccDiskCritPct = 85
	// ccCritFloorAge bounds the crit escalation: ages collapse to
	// this floor, not 0, so artifacts being written right now
	// (in-flight lock files / staging dirs) survive even a crit
	// prune. The cache is rebuildable — an active install isn't.
	ccCritFloorAge = 5 * time.Minute
	// ccNodeDepsLockCritFloor keeps a >=30m floor on NodeDepsLockAge
	// even at DiskCrit (>=85% disk) so slow live CI installs do not
	// lose active staging dirs or lock files mid-flight.
	ccNodeDepsLockCritFloor = 30 * time.Minute
	// ccBunGraceCritFloor keeps a >=15m floor on BunGraceAge even at
	// DiskCrit (>=85% disk) so active bun installs are not pruned
	// mid-flight.
	ccBunGraceCritFloor = 15 * time.Minute
	// ccGoBuildGraceAge is the absolute in-flight floor for the
	// go-build buckets: entries younger than this are never pruned —
	// not by the age rules (which collapse to ccCritFloorAge under
	// fs pressure) and not by the size cap. A resolved "-d" output
	// is read for the entire build that resolved it (golangci-lint
	// typecheck runs ~1h), so the floor must cover the longest
	// in-flight build — ccCritFloorAge was sized for write-then-done
	// artifacts like node-deps locks, not export data held open
	// across a whole phase. 2h exceeds the longest observed ci-main
	// build (~75min) with margin.
	ccGoBuildGraceAge = 2 * time.Hour
)

// Config carries the pruner's knobs — every field maps
// to a prune.sh constant and a zero value falls back to the script
// default, so a bare Config{} IS the production config.
type Config struct {
	// Ownership/perm invariant forced on shared-cache + its first
	// level (chown 4294967294:4294967294, chmod 0777). Set both to -1
	// to skip chown entirely (unprivileged dev runs).
	OwnerUID, OwnerGID int
	Mode               os.FileMode

	GoBuildMaxAge   time.Duration // find -mtime +2
	GoBuildGraceAge time.Duration // in-flight floor (default 2h)
	GoBuildHighMark int64         // aggregate du > 12GiB across go-build + go-build-*
	GoBuildLowMark  int64         // trim oldest files to <= 6GiB

	ArtifactMaxAge     time.Duration // build+build-app+coverage+sarif+ctrf -mtime +1
	CtrfLedgerMaxBytes int64         // warn threshold for ctrf/flake-ledger.jsonl (default 8MiB)
	BuildHighMark      int64         // du > 6GiB (shared across build + build-app)
	BuildLowMark       int64         // oldest <key> dirs to <= 3GiB
	TurboHighMark      int64         // du > 4GiB
	TurboLowMark       int64         // oldest files to <= 2GiB

	StaleMaxAge time.Duration // affected -mtime +2
	GraphMaxAge time.Duration // nx+moon+turbo -mtime +7
	ToolMaxAge  time.Duration // trivy/sonar/npm/pnpm/cargo/… -mtime +14

	GoPathMaxAge   time.Duration // go -mtime +2 (72h)
	GoPathHighMark int64         // du > 2GiB
	GoPathLowMark  int64         // oldest files to <= 1GiB

	BunMaxAge   time.Duration // bun -mtime +14 (15d)
	BunGraceAge time.Duration // in-flight bun extract/install floor (default 15m)
	BunHighMark int64         // du > 5GiB
	BunLowMark  int64         // oldest pkgs/files to <= 3GiB

	AndroidMaxAge        time.Duration // android user/ & base max age -mtime +29 (720h)
	AndroidSDKMaxAge     time.Duration // effective sdk-extras/<tool>/<ver> max age (0 = AndroidMaxAge)
	AndroidSDKCritMaxAge time.Duration // DiskCrit floor for sdk-extras/<tool>/<ver> (default 72h)
	AndroidHighMark      int64         // du > 4GiB
	AndroidLowMark       int64         // trim to <= 2GiB

	GradleMaxAge   time.Duration // gradle -mtime +14 (360h)
	GradleHighMark int64         // du > 8GiB
	GradleLowMark  int64         // trim to <= 4GiB

	BundleMaxAge   time.Duration // bundle -mtime +14 (360h)
	BundleHighMark int64         // du > 2GiB
	BundleLowMark  int64         // trim to <= 1GiB

	CiToolKeepCount int           // keep latest N ci-tool-* binaries (default 3)
	CiToolMinAge    time.Duration // min age before pruning excess ci-tool-* (default 60m)

	MiseHighMark         int64         // du > 10GiB (pressure: MisePressureHighMark)
	MiseLowMark          int64         // oldest unused installs/<tool>/<ver> to <= 6GiB
	MisePressureHighMark int64         // DiskHigh/DiskCrit high mark (default 6GiB)
	MisePressureLowMark  int64         // DiskHigh/DiskCrit low mark (default 4GiB)
	MiseMaxAge           time.Duration // unused > 30d
	MiseCritMaxAge       time.Duration // DiskCrit max age (default 72h)

	GoModHighMark         int64 // du > 10GiB (pressure: GoModPressureHighMark)
	GoModLowMark          int64 // oldest entries to <= 6GiB
	GoModPressureHighMark int64 // DiskHigh/DiskCrit high mark (default 6GiB)
	GoModPressureLowMark  int64 // DiskHigh/DiskCrit low mark (default 4GiB)

	NodeDepsDirMaxAge         time.Duration // <cksum> dirs & manifests/overlays files -mtime +7
	NodeDepsLockAge           time.Duration // *.lock/*.tmp-*/.oci-*/.old.*/.oci-work-*/.cas-work-*/.cas-restore-* -mmin +60
	NodeDepsHighMark          int64         // du > 6GiB
	NodeDepsLowMark           int64         // oldest <cksum> dirs to <= 4GiB
	NodeDepsManifestsHighMark int64         // node-deps/manifests files > 256MiB
	NodeDepsManifestsLowMark  int64         // trim to <= 128MiB
	NodeDepsOverlaysHighMark  int64         // node-deps/overlays files > 1GiB
	NodeDepsOverlaysLowMark   int64         // trim to <= 512MiB

	CasPkgsMaxAge     time.Duration // cas-pkgs/<shard>/<sha> TTL > 8d
	CasPkgsCritMaxAge time.Duration // DiskCrit TTL (default 1h)
	CasPkgsHighMark   int64         // du > 6GiB
	CasPkgsLowMark    int64         // LRU oldest-mtime to <= 4GiB

	GlobalHighMark int64 // safety cap on total shared-cache (main+pr) > 45GiB
	GlobalLowMark  int64 // target <= 35GiB when safety cap fires

	ConfigPath string // optional YAML/JSON policy file path (reloaded on Sweep)

	TrashInterval   time.Duration // async .trash-* scan cadence (default 30s)
	TrashMinAge     time.Duration // min age before deleting .trash-* (default 5s; <0 disables)
	TrashWorkers    int           // calm .trash-* worker count (default 1; scales to 2 under disk pressure)
	TrashYieldEvery int           // ops between .trash-* yields (default 64; <0 disables)
	TrashYieldSleep time.Duration // calm .trash-* yield sleep (default 20ms; <0 disables)

	// CPU PSI backoff and cooperative sweep-walk pacing. PSIFile is
	// populated by ConfigFromEnv (/proc/pressure/cpu); empty skips PSI
	// reads so bare Config{} unit tests are unaffected by host load.
	PSIFile          string        // CPU PSI file path (e.g. /proc/pressure/cpu)
	PSICPUBackoffPct float64       // CPU PSI % threshold for deferring calm sweeps & slowing walks (default 25; <0 disables)
	PSICPUDeferMax   int           // max consecutive deferred sweeps under CPU PSI before forcing a sweep (default 3)
	WalkYieldEvery   int           // entries between cooperative sweep-walk yields (default 512; <0 disables)
	WalkYieldSleep   time.Duration // calm sleep per sweep-walk yield (default 5ms; <0 disables)

	SlowScanInterval        time.Duration // heavy du/mise/go-mod cadence when disk calm (default 60m)
	SlowScanPressurePct     float64       // force heavy scan every sweep at/above this used % (default 75)
	BaggageclaimWalkTimeout time.Duration // sub-timeout bounding slow baggageclaim/overlay du walk (default 2m)

	// DiskHighPct/DiskCritPct are used-percent thresholds on the
	// filesystem holding a shared-cache — the H3 early trigger. The
	// pressure reading is max(used bytes %, used inodes %): a cache
	// tree of hundreds of thousands of tiny files lands ENOSPC on
	// inode exhaustion while `df` still shows free GBs, so both
	// readings share the one trigger.
	//   >= DiskHighPct: escalate — every age limit halves and the
	//     size caps engage at their LOW marks.
	//   >= DiskCritPct: emergency — every file inside the prunable
	//     buckets is eligible (age limits collapse to 0); the buckets
	//     are all reconstructible caches while a full filesystem
	//     wedges kubelet/containerd outright.
	// A statfs failure fails open to the normal limits — the regular
	// cadence prune is the baseline, escalation is a bonus.
	DiskHighPct, DiskCritPct float64

	// statfsFn reads filesystem stats for the pressure check — seam
	// for tests; nil → syscall.Statfs.
	statfsFn func(path string, st *syscall.Statfs_t) error
	// reclaimSlabFn trims this container's cgroup v2 reclaimable
	// slab after heavy directory walks — seam for tests;
	// nil → hostexec.ReclaimSelfCgroupSlab(DefaultSelfSlabThreshold, DefaultSelfSlabKeep).
	reclaimSlabFn func()
	// baggageclaimWalkFn measures same-device deduplicated usage inside a
	// Concourse PVC's baggageclaim tree — seam for tests; nil → diskUsageSameDevDedupeRoot.
	baggageclaimWalkFn func(ctx context.Context, root *os.Root, expectedDev uint64, seenInos map[uint64]struct{}) uint64
	// Clock supplies the current time — the shared timex.Cell seam; nil → system time.
	Clock *timex.Cell

	baseNoFile   *Config
	envOverrides envPolicyOverrides
	loadedPolicy *policyFile
}

type capPair struct {
	high, low          *int64
	defHigh, defLow    int64
	collapseOnPressure bool
}

// capPairs returns the data-driven table of all per-bucket (HighMark, LowMark)
// pairs shared across applyDefaults, prPartitionLimits, scaleMarksForTarget,
// and applyPressureLimits.
func (c *Config) capPairs() []capPair {
	return []capPair{
		{&c.GoBuildHighMark, &c.GoBuildLowMark, ccGoBuildHigh, ccGoBuildLow, true},
		{&c.CasPkgsHighMark, &c.CasPkgsLowMark, ccCasPkgsHigh, ccCasPkgsLow, true},
		{&c.BuildHighMark, &c.BuildLowMark, ccBuildHigh, ccBuildLow, true},
		{&c.TurboHighMark, &c.TurboLowMark, ccTurboHigh, ccTurboLow, true},
		{&c.GoPathHighMark, &c.GoPathLowMark, ccGoPathHigh, ccGoPathLow, true},
		{&c.BunHighMark, &c.BunLowMark, ccBunHigh, ccBunLow, true},
		{&c.AndroidHighMark, &c.AndroidLowMark, ccAndroidHigh, ccAndroidLow, false},
		{&c.GradleHighMark, &c.GradleLowMark, ccGradleHigh, ccGradleLow, true},
		{&c.BundleHighMark, &c.BundleLowMark, ccBundleHigh, ccBundleLow, true},
		{&c.NodeDepsHighMark, &c.NodeDepsLowMark, ccNodeDepsHi, ccNodeDepsLow, true},
		{&c.NodeDepsManifestsHighMark, &c.NodeDepsManifestsLowMark, ccNodeDepsManifestsHigh, ccNodeDepsManifestsLow, true},
		{&c.NodeDepsOverlaysHighMark, &c.NodeDepsOverlaysLowMark, ccNodeDepsOverlaysHigh, ccNodeDepsOverlaysLow, true},
		{&c.MiseHighMark, &c.MiseLowMark, ccMiseHigh, ccMiseLow, false},
		{&c.GoModHighMark, &c.GoModLowMark, ccGoModHigh, ccGoModLow, false},
	}
}

func (c *Config) applyDefaults() {
	// -1,-1 opts out of chown; a zero UID or GID independently defaults
	// to 4294967294 — chown to root was never a supported mode.
	if c.OwnerUID == 0 {
		c.OwnerUID = ccOwner
	}
	if c.OwnerGID == 0 {
		c.OwnerGID = ccOwner
	}
	if c.Mode == 0 {
		c.Mode = ccPerm
	}
	// find -mtime +N matches floor(age_days) > N, i.e. age >= (N+1)*24h
	// — one day LATER than a naive N*24h read.
	if c.GoBuildMaxAge <= 0 {
		c.GoBuildMaxAge = 72 * time.Hour // -mtime +2
	}
	if c.GoBuildGraceAge <= 0 {
		c.GoBuildGraceAge = ccGoBuildGraceAge
	}
	for _, p := range c.capPairs() {
		if *p.high <= 0 {
			*p.high = p.defHigh
		}
		if *p.low <= 0 {
			*p.low = p.defLow
		}
	}
	if c.ArtifactMaxAge <= 0 {
		c.ArtifactMaxAge = 48 * time.Hour // -mtime +1
	}
	if c.CtrfLedgerMaxBytes <= 0 {
		c.CtrfLedgerMaxBytes = ccCtrfLedgerMaxBytes
	}
	if c.StaleMaxAge <= 0 {
		c.StaleMaxAge = 72 * time.Hour // -mtime +2
	}
	if c.GraphMaxAge <= 0 {
		c.GraphMaxAge = 8 * 24 * time.Hour // -mtime +7
	}
	if c.ToolMaxAge <= 0 {
		c.ToolMaxAge = 15 * 24 * time.Hour // -mtime +14
	}
	if c.GoPathMaxAge <= 0 {
		c.GoPathMaxAge = ccGoPathMaxAge
	}
	if c.BunMaxAge <= 0 {
		c.BunMaxAge = ccBunMaxAge
	}
	if c.BunGraceAge <= 0 {
		c.BunGraceAge = ccBunGraceAge
	}
	if c.AndroidMaxAge <= 0 {
		c.AndroidMaxAge = ccAndroidMaxAge
	}
	if c.AndroidSDKCritMaxAge <= 0 {
		c.AndroidSDKCritMaxAge = ccAndroidSDKCritMaxAge
	}
	if c.GradleMaxAge <= 0 {
		c.GradleMaxAge = ccGradleMaxAge
	}
	if c.BundleMaxAge <= 0 {
		c.BundleMaxAge = ccBundleMaxAge
	}
	if c.CiToolKeepCount <= 0 {
		c.CiToolKeepCount = ccCiToolKeepCount
	}
	if c.CiToolMinAge <= 0 {
		c.CiToolMinAge = ccCiToolMinAge
	}
	if c.MisePressureHighMark <= 0 {
		c.MisePressureHighMark = ccMiseHighPressure
	}
	if c.MisePressureLowMark <= 0 {
		c.MisePressureLowMark = ccMiseLowPressure
	}
	if c.MiseMaxAge <= 0 {
		c.MiseMaxAge = ccMiseMaxAge
	}
	if c.MiseCritMaxAge <= 0 {
		c.MiseCritMaxAge = ccMiseCritMaxAge
	}
	if c.GoModPressureHighMark <= 0 {
		c.GoModPressureHighMark = ccGoModHighPressure
	}
	if c.GoModPressureLowMark <= 0 {
		c.GoModPressureLowMark = ccGoModLowPressure
	}
	if c.NodeDepsDirMaxAge <= 0 {
		c.NodeDepsDirMaxAge = 8 * 24 * time.Hour // -mtime +7
	}
	if c.NodeDepsLockAge <= 0 {
		c.NodeDepsLockAge = 61 * time.Minute // -mmin +60
	}
	if c.CasPkgsMaxAge <= 0 {
		c.CasPkgsMaxAge = ccCasPkgsMaxAge
	}
	if c.CasPkgsCritMaxAge <= 0 {
		c.CasPkgsCritMaxAge = ccCasPkgsCritMaxAge
	}
	if c.GlobalHighMark <= 0 {
		c.GlobalHighMark = ccGlobalHigh
	}
	if c.GlobalLowMark <= 0 {
		if c.GlobalHighMark == ccGlobalHigh {
			c.GlobalLowMark = ccGlobalLow
		} else if c.GlobalHighMark > 10<<30 {
			c.GlobalLowMark = c.GlobalHighMark - (10 << 30)
		} else {
			c.GlobalLowMark = halfMark(c.GlobalHighMark)
		}
	}
	if c.GlobalLowMark >= c.GlobalHighMark {
		c.GlobalLowMark = max(1, c.GlobalHighMark-1)
	}
	if c.TrashInterval <= 0 {
		c.TrashInterval = DefaultTrashInterval
	}
	if c.TrashMinAge == 0 {
		c.TrashMinAge = ccTrashMinAge
	} else if c.TrashMinAge < 0 {
		c.TrashMinAge = 0
	}
	if c.TrashWorkers <= 0 {
		c.TrashWorkers = ccTrashCalmWorkers
	}
	// Preserve negative values (< 0 = explicitly disabled) so repeated
	// applyDefaults() calls (ConfigFromEnv -> New -> currentConfig) stay
	// idempotent.
	if c.TrashYieldEvery == 0 {
		c.TrashYieldEvery = ccTrashYieldEvery
	}
	if c.TrashYieldSleep == 0 {
		c.TrashYieldSleep = ccTrashYieldSleep
	}
	if c.PSICPUBackoffPct == 0 {
		c.PSICPUBackoffPct = ccPSICPUBackoffPct
	}
	if c.PSICPUDeferMax <= 0 {
		c.PSICPUDeferMax = ccPSICPUDeferMax
	}
	if c.WalkYieldEvery == 0 {
		c.WalkYieldEvery = ccWalkYieldEvery
	}
	if c.WalkYieldSleep == 0 {
		c.WalkYieldSleep = ccWalkYieldSleep
	}
	if c.SlowScanInterval <= 0 {
		c.SlowScanInterval = ccSlowScanInterval
	}
	if c.SlowScanPressurePct <= 0 {
		c.SlowScanPressurePct = ccSlowScanPressurePct
	}
	if c.BaggageclaimWalkTimeout <= 0 {
		c.BaggageclaimWalkTimeout = ccBaggageclaimWalkTimeout
	}
	if c.baggageclaimWalkFn == nil {
		c.baggageclaimWalkFn = diskUsageSameDevDedupeRoot
	}
	if c.DiskHighPct <= 0 {
		c.DiskHighPct = ccDiskHighPct
	}
	if c.DiskCritPct <= 0 {
		c.DiskCritPct = ccDiskCritPct
	}
	if c.statfsFn == nil {
		c.statfsFn = syscall.Statfs
	}
	if c.reclaimSlabFn == nil {
		c.reclaimSlabFn = func() {
			_, _ = hostexec.ReclaimSelfCgroupSlab(
				hostexec.DefaultSelfSlabThreshold,
				hostexec.DefaultSelfSlabKeep,
			)
		}
	}
	if c.Clock == nil {
		c.Clock = timex.NewCell(nil)
	}
}

// Pruner prunes the Concourse shared-cache inside every
// worker PVC — <openebsRoot>/pvc-*/shared-cache — directly on the
// host, the native replacement for exec'ing prune.sh into each pod.
type Pruner struct {
	cfg      Config
	initBase Config
	reloader *fileconf.Reloader[*policyFile]

	cycles                 *prometheus.CounterVec // result: ok|abort
	filesDeleted           *prometheus.CounterVec // bucket label
	bytesFreed             prometheus.Counter
	baggageclaimBytes      prometheus.Gauge
	trashBytes             prometheus.Gauge
	sharedCacheBytes       prometheus.Gauge
	sharedCacheBucketBytes *prometheus.GaugeVec // bucket label (bounded)
	trashDirsDeleted       prometheus.Counter
	trashBytesFreed        prometheus.Counter

	trashMu      sync.Mutex
	seenTrash    map[string]struct{}
	trashGaugeMu sync.Mutex
	trashGen     atomic.Uint64

	slowScanMu   sync.Mutex
	lastSlowScan time.Time

	psiDeferMu  sync.Mutex
	psiDeferred int
}

// knownSharedCacheBuckets defines the fixed bounded label set for
// node_host_agent_concourse_shared_cache_bucket_bytes (plus "other").
var knownSharedCacheBuckets = []string{
	"go-mod", "go-build", "go", "mise", "bun", "uv", "pip", "affected",
	"golangci-lint", "build", "build-app", "coverage", "ci-tool",
	"sarif", "ctrf", "node-deps", "cas-pkgs", "trivy", "sonar",
	"nx", "moon", "turbo", "npm", "pnpm", "cargo", "bin",
	"py-tools", "proto", "uv-tools", "android", "gradle", "bundle",
}

var knownSharedCacheBucketSet = func() map[string]bool {
	m := make(map[string]bool, len(knownSharedCacheBuckets))
	for _, b := range knownSharedCacheBuckets {
		m[b] = true
	}
	return m
}()

func canonicalSharedCacheBucket(name string) string {
	if name == "go-build" || strings.HasPrefix(name, "go-build-") {
		return "go-build"
	}
	if knownSharedCacheBucketSet[name] {
		return name
	}
	return "other"
}

// canonicalFilesDeletedBucket normalizes bucket labels emitted on
// node_host_agent_concourse_cache_files_deleted_total so untrusted 0777
// directory names (e.g. go-build-<tag>, bundle/ruby/<abi>/cache) collapse
// onto the bounded canonical bucket set.
func canonicalFilesDeletedBucket(name string) string {
	top := name
	if i := strings.IndexByte(top, '/'); i >= 0 {
		top = top[:i]
	}
	switch top {
	case "manifests", "overlays":
		return "node-deps"
	default:
		return canonicalSharedCacheBucket(top)
	}
}

func newBucketTotalsMap() map[string]uint64 {
	m := make(map[string]uint64, len(knownSharedCacheBuckets)+1)
	for _, b := range knownSharedCacheBuckets {
		m[b] = 0
	}
	m["other"] = 0
	return m
}

func copyRuntimeConfig(dst, src *Config) {
	dst.OwnerUID = src.OwnerUID
	dst.OwnerGID = src.OwnerGID
	dst.Mode = src.Mode
	dst.TrashInterval = src.TrashInterval
	dst.TrashMinAge = src.TrashMinAge
	dst.TrashWorkers = src.TrashWorkers
	dst.TrashYieldEvery = src.TrashYieldEvery
	dst.TrashYieldSleep = src.TrashYieldSleep
	dst.PSIFile = src.PSIFile
	dst.PSICPUBackoffPct = src.PSICPUBackoffPct
	dst.PSICPUDeferMax = src.PSICPUDeferMax
	dst.WalkYieldEvery = src.WalkYieldEvery
	dst.WalkYieldSleep = src.WalkYieldSleep
	dst.SlowScanInterval = src.SlowScanInterval
	dst.BaggageclaimWalkTimeout = src.BaggageclaimWalkTimeout
	dst.statfsFn = src.statfsFn
	dst.reclaimSlabFn = src.reclaimSlabFn
	dst.baggageclaimWalkFn = src.baggageclaimWalkFn
	dst.Clock = src.Clock
	dst.ConfigPath = src.ConfigPath
}

// New returns a pruner and registers its metrics
// on reg — same contract as the orphan sweeper's New.
func New(cfg Config, reg prometheus.Registerer) (*Pruner, error) {
	cfg.applyDefaults()
	initBase := cfg
	if cfg.baseNoFile != nil {
		initBase = *cfg.baseNoFile
		initBase.applyDefaults()
		copyRuntimeConfig(&initBase, &cfg)
		initBase.envOverrides = cfg.envOverrides
	}
	p := &Pruner{
		cfg:      cfg,
		initBase: initBase,
	}
	if cfg.ConfigPath != "" {
		p.reloader = fileconf.New(cfg.ConfigPath, parsePolicyYAML, cfg.loadedPolicy, fileconf.Options{
			Log:          logger(),
			WarnMsg:      "concourse-cache: policy reload failed — retaining last valid config",
			RecoveredMsg: "concourse-cache: policy file reloaded after error",
			WarnEveryGet: true,
		})
	}
	p.cycles = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_host_agent_concourse_cache_cycles_total",
		Help: "Concourse shared-cache prune passes by result (ok|abort).",
	}, []string{"result"})
	p.filesDeleted = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_host_agent_concourse_cache_files_deleted_total",
		Help: "Files removed by the shared-cache pruner, per bucket.",
	}, []string{"bucket"})
	p.bytesFreed = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "node_host_agent_concourse_cache_bytes_freed_total",
		Help: "Bytes freed by the shared-cache pruner (file sizes/du).",
	})
	p.baggageclaimBytes = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_host_agent_concourse_baggageclaim_bytes",
		Help: "Bytes in Concourse worker PVC baggageclaim/containerd directories (excludes shared-cache and .trash-*).",
	})
	p.trashBytes = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_host_agent_concourse_trash_bytes",
		Help: "Bytes in Concourse worker PVC .trash-* directories pending async deletion.",
	})
	p.sharedCacheBytes = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "node_host_agent_concourse_shared_cache_bytes",
		Help: "Total bytes in Concourse worker PVC shared-cache directories.",
	})
	p.sharedCacheBucketBytes = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_host_agent_concourse_shared_cache_bucket_bytes",
		Help: "Bytes in Concourse worker PVC shared-cache directories by bucket.",
	}, []string{"bucket"})
	p.trashDirsDeleted = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "node_host_agent_concourse_trash_dirs_deleted_total",
		Help: "Concourse worker .trash-* directories removed asynchronously.",
	})
	p.trashBytesFreed = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "node_host_agent_concourse_trash_bytes_freed_total",
		Help: "Bytes freed by asynchronous Concourse .trash-* cleanup.",
	})
	if err := subframe.RegisterAll(reg,
		p.cycles, p.filesDeleted, p.bytesFreed,
		p.baggageclaimBytes, p.trashBytes, p.sharedCacheBytes,
		p.sharedCacheBucketBytes, p.trashDirsDeleted, p.trashBytesFreed); err != nil {
		return nil, err
	}
	return p, nil
}

// SweepSharedCache runs one prune pass over
// <openebsRoot>/pvc-*/shared-cache with the script defaults — the
// convenience entry point for callers that need no metrics or custom
// thresholds.
func SweepSharedCache(ctx context.Context, openebsRoot string) error {
	p, err := New(Config{}, nil)
	if err != nil {
		return err
	}
	return p.Sweep(ctx, openebsRoot)
}
