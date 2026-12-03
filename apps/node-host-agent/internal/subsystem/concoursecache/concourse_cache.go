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
// DefaultInterval (15m — tighter than the 30m cadence
// the prune had inside the janitor run).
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
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/concourse"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

// pvcNameRe is the last-deletion-belt name check — shared via kubeutil.PVCNameRe.
var pvcNameRe = kubeutil.PVCNameRe

// DefaultInterval is the cadence the caller should
// schedule — 15m vs the 30m the prune ran inside the janitor.
const DefaultInterval = 15 * time.Minute

// DefaultTrashInterval is the fast background cadence for draining
// .trash-* directories created by zero-downtime worker wipes.
const DefaultTrashInterval = 30 * time.Second

// prune.sh constants. Size thresholds were KiB (du -sk); here bytes.
const (
	ccOwner       = concourse.CacheOwner
	ccPerm        = concourse.CachePerm
	ccGoBuildHigh = 15 << 30 // 15728640 KiB
	ccGoBuildLow  = 8 << 30  //  8388608 KiB
	ccBuildHigh   = 6 << 30  //  6291456 KiB
	ccBuildLow    = 3 << 30  //  3145728 KiB
	ccTurboHigh   = 4 << 30
	ccTurboLow    = 2 << 30
	ccNodeDepsHi  = 6 << 30 //  6291456 KiB
	ccNodeDepsLow = 4 << 30 //  4194304 KiB
	ccMiseHigh    = 10 << 30
	ccMiseLow     = 6 << 30
	ccMiseMaxAge  = 30 * 24 * time.Hour
	ccGoModHigh   = 10 << 30
	ccGoModLow    = 6 << 30

	ccTrashMinAge     = 5 * time.Second
	ccTrashWorkers    = 2
	ccTrashYieldEvery = 256
	ccTrashYieldSleep = 5 * time.Millisecond

	// Heavy full-tree scans (mise/go-mod bounded GC, PVC disk-usage
	// gauges) run at most once per SlowScanInterval while disk/inode
	// pressure stays below SlowScanPressurePct, avoiding 500k-inode
	// walks every 15m that inflate page-cache/dentry slab RAM.
	ccSlowScanInterval    = time.Hour
	ccSlowScanPressurePct = 75.0

	// Filesystem-pressure thresholds (used percent) for the H3 early
	// trigger — see Config.DiskHighPct/DiskCritPct.
	ccDiskHighPct = 75
	ccDiskCritPct = 85
	// ccCritFloorAge bounds the crit escalation: ages collapse to
	// this floor, not 0, so artifacts being written right now
	// (in-flight lock files / staging dirs) survive even a crit
	// prune. The cache is rebuildable — an active install isn't.
	ccCritFloorAge = 5 * time.Minute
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
	GoBuildHighMark int64         // du > 15GiB
	GoBuildLowMark  int64         // trim oldest files to <= 8GiB

	ArtifactMaxAge time.Duration // build+coverage -mtime +1
	BuildHighMark  int64         // du > 6GiB
	BuildLowMark   int64         // oldest <key> dirs to <= 3GiB
	TurboHighMark  int64         // du > 4GiB
	TurboLowMark   int64         // oldest files to <= 2GiB

	StaleMaxAge time.Duration // affected+ytt -mtime +2
	GraphMaxAge time.Duration // nx+moon+turbo -mtime +7
	ToolMaxAge  time.Duration // trivy/sonar/npm/pnpm/cargo/… -mtime +14

	MiseHighMark int64         // du > 10GiB
	MiseLowMark  int64         // oldest unused installs/<tool>/<ver> to <= 6GiB
	MiseMaxAge   time.Duration // unused > 30d

	GoModHighMark int64 // du > 10GiB
	GoModLowMark  int64 // oldest entries to <= 6GiB

	NodeDepsDirMaxAge time.Duration // <cksum> dirs -mtime +7
	NodeDepsLockAge   time.Duration // *.lock/*.tmp-*/.oci-*/.old.*/.oci-work-* -mmin +60
	NodeDepsHighMark  int64         // du > 6GiB
	NodeDepsLowMark   int64         // oldest <cksum> dirs to <= 4GiB

	TrashInterval time.Duration // async .trash-* scan cadence (default 30s)
	TrashMinAge   time.Duration // min age before deleting .trash-* (default 5s; <0 disables)

	SlowScanInterval    time.Duration // heavy du/mise/go-mod cadence when disk calm (default 60m)
	SlowScanPressurePct float64       // force heavy scan every sweep at/above this used % (default 75)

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
	// Clock supplies the current time — the shared timex.Cell seam; nil → system time.
	Clock *timex.Cell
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
	if c.GoBuildHighMark <= 0 {
		c.GoBuildHighMark = ccGoBuildHigh
	}
	if c.GoBuildLowMark <= 0 {
		c.GoBuildLowMark = ccGoBuildLow
	}
	if c.ArtifactMaxAge <= 0 {
		c.ArtifactMaxAge = 48 * time.Hour // -mtime +1
	}
	if c.BuildHighMark <= 0 {
		c.BuildHighMark = ccBuildHigh
	}
	if c.BuildLowMark <= 0 {
		c.BuildLowMark = ccBuildLow
	}
	if c.TurboHighMark <= 0 {
		c.TurboHighMark = ccTurboHigh
	}
	if c.TurboLowMark <= 0 {
		c.TurboLowMark = ccTurboLow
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
	if c.MiseHighMark <= 0 {
		c.MiseHighMark = ccMiseHigh
	}
	if c.MiseLowMark <= 0 {
		c.MiseLowMark = ccMiseLow
	}
	if c.MiseMaxAge <= 0 {
		c.MiseMaxAge = ccMiseMaxAge
	}
	if c.GoModHighMark <= 0 {
		c.GoModHighMark = ccGoModHigh
	}
	if c.GoModLowMark <= 0 {
		c.GoModLowMark = ccGoModLow
	}
	if c.NodeDepsDirMaxAge <= 0 {
		c.NodeDepsDirMaxAge = 8 * 24 * time.Hour // -mtime +7
	}
	if c.NodeDepsLockAge <= 0 {
		c.NodeDepsLockAge = 61 * time.Minute // -mmin +60
	}
	if c.NodeDepsHighMark <= 0 {
		c.NodeDepsHighMark = ccNodeDepsHi
	}
	if c.NodeDepsLowMark <= 0 {
		c.NodeDepsLowMark = ccNodeDepsLow
	}
	if c.TrashInterval <= 0 {
		c.TrashInterval = DefaultTrashInterval
	}
	if c.TrashMinAge == 0 {
		c.TrashMinAge = ccTrashMinAge
	} else if c.TrashMinAge < 0 {
		c.TrashMinAge = 0
	}
	if c.SlowScanInterval <= 0 {
		c.SlowScanInterval = ccSlowScanInterval
	}
	if c.SlowScanPressurePct <= 0 {
		c.SlowScanPressurePct = ccSlowScanPressurePct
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
	cfg Config

	cycles            *prometheus.CounterVec // result: ok|abort
	filesDeleted      *prometheus.CounterVec // bucket label
	bytesFreed        prometheus.Counter
	baggageclaimBytes prometheus.Gauge
	trashBytes        prometheus.Gauge
	sharedCacheBytes  prometheus.Gauge
	trashDirsDeleted  prometheus.Counter
	trashBytesFreed   prometheus.Counter

	trashMu      sync.Mutex
	trashGaugeMu sync.Mutex
	trashGen     atomic.Uint64

	slowScanMu   sync.Mutex
	lastSlowScan time.Time
}

// New returns a pruner and registers its metrics
// on reg — same contract as the orphan sweeper's New.
func New(cfg Config, reg prometheus.Registerer) (*Pruner, error) {
	cfg.applyDefaults()
	p := &Pruner{cfg: cfg}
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
		p.trashDirsDeleted, p.trashBytesFreed); err != nil {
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
