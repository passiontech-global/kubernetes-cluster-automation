// ctr_bloat_observe.go — W17-P2-9 observe-only containerd resource-growth
// detector (wdeps.CheckCtrBloatObserve), complementing ctr_image_gc.go and
// runtime_kernel_net_shim.go:
//
//   - Detached active containerd snapshots (Kind == Active with no live
//     task dir, no entry in TasksOnce, and no child snapshot referencing it).
//   - Unreferenced aged containerd content blobs (on-disk sha256 blobs not
//     reachable from `Ctr.Images` indexes/manifests and past the grace age).
//   - Orphan containerd-shim count and total/max VmRSS growth slope (bytes/sec)
//     for early detection BEFORE the 200MiB single-shim / 1.5GiB total cliff.
//
// Strictly observe-only: exports Prometheus gauges, logs a cooldown-gated
// suspect line, and emits a rate-limited Warning Event; never deletes blobs/
// snapshots or signals processes.
package ctr

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const (
	ctrBloatObserveEventCooldown      = 30 * time.Minute
	ctrBloatObserveEventCooldownKey   = "last-ctr-bloat-observe-event"
	ctrBloatUnreferencedBlobGraceAge  = 1 * time.Hour
	ctrBloatUnreferencedBlobWarnBytes = 256 << 20 // 256 MiB
	ctrBloatUnreferencedBlobWarnCount = 20
	ctrShimPreCliffSingleRSSBytes     = 128 << 20 // before 200 MiB cliff
	ctrShimPreCliffTotalRSSBytes      = 1 << 30   // before 1.5 GiB cliff
	ctrShimOrphanMinAge               = 1 * time.Minute
	maxManifestInspectBytes           = 2 << 20
)

// CtrBloatObserveCheck is the observe-only W17-P2-9 containerd bloat and
// orphan-shim/RSS-slope observer.
type CtrBloatObserveCheck struct {
	d                *wdeps.Deps
	hasPrevSample    bool
	prevSampleAt     time.Time
	prevTotalShimRSS int64
	// blobRefCache memoizes child sha256 hex digests parsed from immutable
	// content-addressed OCI index/manifest JSON blobs so we don't re-read and
	// re-parse every manifest JSON every 2m.
	blobRefCache map[string][]string
}

// Name returns the check label / WD_SIG key.
func (c *CtrBloatObserveCheck) Name() string { return wdeps.CheckCtrBloatObserve }

// Run executes one observe-only containerd bloat and shim-RSS slope pass.
func (c *CtrBloatObserveCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckCtrBloatObserve) {
		return
	}
	if avg60, overloaded := c.d.CPUPSIOverloaded(e); overloaded {
		if c.d.State != nil {
			c.d.State.SuspectLog("ctr-bloat-observe-cpu-backoff",
				fmt.Sprintf("deferring containerd bloat observe sweep under CPU PSI pressure (some avg60=%.1f)", avg60),
				15*time.Minute)
		}
		c.d.CycleResult(wdeps.CheckCtrBloatObserve, "ok")
		return
	}

	now := c.d.Cfg.Seams.Host.Clock.Now()
	ctrReady := c.ctrQueryable()
	var activeTasks map[string]bool
	var tasksOK bool
	if ctrReady || (e != nil && e.TasksOnce != nil) {
		activeTasks, tasksOK = collectActiveTaskIDs(e)
	}

	detachedCount, detachedBytes, snapOK := c.scanDetachedSnapshots(ctx, e, ctrReady, activeTasks, tasksOK)
	if snapOK {
		if c.d.CtrDetachedSnapshotsCount != nil {
			c.d.CtrDetachedSnapshotsCount.Set(float64(detachedCount))
		}
		if c.d.CtrDetachedSnapshotsBytes != nil {
			c.d.CtrDetachedSnapshotsBytes.Set(float64(detachedBytes))
		}
	}

	unrefCount, unrefBytes, blobOK := c.scanUnreferencedBlobs(ctx, now, ctrReady)
	if blobOK {
		if c.d.CtrUnreferencedBlobsCount != nil {
			c.d.CtrUnreferencedBlobsCount.Set(float64(unrefCount))
		}
		if c.d.CtrUnreferencedBlobsBytes != nil {
			c.d.CtrUnreferencedBlobsBytes.Set(float64(unrefBytes))
		}
	}

	orphanShims, totalShimRSS, maxShimRSS, pidsOK := c.scanShimsAndRSS(e, activeTasks, tasksOK)
	var slope float64
	if pidsOK {
		if c.hasPrevSample {
			if dt := now.Sub(c.prevSampleAt); dt > 0 && totalShimRSS > c.prevTotalShimRSS {
				slope = float64(totalShimRSS-c.prevTotalShimRSS) / dt.Seconds()
			}
		}
		c.hasPrevSample = true
		c.prevSampleAt = now
		c.prevTotalShimRSS = totalShimRSS
		if c.d.CtrShimRSSGrowthRateBytesPerSec != nil {
			c.d.CtrShimRSSGrowthRateBytesPerSec.Set(slope)
		}
	}

	if pidsOK && tasksOK && c.d.CtrOrphanShimsCount != nil {
		c.d.CtrOrphanShimsCount.Set(float64(orphanShims))
	}

	preCliffGrowth := pidsOK && slope > 0 &&
		(maxShimRSS >= ctrShimPreCliffSingleRSSBytes || totalShimRSS >= ctrShimPreCliffTotalRSSBytes)
	blobWarn := blobOK && (unrefBytes >= ctrBloatUnreferencedBlobWarnBytes || unrefCount >= ctrBloatUnreferencedBlobWarnCount)
	snapWarn := snapOK && detachedCount > 0

	if (pidsOK && tasksOK && orphanShims > 0) || preCliffGrowth || blobWarn || snapWarn {
		msg := fmt.Sprintf(
			"suspect: %s containerd growth observed detached_snapshots=%d detached_bytes=%d unref_blobs=%d unref_bytes=%d orphan_shims=%d shim_total_rss=%d shim_max_rss=%d rss_slope_bps=%.1f",
			wdeps.CheckCtrBloatObserve,
			detachedCount, detachedBytes,
			unrefCount, unrefBytes,
			orphanShims, totalShimRSS, maxShimRSS, slope)
		c.d.State.SuspectLog(wdeps.CheckCtrBloatObserve, msg, ctrBloatObserveEventCooldown)
		if c.d.Cfg.NodeName != "" &&
			c.d.State.RateTrySpend(ctrBloatObserveEventCooldownKey, ctrBloatObserveEventCooldown) {
			_ = c.d.EmitCheckEvent(ctx, wdeps.CheckEvent{
				Name:      fmt.Sprintf("%s.ctr-growth.%x", c.d.Cfg.NodeName, now.UnixNano()),
				Namespace: "default",
				Reason:    "ContainerdResourceGrowth",
				Note:      msg,
				When:      now,
				Regarding: corev1.ObjectReference{
					Kind:       "Node",
					Name:       c.d.Cfg.NodeName,
					APIVersion: "v1",
				},
				Owner: "node " + c.d.Cfg.NodeName,
			})
		}
	}

	c.d.CycleResult(wdeps.CheckCtrBloatObserve, "ok")
}

func (c *CtrBloatObserveCheck) ctrQueryable() bool {
	if c.d.State != nil && c.d.State.Exists(latchdefs.LatchContainerdSockDown) {
		return false
	}
	return c.d.Cfg.Seams.Ctr.Available()
}

func collectActiveTaskIDs(e *wdeps.CycleEnv) (map[string]bool, bool) {
	out := map[string]bool{}
	if e == nil || e.TasksOnce == nil {
		return out, false
	}
	tasks, ok := e.TasksOnce()
	if !ok {
		return out, false
	}
	for _, list := range tasks {
		for _, t := range list {
			if t.ID != "" {
				out[t.ID] = true
			}
		}
	}
	return out, true
}

func (c *CtrBloatObserveCheck) scanDetachedSnapshots(ctx context.Context, e *wdeps.CycleEnv, ctrReady bool, activeTasks map[string]bool, tasksOK bool) (count int64, totalBytes int64, ok bool) {
	if !ctrReady || !tasksOK {
		return 0, 0, false
	}
	snaps, viaGRPC, err := c.d.Cfg.Seams.Ctr.SnapshotsWithTransport(ctx)
	if err != nil {
		return 0, 0, false
	}
	parents := make(map[string]bool, len(snaps))
	for _, s := range snaps {
		if s.Parent != "" {
			parents[s.Parent] = true
		}
	}
	hostSnapRoot := ""
	if c.d.Cfg.Disk.WLayerSnapshotsDir != "" {
		hostSnapRoot = filepath.Clean(fsx.HostSidePath(c.d.Cfg.Disk.WLayerSnapshotsDir))
	}
	for _, s := range snaps {
		if !strings.EqualFold(s.Kind, "Active") {
			continue
		}
		if s.Key == "" || parents[s.Key] || activeTasks[s.Key] {
			continue
		}
		if c.d.Cfg.CtrTaskRoot != "" {
			if _, serr := os.Stat(filepath.Join(c.d.Cfg.CtrTaskRoot, s.Key)); serr == nil || !os.IsNotExist(serr) {
				continue
			}
		}
		if hasDirOrStatErr(c.d.Cfg.SandboxCtlRoot, s.Key) {
			continue
		}
		count++
		if c.d.Cfg.Disk.WLayerSnapshotsDir != "" {
			totalBytes += c.detachedSnapshotBytes(ctx, e, s.Key, viaGRPC, hostSnapRoot)
		}
	}
	return count, totalBytes, true
}

// detachedSnapshotBytes resolves the snapshot's actual numeric overlayfs
// backing directory via SnapshotBackingPathsStrict (mapping host upperdir/
// workdir paths under WLayerSnapshotsDir) before falling back to
// WLayerSnapshotsDir/<key> for legacy test layouts.
func (c *CtrBloatObserveCheck) detachedSnapshotBytes(ctx context.Context, e *wdeps.CycleEnv, key string, viaGRPC bool, hostSnapRoot string) int64 {
	if backingPaths, err := c.d.Cfg.Seams.Ctr.SnapshotBackingPathsStrict(ctx, key, viaGRPC); err == nil && len(backingPaths) > 0 {
		seenDirs := make(map[string]bool, len(backingPaths))
		var sum int64
		for _, p := range backingPaths {
			dir := filepath.Clean(p)
			if base := filepath.Base(dir); base == "fs" || base == "work" {
				dir = filepath.Dir(dir)
			}
			// Translate host-side path (e.g. /var/lib/k0s/.../snapshots/42)
			// into container-visible WLayerSnapshotsDir (/host/var/lib/k0s/.../snapshots/42).
			localDir := dir
			if hostSnapRoot != "" && hostSnapRoot != c.d.Cfg.Disk.WLayerSnapshotsDir {
				if rel, ok := strings.CutPrefix(dir, hostSnapRoot+"/"); ok {
					localDir = filepath.Join(c.d.Cfg.Disk.WLayerSnapshotsDir, rel)
				}
			}
			if seenDirs[localDir] {
				continue
			}
			seenDirs[localDir] = true
			if sz, _ := c.d.WalkBudgeted(e, localDir); sz > 0 {
				sum += sz
			}
		}
		if sum > 0 {
			return sum
		}
	}
	if !strings.ContainsAny(key, "/\\") {
		snapDir := filepath.Join(c.d.Cfg.Disk.WLayerSnapshotsDir, key)
		if sz, _ := c.d.WalkBudgeted(e, snapDir); sz > 0 {
			return sz
		}
	}
	return 0
}

type ociManifestRef struct {
	Digest string `json:"digest"`
}

type ociManifestDoc struct {
	Config    ociManifestRef   `json:"config"`
	Subject   *ociManifestRef  `json:"subject"`
	Layers    []ociManifestRef `json:"layers"`
	Manifests []ociManifestRef `json:"manifests"`
}

func (c *CtrBloatObserveCheck) scanUnreferencedBlobs(ctx context.Context, now time.Time, ctrReady bool) (count int64, totalBytes int64, ok bool) {
	if !ctrReady || c.d.Cfg.K0sDataDir == "" {
		return 0, 0, false
	}
	blobsDir := filepath.Join(c.d.Cfg.K0sDataDir, "containerd", "io.containerd.content.v1.content", "blobs", "sha256")
	entries, err := os.ReadDir(blobsDir)
	if err != nil {
		return 0, 0, false
	}
	imgs, err := c.d.Cfg.Seams.Ctr.Images(ctx)
	if err != nil {
		return 0, 0, false
	}
	onDisk := make(map[string]bool, len(entries))
	for _, ent := range entries {
		if isHex64(ent.Name()) {
			onDisk[ent.Name()] = true
		}
	}
	if c.blobRefCache == nil {
		c.blobRefCache = make(map[string][]string)
	}
	for h := range c.blobRefCache {
		if !onDisk[h] {
			delete(c.blobRefCache, h)
		}
	}
	referenced := collectReferencedSHA256Hexes(blobsDir, imgs, c.blobRefCache)
	for _, ent := range entries {
		name := ent.Name()
		if !isHex64(name) || referenced[name] {
			continue
		}
		info, ierr := ent.Info()
		if ierr != nil || !info.Mode().IsRegular() {
			continue
		}
		if now.Sub(info.ModTime()) < ctrBloatUnreferencedBlobGraceAge {
			continue
		}
		count++
		totalBytes += info.Size()
	}
	return count, totalBytes, true
}

func collectReferencedSHA256Hexes(blobsDir string, imgs []wdeps.CtrImage, cache map[string][]string) map[string]bool {
	ref := make(map[string]bool, len(imgs)*4)
	queue := make([]string, 0, len(imgs)*4)
	enqueueHex := func(hexPart string) {
		if !isHex64(hexPart) || ref[hexPart] {
			return
		}
		ref[hexPart] = true
		queue = append(queue, hexPart)
	}
	enqueue := func(digest string) {
		if hexPart, ok := strings.CutPrefix(strings.TrimSpace(digest), "sha256:"); ok {
			enqueueHex(hexPart)
		}
	}
	for _, img := range imgs {
		enqueue(img.Digest)
	}
	for len(queue) > 0 {
		h := queue[0]
		queue = queue[1:]
		if cache != nil {
			if children, cached := cache[h]; cached {
				for _, ch := range children {
					enqueueHex(ch)
				}
				continue
			}
		}
		p := filepath.Join(blobsDir, h)
		info, err := os.Stat(p)
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxManifestInspectBytes {
			if cache != nil && err == nil && info.Mode().IsRegular() && info.Size() > maxManifestInspectBytes {
				cache[h] = nil
			}
			continue
		}
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			continue
		}
		data = []byte(strings.TrimSpace(string(data)))
		if len(data) == 0 || data[0] != '{' {
			if cache != nil {
				cache[h] = nil
			}
			continue
		}
		var doc ociManifestDoc
		if err := json.Unmarshal(data, &doc); err != nil {
			if cache != nil {
				cache[h] = nil
			}
			continue
		}
		var children []string
		addChild := func(digest string) {
			if hexPart, ok := strings.CutPrefix(strings.TrimSpace(digest), "sha256:"); ok && isHex64(hexPart) {
				children = append(children, hexPart)
				enqueueHex(hexPart)
			}
		}
		addChild(doc.Config.Digest)
		if doc.Subject != nil {
			addChild(doc.Subject.Digest)
		}
		for _, m := range doc.Manifests {
			addChild(m.Digest)
		}
		for _, l := range doc.Layers {
			addChild(l.Digest)
		}
		if cache != nil {
			cache[h] = children
		}
	}
	return ref
}

func (c *CtrBloatObserveCheck) scanShimsAndRSS(e *wdeps.CycleEnv, activeTasks map[string]bool, tasksOK bool) (orphanCount, totalRSS, maxRSS int64, pidsOK bool) {
	pids, ok := c.d.CyclePIDs(e)
	if !ok {
		return 0, 0, 0, false
	}
	for _, pid := range pids {
		if comm, known := procCommKnown(e, c.d, pid); known && !strings.HasPrefix(comm, "containerd-shim") {
			continue
		}
		var ns, sid string
		var inScope bool
		if st, ok := c.d.Proc.Stat(pid); ok && len(st.Fields) > 0 &&
			(st.Fields[0] == "D" || st.Fields[0] == "Z" || st.Fields[0] == "X" || st.Fields[0] == "x") {
			ns, sid, inScope = dzShimScope(c.d, pid)
		} else {
			ns, sid, inScope = ctrShimScope(c.d, c.d.Proc.Cmdline(pid))
			if !inScope {
				ns, sid, inScope = dzShimScope(c.d, pid)
			}
		}
		if !inScope {
			continue
		}
		if rss, ok := procVMRSSBytes(c.d.Proc.File(pid, "status")); ok {
			totalRSS += rss
			if rss > maxRSS {
				maxRSS = rss
			}
		}
		if tasksOK && !activeTasks[sid] && c.d.ProcAge(pid) >= ctrShimOrphanMinAge {
			if hasDirOrStatErr(c.d.Cfg.SandboxCtlRoot, sid) {
				continue
			}
			if c.d.Cfg.CtrTaskRoot == "" {
				orphanCount++
				continue
			}
			taskDir := shimTaskDir(c.d, ns, sid)
			if _, err := os.Stat(taskDir); os.IsNotExist(err) {
				orphanCount++
			}
		}
	}
	return orphanCount, totalRSS, maxRSS, true
}

func procVMRSSBytes(statusPath string) (int64, bool) {
	data, err := os.ReadFile(statusPath)
	if err != nil {
		return 0, false
	}
	for ln := range strings.SplitSeq(string(data), "\n") {
		if !strings.HasPrefix(ln, "VmRSS:") {
			continue
		}
		f := strings.Fields(ln)
		if len(f) >= 2 {
			if kb, err := strconv.ParseInt(f[1], 10, 64); err == nil && kb >= 0 {
				return kb << 10, true
			}
		}
	}
	return 0, false
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
