// disk_bloat.go — the disk-bloat runaway-dir detector
// (wdeps.CheckDiskBloat): the watermark-gated stale-dir walk +
// critical-band pod eviction. The disk side-guards that used to
// ride this check's cycle slot are now their own wdeps.Check
// entries — run_tmpfs.go, dev_shm.go, coredump_gc.go,
// writable_layer.go and localpv_quota.go.
package runtime

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

// disk-bloat disk-bloat thresholds: above the warn watermark the
// bounded walk runs (at most once per DiskBloatScanInterval —
// the walk itself costs IO on the disk that is already full);
// above the critical watermark a non-system offender may be
// evicted outright. Any single dir past the pod threshold is a
// runaway target.
const (
	diskBloatEvictInterval = 15 * time.Minute // last-disk-bloat-evict budget
	// diskBloatRunawayDeltaBytes and diskBloatRunawayMinShare* gate the
	// Wave 6 Pre-DiskPressure runaway emptyDir/pod-log pre-eviction in
	// the warn band (used > BloatWatermark, before kubelet DiskPressure
	// mass-evicts innocent pods).
	diskBloatRunawayDeltaBytes  int64 = 256 << 20 // >=256 MiB growth since previous scan
	diskBloatRunawayMinShareNum int64 = 2         // >=40% (2/5) of total pod bytes
	diskBloatRunawayMinShareDen int64 = 5
	// coredumpMinAge keeps an in-progress core write from being
	// swept the same cycle the watermark trip fires.
	coredumpMinAge = 15 * time.Minute
	// coredumpSweepMax bounds one cycle's stale-core removal blast
	// radius (runTmpfsSweepMax parity — a storm drains at a fixed
	// rate across cycles).
	coredumpSweepMax = 64
	// defaultPodLogsDir is the /var/log/pods host mount — the
	// BUG-H8 pod-log attribution walk scans it.
)

// bloatHit is one over-threshold directory found by the walk.
type bloatHit struct {
	label string
	bytes int64
}

// readDirNamesChecked lists immediate subdirectories of dir and reports
// readErr=true when ReadDir fails for a non-ENOENT reason (e.g. EACCES/ENOTDIR).
func readDirNamesChecked(dir string) ([]string, bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, !os.IsNotExist(err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out, false
}

type containerLogSize struct {
	name  string
	bytes int64
}

// walkPodLogDir sizes a pod's /var/log/pods/<ns>_<pod>_<uid> directory by
// walking each container subdirectory individually via WalkBudgeted (falling
// back to podDir itself when it has no subdirectories). Sharing the container
// dir keys ensures disk-bloat and ephemeral-bloat reuse the same CycleEnv
// walkCache instead of walking /var/log/pods twice under disk pressure.
func walkPodLogDir(d *wdeps.Deps, e *wdeps.CycleEnv, podDir string) (total int64, containers []containerLogSize, errOrTrunc bool) {
	containerDirs, cErr := readDirNamesChecked(podDir)
	if cErr {
		errOrTrunc = true
	}
	if len(containerDirs) == 0 {
		size, trunc := d.WalkBudgeted(e, podDir)
		if trunc {
			errOrTrunc = true
		}
		if size > 0 {
			containers = append(containers, containerLogSize{name: "pod", bytes: size})
		}
		return size, containers, errOrTrunc
	}
	for _, cdir := range containerDirs {
		size, trunc := d.WalkBudgeted(e, cdir)
		if trunc {
			errOrTrunc = true
		}
		total += size
		if size > 0 {
			containers = append(containers, containerLogSize{
				name:  filepath.Base(cdir),
				bytes: size,
			})
		}
	}
	return total, containers, errOrTrunc
}

// podLogDirUID extracts the pod uid from a /var/log/pods dir name
// (<ns>_<pod>_<uid>): neither namespaces nor pod names can contain
// '_', so the LAST '_' delimits the uid. "" when there is no
// trailing segment.
func podLogDirUID(base string) string {
	if i := strings.LastIndexByte(base, '_'); i >= 0 && i+1 < len(base) {
		return base[i+1:]
	}
	return ""
}

// scanBloat runs the bounded walks the check is defined over:
// kubelet emptyDir volumes (tmpfs-backed ones can't fill the disk —
// skipped via statfs type), containerd overlayfs snapshots, and the
// /var/log/pods stdout log dirs (BUG-H8 — a runaway log writer
// fills the disk while its emptyDir stays small, and a leaked
// snapshot pins space no volume path accounts for). Over-threshold
// dirs return as hits; podTotals/podByUID feed the
// critical-watermark eviction decision.
// All dir sizings go through Deps.WalkBudgeted: the per-cycle
// WalkOnce cache (memoize each path once per cycle) plus the
// MaxBloatScanEntries entry budget live there now.
func (c *DiskBloatCheck) scanBloat(e *wdeps.CycleEnv, pods []corev1.Pod) (hits []bloatHit,
	podTotals map[string]int64, podByUID map[string]*corev1.Pod) {
	hits, podTotals, podByUID, _ = c.scanBloatChecked(e, pods)
	return hits, podTotals, podByUID
}

func (c *DiskBloatCheck) scanBloatChecked(e *wdeps.CycleEnv, pods []corev1.Pod) (hits []bloatHit,
	podTotals map[string]int64, podByUID map[string]*corev1.Pod, scanErr bool) {
	podByUID = map[string]*corev1.Pod{}
	podTotals = map[string]int64{}
	podHitRecorded := map[string]bool{}
	for i := range pods {
		podByUID[string(pods[i].UID)] = &pods[i]
	}
	threshold := c.d.Cfg.Disk.BloatPodThresholdBytes
	// (1) emptyDir volumes: pods/<uid>/volumes/kubernetes.io~empty-dir/<vol>.
	uidDirs, uErr := readDirNamesChecked(c.d.Cfg.PodsDir)
	if uErr {
		scanErr = true
	}
	for _, uidDir := range uidDirs {
		uid := filepath.Base(uidDir)
		vols, vErr := readDirNamesChecked(filepath.Join(
			uidDir, "volumes", "kubernetes.io~empty-dir"))
		if vErr {
			scanErr = true
		}
		for _, vol := range vols {
			var vst unix.Statfs_t
			if err := c.d.Cfg.Seams.Host.StatfsFn(vol, &vst); err == nil &&
				vst.Type == int64(unix.TMPFS_MAGIC) {
				continue // medium=Memory emptyDir — can't fill the disk
			}
			size, trunc := c.d.WalkBudgeted(e, vol)
			if trunc {
				scanErr = true
			}
			podTotals[uid] += size
			if size > threshold {
				podHitRecorded[uid] = true
				label := "pod-uid " + uid
				if p, ok := podByUID[uid]; ok && p != nil {
					label = "pod " + p.Namespace + "/" + p.Name
				}
				hits = append(hits, bloatHit{
					label: label + " volume " + filepath.Base(vol),
					bytes: size})
			}
		}
	}
	// (2) active containerd overlayfs snapshots — filter via host mountinfo
	// upperdir= mounts so immutable committed image layers are never walked.
	taskUIDs := cycleTaskUIDs(e)
	if walkActiveOverlayUpperDirs(c.d, e, func(id, _ string, size int64, trunc bool, mountIDs map[string]string) {
		if trunc {
			scanErr = true
		}
		if size <= 0 {
			return
		}
		uid := snapshotPodUID(c.d, id, mountIDs, taskUIDs)
		if uid != "" {
			podTotals[uid] += size
		}
		if size > threshold {
			if uid != "" {
				podHitRecorded[uid] = true
			}
			hits = append(hits, bloatHit{
				label: "snapshot " + id, bytes: size})
		}
	}) {
		scanErr = true
	}
	// (3) pod stdout log dirs — <PodLogsDir>/<ns>_<pod>_<uid>/: the
	// containerd CRI writes container logs here (rotated at 10MiB ×
	// 5 by kubelet, but a chatty container under a stuck rotation —
	// or a pod with hundreds of short-lived restarts — outruns it).
	logDirs, lErr := readDirNamesChecked(c.d.Cfg.Disk.PodLogsDir)
	if lErr {
		scanErr = true
	}
	for _, logDir := range logDirs {
		base := filepath.Base(logDir)
		uid := podLogDirUID(base)
		size, _, walkErr := walkPodLogDir(c.d, e, logDir)
		if walkErr {
			scanErr = true
		}
		if uid != "" {
			podTotals[uid] += size
		}
		if size > threshold {
			if uid != "" {
				podHitRecorded[uid] = true
			}
			label := "pod-logs " + base
			if p, ok := podByUID[uid]; ok && p != nil {
				label = "pod " + p.Namespace + "/" + p.Name + " logs"
			}
			hits = append(hits, bloatHit{label: label, bytes: size})
		}
	}
	// (3b) incorporate WritableLayerCheck per-pod writable-layer totals when
	// higher than disk-bloat's own directory walk (never double-counting).
	// Skip UIDs no longer present in the live pod map (deleted/evicted pods)
	// so stale cooldown-carried WLayerPodBytes cannot emit phantom hits or
	// inflate pickEvictVictim's totalPodBytes denominator.
	if e != nil && e.APIOK {
		for uid, wlBytes := range c.d.WLayerPodBytes {
			if podByUID[uid] == nil {
				continue
			}
			if wlBytes > podTotals[uid] {
				podTotals[uid] = wlBytes
			}
		}
	}
	// (4) aggregated per-pod total: a pod splitting bloat across multiple
	// emptyDir volumes, snapshots, and logs can cross BloatPodThresholdBytes
	// without any single directory crossing it.
	var aggUIDs []string
	for uid, total := range podTotals {
		if total > threshold && !podHitRecorded[uid] {
			aggUIDs = append(aggUIDs, uid)
		}
	}
	slices.Sort(aggUIDs)
	for _, uid := range aggUIDs {
		label := "pod-uid " + uid
		if p, ok := podByUID[uid]; ok && p != nil {
			label = "pod " + p.Namespace + "/" + p.Name
		}
		hits = append(hits, bloatHit{label: label + " total", bytes: podTotals[uid]})
	}
	return hits, podTotals, podByUID, scanErr
}

// snapshotMountIDs delegates to (*wdeps.Deps).SnapshotMountIDs.
func snapshotMountIDs(d *wdeps.Deps, e *wdeps.CycleEnv) map[string]string {
	return d.SnapshotMountIDs(e)
}

// walkActiveOverlayUpperDirs walks <WLayerSnapshotsDir>/<id>/fs only for
// snapshot IDs actively mounted as an overlayfs upperdir in mountinfo,
// skipping immutable committed image layers. Returns true on read error.
func walkActiveOverlayUpperDirs(
	d *wdeps.Deps,
	e *wdeps.CycleEnv,
	visit func(id, fsDir string, size int64, trunc bool, mountIDs map[string]string),
) bool {
	snapRoot := d.Cfg.Disk.WLayerSnapshotsDir
	if _, err := os.Stat(snapRoot); err != nil {
		return !os.IsNotExist(err)
	}
	ids, mountIDs, ok := d.OverlayUpperDirs(e)
	if !ok {
		// Mountinfo unreadable: cannot separate active container upperdirs
		// from immutable committed image layers.
		return true
	}
	if len(ids) == 0 {
		return false
	}
	readErr := false
	for _, id := range ids {
		fsDir := filepath.Join(snapRoot, id, "fs")
		info, serr := os.Stat(fsDir)
		if serr != nil {
			if !os.IsNotExist(serr) {
				readErr = true
			}
			continue
		}
		if !info.IsDir() {
			continue
		}
		size, trunc := d.WalkBudgeted(e, fsDir)
		visit(id, fsDir, size, trunc, mountIDs)
	}
	return readErr
}

// taskDirPodUID resolves a containerd task/sandbox dir id back to
// the pod uid via its config.json io.kubernetes.pod.uid annotation —
// either task root may hold it. "" when no dir resolves.
func taskDirPodUID(d *wdeps.Deps, id string) string {
	if id == "" || id == "." || id == ".." || strings.ContainsAny(id, "/\\\x00") {
		return ""
	}
	for _, root := range []string{d.Cfg.CtrTaskRoot, d.Cfg.SandboxCtlRoot} {
		cfgData, err := os.ReadFile(filepath.Join(root, id, "config.json"))
		if err != nil {
			continue
		}
		if m := wdeps.PodUIDRe.FindSubmatch(cfgData); m != nil {
			return string(m[1])
		}
	}
	return ""
}

// cycleTaskUIDs builds a taskID -> podUID index from the cycle-cached
// e.TasksOnce map when wired so snapshotPodUID avoids re-reading
// config.json per snapshot dir.
func cycleTaskUIDs(e *wdeps.CycleEnv) map[string]string {
	if e == nil || e.TasksOnce == nil {
		return nil
	}
	tasks, _ := e.TasksOnce()
	if len(tasks) == 0 {
		return nil
	}
	out := make(map[string]string, len(tasks))
	for uid, list := range tasks {
		for _, t := range list {
			if t.ID != "" && uid != "" {
				out[t.ID] = uid
			}
		}
	}
	return out
}

// snapshotPodUID resolves a containerd snapshot id back to the pod
// uid owning it. mountIDs (snapshotMountIDs) wins: snapshot dir
// names are numeric, so the mountinfo upperdir→rootfs binding maps
// them to the 64-hex task id first; the direct name-as-task-dir
// lookup stays as the fallback for name-keyed snapshotters and
// tests. Cycle-cached taskUIDs (from e.TasksOnce) is consulted before
// falling back to reading config.json. "" when nothing resolves
// (leaked/orphan snapshot — no pod to bill it to).
func snapshotPodUID(d *wdeps.Deps, id string, mountIDs, taskUIDs map[string]string) string {
	resolveTask := func(taskID string) string {
		if uid := taskUIDs[taskID]; uid != "" {
			return uid
		}
		return taskDirPodUID(d, taskID)
	}
	if cid := mountIDs[id]; cid != "" {
		if uid := resolveTask(cid); uid != "" {
			return uid
		}
	}
	return resolveTask(id)
}

// DiskBloatCheck is the disk-bloat runaway-dir detector as a Check. It
// owns the scan stamp (ex-Hygiene.lastBloatScan) — the bounded
// walk costs IO on the very disk that is full, so above the warn
// watermark it runs at most once per DiskBloatScanInterval.
type DiskBloatCheck struct {
	d            *wdeps.Deps
	lastScan     time.Time
	prevPodBytes map[string]int64
}

// Name returns the check label / WD_SIG key.
func (c *DiskBloatCheck) Name() string { return wdeps.CheckDiskBloat }

// Run executes one disk-bloat round.
func (c *DiskBloatCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckDiskBloat) {
		return
	}
	used, ok := c.d.DiskUsageRatio(c.d.Cfg.K0sDataDir)
	if !ok {
		// statfs failed or returned garbage — inconclusive; keep
		// the latch like a failed probe.
		c.d.CycleResult(wdeps.CheckDiskBloat, "abort")
		return
	}
	if used <= c.d.Cfg.Disk.BloatWatermark {
		c.prevPodBytes = nil
		c.d.State.Exit(latchdefs.LatchDiskBloat, nil)
		c.d.CycleResult(wdeps.CheckDiskBloat, "ok")
		return
	}
	// The walk is IO on the disk that is full — at most once per
	// DiskBloatScanInterval; an existing latch persists meanwhile.
	// Guard against negative age on backward wall-clock steps.
	if age := c.d.Cfg.Seams.Host.Clock.Now().Sub(c.lastScan); !c.lastScan.IsZero() && age >= 0 && age < c.d.Cfg.Disk.BloatScanInterval {
		c.d.CycleResult(wdeps.CheckDiskBloat, "ok")
		return
	}
	hits, podTotals, podByUID, scanErr := c.scanBloatChecked(e, e.Pods)
	if len(hits) == 0 {
		if scanErr {
			c.d.CycleResult(wdeps.CheckDiskBloat, "abort")
			return
		}
		c.lastScan = c.d.Cfg.Seams.Host.Clock.Now()
		c.prevPodBytes = podTotals
		c.d.State.Exit(latchdefs.LatchDiskBloat, nil)
		c.d.CycleResult(wdeps.CheckDiskBloat, "ok")
		return
	}
	prevPodBytes := c.prevPodBytes
	if scanErr {
		// Incomplete scan: discard the partial baseline so the next
		// clean scan cannot fabricate a delta spike.
		c.prevPodBytes = nil
		prevPodBytes = nil
	} else {
		c.prevPodBytes = podTotals
	}
	c.lastScan = c.d.Cfg.Seams.Host.Clock.Now()
	c.d.State.Enter(latchdefs.LatchDiskBloat, fmt.Sprintf("targets=%d", len(hits)))
	for _, hit := range hits {
		// NPD contract: the ACTION entry line feeds DiskBloatRunaway
		// (events.go) — ActionEntryRe(LatchDiskBloat) parses it.
		c.d.State.AppendLog(fmt.Sprintf(
			latchdefs.ActionEntryPrefix(latchdefs.LatchDiskBloat)+
				"target=%s bytes=%d used_pct=%.1f",
			hit.label, hit.bytes, used*100))
	}
	c.d.Actions.WithLabelValues(wdeps.CheckDiskBloat, "detect").Inc()
	if !e.APIOK {
		c.d.CycleResult(wdeps.CheckDiskBloat, "ok")
		return
	}

	candidates := c.rankEvictVictims(used, podTotals, prevPodBytes, podByUID)
	if len(candidates) == 0 {
		c.d.CycleResult(wdeps.CheckDiskBloat, "ok")
		return
	}
	if c.d.Cfg.Client == nil {
		c.d.State.AppendLog("suspect: disk-bloat pod evict skipped — kubernetes client nil")
		c.d.CycleResult(wdeps.CheckDiskBloat, "abort")
		return
	}
	// L1↔L3 hold: check maintenance BEFORE attempting eviction so a
	// drain does not burn last-disk-bloat-evict.
	if c.d.CycleHoldLocalAction(ctx, e) {
		c.d.State.AppendLog("cleanup: disk-bloat evict held — " +
			"cluster maintenance in progress")
		c.d.CycleResult(wdeps.CheckDiskBloat, "ok")
		return
	}
	if !c.d.State.RateOK("last-disk-bloat-evict", diskBloatEvictInterval) {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: disk-bloat victim %s/%s bytes=%d - in evict cooldown (<15m), skip",
			candidates[0].pod.Namespace, candidates[0].pod.Name, candidates[0].bytes))
		c.d.CycleResult(wdeps.CheckDiskBloat, "ok")
		return
	}
	// Walk ranked candidates: skip HTTP 429 (PDB-blocked) victims so a
	// PDB-protected top offender never starves eviction of #2, and spend
	// the 15m cooldown ONLY on eviction success.
	for _, cand := range candidates {
		ev := kubeutil.EvictPodV1(cand.pod)
		err := c.d.Cfg.Client.PolicyV1().Evictions(cand.pod.Namespace).Evict(ctx, ev)
		if err == nil {
			c.d.State.RateSpend("last-disk-bloat-evict")
			if cand.preEvict {
				c.d.State.AppendLog(fmt.Sprintf(
					"ACTION: disk-bloat evicted pod %s/%s - runaway +%d bytes (total %d bytes), /var/lib/k0s at %.1f%% (pre-DiskPressure)",
					cand.pod.Namespace, cand.pod.Name, cand.delta, cand.bytes, used*100))
			} else {
				c.d.State.AppendLog(fmt.Sprintf(
					"ACTION: disk-bloat evicted pod %s/%s - emptyDir holds %d bytes, /var/lib/k0s at %.1f%%",
					cand.pod.Namespace, cand.pod.Name, cand.bytes, used*100))
			}
			c.d.Actions.WithLabelValues(wdeps.CheckDiskBloat, "pod_evict").Inc()
			if c.d.WLayerPodBytes != nil {
				delete(c.d.WLayerPodBytes, string(cand.pod.UID))
			}
			if c.d.WLayerOffenderBytes != nil {
				delete(c.d.WLayerOffenderBytes, string(cand.pod.UID))
			}
			break
		}
		if apierrors.IsTooManyRequests(err) {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: disk-bloat evict %s/%s blocked by PDB (429): %v — trying next candidate",
				cand.pod.Namespace, cand.pod.Name, err))
			continue
		}
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: disk-bloat evict %s/%s failed: %v",
			cand.pod.Namespace, cand.pod.Name, err))
		break
	}
	c.d.CycleResult(wdeps.CheckDiskBloat, "ok")
}

// podAllContainersEphemeralLimited reports whether every active runtime
// container of pod (all Spec.Containers, all native-sidecar InitContainers,
// and regular InitContainers while Pending) declares a positive
// limits.ephemeral-storage bound. A pod with an initContainer or sidecar
// declaring a limit while another running container omits it still lacks
// full kubelet ephemeral-storage protection and remains pre-evictable.
func podAllContainersEphemeralLimited(pod *corev1.Pod) bool {
	if pod == nil || len(pod.Spec.Containers) == 0 {
		return false
	}
	hasLimit := func(c *corev1.Container) bool {
		q, ok := c.Resources.Limits[corev1.ResourceEphemeralStorage]
		return ok && q.Sign() > 0
	}
	for i := range pod.Spec.Containers {
		if !hasLimit(&pod.Spec.Containers[i]) {
			return false
		}
	}
	for i := range pod.Spec.InitContainers {
		ic := &pod.Spec.InitContainers[i]
		isSidecar := ic.RestartPolicy != nil && *ic.RestartPolicy == corev1.ContainerRestartPolicyAlways
		if (isSidecar || pod.Status.Phase == corev1.PodPending) && !hasLimit(ic) {
			return false
		}
	}
	return true
}

type diskBloatCandidate struct {
	pod      *corev1.Pod
	bytes    int64
	delta    int64
	score    int64
	preEvict bool
}

// rankEvictVictims returns all eligible eviction targets ordered from highest
// priority to lowest so HTTP 429 PDB rejections on #1 can fall through to #2.
func (c *DiskBloatCheck) rankEvictVictims(
	used float64,
	podTotals, prevPodBytes map[string]int64,
	podByUID map[string]*corev1.Pod,
) []diskBloatCandidate {
	eligible := func(p *corev1.Pod, total int64) bool {
		return total > c.d.Cfg.Disk.BloatPodThresholdBytes &&
			wdeps.CanEvictPod(p, wdeps.EvictPolicy{})
	}
	var out []diskBloatCandidate
	if used > c.d.Cfg.Disk.BloatCriticalWatermark {
		for uid, total := range podTotals {
			p := podByUID[uid]
			if !eligible(p, total) {
				continue
			}
			out = append(out, diskBloatCandidate{pod: p, bytes: total})
		}
		slices.SortFunc(out, func(a, b diskBloatCandidate) int {
			if c := cmp.Compare(b.bytes, a.bytes); c != 0 {
				return c
			}
			return cmp.Compare(string(a.pod.UID), string(b.pod.UID))
		})
		return out
	}
	if prevPodBytes == nil {
		return nil
	}
	var totalPodBytes int64
	for _, total := range podTotals {
		if total > 0 {
			totalPodBytes += total
		}
	}
	if totalPodBytes <= 0 {
		return nil
	}
	for uid, total := range podTotals {
		p := podByUID[uid]
		if !eligible(p, total) || podAllContainersEphemeralLimited(p) {
			continue
		}
		delta := total - prevPodBytes[uid]
		wlayerOffender := c.d.WLayerOffenderBytes[uid]
		wlayerPod := c.d.WLayerPodBytes[uid]
		if delta < diskBloatRunawayDeltaBytes && wlayerOffender <= 0 {
			continue
		}
		if total*diskBloatRunawayMinShareDen < totalPodBytes*diskBloatRunawayMinShareNum {
			continue
		}
		score := max(delta, 0) + wlayerOffender + wlayerPod
		out = append(out, diskBloatCandidate{
			pod:      p,
			bytes:    total,
			delta:    delta,
			score:    score,
			preEvict: true,
		})
	}
	slices.SortFunc(out, func(a, b diskBloatCandidate) int {
		if c := cmp.Compare(b.score, a.score); c != 0 {
			return c
		}
		if c := cmp.Compare(b.delta, a.delta); c != 0 {
			return c
		}
		if c := cmp.Compare(b.bytes, a.bytes); c != 0 {
			return c
		}
		return cmp.Compare(string(a.pod.UID), string(b.pod.UID))
	})
	return out
}
