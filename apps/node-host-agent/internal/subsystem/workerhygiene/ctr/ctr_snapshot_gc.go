// ctr_snapshot_gc.go — conservative opt-in preemptive GC for detached Active
// containerd snapshots (wdeps.CheckCtrDetachedSnapshotGC), complementing
// ctr_bloat_observe.go (which observes ContainerdResourceGrowth) and
// runtime/containerd_orphan_snapshots.go (which cleans on-disk overlayfs dirs
// missing from bbolt metadata.db).
//
// Targets containerd metadata Active snapshots (`Kind == "Active"`) that
// remain orphaned in containerd's snapshotter after unclean container/pod
// crashes. Disabled by default; opted in via
// NODE_HOST_AGENT_CTR_DETACHED_SNAPSHOT_GC_ENABLED=true.
//
// Safety invariants (fail-closed):
//   - Never runs when DetachedSnapshotGCEnabled is false (zero extra syscalls).
//   - Never runs when containerd socket is down/unavailable, !e.APIOK,
//     TasksOnce is incomplete, /proc shim scan is inconclusive, containerd
//     Containers.List fails, or mountinfo cannot be verified.
//   - Resets BOTH prevDetached AND firstSeen on any interrupted/aborted sweep
//     so an observation gap cannot carry stale age across snapshot recreation.
//   - Pins every Containers / Snapshots.Mounts / Snapshots.Remove call to the
//     EXACT same transport/endpoint that served Snapshots.List (zero cross-
//     transport fallback from gRPC to CLI on transport loss).
//   - Never touches Committed or View snapshots, parent snapshots referenced
//     by any child, sha256: layer keys, snapshots referenced by any container
//     record (ID, SnapshotKey, Sandbox — incl. Created containers without a
//     running task), active pod container IDs, active tasks, live CtrTaskRoot
//     or SandboxCtlRoot dirs, live in-scope containerd-shim processes, or live
//     mountinfo entries.
//   - Never touches recently-created snapshots: requires BOTH age >=
//     DetachedSnapshotGCMinAge (default 1h, using the newer of CreatedAt/
//     UpdatedAt when gRPC timestamps are present, else first-seen tracking)
//     AND confirmation across >= 2 consecutive sweeps.
//   - Respects HoldLocalAction BEFORE spending the cooldown budget
//     (DetachedSnapshotGCCooldown, default 30m), bounds removals to
//     detachedSnapshotGCMaxRemove (10) per pass, and immediately before EACH
//     candidate's removal re-reads mountinfo uncached, resolves the candidate's
//     overlay backing storage paths (upperdir/workdir & numeric snapshot dir
//     ID) via Snapshots.Mounts, re-checks Containers/task/sandbox dirs, and
//     skips/aborts fail-closed on any match or read failure.
package ctr

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const (
	detachedSnapshotGCCooldownKey = "last-ctr-detached-snapshot-gc"
	detachedSnapshotGCMaxRemove   = 10
)

// DetachedSnapshotGCCheck conservatively prunes aged, confirmed-detached
// Active containerd snapshots when opted in via
// NODE_HOST_AGENT_CTR_DETACHED_SNAPSHOT_GC_ENABLED.
type DetachedSnapshotGCCheck struct {
	d            *wdeps.Deps
	firstSeen    map[string]time.Time
	prevDetached map[string]bool
}

// Name returns the check label / WD_SIG key.
func (c *DetachedSnapshotGCCheck) Name() string { return wdeps.CheckCtrDetachedSnapshotGC }

func (c *DetachedSnapshotGCCheck) resetTracking() {
	c.prevDetached = nil
	c.firstSeen = nil
}

// Run executes one opt-in detached containerd snapshot GC pass.
func (c *DetachedSnapshotGCCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckCtrDetachedSnapshotGC) {
		return
	}
	if !c.d.Cfg.Ctr.DetachedSnapshotGCEnabled {
		c.d.CycleResult(wdeps.CheckCtrDetachedSnapshotGC, "ok")
		return
	}
	if c.d.State != nil && c.d.State.Exists(latchdefs.LatchContainerdSockDown) {
		c.resetTracking()
		c.d.CycleResult(wdeps.CheckCtrDetachedSnapshotGC, "ok")
		return
	}
	if !c.d.Cfg.Seams.Ctr.Available() {
		c.resetTracking()
		c.d.CycleResult(wdeps.CheckCtrDetachedSnapshotGC, "ok")
		return
	}
	if avg60, overloaded := c.d.CPUPSIOverloaded(e); overloaded {
		if c.d.State != nil {
			c.d.State.SuspectLog("ctr-detached-snapshot-gc-cpu-backoff",
				fmt.Sprintf("deferring detached snapshot GC under CPU PSI pressure (some avg60=%.1f)", avg60),
				15*time.Minute)
		}
		c.d.CycleResult(wdeps.CheckCtrDetachedSnapshotGC, "ok")
		return
	}
	// Fail closed if node pods cannot be verified from the apiserver.
	if e == nil || !e.APIOK {
		c.resetTracking()
		c.d.CycleResult(wdeps.CheckCtrDetachedSnapshotGC, "abort")
		return
	}
	activeTasks, tasksOK := collectActiveTaskIDs(e)
	if !tasksOK {
		c.resetTracking()
		c.d.CycleResult(wdeps.CheckCtrDetachedSnapshotGC, "abort")
		return
	}
	liveShims, shimsOK := collectLiveShimTaskIDs(c.d, e)
	if !shimsOK {
		c.resetTracking()
		c.d.CycleResult(wdeps.CheckCtrDetachedSnapshotGC, "abort")
		return
	}
	var mountEntries []wdeps.MountEntry
	if c.d.Cfg.MountinfoFile != "" {
		var merr error
		mountEntries, _, merr = c.d.MountinfoEntries(e)
		if merr != nil {
			c.resetTracking()
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: %s mountinfo %s unreadable: %v — fail closed",
				wdeps.CheckCtrDetachedSnapshotGC, c.d.Cfg.MountinfoFile, merr))
			c.d.CycleResult(wdeps.CheckCtrDetachedSnapshotGC, "abort")
			return
		}
	}

	snaps, viaGRPC, err := c.d.Cfg.Seams.Ctr.SnapshotsWithTransport(ctx)
	if err != nil {
		c.resetTracking()
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: %s snapshots ls failed: %v — fail closed",
			wdeps.CheckCtrDetachedSnapshotGC, err))
		c.d.CycleResult(wdeps.CheckCtrDetachedSnapshotGC, "abort")
		return
	}

	// List container records on the EXACT same transport so Created containers
	// without running tasks or pod-status ContainerIDs stay protected.
	containers, cerr := c.d.Cfg.Seams.Ctr.ContainersStrict(ctx, viaGRPC)
	if cerr != nil {
		c.resetTracking()
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: %s containers ls failed: %v — fail closed",
			wdeps.CheckCtrDetachedSnapshotGC, cerr))
		c.d.CycleResult(wdeps.CheckCtrDetachedSnapshotGC, "abort")
		return
	}
	containerRefs := containerSnapshotRefs(containers)

	parents := make(map[string]bool, len(snaps))
	for _, s := range snaps {
		if s.Parent != "" {
			parents[s.Parent] = true
		}
	}
	activePodCtrs := activePodContainerIDs(e.Pods)
	now := c.d.Cfg.Seams.Host.Clock.Now()
	minAge := c.d.Cfg.Ctr.DetachedSnapshotGCMinAge

	if c.firstSeen == nil {
		c.firstSeen = make(map[string]time.Time)
	}

	type snapCandidate struct {
		key string
		age time.Duration
	}
	curDetached := make(map[string]bool)
	var eligible []snapCandidate

	for _, s := range snaps {
		if !isSafeDetachedSnapshotCandidate(s, parents, activeTasks, activePodCtrs, containerRefs, liveShims, mountEntries, c.d.Cfg.CtrTaskRoot, c.d.Cfg.SandboxCtlRoot) {
			continue
		}
		curDetached[s.Key] = true
		seenAt, seen := c.firstSeen[s.Key]
		if !seen {
			seenAt = now
			c.firstSeen[s.Key] = now
		}
		if !c.prevDetached[s.Key] {
			continue // require >= 2 consecutive sweeps before removal
		}
		age, ageOK := snapshotDetachedAge(s, seenAt, now)
		if !ageOK || age < minAge {
			continue
		}
		eligible = append(eligible, snapCandidate{key: s.Key, age: age})
	}

	for k := range c.firstSeen {
		if !curDetached[k] {
			delete(c.firstSeen, k)
		}
	}
	c.prevDetached = curDetached

	if len(eligible) == 0 {
		c.d.CycleResult(wdeps.CheckCtrDetachedSnapshotGC, "ok")
		return
	}

	cooldown := c.d.Cfg.Ctr.DetachedSnapshotGCCooldown
	if !c.d.State.RateOK(detachedSnapshotGCCooldownKey, cooldown) {
		c.d.CycleResult(wdeps.CheckCtrDetachedSnapshotGC, "ok")
		return
	}
	// Check maintenance hold BEFORE RateTrySpend so an active maintenance
	// window never burns the cooldown budget.
	if c.d.CycleHoldLocalAction(ctx, e) {
		c.d.State.SuspectLog("ctr-detached-snapshot-gc-hold",
			fmt.Sprintf("suspect: %s held (%d detached snapshot(s) pending) — cluster maintenance in progress",
				wdeps.CheckCtrDetachedSnapshotGC, len(eligible)),
			time.Hour)
		c.d.CycleResult(wdeps.CheckCtrDetachedSnapshotGC, "ok")
		return
	}

	// Verify mountinfo is readable before spending cooldown; each individual
	// removal below re-reads mountinfo fresh immediately before RmSnapshot.
	if c.d.Cfg.MountinfoFile != "" {
		if _, merr := readFreshMountinfo(c.d.Cfg.MountinfoFile); merr != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: %s fresh mountinfo %s check failed before prune: %v — fail closed",
				wdeps.CheckCtrDetachedSnapshotGC, c.d.Cfg.MountinfoFile, merr))
			c.d.CycleResult(wdeps.CheckCtrDetachedSnapshotGC, "abort")
			return
		}
	}

	if !c.d.State.RateTrySpend(detachedSnapshotGCCooldownKey, cooldown) {
		c.d.CycleResult(wdeps.CheckCtrDetachedSnapshotGC, "ok")
		return
	}

	// Remove oldest detached snapshots first, deterministic tie-break on key.
	sort.Slice(eligible, func(i, j int) bool {
		if eligible[i].age != eligible[j].age {
			return eligible[i].age > eligible[j].age
		}
		return eligible[i].key < eligible[j].key
	})

	removed := 0
	for _, cand := range eligible {
		if removed >= detachedSnapshotGCMaxRemove {
			break
		}
		// Per-candidate TOCTOU re-verification immediately before RmSnapshot:
		// 1. Task/sandbox dirs.
		if hasDirOrStatErr(c.d.Cfg.CtrTaskRoot, cand.key) ||
			hasDirOrStatErr(c.d.Cfg.SandboxCtlRoot, cand.key) {
			continue
		}
		// 2. Fresh container-record ownership check on the exact same transport.
		freshCtrs, fcErr := c.d.Cfg.Seams.Ctr.ContainersStrict(ctx, viaGRPC)
		if fcErr != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: %s fresh containers ls failed before rm %s: %v — stopping pass",
				wdeps.CheckCtrDetachedSnapshotGC, cand.key, fcErr))
			break
		}
		if containerSnapshotRefs(freshCtrs)[cand.key] {
			continue
		}
		// 3. Per-candidate fresh uncached mountinfo + overlay backing-storage
		//    path/numeric-ID verification via Snapshots.Mounts on the same transport.
		if c.d.Cfg.MountinfoFile != "" {
			freshMounts, fmErr := readFreshMountinfo(c.d.Cfg.MountinfoFile)
			if fmErr != nil {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: %s fresh mountinfo %s unreadable before rm %s: %v — stopping pass",
					wdeps.CheckCtrDetachedSnapshotGC, c.d.Cfg.MountinfoFile, cand.key, fmErr))
				break
			}
			if snapshotKeyInMounts(cand.key, freshMounts) {
				continue
			}
			backingPaths, bpErr := c.d.Cfg.Seams.Ctr.SnapshotBackingPathsStrict(ctx, cand.key, viaGRPC)
			if bpErr != nil {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: %s snapshots mounts %s failed: %v — skipping candidate (fail closed)",
					wdeps.CheckCtrDetachedSnapshotGC, cand.key, bpErr))
				if viaGRPC && errors.Is(bpErr, wdeps.ErrCtrUnavailable) {
					break
				}
				continue
			}
			if len(backingPaths) == 0 {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: %s snapshots mounts %s returned empty backing paths — skipping candidate (fail closed)",
					wdeps.CheckCtrDetachedSnapshotGC, cand.key))
				continue
			}
			if snapshotBackingPathsInMounts(backingPaths, freshMounts) {
				continue
			}
		}
		// 4. Transport-pinned removal (never falls back from gRPC to CLI).
		if rerr := c.d.Cfg.Seams.Ctr.RmSnapshotStrict(ctx, cand.key, viaGRPC); rerr != nil {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: %s snapshots rm %s failed: %v",
				wdeps.CheckCtrDetachedSnapshotGC, cand.key, rerr))
			if viaGRPC && errors.Is(rerr, wdeps.ErrCtrUnavailable) {
				break
			}
			continue
		}
		removed++
		delete(c.prevDetached, cand.key)
		delete(c.firstSeen, cand.key)
		if c.d.CtrDetachedSnapshotsReaped != nil {
			c.d.CtrDetachedSnapshotsReaped.Inc()
		}
		c.d.Actions.WithLabelValues(wdeps.CheckCtrDetachedSnapshotGC, "snapshot_rm").Inc()
	}

	if removed > 0 {
		msg := fmt.Sprintf("ACTION: %s removed %d/%d detached active containerd snapshot(s) (min_age=%s)",
			wdeps.CheckCtrDetachedSnapshotGC, removed, len(eligible), minAge)
		c.d.State.AppendLog(msg)
		if c.d.Cfg.NodeName != "" {
			_ = c.d.EmitCheckEvent(ctx, wdeps.CheckEvent{
				Name:      fmt.Sprintf("%s.ctr-snap-gc.%x", c.d.Cfg.NodeName, now.UnixNano()),
				Namespace: "default",
				Reason:    "ContainerdDetachedSnapshotReaped",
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

	c.d.CycleResult(wdeps.CheckCtrDetachedSnapshotGC, "ok")
}

func readFreshMountinfo(path string) ([]wdeps.MountEntry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	parsed, _ := wdeps.ParseMountinfo(raw)
	if len(parsed) == 0 {
		return nil, errors.New("parsed 0 mount entries")
	}
	return parsed, nil
}

func containerSnapshotRefs(containers []wdeps.CtrContainer) map[string]bool {
	refs := make(map[string]bool, len(containers)*2)
	for _, ct := range containers {
		if ct.ID != "" {
			refs[ct.ID] = true
		}
		if ct.SnapshotKey != "" {
			refs[ct.SnapshotKey] = true
		}
		if ct.Sandbox != "" {
			refs[ct.Sandbox] = true
		}
	}
	return refs
}

// hasDirOrStatErr reports true (protected / fail-closed) when root is non-empty
// and root/<id> exists OR stat fails with a non-ENOENT error.
func hasDirOrStatErr(root, id string) bool {
	if root == "" || id == "" || strings.ContainsAny(id, "/\\") {
		return false
	}
	_, err := os.Stat(filepath.Join(root, id))
	return err == nil || !os.IsNotExist(err)
}

func isSafeDetachedSnapshotCandidate(
	s wdeps.CtrSnapshot,
	parents, activeTasks, activePodCtrs, containerRefs, liveShims map[string]bool,
	mountEntries []wdeps.MountEntry,
	taskRoot, sandboxRoot string,
) bool {
	if !strings.EqualFold(s.Kind, "Active") {
		return false
	}
	if s.Key == "" || strings.HasPrefix(s.Key, "-") || strings.HasPrefix(s.Key, "sha256:") ||
		strings.ContainsAny(s.Key, "/\\ \t\r\n\x00") {
		return false
	}
	if parents[s.Key] || activeTasks[s.Key] || activePodCtrs[s.Key] || containerRefs[s.Key] || liveShims[s.Key] {
		return false
	}
	if hasDirOrStatErr(taskRoot, s.Key) || hasDirOrStatErr(sandboxRoot, s.Key) {
		return false
	}
	if snapshotKeyInMounts(s.Key, mountEntries) {
		return false
	}
	return true
}

// snapshotDetachedAge returns the conservative age of a detached snapshot.
// When gRPC timestamps are present, it uses the NEWER of CreatedAt/UpdatedAt
// (so recently updated snapshots are protected); when absent (CLI fallback),
// it falls back to the check's in-memory firstSeen timestamp. Future timestamps
// fail closed (ageOK=false).
func snapshotDetachedAge(s wdeps.CtrSnapshot, firstSeen, now time.Time) (time.Duration, bool) {
	ts := s.CreatedAt
	if s.UpdatedAt.After(ts) {
		ts = s.UpdatedAt
	}
	if ts.IsZero() {
		ts = firstSeen
	}
	if ts.IsZero() || ts.After(now) {
		return 0, false
	}
	return now.Sub(ts), true
}

func snapshotKeyInMounts(key string, entries []wdeps.MountEntry) bool {
	for _, ent := range entries {
		if !ent.HasMount {
			continue
		}
		if strings.Contains(ent.Mountpoint, key) || strings.Contains(ent.SuperOpts, key) {
			return true
		}
	}
	return false
}

// snapshotBackingPathsInMounts reports true if any backing path (e.g.
// .../snapshots/42/fs, .../snapshots/42/work, or their snapshot backing dir
// .../snapshots/42) appears in any overlay mount's upperdir, workdir, or
// lowerdir options or mountpoint/source in mountinfo.
func snapshotBackingPathsInMounts(backingPaths []string, entries []wdeps.MountEntry) bool {
	if len(backingPaths) == 0 {
		return false
	}
	watchSet := make(map[string]bool, len(backingPaths)*3)
	addNorm := func(raw string) {
		p := filepath.Clean(strings.TrimSpace(raw))
		if p == "" || p == "/" || p == "." {
			return
		}
		watchSet[p] = true
		if hostP := filepath.Clean(fsx.HostSidePath(p)); hostP != "" && hostP != "/" {
			watchSet[hostP] = true
		}
		// For overlayfs .../snapshots/<id>/fs or .../snapshots/<id>/work, also
		// track the backing snapshot dir .../snapshots/<id> so any sub-mount
		// or sibling dir under that numeric snapshot ID is caught.
		base := filepath.Base(p)
		if base == "fs" || base == "work" {
			parent := filepath.Dir(p)
			if parent != "" && parent != "/" {
				watchSet[parent] = true
				if hostParent := filepath.Clean(fsx.HostSidePath(parent)); hostParent != "" && hostParent != "/" {
					watchSet[hostParent] = true
				}
			}
		}
	}
	for _, bp := range backingPaths {
		addNorm(bp)
	}
	matchesPath := func(raw string) bool {
		p := filepath.Clean(procfs.UnescapeMountPath(strings.TrimSpace(raw)))
		if watchSet[p] {
			return true
		}
		if hostP := filepath.Clean(fsx.HostSidePath(p)); watchSet[hostP] {
			return true
		}
		base := filepath.Base(p)
		if base == "fs" || base == "work" {
			parent := filepath.Dir(p)
			if watchSet[parent] || watchSet[filepath.Clean(fsx.HostSidePath(parent))] {
				return true
			}
		}
		return false
	}
	for _, ent := range entries {
		if !ent.HasMount {
			continue
		}
		if matchesPath(ent.Mountpoint) || matchesPath(ent.Source) || matchesPath(ent.Root) {
			return true
		}
		// Separate-partition bind mount: mountinfo field 3 (Root) is relative to
		// that filesystem's root (e.g. /containerd/.../snapshots/77/fs when
		// /var/lib/k0s is its own mount). Require >=2 path segments so an unrelated
		// single-segment bind mount (e.g. Root == "/fs" or "/work") cannot suffix-
		// match every snapshot backing path and stall GC.
		if rootClean := filepath.Clean(ent.Root); rootClean != "" && rootClean != "/" && rootClean != "." &&
			strings.HasPrefix(rootClean, "/") && strings.Count(rootClean, "/") >= 2 {
			for wp := range watchSet {
				if strings.HasSuffix(wp, rootClean) {
					return true
				}
			}
		}
		if !ent.HasSep {
			continue
		}
		for opt := range strings.SplitSeq(ent.SuperOpts, ",") {
			switch {
			case strings.HasPrefix(opt, "upperdir="):
				if matchesPath(strings.TrimPrefix(opt, "upperdir=")) {
					return true
				}
			case strings.HasPrefix(opt, "workdir="):
				if matchesPath(strings.TrimPrefix(opt, "workdir=")) {
					return true
				}
			case strings.HasPrefix(opt, "lowerdir="):
				for part := range strings.SplitSeq(strings.TrimPrefix(opt, "lowerdir="), ":") {
					if matchesPath(part) {
						return true
					}
				}
			}
		}
	}
	return false
}

// activePodContainerIDs collects bare container IDs (scheme stripped) from all
// active pods on this node so no snapshot belonging to a known pod container
// can ever be removed.
func activePodContainerIDs(pods []corev1.Pod) map[string]bool {
	out := make(map[string]bool)
	record := func(statuses []corev1.ContainerStatus) {
		for _, cs := range statuses {
			if id := stripContainerScheme(cs.ContainerID); id != "" {
				out[id] = true
			}
		}
	}
	for i := range pods {
		p := &pods[i]
		record(p.Status.ContainerStatuses)
		record(p.Status.InitContainerStatuses)
		record(p.Status.EphemeralContainerStatuses)
	}
	return out
}

func stripContainerScheme(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if _, id, ok := strings.Cut(raw, "://"); ok {
		return strings.TrimSpace(id)
	}
	return raw
}

// collectLiveShimTaskIDs scans /proc for in-scope containerd-shim processes
// and returns their task/sandbox IDs. Returns ok=false (fail closed) if /proc
// PID listing fails or a shim's stat/fd/cmdline read fails with a non-ENOENT error.
func collectLiveShimTaskIDs(d *wdeps.Deps, e *wdeps.CycleEnv) (map[string]bool, bool) {
	pids, ok := d.CyclePIDs(e)
	if !ok {
		return nil, false
	}
	out := make(map[string]bool)
	for _, pid := range pids {
		if comm, known := procCommKnown(e, d, pid); known && !strings.HasPrefix(comm, "containerd-shim") {
			continue
		}
		st, sok := d.Proc.Stat(pid)
		if !sok || len(st.Fields) == 0 {
			if procfs.FileReadNonENOENT(d.Proc.File(pid, "stat")) {
				return nil, false
			}
			continue
		}
		var sid string
		var inScope bool
		switch st.Fields[0] {
		case "X", "x":
			continue
		case "D", "Z":
			var inc bool
			_, sid, inScope, inc = dzShimScopeChecked(d, pid)
			if inc {
				return nil, false
			}
		default:
			argv := d.Proc.Cmdline(pid)
			if len(argv) == 0 {
				if procfs.FileReadNonENOENT(d.Proc.File(pid, "cmdline")) {
					return nil, false
				}
				continue
			}
			_, sid, inScope = ctrShimScope(d, argv)
		}
		if inScope && sid != "" {
			out[sid] = true
		}
	}
	return out, true
}
