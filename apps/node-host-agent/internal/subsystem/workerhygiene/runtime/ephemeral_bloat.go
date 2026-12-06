// ephemeral_bloat.go — 12A.2 pressure-gated container ephemeral bloat
// detector (wdeps.CheckEphemeralBloat).
//
// Strictly presence/pressure-gated: only walks /var/log/pods and
// containerd overlayfs upperdirs when disk usage exceeds
// EphemeralBloatWatermark (zero directory scans on healthy disks!).
// Attributes bytes per (namespace, pod, container), exports Prometheus
// gauges for offenders past EphemeralBloatThresholdBytes, logs
// structured evidence, and latches state-container-ephemeral-bloat.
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

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const ephemeralBloatMaxGaugeSeries = 10

type ephemeralKey struct {
	namespace string
	pod       string
	container string
}

type ephemeralOffender struct {
	ephemeralKey
	bytes int64
}

// EphemeralBloatCheck detects runaway container log / overlayfs upperdir bloat
// when disk usage crosses EphemeralBloatWatermark.
type EphemeralBloatCheck struct {
	d             *wdeps.Deps
	lastScan      time.Time
	lastScanLogs  bool
	lastScanSnaps bool
}

// NewEphemeralBloat builds the 12A.2 container-ephemeral-bloat check.
func NewEphemeralBloat(d *wdeps.Deps) *EphemeralBloatCheck {
	return &EphemeralBloatCheck{d: d}
}

// Name returns the check label / WD_SIG key.
func (c *EphemeralBloatCheck) Name() string { return wdeps.CheckEphemeralBloat }

// Run executes one pressure-gated ephemeral-bloat round.
func (c *EphemeralBloatCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckEphemeralBloat) {
		return
	}
	wm := c.d.Cfg.Disk.EphemeralBloatWatermark
	logsRatio, logsStatOK := c.d.DiskUsageRatio(c.d.Cfg.Disk.PodLogsDir)
	snapsRatio, snapsStatOK := c.d.DiskUsageRatio(c.d.Cfg.Disk.WLayerSnapshotsDir)

	scanLogs := logsStatOK && logsRatio > wm
	scanSnaps := snapsStatOK && snapsRatio > wm

	if !scanLogs && !scanSnaps {
		if logsStatOK && snapsStatOK {
			c.lastScan = time.Time{}
			c.lastScanLogs = false
			c.lastScanSnaps = false
			c.resetGauges()
			c.d.State.Exit(latchdefs.LatchContainerEphemeralBloat, nil)
		} else {
			c.resetGauges()
		}
		c.d.CycleResult(wdeps.CheckEphemeralBloat, "ok")
		return
	}
	now := c.d.Cfg.Seams.Host.Clock.Now()
	if !c.lastScan.IsZero() && c.d.Cfg.Disk.BloatScanInterval > 0 {
		if age := now.Sub(c.lastScan); age >= 0 && age < c.d.Cfg.Disk.BloatScanInterval &&
			(!scanLogs || c.lastScanLogs) &&
			(!scanSnaps || c.lastScanSnaps) {
			c.d.CycleResult(wdeps.CheckEphemeralBloat, "ok")
			return
		}
	}

	var podByUID map[string]*corev1.Pod
	if e != nil {
		podByUID = e.PodByUID()
	}
	totals := map[ephemeralKey]int64{}
	scanErr := false

	if scanLogs {
		if c.scanPodLogContainers(e, podByUID, totals) {
			scanErr = true
		}
	}
	if scanSnaps {
		if c.scanUpperdirContainers(e, podByUID, totals) {
			scanErr = true
		}
	}

	threshold := c.d.Cfg.Disk.EphemeralBloatThresholdBytes
	var offenders []ephemeralOffender
	for k, b := range totals {
		if b > threshold {
			offenders = append(offenders, ephemeralOffender{ephemeralKey: k, bytes: b})
		}
	}
	slices.SortFunc(offenders, func(a, b ephemeralOffender) int {
		if c := cmp.Compare(b.bytes, a.bytes); c != 0 {
			return c
		}
		if c := cmp.Compare(a.namespace, b.namespace); c != 0 {
			return c
		}
		if c := cmp.Compare(a.pod, b.pod); c != 0 {
			return c
		}
		return cmp.Compare(a.container, b.container)
	})

	if !scanErr {
		c.lastScan = now
		c.lastScanLogs = scanLogs
		c.lastScanSnaps = scanSnaps
	}
	c.resetGauges()
	if len(offenders) == 0 {
		if scanErr {
			c.d.CycleResult(wdeps.CheckEphemeralBloat, "abort")
			return
		}
		c.d.State.Exit(latchdefs.LatchContainerEphemeralBloat, nil)
		c.d.CycleResult(wdeps.CheckEphemeralBloat, "ok")
		return
	}

	if c.d.ContainerEphemeralBloatOffenders != nil {
		c.d.ContainerEphemeralBloatOffenders.Set(float64(len(offenders)))
	}
	limit := min(len(offenders), ephemeralBloatMaxGaugeSeries)
	if c.d.ContainerEphemeralBloatBytes != nil {
		for _, o := range offenders[:limit] {
			c.d.ContainerEphemeralBloatBytes.WithLabelValues(
				o.namespace, o.pod, o.container).Set(float64(o.bytes))
		}
	}

	top := offenders[0]
	logger().Warn("container ephemeral storage bloat detected",
		"namespace", top.namespace,
		"pod", top.pod,
		"container", top.container,
		"bytes", top.bytes,
		"threshold_bytes", threshold,
		"offenders", len(offenders),
	)
	c.d.State.Enter(latchdefs.LatchContainerEphemeralBloat, fmt.Sprintf(
		"top=%s/%s/%s bytes=%d threshold=%d offenders=%d",
		top.namespace, top.pod, top.container, top.bytes, threshold, len(offenders)))
	c.d.Actions.WithLabelValues(wdeps.CheckEphemeralBloat, "detect").Inc()
	c.d.CycleResult(wdeps.CheckEphemeralBloat, "ok")
}

func (c *EphemeralBloatCheck) resetGauges() {
	if c.d.ContainerEphemeralBloatBytes != nil {
		c.d.ContainerEphemeralBloatBytes.Reset()
	}
	if c.d.ContainerEphemeralBloatOffenders != nil {
		c.d.ContainerEphemeralBloatOffenders.Set(0)
	}
}

func (c *EphemeralBloatCheck) scanPodLogContainers(e *wdeps.CycleEnv, podByUID map[string]*corev1.Pod, totals map[ephemeralKey]int64) bool {
	podDirs, readErr := readDirNamesChecked(c.d.Cfg.Disk.PodLogsDir)
	for _, podDir := range podDirs {
		ns, podName, _ := resolveLogDirIdentity(filepath.Base(podDir), podByUID)
		_, containers, walkErr := walkPodLogDir(c.d, e, podDir)
		if walkErr {
			readErr = true
		}
		for _, cs := range containers {
			totals[ephemeralKey{
				namespace: ns,
				pod:       podName,
				container: cs.name,
			}] += cs.bytes
		}
	}
	return readErr
}

func (c *EphemeralBloatCheck) scanUpperdirContainers(e *wdeps.CycleEnv, podByUID map[string]*corev1.Pod, totals map[ephemeralKey]int64) bool {
	mountIDs := snapshotMountIDs(c.d, e)
	if mountIDs == nil {
		// Mountinfo unreadable: cannot separate active container upperdirs
		// from immutable committed image layers.
		return true
	}
	if len(mountIDs) == 0 {
		return false
	}
	snapRoot := c.d.Cfg.Disk.WLayerSnapshotsDir
	if _, err := os.Stat(snapRoot); err != nil {
		return !os.IsNotExist(err)
	}
	// Walk only active mounted overlayfs upperdirs keyed in mountIDs instead
	// of ReadDir-ing every immutable committed image layer under snapRoot.
	ids := make([]string, 0, len(mountIDs))
	for id := range mountIDs {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	taskInfo := c.cycleTaskIdentityMap(e)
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
		size, truncated := c.d.WalkBudgeted(e, fsDir)
		if truncated {
			readErr = true
		}
		if size <= 0 {
			continue
		}
		ns, podName, container := c.resolveSnapshotIdentity(id, mountIDs, taskInfo, podByUID)
		totals[ephemeralKey{namespace: ns, pod: podName, container: container}] += size
	}
	return readErr
}

type taskIdentity struct {
	podUID    string
	container string
}

func (c *EphemeralBloatCheck) cycleTaskIdentityMap(e *wdeps.CycleEnv) map[string]taskIdentity {
	if e == nil || e.TasksOnce == nil {
		return nil
	}
	tasks, _ := e.TasksOnce()
	if len(tasks) == 0 {
		return nil
	}
	out := make(map[string]taskIdentity, len(tasks))
	for uid, list := range tasks {
		for _, t := range list {
			if t.ID != "" {
				out[t.ID] = taskIdentity{podUID: uid, container: t.Name}
			}
		}
	}
	return out
}

func (c *EphemeralBloatCheck) resolveSnapshotIdentity(
	snapID string,
	mountIDs map[string]string,
	taskInfo map[string]taskIdentity,
	podByUID map[string]*corev1.Pod,
) (ns, podName, container string) {
	taskID := mountIDs[snapID]
	if taskID == "" {
		taskID = snapID
	}
	var uid string
	if ti, ok := taskInfo[taskID]; ok {
		uid = ti.podUID
		container = ti.container
	} else {
		uid, container = taskDirIdentity(c.d, taskID)
	}
	if p := podByUID[uid]; p != nil {
		ns = p.Namespace
		podName = p.Name
	} else if uid != "" {
		ns = "unknown"
		podName = uid
	} else {
		ns = "unknown"
		podName = "snapshot-" + snapID
	}
	if container == "" {
		container = "unknown"
	}
	return ns, podName, container
}

func taskDirIdentity(d *wdeps.Deps, id string) (uid, container string) {
	for _, root := range []string{d.Cfg.CtrTaskRoot, d.Cfg.SandboxCtlRoot} {
		cfgData, err := os.ReadFile(filepath.Join(root, id, "config.json"))
		if err != nil {
			continue
		}
		if m := wdeps.PodUIDRe.FindSubmatch(cfgData); m != nil {
			uid = string(m[1])
		}
		if m := wdeps.ContainerNameRe.FindSubmatch(cfgData); m != nil {
			container = string(m[1])
		}
		if uid != "" || container != "" {
			return uid, container
		}
	}
	return "", ""
}

func resolveLogDirIdentity(base string, podByUID map[string]*corev1.Pod) (ns, podName, uid string) {
	uid = podLogDirUID(base)
	if uid != "" {
		if p := podByUID[uid]; p != nil {
			return p.Namespace, p.Name, uid
		}
		prefix := strings.TrimSuffix(base, "_"+uid)
		if i := strings.IndexByte(prefix, '_'); i > 0 && i+1 < len(prefix) {
			return prefix[:i], prefix[i+1:], uid
		}
	}
	return "unknown", base, uid
}
