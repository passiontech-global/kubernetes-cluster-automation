// emptydir_memory.go — P2-1 live per-pod emptyDir {medium: Memory} tmpfs
// usage guard (wdeps.CheckEmptyDirMemory).
//
// Scans the cycle-cached MountinfoOnce() for fstype == "tmpfs" under
// /var/lib/kubelet/pods/<uid>/volumes/kubernetes.io~empty-dir/<vol>, runs
// statfs ONLY (zero directory walk!), flags >=85% of sizeLimit or >1GiB
// unbounded, maps <uid> via PodByUID(), emits
// node_host_agent_pod_emptydir_memory_bytes{namespace,pod,volume} (capped at
// top-10 offenders), and emits a rate-limited EmptyDirMemoryPressure warning
// log + Kubernetes Event. Strictly detect-only.
package runtime

import (
	"cmp"
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/ledger"
)

const (
	emptyDirMemoryWarnRatio    = 0.85
	emptyDirMemoryMaxGaugeCaps = 10
	emptyDirMemoryEventWindow  = 30 * time.Minute
)

type emptyDirMemoryOffender struct {
	namespace string
	podName   string
	volume    string
	usedBytes int64
	limit     int64
	pod       *corev1.Pod
}

// EmptyDirMemoryCheck measures tmpfs-backed emptyDir volumes via statfs.
type EmptyDirMemoryCheck struct {
	d        *wdeps.Deps
	cooldown ledger.CooldownSet
}

// NewEmptyDirMemory builds the P2-1 emptyDir memory tmpfs usage check.
func NewEmptyDirMemory(d *wdeps.Deps) *EmptyDirMemoryCheck {
	return &EmptyDirMemoryCheck{d: d}
}

// Name returns the check label / WD_SIG key.
func (c *EmptyDirMemoryCheck) Name() string { return wdeps.CheckEmptyDirMemory }

// Run executes one statfs-only emptyDir memory usage sweep.
func (c *EmptyDirMemoryCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Cfg.Runtime.EmptyDirMemoryMode == envx.ModeOff {
		c.d.CycleResult(wdeps.CheckEmptyDirMemory, subframe.ResultDisabled)
		return
	}
	if c.d.Gated(e, wdeps.CheckEmptyDirMemory) {
		return
	}

	entries, _, err := c.d.MountinfoEntries(e)
	if err != nil {
		c.d.CycleResult(wdeps.CheckEmptyDirMemory, "abort")
		return
	}

	var podByUID map[string]*corev1.Pod
	if e != nil {
		podByUID = e.PodByUID()
	}
	unboundedFloor := c.d.Cfg.Runtime.EmptyDirMemoryUnboundedBytes
	var offenders []emptyDirMemoryOffender

	for _, me := range entries {
		if me.FSType != "tmpfs" {
			continue
		}
		uid, vol, ok := extractEmptyDirMount(me.Mountpoint)
		if !ok {
			continue
		}
		statPath := filepath.Join(c.d.Cfg.PodsDir, uid, "volumes", "kubernetes.io~empty-dir", vol)
		var st unix.Statfs_t
		if err := c.d.Cfg.Seams.Host.StatfsFn(statPath, &st); err != nil {
			continue
		}
		used, isTmpfs := tmpfsUsedBytes(st)
		if !isTmpfs {
			continue
		}
		pod := podByUID[uid]
		ns, podName := "unknown", uid
		var sizeLimit int64
		if pod != nil {
			ns = pod.Namespace
			podName = pod.Name
			sizeLimit = emptyDirSizeLimit(pod, vol)
		}

		pressured := false
		if sizeLimit > 0 {
			pressured = float64(used) >= emptyDirMemoryWarnRatio*float64(sizeLimit)
		} else {
			pressured = used > unboundedFloor
		}
		if !pressured {
			continue
		}
		offenders = append(offenders, emptyDirMemoryOffender{
			namespace: ns,
			podName:   podName,
			volume:    vol,
			usedBytes: used,
			limit:     sizeLimit,
			pod:       pod,
		})
	}

	slices.SortFunc(offenders, func(a, b emptyDirMemoryOffender) int {
		if c := cmp.Compare(b.usedBytes, a.usedBytes); c != 0 {
			return c
		}
		if c := cmp.Compare(a.namespace, b.namespace); c != 0 {
			return c
		}
		if c := cmp.Compare(a.podName, b.podName); c != 0 {
			return c
		}
		return cmp.Compare(a.volume, b.volume)
	})

	if c.d.PodEmptyDirMemoryBytes != nil {
		c.d.PodEmptyDirMemoryBytes.Reset()
		limit := min(len(offenders), emptyDirMemoryMaxGaugeCaps)
		for _, o := range offenders[:limit] {
			c.d.PodEmptyDirMemoryBytes.WithLabelValues(o.namespace, o.podName, o.volume).Set(float64(o.usedBytes))
		}
	}

	now := c.d.Cfg.Seams.Host.Clock.Now()
	for _, o := range offenders {
		key := o.namespace + "/" + o.podName + "/" + o.volume
		if c.cooldown.CooledDown(key, emptyDirMemoryEventWindow, now) {
			continue
		}
		c.cooldown.Stamp(key, now)
		note := fmt.Sprintf("pod %s/%s emptyDir(medium=Memory) volume %q using %d bytes",
			o.namespace, o.podName, o.volume, o.usedBytes)
		if o.limit > 0 {
			note += fmt.Sprintf(" (limit=%d, %.1f%%)", o.limit, 100*float64(o.usedBytes)/float64(o.limit))
		} else {
			note += fmt.Sprintf(" (unbounded > %d bytes)", unboundedFloor)
		}
		logger().Warn("EmptyDirMemoryPressure: "+note,
			"namespace", o.namespace, "pod", o.podName, "volume", o.volume, "used_bytes", o.usedBytes)
		c.d.State.AppendLog("EmptyDirMemoryPressure: " + note)
		if o.pod != nil {
			_ = c.d.EmitPodEvent(ctx, o.pod, "emptydir-"+o.volume, "EmptyDirMemoryPressure", note)
		}
		c.d.Actions.WithLabelValues(wdeps.CheckEmptyDirMemory, "detect").Inc()
	}

	c.d.CycleResult(wdeps.CheckEmptyDirMemory, "ok")
}

func extractEmptyDirMount(mountpoint string) (uid, vol string, ok bool) {
	const marker = "/pods/"
	const volSeg = "/volumes/kubernetes.io~empty-dir/"
	_, afterPods, found := strings.Cut(mountpoint, marker)
	if !found {
		return "", "", false
	}
	u, afterVol, found := strings.Cut(afterPods, volSeg)
	if !found || u == "" || afterVol == "" || strings.Contains(u, "/") || strings.Contains(afterVol, "/") {
		return "", "", false
	}
	return u, afterVol, true
}

func emptyDirSizeLimit(pod *corev1.Pod, volName string) int64 {
	for _, v := range pod.Spec.Volumes {
		if v.Name == volName && v.EmptyDir != nil && v.EmptyDir.Medium == corev1.StorageMediumMemory && v.EmptyDir.SizeLimit != nil {
			return v.EmptyDir.SizeLimit.Value()
		}
	}
	return 0
}

// tmpfsUsedBytes returns used bytes for a tmpfs mount, or ok=false when st
// describes a non-tmpfs filesystem (such as the underlying host ext4/xfs rootfs
// when container mountPropagation misses the pod tmpfs mount).
func tmpfsUsedBytes(st unix.Statfs_t) (int64, bool) {
	if uint64(st.Type) != unix.TMPFS_MAGIC {
		return 0, false
	}
	if st.Bsize <= 0 || st.Blocks <= st.Bfree {
		return 0, true
	}
	return int64(st.Blocks-st.Bfree) * st.Bsize, true
}
