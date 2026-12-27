// gpu_guard.go — GPUGuardCheck (wdeps.CheckGPUGuard, P2.12): compares the
// node's nvidia.com/gpu allocatable against sysfs 0x10de census and device-plugin
// pod health, bouncing wedged plugins. Split out of csi_gpu_reg.go.
package runtime

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// GPUGuardCheck is the P2.12 plugin half: it compares the node's
// nvidia.com/gpu allocatable against the device-plugin pod's
// health and bounces a wedged plugin. The hardware/sysfs evidence
// is kernelfail's job (gpu_pcie.go → GPUHardwareError); this
// check owns only the Kubernetes registration surface.
type GPUGuardCheck struct {
	d            *wdeps.Deps
	desyncSince  time.Time
	lastIdleScan time.Time
	pciCache     procfs.PCICache
}

const gpuIdleOrphanScanInterval = 10 * time.Minute

// NewGPUGuard builds the check.
func NewGPUGuard(d *wdeps.Deps) *GPUGuardCheck {
	return &GPUGuardCheck{
		d: d,
		pciCache: procfs.PCICache{
			StrictReads:              true,
			InvalidateZeroOnDirMtime: true,
			ZeroOnly:                 true,
		},
	}
}

// Name returns the check label / WD_SIG key.
func (c *GPUGuardCheck) Name() string { return wdeps.CheckGPUGuard }

// devicePluginPods returns the node's GPU device-plugin pods —
// DaemonSet pods whose name or image carries nvidia-device-plugin.
func (c *GPUGuardCheck) devicePluginPods(e *wdeps.CycleEnv) []*corev1.Pod {
	var out []*corev1.Pod
	for i := range e.Pods {
		p := &e.Pods[i]
		// DaemonSet-owned only — a bare name match could hit a
		// Deployment pod (e.g. a *-csi-controller) and bounce a
		// cluster-side controller by mistake.
		if !isDaemonSetPod(p) {
			continue
		}
		lname := strings.ToLower(p.Name)
		match := strings.Contains(lname, "nvidia-device-plugin")
		if !match {
			for _, img := range p.Spec.Containers {
				if strings.Contains(strings.ToLower(img.Image),
					"nvidia-device-plugin") {
					match = true
					break
				}
			}
		}
		if match {
			out = append(out, p)
		}
	}
	return out
}

type gpuNodeCapacity struct {
	allocatable int64
	capacity    int64
	migAlloc    int64
	migCapacity int64
	isMIG       bool
}

func (c *GPUGuardCheck) nodeGPUCapacity(ctx context.Context) (gpuNodeCapacity, bool) {
	if c.d.Cfg.Census != nil {
		nodes, ok := c.d.Cfg.Census.Nodes(ctx)
		if !ok {
			return gpuNodeCapacity{}, false
		}
		for i := range nodes {
			if nodes[i].Name == c.d.Cfg.NodeName {
				return gpuNodeCapacity{
					allocatable: nodes[i].GPUAllocatable,
					capacity:    nodes[i].GPUCapacity,
					migAlloc:    nodes[i].MIGAllocatable,
					migCapacity: nodes[i].MIGCapacity,
					isMIG:       nodes[i].IsMIG,
				}, true
			}
		}
		return gpuNodeCapacity{}, false
	}
	if c.d.Cfg.Client == nil {
		return gpuNodeCapacity{}, false
	}
	n, err := c.d.Cfg.Client.CoreV1().Nodes().
		Get(ctx, c.d.Cfg.NodeName,
			metav1.GetOptions{ResourceVersion: "0"})
	if err != nil {
		return gpuNodeCapacity{}, false
	}
	var out gpuNodeCapacity
	if q, has := n.Status.Allocatable["nvidia.com/gpu"]; has {
		out.allocatable = q.Value()
	}
	if q, has := n.Status.Capacity["nvidia.com/gpu"]; has {
		out.capacity = q.Value()
	}
	for resName, q := range n.Status.Capacity {
		if strings.HasPrefix(string(resName), "nvidia.com/mig-") && q.Value() > 0 {
			out.isMIG = true
			out.migCapacity += q.Value()
		}
	}
	for resName, q := range n.Status.Allocatable {
		if strings.HasPrefix(string(resName), "nvidia.com/mig-") && q.Value() > 0 {
			out.isMIG = true
			out.migAlloc += q.Value()
		}
	}
	return out, true
}

// liveGPUs runs the same sysfs-only 0x10de census kernelfail's
// gpu_pcie.go owns — one ReadDir + vendor/class reads, no exec.
// The PCI devices dir derives from SysClassNet (<sysfs>/class/net
// → <sysfs>/bus/pci/devices) so the pod's /host/sys mount and a
// standalone /sys both resolve without a second path knob.
// ok=false when sysfs is unreadable — inconclusive, never "zero
// GPUs" (a missing mount must not fabricate a desync verdict).
// On 0-GPU CPU-only nodes (allowZeroCache=true), caches the 0 result
// for gpuPCIZeroRescanTTL as long as pciDir mtime is unchanged.
func (c *GPUGuardCheck) liveGPUs(allowZeroCache bool) (int, bool) {
	pciDir := filepath.Join(c.d.Cfg.SysClassNet,
		"..", "..", "bus", "pci", "devices")
	res, ok := c.pciCache.Scan(pciDir, c.d.Cfg.Seams.Host.Clock.Now(), allowZeroCache)
	if !ok {
		return 0, false
	}
	live := 0
	for _, dev := range res.Devices {
		if dev.IsNVDisplay {
			live++
		}
	}
	return live, true
}

// Run executes one GPU device-plugin round.
func (c *GPUGuardCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckGPUGuard) {
		return
	}
	if c.d.Cfg.Wave2.GPUGuardMode == envx.ModeOff {
		c.d.Series.GPUIdleOrphanHolders = 0
		c.d.CycleResult(wdeps.CheckGPUGuard, "ok")
		return
	}
	if e == nil || !e.APIOK {
		c.d.CycleResult(wdeps.CheckGPUGuard, "abort")
		return
	}
	pods := c.devicePluginPods(e)
	live, liveOK := c.liveGPUs(len(pods) == 0)
	if !liveOK && len(pods) == 0 {
		// Sysfs unreadable AND no plugin pods — nothing to compare
		// against; inconclusive rather than a fabricated desync.
		c.d.CycleResult(wdeps.CheckGPUGuard, "inconclusive")
		return
	}
	if liveOK && live == 0 && len(pods) == 0 {
		// Zero-GPU node with no plugin pod — the CPU-only dormancy
		// the MODE=auto contract promises; no API call needed.
		c.d.Series.GPUIdleOrphanHolders = 0
		c.desyncSince = time.Time{}
		c.d.CycleResult(wdeps.CheckGPUGuard, "ok")
		return
	}
	capInfo, ok := c.nodeGPUCapacity(ctx)
	if !ok {
		c.d.CycleResult(wdeps.CheckGPUGuard, "inconclusive")
		return
	}
	alloc, capacity := capInfo.allocatable, capInfo.capacity
	if capInfo.isMIG {
		alloc, capacity = capInfo.migAlloc, capInfo.migCapacity
	}
	desynced := false
	if capInfo.isMIG {
		if alloc == 0 || (capacity > 0 && alloc < capacity) {
			desynced = true
		}
	} else if liveOK && live > 0 &&
		(alloc == 0 || (capacity > 0 && alloc < capacity) || alloc < int64(live)) {
		desynced = true
	}
	if !desynced && alloc > 0 {
		unready := len(pods) > 0
		for _, p := range pods {
			if p.DeletionTimestamp == nil && wdeps.PodReady(p) {
				unready = false
				break
			}
		}
		desynced = unready
	}
	if !desynced {
		if !liveOK {
			c.d.CycleResult(wdeps.CheckGPUGuard, "abort")
			return
		}
		c.observeIdleGPUDeviceHolders(e, live)
		c.desyncSince = time.Time{}
		c.d.CycleResult(wdeps.CheckGPUGuard, "ok")
		return
	}
	c.d.Series.GPUIdleOrphanHolders = 0
	c.lastIdleScan = time.Time{}
	if c.desyncSince.IsZero() {
		c.desyncSince = c.d.Cfg.Seams.Host.Clock.Now()
	}
	desyncFor := c.d.Cfg.Seams.Host.Clock.Now().Sub(c.desyncSince)
	if desyncFor < time.Duration(c.d.Cfg.Wave2.GPUGuardDesyncMin)*time.Minute {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: gpu-pcie-guard live=%d allocatable=%d capacity=%d pluginPods=%d (%.0fm of %dm)",
			live, alloc, capacity, len(pods), desyncFor.Minutes(),
			c.d.Cfg.Wave2.GPUGuardDesyncMin))
		c.d.CycleResult(wdeps.CheckGPUGuard, "ok")
		return
	}
	// Past the window: bounce the plugin pods (hold + cooldown gated).
	// GPUHealEnabled gates the REMEDY only — detection keeps running.
	cooldown := time.Duration(c.d.Cfg.Wave2.GPUGuardBounceCooldownMin) * time.Minute
	reportCadence := cooldown
	if reportCadence <= 0 {
		reportCadence = 15 * time.Minute
	}
	// Same no-op guard as the CSI bounce: filter already-Terminating
	// plugin pods BEFORE spending the cooldown or stamping
	// LocalRemediation. A set of pods that is on its way out has
	// nothing to bounce and must not burn the restart budget.
	var livePods []*corev1.Pod
	for _, p := range pods {
		if p.DeletionTimestamp == nil {
			livePods = append(livePods, p)
		}
	}
	c.d.State.SuspectLog("gpu-pcie-guard-desync", fmt.Sprintf(
		"suspect: gpu-pcie-guard live=%d allocatable=%d capacity=%d pluginPods=%d livePluginPods=%d (%.0fm >= %dm)",
		live, alloc, capacity, len(pods), len(livePods), desyncFor.Minutes(),
		c.d.Cfg.Wave2.GPUGuardDesyncMin), reportCadence)
	if c.d.State.RateTrySpend("last-gpu-desync-event", reportCadence) {
		c.emitGPUDesevent(ctx, live, alloc, capacity, len(pods))
	}
	switch {
	case !c.d.Cfg.Wave2.GPUHealEnabled:
		c.d.State.SuspectLog("gpu-pcie-guard-skip-heal",
			"suspect: gpu-pcie-guard heal disabled (detect-only) — skip plugin bounce",
			reportCadence)
	case len(livePods) == 0:
		c.d.State.SuspectLog("gpu-pcie-guard-skip-nopods",
			"suspect: gpu-pcie-guard no live device-plugin pods — skip plugin bounce",
			reportCadence)
	case c.d.CycleHoldLocalAction(ctx, e):
		c.d.State.SuspectLog("gpu-pcie-guard-skip-hold",
			"suspect: gpu-pcie-guard plugin bounce held by maintenance window — skip",
			reportCadence)
	case !c.d.State.RateTrySpend("last-gpu-plugin-bounce", cooldown):
		c.d.State.SuspectLog("gpu-pcie-guard-skip-cooldown", fmt.Sprintf(
			"suspect: gpu-pcie-guard plugin bounce in cooldown (<%dm) — skip",
			c.d.Cfg.Wave2.GPUGuardBounceCooldownMin),
			reportCadence)
	default:
		c.d.StampLocalRemediation(ctx)
		for _, p := range livePods {
			c.d.State.AppendLog(fmt.Sprintf(
				"ACTION gpu-plugin-bounce: deleting device-plugin pod %s/%s (live=%d allocatable=%d, desync %.0fm)",
				p.Namespace, p.Name, live, alloc, desyncFor.Minutes()))
			if err := c.d.DeletePodGraceful(ctx, p); err != nil {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: gpu-pcie-guard bounce %s/%s failed: %v",
					p.Namespace, p.Name, err))
				continue
			}
			c.d.Actions.WithLabelValues(wdeps.CheckGPUGuard, "pod_delete").Inc()
		}
	}
	c.d.CycleResult(wdeps.CheckGPUGuard, "ok")
}

// emitGPUDesevent emits the node Warning event for a persistent
// GPU registration desync — either shape (hardware-vs-allocatable
// or allocatable-vs-plugin-health) carries the same reason.
func (c *GPUGuardCheck) emitGPUDesevent(ctx context.Context, live int,
	alloc, capacity int64, pods int) {
	now := c.d.Cfg.Seams.Host.Clock.Now()
	_ = c.d.EmitCheckEvent(ctx, wdeps.CheckEvent{
		Name:      fmt.Sprintf("%s.gpu-desync.%x", c.d.Cfg.NodeName, now.UnixNano()),
		Namespace: c.d.Cfg.Host.EventNamespace,
		Reason:    "GPUDevicePluginDesync",
		Note: fmt.Sprintf(
			"node-host-agent: GPU registration desync — sysfs live=%d, node allocatable=%d capacity=%d, device-plugin pods=%d",
			live, alloc, capacity, pods),
		Regarding: corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Node",
			Name:       c.d.Cfg.NodeName,
		},
	})
}

var gpuIdleSystemComms = map[string]bool{
	"nvidia-device-p": true,
	"dcgm-exporter":   true,
	"nv-hostengine":   true,
	"nvidia-persiste": true,
	"nv-fabricmanage": true,
	"systemd":         true,
	"containerd":      true,
	"kubelet":         true,
	"k0s":             true,
}

func podRequestsGPU(p *corev1.Pod) bool {
	if p == nil {
		return false
	}
	// Count gracefully terminating pods (DeletionTimestamp != nil) while still
	// non-terminal so checkpoint flushes and container shutdown never false-fire
	// orphan GPU holder alerts.
	if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
		return false
	}
	checkRes := func(rl corev1.ResourceList) bool {
		for name, q := range rl {
			s := string(name)
			if (s == "nvidia.com/gpu" || strings.HasPrefix(s, "nvidia.com/mig-")) && q.Value() > 0 {
				return true
			}
		}
		return false
	}
	for i := range p.Spec.Containers {
		if checkRes(p.Spec.Containers[i].Resources.Requests) || checkRes(p.Spec.Containers[i].Resources.Limits) {
			return true
		}
	}
	for i := range p.Spec.InitContainers {
		if checkRes(p.Spec.InitContainers[i].Resources.Requests) || checkRes(p.Spec.InitContainers[i].Resources.Limits) {
			return true
		}
	}
	return false
}

func isNvidiaGPUDevicePath(target string) bool {
	if !strings.HasPrefix(target, "/dev/nvidia") {
		return false
	}
	rest := strings.TrimPrefix(target, "/dev/nvidia")
	if rest == "" {
		return false
	}
	for i := range len(rest) {
		if rest[i] < '0' || rest[i] > '9' {
			return false
		}
	}
	return true
}

// observeIdleGPUDeviceHolders (Wave 19 #9) checks for unexpected non-system
// processes holding open /dev/nvidia[0-9]+ descriptors when a GPU node has
// zero scheduled GPU workload pods (orphan VRAM / zombie GPU process leak).
// Strictly observe-only: NEVER invokes nvidia-smi --gpu-reset or kills PIDs.
func (c *GPUGuardCheck) observeIdleGPUDeviceHolders(e *wdeps.CycleEnv, live int) {
	if live <= 0 || e == nil {
		c.d.Series.GPUIdleOrphanHolders = 0
		c.lastIdleScan = time.Time{}
		return
	}
	for i := range e.Pods {
		if podRequestsGPU(&e.Pods[i]) {
			c.d.Series.GPUIdleOrphanHolders = 0
			c.lastIdleScan = time.Time{}
			return
		}
	}
	now := c.d.Cfg.Seams.Host.Clock.Now()
	// Avoid walking 4k×4k /proc/*/fd entries uncached every 2m on idle GPU
	// nodes: throttle steady idle scans to 10m cadence (resetting
	// immediately whenever GPU workloads come and go).
	if !c.lastIdleScan.IsZero() && now.Sub(c.lastIdleScan) >= 0 && now.Sub(c.lastIdleScan) < gpuIdleOrphanScanInterval {
		return
	}
	c.lastIdleScan = now
	c.d.Series.GPUIdleOrphanHolders = 0
	procRoot := c.d.Cfg.ProcRoot
	if procRoot == "" {
		return
	}
	const maxPIDsScan = 4096
	const maxFDsPerPID = 4096
	var holders []string
	if e.MemoPodCgroup {
		snap := c.d.CycleProcFDs(e)
		if !snap.OK {
			return
		}
		scanned := 0
		for pid, fds := range snap.ByPID {
			if scanned >= maxPIDsScan {
				break
			}
			scanned++
			commBytes, cerr := os.ReadFile(c.d.Proc.File(pid, "comm")) // #nosec G304 -- procfs path under ProcRoot
			comm := ""
			if cerr == nil {
				comm = strings.TrimSpace(string(commBytes))
			}
			if gpuIdleSystemComms[comm] {
				continue
			}
			for _, ent := range fds {
				if isNvidiaGPUDevicePath(ent.Target) {
					holders = append(holders, fmt.Sprintf("pid=%d(%s:%s)", pid, comm, filepath.Base(ent.Target)))
					break
				}
			}
		}
	} else {
		ents, err := os.ReadDir(procRoot)
		if err != nil {
			return
		}
		scanned := 0
		for _, ent := range ents {
			if scanned >= maxPIDsScan {
				break
			}
			name := ent.Name()
			if !ent.IsDir() || len(name) == 0 || name[0] < '0' || name[0] > '9' {
				continue
			}
			scanned++
			commBytes, cerr := os.ReadFile(filepath.Join(procRoot, name, "comm")) // #nosec G304 -- procfs path under ProcRoot
			comm := ""
			if cerr == nil {
				comm = strings.TrimSpace(string(commBytes))
			}
			if gpuIdleSystemComms[comm] {
				continue
			}
			fdDir := filepath.Join(procRoot, name, "fd")
			fds, ferr := os.ReadDir(fdDir)
			if ferr != nil {
				continue
			}
			// Sort FDs numerically ascending so low FDs ("3".."9") are never
			// pushed past maxFDsPerPID by lexicographic ReadDir ordering ("100".."299").
			fdNums := make([]int, 0, len(fds))
			for _, fd := range fds {
				if n, err := strconv.Atoi(fd.Name()); err == nil && n >= 0 {
					fdNums = append(fdNums, n)
				}
			}
			slices.Sort(fdNums)
			if len(fdNums) > maxFDsPerPID {
				fdNums = fdNums[:maxFDsPerPID]
			}
			for _, fdNum := range fdNums {
				target, rerr := os.Readlink(filepath.Join(fdDir, strconv.Itoa(fdNum)))
				if rerr == nil && isNvidiaGPUDevicePath(target) {
					holders = append(holders, fmt.Sprintf("pid=%s(%s:%s)", name, comm, filepath.Base(target)))
					break
				}
			}
		}
	}
	if len(holders) == 0 {
		return
	}
	c.d.Series.GPUIdleOrphanHolders = int64(len(holders))
	sample := holders
	if len(sample) > 5 {
		sample = sample[:5]
	}
	c.d.State.SuspectLog("gpu-idle-orphan-holders", fmt.Sprintf(
		"suspect: idle GPU node (0 GPU pods, live=%d) has %d non-system process(es) holding /dev/nvidia* (observe-only, no gpu-reset): %s",
		live, len(holders), strings.Join(sample, ", ")), 15*time.Minute)
}
