// check.go — the ordered check dispatch table. The checks
// themselves live in per-domain packages under workerhygiene/
// (kubelet/, pods/, ctr/, cilium/, guards/, runtime/); the shared
// dependency surface is wdeps. The ORDER is load-bearing — it
// preserves the exact sequence the checks ran before the table
// existed (and the shell runner's module order before that).
// Each check registers once via add(): it lands in h.checks (the
// Check(name) lookup the domain tests use) AND in the static
// subframe.Entry table Cycle dispatches — the registration sequence
// below IS the dispatch order.
package workerhygiene

import (
	"context"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/cilium"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/ctr"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/guards"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/kubelet"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/pods"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/runtime"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

// initChecks builds the ordered dispatch table Cycle drives — the
// add() sequence below IS the order, preserved verbatim from the
// pre-table run sequence (see the file header). The entries are
// built ONCE here (the controllerhygiene/nethealth static-table
// pattern): each Run closes over its check and h.envCell — the
// per-cycle CycleEnv Cycle refreshes — so nothing is rebuilt per
// Interval.
func (h *Hygiene) initChecks() {
	d := h.Deps
	var entries []subframe.Entry
	// add is the single-registration seam for one check: the check
	// lands in h.checks (Check(name) walks it for the domain test
	// packages) AND takes its place in the static dispatch table —
	// one call so the two views can never drift. c is a parameter,
	// so each entry's Run closure binds its own check.
	add := func(c wdeps.Check) {
		h.checks = append(h.checks, c)
		entries = append(entries, subframe.Entry{
			Name: c.Name(),
			Run:  func(ctx context.Context) { c.Run(ctx, h.envCell) },
		})
	}
	add(kubelet.NewStall(d))      // wdeps.CheckStall
	add(kubelet.NewWatchWedge(d)) // wdeps.CheckWatch
	add(pods.NewPodTeardown(d))   // wdeps.CheckTeardown
	add(pods.NewKonn(d))          // wdeps.CheckKonn
	add(pods.NewDNSResolv(d))     // wdeps.CheckDNS
	add(kubelet.NewSyncloop(d))   // wdeps.CheckSyncloop
	add(kubelet.NewCtrsock(d))    // wdeps.CheckCtrSock
	add(ctr.NewCtrTasks(d))       // wdeps.CheckCtrTasks
	add(ctr.NewMountinfo(d))      // wdeps.CheckMountinfo
	add(ctr.NewIngestGC(d))       // wdeps.CheckIngestGC
	add(cilium.NewCilium(d))      // wdeps.CheckCilium
	add(cilium.NewCiliumInit(d))  // wdeps.CheckCiliumInit
	add(ctr.NewCtrImages(d))      // wdeps.CheckCtrImages
	add(cilium.NewCiliumIPAM(d))  // wdeps.CheckCiliumIPAM
	add(cilium.NewCiliumEnvoy(d)) // wdeps.CheckCiliumEnvoy
	add(cilium.NewCiliumMTU(d))   // wdeps.CheckCiliumMTU
	add(cilium.NewCiliumWG(d))    // wdeps.CheckCiliumWG
	// Disk side-guards keep the intra-Run order they had inside
	// DiskBloatCheck.Run: run-tmpfs → dev-shm → localpv-quota →
	// coredump-gc → writable-layer-scan → disk-bloat walk.
	add(runtime.NewRunTmpfs(d))      // wdeps.CheckRunTmpfs
	add(runtime.NewDevShm(d))        // wdeps.CheckDevShm
	add(runtime.NewLocalPVQuota(d))  // wdeps.CheckLocalPVQuota
	add(runtime.NewCoredumpGC(d))    // wdeps.CheckCoredumpGC
	add(runtime.NewWritableLayer(d)) // wdeps.CheckWritableLayer
	add(runtime.NewDiskBloat(d))     // wdeps.CheckDiskBloat
	add(guards.NewZombieStorm(d))    // wdeps.CheckZombieStorm
	add(guards.NewJournald(d))       // wdeps.CheckJournald
	add(guards.NewDstate(d))         // wdeps.CheckDState
	add(guards.NewPipeWrite(d))      // wdeps.CheckPipeWrite (A1 — state-S pipe_write deadlock)
	add(guards.NewScopes(d))         // wdeps.CheckSysScopes
	add(cilium.NewCiliumLRP(d))      // wdeps.CheckCiliumLRP
	add(guards.NewSpegel(d))         // wdeps.CheckSpegel
	add(guards.NewCalico(d))         // wdeps.CheckCalico
	add(guards.NewCNINetns(d))       // wdeps.CheckCNINetns
	add(guards.NewPSIThrash(d))      // wdeps.CheckPSIThrash
	add(ctr.NewCtrMeta(d))           // wdeps.CheckCtrMeta
	add(runtime.NewHostOOM(d))       // wdeps.CheckHostOOM
	add(runtime.NewOrphanHP(d))      // wdeps.CheckOrphanHP
	// Runtime-resource guards run last: they consume only
	// their own host-side evidence (cgroup.stat, sessions dir,
	// diskstats, sysctls, the pod LIST) so nothing downstream
	// depends on their output this cycle.
	add(runtime.NewCgroupDying(d))       // wdeps.CheckCgroupDying
	add(runtime.NewSystemdSession(d))    // wdeps.CheckSystemdSessions
	add(runtime.NewOverlayFSStale(d))    // wdeps.CheckOverlayFSStale
	add(runtime.NewIOPressure(d))        // wdeps.CheckIOPressure
	add(runtime.NewConntrackLiberal(d))  // wdeps.CheckConntrackLiberal
	add(runtime.NewClockJump(d))         // wdeps.CheckClockJump
	add(runtime.NewUnlinkedOpenFiles(d)) // wdeps.CheckUnlinkedOpenFiles
	add(runtime.NewCgroupSwap(d))        // wdeps.CheckCgroupSwap
	add(runtime.NewCgroupThrottle(d))    // wdeps.CheckCgroupThrottle
	add(runtime.NewSubprocOOM(d))        // wdeps.CheckSubprocOOM
	add(runtime.NewSATokenTTL(d))        // wdeps.CheckSATokenTTL
	// kernel-net-shim-hygiene — kernel socket/softnet drop growth +
	// containerd shim RSS; last in the runtime-resource group (it
	// reads the shared per-cycle pid snapshot).
	add(runtime.NewKernelNetShim(d)) // wdeps.CheckKernelNetShim
	// Self-healing wave — appended AFTER every pre-existing check:
	// the inotify pressure healer, then the orphan pod-volume reaper.
	add(runtime.NewInotifyPressure(d)) // wdeps.CheckInotifyHygiene
	add(ctr.NewOrphanPodVols(d))       // wdeps.CheckOrphanPodVols
	// Wave-2 self-healing guards — appended at the tail in the
	// declared check order (P0.3 ports → P1.5 runc → P1.6 CSI →
	// P2.12 GPU → P2.11 netfilter); order is load-bearing.
	add(runtime.NewEphemeralPorts(d)) // wdeps.CheckEphemeralPorts
	add(ctr.NewHungRunc(d))           // wdeps.CheckHungRunc
	add(runtime.NewCSIGuard(d))       // wdeps.CheckCSIGuard
	add(runtime.NewGPUGuard(d))       // wdeps.CheckGPUGuard
	add(guards.NewNetfilterGuard(d))  // wdeps.CheckNetfilterGuard
	// Wave-3 self-healing guards — appended at the tail.
	add(runtime.NewUDPStale(d)) // wdeps.CheckUDPStale
	// Wave-4 self-healing guards — appended at the tail.
	add(kubelet.NewCert(d))             // wdeps.CheckKubeletCert
	add(cilium.NewCiliumFQDN(d))        // wdeps.CheckCiliumFQDN
	add(guards.NewSystemdOOMD(d))       // wdeps.CheckSystemdOOMD
	add(runtime.NewNetworkMountHung(d)) // wdeps.CheckNetworkMountHung
	// Wave-7 self-healing guards — appended at the tail.
	add(runtime.NewCgroupMemoryHighThrottle(d))  // wdeps.CheckCgroupMemoryHighThrottle
	add(runtime.NewOrphanContainerdSnapshots(d)) // wdeps.CheckOrphanContainerdSnapshots
	// Wave-8 self-healing guards — appended at the tail.
	add(ctr.NewCSIGlobalMount(d))    // wdeps.CheckCSIGlobalMount
	add(ctr.NewPreemptiveImageGC(d)) // wdeps.CheckPreemptiveImageGC
	// Wave-12 self-healing guards — appended at the tail.
	add(ctr.NewSnapshotterWedge(d))   // wdeps.CheckCtrSnapshotter
	add(runtime.NewEphemeralBloat(d)) // wdeps.CheckEphemeralBloat
	// Wave-13A self-healing guards — appended at the tail.
	add(runtime.NewCgroupPidsFreeze(d)) // wdeps.CheckCgroupPidsFreeze
	// Wave-14A self-healing guards — appended at the tail.
	add(guards.NewWorkloadIdentityProxy(d)) // wdeps.CheckWorkloadIdentityProxy
	// Wave-15 self-healing guards — appended at the tail.
	add(runtime.NewDaemonFDPressure(d)) // wdeps.CheckDaemonFDPressure
	add(runtime.NewEmptyDirMemory(d))   // wdeps.CheckEmptyDirMemory
	// Wave 5 self-healing guards — appended strictly at the tail.
	add(kubelet.NewCheckpoint(d)) // wdeps.CheckKubeletCheckpoint
	add(cilium.NewKPRStale(d))    // wdeps.CheckCiliumKPRStale
	// Wave 6 self-healing guards — appended strictly at the tail.
	add(ctr.NewOrphanRBDUnmap(d)) // wdeps.CheckOrphanRBDUnmap
	// Phase 3 self-healing guards — appended strictly at the tail.
	add(cilium.NewCiliumCTFlush(d)) // wdeps.CheckCiliumCTFlush
	// P14 self-healing guards — appended strictly at the tail.
	add(runtime.NewKernelResourceShed(d)) // wdeps.CheckKernelResourceShed
	// W17-P1-5 self-healing guards — appended strictly at the tail.
	add(cilium.NewCiliumIPCache(d))  // wdeps.CheckCiliumIPCache
	add(cilium.NewCiliumBPFNeigh(d)) // wdeps.CheckCiliumBPFNeigh
	// W17-P2-9 containerd bloat & orphan-shim observability — appended strictly at the tail.
	add(ctr.NewCtrBloatObserve(d)) // wdeps.CheckCtrBloatObserve
	// Opt-in conservative detached containerd snapshot GC — appended strictly at the tail.
	add(ctr.NewDetachedSnapshotGC(d)) // wdeps.CheckCtrDetachedSnapshotGC
	// Wave 19 (#1) observe-only Cilium runtime socket-LB posture check — appended strictly at the tail.
	add(cilium.NewCiliumConfigObserve(d)) // wdeps.CheckCiliumConfigObserve
	// Wave 3 observe-only (plus opt-in memory.max livelock) checks — appended strictly at the tail.
	add(kubelet.NewShutdownInhibit(d))         // wdeps.CheckKubeletShutdownInhibit
	add(runtime.NewCgroupMemoryMaxLivelock(d)) // wdeps.CheckCgroupMemoryMaxLivelock
	add(ctr.NewUpgradeReadiness(d))            // wdeps.CheckCtrUpgradeReadiness
	add(kubelet.NewEventedPLEG(d))             // wdeps.CheckKubeletEventedPLEG
	add(ctr.NewRuntimeClass(d))                // wdeps.CheckCtrRuntimeClass
	add(kubelet.NewHairpin(d))                 // wdeps.CheckKubeletHairpin
	add(pods.NewHostResolvLoop(d))             // wdeps.CheckHostResolvLoop
	// A single UNGATED group: the unit-file and uptime gates return
	// early in Cycle and workerActive gates inside each check
	// (per-check cycles{check,"gated"}) — none map onto
	// Group.GateOK, whose skip counts "uptime_gate" and would
	// starve the "disabled" count of a kill-switched check.
	h.groups = []subframe.Group{{Entries: entries}}
}
