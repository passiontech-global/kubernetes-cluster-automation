// kmsg_rules.go — the classifier half of kernel-dmesg checkKernelDmesg:
// the kernel-message detector regexes, the cross-line OOM pairing
// context and the line→detector dispatch. This file answers "what
// does this message mean"; the plumbing it dispatches into (the
// kmsg session/cursor machinery, the marker writes, the dmesg
// fallback, the conntrack sysctl bump) stays in kmsg.go. The
// kernelfail contract overview lives in kernelfail.go.
package kernelfail

import (
	"context"
	"regexp"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kmsg"
)

// --- kernel-message detectors (kernel-dmesg) ---

var (
	// Filesystem/block error signatures (shared with kmsg package).
	fsErrorRe = kmsg.FSErrorRe
	// Block-device extractors for filesystem/block error kmsg lines.
	fsErrDevParenRe  = regexp.MustCompile(`\((?:device|dev)\s+([^\s):,]+)`)
	fsErrDevOnRe     = regexp.MustCompile(`(?:Buffer I/O error on dev|I/O error, dev)\s+([^\s,]+)`)
	fsErrXFSDevRe    = regexp.MustCompile(`XFS\s+\(([^)\s]+)\):`)
	fsErrBtrfsDevRe  = regexp.MustCompile(`BTRFS:\s+error\s+\(device\s+([^\s):,]+)`)
	fsErrSafeTokenRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	// nf_conntrack table-full — packets are being DROPPED.
	conntrackFullRe = kmsg.ConntrackFullRe
	// "Out of memory: Killed process <pid> (<comm>) ..." — global
	// OOM — and "Memory cgroup out of memory: Killed process ..."
	// — the memcg variant the kernel prints for cgroup OOMs, which
	// is the COMMON case under kubepods pressure.
	oomKillRe = regexp.MustCompile(
		`(?i)(?:memory cgroup )?out of memory: killed process \d+ \(([^)]+)\)`)
	// The constraint line printed just before the kill line —
	// carries oom_memcg/task_memcg, the cgroup verdict's evidence.
	oomConstraintRe = regexp.MustCompile(`oom-kill:constraint=`)
	oomMemcgRe      = regexp.MustCompile(`(?:oom_memcg|task_memcg)=([^\s,]+)`)
	oomTaskRe       = regexp.MustCompile(`(?:^|,)task=([^\s,]+)`)
	// Higher-order page allocation failure + hardware/NIC/GPU regexes
	// shared via internal/platform/kmsg so NPD and kernelfail never drift.
	pageAllocFailRe       = kmsg.PageAllocFailRe
	clocksourceUnstableRe = regexp.MustCompile(
		`Marking clocksource '.*' as unstable|clocksource:.*unstable`)
	hwCorruptRe       = kmsg.HWCorruptRe
	pcieNVMeResetRe   = kmsg.PCIeNVMeResetRe
	pcieAERFatalRe    = kmsg.PCIeAERFatalRe
	nvmeResetRe       = kmsg.NVMeResetRe
	gpuFatalXidRe     = kmsg.GPUFatalXidRe
	gpuUVHangRe       = kmsg.GPUUVHangRe
	neighOverflowRe   = kmsg.NeighOverflowRe
	netdevTxTimeoutRe = kmsg.NetdevTxTimeoutRe
)

// oomKillCtx is the pending constraint-line state — the kernel prints
// "oom-kill:constraint=..." immediately before "Out of memory:
// Killed process ..."; the pair classifies one kill event.
type oomKillCtx struct {
	memcg string // first memcg path seen (oom_memcg preferred)
	comm  string // task= comm when present
}

// classifyKernelLine feeds one kernel message into the detectors.
// Order matters: the oom-kill constraint line is captured as pending
// context for the kill line that follows it.
func (r *Runner) classifyKernelLine(ctx context.Context, msg string, st *kernelScanState) {
	switch {
	case oomConstraintRe.MatchString(msg):
		st.oomPending = parseOOMConstraint(msg)
	case oomKillRe.MatchString(msg):
		r.noteHostOOMKill(msg, st)
	case fsErrorRe.MatchString(msg):
		r.noteKernelFsError(msg)
	case conntrackFullRe.MatchString(msg):
		r.noteConntrackFull(ctx)
	case pageAllocFailRe.MatchString(msg):
		r.notePageAllocFailure(msg)
	case clocksourceUnstableRe.MatchString(msg):
		r.noteClocksourceUnstable(msg)
	case hwCorruptRe.MatchString(msg):
		r.noteHardwareCorrupt(msg)
	case gpuFatalXidRe.MatchString(msg):
		r.noteGPUXid(msg)
	case kmsg.GPURowRemapPendingXidRe.MatchString(msg):
		r.noteGPURowRemapPending(msg)
	case gpuUVHangRe.MatchString(msg):
		r.noteGPUUVHang(msg)
	case pcieNVMeResetRe.MatchString(msg):
		r.notePCIeNVMeReset(msg)
	case neighOverflowRe.MatchString(msg):
		r.noteNeighborOverflow(msg)
	case netdevTxTimeoutRe.MatchString(msg):
		r.noteNetdevTxTimeout(msg)
	case kmsg.TaskHungRe.MatchString(msg):
		r.noteHungTaskKmsg(st, msg)
	}
}

// parseOOMConstraint extracts the memcg + task fields from an
// "oom-kill:constraint=..." line.
func parseOOMConstraint(msg string) *oomKillCtx {
	ctx := &oomKillCtx{}
	if m := oomMemcgRe.FindStringSubmatch(msg); m != nil {
		ctx.memcg = m[1]
	}
	if m := oomTaskRe.FindStringSubmatch(msg); m != nil {
		ctx.comm = m[1]
	}
	return ctx
}

// isHostOOMComm reports whether comm names a host-level daemon —
// the containerd/k0s/kubelet set plus the kernel-pressure infra daemons
// (nebula, haproxy on the api-lb VM, the coredns host stub, the
// postgres/pgbouncer pair on db-vm, every cilium daemon and the
// agent itself) whose kernel-OOM death is as load-bearing as the
// kubelet's. comm is TASK_COMM_LEN truncated (15 chars), so
// prefix/substring matching is required ("cilium-operator" and
// "node-host-agent" are exactly 15).
func isHostOOMComm(comm string) bool {
	switch comm {
	case "kubelet", "nebula", "haproxy", "coredns", "postgres",
		"pgbouncer", "node-host-agent":
		return true
	}
	return strings.HasPrefix(comm, "k0s") ||
		strings.HasPrefix(comm, "cilium-") ||
		strings.Contains(comm, "containerd")
}

// extractFSErrorDevice extracts the kernel block device name (e.g. "sda1",
// "rbd0", "dm-2", "nvme0n1p1") from a filesystem/block error kmsg line.
func extractFSErrorDevice(msg string) string {
	for _, re := range []*regexp.Regexp{
		fsErrBtrfsDevRe,
		fsErrDevParenRe,
		fsErrDevOnRe,
		fsErrXFSDevRe,
	} {
		m := re.FindStringSubmatch(msg)
		if m == nil {
			continue
		}
		dev := strings.TrimPrefix(strings.TrimSpace(m[1]), "/dev/")
		if dev != "" && fsErrSafeTokenRe.MatchString(dev) {
			return dev
		}
	}
	return ""
}

func ctxMemcg(ctx *oomKillCtx) string {
	if ctx == nil {
		return ""
	}
	return ctx.memcg
}
