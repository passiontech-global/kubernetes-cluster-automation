// events_rules.go — the filelog rule tables, split out of events.go
// (which keeps the log tailing loop and the Event emitter). Pure
// move — no behavior change.
package nodereporter

import (
	"regexp"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

type logRule struct {
	reason string
	re     *regexp.Regexp
}

// logRules is the watchdog-filelog-monitor.json rules array, combining
// custom/legacy/ACTION-entry rules with standard STATE-ENTER rules
// auto-generated from latchdefs.CondDefs (AutoEnterEvent) in
// conditionOrder.
//
// Derivation contract: whenever an in-repo emitter writes the line a
// rule matches, the rule is BUILT from the shared latchdefs protocol
// constant (QuoteMeta / StateEnterRe / ActionEntryRe) — rewording the
// emitter is then a compile error at the emitter's own site and the
// rule follows automatically, so drift cannot strand an Event.
// Alternations matching lines nothing in this repo writes anymore
// (retired lib.sh shell modules, kernel/kubelet lines the old
// watchdog copied into the log) stay literal and are documented per
// entry — they must keep matching the retained legacy log lines.
var logRules = buildLogRules()

var customLogRules = []logRule{
	// overlay_egress.go writes "overlay-egress unreachable"; the
	// "tinc" spelling is retired lib.sh vocabulary retained logs
	// still carry.
	{"TincEgressUnreachable", regexp.MustCompile(`(?:tinc|overlay)-egress unreachable`)},
	// overlay_egress.go writes the head from latchdefs.ActionEgress
	// ("ACTION: egress <ip> -> overlay relay table N (...)"); the
	// "tinc relay" spelling is retired lib.sh vocabulary.
	{"TincEgressFailover", regexp.MustCompile(
		regexp.QuoteMeta(latchdefs.ActionEgress) + `[0-9.]+ -> (?:tinc|overlay) relay`)},
	// hostmetrics' PSI latch writes "node-overloaded"
	// (latchdefs.LatchNodeOverloaded); "node overloaded" is retired
	// lib.sh wording.
	{nodecond.NodeOverloaded, regexp.MustCompile(`node[- ]overloaded`)},
	// P1-5 isolated CSI PVC read-only mount log line (no node-level FS latch).
	{latchdefs.ReasonCSIVolumeReadOnly, regexp.MustCompile(regexp.QuoteMeta(latchdefs.LogPrefixCSIVolumeReadOnly))},
	{"K0sworkerRestarted", regexp.MustCompile(regexp.QuoteMeta(latchdefs.ActionK0sworkerRestart))},
	{"KubeletInformerZombie", regexp.MustCompile(regexp.QuoteMeta(latchdefs.ReasonInformerZombie))},
	{"KubeletPhantomPods", regexp.MustCompile(regexp.QuoteMeta(latchdefs.ReasonPhantomPods))},
	// "ctr-task-wedged" is ctr_tasks.go's suspect keyword
	// (latchdefs.ReasonCtrTaskWedged); the other two alternations are
	// the retired shell's remediation wording.
	{"CtrTaskWedged", regexp.MustCompile(
		regexp.QuoteMeta(latchdefs.ReasonCtrTaskWedged) +
			`|ctr tasks delete|orphaned task dir`)},
	{"KonnectivityStaleId", regexp.MustCompile(
		regexp.QuoteMeta(latchdefs.ReasonKonnectivityStaleID) + `|` +
			regexp.QuoteMeta(latchdefs.ReasonKonnectivityAgentRecreate))},
	{"TincEgressRecovered", regexp.MustCompile(
		regexp.QuoteMeta(latchdefs.ActionEgress) + `[0-9.]+ -> direct underlay`)},
	{"TincEgressHeal", regexp.MustCompile(regexp.QuoteMeta(latchdefs.ActionEgressHeal))},
	{"NebulaRestarted", regexp.MustCompile(regexp.QuoteMeta(latchdefs.ActionNebulaRestart))},
	{"NebulaIsolatedEnter", latchdefs.StateEnterRe(latchdefs.LatchNebulaIsolated)},
	{"NebulaDataplaneDegraded", regexp.MustCompile(regexp.QuoteMeta(latchdefs.ReasonNebulaDataplaneDegraded))},
	{"NebulaSlowPath", regexp.MustCompile(regexp.QuoteMeta(latchdefs.ReasonNebulaDataplaneSlowpath))},
	{"NebulaSiteEdge", regexp.MustCompile(regexp.QuoteMeta(latchdefs.ReasonNebulaSiteedgeDegraded))},
	{"NebulaCertExpiring", regexp.MustCompile(regexp.QuoteMeta(latchdefs.LatchNebulaCertExpiring))},
	// WatchdogRunFailed: emitted by the retired lib.sh runner — no
	// in-repo producer.
	{"WatchdogRunFailed", regexp.MustCompile(`WATCHDOG-FAILED`)},
	// WatchdogModuleFailed: STATE-ENTER lines of the retired shell's
	// per-module failure latches ("module-failed-<id>-<name>") — the
	// prefix derives from the shared StateEnterPrefix; the
	// module-failed vocabulary has no in-repo producer.
	{"WatchdogModuleFailed", regexp.MustCompile(latchdefs.StateEnterPrefix + "module-failed-")},
	// The cilium-agent-down latch plus the "killed cilium-agent" half
	// of latchdefs.ActionCiliumAgentKill — kept at the shorter legacy
	// form, because the retired shell killed the agent without the
	// " container -" tail those lines must still match.
	{nodecond.CiliumAgentDown, regexp.MustCompile(
		regexp.QuoteMeta(latchdefs.LatchCiliumAgentDown) + `|` +
			regexp.QuoteMeta(strings.TrimPrefix(latchdefs.ActionCiliumAgentKill, latchdefs.ActionPrefix)))},
	{nodecond.KubeletRuntimeStall, regexp.MustCompile(regexp.QuoteMeta(latchdefs.LatchKubeletRuntimeStall))},
	{nodecond.DNSResolvStale, regexp.MustCompile(regexp.QuoteMeta(latchdefs.LatchDNSResolvStale))},
	{"StuckPodForceDeleted", regexp.MustCompile(regexp.QuoteMeta(latchdefs.ReasonForceDeletePod))},
	{nodecond.PodTeardownWedged, regexp.MustCompile(regexp.QuoteMeta(latchdefs.LatchPodTeardownWedged))},
	// The remediation half derives from ClockRestartUnits — the same
	// slice clock.go (and nebula_health.go's timesyncd latch line)
	// restarts from.
	{nodecond.ClockUnsynchronized, regexp.MustCompile(
		latchdefs.StateEnterRe(latchdefs.LatchClockUnsync).String() +
			`|` + latchdefs.ActionClockRestartRe().String())},
	// The nf_conntrack halves match kernel dmesg lines the retired
	// shell copied into the watchdog log — the kernel is the
	// producer, there is no in-repo wording to share.
	{nodecond.ConntrackPressure, regexp.MustCompile(
		latchdefs.StateEnterRe(latchdefs.LatchConntrackPressure).String() +
			`|nf_conntrack.*table full`)},
	// "no more IPs available" is kubelet's FailedCreatePodSandBox
	// wording — an external producer.
	{nodecond.CiliumIPAMExhausted, regexp.MustCompile(
		latchdefs.StateEnterRe(latchdefs.LatchCiliumIPAMExhausted).String() +
			`|no more IPs available`)},
	{"CorruptedImageRemoved", regexp.MustCompile(regexp.QuoteMeta(latchdefs.ActionCorruptedImageRemove))},
	{"ZombieProcessStorm", latchdefs.ActionEntryRe(latchdefs.LatchZombieStorm)},
	{"CiliumMTUExceedsOverlay", latchdefs.ActionEntryRe(latchdefs.LatchCiliumMTUDrift)},
	// cilium-wg-peer-gc: workerhygiene's cilium WireGuard peer-gc drift healer —
	// "ACTION: killed cilium-agent container - cilium_wg0 has N
	// allowed-ip peers while expected M".
	{"CiliumWireGuardPeerDrift", regexp.MustCompile(regexp.QuoteMeta(latchdefs.ActionCiliumWGKill))},
	// disk-bloat: disk-bloat runaway detector —
	// "ACTION disk-bloat: target=... bytes=... used_pct=...".
	// (nodecond constant — DiskBloatRunaway is now a condition name;
	// the reason string is unchanged.)
	{nodecond.DiskBloatRunaway, latchdefs.ActionEntryRe(latchdefs.LatchDiskBloat)},
	// d-state-storm: workerhygiene's d-state-storm latch-entry line —
	// "ACTION d-state-storm: count=N runtime=M wchan=...".
	{nodecond.KernelHungTasks, latchdefs.ActionEntryRe(latchdefs.LatchDStateStorm)},
	// psi-memory-thrash: workerhygiene's psi-memory-thrash latch-entry line —
	// "ACTION psi-memory-thrash: avg60=... free=...".
	{"NodeMemoryPSIThrashing", latchdefs.ActionEntryRe(latchdefs.LatchPSIMemoryThrash)},
	// containerd-corrupt feeds KubeletRuntimeStall via altStateKeys,
	// with its own Warning Event reason on STATE-ENTER.
	{"ContainerdCorrupt", latchdefs.StateEnterRe(latchdefs.LatchContainerdCorrupt)},
	// hostmetrics' clock-warp detector line —
	// "ACTION clock-warp: delta=... tick=... (events=N)".
	{"NodeClockWarpDetected", latchdefs.ActionEntryRe(latchdefs.ActionClockWarp)},
	// --- W21 latch→event surface ---
	// The three latches whose producers emit the ACTION-entry line
	// once per episode (the disk-bloat NPD contract shape —
	// ActionEntryPrefix at the Enter site, gated on the latch
	// being absent): cilium-envoy-xds-reject (workerhygiene envoy
	// xDS-NACK streak), nebula-mtu-blackhole (nethealth routeguard
	// NM4 DF-probe blackhole) and page-alloc-failure (hostmetrics
	// kmsg buddy-allocator fragmentation evidence).
	{nodecond.CiliumEnvoyXDSReject, latchdefs.ActionEntryRe(latchdefs.LatchCiliumEnvoyXDSReject)},
	{nodecond.NebulaMTUBlackhole, latchdefs.ActionEntryRe(latchdefs.LatchNebulaMTUBlackhole)},
	{nodecond.KernelPageAllocFailure, latchdefs.ActionEntryRe(latchdefs.LatchPageAllocFailure)},
	// ccm-lease-loss: event-only guard (no NodeCondition / never trigger SNR fencing).
	{"CCMLeaseLossRestartLoop", latchdefs.StateEnterRe(latchdefs.LatchCCMLeaseLoss)},
	// P0-4 front-proxy trust chain drift: event-only guard (not in CondDefs).
	{"FrontProxyTrustChainDrift", latchdefs.StateEnterRe(latchdefs.LatchFrontProxyCADrift)},
	// P16 unexpected out-of-tree kernel module load: event-only guard (observe-only).
	{"HostUnexpectedKernelModule", latchdefs.StateEnterRe(latchdefs.LatchUnexpectedKernelModule)},
	// wave-2 self-healing ACTION-entry lines (ActionEntryPrefix).
	{"PortLeakEvicted", latchdefs.ActionEntryRe(latchdefs.ActionPortLeakEvict)},
	{"CSIRegistrationBounced", latchdefs.ActionEntryRe(latchdefs.ActionCSIRegBounce)},
	// Calico WireGuard / cross-node dataplane stalls (event-only guards).
	{"CalicoWireGuardStalled", latchdefs.StateEnterRe(latchdefs.LatchCalicoWireGuardStalled)},
	{"CalicoCrossNodeRouteMissing", latchdefs.StateEnterRe(latchdefs.LatchCalicoCrossNodeRouteMissing)},
}

// exitLogRules — STATE-EXIT lines that earn an informational (Normal)
// Event marking a latch episode's clean end. Entry events live in
// logRules; an exit is recovery, not a problem, so it must not render
// as a Warning. The counter for a matched exit still rides the shared
// problem_counter surface (reason = the episode's healthy reason).
var exitLogRules = buildExitLogRules()

var customExitLogRules = []logRule{
	// ccm-lease-loss: event-only guard (not in CondDefs).
	{"CCMLeaseHealthy", latchdefs.StateExitRe(latchdefs.LatchCCMLeaseLoss)},
	// P0-4 front-proxy trust chain drift recovery: event-only guard.
	{"FrontProxyTrustChainHealthy", latchdefs.StateExitRe(latchdefs.LatchFrontProxyCADrift)},
	// P16 unexpected out-of-tree kernel module recovery: event-only guard.
	{"HostKernelModulesExpected", latchdefs.StateExitRe(latchdefs.LatchUnexpectedKernelModule)},
	// Calico WireGuard / cross-node dataplane recovery: event-only guards.
	{"CalicoWireGuardRecovered", latchdefs.StateExitRe(latchdefs.LatchCalicoWireGuardStalled)},
	{"CalicoCrossNodeRouteRecovered", latchdefs.StateExitRe(latchdefs.LatchCalicoCrossNodeRouteMissing)},
}

func buildLogRules() []logRule {
	rules := make([]logRule, 0, len(customLogRules)+len(conditionOrder))
	rules = append(rules, customLogRules...)
	for _, latch := range conditionOrder {
		if latch == "" {
			continue
		}
		cd, ok := latchdefs.CondDefs[latch]
		if !ok || !cd.AutoEnterEvent {
			continue
		}
		latches := make([]string, 0, 1+len(cd.Alts))
		latches = append(latches, latch)
		latches = append(latches, cd.Alts...)
		rules = append(rules, logRule{
			reason: cd.Type,
			re:     latchdefs.StateEnterRe(latches...),
		})
	}
	return rules
}

func buildExitLogRules() []logRule {
	rules := make([]logRule, 0, len(conditionOrder)+len(customExitLogRules))
	for _, latch := range conditionOrder {
		if latch == "" {
			continue
		}
		cd, ok := latchdefs.CondDefs[latch]
		if !ok || !cd.AutoExitEvent {
			continue
		}
		rules = append(rules, logRule{
			reason: cd.DefaultReason,
			re:     latchdefs.StateExitRe(latch),
		})
	}
	rules = append(rules, customExitLogRules...)
	return rules
}
