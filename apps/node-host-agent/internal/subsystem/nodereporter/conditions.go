// Condition evaluation + node status patching.
//
// The latch→condition mapping lives in latchdefs.CondDefs (the SSOT
// ported 1:1 from the removed NPD watchdog-state-monitor.json:
// Type, default Reason/Message, permanent-rule problem Reason and
// the state-<key> latch file the check script probed); this file
// only fixes the rendered order (conditionOrder) and projects the
// defs. WatchdogStale is the special one — check-watchdog-fresh.sh
// gated on the `installed` marker and compared `last-run` age to
// 1200s — so it stays a local def with no latch.
package nodereporter

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// conditionDef is one permanent NodeCondition — 1:1 with a
// conditions[] + permanent rules[] pair of the removed
// watchdog-state-monitor.json.
type conditionDef struct {
	typ            corev1.NodeConditionType
	defaultReason  string
	defaultMessage string
	problemReason  string
	stateKey       string // latch file state-<stateKey>; "" = special probe
	// altStateKeys are optional extra latches that trip the same
	// condition — the T15 kubelet watchdog's state-kubelet-healthz-down
	// (restart budget exhausted) and the A4 probes'
	// state-kubelet-syncloop-down / state-containerd-sock-down must
	// all fire KubeletRuntimeStall so the existing NHC
	// k0sworker-remediate-exhausted rule keeps working (BUG-H4).
	altStateKeys []string
}

// conditionOrder is the rendered node.status.conditions order for the
// latch-backed watchdog conditions — the historical NPD
// watchdog-state-monitor.json order with agent-added surfaces
// appended at the tail. The "" entry is WatchdogStale, the one
// condition whose evidence is a heartbeat-freshness probe rather
// than a state-* latch (see staleConditionDef). Order is
// load-bearing: node_status.conditions is an ordered list and
// consumers/tests compare index-stable output.
var conditionOrder = []string{
	latchdefs.LatchNodeOverloaded,
	"",
	latchdefs.LatchCiliumAgentDown,
	latchdefs.LatchCiliumInitStuck,
	latchdefs.LatchKubeletRuntimeStall,
	latchdefs.LatchDNSFallback,
	latchdefs.LatchDNSResolvStale,
	latchdefs.LatchPodTeardownWedged,
	latchdefs.LatchKubeletWatchWedge,
	latchdefs.LatchJournalUnreadable,
	latchdefs.LatchFilesystemReadonly,
	latchdefs.LatchDStateStorm,
	latchdefs.LatchNebulaIsolated,
	latchdefs.LatchNebulaDegraded,
	latchdefs.LatchCiliumEnvoyDown,
	latchdefs.LatchCiliumIPAMExhausted,
	latchdefs.LatchCiliumBPFMapPressure,
	latchdefs.LatchSpegelMirrorDegraded,
	latchdefs.LatchCalicoVethLeak,
	latchdefs.LatchCalicoFelixDown,
	latchdefs.LatchFail2banDown,
	latchdefs.LatchConntrackPressure,
	latchdefs.LatchKernelKeysPressure,
	latchdefs.LatchCPCertReloadStale,
	latchdefs.LatchPSIMemoryThrash,
	latchdefs.LatchClockUnsync,
	latchdefs.LatchKernelSlabLeak,
	latchdefs.LatchNebulaPMTUBlackhole,
	latchdefs.LatchPIDFDPressure,
	latchdefs.LatchClockSkew,
	latchdefs.LatchKubeconfigCertExpiring,
	latchdefs.LatchCPUStealPressure,
	latchdefs.LatchCgroupDyingLeak,
	latchdefs.LatchSystemdSessionBloat,
	latchdefs.LatchKubeletPLEGUnhealthy,
	latchdefs.LatchDiskSlowIO,
	latchdefs.LatchKernelNetShim,
	latchdefs.LatchClocksourceUnstable,
	latchdefs.LatchCiliumMTUDrift,
	latchdefs.LatchCiliumWGPeerWipe,
	latchdefs.LatchInodePressure,
	latchdefs.LatchKonnectivityIPMismatch,
	latchdefs.LatchCiliumEnvoyXDSReject,
	latchdefs.LatchDiskBloat,
	latchdefs.LatchNebulaMTUBlackhole,
	latchdefs.LatchNebulaSlowpath,
	latchdefs.LatchNebulaSiteedge,
	latchdefs.LatchPageAllocFailure,
	latchdefs.LatchAPIServerCacheWedged,
	latchdefs.LatchSystemdUnresponsive,
	// Self-healing wave — appended at the tail so the 49 existing
	// conditions keep their rendered order.
	latchdefs.LatchDiskPreFail,
	latchdefs.LatchHardwareCorrupted,
	latchdefs.LatchGPUHardwareError,
	latchdefs.LatchHostNetworkProblems,
	latchdefs.LatchInotifyPressure,
	// Wave-2 self-healing wave — appended at the tail so the 54
	// existing conditions keep their rendered order.
	latchdefs.LatchEphemeralPortPressure,
	latchdefs.LatchNeighborPressure,
	latchdefs.LatchNetfilterLocked,
	latchdefs.LatchCSIRegistrationWedged,
	// Wave-3 self-healing wave — appended at the tail so the 59
	// existing conditions keep their rendered order.
	latchdefs.LatchMountTablePressure,
	latchdefs.LatchEBPFPressure,
	latchdefs.LatchEtcdQuorumDegraded,
	// Wave-4 self-healing wave — appended at the tail so the 62
	// existing conditions keep their rendered order.
	latchdefs.LatchWorkerKubeletCertExpiring,
	latchdefs.LatchHostKernelDrift,
	latchdefs.LatchSystemdOOMDKill,
	latchdefs.LatchNetworkMountHung,
	latchdefs.LatchNodeLocalDNSNoTrackDrift,
	// Wave-5 self-healing wave — appended at the tail so the 67
	// existing conditions keep their rendered order.
	latchdefs.LatchK8s135ReadinessDrift,
	latchdefs.LatchKMSv2Unhealthy,
	// Wave-7 self-healing wave — appended at the tail so the 69
	// existing conditions keep their rendered order.
	latchdefs.LatchCgroupMemoryHighThrottle,
	// Wave-8 self-healing wave — appended at the tail so the 70
	// existing conditions keep their rendered order.
	latchdefs.LatchCSIStaleGlobalMount,
	// Wave-9 self-healing wave — appended at the tail so the 71
	// existing conditions keep their rendered order.
	latchdefs.LatchCPUThermalThrottled,
	latchdefs.LatchNetstackDropPressure,
	// Wave-10 self-healing wave — appended at the tail so the 73
	// existing conditions keep their rendered order.
	latchdefs.LatchCNIInterfaceReclaimed,
	latchdefs.LatchStorageThinPoolPressure,
	// Wave-11 self-healing wave — appended at the tail so the 75
	// existing conditions keep their rendered order.
	latchdefs.LatchGPUPCIeDegraded,
	// Wave-12 self-healing wave — appended at the tail so the 76
	// existing conditions keep their rendered order.
	latchdefs.LatchContainerdSnapshotterWedged,
	latchdefs.LatchContainerEphemeralBloat,
	latchdefs.LatchSystemSliceOOMPressure,
	latchdefs.LatchRDMAFabricDegraded,
	latchdefs.LatchGPUFabricDegraded,
	// Wave-13A self-healing wave — appended at the tail so the 81
	// existing conditions keep their rendered order.
	latchdefs.LatchStorageFabricDegraded,
	latchdefs.LatchRAIDArrayDegraded,
	latchdefs.LatchCgroupFrozenWedge,
	latchdefs.LatchPodCgroupPidsPressure,
	// Wave-14A self-healing wave — appended at the tail so the 85
	// existing conditions keep their rendered order.
	latchdefs.LatchKernelModulesMissing,
	latchdefs.LatchNodeRebootRequired,
	latchdefs.LatchSwapThrashing,
	latchdefs.LatchWorkloadIdentityProxyDegraded,
	// Wave-15 self-healing wave — appended at the tail so the 89
	// existing conditions keep their rendered order.
	latchdefs.LatchDaemonFDPressure,
	// Wave-16 / P0-2 self-healing wave — appended at the tail.
	latchdefs.LatchNetworkMountStale,
	// Wave 5 self-healing guards — appended at the tail.
	latchdefs.LatchKubeletCheckpointMismatch,
	latchdefs.LatchCNIDataplaneConflict,
	// Wave 6 self-healing guards — appended at the tail.
	latchdefs.LatchXFSFragmentationPressure,
	// Phase 3 self-healing guards — appended at the tail.
	latchdefs.LatchGPURowRemapPending,
}

// staleConditionDef is WatchdogStale's def — the one condition whose
// evidence is a freshness probe over the watchdog heartbeat files,
// not a state-* latch, so it has no latchdefs entry by design.
var staleConditionDef = conditionDef{
	typ:            nodecond.WatchdogStale,
	defaultReason:  "WatchdogFresh",
	defaultMessage: "node-watchdog ran recently (last-run < 20 min)",
	problemReason:  "WatchdogStaleDetected",
}

// conditionDefs is the projected latch→condition table: latchdefs.
// CondDefs carries the per-latch metadata (type, reason/message,
// problem reason, alt latches) and conditionOrder fixes the render
// order. Latches without a CondDefs entry have no condition surface
// by design.
var conditionDefs = buildConditionDefs()

// buildConditionDefs projects latchdefs.CondDefs onto conditionOrder.
func buildConditionDefs() []conditionDef {
	defs := make([]conditionDef, 0, len(conditionOrder))
	for _, latch := range conditionOrder {
		if latch == "" {
			defs = append(defs, staleConditionDef)
			continue
		}
		cd, ok := latchdefs.CondDefs[latch]
		if !ok {
			continue
		}
		defs = append(defs, conditionDef{
			typ:            corev1.NodeConditionType(cd.Type),
			defaultReason:  cd.DefaultReason,
			defaultMessage: cd.DefaultMessage,
			problemReason:  cd.ProblemReason,
			stateKey:       latch,
			altStateKeys:   cd.Alts,
		})
	}
	return defs
}

// condEval is the evaluated state of one condition this cycle.
type condEval struct {
	def     conditionDef
	status  corev1.ConditionStatus
	reason  string
	message string
}

// wantedCond flattens one evaluated condition — a watchdog latch
// condition or an NPD monitor condition — to the fields the
// diff/patch pass needs.
type wantedCond struct {
	typ         corev1.NodeConditionType
	status      corev1.ConditionStatus
	reason      string
	message     string
	gaugeReason string // problem_gauge reason label
	isDigest    bool
}

const condNodeHealthDigest corev1.NodeConditionType = "NodeHealthDigest"

// tierACoreConditions is the Tier-A Core subset (~15 NHC-watched and critical
// node-health conditions) always materialized True/False in sparse mode.
// SpotTerminationPending (spot IMDS on-demand) and LocalRemediationInProgress
// (nodecoord on-demand) are managed outside conditionDefs and never suppressed.
// The remaining ~82 Tier-B Signal conditions are materialized only when True,
// kept as False tombstones for 24h (LastTransitionTime + 24h), and evicted.
var tierACoreConditions = map[corev1.NodeConditionType]bool{
	nodecond.WatchdogStale:       true,
	nodecond.KubeletRuntimeStall: true,
	nodecond.KubeletWatchWedge:   true,
	nodecond.KernelDeadlock:      true,
	nodecond.ReadonlyFilesystem:  true,
	nodecond.FilesystemReadOnly:  true,
	nodecond.KernelHungTasks:     true,
	nodecond.CiliumAgentDown:     true,
	nodecond.NebulaIsolated:      true,
	nodecond.DiskPreFail:         true,
	nodecond.HardwareCorrupted:   true,
	nodecond.NodeOverloaded:      true,
	nodecond.PodTeardownWedged:   true,
	nodecond.SystemdUnresponsive: true,
	nodecond.InodePressure:       true,
}

func (r *Reporter) isSparseMode() bool {
	return strings.EqualFold(strings.TrimSpace(r.cfg.ConditionMode), ConditionModeSparse)
}

func digestSummary(msg string) string {
	if i := strings.Index(msg, " heartbeat="); i >= 0 {
		return msg[:i]
	}
	return msg
}

func buildNodeHealthDigest(all []wantedCond, now metav1.Time) wantedCond {
	var active []string
	for _, w := range all {
		if w.status == corev1.ConditionTrue {
			active = append(active, string(w.typ))
		}
	}
	slices.Sort(active)
	hb := now.UTC().Format(time.RFC3339)
	if len(active) == 0 {
		return wantedCond{
			typ:      condNodeHealthDigest,
			status:   corev1.ConditionFalse,
			reason:   "NodeHealthy",
			message:  fmt.Sprintf("active=0/%d conditions=none heartbeat=%s", len(all), hb),
			isDigest: true,
		}
	}
	return wantedCond{
		typ:      condNodeHealthDigest,
		status:   corev1.ConditionTrue,
		reason:   "ActiveConditions",
		message:  fmt.Sprintf("active=%d/%d conditions=%s heartbeat=%s", len(active), len(all), strings.Join(active, ","), hb),
		isDigest: true,
	}
}

// syncConditions evaluates BOTH the watchdog latch conditions and
// the two NPD monitor conditions, updates problem_gauge for all of
// them, then merges every diff into ONE status patch — one Node
// GET + at most one PATCH per cycle (the two evaluators used to
// fetch and patch separately, doubling apiserver traffic). A GET
// failure skips the patch only — gauges are purely local and
// always update.
func (r *Reporter) syncConditions(ctx context.Context) error {
	// The node GET moved ahead of the evals: the NPD monitor latches
	// seed from the LIVE conditions first, so a restarted agent
	// cannot evaluate KernelDeadlock/ReadonlyFilesystem as False and
	// patch the previous instance's True values away (the permanent
	// parity the plan calls out). A GET failure skips the seed AND
	// the patch — the evals below still run so problem_gauge keeps
	// updating (the gauges-are-local contract).
	// ResourceVersion "0": the read-only GET serves from the
	// apiserver's watch cache instead of a quorum read — the
	// reporter re-reads the node every cycle and never acts on
	// stale-vs-current ordering (the PATCH below is unconditional),
	// so the Kine/etcd load cut is free.
	rebootPending := false
	if r.state != nil && !r.rebootCleared {
		if bootID := r.hostBootID(); bootID != "" {
			rebootPending = r.state.IsRebootPending(bootID)
			if !rebootPending && r.bootReconciled {
				r.rebootCleared = true
			}
		}
	}
	node, getErr := r.cfg.Client.CoreV1().Nodes().Get(ctx, r.cfg.NodeName,
		metav1.GetOptions{ResourceVersion: "0"})
	if getErr == nil {
		if rebootPending {
			// Cross-boot reboot: do not adopt pre-reboot permanent
			// KernelDeadlock=True or ReadonlyFilesystem=True from the
			// live Node object — let them reset to False on the new
			// kernel boot unless post-boot observations latch them.
			r.monitors.ResetSeededForReboot()
		} else {
			r.monitors.SeedConditions(node.Status.Conditions)
		}
	}
	var all []wantedCond
	for _, e := range r.evalConditions() {
		all = append(all, wantedCond{typ: e.def.typ, status: e.status, reason: e.reason,
			message: e.message, gaugeReason: e.def.problemReason})
	}
	for _, e := range r.monitors.EvalConditions() {
		all = append(all, wantedCond{
			typ: e.Type, status: e.Status, reason: e.Reason,
			message: e.Message, gaugeReason: e.GaugeReason})
	}
	for _, w := range all {
		v := 0.0
		if w.status == corev1.ConditionTrue {
			v = 1
		}
		r.problemGauge.WithLabelValues(string(w.typ), w.gaugeReason).Set(v)
	}
	if getErr != nil {
		return fmt.Errorf("get node %s: %w", r.cfg.NodeName, getErr)
	}
	live := make(map[corev1.NodeConditionType]corev1.NodeCondition, len(node.Status.Conditions))
	for _, c := range node.Status.Conditions {
		live[c.Type] = c
	}
	now := metav1.NewTime(r.cfg.Clock.Now())
	spotIncluded := false
	spotRefreshDue := false
	if r.spotObserved {
		if r.spotImminent {
			all = append(all, wantedCond{
				typ:     nodecond.SpotTerminationPending,
				status:  corev1.ConditionTrue,
				reason:  "SpotTerminationNotice",
				message: r.spotNote,
			})
			spotIncluded = true
			if r.spotCoordUntil.IsZero() || !now.Time.Before(r.spotCoordUntil) {
				spotRefreshDue = true
			}
		} else if cur, ok := live[nodecond.SpotTerminationPending]; ok && cur.Status == corev1.ConditionTrue {
			all = append(all, wantedCond{
				typ:     nodecond.SpotTerminationPending,
				status:  corev1.ConditionFalse,
				reason:  "NoSpotTerminationNotice",
				message: "no active spot/preemptible termination notice",
			})
			spotIncluded = true
		}
	}

	if r.cfg.HealthLeaseEnabled {
		r.syncHealthLease(ctx, node, all, live, now)
	}

	toSync := all
	var evictTypes []corev1.NodeConditionType
	if r.isSparseMode() {
		toSync = make([]wantedCond, 0, len(tierACoreConditions)+4)
		for _, w := range all {
			if tierACoreConditions[w.typ] || w.typ == nodecond.SpotTerminationPending {
				toSync = append(toSync, w)
				continue
			}
			if w.status == corev1.ConditionTrue {
				toSync = append(toSync, w)
				continue
			}
			cur, ok := live[w.typ]
			if !ok {
				continue
			}
			if cur.Status == corev1.ConditionTrue {
				// Transition True -> False: materialize False tombstone so LTT starts 24h TTL.
				toSync = append(toSync, w)
				continue
			}
			if cur.LastTransitionTime.IsZero() || now.Sub(cur.LastTransitionTime.Time) >= sparseTombstoneTTL {
				evictTypes = append(evictTypes, w.typ)
			}
		}
		toSync = append(toSync, buildNodeHealthDigest(all, now))
	} else if _, hasDigest := live[condNodeHealthDigest]; hasDigest {
		// Clean orphaned NodeHealthDigest when switching sparse -> full.
		evictTypes = append(evictTypes, condNodeHealthDigest)
	}

	// Zero-churn gate + Tier 0 delta heartbeat:
	// - Any Status/Reason change (or digest summary change) triggers a patch.
	// - Steady-state heartbeat refresh checks and patches ONLY WatchdogStale,
	//   active Status==True conditions (and NodeHealthDigest in sparse mode),
	//   avoiding re-patching healthy Status==False conditions every HeartbeatInterval.
	changed := false
	var changedList []string
	heartbeatDue := false
	patchConds := make([]any, 0, len(toSync)+len(evictTypes))
	for _, w := range toSync {
		cur, ok := live[w.typ]
		differs := !ok || cur.Status != w.status || cur.Reason != w.reason ||
			(w.isDigest && digestSummary(cur.Message) != digestSummary(w.message))
		if differs {
			changed = true
			changedList = append(changedList, fmt.Sprintf(
				"%s=%s(%s)", w.typ, w.status, w.reason))
		}
		hbEligible := w.typ == nodecond.WatchdogStale ||
			w.status == corev1.ConditionTrue ||
			w.isDigest
		hbDue := ok && hbEligible && now.Sub(cur.LastHeartbeatTime.Time) >= r.cfg.HeartbeatInterval
		if hbDue {
			heartbeatDue = true
		}
		spotDue := w.typ == nodecond.SpotTerminationPending && spotRefreshDue
		if !differs && !hbDue && !spotDue {
			continue
		}
		ltt := now
		// Transition time moves only on a status flip; a reason-only
		// change keeps the original transition timestamp (the NPD and
		// kubelet convention).
		if ok && cur.Status == w.status {
			ltt = cur.LastTransitionTime
		}
		patchConds = append(patchConds, corev1.NodeCondition{
			Type:               w.typ,
			Status:             w.status,
			Reason:             w.reason,
			Message:            w.message,
			LastHeartbeatTime:  now,
			LastTransitionTime: ltt,
		})
	}
	for _, typ := range evictTypes {
		patchConds = append(patchConds, map[string]any{
			"$patch": "delete",
			"type":   string(typ),
		})
	}
	if !changed && !heartbeatDue && !spotRefreshDue && len(evictTypes) == 0 {
		if rebootPending {
			r.state.ClearRebootPending()
			r.rebootCleared = true
		}
		return nil
	}

	// conditions carry patchStrategy=merge patchMergeKey=type — a
	// strategic merge patch updates/deletes only our entries and leaves
	// kubelet-owned conditions (Ready, *Pressure, ...) untouched.
	payload, err := json.Marshal(map[string]any{
		"status": map[string]any{"conditions": patchConds},
	})
	if err != nil {
		return fmt.Errorf("marshal status patch: %w", err)
	}
	if _, err := r.cfg.Client.CoreV1().Nodes().Patch(ctx, r.cfg.NodeName,
		types.StrategicMergePatchType, payload, metav1.PatchOptions{}, "status"); err != nil {
		if spotIncluded {
			logger().Warn("nodereporter: spot termination status condition patch failed",
				"node", r.cfg.NodeName, "error", err)
		}
		return fmt.Errorf("patch node %s status: %w", r.cfg.NodeName, err)
	}
	if spotIncluded && r.spotImminent {
		r.spotCoordUntil = now.Time.Add(spotMaintenanceRefresh)
	}
	if len(changedList) > 0 || len(evictTypes) > 0 {
		logger().Info("nodereporter: node conditions updated",
			"node", r.cfg.NodeName, "changed", changedList, "evicted", evictTypes)
	} else {
		// Routine heartbeat refresh — Debug, or the periodic
		// re-patch would read as real churn in the logs.
		logger().Debug("nodereporter: node condition heartbeats refreshed",
			"node", r.cfg.NodeName)
	}
	if rebootPending {
		r.state.ClearRebootPending()
		r.rebootCleared = true
	}
	return nil
}

// evalConditions reads the latch files once and computes the wanted
// state of all watchdog conditions.
func (r *Reporter) evalConditions() []condEval {
	// One ReadDir of the state dir answers "which latches exist" for
	// every conditionDef at once — the per-key os.ReadFile probes
	// used to cost ~2 syscalls per absent latch (54+ defs × alts)
	// every cycle. Present latches still get their content read;
	// a latch created mid-cycle is picked up next cycle (the
	// reporter's patch cadence already quantizes condition flips).
	present := r.latchIndex()
	out := make([]condEval, 0, len(conditionDefs))
	for _, d := range conditionDefs {
		res := condEval{def: d, status: corev1.ConditionFalse,
			reason: d.defaultReason, message: d.defaultMessage}
		if d.stateKey == "" {
			if stale, age := r.watchdogStale(); stale {
				res.status = corev1.ConditionTrue
				res.reason = d.problemReason
				// Ported from check-watchdog-fresh.sh's echo — NHC/SNR
				// and runbooks historically matched on that string.
				res.message = fmt.Sprintf(
					"node-watchdog missed heartbeat %ds (timer dead or run failed)", age)
			}
		} else if key, since, ok := r.firstLatchIdx(present, d.stateKey, d.altStateKeys); ok {
			res.status = corev1.ConditionTrue
			res.reason = d.problemReason
			// check-watchdog-state.sh echo verbatim.
			res.message = fmt.Sprintf("watchdog state %s active since %s", key, since)
			if meta := r.latchMeta(key); meta != "" {
				res.message += " (" + meta + ")"
			}
		}
		out = append(out, res)
	}
	return out
}

// latchIndex snapshots which state-<key> latch files exist — one
// os.ReadDir per evalConditions pass. Keys are the bare latch names
// (the "state-" prefix stripped); "installed"/"last-run" and every
// non-latch file are excluded.
func (r *Reporter) latchIndex() map[string]bool {
	out := make(map[string]bool)
	entries, err := os.ReadDir(r.cfg.WatchdogStateDir)
	if err != nil {
		// nil, not the empty map: an unreadable state dir is "no
		// snapshot", not "nothing active" — firstLatchIdx falls back
		// to per-key probes, so a transient ReadDir failure cannot
		// clear an active NodeCondition.
		return nil
	}
	for _, e := range entries {
		n := e.Name()
		if strings.HasPrefix(n, latchdefs.LatchFilePrefix) {
			out[strings.TrimPrefix(n, latchdefs.LatchFilePrefix)] = true
		}
	}
	if r.state != nil {
		for _, k := range r.state.RAMLatches() {
			out[k] = true
		}
	}
	return out
}

// firstLatchIdx probes the given latch keys in order and reports the
// first present one's key + content — multi-latch conditions name
// their fallback keys in altStateKeys (primary wins on the message).
// A non-nil snapshot answers absent keys with a map lookup instead
// of an os.ReadFile; nil (no ReadDir answer) probes every key, the
// pre-batch behavior the unit tests exercise.
func (r *Reporter) firstLatchIdx(present map[string]bool,
	primary string, alts []string) (key, since string, ok bool) {
	probe := func(k string) (string, string, bool) {
		if k == "" {
			return "", "", false
		}
		if present != nil && !present[k] {
			return "", "", false
		}
		if s, found := r.stateFileSince(k); found {
			return k, s, true
		}
		return "", "", false
	}
	if k, s, found := probe(primary); found {
		return k, s, true
	}
	for _, k := range alts {
		if key, since, found := probe(k); found {
			return key, since, true
		}
	}
	return "", "", false
}

func (r *Reporter) latchMeta(key string) string {
	if key == "" {
		return ""
	}
	if r.state != nil {
		return r.state.LatchMeta(key)
	}
	if r.cfg.WatchdogStateDir == "" {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(r.cfg.WatchdogStateDir, "latch-meta-"+key))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.ToValidUTF8(string(data), ""))
}

func (r *Reporter) latchPath(key string) string {
	if r.state != nil {
		return r.state.Path(key)
	}
	return filepath.Join(r.cfg.WatchdogStateDir, latchdefs.LatchFilePrefix+key)
}

// stateFileSince reports whether state-<key> exists, and its content
// (the epoch state_enter wrote; "unknown" when empty/unreadable —
// check-watchdog-state.sh's `|| echo unknown` fallback). When the file
// is missing on disk (ENOSPC/EROFS ramEpochs fallback), consults the
// shared stateStore.
func shouldFallbackToRAMState(err error) bool {
	return errors.Is(err, os.ErrNotExist) ||
		errors.Is(err, syscall.ENOTDIR) ||
		errors.Is(err, os.ErrPermission) ||
		errors.Is(err, syscall.EIO)
}

func (r *Reporter) stateFileSince(key string) (string, bool) {
	p := r.latchPath(key)
	data, err := os.ReadFile(p)
	if err == nil {
		if s := strings.TrimSpace(strings.ToValidUTF8(string(data), "")); s != "" {
			return s, true
		}
		return "unknown", true
	}
	if shouldFallbackToRAMState(err) && r.state != nil && r.state.Exists(key) {
		if ep := r.state.Epoch(p); ep > 0 {
			return strconv.FormatInt(ep, 10), true
		}
		return "unknown", true
	}
	return "", false
}

// watchdogStale is check-watchdog-fresh.sh ported: no `installed`
// marker → not stale (node without the watchdog must never
// false-positive). Baseline timestamp is last-run's content, falling
// back to installed's, then 0; non-numeric content parses to 0 —
// same as the shell's arithmetic treating garbage as 0. age >
// threshold → stale.
func (r *Reporter) watchdogStale() (bool, int64) {
	installedPath := filepath.Join(r.cfg.WatchdogStateDir, "installed")
	if _, err := os.Stat(installedPath); err != nil {
		return false, 0
	}
	ts := int64(0)
	if data, err := os.ReadFile(filepath.Join(r.cfg.WatchdogStateDir, "last-run")); err == nil {
		ts = parseEpoch(data)
	} else if data, err := os.ReadFile(installedPath); err == nil {
		ts = parseEpoch(data)
	}
	age := r.cfg.Clock.Now().Unix() - ts
	if age < 0 {
		age = 0 // clock skew / future timestamp → fresh
	}
	return age > int64(r.cfg.StaleThreshold.Seconds()), age
}

// parseEpoch parses a watchdog epoch file; garbage → 0 (shell parity:
// non-numeric content collapses to 0 inside $((...))).
func parseEpoch(b []byte) int64 {
	v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0
	}
	return v
}
