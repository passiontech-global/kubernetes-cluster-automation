// cnpg_health.go — the cnpg-health sub-check of the
// postgres-wal-archive-guard check: the CloudNativePG cluster
// liveness guard (stuck failover phase, ready<instances shortfall,
// disabled continuous archiving) folded into the WAL guard's CNPG CR
// scan. Pure move out of postgres_wal_archive_guard.go — see that
// file for the check, its knobs and the WAL signatures.
package postgres

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

// ---------------------------------------------------------------------------
// cnpg-health — CloudNativePG cluster health.
// ---------------------------------------------------------------------------

// cnpgStuckPhases are the CloudNativePG status.phase values that mark
// a failover/restart which never lands — normalized (lower-cased,
// spaces stripped) so the CRD's spaced spellings ("Failing over",
// "Waiting for the instances to become active") and the CamelCase
// enum names the cnpg-health incident cites ("FailingOver",
// "WaitingForInstancesToBecomeActive") all match.
var cnpgStuckPhases = map[string]bool{
	"failingover":                          true,
	"waitingforinstancestobecomeactive":    true,
	"waitingfortheinstancestobecomeactive": true,
}

// cnpgPhaseKey normalizes a status.phase for the stuck-phase lookup —
// spaces removed, lower-cased.
func cnpgPhaseKey(phase string) string {
	return strings.ToLower(strings.ReplaceAll(phase, " ", ""))
}

// checkCNPGClusterHealth is the cnpg-health CloudNativePG guard folded
// into this check's CNPG CR scan — the WAL signatures above watch the
// archiver, these three watch the cluster's failover/quorum liveness
// the archiver sits on top of:
//
//   - stuck_phase: status.phase held Failing over / Waiting for the
//     instances to become active past CNPGUnhealthyMinAge — a
//     failover that never lands. status.phaseTimestamp is the honest
//     clock when the operator stamps one; the first-seen ledger is
//     the fallback when it doesn't (and NEVER mixed with a parseable
//     timestamp — trusting the operator's own transition time beats
//     an in-RAM observation that can be older than the transition).
//   - under_replicated: status.readyInstances short of
//     status.instances past the same window — one member down still
//     serves, a second failure loses the write quorum.
//   - archiving_disabled: the ContinuousArchiving condition False —
//     PITR silently dead while scheduled snapshots keep "succeeding".
//   - primary_mismatch (cnpg-cluster-health): with status.instances > 0, an
//     empty status.currentPrimary (no elected primary) or a
//     current/target disagreement — a switchover that never lands
//     or a split-brain the operator is still reconciling.
//   - fenced_instances (cnpg-cluster-health): the cnpg.io/fencedInstances
//     annotation non-empty — instances the operator fenced after
//     losing contact. Detection persists minAge via the
//     first-seen ledger; the heal half below auto-unfences an
//     instance whose pod verifiably sits on a healthy node.
//
// Detection-only like the rest of the file — the
// node_automation_cnpg_cluster_unhealthy gauge is the alert contract;
// the ONLY write is the fenced-instance annotation unfence below,
// gated on the shared heal preamble.
func (p *postgresWALArchiveGuardCheck) checkCNPGClusterHealth(
	ctx context.Context, sc *probefw.SweepContext,
	clusters []*unstructured.Unstructured, cnpgForbidden bool) {
	log, rep, now := sc.Log, &sc.Report, sc.Now

	minAge := p.cnpgUnhealthyMinAge
	if minAge <= 0 {
		minAge = cnpgUnhealthyDefaultMinAge
	}
	var cnpgRep, postureRep probefw.SweepReport
	if cnpgForbidden {
		var barmanRep probefw.SweepReport
		cnpgRep.CarryLedgerTo(&p.emittedCNPG, "cnpg clusters list forbidden (403)", rep, nil)
		postureRep.CarryLedgerTo(&p.emittedCNPGPosture, "cnpg clusters list forbidden (403)", rep, nil)
		barmanRep.CarryLedgerTo(&p.emittedCNPGBarman, "cnpg clusters list forbidden (403)", rep, nil)
		cnpgRep.Close(&p.emittedCNPG, cnpgClusterUnhealthyGauge.DeleteLabelValues)
		postureRep.Close(&p.emittedCNPGPosture, cnpgMaxSlotWALKeepSizePostureGauge.DeleteLabelValues)
		barmanRep.Close(&p.emittedCNPGBarman, metrics.CNPGBarmanPluginIssue.DeleteLabelValues)
		return
	}
	live := map[string]bool{} // first-seen keys still holding this sweep
	emit := func(cr *unstructured.Unstructured, reason, detail string) {
		ns, name := cr.GetNamespace(), cr.GetName()
		cnpgRep.Flag(cnpgClusterUnhealthyGauge, ns+"/"+name+"/"+reason,
			[]string{ns, name, reason})
		rep.Find(detail)
	}

	for _, cr := range clusters {
		ns, name := cr.GetNamespace(), cr.GetName()
		key := ns + "/" + name

		// (1) wedged failover/restart phase.
		phase, _ := k8smeta.NestedString(cr.Object, "status", "phase")
		if cnpgStuckPhases[cnpgPhaseKey(phase)] {
			lk := "phase/" + key
			live[lk] = true
			persisted := false
			if ts, ok := k8smeta.NestedString(
				cr.Object, "status", "phaseTimestamp"); ok {
				if t, err := time.Parse(time.RFC3339, ts); err == nil {
					persisted = now.Sub(t) >= minAge
				} else {
					persisted = probefw.Persisted(
						&p.cnpgSeen, lk, now, minAge, log)
				}
			} else {
				persisted = probefw.Persisted(
					&p.cnpgSeen, lk, now, minAge, log)
			}
			if persisted {
				emit(cr, "stuck_phase", fmt.Sprintf(
					"%s/%s cnpg phase %q held >=%s",
					ns, name, phase, minAge))
			}
		}

		// (2) ready instances short of the declared count.
		instances, iok := k8smeta.NestedNumber(cr.Object, "status", "instances")
		ready, rok := k8smeta.NestedNumber(cr.Object, "status", "readyInstances")
		if iok && rok && ready < instances {
			lk := "replicas/" + key
			live[lk] = true
			if probefw.Persisted(&p.cnpgSeen, lk, now, minAge, log) {
				emit(cr, "under_replicated", fmt.Sprintf(
					"%s/%s cnpg ready %d/%d held >=%s",
					ns, name, ready, instances, minAge))
			}
		}

		// (3) continuous archiving switched off — PITR dead while
		// scheduled snapshots keep looking green.
		if c, ok := k8smeta.ConditionOf(cr.Object, "ContinuousArchiving"); ok &&
			c.Status == "False" {
			// Same minAge gate as the sibling branches: the
			// condition can flap during a backup-window restart, and
			// an unpersisted emit pins a stale gauge forever.
			lk := "arch/" + key
			live[lk] = true
			if probefw.Persisted(&p.cnpgSeen, lk, now, minAge, log) {
				emit(cr, "archiving_disabled", fmt.Sprintf(
					"%s/%s cnpg ContinuousArchiving=False held >=%s",
					ns, name, minAge))
			}
		}

		// (4) cnpg-cluster-health primary_mismatch: with instances declared, an
		// empty currentPrimary (no elected primary — read-only or
		// stuck init) or a current/target disagreement (a switchover
		// that never lands, split-brain still reconciling) held past
		// the window. A zero-instance cluster is still bootstrapping
		// — exempt.
		curPrimary, _ := k8smeta.NestedString(cr.Object, "status", "currentPrimary")
		tgtPrimary, _ := k8smeta.NestedString(cr.Object, "status", "targetPrimary")
		primaryBad := iok && instances > 0 &&
			(curPrimary == "" ||
				(tgtPrimary != "" && curPrimary != tgtPrimary))
		if primaryBad {
			lk := "primary/" + key
			live[lk] = true
			if probefw.Persisted(&p.cnpgSeen, lk, now, minAge, log) {
				emit(cr, "primary_mismatch", fmt.Sprintf(
					"%s/%s cnpg currentPrimary=%q targetPrimary=%q held >=%s",
					ns, name, curPrimary, tgtPrimary, minAge))
			}
		}
	}

	// (5) cnpg-cluster-health fenced_instances: detect + safe auto-unfence. The
	// pod/node census is fetched lazily — only when at least one
	// cluster carries the annotation.
	p.checkCNPGFencedInstances(ctx, log, clusters, now, minAge,
		emit, live)

	// (6) standby-only CNPG LocalPV reseed: deletes stranded standby
	// PVC+Pod on confirmed-dead nodes when quorum + fresh backup hold.
	p.checkCNPGStandbyReseed(ctx, log, clusters, now)

	// (7) max_slot_wal_keep_size posture audit (observe-only, ON).
	p.checkCNPGMaxSlotWALKeepSizePosture(ctx, sc, &postureRep, clusters)

	// (8) W20-1 CNPG-I plugin-barman-cloud, ObjectStore, mTLS & sync standby guard (observe-only).
	p.checkCNPGBarmanPluginAndSyncStandby(ctx, sc, clusters)

	// Resolved signatures re-arm: a phase that lands or a count that
	// catches up drops its first-seen entry so a later flap measures
	// a fresh window, and the emitted ledger prunes the series.
	p.cnpgSeen.Prune(func(k string) bool { return live[k] })
	cnpgRep.Close(&p.emittedCNPG, cnpgClusterUnhealthyGauge.DeleteLabelValues)
	postureRep.Close(&p.emittedCNPGPosture, cnpgMaxSlotWALKeepSizePostureGauge.DeleteLabelValues)
}

func (p *postgresWALArchiveGuardCheck) checkCNPGMaxSlotWALKeepSizePosture(
	ctx context.Context,
	sc *probefw.SweepContext,
	postureRep *probefw.SweepReport,
	clusters []*unstructured.Unstructured,
) {
	rep, now := &sc.Report, sc.Now
	for _, cr := range clusters {
		if cr == nil || cr.GetDeletionTimestamp() != nil {
			continue
		}
		reason, bad := cnpgMaxSlotWALKeepSizeIssue(cr)
		if !bad {
			continue
		}
		ns, name := cr.GetNamespace(), cr.GetName()
		key := ns + "/" + name + "/" + reason
		detail := fmt.Sprintf("%s/%s cnpg spec.postgresql.parameters.max_slot_wal_keep_size %s (unbounded replication-slot WAL retention risk)",
			ns, name, reason)
		postureRep.Flag(cnpgMaxSlotWALKeepSizePostureGauge, key, []string{ns, name, reason})
		rep.Find(detail)
		if sc.Events != nil {
			sc.Events.Emit(ctx,
				probefw.SelfHealKey(CheckNamePostgresWALArchiveGuard, "max-slot-wal/"+ns+"/"+name),
				k8sevents.WarningEvent{
					Name:      k8sevents.TruncatedEventName("cnpg-slot-wal-"+name, key, now),
					Namespace: ns,
					Reason:    "CNPGMaxSlotWALKeepSizeRisk",
					Note:      detail,
					Regarding: corev1.ObjectReference{
						APIVersion: "postgresql.cnpg.io/v1",
						Kind:       "Cluster",
						Namespace:  ns,
						Name:       name,
						UID:        cr.GetUID(),
					},
				})
		}
	}
}

func cnpgMaxSlotWALKeepSizeIssue(cr *unstructured.Unstructured) (string, bool) {
	params, ok, _ := unstructured.NestedMap(cr.Object, "spec", "postgresql", "parameters")
	if !ok {
		return "missing", true
	}
	raw, exists := params["max_slot_wal_keep_size"]
	if !exists || raw == nil {
		return "missing", true
	}
	switch v := raw.(type) {
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return "missing", true
		}
		if strings.HasPrefix(trimmed, "-") {
			return "unbounded", true
		}
	case int:
		if v < 0 {
			return "unbounded", true
		}
	case int64:
		if v < 0 {
			return "unbounded", true
		}
	case float64:
		if v < 0 {
			return "unbounded", true
		}
	}
	return "", false
}

// ---------------------------------------------------------------------------
// cnpg fenced_instances — detect + safe auto-unfence (cnpg-cluster-health)
// ---------------------------------------------------------------------------

// cnpgFencedInstancesAnno is the CNPG operator's fenced-instance
// list — JSON-encoded string slice of instance names (e.g.
// ["pg-1"], ["*"], []) the operator wrote after losing contact
// with them ("*" fences the whole cluster).
const cnpgFencedInstancesAnno = "cnpg.io/fencedInstances"

// cnpgUnfenceCooldown bounds auto-unfence churn per cluster+instance
// — an unfenced instance that re-fences immediately must not flap
// the annotation every sweep.
const cnpgUnfenceCooldown = 30 * time.Minute

// checkCNPGFencedInstances detects the fenced_instances signature
// (annotation non-empty past minAge) and runs the safe auto-unfence:
// an instance whose pod verifiably sits on a Ready, schedulable node
// carrying NO remediation/out-of-service taint is a fence the
// operator never needed — the instance is alive and reachable, the
// fence is stale. Removing it from the annotation lets the instance
// rejoin; "*" (whole-cluster fence) is never auto-cleared.
func (p *postgresWALArchiveGuardCheck) checkCNPGFencedInstances(
	ctx context.Context, log logr.Logger,
	clusters []*unstructured.Unstructured, now time.Time,
	minAge time.Duration,
	emit func(cr *unstructured.Unstructured, reason, detail string),
	live map[string]bool) {

	// Cheap pass first: any cluster carrying the annotation at all?
	var fenced []*unstructured.Unstructured
	for _, cr := range clusters {
		if instances := cnpgFencedInstanceList(ctx, cr); len(instances) > 0 {
			fenced = append(fenced, cr)
		}
	}
	if len(fenced) == 0 {
		// No fences anywhere — every first-seen entry is stale;
		// clear the ledger so a later re-fence measures fresh.
		p.cnpgFenceSeen.Prune(func(string) bool { return false })
		return
	}

	// The pod/node census is fetched once per sweep and only when a
	// fence exists — unfence needs it, detection does not.
	pods, err := p.AllPods(ctx)
	if err != nil {
		log.Info("cnpg fenced_instances: pod census failed — detection only",
			"error", err)
		pods = nil
	}
	nodes, err := p.AllNodes(ctx)
	if err != nil {
		log.Info("cnpg fenced_instances: node census failed — detection only",
			"error", err)
		nodes = nil
	}
	nodeByName := map[string]*corev1.Node{}
	for i := range nodes {
		nodeByName[nodes[i].Name] = &nodes[i]
	}
	podsByNS := map[string][]*corev1.Pod{}
	for i := range pods {
		p := &pods[i]
		podsByNS[p.Namespace] = append(podsByNS[p.Namespace], p)
	}

	// canUnfence requires the dynamic client — without it the patch
	// half cannot run; detection above is unaffected.
	canUnfence := p.Dyn != nil

	// fenceLive tracks every "fence/ns/name/inst" key still present
	// in an annotation this sweep — the ledger prune below drops
	// entries whose instance left the list (unfenced, annotation
	// cleared) so a re-fence measures a fresh window.
	fenceLive := map[string]bool{}

	for _, cr := range fenced {
		ns, name := cr.GetNamespace(), cr.GetName()
		instances := cnpgFencedInstanceList(ctx, cr)

		// Detection: the signature is the annotation itself —
		// persist minAge like the other reason keys.
		lk := "fenced/" + ns + "/" + name
		live[lk] = true
		if probefw.Persisted(&p.cnpgSeen, lk, now, minAge, log) {
			emit(cr, "fenced_instances", fmt.Sprintf(
				"%s/%s cnpg fencedInstances=%s held >=%s",
				ns, name, strings.Join(instances, ","), minAge))
		}

		// Auto-unfence, per named instance ("*" is excluded inside
		// the loop). The fence must itself have persisted minAge —
		// a fence the operator stamped seconds ago may be a live
		// failover, not a stale mark. removed tracks every instance
		// already unfenced THIS sweep so a second patch cannot
		// resurrect the first removal.
		removed := map[string]bool{}
		// curRV is the resourceVersion the NEXT unfence patch
		// preconditions on — threaded as a LOCAL, never written
		// back onto cr: the clusters slice is the sweep snapshot's
		// memoized census and mutating its objects in place is the
		// data race VerifySweepSnapshotUnmutated exists to kill.
		curRV := cr.GetResourceVersion()
		// Primary-safety: never auto-unfence the instance CNPG
		// believes is (or is becoming) the primary — stripping its
		// fence mid-failover removes the protection the operator
		// just wrote. currentPrimary==targetPrimary==inst means the
		// fence guards the LIVE primary; a current/target
		// disagreement means a failover is in flight and every
		// fence is protective until it lands.
		curPrimary, _ := k8smeta.NestedString(cr.Object, "status", "currentPrimary")
		tgtPrimary, _ := k8smeta.NestedString(cr.Object, "status", "targetPrimary")
		// targetPrimary is only populated while a switchover/
		// failover is targeted — an empty target is "no operation
		// planned", NOT a disagreement (blocking on it would
		// disable unfence on every steady-state cluster).
		failoverInFlight := tgtPrimary != "" && curPrimary != tgtPrimary
		if slices.Contains(instances, "*") {
			continue
		}
		for _, inst := range instances {
			if inst == "*" {
				continue
			}
			fk := "fence/" + ns + "/" + name + "/" + inst
			// Safety gates FIRST: the 15m first-seen window must
			// only mature while this instance is a legitimate
			// unfence candidate. Starting it on a fenced pod that
			// is mid-failover, or whose node is broken, would let
			// a single Ready flicker unfence it with zero settle
			// time.
			if inst == curPrimary || inst == tgtPrimary || failoverInFlight ||
				!canUnfence ||
				!cnpgInstanceOnHealthyNode(ctx, podsByNS[ns], nodeByName, name, inst) {
				continue
			}
			// Keep the ledger key alive ONLY for instances whose
			// window is legitimately maturing. The prune below
			// drops keys that went unsafe — a node that drops
			// NotReady, or a failover that starts mid-window,
			// resets the counter instead of banking elapsed time
			// that a later single healthy sweep could spend.
			fenceLive[fk] = true
			if !probefw.Persisted(&p.cnpgFenceSeen, fk, now, minAge, log) {
				continue
			}
			key := probefw.SelfHealKey(
				CheckNamePostgresWALArchiveGuard, "cnpg-unfence/"+fk)
			proceed, unverifiable := p.HealAllowed(ctx, log, heal.GateOpts{Heals: &p.Heals, Key: key, Cooldown: cnpgUnfenceCooldown, Now: now})
			if unverifiable {
				p.IncError(ctx)
				continue
			}
			if !proceed {
				continue
			}
			var nextRV string
			executed, err := p.unfenceCNPGInstance(ctx, cr, curRV, inst,
				instances, removed, now, &nextRV)
			if err != nil {
				if apierrors.IsForbidden(err) {
					log.Info("SKIP: cnpg unfence patch forbidden (403)",
						"cluster", ns+"/"+name, "instance", inst, "error", err)
					break
				}
				if apierrors.IsConflict(err) || apierrors.IsNotFound(err) {
					log.Info("SKIP: cnpg unfence raced (cluster changed or gone)",
						"cluster", ns+"/"+name, "instance", inst, "error", err)
					break
				}
				p.IncError(ctx)
				log.Error(err, "cnpg unfence patch failed",
					"cluster", ns+"/"+name, "instance", inst)
				continue
			}
			if !executed {
				continue
			}
			if nextRV != "" {
				curRV = nextRV
			}
			removed[inst] = true
			p.Heals.Stamp(key, now)
			p.InvalidateUnstructuredGVR(ctx, k8smeta.GVRCNPGCluster)
			log.Info("ACTION: cnpg unfence — instance pod verified on healthy node",
				"cluster", ns+"/"+name, "instance", inst)
		}
	}
	p.cnpgFenceSeen.Prune(func(k string) bool { return fenceLive[k] })
}

// cnpgFencedInstanceList parses the CNPG JSON-encoded fencedInstances
// annotation into instance names — empty list when absent, blank,
// "[]", or malformed. Reads through EffectiveAnno so a fence/unfence
// patch recorded on the sweep overlay earlier this sweep is visible to
// later checks.
func cnpgFencedInstanceList(ctx context.Context, cr *unstructured.Unstructured) []string {
	raw := strings.TrimSpace(kube.EffectiveAnno(ctx, cr, cnpgFencedInstancesAnno))
	if raw == "" {
		return nil
	}
	var parsed []string
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return nil
	}
	var out []string
	for _, s := range parsed {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// cnpgInstanceOnHealthyNode reports whether the fenced instance's
// pod is Running (not terminating or already reaped by a sibling heal
// this sweep, and with no explicitly non-running container status), on
// a node that is Ready, schedulable and free of every
// remediation/out-of-service taint — the evidence that the fence is
// stale rather than protective. PodReadyCond is deliberately NOT
// required because fencing stops postmaster (keeping Ready=False until
// unfenced). A missing pod or node census, a non-Running pod, or an
// unverifiable node all read false (fail closed).
func cnpgInstanceOnHealthyNode(ctx context.Context, nsPods []*corev1.Pod,
	nodeByName map[string]*corev1.Node, cluster, inst string) bool {

	var pod *corev1.Pod
	for _, p := range nsPods {
		// The unfence evidence must come from a pod that verifiably
		// belongs to THIS cluster — a bare name match would let an
		// unrelated same-named pod in the namespace prove a fenced
		// instance "healthy" and strip a fence the operator set for
		// cause (the fenced set must be preserved, not evicted on
		// ambiguous attribution).
		if p.Labels["cnpg.io/cluster"] != cluster {
			continue
		}
		// CNPG stamps cnpg.io/instanceName on instance pods; the
		// pod name also equals the instance name in the standard
		// <cluster>-<ordinal> layout — either match counts.
		if p.Labels["cnpg.io/instanceName"] == inst || p.Name == inst {
			pod = p
			break
		}
	}
	if pod == nil || pod.Spec.NodeName == "" ||
		pod.Status.Phase != corev1.PodRunning ||
		pod.DeletionTimestamp != nil || kube.IsPodDeleted(ctx, pod.UID) {
		return false
	}
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.State.Running == nil {
			return false
		}
	}
	node := nodeByName[pod.Spec.NodeName]
	if node == nil || node.Spec.Unschedulable {
		return false
	}
	ready := false
	for _, c := range node.Status.Conditions {
		if c.Type == corev1.NodeReady && c.Status == corev1.ConditionTrue {
			ready = true
		}
	}
	if !ready {
		return false
	}
	return !kube.HasRemediationOrOutOfServiceTaint(node)
}

// unfenceCNPGInstance removes `inst` (plus every entry in `removed`
// already unfenced this sweep) from the cluster's fencedInstances
// annotation via a merge patch — the remaining list (or key
// deletion when empty) is computed from the SAME parse the detection
// used so a second unfence in one sweep cannot resurrect the first
// removal, and concurrent annotation drift cannot resurrect a
// just-cleared instance either. The patch pins curRV — the resource
// version threaded through the caller — so a fence the CNPG operator
// added between List and Patch turns this into a conflict — skipped
// this cycle, the operator's protective write survives — instead of
// being silently dropped by the merge. nextRV receives the patched
// object's fresh resourceVersion for the caller's NEXT patch in the
// same sweep: the pinned RV is stale the moment the apiserver bumps
// it, and threading it as a local keeps the sweep snapshot's shared
// census object untouched (an in-place SetResourceVersion here was
// the data race VerifySweepSnapshotUnmutated catches). Returns the
// patch error; the caller stamps the cooldown only on success.
func (p *postgresWALArchiveGuardCheck) unfenceCNPGInstance(
	ctx context.Context, cr *unstructured.Unstructured, curRV, inst string,
	all []string, removed map[string]bool, now time.Time, nextRV *string) (bool, error) {

	var next []string
	for _, s := range all {
		if s == inst || removed[s] {
			continue
		}
		next = append(next, s)
	}
	patch := map[string]any{
		"metadata": map[string]any{
			"resourceVersion": curRV,
			"annotations": map[string]any{
				cnpgFencedInstancesAnno: nil,
			},
		},
	}
	if len(next) > 0 {
		enc, err := json.Marshal(next)
		if err != nil {
			p.RefundGrant(ctx, now)
			return false, err
		}
		patch["metadata"].(map[string]any)["annotations"].(map[string]any)[cnpgFencedInstancesAnno] = string(enc)
	}
	data, err := json.Marshal(patch)
	if err != nil {
		p.RefundGrant(ctx, now)
		return false, err
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNamePostgresWALArchiveGuard)
	var patched *unstructured.Unstructured
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            p.CS,
		Obj:           cr,
		Action:        "cnpg-unfence-instance",
		Now:           now,
		BudgetGranted: true,
		Policy:        p.Policy,
	}, func(pctx context.Context) error {
		var perr error
		patched, perr = p.Dyn.Resource(k8smeta.GVRCNPGCluster).
			Namespace(cr.GetNamespace()).Patch(
			pctx, cr.GetName(), types.MergePatchType, data,
			metav1.PatchOptions{})
		return perr
	})
	if err != nil {
		return false, err
	}
	if !executed {
		return false, nil
	}
	kube.RecordAnnoPatch(ctx, cr, data)
	// Hand the fresh RV back OUT — never onto cr itself (the census
	// object is shared read-only state for the rest of the sweep).
	if patched != nil {
		*nextRV = patched.GetResourceVersion()
	}
	return true, nil
}
