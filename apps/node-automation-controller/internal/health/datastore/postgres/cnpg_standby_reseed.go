// cnpg_standby_reseed.go — standby-only CloudNativePG LocalPV reseed
// inside postgres-wal-archive-guard (cnpg-health).
//
// When a CNPG standby pod is stuck Pending >= 30m because its bound
// LocalPV is nodeAffinity-pinned to a confirmed-dead node (missing_node
// or out_of_service), CNPG can reseed the standby from Barman/WAL ONLY
// if the standby's PVC and Pod are deleted. Because deleting a Postgres
// PVC destroys local data, every gate here fails closed:
//   - status.instances >= 2 and status.readyInstances >= 1
//   - status.currentPrimary != "" and currentPrimary == targetPrimary
//     (no failover/switchover in flight)
//   - target pod is strictly a standby (pod != currentPrimary,
//     instanceName != currentPrimary, instanceRole != primary)
//   - ContinuousArchiving=True on the Cluster OR a completed CNPG
//     Backup within 2h
//   - standby pod Pending >= 30m bound to PVC(s) pinned solely to
//     confirmed-dead nodes (missing_node or out_of_service) with no
//     other non-terminal pod mounting the PVC
//   - !MaintenanceActive + heal budget + 2h persisted cooldown
//     (passiontech.dev/last-cnpg-reseed on the CNPG Cluster)
//   - live Get confirmation of both Cluster and Pod before any delete
//   - UIDDeleteOptions on both PVC(s) and Pod, honoring dry-run and
//     passiontech.dev/self-heal annotations
package postgres

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	cnpgStandbyReseedPendingMinAge = 30 * time.Minute
	cnpgStandbyReseedBackupMaxAge  = 2 * time.Hour
	cnpgStandbyReseedCooldown      = 2 * time.Hour
)

var cnpgStandbyReseedsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
	Name: "node_automation_cnpg_standby_reseeds_total",
	Help: "Standby-only CloudNativePG LocalPV PVC+Pod reseeds triggered after dead-node stranding.",
}, []string{"namespace", "cluster"})

func init() {
	ctrlmetrics.Registry.MustRegister(cnpgStandbyReseedsTotal)
}

type cnpgReseedCandidate struct {
	cr       *unstructured.Unstructured
	pod      *corev1.Pod
	pvcs     []*corev1.PersistentVolumeClaim
	deadNode string
	reason   string
}

func (p *postgresWALArchiveGuardCheck) checkCNPGStandbyReseed(
	ctx context.Context, log logr.Logger,
	clusters []*unstructured.Unstructured, now time.Time) {

	if !p.cnpgStandbyReseedEnabled || p.Dyn == nil || len(clusters) == 0 {
		return
	}

	// Cheap first pass: only clusters with >=2 instances, >=1 ready, and
	// a settled primary (currentPrimary != "" && currentPrimary == targetPrimary).
	var eligible []*unstructured.Unstructured
	eligibleByKey := map[string]*unstructured.Unstructured{}
	for _, cr := range clusters {
		if !cnpgClusterReseedEligible(cr) {
			continue
		}
		eligible = append(eligible, cr)
		eligibleByKey[cr.GetNamespace()+"/"+cr.GetName()] = cr
	}
	if len(eligible) == 0 {
		return
	}

	pods, err := p.AllPods(ctx)
	if err != nil {
		metrics.IncError(p.Name)
		log.Info("WARN: cnpg standby reseed: pod census failed — skipped (fail closed)", "error", err)
		return
	}

	// Second cheap gate: any Pending >= 30m non-primary pod belonging to
	// an eligible cluster? Avoids reading PVCs/PVs/Nodes/Backups on
	// healthy sweeps.
	hasPendingStandby := false
	for i := range pods {
		pod := &pods[i]
		cluster := cnpgPodCluster(pod)
		if cluster == "" {
			continue
		}
		cr := eligibleByKey[pod.Namespace+"/"+cluster]
		if cr == nil {
			continue
		}
		curPrimary, _ := kube.NestedString(cr.Object, "status", "currentPrimary")
		if cnpgPodIsPendingStandby(ctx, pod, curPrimary, now) {
			hasPendingStandby = true
			break
		}
	}
	if !hasPendingStandby {
		return
	}

	nodes, err := p.AllNodes(ctx)
	if err != nil {
		metrics.IncError(p.Name)
		log.Info("WARN: cnpg standby reseed: node census failed — skipped (fail closed)", "error", err)
		return
	}
	nodesByName := make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		nodesByName[nodes[i].Name] = &nodes[i]
	}

	pvcs, err := p.AllPVCs(ctx)
	if err != nil {
		metrics.IncError(p.Name)
		log.Info("WARN: cnpg standby reseed: pvc census failed — skipped (fail closed)", "error", err)
		return
	}
	pvcsByKey := make(map[string]*corev1.PersistentVolumeClaim, len(pvcs))
	for i := range pvcs {
		pvcsByKey[pvcs[i].Namespace+"/"+pvcs[i].Name] = &pvcs[i]
	}

	pvs, err := p.AllPersistentVolumes(ctx)
	if err != nil {
		metrics.IncError(p.Name)
		log.Info("WARN: cnpg standby reseed: pv census failed — skipped (fail closed)", "error", err)
		return
	}
	pvsByName := make(map[string]*corev1.PersistentVolume, len(pvs))
	for i := range pvs {
		pvsByName[pvs[i].Name] = &pvs[i]
	}

	// Track all non-terminal pod PVC claims per namespace so we never
	// delete a PVC still referenced by any other live pod.
	claimHolders := map[string]map[types.UID]bool{}
	podsByNS := map[string][]*corev1.Pod{}
	for i := range pods {
		pod := &pods[i]
		podsByNS[pod.Namespace] = append(podsByNS[pod.Namespace], pod)
		if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		for _, claimName := range kube.PodClaimedPVCs(pod) {
			ck := pod.Namespace + "/" + claimName
			if claimHolders[ck] == nil {
				claimHolders[ck] = map[types.UID]bool{}
			}
			claimHolders[ck][pod.UID] = true
		}
	}

	// Lazily fetch CNPG Backups only if a cluster needs Backup verification
	// (ContinuousArchiving != True).
	var backups []*unstructured.Unstructured
	backupsLoaded := false
	backupsAvail := true
	loadBackups := func() bool {
		if backupsLoaded {
			return backupsAvail
		}
		backupsLoaded = true
		items, berr := p.AllUnstructured(ctx, kube.GVRCNPGBackup)
		if kube.IsCRDAbsent(berr) {
			backupsAvail = false
			return false
		}
		if berr != nil {
			metrics.IncError(p.Name)
			log.Info("WARN: cnpg standby reseed: backup list failed — skipped (fail closed)", "error", berr)
			backupsAvail = false
			return false
		}
		for i := range items {
			backups = append(backups, &items[i])
		}
		return true
	}

	for _, cr := range eligible {
		ns, name := cr.GetNamespace(), cr.GetName()
		curPrimary, _ := kube.NestedString(cr.Object, "status", "currentPrimary")

		if !cnpgClusterHasFreshBackup(cr, nil, now) {
			if !loadBackups() {
				continue
			}
			if !cnpgClusterHasFreshBackup(cr, backups, now) {
				log.Info("skip cnpg standby reseed: no fresh Barman backup (<2h) and ContinuousArchiving!=True",
					"cluster", ns+"/"+name)
				continue
			}
		}

		cand := findCNPGStandbyReseedCandidate(ctx, cr, curPrimary, podsByNS[ns],
			pvcsByKey, pvsByName, nodesByName, claimHolders, now)
		if cand == nil {
			continue
		}

		p.executeCNPGStandbyReseed(ctx, log, cand, now)
	}
}

func cnpgClusterReseedEligible(cr *unstructured.Unstructured) bool {
	if cr == nil || cr.GetDeletionTimestamp() != nil {
		return false
	}
	instances, iok := kube.NestedNumber(cr.Object, "status", "instances")
	ready, rok := kube.NestedNumber(cr.Object, "status", "readyInstances")
	if !iok || !rok || instances < 2 || ready < 1 {
		return false
	}
	curPrimary, _ := kube.NestedString(cr.Object, "status", "currentPrimary")
	tgtPrimary, _ := kube.NestedString(cr.Object, "status", "targetPrimary")
	return curPrimary != "" && tgtPrimary != "" && curPrimary == tgtPrimary
}

func cnpgPodCluster(pod *corev1.Pod) string {
	if c := pod.Labels["cnpg.io/cluster"]; c != "" {
		return c
	}
	return pod.Labels["postgresql.cnpg.io/cluster"]
}

func cnpgPodIsPrimary(pod *corev1.Pod, curPrimary string) bool {
	if curPrimary == "" {
		return true // fail closed
	}
	if pod.Name == curPrimary || pod.Labels["cnpg.io/instanceName"] == curPrimary {
		return true
	}
	if strings.EqualFold(pod.Labels["cnpg.io/instanceRole"], "primary") ||
		strings.EqualFold(pod.Labels["role"], "primary") {
		return true
	}
	return false
}

func cnpgPodIsPendingStandby(ctx context.Context, pod *corev1.Pod, curPrimary string, now time.Time) bool {
	if pod.DeletionTimestamp != nil || kube.IsPodDeleted(ctx, pod.UID) {
		return false
	}
	if pod.Status.Phase != corev1.PodPending || pod.Spec.NodeName != "" {
		return false
	}
	if !kube.AgeAtLeast(pod.CreationTimestamp.Time, now, cnpgStandbyReseedPendingMinAge) {
		return false
	}
	return !cnpgPodIsPrimary(pod, curPrimary)
}

func cnpgClusterHasFreshBackup(cr *unstructured.Unstructured, backups []*unstructured.Unstructured, now time.Time) bool {
	if c, ok := kube.ConditionOf(cr.Object, "ContinuousArchiving"); ok && c.Status == "True" {
		return true
	}
	ns, name := cr.GetNamespace(), cr.GetName()
	for _, b := range backups {
		if b.GetNamespace() != ns {
			continue
		}
		bCluster, _ := kube.NestedString(b.Object, "spec", "cluster", "name")
		if bCluster == "" {
			bCluster, _ = kube.NestedString(b.Object, "spec", "clusterName")
		}
		if bCluster != name {
			continue
		}
		phase, _ := kube.NestedString(b.Object, "status", "phase")
		if !strings.EqualFold(phase, "completed") {
			continue
		}
		doneAt := cnpgBackupCompletedAt(b)
		if !doneAt.IsZero() {
			age := now.Sub(doneAt)
			if age >= 0 && age < cnpgStandbyReseedBackupMaxAge {
				return true
			}
		}
	}
	return false
}

func cnpgBackupCompletedAt(b *unstructured.Unstructured) time.Time {
	for _, p := range [][]string{{"status", "stoppedAt"}, {"status", "startedAt"}} {
		if t, ok := kube.NestedTime(b.Object, p...); ok && !t.IsZero() {
			return t
		}
	}
	return b.GetCreationTimestamp().Time
}

func findCNPGStandbyReseedCandidate(
	ctx context.Context,
	cr *unstructured.Unstructured,
	curPrimary string,
	nsPods []*corev1.Pod,
	pvcsByKey map[string]*corev1.PersistentVolumeClaim,
	pvsByName map[string]*corev1.PersistentVolume,
	nodesByName map[string]*corev1.Node,
	claimHolders map[string]map[types.UID]bool,
	now time.Time,
) *cnpgReseedCandidate {
	clusterName := cr.GetName()
	// Sort pod names deterministically so candidate selection is repeatable.
	sortedPods := slices.Clone(nsPods)
	slices.SortFunc(sortedPods, func(a, b *corev1.Pod) int {
		return strings.Compare(a.Name, b.Name)
	})

	for _, pod := range sortedPods {
		if cnpgPodCluster(pod) != clusterName {
			continue
		}
		if !cnpgPodIsPendingStandby(ctx, pod, curPrimary, now) {
			continue
		}
		claimNames := kube.PodClaimedPVCs(pod)
		if len(claimNames) == 0 {
			continue
		}
		var pvcs []*corev1.PersistentVolumeClaim
		deadNode := ""
		deadReason := ""
		allDead := true
		for _, cn := range claimNames {
			ck := pod.Namespace + "/" + cn
			pvc := pvcsByKey[ck]
			if pvc == nil || pvc.DeletionTimestamp != nil ||
				pvc.Status.Phase != corev1.ClaimBound || pvc.Spec.VolumeName == "" {
				allDead = false
				break
			}
			// Fail closed if any other non-terminal pod claims this PVC.
			if holders := claimHolders[ck]; len(holders) > 1 || (len(holders) == 1 && !holders[pod.UID]) {
				allDead = false
				break
			}
			pv := pvsByName[pvc.Spec.VolumeName]
			if pv == nil {
				allDead = false
				break
			}
			pinnedNodes := cnpgPVNodeNames(pv)
			if len(pinnedNodes) == 0 {
				allDead = false
				break
			}
			nodeName, reason, ok := cnpgConfirmedDeadNode(nodesByName, pinnedNodes)
			if !ok {
				allDead = false
				break
			}
			if deadNode == "" {
				deadNode = nodeName
				deadReason = reason
			}
			pvcs = append(pvcs, pvc)
		}
		if !allDead || len(pvcs) == 0 {
			continue
		}
		return &cnpgReseedCandidate{
			cr:       cr,
			pod:      pod,
			pvcs:     pvcs,
			deadNode: deadNode,
			reason:   deadReason,
		}
	}
	return nil
}

func cnpgPVNodeNames(pv *corev1.PersistentVolume) []string {
	na := pv.Spec.NodeAffinity
	if na == nil || na.Required == nil {
		return nil
	}
	var out []string
	for _, term := range na.Required.NodeSelectorTerms {
		for _, expr := range term.MatchExpressions {
			if expr.Key != corev1.LabelHostname || expr.Operator != corev1.NodeSelectorOpIn {
				continue
			}
			out = append(out, expr.Values...)
		}
	}
	return out
}

func cnpgConfirmedDeadNode(nodesByName map[string]*corev1.Node, pinned []string) (string, string, bool) {
	deadNode := ""
	deadReason := ""
	for _, nodeName := range pinned {
		n := nodesByName[nodeName]
		switch {
		case n == nil:
			if deadNode == "" {
				deadNode = nodeName
				deadReason = "missing_node"
			}
		case kube.HasTaint(n.Spec.Taints, corev1.TaintNodeOutOfService):
			if deadNode == "" {
				deadNode = nodeName
				deadReason = "out_of_service"
			}
		default:
			// Any pinned node that is NOT confirmed dead fails closed.
			return "", "", false
		}
	}
	return deadNode, deadReason, deadNode != ""
}

func (p *postgresWALArchiveGuardCheck) executeCNPGStandbyReseed(
	ctx context.Context, log logr.Logger, cand *cnpgReseedCandidate, now time.Time) {

	ns, clusterName := cand.cr.GetNamespace(), cand.cr.GetName()
	key := probefw.SelfHealKey(CheckNamePostgresWALArchiveGuard, "cnpg-reseed/"+ns+"/"+clusterName)
	proceed, unverifiable := p.HealAllowedPersisted(ctx, log, &p.Heals,
		cand.cr, kube.AnnoLastCNPGReseed, key, cnpgStandbyReseedCooldown, now)
	if unverifiable {
		metrics.IncError(p.Name)
		return
	}
	if !proceed {
		return
	}

	ctx = heal.WithModuleIfUnset(ctx, CheckNamePostgresWALArchiveGuard)
	// Enforce NODE_AUTOMATION_DRY_RUN_MODULES and passiontech.dev/self-heal
	// across the cluster, standby pod, and PVC(s) BEFORE any delete.
	if heal.CheckDryRunAt(ctx, p.CS, cand.cr, "reseed-cnpg-standby", now) ||
		heal.CheckDryRunAt(ctx, p.CS, cand.pod, "reseed-cnpg-standby", now) {
		heal.RefundGrant(now)
		return
	}
	for _, pvc := range cand.pvcs {
		if heal.CheckDryRunAt(ctx, p.CS, pvc, "reseed-cnpg-standby", now) {
			heal.RefundGrant(now)
			return
		}
	}

	// Live re-confirm both Cluster and Pod right before destructive writes.
	liveCR, err := p.Dyn.Resource(kube.GVRCNPGCluster).Namespace(ns).Get(ctx, clusterName, metav1.GetOptions{})
	if err != nil {
		heal.RefundGrant(now)
		if !apierrors.IsNotFound(err) {
			metrics.IncError(p.Name)
			log.Error(err, "cnpg standby reseed: live cluster get failed (fail closed)",
				"cluster", ns+"/"+clusterName)
		}
		return
	}
	if !cnpgClusterReseedEligible(liveCR) {
		heal.RefundGrant(now)
		log.Info("SKIP: cnpg cluster no longer eligible on live confirm",
			"cluster", ns+"/"+clusterName)
		return
	}
	livePrimary, _ := kube.NestedString(liveCR.Object, "status", "currentPrimary")
	if cnpgPodIsPrimary(cand.pod, livePrimary) {
		heal.RefundGrant(now)
		log.Info("SKIP: target pod became primary on live confirm — aborting reseed",
			"cluster", ns+"/"+clusterName, "pod", cand.pod.Name)
		return
	}

	livePod, err := p.CS.CoreV1().Pods(ns).Get(ctx, cand.pod.Name, metav1.GetOptions{})
	if err != nil {
		heal.RefundGrant(now)
		if !apierrors.IsNotFound(err) {
			metrics.IncError(p.Name)
			log.Error(err, "cnpg standby reseed: live pod get failed (fail closed)",
				"pod", ns+"/"+cand.pod.Name)
		}
		return
	}
	if livePod.UID != cand.pod.UID || !cnpgPodIsPendingStandby(ctx, livePod, livePrimary, now) {
		heal.RefundGrant(now)
		log.Info("SKIP: standby pod no longer Pending/unscheduled on live confirm",
			"pod", ns+"/"+cand.pod.Name, "phase", livePod.Status.Phase, "node", livePod.Spec.NodeName)
		return
	}

	mutated := false
	for _, pvc := range cand.pvcs {
		var rawErr error
		executed, derr := heal.DeleteObject(ctx, heal.MutationOpts{
			CS:     p.CS,
			Obj:    pvc,
			Action: "reseed-cnpg-standby-pvc",
			Now:    now,
		}, func(dctx context.Context) error {
			rawErr = p.CS.CoreV1().PersistentVolumeClaims(ns).Delete(
				dctx, pvc.Name, kube.UIDDeleteOptions(pvc.UID, ""))
			return rawErr
		})
		switch {
		case executed:
			mutated = true
			kube.MarkPVCDeleted(ctx, pvc.UID)
		case apierrors.IsNotFound(rawErr):
			kube.MarkPVCDeleted(ctx, pvc.UID)
		case apierrors.IsConflict(rawErr):
			if !mutated {
				heal.RefundGrant(now)
			}
			log.Info("SKIP: cnpg standby pvc delete raced (UID changed)",
				"pvc", ns+"/"+pvc.Name)
			return
		case derr != nil:
			if !mutated {
				heal.RefundGrant(now)
			}
			metrics.IncError(p.Name)
			log.Error(derr, "cnpg standby pvc delete failed", "pvc", ns+"/"+pvc.Name)
			return
		default:
			if !mutated {
				heal.RefundGrant(now)
			}
			return
		}
	}

	deleted, perr := heal.DeletePod(ctx, p.CS, nil, "", livePod, now)
	if perr != nil && !apierrors.IsNotFound(perr) {
		if !mutated {
			heal.RefundGrant(now)
		}
		metrics.IncError(p.Name)
		log.Error(perr, "cnpg standby pod delete failed", "pod", ns+"/"+livePod.Name)
		return
	}
	if !mutated && !deleted {
		heal.RefundGrant(now)
	}

	if err := heal.StampPersisted(ctx, liveCR,
		func(sctx context.Context, data []byte) error {
			_, perr := heal.PatchObject(sctx, heal.MutationOpts{
				CS:     p.CS,
				Obj:    liveCR,
				Action: "stamp-cnpg-standby-reseed",
				Now:    now,
			}, func(pctx context.Context) error {
				_, err := p.Dyn.Resource(kube.GVRCNPGCluster).Namespace(ns).
					Patch(pctx, clusterName, types.MergePatchType, data, metav1.PatchOptions{})
				return err
			})
			return perr
		}, kube.AnnoLastCNPGReseed, &p.Heals, key, now); err != nil {
		metrics.IncError(p.Name)
		log.Error(err, "cnpg standby reseed: stamp cluster cooldown failed",
			"cluster", ns+"/"+clusterName)
	}
	cnpgStandbyReseedsTotal.WithLabelValues(ns, clusterName).Inc()
	_ = kube.EmitWarningEvent(ctx, p.CS, kube.WarningEvent{
		Name:      kube.TruncatedEventName("cnpg-standby-reseed."+clusterName, ns+"/"+clusterName+"/"+livePod.Name, now),
		Namespace: ns,
		Regarding: corev1.ObjectReference{
			APIVersion: "postgresql.cnpg.io/v1",
			Kind:       "Cluster",
			Namespace:  ns,
			Name:       clusterName,
			UID:        liveCR.GetUID(),
		},
		Reason: "CNPGStandbyReseed",
		Note: fmt.Sprintf("Deleted stranded CNPG standby pod %s and %d bound LocalPV PVC(s) pinned to dead node %s (%s) so CNPG can reseed standby",
			livePod.Name, len(cand.pvcs), cand.deadNode, cand.reason),
		ReportingInstance: p.Name,
		Now:               now,
	})
	log.Info("ACTION: cnpg standby LocalPV reseed — deleted stranded standby PVC+Pod",
		"cluster", ns+"/"+clusterName, "pod", livePod.Name,
		"deadNode", cand.deadNode, "reason", cand.reason, "pvcs", len(cand.pvcs))
}
