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
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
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
		p.IncError(ctx)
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
		curPrimary, _ := k8smeta.NestedString(cr.Object, "status", "currentPrimary")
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
		p.IncError(ctx)
		log.Info("WARN: cnpg standby reseed: node census failed — skipped (fail closed)", "error", err)
		return
	}
	nodesByName := make(map[string]*corev1.Node, len(nodes))
	for i := range nodes {
		nodesByName[nodes[i].Name] = &nodes[i]
	}

	pvcs, err := p.AllPVCs(ctx)
	if err != nil {
		p.IncError(ctx)
		log.Info("WARN: cnpg standby reseed: pvc census failed — skipped (fail closed)", "error", err)
		return
	}
	pvcsByKey := make(map[string]*corev1.PersistentVolumeClaim, len(pvcs))
	for i := range pvcs {
		pvcsByKey[pvcs[i].Namespace+"/"+pvcs[i].Name] = &pvcs[i]
	}

	pvs, err := p.AllPersistentVolumes(ctx)
	if err != nil {
		p.IncError(ctx)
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
		items, berr := p.AllUnstructured(ctx, k8smeta.GVRCNPGBackup)
		if kube.IsCRDAbsent(berr) {
			backupsAvail = false
			return false
		}
		if berr != nil {
			p.IncError(ctx)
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
		curPrimary, _ := k8smeta.NestedString(cr.Object, "status", "currentPrimary")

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
	instances, iok := k8smeta.NestedNumber(cr.Object, "status", "instances")
	ready, rok := k8smeta.NestedNumber(cr.Object, "status", "readyInstances")
	if !iok || !rok || instances < 2 || ready < 1 {
		return false
	}
	curPrimary, _ := k8smeta.NestedString(cr.Object, "status", "currentPrimary")
	tgtPrimary, _ := k8smeta.NestedString(cr.Object, "status", "targetPrimary")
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
	if !k8sevents.AgeAtLeast(pod.CreationTimestamp.Time, now, cnpgStandbyReseedPendingMinAge) {
		return false
	}
	return !cnpgPodIsPrimary(pod, curPrimary)
}

func cnpgClusterHasFreshBackup(cr *unstructured.Unstructured, backups []*unstructured.Unstructured, now time.Time) bool {
	if c, ok := k8smeta.ConditionOf(cr.Object, "ContinuousArchiving"); ok && c.Status == "True" {
		return true
	}
	ns, name := cr.GetNamespace(), cr.GetName()
	for _, b := range backups {
		if b.GetNamespace() != ns {
			continue
		}
		bCluster, _ := k8smeta.NestedString(b.Object, "spec", "cluster", "name")
		if bCluster == "" {
			bCluster, _ = k8smeta.NestedString(b.Object, "spec", "clusterName")
		}
		if bCluster != name {
			continue
		}
		phase, _ := k8smeta.NestedString(b.Object, "status", "phase")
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
		if t, ok := k8smeta.NestedTime(b.Object, p...); ok && !t.IsZero() {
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
	if na == nil || na.Required == nil || len(na.Required.NodeSelectorTerms) == 0 {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, term := range na.Required.NodeSelectorTerms {
		termPinned := false
		var termOrder []string
		var termNodes map[string]bool
		for _, expr := range term.MatchExpressions {
			if expr.Key != corev1.LabelHostname ||
				expr.Operator != corev1.NodeSelectorOpIn ||
				len(expr.Values) == 0 {
				continue
			}
			exprSet := make(map[string]bool, len(expr.Values))
			for _, v := range expr.Values {
				exprSet[v] = true
			}
			if !termPinned {
				termPinned = true
				termNodes = exprSet
				termOrder = make([]string, 0, len(expr.Values))
				seenOrder := make(map[string]bool, len(expr.Values))
				for _, v := range expr.Values {
					if !seenOrder[v] {
						seenOrder[v] = true
						termOrder = append(termOrder, v)
					}
				}
			} else {
				for n := range termNodes {
					if !exprSet[n] {
						delete(termNodes, n)
					}
				}
			}
		}
		if !termPinned {
			// Any NodeSelectorTerm lacking a hostname In constraint cannot
			// be bounded to a known dead node set — fail closed.
			return nil
		}
		for _, v := range termOrder {
			if termNodes[v] && !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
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
