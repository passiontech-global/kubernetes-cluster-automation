// cnpg_standby_reseed_exec.go — destructive standby PVC+Pod deletion executor
// for CNPG standby LocalPV reseed, split from cnpg_standby_reseed.go.
package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (p *postgresWALArchiveGuardCheck) executeCNPGStandbyReseed(
	ctx context.Context, log logr.Logger, cand *cnpgReseedCandidate, now time.Time) {

	ctx = heal.WithModuleIfUnset(ctx, CheckNamePostgresWALArchiveGuard)
	ns, clusterName := cand.cr.GetNamespace(), cand.cr.GetName()
	key := probefw.SelfHealKey(CheckNamePostgresWALArchiveGuard, "cnpg-reseed/"+ns+"/"+clusterName)
	proceed, unverifiable := p.HealAllowed(ctx, log, heal.GateOpts{Obj: cand.cr, AnnoKey: kube.AnnoLastCNPGReseed, Heals: &p.Heals, Key: key, Cooldown: cnpgStandbyReseedCooldown, Now: now})
	if unverifiable {
		p.IncError(ctx)
		return
	}
	if !proceed {
		return
	}

	// Enforce NODE_AUTOMATION_DRY_RUN_MODULES and passiontech.dev/self-heal
	// across the cluster, standby pod, and PVC(s) BEFORE any delete.
	pol := heal.ResolvePolicy(ctx, p.Policy)
	if pol.CheckDryRunAt(ctx, p.CS, cand.cr, "reseed-cnpg-standby", now) ||
		pol.CheckDryRunAt(ctx, p.CS, cand.pod, "reseed-cnpg-standby", now) {
		p.RefundGrant(ctx, now)
		return
	}
	for _, pvc := range cand.pvcs {
		if pol.CheckDryRunAt(ctx, p.CS, pvc, "reseed-cnpg-standby", now) {
			p.RefundGrant(ctx, now)
			return
		}
	}

	// Live re-confirm both Cluster and Pod right before destructive writes.
	liveCR, err := p.Dyn.Resource(k8smeta.GVRCNPGCluster).Namespace(ns).Get(ctx, clusterName, metav1.GetOptions{})
	if err != nil {
		p.RefundGrant(ctx, now)
		if apierrors.IsForbidden(err) {
			log.Info("SKIP: cnpg standby reseed live cluster get forbidden (403)",
				"cluster", ns+"/"+clusterName, "error", err)
			return
		}
		if !apierrors.IsNotFound(err) {
			p.IncError(ctx)
			log.Error(err, "cnpg standby reseed: live cluster get failed (fail closed)",
				"cluster", ns+"/"+clusterName)
		}
		return
	}
	if !cnpgClusterReseedEligible(liveCR) {
		p.RefundGrant(ctx, now)
		log.Info("SKIP: cnpg cluster no longer eligible on live confirm",
			"cluster", ns+"/"+clusterName)
		return
	}
	livePrimary, _ := k8smeta.NestedString(liveCR.Object, "status", "currentPrimary")
	if cnpgPodIsPrimary(cand.pod, livePrimary) {
		p.RefundGrant(ctx, now)
		log.Info("SKIP: target pod became primary on live confirm — aborting reseed",
			"cluster", ns+"/"+clusterName, "pod", cand.pod.Name)
		return
	}

	livePod, err := p.CS.CoreV1().Pods(ns).Get(ctx, cand.pod.Name, metav1.GetOptions{})
	if err != nil {
		p.RefundGrant(ctx, now)
		if apierrors.IsForbidden(err) {
			log.Info("SKIP: cnpg standby reseed live pod get forbidden (403)",
				"pod", ns+"/"+cand.pod.Name, "error", err)
			return
		}
		if !apierrors.IsNotFound(err) {
			p.IncError(ctx)
			log.Error(err, "cnpg standby reseed: live pod get failed (fail closed)",
				"pod", ns+"/"+cand.pod.Name)
		}
		return
	}
	if livePod.UID != cand.pod.UID || !cnpgPodIsPendingStandby(ctx, livePod, livePrimary, now) {
		p.RefundGrant(ctx, now)
		log.Info("SKIP: standby pod no longer Pending/unscheduled on live confirm",
			"pod", ns+"/"+cand.pod.Name, "phase", livePod.Status.Phase, "node", livePod.Spec.NodeName)
		return
	}

	// Delete/reserve Pod BEFORE deleting PVCs so a deferred Pod delete (e.g.
	// L1 hold or disruption-slot contention) never strands PVCs Terminating (H38b).
	// Pass &p.Heals + key so the cooldown stamps immediately once pod delete succeeds.
	deleted, perr := heal.DeletePod(ctx, p.CS, &p.Heals, key, livePod, now)
	if perr != nil && !apierrors.IsNotFound(perr) {
		p.RefundGrant(ctx, now)
		if apierrors.IsForbidden(perr) {
			log.Info("SKIP: cnpg standby pod delete forbidden (403)",
				"pod", ns+"/"+livePod.Name, "error", perr)
			return
		}
		p.IncError(ctx)
		log.Error(perr, "cnpg standby pod delete failed", "pod", ns+"/"+livePod.Name)
		return
	}
	if !deleted && !apierrors.IsNotFound(perr) {
		p.RefundGrant(ctx, now)
		return
	}
	p.Census.MarkPodDeleted(livePod.UID)

	mutated := false
	deletedPVCs := 0
	pvcLoopDone := false
	for _, pvc := range cand.pvcs {
		if pvcLoopDone {
			break
		}
		var rawErr error
		executed, derr := heal.DeleteObject(ctx, heal.MutationOpts{
			CS:     p.CS,
			Obj:    pvc,
			Action: "reseed-cnpg-standby-pvc",
			Now:    now,
			Policy: p.Policy,
		}, func(dctx context.Context) error {
			rawErr = p.CS.CoreV1().PersistentVolumeClaims(ns).Delete(
				dctx, pvc.Name, kube.UIDDeleteOptions(pvc.UID, ""))
			return rawErr
		})
		switch {
		case executed:
			if !mutated && !deleted {
				p.Heals.Stamp(key, now)
			}
			mutated = true
			deletedPVCs++
			kube.MarkPVCDeleted(ctx, pvc.UID)
		case apierrors.IsNotFound(rawErr):
			kube.MarkPVCDeleted(ctx, pvc.UID)
		case apierrors.IsForbidden(rawErr) || apierrors.IsForbidden(derr):
			log.Info("SKIP: cnpg standby pvc delete forbidden (403)",
				"pvc", ns+"/"+pvc.Name, "error", derr)
			pvcLoopDone = true
		case apierrors.IsConflict(rawErr):
			log.Info("SKIP: cnpg standby pvc delete raced (UID changed)",
				"pvc", ns+"/"+pvc.Name)
			pvcLoopDone = true
		case derr != nil:
			p.IncError(ctx)
			log.Error(derr, "cnpg standby pvc delete failed", "pvc", ns+"/"+pvc.Name)
			pvcLoopDone = true
		default:
			pvcLoopDone = true
		}
	}
	if !mutated && !deleted {
		p.RefundGrant(ctx, now)
		return
	}
	// Stamp the in-RAM cooldown immediately once pod/PVC deletion succeeded so
	// a subsequent failure cannot cause rapid re-deletion on the next sweep.
	p.Heals.Stamp(key, now)
	if pvcLoopDone {
		log.Info("WARN: cnpg standby LocalPV reseed incomplete — PVC delete failed or aborted; skipping persisted cooldown stamp, metric, and success event",
			"cluster", ns+"/"+clusterName, "pod", livePod.Name,
			"deadNode", cand.deadNode, "reason", cand.reason,
			"deletedPVCs", deletedPVCs, "totalPVCs", len(cand.pvcs))
		return
	}

	if err := heal.StampPersisted(ctx, liveCR,
		func(sctx context.Context, data []byte) error {
			_, perr := heal.PatchObject(sctx, heal.MutationOpts{
				CS:     p.CS,
				Obj:    liveCR,
				Action: "stamp-cnpg-standby-reseed",
				Now:    now,
				Policy: p.Policy,
			}, func(pctx context.Context) error {
				_, err := p.Dyn.Resource(k8smeta.GVRCNPGCluster).Namespace(ns).
					Patch(pctx, clusterName, types.MergePatchType, data, metav1.PatchOptions{})
				return err
			})
			return perr
		}, kube.AnnoLastCNPGReseed, &p.Heals, key, now); err != nil {
		if apierrors.IsForbidden(err) {
			log.Info("SKIP: cnpg standby reseed cluster cooldown stamp forbidden (403)",
				"cluster", ns+"/"+clusterName, "error", err)
		} else {
			p.IncError(ctx)
			log.Error(err, "cnpg standby reseed: stamp cluster cooldown failed",
				"cluster", ns+"/"+clusterName)
		}
	} else {
		p.InvalidateUnstructuredGVR(ctx, k8smeta.GVRCNPGCluster)
	}
	cnpgStandbyReseedsTotal.WithLabelValues(ns, clusterName).Inc()
	if err := k8sevents.EmitWarningEvent(ctx, p.CS, k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName("cnpg-standby-reseed."+clusterName, ns+"/"+clusterName+"/"+livePod.Name, now),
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
			livePod.Name, deletedPVCs, cand.deadNode, cand.reason),
		ReportingInstance: p.Name,
		Now:               now,
	}); err != nil {
		log.Info("WARN: cnpg standby reseed warning event emit failed",
			"cluster", ns+"/"+clusterName, "error", err)
	}
	log.Info("ACTION: cnpg standby LocalPV reseed — deleted stranded standby PVC+Pod",
		"cluster", ns+"/"+clusterName, "pod", livePod.Name,
		"deadNode", cand.deadNode, "reason", cand.reason,
		"deletedPVCs", deletedPVCs, "pvcs", len(cand.pvcs))
}
