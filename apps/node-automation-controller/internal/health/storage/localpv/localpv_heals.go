// localpv_heals.go — the maintenance-gated auto-heals of the
// localpv-stranded-pods check (localpv-stranded-pods): the ephemeral PVC+pod rescue
// for workloads stranded on a confirmed-dead node, and the wedged
// openebs-localpv-provisioner bounce for stalled hostpath claims.
// Split out of localpv_stranded_pods.go — see that file for the
// check, its per-sweep collectors and its gauges.
package localpv

import (
	"context"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// healStrandedEphemeral runs the queued ephemeral-volume rescues.
// HealAllowed folds the per-target cooldown plus the maintenance
// mutex (memoized on the shared Deps verdict — one evaluation per
// sweep) — pod/PVC kills during a drain are exactly what it exists
// to prevent; "cannot verify" fails closed. PVC first, then the
// pod — the claim release flips the PV to Released so the
// node-host-agent sweeps it, and the pod delete lets the
// StatefulSet rebind onto a live node. UID preconditions close the
// list→delete TOCTOU on both.
func (p *localPVStrandedCheck) healStrandedEphemeral(ctx context.Context,
	log logr.Logger, heals []strandedHeal, now time.Time) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameLocalPVStranded)
	for i := range heals {
		h := &heals[i]
		pvcKey := h.pvc.Namespace + "/" + h.pvc.Name
		// Free in-RAM cooldown before the mutex/budget preamble.
		if p.localPVHealed.CooledDown(pvcKey, localPVEphemeralHealCooldown, now) {
			continue
		}
		proceed, unverifiable := p.HealAllowed(ctx, log,
			&p.localPVHealed, pvcKey,
			localPVEphemeralHealCooldown, now)
		if unverifiable {
			metrics.IncError(p.Name)
			continue
		}
		if !proceed {
			continue
		}
		pvcUID := h.pvc.UID
		// mutated tracks whether WE executed a write after the heal
		// gate consumed its grant. Every clean bailout that ran no
		// mutation hands the grant back (heal.DeletePod is a leaf and
		// cannot refund for its caller).
		mutated := false
		var pvcErr error
		executed, derr := heal.DeleteObject(ctx, heal.MutationOpts{
			CS:     p.CS,
			Obj:    h.pvc,
			Action: "delete-stranded-localpv-pvc",
			Now:    now,
		}, func(dctx context.Context) error {
			pvcErr = p.CS.CoreV1().PersistentVolumeClaims(h.pvc.Namespace).
				Delete(dctx, h.pvc.Name, metav1.DeleteOptions{
					Preconditions: &metav1.Preconditions{UID: &pvcUID},
				})
			return pvcErr
		})
		switch {
		case executed:
			mutated = true
			kube.MarkPVCDeleted(ctx, pvcUID)
		case apierrors.IsNotFound(pvcErr):
			// The claim vanished between list and heal — the
			// release half is already done, still free the pod.
			kube.MarkPVCDeleted(ctx, pvcUID)
		case apierrors.IsConflict(pvcErr):
			// UID precondition lost: the claim was recreated under
			// a new UID between the census and this write. A race,
			// not an apiserver failure — the next sweep vets the
			// new object. No mutation, no error count.
			heal.RefundGrant(now)
			log.Info("SKIP: ephemeral localpv pvc delete raced (UID changed) — retry next sweep",
				"pvc", pvcKey)
			continue
		case apierrors.IsForbidden(pvcErr):
			// RBAC-denied is permanent (PVC delete is only granted
			// via the concourse Role — an ephemeral-localpv opt-in
			// elsewhere can never succeed). Stamp the cooldown so
			// the check doesn't error-loop every sweep, keep the
			// pod, and surface once.
			heal.RefundGrant(now)
			metrics.IncError(p.Name)
			log.Error(pvcErr, "ephemeral localpv pvc delete forbidden — RBAC scope blocks the heal; stamping cooldown",
				"pvc", pvcKey)
			p.localPVHealed.Stamp(pvcKey, now)
			continue
		case derr != nil:
			heal.RefundGrant(now)
			metrics.IncError(p.Name)
			log.Error(derr, "ephemeral localpv pvc delete failed", "pvc", pvcKey)
			continue
		default:
			// Dry-run suppressed the PVC delete — refund grant and skip pod delete.
			heal.RefundGrant(now)
			continue
		}
		// Re-confirm the POD itself on the live apiserver before the
		// second half of the heal: the sweep's pod census is a
		// snapshot, and a pod that got scheduled onto a live node in
		// the meantime is a live workload — deleting it would be a
		// kill the stranded-volume rescue never intended. A UID
		// mismatch (same name recreated), a terminal/terminating pod,
		// or an unverifiable read all keep the pod (fail closed,
		// metered once here — the run absorbs the failure).
		proceed, gone, err := p.strandedPodStillVetted(ctx, log, h)
		if err != nil {
			if !mutated {
				heal.RefundGrant(now)
			}
			metrics.IncError(p.Name)
			log.Error(err, "stranded pod live confirm failed — keeping pod (fail closed)",
				"pod", h.pod.Namespace+"/"+h.pod.Name)
			continue
		}
		if !proceed && !gone {
			if !mutated {
				heal.RefundGrant(now)
			}
			continue
		}
		didDelete := false
		// A pod that vanished between the live confirm and the delete
		// still counts the heal — the claim release landed and the
		// pod slot is free either way — so the stamp stays manual
		// rather than riding heal.DeletePod's delivered-delete stamp.
		if !gone {
			var err error
			didDelete, err = heal.DeletePod(ctx, p.CS, nil, "", h.pod, now)
			if err != nil && !apierrors.IsNotFound(err) {
				if !mutated {
					heal.RefundGrant(now)
				}
				metrics.IncError(p.Name)
				log.Error(err, "stranded pod delete failed",
					"pod", h.pod.Namespace+"/"+h.pod.Name)
				continue
			}
		}
		// didDelete=false with no error means the pod was already
		// gone (or its UID/quorum deferral landed): the claim release
		// still freed the stranded slot, so stamp and count the heal
		// rather than silently re-detecting it every sweep. No
		// mutation ran at all, though — hand the budget back before
		// stamping the cooldown.
		if !mutated && !didDelete {
			heal.RefundGrant(now)
		}
		p.localPVHealed.Stamp(pvcKey, now)
		localPVEphemeralHealsTotal.
			WithLabelValues(h.pvc.Namespace, h.pvc.Name, h.node).Inc()
		if p.ephemeralHealSeries == nil {
			p.ephemeralHealSeries = map[string][3]string{}
		}
		p.ephemeralHealSeries[h.pvc.Namespace+"/"+h.pvc.Name+"/"+h.node] = [3]string{h.pvc.Namespace, h.pvc.Name, h.node}
		log.Info("DELETE: ephemeral localpv pvc+pod stranded on a confirmed-dead node — StatefulSet rebinds on a live node",
			"pvc", pvcKey, "pod", h.pod.Namespace+"/"+h.pod.Name,
			"node", h.node, "reason", h.reason,
			"podDeleted", didDelete, "podAlreadyGone", gone)
	}
}

// healLocalPVProvisioner deletes the openebs-localpv-provisioner
// pod(s) — the same re-sync nudge every operator heal here applies.
// Pending hostpath claims while Ready workers exist mean the
// provisioner missed a watch event; a restart makes it re-list and
// provision. The cooldown is the wider of the in-RAM ledger and the
// passiontech.dev/last-localpv-provisioner-heal stamp persisted on
// the provisioner Deployment (survives operator restarts) — a
// Deployment read failure defers fail-closed, an absent Deployment
// degrades to the ledger-only gate — then the shared HealAllowed
// maintenance gate. 1h cooldown, maintenance-gated.
func (p *localPVStrandedCheck) healLocalPVProvisioner(ctx context.Context,
	log logr.Logger, now time.Time) {

	// The durable cooldown half rides the provisioner's own
	// Deployment — the one object whose lifetime spans the heal
	// window. Resolved from the sweep's shared Deployment census
	// (cluster-wide read, client-side name filter); absent degrades
	// to the ledger-only gate, an unreadable census defers
	// fail-closed.
	var obj metav1.Object
	dep, err := p.Deployment(ctx, openebsProvisionerNS, openebsProvisionerName)
	if err != nil {
		metrics.IncError(p.Name)
		log.Info("WARN: read localpv provisioner deployment failed — heal deferred",
			"error", err)
		return
	}
	if dep != nil {
		obj = dep
	}
	// Confirm a provisioner pod exists BEFORE the persisted-cooldown
	// + mutex + budget preamble — an empty/absent pod set must not
	// spend a global heal token. BounceOperatorPod runs that same
	// confirm on its own fresh list (pick → empty ⇒ return before
	// the gate), so the persisted half is all that remains here.
	if obj != nil && heal.PersistedCooledDown(ctx, &p.pvcProvHealed, obj,
		pvcProvHealAnno, openebsProvisionerName, pvcProvisionerHealCooldown, now) {
		return
	}
	// BounceOperatorPod: in-RAM cooldown → fresh pod list → pick →
	// HealAllowed (memoized mutex + budget) → UID deletes. The pick
	// caps the bounce at ONE controller-owned pod — the old loop
	// deleted every prefix match, including stray pods no
	// controller would recreate.
	deleted := p.BounceOperatorPod(ctx, log, CheckNameLocalPVStranded,
		openebsProvisionerNS,
		func(pods []corev1.Pod) []*corev1.Pod {
			for i := range pods {
				pod := &pods[i]
				// Only a RUNNING provisioner replica is the wedged
				// controller this bounce restarts. A Pending pod is
				// still starting (or unschedulable — bouncing it
				// would just queue another), and Succeeded/Failed
				// pods are finished, not stalled controllers.
				if !strings.HasPrefix(pod.Name, openebsProvisionerPrefix) ||
					pod.Status.Phase != corev1.PodRunning ||
					pod.DeletionTimestamp != nil ||
					metav1.GetControllerOf(pod) == nil {
					continue
				}
				return []*corev1.Pod{pod}
			}
			return nil
		},
		&p.pvcProvHealed, openebsProvisionerName,
		pvcProvisionerHealCooldown, now)
	if deleted == 0 {
		return
	}
	pvcProvisionerHealsTotal.
		WithLabelValues(openebsProvisionerName).Inc()
	// Persist the stamp on the Deployment — the durable half of the
	// cooldown. A patch failure leaves the in-RAM half (the delivered
	// delete already stamped pvcProvHealed) holding; nil ledger
	// because the in-RAM key is shared with DeletePod's own stamps.
	// `obj` (the census Deployment, possibly nil) feeds
	// RecordAnnoPatch so the stamp lands on the sweep overlay —
	// later checks reading pvcProvHealAnno via EffectiveAnno see
	// this heal, not the pre-patch snapshot.
	if err := heal.StampPersisted(ctx, obj,
		func(ctx context.Context, data []byte) error {
			_, err := p.CS.AppsV1().Deployments(openebsProvisionerNS).
				Patch(ctx, openebsProvisionerName, types.MergePatchType, data,
					metav1.PatchOptions{})
			return err
		},
		pvcProvHealAnno, nil, "", now); err != nil {
		metrics.IncError(p.Name)
		log.Error(err, "persist localpv provisioner heal stamp failed",
			"deployment", openebsProvisionerNS+"/"+openebsProvisionerName)
	}
}

// strandedPodStillVetted re-reads the heal target on the direct
// clientset between the two halves of the rescue. The pod census is a
// snapshot: a Pending pod stranded on a dead node can be scheduled
// onto a live one, recreated under the same name, or start
// terminating in the minutes since detection. None of those is a
// stranded disposable volume any more, so the pod half must defer.
// UID preconditions on both deletes close the write-side TOCTOU; this
// confirm closes the verdict-side one. Returns (vetted, gone, err):
// NotFound is NOT a deferral — the pod already vanished after the
// claim release, which still counts as a delivered heal; a failed Get
// is an error (fail closed — the caller meters it); the other
// refusals are clean skips with no cooldown stamp.
func (p *localPVStrandedCheck) strandedPodStillVetted(ctx context.Context,
	log logr.Logger, h *strandedHeal) (vetted, gone bool, err error) {

	live, err := p.CS.CoreV1().Pods(h.pod.Namespace).
		Get(ctx, h.pod.Name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			log.Info("SKIP: stranded pod already gone — claim release still counts",
				"pod", h.pod.Namespace+"/"+h.pod.Name)
			return false, true, nil
		}
		return false, false, err
	}
	if h.pod.UID != "" && live.UID != h.pod.UID {
		log.Info("SKIP: stranded pod recreated since the census — UID mismatch",
			"pod", h.pod.Namespace+"/"+h.pod.Name,
			"listed", h.pod.UID, "live", live.UID)
		return false, false, nil
	}
	if live.DeletionTimestamp != nil ||
		live.Status.Phase == corev1.PodSucceeded ||
		live.Status.Phase == corev1.PodFailed {
		log.Info("SKIP: stranded pod now terminating or terminal",
			"pod", h.pod.Namespace+"/"+h.pod.Name, "phase", live.Status.Phase)
		return false, false, nil
	}
	if live.Spec.NodeName != "" {
		// The scheduler placed it in the meantime — this is a live
		// workload now, not an unscheduled pod stranded on a dead
		// node. Killing it would be a needless disruption.
		log.Info("SKIP: stranded pod got scheduled — no longer an orphan of the dead node",
			"pod", h.pod.Namespace+"/"+h.pod.Name, "node", live.Spec.NodeName)
		return false, false, nil
	}
	return true, false, nil
}
