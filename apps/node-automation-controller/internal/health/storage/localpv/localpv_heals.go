// localpv_heals.go — the maintenance-gated auto-heals of the
// localpv-stranded-pods check (localpv-stranded-pods): the ephemeral PVC+pod rescue
// for workloads stranded on a confirmed-dead node, and the wedged
// openebs-localpv-provisioner bounce for stalled hostpath claims.
// Split out of localpv_stranded_pods.go — see that file for the
// check, its per-sweep collectors and its gauges.
package localpv

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const localPVMaxEphemeralHealsPerSweep = 5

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
	if p.deps.Policy != nil {
		ctx = heal.WithPolicy(ctx, p.deps.Policy)
	}
	pol := heal.ResolvePolicy(ctx, p.deps.Policy)
	slices.SortFunc(heals, func(a, b strandedHeal) int {
		if d := cmp.Compare(a.pvc.Namespace, b.pvc.Namespace); d != 0 {
			return d
		}
		return cmp.Compare(a.pvc.Name, b.pvc.Name)
	})
	healedCount := 0
	for i := range heals {
		if healedCount >= localPVMaxEphemeralHealsPerSweep {
			log.Info("SKIP rest: localpv ephemeral heal per-sweep cap reached",
				"cap", localPVMaxEphemeralHealsPerSweep)
			break
		}
		h := &heals[i]
		pvcKey := h.pvc.Namespace + "/" + h.pvc.Name
		// Free in-RAM cooldown before the mutex/budget preamble.
		if p.localPVHealed.CooledDown(pvcKey, localPVEphemeralHealCooldown, now) {
			continue
		}
		proceed, unverifiable := p.deps.HealAllowed(ctx, log, heal.GateOpts{
			Obj:      h.pvc,
			Pod:      h.pod,
			Heals:    &p.localPVHealed,
			Key:      pvcKey,
			Cooldown: localPVEphemeralHealCooldown,
			Now:      now,
		})
		if unverifiable {
			p.deps.IncError(ctx)
			continue
		}
		if !proceed {
			continue
		}
		// Re-confirm BOTH the pod and the PVC on the live apiserver BEFORE
		// deleting the PVC: the sweep snapshot can go stale if the pod got
		// scheduled onto a live node or recreated, or if self-heal/ephemeral
		// annotations changed mid-sweep.
		livePod, vetted, gone, err := p.strandedPodStillVetted(ctx, log, h)
		if err != nil {
			p.deps.RefundGrant(ctx, now)
			if apierrors.IsForbidden(err) {
				log.Info("SKIP: stranded pod live confirm forbidden (403)",
					"pod", h.pod.Namespace+"/"+h.pod.Name, "pvc", pvcKey, "error", err)
				continue
			}
			p.deps.IncError(ctx)
			log.Error(err, "stranded pod live confirm failed — keeping PVC and pod (fail closed)",
				"pod", h.pod.Namespace+"/"+h.pod.Name, "pvc", pvcKey)
			continue
		}
		if !vetted || gone {
			p.deps.RefundGrant(ctx, now)
			continue
		}

		livePVC, pvcAlreadyGone, pvcLiveOK, err := p.strandedPVCStillVetted(ctx, log, h)
		if err != nil {
			p.deps.RefundGrant(ctx, now)
			if apierrors.IsForbidden(err) {
				log.Info("SKIP: stranded pvc live confirm forbidden (403)",
					"pvc", pvcKey, "pod", h.pod.Namespace+"/"+h.pod.Name, "error", err)
				continue
			}
			p.deps.IncError(ctx)
			log.Error(err, "stranded pvc live confirm failed — keeping PVC and pod (fail closed)",
				"pvc", pvcKey, "pod", h.pod.Namespace+"/"+h.pod.Name)
			continue
		}
		if !pvcLiveOK {
			p.deps.RefundGrant(ctx, now)
			continue
		}
		if !pvcAlreadyGone && !ephemeralLocalPV(livePod, livePVC) {
			p.deps.RefundGrant(ctx, now)
			log.Info("SKIP: stranded pod/pvc no longer marked ephemeral-localpv on live objects",
				"pvc", pvcKey, "pod", livePod.Namespace+"/"+livePod.Name)
			continue
		}
		if !pvcAlreadyGone && heal.ObjectSelfHealMode(ctx, livePVC) != "" {
			_ = pol.CheckDryRunAt(ctx, p.deps.CS, livePVC, "delete-stranded-localpv-pvc", now)
			p.deps.RefundGrant(ctx, now)
			continue
		}
		if heal.ObjectSelfHealMode(ctx, livePod) != "" {
			_ = pol.CheckDryRunAt(ctx, p.deps.CS, livePod, "delete-pod", now)
			p.deps.RefundGrant(ctx, now)
			continue
		}

		pvcUID := h.pvc.UID
		if livePVC != nil {
			pvcUID = livePVC.UID
		}
		// mutated tracks whether WE executed a write after the heal
		// gate consumed its grant. Every clean bailout that ran no
		// mutation hands the grant back (heal.DeletePod is a leaf and
		// cannot refund for its caller).
		mutated := false
		if pvcAlreadyGone {
			kube.MarkPVCDeleted(ctx, pvcUID)
		} else {
			var pvcErr error
			executed, derr := heal.DeleteObject(ctx, heal.MutationOpts{
				CS:     p.deps.CS,
				Obj:    livePVC,
				Action: "delete-stranded-localpv-pvc",
				Now:    now,
				Policy: p.deps.Policy,
			}, func(dctx context.Context) error {
				pvcErr = p.deps.CS.CoreV1().PersistentVolumeClaims(livePVC.Namespace).
					Delete(dctx, livePVC.Name, metav1.DeleteOptions{
						Preconditions: &metav1.Preconditions{UID: &pvcUID},
					})
				return pvcErr
			})
			switch {
			case executed:
				mutated = true
				kube.MarkPVCDeleted(ctx, pvcUID)
			case apierrors.IsNotFound(pvcErr):
				// The claim vanished between live confirm and delete — the
				// release half is already done, still free the pod.
				kube.MarkPVCDeleted(ctx, pvcUID)
			case apierrors.IsConflict(pvcErr):
				p.deps.RefundGrant(ctx, now)
				log.Info("SKIP: ephemeral localpv pvc delete raced (UID changed) — retry next sweep",
					"pvc", pvcKey)
				continue
			case apierrors.IsForbidden(pvcErr):
				p.deps.RefundGrant(ctx, now)
				log.Info("SKIP: ephemeral localpv pvc delete forbidden (403) — stamping cooldown",
					"pvc", pvcKey, "error", pvcErr)
				p.localPVHealed.Stamp(pvcKey, now)
				continue
			case derr != nil:
				p.deps.RefundGrant(ctx, now)
				p.deps.IncError(ctx)
				log.Error(derr, "ephemeral localpv pvc delete failed", "pvc", pvcKey)
				continue
			default:
				// Dry-run suppressed the PVC delete — refund grant and skip pod delete.
				p.deps.RefundGrant(ctx, now)
				continue
			}
		}
		var didDelete bool
		didDelete, err = heal.DeletePod(ctx, p.deps.CS, nil, "", livePod, now)
		if err != nil && !apierrors.IsNotFound(err) {
			if !mutated {
				p.deps.RefundGrant(ctx, now)
			}
			if apierrors.IsForbidden(err) {
				log.Info("SKIP: stranded pod delete forbidden (403)",
					"pod", livePod.Namespace+"/"+livePod.Name, "error", err)
			} else {
				p.deps.IncError(ctx)
				log.Error(err, "stranded pod delete failed",
					"pod", livePod.Namespace+"/"+livePod.Name)
			}
			continue
		}
		if didDelete {
			p.deps.Census.MarkPodDeleted(livePod.UID)
		}
		if !mutated && !didDelete {
			p.deps.RefundGrant(ctx, now)
			continue
		}
		healedCount++
		p.localPVHealed.Stamp(pvcKey, now)
		localPVEphemeralHealsTotal.
			WithLabelValues(h.pvc.Namespace, h.pvc.Name, h.node).Inc()
		log.Info("DELETE: ephemeral localpv pvc+pod stranded on a confirmed-dead node — StatefulSet rebinds on a live node",
			"pvc", pvcKey, "pod", livePod.Namespace+"/"+livePod.Name,
			"node", h.node, "reason", h.reason,
			"podDeleted", didDelete, "pvcAlreadyGone", pvcAlreadyGone)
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
	dep, err := p.deps.Deployment(ctx, openebsProvisionerNS, openebsProvisionerName)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.Info("SKIP: read localpv provisioner deployment forbidden (403) — heal deferred",
				"error", err)
			return
		}
		p.deps.IncError(ctx)
		log.Info("WARN: read localpv provisioner deployment failed — heal deferred",
			"error", err)
		return
	}
	if dep != nil {
		obj = dep
	}
	if obj != nil && heal.ObjectSelfHealMode(ctx, obj) != "" {
		log.V(1).Info("SKIP: localpv provisioner self-heal disabled/audit",
			"deployment", openebsProvisionerNS+"/"+openebsProvisionerName,
			"mode", heal.ObjectSelfHealMode(ctx, obj))
		return
	}
	if obj != nil && heal.PersistedCooledDown(ctx, &p.pvcProvHealed, obj,
		pvcProvHealAnno, openebsProvisionerName, pvcProvisionerHealCooldown, now) {
		return
	}
	if p.pvcProvHealed.CooledDown(openebsProvisionerName, pvcProvisionerHealCooldown, now) {
		return
	}
	allPods, err := p.deps.AllPods(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.Info("SKIP: list pods forbidden (403) — localpv provisioner heal deferred", "error", err)
			return
		}
		p.deps.IncError(ctx)
		log.Info("WARN: list pods failed — localpv provisioner heal deferred", "error", err)
		return
	}
	var target *corev1.Pod
	for i := range allPods {
		pod := &allPods[i]
		if pod.Namespace != openebsProvisionerNS ||
			!strings.HasPrefix(pod.Name, openebsProvisionerPrefix) ||
			pod.Status.Phase != corev1.PodRunning ||
			pod.DeletionTimestamp != nil ||
			metav1.GetControllerOf(pod) == nil {
			continue
		}
		target = pod
		break
	}
	if target == nil {
		return
	}
	if !p.deps.DeletePodHeal(ctx, log, probefw.PodHealOpts{
		Check:             CheckNameLocalPVStranded,
		HealKey:           openebsProvisionerName,
		TargetKey:         openebsProvisionerName,
		Pod:               target,
		OwnerObj:          obj,
		AnnoKey:           pvcProvHealAnno,
		Heals:             &p.pvcProvHealed,
		Cooldown:          pvcProvisionerHealCooldown,
		Now:               now,
		Scope:             heal.ScopeAny,
		RefundOnForbidden: true,
	}) {
		return
	}
	pvcProvisionerHealsTotal.
		WithLabelValues(openebsProvisionerName).Inc()
	if obj != nil {
		if err := heal.StampPersisted(ctx, obj,
			func(ctx context.Context, data []byte) error {
				_, err := p.deps.CS.AppsV1().Deployments(openebsProvisionerNS).
					Patch(ctx, openebsProvisionerName, types.MergePatchType, data,
						metav1.PatchOptions{})
				return err
			},
			pvcProvHealAnno, nil, "", now); err != nil {
			if apierrors.IsForbidden(err) {
				log.Info("SKIP: persist localpv provisioner heal stamp forbidden (403)",
					"deployment", openebsProvisionerNS+"/"+openebsProvisionerName, "error", err)
			} else {
				p.deps.IncError(ctx)
				log.Error(err, "persist localpv provisioner heal stamp failed",
					"deployment", openebsProvisionerNS+"/"+openebsProvisionerName)
			}
		}
	}
}

// strandedPVCStillVetted re-reads the PVC on the direct clientset before
// deleting it so a claim recreated under a new UID, already terminating,
// unbound, or rebound to a different PV is never deleted on stale snapshot data.
func (p *localPVStrandedCheck) strandedPVCStillVetted(ctx context.Context,
	log logr.Logger, h *strandedHeal) (livePVC *corev1.PersistentVolumeClaim, alreadyGone, vetted bool, err error) {

	live, err := p.deps.CS.CoreV1().PersistentVolumeClaims(h.pvc.Namespace).
		Get(ctx, h.pvc.Name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			log.Info("SKIP: stranded pvc already gone — proceeding to pod cleanup",
				"pvc", h.pvc.Namespace+"/"+h.pvc.Name)
			return nil, true, true, nil
		}
		return nil, false, false, err
	}
	if h.pvc.UID != "" && live.UID != h.pvc.UID {
		log.Info("SKIP: stranded pvc recreated since the census — UID mismatch",
			"pvc", h.pvc.Namespace+"/"+h.pvc.Name,
			"listed", h.pvc.UID, "live", live.UID)
		return nil, false, false, nil
	}
	if live.DeletionTimestamp != nil ||
		live.Status.Phase != corev1.ClaimBound ||
		live.Spec.VolumeName != h.pvc.Spec.VolumeName {
		log.Info("SKIP: stranded pvc changed state since the census",
			"pvc", h.pvc.Namespace+"/"+h.pvc.Name,
			"phase", live.Status.Phase, "volume", live.Spec.VolumeName)
		return nil, false, false, nil
	}
	return live, false, true, nil
}

// strandedPodStillVetted re-reads the heal target on the direct
// clientset between the two halves of the rescue. The pod census is a
// snapshot: a Pending pod stranded on a dead node can be scheduled
// onto a live one, recreated under the same name, or start
// terminating in the minutes since detection. None of those is a
// stranded disposable volume any more, so the pod half must defer.
// UID preconditions on both deletes close the write-side TOCTOU; this
// confirm closes the verdict-side one. Returns (livePod, vetted, gone, err):
// NotFound is NOT a deferral — the pod already vanished after the
// claim release, which still counts as a delivered heal; a failed Get
// is an error (fail closed — the caller meters it); the other
// refusals are clean skips with no cooldown stamp.
func (p *localPVStrandedCheck) strandedPodStillVetted(ctx context.Context,
	log logr.Logger, h *strandedHeal) (livePod *corev1.Pod, vetted, gone bool, err error) {

	live, err := p.deps.CS.CoreV1().Pods(h.pod.Namespace).
		Get(ctx, h.pod.Name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			log.Info("SKIP: stranded pod already gone — claim release still counts",
				"pod", h.pod.Namespace+"/"+h.pod.Name)
			return nil, false, true, nil
		}
		return nil, false, false, err
	}
	if h.pod.UID != "" && live.UID != h.pod.UID {
		log.Info("SKIP: stranded pod recreated since the census — UID mismatch",
			"pod", h.pod.Namespace+"/"+h.pod.Name,
			"listed", h.pod.UID, "live", live.UID)
		return nil, false, false, nil
	}
	if live.DeletionTimestamp != nil ||
		live.Status.Phase == corev1.PodSucceeded ||
		live.Status.Phase == corev1.PodFailed {
		log.Info("SKIP: stranded pod now terminating or terminal",
			"pod", h.pod.Namespace+"/"+h.pod.Name, "phase", live.Status.Phase)
		return nil, false, false, nil
	}
	if live.Spec.NodeName != "" {
		// The scheduler placed it in the meantime — this is a live
		// workload now, not an unscheduled pod stranded on a dead
		// node. Killing it would be a needless disruption.
		log.Info("SKIP: stranded pod got scheduled — no longer an orphan of the dead node",
			"pod", h.pod.Namespace+"/"+h.pod.Name, "node", live.Spec.NodeName)
		return nil, false, false, nil
	}
	return live, true, false, nil
}
