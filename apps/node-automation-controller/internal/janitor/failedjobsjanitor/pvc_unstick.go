// pvc_unstick.go — fail-closed pvc-protection finalizer unsticking and
// mount-safety checks (VolumeAttachment + dead-node Failed pods).
// Split from stuck_terminating.go.
package failedjobsjanitor

import (
	"context"
	"errors"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// unstickPVCProtection strips the pvc-protection finalizer from a
// stuck Terminating claim once a namespace pod scan proves nothing
// references it. Any list failure fails closed — the claim stays
// protected rather than risk an early unbind. The first (cached) scan
// gates the strip; right before the patch a FRESH re-query of the
// namespace's pods re-proves the claim unreferenced — the census
// snapshot predates this run's deletes and the minutes the audit
// waited, and stripping protection from a freshly-mounted claim is
// the data-loss vector this whole duty exists to avoid.
//
// Metering: a namespace's failed pod scan is IncError'd ONCE, by
// whoever fills the census cache — later cache hits (and the audit's
// other PVCs in that namespace) log the fail-closed verdict without
// re-counting the same broken list.
//
// Returns true only when the finalizer patch landed — the caller
// uses it to skip the stuck gauge for a PVC that is now draining.
func (j *failedJobsJanitor) unstickPVCProtection(ctx context.Context,
	pvc *metav1.PartialObjectMetadata, cache map[string]pvcUseProbe) bool {
	return j.unstickPVCProtectionWithCensus(ctx, pvc, &pvcCensus{nsClaims: cache})
}

func (j *failedJobsJanitor) unstickPVCProtectionWithCensus(ctx context.Context,
	pvc *metav1.PartialObjectMetadata, census *pvcCensus) bool {
	if census == nil {
		census = &pvcCensus{}
	}
	cache := census.claims()
	log := logf.FromContext(ctx)
	pr, ok := cache[pvc.Namespace]
	if !ok {
		pr = pvcUseProbe{}
		pr.claims, pr.err = j.claimedPVCNames(ctx, pvc.Namespace)
		if pr.err != nil {
			if ctx.Err() == nil && !errors.Is(pr.err, context.Canceled) {
				metrics.IncError(j.queue)
			}
		}
		cache[pvc.Namespace] = pr
	}
	if pr.err != nil {
		log.Error(pr.err, "pod list failed — keeping pvc-protection finalizer (fail closed)",
			"pvc", pvc.Namespace+"/"+pvc.Name, "cached", ok)
		return false
	}
	if pr.claims[pvc.Name] {
		return false // still referenced — the finalizer is doing its job
	}
	// Fresh re-proof right before the destructive patch. Inside a multi-PVC
	// auditStuckTerminating sweep, reuse a single live quorum per-NS scan
	// across fresh claim checks AND pvcMountThreatenableWithCensus
	// (bypassing WarmPods and scanning all Pod phases including Failed).
	var freshClaims map[string]bool
	var err error
	if census.batchUnstickFresh {
		prLive, liveErr, liveCached := census.probeNamespacePodClaimsLive(ctx, j, pvc.Namespace)
		if liveErr != nil {
			if !liveCached && ctx.Err() == nil && !errors.Is(liveErr, context.Canceled) {
				metrics.IncError(j.queue)
			}
			log.Error(liveErr, "fresh pod re-query failed — keeping pvc-protection finalizer (fail closed)",
				"pvc", pvc.Namespace+"/"+pvc.Name, "cached", liveCached)
			return false
		}
		freshClaims = prLive.liveClaims
	} else {
		freshClaims, err = j.claimedPVCNamesLive(ctx, pvc.Namespace)
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
				metrics.IncError(j.queue)
			}
			log.Error(err, "fresh pod re-query failed — keeping pvc-protection finalizer (fail closed)",
				"pvc", pvc.Namespace+"/"+pvc.Name)
			return false
		}
	}
	if freshClaims[pvc.Name] {
		log.Info("SKIP: claim mounted since the audit scan — finalizer stays",
			"pvc", pvc.Namespace+"/"+pvc.Name)
		return false
	}
	// The live-pod scan sees only non-terminal claimants — a Failed
	// pod on a node that stopped reporting can still hold the mount,
	// and an attached VolumeAttachment on the claim's PV proves the
	// volume outlives the pod scan. Either keeps the finalizer.
	if j.pvcMountThreatenableWithCensus(ctx, pvc, census) {
		return false
	}
	now := j.now.Now()
	payload, err := kube.MergePatchFinalizers(pvc.ResourceVersion, nil)
	if err != nil {
		metrics.IncError(j.queue)
		return false
	}
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:     j.cs,
		Obj:    pvc,
		Action: "strip-pvc-protection-finalizer",
		Now:    now,
	}, func(ctx context.Context) error {
		_, perr := j.cs.CoreV1().PersistentVolumeClaims(pvc.Namespace).Patch(ctx,
			pvc.Name, types.MergePatchType, payload, metav1.PatchOptions{})
		return perr
	})
	if err != nil {
		switch {
		case apierrors.IsNotFound(err):
			// The claim is gone — nothing left to protect; treat as
			// resolved so the stuck gauge does not count it.
			log.Info("SKIP: pvc-protection target already gone — raced with an external delete",
				"pvc", pvc.Namespace+"/"+pvc.Name)
			return true
		case apierrors.IsConflict(err):
			// The resourceVersion pin fired — the claim changed
			// since the census; retry next sweep.
			log.Info("SKIP: pvc-protection target changed since the list — retry next sweep",
				"pvc", pvc.Namespace+"/"+pvc.Name)
			return false
		case apierrors.IsForbidden(err):
			log.V(1).Info("SKIP: pvc-protection patch forbidden (403) — least-privilege RBAC",
				"pvc", pvc.Namespace+"/"+pvc.Name)
			return false
		}
		if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
			metrics.IncError(j.queue)
		}
		log.Error(err, "pvc-protection finalizer strip failed",
			"pvc", pvc.Namespace+"/"+pvc.Name)
		return false
	}
	if !executed {
		return false
	}
	log.Info("PATCH-FINALIZER: stuck PVC unreferenced by every live pod — removing pvc-protection",
		"pvc", pvc.Namespace+"/"+pvc.Name,
		"terminatingFor", now.Sub(pvc.DeletionTimestamp.Time).Truncate(time.Minute))
	return true
}

// pvcMountThreatenable reports whether the claim's volume may still
// be mounted despite zero live pod claimants — the two blind spots
// of the claimedPVCNames scan. Both checks fail CLOSED: any read
// error answers "still mounted" and keeps the finalizer.
//
//   - A Failed pod on a node that stopped reporting Ready (or is
//     gone entirely) may never have released the mount — terminal
//     phase only proves release once kubelet confirms it.
//   - A VolumeAttachment bound to the claim's PV that still reports
//     attached proves the kubelet-side mount outlives the pod scan.
func (j *failedJobsJanitor) pvcMountThreatenable(ctx context.Context,
	pvc *metav1.PartialObjectMetadata) bool {
	return j.pvcMountThreatenableWithCensus(ctx, pvc, nil)
}

func (j *failedJobsJanitor) pvcMountThreatenableWithCensus(ctx context.Context,
	pvc *metav1.PartialObjectMetadata, census *pvcCensus) bool {
	if census == nil {
		census = &pvcCensus{}
	}
	log := logf.FromContext(ctx)

	// Resolve the bound PV — metadata-only census objects carry no
	// spec, so the full claim is fetched (rare path: only stuck
	// pvc-protection candidates reach here).
	full, err := j.cs.CoreV1().PersistentVolumeClaims(pvc.Namespace).
		Get(ctx, pvc.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return false // claim already gone — nothing left to protect
	}
	if apierrors.IsForbidden(err) {
		log.V(1).Info("SKIP: full pvc read forbidden (403) — keeping pvc-protection finalizer (fail closed)",
			"pvc", pvc.Namespace+"/"+pvc.Name)
		return true
	}
	if err != nil {
		if ctx.Err() == nil && !errors.Is(err, context.Canceled) {
			metrics.IncError(j.queue)
		}
		log.Error(err, "full pvc read failed — keeping pvc-protection finalizer (fail closed)",
			"pvc", pvc.Namespace+"/"+pvc.Name)
		return true
	}
	pvName := full.Spec.VolumeName

	// VolumeAttachment check: any VA bound to the PV that still
	// reports attached keeps the mount alive.
	if pvName != "" {
		attached, err, cached := j.vaAttachedToPVWithCensus(ctx, census, pvName)
		if err != nil {
			if !cached && ctx.Err() == nil && !errors.Is(err, context.Canceled) {
				metrics.IncError(j.queue)
			}
			log.Error(err, "volumeattachment list failed — keeping pvc-protection finalizer (fail closed)",
				"pvc", pvc.Namespace+"/"+pvc.Name, "pv", pvName, "cached", cached)
			return true
		}
		if attached {
			log.Info("SKIP: volumeattachment still attached to the claim's PV — finalizer stays",
				"pvc", pvc.Namespace+"/"+pvc.Name, "pv", pvName)
			return true
		}
	}

	// Failed pods on dead nodes: terminal phase does not prove the
	// kubelet released the mount when the node itself is gone.
	dead, err, cached := j.failedPodOnDeadNodeWithCensus(ctx, census, pvc.Namespace, pvc.Name)
	if err != nil {
		if !cached && ctx.Err() == nil && !errors.Is(err, context.Canceled) {
			metrics.IncError(j.queue)
		}
		log.Error(err, "dead-node pod scan failed — keeping pvc-protection finalizer (fail closed)",
			"pvc", pvc.Namespace+"/"+pvc.Name, "cached", cached)
		return true
	}
	if dead != "" {
		log.Info("SKIP: failed pod on unreachable node may still hold the mount — finalizer stays",
			"pvc", pvc.Namespace+"/"+pvc.Name, "pod", dead)
		return true
	}
	return false
}

// vaAttachedToPV reports whether any VolumeAttachment bound to pv
// still reports attached (Status.Attached true, or attached state
// unknown while the VA is not terminating — fail closed).
func (j *failedJobsJanitor) vaAttachedToPV(ctx context.Context,
	pvName string) (bool, error) {
	attached, err, _ := j.vaAttachedToPVWithCensus(ctx, nil, pvName)
	return attached, err
}

func (j *failedJobsJanitor) vaAttachedToPVWithCensus(ctx context.Context,
	census *pvcCensus, pvName string) (bool, error, bool) {
	if census == nil {
		census = &pvcCensus{}
	}
	vas, err, cached := census.listVolumeAttachments(ctx, j)
	if err != nil {
		return false, err, cached
	}
	for i := range vas {
		v := &vas[i]
		if v.Spec.Source.PersistentVolumeName == nil ||
			*v.Spec.Source.PersistentVolumeName != pvName {
			continue
		}
		if v.Status.Attached {
			return true, nil, cached
		}
		// Unknown attach state on a live VA: the attacher has not
		// confirmed detach — treat as still mounted.
		if v.DeletionTimestamp == nil {
			return true, nil, cached
		}
	}
	return false, nil, cached
}

// failedPodOnDeadNode returns the name of a Failed pod in ns that
// claims pvcName and sits on a node that is not Ready (or missing
// entirely). Returns "" when no such pod exists.
func (j *failedJobsJanitor) failedPodOnDeadNode(ctx context.Context,
	ns, pvcName string) (string, error) {
	pod, err, _ := j.failedPodOnDeadNodeWithCensus(ctx, nil, ns, pvcName)
	return pod, err
}

func (j *failedJobsJanitor) failedPodOnDeadNodeWithCensus(ctx context.Context,
	census *pvcCensus, ns, pvcName string) (string, error, bool) {
	if census == nil {
		census = &pvcCensus{}
	}
	pr, err, cached := census.probeNamespacePodClaimsLive(ctx, j, ns)
	if err != nil {
		return "", err, cached
	}
	return pr.deadFailedPodByPVC[pvcName], nil, cached
}
