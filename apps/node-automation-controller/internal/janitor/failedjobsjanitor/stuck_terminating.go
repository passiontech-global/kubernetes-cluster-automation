// stuck_terminating.go — duty 3 of failed-jobs-janitor: the C3b
// stuck-Terminating auditor (detect-only) plus the va-stuck-terminating
// pvc-protection unstick.
//
// Namespaces, PVCs and VolumeAttachments can wedge in Terminating
// forever when the controller that owns a finalizer is gone or itself
// deadlocked (namespace-controller cannot finish an ns whose remaining
// resources need a deleted API service; kubernetes.io/pvc-protection
// waits on a pod that will never exit; a VA's external-attacher
// finalizer never drains once its node is gone). Nothing in-tree
// alerts on it — the object just sits there for days.
//
// The audit marks each resource Terminating >2h on
// node_automation_stuck_terminating_resources and logs its finalizer
// list — the finalizer names the controller that stopped draining, so
// it is the debugging payload. Detection only: finalizers are never
// stripped automatically (a stripped finalizer on a still-mounted
// volume is a data-loss vector) — the sole exception is the va-stuck-terminating
// pvc-protection unstick, which fires only when a per-namespace pod
// scan proves nothing references the claim.
package failedjobsjanitor

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

const (
	// stuckTerminatingMaxAge: a DeletionTimestamp older than this is
	// genuinely stuck — every legitimate finalizer drain (pod exit,
	// PVC unprotect, resourcequota reconcile) finishes in seconds to
	// a couple of minutes.
	stuckTerminatingMaxAge = 2 * time.Hour

	// P1-4: fast unblock via blocking terminal Job/workload pod reap.
	// When a claim has been Terminating >=10m with pvc-protection and all
	// remaining references are finished terminal pods (>=15m since exit,
	// never Failed pods on NotReady/missing nodes) with zero attached VAs,
	// reaping those terminal pods lets KCM drop pvc-protection organically.
	pvcFastUnblockMinAge          = 10 * time.Minute
	pvcTerminalPodMinAge          = 15 * time.Minute
	pvcTerminalPodReapCap         = 10
	pvcTerminalPodReapCooldown    = 30 * time.Minute
	pvcTerminalPodReapEventReason = "StuckPVCTerminalPodReaped"

	// pvcProtectionFinalizer is the in-tree claim-protection finalizer —
	// it drains only after the pvc-protection-controller verifies no pod
	// references the claim; a wedged controller (or a deleted pod whose
	// reference the controller missed) leaves it forever (va-stuck-terminating).
	pvcProtectionFinalizer = "kubernetes.io/pvc-protection"
)

// auditStuckTerminating marks every namespace/PVC/VolumeAttachment
// stuck in Terminating past stuckTerminatingMaxAge on
// metrics.StuckTerminatingResources and logs its finalizers — the
// finalizer list is the debugging payload: it names the controller
// that stopped draining (kubernetes.io/pvc-protection, a wedged
// external-attacher finalizer on a VA whose node is gone, a deleted
// operator's custom finalizer, ...). Detect-only — finalizers are
// never stripped automatically.
//
// Label convention: kind is "Namespace", "PersistentVolumeClaim" or
// "VolumeAttachment". For the cluster-scoped kinds (Namespace,
// VolumeAttachment) the "namespace" label is the empty string —
// there is no containing namespace, and repeating the object name
// would only make the two labels redundant.
func (j *failedJobsJanitor) auditStuckTerminating(ctx context.Context,
	census *pvcCensus) error {
	if census == nil {
		census = &pvcCensus{}
	}
	j.stuckEmitted.Begin() // drop any aborted sweep's leftover emissions
	log := logf.FromContext(ctx)
	now := j.now.Now()

	// All lists land before any series is emitted — a failed later
	// list must not leave the gauge half-populated for an hour, so
	// every census materializes before mark() runs (the PVC read is
	// the shared per-run census — see pvcCensus). Namespaces list
	// TYPED and stay full objects: the audit reads .spec.finalizers
	// — the list the namespace controller actually drains — which
	// metadata lists do not carry.
	nss, err := kube.ListAll(ctx,
		metav1.ListOptions{Limit: kube.DefaultListPageSize, ResourceVersion: "0"},
		kube.Namespaces(j.cs))
	if err != nil {
		return fmt.Errorf("list namespaces: %w", err)
	}
	pvcs, err := census.listPVCs(ctx, j)
	if err != nil {
		return fmt.Errorf("list persistentvolumeclaims: %w", err)
	}
	// VolumeAttachments read metadata-only: name, DeletionTimestamp
	// and finalizers are the audit's entire field set.
	vas, err := k8smeta.ListPartialOrFallback(ctx, j.meta, j.cs, j.dyn,
		storagev1.SchemeGroupVersion.WithResource("volumeattachments"),
		metav1.NamespaceAll,
		metav1.ListOptions{Limit: kube.DefaultListPageSize, ResourceVersion: "0"})
	if err != nil {
		return fmt.Errorf("list volumeattachments: %w", err)
	}
	storageLists, err := j.listStuckStorageCandidates(ctx, census)
	if err != nil {
		return err
	}

	stuck := 0 // tuples re-asserted this sweep (for the done log)
	mark := func(kind, ns, name string, terminatingSince *metav1.Time, finalizers []string) {
		if terminatingSince == nil ||
			now.Sub(terminatingSince.Time) <= stuckTerminatingMaxAge {
			return // not terminating, or still inside the grace window
		}
		j.stuckEmitted.Set(metrics.StuckTerminatingResources, 1,
			stuckTerminatingKey{kind: kind, ns: ns, name: name}, kind, ns, name)
		stuck++
		log.Info("STUCK: still Terminating past threshold — inspect finalizers",
			"kind", kind, "namespace", ns, "name", name,
			"terminatingFor", now.Sub(terminatingSince.Time).Truncate(time.Minute),
			"finalizers", finalizers)
	}
	for i := range nss {
		n := &nss[i]
		// spec.finalizers is the list the namespace controller drains
		// (metadata.finalizers is not what wedges a Terminating ns).
		mark("Namespace", "", n.Name, n.DeletionTimestamp, nsFinalizerNames(n))
	}
	nss = nil
	// va-stuck-terminating: a PVC wedged past the threshold whose ONLY finalizer is
	// kubernetes.io/pvc-protection is stuck waiting on the protection
	// controller to prove no pod uses it — when zero pods in the
	// namespace still reference it, the finalizer is stripped. The
	// per-namespace reference scan rides the run-shared census — the
	// orphan-PVC pass runs the identical pod scan in the same run.
	census.batchUnstickFresh = true
	reapedTerminalPods := 0
	for i := range pvcs {
		p := &pvcs[i]
		// P1-4 (default-ON): for any Terminating PVC aged >=10m carrying
		// kubernetes.io/pvc-protection, reap eligible blocking terminal pods
		// (Succeeded, or Failed on a Ready node, aged >=15m since completion)
		// first so KCM drops pvc-protection organically.
		if p.DeletionTimestamp != nil &&
			slices.Contains(p.Finalizers, pvcProtectionFinalizer) {
			if now.Sub(p.DeletionTimestamp.Time) >= pvcFastUnblockMinAge &&
				reapedTerminalPods < pvcTerminalPodReapCap {
				reapedTerminalPods += j.reapBlockingTerminalPVCPodsWithCensus(
					ctx, p, census, now, pvcTerminalPodReapCap-reapedTerminalPods)
			}
			// Fallback strictly when >2h Terminating AND zero pods of ANY
			// phase reference the claim: strip sole pvc-protection finalizer.
			if now.Sub(p.DeletionTimestamp.Time) > stuckTerminatingMaxAge &&
				len(p.Finalizers) == 1 && p.Finalizers[0] == pvcProtectionFinalizer {
				pr, perr, cached := census.probeNamespacePodClaims(ctx, j, p.Namespace)
				if perr != nil && !cached {
					metrics.IncError(j.queue)
				}
				if perr == nil && !pr.anyClaims[p.Name] &&
					j.unstickPVCProtectionWithCensus(ctx, p, census) {
					continue
				}
			}
		}
		mark("PersistentVolumeClaim", p.Namespace, p.Name, p.DeletionTimestamp, p.Finalizers)
	}
	pvcs = nil
	// VolumeAttachments: the volumeattachment-cleaner refuses to
	// touch a VA already Terminating — the wedged attacher finalizer
	// is exactly what this audit exists to surface.
	for i := range vas {
		v := &vas[i]
		mark("VolumeAttachment", "", v.Name, v.DeletionTimestamp, v.Finalizers)
	}
	vas = nil
	j.processStuckStorage(ctx, storageLists, now, census, mark)

	// Hygiene: series for resources that finished terminating are
	// deleted, not zeroed — a Set(0) leaves the label triple in
	// /metrics forever, which Prometheus still treats as a live
	// series. Same convention as metrics.ForgetAPIBackend.
	j.stuckEmitted.Prune(metrics.StuckTerminatingResources.DeleteLabelValues)

	log.Info("stuck-terminating audit done", "stuck", stuck)
	return nil
}

// pvcUseProbe caches one namespace's "who still claims what" verdict
// per audit pass — a shared failure must not be re-listed per PVC.
type pvcUseProbe struct {
	claims map[string]bool // claim names still referenced by a live pod
	err    error
}

// pvcCensus is the per-run read-share between sweepOrphanWorkspacePVCs
// and auditStuckTerminating: both duties walk the SAME cluster-wide
// PVC list and both run the same per-namespace "which claims do live
// pods still reference" pod scan (claimedPVCNames and the
// unstickPVCProtection probe are identical reads) — the census pays
// the PVC list once per run and hands both duties one claims map.
// The PVC read is metadata-only (ListPartialOrFallback): every field
// both duties touch — labels, ownerRefs, finalizers, timestamps,
// UID, and the ResourceVersion the unstick patch carries — is
// ObjectMeta, so the census pays PartialObjectMetadata bytes instead
// of full claim bodies. A nil census (a test driving a single duty)
// builds a private one — same reads, just unshared.
type pvcCensus struct {
	pvcs              []metav1.PartialObjectMetadata
	pvcsErr           error
	pvcsSet           bool
	pvs               []corev1.PersistentVolume
	pvsErr            error
	pvsSet            bool
	nsClaims          map[string]pvcUseProbe
	batchUnstickFresh bool
	nsPodClaims       map[string]nsPodClaimsProbe
	nsPodClaimsLive   map[string]nsPodClaimsProbe
	vas               []storagev1.VolumeAttachment
	vasErr            error
	vasSet            bool
	nodeReady         map[string]bool
	nodeReadyErr      error
	nodeReadySet      bool
}

type nsPodClaimsProbe struct {
	inUseClaims        map[string]bool
	liveClaims         map[string]bool          // Pending / Running / Unknown pods
	anyClaims          map[string]bool          // any Pod phase referencing the claim
	deadFailedPodByPVC map[string]string        // first Failed pod on NotReady/missing node
	terminalPodsByPVC  map[string][]*corev1.Pod // Succeeded OR Failed on Ready node
	readyNodes         map[string]bool
	err                error
}

// listPVCs returns the shared cluster-wide PVC metadata census,
// listing on first call only.
func (c *pvcCensus) listPVCs(ctx context.Context,
	j *failedJobsJanitor) ([]metav1.PartialObjectMetadata, error) {
	if !c.pvcsSet {
		c.pvcsSet = true
		c.pvcs, c.pvcsErr = k8smeta.ListPartialOrFallback(ctx, j.meta, j.cs, j.dyn,
			corev1.SchemeGroupVersion.WithResource("persistentvolumeclaims"),
			metav1.NamespaceAll,
			metav1.ListOptions{Limit: kube.DefaultListPageSize, ResourceVersion: "0"})
	}
	return c.pvcs, c.pvcsErr
}

// listPVs returns the shared cluster-wide PersistentVolume census,
// listing on first call only.
func (c *pvcCensus) listPVs(ctx context.Context,
	j *failedJobsJanitor) ([]corev1.PersistentVolume, error) {
	if !c.pvsSet {
		c.pvsSet = true
		c.pvs, c.pvsErr = kube.ListAll(ctx,
			metav1.ListOptions{Limit: kube.DefaultListPageSize, ResourceVersion: "0"},
			kube.PersistentVolumes(j.cs))
	}
	return c.pvs, c.pvsErr
}

// listVolumeAttachments returns the shared cluster-wide VolumeAttachment
// census (quorum ListAll, no ResourceVersion="0"), listing on first call
// only. cached reports whether this call hit the memoized result so
// callers meter list errors once per sweep.
func (c *pvcCensus) listVolumeAttachments(ctx context.Context,
	j *failedJobsJanitor) ([]storagev1.VolumeAttachment, error, bool) {
	cached := c.vasSet
	if !c.vasSet {
		c.vasSet = true
		c.vas, c.vasErr = kube.ListAll(ctx,
			metav1.ListOptions{Limit: kube.DefaultListPageSize},
			kube.VolumeAttachments(j.cs))
	}
	return c.vas, c.vasErr, cached
}

// readyNodes returns the shared node-name -> NodeReady map (quorum
// ListNodes, no ResourceVersion="0"), listing on first call only. cached
// reports whether this call hit the memoized result so callers meter
// list errors once per sweep.
func (c *pvcCensus) readyNodes(ctx context.Context,
	j *failedJobsJanitor) (map[string]bool, error, bool) {
	cached := c.nodeReadySet
	if !c.nodeReadySet {
		c.nodeReadySet = true
		nodes, err := kube.ListNodesCached(ctx, j.nodeReader, j.cs)
		if err != nil {
			c.nodeReadyErr = err
		} else {
			ready := make(map[string]bool, len(nodes))
			for i := range nodes {
				ready[nodes[i].Name] = kube.NodeReady(&nodes[i])
			}
			c.nodeReady = ready
		}
	}
	return c.nodeReady, c.nodeReadyErr, cached
}

// claims returns the shared per-namespace claims-probe cache.
func (c *pvcCensus) claims() map[string]pvcUseProbe {
	if c.nsClaims == nil {
		c.nsClaims = map[string]pvcUseProbe{}
	}
	return c.nsClaims
}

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
			metrics.IncError(j.queue)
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
			if !liveCached {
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
			metrics.IncError(j.queue)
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
	log.Info("PATCH-FINALIZER: stuck PVC unreferenced by every live pod — removing pvc-protection",
		"pvc", pvc.Namespace+"/"+pvc.Name,
		"terminatingFor", now.Sub(pvc.DeletionTimestamp.Time).Truncate(time.Minute))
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
		}
		metrics.IncError(j.queue)
		log.Error(err, "pvc-protection finalizer strip failed",
			"pvc", pvc.Namespace+"/"+pvc.Name)
		return false
	}
	return executed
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
	if err != nil {
		metrics.IncError(j.queue)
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
			if !cached {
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
		if !cached {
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

// probeNamespacePodClaims lists Pods in ns at most once per census, building
// both the live/dead-node PVC in-use set and the first Failed pod on a
// dead/unknown node per PVC so N stuck PVCs/PVs in one namespace pay O(1)
// Pod lists instead of O(K).
func (j *failedJobsJanitor) reapBlockingTerminalPVCPodsWithCensus(
	ctx context.Context,
	pvc *metav1.PartialObjectMetadata,
	census *pvcCensus,
	now time.Time,
	remainingCap int,
) int {
	if remainingCap <= 0 || pvc.DeletionTimestamp == nil ||
		now.Sub(pvc.DeletionTimestamp.Time) < pvcFastUnblockMinAge ||
		!slices.Contains(pvc.Finalizers, pvcProtectionFinalizer) {
		return 0
	}
	if census == nil {
		census = &pvcCensus{}
	}
	log := logf.FromContext(ctx)

	pr, err, cached := census.probeNamespacePodClaims(ctx, j, pvc.Namespace)
	if err != nil {
		if !cached {
			metrics.IncError(j.queue)
		}
		log.Error(err, "pod census failed — keeping terminal pods (fail closed)",
			"pvc", pvc.Namespace+"/"+pvc.Name, "cached", cached)
		return 0
	}
	if pr.liveClaims[pvc.Name] {
		return 0
	}

	rawCandidates := pr.terminalPodsByPVC[pvc.Name]
	if len(rawCandidates) == 0 {
		return 0
	}

	var agedCandidates []*corev1.Pod
	for _, cand := range rawCandidates {
		if cand.DeletionTimestamp != nil {
			continue
		}
		finishedAt, ok := terminalPodFinishedAt(cand)
		if !ok || finishedAt.After(now) || now.Sub(finishedAt) < pvcTerminalPodMinAge {
			continue
		}
		agedCandidates = append(agedCandidates, cand)
	}
	if len(agedCandidates) == 0 {
		return 0
	}

	// Confirm PVC still exists, is Terminating, carries pvc-protection, and
	// resolve its bound PV name before querying VolumeAttachments or pods.
	fullPVC, err := j.cs.CoreV1().PersistentVolumeClaims(pvc.Namespace).
		Get(ctx, pvc.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return 0
	}
	if err != nil {
		metrics.IncError(j.queue)
		log.Error(err, "full pvc read failed — skipping terminal pod reap (fail closed)",
			"pvc", pvc.Namespace+"/"+pvc.Name)
		return 0
	}
	if fullPVC.DeletionTimestamp == nil ||
		!slices.Contains(fullPVC.Finalizers, pvcProtectionFinalizer) {
		return 0
	}

	if pvName := fullPVC.Spec.VolumeName; pvName != "" {
		attached, vaErr, vaCached := j.vaAttachedToPVWithCensus(ctx, census, pvName)
		if vaErr != nil {
			if !vaCached {
				metrics.IncError(j.queue)
			}
			log.Error(vaErr, "volumeattachment check failed — skipping terminal pod reap (fail closed)",
				"pvc", pvc.Namespace+"/"+pvc.Name, "pv", pvName)
			return 0
		}
		if attached {
			log.Info("SKIP: volumeattachment still attached to bound PV — keeping blocking terminal pod(s)",
				"pvc", pvc.Namespace+"/"+pvc.Name, "pv", pvName)
			return 0
		}
	}

	// Live quorum check against namespace pods right before deleting: any
	// non-terminal pod scheduled since the census aborts the reap.
	freshLive, err := j.claimedPVCNamesLive(ctx, pvc.Namespace)
	if err != nil {
		metrics.IncError(j.queue)
		log.Error(err, "fresh live-pod check failed — skipping terminal pod reap (fail closed)",
			"pvc", pvc.Namespace+"/"+pvc.Name)
		return 0
	}
	if freshLive[pvc.Name] {
		log.Info("SKIP: live pod now references Terminating PVC — keeping terminal pod(s)",
			"pvc", pvc.Namespace+"/"+pvc.Name)
		return 0
	}

	slices.SortFunc(agedCandidates, func(a, b *corev1.Pod) int {
		if x := cmp.Compare(a.Namespace, b.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.Name, b.Name)
	})

	deleted := 0
	for _, cand := range agedCandidates {
		if deleted >= remainingCap {
			break
		}
		live, err := j.cs.CoreV1().Pods(cand.Namespace).Get(ctx, cand.Name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			metrics.IncError(j.queue)
			log.Error(err, "live pod Get failed — skipping terminal pod reap",
				"pod", cand.Namespace+"/"+cand.Name, "pvc", pvc.Namespace+"/"+pvc.Name)
			continue
		}
		if live.DeletionTimestamp != nil || !slices.Contains(kube.PodClaimedPVCs(live), pvc.Name) {
			continue
		}

		// HARD GUARD: ONLY delete Succeeded pods OR Failed pods whose node
		// currently exists AND is NodeReady=True. NEVER delete a Failed pod on
		// a NotReady, unscheduled, or missing node.
		switch live.Status.Phase {
		case corev1.PodSucceeded:
		case corev1.PodFailed:
			if live.Spec.NodeName == "" || !pr.readyNodes[live.Spec.NodeName] {
				continue
			}
			nodeObj, nerr := j.cs.CoreV1().Nodes().Get(ctx, live.Spec.NodeName, metav1.GetOptions{})
			if nerr != nil || !kube.NodeReady(nodeObj) {
				log.Info("SKIP: Failed pod's node is no longer Ready — keeping pod (hard guard)",
					"pod", live.Namespace+"/"+live.Name, "node", live.Spec.NodeName,
					"pvc", pvc.Namespace+"/"+pvc.Name)
				continue
			}
		default:
			continue
		}

		finishedAt, ok := terminalPodFinishedAt(live)
		if !ok || finishedAt.After(now) || now.Sub(finishedAt) < pvcTerminalPodMinAge {
			continue
		}

		ledgerKey := "pvc-term-pod/" + live.Namespace + "/" + live.Name + "/" + string(live.UID)
		proceed, unverifiable := heal.Allowed(ctx, log, heal.GateOpts{
			Verdict:  j.verdict,
			CS:       j.cs,
			Dyn:      j.dyn,
			Heals:    &j.stuckPVCReapHeals,
			Key:      ledgerKey,
			Cooldown: pvcTerminalPodReapCooldown,
			Now:      now,
		})
		if unverifiable {
			metrics.IncError(j.queue)
			return deleted
		}
		if !proceed {
			continue
		}

		delOpts := kube.UIDDeleteOptions(live.UID, "")
		if rv := live.ResourceVersion; rv != "" {
			delOpts.Preconditions.ResourceVersion = &rv
		}
		executed, delErr := heal.DeleteObject(ctx, heal.MutationOpts{
			CS:            j.cs,
			Obj:           live,
			Action:        "reap-blocking-terminal-pvc-pod",
			Now:           now,
			BudgetGranted: true,
		}, func(ctx context.Context) error {
			return j.cs.CoreV1().Pods(live.Namespace).Delete(ctx, live.Name, delOpts)
		})
		if delErr != nil {
			if apierrors.IsNotFound(delErr) || apierrors.IsConflict(delErr) {
				continue
			}
			metrics.IncError(j.queue)
			log.Error(delErr, "terminal pod reap failed",
				"pod", live.Namespace+"/"+live.Name, "pvc", pvc.Namespace+"/"+pvc.Name)
			continue
		}
		if !executed {
			continue
		}

		j.stuckPVCReapHeals.Stamp(ledgerKey, now)
		j.census.MarkPodDeleted(live.UID)
		deleted++
		log.Info("REAP: deleted blocking terminal pod on Terminating PVC",
			"pod", live.Namespace+"/"+live.Name, "phase", live.Status.Phase,
			"pvc", pvc.Namespace+"/"+pvc.Name,
			"finishedFor", now.Sub(finishedAt).Truncate(time.Minute))
		if evErr := k8sevents.EmitWarningEvent(ctx, j.cs, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("pvc-term-pod."+live.Name, ledgerKey, now),
			Namespace: live.Namespace,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "PersistentVolumeClaim",
				Namespace:  fullPVC.Namespace,
				Name:       fullPVC.Name,
				UID:        fullPVC.UID,
			},
			Reason: pvcTerminalPodReapEventReason,
			Note: fmt.Sprintf("Reaped blocking %s pod %s/%s (finished %s ago) holding kubernetes.io/pvc-protection on Terminating PVC %s/%s",
				live.Status.Phase, live.Namespace, live.Name, now.Sub(finishedAt).Truncate(time.Minute), fullPVC.Namespace, fullPVC.Name),
			ReportingInstance: cmp.Or(j.queue, "failed-jobs-janitor"),
			Now:               now,
		}); evErr != nil {
			log.Error(evErr, "StuckPVCTerminalPodReaped event create failed",
				"pod", live.Namespace+"/"+live.Name, "pvc", pvc.Namespace+"/"+pvc.Name)
		}
	}
	if deleted > 0 && census.nsPodClaimsLive != nil {
		delete(census.nsPodClaimsLive, pvc.Namespace)
	}
	return deleted
}

func (c *pvcCensus) probeNamespacePodClaims(ctx context.Context,
	j *failedJobsJanitor, ns string) (nsPodClaimsProbe, error, bool) {
	return c.probeNamespacePodClaimsWithMode(ctx, j, ns, false)
}

// probeNamespacePodClaimsLive performs a fresh quorum pod scan in ns (bypassing
// SharedCensus.WarmPods and scanning all phases including Failed) for
// destructive unstick/PV gates, memoized per census pass.
func (c *pvcCensus) probeNamespacePodClaimsLive(ctx context.Context,
	j *failedJobsJanitor, ns string) (nsPodClaimsProbe, error, bool) {
	return c.probeNamespacePodClaimsWithMode(ctx, j, ns, true)
}

func (c *pvcCensus) probeNamespacePodClaimsWithMode(ctx context.Context,
	j *failedJobsJanitor, ns string, live bool) (nsPodClaimsProbe, error, bool) {

	ready, err, cached := c.readyNodes(ctx, j)
	if err != nil {
		return nsPodClaimsProbe{}, err, cached
	}
	cache := c.nsPodClaims
	if live {
		cache = c.nsPodClaimsLive
	}
	if cache != nil {
		if pr, ok := cache[ns]; ok {
			return pr, pr.err, true
		}
	}
	inUse := map[string]bool{}
	liveClaims := map[string]bool{}
	anyClaims := map[string]bool{}
	deadFailed := map[string]string{}
	terminalPods := map[string][]*corev1.Pod{}
	visitPod := func(p *corev1.Pod) {
		claims := kube.PodClaimedPVCs(p)
		if len(claims) == 0 {
			return
		}
		var isInUse, isLive, isDeadFailed, isTerminalEligible bool
		switch p.Status.Phase {
		case corev1.PodSucceeded:
			isTerminalEligible = true
		case corev1.PodFailed:
			if p.Spec.NodeName != "" {
				if !ready[p.Spec.NodeName] {
					isInUse = true
					isDeadFailed = true
				} else {
					isTerminalEligible = true
				}
			}
		default:
			isInUse = true
			isLive = true
		}
		var pCopy *corev1.Pod
		if isTerminalEligible {
			cObj := *p
			pCopy = &cObj
		}
		for _, claim := range claims {
			anyClaims[claim] = true
			if isInUse {
				inUse[claim] = true
			}
			if isLive {
				liveClaims[claim] = true
			}
			if isDeadFailed && deadFailed[claim] == "" {
				deadFailed[claim] = p.Name
			}
			if pCopy != nil {
				terminalPods[claim] = append(terminalPods[claim], pCopy)
			}
		}
	}
	var listErr error
	if warmPods, warm := j.census.WarmPods(); !live && warm {
		for i := range warmPods {
			if warmPods[i].Namespace == ns {
				visitPod(&warmPods[i])
			}
		}
	} else {
		listErr = kube.ListEach(ctx,
			metav1.ListOptions{Limit: kube.DefaultListPageSize},
			kube.Pods(j.cs, ns),
			func(page []corev1.Pod) error {
				for i := range page {
					visitPod(&page[i])
				}
				return nil
			})
	}
	pr := nsPodClaimsProbe{
		inUseClaims:        inUse,
		liveClaims:         liveClaims,
		anyClaims:          anyClaims,
		deadFailedPodByPVC: deadFailed,
		terminalPodsByPVC:  terminalPods,
		readyNodes:         ready,
		err:                listErr,
	}
	if live {
		if c.nsPodClaimsLive == nil {
			c.nsPodClaimsLive = map[string]nsPodClaimsProbe{}
		}
		c.nsPodClaimsLive[ns] = pr
	} else {
		if c.nsPodClaims == nil {
			c.nsPodClaims = map[string]nsPodClaimsProbe{}
		}
		c.nsPodClaims[ns] = pr
	}
	return pr, pr.err, false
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

// nsFinalizerNames renders .spec.finalizers — the list that actually
// blocks a Terminating namespace — as plain strings for logging.
func nsFinalizerNames(n *corev1.Namespace) []string {
	out := make([]string, 0, len(n.Spec.Finalizers))
	for _, f := range n.Spec.Finalizers {
		out = append(out, string(f))
	}
	return out
}

func terminalPodFinishedAt(p *corev1.Pod) (time.Time, bool) {
	var latest time.Time
	record := func(t time.Time) {
		if t.IsZero() {
			return
		}
		if latest.IsZero() || t.After(latest) {
			latest = t
		}
	}
	for _, csList := range [][]corev1.ContainerStatus{
		p.Status.ContainerStatuses,
		p.Status.InitContainerStatuses,
		p.Status.EphemeralContainerStatuses,
	} {
		for i := range csList {
			if csList[i].State.Terminated != nil {
				record(csList[i].State.Terminated.FinishedAt.Time)
			}
		}
	}
	if !latest.IsZero() {
		return latest, true
	}
	for _, c := range p.Status.Conditions {
		if (c.Type == corev1.PodReady || c.Type == corev1.ContainersReady) &&
			c.Status == corev1.ConditionFalse {
			record(c.LastTransitionTime.Time)
		}
	}
	if !latest.IsZero() {
		return latest, true
	}
	return time.Time{}, false
}
