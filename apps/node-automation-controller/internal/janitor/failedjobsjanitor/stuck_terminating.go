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
//
// Companion files: pvc_census.go (shared per-run censuses), pvc_unstick.go
// (pvc-protection finalizer unstick & mount safety), and
// pvc_terminal_reap.go (blocking terminal pod reap).
package failedjobsjanitor

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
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

	// stuckFinalizerUnstickCap bounds finalizer-strip writes per sweep across
	// PVCs, PVs, VolumeSnapshots, and VolumeSnapshotContents so a mass-delete
	// backlog drains cleanly without bursting the apiserver.
	stuckFinalizerUnstickCap = 20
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
	// Deterministic order over RV="0" lists before applying per-sweep caps.
	slices.SortFunc(pvcs, func(a, b metav1.PartialObjectMetadata) int {
		if c := cmp.Compare(a.Namespace, b.Namespace); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
	reapedTerminalPods := 0
	unstuckWrites := 0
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
				len(p.Finalizers) == 1 && p.Finalizers[0] == pvcProtectionFinalizer &&
				unstuckWrites < stuckFinalizerUnstickCap {
				pr, perr, cached := census.probeNamespacePodClaims(ctx, j, p.Namespace)
				if perr != nil && !cached && ctx.Err() == nil && !errors.Is(perr, context.Canceled) {
					metrics.IncError(j.queue)
				}
				if perr == nil && !pr.anyClaims[p.Name] &&
					j.unstickPVCProtectionWithCensus(ctx, p, census) {
					unstuckWrites++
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
	j.processStuckStorage(ctx, storageLists, now, census, &unstuckWrites, mark)

	// Hygiene: series for resources that finished terminating are
	// deleted, not zeroed — a Set(0) leaves the label triple in
	// /metrics forever, which Prometheus still treats as a live
	// series. Same convention as metrics.ForgetAPIBackend.
	j.stuckEmitted.Prune(metrics.StuckTerminatingResources.DeleteLabelValues)

	log.Info("stuck-terminating audit done", "stuck", stuck)
	return nil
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
