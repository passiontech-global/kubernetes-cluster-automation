// stateful_holders.go — the stateful split-brain gate: the holder
// checks that decide whether force-detaching a dead node's volumes is
// dangerous (RWO VolumeAttachments, StatefulSet pods) plus the
// signal-only VolumeAttachment forensics log. Pure extraction from
// dead_node_sweeper.go — the safety story lives in doc.go.
package deadnodesweeper

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

// volumeAttachmentCache memoizes the once-per-sweep VolumeAttachment
// listing.
type volumeAttachmentCache = state.SweepMemo[[]storagev1.VolumeAttachment]

// volumeAttachments returns the cluster's VolumeAttachments, listing
// at most once per cache instance.
func (s *deadNodeSweeper) volumeAttachments(ctx context.Context,
	vac *volumeAttachmentCache) ([]storagev1.VolumeAttachment, error) {
	return vac.GetCtx(ctx, func(ctx context.Context) ([]storagev1.VolumeAttachment, error) {
		return kube.ListAll(ctx,
			metav1.ListOptions{Limit: kube.DefaultListPageSize},
			kube.VolumeAttachments(s.cs))
	})
}

// pvCache memoizes the once-per-sweep PersistentVolume census.
type pvCache = state.SweepMemo[map[string][]corev1.PersistentVolumeAccessMode]

// pvAccessModes returns PV name → access modes, listing at most
// once per cache.
func (s *deadNodeSweeper) pvAccessModes(ctx context.Context,
	pc *pvCache) (map[string][]corev1.PersistentVolumeAccessMode, error) {
	return pc.GetCtx(ctx, func(ctx context.Context) (map[string][]corev1.PersistentVolumeAccessMode, error) {
		modes := map[string][]corev1.PersistentVolumeAccessMode{}
		err := kube.ListEach(ctx,
			metav1.ListOptions{Limit: kube.DefaultListPageSize},
			kube.PersistentVolumes(s.cs),
			func(items []corev1.PersistentVolume) error {
				for i := range items {
					modes[items[i].Name] = items[i].Spec.AccessModes
				}
				return nil
			})
		return modes, err
	})
}

// pvcCache memoizes the once-per-sweep PVC census.
type pvcCache = state.SweepMemo[map[string]string]

// pvClaims returns claim→PV bindings, listing at most once per cache.
func (s *deadNodeSweeper) pvClaims(ctx context.Context,
	pc *pvcCache) (map[string]string, error) {
	return pc.GetCtx(ctx, func(ctx context.Context) (map[string]string, error) {
		pvOf := map[string]string{}
		err := kube.ListEach(ctx,
			metav1.ListOptions{Limit: kube.DefaultListPageSize},
			kube.PersistentVolumeClaims(s.cs, metav1.NamespaceAll),
			func(items []corev1.PersistentVolumeClaim) error {
				for i := range items {
					c := &items[i]
					if c.Spec.VolumeName != "" {
						pvOf[c.Namespace+"/"+c.Name] = c.Spec.VolumeName
					}
				}
				return nil
			})
		return pvOf, err
	})
}

// nodeHasStatefulHolders reports whether the node holds
// anything that makes force-detaching its volumes dangerous: a
// VolumeAttachment whose volume carries a ReadWriteOnce or
// ReadWriteOncePod access mode (RWO/RWOP are the single-writer
// contracts a not-really-dead node breaks loudly), a Pod owned by
// a StatefulSet (its identity is volume-bound even when the current
// spec lost the claim), or ANY pod — whatever its controller —
// bound to a PVC whose volume is RWO/RWOP (CloudNativePG Cluster
// pods, bare DB pods, Jobs with claims: none are StatefulSet-owned
// yet all hold single-writer disks). Terminal (Succeeded/Failed) pods
// are excluded — a completed Job pod has released its disk and must
// not pin a dead node's fence forever. A list failure is an error —
// the caller fails closed.
func (s *deadNodeSweeper) nodeHasStatefulHolders(ctx context.Context, nodeName string,
	vac *volumeAttachmentCache, pc *pvcCache, pvC *pvCache, precomputed ...*podHolderSignals) (bool, error) {
	// One PV census for the whole sweep (pvCache): PV-referenced
	// attachments carry only the volume NAME — the access modes
	// live on the PV object itself (inline CSI specs carry their
	// own). PVs are cluster-scoped and number in the dozens, so
	// one paged list per sweep is the cheap shape.
	pvModes, err := s.pvAccessModes(ctx, pvC)
	if err != nil {
		return false, fmt.Errorf("list persistentvolumes: %w", err)
	}
	attachments, err := s.volumeAttachments(ctx, vac)
	if err != nil {
		return false, fmt.Errorf("list volumeattachments: %w", err)
	}
	for i := range attachments {
		if attachments[i].Spec.NodeName == nodeName && volumeAttachmentRWO(&attachments[i], pvModes) {
			return true, nil
		}
	}

	// Fast path: reuse the non-terminal pod signals already collected
	// by stuckTerminatingCensus on the same node to avoid a second Pod LIST.
	if len(precomputed) > 0 && precomputed[0] != nil {
		sig := precomputed[0]
		if sig.hasStatefulSetPod {
			return true, nil
		}
		if len(sig.claimedPVCs) == 0 {
			return false, nil
		}
		claims, claimsErr := s.pvClaims(ctx, pc)
		if claimsErr != nil {
			return false, fmt.Errorf("list persistentvolumeclaims: %w", claimsErr)
		}
		for claimKey := range sig.claimedPVCs {
			pvName, ok := claims[claimKey]
			if !ok {
				continue // unbound claim — no volume to split yet
			}
			if pvSingleWriter(pvName, pvModes) {
				return true, nil
			}
		}
		return false, nil
	}

	// Server-side node filter with the in-code check kept — fake
	// clientsets ignore field selectors (the belt every paged pod
	// list in this codebase wears). One pass decides BOTH holder
	// classes: StatefulSet-owned pods AND any pod bound to an
	// RWO/RWOP claim. The claim→PV census is one cached list per
	// sweep, paid here because the pod scan needs it to resolve
	// claim names to volumes.
	claims, claimsErr := s.pvClaims(ctx, pc)
	if claimsErr != nil {
		return false, fmt.Errorf("list persistentvolumeclaims: %w", claimsErr)
	}
	errStatefulHolderFound := errors.New("stateful holder found")
	err = kube.ListEach(ctx, metav1.ListOptions{
		FieldSelector: "spec.nodeName=" + nodeName +
			",status.phase!=Succeeded,status.phase!=Failed",
		Limit: kube.DefaultListPageSize,
	}, kube.Pods(s.cs, metav1.NamespaceAll),
		func(items []corev1.Pod) error {
			for i := range items {
				p := &items[i]
				if p.Spec.NodeName != nodeName {
					continue
				}
				// Terminal pods are not holders: a completed/failed Job
				// pod (or any Succeeded/Failed pod) no longer writes to
				// its volume, so an RWO claim pinned to it on a
				// confirmed-dead node must not veto fencing forever
				// (wave3.2/stateful-holders). The VolumeAttachment census
				// above still vetoes genuinely attached RWO volumes.
				if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
					continue
				}
				for _, ref := range p.OwnerReferences {
					if ref.Kind == "StatefulSet" {
						return errStatefulHolderFound
					}
				}
				// Walk BOTH pre-provisioned PVC volumes and generic
				// ephemeral ones: an ephemeral volume materializes a
				// PVC named <pod>-<volume> with the same single-writer
				// contract, so resolving only vol.PersistentVolumeClaim
				// would let a node holding an RWO ephemeral disk be
				// force-detached (split-brain write corruption).
				for _, claimName := range kube.PodClaimedPVCs(p) {
					pvName, ok := claims[p.Namespace+"/"+claimName]
					if !ok {
						continue // unbound claim — no volume to split yet
					}
					if pvSingleWriter(pvName, pvModes) {
						return errStatefulHolderFound
					}
				}
			}
			return nil
		})
	if errors.Is(err, errStatefulHolderFound) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("list pods: %w", err)
	}
	return false, nil
}

// modesSingleWriter reports whether modes includes a single-writer
// access mode (ReadWriteOnce or ReadWriteOncePod), failing closed
// when modes is empty (unknown safety).
func modesSingleWriter(modes []corev1.PersistentVolumeAccessMode) bool {
	if len(modes) == 0 {
		return true // empty AccessModes is no evidence either way — fail closed
	}
	for _, mode := range modes {
		if mode == corev1.ReadWriteOnce || mode == corev1.ReadWriteOncePod {
			return true
		}
	}
	return false
}

// pvSingleWriter resolves pvName against pvModes, failing closed
// when the PV is absent from the census or has empty AccessModes.
func pvSingleWriter(pvName string, pvModes map[string][]corev1.PersistentVolumeAccessMode) bool {
	modes, ok := pvModes[pvName]
	if !ok {
		return true // PV absent from the census — fail closed
	}
	return modesSingleWriter(modes)
}

// volumeAttachmentRWO reports whether the attachment's volume carries
// a single-writer access mode (ReadWriteOnce or ReadWriteOncePod —
// RWOP landed in the access-mode enum after the original RWO-only
// check and a not-really-dead node breaks it just as loudly):
// inline CSI specs resolve off their own spec, PV-referenced ones
// off the pvModes census. FAIL CLOSED: a volume whose PV is missing
// from the census, whose AccessModes are empty, or whose source
// carries neither shape cannot prove multi-writer safety — treating
// it as NOT single-writer would let the sweeper force-detach an
// RWO volume off a node that is not really dead (split-brain write
// corruption), so unknown reads as single-writer and vetoes.
func volumeAttachmentRWO(va *storagev1.VolumeAttachment,
	pvModes map[string][]corev1.PersistentVolumeAccessMode) bool {
	if va.Spec.Source.InlineVolumeSpec != nil {
		return modesSingleWriter(va.Spec.Source.InlineVolumeSpec.AccessModes)
	}
	if name := va.Spec.Source.PersistentVolumeName; name != nil {
		return pvSingleWriter(*name, pvModes)
	}
	return true // no resolvable volume source — fail closed
}

// logVolumeAttachments reads the sweep's VolumeAttachment census (the
// cache nodeHasStatefulHolders already filled — never a second list)
// and logs the attachments bound to the node as a forensics signal
// (these are what the taint will force-detach). Never fatal, never
// vetoes a decision.
func (s *deadNodeSweeper) logVolumeAttachments(ctx context.Context, nodeName string,
	vac *volumeAttachmentCache) {
	log := logf.FromContext(ctx)
	attachments, err := s.volumeAttachments(ctx, vac)
	if err != nil {
		log.Error(err, "volumeattachment list failed — signal only", "node", nodeName)
		metrics.IncError(s.queue)
		return
	}
	var names []string
	for i := range attachments {
		if attachments[i].Spec.NodeName == nodeName {
			names = append(names, attachments[i].Name)
		}
	}
	if len(names) > 0 {
		log.Info("node holds volumeattachments — taint will force-detach",
			"node", nodeName, "attachments", names)
	}
}

// fenceNode applies the out-of-service taint to a confirmed-dead node
// and books the split-brain accounting: the signal-only attachment log
// (fed from the sweep's shared VolumeAttachment census), the
// TaintNode patch (a failure is logged + IncError'd here and returns
// so the caller skips the node — fail closed, not failed sweep), the
// without-SNR fence counter with its has_volumes label, and the stale
// skip-flag clear (the fence resolves the hold). A fence without a
// SNR CR is a judgment call even with the override, so alerting sees
// every fence the sweeper decided on its own evidence.
func (s *deadNodeSweeper) fenceNode(ctx context.Context, node *corev1.Node,
	count int, viaSNR, hasVolumes bool, reason string, vac *volumeAttachmentCache) (bool, error) {
	log := logf.FromContext(ctx)
	nodeName := node.Name

	if frozen, why := heal.ResolvePolicy(ctx, nil).PartitionFrozen(); frozen {
		log.Info("SKIP: cluster partition guard frozen — out-of-service taint aborted",
			"node", nodeName, "stuckPods", count, "reason", why)
		return false, nil
	}

	// Live-GET confirmation (C2): never stamp out-of-service from an
	// informer-cached Node snapshot if the node vanished or recovered to
	// Ready=True while probes or holder checks ran.
	live, err := s.cs.CoreV1().Nodes().Get(ctx, nodeName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		log.Info("SKIP: node vanished before fence", "node", nodeName, "stuckPods", count)
		return false, nil
	}
	if err != nil {
		log.Error(err, "live node get failed — out-of-service taint aborted (fail closed)",
			"node", nodeName, "stuckPods", count)
		metrics.IncError(s.queue)
		return false, err
	}
	if kube.NodeReady(live) {
		log.Info("SKIP: node recovered Ready live — out-of-service taint aborted",
			"node", nodeName, "stuckPods", count)
		return false, nil
	}
	if kube.HasTaint(live.Spec.Taints, kube.TaintNodeOutOfService) {
		log.Info("KEEP-TAINT: already out-of-service live", "node", nodeName, "stuckPods", count)
		return false, nil
	}

	now := s.now.Now()
	var fenceHistory []time.Time
	if !s.hardwareBreakerDisabled {
		if kube.HasTaint(live.Spec.Taints, kube.TaintHardwareFailed) {
			log.Info("SKIP: hardware-failed breaker taint active live — out-of-service taint aborted",
				"node", nodeName, "stuckPods", count)
			return false, nil
		}
		fenceHistory = parseFenceHistory(live.Annotations[kube.AnnoFenceHistory])
		if tripped, breakerWhy, _, _ := fenceBreakerTripped(fenceHistory, now); tripped {
			s.tripHardwareBreaker(ctx, live, fenceHistory, breakerWhy, count, now)
			return false, nil
		}
	}

	// Signal only: which volumes will the taint force-detach.
	// Failure here must not veto the taint decision.
	s.logVolumeAttachments(ctx, nodeName, vac)

	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:     s.cs,
		Obj:    live,
		Action: "taint-dead-node-out-of-service",
		Now:    now,
	}, func(ctx context.Context) error {
		return kube.TaintNode(ctx, s.cs, nodeName, kube.TaintNodeOutOfService,
			outOfServiceTaintValue, corev1.TaintEffectNoExecute)
	})
	if err != nil {
		log.Error(err, "out-of-service taint failed", "node", nodeName,
			"stuckPods", count)
		metrics.IncError(s.queue)
		return false, err
	}
	if !executed {
		return false, nil
	}
	if !s.hardwareBreakerDisabled {
		s.recordFenceHistory(ctx, live, fenceHistory, now)
	}
	if !viaSNR {
		hv := strconv.FormatBool(hasVolumes)
		metrics.DeadNodeFencedWithoutSNRTotal.WithLabelValues(nodeName, hv).Inc()
		// Same series hygiene as the gauge sibling: book the tuple so
		// the sweep prunes the series once the node leaves the census
		// (key node\x00has_volumes — a counter series can otherwise
		// only accumulate on node-pool rotation).
		s.fencedWithoutSNREmitted.Emit(nodeName+"\x00"+hv, nodeName, hv)
		metrics.DeadNodeUnfencedStatefulSkipped.DeleteLabelValues(nodeName)
	}
	log.Info("TAINT: node confirmed dead -> out-of-service=nodeshutdown:NoExecute "+
		"(pods force-deleted, volumes detached by node controller)",
		"node", nodeName, "stuckPods", count,
		"evidence", reason, "viaSNR", viaSNR)
	return true, nil
}
