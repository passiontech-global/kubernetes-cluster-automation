// pvc_census.go — per-run shared PVC, PV, VolumeAttachment, NodeReady, and
// per-namespace Pod claim censuses used across stuck_terminating.go,
// pvc_unstick.go, pvc_terminal_reap.go, and workspace_pvc.go.
// Split from stuck_terminating.go.
package failedjobsjanitor

import (
	"context"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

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

// probeNamespacePodClaims lists Pods in ns at most once per census, building
// both the live/dead-node PVC in-use set and the first Failed pod on a
// dead/unknown node per PVC so N stuck PVCs/PVs in one namespace pay O(1)
// Pod lists instead of O(K).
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
