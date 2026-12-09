// snapshot_workloads.go — the workload census readers of the
// per-sweep snapshot: PVCs, StatefulSets, Deployments and
// DaemonSets (split out of snapshot.go — see its header for the
// memoizer contract).
package probefw

import (
	"context"

	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// AllPVCs is the PVC twin — the shared claim census the volume/
// storage checks (resize stalls, stranded localpv pods) read.
func (d *Deps) AllPVCs(ctx context.Context) ([]corev1.PersistentVolumeClaim, error) {
	s := sweepSnap(ctx)
	pvcs, err := s.pvcs.get(ctx, func(bool) ([]corev1.PersistentVolumeClaim, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.PersistentVolumeClaims(d.CS, metav1.NamespaceAll))
	})
	if err != nil {
		return nil, err
	}
	return s.pvcCensusView(ctx, pvcs), nil
}

// AllPersistentVolumes is the PV census twin — cluster-scoped, so
// no namespace arg; the stranded-localpv and VA-cleaner checks
// share one paged read per sweep instead of each listing the whole
// volume fleet.
func (d *Deps) AllPersistentVolumes(ctx context.Context) ([]corev1.PersistentVolume, error) {
	s := sweepSnap(ctx)
	return s.pvs.get(ctx, func(bool) ([]corev1.PersistentVolume, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.PersistentVolumes(d.CS))
	})
}

// AllStatefulSets is the statefulset twin.
func (d *Deps) AllStatefulSets(ctx context.Context) ([]appsv1.StatefulSet, error) {
	s := sweepSnap(ctx)
	return s.statefulSets.get(ctx, func(bool) ([]appsv1.StatefulSet, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.StatefulSets(d.CS, metav1.NamespaceAll))
	})
}

// AllDeployments is the deployment twin.
func (d *Deps) AllDeployments(ctx context.Context) ([]appsv1.Deployment, error) {
	s := sweepSnap(ctx)
	return s.deployments.get(ctx, func(bool) ([]appsv1.Deployment, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.Deployments(d.CS, metav1.NamespaceAll))
	})
}

// AllDaemonSets is the daemonset twin.
func (d *Deps) AllDaemonSets(ctx context.Context) ([]appsv1.DaemonSet, error) {
	s := sweepSnap(ctx)
	return s.daemonSets.get(ctx, func(bool) ([]appsv1.DaemonSet, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.DaemonSets(d.CS, metav1.NamespaceAll))
	})
}

// AllReplicaSets is the metadata-only ReplicaSet census — the
// ownership joins (pod → RS → Deployment resolution, orphan
// detection) read nothing but ObjectMeta, so the read rides
// ListPartialOrFallback: the metadata client's
// PartialObjectMetadata LIST in production, the typed/dynamic
// fallback under the fake-client tests. Memoized like every census —
// the first check to need it pays the one LIST per sweep.
func (d *Deps) AllReplicaSets(ctx context.Context) ([]metav1.PartialObjectMetadata, error) {
	s := sweepSnap(ctx)
	return s.replicaSets.get(ctx, func(bool) ([]metav1.PartialObjectMetadata, error) {
		if typed, ok := s.typedReplicaSets.peek(); ok {
			out := make([]metav1.PartialObjectMetadata, len(typed))
			for i := range typed {
				out[i] = metav1.PartialObjectMetadata{
					TypeMeta:   typed[i].TypeMeta,
					ObjectMeta: typed[i].ObjectMeta,
				}
			}
			return out, nil
		}
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return k8smeta.ListPartialOrFallback(lctx, d.Meta, d.CS, d.Dyn,
			appsv1.SchemeGroupVersion.WithResource("replicasets"),
			metav1.NamespaceAll,
			snapshotListOpts())
	})
}

// AllTypedReplicaSets is the full typed apps/v1 ReplicaSet census —
// lazy like AllReplicaSets, for callers that read spec/status fields
// (replicas, readyReplicas, conditions) rather than ObjectMeta alone.
// Uses snapshotListOpts() (ResourceVersion "0") and memoizes once per
// sweep.
func (d *Deps) AllTypedReplicaSets(ctx context.Context) ([]appsv1.ReplicaSet, error) {
	s := sweepSnap(ctx)
	return s.typedReplicaSets.get(ctx, func(bool) ([]appsv1.ReplicaSet, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.ReplicaSets(d.CS, metav1.NamespaceAll))
	})
}

// AllCronJobs is the batch/v1 CronJob census — lazy like
// AllReplicaSets: only the checks that suspend/audit CronJobs pay
// the LIST, once per sweep.
func (d *Deps) AllCronJobs(ctx context.Context) ([]batchv1.CronJob, error) {
	s := sweepSnap(ctx)
	return s.cronJobs.get(ctx, func(bool) ([]batchv1.CronJob, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.CronJobs(d.CS, metav1.NamespaceAll))
	})
}

// AllJobs is the batch/v1 Job census — lazy like AllCronJobs:
// only the checks that resolve a Job owner (linkerd protocol-stall
// heal, wedged-namespace owner chains) pay the LIST, once per sweep.
func (d *Deps) AllJobs(ctx context.Context) ([]batchv1.Job, error) {
	s := sweepSnap(ctx)
	return s.jobs.get(ctx, func(bool) ([]batchv1.Job, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.Jobs(d.CS, metav1.NamespaceAll))
	})
}

// AllPDBs is the policy/v1 PodDisruptionBudget census — the
// eviction-respecting heals (linkerd outlier, protocol-stall)
// resolve a pod's PDB coverage from it instead of a per-pod GET.
func (d *Deps) AllPDBs(ctx context.Context) ([]policyv1.PodDisruptionBudget, error) {
	s := sweepSnap(ctx)
	return s.pdbs.get(ctx, func(bool) ([]policyv1.PodDisruptionBudget, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.PodDisruptionBudgets(d.CS, metav1.NamespaceAll))
	})
}

// AllStorageClasses is the storage.k8s.io/v1 StorageClass census shared
// across PVC lifecycle and auto-expand checks. Read-only.
func (d *Deps) AllStorageClasses(ctx context.Context) ([]storagev1.StorageClass, error) {
	s := sweepSnap(ctx)
	return s.storageClasses.get(ctx, func(bool) ([]storagev1.StorageClass, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.StorageClasses(d.CS))
	})
}

// AllHPAs is the autoscaling/v2 HorizontalPodAutoscaler census shared across
// scaling and posture checks. Read-only.
func (d *Deps) AllHPAs(ctx context.Context) ([]autoscalingv2.HorizontalPodAutoscaler, error) {
	s := sweepSnap(ctx)
	return s.hpas.get(ctx, func(bool) ([]autoscalingv2.HorizontalPodAutoscaler, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			func(pctx context.Context, opts metav1.ListOptions) ([]autoscalingv2.HorizontalPodAutoscaler, string, error) {
				page, err := d.CS.AutoscalingV2().HorizontalPodAutoscalers(metav1.NamespaceAll).List(pctx, opts)
				if err != nil {
					return nil, "", err
				}
				return page.Items, page.GetContinue(), nil
			})
	})
}

// AllControllerRevisions is the apps/v1 ControllerRevision census across all
// namespaces, shared by rollout-wedge and history-GC checks. Read-only.
func (d *Deps) AllControllerRevisions(ctx context.Context) ([]appsv1.ControllerRevision, error) {
	s := sweepSnap(ctx)
	return s.controllerRevisions.get(ctx, func(bool) ([]appsv1.ControllerRevision, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.ControllerRevisions(d.CS, metav1.NamespaceAll))
	})
}

// AllCSINodes is the storage.k8s.io/v1 CSINode census across the cluster.
// Read-only.
func (d *Deps) AllCSINodes(ctx context.Context) ([]storagev1.CSINode, error) {
	s := sweepSnap(ctx)
	return s.csiNodes.get(ctx, func(bool) ([]storagev1.CSINode, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			func(pctx context.Context, opts metav1.ListOptions) ([]storagev1.CSINode, string, error) {
				page, err := d.CS.StorageV1().CSINodes().List(pctx, opts)
				if err != nil {
					return nil, "", err
				}
				return page.Items, page.GetContinue(), nil
			})
	})
}

// AllVolumeAttachments is the storage.k8s.io/v1 VolumeAttachment census
// across the cluster. Read-only.
func (d *Deps) AllVolumeAttachments(ctx context.Context) ([]storagev1.VolumeAttachment, error) {
	s := sweepSnap(ctx)
	return s.volumeAttachments.get(ctx, func(bool) ([]storagev1.VolumeAttachment, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.VolumeAttachments(d.CS))
	})
}

// AllCSIStorageCapacities is the storage.k8s.io/v1 CSIStorageCapacity census
// across the cluster, memoized once per sweep (R12). Read-only.
func (d *Deps) AllCSIStorageCapacities(ctx context.Context) ([]storagev1.CSIStorageCapacity, error) {
	s := sweepSnap(ctx)
	return s.csiStorageCapacities.get(ctx, func(bool) ([]storagev1.CSIStorageCapacity, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			func(pctx context.Context, opts metav1.ListOptions) ([]storagev1.CSIStorageCapacity, string, error) {
				page, err := d.CS.StorageV1().CSIStorageCapacities(metav1.NamespaceAll).List(pctx, opts)
				if err != nil {
					return nil, "", err
				}
				return page.Items, page.GetContinue(), nil
			})
	})
}

// AllCSIDrivers is the storage.k8s.io/v1 CSIDriver census across the cluster,
// memoized once per sweep. Read-only.
func (d *Deps) AllCSIDrivers(ctx context.Context) ([]storagev1.CSIDriver, error) {
	s := sweepSnap(ctx)
	return s.csiDrivers.get(ctx, func(bool) ([]storagev1.CSIDriver, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			func(pctx context.Context, opts metav1.ListOptions) ([]storagev1.CSIDriver, string, error) {
				page, err := d.CS.StorageV1().CSIDrivers().List(pctx, opts)
				if err != nil {
					return nil, "", err
				}
				return page.Items, page.GetContinue(), nil
			})
	})
}
