// operator_workqueue_watchdog_csi.go — P1-3 CSI controller sidecar leader
// watchdog extension for operator-workqueue-watchdog.
//
// Dynamically discovers active coordination.k8s.io/v1 Leases matching:
//   - external-attacher-leader-*
//   - external-provisioner-leader-*
//   - external-resizer-leader-*
//   - external-snapshotter-leader-*
//
// Presence-gated: clean no-op when no matching fresh Leases (renewTime < 2m)
// exist. Corroborates each active CSI sidecar Lease against stalled objects
// sustained >= 15m with zero progress:
//   - external-attacher-leader-*: VolumeAttachment status.attached==false >= 10m
//   - external-provisioner-leader-*: Pending non-WaitForFirstConsumer PVC >= 10m
//   - external-resizer-leader-*: Bound PVC resize pending >= 10m
//   - external-snapshotter-leader-*: VolumeSnapshot status.readyToUse!=true >= 15m
//
// Emits CSIControllerWorkqueueStalled Warning Event + watchdog metric
// (node_automation_operator_workqueue_frozen) and bounces the leader pod via
// 1h persisted Lease cooldown + heal.Allowed (PersistedCooledDown) + maintenance
// mutex + EvictPodV.
package apiserver

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

type csiSidecarKind uint8

const (
	csiKindNone csiSidecarKind = iota
	csiKindAttacher
	csiKindProvisioner
	csiKindResizer
	csiKindSnapshotter
)

const (
	csiEventReason           = "CSIControllerWorkqueueStalled"
	csiEventCooldown         = time.Hour
	csiObjectStallMinAge     = 10 * time.Minute
	csiSnapshotStallMinAge   = 15 * time.Minute
	csiSustainedZeroProgMin  = 15 * time.Minute
	csiReasonAttacherStalled = "csi_volume_attachment_stalled"
	csiReasonProvPVCPending  = "csi_provisioner_pvc_pending"
	csiReasonResizerStalled  = "csi_resizer_pvc_stalled"
	csiReasonSnapshotStalled = "csi_snapshotter_stalled"
)

type csiLeaseEntry struct {
	lease  *coordinationv1.Lease
	kind   csiSidecarKind
	suffix string
	opName string
}

type csiZeroProgTrack struct {
	sig   string
	since time.Time
}

type csiStalledItem struct {
	objKey    string
	sig       string
	reason    string
	desc      string
	regarding corev1.ObjectReference
}

func (p *operatorWorkqueueCheck) scanCSISidecarLeases(
	ctx context.Context,
	sc *probefw.SweepContext,
	now time.Time,
) {
	log := sc.Log
	rep := &sc.Report
	emitted := sc.Check.Emitted()
	sc.Check.EventCooldown().PruneExpired(now, csiEventCooldown)

	leases, err := p.AllLeases(ctx)
	if err != nil {
		for k, lv := range emitted.Last() {
			if isCSIOperatorName(k) {
				rep.Carry(k, lv)
			}
		}
		rep.InfraErr(fmt.Errorf("list csi leases: %w", err))
		return
	}

	fetchedAt := p.LeasesFetchedAt(ctx)
	var active []csiLeaseEntry
	for i := range leases {
		l := &leases[i]
		kind, suffix := classifyCSILease(l.Name)
		if kind == csiKindNone {
			continue
		}
		if l.Spec.RenewTime == nil || fetchedAt.Sub(l.Spec.RenewTime.Time) >= operatorLeaseMaxAge {
			continue
		}
		active = append(active, csiLeaseEntry{
			lease:  l,
			kind:   kind,
			suffix: suffix,
			opName: l.Name,
		})
	}

	if len(active) == 0 {
		p.csiZeroProg = nil
		p.csiObjFirstSeen.Prune(func(string) bool { return false })
		return
	}
	if p.csiZeroProg == nil {
		p.csiZeroProg = map[string]csiZeroProgTrack{}
	}

	slices.SortFunc(active, func(a, b csiLeaseEntry) int {
		if x := cmp.Compare(a.lease.Namespace, b.lease.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.lease.Name, b.lease.Name)
	})

	liveTrackKeys := map[string]bool{}
	liveObjFSKeys := map[string]bool{}
	var failedFSPrefixes []string

	needAttacher := false
	needPVC := false
	needSnapshot := false
	for _, entry := range active {
		switch entry.kind {
		case csiKindAttacher:
			needAttacher = true
		case csiKindProvisioner, csiKindResizer:
			needPVC = true
		case csiKindSnapshotter:
			needSnapshot = true
		}
	}

	var vas []storagev1.VolumeAttachment
	var vaErr error
	if needAttacher {
		vas, vaErr = p.AllVolumeAttachments(ctx)
		if vaErr != nil && !apierrors.IsForbidden(vaErr) {
			rep.InfraErr(fmt.Errorf("list volumeattachments (csi): %w", vaErr))
		}
	}

	var pvcs []corev1.PersistentVolumeClaim
	var pvcErr error
	var scs []storagev1.StorageClass
	var scErr error
	if needPVC {
		pvcs, pvcErr = p.AllPVCs(ctx)
		if pvcErr != nil && !apierrors.IsForbidden(pvcErr) {
			rep.InfraErr(fmt.Errorf("list pvcs (csi): %w", pvcErr))
		}
		scs, scErr = p.AllStorageClasses(ctx)
		if scErr != nil && !apierrors.IsForbidden(scErr) {
			rep.InfraErr(fmt.Errorf("list storageclasses (csi): %w", scErr))
		}
	}

	var snaps, snapClasses, snapContents []unstructured.Unstructured
	snapAvail := false
	snapBlocked := false
	snapClassBlocked := false
	snapContentBlocked := false
	if needSnapshot {
		snaps, snapAvail, snapBlocked = p.ListOptionalCRD(ctx, log, k8smeta.GVRVolumeSnapshot, probefw.OptionalCRDOpts{
			Kind:       "VolumeSnapshot",
			SummaryRep: rep,
		})
		if snapAvail && !snapBlocked && len(snaps) > 0 {
			snapClasses, _, snapClassBlocked = p.ListOptionalCRD(ctx, log, k8smeta.GVRVolumeSnapshotClass, probefw.OptionalCRDOpts{
				Kind:       "VolumeSnapshotClass",
				SummaryRep: rep,
			})
			snapContents, _, snapContentBlocked = p.ListOptionalCRD(ctx, log, k8smeta.GVRVolumeSnapshotContent, probefw.OptionalCRDOpts{
				Kind:       "VolumeSnapshotContent",
				SummaryRep: rep,
			})
		}
	}

	scByName, defaultSC := indexCSIStorageClasses(scs)
	vscDriverByName, defaultVSCDriver := indexCSIVolumeSnapshotClasses(snapClasses)
	vsContentDriverByName := indexCSIVolumeSnapshotContents(snapContents)

	for _, entry := range active {
		var stalled []csiStalledItem
		evalFailed := false

		switch entry.kind {
		case csiKindAttacher:
			if vaErr != nil {
				evalFailed = true
			} else {
				stalled = p.csiStalledVolumeAttachments(now, entry, vas, liveObjFSKeys)
			}
		case csiKindProvisioner:
			if pvcErr != nil || scErr != nil {
				evalFailed = true
			} else {
				stalled = p.csiStalledPendingPVCs(now, entry, pvcs, scByName, defaultSC, liveObjFSKeys)
			}
		case csiKindResizer:
			if pvcErr != nil || scErr != nil {
				evalFailed = true
			} else {
				stalled = p.csiStalledResizePVCs(now, entry, pvcs, scByName, defaultSC, liveObjFSKeys)
			}
		case csiKindSnapshotter:
			if snapBlocked || snapClassBlocked || snapContentBlocked {
				evalFailed = true
			} else if snapAvail {
				stalled = p.csiStalledSnapshots(now, entry, snaps, vscDriverByName, defaultVSCDriver, vsContentDriverByName, liveObjFSKeys)
			}
		}

		if evalFailed {
			p.carryFrozen(rep, emitted, entry.opName)
			// Keep existing tracks and first-seen timers for this lease/kind on incomplete scan.
			prefix := entry.lease.Namespace + "/" + entry.lease.Name + "/"
			for k := range p.csiZeroProg {
				if strings.HasPrefix(k, prefix) {
					liveTrackKeys[k] = true
				}
			}
			switch entry.kind {
			case csiKindAttacher:
				failedFSPrefixes = append(failedFSPrefixes, "csi/va/")
			case csiKindProvisioner:
				failedFSPrefixes = append(failedFSPrefixes, "csi/pvc-pending/")
			case csiKindResizer:
				failedFSPrefixes = append(failedFSPrefixes, "csi/pvc-resize/")
			case csiKindSnapshotter:
				failedFSPrefixes = append(failedFSPrefixes, "csi/vs/")
			}
			continue
		}

		var frozenReasons []string
		seenReasons := map[string]bool{}
		var sampleStalled *csiStalledItem

		for i := range stalled {
			item := &stalled[i]
			tk := entry.lease.Namespace + "/" + entry.lease.Name + "/" + item.objKey
			liveTrackKeys[tk] = true
			tr, exists := p.csiZeroProg[tk]
			if !exists || tr.sig != item.sig {
				p.csiZeroProg[tk] = csiZeroProgTrack{sig: item.sig, since: now}
				continue
			}
			if now.Sub(tr.since) < csiSustainedZeroProgMin {
				continue
			}
			if !seenReasons[item.reason] {
				seenReasons[item.reason] = true
				frozenReasons = append(frozenReasons, item.reason)
			}
			if sampleStalled == nil {
				sampleStalled = item
			}
		}

		if len(frozenReasons) == 0 {
			continue
		}
		slices.Sort(frozenReasons)
		for _, r := range frozenReasons {
			rep.Emit(operatorWorkqueueFrozenGauge, entry.opName+"/"+r,
				[]string{entry.opName, r}, entry.opName+"/"+r)
		}

		p.emitCSISidecarEvent(ctx, sc, now, entry, frozenReasons, sampleStalled)
		p.healCSISidecarLeader(ctx, log, now, entry, frozenReasons)
	}

	for k := range p.csiZeroProg {
		if !liveTrackKeys[k] {
			delete(p.csiZeroProg, k)
		}
	}
	p.csiObjFirstSeen.Prune(func(k string) bool {
		if liveObjFSKeys[k] {
			return true
		}
		for _, pfx := range failedFSPrefixes {
			if strings.HasPrefix(k, pfx) {
				return true
			}
		}
		return false
	})
}

func (p *operatorWorkqueueCheck) emitCSISidecarEvent(
	ctx context.Context,
	sc *probefw.SweepContext,
	now time.Time,
	entry csiLeaseEntry,
	reasons []string,
	sample *csiStalledItem,
) {
	cdKey := "csi." + entry.lease.Namespace + "." + entry.lease.Name
	note := fmt.Sprintf("CSI controller sidecar Lease %s/%s renewing while objects stalled >=%s (%s)",
		entry.lease.Namespace, entry.lease.Name, csiSustainedZeroProgMin, strings.Join(reasons, ", "))
	if sample != nil && sample.desc != "" {
		note += ": " + sample.desc
	}
	probefw.EmitWarningDeduped(ctx, p.CS, sc.Log, sc.Check.EventCooldown(), cdKey, csiEventCooldown, now, k8sevents.WarningEvent{
		Namespace: entry.lease.Namespace,
		Regarding: corev1.ObjectReference{
			APIVersion: "coordination.k8s.io/v1",
			Kind:       "Lease",
			Namespace:  entry.lease.Namespace,
			Name:       entry.lease.Name,
			UID:        entry.lease.UID,
		},
		Reason:            csiEventReason,
		Note:              note,
		ReportingInstance: sc.Check.CheckName(),
	})
}

func (p *operatorWorkqueueCheck) healCSISidecarLeader(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	entry csiLeaseEntry,
	reasons []string,
) {
	lease := entry.lease
	var target *corev1.Pod
	for _, name := range kube.LeaseHolderPodCandidates(lease) {
		pod, err := p.Pod(ctx, lease.Namespace, name)
		if err != nil {
			p.IncError(ctx)
			log.Info("WARN: csi leader pod lookup failed — heal deferred",
				"lease", lease.Namespace+"/"+lease.Name, "pod", name, "error", err)
			return
		}
		if pod != nil && pod.DeletionTimestamp == nil && pod.Status.Phase == corev1.PodRunning && metav1.GetControllerOf(pod) != nil {
			target = pod
			break
		}
	}
	if target == nil {
		log.Info("no resolvable controller-owned leader pod for stalled CSI sidecar — heal deferred",
			"lease", lease.Namespace+"/"+lease.Name)
		return
	}

	podKey := kube.PodControllerKey(target)
	if heal.PersistedCooledDown(ctx, &p.opHealed, lease, operatorHealAnno, podKey, operatorHealCooldown, now) {
		return
	}

	ctx = heal.WithModuleIfUnset(ctx, CheckNameOperatorWorkqueue)
	proceed, unverifiable, evicted, refused, err := p.EvictPodV(
		ctx, log, &p.opHealed, podKey, operatorHealCooldown, target, now)
	if unverifiable {
		p.IncError(ctx)
		return
	}
	if err != nil {
		if !apierrors.IsForbidden(err) && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) {
			p.IncError(ctx)
		}
		log.Error(err, "csi sidecar leader pod eviction failed",
			"lease", lease.Namespace+"/"+lease.Name, "pod", target.Namespace+"/"+target.Name)
		return
	}
	if !proceed || refused || !evicted {
		return
	}

	for _, r := range reasons {
		operatorWorkqueueHealsTotal.WithLabelValues(entry.opName, r).Inc()
	}
	log.Info("EVICT: stalled CSI sidecar leader pod — forcing re-election",
		"lease", lease.Namespace+"/"+lease.Name,
		"pod", target.Namespace+"/"+target.Name,
		"reasons", strings.Join(reasons, ","))

	if serr := heal.StampPersisted(ctx, lease,
		func(sctx context.Context, data []byte) error {
			_, perr := p.CS.CoordinationV1().Leases(lease.Namespace).
				Patch(sctx, lease.Name, types.MergePatchType, data, metav1.PatchOptions{})
			return perr
		},
		operatorHealAnno, nil, "", now); serr != nil {
		p.IncError(ctx)
		log.Error(serr, "persist csi heal stamp failed", "lease", lease.Namespace+"/"+lease.Name)
	}
	p.InvalidateLeases(ctx)
}

func classifyCSILease(name string) (csiSidecarKind, string) {
	switch {
	case strings.HasPrefix(name, "external-attacher-leader-"):
		return csiKindAttacher, strings.TrimPrefix(name, "external-attacher-leader-")
	case strings.HasPrefix(name, "external-provisioner-leader-"):
		return csiKindProvisioner, strings.TrimPrefix(name, "external-provisioner-leader-")
	case strings.HasPrefix(name, "external-resizer-leader-"):
		return csiKindResizer, strings.TrimPrefix(name, "external-resizer-leader-")
	case strings.HasPrefix(name, "external-snapshotter-leader-"):
		return csiKindSnapshotter, strings.TrimPrefix(name, "external-snapshotter-leader-")
	default:
		return csiKindNone, ""
	}
}

func isCSIOperatorName(key string) bool {
	op, _, _ := strings.Cut(key, "/")
	k, _ := classifyCSILease(op)
	return k != csiKindNone
}
