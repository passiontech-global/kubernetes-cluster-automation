// pvc_auto_expand_heal.go — candidate expansion, runaway guard, PVC /spec patch, and storage sizing helpers for pvc-auto-expand.
// Split from pvc_auto_expand.go.
package pvc

import (
	"cmp"
	"context"
	json "encoding/json/v2"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *pvcAutoExpandCheck) expandCandidates(
	ctx context.Context,
	sc *probefw.SweepContext,
	candidates []*corev1.PersistentVolumeClaim,
	inodeTriggered map[string]bool,
	nonInodeTriggered map[string]bool,
	inodesTotalByPVC map[string]float64,
	now time.Time,
) {
	log := sc.Log
	scMap, defaultSC, ok := c.loadStorageClasses(ctx, log)
	if !ok {
		return
	}
	poolGate := c.queryStoragePoolHeadroom(ctx, log)
	if poolGate.degraded {
		log.Info("VETO: pvc-auto-expand storage-pool headroom check degraded — skipping expansions")
		return
	}

	slices.SortFunc(candidates, func(a, b *corev1.PersistentVolumeClaim) int {
		if d := cmp.Compare(a.Namespace, b.Namespace); d != 0 {
			return d
		}
		return cmp.Compare(a.Name, b.Name)
	})

	expandedCount := 0
	for _, pvc := range candidates {
		if expandedCount >= pvcAutoExpandMaxExpandsPerSweep {
			log.Info("SKIP rest: pvc-auto-expand per-sweep cap reached",
				"cap", pvcAutoExpandMaxExpandsPerSweep)
			break
		}
		key := pvc.Namespace + "/" + pvc.Name

		// Scope ext4_inode_stagnation veto to inode-only triggers so genuine
		// byte/burn-rate space exhaustion on the same PVC can still expand.
		if base := c.inodeExpandBaseline[key]; base != nil && base.stagnated && inodeTriggered[key] && !nonInodeTriggered[key] {
			log.Info("VETO: pvc-auto-expand blocked by ext4_inode_stagnation (inode-only trigger)", "pvc", key)
			continue
		}

		if pvcHasActiveResizeCondition(pvc) {
			log.V(1).Info("skip pvc-auto-expand: resize condition active", "pvc", key)
			continue
		}
		curReq, curCap, sizeOK := pvcCurrentStorage(pvc)
		if !sizeOK {
			continue
		}
		if curCap.Value() > 0 && curReq.Cmp(curCap) > 0 {
			log.V(1).Info("skip pvc-auto-expand: requested > capacity", "pvc", key)
			continue
		}
		if !pvcStorageClassExpandable(pvc, scMap, defaultSC) {
			log.V(1).Info("skip pvc-auto-expand: StorageClass does not allow expansion", "pvc", key)
			continue
		}
		if vetoed, poolMsg := poolGate.vetoForPVC(pvc, scMap, defaultSC); vetoed {
			log.Info("VETO: pvc-auto-expand backing storage-pool/Ceph health veto", "pvc", key, "pool", poolMsg)
			c.emitPausedEvent(ctx, sc, pvc, pvcPoolHeadroomVetoReason,
				fmt.Sprintf("PVC %s auto-expansion vetoed: backing storage pool/Ceph health (%s)", key, poolMsg), now)
			continue
		}

		// Compute baseline & cap before consulting cooldown/budget so invalid
		// or already-capped PVCs never consume a fleet budget grant.
		baselineQty, hasBaseline := pvcBaselineQuantity(ctx, pvc, curCap, curReq)
		maxQty, maxOK := pvcMaxAllowedQuantity(ctx, log, pvc, baselineQty)
		if !maxOK {
			continue
		}

		healKey := probefw.SelfHealKey(CheckNamePVCAutoExpand, key)
		if c.Heals.CooledDown(healKey, pvcAutoExpandCooldown, now) {
			log.V(1).Info("skip pvc-auto-expand: inside 6h cooldown", "pvc", key)
			continue
		}

		if c.isRunawayPaused(key, now) {
			reasonMsg := fmt.Sprintf("PVC %s auto-expansion paused: >= %d expansions in %s while free space stayed <15%%",
				key, pvcAutoExpandRunawayMax, pvcAutoExpandRunawayWindow)
			c.emitPausedEvent(ctx, sc, pvc, pvcAutoExpandRunawayReason, reasonMsg, now)
			heal.ResolvePolicy(ctx, c.Policy).Escalate(ctx, heal.EscalationEvent{
				SourceModule:      CheckNamePVCAutoExpand,
				Severity:          "warning",
				GuardrailReason:   pvcAutoExpandRunawayReason,
				TargetKind:        "PersistentVolumeClaim",
				TargetNamespace:   pvc.Namespace,
				TargetName:        pvc.Name,
				EvidenceSummary:   reasonMsg,
				ManualRunbookHint: fmt.Sprintf("Inspect workload writing to PVC %s/%s and consider manual cleanup or increasing max capacity", pvc.Namespace, pvc.Name),
			})
			continue
		}

		effectiveCur := curReq
		if curCap.Cmp(effectiveCur) > 0 {
			effectiveCur = curCap
		}
		targetQty := computeExpandedStorage(effectiveCur, maxQty)
		if targetQty.Cmp(effectiveCur) <= 0 {
			c.emitPausedEvent(ctx, sc, pvc, pvcAutoExpandCapReason,
				fmt.Sprintf("PVC %s reached max auto-expand cap (%s); manual review required",
					key, maxQty.String()),
				now)
			continue
		}

		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: healKey, Cooldown: pvcAutoExpandCooldown, Now: now})
		if unverifiable {
			c.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}

		if allowed, reason := c.TryAcquireTarget(ctx, CheckNamePVCAutoExpand, key, now); !allowed {
			c.RefundGrant(ctx, now)
			log.Info("DEFER: pvc-auto-expand target circuit open", "pvc", key, "reason", reason)
			continue
		}

		// Live GET/UID confirmation before patching so a recreated, terminating,
		// already-resizing, or externally-expanded PVC is skipped cleanly.
		livePVC := pvc
		if c.CS != nil {
			fetched, getErr := c.CS.CoreV1().PersistentVolumeClaims(pvc.Namespace).Get(ctx, pvc.Name, metav1.GetOptions{})
			if getErr != nil {
				c.RefundTarget(ctx, CheckNamePVCAutoExpand, key, now)
				c.RefundGrant(ctx, now)
				if !apierrors.IsNotFound(getErr) && !apierrors.IsForbidden(getErr) {
					c.IncError(ctx)
					log.Error(getErr, "pvc-auto-expand live confirm failed", "pvc", key)
				}
				continue
			}
			if (pvc.UID != "" && fetched.UID != pvc.UID) ||
				fetched.DeletionTimestamp != nil ||
				fetched.Status.Phase != corev1.ClaimBound ||
				pvcHasActiveResizeCondition(fetched) {
				c.RefundTarget(ctx, CheckNamePVCAutoExpand, key, now)
				c.RefundGrant(ctx, now)
				continue
			}
			if liveReq, liveCap, liveOK := pvcCurrentStorage(fetched); liveOK {
				liveEff := liveReq
				if liveCap.Cmp(liveEff) > 0 {
					liveEff = liveCap
				}
				if targetQty.Cmp(liveEff) <= 0 {
					c.RefundTarget(ctx, CheckNamePVCAutoExpand, key, now)
					c.RefundGrant(ctx, now)
					continue
				}
			}
			livePVC = fetched
		}

		executed, err := c.patchPVCStorage(ctx, livePVC, targetQty, baselineQty, !hasBaseline, now)
		if err != nil {
			if apierrors.IsNotFound(err) || apierrors.IsForbidden(err) || apierrors.IsConflict(err) {
				if apierrors.IsForbidden(err) {
					log.V(1).Info("WARN: pvc-auto-expand patch forbidden", "pvc", key, "error", err)
				}
				continue
			}
			c.IncError(ctx)
			log.Error(err, "pvc-auto-expand patch failed", "pvc", key, "target", targetQty.String())
			continue
		}
		if !executed {
			continue
		}

		expandedCount++
		c.Heals.Stamp(healKey, now)
		c.recordExpansion(key, now)
		if inodeTriggered[key] && (c.inodeExpandBaseline[key] == nil || !c.inodeExpandBaseline[key].stagnated) {
			preCap := curCap.Value()
			if preCap <= 0 {
				preCap = curReq.Value()
			}
			if c.inodeExpandBaseline == nil {
				c.inodeExpandBaseline = map[string]*pvcInodeExpandBaseline{}
			}
			c.inodeExpandBaseline[key] = &pvcInodeExpandBaseline{
				uid:              livePVC.UID,
				preCapacityBytes: preCap,
				preInodesTotal:   inodesTotalByPVC[key],
				expandedAt:       now,
			}
		}
		metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNamePVCAutoExpand).Inc()
		log.Info("ACTION: expanded PVC storage request",
			"pvc", key, "from", curReq.String(), "to", targetQty.String(), "max", maxQty.String())
	}
}

func (c *pvcAutoExpandCheck) loadStorageClasses(ctx context.Context, log logr.Logger) (map[string]*storagev1.StorageClass, *storagev1.StorageClass, bool) {
	scs, err := c.AllStorageClasses(ctx)
	if err != nil {
		log.Info("WARN: storageclass list failed — pvc-auto-expand heal skipped", "error", err)
		return nil, nil, false
	}
	scMap := make(map[string]*storagev1.StorageClass, len(scs))
	var defaultSC *storagev1.StorageClass
	for i := range scs {
		sc := &scs[i]
		scMap[sc.Name] = sc
		if sc.Annotations["storageclass.kubernetes.io/is-default-class"] == "true" ||
			sc.Annotations["storageclass.beta.kubernetes.io/is-default-class"] == "true" {
			defaultSC = sc
		}
	}
	return scMap, defaultSC, true
}

const pvcAutoExpandHistoryMaxAge = 7 * 24 * time.Hour

func (c *pvcAutoExpandCheck) pruneExpandHistory(
	ctx context.Context,
	now time.Time,
	bytesBreaches map[string]pvcAutoExpandBreach,
	inodeBreaches map[string]pvcAutoExpandBreach,
) {
	for k, rec := range c.expandHistory {
		_, lowBytes := bytesBreaches[k]
		_, lowInodes := inodeBreaches[k]
		if !lowBytes && !lowInodes {
			if (!rec.paused && now.Sub(rec.windowStart) >= pvcAutoExpandRunawayWindow) ||
				now.Sub(rec.windowStart) >= pvcAutoExpandHistoryMaxAge {
				delete(c.expandHistory, k)
			}
		}
	}
	if len(c.expandHistory) == 0 {
		return
	}
	pvcs, err := c.AllPVCs(ctx)
	if err != nil {
		return
	}
	live := make(map[string]bool, len(pvcs))
	for i := range pvcs {
		live[pvcs[i].Namespace+"/"+pvcs[i].Name] = true
	}
	for k := range c.expandHistory {
		if !live[k] {
			delete(c.expandHistory, k)
		}
	}
}

func (c *pvcAutoExpandCheck) isRunawayPaused(key string, now time.Time) bool {
	rec := c.expandHistory[key]
	if rec == nil {
		return false
	}
	if rec.paused {
		return true
	}
	if now.Sub(rec.windowStart) >= pvcAutoExpandRunawayWindow {
		return false
	}
	if rec.count >= pvcAutoExpandRunawayMax {
		rec.paused = true
		return true
	}
	return false
}

func (c *pvcAutoExpandCheck) recordExpansion(key string, now time.Time) {
	rec := c.expandHistory[key]
	if rec == nil || now.Sub(rec.windowStart) >= pvcAutoExpandRunawayWindow {
		c.expandHistory[key] = &pvcExpandRecord{
			windowStart: now,
			count:       1,
		}
		return
	}
	rec.count++
}

func (c *pvcAutoExpandCheck) patchPVCStorage(
	ctx context.Context,
	pvc *corev1.PersistentVolumeClaim,
	targetQty resource.Quantity,
	baselineQty resource.Quantity,
	setBaselineAnno bool,
	now time.Time,
) (bool, error) {
	patch := map[string]any{
		"spec": map[string]any{
			"resources": map[string]any{
				"requests": map[string]any{
					string(corev1.ResourceStorage): targetQty.String(),
				},
			},
		},
	}
	var annoPatchBytes []byte
	if setBaselineAnno {
		patch["metadata"] = map[string]any{
			"annotations": map[string]any{
				annoPVCAutoExpandBaseline: baselineQty.String(),
			},
		}
		annoPatchBytes, _ = kube.MergePatchAnnos(map[string]any{
			annoPVCAutoExpandBaseline: baselineQty.String(),
		})
	}
	key := pvc.Namespace + "/" + pvc.Name
	patchBytes, err := json.Marshal(patch)
	if err != nil {
		c.RefundTarget(ctx, CheckNamePVCAutoExpand, key, now)
		c.RefundGrant(ctx, now)
		return false, fmt.Errorf("marshal pvc expand patch: %w", err)
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNamePVCAutoExpand)
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            c.CS,
		Obj:           pvc,
		Action:        "expand-pvc-storage",
		Now:           now,
		Policy:        c.Policy,
		FluxKind:      "pvc",
		FluxKey:       CheckNamePVCAutoExpand + ":" + key,
		BudgetGranted: true,
		TargetModule:  CheckNamePVCAutoExpand,
		TargetKey:     key,
	}, func(pctx context.Context) error {
		_, perr := c.CS.CoreV1().PersistentVolumeClaims(pvc.Namespace).Patch(
			pctx, pvc.Name, types.MergePatchType, patchBytes, metav1.PatchOptions{},
		)
		return perr
	})
	if err != nil || !executed {
		return false, err
	}
	if len(annoPatchBytes) > 0 {
		kube.RecordAnnoPatch(ctx, pvc, annoPatchBytes)
	}
	return true, nil
}

func pvcHasActiveResizeCondition(pvc *corev1.PersistentVolumeClaim) bool {
	for _, cond := range pvc.Status.Conditions {
		if cond.Status != corev1.ConditionTrue {
			continue
		}
		if cond.Type == corev1.PersistentVolumeClaimResizing ||
			cond.Type == corev1.PersistentVolumeClaimFileSystemResizePending {
			return true
		}
	}
	return false
}

func pvcCurrentStorage(pvc *corev1.PersistentVolumeClaim) (req, capQty resource.Quantity, ok bool) {
	if pvc.Spec.Resources.Requests != nil {
		req = pvc.Spec.Resources.Requests[corev1.ResourceStorage]
	}
	if pvc.Status.Capacity != nil {
		capQty = pvc.Status.Capacity[corev1.ResourceStorage]
	}
	if req.Value() <= 0 {
		if capQty.Value() <= 0 {
			return req, capQty, false
		}
		req = capQty
	}
	return req, capQty, true
}

func pvcStorageClassExpandable(
	pvc *corev1.PersistentVolumeClaim,
	scMap map[string]*storagev1.StorageClass,
	defaultSC *storagev1.StorageClass,
) bool {
	var sc *storagev1.StorageClass
	if pvc.Spec.StorageClassName == nil {
		sc = defaultSC
	} else if *pvc.Spec.StorageClassName != "" {
		sc = scMap[*pvc.Spec.StorageClassName]
	}
	return sc != nil && sc.AllowVolumeExpansion != nil && *sc.AllowVolumeExpansion
}

func pvcBaselineQuantity(
	ctx context.Context,
	pvc *corev1.PersistentVolumeClaim,
	curCap, curReq resource.Quantity,
) (resource.Quantity, bool) {
	if raw := strings.TrimSpace(kube.EffectiveAnno(ctx, pvc, annoPVCAutoExpandBaseline)); raw != "" {
		if q, err := resource.ParseQuantity(raw); err == nil && q.Value() > 0 {
			return q, true
		}
	}
	if curCap.Value() > 0 {
		return curCap, false
	}
	return curReq, false
}

func pvcMaxAllowedQuantity(
	ctx context.Context,
	log logr.Logger,
	pvc *corev1.PersistentVolumeClaim,
	baseline resource.Quantity,
) (resource.Quantity, bool) {
	for _, annoKey := range []string{kube.AnnoPVCAutoExpandMaxSize, annoPVCAutoExpandMax} {
		if raw := strings.TrimSpace(kube.EffectiveAnno(ctx, pvc, annoKey)); raw != "" {
			q, err := resource.ParseQuantity(raw)
			if err != nil || q.Value() <= 0 {
				log.Info("WARN: invalid pvc-auto-expand max annotation — skipping expansion",
					"pvc", pvc.Namespace+"/"+pvc.Name, "annotation", annoKey, "value", raw)
				return resource.Quantity{}, false
			}
			return q, true
		}
	}
	bVal := baseline.Value()
	if bVal <= 0 {
		return resource.Quantity{}, false
	}
	var maxBytes int64
	if bVal > math.MaxInt64/pvcAutoExpandDefaultCapMult {
		maxBytes = math.MaxInt64
	} else {
		maxBytes = bVal * pvcAutoExpandDefaultCapMult
	}
	return *resource.NewQuantity(maxBytes, resource.BinarySI), true
}

func computeExpandedStorage(cur, maxQty resource.Quantity) resource.Quantity {
	curBytes := cur.Value()
	delta := curBytes / 4
	if delta < pvcAutoExpandOneGiB {
		delta = pvcAutoExpandOneGiB
	}
	var targetBytes int64
	if curBytes > math.MaxInt64-delta {
		targetBytes = math.MaxInt64
	} else {
		targetBytes = curBytes + delta
	}
	// Round up to clean MiB boundary (GiB quantities format cleanly as Gi when exact).
	var roundedBytes int64
	if targetBytes > math.MaxInt64-(pvcAutoExpandOneMiB-1) {
		roundedBytes = (math.MaxInt64 / pvcAutoExpandOneMiB) * pvcAutoExpandOneMiB
	} else {
		roundedBytes = ((targetBytes + pvcAutoExpandOneMiB - 1) / pvcAutoExpandOneMiB) * pvcAutoExpandOneMiB
	}
	if roundedBytes > maxQty.Value() {
		roundedBytes = maxQty.Value()
	}
	return *resource.NewQuantity(roundedBytes, resource.BinarySI)
}

type storagePoolHeadroomGate struct {
	degraded           bool
	cephHasNamedPools  bool
	cephLowByPool      map[string]float64
	cephLowMsg         string
	cephOSDNearfullMsg string
	cephPGStormMsg     string
	openebsLowByPool   map[string]float64
	openebsLowMsg      string
}

func (c *pvcAutoExpandCheck) queryStoragePoolHeadroom(ctx context.Context, log logr.Logger) storagePoolHeadroomGate {
	sw := probefw.PromSweep(ctx, c.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: "ceph_headroom", Query: pvcCephPoolHeadroomQuery},
			{Name: "ceph_headroom_raw", Query: pvcCephPoolRawHeadroomQuery},
			{Name: "openebs_headroom", Query: pvcOpenEBSPoolHeadroomQuery},
			{Name: "ceph_osd_nearfull", Query: pvcCephOSDNearfullQuery, Optional: true},
			{Name: "ceph_pg_storm", Query: pvcCephPGStormQuery, Optional: true},
		},
	})
	if sw.Degraded() {
		log.V(1).Info("pvc-auto-expand pool headroom query degraded", "error", sw.Err)
		return storagePoolHeadroomGate{degraded: true}
	}
	if sw.Skipped() {
		return storagePoolHeadroomGate{}
	}
	gate := storagePoolHeadroomGate{
		cephLowByPool:    make(map[string]float64),
		openebsLowByPool: make(map[string]float64),
	}

	if cephJoined, ok := sw.ByName("ceph_headroom"); ok && cephJoined.Err == nil {
		for _, s := range cephJoined.Samples {
			// Ignore PVC-level metrics (e.g. generic test mocks matching all queries).
			if s.Label("persistentvolumeclaim", "pvc") != "" {
				continue
			}
			poolName := s.Label("name", "pool", "ceph_pool", "storage_pool", "pool_name")
			if poolName != "" {
				gate.cephHasNamedPools = true
			}
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value < 0 || s.Value >= pvcPoolMinFreeRatio {
				continue
			}
			key := strings.ToLower(cmp.Or(poolName, s.Label("pool_id")))
			if key != "" {
				if prev, exists := gate.cephLowByPool[key]; !exists || s.Value < prev {
					gate.cephLowByPool[key] = s.Value
				}
			}
			label := cmp.Or(poolName, s.Label("pool_id"), "ceph-pool")
			if gate.cephLowMsg == "" {
				gate.cephLowMsg = fmt.Sprintf("%s free=%.1f%%", label, s.Value*100)
			}
		}
	}

	// Fallback to raw Ceph headroom when ceph_pool_metadata join returned no
	// named pools (e.g. metadata exporter absent) so low Ceph pools fail closed.
	// Always fail closed if ceph_headroom_raw returned an error.
	if cephRaw, ok := sw.ByName("ceph_headroom_raw"); ok {
		if cephRaw.Err != nil {
			log.V(1).Info("pvc-auto-expand ceph_headroom_raw query failed (fail closed)", "error", cephRaw.Err)
			return storagePoolHeadroomGate{degraded: true}
		}
		if !gate.cephHasNamedPools {
			for _, s := range cephRaw.Samples {
				if s.Label("persistentvolumeclaim", "pvc") != "" {
					continue
				}
				poolName := s.Label("name", "pool", "ceph_pool", "storage_pool", "pool_name")
				if poolName != "" {
					gate.cephHasNamedPools = true
				}
				if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value < 0 || s.Value >= pvcPoolMinFreeRatio {
					continue
				}
				key := strings.ToLower(cmp.Or(poolName, s.Label("pool_id")))
				if key != "" {
					if prev, exists := gate.cephLowByPool[key]; !exists || s.Value < prev {
						gate.cephLowByPool[key] = s.Value
					}
				}
				label := cmp.Or(poolName, s.Label("pool_id"), "ceph-pool")
				if gate.cephLowMsg == "" {
					gate.cephLowMsg = fmt.Sprintf("%s free=%.1f%%", label, s.Value*100)
				}
			}
		}
	}

	// Wave 3 P2 #17: Veto Ceph PVC expansions when any OSD >=85% or PG peering/backfill storm is active.
	if osdRes, ok := sw.ByName("ceph_osd_nearfull"); ok && osdRes.Err == nil {
		for _, s := range osdRes.Samples {
			if s.Label("persistentvolumeclaim", "pvc") != "" {
				continue
			}
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value < 0.85 {
				continue
			}
			osdID := cmp.Or(s.Label("ceph_daemon", "osd", "osd_id", "daemon"), "osd")
			gate.cephOSDNearfullMsg = fmt.Sprintf("hot %s utilization=%.1f%% (>=85%%)", osdID, s.Value*100)
			break
		}
	}
	if pgRes, ok := sw.ByName("ceph_pg_storm"); ok && pgRes.Err == nil {
		for _, s := range pgRes.Samples {
			if s.Label("persistentvolumeclaim", "pvc") != "" {
				continue
			}
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
				continue
			}
			gate.cephPGStormMsg = fmt.Sprintf("PG peering/backfill storm active (%.0f PGs)", s.Value)
			break
		}
	}

	if openebsRes, ok := sw.ByName("openebs_headroom"); ok && openebsRes.Err == nil {
		for _, s := range openebsRes.Samples {
			if s.Label("persistentvolumeclaim", "pvc") != "" {
				continue
			}
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value < 0 || s.Value >= pvcPoolMinFreeRatio {
				continue
			}
			poolName := s.Label("openebs_pool", "pool", "storage_pool", "pool_name")
			if poolName != "" {
				key := strings.ToLower(poolName)
				if prev, exists := gate.openebsLowByPool[key]; !exists || s.Value < prev {
					gate.openebsLowByPool[key] = s.Value
				}
			}
			label := cmp.Or(poolName, "openebs-pool")
			if gate.openebsLowMsg == "" {
				gate.openebsLowMsg = fmt.Sprintf("%s free=%.1f%%", label, s.Value*100)
			}
		}
	}
	return gate
}

func (g storagePoolHeadroomGate) vetoForPVC(
	pvc *corev1.PersistentVolumeClaim,
	scMap map[string]*storagev1.StorageClass,
	defaultSC *storagev1.StorageClass,
) (bool, string) {
	if g.degraded {
		return true, "prometheus degraded"
	}
	if len(g.cephLowByPool) == 0 && g.cephLowMsg == "" && g.cephOSDNearfullMsg == "" && g.cephPGStormMsg == "" &&
		len(g.openebsLowByPool) == 0 && g.openebsLowMsg == "" {
		return false, ""
	}
	sc := pvcStorageClassFor(pvc, scMap, defaultSC)
	if sc == nil {
		return false, ""
	}
	prov := strings.ToLower(sc.Provisioner)
	isCeph := strings.Contains(prov, "ceph") || strings.Contains(prov, "rbd")
	isOpenEBS := strings.Contains(prov, "openebs") || strings.Contains(prov, "mayastor")
	if !isCeph && !isOpenEBS {
		return false, ""
	}

	var poolParam string
	for _, paramKey := range []string{"pool", "poolName", "StoragePool", "storagePool", "dataPool"} {
		if pName := strings.ToLower(strings.TrimSpace(sc.Parameters[paramKey])); pName != "" {
			poolParam = pName
			break
		}
	}

	if isCeph {
		if g.cephOSDNearfullMsg != "" {
			return true, g.cephOSDNearfullMsg
		}
		if g.cephPGStormMsg != "" {
			return true, g.cephPGStormMsg
		}
		if poolParam != "" {
			if ratio, ok := g.cephLowByPool[poolParam]; ok {
				return true, fmt.Sprintf("%s free=%.1f%%", poolParam, ratio*100)
			}
			if g.cephHasNamedPools {
				return false, ""
			}
			// Pool-name mapping is unavailable (e.g. only numeric pool_id exists): fail closed.
			if g.cephLowMsg != "" {
				return true, g.cephLowMsg
			}
			return false, ""
		}
		if g.cephLowMsg != "" {
			return true, g.cephLowMsg
		}
		return false, ""
	}

	if poolParam != "" {
		if ratio, ok := g.openebsLowByPool[poolParam]; ok {
			return true, fmt.Sprintf("%s free=%.1f%%", poolParam, ratio*100)
		}
		if len(g.openebsLowByPool) > 0 {
			return false, ""
		}
	}
	if g.openebsLowMsg != "" {
		return true, g.openebsLowMsg
	}
	return false, ""
}

func pvcStorageClassFor(
	pvc *corev1.PersistentVolumeClaim,
	scMap map[string]*storagev1.StorageClass,
	defaultSC *storagev1.StorageClass,
) *storagev1.StorageClass {
	if pvc == nil {
		return nil
	}
	if pvc.Spec.StorageClassName == nil {
		return defaultSC
	}
	if *pvc.Spec.StorageClassName == "" {
		return nil
	}
	return scMap[*pvc.Spec.StorageClassName]
}
