// pvc_orphan_sts.go — Bound StatefulSet PVC orphan detection (>=7d) and
// strictly opt-in live-confirmed GC for pvc-lifecycle-guard.
package pvc

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

type parsedSTSPVC struct {
	pvc    *corev1.PersistentVolumeClaim
	prefix string
	ord    int
}

// parseOrphanSTSPVCName parses Bound PVC names shaped as <tpl>-<sts>-<ord>.
func parseOrphanSTSPVCName(name string) (prefix string, ord int, ok bool) {
	idx := strings.LastIndexByte(name, '-')
	if idx <= 0 || idx >= len(name)-1 {
		return "", 0, false
	}
	prefix = name[:idx]
	// Require at least <tpl>-<sts> before -<ord>.
	if !strings.ContainsRune(prefix, '-') {
		return "", 0, false
	}
	ordStr := name[idx+1:]
	parsed, err := strconv.Atoi(ordStr)
	if err != nil || parsed < 0 || strconv.Itoa(parsed) != ordStr {
		return "", 0, false
	}
	return prefix, parsed, true
}

func stsMatchesPVCPrefix(sts *appsv1.StatefulSet, prefix string) bool {
	for i := range sts.Spec.VolumeClaimTemplates {
		if sts.Spec.VolumeClaimTemplates[i].Name+"-"+sts.Name == prefix {
			return true
		}
	}
	return false
}

func stsOwnerRefName(pvc *corev1.PersistentVolumeClaim) string {
	for _, ref := range pvc.OwnerReferences {
		if ref.Kind == "StatefulSet" && ref.Name != "" {
			return ref.Name
		}
	}
	return ""
}

func hasExplicitSTSProvenance(pvc *corev1.PersistentVolumeClaim) (stsName string, ok bool) {
	if owner := stsOwnerRefName(pvc); owner != "" {
		return owner, true
	}
	if podName := pvc.Labels["statefulset.kubernetes.io/pod-name"]; podName != "" {
		if idx := strings.LastIndexByte(podName, '-'); idx > 0 {
			return podName[:idx], true
		}
		return "", true
	}
	if pvc.Labels["apps.kubernetes.io/pod-index"] != "" ||
		pvc.Labels["controller-revision-hash"] != "" {
		return "", true
	}
	return "", false
}

func guessSTSNameFromPrefix(prefix string) string {
	if _, rest, ok := strings.Cut(prefix, "-"); ok && rest != "" {
		return rest
	}
	return prefix
}

func (c *pvcLifecycleGuardCheck) scanOrphanStatefulSetPVCs(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	orphanRep *probefw.SweepReport,
	scaledDownRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	pvcs, err := c.AllPVCs(ctx)
	if err != nil {
		if !apierrors.IsForbidden(err) {
			summaryRep.InfraErr(fmt.Errorf("orphan sts pvc list: %w", err))
		}
		orphanRep.CarryLedgerTo(&c.orphanSTSEmitted, "pvc list skipped", summaryRep, nil)
		scaledDownRep.CarryLedgerTo(&c.scaledDownSTSEmitted, "pvc list skipped", summaryRep, nil)
		return
	}
	var candidates []parsedSTSPVC
	for i := range pvcs {
		pvc := &pvcs[i]
		if pvc.DeletionTimestamp != nil || pvc.Status.Phase != corev1.ClaimBound {
			continue
		}
		prefix, ord, ok := parseOrphanSTSPVCName(pvc.Name)
		if !ok {
			continue
		}
		candidates = append(candidates, parsedSTSPVC{pvc: pvc, prefix: prefix, ord: ord})
	}
	if len(candidates) == 0 {
		c.orphanSTSSeen.Prune(func(string) bool { return false })
		c.scaledDownSTSSeen.Prune(func(string) bool { return false })
		return
	}

	stss, stsErr := c.AllStatefulSets(ctx)
	pods, podsErr := c.AllPods(ctx)
	if stsErr != nil || podsErr != nil {
		for _, lerr := range []error{stsErr, podsErr} {
			if lerr != nil && !apierrors.IsForbidden(lerr) {
				summaryRep.InfraErr(fmt.Errorf("orphan sts pvc census: %w", lerr))
				break
			}
		}
		orphanRep.CarryLedgerTo(&c.orphanSTSEmitted, "orphan sts pvc census skipped", summaryRep, nil)
		scaledDownRep.CarryLedgerTo(&c.scaledDownSTSEmitted, "orphan sts pvc census skipped", summaryRep, nil)
		return
	}

	mountedPVCs := map[string]bool{}
	for i := range pods {
		pod := &pods[i]
		if kube.IsPodDeleted(ctx, pod.UID) {
			continue
		}
		if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		for _, claim := range kube.PodClaimedPVCs(pod) {
			mountedPVCs[pod.Namespace+"/"+claim] = true
		}
	}

	stsByNS := map[string][]*appsv1.StatefulSet{}
	for i := range stss {
		s := &stss[i]
		stsByNS[s.Namespace] = append(stsByNS[s.Namespace], s)
	}

	nsPodsCache := map[string][]corev1.Pod{}
	nsSTSCache := map[string][]appsv1.StatefulSet{}
	seenKeep := map[string]bool{}
	scaledSeenKeep := map[string]bool{}
	gcDeletes := 0

	for _, cand := range candidates {
		pvc := cand.pvc
		pvcKey := pvc.Namespace + "/" + pvc.Name
		if mountedPVCs[pvcKey] {
			continue
		}

		var ownerSTS *appsv1.StatefulSet
		if ownerRef := stsOwnerRefName(pvc); ownerRef != "" {
			for _, s := range stsByNS[pvc.Namespace] {
				if s.Name == ownerRef {
					ownerSTS = s
					break
				}
			}
		}
		if ownerSTS == nil {
			for _, s := range stsByNS[pvc.Namespace] {
				if stsMatchesPVCPrefix(s, cand.prefix) {
					ownerSTS = s
					break
				}
			}
		}

		var stsName string
		reason := "sts_absent"
		if ownerSTS != nil {
			stsName = ownerSTS.Name
			if ownerSTS.DeletionTimestamp == nil {
				if kube.IsIntentionallyDownscaled(ownerSTS.Annotations, ownerSTS.Spec.Replicas) {
					continue
				}
				var replicas int32 = 1
				if ownerSTS.Spec.Replicas != nil {
					replicas = *ownerSTS.Spec.Replicas
				}
				var start int32
				if ownerSTS.Spec.Ordinals != nil {
					start = ownerSTS.Spec.Ordinals.Start
				}
				if cand.ord >= int(start) && cand.ord < int(start)+int(replicas) {
					continue
				}
				reason = fmt.Sprintf("ord_%d_outside_[%d,%d)", cand.ord, start, int(start)+int(replicas))
			} else {
				reason = "sts_terminating"
			}
		} else {
			provSTS, ok := hasExplicitSTSProvenance(pvc)
			if !ok {
				continue
			}
			stsName = provSTS
			if stsName == "" {
				stsName = guessSTSNameFromPrefix(cand.prefix)
			}
		}

		seenKey := pvcKey + "/" + string(pvc.UID)
		seenKeep[seenKey] = true

		// G9 observe-only posture audit (>24h): scaled-down StatefulSet ordinal PVCs.
		if ownerSTS != nil && ownerSTS.DeletionTimestamp == nil && reason != "sts_terminating" {
			scaledSeenKeep[seenKey] = true
			if first, _ := c.scaledDownSTSSeen.Observe(seenKey, now); now.Sub(first) > pvcScaledDownSTSMinAge {
				detail := fmt.Sprintf("pvc/%s (scaled_down_sts_pvc sts=%s %s >%s)", pvcKey, stsName, reason, pvcScaledDownSTSMinAge)
				scaledDownRep.Flag(pvcScaledDownSTSPostureGauge, pvcKey, []string{pvc.Namespace, pvc.Name, stsName})
				summaryRep.Find(detail)
				probefw.EmitWarningDeduped(ctx, c.CS, log, c.eventCooldown, "scaled-down-sts-pvc/"+pvcKey,
					pvcExtEventCooldown, now, k8sevents.WarningEvent{
						Name:      k8sevents.TruncatedEventName("scaled-sts-pvc."+pvc.Name, pvcKey, now),
						Namespace: pvc.Namespace,
						Reason:    pvcScaledDownSTSPostureEvReason,
						Note:      detail,
						Regarding: corev1.ObjectReference{
							APIVersion: "v1",
							Kind:       "PersistentVolumeClaim",
							Namespace:  pvc.Namespace,
							Name:       pvc.Name,
							UID:        pvc.UID,
						},
						ReportingInstance: c.Name,
					})
				if !c.g9EscalateCooldown.CooledDown("scaled-down-sts/"+seenKey, pvcScaledDownSTSEscalateCool, now) {
					c.g9EscalateCooldown.Stamp("scaled-down-sts/"+seenKey, now)
					heal.ResolvePolicy(ctx, c.Policy).Escalate(ctx, heal.EscalationEvent{
						SourceModule:      CheckNamePVCLifecycleGuard,
						Severity:          "warning",
						GuardrailReason:   "pvc_scaled_down_sts_posture",
						TargetKind:        "PersistentVolumeClaim",
						TargetNamespace:   pvc.Namespace,
						TargetName:        pvc.Name,
						EvidenceSummary:   detail,
						ManualRunbookHint: fmt.Sprintf("Verify whether Bound PVC %s belonging to scaled-down StatefulSet %s/%s (%s) can be reclaimed; posture audit is strictly observe-only", pvcKey, pvc.Namespace, stsName, reason),
					})
				}
			}
		}

		if !probefw.Persisted(&c.orphanSTSSeen, seenKey, now, orphanSTSPVCMinAge, log) {
			continue
		}

		orphanRep.Flag(orphanSTSPVCGauge, pvcKey, []string{pvc.Namespace, pvc.Name, stsName})
		summaryRep.Find(fmt.Sprintf("pvc/%s (orphan_sts_pvc sts=%s %s)", pvcKey, stsName, reason))
		probefw.EmitWarningDeduped(ctx, c.CS, log, c.eventCooldown, "orphan-sts-pvc/"+pvcKey,
			pvcExtEventCooldown, now, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("orphan-sts-pvc."+pvc.Name, pvcKey, now),
				Namespace: pvc.Namespace,
				Reason:    "OrphanStatefulSetPVC",
				Note: fmt.Sprintf(
					"Bound PVC %s/%s has no live mounting pod and owning StatefulSet %s condition (%s) >=%s",
					pvc.Namespace, pvc.Name, stsName, reason, orphanSTSPVCMinAge),
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "PersistentVolumeClaim",
					Namespace:  pvc.Namespace,
					Name:       pvc.Name,
					UID:        pvc.UID,
				},
				ReportingInstance: c.Name,
			})

		if !c.orphanSTSPVCGCEnabled || gcDeletes >= orphanSTSPVCMaxDeletes {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(kube.EffectiveAnno(ctx, pvc, annoOrphanSTSPVCGC)), "true") {
			continue
		}
		if c.maybeGCOrphanSTSPVC(ctx, log, now, cand, ownerSTS, nsPodsCache, nsSTSCache) {
			gcDeletes++
		}
	}
	c.orphanSTSSeen.Prune(func(k string) bool { return seenKeep[k] })
	c.scaledDownSTSSeen.Prune(func(k string) bool { return scaledSeenKeep[k] })
}

func (c *pvcLifecycleGuardCheck) maybeGCOrphanSTSPVC(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	cand parsedSTSPVC,
	snapshotOwner *appsv1.StatefulSet,
	nsPodsCache map[string][]corev1.Pod,
	nsSTSCache map[string][]appsv1.StatefulSet,
) bool {
	pvc := cand.pvc
	pvcKey := pvc.Namespace + "/" + pvc.Name
	ck := probefw.SelfHealKey(CheckNamePVCLifecycleGuard, "orphan-sts-pvc/"+pvcKey)
	proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.orphanSTSHeals, Key: ck, Cooldown: orphanSTSPVCCooldown, Now: now})
	switch {
	case unverifiable:
		c.IncError(ctx)
		return false
	case !proceed:
		return false
	}

	// Live-confirm PVC state, Pod mount absence, and StatefulSet absence/replicas.
	livePVC, err := c.CS.CoreV1().PersistentVolumeClaims(pvc.Namespace).Get(ctx, pvc.Name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.Info("SKIP: orphan sts pvc live confirm forbidden (403)", "pvc", pvcKey, "error", err)
		} else if !apierrors.IsNotFound(err) {
			c.IncError(ctx)
		}
		c.RefundGrant(ctx, now)
		return false
	}
	if livePVC.DeletionTimestamp != nil || livePVC.Status.Phase != corev1.ClaimBound ||
		(pvc.UID != "" && livePVC.UID != pvc.UID) ||
		(!livePVC.CreationTimestamp.IsZero() && !k8sevents.AgeAtLeast(livePVC.CreationTimestamp.Time, now, orphanSTSPVCMinAge)) ||
		!strings.EqualFold(strings.TrimSpace(livePVC.Annotations[annoOrphanSTSPVCGC]), "true") {
		c.RefundGrant(ctx, now)
		return false
	}

	nsPods, ok := nsPodsCache[pvc.Namespace]
	if !ok {
		listed, lerr := kube.ListAll(ctx, metav1.ListOptions{Limit: probefw.HealthListPageSize}, kube.Pods(c.CS, pvc.Namespace))
		if lerr != nil {
			if apierrors.IsForbidden(lerr) {
				log.Info("SKIP: orphan sts pvc pod list forbidden (403)", "pvc", pvcKey, "error", lerr)
			} else {
				c.IncError(ctx)
			}
			c.RefundGrant(ctx, now)
			return false
		}
		nsPods = listed
		nsPodsCache[pvc.Namespace] = nsPods
	}
	for i := range nsPods {
		pod := &nsPods[i]
		if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
			continue
		}
		for _, claim := range kube.PodClaimedPVCs(pod) {
			if claim == pvc.Name {
				c.RefundGrant(ctx, now)
				return false
			}
		}
	}

	if snapshotOwner != nil {
		liveSTS, gerr := c.CS.AppsV1().StatefulSets(pvc.Namespace).Get(ctx, snapshotOwner.Name, metav1.GetOptions{})
		switch {
		case apierrors.IsNotFound(gerr):
		case apierrors.IsForbidden(gerr):
			log.Info("SKIP: orphan sts pvc statefulset get forbidden (403)", "pvc", pvcKey, "error", gerr)
			c.RefundGrant(ctx, now)
			return false
		case gerr != nil:
			c.IncError(ctx)
			c.RefundGrant(ctx, now)
			return false
		case liveSTS.DeletionTimestamp == nil:
			if kube.IsIntentionallyDownscaled(liveSTS.Annotations, liveSTS.Spec.Replicas) {
				c.RefundGrant(ctx, now)
				return false
			}
			var replicas int32 = 1
			if liveSTS.Spec.Replicas != nil {
				replicas = *liveSTS.Spec.Replicas
			}
			var start int32
			if liveSTS.Spec.Ordinals != nil {
				start = liveSTS.Spec.Ordinals.Start
			}
			if cand.ord >= int(start) && cand.ord < int(start)+int(replicas) {
				c.RefundGrant(ctx, now)
				return false
			}
		}
	} else {
		nsSTSs, ok := nsSTSCache[pvc.Namespace]
		if !ok {
			listed, lerr := kube.ListAll(ctx, metav1.ListOptions{Limit: probefw.HealthListPageSize}, kube.StatefulSets(c.CS, pvc.Namespace))
			if lerr != nil {
				if apierrors.IsForbidden(lerr) {
					log.Info("SKIP: orphan sts pvc statefulset list forbidden (403)", "pvc", pvcKey, "error", lerr)
				} else {
					c.IncError(ctx)
				}
				c.RefundGrant(ctx, now)
				return false
			}
			nsSTSs = listed
			nsSTSCache[pvc.Namespace] = nsSTSs
		}
		ownerRef := stsOwnerRefName(livePVC)
		for i := range nsSTSs {
			s := &nsSTSs[i]
			if s.DeletionTimestamp != nil || (s.Name != ownerRef && !stsMatchesPVCPrefix(s, cand.prefix)) {
				continue
			}
			if kube.IsIntentionallyDownscaled(s.Annotations, s.Spec.Replicas) {
				c.RefundGrant(ctx, now)
				return false
			}
			var replicas int32 = 1
			if s.Spec.Replicas != nil {
				replicas = *s.Spec.Replicas
			}
			var start int32
			if s.Spec.Ordinals != nil {
				start = s.Spec.Ordinals.Start
			}
			if cand.ord >= int(start) && cand.ord < int(start)+int(replicas) {
				c.RefundGrant(ctx, now)
				return false
			}
		}
	}

	ctx = heal.WithModuleIfUnset(ctx, CheckNamePVCLifecycleGuard)
	executed, derr := heal.DeleteObject(ctx, heal.MutationOpts{
		CS:            c.CS,
		Obj:           livePVC,
		Action:        "gc-orphan-sts-pvc",
		Now:           now,
		Policy:        c.Policy,
		BudgetGranted: true,
	}, func(dctx context.Context) error {
		return c.CS.CoreV1().PersistentVolumeClaims(pvc.Namespace).Delete(
			dctx, pvc.Name, kube.UIDDeleteOptions(livePVC.UID, metav1.DeletePropagationBackground))
	})
	if derr != nil {
		if apierrors.IsForbidden(derr) {
			log.Info("SKIP: GC orphan StatefulSet PVC forbidden (403)", "pvc", pvcKey, "error", derr)
			return false
		}
		c.IncError(ctx)
		log.Error(derr, "GC orphan StatefulSet PVC failed", "pvc", pvcKey)
		return false
	}
	if !executed {
		return false
	}
	kube.MarkPVCDeleted(ctx, livePVC.UID)
	c.orphanSTSHeals.Stamp(ck, now)
	log.Info("ACTION: deleted orphaned StatefulSet PVC past 7d window", "pvc", pvcKey)
	return true
}
