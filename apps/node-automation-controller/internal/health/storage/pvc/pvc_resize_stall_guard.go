// pvc_resize_stall_guard.go — the pvc-resize-stall-guard check
// (pvc-resize): a PersistentVolumeClaim wedged in filesystem-expansion
// limbo. Two condition types mark an in-flight resize:
//
//   - FileSystemResizePending=True — the control-plane resize
//     succeeded but kubelet's node-side filesystem grow never ran
//     (usually a pod restart that never happened); the volume shows
//     the new size while the filesystem inside stays at the old one.
//   - Resizing=True — the resize controller's expansion is still
//     being applied; wedged here means the storage backend or the
//     expand controller lost the claim mid-operation.
//
// Either condition True past PVCResizeStallMinAge (30m default) is a
// stall: a healthy expansion is seconds-to-minutes. Emits
// node_automation_pvc_resize_stalled{namespace,pvc,condition}; when opt-in
// enabled (NODE_AUTOMATION_PVC_RESIZE_BOUNCE_ENABLED=true or annotation
// passiontech.dev/auto-bounce-for-fs-resize="true"), PDB-safely evicts at most
// one owned non-Job pod for sustained FileSystemResizePending.
package pvc

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// EnvCNPGPrimaryResizeRecycleEnabled opts in to 1-shot UIDDeleteOptions
	// primary pod recycling when a CNPG primary pod is CrashLooping/ENOSPC on
	// a FileSystemResizePending PVC and status.readyInstances >= 2.
	EnvCNPGPrimaryResizeRecycleEnabled = "NODE_AUTOMATION_CNPG_PRIMARY_RESIZE_RECYCLE_ENABLED"

	pvcResizeStallDefaultMinAge    = 30 * time.Minute
	pvcResizeBounceCooldown        = 30 * time.Minute
	pvcResizeBounceAnno            = "passiontech.dev/auto-bounce-for-fs-resize"
	cnpgPrimaryRecycleBreakerLimit = 1
	cnpgPrimaryRecycleWindow       = 24 * time.Hour
	cnpgPrimaryRecycleEventReason  = "CNPGPrimaryResizeRecycled"
)

// pvcResizeStallGuardCheck is the pvc-resize PVC expansion watchdog.
type pvcResizeStallGuardCheck struct {
	*probefw.Deps

	minAge                    time.Duration
	bounceEnabled             bool
	cnpgPrimaryRecycleEnabled bool
	cnpgPrimaryBreaker        *heal.TargetBreaker
	healedResizeTargets       map[string]bool
	healedCNPGTargets         map[string]string // breakerKey -> pvcKey

	modEmitted state.GaugeLedger[string]
}

// NewPVCResizeStallGuardCheck builds the pvc-resize check — resolves
// HEALTH_PVC_RESIZE_STALL_MIN_AGE, NODE_AUTOMATION_PVC_RESIZE_BOUNCE_ENABLED,
// and NODE_AUTOMATION_CNPG_PRIMARY_RESIZE_RECYCLE_ENABLED.
func NewPVCResizeStallGuardCheck(d *probefw.Deps) probefw.Check {
	chk := &pvcResizeStallGuardCheck{
		Deps:                      d,
		minAge:                    envx.GetenvDuration("HEALTH_PVC_RESIZE_STALL_MIN_AGE", pvcResizeStallDefaultMinAge),
		bounceEnabled:             envx.Gate("NODE_AUTOMATION_PVC_RESIZE_BOUNCE_ENABLED", false),
		cnpgPrimaryRecycleEnabled: envx.Gate(EnvCNPGPrimaryResizeRecycleEnabled, false),
		cnpgPrimaryBreaker:        heal.NewTargetBreaker(cnpgPrimaryRecycleBreakerLimit, cnpgPrimaryRecycleWindow),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:      CheckNamePVCResizeStallGuard,
		Gauge:     pvcResizeStalledGauge,
		WhyPrefix: "pvc resize stalled: ",
		Run:       chk.run,
	})
}

const (
	// CheckNamePVCResizeStallGuard is the check's kuberhealthy_check
	// label value — pvc-resize; not a ported HealthCheck but reports
	// under its own check name so the generic FAIL alerting path
	// covers it.
	CheckNamePVCResizeStallGuard = "pvc-resize-stall-guard"
)

// pvcResizeStalledGauge is the pvc-resize signal: 1 while a PVC carries
// FileSystemResizePending or Resizing True past the stall window —
// the filesystem never caught up to the expanded volume.
var pvcResizeStalledGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_pvc_resize_stalled",
	Help: "1 while a PVC's FileSystemResizePending or Resizing condition has been True past the stall window.",
}, []string{"namespace", "pvc", "condition"})

func init() {
	ctrlmetrics.Registry.MustRegister(pvcResizeStalledGauge, pvcModifyVolumeStuckGauge)
}

// pvcResizeStallConditions are the two in-flight expansion markers —
// either True past the window means the resize pipeline lost the
// claim.
var pvcResizeStallConditions = map[corev1.PersistentVolumeClaimConditionType]bool{
	corev1.PersistentVolumeClaimFileSystemResizePending: true,
	corev1.PersistentVolumeClaimResizing:                true,
}

// Run censuses every PVC cluster-wide and flags each stalled
// expansion condition. The stall clock prefers the condition's own
// lastTransitionTime (the honest transition moment); a condition
// that carries none falls back to the first-seen ledger — mixing
// them on one key would let an old ledger entry outrank a fresh
// transition.
func (p *pvcResizeStallGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	p.Deps = sc.Deps
	log := sc.Log
	now := sc.Now
	sc.Check.EventCooldown().PruneExpired(now, pvcModifyEventCooldown)
	minAge := p.minAge
	if minAge <= 0 {
		minAge = pvcResizeStallDefaultMinAge
	}

	pvcs, err := p.AllPVCs(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list pvcs: %w", err)}
	}

	var modRep probefw.SweepReport
	var fsResizeStalled []*corev1.PersistentVolumeClaim
	for i := range pvcs {
		pvc := &pvcs[i]
		// A terminating claim's lingering resize conditions are
		// teardown noise, not a stall — the volume is going away.
		if pvc.DeletionTimestamp != nil {
			continue
		}
		ns, name := pvc.Namespace, pvc.Name
		fsStalled := false
		for _, c := range pvc.Status.Conditions {
			if c.Status != corev1.ConditionTrue ||
				!pvcResizeStallConditions[c.Type] {
				continue
			}
			lk := ns + "/" + name + "/" + string(c.Type)
			persisted := false
			if !c.LastTransitionTime.IsZero() {
				persisted = now.Sub(c.LastTransitionTime.Time) >= minAge
			} else {
				persisted = sc.Persisted(lk, minAge)
			}
			if !persisted {
				continue
			}
			if c.Type == corev1.PersistentVolumeClaimFileSystemResizePending {
				fsStalled = true
			}
			sc.Emit(lk,
				[]string{ns, name, string(c.Type)},
				fmt.Sprintf("%s/%s %s=True held >=%s",
					ns, name, c.Type, minAge))
			log.Info("pvc filesystem resize stalled",
				"pvc", ns+"/"+name, "condition", string(c.Type))
		}
		if fsStalled {
			fsResizeStalled = append(fsResizeStalled, pvc)
		}
	}
	p.checkModifyVolumeStatus(ctx, sc, pvcs, now, minAge, &modRep)

	stalledFSKeys := make(map[string]bool, len(fsResizeStalled))
	for _, pvc := range fsResizeStalled {
		stalledFSKeys[pvc.Namespace+"/"+pvc.Name] = true
	}
	for k := range p.healedResizeTargets {
		if !stalledFSKeys[k] {
			p.RecordTargetHealthy(ctx, CheckNamePVCResizeStallGuard, k)
			delete(p.healedResizeTargets, k)
		}
	}
	for breakerKey, pvcKey := range p.healedCNPGTargets {
		if !stalledFSKeys[pvcKey] {
			if p.cnpgPrimaryBreaker != nil {
				p.cnpgPrimaryBreaker.RecordTargetHealthy(CheckNamePVCResizeStallGuard, breakerKey)
			}
			p.RecordTargetHealthy(ctx, CheckNamePVCResizeStallGuard, breakerKey)
			delete(p.healedCNPGTargets, breakerKey)
		}
	}

	if len(fsResizeStalled) > 0 {
		p.bounceStalledFSResizePods(ctx, log, fsResizeStalled, now)
		if p.cnpgPrimaryRecycleEnabled {
			p.recycleStalledCNPGPrimaryPods(ctx, log, fsResizeStalled, now)
		}
	}

	modRep.Close(&p.modEmitted, pvcModifyVolumeStuckGauge.DeleteLabelValues)
	return sc.Finish()
}

func (p *pvcResizeStallGuardCheck) bounceStalledFSResizePods(
	ctx context.Context,
	log logr.Logger,
	stalledPVCs []*corev1.PersistentVolumeClaim,
	now time.Time,
) {
	candidates := make([]*corev1.PersistentVolumeClaim, 0, len(stalledPVCs))
	for _, pvc := range stalledPVCs {
		if probefw.IsProtectedSystemNamespace(pvc.Namespace) ||
			probefw.IsK0smotronHostedCPNamespace(pvc.Namespace) {
			continue
		}
		pvcAnno := strings.TrimSpace(kube.EffectiveAnno(ctx, pvc, pvcResizeBounceAnno))
		if strings.EqualFold(pvcAnno, "false") {
			continue
		}
		candidates = append(candidates, pvc)
	}
	if len(candidates) == 0 {
		return
	}

	pods, err := p.AllPods(ctx)
	if err != nil {
		if !apierrors.IsForbidden(err) {
			p.IncError(ctx)
		}
		log.Info("WARN: list pods failed — pvc resize bounce skipped", "error", err)
		return
	}

	podsByPVC := make(map[string][]*corev1.Pod)
	for i := range pods {
		pod := &pods[i]
		if probefw.IsProtectedSystemNamespace(pod.Namespace) ||
			probefw.IsK0smotronHostedCPNamespace(pod.Namespace) ||
			probefw.IsDBQuorumWorkload(pod.Labels) ||
			pod.DeletionTimestamp != nil ||
			kube.IsPodDeleted(ctx, pod.UID) ||
			pod.Status.Phase == corev1.PodSucceeded ||
			pod.Status.Phase == corev1.PodFailed ||
			pod.Annotations["kubernetes.io/config.mirror"] != "" {
			continue
		}
		// Never kill unowned standalone pods or run-to-completion Job pods.
		ctrl := metav1.GetControllerOf(pod)
		if ctrl == nil || ctrl.Kind == "Job" {
			continue
		}
		podAnno := strings.TrimSpace(kube.EffectiveAnno(ctx, pod, pvcResizeBounceAnno))
		if strings.EqualFold(podAnno, "false") {
			continue
		}
		for _, claimName := range kube.PodClaimedPVCs(pod) {
			key := pod.Namespace + "/" + claimName
			podsByPVC[key] = append(podsByPVC[key], pod)
		}
	}

	slices.SortFunc(candidates, func(a, b *corev1.PersistentVolumeClaim) int {
		if d := cmp.Compare(a.Namespace, b.Namespace); d != 0 {
			return d
		}
		return cmp.Compare(a.Name, b.Name)
	})

	for _, pvc := range candidates {
		pvcKey := pvc.Namespace + "/" + pvc.Name
		pvcAnno := strings.TrimSpace(kube.EffectiveAnno(ctx, pvc, pvcResizeBounceAnno))
		pvcOptIn := strings.EqualFold(pvcAnno, "true")

		var eligible []*corev1.Pod
		for _, pod := range podsByPVC[pvcKey] {
			if !p.bounceEnabled && !pvcOptIn {
				podAnno := strings.TrimSpace(kube.EffectiveAnno(ctx, pod, pvcResizeBounceAnno))
				if !strings.EqualFold(podAnno, "true") {
					continue
				}
			}
			eligible = append(eligible, pod)
		}
		if len(eligible) == 0 {
			continue
		}

		slices.SortFunc(eligible, func(a, b *corev1.Pod) int {
			return cmp.Compare(a.Name, b.Name)
		})
		target := eligible[0]
		podKey := target.Namespace + "/" + target.Name

		ck := probefw.SelfHealKey(CheckNamePVCResizeStallGuard, pvcKey)
		if p.EvictPodHeal(ctx, log, probefw.PodEvictOpts{
			Check:            CheckNamePVCResizeStallGuard,
			HealKey:          ck,
			TargetKey:        pvcKey,
			Pod:              target,
			Heals:            &p.Heals,
			Cooldown:         pvcResizeBounceCooldown,
			Now:              now,
			UseTargetBreaker: true,
		}) == probefw.EvictApplied {
			if p.healedResizeTargets == nil {
				p.healedResizeTargets = map[string]bool{}
			}
			p.healedResizeTargets[pvcKey] = true
			log.Info("EVICT: bounced pod for offline FileSystemResizePending PVC",
				"pvc", pvcKey, "pod", podKey)
		}
	}
}

func (p *pvcResizeStallGuardCheck) recycleStalledCNPGPrimaryPods(
	ctx context.Context,
	log logr.Logger,
	stalledPVCs []*corev1.PersistentVolumeClaim,
	now time.Time,
) {
	if p.CS == nil || p.Dyn == nil {
		return
	}
	stalledPVCByKey := make(map[string]*corev1.PersistentVolumeClaim, len(stalledPVCs))
	for _, pvc := range stalledPVCs {
		if probefw.IsProtectedSystemNamespace(pvc.Namespace) {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(kube.EffectiveAnno(ctx, pvc, pvcResizeBounceAnno)), "false") {
			continue
		}
		stalledPVCByKey[pvc.Namespace+"/"+pvc.Name] = pvc
	}
	if len(stalledPVCByKey) == 0 {
		return
	}

	pods, err := p.AllPods(ctx)
	if err != nil {
		if !apierrors.IsForbidden(err) {
			p.IncError(ctx)
		}
		log.Info("WARN: list pods failed — CNPG primary resize recycle skipped", "error", err)
		return
	}

	type cnpgPrimaryCandidate struct {
		pod         *corev1.Pod
		clusterName string
		pvcKey      string
	}
	var candidates []cnpgPrimaryCandidate
	for i := range pods {
		pod := &pods[i]
		// Explicitly allow kmc-* namespaces so hosted control-plane CNPG Kine DBs are covered.
		if probefw.IsProtectedSystemNamespace(pod.Namespace) ||
			pod.DeletionTimestamp != nil ||
			kube.IsPodDeleted(ctx, pod.UID) ||
			pod.UID == "" ||
			pod.Status.Phase == corev1.PodSucceeded ||
			pod.Annotations["kubernetes.io/config.mirror"] != "" {
			continue
		}
		clusterName := cnpgClusterNameFromPod(pod)
		if clusterName == "" {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(kube.EffectiveAnno(ctx, pod, pvcResizeBounceAnno)), "false") {
			continue
		}
		if !cnpgPodHasCrashLoopOrENOSPC(pod) {
			continue
		}
		for _, claimName := range kube.PodClaimedPVCs(pod) {
			k := pod.Namespace + "/" + claimName
			if stalledPVCByKey[k] != nil {
				candidates = append(candidates, cnpgPrimaryCandidate{
					pod:         pod,
					clusterName: clusterName,
					pvcKey:      k,
				})
				break
			}
		}
	}
	if len(candidates) == 0 {
		return
	}
	slices.SortFunc(candidates, func(a, b cnpgPrimaryCandidate) int {
		if d := cmp.Compare(a.pod.Namespace, b.pod.Namespace); d != 0 {
			return d
		}
		return cmp.Compare(a.pod.Name, b.pod.Name)
	})

	if p.cnpgPrimaryBreaker == nil {
		p.cnpgPrimaryBreaker = heal.NewTargetBreaker(cnpgPrimaryRecycleBreakerLimit, cnpgPrimaryRecycleWindow)
	}

	for _, cand := range candidates {
		pod := cand.pod
		liveCR, getErr := p.Dyn.Resource(k8smeta.GVRCNPGCluster).Namespace(pod.Namespace).Get(ctx, cand.clusterName, metav1.GetOptions{})
		if getErr != nil {
			log.V(1).Info("skip CNPG primary resize recycle: live Cluster CR unreadable",
				"cluster", pod.Namespace+"/"+cand.clusterName, "pod", pod.Name, "error", getErr)
			continue
		}
		if heal.ObjectSelfHealMode(ctx, liveCR) != "" ||
			strings.EqualFold(strings.TrimSpace(kube.EffectiveAnno(ctx, liveCR, kube.AnnoSelfHeal)), "false") {
			log.Info("skip CNPG primary resize recycle: Cluster self-heal disabled/audit",
				"cluster", pod.Namespace+"/"+cand.clusterName, "pod", pod.Name)
			continue
		}
		if fenced := strings.TrimSpace(liveCR.GetAnnotations()["cnpg.io/fencedInstances"]); fenced != "" && fenced != "[]" {
			log.Info("skip CNPG primary resize recycle: Cluster has fencedInstances",
				"cluster", pod.Namespace+"/"+cand.clusterName, "fencedInstances", fenced)
			continue
		}
		readyInstances, rok := k8smeta.NestedNumber(liveCR.Object, "status", "readyInstances")
		if !rok || readyInstances < 2 {
			log.Info("skip CNPG primary resize recycle: readyInstances < 2 (no standby ready)",
				"cluster", pod.Namespace+"/"+cand.clusterName, "pod", pod.Name, "readyInstances", readyInstances)
			continue
		}
		curPrimary, _ := k8smeta.NestedString(liveCR.Object, "status", "currentPrimary")
		tgtPrimary, _ := k8smeta.NestedString(liveCR.Object, "status", "targetPrimary")
		if curPrimary == "" || (tgtPrimary != "" && curPrimary != tgtPrimary) {
			log.Info("skip CNPG primary resize recycle: cluster mid-failover or primary unknown",
				"cluster", pod.Namespace+"/"+cand.clusterName, "currentPrimary", curPrimary, "targetPrimary", tgtPrimary)
			continue
		}
		if !cnpgPodMatchesPrimary(pod, curPrimary) {
			continue
		}

		breakerKey := "cnpg-primary/" + pod.Namespace + "/" + cand.clusterName
		allowed, breakReason := p.cnpgPrimaryBreaker.TryAcquireTarget(CheckNamePVCResizeStallGuard, breakerKey, now)
		if !allowed {
			log.Info("skip CNPG primary resize recycle: TargetBreaker max 1 recycle active",
				"cluster", pod.Namespace+"/"+cand.clusterName, "pod", pod.Name, "reason", breakReason)
			continue
		}

		deleted := p.DeletePodHeal(ctx, log, probefw.PodHealOpts{
			Check:             CheckNamePVCResizeStallGuard,
			TargetKey:         breakerKey,
			Pod:               pod,
			Cooldown:          pvcResizeBounceCooldown,
			Now:               now,
			Scope:             heal.ScopeAny,
			RefundOnForbidden: true,
		})
		if !deleted {
			p.cnpgPrimaryBreaker.Refund(CheckNamePVCResizeStallGuard, breakerKey, now)
			continue
		}
		if p.healedCNPGTargets == nil {
			p.healedCNPGTargets = map[string]string{}
		}
		p.healedCNPGTargets[breakerKey] = cand.pvcKey

		if evErr := k8sevents.EmitNormalEvent(ctx, p.CS, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("cnpg-primary-resize-recycle", pod.Namespace+"/"+pod.Name, now),
			Namespace: pod.Namespace,
			Reason:    cnpgPrimaryRecycleEventReason,
			Note: fmt.Sprintf("UID-deleted CrashLoop/ENOSPC CNPG primary pod %s/%s for FileSystemResizePending PVC %s (readyInstances=%d >= 2; WAL and replication slots preserved)",
				pod.Namespace, pod.Name, cand.pvcKey, readyInstances),
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Pod",
				Namespace:  pod.Namespace,
				Name:       pod.Name,
				UID:        pod.UID,
			},
			ReportingInstance: p.Name,
			Now:               now,
		}); evErr != nil {
			log.Info("WARN: CNPG primary resize recycle normal event failed (RBAC?)",
				"pod", pod.Namespace+"/"+pod.Name, "error", evErr)
		}
		log.Info("DELETE: 1-shot recycled CNPG primary pod for FileSystemResizePending PVC",
			"cluster", pod.Namespace+"/"+cand.clusterName, "pod", pod.Namespace+"/"+pod.Name, "pvc", cand.pvcKey, "readyInstances", readyInstances)
	}
}

func cnpgClusterNameFromPod(pod *corev1.Pod) string {
	if c := pod.Labels["cnpg.io/cluster"]; c != "" {
		return c
	}
	return pod.Labels["postgresql.cnpg.io/cluster"]
}

func cnpgPodMatchesPrimary(pod *corev1.Pod, curPrimary string) bool {
	return curPrimary != "" && pod.Name == curPrimary
}

func cnpgPodHasCrashLoopOrENOSPC(pod *corev1.Pod) bool {
	if containsENOSPCText(pod.Status.Message) || containsENOSPCText(pod.Status.Reason) {
		return true
	}
	for _, statuses := range [][]corev1.ContainerStatus{pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses} {
		for _, cs := range statuses {
			if cs.State.Waiting != nil &&
				(cs.State.Waiting.Reason == "CrashLoopBackOff" || containsENOSPCText(cs.State.Waiting.Message)) {
				return true
			}
			if cs.State.Terminated != nil &&
				(containsENOSPCText(cs.State.Terminated.Message) || containsENOSPCText(cs.State.Terminated.Reason)) {
				return true
			}
			if cs.LastTerminationState.Terminated != nil &&
				(containsENOSPCText(cs.LastTerminationState.Terminated.Message) || containsENOSPCText(cs.LastTerminationState.Terminated.Reason)) {
				return true
			}
		}
	}
	return false
}

func containsENOSPCText(s string) bool {
	if s == "" {
		return false
	}
	l := strings.ToLower(s)
	return strings.Contains(l, "enospc") || strings.Contains(l, "no space left on device")
}
