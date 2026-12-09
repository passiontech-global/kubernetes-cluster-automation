// pvc_resize_stall_guard_vac.go — Wave 12A.4 CSI VolumeAttributesClass (GA K8s
// 1.34) modification wedge detector and csi-resizer leader-bounce auto-heal
// inside pvc-resize-stall-guard.
//
// Presence-gated: only inspects PVCs carrying Status.ModifyVolumeStatus != nil.
// Detects InProgress/Pending sustained >=30m (via FirstSeenLedger) or terminal
// Infeasible, emits node_automation_pvc_volume_attributes_modify_stuck and
// cooldown-deduped Warning Events (PVCVolumeAttributesModifyStuck), and bounces
// the wedged csi-resizer leader pod (matched via coordination.k8s.io Leases or
// csi-resizer pods) on sustained InProgress/Pending behind full guardrails.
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
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	pvcModifyEventCooldown         = 30 * time.Minute
	pvcModifyResizerBounceCooldown = 30 * time.Minute
	pvcModifyEventReason           = "PVCVolumeAttributesModifyStuck"
)

var pvcModifyVolumeStuckGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_pvc_volume_attributes_modify_stuck",
	Help: "1 while a PVC's VolumeAttributesClass ModifyVolumeStatus is Infeasible or stuck Pending/InProgress past the stall window.",
}, []string{"namespace", "pvc", "status"})

func (p *pvcResizeStallGuardCheck) checkModifyVolumeStatus(
	ctx context.Context,
	sc *probefw.SweepContext,
	pvcs []corev1.PersistentVolumeClaim,
	now time.Time,
	minAge time.Duration,
	modRep *probefw.SweepReport,
) {
	log := sc.Log
	var wedgedInFlight []*corev1.PersistentVolumeClaim
	for i := range pvcs {
		pvc := &pvcs[i]
		if pvc.DeletionTimestamp != nil || pvc.Status.ModifyVolumeStatus == nil {
			continue
		}
		mvs := pvc.Status.ModifyVolumeStatus
		ns, name := pvc.Namespace, pvc.Name
		statusStr := string(mvs.Status)

		var stuck bool
		switch mvs.Status {
		case corev1.PersistentVolumeClaimModifyVolumeInfeasible:
			stuck = true
		case corev1.PersistentVolumeClaimModifyVolumeInProgress,
			corev1.PersistentVolumeClaimModifyVolumePending:
			lk := ns + "/" + name + "/ModifyVolume/" + mvs.TargetVolumeAttributesClassName
			stuck = sc.Persisted(lk, minAge)
		default:
			continue
		}
		if !stuck {
			continue
		}

		gaugeKey := ns + "/" + name + "/" + statusStr
		modRep.Flag(pvcModifyVolumeStuckGauge, gaugeKey, []string{ns, name, statusStr})
		detail := fmt.Sprintf("%s/%s ModifyVolumeStatus=%s", ns, name, statusStr)
		if mvs.TargetVolumeAttributesClassName != "" {
			detail += fmt.Sprintf(" (targetVAC=%s)", mvs.TargetVolumeAttributesClassName)
		}
		if mvs.Status != corev1.PersistentVolumeClaimModifyVolumeInfeasible {
			detail += fmt.Sprintf(" >=%s", minAge)
			wedgedInFlight = append(wedgedInFlight, pvc)
		}
		sc.Report.Find(detail)
		log.Info("pvc VolumeAttributesClass modification stuck",
			"pvc", ns+"/"+name, "status", statusStr, "targetVAC", mvs.TargetVolumeAttributesClassName)

		probefw.EmitWarningDeduped(ctx, p.CS, log, sc.Check.EventCooldown(),
			"vac-modify/"+gaugeKey, pvcModifyEventCooldown, now, k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("vac-modify."+name, gaugeKey, now),
				Namespace: ns,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "PersistentVolumeClaim",
					Namespace:  ns,
					Name:       name,
					UID:        pvc.UID,
				},
				Reason:            pvcModifyEventReason,
				Note:              fmt.Sprintf("PVC %s/%s ModifyVolumeStatus stuck at %s (target VolumeAttributesClass=%q)", ns, name, statusStr, mvs.TargetVolumeAttributesClassName),
				ReportingInstance: cmp.Or(p.Name, CheckNamePVCResizeStallGuard),
				Now:               now,
			})
	}

	if len(wedgedInFlight) > 0 {
		p.bounceWedgedCSIResizerLeader(ctx, log, wedgedInFlight, now)
	}
}

func (p *pvcResizeStallGuardCheck) bounceWedgedCSIResizerLeader(
	ctx context.Context,
	log logr.Logger,
	wedgedPVCs []*corev1.PersistentVolumeClaim,
	now time.Time,
) {
	pods, err := p.AllPods(ctx)
	if err != nil {
		p.IncError(ctx)
		log.Info("WARN: list pods failed — csi-resizer bounce skipped", "error", err)
		return
	}

	leases, leaseErr := p.AllLeases(ctx)
	if leaseErr != nil && !apierrors.IsForbidden(leaseErr) && !kube.IsCRDAbsent(leaseErr) {
		log.Info("WARN: list leases failed — falling back to csi-resizer pods", "error", leaseErr)
	}

	provisioners := p.wedgedPVCProvisioners(ctx, wedgedPVCs)
	target := pickCSIResizerLeaderPod(ctx, pods, leases, provisioners)
	if target == nil {
		return
	}

	podKey := target.Namespace + "/" + target.Name
	targetKey := "csi-resizer/" + kube.PodControllerKey(target)
	ck := probefw.SelfHealKey(CheckNamePVCResizeStallGuard, targetKey)
	ctx = heal.WithModuleIfUnset(ctx, CheckNamePVCResizeStallGuard)

	proceed, unverifiable := p.HealAllowed(ctx, log, heal.GateOpts{Heals: &p.Heals, Key: ck, Cooldown: pvcModifyResizerBounceCooldown, Now: now})
	if unverifiable {
		p.IncError(ctx)
		return
	}
	if !proceed {
		return
	}

	if allowed, reason := p.TryAcquireTarget(ctx, CheckNamePVCResizeStallGuard, targetKey, now); !allowed {
		p.RefundGrant(ctx, now)
		log.Info("DEFER: csi-resizer bounce target circuit open",
			"pod", podKey, "target", targetKey, "reason", reason)
		return
	}
	deleted, derr := heal.DeletePod(ctx, p.CS, &p.Heals, ck, target, now)
	if derr != nil {
		p.IncError(ctx)
		log.Error(derr, "csi-resizer leader pod delete failed", "pod", podKey)
		if apierrors.IsForbidden(derr) || apierrors.IsNotFound(derr) || apierrors.IsConflict(derr) {
			p.RefundTarget(ctx, CheckNamePVCResizeStallGuard, targetKey, now)
		}
		if apierrors.IsForbidden(derr) {
			p.RefundGrant(ctx, now)
		}
		return
	}
	if !deleted {
		p.RefundTarget(ctx, CheckNamePVCResizeStallGuard, targetKey, now)
		p.RefundGrant(ctx, now)
		log.Info("DEFER: csi-resizer leader pod delete deferred (dry-run/L1/quorum/gone)", "pod", podKey)
		return
	}
	p.Census.MarkPodDeleted(target.UID)
	metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNamePVCResizeStallGuard).Inc()
	log.Info("DELETE: bounced wedged csi-resizer leader pod for stuck VolumeAttributesClass modification",
		"pod", podKey, "target", targetKey)
}

func (p *pvcResizeStallGuardCheck) wedgedPVCProvisioners(
	ctx context.Context,
	pvcs []*corev1.PersistentVolumeClaim,
) []string {
	scNames := make(map[string]bool)
	for _, pvc := range pvcs {
		if pvc.Spec.StorageClassName != nil && *pvc.Spec.StorageClassName != "" {
			scNames[*pvc.Spec.StorageClassName] = true
		}
	}
	if len(scNames) == 0 {
		return nil
	}
	scs, err := p.AllStorageClasses(ctx)
	if err != nil {
		return nil
	}
	var out []string
	seen := make(map[string]bool)
	for i := range scs {
		sc := &scs[i]
		if scNames[sc.Name] && sc.Provisioner != "" && !seen[sc.Provisioner] {
			seen[sc.Provisioner] = true
			out = append(out, sc.Provisioner)
		}
	}
	return out
}

func pickCSIResizerLeaderPod(
	ctx context.Context,
	pods []corev1.Pod,
	leases []coordinationv1.Lease,
	provisioners []string,
) *corev1.Pod {
	podByKey := make(map[types.NamespacedName]*corev1.Pod)
	var resizerPods []*corev1.Pod
	driverKeys := make(map[string]bool)
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil || kube.IsPodDeleted(ctx, pod.UID) || pod.Status.Phase != corev1.PodRunning || metav1.GetControllerOf(pod) == nil {
			continue
		}
		podByKey[types.NamespacedName{Namespace: pod.Namespace, Name: pod.Name}] = pod
		if isCSIResizerPod(pod) {
			resizerPods = append(resizerPods, pod)
			driverKeys[kube.PodControllerKey(pod)] = true
		}
	}
	requireProvMatch := len(provisioners) > 0 && len(driverKeys) > 1

	type candidate struct {
		pod       *corev1.Pod
		leaseName string
		fromLease bool
		score     int
	}
	var cands []candidate
	seenPod := make(map[types.UID]bool)

	for i := range leases {
		lease := &leases[i]
		if lease.DeletionTimestamp != nil {
			continue
		}
		resizerLease := isCSIResizerName(lease.Name)
		for _, podName := range kube.LeaseHolderPodCandidates(lease) {
			pod := podByKey[types.NamespacedName{Namespace: lease.Namespace, Name: podName}]
			if pod == nil {
				continue
			}
			if !resizerLease && !isCSIResizerPod(pod) {
				continue
			}
			if seenPod[pod.UID] {
				continue
			}
			provScore := provisionerMatchScore(provisioners, lease.Name, pod.Name, pod.Namespace)
			if requireProvMatch && provScore == 0 {
				continue
			}
			seenPod[pod.UID] = true
			score := 100
			if resizerLease {
				score += 20
			}
			score += provScore
			cands = append(cands, candidate{pod: pod, leaseName: lease.Name, fromLease: true, score: score})
		}
	}

	if len(cands) == 0 {
		for _, pod := range resizerPods {
			if seenPod[pod.UID] {
				continue
			}
			provScore := provisionerMatchScore(provisioners, "", pod.Name, pod.Namespace)
			if requireProvMatch && provScore == 0 {
				continue
			}
			seenPod[pod.UID] = true
			cands = append(cands, candidate{pod: pod, score: provScore})
		}
	}
	if len(cands) == 0 {
		return nil
	}

	slices.SortFunc(cands, func(a, b candidate) int {
		if d := cmp.Compare(b.score, a.score); d != 0 {
			return d
		}
		if d := cmp.Compare(a.pod.Namespace, b.pod.Namespace); d != 0 {
			return d
		}
		return cmp.Compare(a.pod.Name, b.pod.Name)
	})
	return cands[0].pod
}

func isCSIResizerName(s string) bool {
	low := strings.ToLower(s)
	return strings.Contains(low, "csi-resizer") || strings.Contains(low, "external-resizer")
}

func isCSIResizerPod(pod *corev1.Pod) bool {
	if isCSIResizerName(pod.Name) {
		return true
	}
	for _, k := range []string{"app.kubernetes.io/name", "app", "app.kubernetes.io/component"} {
		if isCSIResizerName(pod.Labels[k]) {
			return true
		}
	}
	for i := range pod.Spec.Containers {
		if isCSIResizerName(pod.Spec.Containers[i].Name) {
			return true
		}
	}
	return false
}

func provisionerMatchScore(provisioners []string, leaseName, podName, ns string) int {
	if len(provisioners) == 0 {
		return 0
	}
	haystack := strings.ToLower(leaseName + " " + podName + " " + ns)
	best := 0
	for _, prov := range provisioners {
		norm := strings.NewReplacer(".", "-", "_", "-").Replace(strings.ToLower(prov))
		if strings.Contains(haystack, norm) {
			return 50
		}
		for _, tok := range strings.Split(norm, "-") {
			if len(tok) >= 3 && tok != "csi" && tok != "com" && tok != "org" && tok != "io" && strings.Contains(haystack, tok) {
				if best < 10 {
					best = 10
				}
			}
		}
	}
	return best
}
