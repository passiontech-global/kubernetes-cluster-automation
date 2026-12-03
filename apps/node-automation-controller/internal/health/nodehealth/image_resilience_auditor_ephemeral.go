// image_resilience_auditor_ephemeral.go — Wave 12A.2 Ghost Ephemeral Storage
// (K8s #127642) detector and opt-in eviction guard inside
// image-resilience-auditor:
//
// Detects running non-system pods specifying resources.limits.ephemeral-storage
// >= 1Gi without mounting any emptyDir volume (writing to /tmp lands on the
// containerd overlayfs upperdir, bypassing kubelet /var/lib/kubelet ephemeral
// storage eviction). Emits node_automation_ghost_ephemeral_storage_risk and
// cooldown-deduped Warning Events (GhostEphemeralStorageLimit).
//
// Opt-in eviction (NODE_AUTOMATION_EPHEMERAL_BLOAT_EVICT_ENABLED=true or pod
// annotation passiontech.dev/ephemeral-bloat-evict="true", vetoed by "false")
// runs ONLY when the pod's node carries a live ContainerEphemeralBloat=True
// condition, behind protected-namespace, DB-quorum, controller-owner,
// maintenance-mutex, budget, 30m cooldown, TargetBreaker, and dry-run guards.
package nodehealth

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
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	ghostEphemeralMinBytes         = int64(1 << 30) // 1Gi
	ghostEphemeralEventCooldown    = time.Hour
	ghostEphemeralEvictCooldown    = 30 * time.Minute
	ghostEphemeralCondHeartbeatMax = 10 * time.Minute
	ghostEphemeralEventReason      = "GhostEphemeralStorageLimit"
	ghostEphemeralEvictAnno        = "passiontech.dev/ephemeral-bloat-evict"
	priorityClassSystemClusterCrit = "system-cluster-critical"
	priorityClassSystemNodeCrit    = "system-node-critical"
)

var ghostEphemeralStorageGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_ghost_ephemeral_storage_risk",
	Help: "1 while a running non-system pod sets resources.limits.ephemeral-storage >= 1Gi without an emptyDir volume (K8s #127642 overlayfs bloat vector).",
}, []string{"namespace", "pod", "node"})

func (c *imageResilienceAuditorCheck) auditGhostEphemeralStorage(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	pods []corev1.Pod,
	rep *probefw.SweepReport,
	ghostRep *probefw.SweepReport,
) {
	var offenders []*corev1.Pod
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil || kube.IsPodDeleted(ctx, pod.UID) {
			continue
		}
		if pod.Status.Phase != corev1.PodRunning {
			continue
		}
		if pod.Annotations["kubernetes.io/config.mirror"] != "" {
			continue
		}
		if probefw.IsProtectedSystemNamespace(pod.Namespace) {
			continue
		}
		maxLimit, ok := podGhostEphemeralLimit(pod)
		if !ok {
			continue
		}
		offenders = append(offenders, pod)
		key := pod.Namespace + "/" + pod.Name
		ghostRep.Flag(ghostEphemeralStorageGauge, key, []string{pod.Namespace, pod.Name, pod.Spec.NodeName})
		if c.failOnRisk {
			rep.Find(fmt.Sprintf("%s/%s (ghost_ephemeral_storage_limit)", pod.Namespace, pod.Name))
		}
		probefw.EmitWarningDeduped(ctx, c.CS, log, &c.emptyDirEvents,
			"ghost-ephemeral/"+key, ghostEphemeralEventCooldown, now, kube.WarningEvent{
				Name:      kube.TruncatedEventName("ghost-ephemeral."+pod.Name, key, now),
				Namespace: pod.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  pod.Namespace,
					Name:       pod.Name,
					UID:        pod.UID,
				},
				Reason: ghostEphemeralEventReason,
				Note: fmt.Sprintf("Pod %s/%s sets limits.ephemeral-storage=%s without any emptyDir volume (K8s #127642: /tmp writes bypass kubelet eviction in containerd overlayfs)",
					pod.Namespace, pod.Name, maxLimit.String()),
				ReportingInstance: cmp.Or(c.Name, CheckNameImageResilienceAuditor),
				Now:               now,
			})
	}

	if len(offenders) > 0 {
		c.evictGhostEphemeralOffenders(ctx, log, now, offenders)
	}
}

func podGhostEphemeralLimit(pod *corev1.Pod) (resource.Quantity, bool) {
	if podHasEmptyDirVolume(&pod.Spec) {
		return resource.Quantity{}, false
	}
	var maxQty resource.Quantity
	found := false
	checkCtr := func(ctr corev1.Container) {
		q, ok := ctr.Resources.Limits[corev1.ResourceEphemeralStorage]
		if !ok || q.Value() < ghostEphemeralMinBytes {
			return
		}
		if !found || q.Cmp(maxQty) > 0 {
			maxQty = q
			found = true
		}
	}
	for i := range pod.Spec.Containers {
		checkCtr(pod.Spec.Containers[i])
	}
	for i := range pod.Spec.InitContainers {
		checkCtr(pod.Spec.InitContainers[i])
	}
	return maxQty, found
}

func podHasEmptyDirVolume(spec *corev1.PodSpec) bool {
	for i := range spec.Volumes {
		if spec.Volumes[i].EmptyDir != nil {
			return true
		}
	}
	return false
}

func (c *imageResilienceAuditorCheck) evictGhostEphemeralOffenders(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	offenders []*corev1.Pod,
) {
	var candidates []*corev1.Pod
	for _, pod := range offenders {
		anno := strings.TrimSpace(kube.EffectiveAnno(ctx, pod, ghostEphemeralEvictAnno))
		if strings.EqualFold(anno, "false") {
			continue
		}
		optIn := strings.EqualFold(anno, "true")
		if !c.ephemeralBloatEvictEnabled && !optIn {
			continue
		}
		if probefw.IsProtectedSystemNamespace(pod.Namespace) ||
			probefw.IsDBQuorumWorkload(pod.Labels) ||
			pod.Spec.PriorityClassName == priorityClassSystemClusterCrit ||
			pod.Spec.PriorityClassName == priorityClassSystemNodeCrit {
			continue
		}
		ctrl := metav1.GetControllerOf(pod)
		if ctrl == nil || ctrl.Kind == "Job" {
			continue
		}
		if pod.Spec.NodeName == "" {
			continue
		}
		candidates = append(candidates, pod)
	}
	if len(candidates) == 0 {
		return
	}

	nodes, err := c.AllNodes(ctx)
	if err != nil {
		c.IncError(ctx)
		log.Info("WARN: list nodes failed — ghost ephemeral bloat eviction skipped", "error", err)
		return
	}
	bloatedNodes := make(map[string]bool)
	for i := range nodes {
		n := &nodes[i]
		cond := kube.NodeCondition(n, corev1.NodeConditionType(nodecond.ContainerEphemeralBloat))
		if cond != nil && cond.Status == corev1.ConditionTrue &&
			kube.CondHeartbeatLive(cond, ghostEphemeralCondHeartbeatMax, now) {
			bloatedNodes[n.Name] = true
		}
	}
	if len(bloatedNodes) == 0 {
		return
	}

	slices.SortFunc(candidates, func(a, b *corev1.Pod) int {
		if d := cmp.Compare(a.Namespace, b.Namespace); d != 0 {
			return d
		}
		return cmp.Compare(a.Name, b.Name)
	})

	ctx = heal.WithModuleIfUnset(ctx, CheckNameImageResilienceAuditor)
	evictedNodes := make(map[string]bool)
	for _, pod := range candidates {
		if !bloatedNodes[pod.Spec.NodeName] || evictedNodes[pod.Spec.NodeName] {
			continue
		}
		podKey := pod.Namespace + "/" + pod.Name
		targetKey := "ephemeral-bloat/" + kube.PodControllerKey(pod)
		ck := probefw.SelfHealKey(CheckNameImageResilienceAuditor, targetKey)

		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: ck, Cooldown: ghostEphemeralEvictCooldown, Now: now})
		if unverifiable {
			c.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}

		allowed, reason, _ := heal.WithTargetBreaker(CheckNameImageResilienceAuditor, targetKey, now, func() (bool, error) {
			evicted, refused, notFound, evErr := heal.EvictPodNotFound(ctx, c.CS, &c.Heals, ck, pod, now)
			switch {
			case evErr != nil:
				c.IncError(ctx)
				log.Error(evErr, "ghost ephemeral bloat pod eviction failed",
					"pod", podKey, "node", pod.Spec.NodeName)
				if apierrors.IsForbidden(evErr) {
					heal.RefundGrant(now)
				}
				return false, evErr
			case refused:
				heal.RefundGrant(now)
				if notFound {
					log.V(1).Info("DEFER: ghost ephemeral bloat pod vanished before eviction",
						"pod", podKey, "node", pod.Spec.NodeName)
				} else {
					log.Info("DEFER: ghost ephemeral bloat pod eviction refused (dry-run/PDB/hold/quorum)",
						"pod", podKey, "node", pod.Spec.NodeName)
				}
				return false, nil
			case evicted:
				evictedNodes[pod.Spec.NodeName] = true
				metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNameImageResilienceAuditor).Inc()
				log.Info("EVICT: evicted ghost ephemeral storage offender on ContainerEphemeralBloat node",
					"pod", podKey, "node", pod.Spec.NodeName)
			}
			return true, nil
		})
		if !allowed {
			heal.RefundGrant(now)
			log.Info("DEFER: ghost ephemeral bloat eviction target circuit open",
				"pod", podKey, "target", targetKey, "reason", reason)
			continue
		}
	}
}
