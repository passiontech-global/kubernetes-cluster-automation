// argocd_app_stuck_ephemeral.go — G6 ArgoCD repo-server ephemeral-storage
// eviction and /tmp fill rolling bounce remediation (default ON).
//
// Detects argocd-repo-server pod(s) hit by Evicted (ephemeral-storage) or
// /tmp fill alongside stuck ArgoCD Applications, and performs a rolling
// EvictPodHeal (UIDDeleteOptions) of 1 live argocd-repo-server pod requiring
// ReadySiblings >= 1, TargetBreaker, d.Maintenance, and cooldown, cleaning up
// the evicted tombstone once the bounce applies.
package gitops

import (
	"cmp"
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	argocdRepoServerEphemeralHealEnv   = "NODE_AUTOMATION_ARGOCD_REPOSERVER_EPHEMERAL_HEAL_ENABLED"
	argocdRepoServerEphemeralCool      = 15 * time.Minute
	argocdRepoServerEphemeralEventGap  = 15 * time.Minute
	argocdMaxTombstonesCleanedPerSweep = 10
)

var (
	argoCDRepoServerEphemeralGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_argocd_repo_server_ephemeral_oom",
		Help: "1 while argocd-repo-server exhibits ephemeral-storage eviction or /tmp fill alongside stuck ArgoCD apps.",
	}, []string{"namespace", "pod", "reason"})

	argoCDRepoServerBouncesTotal = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "node_automation_argocd_repo_server_ephemeral_bounces_total",
		Help: "Cumulative argocd-repo-server pods bounced due to ephemeral-storage / /tmp fill.",
	})
)

func init() {
	ctrlmetrics.Registry.MustRegister(argoCDRepoServerEphemeralGauge, argoCDRepoServerBouncesTotal)
}

func (p *argoCDAppStuckCheck) reconcileArgoCDRepoServerEphemeral(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	apps []unstructured.Unstructured,
	alreadyStuck bool,
) string {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameArgoCDAppStuck)
	p.ephemeralCooldown.PruneExpired(now, argocdRepoServerEphemeralCool)
	p.ephemeralEventCooldown.PruneExpired(now, argocdRepoServerEphemeralEventGap)
	var rep probefw.SweepReport

	hasStuckApps := alreadyStuck || argoAppsHaveTmpOrComparisonError(apps)
	if !hasStuckApps {
		rep.Close(&p.ephemeralEmitted, argoCDRepoServerEphemeralGauge.DeleteLabelValues)
		return ""
	}

	pods, err := p.AllPods(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("WARN: pod list forbidden (argocd-repo-server ephemeral check)", "error", err)
		} else {
			p.IncError(ctx)
			log.Error(err, "list pods failed for argocd-repo-server ephemeral check")
		}
		rep.CarryLedger(&p.ephemeralEmitted, "pod list error")
		rep.Close(&p.ephemeralEmitted, argoCDRepoServerEphemeralGauge.DeleteLabelValues)
		if len(rep.Findings()) > 0 {
			return "argocd-repo-server ephemeral-storage / /tmp fill: " + strings.Join(rep.Sorted(), ", ")
		}
		return ""
	}

	var tombstones []*corev1.Pod
	var liveWedged []*corev1.Pod
	var liveRunning []*corev1.Pod

	for i := range pods {
		pod := &pods[i]
		if !isArgoRepoServerPod(pod) {
			continue
		}
		if pod.Status.Phase == corev1.PodFailed && isEphemeralOrTmpEviction(pod) {
			tombstones = append(tombstones, pod)
			continue
		}
		if pod.DeletionTimestamp == nil && pod.Status.Phase == corev1.PodRunning {
			liveRunning = append(liveRunning, pod)
			if podHasTmpOrEphemeralSignal(pod) {
				liveWedged = append(liveWedged, pod)
			}
		}
	}

	if len(tombstones) == 0 && len(liveWedged) == 0 {
		rep.Close(&p.ephemeralEmitted, argoCDRepoServerEphemeralGauge.DeleteLabelValues)
		return ""
	}

	em := k8sevents.NewEventEmitter(p.CS, log, &p.ephemeralEventCooldown, argocdRepoServerEphemeralEventGap,
		10, cmp.Or(p.Name, CheckNameArgoCDAppStuck), now)

	emitAffected := func(pod *corev1.Pod, reason string) {
		key := pod.Namespace + "/" + pod.Name + "/" + reason
		rep.Emit(argoCDRepoServerEphemeralGauge, key, []string{pod.Namespace, pod.Name, reason},
			fmt.Sprintf("%s/%s(%s)", pod.Namespace, pod.Name, reason))
		_ = em.Emit(ctx, "repo-ephem/"+pod.Namespace+"/"+pod.Name, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("argocd-repo-ephem", pod.Name, now),
			Namespace: pod.Namespace,
			Regarding: corev1.ObjectReference{
				Kind: "Pod", Namespace: pod.Namespace, Name: pod.Name, UID: pod.UID,
			},
			Reason: "ArgoCDRepoServerEphemeralFill",
			Note:   fmt.Sprintf("argocd-repo-server pod %s/%s hit %s alongside stuck ArgoCD apps", pod.Namespace, pod.Name, reason),
		})
	}
	for _, ts := range tombstones {
		emitAffected(ts, "evicted_ephemeral_storage")
	}
	for _, w := range liveWedged {
		emitAffected(w, "tmp_fill")
	}
	rep.Close(&p.ephemeralEmitted, argoCDRepoServerEphemeralGauge.DeleteLabelValues)

	if !p.repoServerOOMHealEnabled {
		return "argocd-repo-server ephemeral-storage / /tmp fill: " + strings.Join(rep.Sorted(), ", ")
	}

	// Prefer bouncing an explicitly wedged live pod, otherwise oldest running pod.
	candidates := liveWedged
	if len(candidates) == 0 {
		candidates = liveRunning
	}
	sort.Slice(candidates, func(i, j int) bool {
		if !candidates[i].CreationTimestamp.Equal(&candidates[j].CreationTimestamp) {
			return candidates[i].CreationTimestamp.Before(&candidates[j].CreationTimestamp)
		}
		return candidates[i].Name < candidates[j].Name
	})

	byOwner := probefw.ReadyByOwner(pods)
	bounced := false
	for _, target := range candidates {
		if probefw.IsProtectedSystemNamespace(target.Namespace) || probefw.IsK0smotronHostedCPNamespace(target.Namespace) {
			continue
		}
		if metav1.GetControllerOf(target) == nil {
			continue
		}
		if probefw.ReadySiblings(byOwner, target) < 1 {
			log.Info("skip heal: no Ready sibling replica for argocd-repo-server ephemeral bounce",
				"pod", target.Namespace+"/"+target.Name)
			continue
		}
		targetKey := kube.PodControllerKey(target)
		out := p.EvictPodHeal(ctx, log, probefw.PodEvictOpts{
			Check:            CheckNameArgoCDAppStuck,
			HealKey:          "argocd-repo-ephemeral/" + targetKey,
			TargetKey:        targetKey,
			Pod:              target,
			Heals:            &p.ephemeralCooldown,
			Cooldown:         argocdRepoServerEphemeralCool,
			Now:              now,
			Scope:            heal.ScopeAny,
			UseTargetBreaker: true,
		})
		if out == probefw.EvictApplied {
			bounced = true
			argoCDRepoServerBouncesTotal.Inc()
			break
		}
		if out == probefw.EvictDeferred || out == probefw.EvictDryRun || out == probefw.EvictUnverifiable || out == probefw.EvictTargetCircuitOpen || out == probefw.EvictForbidden {
			break
		}
	}

	// Clean up evicted tombstones once rolling bounce succeeded (or when no live pods remain).
	if len(tombstones) > 0 && (bounced || len(liveRunning) == 0) {
		sort.Slice(tombstones, func(i, j int) bool {
			if tombstones[i].Namespace != tombstones[j].Namespace {
				return tombstones[i].Namespace < tombstones[j].Namespace
			}
			return tombstones[i].Name < tombstones[j].Name
		})
		limit := min(len(tombstones), argocdMaxTombstonesCleanedPerSweep)
	tombLoop:
		for i := range limit {
			tomb := tombstones[i]
			if tomb.DeletionTimestamp != nil || tomb.Status.Phase != corev1.PodFailed ||
				probefw.IsProtectedSystemNamespace(tomb.Namespace) ||
				probefw.IsK0smotronHostedCPNamespace(tomb.Namespace) {
				continue
			}
			// Terminal-pod GC bypasses fleet heal budget and maintenance mutex
			// (those defer live workload churn, not PodFailed tombstones).
			executed, delErr := heal.DeleteObject(ctx, heal.MutationOpts{
				CS:     p.CS,
				Obj:    tomb,
				Action: "gc-argocd-repo-tombstone",
				Now:    now,
				Policy: p.Policy,
			}, func(dctx context.Context) error {
				return p.CS.CoreV1().Pods(tomb.Namespace).Delete(dctx, tomb.Name, kube.UIDDeleteOptions(tomb.UID, ""))
			})
			switch {
			case delErr == nil:
				if !executed {
					continue
				}
				p.Census.MarkPodDeleted(tomb.UID)
				kube.MarkPodDeleted(ctx, tomb.UID)
				log.Info("GC: deleted evicted argocd-repo-server tombstone pod",
					"pod", tomb.Namespace+"/"+tomb.Name, "uid", tomb.UID)
			case apierrors.IsNotFound(delErr):
				p.Census.MarkPodDeleted(tomb.UID)
				kube.MarkPodDeleted(ctx, tomb.UID)
			case apierrors.IsForbidden(delErr):
				log.V(1).Info("WARN: evicted argocd-repo-server tombstone delete forbidden (403)",
					"pod", tomb.Namespace+"/"+tomb.Name, "error", delErr)
				break tombLoop
			case apierrors.IsConflict(delErr):
				log.V(1).Info("SKIP: evicted argocd-repo-server tombstone delete conflict (409)",
					"pod", tomb.Namespace+"/"+tomb.Name, "error", delErr)
			default:
				p.IncError(ctx)
				log.Error(delErr, "evicted argocd-repo-server tombstone delete failed",
					"pod", tomb.Namespace+"/"+tomb.Name)
			}
		}
	}

	return "argocd-repo-server ephemeral-storage / /tmp fill: " + strings.Join(rep.Sorted(), ", ")
}

func isArgoRepoServerPod(pod *corev1.Pod) bool {
	if pod.Labels["app.kubernetes.io/name"] == "argocd-repo-server" ||
		pod.Labels["app"] == "argocd-repo-server" {
		return true
	}
	return strings.HasPrefix(pod.Name, "argocd-repo-server-")
}

func isEphemeralOrTmpEviction(pod *corev1.Pod) bool {
	if pod.Status.Reason == "Evicted" {
		msg := strings.ToLower(pod.Status.Message)
		return strings.Contains(msg, "ephemeral-storage") ||
			strings.Contains(msg, "/tmp") ||
			strings.Contains(msg, "disk") ||
			strings.Contains(msg, "local storage") ||
			strings.Contains(msg, "no space left on device")
	}
	return podHasTmpOrEphemeralSignal(pod)
}

func podHasTmpOrEphemeralSignal(pod *corev1.Pod) bool {
	hasPhrase := func(s string) bool {
		l := strings.ToLower(s)
		return strings.Contains(l, "ephemeral-storage") ||
			strings.Contains(l, "/tmp") ||
			strings.Contains(l, "no space left on device")
	}
	if hasPhrase(pod.Status.Message) {
		return true
	}
	for i := range pod.Status.Conditions {
		if hasPhrase(pod.Status.Conditions[i].Message) {
			return true
		}
	}
	for i := range pod.Status.ContainerStatuses {
		cs := &pod.Status.ContainerStatuses[i]
		if cs.State.Waiting != nil && hasPhrase(cs.State.Waiting.Message) {
			return true
		}
		if cs.LastTerminationState.Terminated != nil && hasPhrase(cs.LastTerminationState.Terminated.Message) {
			return true
		}
	}
	return false
}

func argoAppsHaveTmpOrComparisonError(apps []unstructured.Unstructured) bool {
	for i := range apps {
		conds, found, err := unstructured.NestedSlice(apps[i].Object, "status", "conditions")
		if err != nil || !found {
			continue
		}
		for _, raw := range conds {
			m, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			rawMsg, _ := m["message"].(string)
			msg := strings.ToLower(rawMsg)
			typ, _ := m["type"].(string)
			if strings.Contains(msg, "/tmp") || strings.Contains(msg, "ephemeral-storage") || strings.Contains(msg, "no space left") {
				return true
			}
			if typ == "ComparisonError" && !isPermanentComparisonError(rawMsg) {
				return true
			}
		}
	}
	return false
}
