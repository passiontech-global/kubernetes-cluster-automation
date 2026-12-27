// flux_kustomization_gitlock.go — G6 Flux GitRepository stale .git/index.lock
// detection and emptyDir-safe rolling source-controller bounce / PVC escalation.
//
// Checks Flux GitRepository CRs (source.toolkit.fluxcd.io/v1, fallback v1beta2,
// fail-graceful on 403/404) for Ready=False with "index.lock" in message
// sustained >= 10m. Inspects source-controller pods:
//   - emptyDir (no PVC): default-ON (NODE_AUTOMATION_FLUX_SOURCE_LOCK_HEAL_ENABLED)
//     rolling EvictPodHeal (UIDDeleteOptions) of 1 source-controller pod requiring
//     ReadySiblings >= 1, TargetBreaker, d.Maintenance, and cooldown.
//   - PVC-backed: NEVER blindly bounce; escalates exact PVC claim + mount path +
//     GitRepository name to holmesgpt-bridge.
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
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	fluxSourceLockHealEnv        = "NODE_AUTOMATION_FLUX_SOURCE_LOCK_HEAL_ENABLED"
	fluxSourceLockMinAge         = 10 * time.Minute
	fluxSourceLockBounceCooldown = 15 * time.Minute
	fluxSourceLockEventCooldown  = 15 * time.Minute
)

var (
	fluxGitRepoV1Beta2GVR = schema.GroupVersionResource{
		Group:    "source.toolkit.fluxcd.io",
		Version:  "v1beta2",
		Resource: "gitrepositories",
	}

	fluxSourceLockStaleGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_flux_source_git_lock_stale",
		Help: "1 while a Flux GitRepository reports Ready=False due to .git/index.lock >=10m.",
	}, []string{"namespace", "name", "backing"})

	fluxSourceLockHealsTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_flux_source_lock_actions_total",
		Help: "Cumulative Flux GitRepository stale index.lock actions (bounce_emptydir, escalate_pvc).",
	}, []string{"action"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(fluxSourceLockStaleGauge, fluxSourceLockHealsTotal)
}

func (p *fluxKustomizationHealthCheck) reconcileFluxGitRepoIndexLock(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
) string {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameFluxKustomizationHealth)
	p.sourceLockCooldown.PruneExpired(now, fluxSourceLockBounceCooldown)
	p.sourceLockEventCool.PruneExpired(now, fluxSourceLockEventCooldown)
	var rep probefw.SweepReport

	repos, err := p.SafeAllUnstructured(ctx, k8smeta.GVRFluxGitRepository)
	if kube.IsCRDAbsent(err) {
		repos, err = p.SafeAllUnstructured(ctx, fluxGitRepoV1Beta2GVR)
	}
	if err != nil {
		if kube.IsCRDAbsent(err) {
			p.sourceLockFirstSeen.Prune(func(string) bool { return false })
			rep.Close(&p.sourceLockEmitted, fluxSourceLockStaleGauge.DeleteLabelValues)
			return ""
		}
		if apierrors.IsForbidden(err) {
			log.V(1).Info("WARN: GitRepository list forbidden (403)", "error", err)
			rep.CarryLedger(&p.sourceLockEmitted, "gitrepository list skipped")
		} else {
			p.IncError(ctx)
			log.Error(err, "list GitRepositories failed")
			rep.CarryLedger(&p.sourceLockEmitted, "gitrepository list error")
		}
		rep.Close(&p.sourceLockEmitted, fluxSourceLockStaleGauge.DeleteLabelValues)
		if len(rep.Findings()) > 0 {
			return "flux GitRepository stale .git/index.lock: " + strings.Join(rep.Sorted(), ", ")
		}
		return ""
	}
	if len(repos) == 0 {
		p.sourceLockFirstSeen.Prune(func(string) bool { return false })
		rep.Close(&p.sourceLockEmitted, fluxSourceLockStaleGauge.DeleteLabelValues)
		return ""
	}

	var lockedRepos []unstructured.Unstructured
	seenKeys := make(map[string]bool)
	for i := range repos {
		r := &repos[i]
		if susp, _, _ := unstructured.NestedBool(r.Object, "spec", "suspend"); susp {
			continue
		}
		cond, ok := gitRepoReadyFalseCondition(r)
		if !ok || !strings.Contains(strings.ToLower(cond.Message), "index.lock") {
			continue
		}
		key := r.GetNamespace() + "/" + r.GetName()
		seenKeys[key] = true

		sustained := false
		if !cond.LastTransitionTime.IsZero() {
			sustained = now.Sub(cond.LastTransitionTime) >= fluxSourceLockMinAge
		} else {
			p.sourceLockFirstSeen.Observe(key, now)
			if age, okAge := p.sourceLockFirstSeen.Seen(key, now); okAge && age >= fluxSourceLockMinAge {
				sustained = true
			}
		}
		if sustained {
			lockedRepos = append(lockedRepos, *r)
		}
	}
	p.sourceLockFirstSeen.Prune(func(k string) bool { return seenKeys[k] })

	if len(lockedRepos) == 0 {
		rep.Close(&p.sourceLockEmitted, fluxSourceLockStaleGauge.DeleteLabelValues)
		return ""
	}

	pods, podErr := p.AllPods(ctx)
	if podErr != nil {
		if apierrors.IsForbidden(podErr) {
			log.V(1).Info("WARN: pod list forbidden (source-controller inspection)", "error", podErr)
		} else {
			p.IncError(ctx)
			log.Error(podErr, "list pods failed for source-controller lock inspection")
		}
		rep.CarryLedger(&p.sourceLockEmitted, "pod list error")
		rep.Close(&p.sourceLockEmitted, fluxSourceLockStaleGauge.DeleteLabelValues)
		if len(rep.Findings()) > 0 {
			return "flux GitRepository stale .git/index.lock: " + strings.Join(rep.Sorted(), ", ")
		}
		return ""
	}

	var scPods []*corev1.Pod
	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp == nil && pod.Status.Phase == corev1.PodRunning && isSourceControllerPod(pod) {
			scPods = append(scPods, pod)
		}
	}
	sort.Slice(scPods, func(i, j int) bool {
		return scPods[i].Name < scPods[j].Name
	})

	sort.Slice(lockedRepos, func(i, j int) bool {
		if lockedRepos[i].GetNamespace() != lockedRepos[j].GetNamespace() {
			return lockedRepos[i].GetNamespace() < lockedRepos[j].GetNamespace()
		}
		return lockedRepos[i].GetName() < lockedRepos[j].GetName()
	})
	pvcBacked, pvcDetails := sourceControllerPVCDetails(scPods)
	backingLabel := "unknown"
	if len(scPods) > 0 {
		backingLabel = "emptydir"
		if pvcBacked {
			backingLabel = "pvc"
		}
	}

	em := k8sevents.NewEventEmitter(p.CS, log, &p.sourceLockEventCool, fluxSourceLockEventCooldown,
		10, cmp.Or(p.Name, CheckNameFluxKustomizationHealth), now)

	var repoKeys []string
	for i := range lockedRepos {
		r := &lockedRepos[i]
		ns, name := r.GetNamespace(), r.GetName()
		rk := ns + "/" + name
		repoKeys = append(repoKeys, rk)
		rep.Emit(fluxSourceLockStaleGauge, rk+"/"+backingLabel, []string{ns, name, backingLabel},
			fmt.Sprintf("%s(%s)", rk, backingLabel))
		_ = em.Emit(ctx, "git-lock/"+rk, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("flux-git-lock", name, now),
			Namespace: ns,
			Regarding: corev1.ObjectReference{
				APIVersion: r.GetAPIVersion(),
				Kind:       r.GetKind(),
				Namespace:  ns,
				Name:       name,
				UID:        r.GetUID(),
			},
			Reason: "FluxGitRepositoryIndexLockStale",
			Note:   fmt.Sprintf("GitRepository %s stalled >=10m on .git/index.lock (storage=%s)", rk, backingLabel),
		})
	}
	sort.Strings(repoKeys)
	rep.Close(&p.sourceLockEmitted, fluxSourceLockStaleGauge.DeleteLabelValues)

	if pvcBacked {
		// PVC-backed: never bounce blindly; escalate exact PVC/repo path to holmesgpt-bridge.
		if !p.sourceLockCooldown.CooledDown("pvc-escalate/"+strings.Join(repoKeys, ","), fluxSourceLockBounceCooldown, now) {
			p.sourceLockCooldown.Stamp("pvc-escalate/"+strings.Join(repoKeys, ","), now)
			fluxSourceLockHealsTotal.WithLabelValues("escalate_pvc").Inc()
			heal.ResolvePolicy(ctx, p.Policy).Escalate(ctx, heal.EscalationEvent{
				SourceModule:      CheckNameFluxKustomizationHealth,
				Severity:          "warning",
				GuardrailReason:   "flux_git_index_lock_on_pvc",
				TargetKind:        "GitRepository",
				TargetNamespace:   lockedRepos[0].GetNamespace(),
				TargetName:        lockedRepos[0].GetName(),
				EvidenceSummary:   fmt.Sprintf("GitRepository %s stuck >=10m with .git/index.lock on persistent storage (%s)", strings.Join(repoKeys, ", "), pvcDetails),
				ManualRunbookHint: fmt.Sprintf("Inspect and remove stale .git/index.lock on PVC mount (%s); bouncing pod alone will not clear a PVC-persisted lock.", pvcDetails),
			})
		}
		return "flux GitRepository stale .git/index.lock: " + strings.Join(rep.Sorted(), ", ")
	}

	// emptyDir (not PVC-backed): default-ON rolling bounce of 1 source-controller pod if ReadySiblings >= 1.
	if p.sourceLockHealEnabled && len(scPods) > 0 {
		byOwner := probefw.ReadyByOwner(pods)
		for _, target := range scPods {
			if probefw.IsCoreSystemNamespace(target.Namespace) || probefw.IsK0smotronHostedCPNamespace(target.Namespace) {
				continue
			}
			if metav1.GetControllerOf(target) == nil {
				continue
			}
			if probefw.ReadySiblings(byOwner, target) < 1 {
				log.Info("skip heal: no Ready sibling replica for source-controller bounce",
					"pod", target.Namespace+"/"+target.Name)
				continue
			}
			targetKey := kube.PodControllerKey(target)
			out := p.EvictPodHeal(ctx, log, probefw.PodEvictOpts{
				Check:            CheckNameFluxKustomizationHealth,
				HealKey:          "flux-source-lock/" + targetKey,
				TargetKey:        targetKey,
				Pod:              target,
				Heals:            &p.sourceLockCooldown,
				Cooldown:         fluxSourceLockBounceCooldown,
				Now:              now,
				Scope:            heal.ScopeAny,
				UseTargetBreaker: true,
			})
			if out == probefw.EvictApplied {
				fluxSourceLockHealsTotal.WithLabelValues("bounce_emptydir").Inc()
				break
			}
			if out == probefw.EvictDeferred || out == probefw.EvictDryRun || out == probefw.EvictUnverifiable || out == probefw.EvictTargetCircuitOpen || out == probefw.EvictForbidden {
				break
			}
		}
	}

	return "flux GitRepository stale .git/index.lock: " + strings.Join(rep.Sorted(), ", ")
}

type gitRepoCond struct {
	Type               string
	Status             string
	Message            string
	LastTransitionTime time.Time
}

func gitRepoReadyFalseCondition(obj *unstructured.Unstructured) (gitRepoCond, bool) {
	conds, found, err := unstructured.NestedSlice(obj.Object, "status", "conditions")
	if err != nil || !found {
		return gitRepoCond{}, false
	}
	for _, raw := range conds {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		typ, _ := m["type"].(string)
		status, _ := m["status"].(string)
		if typ == "Ready" && status == "False" {
			msg, _ := m["message"].(string)
			var ts time.Time
			if rawTS, okTS := m["lastTransitionTime"].(string); okTS && rawTS != "" {
				if parsed, pErr := time.Parse(time.RFC3339, rawTS); pErr == nil {
					ts = parsed
				}
			}
			return gitRepoCond{Type: typ, Status: status, Message: msg, LastTransitionTime: ts}, true
		}
	}
	return gitRepoCond{}, false
}

func isSourceControllerPod(pod *corev1.Pod) bool {
	if pod.Labels["app"] == "source-controller" ||
		pod.Labels["app.kubernetes.io/name"] == "source-controller" ||
		pod.Labels["app.kubernetes.io/component"] == "source-controller" {
		return true
	}
	return strings.HasPrefix(pod.Name, "source-controller-")
}

func sourceControllerPVCDetails(pods []*corev1.Pod) (bool, string) {
	var paths []string
	for _, pod := range pods {
		pvcClaims := make(map[string]string)
		for i := range pod.Spec.Volumes {
			v := &pod.Spec.Volumes[i]
			if v.PersistentVolumeClaim != nil && v.PersistentVolumeClaim.ClaimName != "" {
				pvcClaims[v.Name] = v.PersistentVolumeClaim.ClaimName
			}
		}
		if len(pvcClaims) == 0 {
			continue
		}
		mountByVol := make(map[string]string)
		for i := range pod.Spec.Containers {
			for j := range pod.Spec.Containers[i].VolumeMounts {
				vm := &pod.Spec.Containers[i].VolumeMounts[j]
				if _, ok := pvcClaims[vm.Name]; ok {
					mountByVol[vm.Name] = vm.MountPath
				}
			}
		}
		for volName, claim := range pvcClaims {
			if mp := mountByVol[volName]; mp != "" {
				paths = append(paths, fmt.Sprintf("pod=%s/%s pvc=%s path=%s", pod.Namespace, pod.Name, claim, mp))
			} else {
				paths = append(paths, fmt.Sprintf("pod=%s/%s pvc=%s", pod.Namespace, pod.Name, claim))
			}
		}
	}
	if len(paths) == 0 {
		return false, ""
	}
	sort.Strings(paths)
	return true, strings.Join(paths, "; ")
}
