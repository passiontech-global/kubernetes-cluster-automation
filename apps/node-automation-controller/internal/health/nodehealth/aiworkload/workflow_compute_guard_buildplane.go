// workflow_compute_guard_buildplane.go — W20-13 (controller half) presence-gated
// Concourse / BuildKit / NativeLink RBE build-plane saturation guard inside
// workflow-compute-guard.
//
// Presence-gated from memoized AllPods:
//   - Optional PromQL concourse_workers{state="stalled"} > 0 or
//     concourse_workers_registered{state="stalled"} > 0 (only queried when
//     Concourse pods exist; graceful when Prometheus unavailable).
//   - OOMKilled, CrashLoopBackOff, and Ready shortfall detection on buildkitd*
//     and nativelink* pods/Deployments.
//
// Emits node_automation_build_plane_degraded{component,reason}, cooldown-deduped
// BuildPlaneDegraded Warning Events, and Escalate notifications. Strictly
// observe-only.
//
// SYMBOL HYGIENE: every package-private symbol uses the wfComp* prefix.
package aiworkload

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	wfCompBPComponentConcourse  = "concourse"
	wfCompBPComponentBuildkitd  = "buildkitd"
	wfCompBPComponentNativeLink = "nativelink"

	wfCompBPReasonWorkersStalled = "workers_stalled"
	wfCompBPReasonOOMKilled      = "oom_killed"
	wfCompBPReasonCrashLoop      = "crashloop"
	wfCompBPReasonReadyShortfall = "ready_shortfall"

	wfCompBPEventReason          = "BuildPlaneDegraded"
	wfCompBPNotReadyPodMinAge    = 5 * time.Minute
	wfCompBPOOMRecencyWindow     = 30 * time.Minute
	wfCompBPConcourseStalledProm = `concourse_workers{state="stalled"} > 0 or concourse_workers_registered{state="stalled"} > 0`
)

type wfCompBPFinding struct {
	component  string
	reason     string
	detail     string
	namespace  string
	apiVersion string
	kind       string
	name       string
	uid        types.UID
}

func (c *wfCompGuardCheck) wfCompAuditBuildPlane(
	ctx context.Context,
	sc *probefw.SweepContext,
	pods []corev1.Pod,
	bpRep *probefw.SweepReport,
) {
	var buildkitPods, nativelinkPods []*corev1.Pod
	var concoursePod *corev1.Pod

	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil || p.Status.Phase == corev1.PodSucceeded {
			continue
		}
		if wfCompIsConcoursePod(p) && concoursePod == nil {
			concoursePod = p
		}
		if wfCompIsBuildkitPod(p) {
			buildkitPods = append(buildkitPods, p)
		}
		if wfCompIsNativeLinkPod(p) {
			nativelinkPods = append(nativelinkPods, p)
		}
	}

	hasConcourse := concoursePod != nil
	hasBuildkit := len(buildkitPods) > 0
	hasNativeLink := len(nativelinkPods) > 0
	if !hasConcourse && !hasBuildkit && !hasNativeLink {
		c.buildPlaneFirstSeen.Prune(func(string) bool { return false })
		return
	}

	var findings []wfCompBPFinding

	if hasBuildkit {
		findings = append(findings, wfCompAuditBPPods(wfCompBPComponentBuildkitd, buildkitPods, sc.Now)...)
	}
	if hasNativeLink {
		findings = append(findings, wfCompAuditBPPods(wfCompBPComponentNativeLink, nativelinkPods, sc.Now)...)
	}

	if hasBuildkit || hasNativeLink {
		deps, depErr := sc.Deps.AllDeployments(ctx)
		if depErr != nil {
			if apierrors.IsForbidden(depErr) {
				sc.Log.V(1).Info("Deployment list skipped (403) in workflow-compute-guard build-plane check", "error", depErr)
			} else {
				sc.Report.InfraErr(fmt.Errorf("list deployments for build-plane check: %w", depErr))
			}
			bpRep.CarryLedgerTo(&c.buildPlaneEmitted, "deployment list error", &sc.Report, func(_ string, lv []string) bool {
				return len(lv) >= 2 && lv[1] == wfCompBPReasonReadyShortfall
			})
		} else {
			liveBPDepFS := map[string]bool{}
			bkDeps, nlDeps, depFindings := c.wfCompAuditBPDeployments(deps, sc, liveBPDepFS)
			c.buildPlaneFirstSeen.Prune(func(k string) bool { return liveBPDepFS[k] })
			findings = append(findings, depFindings...)
			// Fallback to pod-level Ready shortfall for non-Deployment build-plane
			// workloads (e.g. StatefulSets/standalone pods) and pods not covered by
			// an audited Deployment in the same namespace.
			if hasBuildkit {
				if uncovered := wfCompUncoveredBPPods(buildkitPods, bkDeps); len(uncovered) > 0 {
					if f, ok := wfCompPodReadyShortfall(wfCompBPComponentBuildkitd, uncovered, sc.Now); ok {
						findings = append(findings, f)
					}
				}
			}
			if hasNativeLink {
				if uncovered := wfCompUncoveredBPPods(nativelinkPods, nlDeps); len(uncovered) > 0 {
					if f, ok := wfCompPodReadyShortfall(wfCompBPComponentNativeLink, uncovered, sc.Now); ok {
						findings = append(findings, f)
					}
				}
			}
		}
	}

	if hasConcourse {
		promRes := sc.PromSweep(ctx, probefw.PromSweepOpts{
			Queries: []probefw.PromSweepQuery{
				{
					Name:     wfCompBPReasonWorkersStalled,
					Query:    wfCompBPConcourseStalledProm,
					Optional: true,
				},
			},
		})
		if promRes.Degraded() {
			bpRep.CarryLedgerTo(&c.buildPlaneEmitted, "prometheus unavailable", &sc.Report, func(_ string, lv []string) bool {
				return len(lv) >= 2 && lv[0] == wfCompBPComponentConcourse && lv[1] == wfCompBPReasonWorkersStalled
			})
		} else if !promRes.Unconfigured {
			if qr, ok := promRes.ByName(wfCompBPReasonWorkersStalled); ok {
				if qr.Err != nil {
					bpRep.CarryLedgerTo(&c.buildPlaneEmitted, "concourse prom query failed", &sc.Report, func(_ string, lv []string) bool {
						return len(lv) >= 2 && lv[0] == wfCompBPComponentConcourse && lv[1] == wfCompBPReasonWorkersStalled
					})
				} else {
					var stalledTotal float64
					for _, s := range qr.Samples {
						if s.Value > 0 {
							stalledTotal += s.Value
						}
					}
					if stalledTotal > 0 {
						findings = append(findings, wfCompBPFinding{
							component:  wfCompBPComponentConcourse,
							reason:     wfCompBPReasonWorkersStalled,
							namespace:  concoursePod.Namespace,
							apiVersion: "v1",
							kind:       "Pod",
							name:       concoursePod.Name,
							uid:        concoursePod.UID,
							detail:     fmt.Sprintf("Concourse has %.0f stalled worker(s) (concourse_workers{state=\"stalled\"}>0)", stalledTotal),
						})
					}
				}
			}
		}
	}

	deduped := wfCompBPDedupAndSort(findings)
	if len(deduped) == 0 {
		return
	}

	pol := heal.ResolvePolicy(ctx, sc.Deps.Policy)
	for _, f := range deduped {
		key := f.component + "/" + f.reason
		bpRep.Emit(metrics.BuildPlaneDegraded, key, []string{f.component, f.reason}, f.detail)
		sc.Report.Find(f.detail)

		if sc.Events != nil && !sc.Events.Capped() {
			eventNS := cmp.Or(f.namespace, "default")
			sc.Events.Emit(ctx, "buildplane."+f.component+"."+f.reason, k8sevents.WarningEvent{
				Namespace: eventNS,
				Regarding: corev1.ObjectReference{
					APIVersion: cmp.Or(f.apiVersion, "v1"),
					Kind:       cmp.Or(f.kind, "Pod"),
					Namespace:  f.namespace,
					Name:       cmp.Or(f.name, f.component),
					UID:        f.uid,
				},
				Reason: wfCompBPEventReason,
				Note:   f.detail,
			})
		}

		pol.Escalate(ctx, heal.EscalationEvent{
			SourceModule:      sc.Check.SpecName(),
			Severity:          "warning",
			GuardrailReason:   "build_plane_degraded",
			TargetKind:        cmp.Or(f.kind, "Pod"),
			TargetNamespace:   f.namespace,
			TargetName:        cmp.Or(f.name, f.component),
			EvidenceSummary:   f.detail,
			ManualRunbookHint: fmt.Sprintf("Inspect build-plane component %s (%s): check worker memory limits, cache disk pressure, and stalled Concourse/RBE workers", f.component, f.reason),
		})
	}
}

func wfCompAuditBPPods(component string, pods []*corev1.Pod, now time.Time) []wfCompBPFinding {
	var out []wfCompBPFinding
	for _, p := range pods {
		oom, crash := wfCompBPPodStatus(p, now)
		if oom {
			out = append(out, wfCompBPFinding{
				component:  component,
				reason:     wfCompBPReasonOOMKilled,
				namespace:  p.Namespace,
				apiVersion: "v1",
				kind:       "Pod",
				name:       p.Name,
				uid:        p.UID,
				detail:     fmt.Sprintf("build-plane %s Pod %s/%s OOMKilled", component, p.Namespace, p.Name),
			})
		}
		if crash {
			out = append(out, wfCompBPFinding{
				component:  component,
				reason:     wfCompBPReasonCrashLoop,
				namespace:  p.Namespace,
				apiVersion: "v1",
				kind:       "Pod",
				name:       p.Name,
				uid:        p.UID,
				detail:     fmt.Sprintf("build-plane %s Pod %s/%s in CrashLoopBackOff", component, p.Namespace, p.Name),
			})
		}
	}
	return out
}

func wfCompDeploymentInRollout(dep *appsv1.Deployment, now time.Time) bool {
	desired := int32(1)
	if dep.Spec.Replicas != nil {
		desired = *dep.Spec.Replicas
	}
	if dep.Generation > 0 && dep.Status.ObservedGeneration > 0 && dep.Status.ObservedGeneration < dep.Generation {
		return true
	}
	if dep.Status.UpdatedReplicas > 0 && dep.Status.UpdatedReplicas < desired {
		return true
	}
	for i := range dep.Status.Conditions {
		cond := &dep.Status.Conditions[i]
		if cond.Type != appsv1.DeploymentProgressing {
			continue
		}
		if cond.Status == corev1.ConditionFalse || cond.Reason == "ProgressDeadlineExceeded" {
			return false
		}
		if cond.Status == corev1.ConditionTrue && cond.Reason != "NewReplicaSetAvailable" {
			ts := cond.LastUpdateTime.Time
			if ts.IsZero() {
				ts = cond.LastTransitionTime.Time
			}
			if !ts.IsZero() && now.Sub(ts) < wfCompBPNotReadyPodMinAge {
				return true
			}
		}
	}
	return false
}

func (c *wfCompGuardCheck) wfCompAuditBPDeployments(
	deps []appsv1.Deployment,
	sc *probefw.SweepContext,
	liveFS map[string]bool,
) (bkDeps, nlDeps []*appsv1.Deployment, findings []wfCompBPFinding) {
	for i := range deps {
		dep := &deps[i]
		if dep.DeletionTimestamp != nil {
			continue
		}
		component := ""
		switch {
		case wfCompIsBuildkitDeployment(dep):
			component = wfCompBPComponentBuildkitd
			bkDeps = append(bkDeps, dep)
		case wfCompIsNativeLinkDeployment(dep):
			component = wfCompBPComponentNativeLink
			nlDeps = append(nlDeps, dep)
		default:
			continue
		}
		desired := int32(1)
		if dep.Spec.Replicas != nil {
			desired = *dep.Spec.Replicas
		}
		if desired > 0 && dep.Status.ReadyReplicas < desired {
			if wfCompDeploymentInRollout(dep, sc.Now) {
				fsKey := "bp-dep/" + dep.Namespace + "/" + dep.Name
				liveFS[fsKey] = true
				if !probefw.Persisted(&c.buildPlaneFirstSeen, fsKey, sc.Now, wfCompBPNotReadyPodMinAge, sc.Log) {
					continue
				}
			}
			findings = append(findings, wfCompBPFinding{
				component:  component,
				reason:     wfCompBPReasonReadyShortfall,
				namespace:  dep.Namespace,
				apiVersion: "apps/v1",
				kind:       "Deployment",
				name:       dep.Name,
				uid:        dep.UID,
				detail:     fmt.Sprintf("build-plane %s Deployment %s/%s Ready shortfall (%d/%d ready)", component, dep.Namespace, dep.Name, dep.Status.ReadyReplicas, desired),
			})
		}
	}
	return bkDeps, nlDeps, findings
}

func wfCompUncoveredBPPods(pods []*corev1.Pod, deps []*appsv1.Deployment) []*corev1.Pod {
	if len(deps) == 0 {
		return pods
	}
	var uncovered []*corev1.Pod
	for _, p := range pods {
		covered := false
		for _, dep := range deps {
			if wfCompPodCoveredByDeployment(p, dep) {
				covered = true
				break
			}
		}
		if !covered {
			uncovered = append(uncovered, p)
		}
	}
	return uncovered
}

func wfCompPodCoveredByDeployment(p *corev1.Pod, dep *appsv1.Deployment) bool {
	if p.Namespace != dep.Namespace {
		return false
	}
	if owner := metav1.GetControllerOf(p); owner != nil {
		switch owner.Kind {
		case "Deployment":
			return owner.Name == dep.Name && (owner.UID == "" || dep.UID == "" || owner.UID == dep.UID)
		case "ReplicaSet":
			suffix, ok := strings.CutPrefix(owner.Name, dep.Name+"-")
			if !ok || suffix == "" || strings.ContainsRune(suffix, '-') {
				return false
			}
			if dep.Spec.Selector != nil {
				return wfCompSelectorMatches(dep.Spec.Selector, p.Labels)
			}
			return true
		default:
			return false
		}
	}
	return wfCompSelectorMatches(dep.Spec.Selector, p.Labels)
}

func wfCompSelectorMatches(sel *metav1.LabelSelector, podLabels map[string]string) bool {
	if sel == nil {
		return false
	}
	parsed, err := metav1.LabelSelectorAsSelector(sel)
	if err != nil || parsed.Empty() {
		return false
	}
	return parsed.Matches(labels.Set(podLabels))
}

func wfCompPodReadyShortfall(component string, pods []*corev1.Pod, now time.Time) (wfCompBPFinding, bool) {
	var notReadyCount int
	var sample *corev1.Pod
	for _, p := range pods {
		if p.Status.Phase == corev1.PodFailed || !wfCompIsPodReady(p) {
			if p.CreationTimestamp.IsZero() || now.Sub(p.CreationTimestamp.Time) >= wfCompBPNotReadyPodMinAge {
				notReadyCount++
				if sample == nil {
					sample = p
				}
			}
		}
	}
	if notReadyCount == 0 || sample == nil {
		return wfCompBPFinding{}, false
	}
	return wfCompBPFinding{
		component:  component,
		reason:     wfCompBPReasonReadyShortfall,
		namespace:  sample.Namespace,
		apiVersion: "v1",
		kind:       "Pod",
		name:       sample.Name,
		uid:        sample.UID,
		detail:     fmt.Sprintf("build-plane %s has %d/%d unready pod(s) (e.g. %s/%s)", component, notReadyCount, len(pods), sample.Namespace, sample.Name),
	}, true
}

func wfCompIsPodReady(p *corev1.Pod) bool {
	if p.Status.Phase != corev1.PodRunning {
		return false
	}
	for i := range p.Status.Conditions {
		if p.Status.Conditions[i].Type == corev1.PodReady {
			return p.Status.Conditions[i].Status == corev1.ConditionTrue
		}
	}
	return false
}

func wfCompBPPodStatus(p *corev1.Pod, now time.Time) (oom, crash bool) {
	inspect := func(statuses []corev1.ContainerStatus) {
		for i := range statuses {
			cs := &statuses[i]
			if cs.State.Terminated != nil && cs.State.Terminated.Reason == "OOMKilled" {
				oom = true
			}
			if cs.LastTerminationState.Terminated != nil && cs.LastTerminationState.Terminated.Reason == "OOMKilled" {
				fin := cs.LastTerminationState.Terminated.FinishedAt
				if fin.IsZero() || now.Sub(fin.Time) <= wfCompBPOOMRecencyWindow {
					oom = true
				}
			}
			if cs.State.Waiting != nil && cs.State.Waiting.Reason == "CrashLoopBackOff" {
				crash = true
			}
		}
	}
	inspect(p.Status.InitContainerStatuses)
	inspect(p.Status.ContainerStatuses)
	return oom, crash
}

func wfCompIsConcoursePod(p *corev1.Pod) bool {
	lower := strings.ToLower(p.Name)
	if strings.HasPrefix(lower, "concourse") {
		return true
	}
	for _, k := range []string{"app.kubernetes.io/name", "app"} {
		v := strings.ToLower(strings.TrimSpace(p.Labels[k]))
		if v == "concourse" || strings.HasPrefix(v, "concourse-") {
			return true
		}
	}
	return false
}

func wfCompIsBuildkitDeployment(dep *appsv1.Deployment) bool {
	if wfCompMatchesBuildkitNameOrLabels(dep.Name, dep.Labels) ||
		wfCompMatchesBuildkitNameOrLabels("", dep.Spec.Template.Labels) {
		return true
	}
	return wfCompHasBuildkitContainer(dep.Spec.Template.Spec.Containers)
}

func wfCompIsBuildkitPod(p *corev1.Pod) bool {
	if wfCompMatchesBuildkitNameOrLabels(p.Name, p.Labels) {
		return true
	}
	return wfCompHasBuildkitContainer(p.Spec.Containers)
}

func wfCompHasBuildkitContainer(containers []corev1.Container) bool {
	for i := range containers {
		if strings.EqualFold(containers[i].Name, "buildkitd") {
			return true
		}
	}
	return false
}

func wfCompMatchesBuildkitNameOrLabels(name string, labels map[string]string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if strings.HasPrefix(lower, "buildkitd") || strings.Contains(lower, "buildkitd") {
		return true
	}
	for _, k := range []string{"app.kubernetes.io/name", "app"} {
		v := strings.ToLower(strings.TrimSpace(labels[k]))
		if v == "buildkitd" || strings.HasPrefix(v, "buildkitd-") {
			return true
		}
	}
	return false
}

func wfCompIsNativeLinkDeployment(dep *appsv1.Deployment) bool {
	if wfCompMatchesNativeLinkNameOrLabels(dep.Name, dep.Labels) ||
		wfCompMatchesNativeLinkNameOrLabels("", dep.Spec.Template.Labels) {
		return true
	}
	return wfCompHasNativeLinkContainer(dep.Spec.Template.Spec.Containers)
}

func wfCompIsNativeLinkPod(p *corev1.Pod) bool {
	if wfCompMatchesNativeLinkNameOrLabels(p.Name, p.Labels) {
		return true
	}
	return wfCompHasNativeLinkContainer(p.Spec.Containers)
}

func wfCompHasNativeLinkContainer(containers []corev1.Container) bool {
	for i := range containers {
		if strings.HasPrefix(strings.ToLower(containers[i].Name), "nativelink") {
			return true
		}
	}
	return false
}

func wfCompMatchesNativeLinkNameOrLabels(name string, labels map[string]string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if strings.HasPrefix(lower, "nativelink") {
		return true
	}
	for _, k := range []string{"app.kubernetes.io/name", "app"} {
		v := strings.ToLower(strings.TrimSpace(labels[k]))
		if v == "nativelink" || strings.HasPrefix(v, "nativelink-") {
			return true
		}
	}
	return false
}

func wfCompBPDedupAndSort(in []wfCompBPFinding) []wfCompBPFinding {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]wfCompBPFinding, 0, len(in))
	for _, f := range in {
		k := f.component + "/" + f.reason
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b wfCompBPFinding) int {
		if x := cmp.Compare(a.component, b.component); x != 0 {
			return x
		}
		return cmp.Compare(a.reason, b.reason)
	})
	return out
}
