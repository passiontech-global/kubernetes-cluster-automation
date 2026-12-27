// rollout_regression_breaker.go — health check "rollout-regression-breaker"
// (P10): detects Deployments whose freshly created ReplicaSet (age <= 15m,
// replicas > 0, readyReplicas == 0) is failing immediately with CrashLoopBackOff
// (restarts >= 2), OOMKilled, CreateContainerConfigError, or manifest unknown on
// >=2 pods (or 100% if replicas == 1) while an older ReplicaSet still serves
// with readyReplicas >= 1.
//
// Observe-only is default-ON; pausing (spec.paused = true) is opt-in via
// NODE_AUTOMATION_ROLLOUT_REGRESSION_PAUSE_ENABLED=true or per-Deployment
// passiontech.dev/auto-pause-bad-rollout="true". Captures bounded pod forensics
// via heal.CapturePodForensics and escalates via heal.Escalate.
//
// Hard guardrails:
//   - NEVER deletes CrashLoop/failing pods (preserves kubelet exponential backoff).
//   - NEVER pauses kube-system, node-ops, CNI, or DBQuorumLabels workloads.
//   - Obeys heal.Gate + TargetBreaker + FluxPatchGate + dry-run.
//   - Auto-unpauses ONLY when a newer metadata.generation arrives with an
//     updated pod template.
package rollout

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	json "encoding/json/v2"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	// CheckNameRolloutRegressionBreaker is the registry check ID for P10.
	CheckNameRolloutRegressionBreaker = "rollout-regression-breaker"

	envRolloutRegressionPauseEnabled = "NODE_AUTOMATION_ROLLOUT_REGRESSION_PAUSE_ENABLED"

	rolloutRegressionMaxRSAge        = 15 * time.Minute
	rolloutRegressionMinCrashRestart = int32(2)
	rolloutRegressionHealCooldown    = 30 * time.Minute
	rolloutRegressionEventCooldown   = 30 * time.Minute
	rolloutRegressionEventMaxSweep   = 10
	rolloutRegressionEventReason     = "RolloutRegressionDetected"
)

var rolloutRegressionBreakerGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_rollout_regression_breaker",
	Help: "1 while a Deployment's fresh ReplicaSet (<=15m) is failing immediately with CrashLoopBackOff/OOMKilled/CreateContainerConfigError/manifest unknown while an older ReplicaSet remains ready.",
}, []string{"namespace", "name", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(rolloutRegressionBreakerGauge)
}

var rolloutRegressionProtectedCNINamespaces = map[string]bool{
	"calico-system":   true,
	"tigera-operator": true,
	"kube-flannel":    true,
	"flannel":         true,
	"weave":           true,
	"kube-ovn":        true,
}

var rolloutRegressionCNIAppValues = map[string]bool{
	"cilium":                  true,
	"cilium-operator":         true,
	"calico-node":             true,
	"calico-kube-controllers": true,
	"kube-flannel-ds":         true,
	"aws-node":                true,
	"canal":                   true,
}

type rolloutRegressionRS struct {
	rs       *appsv1.ReplicaSet
	revision int64
	revStr   string
	desired  int32
	ready    int32
	active   bool
}

type rolloutRegressionCheck struct {
	pauseEnabled   bool
	lastSameTplGen map[string]int64
}

// NewRolloutRegressionBreaker constructs the rollout-regression-breaker health
// check, resolving NODE_AUTOMATION_ROLLOUT_REGRESSION_PAUSE_ENABLED once at setup.
func NewRolloutRegressionBreaker(d *probefw.Deps) probefw.Check {
	c := &rolloutRegressionCheck{
		pauseEnabled:   envx.Gate(envRolloutRegressionPauseEnabled, false),
		lastSameTplGen: make(map[string]int64),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameRolloutRegressionBreaker,
		Gauge:         rolloutRegressionBreakerGauge,
		WhyPrefix:     "fresh rollout regressions detected: ",
		EventCooldown: rolloutRegressionEventCooldown,
		EventMaxSweep: rolloutRegressionEventMaxSweep,
		Run:           c.run,
	})
}

func (c *rolloutRegressionCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	deps := sc.Deps
	if deps.Policy != nil {
		ctx = heal.WithPolicy(ctx, deps.Policy)
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameRolloutRegressionBreaker)

	deployments, err := deps.AllDeployments(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			return sc.CarryFinish("deployments list forbidden (403)")
		}
		return probefw.Result{Infra: fmt.Errorf("list deployments: %w", err)}
	}
	replicaSets, err := deps.AllTypedReplicaSets(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			return sc.CarryFinish("replicasets list forbidden (403)")
		}
		return probefw.Result{Infra: fmt.Errorf("list replicasets: %w", err)}
	}
	pods, err := deps.AllPods(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			return sc.CarryFinish("pods list forbidden (403)")
		}
		return probefw.Result{Infra: fmt.Errorf("list pods: %w", err)}
	}

	rsByDep := indexReplicaSetsByDeployment(ctx, replicaSets)
	podsByRS := indexPodsByReplicaSet(pods)

	liveDeps := make(map[string]bool, len(deployments))
	for i := range deployments {
		dep := &deployments[i]
		if dep.DeletionTimestamp != nil {
			continue
		}
		targetKey := dep.Namespace + "/" + dep.Name
		liveDeps[targetKey] = true

		if dep.Spec.Paused {
			c.maybeAutoUnpause(ctx, sc, dep, targetKey)
			continue
		}
		if (dep.Spec.Replicas != nil && *dep.Spec.Replicas == 0) ||
			kube.IsIntentionallyDownscaled(kube.EffectiveAnnos(ctx, dep), dep.Spec.Replicas) {
			continue
		}

		finding, ok := detectFreshRolloutRegression(dep, rsByDep[dep.UID], podsByRS, sc.Now)
		if !ok {
			if kube.EffectiveAnno(ctx, dep, kube.AnnoRolloutRegressionPausedRev) == "" {
				deps.RecordTargetHealthy(ctx, CheckNameRolloutRegressionBreaker, targetKey)
			}
			continue
		}

		detail := fmt.Sprintf("%s(rev=%s,%d/%d_bad_pods,reason=%s)",
			targetKey, finding.newestRS.revStr, finding.badPods, finding.totalRSPods, finding.reason)
		sc.Emit(targetKey+"/"+finding.reason, []string{dep.Namespace, dep.Name, finding.reason}, detail)

		c.emitWarningEvent(ctx, sc, dep, finding)
		c.escalateRegression(ctx, sc, dep, finding)

		if c.shouldPauseDeployment(ctx, dep) {
			c.pauseDeployment(ctx, sc, dep, finding, targetKey)
		}
	}

	for k := range c.lastSameTplGen {
		if !liveDeps[k] {
			delete(c.lastSameTplGen, k)
		}
	}

	return sc.Finish()
}

type rolloutRegressionFinding struct {
	newestRS    rolloutRegressionRS
	olderReady  int32
	badPods     int
	totalRSPods int
	reason      string
	samplePod   *corev1.Pod
}

func indexReplicaSetsByDeployment(ctx context.Context, replicaSets []appsv1.ReplicaSet) map[types.UID][]rolloutRegressionRS {
	out := make(map[types.UID][]rolloutRegressionRS)
	for i := range replicaSets {
		rs := &replicaSets[i]
		ctrl := metav1.GetControllerOf(rs)
		if ctrl == nil || ctrl.Kind != "Deployment" {
			continue
		}
		var desired int32
		if rs.Spec.Replicas != nil {
			desired = *rs.Spec.Replicas
		}
		revStr := strings.TrimSpace(kube.EffectiveAnno(ctx, rs, "deployment.kubernetes.io/revision"))
		rev, _ := strconv.ParseInt(revStr, 10, 64)
		active := desired > 0 || rs.Status.Replicas > 0 || rs.Status.ReadyReplicas > 0
		out[ctrl.UID] = append(out[ctrl.UID], rolloutRegressionRS{
			rs:       rs,
			revision: rev,
			revStr:   revStr,
			desired:  desired,
			ready:    rs.Status.ReadyReplicas,
			active:   active,
		})
	}
	return out
}

func indexPodsByReplicaSet(pods []corev1.Pod) map[types.UID][]*corev1.Pod {
	out := make(map[types.UID][]*corev1.Pod)
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil {
			continue
		}
		ctrl := metav1.GetControllerOf(p)
		if ctrl == nil || ctrl.Kind != "ReplicaSet" {
			continue
		}
		out[ctrl.UID] = append(out[ctrl.UID], p)
	}
	return out
}

func detectFreshRolloutRegression(
	_ *appsv1.Deployment,
	rsList []rolloutRegressionRS,
	podsByRS map[types.UID][]*corev1.Pod,
	now time.Time,
) (rolloutRegressionFinding, bool) {
	var active []rolloutRegressionRS
	for _, r := range rsList {
		if r.active {
			active = append(active, r)
		}
	}
	if len(active) < 2 {
		return rolloutRegressionFinding{}, false
	}

	// Pick newest active ReplicaSet by revision (fallback CreationTimestamp).
	slices.SortFunc(active, func(a, b rolloutRegressionRS) int {
		if a.revision != b.revision {
			if a.revision > b.revision {
				return -1
			}
			return 1
		}
		if !a.rs.CreationTimestamp.Equal(&b.rs.CreationTimestamp) {
			if a.rs.CreationTimestamp.After(b.rs.CreationTimestamp.Time) {
				return -1
			}
			return 1
		}
		return strings.Compare(a.rs.Name, b.rs.Name)
	})

	newest := active[0]
	if newest.desired <= 0 || newest.ready != 0 {
		return rolloutRegressionFinding{}, false
	}
	if newest.rs.CreationTimestamp.IsZero() {
		return rolloutRegressionFinding{}, false
	}
	age := now.Sub(newest.rs.CreationTimestamp.Time)
	if age < -time.Minute || age > rolloutRegressionMaxRSAge {
		return rolloutRegressionFinding{}, false
	}

	var olderReady int32
	for _, r := range active[1:] {
		if r.ready >= 1 {
			olderReady += r.ready
		}
	}
	if olderReady < 1 {
		return rolloutRegressionFinding{}, false
	}

	rsPods := podsByRS[newest.rs.UID]
	if len(rsPods) == 0 {
		return rolloutRegressionFinding{}, false
	}
	// Deterministic pod ordering for sample capture and reporting.
	slices.SortFunc(rsPods, func(a, b *corev1.Pod) int {
		return strings.Compare(a.Name, b.Name)
	})

	reasonCounts := map[string]int{}
	badCount := 0
	var samplePod *corev1.Pod
	for _, p := range rsPods {
		if reason, ok := classifyBadRolloutPod(p); ok {
			badCount++
			reasonCounts[reason]++
			if samplePod == nil {
				samplePod = p
			}
		}
	}
	if badCount == 0 {
		return rolloutRegressionFinding{}, false
	}
	// Require >=2 failing pods, or 100% failing when replicas == 1.
	if newest.desired == 1 {
		if badCount != len(rsPods) {
			return rolloutRegressionFinding{}, false
		}
	} else if badCount < 2 {
		return rolloutRegressionFinding{}, false
	}

	primaryReason := dominantRegressionReason(reasonCounts)
	if newest.revStr == "" {
		newest.revStr = strconv.FormatInt(newest.revision, 10)
	}
	return rolloutRegressionFinding{
		newestRS:    newest,
		olderReady:  olderReady,
		badPods:     badCount,
		totalRSPods: len(rsPods),
		reason:      primaryReason,
		samplePod:   samplePod,
	}, true
}

func classifyBadRolloutPod(pod *corev1.Pod) (string, bool) {
	for _, cs := range pod.Status.InitContainerStatuses {
		if r, ok := classifyContainerRegression(cs); ok {
			return r, true
		}
	}
	for _, cs := range pod.Status.ContainerStatuses {
		if r, ok := classifyContainerRegression(cs); ok {
			return r, true
		}
	}
	return "", false
}

func classifyContainerRegression(cs corev1.ContainerStatus) (string, bool) {
	if cs.State.Waiting != nil {
		w := cs.State.Waiting
		switch w.Reason {
		case "CrashLoopBackOff":
			if cs.RestartCount >= rolloutRegressionMinCrashRestart {
				return "crash_loop", true
			}
		case "CreateContainerConfigError":
			return "config_error", true
		case "ErrImagePull", "ImagePullBackOff":
			if strings.Contains(strings.ToLower(w.Message), "manifest unknown") {
				return "manifest_unknown", true
			}
		}
	}
	if cs.State.Terminated != nil && cs.State.Terminated.Reason == "OOMKilled" {
		return "oom_killed", true
	}
	if cs.LastTerminationState.Terminated != nil && cs.LastTerminationState.Terminated.Reason == "OOMKilled" {
		return "oom_killed", true
	}
	return "", false
}

func dominantRegressionReason(counts map[string]int) string {
	bestReason := ""
	bestCount := -1
	for _, r := range slices.Sorted(maps.Keys(counts)) {
		if counts[r] > bestCount {
			bestCount = counts[r]
			bestReason = r
		}
	}
	return bestReason
}

func (c *rolloutRegressionCheck) emitWarningEvent(
	ctx context.Context,
	sc *probefw.SweepContext,
	dep *appsv1.Deployment,
	f rolloutRegressionFinding,
) {
	if sc.Events == nil || sc.Events.Capped() {
		return
	}
	note := fmt.Sprintf("Fresh ReplicaSet %s (rev=%s) hit %s across %d/%d pods while older ReplicaSet still has %d ready replicas",
		f.newestRS.rs.Name, f.newestRS.revStr, f.reason, f.badPods, f.totalRSPods, f.olderReady)
	sc.Events.Emit(ctx, "rollout-regression/"+dep.Namespace+"/"+dep.Name+"/"+f.newestRS.revStr, k8sevents.WarningEvent{
		Namespace: dep.Namespace,
		Regarding: corev1.ObjectReference{
			APIVersion: "apps/v1",
			Kind:       "Deployment",
			Namespace:  dep.Namespace,
			Name:       dep.Name,
			UID:        dep.UID,
		},
		Reason:            rolloutRegressionEventReason,
		Note:              note,
		ReportingInstance: sc.Check.CheckName(),
	})
}

func (c *rolloutRegressionCheck) escalateRegression(
	ctx context.Context,
	sc *probefw.SweepContext,
	dep *appsv1.Deployment,
	f rolloutRegressionFinding,
) {
	pol := heal.ResolvePolicy(ctx, sc.Deps.Policy)
	var fb *httpx.ForensicBundle
	if pol.EscalationEnabled() && f.samplePod != nil {
		fb = heal.CapturePodForensics(ctx, sc.Deps.CS, f.samplePod, sc.Now)
	}
	pol.Escalate(ctx, heal.EscalationEvent{
		SourceModule:      CheckNameRolloutRegressionBreaker,
		Severity:          "critical",
		GuardrailReason:   "fresh_rollout_regression_" + f.reason,
		TargetKind:        "Deployment",
		TargetNamespace:   dep.Namespace,
		TargetName:        dep.Name,
		EvidenceSummary:   fmt.Sprintf("Deployment %s/%s fresh RS %s (rev=%s) failed immediately (%s, %d/%d pods bad) while older RS holds %d ready replicas", dep.Namespace, dep.Name, f.newestRS.rs.Name, f.newestRS.revStr, f.reason, f.badPods, f.totalRSPods, f.olderReady),
		ManualRunbookHint: fmt.Sprintf("Inspect Deployment %s/%s and ReplicaSet %s pod logs/events; roll back or push a fixed pod template to clear pause", dep.Namespace, dep.Name, f.newestRS.rs.Name),
		Forensics:         fb,
	})
}

func (c *rolloutRegressionCheck) shouldPauseDeployment(ctx context.Context, dep *appsv1.Deployment) bool {
	if isProtectedRolloutWorkload(dep) {
		return false
	}
	optIn := strings.TrimSpace(kube.EffectiveAnno(ctx, dep, kube.AnnoAutoPauseBadRollout))
	if strings.EqualFold(optIn, "false") {
		return false
	}
	if strings.EqualFold(optIn, "true") {
		return true
	}
	return c.pauseEnabled
}

func isProtectedRolloutWorkload(dep *appsv1.Deployment) bool {
	if dep == nil {
		return true
	}
	if probefw.IsProtectedSystemNamespace(dep.Namespace) ||
		probefw.IsCoreSystemNamespace(dep.Namespace) ||
		probefw.IsK0smotronHostedCPNamespace(dep.Namespace) ||
		rolloutRegressionProtectedCNINamespaces[dep.Namespace] {
		return true
	}
	for _, lbls := range []map[string]string{dep.Labels, dep.Spec.Template.Labels} {
		if kube.HasDBQuorumLabel(lbls) || probefw.IsDBQuorumWorkload(lbls) {
			return true
		}
		if rolloutRegressionCNIAppValues[strings.ToLower(lbls["k8s-app"])] {
			return true
		}
		if strings.EqualFold(lbls["app.kubernetes.io/part-of"], "cilium") {
			return true
		}
	}
	return false
}

func (c *rolloutRegressionCheck) pauseDeployment(
	ctx context.Context,
	sc *probefw.SweepContext,
	dep *appsv1.Deployment,
	f rolloutRegressionFinding,
	targetKey string,
) {
	deps := sc.Deps
	healKey := probefw.SelfHealKey(CheckNameRolloutRegressionBreaker, targetKey)
	proceed, unverifiable := deps.HealAllowed(ctx, sc.Log, heal.GateOpts{
		Heals:    &deps.Heals,
		Key:      healKey,
		Cooldown: rolloutRegressionHealCooldown,
		Now:      sc.Now,
	})
	if unverifiable {
		deps.IncError(ctx)
		return
	}
	if !proceed {
		return
	}
	if allowed, reason := deps.TryAcquireTarget(ctx, CheckNameRolloutRegressionBreaker, targetKey, sc.Now); !allowed {
		deps.RefundGrant(ctx, sc.Now)
		sc.Log.Info("DEFER: rollout regression pause target circuit open",
			"deployment", targetKey, "reason", reason)
		return
	}

	tplHash := rolloutTemplateHash(&dep.Spec.Template)
	patchDoc := map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]any{
				kube.AnnoRolloutRegressionPausedRev: f.newestRS.revStr,
				kube.AnnoRolloutRegressionPausedGen: strconv.FormatInt(dep.Generation, 10),
				kube.AnnoRolloutRegressionPausedTpl: tplHash,
			},
		},
		"spec": map[string]any{
			"paused": true,
		},
	}
	payload, err := json.Marshal(patchDoc)
	if err != nil {
		deps.RefundGrant(ctx, sc.Now)
		deps.RefundTarget(ctx, CheckNameRolloutRegressionBreaker, targetKey, sc.Now)
		deps.IncError(ctx)
		return
	}

	patched, attempted, perr := deps.PatchWorkloadAndStamp(ctx, sc.Log, probefw.WorkloadPatchOpts{
		Kind:            "Deployment",
		Namespace:       dep.Namespace,
		Name:            dep.Name,
		Obj:             dep,
		Action:          "pause-bad-rollout",
		PatchType:       types.MergePatchType,
		Payload:         payload,
		Now:             sc.Now,
		FluxGateKey:     targetKey,
		WorkloadKey:     dep.Namespace + "/Deployment/" + dep.Name,
		BudgetGranted:   true,
		Heals:           &deps.Heals,
		HealKey:         healKey,
		RecordAnnoPatch: true,
	})
	if perr != nil {
		deps.RefundTarget(ctx, CheckNameRolloutRegressionBreaker, targetKey, sc.Now)
		if attempted {
			deps.IncError(ctx)
		}
		sc.Log.Error(perr, "rollout regression pause patch failed", "deployment", targetKey)
		return
	}
	if !patched {
		deps.RefundTarget(ctx, CheckNameRolloutRegressionBreaker, targetKey, sc.Now)
		return
	}
	c.lastSameTplGen[targetKey] = dep.Generation
	sc.Log.Info("ACTION: paused Deployment after fresh rollout regression",
		"deployment", targetKey, "revision", f.newestRS.revStr, "reason", f.reason)
}

func (c *rolloutRegressionCheck) maybeAutoUnpause(
	ctx context.Context,
	sc *probefw.SweepContext,
	dep *appsv1.Deployment,
	targetKey string,
) {
	if isProtectedRolloutWorkload(dep) {
		return
	}
	pausedRev := strings.TrimSpace(kube.EffectiveAnno(ctx, dep, kube.AnnoRolloutRegressionPausedRev))
	if pausedRev == "" {
		return
	}
	pausedGenStr := strings.TrimSpace(kube.EffectiveAnno(ctx, dep, kube.AnnoRolloutRegressionPausedGen))
	pausedTpl := strings.TrimSpace(kube.EffectiveAnno(ctx, dep, kube.AnnoRolloutRegressionPausedTpl))
	pausedGen, err := strconv.ParseInt(pausedGenStr, 10, 64)
	if err != nil || pausedTpl == "" {
		return
	}
	curTpl := rolloutTemplateHash(&dep.Spec.Template)
	if curTpl == pausedTpl {
		if dep.Generation > c.lastSameTplGen[targetKey] {
			c.lastSameTplGen[targetKey] = dep.Generation
		}
		return
	}
	minGen := max(pausedGen, c.lastSameTplGen[targetKey])
	if dep.Generation <= minGen {
		return
	}

	deps := sc.Deps
	healKey := probefw.SelfHealKey(CheckNameRolloutRegressionBreaker, "unpause/"+targetKey)
	proceed, unverifiable := deps.HealAllowed(ctx, sc.Log, heal.GateOpts{
		Heals: &deps.Heals,
		Key:   healKey,
		Now:   sc.Now,
	})
	if unverifiable {
		deps.IncError(ctx)
		return
	}
	if !proceed {
		return
	}

	patchDoc := map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]any{
				kube.AnnoRolloutRegressionPausedRev: nil,
				kube.AnnoRolloutRegressionPausedGen: nil,
				kube.AnnoRolloutRegressionPausedTpl: nil,
			},
		},
		"spec": map[string]any{
			"paused": false,
		},
	}
	payload, merr := json.Marshal(patchDoc)
	if merr != nil {
		deps.RefundGrant(ctx, sc.Now)
		deps.IncError(ctx)
		return
	}

	patched, attempted, perr := deps.PatchWorkloadAndStamp(ctx, sc.Log, probefw.WorkloadPatchOpts{
		Kind:            "Deployment",
		Namespace:       dep.Namespace,
		Name:            dep.Name,
		Obj:             dep,
		Action:          "unpause-updated-rollout",
		PatchType:       types.MergePatchType,
		Payload:         payload,
		Now:             sc.Now,
		FluxGateKey:     targetKey,
		WorkloadKey:     dep.Namespace + "/Deployment/" + dep.Name,
		BudgetGranted:   true,
		RecordAnnoPatch: true,
	})
	if perr != nil {
		if attempted {
			deps.IncError(ctx)
		}
		sc.Log.Error(perr, "rollout regression auto-unpause failed", "deployment", targetKey)
		return
	}
	if patched {
		delete(c.lastSameTplGen, targetKey)
		deps.RecordTargetHealthy(ctx, CheckNameRolloutRegressionBreaker, targetKey)
		sc.Log.Info("ACTION: auto-unpaused Deployment after updated pod template arrived",
			"deployment", targetKey, "previousPausedRev", pausedRev, "generation", dep.Generation)
	}
}

func rolloutTemplateHash(tpl *corev1.PodTemplateSpec) string {
	b, err := json.Marshal(tpl, json.Deterministic(true))
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:12])
}
