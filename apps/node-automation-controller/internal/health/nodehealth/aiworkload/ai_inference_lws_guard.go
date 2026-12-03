// ai_inference_lws_guard.go — health check "ai-inference-lws-guard"
// (Wave 13B.3): strictly presence-gated guard for AI inference serving
// workloads: LeaderWorkerSet (leaderworkerset.x-k8s.io/v1) and KServe
// InferenceService (serving.kserve.io/v1beta1).
//
// When neither CRD/CR exists, returns Pass=true immediately with zero AllPods
// and zero PromQL queries. When present:
//   - LeaderWorkerSet: groups member pods by leaderworkerset.sigs.k8s.io/name
//     and leaderworkerset.sigs.k8s.io/group-index to detect inference blackholes
//     (leader Ready=True while >=1 worker in the same group is NotReady/Failed/
//     Terminating >=5m), Progressing=False/Available=False >=10m, and optional
//     vLLM generation stalls (vllm:num_requests_waiting > 5 while
//     rate(vllm:generation_tokens_total[5m]) == 0).
//   - InferenceService: detects Ready=False sustained >=10m.
//
// Emits node_automation_ai_inference_degraded{kind,namespace,name,reason} and
// cooldown-deduped Warning Events (AIInferenceDegraded).
//
// Default-on remediation (NODE_AUTOMATION_AI_INFERENCE_LWS_HEAL_ENABLED, default
// true; opt-out with "false"): bounded-evicts 1 degraded LWS group leader pod via
// heal.EvictPodNotFound ONLY when >=1 other healthy LWS group replica exists,
// non-system namespace, HealAllowed, TargetBreaker, dry-run, and self-heal.
//
// SYMBOL HYGIENE: every package-private symbol uses the aiInf* prefix.
package aiworkload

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
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameAIInferenceLWSGuard is the registry check name for 13B.3.
	CheckNameAIInferenceLWSGuard = "ai-inference-lws-guard"

	aiInfHealEnv       = "NODE_AUTOMATION_AI_INFERENCE_LWS_HEAL_ENABLED"
	aiInfWorkerMinAge  = 5 * time.Minute
	aiInfCondMinAge    = 10 * time.Minute
	aiInfEventCooldown = 30 * time.Minute
	aiInfHealCooldown  = 30 * time.Minute
	aiInfEventReason   = "AIInferenceDegraded"

	aiInfReasonLeaderWorkerDead = "leader_ready_worker_dead"
	aiInfReasonLWSUnavailable   = "lws_unavailable"
	aiInfReasonLWSNotProgress   = "lws_not_progressing"
	aiInfReasonVLLMStalled      = "vllm_generation_stalled"
	aiInfReasonISVCNotReady     = "inferenceservice_not_ready"

	aiInfLabelLWSName    = "leaderworkerset.sigs.k8s.io/name"
	aiInfLabelGroupIndex = "leaderworkerset.sigs.k8s.io/group-index"
	aiInfLabelWorkIndex  = "leaderworkerset.sigs.k8s.io/worker-index"
)

var (
	aiInfGVRLWS = schema.GroupVersionResource{
		Group: "leaderworkerset.x-k8s.io", Version: "v1", Resource: "leaderworkersets",
	}
	aiInfGVRISVC = schema.GroupVersionResource{
		Group: "serving.kserve.io", Version: "v1beta1", Resource: "inferenceservices",
	}

	aiInfPromQueries = []probefw.PromSweepQuery{
		{
			Name:     "vllm_waiting",
			Query:    `vllm:num_requests_waiting > 5`,
			Optional: true,
		},
		{
			Name:     "vllm_gen_rate",
			Query:    `rate(vllm:generation_tokens_total[5m]) == 0`,
			Optional: true,
		},
	}

	aiInfDegradedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_ai_inference_degraded",
		Help: "1 while a LeaderWorkerSet or KServe InferenceService is degraded (leader_ready_worker_dead, lws_unavailable, lws_not_progressing, vllm_generation_stalled, inferenceservice_not_ready).",
	}, []string{"kind", "namespace", "name", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(aiInfDegradedGauge)
}

type aiInfGuardCheck struct {
	*probefw.Deps

	healEnabled   bool
	firstSeen     state.FirstSeenLedger
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
}

// NewAIInferenceLWSGuardCheck constructs the ai-inference-lws-guard check.
func NewAIInferenceLWSGuardCheck(d *probefw.Deps) probefw.Check {
	return &aiInfGuardCheck{
		Deps:        d,
		healEnabled: envx.Gate(aiInfHealEnv, true),
	}
}

type aiInfFinding struct {
	apiVersion string
	kind       string
	ns         string
	name       string
	uid        types.UID
	reason     string
	detail     string
}

type aiInfHealCandidate struct {
	lwsKey    string
	leaderPod *corev1.Pod
}

func (c *aiInfGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, aiInfEventCooldown)

	if r := c.RequireDyn("ai inference lws guard"); r != nil {
		return *r
	}

	var rep probefw.SweepReport
	lwsItems, lwsOK := c.listCRs(ctx, log, aiInfGVRLWS, "LeaderWorkerSet", &rep)
	isvcItems, isvcOK := c.listCRs(ctx, log, aiInfGVRISVC, "InferenceService", &rep)

	// Strictly presence-gated: if neither CRD/CR exists, return Pass=true with
	// zero AllPods and zero PromQL queries.
	if len(lwsItems) == 0 && len(isvcItems) == 0 {
		c.firstSeen.Prune(func(k string) bool {
			if !lwsOK && (strings.HasPrefix(k, "lws/") || strings.HasPrefix(k, "lws-worker/")) {
				return true
			}
			if !isvcOK && strings.HasPrefix(k, "isvc/") {
				return true
			}
			return false
		})
		return rep.Result(&c.emitted, aiInfDegradedGauge.DeleteLabelValues,
			"ai inference degraded: ", ", ")
	}

	liveFirstSeen := map[string]bool{}
	var findings []aiInfFinding
	var healCandidates []aiInfHealCandidate

	if len(lwsItems) > 0 {
		pods, podErr := c.AllPods(ctx)
		if podErr != nil {
			if apierrors.IsForbidden(podErr) {
				log.V(1).Info("Pod list skipped (403) in ai-inference-lws-guard", "error", podErr)
			} else {
				rep.InfraErr(fmt.Errorf("list pods: %w", podErr))
			}
			rep.CarryLedgerWhere(&c.emitted, "pod list error", func(_ string, lv []string) bool {
				return len(lv) >= 4 && lv[0] == "LeaderWorkerSet" && lv[3] == aiInfReasonLeaderWorkerDead
			})
		} else {
			f, h := c.evaluateLWS(log, now, lwsItems, pods, liveFirstSeen)
			findings = append(findings, f...)
			healCandidates = append(healCandidates, h...)
		}
		findings = append(findings, c.evaluateLWSConditions(log, now, lwsItems, liveFirstSeen)...)
		findings = append(findings, c.evaluateVLLMProm(ctx, lwsItems, isvcItems, pods)...)
	} else if len(isvcItems) > 0 {
		findings = append(findings, c.evaluateVLLMProm(ctx, nil, isvcItems, nil)...)
	}

	if len(isvcItems) > 0 {
		findings = append(findings, c.evaluateISVCs(log, now, isvcItems, liveFirstSeen)...)
	}

	c.firstSeen.Prune(func(k string) bool {
		if liveFirstSeen[k] {
			return true
		}
		if !lwsOK && (strings.HasPrefix(k, "lws/") || strings.HasPrefix(k, "lws-worker/")) {
			return true
		}
		if !isvcOK && strings.HasPrefix(k, "isvc/") {
			return true
		}
		return false
	})

	deduped := aiInfDedupAndSort(findings)
	for _, f := range deduped {
		tk := f.kind + "/" + f.ns + "/" + f.name + "/" + f.reason
		rep.Emit(aiInfDegradedGauge, tk, []string{f.kind, f.ns, f.name, f.reason}, f.detail)
		c.emitWarning(ctx, log, now, f)
	}

	if c.healEnabled && len(healCandidates) > 0 {
		c.evictOneDegradedLeader(ctx, log, now, healCandidates)
	}

	return rep.Result(&c.emitted, aiInfDegradedGauge.DeleteLabelValues,
		"ai inference degraded: ", ", ")
}

func (c *aiInfGuardCheck) listCRs(
	ctx context.Context,
	log logr.Logger,
	gvr schema.GroupVersionResource,
	kind string,
	rep *probefw.SweepReport,
) ([]unstructured.Unstructured, bool) {
	items, err := c.SafeAllUnstructured(ctx, gvr)
	switch {
	case err == nil:
		out := make([]unstructured.Unstructured, 0, len(items))
		for i := range items {
			if items[i].GetDeletionTimestamp() == nil {
				out = append(out, items[i])
			}
		}
		return out, true
	case kube.IsCRDAbsent(err):
		return nil, true
	case apierrors.IsForbidden(err):
		log.V(1).Info("AI inference CR list skipped (403)", "kind", kind, "error", err)
		rep.CarryLedgerWhere(&c.emitted, kind+" list forbidden (403)", func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == kind
		})
		return nil, false
	default:
		rep.InfraErr(fmt.Errorf("list %s: %w", gvr.Resource, err))
		rep.CarryLedgerWhere(&c.emitted, kind+" list error", func(_ string, lv []string) bool {
			return len(lv) > 0 && lv[0] == kind
		})
		return nil, false
	}
}

func (c *aiInfGuardCheck) evaluateLWSConditions(
	log logr.Logger,
	now time.Time,
	lwsItems []unstructured.Unstructured,
	liveFirstSeen map[string]bool,
) []aiInfFinding {
	var out []aiInfFinding
	for i := range lwsItems {
		lws := &lwsItems[i]
		if repCount, found := k8smeta.NestedInt64(lws.Object, "spec", "replicas"); found && repCount == 0 {
			continue
		}
		ns, name := lws.GetNamespace(), lws.GetName()
		for _, spec := range []struct {
			condType string
			reason   string
		}{
			{"Available", aiInfReasonLWSUnavailable},
			{"Progressing", aiInfReasonLWSNotProgress},
		} {
			cond, ok := aiInfFindCond(lws, spec.condType)
			if !ok || !strings.EqualFold(cond.Status, "False") {
				continue
			}
			since := cond.LastTransitionTime
			if since.IsZero() {
				since = lws.GetCreationTimestamp().Time
			}
			fsKey := "lws/" + ns + "/" + name + "/" + spec.condType
			if !probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, aiInfCondMinAge, liveFirstSeen, log) {
				continue
			}
			out = append(out, aiInfFinding{
				apiVersion: aiInfGVRLWS.GroupVersion().String(),
				kind:       "LeaderWorkerSet",
				ns:         ns,
				name:       name,
				uid:        lws.GetUID(),
				reason:     spec.reason,
				detail:     fmt.Sprintf("LeaderWorkerSet %s/%s %s=False >=%s (%s)", ns, name, spec.condType, aiInfCondMinAge, cond.Message),
			})
		}
	}
	return out
}

func (c *aiInfGuardCheck) evaluateLWS(
	log logr.Logger,
	now time.Time,
	lwsItems []unstructured.Unstructured,
	pods []corev1.Pod,
	liveFirstSeen map[string]bool,
) ([]aiInfFinding, []aiInfHealCandidate) {
	lwsMap := make(map[string]*unstructured.Unstructured, len(lwsItems))
	for i := range lwsItems {
		lws := &lwsItems[i]
		lwsMap[lws.GetNamespace()+"/"+lws.GetName()] = lws
	}

	type lwsGroup struct {
		leader  *corev1.Pod
		workers []*corev1.Pod
	}
	// lwsKey -> groupIdx -> *lwsGroup
	groupsByLWS := map[string]map[string]*lwsGroup{}
	for i := range pods {
		p := &pods[i]
		lwsName := p.Labels[aiInfLabelLWSName]
		groupIdx := p.Labels[aiInfLabelGroupIndex]
		if lwsName == "" || groupIdx == "" {
			continue
		}
		lwsKey := p.Namespace + "/" + lwsName
		if lwsMap[lwsKey] == nil {
			continue
		}
		if groupsByLWS[lwsKey] == nil {
			groupsByLWS[lwsKey] = map[string]*lwsGroup{}
		}
		grp := groupsByLWS[lwsKey][groupIdx]
		if grp == nil {
			grp = &lwsGroup{}
			groupsByLWS[lwsKey][groupIdx] = grp
		}
		if aiInfIsLeaderPod(p, lwsName, groupIdx) {
			grp.leader = p
		} else {
			grp.workers = append(grp.workers, p)
		}
	}

	var findings []aiInfFinding
	var healCandidates []aiInfHealCandidate

	for lwsKey, groups := range groupsByLWS {
		lws := lwsMap[lwsKey]
		ns, name := lws.GetNamespace(), lws.GetName()
		healthyGroups := 0
		var degradedLeaders []*corev1.Pod
		deadWorkers := 0

		for groupIdx, grp := range groups {
			if grp.leader == nil || !probefw.PodRunningReady(grp.leader) {
				continue
			}
			groupHealthy := true
			groupHasDeadWorker := false
			for _, w := range grp.workers {
				if w.DeletionTimestamp == nil && w.Status.Phase == corev1.PodSucceeded {
					continue
				}
				if probefw.PodRunningReady(w) {
					continue
				}
				groupHealthy = false
				since := aiInfPodUnhealthySince(w)
				fsKey := "lws-worker/" + ns + "/" + name + "/" + groupIdx + "/" + w.Name
				if probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, aiInfWorkerMinAge, liveFirstSeen, log) {
					groupHasDeadWorker = true
					deadWorkers++
				}
			}
			if groupHealthy {
				healthyGroups++
			} else if groupHasDeadWorker {
				degradedLeaders = append(degradedLeaders, grp.leader)
			}
		}

		if deadWorkers > 0 {
			findings = append(findings, aiInfFinding{
				apiVersion: aiInfGVRLWS.GroupVersion().String(),
				kind:       "LeaderWorkerSet",
				ns:         ns,
				name:       name,
				uid:        lws.GetUID(),
				reason:     aiInfReasonLeaderWorkerDead,
				detail: fmt.Sprintf("LeaderWorkerSet %s/%s leader Ready=True with %d dead/unready worker(s) >=%s (healthyGroups=%d)",
					ns, name, deadWorkers, aiInfWorkerMinAge, healthyGroups),
			})
			if healthyGroups >= 1 {
				for _, lp := range degradedLeaders {
					healCandidates = append(healCandidates, aiInfHealCandidate{
						lwsKey:    lwsKey,
						leaderPod: lp,
					})
				}
			}
		} else {
			heal.RecordTargetHealthy(CheckNameAIInferenceLWSGuard, lwsKey)
		}
	}
	return findings, healCandidates
}

func aiInfIsLeaderPod(p *corev1.Pod, lwsName, groupIdx string) bool {
	if wi, ok := p.Labels[aiInfLabelWorkIndex]; ok {
		return wi == "0"
	}
	return p.Name == lwsName+"-"+groupIdx
}

func aiInfPodUnhealthySince(p *corev1.Pod) time.Time {
	if p.DeletionTimestamp != nil {
		return p.DeletionTimestamp.Time
	}
	if p.Status.Phase == corev1.PodFailed {
		for _, cs := range p.Status.ContainerStatuses {
			if cs.State.Terminated != nil && !cs.State.Terminated.FinishedAt.IsZero() {
				return cs.State.Terminated.FinishedAt.Time
			}
		}
	}
	if t, ok := probefw.PodUnreadySince(p); ok && !t.IsZero() {
		return t
	}
	return p.CreationTimestamp.Time
}

func (c *aiInfGuardCheck) evaluateVLLMProm(
	ctx context.Context,
	lwsItems []unstructured.Unstructured,
	isvcItems []unstructured.Unstructured,
	pods []corev1.Pod,
) []aiInfFinding {
	promRes := probefw.PromSweep(ctx, c.Deps, probefw.PromSweepOpts{
		Queries: aiInfPromQueries,
	})
	if promRes.Skipped() {
		return nil
	}
	waitRes, okW := promRes.ByName("vllm_waiting")
	genRes, okG := promRes.ByName("vllm_gen_rate")
	if !okW || !okG || waitRes.Err != nil || genRes.Err != nil || len(waitRes.Samples) == 0 || len(genRes.Samples) == 0 {
		return nil
	}

	stalledGen := map[string]bool{}
	for _, s := range genRes.Samples {
		k := cmp.Or(s.Label("namespace"), "default") + "/" + cmp.Or(s.Label("pod"), s.Label("model_name"), s.Label("job"))
		stalledGen[k] = true
	}

	podLWS := map[string]string{}
	for i := range pods {
		if n := pods[i].Labels[aiInfLabelLWSName]; n != "" {
			podLWS[pods[i].Namespace+"/"+pods[i].Name] = n
		}
	}

	var out []aiInfFinding
	for _, s := range waitRes.Samples {
		ns := cmp.Or(s.Label("namespace"), "default")
		podName := s.Label("pod")
		id := cmp.Or(podName, s.Label("model_name"), s.Label("job"))
		if !stalledGen[ns+"/"+id] {
			continue
		}
		kind := "LeaderWorkerSet"
		name := id
		if lwsName := podLWS[ns+"/"+podName]; lwsName != "" {
			name = lwsName
		} else if len(lwsItems) == 0 && len(isvcItems) > 0 {
			kind = "InferenceService"
			name = cmp.Or(s.Label("service"), isvcItems[0].GetName())
		}
		out = append(out, aiInfFinding{
			kind:   kind,
			ns:     ns,
			name:   name,
			reason: aiInfReasonVLLMStalled,
			detail: fmt.Sprintf("%s %s/%s vLLM generation stalled (requests_waiting=%.0f, generation_tokens_rate=0)", kind, ns, name, s.Value),
		})
	}
	return out
}

func (c *aiInfGuardCheck) evaluateISVCs(
	log logr.Logger,
	now time.Time,
	isvcItems []unstructured.Unstructured,
	liveFirstSeen map[string]bool,
) []aiInfFinding {
	var out []aiInfFinding
	for i := range isvcItems {
		isvc := &isvcItems[i]
		ns, name := isvc.GetNamespace(), isvc.GetName()
		cond, ok := aiInfFindCond(isvc, "Ready")
		if !ok || !strings.EqualFold(cond.Status, "False") {
			continue
		}
		since := cond.LastTransitionTime
		if since.IsZero() {
			since = isvc.GetCreationTimestamp().Time
		}
		fsKey := "isvc/" + ns + "/" + name
		if !probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, aiInfCondMinAge, liveFirstSeen, log) {
			continue
		}
		out = append(out, aiInfFinding{
			apiVersion: aiInfGVRISVC.GroupVersion().String(),
			kind:       "InferenceService",
			ns:         ns,
			name:       name,
			uid:        isvc.GetUID(),
			reason:     aiInfReasonISVCNotReady,
			detail:     fmt.Sprintf("InferenceService %s/%s Ready=False >=%s (%s)", ns, name, aiInfCondMinAge, cond.Message),
		})
	}
	return out
}

func aiInfFindCond(u *unstructured.Unstructured, condType string) (k8smeta.Condition, bool) {
	for _, cond := range k8smeta.Conditions(u.Object, "status", "conditions") {
		if cond.Type == condType {
			return cond, true
		}
	}
	return k8smeta.Condition{}, false
}

func aiInfDedupAndSort(findings []aiInfFinding) []aiInfFinding {
	seen := map[string]bool{}
	out := make([]aiInfFinding, 0, len(findings))
	for _, f := range findings {
		k := f.kind + "/" + f.ns + "/" + f.name + "/" + f.reason
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b aiInfFinding) int {
		if x := cmp.Compare(a.kind, b.kind); x != 0 {
			return x
		}
		if x := cmp.Compare(a.ns, b.ns); x != 0 {
			return x
		}
		if x := cmp.Compare(a.name, b.name); x != 0 {
			return x
		}
		return cmp.Compare(a.reason, b.reason)
	})
	return out
}

func (c *aiInfGuardCheck) emitWarning(ctx context.Context, log logr.Logger, now time.Time, f aiInfFinding) {
	cdKey := "aiinf." + f.kind + "." + f.ns + "." + f.name + "." + f.reason
	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, aiInfEventCooldown, now, k8sevents.WarningEvent{
		Namespace: f.ns,
		Regarding: corev1.ObjectReference{
			APIVersion: f.apiVersion,
			Kind:       f.kind,
			Namespace:  f.ns,
			Name:       f.name,
			UID:        f.uid,
		},
		Reason:            aiInfEventReason,
		Note:              f.detail,
		ReportingInstance: cmp.Or(c.Name, CheckNameAIInferenceLWSGuard),
	})
}

func (c *aiInfGuardCheck) evictOneDegradedLeader(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	candidates []aiInfHealCandidate,
) {
	slices.SortFunc(candidates, func(a, b aiInfHealCandidate) int {
		if x := cmp.Compare(a.leaderPod.Namespace, b.leaderPod.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.leaderPod.Name, b.leaderPod.Name)
	})

	ctx = heal.WithModuleIfUnset(ctx, CheckNameAIInferenceLWSGuard)
	for _, cand := range candidates {
		pod := cand.leaderPod
		if pod.DeletionTimestamp != nil || pod.Spec.NodeName == "" {
			continue
		}
		if probefw.IsProtectedSystemNamespace(pod.Namespace) || probefw.IsCoreSystemNamespace(pod.Namespace) {
			continue
		}

		healKey := probefw.SelfHealKey(CheckNameAIInferenceLWSGuard, cand.lwsKey)
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: healKey, Cooldown: aiInfHealCooldown, Now: now})
		if unverifiable {
			c.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}
		if allowed, reason := heal.TryAcquireTarget(CheckNameAIInferenceLWSGuard, cand.lwsKey, now); !allowed {
			heal.RefundGrant(now)
			log.Info("DEFER: ai inference LWS evict target circuit open",
				"lws", cand.lwsKey, "pod", pod.Namespace+"/"+pod.Name, "reason", reason)
			continue
		}

		evicted, refused, notFound, err := heal.EvictPodNotFound(ctx, c.CS, &c.Heals, healKey, pod, now)
		if err != nil {
			if apierrors.IsForbidden(err) {
				kube.ReleaseWorkloadDisruption(ctx, pod)
				heal.RefundGrant(now)
				heal.RefundTarget(CheckNameAIInferenceLWSGuard, cand.lwsKey, now)
				log.Info("SKIP: ai inference LWS leader evict forbidden (403)",
					"lws", cand.lwsKey, "pod", pod.Namespace+"/"+pod.Name, "error", err)
				continue
			}
			c.IncError(ctx)
			log.Error(err, "ai inference LWS leader evict failed",
				"lws", cand.lwsKey, "pod", pod.Namespace+"/"+pod.Name)
			continue
		}
		if refused {
			heal.RefundGrant(now)
			heal.RefundTarget(CheckNameAIInferenceLWSGuard, cand.lwsKey, now)
			if notFound {
				continue
			}
			if heal.IsDryRunContext(ctx) {
				return
			}
			if heal.ObjectSelfHealMode(ctx, pod) != "" {
				continue
			}
			continue
		}
		if evicted {
			metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNameAIInferenceLWSGuard).Inc()
			log.Info("EVICT: evicted degraded LWS group leader pod",
				"lws", cand.lwsKey, "pod", pod.Namespace+"/"+pod.Name)
			return
		}
	}
}
