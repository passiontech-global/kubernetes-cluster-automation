// ai_training_gang_guard.go — health check "ai-training-gang-guard" (12B.2):
// strictly presence-gated guard detecting partial-rank deadlocks across AI
// distributed training gang CRs (JobSet jobset.x-k8s.io/v1alpha2, PyTorchJob
// kubeflow.org/v1, RayCluster ray.io/v1).
//
// When all 3 CRDs are absent (kube.IsCRDAbsent), returns Pass=true immediately
// without calling AllPods or PromQL. When active gang CRs exist, correlates
// member pods to flag gangs where >=1 rank is Failed/NotReady/Terminating >=15m
// while >=1 sibling pod remains Running and the gang has not completed/failed.
//
// Emits node_automation_ai_training_gang_stall{namespace,kind,name,reason} and
// cooldown-deduped Warning Events (AITrainingGangDeadlock).
//
// Opt-in remediation (NODE_AUTOMATION_AI_GANG_EVICT_ENABLED, default false):
// evicts 1 wedged non-Ready rank pod via heal.EvictPodNotFound (maintenance,
// fleet budget, TargetBreaker, cooldown, dry-run, self-heal guardrails).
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
	// CheckNameAITrainingGangGuard is the registry check name for ai-training-gang-guard.
	CheckNameAITrainingGangGuard = "ai-training-gang-guard"

	aiGangEvictEnv           = "NODE_AUTOMATION_AI_GANG_EVICT_ENABLED"
	aiGangStuckMinAge        = 15 * time.Minute
	aiGangEventCooldown      = 30 * time.Minute
	aiGangEvictCooldown      = 30 * time.Minute
	aiGangMaxEventsSweep     = 20
	aiGangEventReason        = "AITrainingGangDeadlock"
	aiGangReasonFailed       = "rank_failed"
	aiGangReasonTerminating  = "rank_terminating"
	aiGangReasonNotReady     = "rank_not_ready"
	aiGangLabelJobSet        = "jobset.sigs.k8s.io/jobset-name"
	aiGangLabelPyTorch       = "training.kubeflow.org/job-name"
	aiGangLabelPyTorchLegacy = "pytorch-job-name"
	aiGangLabelRayCluster    = "ray.io/cluster"
)

var (
	aiGangGVRJobSet = schema.GroupVersionResource{
		Group: "jobset.x-k8s.io", Version: "v1alpha2", Resource: "jobsets",
	}
	aiGangGVRPyTorchJob = schema.GroupVersionResource{
		Group: "kubeflow.org", Version: "v1", Resource: "pytorchjobs",
	}
	aiGangGVRRayCluster = schema.GroupVersionResource{
		Group: "ray.io", Version: "v1", Resource: "rayclusters",
	}
)

var aiGangStallGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_ai_training_gang_stall",
	Help: "1 while an active JobSet, PyTorchJob, or RayCluster has a partial-rank deadlock >=15m.",
}, []string{"namespace", "kind", "name", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(aiGangStallGauge)
}

type aiGangCR struct {
	gvr  schema.GroupVersionResource
	kind string
	ns   string
	name string
	uid  types.UID
	obj  *unstructured.Unstructured
}

type aiGangFinding struct {
	cr         aiGangCR
	reason     string
	detail     string
	wedgedPods []*corev1.Pod
}

type aiGangGuardCheck struct {
	*probefw.Deps

	evictEnabled  bool
	firstSeen     state.FirstSeenLedger
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
}

// NewAITrainingGangGuardCheck constructs the ai-training-gang-guard check,
// resolving NODE_AUTOMATION_AI_GANG_EVICT_ENABLED once at construction.
func NewAITrainingGangGuardCheck(d *probefw.Deps) probefw.Check {
	return &aiGangGuardCheck{
		Deps:         d,
		evictEnabled: envx.Gate(aiGangEvictEnv, false),
	}
}

func (c *aiGangGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	em := k8sevents.NewEventEmitter(c.CS, log, &c.eventCooldown, aiGangEventCooldown, aiGangMaxEventsSweep, cmp.Or(c.Name, CheckNameAITrainingGangGuard), now)

	if r := c.RequireDyn("ai training gang guard"); r != nil {
		return *r
	}

	var rep probefw.SweepReport
	var activeCRs []aiGangCR
	absentCount := 0
	kindHealthyScan := map[string]bool{}

	specs := []struct {
		gvr  schema.GroupVersionResource
		kind string
	}{
		{aiGangGVRJobSet, "JobSet"},
		{aiGangGVRPyTorchJob, "PyTorchJob"},
		{aiGangGVRRayCluster, "RayCluster"},
	}
	for _, sp := range specs {
		items, err := c.SafeAllUnstructured(ctx, sp.gvr)
		switch {
		case kube.IsCRDAbsent(err):
			absentCount++
			kindHealthyScan[sp.kind] = true
		case apierrors.IsForbidden(err):
			log.V(1).Info("AI gang CR list skipped (403)", "kind", sp.kind, "error", err)
			rep.CarryLedgerWhere(&c.emitted, sp.kind+" list forbidden (403)", func(_ string, lv []string) bool {
				return len(lv) > 1 && lv[1] == sp.kind
			})
		case err != nil:
			rep.InfraErr(fmt.Errorf("list %s: %w", sp.gvr.Resource, err))
			rep.CarryLedgerWhere(&c.emitted, sp.kind+" list error", func(_ string, lv []string) bool {
				return len(lv) > 1 && lv[1] == sp.kind
			})
		default:
			kindHealthyScan[sp.kind] = true
			for i := range items {
				cr := &items[i]
				if aiGangIsInactive(sp.kind, cr) {
					continue
				}
				activeCRs = append(activeCRs, aiGangCR{
					gvr:  sp.gvr,
					kind: sp.kind,
					ns:   cr.GetNamespace(),
					name: cr.GetName(),
					uid:  cr.GetUID(),
					obj:  cr,
				})
			}
		}
	}

	// Strictly presence-gated: if all 3 CRDs are absent or no active gang CRs exist,
	// return immediately without calling AllPods or PromQL.
	if absentCount == len(specs) || len(activeCRs) == 0 {
		c.firstSeen.Prune(func(k string) bool {
			for kind, ok := range kindHealthyScan {
				if !ok && strings.HasPrefix(k, kind+"/") {
					return true
				}
			}
			return false
		})
		return rep.Result(&c.emitted, aiGangStallGauge.DeleteLabelValues,
			"ai training gang deadlock: ", ", ")
	}

	pods, err := c.AllPods(ctx)
	if err != nil {
		rep.CarryLedger(&c.emitted, "pod list error")
		rep.InfraErr(fmt.Errorf("list pods: %w", err))
		return rep.Result(&c.emitted, aiGangStallGauge.DeleteLabelValues,
			"ai training gang deadlock: ", ", ")
	}

	podsByGang := aiGangCorrelatePods(activeCRs, pods)
	liveFirstSeen := map[string]bool{}
	var findings []aiGangFinding

	for _, cr := range activeCRs {
		gangKey := cr.kind + "/" + cr.ns + "/" + cr.name
		members := podsByGang[gangKey]
		if f, ok := c.evaluateGang(log, now, cr, members, liveFirstSeen); ok {
			findings = append(findings, f)
		} else {
			heal.RecordTargetHealthy(CheckNameAITrainingGangGuard, cr.ns+"/"+gangKey)
		}
	}

	c.firstSeen.Prune(func(k string) bool {
		if liveFirstSeen[k] {
			return true
		}
		for kind, ok := range kindHealthyScan {
			if !ok && strings.HasPrefix(k, kind+"/") {
				return true
			}
		}
		return false
	})

	slices.SortFunc(findings, func(a, b aiGangFinding) int {
		if x := cmp.Compare(a.cr.ns, b.cr.ns); x != 0 {
			return x
		}
		if x := cmp.Compare(a.cr.kind, b.cr.kind); x != 0 {
			return x
		}
		return cmp.Compare(a.cr.name, b.cr.name)
	})

	for _, f := range findings {
		cr := f.cr
		tupleKey := cr.ns + "/" + cr.kind + "/" + cr.name + "/" + f.reason
		rep.Emit(aiGangStallGauge, tupleKey,
			[]string{cr.ns, cr.kind, cr.name, f.reason}, f.detail)
		if !em.Capped() {
			c.emitWarning(ctx, em, f)
		}
	}

	if c.evictEnabled && len(findings) > 0 {
		c.evictOneWedgedRank(ctx, log, now, findings)
	}

	return rep.Result(&c.emitted, aiGangStallGauge.DeleteLabelValues,
		"ai training gang deadlock: ", ", ")
}

func aiGangIsInactive(kind string, obj *unstructured.Unstructured) bool {
	if obj.GetDeletionTimestamp() != nil {
		return true
	}
	if susp, ok := k8smeta.NestedBool(obj.Object, "spec", "suspend"); ok && susp {
		return true
	}
	if kind == "PyTorchJob" {
		if susp, ok := k8smeta.NestedBool(obj.Object, "spec", "runPolicy", "suspend"); ok && susp {
			return true
		}
	}
	if kind == "RayCluster" {
		if stateVal, ok := k8smeta.NestedString(obj.Object, "status", "state"); ok &&
			strings.EqualFold(strings.TrimSpace(stateVal), "suspended") {
			return true
		}
	}
	inactive := false
	k8smeta.ForEachCondition(obj.Object, func(c k8smeta.Condition) bool {
		if c.Status != "True" {
			return true
		}
		switch c.Type {
		case "Completed", "Succeeded", "Failed", "Suspended", "RayClusterSuspended":
			inactive = true
			return false
		}
		return true
	}, "status", "conditions")
	return inactive
}

func aiGangCorrelatePods(crs []aiGangCR, pods []corev1.Pod) map[string][]*corev1.Pod {
	byNSKindName := make(map[string]aiGangCR, len(crs))
	for _, cr := range crs {
		byNSKindName[cr.kind+"/"+cr.ns+"/"+cr.name] = cr
	}

	out := make(map[string][]*corev1.Pod, len(crs))
	for i := range pods {
		p := &pods[i]
		matched := map[string]bool{}
		addMatch := func(kind, crName string) {
			if crName == "" {
				return
			}
			k := kind + "/" + p.Namespace + "/" + crName
			if _, exists := byNSKindName[k]; exists && !matched[k] {
				matched[k] = true
				out[k] = append(out[k], p)
			}
		}

		addMatch("JobSet", p.Labels[aiGangLabelJobSet])
		addMatch("PyTorchJob", p.Labels[aiGangLabelPyTorch])
		addMatch("PyTorchJob", p.Labels[aiGangLabelPyTorchLegacy])
		addMatch("RayCluster", p.Labels[aiGangLabelRayCluster])
		for _, ref := range p.OwnerReferences {
			if ref.Kind == "JobSet" || ref.Kind == "PyTorchJob" || ref.Kind == "RayCluster" {
				addMatch(ref.Kind, ref.Name)
			}
		}
	}
	return out
}

func (c *aiGangGuardCheck) evaluateGang(
	log logr.Logger,
	now time.Time,
	cr aiGangCR,
	members []*corev1.Pod,
	liveFirstSeen map[string]bool,
) (aiGangFinding, bool) {
	if len(members) < 2 {
		return aiGangFinding{}, false
	}

	healthySiblings := 0
	var wedged []*corev1.Pod
	hasFailed, hasTerminating, hasNotReady := false, false, false

	for _, pod := range members {
		if pod.DeletionTimestamp == nil && pod.Status.Phase == corev1.PodSucceeded {
			continue
		}
		if pod.DeletionTimestamp == nil && pod.Status.Phase == corev1.PodRunning &&
			(kube.PodReadyCond(pod) || !aiGangHasUnreadySignal(pod)) {
			healthySiblings++
			continue
		}
		if aiGangIsUnschedulablePending(pod) {
			continue
		}

		var reason string
		var since time.Time
		switch {
		case pod.DeletionTimestamp != nil:
			reason = aiGangReasonTerminating
			since = pod.DeletionTimestamp.Time
		case pod.Status.Phase == corev1.PodFailed:
			reason = aiGangReasonFailed
			since = aiGangPodFailedSince(pod)
		default:
			reason = aiGangReasonNotReady
			since, _ = probefw.PodUnreadySince(pod)
		}

		fsKey := cr.kind + "/" + cr.ns + "/" + cr.name + "/" + pod.Name
		if !probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, aiGangStuckMinAge, liveFirstSeen, log) {
			continue
		}
		wedged = append(wedged, pod)
		switch reason {
		case aiGangReasonFailed:
			hasFailed = true
		case aiGangReasonTerminating:
			hasTerminating = true
		default:
			hasNotReady = true
		}
	}

	if healthySiblings == 0 || len(wedged) == 0 {
		return aiGangFinding{}, false
	}

	domReason := aiGangReasonNotReady
	switch {
	case hasFailed:
		domReason = aiGangReasonFailed
	case hasTerminating:
		domReason = aiGangReasonTerminating
	case hasNotReady:
		domReason = aiGangReasonNotReady
	}

	return aiGangFinding{
		cr:     cr,
		reason: domReason,
		detail: fmt.Sprintf("%s %s/%s partial-rank deadlock (%s: %d wedged rank(s), %d running sibling(s) >=%s)",
			cr.kind, cr.ns, cr.name, domReason, len(wedged), healthySiblings, aiGangStuckMinAge),
		wedgedPods: wedged,
	}, true
}

func aiGangIsUnschedulablePending(pod *corev1.Pod) bool {
	if pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodPending {
		return false
	}
	for _, cond := range pod.Status.Conditions {
		if cond.Type == corev1.PodScheduled && cond.Status == corev1.ConditionFalse {
			return true
		}
	}
	return false
}

func aiGangHasUnreadySignal(pod *corev1.Pod) bool {
	for _, cond := range pod.Status.Conditions {
		if cond.Type == corev1.PodReady && cond.Status != corev1.ConditionTrue {
			return true
		}
	}
	for _, cs := range pod.Status.ContainerStatuses {
		if !cs.Ready || cs.State.Waiting != nil || (cs.State.Terminated != nil && cs.State.Terminated.ExitCode != 0) {
			return true
		}
	}
	return false
}

func aiGangPodFailedSince(pod *corev1.Pod) time.Time {
	var latest time.Time
	for _, cs := range pod.Status.ContainerStatuses {
		if cs.State.Terminated != nil && !cs.State.Terminated.FinishedAt.IsZero() &&
			cs.State.Terminated.FinishedAt.Time.After(latest) {
			latest = cs.State.Terminated.FinishedAt.Time
		}
	}
	if !latest.IsZero() {
		return latest
	}
	if t, ok := probefw.PodUnreadySince(pod); ok && !t.IsZero() {
		return t
	}
	return pod.CreationTimestamp.Time
}

func (c *aiGangGuardCheck) emitWarning(
	ctx context.Context,
	em *k8sevents.EventEmitter,
	f aiGangFinding,
) bool {
	cr := f.cr
	cdKey := "aigang." + cr.ns + "." + cr.kind + "." + cr.name + "." + f.reason
	return em.Emit(ctx, cdKey, k8sevents.WarningEvent{
		Namespace: cr.ns,
		Regarding: corev1.ObjectReference{
			APIVersion: cr.gvr.GroupVersion().String(),
			Kind:       cr.kind,
			Namespace:  cr.ns,
			Name:       cr.name,
			UID:        cr.uid,
		},
		Reason: aiGangEventReason,
		Note:   f.detail,
	})
}

func (c *aiGangGuardCheck) evictOneWedgedRank(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	findings []aiGangFinding,
) {
	type evictCandidate struct {
		gangKey string
		pod     *corev1.Pod
	}
	var candidates []evictCandidate
	for _, f := range findings {
		if probefw.IsProtectedSystemNamespace(f.cr.ns) {
			continue
		}
		gangKey := f.cr.ns + "/" + f.cr.kind + "/" + f.cr.name
		for _, p := range f.wedgedPods {
			if p.DeletionTimestamp != nil || kube.PodReadyCond(p) || p.Spec.NodeName == "" {
				continue
			}
			candidates = append(candidates, evictCandidate{gangKey: gangKey, pod: p})
		}
	}
	if len(candidates) == 0 {
		return
	}

	// Oldest wedged non-Ready rank pod first.
	slices.SortFunc(candidates, func(a, b evictCandidate) int {
		if !a.pod.CreationTimestamp.Time.Equal(b.pod.CreationTimestamp.Time) {
			if a.pod.CreationTimestamp.Before(&b.pod.CreationTimestamp) {
				return -1
			}
			return 1
		}
		if x := cmp.Compare(a.pod.Namespace, b.pod.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.pod.Name, b.pod.Name)
	})

	ctx = heal.WithModuleIfUnset(ctx, CheckNameAITrainingGangGuard)
	for _, cand := range candidates {
		pod := cand.pod
		healKey := probefw.SelfHealKey(CheckNameAITrainingGangGuard, cand.gangKey)
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: healKey, Cooldown: aiGangEvictCooldown, Now: now})
		if unverifiable {
			c.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}
		if allowed, reason := heal.TryAcquireTarget(CheckNameAITrainingGangGuard, cand.gangKey, now); !allowed {
			heal.RefundGrant(now)
			log.Info("DEFER: ai training gang evict target circuit open",
				"gang", cand.gangKey, "pod", pod.Namespace+"/"+pod.Name, "reason", reason)
			continue
		}

		evicted, refused, notFound, err := heal.EvictPodNotFound(ctx, c.CS, &c.Heals, healKey, pod, now)
		if err != nil {
			if apierrors.IsForbidden(err) {
				kube.ReleaseWorkloadDisruption(ctx, pod)
				heal.RefundGrant(now)
				heal.RefundTarget(CheckNameAITrainingGangGuard, cand.gangKey, now)
				log.Info("SKIP: ai training gang rank pod evict forbidden (403)",
					"gang", cand.gangKey, "pod", pod.Namespace+"/"+pod.Name, "error", err)
				continue
			}
			c.IncError(ctx)
			log.Error(err, "ai training gang rank pod evict failed",
				"gang", cand.gangKey, "pod", pod.Namespace+"/"+pod.Name)
			continue
		}
		if refused {
			heal.RefundGrant(now)
			heal.RefundTarget(CheckNameAITrainingGangGuard, cand.gangKey, now)
			if notFound {
				log.V(1).Info("ai training gang rank pod already gone before eviction",
					"gang", cand.gangKey, "pod", pod.Namespace+"/"+pod.Name)
				continue
			}
			if heal.IsDryRunContext(ctx) || heal.ObjectSelfHealMode(ctx, pod) != "" {
				return
			}
			continue
		}
		if evicted {
			metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNameAITrainingGangGuard).Inc()
			log.Info("EVICT: evicted wedged AI training rank pod",
				"gang", cand.gangKey, "pod", pod.Namespace+"/"+pod.Name)
			return
		}
	}
}
