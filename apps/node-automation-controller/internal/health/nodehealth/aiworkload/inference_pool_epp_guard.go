// inference_pool_epp_guard.go — health check "inference-pool-epp-guard"
// (Wave 14B.1): strictly presence-gated guard for Gateway API Inference
// Extension pools (inference.networking.x-k8s.io/v1 & v1alpha2 InferencePool).
//
// When no InferencePool exists, returns Pass=true immediately without reading
// Pods, Services, EndpointSlices, or Prometheus. When present, detects:
//   - InferencePool status conditions Accepted=False or ResolvedRefs=False (>=5m)
//   - endpointPickerRef / extensionRef EPP Service with 0 Ready endpoints
//   - EPP pods unready or CrashLoopBackOff
//   - ext_proc PromQL error spikes while backend model pods remain Ready
//
// Emits node_automation_inference_pool_degraded{namespace,pool,reason} and
// cooldown-deduped Warning Events (InferencePoolDegraded).
//
// Default-ON remediation (NODE_AUTOMATION_INFERENCE_EPP_HEAL_ENABLED, default
// true): bounded-evicts 1 wedged EPP pod via heal.EvictPodNotFound ONLY when
// >=2 EPP replicas exist with >=1 Ready sibling OR the pod is Unready >=5m,
// under HealAllowed (maintenance/budget/cooldown), TargetBreaker, and dry-run.
//
// SYMBOL HYGIENE: every package-private symbol uses the infEPP* prefix.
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
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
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
	// CheckNameInferencePoolEPPGuard is the registry check name for Wave 14B.1.
	CheckNameInferencePoolEPPGuard = "inference-pool-epp-guard"

	infEPPHealEnv       = "NODE_AUTOMATION_INFERENCE_EPP_HEAL_ENABLED"
	infEPPCondMinAge    = 5 * time.Minute
	infEPPUnreadyMinAge = 5 * time.Minute
	infEPPEventCooldown = 30 * time.Minute
	infEPPHealCooldown  = 30 * time.Minute
	infEPPEventReason   = "InferencePoolDegraded"
	infEPPExtProcThresh = 0.1

	infEPPReasonNotAccepted    = "pool_not_accepted"
	infEPPReasonRefsUnresolved = "pool_refs_unresolved"
	infEPPReasonZeroEndpoints  = "epp_zero_endpoints"
	infEPPReasonPodUnhealthy   = "epp_pod_unhealthy"
	infEPPReasonExtProcErrors  = "epp_ext_proc_error_spike"
)

var (
	infEPPPromQueries = []probefw.PromSweepQuery{
		{
			Name:     "ext_proc_errors",
			Query:    `sum by (namespace, pod, pool, service) (rate(inference_pool_ext_proc_errors_total[5m])) > 0.1`,
			Optional: true,
		},
	}

	infEPPDegradedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_inference_pool_degraded",
		Help: "1 while an InferencePool or its Endpoint Picker (EPP) is degraded (pool_not_accepted, pool_refs_unresolved, epp_zero_endpoints, epp_pod_unhealthy, epp_ext_proc_error_spike).",
	}, []string{"namespace", "pool", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(infEPPDegradedGauge)
}

type infEPPGuardCheck struct {
	*probefw.Deps

	healEnabled   bool
	firstSeen     state.FirstSeenLedger
	emitted       state.GaugeLedger[string]
	eventCooldown state.CooldownSet
}

// NewInferencePoolEPPGuardCheck constructs the inference-pool-epp-guard check.
func NewInferencePoolEPPGuardCheck(d *probefw.Deps) probefw.Check {
	return &infEPPGuardCheck{
		Deps:        d,
		healEnabled: envx.Gate(infEPPHealEnv, true),
	}
}

type infEPPFinding struct {
	apiVersion string
	ns         string
	pool       string
	uid        types.UID
	reason     string
	detail     string
}

type infEPPHealCandidate struct {
	targetKey string
	pod       *corev1.Pod
}

func (c *infEPPGuardCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := c.Now()
	c.eventCooldown.PruneExpired(now, infEPPEventCooldown)

	if r := c.RequireDyn("inference pool epp guard"); r != nil {
		return *r
	}

	var rep probefw.SweepReport
	pools, listBlocked := c.listPools(ctx, log, &rep)
	if len(pools) == 0 {
		if !listBlocked {
			c.firstSeen.Prune(func(string) bool { return false })
		}
		return rep.Result(&c.emitted, infEPPDegradedGauge.DeleteLabelValues,
			"inference pool degraded: ", ", ")
	}

	pods, podsOK := c.listCorePods(ctx, log, &rep)
	svcs, svcsOK := c.listCoreServices(ctx, log, &rep)
	slicesList, slicesOK := c.listCoreEndpointSlices(ctx, log, &rep)
	promSpikes := c.queryExtProcSpikes(ctx)

	svcIndex := infEPPIndexServices(svcs)
	sliceIndex := infEPPIndexEndpointSlices(slicesList)
	podsByNS := infEPPGroupPodsByNS(pods)

	liveFirstSeen := map[string]bool{}
	var findings []infEPPFinding
	var healCandidates []infEPPHealCandidate

	for i := range pools {
		pool := &pools[i]
		if pool.GetDeletionTimestamp() != nil {
			continue
		}
		f, hc := c.evaluatePool(log, now, pool, podsByNS, svcIndex, sliceIndex,
			promSpikes, podsOK && svcsOK && slicesOK, liveFirstSeen)
		findings = append(findings, f...)
		healCandidates = append(healCandidates, hc...)
	}

	c.firstSeen.Prune(func(k string) bool { return liveFirstSeen[k] || listBlocked })

	deduped := infEPPDedupAndSort(findings)
	for _, f := range deduped {
		tk := f.ns + "/" + f.pool + "/" + f.reason
		rep.Emit(infEPPDegradedGauge, tk, []string{f.ns, f.pool, f.reason}, f.detail)
		c.emitWarning(ctx, log, now, f)
	}

	if c.healEnabled && len(healCandidates) > 0 {
		c.evictOneWedgedEPP(ctx, log, now, healCandidates)
	}

	return rep.Result(&c.emitted, infEPPDegradedGauge.DeleteLabelValues,
		"inference pool degraded: ", ", ")
}

func (c *infEPPGuardCheck) listPools(ctx context.Context, log logr.Logger, rep *probefw.SweepReport) ([]unstructured.Unstructured, bool) {
	v1Items, _, v1Blocked := c.ListOptionalCRD(ctx, log, k8smeta.GVRInferencePoolV1, probefw.OptionalCRDOpts{
		Kind:   "InferencePool",
		Rep:    rep,
		Ledger: &c.emitted,
	})
	if len(v1Items) > 0 || v1Blocked {
		return v1Items, v1Blocked
	}
	v1a2Items, _, v1a2Blocked := c.ListOptionalCRD(ctx, log, k8smeta.GVRInferencePoolV1Alpha2, probefw.OptionalCRDOpts{
		Kind:   "InferencePool",
		Rep:    rep,
		Ledger: &c.emitted,
	})
	return v1a2Items, v1a2Blocked
}

func (c *infEPPGuardCheck) listCorePods(ctx context.Context, log logr.Logger, rep *probefw.SweepReport) ([]corev1.Pod, bool) {
	pods, err := c.AllPods(ctx)
	if err == nil {
		return pods, true
	}
	if apierrors.IsForbidden(err) {
		log.V(1).Info("Pod list skipped (403) in inference-pool-epp-guard", "error", err)
	} else {
		rep.InfraErr(fmt.Errorf("list pods: %w", err))
	}
	rep.CarryLedgerWhere(&c.emitted, "pod list error", func(_ string, lv []string) bool {
		return len(lv) >= 3 && (lv[2] == infEPPReasonPodUnhealthy || lv[2] == infEPPReasonExtProcErrors)
	})
	return nil, false
}

func (c *infEPPGuardCheck) listCoreServices(ctx context.Context, log logr.Logger, rep *probefw.SweepReport) ([]corev1.Service, bool) {
	svcs, err := c.AllServices(ctx)
	if err == nil {
		return svcs, true
	}
	if apierrors.IsForbidden(err) {
		log.V(1).Info("Service list skipped (403) in inference-pool-epp-guard", "error", err)
	} else {
		rep.InfraErr(fmt.Errorf("list services: %w", err))
	}
	rep.CarryLedgerWhere(&c.emitted, "service list error", func(_ string, lv []string) bool {
		return len(lv) >= 3 && (lv[2] == infEPPReasonZeroEndpoints || lv[2] == infEPPReasonPodUnhealthy)
	})
	return nil, false
}

func (c *infEPPGuardCheck) listCoreEndpointSlices(ctx context.Context, log logr.Logger, rep *probefw.SweepReport) ([]discoveryv1.EndpointSlice, bool) {
	slicesList, err := c.AllEndpointSlices(ctx)
	if err == nil {
		return slicesList, true
	}
	if apierrors.IsForbidden(err) {
		log.V(1).Info("EndpointSlice list skipped (403) in inference-pool-epp-guard", "error", err)
	} else {
		rep.InfraErr(fmt.Errorf("list endpointslices: %w", err))
	}
	rep.CarryLedgerWhere(&c.emitted, "endpointslice list error", func(_ string, lv []string) bool {
		return len(lv) >= 3 && lv[2] == infEPPReasonZeroEndpoints
	})
	return nil, false
}

type infEPPSpike struct {
	ns    string
	pool  string
	svc   string
	pod   string
	value float64
}

func (c *infEPPGuardCheck) queryExtProcSpikes(ctx context.Context) []infEPPSpike {
	promRes := probefw.PromSweep(ctx, c.Deps, probefw.PromSweepOpts{
		Queries: infEPPPromQueries,
	})
	if promRes.Skipped() {
		return nil
	}
	res, ok := promRes.ByName("ext_proc_errors")
	if !ok || res.Err != nil || len(res.Samples) == 0 {
		return nil
	}
	var out []infEPPSpike
	for _, s := range res.Samples {
		if s.Value <= infEPPExtProcThresh {
			continue
		}
		out = append(out, infEPPSpike{
			ns:    s.Label("namespace"),
			pool:  cmp.Or(s.Label("pool"), s.Label("inference_pool")),
			svc:   s.Label("service"),
			pod:   s.Label("pod"),
			value: s.Value,
		})
	}
	return out
}

func (c *infEPPGuardCheck) evaluatePool(
	log logr.Logger,
	now time.Time,
	pool *unstructured.Unstructured,
	podsByNS map[string][]*corev1.Pod,
	svcIndex map[string]*corev1.Service,
	sliceIndex map[string][]*discoveryv1.EndpointSlice,
	spikes []infEPPSpike,
	coreReady bool,
	liveFirstSeen map[string]bool,
) ([]infEPPFinding, []infEPPHealCandidate) {
	ns, name := pool.GetNamespace(), pool.GetName()
	apiVersion := cmp.Or(pool.GetAPIVersion(), k8smeta.GVRInferencePoolV1.GroupVersion().String())
	targetKey := ns + "/" + name
	var findings []infEPPFinding
	var candidates []infEPPHealCandidate

	conds := infEPPCollectConditions(pool)
	for _, spec := range []struct {
		condType string
		reason   string
	}{
		{"Accepted", infEPPReasonNotAccepted},
		{"ResolvedRefs", infEPPReasonRefsUnresolved},
	} {
		cond, ok := conds[spec.condType]
		if !ok || !strings.EqualFold(cond.Status, "False") {
			continue
		}
		since := cond.LastTransitionTime
		if since.IsZero() {
			since = pool.GetCreationTimestamp().Time
		}
		fsKey := "cond/" + targetKey + "/" + spec.condType
		if !probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, infEPPCondMinAge, liveFirstSeen, log) {
			continue
		}
		findings = append(findings, infEPPFinding{
			apiVersion: apiVersion,
			ns:         ns,
			pool:       name,
			uid:        pool.GetUID(),
			reason:     spec.reason,
			detail:     fmt.Sprintf("InferencePool %s %s=False >=%s (%s)", targetKey, spec.condType, infEPPCondMinAge, cond.Message),
		})
	}

	if !coreReady {
		return findings, nil
	}

	backendSel := infEPPBackendSelector(pool)
	backendTotal, backendReady := infEPPCountBackendPods(podsByNS[ns], backendSel)
	backendHealthy := backendTotal == 0 || backendReady > 0

	eppNS, eppSvcName := infEPPResolveRef(pool)
	eppPodNames := map[string]bool{}
	if eppSvcName != "" {
		eppKey := eppNS + "/" + eppSvcName
		eppSvc := svcIndex[eppKey]
		eppPods := infEPPMatchPods(podsByNS[eppNS], eppSvc, eppSvcName)
		readyEndpoints := infEPPCountReadyEndpoints(sliceIndex[eppKey])

		readyEPP, unhealthyPods := infEPPInspectPods(eppPods)
		for _, p := range eppPods {
			eppPodNames[p.Name] = true
		}

		if readyEndpoints == 0 && (eppSvc != nil || len(sliceIndex[eppKey]) > 0 || backendReady > 0) {
			findings = append(findings, infEPPFinding{
				apiVersion: apiVersion,
				ns:         ns,
				pool:       name,
				uid:        pool.GetUID(),
				reason:     infEPPReasonZeroEndpoints,
				detail: fmt.Sprintf("InferencePool %s EPP Service %s has 0 Ready endpoints (backendReady=%d/%d, eppPods=%d)",
					targetKey, eppKey, backendReady, backendTotal, len(eppPods)),
			})
		}

		if len(unhealthyPods) > 0 && (backendHealthy || readyEndpoints == 0) {
			for i := range unhealthyPods {
				up := unhealthyPods[i]
				unreadySince := infEPPPodUnhealthySince(up)
				if len(eppPods) >= 2 && readyEPP >= 1 || (!unreadySince.IsZero() && now.Sub(unreadySince) >= infEPPUnreadyMinAge) {
					candidates = append(candidates, infEPPHealCandidate{
						targetKey: targetKey,
						pod:       up,
					})
				}
			}
			findings = append(findings, infEPPFinding{
				apiVersion: apiVersion,
				ns:         ns,
				pool:       name,
				uid:        pool.GetUID(),
				reason:     infEPPReasonPodUnhealthy,
				detail: fmt.Sprintf("InferencePool %s has %d/%d unhealthy EPP pod(s) (example=%s/%s, backendReady=%d/%d)",
					targetKey, len(unhealthyPods), len(eppPods), unhealthyPods[0].Namespace, unhealthyPods[0].Name, backendReady, backendTotal),
			})
		}
	}

	if backendHealthy {
		for _, sp := range spikes {
			if infEPPSpikeMatches(sp, ns, name, eppNS, eppSvcName, eppPodNames) {
				findings = append(findings, infEPPFinding{
					apiVersion: apiVersion,
					ns:         ns,
					pool:       name,
					uid:        pool.GetUID(),
					reason:     infEPPReasonExtProcErrors,
					detail: fmt.Sprintf("InferencePool %s EPP ext_proc error spike (rate=%.2f/s, backendReady=%d/%d)",
						targetKey, sp.value, backendReady, backendTotal),
				})
				break
			}
		}
	}

	if len(findings) == 0 {
		heal.RecordTargetHealthy(CheckNameInferencePoolEPPGuard, targetKey)
	}
	return findings, candidates
}

func (c *infEPPGuardCheck) emitWarning(ctx context.Context, log logr.Logger, now time.Time, f infEPPFinding) {
	cdKey := "infepp." + f.ns + "." + f.pool + "." + f.reason
	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, infEPPEventCooldown, now, k8sevents.WarningEvent{
		Namespace: f.ns,
		Regarding: corev1.ObjectReference{
			APIVersion: f.apiVersion,
			Kind:       "InferencePool",
			Namespace:  f.ns,
			Name:       f.pool,
			UID:        f.uid,
		},
		Reason:            infEPPEventReason,
		Note:              f.detail,
		ReportingInstance: cmp.Or(c.Name, CheckNameInferencePoolEPPGuard),
	})
}

func (c *infEPPGuardCheck) evictOneWedgedEPP(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	candidates []infEPPHealCandidate,
) {
	slices.SortFunc(candidates, func(a, b infEPPHealCandidate) int {
		if x := cmp.Compare(a.pod.Namespace, b.pod.Namespace); x != 0 {
			return x
		}
		return cmp.Compare(a.pod.Name, b.pod.Name)
	})

	ctx = heal.WithModuleIfUnset(ctx, CheckNameInferencePoolEPPGuard)
	for _, cand := range candidates {
		pod := cand.pod
		if pod.DeletionTimestamp != nil || pod.Spec.NodeName == "" {
			continue
		}
		if probefw.IsProtectedSystemNamespace(pod.Namespace) || probefw.IsCoreSystemNamespace(pod.Namespace) {
			continue
		}

		healKey := probefw.SelfHealKey(CheckNameInferencePoolEPPGuard, cand.targetKey)
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: healKey, Cooldown: infEPPHealCooldown, Now: now})
		if unverifiable {
			c.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}
		if allowed, reason := heal.TryAcquireTarget(CheckNameInferencePoolEPPGuard, cand.targetKey, now); !allowed {
			heal.RefundGrant(now)
			log.Info("DEFER: inference pool EPP evict target circuit open",
				"pool", cand.targetKey, "pod", pod.Namespace+"/"+pod.Name, "reason", reason)
			continue
		}

		evicted, refused, notFound, err := heal.EvictPodNotFound(ctx, c.CS, &c.Heals, healKey, pod, now)
		if err != nil {
			if apierrors.IsForbidden(err) {
				kube.ReleaseWorkloadDisruption(ctx, pod)
				heal.RefundGrant(now)
				heal.RefundTarget(CheckNameInferencePoolEPPGuard, cand.targetKey, now)
				log.Info("SKIP: inference pool EPP evict forbidden (403)",
					"pool", cand.targetKey, "pod", pod.Namespace+"/"+pod.Name, "error", err)
				continue
			}
			c.IncError(ctx)
			log.Error(err, "inference pool EPP evict failed",
				"pool", cand.targetKey, "pod", pod.Namespace+"/"+pod.Name)
			continue
		}
		if refused {
			heal.RefundGrant(now)
			heal.RefundTarget(CheckNameInferencePoolEPPGuard, cand.targetKey, now)
			if notFound {
				continue
			}
			if heal.IsDryRunContext(ctx) {
				return
			}
			continue
		}
		if evicted {
			metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNameInferencePoolEPPGuard).Inc()
			log.Info("EVICT: evicted wedged InferencePool EPP pod",
				"pool", cand.targetKey, "pod", pod.Namespace+"/"+pod.Name)
			return
		}
	}
}

func infEPPCollectConditions(u *unstructured.Unstructured) map[string]k8smeta.Condition {
	out := map[string]k8smeta.Condition{}
	for _, cond := range k8smeta.Conditions(u.Object, "status", "conditions") {
		out[cond.Type] = cond
	}
	if parents, ok := k8smeta.NestedSlice(u.Object, "status", "parents"); ok {
		for _, p := range parents {
			pm, ok := p.(map[string]any)
			if !ok {
				continue
			}
			for _, cond := range k8smeta.Conditions(pm, "conditions") {
				if _, exists := out[cond.Type]; !exists || strings.EqualFold(cond.Status, "False") {
					out[cond.Type] = cond
				}
			}
		}
	}
	return out
}

func infEPPResolveRef(u *unstructured.Unstructured) (ns, name string) {
	ns = u.GetNamespace()
	for _, field := range []string{"endpointPickerRef", "extensionRef"} {
		ref, ok := k8smeta.NestedMap(u.Object, "spec", field)
		if !ok {
			continue
		}
		n, _ := ref["name"].(string)
		if n == "" {
			continue
		}
		if rns, ok := ref["namespace"].(string); ok && rns != "" {
			ns = rns
		}
		return ns, n
	}
	return ns, ""
}

func infEPPBackendSelector(u *unstructured.Unstructured) map[string]string {
	if sel, ok := k8smeta.NestedStringMap(u.Object, "spec", "selector", "matchLabels"); ok && len(sel) > 0 {
		return sel
	}
	if sel, ok := k8smeta.NestedStringMap(u.Object, "spec", "selector"); ok && len(sel) > 0 {
		return sel
	}
	return nil
}

func infEPPCountBackendPods(pods []*corev1.Pod, sel map[string]string) (total, ready int) {
	if len(sel) == 0 {
		return 0, 0
	}
	for _, p := range pods {
		if p.DeletionTimestamp != nil || !infEPPLabelsMatch(p.Labels, sel) {
			continue
		}
		total++
		if kube.PodReadyCond(p) {
			ready++
		}
	}
	return total, ready
}

func infEPPLabelsMatch(labels, sel map[string]string) bool {
	if len(sel) == 0 {
		return false
	}
	for k, v := range sel {
		if labels[k] != v {
			return false
		}
	}
	return true
}

func infEPPMatchPods(pods []*corev1.Pod, svc *corev1.Service, svcName string) []*corev1.Pod {
	var out []*corev1.Pod
	for _, p := range pods {
		if p.DeletionTimestamp != nil {
			continue
		}
		if svc != nil && len(svc.Spec.Selector) > 0 {
			if infEPPLabelsMatch(p.Labels, svc.Spec.Selector) {
				out = append(out, p)
			}
			continue
		}
		if strings.HasPrefix(p.Name, svcName+"-") || p.Labels["app"] == svcName || p.Labels["app.kubernetes.io/name"] == svcName {
			out = append(out, p)
		}
	}
	return out
}

func infEPPInspectPods(pods []*corev1.Pod) (readyCount int, unhealthy []*corev1.Pod) {
	for _, p := range pods {
		if p.Status.Phase == corev1.PodSucceeded {
			continue
		}
		if infEPPIsPodCrashLoop(p) || !kube.PodReadyCond(p) {
			unhealthy = append(unhealthy, p)
			continue
		}
		readyCount++
	}
	return readyCount, unhealthy
}

func infEPPIsPodCrashLoop(p *corev1.Pod) bool {
	for _, cs := range p.Status.ContainerStatuses {
		if cs.State.Waiting != nil && cs.State.Waiting.Reason == "CrashLoopBackOff" {
			return true
		}
	}
	return false
}

func infEPPPodUnhealthySince(p *corev1.Pod) time.Time {
	if t, ok := probefw.PodUnreadySince(p); ok && !t.IsZero() {
		return t
	}
	return p.CreationTimestamp.Time
}

func infEPPIndexServices(svcs []corev1.Service) map[string]*corev1.Service {
	out := make(map[string]*corev1.Service, len(svcs))
	for i := range svcs {
		out[svcs[i].Namespace+"/"+svcs[i].Name] = &svcs[i]
	}
	return out
}

func infEPPIndexEndpointSlices(list []discoveryv1.EndpointSlice) map[string][]*discoveryv1.EndpointSlice {
	out := map[string][]*discoveryv1.EndpointSlice{}
	for i := range list {
		sl := &list[i]
		if sl.DeletionTimestamp != nil {
			continue
		}
		svcName := sl.Labels[discoveryv1.LabelServiceName]
		if svcName == "" {
			continue
		}
		k := sl.Namespace + "/" + svcName
		out[k] = append(out[k], sl)
	}
	return out
}

func infEPPGroupPodsByNS(pods []corev1.Pod) map[string][]*corev1.Pod {
	out := map[string][]*corev1.Pod{}
	for i := range pods {
		out[pods[i].Namespace] = append(out[pods[i].Namespace], &pods[i])
	}
	return out
}

func infEPPCountReadyEndpoints(slicesList []*discoveryv1.EndpointSlice) int {
	ready := 0
	for _, sl := range slicesList {
		for _, ep := range sl.Endpoints {
			if ep.Conditions.Ready == nil || *ep.Conditions.Ready {
				ready += len(ep.Addresses)
			}
		}
	}
	return ready
}

func infEPPSpikeMatches(sp infEPPSpike, poolNS, poolName, eppNS, eppSvcName string, eppPods map[string]bool) bool {
	if sp.ns != "" && sp.ns != poolNS && sp.ns != eppNS {
		return false
	}
	if sp.pool != "" && sp.pool == poolName {
		return true
	}
	if sp.svc != "" && eppSvcName != "" && sp.svc == eppSvcName {
		return true
	}
	if sp.pod != "" && eppPods[sp.pod] {
		return true
	}
	return sp.pool == "" && sp.svc == "" && sp.pod == ""
}

func infEPPDedupAndSort(findings []infEPPFinding) []infEPPFinding {
	seen := make(map[string]bool, len(findings))
	out := make([]infEPPFinding, 0, len(findings))
	for _, f := range findings {
		k := f.ns + "/" + f.pool + "/" + f.reason
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b infEPPFinding) int {
		if x := cmp.Compare(a.ns, b.ns); x != 0 {
			return x
		}
		if x := cmp.Compare(a.pool, b.pool); x != 0 {
			return x
		}
		return cmp.Compare(a.reason, b.reason)
	})
	return out
}
