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
package nodehealth

import (
	"cmp"
	"context"
	"fmt"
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

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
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
	v1Items, _, v1Blocked := c.ListOptionalCRD(ctx, log, kube.GVRInferencePoolV1, probefw.OptionalCRDOpts{
		Kind:   "InferencePool",
		Rep:    rep,
		Ledger: &c.emitted,
	})
	if len(v1Items) > 0 || v1Blocked {
		return v1Items, v1Blocked
	}
	v1a2Items, _, v1a2Blocked := c.ListOptionalCRD(ctx, log, kube.GVRInferencePoolV1Alpha2, probefw.OptionalCRDOpts{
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
	apiVersion := cmp.Or(pool.GetAPIVersion(), kube.GVRInferencePoolV1.GroupVersion().String())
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
