// cilium_envoy_config_guard.go — Wave 20 Cilium L7 CiliumEnvoyConfig (CEC) /
// CiliumClusterwideEnvoyConfig (CCEC) dangling-backend audit and cilium-envoy
// OOM/restart/memory/overload guard (W20-4), wired into cilium-policy-bgp-guard.
//
// Strictly observe-only: emits node_automation_cilium_envoy_config_issue
// {kind,namespace,name,reason}, deduped CiliumEnvoyConfigIssue Warning Events,
// and structured escalations — never mutates CECs/CCECs or bounces cilium-envoy
// pods.
package cilium

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	ciliumEnvoyEventReason = "CiliumEnvoyConfigIssue"

	ciliumEnvoyReasonDanglingService    = "dangling_service"
	ciliumEnvoyReasonZeroReadyEndpoints = "zero_ready_endpoints"
	ciliumEnvoyReasonOOMKilled          = "envoy_oom_killed"
	ciliumEnvoyReasonRestartSpike       = "envoy_restart_spike"
	ciliumEnvoyReasonMemoryHigh         = "envoy_memory_high"
	ciliumEnvoyReasonOverloadActive     = "envoy_overload_active"

	ciliumEnvoyOOMRecentWindow     = 30 * time.Minute
	ciliumEnvoyRestartRecentWindow = 15 * time.Minute
	ciliumEnvoyRestartSpikeDelta   = 3
	ciliumEnvoyRestartSpikeAbsMin  = 5
	ciliumEnvoyMemoryRatioThresh   = 0.85

	ciliumEnvoyMemoryPromQL   = `(max by (namespace, pod) (container_memory_working_set_bytes{container="cilium-envoy"}) / (max by (namespace, pod) (kube_pod_container_resource_limits{container="cilium-envoy",resource="memory"}) > 0)) > 0.85`
	ciliumEnvoyOverloadPromQL = `sum by (namespace, pod) ({__name__=~"envoy_overload_envoy_overload_actions_.*",pod=~"cilium-envoy.*"}) > 0`
)

// Local GVRs for Cilium L7 Envoy CRDs (kept local to avoid editing k8smeta).
var (
	gvrCiliumEnvoyConfig = schema.GroupVersionResource{
		Group:    "cilium.io",
		Version:  "v2",
		Resource: "ciliumenvoyconfigs",
	}
	gvrCiliumClusterwideEnvoyConfig = schema.GroupVersionResource{
		Group:    "cilium.io",
		Version:  "v2",
		Resource: "ciliumclusterwideenvoyconfigs",
	}
)

type ciliumEnvoyConfigGuard struct {
	emitted        state.GaugeLedger[string]
	evented        state.SeenSet
	restartHistory map[string]int32
}

type cecServiceRef struct {
	namespace string
	name      string
}

func (g *ciliumEnvoyConfigGuard) run(
	ctx context.Context,
	sc *probefw.SweepContext,
	summaryRep *probefw.SweepReport,
) {
	var envoyRep probefw.SweepReport
	activeKeys := map[string]bool{}
	heldKeys := map[string]bool{}

	g.auditEnvoyConfigs(ctx, sc, &envoyRep, summaryRep, activeKeys, heldKeys)
	g.auditEnvoyPods(ctx, sc, &envoyRep, summaryRep, activeKeys, heldKeys)
	g.auditEnvoyProm(ctx, sc, &envoyRep, summaryRep, activeKeys, heldKeys)

	envoyRep.Close(&g.emitted, metrics.CiliumEnvoyConfigIssue.DeleteLabelValues)
	g.evented.Prune(func(k string) bool {
		return activeKeys[k] || heldKeys[k]
	})
}

func (g *ciliumEnvoyConfigGuard) auditEnvoyConfigs(
	ctx context.Context,
	sc *probefw.SweepContext,
	envoyRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	activeKeys map[string]bool,
	heldKeys map[string]bool,
) {
	if sc.Deps == nil || sc.Deps.Dyn == nil {
		return
	}

	targets := []struct {
		gvr  schema.GroupVersionResource
		kind string
	}{
		{gvr: gvrCiliumEnvoyConfig, kind: "CiliumEnvoyConfig"},
		{gvr: gvrCiliumClusterwideEnvoyConfig, kind: "CiliumClusterwideEnvoyConfig"},
	}

	type loadedTarget struct {
		kind  string
		items []unstructured.Unstructured
	}
	var loaded []loadedTarget

	for _, t := range targets {
		kind := t.kind
		pred := func(_ string, lv []string) bool {
			return len(lv) >= 1 && lv[0] == kind
		}
		items, available, blocked := sc.Deps.ListOptionalCRD(ctx, sc.Log, t.gvr, probefw.OptionalCRDOpts{
			Kind:       kind,
			Rep:        envoyRep,
			SummaryRep: summaryRep,
			Ledger:     &g.emitted,
			CarryPred:  pred,
		})
		if blocked {
			markHeldByPred(&g.emitted, pred, heldKeys)
			continue
		}
		if !available || len(items) == 0 {
			continue
		}
		loaded = append(loaded, loadedTarget{kind: kind, items: items})
	}
	if len(loaded) == 0 {
		return
	}

	svcs, serr := sc.Deps.AllServices(ctx)
	if serr != nil {
		if apierrors.IsForbidden(serr) {
			sc.Log.V(1).Info("cilium envoy config audit service list forbidden (403) — carrying held issues", "error", serr)
			g.carryConfigIssues(envoyRep, summaryRep, "service list forbidden (403)", heldKeys)
			return
		}
		sc.Log.Info("WARN: cilium envoy config audit failed to list Services — carrying held issues", "error", serr)
		summaryRep.InfraErr(fmt.Errorf("cilium envoy config list services: %w", serr))
		g.carryConfigIssues(envoyRep, summaryRep, "service list error", heldKeys)
		return
	}
	slicesList, eerr := sc.Deps.AllEndpointSlices(ctx)
	if eerr != nil {
		if apierrors.IsForbidden(eerr) {
			sc.Log.V(1).Info("cilium envoy config audit endpointslice list forbidden (403) — carrying held issues", "error", eerr)
			g.carryConfigIssues(envoyRep, summaryRep, "endpointslice list forbidden (403)", heldKeys)
			return
		}
		sc.Log.Info("WARN: cilium envoy config audit failed to list EndpointSlices — carrying held issues", "error", eerr)
		summaryRep.InfraErr(fmt.Errorf("cilium envoy config list endpointslices: %w", eerr))
		g.carryConfigIssues(envoyRep, summaryRep, "endpointslice list error", heldKeys)
		return
	}

	svcByKey := make(map[string]*corev1.Service, len(svcs))
	for i := range svcs {
		svcByKey[svcs[i].Namespace+"/"+svcs[i].Name] = &svcs[i]
	}
	readyEndpoints := countReadyEndpointsByService(slicesList)

	for _, lt := range loaded {
		for i := range lt.items {
			u := &lt.items[i]
			if u.GetDeletionTimestamp() != nil {
				continue
			}
			ns := u.GetNamespace()
			name := u.GetName()
			defaultNS := ns
			if defaultNS == "" {
				defaultNS = metav1.NamespaceDefault
			}
			refs := extractCECServiceRefs(u, defaultNS)
			var dangling []string
			var zeroReady []string
			for _, ref := range refs {
				svcKey := ref.namespace + "/" + ref.name
				svc, ok := svcByKey[svcKey]
				if !ok {
					dangling = append(dangling, svcKey)
					continue
				}
				if svc.Spec.Type == corev1.ServiceTypeExternalName {
					continue
				}
				if readyEndpoints[svcKey] == 0 {
					zeroReady = append(zeroReady, svcKey)
				}
			}
			if len(dangling) > 0 {
				detail := "missing referenced services: " + strings.Join(dangling, ", ")
				g.recordIssue(ctx, sc, envoyRep, summaryRep, activeKeys,
					lt.kind, ns, name, ciliumEnvoyReasonDanglingService, detail,
					corev1.ObjectReference{
						APIVersion: "cilium.io/v2",
						Kind:       lt.kind,
						Namespace:  ns,
						Name:       name,
						UID:        u.GetUID(),
					})
			}
			if len(zeroReady) > 0 {
				detail := "referenced services have 0 Ready endpoints: " + strings.Join(zeroReady, ", ")
				g.recordIssue(ctx, sc, envoyRep, summaryRep, activeKeys,
					lt.kind, ns, name, ciliumEnvoyReasonZeroReadyEndpoints, detail,
					corev1.ObjectReference{
						APIVersion: "cilium.io/v2",
						Kind:       lt.kind,
						Namespace:  ns,
						Name:       name,
						UID:        u.GetUID(),
					})
			}
		}
	}
}

func (g *ciliumEnvoyConfigGuard) auditEnvoyPods(
	ctx context.Context,
	sc *probefw.SweepContext,
	envoyRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	activeKeys map[string]bool,
	heldKeys map[string]bool,
) {
	if sc.Deps == nil || sc.Deps.CS == nil {
		return
	}
	pods, err := sc.Deps.AllPods(ctx)
	if err != nil {
		pred := func(_ string, lv []string) bool {
			return len(lv) >= 4 && lv[0] == "Pod" &&
				(lv[3] == ciliumEnvoyReasonOOMKilled || lv[3] == ciliumEnvoyReasonRestartSpike)
		}
		if apierrors.IsForbidden(err) {
			sc.Log.V(1).Info("cilium-envoy pod audit pod list forbidden (403) — carrying held issues", "error", err)
			envoyRep.CarryLedgerTo(&g.emitted, "pod list forbidden (403)", summaryRep, pred)
			markHeldByPred(&g.emitted, pred, heldKeys)
			return
		}
		sc.Log.Info("WARN: cilium-envoy pod audit failed to list Pods — carrying held issues", "error", err)
		summaryRep.InfraErr(fmt.Errorf("cilium-envoy list pods: %w", err))
		envoyRep.CarryLedgerTo(&g.emitted, "pod list error", summaryRep, pred)
		markHeldByPred(&g.emitted, pred, heldKeys)
		return
	}

	if g.restartHistory == nil {
		g.restartHistory = map[string]int32{}
	}
	seenContainers := map[string]bool{}
	now := sc.Now

	for i := range pods {
		pod := &pods[i]
		if pod.DeletionTimestamp != nil || !isCiliumEnvoyPod(pod) {
			continue
		}
		var oomContainers []string
		var spikeContainers []string

		allStatuses := make([]corev1.ContainerStatus, 0, len(pod.Status.InitContainerStatuses)+len(pod.Status.ContainerStatuses))
		allStatuses = append(allStatuses, pod.Status.InitContainerStatuses...)
		allStatuses = append(allStatuses, pod.Status.ContainerStatuses...)

		for _, cs := range allStatuses {
			cKey := pod.Namespace + "/" + pod.Name + "/" + cs.Name
			seenContainers[cKey] = true
			prev, hasPrev := g.restartHistory[cKey]
			g.restartHistory[cKey] = cs.RestartCount

			if containerRecentlyOOMKilled(cs, now) {
				oomContainers = append(oomContainers, fmt.Sprintf("%s(restarts=%d)", cs.Name, cs.RestartCount))
			}

			crashLoop := cs.State.Waiting != nil && cs.State.Waiting.Reason == "CrashLoopBackOff"
			restartDelta := int32(0)
			if hasPrev && cs.RestartCount > prev {
				restartDelta = cs.RestartCount - prev
			}
			highRecentRestarts := cs.RestartCount >= ciliumEnvoyRestartSpikeAbsMin &&
				cs.LastTerminationState.Terminated != nil &&
				(cs.LastTerminationState.Terminated.FinishedAt.IsZero() ||
					now.Sub(cs.LastTerminationState.Terminated.FinishedAt.Time) <= ciliumEnvoyRestartRecentWindow)

			if crashLoop || restartDelta >= ciliumEnvoyRestartSpikeDelta || highRecentRestarts {
				spikeContainers = append(spikeContainers, fmt.Sprintf("%s(restarts=%d,delta=%d)", cs.Name, cs.RestartCount, restartDelta))
			}
		}

		ref := corev1.ObjectReference{
			APIVersion: "v1",
			Kind:       "Pod",
			Namespace:  pod.Namespace,
			Name:       pod.Name,
			UID:        pod.UID,
		}
		if len(oomContainers) > 0 {
			g.recordIssue(ctx, sc, envoyRep, summaryRep, activeKeys,
				"Pod", pod.Namespace, pod.Name, ciliumEnvoyReasonOOMKilled,
				"cilium-envoy OOMKilled: "+strings.Join(oomContainers, ", "), ref)
		}
		if len(spikeContainers) > 0 {
			g.recordIssue(ctx, sc, envoyRep, summaryRep, activeKeys,
				"Pod", pod.Namespace, pod.Name, ciliumEnvoyReasonRestartSpike,
				"cilium-envoy restart spike: "+strings.Join(spikeContainers, ", "), ref)
		}
	}

	for k := range g.restartHistory {
		if !seenContainers[k] {
			delete(g.restartHistory, k)
		}
	}
}

func (g *ciliumEnvoyConfigGuard) auditEnvoyProm(
	ctx context.Context,
	sc *probefw.SweepContext,
	envoyRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	activeKeys map[string]bool,
	heldKeys map[string]bool,
) {
	if sc.Deps == nil {
		return
	}
	sw := sc.PromSweep(ctx, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: "envoy_memory", Query: ciliumEnvoyMemoryPromQL, Optional: true},
			{Name: "envoy_overload", Query: ciliumEnvoyOverloadPromQL, Optional: true},
		},
	})
	if sw.Skipped() {
		pred := func(_ string, lv []string) bool {
			return len(lv) >= 4 && (lv[3] == ciliumEnvoyReasonMemoryHigh || lv[3] == ciliumEnvoyReasonOverloadActive)
		}
		reason := "prometheus unconfigured"
		if sw.CircuitOpen {
			reason = "prometheus circuit open"
		}
		envoyRep.CarryLedgerTo(&g.emitted, reason, summaryRep, pred)
		markHeldByPred(&g.emitted, pred, heldKeys)
		return
	}

	memRes := sw.At(0)
	if memRes.Err != nil {
		sc.Log.V(1).Info("cilium-envoy memory PromQL query failed — carrying held series", "error", memRes.Err)
		pred := func(_ string, lv []string) bool {
			return len(lv) >= 4 && lv[3] == ciliumEnvoyReasonMemoryHigh
		}
		envoyRep.CarryLedgerTo(&g.emitted, "envoy memory query error", summaryRep, pred)
		markHeldByPred(&g.emitted, pred, heldKeys)
	} else {
		for _, s := range memRes.Samples {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= ciliumEnvoyMemoryRatioThresh {
				continue
			}
			ns := cmp.Or(s.Namespace(), "kube-system")
			podName := cmp.Or(s.Pod(), "cilium-envoy")
			g.recordIssue(ctx, sc, envoyRep, summaryRep, activeKeys,
				"Pod", ns, podName, ciliumEnvoyReasonMemoryHigh,
				fmt.Sprintf("cilium-envoy memory working set at %.1f%% of limit (>85%%)", s.Value*100),
				corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  ns,
					Name:       podName,
				})
		}
	}

	ovRes := sw.At(1)
	if ovRes.Err != nil {
		sc.Log.V(1).Info("cilium-envoy overload PromQL query failed — carrying held series", "error", ovRes.Err)
		pred := func(_ string, lv []string) bool {
			return len(lv) >= 4 && lv[3] == ciliumEnvoyReasonOverloadActive
		}
		envoyRep.CarryLedgerTo(&g.emitted, "envoy overload query error", summaryRep, pred)
		markHeldByPred(&g.emitted, pred, heldKeys)
	} else {
		for _, s := range ovRes.Samples {
			if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value <= 0 {
				continue
			}
			ns := cmp.Or(s.Namespace(), "kube-system")
			podName := cmp.Or(s.Pod(), "cilium-envoy")
			g.recordIssue(ctx, sc, envoyRep, summaryRep, activeKeys,
				"Pod", ns, podName, ciliumEnvoyReasonOverloadActive,
				fmt.Sprintf("cilium-envoy overload manager actions active (count=%.0f)", s.Value),
				corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Pod",
					Namespace:  ns,
					Name:       podName,
				})
		}
	}
}

func (g *ciliumEnvoyConfigGuard) recordIssue(
	ctx context.Context,
	sc *probefw.SweepContext,
	envoyRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	activeKeys map[string]bool,
	kind, ns, name, reason, detail string,
	regarding corev1.ObjectReference,
) {
	key := kind + "/" + ns + "/" + name + "/" + reason
	activeKeys[key] = true
	envoyRep.Flag(metrics.CiliumEnvoyConfigIssue, key, []string{kind, ns, name, reason})

	target := name
	if ns != "" {
		target = ns + "/" + name
	}
	summaryRep.Find(fmt.Sprintf("%s %s [%s]: %s", kind, target, reason, detail))

	if g.evented.Has(key) {
		return
	}
	eventNS := regarding.Namespace
	if eventNS == "" {
		eventNS = metav1.NamespaceDefault
	}
	if sc.Deps.CS != nil {
		if err := k8sevents.EmitWarningEvent(ctx, sc.Deps.CS, k8sevents.WarningEvent{
			Name:              k8sevents.TruncatedEventName("cilium-envoy."+name+"."+reason, key, sc.Now),
			Namespace:         eventNS,
			Regarding:         regarding,
			Reason:            ciliumEnvoyEventReason,
			Note:              fmt.Sprintf("%s %s (%s): %s", kind, target, reason, detail),
			ReportingInstance: sc.Check.SpecName(),
			Now:               sc.Now,
		}); err != nil {
			if apierrors.IsForbidden(err) {
				sc.Log.V(1).Info("skip: CiliumEnvoyConfigIssue warning event create forbidden (403) — read-only RBAC",
					"target", target, "reason", reason)
				// Mark key as handled so read-only RBAC does not trigger an
				// infinite Event+Escalate retry loop on every sweep.
				g.evented.Add(key)
			} else {
				sc.Log.Info("WARN: CiliumEnvoyConfigIssue warning event create failed (RBAC?)",
					"target", target, "reason", reason, "error", err)
			}
		} else {
			g.evented.Add(key)
		}
	} else {
		g.evented.Add(key)
	}

	heal.ResolvePolicy(ctx, sc.Deps.Policy).Escalate(ctx, heal.EscalationEvent{
		SourceModule:      CheckNameCiliumPolicyBGPGuard,
		Severity:          "warning",
		GuardrailReason:   "cilium_envoy_" + reason,
		TargetKind:        kind,
		TargetNamespace:   ns,
		TargetName:        name,
		EvidenceSummary:   fmt.Sprintf("%s %s: %s", kind, target, detail),
		ManualRunbookHint: "Inspect CiliumEnvoyConfig/CiliumClusterwideEnvoyConfig backend Services/EndpointSlices and cilium-envoy pod memory/overload logs before making L7 dataplane changes.",
	})
}

func (g *ciliumEnvoyConfigGuard) carryConfigIssues(
	envoyRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
	reason string,
	heldKeys map[string]bool,
) {
	pred := func(_ string, lv []string) bool {
		return len(lv) >= 1 && (lv[0] == "CiliumEnvoyConfig" || lv[0] == "CiliumClusterwideEnvoyConfig")
	}
	envoyRep.CarryLedgerTo(&g.emitted, reason, summaryRep, pred)
	markHeldByPred(&g.emitted, pred, heldKeys)
}

func markHeldByPred(ledger *state.GaugeLedger[string], pred func(string, []string) bool, heldKeys map[string]bool) {
	for k, lv := range ledger.Last() {
		if pred == nil || pred(k, lv) {
			heldKeys[k] = true
		}
	}
}

func isCiliumEnvoyPod(p *corev1.Pod) bool {
	if p == nil || !isCiliumAgentNamespace(p.Namespace) {
		return false
	}
	return strings.HasPrefix(p.Name, "cilium-envoy-") ||
		p.Labels["k8s-app"] == "cilium-envoy" ||
		p.Labels["app.kubernetes.io/name"] == "cilium-envoy"
}

func containerRecentlyOOMKilled(cs corev1.ContainerStatus, now time.Time) bool {
	if cs.State.Terminated != nil && cs.State.Terminated.Reason == "OOMKilled" {
		return true
	}
	if cs.LastTerminationState.Terminated != nil && cs.LastTerminationState.Terminated.Reason == "OOMKilled" {
		fin := cs.LastTerminationState.Terminated.FinishedAt
		return fin.IsZero() || now.Sub(fin.Time) <= ciliumEnvoyOOMRecentWindow
	}
	return false
}

func countReadyEndpointsByService(slicesList []discoveryv1.EndpointSlice) map[string]int {
	counts := make(map[string]int, len(slicesList))
	for i := range slicesList {
		es := &slicesList[i]
		svcName := es.Labels[discoveryv1.LabelServiceName]
		if svcName == "" {
			continue
		}
		key := es.Namespace + "/" + svcName
		for j := range es.Endpoints {
			ep := &es.Endpoints[j]
			if len(ep.Addresses) == 0 {
				continue
			}
			ready := ptr.Deref(ep.Conditions.Ready, true) && !ptr.Deref(ep.Conditions.Terminating, false)
			if ready {
				counts[key] += len(ep.Addresses)
			}
		}
	}
	return counts
}

func extractCECServiceRefs(u *unstructured.Unstructured, defaultNS string) []cecServiceRef {
	seen := map[string]struct{}{}
	var refs []cecServiceRef
	for _, field := range []string{"services", "backendServices"} {
		entries, ok := k8smeta.NestedSlice(u.Object, "spec", field)
		if !ok {
			continue
		}
		for _, raw := range entries {
			m, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			name, _ := k8smeta.NestedString(m, "name")
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			ns, _ := k8smeta.NestedString(m, "namespace")
			ns = strings.TrimSpace(ns)
			if ns == "" {
				ns = defaultNS
			}
			k := ns + "/" + name
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			refs = append(refs, cecServiceRef{namespace: ns, name: name})
		}
	}
	return refs
}
