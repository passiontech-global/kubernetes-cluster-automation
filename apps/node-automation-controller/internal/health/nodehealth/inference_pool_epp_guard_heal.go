// inference_pool_epp_guard_heal.go — Warning Event emission, bounded wedged
// EPP pod eviction, and resource/condition helpers for inference-pool-epp-guard.
package nodehealth

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *infEPPGuardCheck) emitWarning(ctx context.Context, log logr.Logger, now time.Time, f infEPPFinding) {
	cdKey := "infepp." + f.ns + "." + f.pool + "." + f.reason
	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, infEPPEventCooldown, now, kube.WarningEvent{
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

func infEPPCollectConditions(u *unstructured.Unstructured) map[string]kube.Condition {
	out := map[string]kube.Condition{}
	for _, cond := range kube.Conditions(u.Object, "status", "conditions") {
		out[cond.Type] = cond
	}
	if parents, ok, _ := unstructured.NestedSlice(u.Object, "status", "parents"); ok {
		for _, p := range parents {
			pm, ok := p.(map[string]any)
			if !ok {
				continue
			}
			for _, cond := range kube.Conditions(pm, "conditions") {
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
		ref, ok, _ := unstructured.NestedMap(u.Object, "spec", field)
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
	if sel, ok, _ := unstructured.NestedStringMap(u.Object, "spec", "selector", "matchLabels"); ok && len(sel) > 0 {
		return sel
	}
	if sel, ok, _ := unstructured.NestedStringMap(u.Object, "spec", "selector"); ok && len(sel) > 0 {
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
