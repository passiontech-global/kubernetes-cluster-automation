// cilium_hairpin_policy_audit.go — observe-only audit check
// "cilium-hairpin-policy-audit" (Wave 3 P3 #13): identifies single-replica
// Services (Ready == 1 endpoint backed by 1 Pod) whose sole backend Pod is
// selected by a strict Ingress CiliumNetworkPolicy,
// CiliumClusterwideNetworkPolicy, or Kubernetes NetworkPolicy that does not
// permit self-ingress (pod hairpinning through its own Service VIP gets
// silently dropped by ingress policy).
//
// Strictly observe-only: emits colocated gauge
// node_automation_cilium_hairpin_policy_risk{namespace,service} and
// ServiceHairpinPolicyDrop Warning Events. Never mutates policies or Services.
package cilium

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/utils/ptr"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// CheckNameCiliumHairpinPolicyAudit is the registry check name for cilium-hairpin-policy-audit.
	CheckNameCiliumHairpinPolicyAudit = "cilium-hairpin-policy-audit"

	hairpinEventReason   = "ServiceHairpinPolicyDrop"
	hairpinEventCooldown = 6 * time.Hour
	hairpinMaxEvents     = 20
)

var ciliumHairpinPolicyRiskGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_cilium_hairpin_policy_risk",
	Help: "1 while a single-replica Service (Ready==1) is selected by a strict Ingress CiliumNetworkPolicy or NetworkPolicy that denies self-ingress hairpin traffic.",
}, []string{"namespace", "service"})

func init() {
	ctrlmetrics.Registry.MustRegister(ciliumHairpinPolicyRiskGauge)
}

type ciliumHairpinPolicyAuditCheck struct{}

type ciliumHairpinTieredCheck struct {
	*probefw.ManagedCheck
}

func (ciliumHairpinTieredCheck) ShedTier() probefw.ShedTier { return probefw.Tier2Posture }

// NewCiliumHairpinPolicyAudit constructs the observe-only
// cilium-hairpin-policy-audit check.
func NewCiliumHairpinPolicyAudit(d *probefw.Deps) probefw.Check {
	c := &ciliumHairpinPolicyAuditCheck{}
	mc := probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameCiliumHairpinPolicyAudit,
		Gauge:         ciliumHairpinPolicyRiskGauge,
		WhyPrefix:     "single-replica Service hairpin ingress policy drop risk: ",
		EventCooldown: hairpinEventCooldown,
		EventMaxSweep: hairpinMaxEvents,
		Run:           c.run,
	})
	return ciliumHairpinTieredCheck{ManagedCheck: mc}
}

func (c *ciliumHairpinPolicyAuditCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	var nps []networkingv1.NetworkPolicy
	npForbidden := false
	if list, err := sc.Deps.AllNetworkPolicies(ctx); err != nil {
		if apierrors.IsForbidden(err) {
			npForbidden = true
		} else if !kube.IsCRDAbsent(err) {
			return sc.CarryInfraFinish("networkpolicy list error", fmt.Errorf("list networkpolicies: %w", err))
		}
	} else {
		nps = list
	}

	var cnps []unstructured.Unstructured
	cnpForbidden := false
	var ccnps []unstructured.Unstructured
	ccnpForbidden := false
	if sc.Deps.Dyn != nil {
		if list, err := sc.Deps.SafeAllUnstructured(ctx, k8smeta.GVRCiliumNetworkPolicy); err != nil {
			if apierrors.IsForbidden(err) {
				cnpForbidden = true
			} else if !kube.IsCRDAbsent(err) {
				return sc.CarryInfraFinish("ciliumnetworkpolicy list error", fmt.Errorf("list ciliumnetworkpolicies: %w", err))
			}
		} else {
			cnps = list
		}
		if list, err := sc.Deps.SafeAllUnstructured(ctx, k8smeta.GVRCiliumClusterwideNetworkPolicy); err != nil {
			if apierrors.IsForbidden(err) {
				ccnpForbidden = true
			} else if !kube.IsCRDAbsent(err) {
				return sc.CarryInfraFinish("ciliumclusterwidenetworkpolicy list error", fmt.Errorf("list ciliumclusterwidenetworkpolicies: %w", err))
			}
		} else {
			ccnps = list
		}
	}

	if npForbidden && ((cnpForbidden && ccnpForbidden) || sc.Deps.Dyn == nil) {
		return sc.CarryFinish("policy list forbidden (403)")
	}
	if len(nps) == 0 && len(cnps) == 0 && len(ccnps) == 0 {
		if npForbidden || cnpForbidden || ccnpForbidden {
			return sc.CarryFinish("partial policy list forbidden (403)")
		}
		return sc.Finish()
	}

	svcs, err := sc.Deps.AllServices(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			return sc.CarryFinish("service list forbidden (403)")
		}
		return sc.CarryInfraFinish("service list error", fmt.Errorf("list services: %w", err))
	}
	epSlices, err := sc.Deps.AllEndpointSlices(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			return sc.CarryFinish("endpointslice list forbidden (403)")
		}
		return sc.CarryInfraFinish("endpointslice list error", fmt.Errorf("list endpointslices: %w", err))
	}
	pods, err := sc.Deps.AllPods(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			return sc.CarryFinish("pod list forbidden (403)")
		}
		return sc.CarryInfraFinish("pod list error", fmt.Errorf("list pods: %w", err))
	}

	// Map each Service to its distinct Ready backing pods from EndpointSlices.
	type svcReadyPods struct {
		podKeys map[string]bool
	}
	readyBySvc := map[string]*svcReadyPods{}
	for i := range epSlices {
		sl := &epSlices[i]
		if sl.DeletionTimestamp != nil {
			continue
		}
		svcName := sl.Labels[discoveryv1.LabelServiceName]
		if svcName == "" {
			continue
		}
		svcKey := sl.Namespace + "/" + svcName
		for j := range sl.Endpoints {
			ep := &sl.Endpoints[j]
			if !ptr.Deref(ep.Conditions.Ready, true) || ptr.Deref(ep.Conditions.Terminating, false) {
				continue
			}
			if ep.TargetRef == nil || ep.TargetRef.Kind != "Pod" || ep.TargetRef.Name == "" {
				continue
			}
			pns := cmp.Or(ep.TargetRef.Namespace, sl.Namespace)
			entry := readyBySvc[svcKey]
			if entry == nil {
				entry = &svcReadyPods{podKeys: map[string]bool{}}
				readyBySvc[svcKey] = entry
			}
			entry.podKeys[pns+"/"+ep.TargetRef.Name] = true
		}
	}

	podByKey := make(map[string]*corev1.Pod, len(pods))
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp == nil {
			podByKey[p.Namespace+"/"+p.Name] = p
		}
	}

	nsLabelsByNS := map[string]labels.Set{}
	if namespaces, nsErr := sc.Deps.AllNamespaces(ctx); nsErr == nil {
		for i := range namespaces {
			ns := &namespaces[i]
			ls := labels.Set{}
			for k, v := range ns.Labels {
				ls[k] = v
			}
			ls[corev1.LabelMetadataName] = ns.Name
			nsLabelsByNS[ns.Name] = ls
		}
	}

	npsByNS := map[string][]*networkingv1.NetworkPolicy{}
	for i := range nps {
		np := &nps[i]
		if np.DeletionTimestamp == nil && networkPolicyAffectsIngress(np) {
			npsByNS[np.Namespace] = append(npsByNS[np.Namespace], np)
		}
	}
	cnpsByNS := map[string][]*unstructured.Unstructured{}
	for i := range cnps {
		u := &cnps[i]
		if u.GetDeletionTimestamp() == nil {
			cnpsByNS[u.GetNamespace()] = append(cnpsByNS[u.GetNamespace()], u)
		}
	}
	var liveCCNPs []*unstructured.Unstructured
	for i := range ccnps {
		u := &ccnps[i]
		if u.GetDeletionTimestamp() == nil {
			liveCCNPs = append(liveCCNPs, u)
		}
	}

	sortedSvcs := slices.Clone(svcs)
	slices.SortFunc(sortedSvcs, func(a, b corev1.Service) int {
		if d := cmp.Compare(a.Namespace, b.Namespace); d != 0 {
			return d
		}
		return cmp.Compare(a.Name, b.Name)
	})

	emittedNow := map[string]bool{}
	for i := range sortedSvcs {
		svc := &sortedSvcs[i]
		if svc.DeletionTimestamp != nil ||
			svc.Spec.Type == corev1.ServiceTypeExternalName ||
			svc.Spec.ClusterIP == corev1.ClusterIPNone ||
			len(svc.Spec.Selector) == 0 {
			continue
		}
		svcKey := svc.Namespace + "/" + svc.Name
		entry := readyBySvc[svcKey]
		if entry == nil || len(entry.podKeys) != 1 {
			continue
		}
		var solePodKey string
		for pk := range entry.podKeys {
			solePodKey = pk
		}
		pod := podByKey[solePodKey]
		if pod == nil || pod.Spec.HostNetwork {
			continue
		}

		blockedBy := hairpinIngressBlockingPolicies(pod, nsLabelsByNS[pod.Namespace], npsByNS[pod.Namespace], cnpsByNS[pod.Namespace], liveCCNPs)
		if len(blockedBy) == 0 {
			continue
		}

		detail := fmt.Sprintf("%s (Ready=1 pod=%s blocked by %s)", svcKey, pod.Name, strings.Join(blockedBy, ","))
		emittedNow[svcKey] = true
		sc.Emit(svcKey, []string{svc.Namespace, svc.Name}, detail)
		if sc.Events != nil && !sc.Events.Capped() {
			sc.Events.Emit(ctx, "hairpin."+svc.Namespace+"."+svc.Name, k8sevents.WarningEvent{
				Namespace: svc.Namespace,
				Regarding: corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Service",
					Namespace:  svc.Namespace,
					Name:       svc.Name,
					UID:        svc.UID,
				},
				Reason: hairpinEventReason,
				Note: fmt.Sprintf("Single-replica Service %s (sole Ready pod %s) is selected by strict Ingress policies [%s] that do not allow self-ingress; pod hairpin traffic via Service VIP may be dropped",
					svcKey, pod.Name, strings.Join(blockedBy, ", ")),
			})
		}
	}

	if npForbidden || cnpForbidden || ccnpForbidden {
		sc.CarryLedgerWhere("partial policy list forbidden (403)", func(k string, _ []string) bool {
			return !emittedNow[k]
		})
	}

	return sc.Finish()
}

func networkPolicyAffectsIngress(np *networkingv1.NetworkPolicy) bool {
	if len(np.Spec.PolicyTypes) == 0 {
		return true // Kubernetes defaults unspecified PolicyTypes to Ingress
	}
	return slices.Contains(np.Spec.PolicyTypes, networkingv1.PolicyTypeIngress)
}

func hairpinIngressBlockingPolicies(
	pod *corev1.Pod,
	nsLabels labels.Set,
	nsNPs []*networkingv1.NetworkPolicy,
	nsCNPs []*unstructured.Unstructured,
	ccnps []*unstructured.Unstructured,
) []string {
	podLabels := labels.Set(pod.Labels)
	var selecting []string
	selfAllowed := false

	for _, np := range nsNPs {
		sel, err := metav1.LabelSelectorAsSelector(&np.Spec.PodSelector)
		if err != nil || !sel.Matches(podLabels) {
			continue
		}
		selecting = append(selecting, "NetworkPolicy/"+np.Name)
		if npIngressAllowsSelf(np, pod.Namespace, nsLabels, podLabels) {
			selfAllowed = true
		}
	}

	for _, u := range nsCNPs {
		specs := kube.ExtractCiliumSpecs(u)
		matched := false
		for _, sp := range specs {
			if _, hasIngress := sp["ingress"]; !hasIngress {
				continue
			}
			if !kube.CiliumSpecMatchesPod(sp, pod.Namespace, podLabels, false) {
				continue
			}
			matched = true
			if ciliumIngressAllowsSelf(sp, pod.Namespace, podLabels) {
				selfAllowed = true
			}
		}
		if matched {
			selecting = append(selecting, "CiliumNetworkPolicy/"+u.GetName())
		}
	}

	for _, u := range ccnps {
		specs := kube.ExtractCiliumSpecs(u)
		matched := false
		for _, sp := range specs {
			if _, hasIngress := sp["ingress"]; !hasIngress {
				continue
			}
			if !kube.CiliumSpecMatchesPod(sp, pod.Namespace, podLabels, true) {
				continue
			}
			matched = true
			if ciliumIngressAllowsSelf(sp, pod.Namespace, podLabels) {
				selfAllowed = true
			}
		}
		if matched {
			selecting = append(selecting, "CiliumClusterwideNetworkPolicy/"+u.GetName())
		}
	}

	if len(selecting) == 0 || selfAllowed {
		return nil
	}
	slices.Sort(selecting)
	return selecting
}

func npIngressAllowsSelf(np *networkingv1.NetworkPolicy, podNS string, nsLabels, podLabels labels.Set) bool {
	effNSLabels := labels.Set{}
	for k, v := range nsLabels {
		effNSLabels[k] = v
	}
	if podNS != "" && effNSLabels[corev1.LabelMetadataName] == "" {
		effNSLabels[corev1.LabelMetadataName] = podNS
	}
	for i := range np.Spec.Ingress {
		rule := &np.Spec.Ingress[i]
		if len(rule.From) == 0 {
			return true // empty `from` allows all sources
		}
		for j := range rule.From {
			peer := &rule.From[j]
			if peer.IPBlock != nil {
				continue
			}
			if peer.NamespaceSelector != nil {
				nsSel, err := metav1.LabelSelectorAsSelector(peer.NamespaceSelector)
				if err != nil || !nsSel.Matches(effNSLabels) {
					continue
				}
			}
			if peer.PodSelector == nil {
				// NamespaceSelector matched self namespace with nil PodSelector -> allows all pods in self namespace.
				if peer.NamespaceSelector != nil {
					return true
				}
				continue
			}
			sel, err := metav1.LabelSelectorAsSelector(peer.PodSelector)
			if err == nil && sel.Matches(podLabels) {
				return true
			}
		}
	}
	return false
}

func ciliumIngressAllowsSelf(sp map[string]any, podNS string, podLabels labels.Set) bool {
	rules, _ := sp["ingress"].([]any)
	for _, raw := range rules {
		rm, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if ents, ok := rm["fromEntities"].([]any); ok {
			for _, e := range ents {
				s, _ := e.(string)
				if s == "all" || s == "cluster" {
					return true
				}
			}
		}
		eps, hasFromEP := rm["fromEndpoints"].([]any)
		if !hasFromEP {
			// A rule with only `toPorts` and no source restrictions allows all sources if no other from* key is set.
			if rm["fromEntities"] == nil && rm["fromCIDR"] == nil && rm["fromCIDRSet"] == nil && rm["fromNodes"] == nil {
				return true
			}
			continue
		}
		for _, ep := range eps {
			em, ok := ep.(map[string]any)
			if !ok {
				continue
			}
			if ciliumEndpointSelectorMatchesPod(em, podNS, podLabels) {
				return true
			}
		}
	}
	return false
}

func ciliumEndpointSelectorMatchesPod(sel map[string]any, podNS string, podLabels labels.Set) bool {
	if len(sel) == 0 {
		return true // empty endpointSelector `{}` matches all endpoints in namespace
	}
	fakeSpec := map[string]any{"endpointSelector": sel}
	return kube.CiliumSpecMatchesPod(fakeSpec, podNS, podLabels, false)
}
