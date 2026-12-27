// bgp_selector_policy_audit.go — HeavyCadence (30m) NetworkPolicy and
// CiliumNetworkPolicy blast-radius and vanished-namespace auditor for P08.
package routing

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

// ---------------------------------------------------------------------------
// HeavyCadence (30m) NetworkPolicy / CiliumNetworkPolicy blast-radius audit
// ---------------------------------------------------------------------------

func (st *bgpSelectorPostureState) auditPolicyBlastRadius(
	ctx context.Context,
	sc *probefw.SweepContext,
	installedCRDs map[string]bool,
	crdKnown bool,
	now time.Time,
) {
	if st.heavyCadence.Interval <= 0 && st.heavyCadence.Cycles <= 0 {
		st.heavyCadence.Interval = probefw.HeavyScanInterval
	}
	if st.heavyCadence.StaggerKey == "" {
		st.heavyCadence.StaggerKey = CheckNameBGPSelectorPostureGuard
	}

	var netpolRep probefw.SweepReport
	res := st.heavyCadence.RunIn(ctx, now, func() probefw.Result {
		findings, scanErr := st.scanPoliciesHeavy(ctx, sc, installedCRDs, crdKnown, now)
		if scanErr != nil {
			return probefw.Result{Infra: scanErr}
		}
		st.lastNetpolHits = findings
		return probefw.Result{Pass: true}
	})
	if res.Infra != nil {
		netpolRep.CarryLedgerTo(&st.netpolEmitted, "policy audit error", &sc.Report, nil)
		netpolRep.Close(&st.netpolEmitted, policySelectorOrphanGauge.DeleteLabelValues)
		sc.Report.InfraErr(res.Infra)
		return
	}

	for _, f := range st.lastNetpolHits {
		key := f.kind + "/" + f.ns + "/" + f.name + "/" + f.reason
		netpolRep.Flag(policySelectorOrphanGauge, key, []string{f.kind, f.ns, f.name, f.reason})
		sc.Report.Find(f.detail)
	}
	netpolRep.Close(&st.netpolEmitted, policySelectorOrphanGauge.DeleteLabelValues)
}

func (st *bgpSelectorPostureState) scanPoliciesHeavy(
	ctx context.Context,
	sc *probefw.SweepContext,
	installedCRDs map[string]bool,
	crdKnown bool,
	now time.Time,
) ([]bgpNetpolFinding, error) {
	var nps []networkingv1.NetworkPolicy
	if sc.Deps.CS != nil {
		list, err := sc.Deps.AllNetworkPolicies(ctx)
		if err != nil && !apierrors.IsForbidden(err) && !kube.IsCRDAbsent(err) {
			return nil, fmt.Errorf("list networkpolicies: %w", err)
		}
		nps = list
	}

	var cnps []unstructured.Unstructured
	if sc.Deps.Dyn != nil && (!crdKnown || installedCRDs["cilium.io/ciliumnetworkpolicies"]) {
		list, err := sc.Deps.SafeAllUnstructured(ctx, k8smeta.GVRCiliumNetworkPolicy)
		if err != nil && !apierrors.IsForbidden(err) && !kube.IsCRDAbsent(err) {
			return nil, fmt.Errorf("list ciliumnetworkpolicies: %w", err)
		}
		cnps = list
	}

	if len(nps) == 0 && len(cnps) == 0 {
		st.netpolSeen.Prune(func(string) bool { return false })
		return nil, nil
	}

	nss, nsErr := sc.Deps.AllNamespaces(ctx)
	if nsErr != nil {
		return nil, fmt.Errorf("list namespaces: %w", nsErr)
	}
	liveNS := make(map[string]bool, len(nss))
	for i := range nss {
		liveNS[nss[i].Name] = true
	}

	pods, podErr := sc.Deps.AllPods(ctx)
	if podErr != nil {
		return nil, fmt.Errorf("list pods: %w", podErr)
	}
	runningPodsByNS := map[string][]*corev1.Pod{}
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil || p.Status.Phase != corev1.PodRunning {
			continue
		}
		runningPodsByNS[p.Namespace] = append(runningPodsByNS[p.Namespace], p)
	}

	deps, depErr := sc.Deps.AllDeployments(ctx)
	if depErr != nil {
		return nil, fmt.Errorf("list deployments: %w", depErr)
	}
	zeroTemplateLabelsByNS := map[string][]map[string]string{}
	for i := range deps {
		if deps[i].DeletionTimestamp == nil && deps[i].Spec.Replicas != nil && *deps[i].Spec.Replicas == 0 {
			zeroTemplateLabelsByNS[deps[i].Namespace] = append(zeroTemplateLabelsByNS[deps[i].Namespace], deps[i].Spec.Template.Labels)
		}
	}
	if stss, stsErr := sc.Deps.AllStatefulSets(ctx); stsErr != nil {
		if !apierrors.IsForbidden(stsErr) && !kube.IsCRDAbsent(stsErr) {
			return nil, fmt.Errorf("list statefulsets: %w", stsErr)
		}
	} else {
		for i := range stss {
			if stss[i].DeletionTimestamp == nil && stss[i].Spec.Replicas != nil && *stss[i].Spec.Replicas == 0 {
				zeroTemplateLabelsByNS[stss[i].Namespace] = append(zeroTemplateLabelsByNS[stss[i].Namespace], stss[i].Spec.Template.Labels)
			}
		}
	}

	liveFirstSeen := map[string]bool{}
	var findings []bgpNetpolFinding

	for i := range nps {
		np := &nps[i]
		if np.DeletionTimestamp != nil {
			continue
		}
		if vanished := vanishedNamespacesInK8sNetPol(np, liveNS); len(vanished) > 0 {
			detail := fmt.Sprintf("NetworkPolicy/%s/%s references vanished namespace(s): %s",
				np.Namespace, np.Name, strings.Join(vanished, ","))
			findings = append(findings, bgpNetpolFinding{
				kind: "NetworkPolicy", ns: np.Namespace, name: np.Name,
				reason: netpolReasonVanishedN, detail: detail,
				uid: np.UID, apiVer: networkingv1.SchemeGroupVersion.String(),
			})
		}

		sel, serr := metav1.LabelSelectorAsSelector(&np.Spec.PodSelector)
		if serr != nil {
			continue
		}
		if !anyPodMatches(runningPodsByNS[np.Namespace], sel) &&
			!anyZeroWorkloadMatches(zeroTemplateLabelsByNS[np.Namespace], sel) {
			fsKey := "netpol/NetworkPolicy/" + np.Namespace + "/" + np.Name
			liveFirstSeen[fsKey] = true
			if probefw.Persisted(&st.netpolSeen, fsKey, now, bgpNetpolZeroMinAge, sc.Log) {
				detail := fmt.Sprintf("NetworkPolicy/%s/%s selects 0 running pods (>=%s)",
					np.Namespace, np.Name, bgpNetpolZeroMinAge)
				findings = append(findings, bgpNetpolFinding{
					kind: "NetworkPolicy", ns: np.Namespace, name: np.Name,
					reason: netpolReasonZeroPods, detail: detail,
					uid: np.UID, apiVer: networkingv1.SchemeGroupVersion.String(),
				})
			}
		}
	}

	for i := range cnps {
		u := &cnps[i]
		if u.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := u.GetNamespace(), u.GetName()
		specs := kube.ExtractCiliumSpecs(u)
		if len(specs) == 0 {
			continue
		}

		if vanished := vanishedNamespacesInCiliumPolicy(specs, liveNS); len(vanished) > 0 {
			detail := fmt.Sprintf("CiliumNetworkPolicy/%s/%s references vanished namespace(s): %s",
				ns, name, strings.Join(vanished, ","))
			findings = append(findings, bgpNetpolFinding{
				kind: "CiliumNetworkPolicy", ns: ns, name: name,
				reason: netpolReasonVanishedN, detail: detail,
				uid: u.GetUID(), apiVer: k8smeta.GVRCiliumNetworkPolicy.GroupVersion().String(),
			})
		}

		if !ciliumSpecsTargetPods(specs) {
			continue
		}
		if !anyPodMatchesCiliumSpecs(specs, ns, runningPodsByNS[ns]) &&
			!anyZeroWorkloadMatchesCiliumSpecs(specs, ns, zeroTemplateLabelsByNS[ns]) {
			fsKey := "netpol/CiliumNetworkPolicy/" + ns + "/" + name
			liveFirstSeen[fsKey] = true
			if probefw.Persisted(&st.netpolSeen, fsKey, now, bgpNetpolZeroMinAge, sc.Log) {
				detail := fmt.Sprintf("CiliumNetworkPolicy/%s/%s selects 0 running pods (>=%s)",
					ns, name, bgpNetpolZeroMinAge)
				findings = append(findings, bgpNetpolFinding{
					kind: "CiliumNetworkPolicy", ns: ns, name: name,
					reason: netpolReasonZeroPods, detail: detail,
					uid: u.GetUID(), apiVer: k8smeta.GVRCiliumNetworkPolicy.GroupVersion().String(),
				})
			}
		}
	}

	st.netpolSeen.Prune(func(k string) bool { return liveFirstSeen[k] })

	slices.SortFunc(findings, func(a, b bgpNetpolFinding) int {
		if d := cmp.Compare(a.kind, b.kind); d != 0 {
			return d
		}
		if d := cmp.Compare(a.ns, b.ns); d != 0 {
			return d
		}
		if d := cmp.Compare(a.name, b.name); d != 0 {
			return d
		}
		return cmp.Compare(a.reason, b.reason)
	})
	return findings, nil
}

func anyPodMatches(pods []*corev1.Pod, sel labels.Selector) bool {
	for _, p := range pods {
		if sel.Matches(labels.Set(p.Labels)) {
			return true
		}
	}
	return false
}

func anyZeroWorkloadMatches(templates []map[string]string, sel labels.Selector) bool {
	for _, lbls := range templates {
		if sel.Matches(labels.Set(lbls)) {
			return true
		}
	}
	return false
}

func ciliumSpecsTargetPods(specs []map[string]any) bool {
	for _, sp := range specs {
		if epRaw, ok := sp["endpointSelector"].(map[string]any); ok {
			if hasReservedCiliumSelector(epRaw) {
				continue
			}
			return true
		}
		if sp["nodeSelector"] == nil {
			return true
		}
	}
	return false
}

func hasReservedCiliumSelector(epRaw map[string]any) bool {
	if ml, ok := epRaw["matchLabels"].(map[string]any); ok {
		for k := range ml {
			if strings.HasPrefix(strings.TrimPrefix(k, "k8s:"), "reserved:") {
				return true
			}
		}
	}
	if me, ok := epRaw["matchExpressions"].([]any); ok {
		for _, item := range me {
			if m, ok := item.(map[string]any); ok {
				k, _ := m["key"].(string)
				if strings.HasPrefix(strings.TrimPrefix(k, "k8s:"), "reserved:") {
					return true
				}
			}
		}
	}
	return false
}

func anyPodMatchesCiliumSpecs(specs []map[string]any, ns string, pods []*corev1.Pod) bool {
	for _, p := range pods {
		lbls := labels.Set(p.Labels)
		for _, sp := range specs {
			if kube.CiliumSpecMatchesPod(sp, ns, lbls, false) {
				return true
			}
		}
	}
	return false
}

func anyZeroWorkloadMatchesCiliumSpecs(specs []map[string]any, ns string, templates []map[string]string) bool {
	for _, rawLbls := range templates {
		lbls := labels.Set(rawLbls)
		for _, sp := range specs {
			if kube.CiliumSpecMatchesPod(sp, ns, lbls, false) {
				return true
			}
		}
	}
	return false
}

func vanishedNamespacesInK8sNetPol(np *networkingv1.NetworkPolicy, liveNS map[string]bool) []string {
	var vanished []string
	checkSel := func(sel *metav1.LabelSelector) {
		if sel == nil {
			return
		}
		if name, ok := sel.MatchLabels["kubernetes.io/metadata.name"]; ok && name != "" && !liveNS[name] {
			vanished = append(vanished, name)
		}
		for _, req := range sel.MatchExpressions {
			if req.Key == "kubernetes.io/metadata.name" && req.Operator == metav1.LabelSelectorOpIn && len(req.Values) > 0 {
				anyLive := false
				for _, v := range req.Values {
					if liveNS[v] {
						anyLive = true
						break
					}
				}
				if !anyLive {
					vanished = append(vanished, req.Values...)
				}
			}
		}
	}
	for i := range np.Spec.Ingress {
		for j := range np.Spec.Ingress[i].From {
			checkSel(np.Spec.Ingress[i].From[j].NamespaceSelector)
		}
	}
	for i := range np.Spec.Egress {
		for j := range np.Spec.Egress[i].To {
			checkSel(np.Spec.Egress[i].To[j].NamespaceSelector)
		}
	}
	return dedupeSortedStrings(vanished)
}

func vanishedNamespacesInCiliumPolicy(specs []map[string]any, liveNS map[string]bool) []string {
	var vanished []string
	checkEndpointSel := func(raw map[string]any) {
		if raw == nil {
			return
		}
		if ml, ok := raw["matchLabels"].(map[string]any); ok {
			for _, key := range []string{"k8s:io.kubernetes.pod.namespace", "io.kubernetes.pod.namespace"} {
				if v, ok := ml[key].(string); ok && v != "" && !liveNS[v] {
					vanished = append(vanished, v)
				}
			}
		}
		if me, ok := raw["matchExpressions"].([]any); ok {
			for _, item := range me {
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				k, _ := m["key"].(string)
				k = strings.TrimPrefix(k, "k8s:")
				op, _ := m["operator"].(string)
				if k != "io.kubernetes.pod.namespace" || op != "In" {
					continue
				}
				var vals []string
				if rawVals, ok := m["values"].([]any); ok {
					for _, x := range rawVals {
						if s, ok := x.(string); ok {
							vals = append(vals, s)
						}
					}
				}
				if len(vals) > 0 {
					anyLive := false
					for _, v := range vals {
						if liveNS[v] {
							anyLive = true
							break
						}
					}
					if !anyLive {
						vanished = append(vanished, vals...)
					}
				}
			}
		}
	}

	for _, sp := range specs {
		if ep, ok := sp["endpointSelector"].(map[string]any); ok {
			checkEndpointSel(ep)
		}
		for _, ruleField := range []string{"ingress", "ingressDeny"} {
			rules, _ := sp[ruleField].([]any)
			for _, r := range rules {
				rm, ok := r.(map[string]any)
				if !ok {
					continue
				}
				eps, _ := rm["fromEndpoints"].([]any)
				for _, ep := range eps {
					if em, ok := ep.(map[string]any); ok {
						checkEndpointSel(em)
					}
				}
			}
		}
		for _, ruleField := range []string{"egress", "egressDeny"} {
			rules, _ := sp[ruleField].([]any)
			for _, r := range rules {
				rm, ok := r.(map[string]any)
				if !ok {
					continue
				}
				eps, _ := rm["toEndpoints"].([]any)
				for _, ep := range eps {
					if em, ok := ep.(map[string]any); ok {
						checkEndpointSel(em)
					}
				}
			}
		}
	}
	return dedupeSortedStrings(vanished)
}

func dedupeSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}
