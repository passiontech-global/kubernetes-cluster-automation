// admission_security_webhooks.go — admission/conversion webhook Service
// exposure auditing and NetworkPolicy/CiliumNetworkPolicy ingress
// isolation matching for admission-security-guard.
// Split from admission_security_guard.go.
package security

import (
	"context"
	"fmt"
	"strings"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

type webhookSvcTarget struct {
	namespace string
	name      string
}

type admissionIngressNP struct {
	sel labels.Selector
}

func (c *admissionSecurityGuardCheck) auditWebhookExposure(
	ctx context.Context,
	log logr.Logger,
	em *k8sevents.EventEmitter,
	webhookRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	targets, targetErr := c.collectWebhookServiceTargets(ctx, log, summaryRep)
	if targetErr {
		webhookRep.CarryLedgerTo(&c.webhookEmitted, "webhook target list skipped", summaryRep, nil)
		return
	}
	if len(targets) == 0 {
		return
	}

	resolved := make([]*corev1.Service, 0, len(targets))
	needNetPol := false
	for _, tgt := range targets {
		svc, err := c.Service(ctx, tgt.namespace, tgt.name)
		if err != nil {
			summaryRep.InfraErr(err)
			webhookRep.CarryLedgerTo(&c.webhookEmitted, "webhook service get error", summaryRep, nil)
			return
		}
		if svc == nil {
			continue
		}
		resolved = append(resolved, svc)
		if len(svc.Spec.Selector) > 0 {
			needNetPol = true
		}
	}

	var podsByNS map[string][]*corev1.Pod
	var npsByNS map[string][]admissionIngressNP
	var cnpsByNS map[string][]admissionIngressNP
	var genericCCNPs []admissionIngressNP
	var nsScopedCCNPEPs []map[string]any
	var nsCCNPCache map[string][]admissionIngressNP
	var policySourceBlocked bool

	if needNetPol {
		pods, err := c.AllPods(ctx)
		if err != nil {
			summaryRep.InfraErr(err)
			webhookRep.CarryLedgerTo(&c.webhookEmitted, "pod list error", summaryRep, nil)
			return
		}
		podsByNS = map[string][]*corev1.Pod{}
		for i := range pods {
			p := &pods[i]
			if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
				continue
			}
			podsByNS[p.Namespace] = append(podsByNS[p.Namespace], p)
		}

		var nps []networkingv1.NetworkPolicy
		nps, policySourceBlocked = c.listNetworkPolicies(ctx, log, summaryRep, policySourceBlocked)
		npsByNS = map[string][]admissionIngressNP{}
		for i := range nps {
			np := &nps[i]
			if !kube.NetworkPolicyAffectsIngress(np) {
				continue
			}
			sel, selErr := metav1.LabelSelectorAsSelector(&np.Spec.PodSelector)
			if selErr != nil {
				continue
			}
			npsByNS[np.Namespace] = append(npsByNS[np.Namespace], admissionIngressNP{sel: sel})
		}

		var cnps []unstructured.Unstructured
		cnps, policySourceBlocked = c.listCiliumPolicies(ctx, log, summaryRep, k8smeta.GVRCiliumNetworkPolicy, "CiliumNetworkPolicy", policySourceBlocked)
		cnpsByNS = map[string][]admissionIngressNP{}
		for i := range cnps {
			u := &cnps[i]
			ns := u.GetNamespace()
			if compiled := compileCiliumPoliciesForNS(u, ns, false); len(compiled) > 0 {
				cnpsByNS[ns] = append(cnpsByNS[ns], compiled...)
			}
		}

		var ccnps []unstructured.Unstructured
		ccnps, policySourceBlocked = c.listCiliumPolicies(ctx, log, summaryRep, k8smeta.GVRCiliumClusterwideNetworkPolicy, "CiliumClusterwideNetworkPolicy", policySourceBlocked)
		genericCCNPs, nsScopedCCNPEPs = precompileClusterwideCiliumPolicies(ccnps)
		if len(nsScopedCCNPEPs) > 0 {
			nsCCNPCache = map[string][]admissionIngressNP{}
		}
	}

	for _, svc := range resolved {
		svcKey := svc.Namespace + "/" + svc.Name
		if svc.Spec.Type == corev1.ServiceTypeLoadBalancer ||
			svc.Spec.Type == corev1.ServiceTypeNodePort ||
			len(svc.Spec.ExternalIPs) > 0 {
			reason := "service_externally_exposed"
			webhookRep.Flag(admissionWebhookExposedGauge, svcKey+"/"+reason,
				[]string{svc.Namespace, svc.Name, reason})
			summaryRep.Find(svcKey + " (" + reason + ")")
			c.emitExposureEvent(ctx, em, svc.Namespace,
				corev1.ObjectReference{
					APIVersion: "v1",
					Kind:       "Service",
					Namespace:  svc.Namespace,
					Name:       svc.Name,
					UID:        svc.UID,
				},
				"webhook."+svc.Namespace+"."+svc.Name+"."+reason,
				fmt.Sprintf("admission webhook Service %s is externally exposed (type=%s externalIPs=%v)",
					svcKey, svc.Spec.Type, svc.Spec.ExternalIPs))
		}

		if len(svc.Spec.Selector) == 0 {
			continue
		}
		var nsCCNPs []admissionIngressNP
		if nsCCNPCache != nil {
			var cached bool
			nsCCNPs, cached = nsCCNPCache[svc.Namespace]
			if !cached {
				nsCCNPs = compileCiliumEndpointSelectors(nsScopedCCNPEPs, svc.Namespace)
				nsCCNPCache[svc.Namespace] = nsCCNPs
			}
		}
		if isWebhookServiceIsolated(svc, podsByNS[svc.Namespace], npsByNS[svc.Namespace], cnpsByNS[svc.Namespace], genericCCNPs, nsCCNPs) {
			continue
		}
		reason := "webhook_no_networkpolicy"
		tupleKey := svcKey + "/" + reason
		if policySourceBlocked {
			webhookRep.CarryLedgerTo(&c.webhookEmitted, "policy list skipped", summaryRep, func(k string, _ []string) bool {
				return k == tupleKey
			})
			continue
		}
		webhookRep.Flag(admissionWebhookExposedGauge, tupleKey,
			[]string{svc.Namespace, svc.Name, reason})
		summaryRep.Find(svcKey + " (" + reason + ")")
		c.emitExposureEvent(ctx, em, svc.Namespace,
			corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Service",
				Namespace:  svc.Namespace,
				Name:       svc.Name,
				UID:        svc.UID,
			},
			"webhook."+svc.Namespace+"."+svc.Name+"."+reason,
			fmt.Sprintf("admission webhook Service %s has no NetworkPolicy or CiliumNetworkPolicy ingress isolation", svcKey))
	}
}

func (c *admissionSecurityGuardCheck) collectWebhookServiceTargets(
	ctx context.Context,
	log logr.Logger,
	summaryRep *probefw.SweepReport,
) (targets []webhookSvcTarget, realErr bool) {
	seen := map[string]bool{}
	add := func(ns, name string) {
		if ns == "" || name == "" {
			return
		}
		key := ns + "/" + name
		if c.exemptServices[key] || seen[key] {
			return
		}
		seen[key] = true
		targets = append(targets, webhookSvcTarget{namespace: ns, name: name})
	}

	vwcs, err := c.AllValidatingWebhookConfigurations(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) || kube.IsCRDAbsent(err) {
			log.V(1).Info("ValidatingWebhookConfiguration list skipped", "error", err)
		} else {
			summaryRep.InfraErr(err)
			realErr = true
		}
	} else {
		for i := range vwcs {
			for j := range vwcs[i].Webhooks {
				if svc := vwcs[i].Webhooks[j].ClientConfig.Service; svc != nil {
					add(svc.Namespace, svc.Name)
				}
			}
		}
	}

	mwcs, err := c.AllMutatingWebhookConfigurations(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) || kube.IsCRDAbsent(err) {
			log.V(1).Info("MutatingWebhookConfiguration list skipped", "error", err)
		} else {
			summaryRep.InfraErr(err)
			realErr = true
		}
	} else {
		for i := range mwcs {
			for j := range mwcs[i].Webhooks {
				if svc := mwcs[i].Webhooks[j].ClientConfig.Service; svc != nil {
					add(svc.Namespace, svc.Name)
				}
			}
		}
	}

	if err := c.collectCRDWebhookTargets(ctx, log, add); err != nil {
		summaryRep.InfraErr(err)
		realErr = true
	}

	return targets, realErr
}

func (c *admissionSecurityGuardCheck) collectCRDWebhookTargets(
	ctx context.Context,
	log logr.Logger,
	add func(ns, name string),
) error {
	if c.Dyn == nil && (c.NodeReader == nil || !kube.CRDInformerEnabled()) {
		return nil
	}
	crds, err := c.AllCRDs(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) || kube.IsCRDAbsent(err) {
			log.V(1).Info("CustomResourceDefinition list skipped", "error", err)
			return nil
		}
		return err
	}
	for i := range crds {
		conv := crds[i].Spec.Conversion
		if conv != nil && conv.Strategy == apiextensionsv1.WebhookConverter &&
			conv.Webhook != nil && conv.Webhook.ClientConfig != nil &&
			conv.Webhook.ClientConfig.Service != nil {
			s := conv.Webhook.ClientConfig.Service
			add(s.Namespace, s.Name)
		}
	}
	return nil
}

func (c *admissionSecurityGuardCheck) listNetworkPolicies(
	ctx context.Context,
	log logr.Logger,
	summaryRep *probefw.SweepReport,
	blocked bool,
) ([]networkingv1.NetworkPolicy, bool) {
	nps, err := c.AllNetworkPolicies(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) || kube.IsCRDAbsent(err) {
			log.V(1).Info("NetworkPolicy list skipped", "error", err)
			return nil, true
		}
		summaryRep.InfraErr(err)
		return nil, true
	}
	return nps, blocked
}

func (c *admissionSecurityGuardCheck) listCiliumPolicies(
	ctx context.Context,
	log logr.Logger,
	summaryRep *probefw.SweepReport,
	gvr schema.GroupVersionResource,
	kind string,
	blocked bool,
) ([]unstructured.Unstructured, bool) {
	items, _, errBlocked := c.ListOptionalCRD(ctx, log, gvr, probefw.OptionalCRDOpts{
		Kind:       kind,
		SummaryRep: summaryRep,
	})
	if errBlocked {
		return nil, true
	}
	return items, blocked
}

func isWebhookServiceIsolated(
	svc *corev1.Service,
	nsPods []*corev1.Pod,
	nsNPs []admissionIngressNP,
	nsCNPs []admissionIngressNP,
	genericCCNPs []admissionIngressNP,
	nsCCNPs []admissionIngressNP,
) bool {
	svcSel := labels.SelectorFromSet(svc.Spec.Selector)
	var matchingPods []*corev1.Pod
	for _, p := range nsPods {
		if svcSel.Matches(labels.Set(p.Labels)) {
			matchingPods = append(matchingPods, p)
		}
	}

	for _, group := range [][]admissionIngressNP{nsNPs, nsCNPs, genericCCNPs, nsCCNPs} {
		for _, np := range group {
			if compiledSelectorCoversTarget(np.sel, svc.Spec.Selector, matchingPods) {
				return true
			}
		}
	}

	return false
}

func compiledSelectorCoversTarget(sel labels.Selector, svcSelector map[string]string, matchingPods []*corev1.Pod) bool {
	if len(matchingPods) > 0 {
		for _, p := range matchingPods {
			if !sel.Matches(labels.Set(p.Labels)) {
				return false
			}
		}
		return true
	}
	return sel.Matches(labels.Set(svcSelector))
}

func compileCiliumPoliciesForNS(u *unstructured.Unstructured, ns string, clusterwide bool) []admissionIngressNP {
	var out []admissionIngressNP
	for _, sp := range kube.ExtractCiliumSpecs(u) {
		epRaw, ok := extractIngressCiliumEndpointSelector(sp, clusterwide)
		if !ok {
			continue
		}
		ls, ok := kube.CiliumEndpointSelectorToK8s(epRaw, ns)
		if !ok {
			continue
		}
		sel, err := metav1.LabelSelectorAsSelector(ls)
		if err != nil {
			continue
		}
		out = append(out, admissionIngressNP{sel: sel})
	}
	return out
}

func precompileClusterwideCiliumPolicies(ccnps []unstructured.Unstructured) (generic []admissionIngressNP, nsScoped []map[string]any) {
	for i := range ccnps {
		for _, sp := range kube.ExtractCiliumSpecs(&ccnps[i]) {
			epRaw, ok := extractIngressCiliumEndpointSelector(sp, true)
			if !ok {
				continue
			}
			if ciliumEPReferencesNamespace(epRaw) {
				nsScoped = append(nsScoped, epRaw)
				continue
			}
			ls, ok := kube.CiliumEndpointSelectorToK8s(epRaw, "")
			if !ok {
				continue
			}
			sel, err := metav1.LabelSelectorAsSelector(ls)
			if err != nil {
				continue
			}
			generic = append(generic, admissionIngressNP{sel: sel})
		}
	}
	return generic, nsScoped
}

func compileCiliumEndpointSelectors(eps []map[string]any, ns string) []admissionIngressNP {
	var out []admissionIngressNP
	for _, epRaw := range eps {
		ls, ok := kube.CiliumEndpointSelectorToK8s(epRaw, ns)
		if !ok {
			continue
		}
		sel, err := metav1.LabelSelectorAsSelector(ls)
		if err != nil {
			continue
		}
		out = append(out, admissionIngressNP{sel: sel})
	}
	return out
}

func extractIngressCiliumEndpointSelector(sp map[string]any, clusterwide bool) (map[string]any, bool) {
	if !kube.CiliumSpecHasAnyField(sp, "ingress", "ingressDeny") {
		return nil, false
	}
	if clusterwide && sp["nodeSelector"] != nil && sp["endpointSelector"] == nil {
		return nil, false
	}
	epRaw, hasEP := sp["endpointSelector"].(map[string]any)
	return epRaw, hasEP
}

func ciliumEPReferencesNamespace(raw map[string]any) bool {
	if mlRaw, ok := raw["matchLabels"].(map[string]any); ok {
		for k := range mlRaw {
			if strings.TrimPrefix(k, "k8s:") == "io.kubernetes.pod.namespace" {
				return true
			}
		}
	}
	if exprsRaw, ok := raw["matchExpressions"].([]any); ok {
		for _, item := range exprsRaw {
			if m, ok := item.(map[string]any); ok {
				key, _ := m["key"].(string)
				if strings.TrimPrefix(key, "k8s:") == "io.kubernetes.pod.namespace" {
					return true
				}
			}
		}
	}
	return false
}
