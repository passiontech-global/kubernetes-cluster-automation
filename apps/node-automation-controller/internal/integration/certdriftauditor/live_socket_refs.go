// live_socket_refs.go — discovers Kubernetes Services referenced by TLS
// clientConfig surfaces (MWC/VWC, CRD conversion webhooks, APIServices).
// Split from live_socket_targets.go.
package certdriftauditor

import (
	"context"
	"slices"
	"strings"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// collectReferencedTLSServices returns "namespace/name" → the port the
// reference pins (0 = unspecified, fall back to the Service's TLS port).
// Only the in-cluster clientConfig surfaces this operator can actually
// READ are used: MWC/VWC, CRD conversion and APIService. Ingress and
// HTTPRoute were deliberately dropped — NAC has no RBAC on ingresses
// (a guaranteed 403 that tore down the whole 15m audit) and dialing a
// proxy/L7 backend's Service port does not prove the origin's cert.
func (a *certDriftAuditor) collectReferencedTLSServices(ctx context.Context) (map[string][]int32, error) {
	refs := map[string][]int32{}
	opts := metav1.ListOptions{Limit: kube.DefaultListPageSize, ResourceVersion: "0"}
	log := logf.FromContext(ctx)

	mwcs, vwcs, ok := a.cachedWebhookConfigs()
	if ok {
		addWebhookRefs(refs, mwcs, vwcs)
	} else {
		var err error
		mwcs, err = kube.ListAll(ctx, opts, kube.MutatingWebhookConfigurations(a.cs))
		if err != nil {
			if apierrors.IsForbidden(err) {
				log.Info("skip mutatingwebhookconfigurations: RBAC forbidden", "err", err)
			} else {
				return nil, err
			}
		} else {
			for i := range mwcs {
				addMutatingWebhookRefs(refs, mwcs[i].Webhooks)
			}
		}
		vwcs, err = kube.ListAll(ctx, opts, kube.ValidatingWebhookConfigurations(a.cs))
		if err != nil {
			if apierrors.IsForbidden(err) {
				log.Info("skip validatingwebhookconfigurations: RBAC forbidden", "err", err)
			} else {
				return nil, err
			}
		} else {
			for i := range vwcs {
				addValidatingWebhookRefs(refs, vwcs[i].Webhooks)
			}
		}
	}

	// CRD conversion refs ride the same census as Check A (informer
	// cache first, dynamic fallback). The cache is only warm when run()
	// called auditWebhookCABundles first; standalone unit tests fall
	// back to listCachedCRDs or dynamic ListEach.
	if a.crdRefsCached() {
		for key, ports := range a.cachedCRDRefs() {
			ns, name, ok := strings.Cut(key, "/")
			if !ok {
				continue
			}
			for _, port := range ports {
				putRef(refs, ns, name, port)
			}
		}
	} else if crds, ok := a.listCachedCRDs(ctx); ok {
		for i := range crds {
			collectTypedCRDConversionService(&crds[i], refs)
		}
	} else if a.dyn != nil {
		listErr := kube.ListEach(ctx, metav1.ListOptions{Limit: crdAuditPageSize},
			kube.DynamicPage(a.dyn.Resource(k8smeta.GVRCustomResourceDefinition)),
			func(page []unstructured.Unstructured) error {
				for i := range page {
					collectCRDConversionService(&page[i], refs)
				}
				return nil
			})
		if listErr != nil && !kube.IsCRDAbsent(listErr) && !apierrors.IsForbidden(listErr) {
			return nil, listErr
		}
	}
	if a.apiSvcRefsCached() {
		for key, ports := range a.cachedAPIServiceRefs() {
			ns, name, ok := strings.Cut(key, "/")
			if !ok {
				continue
			}
			for _, port := range ports {
				putRef(refs, ns, name, port)
			}
		}
	} else if a.dyn != nil {
		listErr := kube.ListEach(ctx, opts,
			kube.DynamicPage(a.dyn.Resource(k8smeta.GVRAPIService)),
			func(page []unstructured.Unstructured) error {
				for i := range page {
					collectAPIServiceRef(&page[i], refs)
				}
				return nil
			})
		if listErr != nil && !kube.IsCRDAbsent(listErr) && !apierrors.IsForbidden(listErr) {
			return nil, listErr
		}
	}
	return refs, nil
}

func putRef(refs map[string][]int32, ns, name string, port int32) {
	if ns == "" || name == "" {
		return
	}
	if port <= 0 {
		port = 443
	}
	key := ns + "/" + name
	if !slices.Contains(refs[key], port) {
		refs[key] = append(refs[key], port)
	}
}

func addWebhookRefs(refs map[string][]int32,
	mwcs []admissionv1.MutatingWebhookConfiguration,
	vwcs []admissionv1.ValidatingWebhookConfiguration) {
	for i := range mwcs {
		addMutatingWebhookRefs(refs, mwcs[i].Webhooks)
	}
	for i := range vwcs {
		addValidatingWebhookRefs(refs, vwcs[i].Webhooks)
	}
}

func addMutatingWebhookRefs(refs map[string][]int32, ws []admissionv1.MutatingWebhook) {
	for i := range ws {
		addWebhookServiceRef(refs, ws[i].ClientConfig.Service)
	}
}

func addValidatingWebhookRefs(refs map[string][]int32, ws []admissionv1.ValidatingWebhook) {
	for i := range ws {
		addWebhookServiceRef(refs, ws[i].ClientConfig.Service)
	}
}

func addWebhookServiceRef(refs map[string][]int32, svc *admissionv1.ServiceReference) {
	if svc == nil {
		return
	}
	var port int32 = 443
	if svc.Port != nil && *svc.Port > 0 {
		port = *svc.Port
	}
	putRef(refs, svc.Namespace, svc.Name, port)
}

func collectCRDConversionService(u *unstructured.Unstructured, refs map[string][]int32) {
	strategy, _ := k8smeta.NestedString(u.Object, "spec", "conversion", "strategy")
	if strategy != "Webhook" {
		return
	}
	ns, _ := k8smeta.NestedString(u.Object, "spec", "conversion", "webhook", "clientConfig", "service", "namespace")
	name, _ := k8smeta.NestedString(u.Object, "spec", "conversion", "webhook", "clientConfig", "service", "name")
	port, ok := nestedInt32(u.Object, "spec", "conversion", "webhook", "clientConfig", "service", "port")
	if !ok || port <= 0 {
		port = 443
	}
	putRef(refs, ns, name, port)
}

func collectAPIServiceRef(u *unstructured.Unstructured, refs map[string][]int32) {
	ns, _ := k8smeta.NestedString(u.Object, "spec", "service", "namespace")
	name, _ := k8smeta.NestedString(u.Object, "spec", "service", "name")
	port, ok := nestedInt32(u.Object, "spec", "service", "port")
	if !ok || port <= 0 {
		port = 443
	}
	putRef(refs, ns, name, port)
}

func nestedInt32(obj map[string]any, fields ...string) (int32, bool) {
	v, ok := k8smeta.NestedInt64(obj, fields...)
	if !ok {
		return 0, false
	}
	return int32(v), true
}
