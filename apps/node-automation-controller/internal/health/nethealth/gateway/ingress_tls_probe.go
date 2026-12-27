// ingress_tls_probe.go — SSRF-safe internal TLS dialer and Ingress/Gateway
// probe-target discovery helpers extracted from ingress_tls_drift.go.
package gateway

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

var cgnatIPRange = netip.MustParsePrefix("100.64.0.0/10")

// isInternalDialIP enforces the SSRF guardrail: permits only RFC1918/RFC4193
// private IPs and RFC6598 CGNAT Pod/ClusterIP ranges while rejecting public
// internet IPs, loopback, link-local/IMDS (169.254.0.0/16), multicast, and
// unspecified addresses.
func isInternalDialIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.IsLoopback() || ip.IsMulticast() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	return ip.IsPrivate() || cgnatIPRange.Contains(ip)
}

func defaultIngressTLSDial(ctx context.Context, addr, serverName string) (*x509.Certificate, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid dial address %q: %w", addr, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !isInternalDialIP(ip) {
		return nil, fmt.Errorf("ssrf guardrail: refusing non-internal dial address %q", addr)
	}
	pctx, cancel := context.WithTimeout(ctx, ingressTLSProbeTimeout)
	defer cancel()
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: ingressTLSProbeTimeout},
		Config: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			ServerName:         serverName,
			InsecureSkipVerify: true, //nolint:gosec // G402: internal ClusterIP/PodIP cert serial inspection with explicit SNI
		},
	}
	conn, err := d.DialContext(pctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return nil, errors.New("non-tls connection")
	}
	cs := tc.ConnectionState()
	if len(cs.PeerCertificates) == 0 {
		return nil, errors.New("no peer certificates presented")
	}
	return cs.PeerCertificates[0], nil
}

func (p *ingressHealthGuardCheck) buildIngressTLSProbeTargets(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	ings []networkingv1.Ingress,
	svcs []corev1.Service,
	pods []corev1.Pod,
	seenSecrets map[types.NamespacedName]bool,
	secretVerdicts map[types.NamespacedName]ingressSecretVerdict,
) []ingressTLSProbeTarget {
	classControllers := map[string]string{}
	defaultClass := ""
	ics, icErr := p.AllIngressClasses(ctx)
	if icErr != nil {
		if !apierrors.IsForbidden(icErr) && !kube.IsCRDAbsent(icErr) {
			log.V(1).Info("IngressClass list failed during TLS drift audit", "error", icErr)
		}
	} else {
		for i := range ics {
			ic := &ics[i]
			if ic.DeletionTimestamp != nil {
				continue
			}
			classControllers[ic.Name] = ic.Spec.Controller
			if ic.Annotations[networkingv1.AnnotationIsDefaultIngressClass] == "true" && defaultClass == "" {
				defaultClass = ic.Name
			}
		}
	}

	var targets []ingressTLSProbeTarget
	for i := range ings {
		ing := &ings[i]
		if ing.DeletionTimestamp != nil || len(ing.Spec.TLS) == 0 {
			continue
		}
		className := ""
		if ing.Spec.IngressClassName != nil {
			className = strings.TrimSpace(*ing.Spec.IngressClassName)
		}
		if className == "" {
			className = strings.TrimSpace(ing.Annotations["kubernetes.io/ingress.class"])
		}
		if className == "" {
			className = defaultClass
		}
		controllerName, classExists := classControllers[className]

		ctrlPods := matchIngressControllerPods(pods, className, controllerName, classExists)
		dialAddr, resolvedPods := resolveControllerDialAddr(svcs, ctrlPods, 443)
		if dialAddr == "" {
			continue
		}

		for _, tlsSpec := range ing.Spec.TLS {
			secretName := strings.TrimSpace(tlsSpec.SecretName)
			if secretName == "" || len(tlsSpec.Hosts) == 0 {
				continue
			}
			host := strings.TrimSpace(tlsSpec.Hosts[0])
			if host == "" {
				continue
			}
			secNN := types.NamespacedName{Namespace: ing.Namespace, Name: secretName}
			seenSecrets[secNN] = true
			verdict, ok := secretVerdicts[secNN]
			if !ok || !verdict.valid || verdict.leafCert == nil || !now.Before(verdict.notAfter) {
				continue
			}
			targets = append(targets, ingressTLSProbeTarget{
				kind:           "Ingress",
				ns:             ing.Namespace,
				name:           ing.Name,
				uid:            ing.UID,
				apiVersion:     "networking.k8s.io/v1",
				host:           host,
				dialAddr:       dialAddr,
				secretNS:       ing.Namespace,
				secretName:     secretName,
				secretCert:     verdict.leafCert,
				className:      className,
				controllerName: controllerName,
				controllerPods: resolvedPods,
			})
		}
	}
	return targets
}

func (p *ingressHealthGuardCheck) buildGatewayTLSProbeTargets(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	gws []unstructured.Unstructured,
	svcs []corev1.Service,
	pods []corev1.Pod,
	seenSecrets map[types.NamespacedName]bool,
	secretVerdicts map[types.NamespacedName]ingressSecretVerdict,
) []ingressTLSProbeTarget {
	gcControllers := map[string]string{}
	if p.Dyn != nil {
		if gcs, err := p.SafeAllUnstructured(ctx, k8smeta.GVRGatewayClass); err == nil {
			for i := range gcs {
				ctrlName, _ := k8smeta.NestedString(gcs[i].Object, "spec", "controllerName")
				gcControllers[gcs[i].GetName()] = ctrlName
			}
		}
	}

	var (
		grantsLoaded bool
		grantsErr    bool
		grants       []routeGrant
	)
	crossNSGranted := func(fromNS, toNS, secName string) bool {
		if !grantsLoaded {
			grantsLoaded = true
			if p.Dyn == nil {
				grantsErr = true
			} else {
				loadedAny := false
				forbiddenAny := false
				for _, gvr := range k8smeta.ReferenceGrantGVRs {
					l, err := p.AllUnstructured(ctx, gvr)
					switch {
					case kube.IsCRDAbsent(err):
						continue
					case apierrors.IsForbidden(err):
						forbiddenAny = true
						continue
					case err != nil:
						grantsErr = true
						log.V(1).Info("gateway TLS drift referencegrant list failed (fail closed)",
							"resource", gvr.Resource, "error", err)
					}
					if grantsErr {
						break
					}
					loadedAny = true
					for j := range l {
						grants = append(grants, decodeRouteGrant(&l[j]))
					}
				}
				if forbiddenAny && !loadedAny {
					grantsErr = true
				}
			}
		}
		if grantsErr {
			return false
		}
		for _, g := range grants {
			if g.ns == toNS && g.permitsRef("gateway.networking.k8s.io", "Gateway", fromNS, "", "Secret", secName) {
				return true
			}
		}
		return false
	}

	var targets []ingressTLSProbeTarget
	for i := range gws {
		gw := &gws[i]
		if gw.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := gw.GetNamespace(), gw.GetName()
		className, _ := k8smeta.NestedString(gw.Object, "spec", "gatewayClassName")
		controllerName, classExists := gcControllers[className]
		if !classExists {
			continue
		}
		ctrlPods := matchGatewayControllerPods(pods, ns, name, controllerName, className)

		listeners, _, _ := unstructured.NestedSlice(gw.Object, "spec", "listeners")
		for _, rawL := range listeners {
			lm, ok := rawL.(map[string]any)
			if !ok {
				continue
			}
			proto, _ := lm["protocol"].(string)
			if !strings.EqualFold(proto, "HTTPS") && !strings.EqualFold(proto, "TLS") {
				continue
			}
			host, _ := lm["hostname"].(string)
			host = strings.TrimSpace(host)
			if host == "" {
				continue
			}
			preferredPort := int32(443)
			if pVal, ok := lm["port"].(int64); ok && pVal > 0 && pVal <= 65535 {
				preferredPort = int32(pVal)
			}
			tlsMap, _ := lm["tls"].(map[string]any)
			if tlsMap == nil {
				continue
			}
			certRefs, _ := tlsMap["certificateRefs"].([]any)
			for _, rawRef := range certRefs {
				rm, ok := rawRef.(map[string]any)
				if !ok {
					continue
				}
				groupStr, _ := rm["group"].(string)
				if groupStr != "" && groupStr != "core" {
					continue
				}
				kindStr, _ := rm["kind"].(string)
				if kindStr != "" && kindStr != "Secret" {
					continue
				}
				secName, _ := rm["name"].(string)
				secName = strings.TrimSpace(secName)
				if secName == "" {
					continue
				}
				secNS, _ := rm["namespace"].(string)
				secNS = strings.TrimSpace(secNS)
				if secNS == "" {
					secNS = ns
				}
				if secNS != ns && !crossNSGranted(ns, secNS, secName) {
					continue
				}
				dialAddr, resolvedPods := resolveGatewayDialAddr(svcs, ns, name, ctrlPods, preferredPort)
				if dialAddr == "" {
					continue
				}
				secNN := types.NamespacedName{Namespace: secNS, Name: secName}
				seenSecrets[secNN] = true
				verdict, ok := secretVerdicts[secNN]
				if !ok {
					sec, err := p.GetSecret(ctx, secNS, secName)
					if err != nil {
						if !apierrors.IsNotFound(err) && !apierrors.IsForbidden(err) {
							log.V(1).Info("gateway TLS secret get failed", "secret", secNN.String(), "error", err)
						}
						continue
					}
					if sec == nil {
						continue
					}
					verdict = p.evalIngressTLSSecret(secNN, sec)
					secretVerdicts[secNN] = verdict
				}
				if !verdict.valid || verdict.leafCert == nil || !now.Before(verdict.notAfter) {
					continue
				}
				targets = append(targets, ingressTLSProbeTarget{
					kind:           "Gateway",
					ns:             ns,
					name:           name,
					uid:            gw.GetUID(),
					apiVersion:     "gateway.networking.k8s.io/v1",
					host:           host,
					dialAddr:       dialAddr,
					secretNS:       secNS,
					secretName:     secName,
					secretCert:     verdict.leafCert,
					className:      className,
					controllerName: controllerName,
					controllerPods: resolvedPods,
				})
			}
		}
	}
	return targets
}

func isRunningReadyPod(pod *corev1.Pod) bool {
	return pod.DeletionTimestamp == nil && pod.Status.Phase == corev1.PodRunning && kube.PodReadyCond(pod)
}

func matchIngressControllerPods(pods []corev1.Pod, className, controllerName string, classExists bool) []*corev1.Pod {
	ctrlLower := strings.ToLower(controllerName)
	classLower := strings.ToLower(className)
	var out []*corev1.Pod
	for i := range pods {
		pod := &pods[i]
		if !isRunningReadyPod(pod) {
			continue
		}
		if matchesIngressControllerPod(pod, classLower, ctrlLower, classExists) {
			out = append(out, pod)
		}
	}
	return out
}

func matchesIngressControllerPod(pod *corev1.Pod, classLower, ctrlLower string, classExists bool) bool {
	if !classExists {
		return false
	}
	appName := strings.ToLower(pod.Labels["app.kubernetes.io/name"])
	app := strings.ToLower(pod.Labels["app"])
	comp := strings.ToLower(pod.Labels["app.kubernetes.io/component"])

	switch {
	case strings.Contains(ctrlLower, "ingress-nginx") || classLower == "nginx":
		if (appName == "ingress-nginx" || app == "ingress-nginx") && (comp == "" || comp == "controller") {
			return true
		}
		for i := range pod.Spec.Containers {
			img := strings.ToLower(pod.Spec.Containers[i].Image)
			if strings.Contains(img, "ingress-nginx/controller") || strings.Contains(img, "nginx-ingress-controller") {
				return true
			}
		}
	case strings.Contains(ctrlLower, "traefik") || classLower == "traefik":
		return appName == "traefik" || app == "traefik"
	case strings.Contains(ctrlLower, "haproxy"):
		return strings.Contains(appName, "haproxy") || strings.Contains(app, "haproxy")
	case strings.Contains(ctrlLower, "cilium"):
		return pod.Labels["io.cilium/app"] == "operator" || pod.Labels["k8s-app"] == "cilium-envoy"
	case strings.Contains(ctrlLower, "envoy"):
		return appName == "envoy-gateway" || pod.Labels["control-plane"] == "envoy-gateway"
	case strings.Contains(ctrlLower, "nginx.org"):
		return strings.Contains(appName, "nginx-ingress")
	}
	// Fall back to matching pods by app=<ingressClassName> only when a cluster-
	// scoped IngressClass with that name exists (enforced above).
	if classLower != "" && (appName == classLower || app == classLower || strings.ToLower(pod.Labels["app.kubernetes.io/instance"]) == classLower) {
		return comp == "" || comp == "controller"
	}
	return false
}

func matchGatewayControllerPods(pods []corev1.Pod, gwNS, gwName, controllerName, className string) []*corev1.Pod {
	var out []*corev1.Pod
	for i := range pods {
		pod := &pods[i]
		if !isRunningReadyPod(pod) {
			continue
		}
		if pod.Namespace == gwNS && pod.Labels["gateway.networking.k8s.io/gateway-name"] == gwName {
			out = append(out, pod)
		}
	}
	if len(out) > 0 {
		return out
	}
	for i := range pods {
		pod := &pods[i]
		if !isRunningReadyPod(pod) {
			continue
		}
		switch {
		case controllerName == "io.cilium/gateway-controller":
			if pod.Namespace == "kube-system" && pod.Labels["io.cilium/app"] == "operator" {
				out = append(out, pod)
			}
		case className == "cloudflare-tunnel" || strings.Contains(controllerName, "cloudflare"):
			if pod.Namespace == "cloudflare-tunnel-system" && pod.Labels["app.kubernetes.io/name"] == "cloudflare-tunnel-gateway-controller" {
				out = append(out, pod)
			}
		case controllerName == "gateway.envoyproxy.io/gatewayclass-controller":
			if pod.Namespace == "envoy-gateway-system" && (pod.Labels["control-plane"] == "envoy-gateway" || pod.Labels["app.kubernetes.io/name"] == "envoy-gateway") {
				out = append(out, pod)
			}
		case controllerName == "gateway.nginx.org/nginx-gateway-controller":
			if pod.Namespace == "nginx-gateway" && pod.Labels["app.kubernetes.io/name"] == "nginx-gateway-fabric" {
				out = append(out, pod)
			}
		case controllerName == "istio.io/gateway-controller":
			if pod.Namespace == "istio-system" && pod.Labels["app"] == "istiod" {
				out = append(out, pod)
			}
		}
	}
	return out
}

var knownIngressControllerNamespaces = map[string]bool{
	"ingress-nginx":            true,
	"kube-system":              true,
	"traefik":                  true,
	"traefik-system":           true,
	"haproxy-controller":       true,
	"envoy-gateway-system":     true,
	"nginx-gateway":            true,
	"istio-system":             true,
	"cilium":                   true,
	"cloudflare-tunnel-system": true,
	"gateway-system":           true,
}

func filterPodsByNamespace(pods []*corev1.Pod, ns string) []*corev1.Pod {
	var out []*corev1.Pod
	for _, p := range pods {
		if p != nil && p.Namespace == ns {
			out = append(out, p)
		}
	}
	return out
}

func resolveGatewayDialAddr(svcs []corev1.Service, gwNS, gwName string, ctrlPods []*corev1.Pod, preferredPort int32) (string, []*corev1.Pod) {
	for i := range svcs {
		svc := &svcs[i]
		if svc.Namespace != gwNS || svc.Labels["gateway.networking.k8s.io/gateway-name"] != gwName {
			continue
		}
		if addr := internalServiceDialAddr(svc, preferredPort); addr != "" {
			if sameNS := filterPodsByNamespace(ctrlPods, svc.Namespace); len(sameNS) > 0 {
				return addr, sameNS
			}
			// Control-plane Gateway controllers (e.g. Cilium in kube-system)
			// serve a per-Gateway Service in gwNS while controller pods live in
			// a known controller namespace.
			var known []*corev1.Pod
			for _, p := range ctrlPods {
				if p != nil && knownIngressControllerNamespaces[p.Namespace] {
					known = append(known, p)
				}
			}
			return addr, known
		}
	}
	return resolveControllerDialAddr(svcs, ctrlPods, preferredPort)
}

func resolveControllerDialAddr(svcs []corev1.Service, ctrlPods []*corev1.Pod, preferredPort int32) (string, []*corev1.Pod) {
	// Pass 1 prefers Services in known controller namespaces so a tenant in an
	// alphabetically earlier namespace (e.g. app-a) cannot hijack TLS probes or
	// trigger cross-namespace eviction of real Ingress controller pods.
	for _, onlyKnown := range []bool{true, false} {
		for i := range svcs {
			svc := &svcs[i]
			if onlyKnown && !knownIngressControllerNamespaces[svc.Namespace] {
				continue
			}
			if !onlyKnown && knownIngressControllerNamespaces[svc.Namespace] {
				continue
			}
			if len(svc.Spec.Selector) == 0 {
				continue
			}
			sel := labels.SelectorFromSet(svc.Spec.Selector)
			var matched []*corev1.Pod
			for _, pod := range ctrlPods {
				if pod.Namespace == svc.Namespace && sel.Matches(labels.Set(pod.Labels)) {
					matched = append(matched, pod)
				}
			}
			if len(matched) > 0 {
				if addr := internalServiceDialAddr(svc, preferredPort); addr != "" {
					return addr, matched
				}
			}
		}
	}
	for _, onlyKnown := range []bool{true, false} {
		for _, pod := range ctrlPods {
			if onlyKnown && !knownIngressControllerNamespaces[pod.Namespace] {
				continue
			}
			if !onlyKnown && knownIngressControllerNamespaces[pod.Namespace] {
				continue
			}
			ip, err := netip.ParseAddr(strings.TrimSpace(pod.Status.PodIP))
			if err != nil || !isInternalDialIP(ip) {
				continue
			}
			port := podTLSPort(pod, preferredPort)
			return net.JoinHostPort(ip.String(), strconv.Itoa(int(port))), filterPodsByNamespace(ctrlPods, pod.Namespace)
		}
	}
	return "", nil
}

func internalServiceDialAddr(svc *corev1.Service, preferredPort int32) string {
	if svc.Spec.Type == corev1.ServiceTypeExternalName {
		return ""
	}
	clusterIP := strings.TrimSpace(svc.Spec.ClusterIP)
	if clusterIP == "" || clusterIP == corev1.ClusterIPNone {
		return ""
	}
	ip, err := netip.ParseAddr(clusterIP)
	if err != nil || !isInternalDialIP(ip) {
		return ""
	}
	port := serviceTLSPort(svc, preferredPort)
	if port <= 0 {
		return ""
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
}

func serviceTLSPort(svc *corev1.Service, preferredPort int32) int32 {
	if len(svc.Spec.Ports) == 0 {
		return preferredPort
	}
	for _, p := range svc.Spec.Ports {
		if p.Port == preferredPort && (p.Protocol == "" || p.Protocol == corev1.ProtocolTCP) {
			return p.Port
		}
	}
	for _, p := range svc.Spec.Ports {
		if (p.Port == 443 || p.Port == 8443 || strings.EqualFold(p.Name, "https") || strings.EqualFold(p.Name, "tls")) &&
			(p.Protocol == "" || p.Protocol == corev1.ProtocolTCP) {
			return p.Port
		}
	}
	return 0
}

func podTLSPort(pod *corev1.Pod, preferredPort int32) int32 {
	for i := range pod.Spec.Containers {
		for _, cp := range pod.Spec.Containers[i].Ports {
			if cp.ContainerPort == preferredPort {
				return cp.ContainerPort
			}
		}
	}
	for i := range pod.Spec.Containers {
		for _, cp := range pod.Spec.Containers[i].Ports {
			if cp.ContainerPort == 443 || cp.ContainerPort == 8443 || strings.EqualFold(cp.Name, "https") {
				return cp.ContainerPort
			}
		}
	}
	return preferredPort
}
