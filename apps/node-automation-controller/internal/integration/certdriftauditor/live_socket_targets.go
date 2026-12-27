// live_socket_targets.go — Ready endpoint indexing and TLS probe-target
// construction for Check 5 (live_socket_audit.go).
//
// Companion files: live_socket_refs.go (webhook/CRD/APIService Service refs)
// and live_socket_secrets.go (mounted Secret attribution & X.509 matching).
package certdriftauditor

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

const endpointSliceControllerManagedBy = "endpointslice-controller.k8s.io"

type endpointAddr struct {
	ip      string
	podName string
}

// isSafePodProbeIP rejects loopback, link-local (incl. cloud IMDS
// 169.254.169.254 and fe80::/10), unspecified, multicast, and IPv4-mapped
// equivalents so a spoofed EndpointSlice cannot turn the live TLS prober into
// an SSRF primitive against node/host/metadata endpoints.
func isSafePodProbeIP(raw string) bool {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
		return false
	}
	return true
}

// podOwnsIP reports whether rawIP is a safe probe IP and matches the Pod's
// kubelet-reported Status.PodIP or Status.PodIPs.
func podOwnsIP(pod *corev1.Pod, rawIP string) bool {
	if pod == nil || !isSafePodProbeIP(rawIP) {
		return false
	}
	want, err := netip.ParseAddr(rawIP)
	if err != nil {
		return false
	}
	want = want.Unmap()
	if pod.Status.PodIP != "" {
		if a, err := netip.ParseAddr(pod.Status.PodIP); err == nil && a.Unmap() == want {
			return true
		}
	}
	for i := range pod.Status.PodIPs {
		if a, err := netip.ParseAddr(pod.Status.PodIPs[i].IP); err == nil && a.Unmap() == want {
			return true
		}
	}
	return false
}

func ipFamilyRank(raw string) int {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return 2
	}
	if addr.Unmap().Is4() {
		return 0
	}
	return 1
}

func pickPreferredEndpointIP(addrs []string) string {
	best := ""
	bestRank := 3
	for _, a := range addrs {
		if !isSafePodProbeIP(a) {
			continue
		}
		r := ipFamilyRank(a)
		if r < bestRank || (r == bestRank && a < best) {
			best = a
			bestRank = r
		}
	}
	return best
}

func buildReadyEndpointsMap(slicesList []discoveryv1.EndpointSlice) map[string][]endpointAddr {
	out := map[string][]endpointAddr{}
	for i := range slicesList {
		es := &slicesList[i]
		// Only trust EndpointSlices managed by Kubernetes' built-in
		// endpointslice-controller: user-crafted EndpointSlices can inject
		// arbitrary IPs (IMDS/loopback/internal services) for SSRF.
		if es.Labels[discoveryv1.LabelManagedBy] != endpointSliceControllerManagedBy {
			continue
		}
		svcName := es.Labels[discoveryv1.LabelServiceName]
		if svcName == "" {
			continue
		}
		key := es.Namespace + "/" + svcName
		for j := range es.Endpoints {
			ep := &es.Endpoints[j]
			if ep.Conditions.Ready != nil && !*ep.Conditions.Ready {
				continue
			}
			ip := pickPreferredEndpointIP(ep.Addresses)
			if ip == "" {
				continue
			}
			podName := ""
			if ep.TargetRef != nil && ep.TargetRef.Kind == "Pod" &&
				(ep.TargetRef.Namespace == "" || ep.TargetRef.Namespace == es.Namespace) {
				podName = ep.TargetRef.Name
			}
			out[key] = append(out[key], endpointAddr{ip: ip, podName: podName})
		}
	}
	// Deterministic order per Service (podName, IPv4 before IPv6, IP tie-breaker)
	// so dual-stack EndpointSlice ordering never biases which IP seenPod keeps.
	for k, addrs := range out {
		slices.SortFunc(addrs, func(a, b endpointAddr) int {
			if c := cmp.Compare(a.podName, b.podName); c != 0 {
				return c
			}
			if c := cmp.Compare(ipFamilyRank(a.ip), ipFamilyRank(b.ip)); c != 0 {
				return c
			}
			return cmp.Compare(a.ip, b.ip)
		})
		out[k] = addrs
	}
	return out
}

const liveProbeMaxPodsPerService = 4

type probeCandidate struct {
	pod *corev1.Pod
	ip  string
}

func buildProbeTargets(svc *corev1.Service, knownTLSSvcs map[string][]int32,
	secrets map[secretMetricKey]tlsSecretMeta, podsByNSName map[string]*corev1.Pod,
	podsByNS map[string][]*corev1.Pod, epBySvc map[string][]endpointAddr) []liveProbeTarget {

	if svc.Spec.Type == corev1.ServiceTypeExternalName || len(svc.Spec.Ports) == 0 {
		return nil
	}
	svcKey := svc.Namespace + "/" + svc.Name
	pinnedPorts := knownTLSSvcs[svcKey]
	isKnownRef := len(pinnedPorts) > 0

	var candidates []probeCandidate
	seenPod := map[string]bool{}
	for _, ep := range epBySvc[svcKey] {
		if ep.podName == "" || seenPod[ep.podName] {
			continue
		}
		p := podsByNSName[svc.Namespace+"/"+ep.podName]
		if p != nil && p.DeletionTimestamp == nil && p.Status.Phase == corev1.PodRunning &&
			kube.PodReadyCond(p) && podOwnsIP(p, ep.ip) {
			seenPod[ep.podName] = true
			candidates = append(candidates, probeCandidate{pod: p, ip: ep.ip})
		}
	}
	if len(candidates) == 0 && len(svc.Spec.Selector) > 0 {
		for _, p := range podsByNS[svc.Namespace] {
			if isSafePodProbeIP(p.Status.PodIP) && selectorMatches(svc.Spec.Selector, p.Labels) && !seenPod[p.Name] {
				seenPod[p.Name] = true
				candidates = append(candidates, probeCandidate{pod: p, ip: p.Status.PodIP})
			}
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	// Deterministic order by pod name (and IP tie-breaker) so multi-replica
	// Services probe the same bounded subset across sweeps instead of
	// depending on EndpointSlice order or Go map iteration.
	slices.SortFunc(candidates, func(a, b probeCandidate) int {
		if c := strings.Compare(a.pod.Name, b.pod.Name); c != 0 {
			return c
		}
		return strings.Compare(a.ip, b.ip)
	})

	var targets []liveProbeTarget
	probedPods := 0
	for _, cand := range candidates {
		if probedPods >= liveProbeMaxPodsPerService {
			break
		}
		if cand.ip == "" {
			continue
		}
		mounted := mountedTLSSecrets(cand.pod, secrets)
		if len(mounted) == 0 {
			continue
		}

		// Translate every pinned ServiceReference.Port (including secondary
		// ports on shared Services) into container ports; fall back to
		// resolveServiceTLSPort / first Service port when no pinned port matches
		// svc.Spec.Ports.
		var targetPorts []int32
		seenTargetPort := map[int32]bool{}
		for _, pinnedPort := range pinnedPorts {
			if translated, ok := resolvePinnedServicePort(svc, cand.pod, pinnedPort); ok && translated > 0 {
				if !seenTargetPort[translated] {
					seenTargetPort[translated] = true
					targetPorts = append(targetPorts, translated)
				}
			}
		}
		if len(targetPorts) == 0 {
			port, isTLSPort := resolveServiceTLSPort(svc, cand.pod)
			if !isKnownRef && !isTLSPort {
				continue
			}
			if port <= 0 {
				port = svc.Spec.Ports[0].Port
				if svc.Spec.Ports[0].TargetPort.Type == intstr.Int && svc.Spec.Ports[0].TargetPort.IntVal > 0 {
					port = svc.Spec.Ports[0].TargetPort.IntVal
				}
			}
			targetPorts = []int32{port}
		}
		serverName := svc.Name + "." + svc.Namespace + ".svc"
		// pickServingSecret reports only a real SAN/CN match. Never fall
		// back blindly to mounted[0] even when isKnownRef is true: a pod may
		// mount an unrelated client mTLS Secret while serving an in-memory or
		// Opaque cert; the audit loop still checks matchServedSecret.
		secret, _ := pickServingSecret(mounted, svc.Name, serverName)
		if secret.dnsName != "" && !strings.HasPrefix(secret.dnsName, "*.") {
			serverName = secret.dnsName
		}
		probedPods++
		for _, port := range targetPorts {
			targets = append(targets, liveProbeTarget{
				svc:        *svc,
				pod:        cand.pod,
				ip:         cand.ip,
				port:       port,
				serverName: serverName,
				isKnownRef: isKnownRef,
				secret:     secret,
				secrets:    mounted,
			})
		}
	}
	return targets
}

func selectorMatches(sel, labels map[string]string) bool {
	for k, v := range sel {
		if labels[k] != v {
			return false
		}
	}
	return true
}

// resolvePinnedServicePort translates a ServiceReference.Service.Port
// (the Service-side port) into the container port the endpoint listens
// on. Without this the audit dials podIP:<servicePort> and reports a
// false TLS drift for every webhook whose targetPort differs.
func resolvePinnedServicePort(svc *corev1.Service, pod *corev1.Pod, port int32) (int32, bool) {
	for i := range svc.Spec.Ports {
		if svc.Spec.Ports[i].Port == port {
			return resolveContainerPort(&svc.Spec.Ports[i], pod), true
		}
	}
	return 0, false
}

func resolveServiceTLSPort(svc *corev1.Service, pod *corev1.Pod) (int32, bool) {
	for i := range svc.Spec.Ports {
		sp := &svc.Spec.Ports[i]
		name := strings.ToLower(sp.Name)
		namedTLS := name == "https" || name == "tls" || name == "webhook"
		numTLS := sp.Port == 443 || sp.Port == 8443 || sp.Port == 9443 ||
			(sp.TargetPort.Type == intstr.Int && (sp.TargetPort.IntVal == 443 || sp.TargetPort.IntVal == 8443 || sp.TargetPort.IntVal == 9443))
		if namedTLS || numTLS {
			return resolveContainerPort(sp, pod), true
		}
	}
	return resolveContainerPort(&svc.Spec.Ports[0], pod), false
}

func resolveContainerPort(sp *corev1.ServicePort, pod *corev1.Pod) int32 {
	if sp.TargetPort.Type == intstr.Int && sp.TargetPort.IntVal > 0 {
		return sp.TargetPort.IntVal
	}
	if sp.TargetPort.Type == intstr.String && sp.TargetPort.StrVal != "" {
		for i := range pod.Spec.Containers {
			if port := namedContainerPort(pod.Spec.Containers[i].Ports, sp.TargetPort.StrVal); port > 0 {
				return port
			}
		}
		// Native sidecars (restartPolicy: Always on an initContainer)
		// live for the whole pod and may own the named targetPort —
		// e.g. a service-mesh proxy terminating the Service traffic.
		for i := range pod.Spec.InitContainers {
			ic := &pod.Spec.InitContainers[i]
			if !kube.IsNativeSidecarContainer(*ic) {
				continue
			}
			if port := namedContainerPort(ic.Ports, sp.TargetPort.StrVal); port > 0 {
				return port
			}
		}
	}
	return sp.Port
}

func namedContainerPort(ports []corev1.ContainerPort, name string) int32 {
	for i := range ports {
		if ports[i].Name == name {
			return ports[i].ContainerPort
		}
	}
	return 0
}
