// linkerd_endpoint_sync_scan.go — the census half of the
// linkerd-endpoint-sync sweep: which namespaces are linkerd-
// injected, which Services are audited, the Ready-vs-live pod-IP
// sets per service, the endpointslice-controller-owned slice
// census, and the per-service desync + stale-slice verdicts the
// emit/heal phases consume. Split out of
// linkerd_endpoint_sync.go — see that file for the check.
package linkerd

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	"k8s.io/apimachinery/pkg/labels"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

// linkerdDesyncScan is one sweep's endpoint-sync census: the
// Services whose EndpointSlice diverged from their Ready pod IPs
// (desynced), the provably-stale managed slices per service
// (staleSlices — the endpoint-sync-heal delete candidates), and
// whether the linkerd control plane is installed (feeds the
// socket-lb-vs-linkerd audit).
type linkerdDesyncScan struct {
	desynced         map[string]*corev1.Service // "ns/name" -> Service
	staleSlices      map[string][]linkerdSliceRef
	linkerdInstalled bool
}

// scanDesync runs the full endpoint-sync census: namespaces opted
// into injection (the only places a desynced EndpointSlice
// actually strands mesh traffic), the audited-Service filter, the
// Ready endpoint addresses per ns/service, and the per-service
// pod-IP divergence test. Converged services clear any persisted
// first-seen stamp so a later desync re-arms the full window —
// a clear failure is a tolerated sub-failure (Warn + continue).
// List failures are Infra — the census cannot be proven.
func (p *linkerdEndpointSyncCheck) scanDesync(ctx context.Context,
	log logr.Logger, now time.Time) (*linkerdDesyncScan, error) {
	nsList, err := p.AllNamespaces(ctx)
	if err != nil {
		return nil, fmt.Errorf("list namespaces: %w", err)
	}
	injected := map[string]bool{}
	// linkerdInstalled feeds the socket-lb-vs-linkerd socket-LB audit — the
	// Cilium config only conflicts while the mesh itself is
	// deployed on this cluster.
	linkerdInstalled := false
	for i := range nsList {
		if nsList[i].Annotations[kube.LinkerdInjectKey] == "enabled" ||
			nsList[i].Labels[kube.LinkerdInjectKey] == "enabled" {
			injected[nsList[i].Name] = true
		}
		if nsList[i].Name == kube.LinkerdNS {
			linkerdInstalled = true
		}
	}

	scan := &linkerdDesyncScan{
		desynced:         map[string]*corev1.Service{},
		staleSlices:      map[string][]linkerdSliceRef{},
		linkerdInstalled: linkerdInstalled,
	}
	if len(injected) == 0 {
		return scan, nil
	}

	svcList, err := p.AllServices(ctx)
	if err != nil {
		return nil, fmt.Errorf("list services: %w", err)
	}
	podList, err := p.AllPods(ctx)
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}
	// Audited services — selector + injected ns (+ the
	// ExternalName/publishNotReady exclusions), the same filter
	// the per-service loop applies. Only their controller-owned
	// slices are delete candidates (endpoint-sync-heal).
	audited := map[string]bool{}
	for i := range svcList {
		svc := &svcList[i]
		if linkerdAuditedService(injected, svc) {
			audited[svc.Namespace+"/"+svc.Name] = true
		}
	}
	// Ready endpoint addresses per ns/service — same source and
	// nil-ready-counts-as-ready convention as the masterless
	// census. Paged like every cluster-wide read in this sweep.
	esReady := map[string]map[string]bool{}
	// managedSlices: "ns/svc" → the service's
	// endpointslice-controller-owned EndpointSlices with their
	// Ready address sets — the endpoint-sync-heal delete candidates.
	managedSlices := map[string][]linkerdSliceRef{}
	slices, err := p.AllEndpointSlices(ctx)
	if err != nil {
		return nil, fmt.Errorf("list endpointslices: %w", err)
	}
	for _, s := range slices {
		if s.AddressType == discoveryv1.AddressTypeFQDN {
			continue
		}
		svc := s.Labels[discoveryv1.LabelServiceName]
		if svc == "" {
			continue
		}
		key := s.Namespace + "/" + svc
		managed := audited[key] &&
			s.Labels[discoveryv1.LabelManagedBy] == linkerdSliceManagedByESC &&
			s.DeletionTimestamp == nil
		var sliceAddrs map[string]bool
		if managed {
			sliceAddrs = map[string]bool{}
		}
		set := esReady[key]
		if set == nil {
			set = map[string]bool{}
			esReady[key] = set
		}
		for _, ep := range s.Endpoints {
			if ep.Conditions.Ready != nil && !*ep.Conditions.Ready {
				continue
			}
			for _, a := range ep.Addresses {
				set[a] = true
				if managed {
					sliceAddrs[a] = true
				}
			}
		}
		if managed {
			managedSlices[key] = append(managedSlices[key],
				linkerdSliceRef{ns: s.Namespace, name: s.Name,
					uid: s.UID, addrs: sliceAddrs})
		}
	}

	podsByNS := map[string][]*corev1.Pod{}
	for i := range podList {
		pod := &podList[i]
		podsByNS[pod.Namespace] = append(podsByNS[pod.Namespace], pod)
	}
	for i := range svcList {
		svc := &svcList[i]
		if !linkerdAuditedService(injected, svc) {
			continue
		}
		sel := labels.SelectorFromSet(svc.Spec.Selector)
		readyIPs := map[string]bool{}
		liveIPs := map[string]bool{}
		readyAgedIPs := map[string]bool{}
		for _, pod := range podsByNS[svc.Namespace] {
			if pod.DeletionTimestamp != nil ||
				pod.Status.Phase == corev1.PodSucceeded ||
				pod.Status.Phase == corev1.PodFailed ||
				!sel.Matches(labels.Set(pod.Labels)) {
				continue
			}
			podIPs := linkerdServicePodIPs(svc, pod)
			if len(podIPs) == 0 {
				continue
			}
			for _, ip := range podIPs {
				liveIPs[ip] = true
			}
			// endpoint-sync-heal: kube.PodReadySince fails closed on a
			// zero LastTransitionTime, but the desync read
			// treats a zero stamp as maximally aged — restore
			// the lenient read for Ready pods (zero →
			// since=zero → the age fuse below always trips).
			since, ready := kube.PodReadySince(pod)
			if !ready && kube.PodReadyCond(pod) {
				since, ready = time.Time{}, true
			}
			if ready {
				for _, ip := range podIPs {
					readyIPs[ip] = true
					// endpoint-sync-heal fuse — only a pod Ready past
					// linkerdSliceHealMinAge counts as "missing"
					// from the slices.
					if now.Sub(since) >= linkerdSliceHealMinAge {
						readyAgedIPs[ip] = true
					}
				}
			}
		}
		key := svc.Namespace + "/" + svc.Name
		if linkerdEndpointSetsDiverge(readyIPs, liveIPs, esReady[key]) {
			scan.desynced[key] = svc
		} else if err := heal.ClearPersistedFirstSeen(ctx, log,
			&p.linkerdDesyncSince, svc,
			kube.AnnoFirstSeenLinkerdEndpointSync, key,
			p.linkerdSvcPatch(svc)); err != nil {
			// CONVERGED services clear any persisted stamp so a
			// later desync re-arms the full window. Tolerated
			// sub-failure — Warn + continue, never fail the
			// sweep; the stamp retries next sweep.
			log.Info("WARN: persisted first-seen clear failed — "+
				"a stale stamp could fast-trip the next desync",
				"service", key, "error", err)
		}
		if stale := staleLinkerdSlices(
			managedSlices[key], readyAgedIPs, liveIPs); len(stale) > 0 {
			scan.staleSlices[key] = stale
		}
	}
	return scan, nil
}

// linkerdServicePodIPs extracts the pod's IP addresses matching svc.Spec.IPFamilies
// (defaulting to the primary IP family when unset on SingleStack/ClusterIP services)
// so dual-stack pods behind a SingleStack Service do not trigger false desyncs.
func linkerdServicePodIPs(svc *corev1.Service, pod *corev1.Pod) []string {
	wantV4, wantV6 := linkerdServiceIPFamilies(svc, pod)
	var out []string
	for _, pip := range pod.Status.PodIPs {
		if pip.IP == "" {
			continue
		}
		if linkerdIPMatchesFamilies(pip.IP, wantV4, wantV6) {
			out = append(out, pip.IP)
		}
	}
	if len(out) == 0 && len(pod.Status.PodIPs) == 0 && pod.Status.PodIP != "" {
		if linkerdIPMatchesFamilies(pod.Status.PodIP, wantV4, wantV6) {
			out = []string{pod.Status.PodIP}
		}
	}
	return out
}

func linkerdServiceIPFamilies(svc *corev1.Service, pod *corev1.Pod) (wantV4, wantV6 bool) {
	if len(svc.Spec.IPFamilies) > 0 {
		for _, fam := range svc.Spec.IPFamilies {
			switch fam {
			case corev1.IPv4Protocol:
				wantV4 = true
			case corev1.IPv6Protocol:
				wantV6 = true
			}
		}
		return wantV4, wantV6
	}
	if svc.Spec.IPFamilyPolicy != nil &&
		(*svc.Spec.IPFamilyPolicy == corev1.IPFamilyPolicyPreferDualStack ||
			*svc.Spec.IPFamilyPolicy == corev1.IPFamilyPolicyRequireDualStack) {
		return true, true
	}
	// IPFamilies unset: infer primary IP family from ClusterIP(s), or from
	// pod's primary IP when SingleStack is requested on a headless Service.
	for _, cip := range append([]string{svc.Spec.ClusterIP}, svc.Spec.ClusterIPs...) {
		if cip == "" || cip == corev1.ClusterIPNone {
			continue
		}
		if addr, err := netip.ParseAddr(cip); err == nil {
			return addr.Is4(), addr.Is6()
		}
	}
	if svc.Spec.IPFamilyPolicy != nil && *svc.Spec.IPFamilyPolicy == corev1.IPFamilyPolicySingleStack {
		primary := pod.Status.PodIP
		if primary == "" && len(pod.Status.PodIPs) > 0 {
			primary = pod.Status.PodIPs[0].IP
		}
		if addr, err := netip.ParseAddr(primary); err == nil {
			return addr.Is4(), addr.Is6()
		}
	}
	return true, true
}

func linkerdIPMatchesFamilies(ip string, wantV4, wantV6 bool) bool {
	if wantV4 && wantV6 {
		return true
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return (addr.Is4() && wantV4) || (addr.Is6() && wantV6)
}
