// run.go — the sweep entrypoint for apiserver-endpoint-guard: chooses
// between EndpointSlice and Endpoints mode, checks backend health, and
// drives endpoint quarantine or un-quarantine.
package apiserverendpointguard

import (
	"context"
	"fmt"
	"maps"
	"slices"

	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

func (g *apiServerEndpointGuard) run(ctx context.Context) error {
	log := logf.FromContext(ctx)

	preferSlice, verr := g.endpointMode()
	if verr != nil {
		log.Error(verr, "k8s version undetectable — retaining endpoint mode",
			"preferSlice", preferSlice)
	}

	epsList, err := g.kubernetesSlices(ctx)
	if err != nil {
		return fmt.Errorf("list endpointslices for %s/%s: %w",
			endpointGuardNS, endpointGuardName, err)
	}
	var primary *discoveryv1.EndpointSlice
	if len(epsList) > 0 {
		primary = epsList[0]
	}

	var ep *unstructured.Unstructured
	if primary == nil || mirrorManagedSlice(primary) || !preferSlice {
		e, getErr := g.dyn.Resource(endpointsGVR).Namespace(endpointGuardNS).
			Get(ctx, endpointGuardName, metav1.GetOptions{})
		gone, err := kube.ConfirmAbsent(getErr)
		if err != nil {
			return fmt.Errorf("get endpoints %s/%s: %w",
				endpointGuardNS, endpointGuardName, err)
		}
		if !gone {
			ep = e
		}
	}

	useSlice := primary != nil &&
		(ep == nil || (preferSlice && !mirrorManagedSlice(primary)))
	if !useSlice && ep == nil {
		return fmt.Errorf("neither endpoints/%s nor a usable endpointslice exists",
			endpointGuardName)
	}

	var activeIPs []string
	var routableIPs map[string]bool
	var quarantinedIPs map[string]bool
	var quarantinedPorts map[string]string
	var livePorts map[string]string
	var defaultPort string
	if useSlice {
		activeIPs = slicesIPs(epsList)
		routableIPs = routableSliceIPs(epsList)
		quarantinedIPs = parseSliceQuarantineAnnotations(epsList)
		quarantinedPorts = parseSliceQuarantinePortsAnnotations(epsList)
		livePorts, defaultPort = sliceBackendPorts(epsList)
	} else {
		activeIPs = endpointIPs(ep)
		routableIPs = routableEndpointIPs(ep)
		quarantinedIPs = parseQuarantineAnnotation(ep)
		quarantinedPorts = parseQuarantinePortsAnnotation(ep)
		livePorts, defaultPort = endpointsBackendPorts(ep)
		if len(epsList) > 0 {
			slicePorts, sliceDefault := sliceBackendPorts(epsList)
			if livePorts == nil {
				livePorts = map[string]string{}
			}
			for ip, port := range slicePorts {
				if livePorts[ip] == "" {
					livePorts[ip] = port
				}
			}
			if defaultPort == "" {
				defaultPort = sliceDefault
			}
		}
	}
	if defaultPort == "" {
		defaultPort = defaultEndpointGuardPort
	}
	if g.peerHighWater == nil {
		g.peerHighWater = map[string]bool{}
	}
	for _, ip := range activeIPs {
		g.peerHighWater[ip] = true
	}
	persistedQuarantined := maps.Clone(quarantinedIPs)
	persistedPorts := maps.Clone(quarantinedPorts)
	for ip := range g.memQuarantine {
		quarantinedIPs[ip] = true
	}
	effectiveQuarantinedPorts := map[string]string{}
	for ip := range quarantinedIPs {
		switch {
		case quarantinedPorts[ip] != "":
			effectiveQuarantinedPorts[ip] = quarantinedPorts[ip]
		case g.memQuarantinedPorts[ip] != "":
			effectiveQuarantinedPorts[ip] = g.memQuarantinedPorts[ip]
		case g.backendPorts[ip] != "":
			effectiveQuarantinedPorts[ip] = g.backendPorts[ip]
		}
	}
	mergedPorts := maps.Clone(effectiveQuarantinedPorts)
	if mergedPorts == nil {
		mergedPorts = map[string]string{}
	}
	for ip, port := range livePorts {
		if port != "" {
			mergedPorts[ip] = port
			if quarantinedIPs[ip] {
				effectiveQuarantinedPorts[ip] = port
			}
		}
	}
	annoDirty := !maps.Equal(persistedQuarantined, quarantinedIPs)
	if !annoDirty {
		for ip := range quarantinedIPs {
			if persistedPorts[ip] != effectiveQuarantinedPorts[ip] {
				annoDirty = true
				break
			}
		}
	}
	g.backendPorts = mergedPorts
	g.defaultPort = defaultPort
	g.memQuarantine = maps.Clone(quarantinedIPs)
	g.memQuarantinedPorts = maps.Clone(effectiveQuarantinedPorts)
	g.quarantineActive = len(quarantinedIPs) > 0
	allIPs := unionIPs(activeIPs, quarantinedIPs)
	if len(allIPs) == 0 {
		log.Info("sweep done: no controller endpoints")
		return nil
	}

	portByIP := make(map[string]string, len(allIPs))
	for _, ip := range allIPs {
		portByIP[ip] = g.backendPort(ip)
	}

	results, toExpire := g.evaluateBackends(ctx, allIPs, activeIPs, quarantinedIPs)

	allowQuarantineRemovals := maxBackendsPerFamily(allIPs) >= endpointGuardMinBackends
	if !allowQuarantineRemovals && len(quarantinedIPs) == 0 && len(toExpire) == 0 {
		log.Info("sweep done: single-controller cluster — probe only, no edits",
			"backends", allIPs)
		return nil
	}

	reconcilerDriven := primary != nil && !mirrorManagedSlice(primary)
	var peerIPs map[string]bool
	if len(quarantinedIPs) > 0 && !reconcilerDriven {
		peerIPs = g.ssotPeerIPs(ctx, activeIPs)
	}

	toRemove, toAdd, healthyActive := g.decideQuarantine(log, results,
		activeIPs, routableIPs, quarantinedIPs, reconcilerDriven, peerIPs,
		allowQuarantineRemovals)

	qPost := maps.Clone(quarantinedIPs)
	for _, ip := range toRemove {
		qPost[ip] = true
	}
	for _, ip := range toAdd {
		delete(qPost, ip)
	}
	var sliceDirty []bool
	if !useSlice {
		_, sliceDirty = convergeSlices(epsList, qPost, toAdd, portByIP)
	}

	if len(toRemove) == 0 && len(toAdd) == 0 && len(toExpire) == 0 &&
		!slices.Contains(sliceDirty, true) && !annoDirty {
		log.Info("sweep done", "backends", len(allIPs), "healthyActive", healthyActive,
			"quarantined", len(quarantinedIPs))
		return nil
	}

	var suppressed bool
	if useSlice {
		suppressed, err = g.applySliceQuarantine(ctx, log, epsList, toRemove, toAdd,
			quarantinedIPs, effectiveQuarantinedPorts, portByIP, healthyActive)
	} else {
		suppressed, err = g.applyEndpointsQuarantine(ctx, log, ep, epsList, toRemove, toAdd,
			quarantinedIPs, effectiveQuarantinedPorts, portByIP, healthyActive)
	}
	if err != nil {
		return err
	}
	if suppressed {
		log.Info("sweep done", "backends", len(allIPs), "healthyActive", healthyActive,
			"quarantined", len(quarantinedIPs))
		return nil
	}
	g.commitExpiredQuarantine(log, toExpire)
	g.memQuarantine = maps.Clone(quarantinedIPs)
	g.memQuarantinedPorts = maps.Clone(effectiveQuarantinedPorts)
	g.quarantineActive = len(quarantinedIPs) > 0

	log.Info("sweep done", "removed", toRemove, "readded", toAdd,
		"quarantined", slices.Sorted(maps.Keys(quarantinedIPs)))
	return nil
}
