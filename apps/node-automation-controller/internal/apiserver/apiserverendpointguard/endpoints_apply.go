// endpoints_apply.go — the corev1 Endpoints-SSOT mutation path (hosted planes,
// <1.33) and address-family routability check of apiserver-endpoint-guard.
// Split from quarantine_apply.go.
//
// Companion file: slice_apply.go (EndpointSlice-SSOT mutation path).
package apiserverendpointguard

import (
	"context"
	"fmt"
	"maps"
	"reflect"
	"slices"

	"github.com/go-logr/logr"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/util/retry"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

// applyEndpointsQuarantine is the corev1 Endpoints-SSOT mutation path
// (hosted planes, <1.33): the unstructured Endpoints object is mutated
// on a deep copy, stamped with the quarantine annotation, and written
// back through the dynamic client — skipped entirely when the
// mutation produced the identical object so a pure slice-repair cycle
// (drift retry) doesn't churn a no-op Endpoints update every sweep.
// The sweep then mirrors the decision onto every drifted EndpointSlice;
// those convergence updates are logged/metered but NOT returned —
// Endpoints already persisted the decision and the next cycle re-applies
// the slice diff.
func (g *apiServerEndpointGuard) applyEndpointsQuarantine(ctx context.Context, log logr.Logger,
	ep *unstructured.Unstructured, epsList []*discoveryv1.EndpointSlice, toRemove, toAdd []string,
	quarantinedIPs map[string]bool, quarantinedPorts map[string]string,
	portByIP map[string]string, healthyActive int) (bool, error) {

	nextQuarantined := maps.Clone(quarantinedIPs)
	nextPorts := maps.Clone(quarantinedPorts)
	if nextPorts == nil {
		nextPorts = map[string]string{}
	}
	mutated := ep.DeepCopy()
	for _, ip := range toAdd {
		addEndpointIPForPort(mutated, ip, portByIP[ip])
		delete(nextQuarantined, ip)
		delete(nextPorts, ip)
	}
	for _, ip := range toRemove {
		if !hasOtherRoutableInFamily(routableEndpointIPs(mutated), ip) {
			continue
		}
		removeEndpointIP(mutated, ip)
		nextQuarantined[ip] = true
		if p := portByIP[ip]; p != "" {
			nextPorts[ip] = p
		}
	}
	for ip := range nextPorts {
		if !nextQuarantined[ip] {
			delete(nextPorts, ip)
		}
	}
	writeQuarantineAnnotation(mutated, nextQuarantined)
	writeQuarantinePortsAnnotation(mutated, nextPorts)
	// Skip the write when the mutation produced the identical
	// object — a pure slice-repair cycle (drift retry) or an
	// already-converged expiry/re-add no-op must not churn a no-op
	// Endpoints update or look like dry-run suppression (H11).
	epExecuted := false
	epSuppressed := false
	var appliedAdded, appliedRemoved []string
	if !reflect.DeepEqual(mutated.Object, ep.Object) {
		err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			// Re-GET inside the retry: the endpointslicemirroring
			// controller (and on >=1.33 the apiserver's own
			// reconciler) rewrites this object constantly — a
			// resourceVersion conflict must re-read and re-apply
			// the quarantine diff, not just replay the stale body.
			fresh, err := g.dyn.Resource(endpointsGVR).Namespace(endpointGuardNS).
				Get(ctx, endpointGuardName, metav1.GetOptions{})
			if err != nil {
				return err
			}
			m := fresh.DeepCopy()
			attemptQ := maps.Clone(quarantinedIPs)
			attemptP := maps.Clone(quarantinedPorts)
			if attemptP == nil {
				attemptP = map[string]string{}
			}
			appliedAdded = appliedAdded[:0]
			appliedRemoved = appliedRemoved[:0]
			// Apply re-adds FIRST so recovered backends restore family capacity
			// before evaluating quarantine removals on the live object.
			for _, ip := range toAdd {
				addEndpointIPForPort(m, ip, portByIP[ip])
				delete(attemptQ, ip)
				delete(attemptP, ip)
				appliedAdded = append(appliedAdded, ip)
			}
			for _, ip := range toRemove {
				if !hasOtherRoutableInFamily(routableEndpointIPs(m), ip) {
					log.Info("WARN: aborting quarantine removal on live Endpoints — removing IP would leave address family with <1 routable endpoint",
						"ip", ip)
					continue
				}
				removeEndpointIP(m, ip)
				attemptQ[ip] = true
				if p := portByIP[ip]; p != "" {
					attemptP[ip] = p
				}
				appliedRemoved = append(appliedRemoved, ip)
			}
			for ip := range attemptP {
				if !attemptQ[ip] {
					delete(attemptP, ip)
				}
			}
			writeQuarantineAnnotation(m, attemptQ)
			writeQuarantinePortsAnnotation(m, attemptP)
			if reflect.DeepEqual(m.Object, fresh.Object) {
				nextQuarantined = attemptQ
				nextPorts = attemptP
				epSuppressed = false
				return nil
			}
			executed, err := heal.PatchObject(ctx, heal.MutationOpts{
				CS:     g.cs,
				Obj:    m,
				Action: "update-apiserver-endpoints",
			}, func(ctx context.Context) error {
				_, uerr := g.dyn.Resource(endpointsGVR).Namespace(endpointGuardNS).
					Update(ctx, m, metav1.UpdateOptions{})
				return uerr
			})
			if err == nil {
				epExecuted = executed
				epSuppressed = !executed
				if executed {
					nextQuarantined = attemptQ
					nextPorts = attemptP
				}
			}
			return err
		})
		if err != nil {
			return false, fmt.Errorf("update endpoints/%s: %w", endpointGuardName, err)
		}
		if epSuppressed {
			return true, nil
		}
	}
	for _, ip := range appliedAdded {
		log.Info("RE-ADD: recovered apiserver back in kubernetes endpoints", "ip", ip)
	}
	for _, ip := range appliedRemoved {
		log.Info("QUARANTINE: wedged apiserver pulled from kubernetes endpoints",
			"ip", ip, "remainingHealthy", healthyActive)
	}

	// EndpointSlices converge to the FULL quarantine set (not just
	// this cycle's removals) so a slice update that failed earlier
	// is retried instead of leaving a wedged IP routable forever.
	// On hosted planes the mirror controller propagates the
	// Endpoints write itself within ~1s — this write just wins the
	// race when propagation lags. Re-compute against the actually
	// committed nextQuarantined set (respecting any live-race aborts).
	sliceCopies, sliceDirty := convergeSlices(epsList, nextQuarantined, toAdd, portByIP)
	mutate := func(target *discoveryv1.EndpointSlice, _ int, live []*discoveryv1.EndpointSlice) {
		for _, ip := range toAdd {
			if sIdx := sliceIdxForIPPort(live, ip, portByIP[ip]); sIdx >= 0 && live[sIdx].Name == target.Name {
				addSliceIP(target, ip)
			}
		}
		for _, ip := range slices.Sorted(maps.Keys(nextQuarantined)) {
			if !slices.Contains(sliceIPs(target), ip) {
				continue
			}
			if !hasOtherRoutableInFamily(routableSliceIPs(live), ip) {
				log.Info("WARN: aborting quarantine removal on live mirror EndpointSlice — removing IP would leave address family with <1 routable endpoint",
					"slice", target.Name, "ip", ip)
				continue
			}
			removeSliceIP(target, ip)
		}
	}
	errs, slicesSuppressed := g.updateDirtySlices(ctx, sliceCopies, sliceDirty, false, mutate)
	for i, err := range errs {
		if err == nil {
			continue
		}
		// Logged/metered, not returned: Endpoints already
		// persisted the decision and the next cycle re-applies
		// the slice diff.
		metrics.IncError(g.queue)
		log.Error(err, "EndpointSlice update failed — retries next cycle",
			"slice", sliceCopies[i].Name)
	}
	if !epExecuted && slicesSuppressed {
		return true, nil
	}
	clear(quarantinedIPs)
	maps.Copy(quarantinedIPs, nextQuarantined)
	clear(quarantinedPorts)
	maps.Copy(quarantinedPorts, nextPorts)
	return false, nil
}

// hasOtherRoutableInFamily reports whether routable contains at least one
// endpoint IP in ip's address family other than ip itself. Used immediately
// before each quarantine removal on live fresh objects so a concurrent race
// cannot leave any address family with zero routable endpoints.
func hasOtherRoutableInFamily(routable map[string]bool, ip string) bool {
	fam := ipAddrFamily(ip)
	for candidate := range routable {
		if candidate != ip && ipAddrFamily(candidate) == fam {
			return true
		}
	}
	return false
}
