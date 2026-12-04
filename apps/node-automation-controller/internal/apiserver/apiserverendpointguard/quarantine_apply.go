// quarantine_apply.go — the dual-path mutation phase of
// apiserver-endpoint-guard, split out of run() per the
// stateful_masterless_services.go → *_heals.go collector precedent.
// Which branch runs is decided by run()'s SSOT resolution
// (endpoint_ssot.go); the pure Endpoints/EndpointSlice edit helpers
// and the quarantine annotation stamp live in quarantine_mutation.go.
//
// Both appliers mutate the shared quarantinedIPs set IN PLACE as they
// log each action — run() reads the post-mutation set for the
// "sweep done" log line and re-clones it into g.memQuarantine. A
// returned error therefore means partial persistence exactly as
// before the split: the SSOT update failed mid-branch, run() skips
// the memQuarantine sync, and the next cycle re-decides from live
// state.
package apiserverendpointguard

import (
	"context"
	"fmt"
	"maps"
	"reflect"

	"github.com/go-logr/logr"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/util/retry"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

// applySliceQuarantine is the EndpointSlice-SSOT mutation path (>=1.33
// self-managed clusters): toRemove/toAdd are applied to deep copies of
// every resolved slice, the quarantine annotation is stamped on the
// primary (copies[0]), and each dirty slice is Updated — including the
// primary even when its endpoint set was untouched, because only it
// carries the annotation. The first update failure is returned: the
// periodic loop meters it and the next cycle retries the whole
// decision.
func (g *apiServerEndpointGuard) applySliceQuarantine(ctx context.Context, log logr.Logger,
	epsList []*discoveryv1.EndpointSlice, toRemove, toAdd []string,
	quarantinedIPs map[string]bool, quarantinedPorts map[string]string,
	portByIP map[string]string, healthyActive int) (bool, error) {

	copies := deepCopySlices(epsList)
	dirty := make([]bool, len(copies))
	nextQuarantined := maps.Clone(quarantinedIPs)
	nextPorts := maps.Clone(quarantinedPorts)
	if nextPorts == nil {
		nextPorts = map[string]string{}
	}
	for _, ip := range toRemove {
		nextQuarantined[ip] = true
		if p := portByIP[ip]; p != "" {
			nextPorts[ip] = p
		}
		log.Info("QUARANTINE: wedged apiserver pulled from kubernetes EndpointSlice",
			"ip", ip, "remainingHealthy", healthyActive)
		for i := range copies {
			if removeSliceIP(copies[i], ip) {
				dirty[i] = true
			}
		}
	}
	for _, ip := range toAdd {
		if i := sliceIdxForIPPort(copies, ip, portByIP[ip]); i >= 0 && addSliceIP(copies[i], ip) {
			dirty[i] = true
		}
		delete(nextQuarantined, ip)
		delete(nextPorts, ip)
		log.Info("RE-ADD: recovered apiserver back in kubernetes EndpointSlice", "ip", ip)
	}
	for ip := range nextPorts {
		if !nextQuarantined[ip] {
			delete(nextPorts, ip)
		}
	}
	// The primary always carries the annotation — persist it whenever
	// its endpoint set or annotations differ from live state. Clear any
	// stale quarantine annotation on secondary slices so recovered IPs
	// cannot be resurrected by multi-slice annotation aggregation.
	writeQuarantineAnnotation(copies[0], nextQuarantined)
	writeQuarantinePortsAnnotation(copies[0], nextPorts)
	if !reflect.DeepEqual(copies[0], epsList[0]) {
		dirty[0] = true
	}
	for i := 1; i < len(copies); i++ {
		if _, has := copies[i].Annotations[endpointGuardAnno]; has {
			delete(copies[i].Annotations, endpointGuardAnno)
			dirty[i] = true
		}
		if _, has := copies[i].Annotations[endpointGuardPortsAnno]; has {
			delete(copies[i].Annotations, endpointGuardPortsAnno)
			dirty[i] = true
		}
	}
	mutate := func(target *discoveryv1.EndpointSlice, idx int) {
		for _, ip := range toRemove {
			removeSliceIP(target, ip)
		}
		for _, ip := range toAdd {
			if sliceIdxForIPPort(copies, ip, portByIP[ip]) == idx {
				addSliceIP(target, ip)
			}
		}
		if idx == 0 {
			writeQuarantineAnnotation(target, nextQuarantined)
			writeQuarantinePortsAnnotation(target, nextPorts)
		} else {
			delete(target.Annotations, endpointGuardAnno)
			delete(target.Annotations, endpointGuardPortsAnno)
		}
	}
	errs, suppressed := g.updateDirtySlices(ctx, copies, dirty, true, mutate)
	for _, err := range errs {
		if err != nil {
			return false, err
		}
	}
	if suppressed {
		return true, nil
	}
	clear(quarantinedIPs)
	maps.Copy(quarantinedIPs, nextQuarantined)
	clear(quarantinedPorts)
	maps.Copy(quarantinedPorts, nextPorts)
	return false, nil
}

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
	ep *unstructured.Unstructured, toRemove, toAdd []string,
	quarantinedIPs map[string]bool, quarantinedPorts map[string]string,
	portByIP map[string]string, healthyActive int,
	sliceCopies []*discoveryv1.EndpointSlice, sliceDirty []bool) (bool, error) {

	nextQuarantined := maps.Clone(quarantinedIPs)
	nextPorts := maps.Clone(quarantinedPorts)
	if nextPorts == nil {
		nextPorts = map[string]string{}
	}
	mutated := ep.DeepCopy()
	for _, ip := range toRemove {
		removeEndpointIP(mutated, ip)
		nextQuarantined[ip] = true
		if p := portByIP[ip]; p != "" {
			nextPorts[ip] = p
		}
		log.Info("QUARANTINE: wedged apiserver pulled from kubernetes endpoints",
			"ip", ip, "remainingHealthy", healthyActive)
	}
	for _, ip := range toAdd {
		addEndpointIPForPort(mutated, ip, portByIP[ip])
		delete(nextQuarantined, ip)
		delete(nextPorts, ip)
		log.Info("RE-ADD: recovered apiserver back in kubernetes endpoints", "ip", ip)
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
			for _, ip := range toRemove {
				removeEndpointIP(m, ip)
			}
			for _, ip := range toAdd {
				addEndpointIPForPort(m, ip, portByIP[ip])
			}
			writeQuarantineAnnotation(m, nextQuarantined)
			writeQuarantinePortsAnnotation(m, nextPorts)
			if reflect.DeepEqual(m.Object, fresh.Object) {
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

	// EndpointSlices converge to the FULL quarantine set (not just
	// this cycle's removals) so a slice update that failed earlier
	// is retried instead of leaving a wedged IP routable forever.
	// On hosted planes the mirror controller propagates the
	// Endpoints write itself within ~1s — this write just wins the
	// race when propagation lags. The diff itself was computed
	// above against the actual slice contents — reaching this
	// block on drift alone repairs the slice without touching
	// the Endpoints object at all.
	mutate := func(target *discoveryv1.EndpointSlice, idx int) {
		for ip := range nextQuarantined {
			removeSliceIP(target, ip)
		}
		for _, ip := range toAdd {
			if sliceIdxForIPPort(sliceCopies, ip, portByIP[ip]) == idx {
				addSliceIP(target, ip)
			}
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

// updateDirtySlices Updates every dirty slice copy. Each write is
// wrapped in retry.RetryOnConflict so 409 races against the
// apiserver's endpoint reconciler / endpointslicemirroring controller
// re-GET fresh slice state, replay mutate(target, i), and skip no-op
// updates rather than dropping or failing the write. Returns per-slice
// errors and whether any dirty slice was suppressed by dry-run/self-heal
// (stopOnErr stops at the first failure on the EndpointSlice-SSOT path).
func (g *apiServerEndpointGuard) updateDirtySlices(ctx context.Context,
	copies []*discoveryv1.EndpointSlice, dirty []bool, stopOnErr bool,
	mutate func(target *discoveryv1.EndpointSlice, idx int)) ([]error, bool) {
	errs := make([]error, len(copies))
	slicesClient := g.cs.DiscoveryV1().EndpointSlices(endpointGuardNS)
	anySuppressed := false
	for i, s := range copies {
		if !dirty[i] {
			continue
		}
		first := true
		sliceSuppressed := false
		err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			target := s
			if !first {
				fresh, err := slicesClient.Get(ctx, s.Name, metav1.GetOptions{})
				if err != nil {
					return err
				}
				target = fresh.DeepCopy()
				mutate(target, i)
				if reflect.DeepEqual(target, fresh) {
					sliceSuppressed = false
					return nil
				}
			}
			first = false
			executed, err := heal.PatchObject(ctx, heal.MutationOpts{
				CS:     g.cs,
				Obj:    target,
				Action: "update-apiserver-endpointslice",
			}, func(ctx context.Context) error {
				_, uerr := slicesClient.Update(ctx, target, metav1.UpdateOptions{})
				return uerr
			})
			if err == nil {
				sliceSuppressed = !executed
			}
			return err
		})
		if err != nil {
			errs[i] = fmt.Errorf("update endpointslice/%s: %w", s.Name, err)
			if stopOnErr {
				return errs, anySuppressed
			}
		} else if sliceSuppressed {
			anySuppressed = true
		}
	}
	return errs, anySuppressed
}
