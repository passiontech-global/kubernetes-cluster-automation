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
	"slices"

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
	if len(copies) == 0 {
		return false, nil
	}
	dirty := make([]bool, len(copies))
	nextQuarantined := maps.Clone(quarantinedIPs)
	nextPorts := maps.Clone(quarantinedPorts)
	if nextPorts == nil {
		nextPorts = map[string]string{}
	}
	for _, ip := range toAdd {
		if i := sliceIdxForIPPort(copies, ip, portByIP[ip]); i >= 0 && addSliceIP(copies[i], ip) {
			dirty[i] = true
		}
		delete(nextQuarantined, ip)
		delete(nextPorts, ip)
	}
	for _, ip := range toRemove {
		nextQuarantined[ip] = true
		if p := portByIP[ip]; p != "" {
			nextPorts[ip] = p
		}
		for i := range copies {
			if removeSliceIP(copies[i], ip) {
				dirty[i] = true
			}
		}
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

	outcomes := make([]sliceAttemptOutcome, len(copies))
	mutate := func(target *discoveryv1.EndpointSlice, idx int, live []*discoveryv1.EndpointSlice) {
		out := sliceAttemptOutcome{
			removed:      map[string]bool{},
			aborted:      map[string]bool{},
			sawOtherPeer: map[string]bool{},
		}
		if idx == 0 {
			out.freshQ = parseQuarantineAnnotation(target)
			out.freshP = parseQuarantinePortsAnnotation(target)
		}
		attemptQ := maps.Clone(quarantinedIPs)
		if attemptQ == nil {
			attemptQ = map[string]bool{}
		}
		attemptP := maps.Clone(quarantinedPorts)
		if attemptP == nil {
			attemptP = map[string]string{}
		}
		// Apply re-adds FIRST so recovered backends restore family capacity
		// before evaluating quarantine removals on the live object.
		for _, ip := range toAdd {
			if sIdx := sliceIdxForIPPort(live, ip, portByIP[ip]); sIdx >= 0 && live[sIdx].Name == target.Name {
				addSliceIP(target, ip)
			}
			delete(attemptQ, ip)
			delete(attemptP, ip)
		}
		for _, ip := range toRemove {
			inTarget := slices.Contains(sliceIPs(target), ip)
			routable := routableSliceIPs(live)
			if !hasOtherRoutableInFamily(routable, ip) {
				if inTarget {
					log.Info("WARN: aborting quarantine removal on live EndpointSlice — removing IP would leave address family with <1 routable endpoint",
						"slice", target.Name, "ip", ip)
					out.aborted[ip] = true
				}
				continue
			}
			out.sawOtherPeer[ip] = true
			if removeSliceIP(target, ip) {
				out.removed[ip] = true
			}
			attemptQ[ip] = true
			if p := portByIP[ip]; p != "" {
				attemptP[ip] = p
			}
		}
		for ip := range attemptP {
			if !attemptQ[ip] {
				delete(attemptP, ip)
			}
		}
		if idx == 0 {
			writeQuarantineAnnotation(target, attemptQ)
			writeQuarantinePortsAnnotation(target, attemptP)
			out.primaryQ = attemptQ
			out.primaryP = attemptP
		} else {
			delete(target.Annotations, endpointGuardAnno)
			delete(target.Annotations, endpointGuardPortsAnno)
		}
		outcomes[idx] = out
	}
	errs, statuses, suppressed := g.updateDirtySlicesDetailed(ctx, copies, dirty, true, mutate)
	for _, err := range errs {
		if err != nil {
			return false, err
		}
	}
	anyExecuted := false
	for i, st := range statuses {
		if dirty[i] && st.executed {
			anyExecuted = true
			break
		}
	}
	if suppressed && !anyExecuted {
		return true, nil
	}

	var primaryQ map[string]bool
	var primaryP map[string]string
	if !dirty[0] {
		primaryQ = parseQuarantineAnnotation(epsList[0])
		primaryP = parseQuarantinePortsAnnotation(epsList[0])
	} else if statuses[0].executed {
		primaryQ = outcomes[0].primaryQ
		primaryP = outcomes[0].primaryP
	} else {
		primaryQ = outcomes[0].freshQ
		primaryP = outcomes[0].freshP
	}

	commitQuarantined, commitPorts, finalAdded, finalAborted := settleSliceQuarantineState(
		copies, epsList, dirty, statuses, outcomes,
		quarantinedIPs, quarantinedPorts, toAdd, toRemove, portByIP,
	)

	// Reconcile primary annotations whenever secondary slice mutations diverged
	// from what copies[0] holds (single-slice clusters never need this pass).
	if len(copies) > 1 && (!maps.Equal(primaryQ, commitQuarantined) || !maps.Equal(primaryP, commitPorts)) {
		reconcileExec, reconcileSupp, rerr := g.reconcilePrimarySliceAnnotations(
			ctx, copies[0].Name, commitQuarantined, commitPorts)
		if rerr != nil {
			return false, rerr
		}
		if reconcileSupp && !anyExecuted && !reconcileExec {
			return true, nil
		}
	}

	for _, ip := range finalAdded {
		log.Info("RE-ADD: recovered apiserver back in kubernetes EndpointSlice", "ip", ip)
	}
	for _, ip := range toRemove {
		if finalAborted[ip] {
			continue
		}
		log.Info("QUARANTINE: wedged apiserver pulled from kubernetes EndpointSlice",
			"ip", ip, "remainingHealthy", healthyActive)
	}
	clear(quarantinedIPs)
	maps.Copy(quarantinedIPs, commitQuarantined)
	clear(quarantinedPorts)
	maps.Copy(quarantinedPorts, commitPorts)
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

// liveSliceWithTarget replaces the slice matching target.Name inside siblings
// (or appends target if absent) so per-family routable checks reflect both live
// sibling slices and any pending in-flight edits on target (such as toAdd).
func liveSliceWithTarget(siblings []*discoveryv1.EndpointSlice, target *discoveryv1.EndpointSlice) []*discoveryv1.EndpointSlice {
	out := make([]*discoveryv1.EndpointSlice, 0, len(siblings)+1)
	replaced := false
	for _, s := range siblings {
		if s.Name == target.Name {
			out = append(out, target)
			replaced = true
		} else {
			out = append(out, s)
		}
	}
	if !replaced {
		out = append(out, target)
	}
	return out
}

type sliceAttemptOutcome struct {
	removed      map[string]bool
	aborted      map[string]bool
	sawOtherPeer map[string]bool
	primaryQ     map[string]bool
	primaryP     map[string]string
	freshQ       map[string]bool
	freshP       map[string]string
}

type sliceUpdateStatus struct {
	executed   bool
	suppressed bool
}

// settleSliceQuarantineState computes the committed quarantine set, port map,
// re-added list, and aborted removal set from the settled per-slice execution
// outcomes across all slices.
func settleSliceQuarantineState(
	copies, epsList []*discoveryv1.EndpointSlice,
	dirty []bool,
	statuses []sliceUpdateStatus,
	outcomes []sliceAttemptOutcome,
	quarantinedIPs map[string]bool,
	quarantinedPorts map[string]string,
	toAdd, toRemove []string,
	portByIP map[string]string,
) (map[string]bool, map[string]string, []string, map[string]bool) {
	commitQuarantined := map[string]bool{}
	for ip, q := range quarantinedIPs {
		if q {
			commitQuarantined[ip] = true
		}
	}
	commitPorts := maps.Clone(quarantinedPorts)
	if commitPorts == nil {
		commitPorts = map[string]string{}
	}

	finalAdded := make([]string, 0, len(toAdd))
	for _, ip := range toAdd {
		if targetIdx := sliceIdxForIPPort(copies, ip, portByIP[ip]); targetIdx >= 0 &&
			dirty[targetIdx] && statuses[targetIdx].suppressed {
			continue
		}
		delete(commitQuarantined, ip)
		delete(commitPorts, ip)
		finalAdded = append(finalAdded, ip)
	}

	finalAborted := map[string]bool{}
	for _, ip := range toRemove {
		var removedAny, abortedAny, sawPeerAny, suppressedTarget bool
		for i := range copies {
			if !dirty[i] {
				continue
			}
			if statuses[i].suppressed {
				if slices.Contains(sliceIPs(copies[i]), ip) || slices.Contains(sliceIPs(epsList[i]), ip) {
					suppressedTarget = true
				}
				continue
			}
			if outcomes[i].removed[ip] {
				removedAny = true
			}
			if outcomes[i].aborted[ip] {
				abortedAny = true
			}
			if outcomes[i].sawOtherPeer[ip] {
				sawPeerAny = true
			}
		}
		if removedAny || (!abortedAny && !suppressedTarget && sawPeerAny) {
			commitQuarantined[ip] = true
			if p := portByIP[ip]; p != "" {
				commitPorts[ip] = p
			}
		} else {
			finalAborted[ip] = true
		}
	}
	for ip := range commitPorts {
		if !commitQuarantined[ip] {
			delete(commitPorts, ip)
		}
	}
	return commitQuarantined, commitPorts, finalAdded, finalAborted
}

// reconcilePrimarySliceAnnotations updates the primary slice's quarantine
// annotations to match the committed multi-slice membership outcomes when
// secondary slices diverged from what copies[0] wrote during Pass 1.
func (g *apiServerEndpointGuard) reconcilePrimarySliceAnnotations(
	ctx context.Context, sliceName string,
	commitQuarantined map[string]bool, commitPorts map[string]string,
) (bool, bool, error) {
	slicesClient := g.cs.DiscoveryV1().EndpointSlices(endpointGuardNS)
	var executed, suppressed bool
	err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		fresh, err := slicesClient.Get(ctx, sliceName, metav1.GetOptions{})
		if err != nil {
			return err
		}
		target := fresh.DeepCopy()
		writeQuarantineAnnotation(target, commitQuarantined)
		writeQuarantinePortsAnnotation(target, commitPorts)
		if reflect.DeepEqual(target, fresh) {
			executed, suppressed = false, false
			return nil
		}
		exec, uerr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     g.cs,
			Obj:    target,
			Action: "update-apiserver-endpointslice",
		}, func(ctx context.Context) error {
			_, err := slicesClient.Update(ctx, target, metav1.UpdateOptions{})
			return err
		})
		if uerr == nil {
			executed, suppressed = exec, !exec
		}
		return uerr
	})
	if err != nil {
		return false, false, fmt.Errorf("reconcile endpointslice/%s annotations: %w", sliceName, err)
	}
	return executed, suppressed, nil
}

// updateDirtySlices updates every dirty slice copy. Each write is
// wrapped in retry.RetryOnConflict so probe-window drift or 409 races
// against the apiserver's endpoint reconciler / endpointslicemirroring
// controller re-GET fresh slice + sibling state on every attempt, replay
// mutate(target, i, live), and skip no-op updates rather than dropping
// or failing the write. Returns per-slice errors and whether any dirty
// slice was suppressed by dry-run/self-heal (stopOnErr stops at the
// first failure on the EndpointSlice-SSOT path).
func (g *apiServerEndpointGuard) updateDirtySlices(ctx context.Context,
	copies []*discoveryv1.EndpointSlice, dirty []bool, stopOnErr bool,
	mutate func(target *discoveryv1.EndpointSlice, idx int, live []*discoveryv1.EndpointSlice)) ([]error, bool) {
	errs, _, anySuppressed := g.updateDirtySlicesDetailed(ctx, copies, dirty, stopOnErr, mutate)
	return errs, anySuppressed
}

func (g *apiServerEndpointGuard) updateDirtySlicesDetailed(ctx context.Context,
	copies []*discoveryv1.EndpointSlice, dirty []bool, stopOnErr bool,
	mutate func(target *discoveryv1.EndpointSlice, idx int, live []*discoveryv1.EndpointSlice)) ([]error, []sliceUpdateStatus, bool) {
	errs := make([]error, len(copies))
	statuses := make([]sliceUpdateStatus, len(copies))
	slicesClient := g.cs.DiscoveryV1().EndpointSlices(endpointGuardNS)
	anySuppressed := false
	for i, s := range copies {
		if !dirty[i] {
			continue
		}
		sliceExecuted := false
		sliceSuppressed := false
		err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
			fresh, err := slicesClient.Get(ctx, s.Name, metav1.GetOptions{})
			if err != nil {
				return err
			}
			siblings, err := g.kubernetesSlices(ctx)
			if err != nil {
				return err
			}
			target := fresh.DeepCopy()
			live := liveSliceWithTarget(siblings, target)
			mutate(target, i, live)
			if reflect.DeepEqual(target, fresh) {
				sliceExecuted = false
				sliceSuppressed = false
				return nil
			}
			executed, err := heal.PatchObject(ctx, heal.MutationOpts{
				CS:     g.cs,
				Obj:    target,
				Action: "update-apiserver-endpointslice",
			}, func(ctx context.Context) error {
				_, uerr := slicesClient.Update(ctx, target, metav1.UpdateOptions{})
				return uerr
			})
			if err == nil {
				sliceExecuted = executed
				sliceSuppressed = !executed
			}
			return err
		})
		if err != nil {
			errs[i] = fmt.Errorf("update endpointslice/%s: %w", s.Name, err)
			if stopOnErr {
				return errs, statuses, anySuppressed
			}
		} else {
			statuses[i] = sliceUpdateStatus{
				executed:   sliceExecuted,
				suppressed: sliceSuppressed,
			}
			if sliceSuppressed {
				anySuppressed = true
			}
		}
	}
	return errs, statuses, anySuppressed
}
