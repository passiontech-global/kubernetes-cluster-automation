// operator_workqueue_scan.go — the per-operator sweep core of the
// operator-workqueue-watchdog check (operator-workqueue-watchdog): the leader-election
// liveness precondition, the CR stuck-signature scan (collect +
// persist first-seen), and the post-scan window maintenance (prune +
// resolved clears + gauge emit). Split out of
// operator_workqueue_watchdog.go — see that file for the check, its
// Run orchestration and the sweep verdict.
package apiserver

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/go-logr/logr"
	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

// opResolvedObj is one CR evaluated non-stuck this sweep, held for
// the post-scan persisted first-seen clear — see the resolved map in
// scanOperatorResources for why the clear is deferred (shared-GVR
// sibling signatures under BUG-C5).
type opResolvedObj struct {
	o      *unstructured.Unstructured
	gvr    schema.GroupVersionResource
	objKey string
}

// opScan is one operator's CR signature scan result: the live stuck
// keys, the live object identities (operator/resource/ns/name across
// any predicate), the resolved objects held for the post-scan stamp
// clear, the frozen reasons whose persistence windows landed, and
// whether the scan was incomplete — an incomplete scan must not prune
// first-seen nor clear held series, the caller carries the operator's
// held tuples forward instead.
type opScan struct {
	live          map[string]bool
	liveObjs      map[string]bool
	resolved      map[string]opResolvedObj
	reasonsFrozen map[string]bool
	evalFailed    bool
}

// operatorLiveness resolves the leader-election precondition for one
// target — the operator failure classes that end the target's sweep
// before any CR is read:
//
//   - carry: an infra failure (Lease read, pod-list read) — the
//     operator's signatures were never evaluated, so the caller
//     carries its held frozen tuples forward;
//   - reset: no leader to judge (no candidate Lease, no Running pod
//     under the leaseOptional fallback, stale renewTime = dead
//     holder — a dead operator, not a frozen one, so stay quiet) —
//     the caller resets the operator's in-RAM first-seen;
//   - otherwise the caller proceeds to the CR scan; lease is the
//     renewing Lease, nil only for the leaseOptional pod-running
//     fallback (no candidate Lease by design — replicas:1 or
//     leader-elect patched out; a Running pod under the selector is
//     the liveness proof a renewing Lease provides elsewhere;
//     healOperatorLeader/leaderPods both tolerate a nil Lease:
//     selector fallback, no stamp persist).
func (p *operatorWorkqueueCheck) operatorLiveness(ctx context.Context,
	op operatorTarget, rep *probefw.SweepReport) (
	lease *coordinationv1.Lease, carry, reset bool) {

	lease, lerr := p.operatorLease(ctx, op)
	// An unheld placeholder Lease (empty holder + nil renewTime, e.g.
	// flux-operator running with leader-election disabled) carries no
	// election proof — treat it as absent under leaseOptional so the
	// Running-pod fallback evaluates liveness instead of resetting forever.
	if lease != nil && op.leaseOptional && lease.Spec.RenewTime == nil &&
		(lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity == "") {
		lease = nil
	}
	switch {
	case lerr != nil:
		if !apierrors.IsForbidden(lerr) {
			rep.InfraErr(lerr)
		}
		return nil, true, false
	case lease == nil && op.leaseOptional:
		alive, aerr := p.operatorPodRunning(ctx, op)
		switch {
		case aerr != nil:
			if !apierrors.IsForbidden(aerr) {
				rep.InfraErr(fmt.Errorf("list pods %s selector %q (%s): %w",
					targetPodNS(op), op.podSelector, op.name, aerr))
			}
			return nil, true, false
		case !alive:
			return nil, false, true
		}
	case lease == nil:
		// No leader Lease — no elected operator to judge.
		return nil, false, true
	case lease.Spec.RenewTime == nil ||
		p.LeasesFetchedAt(ctx).Sub(lease.Spec.RenewTime.Time) > operatorLeaseMaxAge:
		// Stale renewTime = the holder is gone — a dead
		// operator, not a frozen one. Stay quiet.
		return nil, false, true
	}
	return lease, false, false
}

// scanOperatorResources is one operator's CR stuck-signature scan:
// every watched resource is listed once per sweep (the cache shares
// one List across resource entries that watch the same GVR for
// different signatures — no_status_conditions +
// stale_observed_generation, BUG-C5), every object is evaluated
// under each row's predicate, and each stuck object's first-seen
// window is persisted. Live signatures are keyed
// "operator/<gvr>/<ns>/<name>" so each object's persistence window
// is tracked independently.
//
// resolved collects objects evaluated non-stuck under a watched
// predicate for the persisted first-seen clear that runs AFTER the
// resource loop (settleOperatorWindows): two resource rows can watch
// the SAME GVR under different predicates (BUG-C5) and share one
// first-seen key, so a not-stuck verdict under one predicate must
// not wipe the stamp while its sibling signature still reads stuck —
// the clear only fires for keys no row marked live.
//
// List errors land on the sweep report as infra errors and set
// evalFailed — the caller must carry the operator's held tuples
// forward rather than settle the windows.
// legacyGVRReplacedBy maps older CRD API versions to the preferred version
// scanned first so resources served under both versions do not double-key
// operator workqueue windows.
var legacyGVRReplacedBy = map[schema.GroupVersionResource]schema.GroupVersionResource{
	k8smeta.GVRExternalSecretV1Beta1:        k8smeta.GVRExternalSecretV1,
	k8smeta.GVRCAPIClusterV1Beta1:           k8smeta.GVRCAPICluster,
	k8smeta.GVRCAPIMachine:                  k8smeta.GVRCAPIMachineV1Beta2,
	k8smeta.GVRK0smotronControlPlaneV1Beta1: k8smeta.GVRK0smotronControlPlane,
	k8smeta.GVRRemoteMachine:                k8smeta.GVRRemoteMachineV1Beta2,
}

func (p *operatorWorkqueueCheck) scanOperatorResources(ctx context.Context,
	log logr.Logger, op operatorTarget, now time.Time,
	rep *probefw.SweepReport, firstSeen *state.FirstSeenLedger) opScan {

	scan := opScan{
		live:          map[string]bool{},
		liveObjs:      map[string]bool{},
		resolved:      map[string]opResolvedObj{},
		reasonsFrozen: map[string]bool{},
	}
	// The per-GVR item cache: sibling rows sharing the GVR reuse the
	// one fetch (BUG-C5) — the fetch itself goes through the
	// sweep-wide snapshot (Deps.AllUnstructured), so the whole
	// roster's read of a GVR memoizes per sweep; errors cache the
	// empty slice the same way. Legacy versions in legacyGVRReplacedBy
	// are skipped whenever the preferred version returned items.
	lists := map[schema.GroupVersionResource][]unstructured.Unstructured{}
	var (
		capiClustersLoaded bool
		pausedCAPIClusters map[string]bool
	)
	for _, res := range op.resources {
		if pref, hasPref := legacyGVRReplacedBy[res.gvr]; hasPref && len(lists[pref]) > 0 {
			continue
		}
		items, listed := lists[res.gvr]
		if !listed {
			l, err := p.AllUnstructured(ctx, res.gvr)
			switch {
			case kube.IsCRDAbsent(err):
				// CRD absent / not yet served — nothing to scan;
				// the empty cache serves the sibling row too.
			case apierrors.IsForbidden(err):
				log.V(1).Info("operator workqueue CR list skipped (403)",
					"operator", op.name, "resource", res.gvr.Resource, "error", err)
				scan.evalFailed = true
			case err != nil:
				scan.evalFailed = true
				rep.InfraErr(fmt.Errorf("list %s (%s): %w",
					res.gvr.Resource, op.name, err))
			default:
				items = l
			}
			lists[res.gvr] = items
		}
		for i := range items {
			o := &items[i]
			objKey := op.name + "/" + res.gvr.Resource + "/" +
				o.GetNamespace() + "/" + o.GetName()
			key := objKey + "/" + res.reason
			paused, pErr := p.isPausedCAPIResource(ctx, log, res.gvr, o, &capiClustersLoaded, &pausedCAPIClusters)
			if pErr != nil {
				scan.evalFailed = true
				if !apierrors.IsForbidden(pErr) {
					rep.InfraErr(fmt.Errorf("list clusters (%s): %w", op.name, pErr))
				}
				break
			}
			if paused || !res.stuck(o) {
				if _, ok := scan.resolved[key]; !ok {
					scan.resolved[key] = opResolvedObj{o: o, gvr: res.gvr, objKey: objKey}
				}
				continue
			}
			// Shared-resource types: skip objects provably owned
			// by a different controller so the signature — and
			// the heal — lands on the right operator only. A
			// stuck-but-foreign object keeps any stamp it
			// carries: it evaluated stuck, not resolved — the
			// window should resume intact if ownership ever
			// flips back.
			if res.owns != nil && !res.owns(ctx, p, o) {
				continue
			}
			scan.live[key] = true
			scan.liveObjs[objKey] = true
			if op.observeOnly {
				// Observe-only targets (e.g. kro) must never mutate CR annotations;
				// track persistence in RAM only.
				if probefw.Persisted(firstSeen, key, now, op.stuckMinAge, log) {
					scan.reasonsFrozen[res.reason] = true
				}
				continue
			}
			// The window gates healOperatorLeader's leader-pod
			// delete — an operator restart must not re-arm it
			// from zero, so the first-seen rides the stuck CR
			// itself as a durable annotation (wider of ledger
			// vs annotation).
			if heal.FirstSeenPersisted(ctx, log,
				firstSeen, o,
				kube.AnnoFirstSeenOperatorWorkqueue, key,
				op.stuckMinAge, now,
				p.opCRPatch(res.gvr, o)) {
				scan.reasonsFrozen[res.reason] = true
			}
		}
	}
	return scan
}

// isPausedCAPIResource reports whether a CAPI/k0smotron resource is deliberately
// paused via cluster.x-k8s.io/paused="true", spec.paused=true (on Cluster),
// or a paused parent Cluster.
func (p *operatorWorkqueueCheck) isPausedCAPIResource(
	ctx context.Context,
	log logr.Logger,
	gvr schema.GroupVersionResource,
	o *unstructured.Unstructured,
	clustersLoaded *bool,
	pausedClusters *map[string]bool,
) (bool, error) {
	if kube.HasCAPIPausedAnno(ctx, o) {
		return true, nil
	}
	if gvr == k8smeta.GVRCAPICluster || gvr == k8smeta.GVRCAPIClusterV1Beta1 {
		return kube.CAPIClusterPaused(ctx, o), nil
	}
	var fallback string
	switch gvr {
	case k8smeta.GVRK0smotronControlPlane, k8smeta.GVRK0smotronControlPlaneV1Beta1:
		fallback = o.GetName()
	case k8smeta.GVRCAPIMachine, k8smeta.GVRCAPIMachineV1Beta2,
		k8smeta.GVRRemoteMachine, k8smeta.GVRRemoteMachineV1Beta2:
		fallback = ""
	default:
		return false, nil
	}
	if !*clustersLoaded {
		loaded := map[string]bool{}
		for _, clGVR := range k8smeta.CAPIClusterGVRs {
			items, err := p.SafeAllUnstructured(ctx, clGVR)
			if err != nil {
				if kube.IsCRDAbsent(err) {
					continue
				}
				if apierrors.IsForbidden(err) {
					log.V(1).Info("CAPI Cluster list skipped (403) — using per-object paused annotations only",
						"gvr", clGVR.String(), "error", err)
					continue
				}
				return false, err
			}
			for i := range items {
				cl := &items[i]
				if kube.CAPIClusterPaused(ctx, cl) {
					loaded[cl.GetNamespace()+"/"+cl.GetName()] = true
				}
			}
			if len(items) > 0 {
				break
			}
		}
		*pausedClusters = loaded
		*clustersLoaded = true
	}
	return kube.IsCAPIObjOrClusterPaused(ctx, o, *pausedClusters, fallback), nil
}

// settleOperatorWindows is the post-scan persistence maintenance for
// one operator: prune first-seen keys that are neither this
// operator's nor live this sweep, clear the persisted stamp for
// resolved signatures, and re-emit one gauge tuple per landed frozen
// reason.
func (p *operatorWorkqueueCheck) settleOperatorWindows(ctx context.Context,
	log logr.Logger, op operatorTarget, scan *opScan,
	rep *probefw.SweepReport, firstSeen *state.FirstSeenLedger) {

	firstSeen.Prune(func(k string) bool {
		return !strings.HasPrefix(k, op.name+"/") || scan.live[k]
	})
	// Resolution clears — objects healthy under EVERY watched
	// signature drop the persisted stamp (both clocks) so a
	// later stall re-arms the full window. Tolerated
	// sub-failure: a clear whose patch never lands is Warn'd
	// and absorbed (the ledger half was already Forgotten);
	// the stamp retries next sweep.
	for k, ro := range scan.resolved {
		if scan.live[k] || scan.liveObjs[ro.objKey] {
			continue
		}
		if op.observeOnly {
			firstSeen.Forget(k)
			continue
		}
		if err := heal.ClearPersistedFirstSeen(ctx, log,
			firstSeen, ro.o,
			kube.AnnoFirstSeenOperatorWorkqueue, k,
			p.opCRPatch(ro.gvr, ro.o)); err != nil {
			if apierrors.IsForbidden(err) {
				log.V(1).Info("persisted first-seen clear skipped (403)", "key", k, "error", err)
				continue
			}
			log.Info("WARN: persisted first-seen clear failed — "+
				"a stale stamp could fast-trip the next stall",
				"key", k, "error", err)
		}
	}
	for r := range scan.reasonsFrozen {
		rep.Emit(operatorWorkqueueFrozenGauge, op.name+"/"+r,
			[]string{op.name, r}, op.name+"/"+r)
	}
}
