// stamp.go — the Cluster Maintenance Mutex WRITE half:
// StampMaintenanceTargets converges every node's
// cluster-maintenance-until annotation toward the active target set
// (the L1↔L3 coordination hint node-host-agents read). Deliberately
// separate from the read-only MaintenanceActive verdict so a "does
// maintenance hold?" query can never patch Nodes as a side effect.
package maintenance

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// maintenanceStampCordonMaxAge is the cordon-freshness horizon the
// STAMP path applies — wider than the verdict's nodeCordonActiveMaxAge
// (45m) because the stamp is a hold-hint for node-host-agents, not
// the mutex itself: over-holding a static cordon costs agents a few
// deferred local actions, under-holding resumes them mid-drain.
const maintenanceStampCordonMaxAge = 2 * time.Hour

// maintenanceStampTTL is how far out the cluster-maintenance-until
// annotation reaches — refreshed on every held verdict (the Verdict
// memo bounds that to ~1/min), self-expiring if the controller
// dies mid-maintenance. 15m covers the agent's ~30s annotation
// cache with generous slack for a missed refresh.
const maintenanceStampTTL = 15 * time.Minute

// maintenanceStampRefreshFloor skips the node patch when the node's
// existing stamp already reaches past now+10m — the eval runs ~1/min
// while held, so without the floor every stamped node would take a
// merge patch every minute for the whole drain.
const maintenanceStampRefreshFloor = 10 * time.Minute

// remediationNodeNameAnno is the annotation medik8s NHC (>= v0.6)
// stamps on remediation CRs it names "<nodeName>-<templateName>" —
// the CR name no longer equals the node name, so the annotation
// carries the fencing target (same key deadnodesweeper reads; kept
// private here because platform cannot import the domain package).
const remediationNodeNameAnno = "remediation.medik8s.io/node-name"

// StampTracker records the exact cluster-maintenance-until stamp
// values written by this controller per node so unstamp only removes
// controller-owned stamps and never touches manual operator stamps
// (even those <= 16m) or values overwritten by an operator.
// Zero value is ready for use.
type StampTracker struct {
	// FreezeNamespace overrides the namespace holding
	// node-automation-freeze (empty defaults to DefaultFreezeNamespace).
	FreezeNamespace string

	mu     sync.Mutex
	owned  map[string]string
	freeze FreezeReader
}

var defaultStampTracker StampTracker

func (t *StampTracker) record(name, stamp string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.owned == nil {
		t.owned = map[string]string{}
	}
	t.owned[name] = stamp
}

func (t *StampTracker) owns(name, value string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	want, ok := t.owned[name]
	return ok && want == value
}

func (t *StampTracker) forget(name string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.owned, name)
}

func (t *StampTracker) pruneMissing(nodes []corev1.Node) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.owned) == 0 {
		return
	}
	present := make(map[string]struct{}, len(nodes))
	for i := range nodes {
		present[nodes[i].Name] = struct{}{}
	}
	for name := range t.owned {
		if _, ok := present[name]; !ok {
			delete(t.owned, name)
		}
	}
}

// StampMaintenanceTargets is the L1↔L3 coordination WRITE half of
// the maintenance mutex — deliberately separate from the read-only
// MaintenanceActive verdict so a "does maintenance hold?" query can
// never patch Nodes as a side effect. Delegates to the process-wide
// defaultStampTracker; tests and multi-instance callers can drive
// an isolated *StampTracker via (*StampTracker).StampMaintenanceTargets.
func StampMaintenanceTargets(ctx context.Context, cs kubernetes.Interface,
	dyn dynamic.Interface, nodeReader kube.CachedNodeReader, now time.Time) {
	defaultStampTracker.StampMaintenanceTargets(ctx, cs, dyn, nodeReader, now)
}

// StampMaintenanceTargets converges every node's
// cluster-maintenance-until annotation toward the active target set:
//
//   - actively-cordoned nodes and nodes named by live medik8s
//     remediation CRs stamp INDIVIDUALLY — a single-node SNR must
//     not freeze every node's L1 self-heal;
//   - a live autopilot Plan or kured lock is cluster-wide by
//     nature (upgrade / reboot drain) — every node takes the stamp;
//   - a node OUTSIDE the target set has its stamp REMOVED only when
//     this tracker recorded that exact stamp value on a prior
//     successful patch — maintenance ending must not leave agents
//     paused on a stale window, while manual operator stamps (of any
//     duration/format) and manual overwrites are never touched.
//
// Best-effort by contract: per-node patch errors are swallowed (a
// failed stamp costs one agent cache window, never a wrong verdict)
// and target-collection read failures degrade to fewer STAMP
// targets — but a degraded read also disables the unstamp half:
// removing a hold on a signal we failed to observe is the one
// direction that must fail closed.
func (t *StampTracker) StampMaintenanceTargets(ctx context.Context, cs kubernetes.Interface,
	dyn dynamic.Interface, nodeReader kube.CachedNodeReader, now time.Time) {
	if t == nil {
		t = &defaultStampTracker
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	nodes, err := kube.ListNodesCached(ctx, nodeReader, cs)
	if err != nil {
		logf.FromContext(ctx).Error(err, "list nodes failed — skipping maintenance stamp pass")
		return
	}
	t.pruneMissing(nodes)
	all, names, readErr := maintenanceStampTargets(ctx, cs, dyn, nodes, now)
	fs, freezeErr := t.freeze.ReadFresh(ctx, cs, t.FreezeNamespace, now)
	if freezeErr != nil {
		readErr = errors.Join(readErr, fmt.Errorf("read %s/%s: %w", t.freeze.ns(t.FreezeNamespace), FreezeConfigMapName, freezeErr))
	}
	if readErr != nil {
		logf.FromContext(ctx).Info("WARN: maintenance signal read failed — skipping unstamp of active holds (fail closed)",
			"error", readErr)
	}
	maintUntil := now.Add(maintenanceStampTTL).UTC()
	stamp := maintUntil.Format(time.RFC3339)
	floor := now.Add(maintenanceStampRefreshFloor)
	freezeFloor := now.Add(freezeRefreshFloor)
	var freezeUntil time.Time
	var freezeStamp string
	if fs.Active {
		// Cap node annotation stamps at <=10m rolling even when expiresAt is
		// far in the future so an operator deleting the freeze ConfigMap
		// after a controller restart never leaves L1 agents frozen for hours.
		freezeUntil = now.Add(freezeRollingTTL).UTC()
		if fs.HasExpiry && fs.ExpiresAt.UTC().Before(freezeUntil) {
			freezeUntil = fs.ExpiresAt.UTC()
		}
		freezeStamp = freezeUntil.Format(time.RFC3339)
	}
	var stampPatch, unstampPatch []byte
	stampPatches := map[string][]byte{}
	patchStamp := func(val string) ([]byte, error) {
		if p, ok := stampPatches[val]; ok {
			return p, nil
		}
		p, perr := kube.MergePatchAnnos(map[string]any{
			nodecond.AnnoClusterMaintenanceUntil: val,
		})
		if perr != nil {
			return nil, perr
		}
		stampPatches[val] = p
		return p, nil
	}
	for i := range nodes {
		n := &nodes[i]
		normalHeld := all || names[n.Name]
		if normalHeld && !fs.Active {
			if parsed, ok := kube.ParseAnnoTime(n.Annotations[nodecond.AnnoClusterMaintenanceUntil]); ok &&
				parsed.After(floor) {
				continue // stamp fresh enough — skip the write without claiming foreign stamps
			}
			if stampPatch == nil {
				var perr error
				stampPatch, perr = patchStamp(stamp)
				if perr != nil {
					return
				}
			}
			if _, err := cs.CoreV1().Nodes().Patch(ctx, n.Name,
				types.MergePatchType, stampPatch, metav1.PatchOptions{}); err == nil {
				t.record(n.Name, stamp)
			}
			continue
		}
		if fs.Active {
			targetTime := freezeUntil
			targetVal := freezeStamp
			if normalHeld && maintUntil.After(targetTime) {
				targetTime = maintUntil
				targetVal = stamp
			}
			v, hasAnno := n.Annotations[nodecond.AnnoClusterMaintenanceUntil]
			if hasAnno {
				if parsed, parsedOK := kube.ParseAnnoTime(v); parsedOK {
					if !t.owns(n.Name, v) && parsed.After(targetTime) {
						continue // never shorten a longer manual operator stamp
					}
					shortenedExpiry := !normalHeld && fs.HasExpiry && t.owns(n.Name, v) && parsed.After(fs.ExpiresAt)
					if !shortenedExpiry {
						effFloor := freezeFloor
						if normalHeld {
							effFloor = floor
						}
						if parsed.Equal(targetTime) || (parsed.After(effFloor) && (!fs.HasExpiry || normalHeld || !parsed.After(fs.ExpiresAt))) {
							continue
						}
					}
				}
			}
			p, perr := patchStamp(targetVal)
			if perr != nil {
				return
			}
			if _, err := cs.CoreV1().Nodes().Patch(ctx, n.Name,
				types.MergePatchType, p, metav1.PatchOptions{}); err == nil {
				t.record(n.Name, targetVal)
			}
			continue
		}
		v, ok := n.Annotations[nodecond.AnnoClusterMaintenanceUntil]
		if !ok {
			t.forget(n.Name)
			continue
		}
		if !t.owns(n.Name, v) {
			t.forget(n.Name) // drop stale ownership if an operator overwrote the stamp
			continue
		}
		if readErr != nil {
			// A degraded read never drops an active/unexpired hold,
			// but an already-expired controller-owned stamp no longer
			// holds node-host-agents (EvaluateCoordAnnos checks > now),
			// so reaping it avoids leaving expired stamps stranded.
			if parsed, parsedOK := kube.ParseAnnoTime(v); !parsedOK || parsed.After(now) {
				continue
			}
		}
		if unstampPatch == nil {
			var perr error
			unstampPatch, perr = kube.MergePatchAnnos(map[string]any{
				nodecond.AnnoClusterMaintenanceUntil: nil,
			})
			if perr != nil {
				return
			}
		}
		if _, err := cs.CoreV1().Nodes().Patch(ctx, n.Name,
			types.MergePatchType, unstampPatch, metav1.PatchOptions{}); err == nil {
			t.forget(n.Name)
		}
	}
}

// maintenanceStampTargets resolves which nodes the active
// maintenance signals cover for the STAMP path — the 2h cordon
// horizon wrapper over the shared maintenanceTargets resolver
// Verdict.Scope also uses (at the narrower 45m verdict window).
func maintenanceStampTargets(ctx context.Context, cs kubernetes.Interface,
	dyn dynamic.Interface, nodes []corev1.Node, now time.Time) (all bool,
	names map[string]bool, readErr error) {
	all, names, _, _, readErr = maintenanceTargets(ctx, cs, dyn, nodes,
		now, maintenanceStampCordonMaxAge)
	return all, names, readErr
}

// maintenanceTargets is the shared target resolver behind both the
// stamp writer (2h cordon horizon) and the Verdict.Scope read (45m
// verdict horizon): cordon-fresh nodes, kured-lock targets and live
// medik8s remediation targets land in `names`, cluster-wide signals
// (autopilot Plan, unscoped kured lock, an unresolvable medik8s CR)
// land in `all`. Read failures degrade to "no targets" per source —
// stamping is a hint — and return joined signal/GVR errors in
// `readErr` so callers that unstamp or fail closed know both that a
// read failed and exactly which signal/GVR errored; Scope wraps
// readErr into its unverifiable error. The third return is the first
// held signal's evidence string in the canonical a→b→c→d order — the
// stamp path ignores it.
func maintenanceTargets(ctx context.Context, cs kubernetes.Interface,
	dyn dynamic.Interface, nodes []corev1.Node, now time.Time,
	cordonMaxAge time.Duration) (all bool,
	names map[string]bool, why string, signal SignalKind, readErr error) {
	names = map[string]bool{}
	var errs []error
	var whyCordon, whyKured, whyAutopilot, whyMedik8s string
	nodeNames := map[string]bool{}
	for i := range nodes {
		nodeNames[nodes[i].Name] = true
		// The stamp horizon is wider than the verdict's 45m:
		// a node cordoned for up to 2h is still inside its
		// drain window for stamping purposes — agents holding
		// local remediation longer than the verdict needs is
		// cheap, resuming it mid-drain is not.
		if kube.NodeCordonedFresh(&nodes[i], now, cordonMaxAge) {
			names[nodes[i].Name] = true
			if whyCordon == "" {
				whyCordon = "node " + nodes[i].Name + " actively cordoned"
			}
		}
	}
	if dyn == nil {
		// The Plan and medik8s signals are unverifiable without a
		// dynamic client — same fail-closed rule as the verdict.
		errs = append(errs, errors.New("no dynamic client — autopilot/medik8s checks unverifiable"))
	} else {
		for _, gvr := range k8smeta.Medik8sRemediationGVRs {
			items, err := listLiveMedik8s(ctx, dyn, gvr, now)
			if err != nil {
				errs = append(errs, fmt.Errorf("list %s.%s: %w", gvr.Resource, gvr.Group, err))
				continue // list failure — no targets from it
			}
			for i := range items {
				n := medik8sTargetNode(&items[i], nodeNames)
				// Only a target that resolves to a LIVE node scopes
				// the hold — the annotation path returns its raw
				// value, so a remediation naming an already-deleted
				// (or garbage) node cannot be pinned to a census
				// entry and degrades to the cluster-wide hold.
				if n != "" && nodeNames[n] {
					names[n] = true
				} else {
					// A live remediation CR we cannot scope
					// to any node must hold EVERYTHING —
					// dropping it would read "no maintenance"
					// while fencing is in flight.
					all = true
				}
				if whyMedik8s == "" {
					obj := &items[i]
					kind := obj.GetKind()
					if kind == "" {
						kind = gvr.Resource
					}
					whyMedik8s = fmt.Sprintf("medik8s remediation %s %s in flight",
						kind, obj.GetNamespace()+"/"+obj.GetName())
				}
			}
		}
		if plans, err := activeAutopilotPlans(ctx, dyn); err != nil {
			errs = append(errs, fmt.Errorf("list autopilot plans: %w", err))
		} else {
			for i := range plans {
				all = true // cluster upgrade — every node holds
				if whyAutopilot == "" {
					state, _ := k8smeta.NestedString(plans[i].Object, "status", "state")
					whyAutopilot = fmt.Sprintf("autopilot plan %s state=%s",
						plans[i].GetName(), state)
				}
			}
		}
	}
	if holder, err := kuredLockHolder(ctx, cs); err == nil {
		if holder != "" {
			// kured's lock names the node it is draining when the
			// value resolves to a live node — stamp only that
			// target instead of holding the whole cluster for one
			// node's reboot window. An unresolvable value
			// (timestamp/identity, or the node already deleted)
			// cannot be scoped, so it degrades to the conservative
			// cluster-wide hold the verdict already uses.
			if nodeNames[holder] {
				names[holder] = true
			} else {
				all = true
			}
			whyKured = "kured lock held by " + holder
		}
	} else {
		errs = append(errs, err)
	}
	// Canonical a→b→c→d evidence order — the same "first held
	// signal answers" contract the short-circuit verdict kept.
	for _, entry := range []struct {
		why    string
		signal SignalKind
	}{
		{whyCordon, SignalNodeCordon},
		{whyKured, SignalKuredLock},
		{whyAutopilot, SignalAutopilotPlan},
		{whyMedik8s, SignalMedik8sRemediation},
	} {
		if entry.why != "" {
			why = entry.why
			signal = entry.signal
			break
		}
	}
	return all, names, why, signal, errors.Join(errs...)
}

// medik8sTargetNode extracts the node a remediation CR works on:
// the remediation.medik8s.io/node-name annotation first (NHC >=
// v0.6 names CRs "<node>-<template>"), then the CR name itself —
// exact node-name match, or the LONGEST "<node>-<suffix>" prefix
// for older named-template setups ("worker-1-gpu-x" resolves to
// node "worker-1-gpu", not the shorter "worker-1").
func medik8sTargetNode(obj *unstructured.Unstructured,
	nodeNames map[string]bool) string {
	if n := obj.GetAnnotations()[remediationNodeNameAnno]; n != "" {
		return n
	}
	name := obj.GetName()
	if nodeNames[name] {
		return name
	}
	// Longest matching "<node>-<suffix>" prefix wins: map iteration
	// order is random, so returning the FIRST prefix hit could pick
	// "worker-1" for CR "worker-1-gpu-reboot" when node "worker-1-gpu"
	// also exists — stamping/holding the wrong node. The longest
	// prefix is the most specific node name the CR name can encode.
	best := ""
	for nn := range nodeNames {
		if strings.HasPrefix(name, nn+"-") && len(nn) > len(best) {
			best = nn
		}
	}
	return best
}
