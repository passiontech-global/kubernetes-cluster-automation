// heal_gates.go — shared self-heal cooldown, maintenance-mutex gate,
// RequireDyn, EvictPodV, and DeletePodHeal helpers for probefw checks.
// Split from helpers.go.
package probefw

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

// SelfHealKey composes the shared heal-ledger key —
// "selfheal/<check>/<target>" — DeletePodHeal stamps on
// Deps.Heals. Four domain checks hand-compose the same format for
// their non-pod-delete heals (keda rescue, wedged-namespace
// finalizer sweep, cilium IPAM reap, linkerd template re-roll) so
// the keyspace stays unified: a heal under any spelling honors the
// same cooldown stamp.
func SelfHealKey(check, target string) string {
	return "selfheal/" + check + "/" + target
}

// RequireDyn implements the shared "no dynamic client" preamble —
// the CR-scanning checks treat a missing dynamic client as a wiring
// bug (Infra), never "no signal". Returns nil when Dyn is set, else
// the Infra result the sites build; what is the check's free-form
// description and the error stays byte-identical to the hand-rolled
// strings ("no dynamic client — <what> unverifiable"; what="" yields
// the bare "no dynamic client").
//
//	if r := d.RequireDyn("scylla health check"); r != nil {
//		return *r
//	}
func (d *Deps) RequireDyn(what string) *Result {
	if d.Dyn != nil {
		return nil
	}
	if what == "" {
		return &Result{Infra: errors.New("no dynamic client")}
	}
	return &Result{Infra: fmt.Errorf(
		"no dynamic client — %s unverifiable", what)}
}

// maintSnapshot adapts the Deps census getters to maintenance's
// MaintenanceSnapshotProvider — installed on the ctx every heal gate
// hands the verdict, so the mutex's node/daemonset evidence reads
// ride the per-sweep memoized census instead of paying their own
// LIST/GET per Verdict TTL. Outside a sweep the census getters
// degrade to fresh reads, preserving pre-snapshot semantics.
type maintSnapshot struct{ d *Deps }

func (m maintSnapshot) Nodes(ctx context.Context) ([]corev1.Node, error) {
	return m.d.AllNodes(ctx)
}

func (m maintSnapshot) DaemonSets(ctx context.Context) ([]appsv1.DaemonSet, error) {
	return m.d.AllDaemonSets(ctx)
}

// HealAllowed is the shared preamble every check's heal gate runs
// before picking its target: the per-target cooldown on heals (a nil
// ledger skips it, matching heal.AllowedV's nil-heals contract),
// then the maintenance mutex plus the global heal budget — one
// maintenance-mutex evaluation per Verdict TTL across ALL checks in
// the sweep (the memo lives on the sweep snapshot's local Verdict),
// instead of three API reads per target per check.
func (d *Deps) HealAllowed(ctx context.Context, log logr.Logger,
	heals *state.CooldownSet, key string, cooldown time.Duration,
	now time.Time) (proceed, unverifiable bool) {
	ctx, v := d.sweepHealGate(ctx)
	return heal.AllowedV(ctx, log, v, d.CS, d.Dyn,
		heals, key, cooldown, now)
}

// HealAllowedPersisted is HealAllowed with the cooldown widened to
// the target's persisted stamp: heal.AllowedVPersisted running on the
// sweep-local (or Deps-level outside a sweep) memoized verdict —
// same cooldown → mutex → budget order, the wider-of
// in-RAM+annotation window, and one maintenance-mutex evaluation per
// Verdict TTL across the whole sweep (never per target). The caller
// stamps the annotation itself, only after a delivered action; a nil
// obj/empty annoKey collapses to HealAllowed.
func (d *Deps) HealAllowedPersisted(ctx context.Context, log logr.Logger,
	heals *state.CooldownSet, obj metav1.Object, annoKey, key string,
	cooldown time.Duration, now time.Time) (proceed, unverifiable bool) {
	ctx, v := d.sweepHealGate(ctx)
	return heal.AllowedVPersisted(ctx, log, v, d.CS, d.Dyn,
		heals, obj, annoKey, key, cooldown, now)
}

// HealAllowedOnNode is HealAllowed's node-scoped sibling for heals
// that touch ONE node's DaemonSet pods: the maintenance Scope
// defers only on a cluster-wide hold or a hold naming nodeName —
// a drain scoped to a different node does not block the bounce.
// Cooldown/budget gates are unchanged; there is no persisted
// variant on Deps — callers needing the wider-of window call
// heal.AllowedOnNodePersisted through their own verdict.
func (d *Deps) HealAllowedOnNode(ctx context.Context, log logr.Logger,
	heals *state.CooldownSet, key, nodeName string,
	cooldown time.Duration, now time.Time) (proceed, unverifiable bool) {
	ctx, v := d.sweepHealGate(ctx)
	return heal.AllowedOnNode(ctx, log, v, d.CS, d.Dyn,
		heals, key, nodeName, cooldown, now)
}

// HealAllowedClusterWideOnly is HealAllowed's cluster-wide-only
// sibling for drain-unblock heals (pod deletes that exist to finish
// a cordon drain — rollout unstickers, zombie cleanup): the
// maintenance Scope defers ONLY on a cluster-wide hold, so an
// actively-cordoned node — itself a node-scoped hold under
// AllowedV — cannot deadlock the heal that exists to unblock it.
// Cooldown/budget gates are unchanged; pair the actuation with
// heal.RefundGrant on a clean (false, nil) deferral exactly like
// DeletePodHeal does.
func (d *Deps) HealAllowedClusterWideOnly(ctx context.Context, log logr.Logger,
	heals *state.CooldownSet, key string, cooldown time.Duration,
	now time.Time) (proceed, unverifiable bool) {
	ctx, v := d.sweepHealGate(ctx)
	return heal.AllowedClusterWideOnly(ctx, log, v, d.CS, d.Dyn,
		heals, key, cooldown, now)
}

// HealAllowedUpgradeOnly gates the annotation-only nudges: it
// defers ONLY on a cluster-wide maintenance hold — a node-scoped
// drain does not block a metadata write, and no heal-budget grant
// is consumed.
func (d *Deps) HealAllowedUpgradeOnly(ctx context.Context, log logr.Logger,
	key string, now time.Time) (proceed, unverifiable bool) {
	ctx, v := d.sweepHealGate(ctx)
	return heal.AllowedUpgradeOnly(ctx, log, v, d.CS, d.Dyn,
		key, now)
}

// HealAllowedUpgradeOnlyPersisted is HealAllowedUpgradeOnly with the
// cooldown widened to the target's persisted stamp — the gate every
// annotation-only nudge (Flux requestedAt stamps, ArgoCD sync
// requests, Kargo promotion stamps, force-sync annotations) runs:
// wider-of in-RAM+annotation cooldown first, then ONLY the
// cluster-wide maintenance Scope. Node-scoped drains do not defer a
// metadata write and no heal-budget grant is consumed.
func (d *Deps) HealAllowedUpgradeOnlyPersisted(ctx context.Context, log logr.Logger,
	heals *state.CooldownSet, obj metav1.Object, annoKey, key string,
	cooldown time.Duration, now time.Time) (proceed, unverifiable bool) {
	ctx, v := d.sweepHealGate(ctx)
	return heal.AllowedUpgradeOnlyPersisted(ctx, log, v, d.CS, d.Dyn,
		heals, obj, annoKey, key, cooldown, now)
}

// sweepHealGate resolves the ctx and Verdict for a heal gate: inside
// a sweep, it attaches maintSnapshot so the evaluation rides the
// sweep's memoized censuses and isolates the result onto the sweep's
// local Verdict (never writing sweep-frozen state into the
// process-global Deps.Maintenance shared with non-sweep modules).
// Outside a sweep, it leaves ctx unmodified (live reads) and uses
// d.Maintenance (or d.verdictFallback when nil).
func (d *Deps) sweepHealGate(ctx context.Context) (context.Context, *maintenance.Verdict) {
	if s, ok := ctx.Value(sweepCtxKey{}).(*sweepSnapshot); ok {
		return maintenance.WithMaintenanceSnapshot(ctx, maintSnapshot{d}), &s.verdict
	}
	if d.Maintenance != nil {
		return ctx, d.Maintenance
	}
	return ctx, &d.verdictFallback
}

// EvictPodV runs heal.EvictPodV against the sweep-scoped maintenance
// verdict so checks never read or mutate the process-global
// Deps.Maintenance directly.
func (d *Deps) EvictPodV(ctx context.Context, log logr.Logger,
	heals *state.CooldownSet, key string, cooldown time.Duration,
	pod *corev1.Pod, now time.Time) (proceed, unverifiable, evicted, refused bool, err error) {
	ctx, v := d.sweepHealGate(ctx)
	proceed, unverifiable, evicted, refused, err = heal.EvictPodV(ctx, log, v, d.CS, d.Dyn, heals, key, cooldown, pod, now)
	if evicted && pod != nil {
		d.Census.MarkPodDeleted(pod.UID)
	}
	return proceed, unverifiable, evicted, refused, err
}

// DeletePodHeal is the pod-delete heal shape the self-healing checks
// share — this body was the reference internal/platform/heal was
// extracted from, so it now delegates: heal.AllowedV runs the
// per-target cooldown on the shared heals ledger plus the
// maintenance mutex (fail closed on unverifiable), heal.DeletePod
// does the UID-preconditioned delete and stamps the ledger only on
// delivery, and the shared ControlPlanePodHealsTotal counter stays
// under the check name here (heal never touches metrics).
//
// The bool return reports whether a delete was actually DELIVERED —
// callers whose bookkeeping must not run on a denied/failed heal
// (agentHealed flags, "healed" result reasons) gate on it; cooldown
// gates, mutex refusals and the sweep overlay's quorum reservation
// all return false. Callers that don't care may ignore it.
func (d *Deps) DeletePodHeal(ctx context.Context, log logr.Logger,
	checkName, targetKey string, pod *corev1.Pod,
	cooldown time.Duration, now time.Time) bool {

	ctx = heal.WithModuleIfUnset(ctx, checkName)
	key := SelfHealKey(checkName, targetKey)
	proceed, unverifiable := d.HealAllowed(ctx, log,
		&d.Heals, key, cooldown, now)
	if unverifiable {
		d.IncError(ctx)
		return false
	}
	if !proceed {
		return false
	}
	deleted, err := heal.DeletePod(ctx, d.CS, &d.Heals, key, pod, now)
	if err != nil {
		d.IncError(ctx)
		log.Error(err, "heal pod delete failed",
			"check", checkName, "pod", pod.Namespace+"/"+pod.Name)
		return false
	}
	if !deleted {
		// Clean deferral — the L1 hold or the sweep overlay's
		// quorum reservation denied the delete before any mutation
		// ran, so the grant HealAllowed consumed bought no heal:
		// hand it back, exactly once, at this gate. An err!=nil
		// outcome above keeps the grant (an attempted delete that
		// failed spent a cheap token — budget.go contract).
		heal.RefundGrant(now)
		// The sweep overlay's quorum reservation denied the delete —
		// a sibling check already spent this workload's one-
		// disruption slot this sweep. Deferral, not a heal: no
		// tombstone, no metric, no ledger stamp (DeletePod only
		// stamps on delivery); the next sweep retries.
		log.Info("DEFER: workload disruption already reserved this sweep",
			"check", checkName, "pod", pod.Namespace+"/"+pod.Name)
		return false
	}
	// The pod census the next check reads must not contain the pod
	// this delete just removed — heal.DeletePod already dropped the
	// O(1) UID tombstone on the sweep overlay (AllPods filters it on
	// every later read), the InvalidatePods cluster-wide re-LIST
	// this used to pay per heal is gone.
	d.Census.MarkPodDeleted(pod.UID)
	metrics.ControlPlanePodHealsTotal.WithLabelValues(checkName).Inc()
	log.Info("DELETE: pod heal — forcing pod restart",
		"check", checkName, "pod", pod.Namespace+"/"+pod.Name)
	return true
}

// DeletePodHealOnNode is DeletePodHeal's node-scoped sibling for
// DaemonSet pod bounces: the maintenance gate defers only on a
// cluster-wide hold or a hold naming pod.Spec.NodeName — a drain
// scoped to a different node does not block this pod's restart.
// Cooldown, budget, delete and metric contracts are identical.
func (d *Deps) DeletePodHealOnNode(ctx context.Context, log logr.Logger,
	checkName, targetKey string, pod *corev1.Pod,
	cooldown time.Duration, now time.Time) bool {

	ctx = heal.WithModuleIfUnset(ctx, checkName)
	key := SelfHealKey(checkName, targetKey)
	proceed, unverifiable := d.HealAllowedOnNode(ctx, log,
		&d.Heals, key, pod.Spec.NodeName, cooldown, now)
	if unverifiable {
		d.IncError(ctx)
		return false
	}
	if !proceed {
		return false
	}
	deleted, err := heal.DeletePod(ctx, d.CS, &d.Heals, key, pod, now)
	if err != nil {
		d.IncError(ctx)
		log.Error(err, "heal pod delete failed",
			"check", checkName, "pod", pod.Namespace+"/"+pod.Name)
		return false
	}
	if !deleted {
		heal.RefundGrant(now)
		log.Info("DEFER: workload disruption already reserved this sweep",
			"check", checkName, "pod", pod.Namespace+"/"+pod.Name)
		return false
	}
	d.Census.MarkPodDeleted(pod.UID)
	metrics.ControlPlanePodHealsTotal.WithLabelValues(checkName).Inc()
	log.Info("DELETE: pod heal — forcing pod restart",
		"check", checkName, "pod", pod.Namespace+"/"+pod.Name)
	return true
}

// DeletePodHealScoped is the owner-aware dispatcher for heals whose
// pod population mixes DaemonSet agents with Deployment/StatefulSet
// workloads: a DaemonSet-owned pod bounces under the node-scoped
// hold (DeletePodHealOnNode — a drain of another node must not
// block it), everything else gates cluster-wide (DeletePodHeal).
// AllowedOnNode is only sound for DS pods: a Deployment replica's
// Spec.NodeName says nothing about where its SIBLINGS run, so a
// drain of worker-1 must never green-light deleting the last
// healthy replica sitting on worker-2.
func (d *Deps) DeletePodHealScoped(ctx context.Context, log logr.Logger,
	checkName, targetKey string, pod *corev1.Pod,
	cooldown time.Duration, now time.Time) bool {

	if ctrl := metav1.GetControllerOf(pod); ctrl != nil &&
		ctrl.Kind == "DaemonSet" {
		return d.DeletePodHealOnNode(ctx, log, checkName, targetKey,
			pod, cooldown, now)
	}
	return d.DeletePodHeal(ctx, log, checkName, targetKey, pod,
		cooldown, now)
}
