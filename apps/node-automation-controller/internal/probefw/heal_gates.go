// heal_gates.go — unified self-heal gate (HealAllowed), RequireDyn,
// EvictPodV, and PodHealOpts/DeletePodHeal helpers for probefw checks.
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
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

// SelfHealKey composes the shared heal-ledger key —
// "selfheal/<check>/<target>" — DeletePodHeal stamps on
// Deps.Heals.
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

// HealAllowed runs the unified self-heal gate (cooldown or wider-of
// RAM+annotation cooldown, maintenance-mutex scope, and optional fleet
// heal budget) against the sweep-scoped maintenance verdict and Deps.Policy.
func (d *Deps) HealAllowed(ctx context.Context, log logr.Logger, opts heal.GateOpts) (proceed, unverifiable bool) {
	proceed, unverifiable, _ = d.HealAllowedTracked(ctx, log, opts)
	return proceed, unverifiable
}

// HealAllowedTracked runs HealAllowed and additionally reports whether a hit
// was recorded in the unified global disruption budget.
func (d *Deps) HealAllowedTracked(ctx context.Context, log logr.Logger, opts heal.GateOpts) (proceed, unverifiable, disruptionRecorded bool) {
	ctx, v := d.sweepHealGate(ctx)
	opts.Verdict = v
	if opts.CS == nil {
		opts.CS = d.CS
	}
	if opts.Dyn == nil {
		opts.Dyn = d.Dyn
	}
	if opts.Now.IsZero() {
		opts.Now = d.Now()
	}
	if opts.Policy == nil {
		opts.Policy = d.Policy
	}
	return heal.AllowedTracked(ctx, log, opts)
}

// sweepHealGate resolves the ctx and Verdict for a heal gate: inside
// a sweep, it attaches maintSnapshot so the evaluation rides the
// sweep's memoized censuses and isolates the result onto the sweep's
// local Verdict (never writing sweep-frozen state into the
// process-global Deps.Maintenance shared with non-sweep modules).
// Outside a sweep, it leaves ctx unmodified (live reads) and uses
// d.Maintenance (or d.verdictFallback when nil).
func (d *Deps) sweepHealGate(ctx context.Context) (context.Context, *maintenance.Verdict) {
	if d.Policy != nil {
		ctx = heal.WithPolicy(ctx, d.Policy)
	}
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

// ScopeForPodOwner returns heal.ScopeNode when pod is controller-owned by
// a DaemonSet (so a drain on another node does not block bouncing it) and
// heal.ScopeAny for Deployment/StatefulSet/other workloads.
func ScopeForPodOwner(pod *corev1.Pod) heal.MaintenanceScope {
	if pod != nil {
		if ctrl := metav1.GetControllerOf(pod); ctrl != nil && ctrl.Kind == "DaemonSet" {
			return heal.ScopeNode
		}
	}
	return heal.ScopeAny
}

// PodHealOpts configures Deps.DeletePodHeal / Deps.DeletePodHealOutcome.
type PodHealOpts struct {
	Check                  string
	HealKey                string // defaults to SelfHealKey(Check, TargetKey) when empty
	TargetKey              string // defaults to kube.PodControllerKey(Pod) when empty
	Pod                    *corev1.Pod
	OwnerObj               metav1.Object      // optional owner object (checked for passiontech.dev/self-heal)
	AnnoKey                string             // optional persisted cooldown annotation key on OwnerObj
	Heals                  *state.CooldownSet // defaults to &d.Heals when nil
	Cooldown               time.Duration
	Now                    time.Time
	Scope                  heal.MaintenanceScope
	SkipBudget             bool
	SkipPartitionGuard     bool
	SkipRegistryAuthFreeze bool
	UseTargetBreaker       bool
	SkipDefaultMetric      bool
	RefundOnForbidden      bool
}

// DeleteOutcome classifies the result of Deps.DeletePodHealOutcome.
type DeleteOutcome uint8

const (
	DeleteSkipped DeleteOutcome = iota
	DeleteApplied
	DeleteDryRun
	DeleteSelfHealDisabled
	DeleteDeferred
	DeleteNotFound
	DeleteForbidden
	DeleteUnverifiable
	DeleteTargetCircuitOpen
	DeleteError
)

// DeletePodHeal is the unified pod-delete heal helper: evaluates HealAllowed
// with opts.Scope (using Pod.Spec.NodeName when Scope == heal.ScopeNode),
// runs UID-preconditioned heal.DeletePod, refunds the budget grant on clean
// deferral, tombstones the pod in SharedCensus, and records metrics/logs.
func (d *Deps) DeletePodHeal(ctx context.Context, log logr.Logger, opts PodHealOpts) bool {
	return d.DeletePodHealOutcome(ctx, log, opts) == DeleteApplied
}

// DeletePodHealOutcome runs the unified pod-delete choreography and returns
// the typed DeleteOutcome so callers with custom metrics, owner stamps, or
// 403 handling preserve exact contracts without bypassing DeletePodHeal.
func (d *Deps) DeletePodHealOutcome(ctx context.Context, log logr.Logger, opts PodHealOpts) DeleteOutcome {
	pod := opts.Pod
	if pod == nil || pod.DeletionTimestamp != nil {
		return DeleteSkipped
	}
	now := opts.Now
	if now.IsZero() {
		now = d.Now()
	}
	ctx = heal.WithModuleIfUnset(ctx, opts.Check)
	if d.Policy != nil {
		ctx = heal.WithPolicy(ctx, d.Policy)
	}
	pol := heal.ResolvePolicy(ctx, d.Policy)
	if opts.OwnerObj != nil && heal.ObjectSelfHealMode(ctx, opts.OwnerObj) != "" {
		pol.CheckDryRunAt(ctx, d.CS, opts.OwnerObj, "delete-pod", now)
		return DeleteSelfHealDisabled
	}
	if heal.ObjectSelfHealMode(ctx, pod) != "" {
		pol.CheckDryRunAt(ctx, d.CS, pod, "delete-pod", now)
		return DeleteSelfHealDisabled
	}
	targetKey := opts.TargetKey
	if targetKey == "" {
		targetKey = kube.PodControllerKey(pod)
	}
	healKey := opts.HealKey
	if healKey == "" {
		healKey = SelfHealKey(opts.Check, targetKey)
	}
	heals := opts.Heals
	if heals == nil {
		heals = &d.Heals
	}
	nodeName := ""
	if opts.Scope == heal.ScopeNode {
		nodeName = pod.Spec.NodeName
	}
	proceed, unverifiable, disruptionRecorded := d.HealAllowedTracked(ctx, log, heal.GateOpts{
		Scope:                  opts.Scope,
		NodeName:               nodeName,
		Obj:                    opts.OwnerObj,
		AnnoKey:                opts.AnnoKey,
		Pod:                    pod,
		Action:                 "delete-pod",
		Heals:                  heals,
		Key:                    healKey,
		Cooldown:               opts.Cooldown,
		SkipBudget:             opts.SkipBudget,
		SkipPartitionGuard:     opts.SkipPartitionGuard,
		SkipRegistryAuthFreeze: opts.SkipRegistryAuthFreeze,
		Now:                    now,
	})
	if unverifiable {
		d.IncError(ctx)
		return DeleteUnverifiable
	}
	if !proceed {
		return DeleteSkipped
	}
	if opts.SkipPartitionGuard || opts.SkipRegistryAuthFreeze {
		ctx = heal.WithSkipRegistryAuthFreeze(ctx)
	}

	refundBudget := func() {
		if opts.SkipBudget || pol.IsDryRunContext(ctx) {
			return
		}
		if disruptionRecorded {
			pol.RefundGrantForAction(ctx, "delete-pod", now)
		} else {
			pol.RefundFleetBudget(ctx, now)
		}
	}

	if opts.UseTargetBreaker {
		if allowed, reason := pol.TryAcquireTarget(opts.Check, targetKey, now); !allowed {
			refundBudget()
			log.Info("DEFER: pod delete target circuit open",
				"check", opts.Check, "target", targetKey, "reason", reason)
			return DeleteTargetCircuitOpen
		}
	}

	refund := func() {
		refundBudget()
		if opts.UseTargetBreaker {
			pol.RefundTarget(opts.Check, targetKey, now)
		}
	}

	if d.CS == nil {
		refund()
		return DeleteSkipped
	}

	deleted, err := heal.DeletePod(ctx, d.CS, heals, healKey, pod, now)
	if err != nil {
		if apierrors.IsForbidden(err) {
			if opts.RefundOnForbidden || opts.UseTargetBreaker {
				refund()
			}
			log.Info("SKIP: heal pod delete forbidden (403)",
				"check", opts.Check, "pod", pod.Namespace+"/"+pod.Name, "error", err)
			return DeleteForbidden
		}
		if apierrors.IsNotFound(err) {
			refund()
			d.Census.MarkPodDeleted(pod.UID)
			return DeleteNotFound
		}
		if apierrors.IsConflict(err) {
			refund()
			return DeleteDeferred
		}
		d.IncError(ctx)
		log.Error(err, "heal pod delete failed",
			"check", opts.Check, "pod", pod.Namespace+"/"+pod.Name)
		return DeleteError
	}
	if !deleted {
		refund()
		if pol.IsDryRunContext(ctx) {
			return DeleteDryRun
		}
		log.Info("DEFER: workload disruption already reserved this sweep",
			"check", opts.Check, "pod", pod.Namespace+"/"+pod.Name)
		return DeleteDeferred
	}
	d.Census.MarkPodDeleted(pod.UID)
	if !opts.SkipDefaultMetric {
		metrics.ControlPlanePodHealsTotal.WithLabelValues(opts.Check).Inc()
	}
	log.Info("DELETE: pod heal — forcing pod restart",
		"check", opts.Check, "pod", pod.Namespace+"/"+pod.Name)
	return DeleteApplied
}

// RefundGrant hands one fleet budget grant and workload disruption hit back
// through d.Policy / ctx (L3), guarded against dry-run contexts where
// HealAllowed consumed no grant.
func (d *Deps) RefundGrant(ctx context.Context, now time.Time) {
	heal.ResolvePolicy(ctx, d.Policy).RefundGrantForAction(ctx, "", now)
}

// RefundFleetBudget hands one fleet budget grant back through d.Policy / ctx
// without touching the global disruption budget (for SkipPartitionGuard
// restore paths or unrecorded disruption hits). No-op under dry-run.
func (d *Deps) RefundFleetBudget(ctx context.Context, now time.Time) {
	heal.ResolvePolicy(ctx, d.Policy).RefundFleetBudget(ctx, now)
}

// RefundGrantForAction hands one fleet budget grant and matching disruption
// budget bucket grant back through d.Policy / ctx (no-op under dry-run).
func (d *Deps) RefundGrantForAction(ctx context.Context, action string, now time.Time) {
	heal.ResolvePolicy(ctx, d.Policy).RefundGrantForAction(ctx, action, now)
}

// TryAcquireTarget checks and records a target circuit-breaker grant through
// d.Policy / ctx (L3).
func (d *Deps) TryAcquireTarget(ctx context.Context, module, targetKey string, now time.Time) (bool, string) {
	return heal.ResolvePolicy(ctx, d.Policy).TryAcquireTarget(module, targetKey, now)
}

// RecordTargetHealthy clears target circuit-breaker history through d.Policy / ctx (L3).
func (d *Deps) RecordTargetHealthy(ctx context.Context, module, targetKey string) {
	heal.ResolvePolicy(ctx, d.Policy).RecordTargetHealthy(module, targetKey)
}

// RefundTarget hands back one target circuit-breaker grant through d.Policy / ctx (L3).
func (d *Deps) RefundTarget(ctx context.Context, module, targetKey string, now time.Time) {
	heal.ResolvePolicy(ctx, d.Policy).RefundTarget(module, targetKey, now)
}

// FluxPatchGate evaluates Flux SSA loop protection through d.Policy / ctx (L3).
func (d *Deps) FluxPatchGate(ctx context.Context, kind string, obj metav1.Object, key string, now time.Time) bool {
	return heal.ResolvePolicy(ctx, d.Policy).FluxPatchGate(kind, obj, key, now)
}

// EvictOutcome classifies the result of Deps.EvictPodHeal so callers can react
// cleanly to dry-run suppression vs per-pod opt-out vs PDB refusal vs eviction.
type EvictOutcome uint8

const (
	EvictSkipped EvictOutcome = iota
	EvictApplied
	EvictDryRun
	EvictSelfHealDisabled
	EvictDeferred
	EvictNotFound
	EvictForbidden
	EvictUnverifiable
	EvictTargetCircuitOpen
	EvictError
)

// PodEvictOpts configures Deps.EvictPodHeal.
type PodEvictOpts struct {
	Check                  string
	HealKey                string // defaults to SelfHealKey(Check, TargetKey) when empty
	TargetKey              string // defaults to kube.PodControllerKey(Pod) when empty
	Pod                    *corev1.Pod
	OwnerObj               metav1.Object      // optional owner object (checked for passiontech.dev/self-heal)
	Heals                  *state.CooldownSet // defaults to &d.Heals when nil
	Cooldown               time.Duration
	Now                    time.Time
	Scope                  heal.MaintenanceScope
	SkipBudget             bool
	SkipPartitionGuard     bool
	SkipRegistryAuthFreeze bool
	AllowUnowned           bool // when false (default), unowned pods skip cleanly
	UseTargetBreaker       bool
	SkipDefaultMetric      bool
}

// EvictPodHeal runs the unified PDB-respecting pod-eviction choreography (R4b):
// owner check, HealAllowed, optional TargetBreaker, EvictPodNotFound, budget and
// target refunds on 403/refusal, SharedCensus tombstoning, and metric increment.
func (d *Deps) EvictPodHeal(ctx context.Context, log logr.Logger, opts PodEvictOpts) EvictOutcome {
	pod := opts.Pod
	if pod == nil || pod.DeletionTimestamp != nil {
		return EvictSkipped
	}
	if !opts.AllowUnowned && metav1.GetControllerOf(pod) == nil {
		return EvictSkipped
	}
	now := opts.Now
	if now.IsZero() {
		now = d.Now()
	}
	ctx = heal.WithModuleIfUnset(ctx, opts.Check)
	if d.Policy != nil {
		ctx = heal.WithPolicy(ctx, d.Policy)
	}
	pol := heal.ResolvePolicy(ctx, d.Policy)
	if opts.OwnerObj != nil && heal.ObjectSelfHealMode(ctx, opts.OwnerObj) != "" {
		pol.CheckDryRunAt(ctx, d.CS, opts.OwnerObj, "evict-pod", now)
		return EvictSelfHealDisabled
	}
	if heal.ObjectSelfHealMode(ctx, pod) != "" {
		pol.CheckDryRunAt(ctx, d.CS, pod, "evict-pod", now)
		return EvictSelfHealDisabled
	}

	targetKey := opts.TargetKey
	if targetKey == "" {
		targetKey = kube.PodControllerKey(pod)
	}
	healKey := opts.HealKey
	if healKey == "" {
		healKey = SelfHealKey(opts.Check, targetKey)
	}
	heals := opts.Heals
	if heals == nil {
		heals = &d.Heals
	}
	nodeName := ""
	if opts.Scope == heal.ScopeNode {
		nodeName = pod.Spec.NodeName
	}

	proceed, unverifiable, disruptionRecorded := d.HealAllowedTracked(ctx, log, heal.GateOpts{
		Scope:                  opts.Scope,
		NodeName:               nodeName,
		Pod:                    pod,
		Heals:                  heals,
		Key:                    healKey,
		Cooldown:               opts.Cooldown,
		SkipBudget:             opts.SkipBudget,
		SkipPartitionGuard:     opts.SkipPartitionGuard,
		SkipRegistryAuthFreeze: opts.SkipRegistryAuthFreeze,
		Now:                    now,
	})
	if unverifiable {
		d.IncError(ctx)
		return EvictUnverifiable
	}
	if !proceed {
		return EvictSkipped
	}
	if opts.SkipPartitionGuard || opts.SkipRegistryAuthFreeze {
		ctx = heal.WithSkipRegistryAuthFreeze(ctx)
	}

	refundBudget := func() {
		if opts.SkipBudget || pol.IsDryRunContext(ctx) {
			return
		}
		if disruptionRecorded {
			pol.RefundGrantForAction(ctx, "evict-pod", now)
		} else {
			pol.RefundFleetBudget(ctx, now)
		}
	}

	if opts.UseTargetBreaker {
		if allowed, reason := pol.TryAcquireTarget(opts.Check, targetKey, now); !allowed {
			refundBudget()
			log.Info("DEFER: pod evict target circuit open",
				"check", opts.Check, "target", targetKey, "reason", reason)
			return EvictTargetCircuitOpen
		}
	}

	refund := func() {
		refundBudget()
		if opts.UseTargetBreaker {
			pol.RefundTarget(opts.Check, targetKey, now)
		}
	}

	evicted, refused, notFound, err := heal.EvictPodNotFound(ctx, d.CS, heals, healKey, pod, now)
	if err != nil {
		if apierrors.IsForbidden(err) {
			// heal.EvictPodNotFound already calls kube.ReleaseWorkloadDisruption
			// on every non-nil err (including 403); releasing a second time
			// races concurrent workers under HEALTH_CHECK_PARALLELISM=8.
			refund()
			log.Info("SKIP: pod evict forbidden (403)",
				"check", opts.Check, "pod", pod.Namespace+"/"+pod.Name, "error", err)
			return EvictForbidden
		}
		d.IncError(ctx)
		log.Error(err, "heal pod evict failed",
			"check", opts.Check, "pod", pod.Namespace+"/"+pod.Name)
		return EvictError
	}
	if refused {
		refund()
		if notFound {
			d.Census.MarkPodDeleted(pod.UID)
			return EvictNotFound
		}
		if pol.IsDryRunContext(ctx) {
			return EvictDryRun
		}
		return EvictDeferred
	}
	if !evicted {
		return EvictSkipped
	}
	d.Census.MarkPodDeleted(pod.UID)
	if !opts.SkipDefaultMetric {
		metrics.ControlPlanePodHealsTotal.WithLabelValues(opts.Check).Inc()
	}
	log.Info("EVICT: evicted wedged pod",
		"check", opts.Check, "pod", pod.Namespace+"/"+pod.Name)
	return EvictApplied
}
