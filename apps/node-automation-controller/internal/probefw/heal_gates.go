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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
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
	return heal.Allowed(ctx, log, opts)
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

// PodHealOpts configures Deps.DeletePodHeal.
type PodHealOpts struct {
	Check     string
	TargetKey string
	Pod       *corev1.Pod
	Cooldown  time.Duration
	Now       time.Time
	Scope     heal.MaintenanceScope
}

// DeletePodHeal is the unified pod-delete heal helper: evaluates HealAllowed
// with opts.Scope (using Pod.Spec.NodeName when Scope == heal.ScopeNode),
// runs UID-preconditioned heal.DeletePod, refunds the budget grant on clean
// deferral, tombstones the pod in SharedCensus, and records metrics/logs.
func (d *Deps) DeletePodHeal(ctx context.Context, log logr.Logger, opts PodHealOpts) bool {
	now := opts.Now
	if now.IsZero() {
		now = d.Now()
	}
	ctx = heal.WithModuleIfUnset(ctx, opts.Check)
	if d.Policy != nil {
		ctx = heal.WithPolicy(ctx, d.Policy)
	}
	key := SelfHealKey(opts.Check, opts.TargetKey)
	nodeName := ""
	if opts.Scope == heal.ScopeNode && opts.Pod != nil {
		nodeName = opts.Pod.Spec.NodeName
	}
	proceed, unverifiable := d.HealAllowed(ctx, log, heal.GateOpts{
		Scope:    opts.Scope,
		NodeName: nodeName,
		Heals:    &d.Heals,
		Key:      key,
		Cooldown: opts.Cooldown,
		Now:      now,
	})
	if unverifiable {
		d.IncError(ctx)
		return false
	}
	if !proceed {
		return false
	}
	deleted, err := heal.DeletePod(ctx, d.CS, &d.Heals, key, opts.Pod, now)
	if err != nil {
		d.IncError(ctx)
		log.Error(err, "heal pod delete failed",
			"check", opts.Check, "pod", opts.Pod.Namespace+"/"+opts.Pod.Name)
		return false
	}
	if !deleted {
		heal.ResolvePolicy(ctx, d.Policy).RefundGrant(now)
		log.Info("DEFER: workload disruption already reserved this sweep",
			"check", opts.Check, "pod", opts.Pod.Namespace+"/"+opts.Pod.Name)
		return false
	}
	d.Census.MarkPodDeleted(opts.Pod.UID)
	metrics.ControlPlanePodHealsTotal.WithLabelValues(opts.Check).Inc()
	log.Info("DELETE: pod heal — forcing pod restart",
		"check", opts.Check, "pod", opts.Pod.Namespace+"/"+opts.Pod.Name)
	return true
}
