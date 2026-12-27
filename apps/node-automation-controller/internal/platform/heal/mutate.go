// mutate.go — centralized apiserver write wrappers (PatchObject,
// DeleteObject, CreateObject) enforcing dry-run/self-heal suppression,
// optional Flux conflict gating, and fleet-budget refunds on
// suppression or non-executed errors (403/404/409/AlreadyExists).
package heal

import (
	"cmp"
	"context"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

// MutationOpts configures dry-run suppression, optional Flux ownership
// gating, and budget refund semantics for a single Kubernetes write.
type MutationOpts struct {
	// CS feeds dry-run Normal Event emission (nil falls back to SetDryRunEventCS).
	CS kubernetes.Interface
	// Obj is the target object inspected for passiontech.dev/self-heal
	// and attached to emitted dry-run Events.
	Obj metav1.Object
	// Action identifies the mutation in dry-run logs, metrics, and Events.
	Action string
	// Now is the clock instant for Event rate-limiting, Flux gating, and
	// budget refunds. Defaults to time.Now() when zero.
	Now time.Time
	// BudgetGranted marks whether the caller acquired a fleet Budget grant
	// at Now to refund on suppression or non-executed API responses.
	BudgetGranted bool
	// SkipDisruptionRefund, when BudgetGranted is true, refunds only the
	// fleet budget (skipping GlobalDisruptionBudget refund) — used by
	// callers whose HealAllowedTracked returned disruptionRecorded=false
	// so an unrecorded hit never pops a sibling's hit at the same Now.
	SkipDisruptionRefund bool
	// DisruptionKind, when non-empty and BudgetGranted is false, enforces
	// CheckGlobalDisruptionBudget before executing the write (for direct
	// cordon/PDB/eviction paths that bypass heal.Allowed's fleet budget) and
	// refunds the hit on non-executed API responses.
	DisruptionKind DisruptionKind
	// FluxKind and FluxKey, when FluxKind != "", enforce FluxPatchGate
	// before executing the write.
	FluxKind string
	FluxKey  string
	// TargetModule and TargetKey, when both are non-empty, refund one
	// per-target circuit-breaker grant via RefundTarget at Now on
	// dry-run suppression, FluxPatchGate deferral, or non-executed
	// API responses (403/404/409/AlreadyExists).
	TargetModule string
	TargetKey    string
	// Policy optionally injects an isolated heal Policy; nil resolves
	// from ctx or DefaultPolicy().
	Policy *Policy
}

// PatchObject runs patchFn after checking dry-run/self-heal and optional
// Flux ownership gating. Returns executed=true only when patchFn runs
// and returns nil.
func PatchObject(ctx context.Context, opts MutationOpts, patchFn func(context.Context) error) (bool, error) {
	if opts.Action == "" {
		opts.Action = "patch"
	}
	return runMutation(ctx, opts, patchFn)
}

// DeleteObject runs deleteFn after checking dry-run/self-heal and optional
// Flux ownership gating. Returns executed=true only when deleteFn runs
// and returns nil.
func DeleteObject(ctx context.Context, opts MutationOpts, deleteFn func(context.Context) error) (bool, error) {
	if opts.Action == "" {
		opts.Action = "delete"
	}
	return runMutation(ctx, opts, deleteFn)
}

// CreateObject runs createFn after checking dry-run/self-heal and optional
// Flux ownership gating. Returns executed=true only when createFn runs
// and returns nil.
func CreateObject(ctx context.Context, opts MutationOpts, createFn func(context.Context) error) (bool, error) {
	if opts.Action == "" {
		opts.Action = "create"
	}
	return runMutation(ctx, opts, createFn)
}

func runMutation(ctx context.Context, opts MutationOpts, fn func(context.Context) error) (bool, error) {
	executed, _, err := runMutationWithReason(ctx, opts, fn)
	return executed, err
}

func runMutationWithReason(ctx context.Context, opts MutationOpts, fn func(context.Context) error) (bool, string, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	pol := ResolvePolicy(ctx, opts.Policy)
	if pol.CheckDryRunAt(ctx, opts.CS, opts.Obj, opts.Action, now) {
		refundMutationGrants(ctx, pol, opts, now)
		return false, "dry_run", nil
	}
	if opts.FluxKind != "" && !pol.FluxPatchGate(opts.FluxKind, opts.Obj, opts.FluxKey, now) {
		refundMutationGrants(ctx, pol, opts, now)
		return false, "flux_gate", nil
	}
	if !isNilObject(opts.Obj) && !pol.CheckExternalRevertWar(ctx, opts.CS, opts.Obj, opts.FluxKey, now) {
		refundMutationGrants(ctx, pol, opts, now)
		return false, "revert_war", nil
	}
	disruptionKind := opts.DisruptionKind
	if !opts.BudgetGranted && disruptionKind == "" && isNodeCordonOrTaintAction(opts.Action) {
		disruptionKind = DisruptionKindNodeCordon
	}
	disruptionRecorded := false
	if !opts.BudgetGranted && disruptionKind != "" {
		target := objectOscillationKey(opts.Obj, opts.Action)
		allow, recorded := pol.CheckGlobalDisruptionBudget(ctx, disruptionKind, ModuleFromContext(ctx), target, now)
		if !allow {
			refundMutationGrants(ctx, pol, opts, now)
			return false, "disruption_budget", nil
		}
		disruptionRecorded = recorded
	}
	if err := fn(ctx); err != nil {
		if isNonExecutedAPIError(err) {
			refundMutationGrants(ctx, pol, opts, now)
			if disruptionRecorded {
				pol.RefundGlobalDisruptionBudget(disruptionKind, now)
			}
		}
		return false, "", err
	}
	if !isNilObject(opts.Obj) {
		pol.RecordDisruptionObjectMutation(opts.Obj, opts.FluxKey, now)
	}
	return true, "", nil
}

func refundMutationGrants(ctx context.Context, pol *Policy, opts MutationOpts, now time.Time) {
	if opts.BudgetGranted && !pol.IsDryRunContext(ctx) {
		if opts.SkipDisruptionRefund {
			pol.refundFleetBudgetOnly(now)
		} else if opts.DisruptionKind != "" {
			pol.refundFleetBudgetOnly(now)
			if !IsTier0Emergency(ctx) && !isNodeRecoveryAction(opts.Action) {
				pol.RefundGlobalDisruptionBudget(opts.DisruptionKind, now)
			}
		} else {
			pol.RefundGrantForAction(ctx, opts.Action, now)
		}
	}
	if opts.TargetModule != "" && opts.TargetKey != "" {
		pol.RefundTarget(opts.TargetModule, opts.TargetKey, now)
	}
}

func isNonExecutedAPIError(err error) bool {
	return apierrors.IsNotFound(err) ||
		apierrors.IsConflict(err) ||
		apierrors.IsAlreadyExists(err) ||
		apierrors.IsForbidden(err)
}

// WorkloadPatchOpts configures WorkloadPatchAndStamp for guarded workload
// patching: sweep disruption reservation, Flux conflict gating, dry-run and
// self-heal suppression, mutation, RAM cooldown stamping, and optional
// persisted annotation stamping.
type WorkloadPatchOpts struct {
	CS              kubernetes.Interface
	Obj             metav1.Object
	Kind            string // used for FluxPatchGate ("Deployment" -> "deployment", etc.)
	Action          string // defaults to "patch-workload"
	Now             time.Time
	WorkloadKey     string
	FluxGateKey     string
	BudgetGranted   bool
	TargetModule    string
	TargetKey       string
	PatchFn         func(ctx context.Context) error
	RecordAnnoPatch bool
	RecordPayload   []byte
	Heals           *state.CooldownSet
	HealKey         string
	StampAnno       string
	StampFn         func(ctx context.Context, data []byte) error
	Policy          *Policy
}

// WorkloadPatchResult summarizes the outcome of WorkloadPatchAndStamp.
type WorkloadPatchResult struct {
	Patched    bool
	Attempted  bool
	SkipReason string // "workload_key", "flux_gate", "dry_run", or "revert_war" when cleanly skipped
	StampErr   error  // non-nil when PatchFn succeeded but StampPersisted failed
	Err        error
}

// WorkloadPatchAndStamp unifies WorkloadKey reservation, FluxPatchGate,
// PatchObject (dry-run/self-heal/budget-refund), RecordAnnoPatch, unconditional
// in-RAM CooldownSet stamping after patch success, and optional StampPersisted.
func WorkloadPatchAndStamp(ctx context.Context, opts WorkloadPatchOpts) WorkloadPatchResult {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	pol := ResolvePolicy(ctx, opts.Policy)
	if opts.Policy != nil {
		ctx = WithPolicy(ctx, opts.Policy)
	}
	if opts.WorkloadKey != "" && !kube.TryReserveWorkloadKey(ctx, opts.WorkloadKey) {
		refundMutationGrants(ctx, pol, MutationOpts{
			BudgetGranted: opts.BudgetGranted,
			TargetModule:  opts.TargetModule,
			TargetKey:     opts.TargetKey,
			Policy:        pol,
		}, now)
		return WorkloadPatchResult{SkipReason: "workload_key"}
	}
	action := opts.Action
	if action == "" {
		action = "patch-workload"
	}
	// Evaluate dry-run / passiontech.dev/self-heal BEFORE FluxPatchGate so
	// suppressed mutations never poison Flux conflict history or emit false
	// GitOpsAutoHealConflict alerts (H1).
	if pol.CheckDryRunAt(ctx, opts.CS, opts.Obj, action, now) {
		if opts.WorkloadKey != "" {
			kube.ReleaseWorkloadKey(ctx, opts.WorkloadKey)
		}
		refundMutationGrants(ctx, pol, MutationOpts{
			BudgetGranted: opts.BudgetGranted,
			TargetModule:  opts.TargetModule,
			TargetKey:     opts.TargetKey,
			Policy:        pol,
		}, now)
		return WorkloadPatchResult{SkipReason: "dry_run"}
	}
	if opts.FluxGateKey != "" && !pol.FluxPatchGate(strings.ToLower(opts.Kind), opts.Obj, opts.FluxGateKey, now) {
		if opts.WorkloadKey != "" {
			kube.ReleaseWorkloadKey(ctx, opts.WorkloadKey)
		}
		refundMutationGrants(ctx, pol, MutationOpts{
			BudgetGranted: opts.BudgetGranted,
			TargetModule:  opts.TargetModule,
			TargetKey:     opts.TargetKey,
			Policy:        pol,
		}, now)
		return WorkloadPatchResult{SkipReason: "flux_gate"}
	}
	executed, skipReason, perr := runMutationWithReason(ctx, MutationOpts{
		CS:            opts.CS,
		Obj:           opts.Obj,
		Action:        action,
		Now:           now,
		BudgetGranted: opts.BudgetGranted,
		TargetModule:  opts.TargetModule,
		TargetKey:     opts.TargetKey,
		Policy:        pol,
	}, opts.PatchFn)
	if perr != nil {
		if opts.WorkloadKey != "" {
			kube.ReleaseWorkloadKey(ctx, opts.WorkloadKey)
		}
		if isNonExecutedAPIError(perr) {
			return WorkloadPatchResult{Err: perr}
		}
		return WorkloadPatchResult{Attempted: true, Err: perr}
	}
	if !executed {
		if opts.WorkloadKey != "" {
			kube.ReleaseWorkloadKey(ctx, opts.WorkloadKey)
		}
		return WorkloadPatchResult{SkipReason: cmp.Or(skipReason, "dry_run")}
	}
	if opts.RecordAnnoPatch && !isNilObject(opts.Obj) && len(opts.RecordPayload) > 0 {
		kube.RecordAnnoPatch(ctx, opts.Obj, opts.RecordPayload)
	}
	// Always stamp the in-RAM cooldown ledger once the workload patch itself
	// succeeded, even if the persisted annotation stamp fails below.
	if opts.Heals != nil && opts.HealKey != "" {
		opts.Heals.Stamp(opts.HealKey, now)
	}
	var stampErr error
	if opts.StampAnno != "" && opts.StampFn != nil {
		stampErr = StampPersisted(ctx, opts.Obj, opts.StampFn, opts.StampAnno, opts.Heals, opts.HealKey, now)
	}
	return WorkloadPatchResult{
		Patched:   true,
		Attempted: true,
		StampErr:  stampErr,
	}
}
