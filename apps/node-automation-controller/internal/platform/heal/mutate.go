// mutate.go — centralized apiserver write wrappers (PatchObject,
// DeleteObject, CreateObject) enforcing dry-run/self-heal suppression,
// optional Flux conflict gating, and fleet-budget refunds on
// suppression or non-executed errors (403/404/409/AlreadyExists).
package heal

import (
	"context"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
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
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	if CheckDryRunAt(ctx, opts.CS, opts.Obj, opts.Action, now) {
		refundMutationGrants(opts, now)
		return false, nil
	}
	if opts.FluxKind != "" && !FluxPatchGate(opts.FluxKind, opts.Obj, opts.FluxKey, now) {
		refundMutationGrants(opts, now)
		return false, nil
	}
	if err := fn(ctx); err != nil {
		if isNonExecutedAPIError(err) {
			refundMutationGrants(opts, now)
		}
		return false, err
	}
	return true, nil
}

func refundMutationGrants(opts MutationOpts, now time.Time) {
	if opts.BudgetGranted {
		budgetRefund(now)
	}
	if opts.TargetModule != "" && opts.TargetKey != "" {
		RefundTarget(opts.TargetModule, opts.TargetKey, now)
	}
}

func isNonExecutedAPIError(err error) bool {
	return apierrors.IsNotFound(err) ||
		apierrors.IsConflict(err) ||
		apierrors.IsAlreadyExists(err) ||
		apierrors.IsForbidden(err)
}
