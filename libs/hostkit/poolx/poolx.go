// Package poolx provides a generic bounded, panic-safe worker pool with
// deterministic index-slotted output and context cancellation gating.
//
// Like the rest of libs/hostkit, poolx is stdlib-only (depguard:
// hostkit-stdlib-only).
package poolx

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"sync"
	"sync/atomic"
)

// PanicError wraps a panic value and stack trace recovered from a pool worker.
type PanicError struct {
	Value any
	Stack []byte
}

// Error implements error.
func (e *PanicError) Error() string {
	return fmt.Sprintf("poolx: worker panic: %v", e.Value)
}

// ItemResult holds the deterministic per-item outcome produced by ForEachBounded.
// On panic, Panicked is true, PanicVal and Stack record the recovered panic,
// and Err is a *PanicError.
type ItemResult[R any] struct {
	Value    R
	Err      error
	Panicked bool
	PanicVal any
	Stack    []byte
}

// ForEachBounded executes fn across items using at most limit concurrent
// workers (clamped to [1, len(items)]), returning a slice of ItemResult[R]
// aligned 1:1 with items by index.
//
// Each invocation of fn runs under a recover() guard so a panicking item is
// captured into its slot as a *PanicError without crashing the process or
// aborting sibling items. Before starting each item, workers check ctx.Err();
// items skipped due to context cancellation receive ctx.Err() in their slot
// without invoking fn.
func ForEachBounded[T, R any](ctx context.Context, limit int, items []T, fn func(context.Context, T) (R, error)) []ItemResult[R] {
	if len(items) == 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	results := make([]ItemResult[R], len(items))
	if fn == nil {
		err := errors.New("poolx: nil worker func")
		for i := range results {
			results[i].Err = err
		}
		return results
	}
	if err := ctx.Err(); err != nil {
		for i := range results {
			results[i].Err = err
		}
		return results
	}

	workers := limit
	if workers <= 0 {
		workers = 1
	}
	if workers > len(items) {
		workers = len(items)
	}

	var next atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for {
				idx := int(next.Add(1) - 1)
				if idx >= len(items) {
					return
				}
				if err := ctx.Err(); err != nil {
					results[idx] = ItemResult[R]{Err: err}
					continue
				}
				results[idx] = runItem(ctx, items[idx], fn)
			}
		})
	}
	wg.Wait()
	return results
}

func runItem[T, R any](ctx context.Context, item T, fn func(context.Context, T) (R, error)) (res ItemResult[R]) {
	defer func() {
		if r := recover(); r != nil {
			stack := debug.Stack()
			res = ItemResult[R]{
				Err:      &PanicError{Value: r, Stack: stack},
				Panicked: true,
				PanicVal: r,
				Stack:    stack,
			}
		}
	}()
	val, err := fn(ctx, item)
	return ItemResult[R]{Value: val, Err: err}
}

// RunBounded is a convenience wrapper around ForEachBounded for workers that
// return only an error, returning an index-aligned []error (panics are wrapped
// as *PanicError).
func RunBounded[T any](ctx context.Context, limit int, items []T, fn func(context.Context, T) error) []error {
	if len(items) == 0 {
		return nil
	}
	var wrapped func(context.Context, T) (struct{}, error)
	if fn != nil {
		wrapped = func(c context.Context, item T) (struct{}, error) {
			return struct{}{}, fn(c, item)
		}
	}
	res := ForEachBounded(ctx, limit, items, wrapped)
	errs := make([]error, len(res))
	for i := range res {
		errs[i] = res[i].Err
	}
	return errs
}
