// memo.go — generic per-sweep memoization primitives aliased onto
// libs/hostkit/ledger (usable across packages without pulling in
// probefw.Snapshot). Zero values are ready to use without constructors.
package state

import (
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/ledger"
)

// SweepMemo caches one sweep-scoped value under a mutex so concurrent
// or repeated callers inside a sweep invoke load at most once.
type SweepMemo[T any] = ledger.SweepMemo[T]

// KeyedSweepMemo caches per-key sweep results with per-key
// singleflight coalescing.
type KeyedSweepMemo[K comparable, T any] = ledger.KeyedMemo[K, T]
