// worker_pool.go — the bounded per-pod fan-out the layer-2 DNS probe
// runs through. Every dnsFn call dials UDP+TCP :53 against one
// CoreDNS pod with multi-second timeouts; one goroutine per pod would
// let the sweep's wall-clock and socket count grow with the fleet,
// so the pool caps the in-flight probes and the verdicts still land
// in one deterministic sequential pass afterwards.
package corednswatchdog

import (
	"context"
	"errors"
	"fmt"

	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/poolx"
)

// boundedForEach runs visit(i) for every index in [0, len(n)) with at
// most probePoolSize goroutines in flight, blocking until all of them
// finish. Each index runs exactly once; visit must only touch its own
// index (results slots) plus goroutine-safe seams — shared state
// (streak ledgers, maps) stays in the caller's sequential pass.
func boundedForEach(ctx context.Context, n []string, visit func(i int)) {
	if len(n) == 0 {
		return
	}
	indices := make([]int, len(n))
	for i := range indices {
		indices[i] = i
	}
	outcomes := poolx.RunBounded(ctx, probePoolSize, indices, func(_ context.Context, idx int) error {
		visit(idx)
		return nil
	})
	for i, err := range outcomes {
		var pe *poolx.PanicError
		if errors.As(err, &pe) {
			logf.Log.WithName("coredns-stale-watchdog").Error(
				fmt.Errorf("worker panic: %v", pe.Value),
				"corednswatchdog probe worker panicked",
				"index", i, "stack", string(pe.Stack))
		}
	}
}
