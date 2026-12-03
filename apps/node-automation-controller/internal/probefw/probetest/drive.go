// Package probetest provides lightweight test-driving helpers for probefw.Check
// implementations without pulling in the domain-layer health/probetest harness.
package probetest

import (
	"context"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func init() {
	// Arm the sweep-snapshot immutability tripwire for any test binary
	// driving checks through Drive.
	probefw.EnableSnapshotVerify()
}

// Drive runs chk inside a fresh probefw sweep snapshot bound to d and asserts
// via VerifySweepSnapshotUnmutated that chk did not mutate memoized census
// state in place. If ctx is nil, t.Context() is used.
func Drive(t *testing.T, ctx context.Context, d *probefw.Deps, chk probefw.Check) probefw.Result {
	t.Helper()
	if chk == nil {
		t.Fatal("probetest.Drive: nil check")
	}
	if ctx == nil {
		ctx = t.Context()
	}
	sctx := probefw.WithSweepSnapshot(ctx, d)
	res := chk.Run(sctx)
	probefw.WaitSweepSnapshotFlights(sctx)
	probefw.VerifySweepSnapshotUnmutated(sctx)
	return res
}
