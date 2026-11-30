// p1_regressions_test.go — regression coverage for backend probe errors clearing stale JWKS kid sets.
package apiserverendpointguard

import (
	"errors"
	"testing"

	"github.com/go-logr/logr"
)

func TestBackendProbeErrorClearsStaleKIDs(t *testing.T) {
	st1 := &backendProbeState{ip: "10.0.0.1", lastKIDs: "old-kid"}
	st2 := &backendProbeState{ip: "10.0.0.2", lastKIDs: "new-kid"}
	st3 := &backendProbeState{ip: "10.0.0.3", lastKIDs: "new-kid"}

	// Probe fails on st1 -> st1.lastKIDs must be cleared so dead backend cannot trigger false skew or vote.
	foldStreaks(logr.Discard(), st1, apiProbeResult{err: errors.New("dial timeout")}, t.Context(), false)
	if st1.lastKIDs != "" {
		t.Fatalf("expected failed backend lastKIDs cleared, got %q", st1.lastKIDs)
	}

	backends := map[string]*backendProbeState{"10.0.0.1": st1, "10.0.0.2": st2, "10.0.0.3": st3}
	for range endpointGuardKidSkewCycles {
		jwksCensus(logr.Discard(), []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}, backends)
	}
	if st1.kidSkewStreak != 0 {
		t.Fatalf("dead/erroring backend accumulated kidSkewStreak = %d, want 0", st1.kidSkewStreak)
	}
}
