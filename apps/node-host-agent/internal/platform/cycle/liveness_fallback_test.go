// liveness_fallback_test.go — regression test for P2 collectFallbacks
// recursing into children when all children are bare-Heartbeat (non-Runner) loopers.
package cycle

import "testing"

func TestLivenessFallbacksRecursesIntoNonRunnerChildren(t *testing.T) {
	parent := NewLiveness()
	childA := NewLiveness()
	childB := NewLiveness()
	detachA := parent.Attach(childA)
	defer detachA()
	detachB := parent.Attach(childB)
	defer detachB()

	fbs := parent.Fallbacks()
	if len(fbs) != 2 {
		t.Fatalf("Fallbacks() len = %d, want 2 child fallbacks", len(fbs))
	}
	if fbs[0] == parent.Fallback() || fbs[1] == parent.Fallback() {
		t.Fatal("Fallbacks() returned parent fallback instead of child fallbacks")
	}
	if fbs[0] != childA.Fallback() || fbs[1] != childB.Fallback() {
		t.Fatalf("Fallbacks() did not return childA/childB fallbacks")
	}
}
