// confirm_marker_test.go — regression test for P2 ConfirmMarker consulting
// RAM lastSpent under shared.mu (even when marker file write fails on EROFS).
package hoststate

import (
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

func TestConfirmMarkerConsultsLastSpentAndIsRaceSafe(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	dir := filepath.Join(t.TempDir(), "ro-dir")
	if err := os.MkdirAll(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

	clk := timex.NewCell(func() time.Time { return now })
	s := New(dir, "", clk.Now, slog.Default)
	// Even if disk write fails (read-only dir), RAM lastSpent must record firstSeen.
	first1, conf1 := s.ConfirmMarker("seen-item", 5*time.Minute)
	if !first1 || conf1 {
		t.Fatalf("first call = (%t, %t), want (true, false)", first1, conf1)
	}
	first2, conf2 := s.ConfirmMarker("seen-item", 5*time.Minute)
	if first2 || conf2 {
		t.Fatalf("second call before minAge = (%t, %t), want (false, false)", first2, conf2)
	}
	now = now.Add(6 * time.Minute)
	first3, conf3 := s.ConfirmMarker("seen-item", 5*time.Minute)
	if first3 || !conf3 {
		t.Fatalf("third call after minAge = (%t, %t), want (false, true)", first3, conf3)
	}

	// Concurrent first-seen calls on a fresh marker must yield exactly ONE firstSeen.
	rw := New(t.TempDir(), "", clk.Now, slog.Default)
	var wg sync.WaitGroup
	firstCount := 0
	var mu sync.Mutex
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if first, _ := rw.ConfirmMarker("race-marker", time.Minute); first {
				mu.Lock()
				firstCount++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if firstCount != 1 {
		t.Fatalf("concurrent firstSeen count = %d, want 1", firstCount)
	}
}
