package ledger

import (
	"testing"
	"time"
)

func TestFirstSeenLedgerLenClearPruneExpired(t *testing.T) {
	var l FirstSeenLedger
	if l.Len() != 0 {
		t.Fatalf("empty Len = %d, want 0", l.Len())
	}
	t0 := time.Unix(1000, 0)
	l.Observe("old", t0)
	l.Observe("fresh", t0.Add(50*time.Second))
	l.Observe("future-corrupt", t0.Add(10*time.Minute))
	if l.Len() != 3 {
		t.Fatalf("Len = %d, want 3", l.Len())
	}

	pruned := l.PruneExpired(t0.Add(60*time.Second), 30*time.Second)
	if pruned != 2 {
		t.Fatalf("PruneExpired = %d, want 2", pruned)
	}
	if l.Len() != 1 {
		t.Fatalf("Len after PruneExpired = %d, want 1", l.Len())
	}
	if _, ok := l.Seen("fresh", t0.Add(60*time.Second)); !ok {
		t.Fatal("expected fresh to remain")
	}

	l.Clear()
	if l.Len() != 0 {
		t.Fatalf("Len after Clear = %d, want 0", l.Len())
	}
}

func TestSeenSetLenClear(t *testing.T) {
	var s SeenSet
	if s.Len() != 0 {
		t.Fatalf("empty Len = %d, want 0", s.Len())
	}
	s.Add("a")
	s.Add("b")
	if s.Len() != 2 {
		t.Fatalf("Len = %d, want 2", s.Len())
	}
	s.Clear()
	if s.Len() != 0 || s.Has("a") {
		t.Fatalf("expected empty SeenSet after Clear, Len=%d Has(a)=%v", s.Len(), s.Has("a"))
	}
}
