package hoststate

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

func TestHAProxyDrainLedgerMultiOwnerAndPersistence(t *testing.T) {
	dir := t.TempDir()
	l1 := NewHAProxyDrainLedger(dir)
	l2 := NewHAProxyDrainLedger(dir)

	if err := l1.EnterFrom("api_local_back", "ctl-01", HAProxyOwnerCCMLeaseLoss); err != nil {
		t.Fatalf("EnterFrom ccm: %v", err)
	}
	if err := l2.EnterFrom("api_local_back", "ctl-01", HAProxyOwnerAPIProber); err != nil {
		t.Fatalf("EnterFrom apiprober: %v", err)
	}

	got := l1.Owners("api_local_back", "ctl-01")
	want := []string{HAProxyOwnerAPIProber, HAProxyOwnerCCMLeaseLoss}
	if !slices.Equal(got, want) {
		t.Fatalf("owners=%v want %v", got, want)
	}

	// Simulate restart: a fresh instance picks up persisted owners from disk.
	l3 := NewHAProxyDrainLedger(dir)
	if got3 := l3.Owners("api_local_back", "ctl-01"); !slices.Equal(got3, want) {
		t.Fatalf("reloaded owners=%v want %v", got3, want)
	}

	rem, err := l3.ExitFrom("api_local_back", "ctl-01", HAProxyOwnerAPIProber)
	if err != nil {
		t.Fatalf("ExitFrom apiprober: %v", err)
	}
	if !slices.Equal(rem, []string{HAProxyOwnerCCMLeaseLoss}) {
		t.Fatalf("remaining after apiprober exit=%v want [ccm_lease_loss]", rem)
	}

	rem, err = l1.ExitFrom("api_local_back", "ctl-01", HAProxyOwnerCCMLeaseLoss)
	if err != nil {
		t.Fatalf("ExitFrom ccm: %v", err)
	}
	if len(rem) != 0 {
		t.Fatalf("remaining after both exit=%v want empty", rem)
	}
	if snap := l2.Snapshot(); len(snap) != 0 {
		t.Fatalf("snapshot=%v want empty", snap)
	}
	raw, err := os.ReadFile(filepath.Join(dir, haproxyDrainLedgerFile))
	if err != nil {
		t.Fatalf("read persisted ledger: %v", err)
	}
	if len(raw) == 0 {
		t.Fatal("persisted ledger file empty")
	}
}

func TestHAProxyDrainLedgerConcurrentAndCollector(t *testing.T) {
	dir := t.TempDir()
	ledger := NewHAProxyDrainLedger(dir)
	reg := prometheus.NewRegistry()
	if err := reg.Register(NewHAProxyDrainCollector(ledger)); err != nil {
		t.Fatalf("register collector: %v", err)
	}

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			owner := fmt.Sprintf("owner-%d", id)
			if err := ledger.EnterFrom("be", "srv1", owner); err != nil {
				t.Errorf("enter %s: %v", owner, err)
			}
		}(i)
	}
	wg.Wait()

	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	var count int
	for _, mf := range mfs {
		if mf.GetName() == "node_host_agent_haproxy_backend_drained" {
			count = len(mf.GetMetric())
			for _, m := range mf.GetMetric() {
				if m.GetGauge().GetValue() != 1 {
					t.Fatalf("gauge value=%v want 1", m.GetGauge().GetValue())
				}
			}
		}
	}
	if count != 8 {
		t.Fatalf("metric series count=%d want 8", count)
	}

	for i := range 8 {
		if _, err := ledger.ExitFrom("be", "srv1", fmt.Sprintf("owner-%d", i)); err != nil {
			t.Fatalf("exit owner-%d: %v", i, err)
		}
	}
	mfs, err = reg.Gather()
	if err != nil {
		t.Fatalf("gather after release: %v", err)
	}
	var post *dto.MetricFamily
	for _, mf := range mfs {
		if mf.GetName() == "node_host_agent_haproxy_backend_drained" {
			post = mf
		}
	}
	if post != nil && len(post.GetMetric()) != 0 {
		t.Fatalf("expected 0 drained series after release, got %d", len(post.GetMetric()))
	}
}

func TestHAProxyDrainLedgerReadOnlyAndLockFailureSemantics(t *testing.T) {
	t.Run("read_only_does_not_create_missing_dir", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "never-created")
		l := NewHAProxyDrainLedger(missing)
		if owners := l.Owners("be", "srv"); len(owners) != 0 {
			t.Fatalf("unexpected owners=%v", owners)
		}
		if snap := l.Snapshot(); len(snap) != 0 {
			t.Fatalf("unexpected snapshot=%v", snap)
		}
		if _, err := os.Stat(missing); !os.IsNotExist(err) {
			t.Fatalf("read-only lookup created dir %s (err=%v)", missing, err)
		}
	})

	t.Run("exclusive_lock_failure_returns_error_not_unlocked", func(t *testing.T) {
		blocker := filepath.Join(t.TempDir(), "blocker-file")
		if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		l := NewHAProxyDrainLedger(blocker)
		if err := l.EnterFrom("be", "srv", HAProxyOwnerAPIProber); err == nil {
			t.Fatal("expected EnterFrom error when lock dir cannot be created")
		}
		if owners := l.Owners("be", "srv"); len(owners) != 0 {
			t.Fatalf("EnterFrom must not mutate state when lock failed, got %v", owners)
		}
		if _, err := l.ExitFrom("be", "srv", HAProxyOwnerAPIProber); err == nil {
			t.Fatal("expected ExitFrom error when lock dir cannot be created")
		}
	})
}
