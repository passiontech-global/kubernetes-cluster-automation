package hoststate

import (
	"errors"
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

	had, rem, err := l3.ExitFrom("api_local_back", "ctl-01", HAProxyOwnerAPIProber)
	if err != nil {
		t.Fatalf("ExitFrom apiprober: %v", err)
	}
	if !had {
		t.Fatal("expected hadOwner=true for apiprober")
	}
	if !slices.Equal(rem, []string{HAProxyOwnerCCMLeaseLoss}) {
		t.Fatalf("remaining after apiprober exit=%v want [ccm_lease_loss]", rem)
	}

	had, rem, err = l1.ExitFrom("api_local_back", "ctl-01", HAProxyOwnerCCMLeaseLoss)
	if err != nil {
		t.Fatalf("ExitFrom ccm: %v", err)
	}
	if !had {
		t.Fatal("expected hadOwner=true for ccm_lease_loss")
	}
	if len(rem) != 0 {
		t.Fatalf("remaining after both exit=%v want empty", rem)
	}
	hadMissing, remMissing, err := l1.ExitFrom("api_local_back", "ctl-01", HAProxyOwnerAPIProber)
	if err != nil || hadMissing || len(remMissing) != 0 {
		t.Fatalf("ExitFrom unowned=(%v,%v,%v) want (false,[],nil)", hadMissing, remMissing, err)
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
		if had, _, err := ledger.ExitFrom("be", "srv1", fmt.Sprintf("owner-%d", i)); err != nil || !had {
			t.Fatalf("exit owner-%d: had=%v err=%v", i, had, err)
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
		if _, _, err := l.ExitFrom("be", "srv", HAProxyOwnerAPIProber); err == nil {
			t.Fatal("expected ExitFrom error when lock dir cannot be created")
		}
	})

	t.Run("persist_failure_keeps_ram_and_metrics_consistent_with_disk", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0555 does not block root writes")
		}
		dir := t.TempDir()
		ledger := NewHAProxyDrainLedger(dir)
		reg := prometheus.NewRegistry()
		if err := reg.Register(NewHAProxyDrainCollector(ledger)); err != nil {
			t.Fatalf("register collector: %v", err)
		}

		// Persist initial owner A while dir is writable.
		if err := ledger.EnterFrom("be", "srv1", HAProxyOwnerAPIProber); err != nil {
			t.Fatalf("initial EnterFrom: %v", err)
		}

		// Make dir read-only so persistOwnersLocked fails (lock file already exists).
		if err := os.Chmod(dir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })

		// EnterFrom for owner B MUST fail and MUST NOT mutate RAM or Prometheus metrics.
		if err := ledger.EnterFrom("be", "srv1", HAProxyOwnerCCMLeaseLoss); err == nil {
			t.Fatal("expected EnterFrom error on read-only dir")
		}
		if owners := ledger.Owners("be", "srv1"); !slices.Equal(owners, []string{HAProxyOwnerAPIProber}) {
			t.Fatalf("RAM owners diverged after failed EnterFrom: got %v want [apiprober]", owners)
		}

		// ExitFrom for owner A MUST fail and MUST NOT delete owner A from RAM or metrics.
		if _, _, err := ledger.ExitFrom("be", "srv1", HAProxyOwnerAPIProber); err == nil {
			t.Fatal("expected ExitFrom error on read-only dir")
		}
		if owners := ledger.Owners("be", "srv1"); !slices.Equal(owners, []string{HAProxyOwnerAPIProber}) {
			t.Fatalf("RAM owners diverged after failed ExitFrom: got %v want [apiprober]", owners)
		}

		mfs, err := reg.Gather()
		if err != nil {
			t.Fatalf("gather: %v", err)
		}
		var series int
		for _, mf := range mfs {
			if mf.GetName() == "node_host_agent_haproxy_backend_drained" {
				series = len(mf.GetMetric())
			}
		}
		if series != 1 {
			t.Fatalf("drained metric series=%d want 1 (matching disk)", series)
		}
	})

	t.Run("boot_id_persisted_and_mismatched_boot_discarded", func(t *testing.T) {
		dir := t.TempDir()
		l1 := NewHAProxyDrainLedgerWithBootID(dir, "boot-1")
		if err := l1.EnterFrom("api_local_back", "ctl-01", HAProxyOwnerAPIProber); err != nil {
			t.Fatal(err)
		}
		// Same-boot restart retains claim.
		lSame := NewHAProxyDrainLedgerWithBootID(dir, "boot-1")
		if got := lSame.Owners("api_local_back", "ctl-01"); !slices.Equal(got, []string{HAProxyOwnerAPIProber}) {
			t.Fatalf("same-boot owners=%v want [apiprober]", got)
		}
		// Different boot discards stale claim.
		lReboot := NewHAProxyDrainLedgerWithBootID(dir, "boot-2")
		if got := lReboot.Owners("api_local_back", "ctl-01"); len(got) != 0 {
			t.Fatalf("cross-boot owners=%v want empty", got)
		}
		if snap := lReboot.Snapshot(); len(snap) != 0 {
			t.Fatalf("cross-boot snapshot=%v want empty", snap)
		}
	})

	t.Run("arbitrate_drain_and_enable_rollback_contracts", func(t *testing.T) {
		ledger := NewHAProxyDrainLedger(t.TempDir())
		// ArbitrateDrain rolls back newly claimed ownership on socket error.
		if _, err := ledger.ArbitrateDrain("be", "srv1", HAProxyOwnerAPIProber, func() (bool, error) {
			return false, errors.New("socket boom")
		}); err == nil {
			t.Fatal("expected error from ArbitrateDrain")
		}
		if got := ledger.Owners("be", "srv1"); len(got) != 0 {
			t.Fatalf("expected rollback on drain failure, got %v", got)
		}

		// ArbitrateEnable does NOT fabricate ownership when caller was not an owner.
		res, err := ledger.ArbitrateEnable("be", "srv1", HAProxyOwnerAPIProber, func() (bool, error) {
			return false, errors.New("manual maint enable failed")
		})
		if err == nil || res.HadOwner {
			t.Fatalf("expected error + HadOwner=false, got res=%+v err=%v", res, err)
		}
		if got := ledger.Owners("be", "srv1"); len(got) != 0 {
			t.Fatalf("phantom ownership fabricated: %v", got)
		}

		// ArbitrateEnable restores ownership when caller WAS an owner and enable fails.
		if err := ledger.EnterFrom("be", "srv1", HAProxyOwnerAPIProber); err != nil {
			t.Fatal(err)
		}
		res, err = ledger.ArbitrateEnable("be", "srv1", HAProxyOwnerAPIProber, func() (bool, error) {
			return false, errors.New("transient enable fail")
		})
		if err == nil || !res.HadOwner {
			t.Fatalf("expected error + HadOwner=true, got res=%+v err=%v", res, err)
		}
		if got := ledger.Owners("be", "srv1"); !slices.Equal(got, []string{HAProxyOwnerAPIProber}) {
			t.Fatalf("expected rollback for real owner, got %v", got)
		}
	})

	t.Run("reset_for_boot_clears_owners_on_lock_error", func(t *testing.T) {
		blocker := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		ledger := &HAProxyDrainLedger{
			dir:  blocker,
			file: filepath.Join(blocker, haproxyDrainLedgerFile),
			lock: filepath.Join(blocker, haproxyDrainLockFile),
			owners: map[string]map[string]map[string]struct{}{
				"be": {"srv1": {HAProxyOwnerAPIProber: {}}},
			},
			bootID: "boot-old",
		}
		if err := ledger.ResetForBoot("boot-new"); err == nil {
			t.Fatal("expected ResetForBoot error when lock path parent is a file")
		}
		if len(ledger.owners) != 0 {
			t.Fatalf("expected l.owners cleared on error, got %+v", ledger.owners)
		}
		if ledger.bootID != "boot-new" {
			t.Fatalf("bootID = %q, want boot-new", ledger.bootID)
		}
	})
}
