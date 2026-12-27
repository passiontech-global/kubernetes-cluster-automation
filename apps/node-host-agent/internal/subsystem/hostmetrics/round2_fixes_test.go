// round2_fixes_test.go — Round 2 regression tests for hostmetrics:
//   - Item 5: LocalPV rotating cursor preserves unwalked live PVCs from prev,
//     prunes deleted PVCs, and avoids regressing boundary PVC sizes.
//   - Item 6: memory.min finite non-leaf protection, empty max-delegated slice
//     returns 0 (no false overcommit), and budget truncation invalidates snapshot.
//   - Item 15: epoll/userns tracks pidsTruncated separately from fdsTruncated.
package hostmetrics

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestLocalPVPreservesPrevOnTruncationPrunesDeletedAndProtectsBoundary(t *testing.T) {
	cfg, _ := fixture(t)
	root := t.TempDir()
	cfg.OpenEBSLocalDir = root
	cfg.localPVTotalBudget = 5 // stops mid-pvc-002

	for _, pvc := range []string{"pvc-001", "pvc-002", "pvc-003"} {
		dir := filepath.Join(root, pvc)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		for i := range 3 {
			testutil.WriteFile(t, filepath.Join(dir, fmt.Sprintf("f%d.bin", i)), "0123456789") // 10B each = 30B
		}
	}

	c := New(cfg)
	prev := map[string]int64{
		"pvc-001": 30,
		"pvc-002": 30,
		"pvc-003": 30,
		"pvc-old": 999, // deleted on disk -> must be pruned
	}
	got := c.walkLocalPVDirsCtx(context.Background(), prev)

	if _, exists := got["pvc-old"]; exists {
		t.Fatalf("deleted PVC pvc-old was not pruned: %v", got)
	}
	// Unwalked live PVC (pvc-003) MUST remain in output from prev!
	if got["pvc-003"] != 30 {
		t.Fatalf("unwalked live pvc-003 = %d, want 30 (preserved from prev)", got["pvc-003"])
	}
	// Boundary PVC (pvc-002) where budget ran out mid-PVC must keep max(prev, walked) = 30, not partial 0/10.
	if got["pvc-002"] < 30 {
		t.Fatalf("boundary pvc-002 regressed to partial %d, want >= 30", got["pvc-002"])
	}
}

func TestMemoryMinFiniteNonLeafEmptyMaxAndBudgetTruncation(t *testing.T) {
	const memTotalBytes = uint64(10) << 30

	t.Run("finite_non_leaf_protects_subtree_even_when_children_are_0", func(t *testing.T) {
		cfg, _ := fixture(t)
		cfg.MeminfoFile = filepath.Join(cfg.ProcRoot, "meminfo")
		testutil.WriteFile(t, cfg.MeminfoFile, fmt.Sprintf("MemTotal: %d kB\n", memTotalBytes/1024))

		kp := filepath.Join(cfg.CgroupRoot, "kubepods.slice")
		testutil.WriteFile(t, filepath.Join(kp, "memory.min"), fmt.Sprintf("%d\n", uint64(9)<<30))
		testutil.WriteFile(t, filepath.Join(kp, "kubepods-burstable.slice", "memory.min"), "0\n")

		c := New(cfg)
		snap := c.scanKubepodsMemoryMin()
		if !snap.ok || snap.memoryMinByte != uint64(9)<<30 || !snap.overcommit {
			t.Fatalf("finite non-leaf memory.min = %+v, want 9GiB overcommit=true", snap)
		}
	})

	t.Run("empty_max_slices_return_0_not_overcommit", func(t *testing.T) {
		cfg, _ := fixture(t)
		cfg.MeminfoFile = filepath.Join(cfg.ProcRoot, "meminfo")
		testutil.WriteFile(t, cfg.MeminfoFile, fmt.Sprintf("MemTotal: %d kB\n", memTotalBytes/1024))

		kp := filepath.Join(cfg.CgroupRoot, "kubepods.slice")
		testutil.WriteFile(t, filepath.Join(kp, "memory.min"), "max\n")
		testutil.WriteFile(t, filepath.Join(kp, "kubepods-burstable.slice", "memory.min"), "max\n")

		c := New(cfg)
		snap := c.scanKubepodsMemoryMin()
		if !snap.ok || snap.memoryMinByte != 0 || snap.overcommit {
			t.Fatalf("empty max slices = %+v, want ok=true bytes=0 overcommit=false", snap)
		}
	})

	t.Run("budget_exhaustion_propagates_truncated", func(t *testing.T) {
		dir := t.TempDir()
		testutil.WriteFile(t, filepath.Join(dir, "memory.min"), "max\n")
		testutil.WriteFile(t, filepath.Join(dir, "child1", "memory.min"), "1024\n")
		testutil.WriteFile(t, filepath.Join(dir, "child2", "memory.min"), "2048\n")

		budget := 2 // enough for root + child1, runs out before child2
		_, _, truncated := walkKubepodsMemoryMin(dir, memTotalBytes, &budget)
		if !truncated {
			t.Fatal("expected truncated=true when budget exhausted mid-walk")
		}
	})
}

func TestEpollUserNSPIDsTruncatedGatesUserNSIndependentlyFromFDsTruncated(t *testing.T) {
	procRoot := t.TempDir()
	epollMax := filepath.Join(t.TempDir(), "max_user_watches")
	userNSMax := filepath.Join(t.TempDir(), "max_user_namespaces")
	testutil.WriteFile(t, epollMax, "100\n")
	testutil.WriteFile(t, userNSMax, "10\n")

	for i, pid := range []string{"100", "200", "300"} {
		pidDir := filepath.Join(procRoot, pid)
		if err := os.MkdirAll(filepath.Join(pidDir, "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(pidDir, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(fmt.Sprintf("user:[402653%04d]", i+1), filepath.Join(pidDir, "ns", "user")); err != nil {
			t.Fatal(err)
		}
		for _, fd := range []string{"3", "4"} {
			if err := os.Symlink("/dev/null", filepath.Join(pidDir, "fd", fd)); err != nil {
				t.Fatal(err)
			}
		}
	}

	// PIDs truncated (maxPIDs=2 < 3 PIDs): BOTH userNS and epoll must be gated off.
	pidTrunc := scanEpollAndUserNSWithCaps(procRoot, epollMax, userNSMax, 2, 100)
	if pidTrunc.userNSActiveOK || pidTrunc.userNSRatioOK || pidTrunc.epollUsedOK {
		t.Fatalf("pidsTruncated must gate userNS and epoll off: %+v", pidTrunc)
	}

	// Only FDs truncated (maxPIDs=10, maxFDs=2 < 6 FDs): userNS stays valid, epoll gated off.
	fdTrunc := scanEpollAndUserNSWithCaps(procRoot, epollMax, userNSMax, 10, 2)
	if !fdTrunc.userNSActiveOK || fdTrunc.userNSActive != 3 || !fdTrunc.userNSRatioOK {
		t.Fatalf("fdsTruncated alone must keep userNS metrics valid: %+v", fdTrunc)
	}
	if fdTrunc.epollUsedOK || fdTrunc.epollRatioOK {
		t.Fatalf("fdsTruncated must gate epoll metrics off: %+v", fdTrunc)
	}
}
