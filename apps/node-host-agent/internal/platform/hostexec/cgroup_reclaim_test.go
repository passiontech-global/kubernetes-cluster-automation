//go:build linux

package hostexec

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func setupFakeCgroupSelf(t *testing.T, rel, swapMax, meminfo, stat string) (procCG, meminfoPath, cgRoot, reclaimPath string) {
	t.Helper()
	tmp := t.TempDir()
	procCG = filepath.Join(tmp, "self-cgroup")
	if err := os.WriteFile(procCG, []byte("0::"+rel+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	meminfoPath = filepath.Join(tmp, "meminfo")
	if meminfo != "" {
		if err := os.WriteFile(meminfoPath, []byte(meminfo), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cgRoot = filepath.Join(tmp, "cgroup")
	cgDir := filepath.Join(cgRoot, filepath.FromSlash(rel))
	if err := os.MkdirAll(cgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if swapMax != "" {
		if err := os.WriteFile(filepath.Join(cgDir, "memory.swap.max"), []byte(swapMax), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if stat != "" {
		if err := os.WriteFile(filepath.Join(cgDir, "memory.stat"), []byte(stat), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	reclaimPath = filepath.Join(cgDir, "memory.reclaim")
	if err := os.WriteFile(reclaimPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	return procCG, meminfoPath, cgRoot, reclaimPath
}

func TestReclaimSelfCgroupSlabWritesDeltaAboveThreshold(t *testing.T) {
	const threshold = 128 << 20
	const keep = 32 << 20
	const rel = "/kubepods.slice/pod1/ctr1"
	procCG, meminfo, cgRoot, reclaimPath := setupFakeCgroupSelf(
		t, rel, "0\n", "SwapTotal: 1024 kB\n",
		"anon 33554432\nslab_reclaimable 536870912\n",
	)
	got, ok := reclaimSelfCgroupSlab(procCG, meminfo, cgRoot, threshold, keep)
	want := int64(536870912 - keep)
	if !ok || got != want {
		t.Fatalf("reclaimSelfCgroupSlab = (%d, %v), want (%d, true)", got, ok, want)
	}
	body, err := os.ReadFile(reclaimPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "503316480\n" {
		t.Fatalf("memory.reclaim = %q, want 503316480\\n", body)
	}
}

func TestReclaimSelfCgroupSlabRespectsThresholdRootAndSwap(t *testing.T) {
	// Below threshold -> no write.
	procCG, meminfo, cgRoot, reclaimPath := setupFakeCgroupSelf(
		t, "/kubepods.slice/pod2", "0\n", "",
		"slab_reclaimable 67108864\n",
	)
	if got, ok := reclaimSelfCgroupSlab(procCG, meminfo, cgRoot, DefaultSelfSlabThreshold, DefaultSelfSlabKeep); ok || got != 0 {
		t.Fatalf("below threshold = (%d, %v), want (0, false)", got, ok)
	}
	if b, _ := os.ReadFile(reclaimPath); len(b) != 0 {
		t.Fatalf("unexpected write below threshold: %q", b)
	}

	// Root cgroup "/" must never touch root memory.reclaim.
	rootCG, rootMI, rootRoot, rootReclaim := setupFakeCgroupSelf(
		t, "/", "0\n", "", "slab_reclaimable 536870912\n",
	)
	if _, ok := reclaimSelfCgroupSlab(rootCG, rootMI, rootRoot, DefaultSelfSlabThreshold, DefaultSelfSlabKeep); ok {
		t.Fatal("root cgroup reclaim should be refused")
	}
	if b, _ := os.ReadFile(rootReclaim); len(b) != 0 {
		t.Fatalf("unexpected root memory.reclaim write: %q", b)
	}

	// Swap enabled in both memory.swap.max and /proc/meminfo -> refuse to avoid swapping anon.
	swapCG, swapMI, swapRoot, swapReclaim := setupFakeCgroupSelf(
		t, "/system.slice/unit.service", "max\n", "SwapTotal: 4194304 kB\n", "slab_reclaimable 536870912\n",
	)
	if _, ok := reclaimSelfCgroupSlab(swapCG, swapMI, swapRoot, DefaultSelfSlabThreshold, DefaultSelfSlabKeep); ok {
		t.Fatal("reclaim with active swap should be skipped")
	}
	if b, _ := os.ReadFile(swapReclaim); len(b) != 0 {
		t.Fatalf("unexpected memory.reclaim write with active swap: %q", b)
	}

	// Swap disabled globally in /proc/meminfo even when memory.swap.max=max -> allowed.
	noSwapMI := filepath.Join(filepath.Dir(swapMI), "meminfo-noswap")
	if err := os.WriteFile(noSwapMI, []byte("MemTotal: 8388608 kB\nSwapTotal: 0 kB\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := reclaimSelfCgroupSlab(swapCG, noSwapMI, swapRoot, DefaultSelfSlabThreshold, DefaultSelfSlabKeep); !ok {
		t.Fatal("reclaim with SwapTotal=0 should proceed")
	}
}

func TestReclaimSelfCgroupSlabTreatsEAGAINAsProgressAndEPERMAsFailure(t *testing.T) {
	const threshold = 128 << 20
	const keep = 32 << 20
	procCG, meminfo, cgRoot, reclaimPath := setupFakeCgroupSelf(
		t, "/kubepods.slice/pod-eagain/ctr1", "0\n", "SwapTotal: 0 kB\n",
		"slab_reclaimable 536870912\n",
	)
	want := int64(536870912 - keep)

	got, ok := reclaimSelfCgroupSlabWith(procCG, meminfo, cgRoot, threshold, keep, func(path, val string) error {
		if path != reclaimPath {
			t.Fatalf("path = %q, want %q", path, reclaimPath)
		}
		return &os.PathError{Op: "write", Path: path, Err: syscall.EAGAIN}
	})
	if !ok || got != want {
		t.Fatalf("EAGAIN reclaimSelfCgroupSlabWith = (%d, %v), want (%d, true)", got, ok, want)
	}

	got, ok = reclaimSelfCgroupSlabWith(procCG, meminfo, cgRoot, threshold, keep, func(path, _ string) error {
		if errors.Is(syscall.EPERM, syscall.EAGAIN) {
			t.Fatal("unreachable")
		}
		return &os.PathError{Op: "write", Path: path, Err: syscall.EPERM}
	})
	if ok || got != 0 {
		t.Fatalf("EPERM reclaimSelfCgroupSlabWith = (%d, %v), want (0, false)", got, ok)
	}
}
