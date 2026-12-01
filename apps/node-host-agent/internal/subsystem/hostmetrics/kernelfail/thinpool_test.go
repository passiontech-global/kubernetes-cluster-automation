// thinpool_test.go — unit tests for W10-11b LVM thin-pool and ZFS zpool guard.
package kernelfail

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

func TestThinPoolNoopWhenNeitherLVMNorZFSPresent(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.r.deps.Clock.Set(func() time.Time { return now })

	called := 0
	f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
		called++
		return "", errors.New("should not run")
	}

	// Pre-existing stale latch clears when neither storage backend exists.
	testutil.WriteFile(t, f.deps.Store.Path(latchdefs.LatchStorageThinPoolPressure), "1759999000\n")

	f.r.updateStorageThinPoolPressure(context.Background())
	if called != 0 {
		t.Fatalf("RunHostCmd called %d times when neither thin-pool nor ZFS present", called)
	}
	if f.deps.Store.Exists(latchdefs.LatchStorageThinPoolPressure) {
		t.Fatal("stale storage-thinpool-pressure latch not cleared on clean host")
	}
	if snap := f.r.LatestThinPool(); snap.Sampled {
		t.Fatalf("expected unsampled snapshot, got %+v", snap)
	}
}

func TestThinPoolLVMBreachClearAndRateLimit(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.r.deps.Clock.Set(func() time.Time { return now })

	// Seed a thin-pool device in /dev/mapper.
	testutil.WriteFile(t, filepath.Join(f.deps.HostRoot, "dev", "mapper", "vg0-thinpool-tpool"), "")

	lvsOut := "  vg0 root -wi-ao----\n  vg0 thinpool twi-aotz-- 84.90 79.90\n"
	var cmds [][]string
	f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
		cmds = append(cmds, slices.Clone(argv))
		return lvsOut, nil
	}

	// Below thresholds: clean, no latch.
	f.r.updateStorageThinPoolPressure(context.Background())
	if len(cmds) != 1 {
		t.Fatalf("cmds = %d, want 1", len(cmds))
	}
	wantArgv := []string{"lvs", "--noheadings", "--units", "b", "--select", "lv_attr=~^t", "-o", "vg_name,lv_name,lv_attr,data_percent,metadata_percent"}
	if !slices.Equal(cmds[0], wantArgv) {
		t.Fatalf("lvs argv = %v, want %v", cmds[0], wantArgv)
	}
	if f.deps.Store.Exists(latchdefs.LatchStorageThinPoolPressure) {
		t.Fatal("latch set below thresholds")
	}
	snap := f.r.LatestThinPool()
	if !snap.Sampled || len(snap.LVMPools) != 1 || snap.LVMPools[0].DataPercent != 84.90 || snap.LVMPools[0].MetadataPercent != 79.90 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	// Rate-limited within 2m window: 30s, 60s, 90s ticks do NOT invoke lvs.
	lvsOut = "  vg0 thinpool twi-aotz-- 90.00 50.00\n"
	for _, dt := range []time.Duration{30 * time.Second, 30 * time.Second, 30 * time.Second} {
		now = now.Add(dt)
		f.r.updateStorageThinPoolPressure(context.Background())
	}
	if len(cmds) != 1 {
		t.Fatalf("expected rate-limit to skip lvs within 2m, got %d calls", len(cmds))
	}

	// At +2m total: runs and breaches data_percent >= 85%.
	now = now.Add(30 * time.Second)
	f.r.updateStorageThinPoolPressure(context.Background())
	if len(cmds) != 2 {
		t.Fatalf("expected lvs call at 2m boundary, got %d", len(cmds))
	}
	if !f.deps.Store.Exists(latchdefs.LatchStorageThinPoolPressure) {
		t.Fatal("latch not set on data_percent=90.00")
	}
	logBytes, err := os.ReadFile(f.log)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logBytes), "STATE-ENTER: "+latchdefs.LatchStorageThinPoolPressure+" (lvm=vg0/thinpool(data=90.0%,meta=50.0%))") {
		t.Fatalf("missing expected STATE-ENTER evidence in log:\n%s", string(logBytes))
	}

	// Metadata breach (>= 80%) keeps latch held even when data < 85%.
	now = now.Add(2 * time.Minute)
	lvsOut = "  vg0 thinpool twi-aotz-- 40.00 80.00\n"
	f.r.updateStorageThinPoolPressure(context.Background())
	if !f.deps.Store.Exists(latchdefs.LatchStorageThinPoolPressure) {
		t.Fatal("latch cleared despite metadata_percent=80.00")
	}

	// Recovery below both thresholds clears latch with STATE-EXIT.
	now = now.Add(2 * time.Minute)
	lvsOut = "  vg0 thinpool twi-aotz-- 50.00 30.00\n"
	f.r.updateStorageThinPoolPressure(context.Background())
	if f.deps.Store.Exists(latchdefs.LatchStorageThinPoolPressure) {
		t.Fatal("latch remained set after recovery")
	}
	logBytes, _ = os.ReadFile(f.log)
	if !strings.Contains(string(logBytes), "STATE-EXIT: "+latchdefs.LatchStorageThinPoolPressure) {
		t.Fatalf("missing STATE-EXIT in log:\n%s", string(logBytes))
	}
}

func TestThinPoolZFSDetectionViaSysModuleAndSysBlockLVM(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.r.deps.Clock.Set(func() time.Time { return now })

	// Seed LVM thin-pool via /sys/block/dm-3/dm/name and ZFS via /sys/module/zfs.
	testutil.WriteFile(t, filepath.Join(f.deps.HostRoot, "sys", "block", "dm-3", "dm", "name"), "vg1-pool0_tdata\n")
	if err := os.MkdirAll(filepath.Join(f.deps.HostRoot, "sys", "module", "zfs"), 0o755); err != nil {
		t.Fatal(err)
	}

	zpoolOut := "tank\t85\nrpool\t42\n"
	lvsOut := "  vg1 pool0 twi-aotz-- 60.0 20.0\n"
	var cmds [][]string
	f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
		cmds = append(cmds, slices.Clone(argv))
		switch argv[0] {
		case "lvs":
			return lvsOut, nil
		case "zpool":
			return zpoolOut, nil
		default:
			return "", errors.New("unexpected command")
		}
	}

	f.r.updateStorageThinPoolPressure(context.Background())
	if len(cmds) != 2 {
		t.Fatalf("expected 2 commands (lvs + zpool), got %d: %v", len(cmds), cmds)
	}
	wantZpool := []string{"zpool", "list", "-H", "-p", "-o", "name,cap"}
	if !slices.Equal(cmds[1], wantZpool) {
		t.Fatalf("zpool argv = %v, want %v", cmds[1], wantZpool)
	}
	if !f.deps.Store.Exists(latchdefs.LatchStorageThinPoolPressure) {
		t.Fatal("expected latch on zpool cap=85")
	}
	logBytes, _ := os.ReadFile(f.log)
	if !strings.Contains(string(logBytes), "zfs=tank(cap=85%)") {
		t.Fatalf("expected zfs evidence in log:\n%s", string(logBytes))
	}

	// Inconclusive zpool error must preserve an already-held latch.
	now = now.Add(2 * time.Minute)
	f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
		if argv[0] == "lvs" {
			return lvsOut, nil
		}
		return "", errors.New("zpool timeout")
	}
	f.r.updateStorageThinPoolPressure(context.Background())
	if !f.deps.Store.Exists(latchdefs.LatchStorageThinPoolPressure) {
		t.Fatal("held latch cleared on inconclusive zpool error")
	}

	// Clean zpool below 85% clears latch.
	now = now.Add(2 * time.Minute)
	zpoolOut = "tank\t84\nrpool\t42\n"
	f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
		if argv[0] == "lvs" {
			return lvsOut, nil
		}
		return zpoolOut, nil
	}
	f.r.updateStorageThinPoolPressure(context.Background())
	if f.deps.Store.Exists(latchdefs.LatchStorageThinPoolPressure) {
		t.Fatal("latch remained set after zpool dropped to 84%")
	}
}

func TestThinPoolIgnoresThinVolumesAndSnapshots(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.r.deps.Clock.Set(func() time.Time { return now })

	testutil.WriteFile(t, filepath.Join(f.deps.HostRoot, "dev", "mapper", "vg0-thinpool-tpool"), "")
	f.r.deps.RunHostCmd = func(_ context.Context, _ ...string) (string, error) {
		// OpenEBS thin volumes (Vwi-aotz-- with blank metadata_percent) and
		// snapshots (swi-a-s--- / Vwi-a-s---) must be ignored even at >= 95%,
		// while true thin-pools (twi-aotz--) are parsed.
		return strings.Join([]string{
			"  vg0 pvc-1111 Vwi-aotz-- 99.00",
			"  vg0 snap-2222 Vwi-a-s--- 98.00 90.00",
			"  vg0 snap-3333 swi-a-s--- 95.00",
			"  vg0 pool-no-meta twi-aotz-- 92.00 -",
			"  vg0 thinpool twi-aotz-- 42.50 15.25",
		}, "\n") + "\n", nil
	}

	f.r.updateStorageThinPoolPressure(context.Background())
	if f.deps.Store.Exists(latchdefs.LatchStorageThinPoolPressure) {
		t.Fatal("thin volume/snapshot misclassified as breaching thin-pool")
	}
	snap := f.r.LatestThinPool()
	if !snap.Sampled || len(snap.LVMPools) != 1 {
		t.Fatalf("LVMPools = %+v, want exactly 1 true thin-pool", snap.LVMPools)
	}
	p := snap.LVMPools[0]
	if p.VG != "vg0" || p.LV != "thinpool" || p.DataPercent != 42.50 || p.MetadataPercent != 15.25 {
		t.Fatalf("parsed thin-pool = %+v, want vg0/thinpool 42.50/15.25", p)
	}
}

func TestThinPoolNilStoreDoesNotPanicOnBreach(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.r.deps.Clock.Set(func() time.Time { return now })
	f.r.deps.Store = nil

	testutil.WriteFile(t, filepath.Join(f.deps.HostRoot, "dev", "mapper", "vg0-thinpool-tpool"), "")
	f.r.deps.RunHostCmd = func(_ context.Context, _ ...string) (string, error) {
		return "  vg0 thinpool twi-aotz-- 95.00 88.00\n", nil
	}

	f.r.updateStorageThinPoolPressure(context.Background())
	snap := f.r.LatestThinPool()
	if !snap.Sampled || len(snap.LVMPools) != 1 || snap.LVMPools[0].DataPercent != 95.00 {
		t.Fatalf("unexpected snapshot with nil Store: %+v", snap)
	}
}
