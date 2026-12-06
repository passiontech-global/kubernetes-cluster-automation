// xfs_frag_test.go — unit tests for P2-1 XFS free-space fragmentation early warning.
package kernelfail

import (
	"context"
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

const realisticFragmentedXFSFreesp = `   from      to extents  blocks    pct
      1       1  142310  142310  22.15
      2       3  105420  248910  38.74
      4       7   42100  212450  33.06
      8      15    2150   22400   3.49
     16      31     410    8920   1.39
     32      63     110    4710   0.73
     64     127      25    2100   0.33
    128     255       4     700   0.11
total free extents 292529
total free blocks 642500
average free extent size 2.19636
`

const realisticHealthyXFSFreesp = `   from      to extents  blocks    pct
      1       1    1200    1200   0.12
      2       3     900    2200   0.22
      4       7     500    2600   0.26
      8      15     400    4400   0.44
     64     127     600   54000   5.40
    256     511     800  300000  30.00
   1024    2047     450  635600  63.56
total free extents 4850
total free blocks 1000000
average free extent size 206.186
`

func TestParseXFSFreesp(t *testing.T) {
	ratio, ok := parseXFSFreesp(realisticFragmentedXFSFreesp)
	if !ok {
		t.Fatal("expected parseXFSFreesp to succeed on fragmented fixture")
	}
	// (142310 + 248910 + 212450) / 642500 = 603670 / 642500 = 0.9395642...
	want := 603670.0 / 642500.0
	if math.Abs(ratio-want) > 1e-6 {
		t.Fatalf("fragmented tinyRatio = %.6f, want %.6f", ratio, want)
	}

	healthyRatio, hok := parseXFSFreesp(realisticHealthyXFSFreesp)
	if !hok {
		t.Fatal("expected parseXFSFreesp to succeed on healthy fixture")
	}
	wantHealthy := 6000.0 / 1000000.0
	if math.Abs(healthyRatio-wantHealthy) > 1e-6 {
		t.Fatalf("healthy tinyRatio = %.6f, want %.6f", healthyRatio, wantHealthy)
	}

	zeroRatio, zok := parseXFSFreesp("total free extents 0\ntotal free blocks 0\n")
	if !zok || zeroRatio != 0 {
		t.Fatalf("zero free blocks = (%v, %v), want (0, true)", zeroRatio, zok)
	}

	if _, badOK := parseXFSFreesp("   from      to extents  blocks    pct\nnot a table\n"); badOK {
		t.Fatal("expected unparseable output to return ok=false")
	}
}

func TestXFSFragmentationExt4ZeroCost(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.r.deps.Clock.Set(func() time.Time { return now })
	f.r.deps.MountinfoFile = filepath.Join(f.r.deps.ProcRoot, "1", "mountinfo")
	testutil.WriteFile(t, f.r.deps.MountinfoFile, strings.Join([]string{
		"36 1 8:1 / / rw - ext4 /dev/sda1 rw",
		"37 1 8:2 / /var/lib/k0s rw - ext4 /dev/sda2 rw",
		"38 1 0:40 / /var/lib/containerd rw - overlay overlay rw",
	}, "\n")+"\n")

	cmdCalled := 0
	statCalled := 0
	f.r.deps.RunHostCmd = func(_ context.Context, _ ...string) (string, error) {
		cmdCalled++
		return "", errors.New("must not run on ext4-only host")
	}
	f.r.deps.StatfsFn = func(_ string, _ *unix.Statfs_t) error {
		statCalled++
		return errors.New("must not statfs on ext4-only host")
	}

	// Pre-existing stale latch clears on ext4-only host.
	testutil.WriteFile(t, f.deps.Store.Path(latchdefs.LatchXFSFragmentationPressure), "1759999000\n")

	f.r.updateXFSFragmentation(context.Background())
	if cmdCalled != 0 || statCalled != 0 {
		t.Fatalf("expected zero probes on ext4-only host, got cmd=%d stat=%d", cmdCalled, statCalled)
	}
	if f.deps.Store.Exists(latchdefs.LatchXFSFragmentationPressure) {
		t.Fatal("expected stale LatchXFSFragmentationPressure to clear on ext4-only host")
	}
	if got := f.r.LatestXFSFragmentation(); len(got) != 0 {
		t.Fatalf("expected empty LatestXFSFragmentation, got %+v", got)
	}
}

func TestXFSFragmentationSkipsSilentlyWhenXFSDBAbsent(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.r.deps.Clock.Set(func() time.Time { return now })
	f.r.deps.MountinfoFile = filepath.Join(f.r.deps.ProcRoot, "1", "mountinfo")
	testutil.WriteFile(t, f.r.deps.MountinfoFile, "36 1 259:1 / /var/lib/k0s rw - xfs /dev/nvme0n1p1 rw\n")
	f.r.deps.StatfsFn = func(_ string, st *unix.Statfs_t) error {
		st.Blocks = 1000
		st.Bavail = 200
		return nil
	}
	f.r.deps.RunHostCmd = func(_ context.Context, _ ...string) (string, error) {
		return "nsenter: failed to execute xfs_db: No such file or directory", exec.ErrNotFound
	}

	f.r.updateXFSFragmentation(context.Background())
	if f.deps.Store.Exists(latchdefs.LatchXFSFragmentationPressure) {
		t.Fatal("unexpected latch when xfs_db binary is absent")
	}
	if got := f.r.LatestXFSFragmentation(); len(got) != 0 {
		t.Fatalf("expected no fragmentation snapshot when xfs_db absent, got %+v", got)
	}
	if data, err := os.ReadFile(f.log); err == nil && strings.TrimSpace(string(data)) != "" {
		t.Fatalf("expected zero error/noise in watchdog log when xfs_db absent, got:\n%s", string(data))
	}
}

func TestXFSFragmentationTwoSampleHysteresisDedupAndRecovery(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.r.deps.Clock.Set(func() time.Time { return now })
	f.r.deps.MountinfoFile = filepath.Join(f.r.deps.ProcRoot, "1", "mountinfo")
	testutil.WriteFile(t, f.r.deps.MountinfoFile, strings.Join([]string{
		"36 1 259:1 / /var/lib/k0s rw - xfs /dev/nvme0n1p1 rw",
		"37 1 259:1 / /var/log rw - xfs /dev/nvme0n1p1 rw",
		// CSI pod mount under kubelet/pods must be ignored.
		"38 1 252:0 / /var/lib/k0s/kubelet/pods/p1/volumes/kubernetes.io~csi/pvc-1/mount rw - xfs /dev/rbd0 rw",
		// Unrelated external mount must be ignored.
		"39 1 8:16 / /mnt/scratch rw - xfs /dev/sdb1 rw",
	}, "\n")+"\n")

	freeBlocks := uint64(200) // 20% free (< 35%)
	f.r.deps.StatfsFn = func(_ string, st *unix.Statfs_t) error {
		st.Blocks = 1000
		st.Bavail = freeBlocks
		return nil
	}

	xfsOut := realisticFragmentedXFSFreesp
	var cmds [][]string
	var sawDeadline bool
	f.r.deps.RunHostCmd = func(ctx context.Context, argv ...string) (string, error) {
		if _, ok := ctx.Deadline(); ok {
			sawDeadline = true
		}
		cmds = append(cmds, slices.Clone(argv))
		return xfsOut, nil
	}

	// Sample 1 (t=0): 1/2 samples -> NOT latched yet; dedupes /dev/nvme0n1p1 to 1 xfs_db call.
	f.r.updateXFSFragmentation(context.Background())
	if len(cmds) != 1 {
		t.Fatalf("expected 1 deduplicated xfs_db call, got %d (%v)", len(cmds), cmds)
	}
	wantArgv := []string{"xfs_db", "-r", "-c", "freesp -s", "/dev/nvme0n1p1"}
	if !slices.Equal(cmds[0], wantArgv) {
		t.Fatalf("xfs_db argv = %v, want %v", cmds[0], wantArgv)
	}
	if !sawDeadline {
		t.Fatal("expected bounded 10s deadline on xfs_db RunHostCmd ctx")
	}
	if f.deps.Store.Exists(latchdefs.LatchXFSFragmentationPressure) {
		t.Fatal("must not latch after only 1 sample")
	}
	if got := f.r.LatestXFSFragmentation(); len(got) != 0 {
		t.Fatalf("expected empty confirmed snapshot after 1 sample, got %+v", got)
	}

	// Within 30m cache window (t=+15m): zero xfs_db invocations.
	now = now.Add(15 * time.Minute)
	f.r.updateXFSFragmentation(context.Background())
	if len(cmds) != 1 {
		t.Fatalf("expected 30m cache to skip xfs_db at +15m, got %d calls", len(cmds))
	}

	// Sample 2 (t=+30m): 2nd consecutive breach -> latches + exports both mounts.
	now = now.Add(15 * time.Minute)
	f.r.updateXFSFragmentation(context.Background())
	if len(cmds) != 2 {
		t.Fatalf("expected 2nd xfs_db call at +30m, got %d", len(cmds))
	}
	if !f.deps.Store.Exists(latchdefs.LatchXFSFragmentationPressure) {
		t.Fatal("expected LatchXFSFragmentationPressure after 2 consecutive 30m samples")
	}
	got := f.r.LatestXFSFragmentation()
	if len(got) != 2 || got[0].Mount != "/var/lib/k0s" || got[1].Mount != "/var/log" {
		t.Fatalf("LatestXFSFragmentation = %+v, want [/var/lib/k0s /var/log]", got)
	}

	// Never run xfs_fsr automatically.
	for _, c := range cmds {
		if len(c) > 0 && c[0] == "xfs_fsr" {
			t.Fatalf("xfs_fsr must never run automatically: %v", cmds)
		}
	}

	// Free space recovers >= 35% (t=+60m): clears latch & prunes confirmed mounts.
	now = now.Add(30 * time.Minute)
	freeBlocks = 400 // 40% free
	f.r.updateXFSFragmentation(context.Background())
	if f.deps.Store.Exists(latchdefs.LatchXFSFragmentationPressure) {
		t.Fatal("expected LatchXFSFragmentationPressure to clear when free >= 35%")
	}
	if got := f.r.LatestXFSFragmentation(); len(got) != 0 {
		t.Fatalf("expected confirmed snapshot pruned on recovery, got %+v", got)
	}
	logBytes, err := os.ReadFile(f.log)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logBytes), "STATE-ENTER: "+latchdefs.LatchXFSFragmentationPressure) ||
		!strings.Contains(string(logBytes), "STATE-EXIT: "+latchdefs.LatchXFSFragmentationPressure) {
		t.Fatalf("expected STATE-ENTER and STATE-EXIT in log:\n%s", string(logBytes))
	}

	// Healthy extents also clear/never arm even if free < 35%.
	now = now.Add(30 * time.Minute)
	freeBlocks = 200
	xfsOut = realisticHealthyXFSFreesp
	f.r.updateXFSFragmentation(context.Background())
	now = now.Add(30 * time.Minute)
	f.r.updateXFSFragmentation(context.Background())
	if f.deps.Store.Exists(latchdefs.LatchXFSFragmentationPressure) {
		t.Fatal("must not latch when tiny-extent ratio < 85%")
	}
}

func TestXFSFragmentationBlockingStatfsTimeoutAndSingleflight(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.r.deps.Clock.Set(func() time.Time { return now })
	f.r.deps.StatfsTimeout = 40 * time.Millisecond
	f.r.deps.MountinfoFile = filepath.Join(f.r.deps.ProcRoot, "1", "mountinfo")
	testutil.WriteFile(t, f.r.deps.MountinfoFile, strings.Join([]string{
		"41 1 8:16 / /var/lib/containerd/wedged rw - xfs /dev/sdb1 rw",
		"42 1 259:1 / /var/lib/k0s rw - xfs /dev/nvme0n1p1 rw",
	}, "\n")+"\n")

	unblockWedged := make(chan struct{})
	var unblockOnce sync.Once
	defer unblockOnce.Do(func() { close(unblockWedged) })

	var wedgedCalls atomic.Int32
	f.r.deps.StatfsFn = func(p string, st *unix.Statfs_t) error {
		if strings.HasSuffix(p, "/var/lib/containerd/wedged") {
			callNum := wedgedCalls.Add(1)
			if callNum == 1 {
				<-unblockWedged
			}
			st.Bsize = 4096
			st.Blocks = 1000
			st.Bavail = 600
			return nil
		}
		st.Bsize = 4096
		st.Blocks = 1000
		st.Bavail = 200
		return nil
	}
	f.r.deps.RunHostCmd = func(ctx context.Context, argv ...string) (string, error) {
		return realisticFragmentedXFSFreesp, nil
	}

	// Sample 1: /mnt/wedged blocks until StatfsTimeout expires; /var/lib/k0s
	// still finishes and records streak=1 without wedging the latch runner.
	start := time.Now()
	f.r.updateXFSFragmentation(context.Background())
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("updateXFSFragmentation blocked for %v; want bounded StatfsTimeout", elapsed)
	}
	if got := wedgedCalls.Load(); got != 1 {
		t.Fatalf("wedgedCalls after sample 1 = %d, want 1", got)
	}
	if f.deps.Store.Exists(latchdefs.LatchXFSFragmentationPressure) {
		t.Fatal("must not latch after only 1 sample")
	}

	// Sample 2 (+30m) while /mnt/wedged is STILL wedged: singleflight joins
	// the existing blocked flight (no extra wedged statfs call) and times out,
	// while /var/lib/k0s hits its 2nd consecutive breach and arms the latch.
	now = now.Add(30 * time.Minute)
	start = time.Now()
	f.r.updateXFSFragmentation(context.Background())
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("sample 2 updateXFSFragmentation blocked for %v; want bounded StatfsTimeout", elapsed)
	}
	if got := wedgedCalls.Load(); got != 1 {
		t.Fatalf("expected singleflight to reuse in-flight wedged call; got wedgedCalls=%d, want 1", got)
	}
	if !f.deps.Store.Exists(latchdefs.LatchXFSFragmentationPressure) {
		t.Fatal("expected /var/lib/k0s 2nd sample to latch even while /mnt/wedged is stuck")
	}
	confirmed := f.r.LatestXFSFragmentation()
	if len(confirmed) != 1 || confirmed[0].Mount != "/var/lib/k0s" {
		t.Fatalf("LatestXFSFragmentation = %+v, want [/var/lib/k0s]", confirmed)
	}

	// Unblock the wedged mount, wait for singleflight cleanup, and confirm recovery probe runs.
	unblockOnce.Do(func() { close(unblockWedged) })
	deadline := time.Now().Add(2 * time.Second)
	cleared := false
	for time.Now().Before(deadline) {
		f.r.xfsFrag.mu.Lock()
		n := len(f.r.xfsFrag.inflight)
		f.r.xfsFrag.mu.Unlock()
		if n == 0 {
			cleared = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !cleared {
		t.Fatal("timed out waiting for singleflight inflight entry to clear after unblock")
	}

	now = now.Add(30 * time.Minute)
	f.r.updateXFSFragmentation(context.Background())
	if got := wedgedCalls.Load(); got != 2 {
		t.Fatalf("wedgedCalls after recovery = %d, want 2", got)
	}
}
