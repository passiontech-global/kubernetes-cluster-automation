package kernelfail

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
)

func TestEBPFDefaultCeilings(t *testing.T) {
	if DefaultEBPFProgsMax != 8192 || DefaultEBPFMapsMax != 16384 {
		t.Fatalf("defaults = %d/%d, want 8192/16384",
			DefaultEBPFProgsMax, DefaultEBPFMapsMax)
	}
	f := kfixture(t)
	r := New(f.deps)
	if r.deps.EBPFProgsMax != DefaultEBPFProgsMax ||
		r.deps.EBPFMapsMax != DefaultEBPFMapsMax {
		t.Fatalf("New defaults = %d/%d, want %d/%d",
			r.deps.EBPFProgsMax, r.deps.EBPFMapsMax,
			DefaultEBPFProgsMax, DefaultEBPFMapsMax)
	}
}

func TestEBPFPressureLatchAndHysteresis(t *testing.T) {
	f := kfixture(t)
	progs, maps, scanned := DefaultEBPFProgsMax, 500, true
	scanAt := time.Unix(1000, 0)
	f.deps.EBPFSnapshot = func() (int, int, bool, time.Time) {
		return progs, maps, scanned, scanAt
	}
	r := New(f.deps)
	latchFile := filepath.Join(f.deps.StateDir, latchdefs.LatchFilePrefix+latchdefs.LatchEBPFPressure)

	// Tick 1 and 2: not yet latched (needs 3 consecutive fresh scans).
	r.updateEBPFPressure(t.Context())
	scanAt = scanAt.Add(time.Minute)
	r.updateEBPFPressure(t.Context())
	if _, err := os.Stat(latchFile); !os.IsNotExist(err) {
		t.Fatal("latched before 3 consecutive fresh scans")
	}

	// Tick 3 (new stamp): enters LatchEBPFPressure.
	scanAt = scanAt.Add(time.Minute)
	r.updateEBPFPressure(t.Context())
	if _, err := os.Stat(latchFile); err != nil {
		t.Fatalf("expected latch file after 3 fresh scans: %v", err)
	}

	// Drop inside the hysteresis band (6144 < 8192, >= 6144 clear is
	// exclusive on the low side): latch remains held.
	progs = DefaultEBPFProgsMax * 3 / 4
	scanAt = scanAt.Add(time.Minute)
	r.updateEBPFPressure(t.Context())
	if _, err := os.Stat(latchFile); err != nil {
		t.Fatalf("latch cleared inside hysteresis band: %v", err)
	}

	// Unscanned tick: inconclusive, latch remains held.
	scanned = false
	progs = 0
	scanAt = scanAt.Add(time.Minute)
	r.updateEBPFPressure(t.Context())
	if _, err := os.Stat(latchFile); err != nil {
		t.Fatalf("latch cleared on unscanned tick: %v", err)
	}

	// Scanned and below clear threshold (< 6144 and < 12288): latch exits.
	scanned = true
	progs = DefaultEBPFProgsMax*3/4 - 1
	maps = DefaultEBPFMapsMax*3/4 - 1
	scanAt = scanAt.Add(time.Minute)
	r.updateEBPFPressure(t.Context())
	if _, err := os.Stat(latchFile); !os.IsNotExist(err) {
		t.Fatal("expected latch to exit below hysteresis clear threshold")
	}
}

// TestEBPFPressureCachedReadDoesNotAdvanceStreak pins the Wave-5 fix:
// a 30s latch ticker re-reading the same 60s sweep cache used to latch
// after 3 ticks (90s) even though only one real scan had happened.
func TestEBPFPressureCachedReadDoesNotAdvanceStreak(t *testing.T) {
	f := kfixture(t)
	progs := DefaultEBPFProgsMax
	scanAt := time.Unix(2000, 0)
	f.deps.EBPFSnapshot = func() (int, int, bool, time.Time) {
		return progs, 0, true, scanAt
	}
	r := New(f.deps)
	latchFile := filepath.Join(f.deps.StateDir, latchdefs.LatchFilePrefix+latchdefs.LatchEBPFPressure)

	// Four re-reads of an unchanged stamp (the ticker outruns the cache).
	for i := 0; i < 4; i++ {
		r.updateEBPFPressure(t.Context())
	}
	if _, err := os.Stat(latchFile); !os.IsNotExist(err) {
		t.Fatal("latched from repeated reads of one cached snapshot")
	}

	// Three genuinely new scans reach the confirmation threshold.
	for i := 0; i < ebpfConfirmTicks; i++ {
		scanAt = scanAt.Add(time.Minute)
		r.updateEBPFPressure(t.Context())
	}
	if _, err := os.Stat(latchFile); err != nil {
		t.Fatalf("expected latch after %d fresh scans: %v", ebpfConfirmTicks, err)
	}
}

func TestEBPFPressureHysteresisTouchesHeldMtime(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.deps.Clock.Set(func() time.Time { return now })

	progs, maps, scanned := DefaultEBPFProgsMax*3/4, 500, true // inside [clear, max) hysteresis band
	scanAt := now
	f.deps.EBPFSnapshot = func() (int, int, bool, time.Time) {
		return progs, maps, scanned, scanAt
	}
	r := New(f.deps)
	latchFile := filepath.Join(f.deps.StateDir, latchdefs.LatchFilePrefix+latchdefs.LatchEBPFPressure)

	// Absent latch must NOT be materialized in the hysteresis band.
	r.updateEBPFPressure(t.Context())
	if _, err := os.Stat(latchFile); !os.IsNotExist(err) {
		t.Fatal("absent latch materialized inside hysteresis band")
	}

	// Held latch aged past LatchTouchMinInterval gets its mtime refreshed.
	if err := os.WriteFile(latchFile, []byte("1700000000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := now.Add(-48 * time.Hour)
	if err := os.Chtimes(latchFile, old, old); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	scanAt = now
	r.updateEBPFPressure(t.Context())

	fi, err := os.Stat(latchFile)
	if err != nil {
		t.Fatalf("latch vanished: %v", err)
	}
	if !fi.ModTime().Equal(now) {
		t.Fatalf("hysteresis mtime = %v, want %v", fi.ModTime(), now)
	}
}

func TestEBPFJITPressureBumpCooldownRAMCapAndRecovery(t *testing.T) {
	f := kfixture(t)
	f.deps.HostRoot = "/"
	now := time.Unix(1760000000, 0)
	f.deps.Clock.Set(func() time.Time { return now })

	// 8 GiB RAM -> RAM/16 = 512 MiB (< 1 GiB cap).
	memKB := uint64(8 * 1024 * 1024)
	ramCeiling := (memKB * 1024) / 16
	writePrefailFile(t, filepath.Join(f.deps.ProcRoot, "meminfo"),
		fmt.Sprintf("MemTotal:       %d kB\n", memKB))

	limitFile := filepath.Join(f.deps.ProcRoot, "sys", "net", "core", "bpf_jit_limit")
	vmallocFile := filepath.Join(f.deps.ProcRoot, "vmallocinfo")
	// Initial limit 400 MiB, alloc = 340 MiB (85% >= 80%).
	const initLimit = uint64(400 << 20)
	const allocA = uint64(200 << 20)
	const allocB = uint64(140 << 20)
	writePrefailFile(t, limitFile, fmt.Sprintf("%d\n", initLimit))
	writePrefailFile(t, vmallocFile, fmt.Sprintf(
		"0xffffffffc0001000-0xffffffffc0002000 %d bpf_jit_alloc_exec+0x10/0x20\n"+
			"0xffffffffc0003000-0xffffffffc0004000 %d other_vmalloc+0x0/0x10\n"+
			"0xffffffffc0005000-0xffffffffc0006000 %d bpf_jit_alloc_exec+0x10/0x20\n",
		allocA, uint64(500<<20), allocB))

	r := New(f.deps)
	latchFile := filepath.Join(f.deps.StateDir, latchdefs.LatchFilePrefix+latchdefs.LatchEBPFPressure)

	// Ticks 1-2: not latched yet, no bump yet.
	r.updateEBPFPressure(t.Context())
	r.updateEBPFPressure(t.Context())
	if _, err := os.Stat(latchFile); !os.IsNotExist(err) {
		t.Fatal("latched before 3 consecutive ticks")
	}

	// Tick 3: enters LatchEBPFPressure and bumps bpf_jit_limit capped at RAM/16 (512 MiB).
	r.updateEBPFPressure(t.Context())
	if _, err := os.Stat(latchFile); err != nil {
		t.Fatalf("expected LatchEBPFPressure after 3 ticks: %v", err)
	}
	gotLim, err := os.ReadFile(limitFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(gotLim)) != fmt.Sprintf("%d", ramCeiling) {
		t.Fatalf("bumped bpf_jit_limit = %q, want %d (RAM/16)", strings.TrimSpace(string(gotLim)), ramCeiling)
	}
	logBytes, err := os.ReadFile(f.deps.Store.LogFile)
	if err != nil || !strings.Contains(string(logBytes), latchdefs.ActionEntryPrefix(latchdefs.LatchEBPFPressure)) {
		t.Fatalf("missing ACTION log entry (err=%v):\n%s", err, logBytes)
	}

	// Cooldown prevents immediate re-bump even if limit drops below ceiling within 1h.
	now = now.Add(10 * time.Minute)
	writePrefailFile(t, limitFile, fmt.Sprintf("%d\n", initLimit))
	r.updateEBPFPressure(t.Context())
	gotLim2, _ := os.ReadFile(limitFile)
	if strings.TrimSpace(string(gotLim2)) != fmt.Sprintf("%d", initLimit) {
		t.Fatalf("re-bumped inside 1h cooldown: %q", strings.TrimSpace(string(gotLim2)))
	}

	// 1 GiB cap applies when host RAM is huge (e.g. 64 GiB -> RAM/16 = 4 GiB > 1 GiB).
	now = now.Add(time.Hour)
	writePrefailFile(t, filepath.Join(f.deps.ProcRoot, "meminfo"),
		fmt.Sprintf("MemTotal:       %d kB\n", uint64(64*1024*1024)))
	const largeInit = uint64(800 << 20)
	writePrefailFile(t, limitFile, fmt.Sprintf("%d\n", largeInit))
	writePrefailFile(t, vmallocFile, fmt.Sprintf(
		"0xffffffffc0001000-0xffffffffc0002000 %d bpf_jit_alloc_exec+0x10/0x20\n",
		uint64(700<<20)))
	r.updateEBPFPressure(t.Context())
	gotLim3, _ := os.ReadFile(limitFile)
	if strings.TrimSpace(string(gotLim3)) != fmt.Sprintf("%d", bpfJITMaxCeilingBytes) {
		t.Fatalf("large-RAM bump = %q, want 1 GiB cap (%d)", strings.TrimSpace(string(gotLim3)), bpfJITMaxCeilingBytes)
	}

	// Drop alloc below 60% of 1 GiB -> cleanly exits LatchEBPFPressure.
	writePrefailFile(t, vmallocFile, fmt.Sprintf(
		"0xffffffffc0001000-0xffffffffc0002000 %d bpf_jit_alloc_exec+0x10/0x20\n",
		uint64(100<<20)))
	r.updateEBPFPressure(t.Context())
	if _, err := os.Stat(latchFile); !os.IsNotExist(err) {
		t.Fatal("expected LatchEBPFPressure to exit once JIT utilization < 60%")
	}
}

func TestEBPFJITPressureThreadsContext(t *testing.T) {
	f := kfixture(t)
	f.deps.HostRoot = "/host"
	now := time.Unix(1760000000, 0)
	f.deps.Clock.Set(func() time.Time { return now })

	memKB := uint64(8 * 1024 * 1024)
	writePrefailFile(t, filepath.Join(f.deps.ProcRoot, "meminfo"),
		fmt.Sprintf("MemTotal:       %d kB\n", memKB))
	writePrefailFile(t, filepath.Join(f.deps.ProcRoot, "sys", "net", "core", "bpf_jit_limit"),
		fmt.Sprintf("%d\n", uint64(400<<20)))
	writePrefailFile(t, filepath.Join(f.deps.ProcRoot, "vmallocinfo"),
		fmt.Sprintf("0xffffffffc0001000-0xffffffffc0002000 %d bpf_jit_alloc_exec+0x10/0x20\n", uint64(340<<20)))

	type ctxKey struct{}
	var gotVal any
	f.deps.RunHostCmd = func(ctx context.Context, _ ...string) (string, error) {
		gotVal = ctx.Value(ctxKey{})
		return "", nil
	}

	r := New(f.deps)
	ctx := context.WithValue(t.Context(), ctxKey{}, "sentinel")
	for range ebpfConfirmTicks {
		r.Refresh(ctx)
	}
	if gotVal != "sentinel" {
		t.Fatalf("RunHostCmd ctx value = %v, want %q (caller ctx not threaded)", gotVal, "sentinel")
	}
}

func TestEBPFJITCachedScanDedupAndReadErrorHoldsLatch(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1760000000, 0)
	f.deps.Clock.Set(func() time.Time { return now })

	var (
		alloc, limit uint64 = 900, 1000 // 90% >= 80%
		jitOK        bool   = true
		scanAt              = now
		jitErr       error
	)
	f.deps.EBPFJITSnapshot = func() (uint64, uint64, bool, time.Time, error) {
		return alloc, limit, jitOK, scanAt, jitErr
	}
	r := New(f.deps)
	latchFile := filepath.Join(f.deps.StateDir, latchdefs.LatchFilePrefix+latchdefs.LatchEBPFPressure)

	// Four re-reads of the same scanAt must NOT latch.
	for range 4 {
		r.updateEBPFPressure(t.Context())
	}
	if _, err := os.Stat(latchFile); !os.IsNotExist(err) {
		t.Fatal("latched from repeated reads of cached JIT snapshot")
	}

	// Three distinct scanAt ticks latch.
	for range ebpfConfirmTicks {
		scanAt = scanAt.Add(time.Minute)
		r.updateEBPFPressure(t.Context())
	}
	if _, err := os.Stat(latchFile); err != nil {
		t.Fatalf("expected LatchEBPFPressure after 3 fresh JIT scans: %v", err)
	}

	// Transient read error (inconclusive) must HOLD latch instead of clearing.
	streakBeforeErr := r.ebpfJITStreak
	jitOK = false
	jitErr = os.ErrPermission
	r.updateEBPFPressure(t.Context())
	if _, err := os.Stat(latchFile); err != nil {
		t.Fatalf("read error cleared LatchEBPFPressure: %v", err)
	}
	if r.ebpfJITStreak != streakBeforeErr {
		t.Fatalf("ebpfJITStreak = %d, want preserved %d on read error", r.ebpfJITStreak, streakBeforeErr)
	}

	// Recovery below 60% clears cleanly.
	jitOK = true
	jitErr = nil
	alloc = 500
	scanAt = scanAt.Add(time.Minute)
	r.updateEBPFPressure(t.Context())
	if _, err := os.Stat(latchFile); !os.IsNotExist(err) {
		t.Fatal("expected LatchEBPFPressure to exit below 60% after recovery")
	}
}
