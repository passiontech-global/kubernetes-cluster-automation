// diskprefail_test.go — disk-pre-fail (A5) coverage: the ext4
// errors_count evidence (latch on >0, clear on 0), the packed sysfs
// smart_log page parse and the nvme-cli fallback parse.
package kernelfail

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
)

// seedPrefailFixture re-points the engine's sysfs seams at a temp
// tree and returns the tree root.
func seedPrefailFixture(t *testing.T, r *Runner) string {
	t.Helper()
	root := t.TempDir()
	r.deps.Ext4ErrorsGlob = filepath.Join(root, "sys", "fs", "ext4", "*", "errors_count")
	r.deps.NVMeSmartGlob = filepath.Join(root, "sys", "class", "nvme", "nvme*", "smart_log")
	return root
}

func writePrefailFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func prefailLatchSet(r *Runner) bool {
	_, err := os.Stat(r.deps.Store.Path(latchdefs.LatchDiskPreFail))
	return err == nil
}

func readPrefailProm(t *testing.T, r *Runner) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(r.textfileDir(), diskPreFailPromName))
	if err != nil {
		return ""
	}
	return string(data)
}

func TestDiskPreFailExt4ErrorsCountLatches(t *testing.T) {
	f := kfixture(t)
	root := seedPrefailFixture(t, f.r)
	writePrefailFile(t, filepath.Join(root, "sys", "fs", "ext4", "vda1", "errors_count"), "3\n")
	writePrefailFile(t, filepath.Join(root, "sys", "fs", "ext4", "vdb1", "errors_count"), "0\n")

	f.r.updateDiskPreFailEvidence(context.Background())
	if !prefailLatchSet(f.r) {
		t.Fatal("state-disk-pre-fail not latched on errors_count=3")
	}
	logData, err := os.ReadFile(f.log)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logData), "disk-pre-fail") ||
		!strings.Contains(string(logData), "ext4 vda1 errors_count=3") {
		t.Fatalf("STATE-ENTER evidence missing:\n%s", logData)
	}
	// vda1's count exports; vdb1 is a REAL readable zero (the count
	// source parsed — emission, not fabrication), so both gauges
	// render.
	prom := readPrefailProm(t, f.r)
	if !strings.Contains(prom, `node_agent_disk_ext4_prefail_errors_count{dev="vda1"} 3`) {
		t.Fatalf("ext4 gauge missing:\n%s", prom)
	}
	if !strings.Contains(prom, `node_agent_disk_ext4_prefail_errors_count{dev="vdb1"} 0`) {
		t.Fatalf("clean filesystem's real-zero gauge missing:\n%s", prom)
	}
}

func TestDiskPreFailCleanExitsLatch(t *testing.T) {
	f := kfixture(t)
	root := seedPrefailFixture(t, f.r)
	writePrefailFile(t, filepath.Join(root, "sys", "fs", "ext4", "vda1", "errors_count"), "3\n")
	f.r.updateDiskPreFailEvidence(context.Background())
	if !prefailLatchSet(f.r) {
		t.Fatal("latch did not arm")
	}
	writePrefailFile(t, filepath.Join(root, "sys", "fs", "ext4", "vda1", "errors_count"), "0\n")
	f.r.updateDiskPreFailEvidence(context.Background())
	if prefailLatchSet(f.r) {
		t.Fatal("latch held on clean evidence")
	}
	// The gauge still reports the real zero; only an UNREADABLE
	// source drops the family (and with no sources at all, no file).
	if prom := readPrefailProm(t, f.r); !strings.Contains(prom, `dev="vda1"} 0`) {
		t.Fatalf("readable zero gauge missing:\n%s", prom)
	}
}

func TestDiskPreFailNVMeSysfsPageEvidence(t *testing.T) {
	f := kfixture(t)
	root := seedPrefailFixture(t, f.r)
	// A packed nvme_smart_log page: critical_warning=0x4 (NVM set),
	// percentage_used=42 (clean), media_errors=7 — media errors
	// alone are the pre-fail signal.
	page := make([]byte, 512)
	page[0] = 0x4
	page[5] = 42
	binary.LittleEndian.PutUint64(page[nvmeMediaErrorsOffset:], 7)
	writePrefailFile(t,
		filepath.Join(root, "sys", "class", "nvme", "nvme0", "smart_log"),
		string(page))
	f.r.updateDiskPreFailEvidence(context.Background())
	if !prefailLatchSet(f.r) {
		t.Fatal("state-disk-pre-fail not latched on nvme media_errors=7")
	}
	logData, err := os.ReadFile(f.log)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logData),
		"nvme nvme0 critical_warning=4 media_errors=7 percentage_used=42 (sysfs)") {
		t.Fatalf("nvme evidence missing:\n%s", logData)
	}
	prom := readPrefailProm(t, f.r)
	for _, want := range []string{
		`node_agent_nvme_smart_critical_warning{ctrl="nvme0",src="sysfs"} 4`,
		`node_agent_nvme_smart_media_errors{ctrl="nvme0",src="sysfs"} 7`,
		`node_agent_nvme_smart_percentage_used{ctrl="nvme0",src="sysfs"} 42`,
	} {
		if !strings.Contains(prom, want) {
			t.Fatalf("textfile missing %q:\n%s", want, prom)
		}
	}
}

func TestDiskPreFailNVMeCLIFallback(t *testing.T) {
	f := kfixture(t)
	root := seedPrefailFixture(t, f.r)
	// Controller present, sysfs attribute missing (mainline) — the
	// engine must fall back to `nvme smart-log` through the exec
	// seam.
	if err := os.MkdirAll(filepath.Join(root, "sys", "class", "nvme", "nvme0"), 0o755); err != nil {
		t.Fatal(err)
	}
	f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
		if len(argv) >= 2 && argv[0] == "nvme" && argv[1] == "smart-log" {
			return "Smart Log for NVME device:nvme0\n" +
				"critical_warning                    : 0\n" +
				"percentage_used                     : 95%\n" +
				"media_errors                        : 0\n", nil
		}
		return "", os.ErrNotExist
	}
	f.r.updateDiskPreFailEvidence(context.Background())
	if !prefailLatchSet(f.r) {
		t.Fatal("state-disk-pre-fail not latched on percentage_used=95 (nvme-cli)")
	}
	logData, err := os.ReadFile(f.log)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logData), "(nvme-cli)") {
		t.Fatalf("evidence must name the nvme-cli source:\n%s", logData)
	}
	prom := readPrefailProm(t, f.r)
	if !strings.Contains(prom, `node_agent_nvme_smart_percentage_used{ctrl="nvme0",src="nvme-cli"} 95`) {
		t.Fatalf("cli gauge missing:\n%s", prom)
	}
}

func TestParseSmartLogPageTruncated(t *testing.T) {
	if _, ok := parseSmartLogPage("nvme0", make([]byte, nvmeSmartLogMinLen-1)); ok {
		t.Fatal("truncated page parsed")
	}
	s, ok := parseSmartLogPage("nvme0", make([]byte, nvmeSmartLogMinLen))
	if !ok || s.criticalWarning != 0 || s.percentageUsed != 0 || s.mediaErrors != 0 {
		t.Fatalf("clean page parse = %+v ok=%v", s, ok)
	}
}

func TestParseSmartLogCLIPartial(t *testing.T) {
	if _, ok := parseSmartLogCLI("nvme0", "critical_warning : 0\n"); ok {
		t.Fatal("partial cli output parsed")
	}
	s, ok := parseSmartLogCLI("nvme0", ""+
		"critical_warning                    : 0x2\n"+
		"percentage_used                     : 91%\n"+
		"media_errors                        : 12\n")
	if !ok || s.criticalWarning != 2 || s.percentageUsed != 91 || s.mediaErrors != 12 || !s.viaCLI {
		t.Fatalf("cli parse = %+v ok=%v", s, ok)
	}
	if !s.ok() {
		t.Fatal("critical_warning=2 + 91% + media 12 must trip the verdict")
	}
}

func TestParseSmartLogCLIHexCriticalWarning(t *testing.T) {
	for _, tc := range []struct {
		name     string
		critRaw  string
		wantOK   bool
		wantCrit uint64
		wantTrip bool
	}{
		{"zero", "0", true, 0, false},
		{"hex zero", "0x00", true, 0, false},
		{"hex 0x08 (not octal)", "0x08", true, 8, true},
		{"hex 0x10 (16 not 10)", "0x10", true, 16, true},
		{"uppercase 0X1F", "0X1F", true, 31, true},
		{"invalid hex", "0x0g", false, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := "critical_warning                    : " + tc.critRaw + "\n" +
				"percentage_used                     : 10%\n" +
				"media_errors                        : 0\n"
			s, ok := parseSmartLogCLI("nvme0", out)
			if ok != tc.wantOK {
				t.Fatalf("parseSmartLogCLI(%q) ok=%v want %v", tc.critRaw, ok, tc.wantOK)
			}
			if !ok {
				return
			}
			if s.criticalWarning != tc.wantCrit {
				t.Fatalf("criticalWarning=%d want %d", s.criticalWarning, tc.wantCrit)
			}
			if s.ok() != tc.wantTrip {
				t.Fatalf("s.ok()=%v want %v", s.ok(), tc.wantTrip)
			}
		})
	}
}

func TestDiskPreFailNVMeCLIFailureCachesShortTTL(t *testing.T) {
	f := kfixture(t)
	now := time.Unix(1700000000, 0)
	f.r.deps.Clock.Set(func() time.Time { return now })
	root := seedPrefailFixture(t, f.r)
	if err := os.MkdirAll(filepath.Join(root, "sys", "class", "nvme", "nvme0"), 0o755); err != nil {
		t.Fatal(err)
	}
	calls := 0
	failProbe := true
	f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
		if len(argv) >= 2 && argv[0] == "nvme" && argv[1] == "smart-log" {
			calls++
			if failProbe {
				return "", os.ErrPermission
			}
			return "critical_warning : 0\npercentage_used : 95%\nmedia_errors : 0\n", nil
		}
		return "", os.ErrNotExist
	}

	// First failure caches for 1m (nvmeCLIErrTTL), not 10m.
	f.r.updateDiskPreFailEvidence(context.Background())
	if calls != 1 {
		t.Fatalf("calls=%d want 1", calls)
	}
	now = now.Add(30 * time.Second)
	f.r.updateDiskPreFailEvidence(context.Background())
	if calls != 1 {
		t.Fatalf("calls=%d want 1 within 1m error TTL", calls)
	}

	// Past 1m: retries and picks up recovery (10m healthy TTL).
	failProbe = false
	now = now.Add(35 * time.Second)
	f.r.updateDiskPreFailEvidence(context.Background())
	if calls != 2 {
		t.Fatalf("calls=%d want 2 after 1m error TTL", calls)
	}
	if !prefailLatchSet(f.r) {
		t.Fatal("expected latch after nvme-cli recovery")
	}

	// Healthy result stays cached across 5m.
	now = now.Add(5 * time.Minute)
	f.r.updateDiskPreFailEvidence(context.Background())
	if calls != 2 {
		t.Fatalf("calls=%d want 2 within 10m healthy TTL", calls)
	}
}

func TestDiskPreFailReadFailureSuppressesExitAndPromGroupsFamilies(t *testing.T) {
	// M28a: nvmeCLIFailed / ext4 sysfs read errors suppress Store.Exit(LatchDiskPreFail).
	f := kfixture(t)
	root := seedPrefailFixture(t, f.r)
	ext4File := filepath.Join(root, "sys", "fs", "ext4", "vda1", "errors_count")
	writePrefailFile(t, ext4File, "3\n")
	f.r.updateDiskPreFailEvidence(context.Background())
	if !prefailLatchSet(f.r) {
		t.Fatal("setup: LatchDiskPreFail not armed")
	}

	// Make ext4 unreadable (unparseable) -> must NOT exit LatchDiskPreFail.
	writePrefailFile(t, ext4File, "bad\n")
	f.r.updateDiskPreFailEvidence(context.Background())
	if !prefailLatchSet(f.r) {
		t.Fatal("ext4 read/parse failure falsely exited LatchDiskPreFail")
	}

	// Clean ext4 + failing nvme-cli -> must NOT exit LatchDiskPreFail.
	writePrefailFile(t, ext4File, "0\n")
	if err := os.MkdirAll(filepath.Join(root, "sys", "class", "nvme", "nvme0"), 0o755); err != nil {
		t.Fatal(err)
	}
	f.r.nvmeCLIAt = time.Time{} // clear earlier empty-nvme-dir cache
	f.r.deps.RunHostCmd = func(_ context.Context, argv ...string) (string, error) {
		return "", os.ErrPermission
	}
	f.r.updateDiskPreFailEvidence(context.Background())
	if !prefailLatchSet(f.r) {
		t.Fatal("nvmeCLIFailed falsely exited LatchDiskPreFail")
	}

	// L5: multi-device NVMe .prom groups metric families contiguously.
	f2 := kfixture(t)
	root2 := seedPrefailFixture(t, f2.r)
	for _, ctrl := range []string{"nvme0", "nvme1"} {
		writePrefailFile(t, filepath.Join(root2, "sys", "class", "nvme", ctrl, "smart_log"),
			string(make([]byte, 512)))
	}
	f2.r.updateDiskPreFailEvidence(context.Background())
	prom := readPrefailProm(t, f2.r)
	critIdx0 := strings.Index(prom, `node_agent_nvme_smart_critical_warning{ctrl="nvme0"`)
	critIdx1 := strings.Index(prom, `node_agent_nvme_smart_critical_warning{ctrl="nvme1"`)
	mediaIdx0 := strings.Index(prom, `node_agent_nvme_smart_media_errors{ctrl="nvme0"`)
	mediaIdx1 := strings.Index(prom, `node_agent_nvme_smart_media_errors{ctrl="nvme1"`)
	pctIdx0 := strings.Index(prom, `node_agent_nvme_smart_percentage_used{ctrl="nvme0"`)
	pctIdx1 := strings.Index(prom, `node_agent_nvme_smart_percentage_used{ctrl="nvme1"`)
	if !(critIdx0 < critIdx1 && critIdx1 < mediaIdx0 && mediaIdx0 < mediaIdx1 && mediaIdx1 < pctIdx0 && pctIdx0 < pctIdx1) {
		t.Fatalf("NVMe metric families interleaved in .prom:\n%s", prom)
	}
}
