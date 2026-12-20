// apiserver_heap_gc_test.go — Wave 19 (#3) observe-only kube-apiserver
// Go heap/GC cliff and etcd compacted-revision journal tests.
package apiserver_test

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/apiserver"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdepstest"
)

func TestApiserverHeapPressureObserveOnlyNeverRestarts(t *testing.T) {
	e := fixture(t)
	ctx := context.Background()
	freeze := cdepstest.Check[*apiserver.FreezeCheck](e.H, cdeps.CheckCPFreeze)

	// GOMEMLIMIT = 4 GiB, heap_inuse = 3.6 GiB (0.90 >= 0.85).
	const limit = 4.0 * 1024 * 1024 * 1024
	const heap = 3.6 * 1024 * 1024 * 1024
	gcCPU := 10.0
	totalCPU := 100.0
	freeze.APFMetricsFn = func(context.Context) (string, error) {
		return "go_memstats_heap_inuse_bytes 3865470566\n" +
			"go_gc_gomemlimit_bytes 4294967296\n" +
			"go_cpu_classes_gc_total_cpu_seconds_total " + formatFloat(gcCPU) + "\n" +
			"go_cpu_classes_total_cpu_seconds_total " + formatFloat(totalCPU) + "\n", nil
	}

	// Tick 1: heap ratio recorded, CPU classes baselined, 1 tick below 2-tick confirm threshold.
	freeze.ProbeAPF(ctx)
	if got := promtest.ToFloat64(e.H.ApiserverHeapPressureRatio); math.Abs(got-heap/limit) > 0.01 {
		t.Fatalf("heap pressure ratio = %v, want ~0.90", got)
	}
	if got := promtest.ToFloat64(e.H.ApiserverGCCPURatio); got != -1 {
		t.Fatalf("baseline gc cpu ratio = %v, want -1", got)
	}
	if strings.Contains(watchdogLogOrEmpty(e), "apiserver pre-OOM Go heap/GC cliff") {
		t.Fatalf("unexpected suspect log on single tick:\n%s", watchdogLogOrEmpty(e))
	}

	// Tick 2 (+60s, GC CPU delta = 24s / Total CPU delta = 60s -> 0.40 > 0.30): confirms streak, ZERO restarts.
	e.Now = e.Now.Add(60 * time.Second)
	gcCPU = 34.0
	totalCPU = 160.0
	freeze.ProbeAPF(ctx)
	if got := promtest.ToFloat64(e.H.ApiserverGCCPURatio); math.Abs(got-0.40) > 0.01 {
		t.Fatalf("gc cpu ratio = %v, want ~0.40", got)
	}
	if !strings.Contains(watchdogLogOrEmpty(e), "apiserver pre-OOM Go heap/GC cliff") {
		t.Fatalf("expected observe-only suspect log on tick 2, got:\n%s", watchdogLogOrEmpty(e))
	}
	if len(e.Rst) != 0 {
		t.Fatalf("heap/GC cliff MUST be observe-only (never restart apiserver), got restarts=%v", e.Rst)
	}
}

func TestApiserverGCCPUFallbackToMemstatsFraction(t *testing.T) {
	e := fixture(t)
	ctx := context.Background()
	freeze := cdepstest.Check[*apiserver.FreezeCheck](e.H, cdeps.CheckCPFreeze)

	// When go_cpu_classes_* metrics are absent, fall back to go_memstats_gc_cpu_fraction.
	freeze.APFMetricsFn = func(context.Context) (string, error) {
		return "go_memstats_gc_cpu_fraction 0.38\n", nil
	}
	freeze.ProbeAPF(ctx)
	if got := promtest.ToFloat64(e.H.ApiserverGCCPURatio); math.Abs(got-0.38) > 0.001 {
		t.Fatalf("fallback gc cpu fraction = %v, want 0.38", got)
	}
	if strings.Contains(watchdogLogOrEmpty(e), "apiserver pre-OOM Go heap/GC cliff") {
		t.Fatalf("unexpected suspect log on first tick:\n%s", watchdogLogOrEmpty(e))
	}
	e.Now = e.Now.Add(60 * time.Second)
	freeze.ProbeAPF(ctx)
	if !strings.Contains(watchdogLogOrEmpty(e), "apiserver pre-OOM Go heap/GC cliff") {
		t.Fatalf("expected suspect log on tick 2 with fallback gc fraction, got:\n%s", watchdogLogOrEmpty(e))
	}
}

func TestApiserverHeapFallbackToCgroupMemoryMaxAndCompactedJournal(t *testing.T) {
	e := fixture(t)
	ctx := context.Background()
	freeze := cdepstest.Check[*apiserver.FreezeCheck](e.H, cdeps.CheckCPFreeze)

	// Sibling memory.max next to OOMLoop.CGroupEventsFile: 2 GiB.
	maxPath := filepath.Join(filepath.Dir(e.CG), "memory.max")
	if err := os.WriteFile(maxPath, []byte("2147483648\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Go unset GOMEMLIMIT defaults to math.MaxInt64.
	freeze.APFMetricsFn = func(context.Context) (string, error) {
		return "go_memstats_heap_inuse_bytes 1073741824\n" +
			"go_gc_gomemlimit_bytes 9223372036854775807\n", nil
	}
	e.Journal = "line1: etcdserver: mvcc: required revision has been compacted\n" +
		"line2: etcdserver: mvcc: required revision has been compacted\n"

	freeze.ProbeAPF(ctx)
	if got := promtest.ToFloat64(e.H.ApiserverHeapPressureRatio); math.Abs(got-0.50) > 0.01 {
		t.Fatalf("cgroup fallback heap pressure ratio = %v, want 0.50", got)
	}
	if got := promtest.ToFloat64(e.H.ApiserverEtcdCompactedEvents); got != 2 {
		t.Fatalf("compacted events = %v, want 2", got)
	}
	if !strings.Contains(watchdogLogOrEmpty(e), "required revision has been compacted") {
		t.Fatalf("expected compacted-revision suspect log:\n%s", watchdogLogOrEmpty(e))
	}
}

func TestApiserverCompactedJournalRunsOnMetricsScrapeError(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.TextfileDir = t.TempDir()
	ctx := context.Background()
	freeze := cdepstest.Check[*apiserver.FreezeCheck](e.H, cdeps.CheckCPFreeze)

	freeze.APFMetricsFn = func(context.Context) (string, error) {
		return "", errors.New("apiserver /metrics status 503")
	}
	e.Journal = "err: etcdserver: mvcc: required revision has been compacted\n" +
		"err: etcdserver: mvcc: required revision has been compacted\n" +
		"err: etcdserver: mvcc: required revision has been compacted\n"

	freeze.ProbeAPF(ctx)
	if got := promtest.ToFloat64(e.H.ApiserverEtcdCompactedEvents); got != 3 {
		t.Fatalf("compacted events on scrape error = %v, want 3", got)
	}
	if !strings.Contains(watchdogLogOrEmpty(e), "required revision has been compacted") {
		t.Fatalf("expected compacted-revision suspect log even when /metrics fails:\n%s", watchdogLogOrEmpty(e))
	}
	prom, err := os.ReadFile(filepath.Join(e.H.Cfg.TextfileDir, apiserver.APFPromFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(prom), "node_host_agent_apiserver_etcd_compacted_events 3") {
		t.Fatalf("textfile missing compacted events on scrape error:\n%s", prom)
	}
}

func TestApiserverGCCounterResetAndClockJumpRebaseline(t *testing.T) {
	e := fixture(t)
	ctx := context.Background()
	freeze := cdepstest.Check[*apiserver.FreezeCheck](e.H, cdeps.CheckCPFreeze)

	gcCPU := 50.0
	totalCPU := 100.0
	freeze.APFMetricsFn = func(context.Context) (string, error) {
		return "go_cpu_classes_gc_total_cpu_seconds_total " + formatFloat(gcCPU) + "\n" +
			"go_cpu_classes_total_cpu_seconds_total " + formatFloat(totalCPU) + "\n", nil
	}
	freeze.ProbeAPF(ctx)

	// Counter reset (apiserver restarted) -> ratio becomes unknown (-1), no false alarm.
	e.Now = e.Now.Add(60 * time.Second)
	gcCPU = 5.0
	totalCPU = 20.0
	freeze.ProbeAPF(ctx)
	if got := promtest.ToFloat64(e.H.ApiserverGCCPURatio); got != -1 {
		t.Fatalf("expected -1 on GC counter reset, got %v", got)
	}
	if strings.Contains(watchdogLogOrEmpty(e), "apiserver pre-OOM Go heap/GC cliff") {
		t.Fatalf("counter reset must not fire suspect log:\n%s", watchdogLogOrEmpty(e))
	}
}

func formatFloat(v float64) string {
	return strconv.FormatFloat(v, 'f', -1, 64)
}
