// etcd_compaction_test.go — Wave 19 (#3) observe-only embedded etcd MVCC
// compaction pause spike tests.
package etcd_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
)

func etcdCompactMetricsMs(le500, le1000, le2000, inf int) string {
	return "etcd_debugging_mvcc_db_compaction_pause_duration_milliseconds_bucket{le=\"500\"} " + itoa(le500) + "\n" +
		"etcd_debugging_mvcc_db_compaction_pause_duration_milliseconds_bucket{le=\"1000\"} " + itoa(le1000) + "\n" +
		"etcd_debugging_mvcc_db_compaction_pause_duration_milliseconds_bucket{le=\"2000\"} " + itoa(le2000) + "\n" +
		"etcd_debugging_mvcc_db_compaction_pause_duration_milliseconds_bucket{le=\"+Inf\"} " + itoa(inf) + "\n"
}

func etcdCompactMetricsSec(le05, le10, le20, inf int) string {
	return "etcd_mvcc_db_compaction_pause_duration_seconds_bucket{le=\"0.5\"} " + itoa(le05) + "\n" +
		"etcd_mvcc_db_compaction_pause_duration_seconds_bucket{le=\"1.0\"} " + itoa(le10) + "\n" +
		"etcd_mvcc_db_compaction_pause_duration_seconds_bucket{le=\"2.0\"} " + itoa(le20) + "\n" +
		"etcd_mvcc_db_compaction_pause_duration_seconds_bucket{le=\"+Inf\"} " + itoa(inf) + "\n"
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

func TestEtcdMVCCCompactionPauseSpikeObserveOnly(t *testing.T) {
	e := fixture(t)
	g := &etcdGuardFake{
		status: etcdStatusFullJSON(100<<20, 80<<20, 42, false),
		alarms: "",
	}
	e.wireEtcdGuard(t, g)

	scrapes := []string{
		// Baseline scrape using real etcd millisecond metric.
		etcdCompactMetricsMs(10, 10, 10, 10),
		// Spike 1: +10 slow compactions in (1000ms, 2000ms] -> ~1.99s.
		etcdCompactMetricsMs(10, 10, 20, 20),
		// Spike 2: +10 slow compactions in (1000ms, 2000ms] -> confirms 2-tick streak.
		etcdCompactMetricsMs(10, 10, 30, 30),
	}
	idx := 0
	e.H.Cfg.EtcdMetricsFn = func(context.Context, string) (string, error) {
		body := scrapes[idx]
		if idx < len(scrapes)-1 {
			idx++
		}
		return body, nil
	}

	ctx := context.Background()
	// Baseline
	e.H.Cycle(ctx)
	if got := promtest.ToFloat64(e.H.EtcdMVCCCompactionPauseSec); got != -1 {
		t.Fatalf("baseline compaction pause = %v, want -1", got)
	}
	// Spike 1: must be converted from ms to seconds (~1.99s, not ~1990s).
	e.H.Cycle(ctx)
	if got := promtest.ToFloat64(e.H.EtcdMVCCCompactionPauseSec); got <= 1.0 || got > 2.0 {
		t.Fatalf("spike 1 compaction pause = %v, want in (1.0, 2.0] seconds", got)
	}
	if strings.Contains(e.LogLines(), "MVCC compaction pause spike") {
		t.Fatalf("should not log on first spike tick:\n%s", e.LogLines())
	}
	// Spike 2
	e.H.Cycle(ctx)
	if !strings.Contains(e.LogLines(), "MVCC compaction pause spike") {
		t.Fatalf("expected MVCC compaction pause suspect log on tick 2:\n%s", e.LogLines())
	}
	// Strictly observe-only: MUST NOT enter quorum-degraded latch or trigger SNR fencing.
	if e.H.State.Exists(cdeps.StateEtcdQuorumDegraded) {
		t.Fatal("MVCC compaction pause spike must be observe-only and never latch StateEtcdQuorumDegraded")
	}
	promPath := filepath.Join(filepath.Dir(e.H.Cfg.K0sDir), "node-exporter", "textfile", "node-agent-etcd-quorum.prom")
	promBytes, err := os.ReadFile(promPath)
	if err != nil {
		t.Fatalf("read textfile: %v", err)
	}
	if !strings.Contains(string(promBytes), "node_host_agent_etcd_mvcc_compaction_pause_seconds ") {
		t.Fatalf("textfile missing compaction pause metric:\n%s", string(promBytes))
	}
}

func TestEtcdMVCCCompactionForwardCompatSecondsAndRestartResetsStreak(t *testing.T) {
	e := fixture(t)
	g := &etcdGuardFake{
		status: etcdStatusFullJSON(100<<20, 80<<20, 42, false),
		alarms: "",
	}
	e.wireEtcdGuard(t, g)

	scrapes := []string{
		// Baseline (forward-compatible seconds bucket).
		etcdCompactMetricsSec(10, 10, 10, 10),
		// Spike 1 (streak=1).
		etcdCompactMetricsSec(10, 10, 20, 20),
		// Counter reset (etcd restarted; total drops from 20 -> 5): must reset streak to 0.
		etcdCompactMetricsSec(5, 5, 5, 5),
		// Single spike after restart (streak=1 again, NOT 2).
		etcdCompactMetricsSec(5, 5, 15, 15),
		// Second consecutive spike after restart -> now confirms streak=2.
		etcdCompactMetricsSec(5, 5, 25, 25),
	}
	idx := 0
	e.H.Cfg.EtcdMetricsFn = func(context.Context, string) (string, error) {
		body := scrapes[idx]
		if idx < len(scrapes)-1 {
			idx++
		}
		return body, nil
	}

	ctx := context.Background()
	e.H.Cycle(ctx) // baseline
	e.H.Cycle(ctx) // spike 1
	e.H.Cycle(ctx) // counter reset
	e.H.Cycle(ctx) // spike 1 post-reset
	if strings.Contains(e.LogLines(), "MVCC compaction pause spike") {
		t.Fatalf("counter reset must clear compactHighStreak before post-reset spike 1:\n%s", e.LogLines())
	}
	e.H.Cycle(ctx) // spike 2 post-reset -> logs
	if !strings.Contains(e.LogLines(), "MVCC compaction pause spike") {
		t.Fatalf("expected suspect log on 2nd consecutive post-reset spike:\n%s", e.LogLines())
	}
}
