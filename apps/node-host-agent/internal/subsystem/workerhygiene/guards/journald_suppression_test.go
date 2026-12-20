// journald_suppression_test.go — W20-10 unit tests for systemd-journald
// rate-limit suppression parsing via throttled (5m) systemd-journald.service
// Systemd.Journal reads, fallback to cycle snapshot when Systemd is nil or
// returns empty, bounded unit labels, rolling-window deduplication, and
// critical-unit suspect logging.
package guards_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func countJournaldUnitCmds(cmds [][]string) int {
	n := 0
	for _, cmd := range cmds {
		joined := strings.Join(cmd, " ")
		if strings.Contains(joined, "journalctl") && strings.Contains(joined, "systemd-journald.service") {
			n++
		}
	}
	return n
}

func TestJournaldSuppressionFromSystemdJournaldUnitWith5mThrottle(t *testing.T) {
	e := fixture(t)
	e.SDReply.Set("is-active k0sworker.service", "active")
	e.Journal = "Dec 20 18:00:00 node-a k0sworker[100]: normal worker log line"

	initialLines := strings.Join([]string{
		"Dec 20 18:00:01 node-a systemd-journald[312]: Suppressed 120 messages from k0sworker.service",
		"Dec 20 18:00:02 node-a systemd-journald[312]: Suppressed 15 messages from /system.slice/k0scontroller.service",
		"Dec 20 18:00:03 node-a systemd-journald[312]: Suppressed 30 messages from containerd.service",
		"Dec 20 18:00:04 node-a systemd-journald[312]: suppressed 7 messages from nebula@main.service.",
		"Dec 20 18:00:05 node-a systemd-journald[312]: Suppressed 10 messages from kubelet.service",
		"Dec 20 18:00:06 node-a systemd-journald[312]: Suppressed 5 messages from cilium-agent.service",
		"Dec 20 18:00:07 node-a systemd-journald[312]: Suppressed 99 messages from /system.slice/sshd.service",
		"Dec 20 18:00:08 node-a systemd-journald[312]: Suppressed 1 message from random-pod-12345.scope",
	}, "\n")
	e.SDReply.Set("journalctl -u systemd-journald.service", initialLines)

	// Cycle 1 (t=0): polls systemd-journald.service via Systemd.Journal.
	e.H.Cycle(context.Background())
	if got := countJournaldUnitCmds(e.SDCmds); got != 1 {
		t.Fatalf("cycle 1 systemd-journald.service polls=%d want 1 (cmds=%v)", got, e.SDCmds)
	}

	wantCounts := map[string]float64{
		"k0sworker":     120,
		"k0scontroller": 15,
		"containerd":    30,
		"nebula":        7,
		"kubelet":       10,
		"cilium":        5,
		"other":         100, // 99 sshd + 1 random-pod
	}
	for unit, want := range wantCounts {
		if got := testutil.ToFloat64(e.H.JournaldSuppressedMessages.WithLabelValues(unit)); got != want {
			t.Fatalf("node_host_agent_journald_suppressed_messages_total{unit=%q}=%v want %v", unit, got, want)
		}
	}

	// Suspect logs emitted for critical units only.
	log := e.LogLines(t)
	for _, crit := range []string{
		"suspect: journald-suppression unit=k0sworker suppressed=120 messages",
		"suspect: journald-suppression unit=k0scontroller suppressed=15 messages",
		"suspect: journald-suppression unit=containerd suppressed=30 messages",
		"suspect: journald-suppression unit=nebula suppressed=7 messages",
	} {
		if !strings.Contains(log, crit) {
			t.Fatalf("missing critical suppression suspect log %q in:\n%s", crit, log)
		}
	}
	for _, nonCrit := range []string{"unit=kubelet", "unit=cilium", "unit=other"} {
		if strings.Contains(log, "suspect: journald-suppression "+nonCrit) {
			t.Fatalf("unexpected critical suspect log for non-critical %s in:\n%s", nonCrit, log)
		}
	}

	// Cycle 2 (t+2m, inside 5m cadence): throttled (no extra journalctl fork, no double count).
	e.Now = e.Now.Add(2 * time.Minute)
	e.H.Cycle(context.Background())
	if got := countJournaldUnitCmds(e.SDCmds); got != 1 {
		t.Fatalf("within 5m throttle systemd-journald.service polls=%d want 1", got)
	}
	if got := testutil.ToFloat64(e.H.JournaldSuppressedMessages.WithLabelValues("k0sworker")); got != 120 {
		t.Fatalf("throttled cycle double-counted k0sworker: got=%v want 120", got)
	}

	// Cycle 3 (t+5m, cadence elapsed): identical rolling 10m window must NOT double-count.
	e.Now = e.Now.Add(3 * time.Minute)
	e.H.Cycle(context.Background())
	if got := countJournaldUnitCmds(e.SDCmds); got != 2 {
		t.Fatalf("at 5m cadence systemd-journald.service polls=%d want 2", got)
	}
	if got := testutil.ToFloat64(e.H.JournaldSuppressedMessages.WithLabelValues("k0sworker")); got != 120 {
		t.Fatalf("overlapping window double-counted k0sworker: got=%v want 120", got)
	}
	if n := strings.Count(e.LogLines(t), "suspect: journald-suppression unit=k0sworker"); n != 1 {
		t.Fatalf("duplicate k0sworker suspect log on identical window: count=%d want 1", n)
	}

	// Cycle 4 (t+10m): appending a new suppression line increments only by the new delta.
	e.Now = e.Now.Add(5 * time.Minute)
	e.SDReply.Set("journalctl -u systemd-journald.service",
		initialLines+"\nDec 20 18:06:00 node-a systemd-journald[312]: Suppressed 80 messages from k0sworker.service\n")
	e.H.Cycle(context.Background())
	if got := countJournaldUnitCmds(e.SDCmds); got != 3 {
		t.Fatalf("at 10m cadence systemd-journald.service polls=%d want 3", got)
	}
	if got := testutil.ToFloat64(e.H.JournaldSuppressedMessages.WithLabelValues("k0sworker")); got != 200 {
		t.Fatalf("after new event k0sworker=%v want 200", got)
	}
	if n := strings.Count(e.LogLines(t), "suspect: journald-suppression unit=k0sworker"); n != 2 {
		t.Fatalf("expected 2 k0sworker suspect logs after new event, got %d", n)
	}

	// Zero new NodeCondition state-* latch files created.
	matches, _ := filepath.Glob(filepath.Join(e.StateDir, "state-*"))
	if len(matches) != 0 {
		t.Fatalf("journald suppression must not create any NodeCondition latch files, found %v", matches)
	}
}

func TestJournaldSuppressionFallbackToSnapshotWhenJournaldSeamEmptyOrNilSystemd(t *testing.T) {
	t.Run("empty systemd-journald.service falls back to cycle snapshot", func(t *testing.T) {
		e := fixture(t)
		e.SDReply.Set("is-active k0sworker.service", "active")
		e.SDReply.Set("journalctl -u systemd-journald.service", "")
		e.Journal = "Dec 20 18:00:01 node-a systemd-journald[312]: Suppressed 42 messages from k0sworker.service"

		e.H.Cycle(context.Background())
		if got := testutil.ToFloat64(e.H.JournaldSuppressedMessages.WithLabelValues("k0sworker")); got != 42 {
			t.Fatalf("fallback k0sworker=%v want 42", got)
		}
		// Identical snapshot dedupes cleanly without extra systemd-journald polls.
		e.H.Cycle(context.Background())
		if got := testutil.ToFloat64(e.H.JournaldSuppressedMessages.WithLabelValues("k0sworker")); got != 42 {
			t.Fatalf("fallback dedup k0sworker=%v want 42", got)
		}
		if got := countJournaldUnitCmds(e.SDCmds); got != 1 {
			t.Fatalf("expected 1 throttled systemd-journald.service probe, got %d", got)
		}
		// New line increments by delta.
		e.Journal += "\nDec 20 18:01:00 node-a systemd-journald[312]: Suppressed 18 messages from k0sworker.service\n"
		e.H.Cycle(context.Background())
		if got := testutil.ToFloat64(e.H.JournaldSuppressedMessages.WithLabelValues("k0sworker")); got != 60 {
			t.Fatalf("fallback delta k0sworker=%v want 60", got)
		}
	})

	t.Run("nil Systemd falls back cleanly without panicking or forking", func(t *testing.T) {
		e := fixture(t)
		e.H.Cfg.Systemd = nil
		e.Journal = "Dec 20 18:00:01 node-a systemd-journald[312]: Suppressed 25 messages from containerd.service"

		e.H.Cycle(context.Background())
		if got := testutil.ToFloat64(e.H.JournaldSuppressedMessages.WithLabelValues("containerd")); got != 25 {
			t.Fatalf("nil-Systemd fallback containerd=%v want 25", got)
		}
		if got := countJournaldUnitCmds(e.SDCmds); got != 0 {
			t.Fatalf("nil Systemd must not run journalctl, got %d cmds", got)
		}
	})
}
