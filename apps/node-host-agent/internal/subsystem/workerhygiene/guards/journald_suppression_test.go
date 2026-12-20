// journald_suppression_test.go — W20-10 unit tests for systemd-journald
// rate-limit suppression parsing, bounded unit labels, rolling-window
// deduplication, and critical-unit suspect logging with zero extra journalctl forks.
package guards_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestJournaldSuppressionMetricsSuspectLogAndDedup(t *testing.T) {
	e := fixture(t)
	e.SDReply.Set("is-active k0sworker.service", "active")
	e.Journal = strings.Join([]string{
		"Dec 20 18:00:01 node-a systemd-journald[312]: Suppressed 120 messages from k0sworker.service",
		"Dec 20 18:00:02 node-a systemd-journald[312]: Suppressed 15 messages from /system.slice/k0scontroller.service",
		"Dec 20 18:00:03 node-a systemd-journald[312]: Suppressed 30 messages from containerd.service",
		"Dec 20 18:00:04 node-a systemd-journald[312]: suppressed 7 messages from nebula@main.service.",
		"Dec 20 18:00:05 node-a systemd-journald[312]: Suppressed 10 messages from kubelet.service",
		"Dec 20 18:00:06 node-a systemd-journald[312]: Suppressed 5 messages from cilium-agent.service",
		"Dec 20 18:00:07 node-a systemd-journald[312]: Suppressed 99 messages from /system.slice/sshd.service",
		"Dec 20 18:00:08 node-a systemd-journald[312]: Suppressed 1 message from random-pod-12345.scope",
	}, "\n")

	e.H.Cycle(context.Background())

	// Zero extra journalctl forks: the cycle reused e.JournalOnce.
	for _, cmd := range e.SDCmds {
		if len(cmd) > 0 && cmd[0] == "journalctl" {
			t.Fatalf("journald suppression check must not fork extra journalctl: %v", cmd)
		}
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

	// Overlapping rolling 10m window: re-running with the identical snapshot must NOT double-count.
	e.H.Cycle(context.Background())
	if got := testutil.ToFloat64(e.H.JournaldSuppressedMessages.WithLabelValues("k0sworker")); got != 120 {
		t.Fatalf("overlapping window double-counted k0sworker: got=%v want 120", got)
	}
	if n := strings.Count(e.LogLines(t), "suspect: journald-suppression unit=k0sworker"); n != 1 {
		t.Fatalf("duplicate k0sworker suspect log on identical window: count=%d want 1", n)
	}

	// Appending a new suppression event increments only by the new delta.
	e.Journal += "\nDec 20 18:01:00 node-a systemd-journald[312]: Suppressed 80 messages from k0sworker.service\n"
	e.H.Cycle(context.Background())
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
