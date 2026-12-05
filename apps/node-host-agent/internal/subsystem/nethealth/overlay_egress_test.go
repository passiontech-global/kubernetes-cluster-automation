// overlay_egress_test.go — overlay egress direct/relay switching and drift heal.

package nethealth

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

func TestEgressUnderlayDiesRelaysImmediately(t *testing.T) {
	e := overlayEnv(t, nil)
	// fwmark rule present, no pref-1500 rules.
	// Marked ping fails; TCP fallback fails too → underlay dead.
	e.tcpOK["8.8.8.8:53"] = false
	e.pingOK["8.8.8.8|true"] = false
	e.n.Cycle(context.Background())
	if !e.host.Ran("rule add pref 1500 to 8.8.8.8/32 lookup 100") {
		t.Fatalf("relay rule not added, cmds=%v", e.host.Cmds())
	}
	if got := fsx.ReadTrimmed(filepath.Join(e.state, "egress-state-8.8.8.8")); got != "relay" {
		t.Fatalf("committed=%q want relay", got)
	}
	// Relay target itself unreachable through tunnel → suspect log.
	e.pingOK["8.8.8.8|false"] = false
	if !strings.Contains(logLines(t, e), "overlay relay table 100") {
		t.Fatalf("missing ACTION log:\n%s", logLines(t, e))
	}
}

func TestEgressRecoveryNeedsTwoFreshProbes(t *testing.T) {
	e := overlayEnv(t, nil)
	e.nlRules = []netlink.Rule{nlRule(1500, 100, "8.8.8.8")}
	testutil.WriteFile(t, filepath.Join(e.state, "egress-state-8.8.8.8"), "relay\n")
	e.pingOK["8.8.8.8|true"] = true // underlay back
	// Cycle 1: probe=direct, ctr 1 < 2 → stays relay.
	e.n.Cycle(context.Background())
	if e.host.Ran("rule del pref 1500 to 8.8.8.8") {
		t.Fatal("rule removed before hysteresis")
	}
	e.n.Cycle(context.Background())
	if !e.host.Ran("rule del pref 1500 to 8.8.8.8/32 lookup 100") {
		t.Fatalf("direct rule not restored, cmds=%v", e.host.Cmds())
	}
	if got := fsx.ReadTrimmed(filepath.Join(e.state, "egress-state-8.8.8.8")); got != "direct" {
		t.Fatalf("committed=%q want direct", got)
	}
}

func TestEgressDriftHeal(t *testing.T) {
	e := overlayEnv(t, nil)
	// Committed relay but live rule missing → re-add immediately.
	testutil.WriteFile(t, filepath.Join(e.state, "egress-state-8.8.8.8"), "relay\n")
	e.pingOK["8.8.8.8|true"] = false
	e.tcpOK["8.8.8.8:53"] = false
	e.n.Cycle(context.Background())
	if !e.host.Ran("rule add pref 1500 to 8.8.8.8/32 lookup 100") {
		t.Fatal("committed relay state not healed into live rules")
	}
	if !strings.Contains(logLines(t, e), "heal egress") {
		t.Fatalf("missing heal log:\n%s", logLines(t, e))
	}
}

func TestEgressICMPBlockedTCPAliveIsDirect(t *testing.T) {
	e := overlayEnv(t, nil)
	e.pingOK["8.8.8.8|true"] = false // ICMP filtered
	e.tcpOK["8.8.8.8:53"] = true     // but TCP answers
	e.n.Cycle(context.Background())
	if e.host.Ran("rule add pref 1500 to 8.8.8.8") {
		t.Fatal("relay rule added while TCP alive (ICMP-block false positive)")
	}
	if _, err := os.Stat(filepath.Join(e.state, "egress-icmpblk-8.8.8.8")); err != nil {
		t.Fatal("icmpblk flag not written")
	}
}

func TestEgressNoOverlayCleanup(t *testing.T) {
	e := overlayEnv(t, nil)
	// Nebula down → overlayUp false → full cleanup when fwmark rule + relay rule exist.
	e.sd.Reset()
	e.nlRules = []netlink.Rule{
		{Priority: 1390, Table: unix.RT_TABLE_MAIN, Mark: 0x2000},
		nlRule(1500, 100, "8.8.8.8"),
	}
	testutil.WriteFile(t, filepath.Join(e.state, "egress-state-8.8.8.8"), "relay\n")
	e.n.Cycle(context.Background())
	if !e.host.Ran("rule del pref 1390 fwmark 0x2000") {
		t.Fatal("fwmark probe rule not removed")
	}
	if !e.host.Ran("rule del pref 1500 to 8.8.8.8/32 lookup 100") {
		t.Fatal("present pref-1500 relay rule not removed")
	}
	if _, err := os.Stat(filepath.Join(e.state, "egress-state-8.8.8.8")); !os.IsNotExist(err) {
		t.Fatal("egress state kept with overlay down")
	}
}

func TestEgressNoOverlaySkipsAbsentPref1390AndStaleDeletes(t *testing.T) {
	e := overlayEnv(t, nil)
	e.sd.Reset()
	// Realistic kernel rule dump without fwmark 0x2000 or pref-1500 rules:
	e.nlRules = []netlink.Rule{
		{Priority: 0, Table: unix.RT_TABLE_LOCAL},
		{Priority: 32766, Table: unix.RT_TABLE_MAIN},
		{Priority: 32767, Table: unix.RT_TABLE_DEFAULT},
	}
	e.n.Cycle(context.Background())
	if e.host.Ran("rule del pref 1390") {
		t.Fatalf("redundant ip rule del pref 1390 ran when fwmark rule absent: %v", e.host.Cmds())
	}
}

func TestEgressRemovedRelayCleaned(t *testing.T) {
	e := overlayEnv(t, nil)
	e.nlRules = []netlink.Rule{nlRule(1500, 100, "9.9.9.9")}
	testutil.WriteFile(t, filepath.Join(e.state, "egress-state-9.9.9.9"), "relay\n")
	e.pingOK["8.8.8.8|true"] = true
	e.n.Cycle(context.Background())
	if !e.host.Ran("rule del pref 1500 to 9.9.9.9/32 lookup 100") {
		t.Fatal("stale relay rule not removed")
	}
	if _, err := os.Stat(filepath.Join(e.state, "egress-state-9.9.9.9")); !os.IsNotExist(err) {
		t.Fatal("stale relay state kept")
	}
}

func TestEgressHealedRelayDropsRuleForTCPProbe(t *testing.T) {
	// Committed relay + missing live rule → heal re-adds it, then the
	// TCP fallback must still drop the rule for the probe window
	// (pre-heal snapshot would have said hadRule=false → connect
	// through the overlay → false "direct" → relay/direct flap).
	e := overlayEnv(t, nil)
	testutil.WriteFile(t, filepath.Join(e.state, "egress-state-8.8.8.8"), "relay\n")
	e.pingOK["8.8.8.8|true"] = false
	e.tcpOK["8.8.8.8:53"] = true // underlay actually alive via TCP
	e.n.Cycle(context.Background())
	if !e.host.Ran("rule del pref 1500 to 8.8.8.8/32 lookup 100") {
		t.Fatalf("rule not dropped for TCP probe window: %v", e.host.Cmds())
	}
	if !e.host.Ran("rule add pref 1500 to 8.8.8.8/32 lookup 100") {
		t.Fatalf("rule not restored after TCP probe: %v", e.host.Cmds())
	}
}

// When the probe-window rule del fails the TCP fallback is skipped —
// committing relay then only restates live; the log must not claim
// "(direct failed)" underlay evidence the skipped probe never made.
func TestEgressUnprobeableWindowCommitsToLive(t *testing.T) {
	e := overlayEnv(t, nil)
	// Committed direct but a live relay rule (drift); the heal del
	// AND the probe-window del both fail → no probe runs.
	e.nlRules = []netlink.Rule{nlRule(1500, 100, "8.8.8.8")}
	testutil.WriteFile(t, filepath.Join(e.state, "egress-state-8.8.8.8"), "direct\n")
	e.host.FailOn("rule del", errCmdFail)
	e.pingOK["8.8.8.8|true"] = false
	e.tcpOK["8.8.8.8:53"] = true // would prove direct — never consulted

	e.n.Cycle(context.Background())

	if got := fsx.ReadTrimmed(filepath.Join(e.state, "egress-state-8.8.8.8")); got != "relay" {
		t.Fatalf("committed=%q want relay (committed to live)", got)
	}
	log := logLines(t, e)
	if !strings.Contains(log, "unprobeable window — committed to live") {
		t.Fatalf("missing unprobeable-window commit log:\n%s", log)
	}
	if strings.Contains(log, "direct failed") {
		t.Fatalf("misleading '(direct failed)' logged for an unrun probe:\n%s", log)
	}
}

// An unanswerable `ip rule list` aborts the whole egress cycle —
// rules must never be added/removed on a blind read.
func TestEgressRuleListFailureAborts(t *testing.T) {
	e := overlayEnv(t, nil)
	e.n.cfg.rulesFn = func(int) ([]netlink.Rule, error) {
		return nil, errCmdFail
	}
	e.pingOK["8.8.8.8|true"] = false
	e.n.checkOverlayEgress(context.Background())
	if e.host.Ran("rule add pref 1500") || e.host.Ran("rule del pref 1500") {
		t.Fatalf("rule churn on a failed listing: %v", e.host.Cmds())
	}
	if got := promtest.ToFloat64(e.n.cycles.WithLabelValues(
		checkEgress, "abort")); got != 1 {
		t.Fatalf("abort metric=%v want 1", got)
	}
}

// Rules pointing at a table other than the active one are pruned —
// an overlay flip (tinc↔nebula) must not leave stale-table rules
// pushing traffic into the dead table.
func TestEgressStaleTableRulePruned(t *testing.T) {
	e := overlayEnv(t, nil)
	e.nlRules = []netlink.Rule{nlRule(1500, 102, "8.8.8.8")}
	testutil.WriteFile(t, filepath.Join(e.state, "egress-state-8.8.8.8"), "relay\n")
	e.pingOK["8.8.8.8|true"] = true
	e.n.checkOverlayEgress(context.Background())
	if !e.host.Ran("rule del pref 1500 to 8.8.8.8/32 lookup 102") {
		t.Fatalf("stale-table rule not pruned: %v", e.host.Cmds())
	}
	if !strings.Contains(logLines(t, e),
		"rule lookup 102 stale (current table 100)") {
		t.Fatalf("missing stale-table cleanup log:\n%s", logLines(t, e))
	}
}

// TestEgressStaleTableOnlyRuleNotHealFailed: a committed=direct
// relay whose ONLY rule points at a stale table reads as live=direct
// once the prune removes that rule — the drift heal must NOT `ip
// rule del … lookup <current table>` against a rule the prune just
// deleted (that flagged a bogus heal-fail that converged only next
// cycle). Conversely a committed=relay relay in the same spot IS
// healed back in: its current-table rule is genuinely missing.
func TestEgressStaleTableOnlyRuleNotHealFailed(t *testing.T) {
	e := overlayEnv(t, nil)
	e.nlRules = []netlink.Rule{nlRule(1500, 102, "8.8.8.8")}
	testutil.WriteFile(t, filepath.Join(e.state, "egress-state-8.8.8.8"), "direct\n")
	e.pingOK["8.8.8.8|true"] = true
	e.n.checkOverlayEgress(context.Background())
	if !e.host.Ran("rule del pref 1500 to 8.8.8.8/32 lookup 102") {
		t.Fatalf("stale-table rule not pruned: %v", e.host.Cmds())
	}
	if e.host.Ran("rule del pref 1500 to 8.8.8.8/32 lookup 100") {
		t.Fatalf("heal del'd the current-table rule the prune just removed: %v",
			e.host.Cmds())
	}
	if strings.Contains(logLines(t, e), "heal egress") {
		t.Fatalf("bogus heal attempted on an already-direct relay:\n%s",
			logLines(t, e))
	}

	// Same live rule state, committed relay → the missing
	// current-table rule is real drift and gets healed in.
	testutil.WriteFile(t, filepath.Join(e.state, "egress-state-8.8.8.8"), "relay\n")
	e.n.checkOverlayEgress(context.Background())
	if !e.host.Ran("rule add pref 1500 to 8.8.8.8/32 lookup 100") {
		t.Fatalf("committed relay without a current-table rule not healed: %v",
			e.host.Cmds())
	}
}

// A failed icmp-blocked marker write degrades to a warn — the
// direct verdict itself still stands.
func TestEgressICMPMarkerWriteFailureDegrades(t *testing.T) {
	e := overlayEnv(t, nil)
	if err := os.Chmod(e.state, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(e.state, 0o755) })
	e.pingOK["8.8.8.8|true"] = false // ICMP filtered
	e.tcpOK["8.8.8.8:53"] = true     // TCP answers → direct
	e.n.checkOverlayEgress(context.Background())
	if _, err := os.Stat(filepath.Join(e.state, "egress-icmpblk-8.8.8.8")); !os.IsNotExist(err) {
		t.Fatal("icmpblk marker written despite the read-only state dir")
	}
}

// A probe-window rule restore failure retries once inline and then
// warns — the relay rule stays removed until next cycle's drift
// heal instead of silently disappearing.
func TestEgressProbeWindowRestoreFailureRetriesOnce(t *testing.T) {
	e := overlayEnv(t, nil)
	// Committed relay + live relay rule → the TCP fallback drops the
	// rule for the probe window and must restore it afterwards.
	e.nlRules = []netlink.Rule{nlRule(1500, 100, "8.8.8.8")}
	testutil.WriteFile(t, filepath.Join(e.state, "egress-state-8.8.8.8"), "relay\n")
	e.pingOK["8.8.8.8|true"] = false
	e.tcpOK["8.8.8.8:53"] = true
	e.host.FailOn("rule add pref 1500", errCmdFail)
	e.n.checkOverlayEgress(context.Background())
	// Del + BOTH restore attempts ran (the inline retry).
	if got := strings.Count(e.host.Joined(),
		"rule add pref 1500 to 8.8.8.8/32 lookup 100"); got != 2 {
		t.Fatalf("rule add attempts=%d want 2 (restore + retry)", got)
	}
	// No probe ran with the rule present and none proved direct: the
	// probe verdict stays relay-committed, no "(direct failed)" lie.
	if strings.Contains(logLines(t, e), "direct failed") {
		t.Fatalf("false direct evidence logged:\n%s", logLines(t, e))
	}
}

// A failed committed-state write still flips the live rule — the
// commit/converge heals the file next cycle (the warn is the trail).
func TestEgressCommitWriteFailureHealsRuleAnyway(t *testing.T) {
	e := overlayEnv(t, nil)
	if err := os.Chmod(e.state, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(e.state, 0o755) })
	e.pingOK["8.8.8.8|true"] = false // underlay dead → relay NOW
	e.tcpOK["8.8.8.8:53"] = false
	e.n.checkOverlayEgress(context.Background())
	// The rule flipped even though the state file could not be
	// written.
	if !e.host.Ran("rule add pref 1500 to 8.8.8.8/32 lookup 100") {
		t.Fatalf("relay rule not added despite commit failure: %v", e.host.Cmds())
	}
	if !strings.Contains(logLines(t, e), "-> overlay relay table 100") {
		t.Fatalf("missing relay commit log:\n%s", logLines(t, e))
	}
}

func TestEgressMarkedTCPProbeSkipsRuleDrop(t *testing.T) {
	e := overlayEnv(t, nil)
	e.nlRules = []netlink.Rule{nlRule(1500, 100, "8.8.8.8")}
	testutil.WriteFile(t, filepath.Join(e.state, "egress-state-8.8.8.8"), "relay\n")
	e.pingOK["8.8.8.8|true"] = false

	markedCalls := 0
	e.n.cfg.tcpProbeMarked = func(_ context.Context, host, port string, _ time.Duration) (error, error) {
		markedCalls++
		if host != "8.8.8.8" || port != "53" {
			t.Fatalf("unexpected target %s:%s", host, port)
		}
		return nil, nil // SO_MARK 0x2000 succeeded and TCP answered
	}
	e.n.Cycle(context.Background())

	if markedCalls != 1 {
		t.Fatalf("tcpProbeMarked calls = %d, want 1", markedCalls)
	}
	if e.host.Ran("rule del pref 1500") || e.host.Ran("rule add pref 1500") {
		t.Fatalf("expected zero rule churn with SO_MARK probe, cmds=%v", e.host.Cmds())
	}
	if _, err := os.Stat(filepath.Join(e.state, "egress-icmpblk-8.8.8.8")); err != nil {
		t.Fatalf("icmpblk marker not written: %v", err)
	}
}

func TestEgressEPERMProbeFallbackRestoresRuleOnCancelledCtx(t *testing.T) {
	e := overlayEnv(t, nil)
	e.nlRules = []netlink.Rule{nlRule(1500, 100, "8.8.8.8")}
	testutil.WriteFile(t, filepath.Join(e.state, "egress-state-8.8.8.8"), "relay\n")
	e.pingOK["8.8.8.8|true"] = false
	e.n.cfg.tcpProbeMarked = func(_ context.Context, _, _ string, _ time.Duration) (error, error) {
		return nil, unix.EPERM
	}

	ctx, cancel := context.WithCancel(context.Background())
	e.n.cfg.tcpProbe = func(_ context.Context, _, _ string, _ time.Duration) error {
		cancel() // simulate CycleTimeout / shutdown mid-probe
		return errors.New("canceled")
	}
	// Honor ctx.Err() in runHostCmd like real hostexec so restore fails if
	// it receives the cancelled ctx instead of context.WithoutCancel(ctx).
	origRun := e.n.cfg.runHostCmd
	e.n.cfg.runHostCmd = func(rctx context.Context, argv []string) (string, error) {
		if err := rctx.Err(); err != nil {
			return "", err
		}
		return origRun(rctx, argv)
	}

	e.n.checkOverlayEgress(ctx)
	if !e.host.Ran("rule del pref 1500 to 8.8.8.8/32 lookup 100") {
		t.Fatalf("rule not dropped on EPERM fallback: %v", e.host.Cmds())
	}
	if !e.host.Ran("rule add pref 1500 to 8.8.8.8/32 lookup 100") {
		t.Fatalf("rule restore did not survive cancelled ctx via WithoutCancel: %v", e.host.Cmds())
	}
}

func TestRuleTablesForExcludesReservedTables(t *testing.T) {
	_, dst, _ := net.ParseCIDR("8.8.8.8/32")
	rules := []netlink.Rule{
		{Priority: 1500, Dst: dst, Table: 0},
		{Priority: 1500, Dst: dst, Table: 252},
		{Priority: 1500, Dst: dst, Table: 253},
		{Priority: 1500, Dst: dst, Table: 254},
		{Priority: 1500, Dst: dst, Table: 255},
		{Priority: 1500, Dst: dst, Table: 100},
		{Priority: 1500, Dst: dst, Table: 102},
	}
	got := ruleTablesFor(rules, "8.8.8.8")
	if len(got) != 2 || got[0] != 100 || got[1] != 102 {
		t.Fatalf("ruleTablesFor() = %v, want [100 102]", got)
	}
}

func TestEgressRefusesReservedRouteTable(t *testing.T) {
	for _, tbl := range []int{252, 253, 254, 255, -1} {
		e := overlayEnv(t, nil)
		e.n.cfg.Watchdog.OverlayEgressTable = tbl
		e.n.checkOverlayEgress(context.Background())
		if e.host.Ran("rule ") {
			t.Fatalf("table %d mutated ip rules: %v", tbl, e.host.Cmds())
		}
		if got := promtest.ToFloat64(e.n.cycles.WithLabelValues(checkEgress, "abort")); got != 1 {
			t.Fatalf("table %d abort=%v want 1", tbl, got)
		}
	}
}

func TestEgressRuleMutationErrorSuppressesActionAndMetric(t *testing.T) {
	t.Run("rule_add_failure_does_not_increment_metric_or_log_action", func(t *testing.T) {
		e := overlayEnv(t, nil)
		e.nlRules = []netlink.Rule{{Priority: 1390, Table: unix.RT_TABLE_MAIN, Mark: 0x2000}}
		e.pingOK["8.8.8.8|true"] = false
		e.tcpOK["8.8.8.8:53"] = false
		e.host.FailOn("rule add pref 1500", errCmdFail)

		e.n.Cycle(context.Background())

		if got := promtest.ToFloat64(e.n.actions.WithLabelValues(checkEgress, "rule_add")); got != 0 {
			t.Fatalf("rule_add metric=%v want 0 on ip rule add failure", got)
		}
		if strings.Contains(logLines(t, e), "overlay relay table") {
			t.Fatalf("phantom ACTION logged on ip rule add failure:\n%s", logLines(t, e))
		}
	})

	t.Run("rule_del_failure_does_not_increment_metric_or_log_action", func(t *testing.T) {
		e := overlayEnv(t, nil)
		e.nlRules = []netlink.Rule{
			{Priority: 1390, Table: unix.RT_TABLE_MAIN, Mark: 0x2000},
			nlRule(1500, 100, "8.8.8.8"),
		}
		testutil.WriteFile(t, filepath.Join(e.state, "egress-state-8.8.8.8"), "relay\n")
		e.pingOK["8.8.8.8|true"] = true
		e.host.FailOn("rule del pref 1500", errCmdFail)

		// Reach ConsecNeeded=2 so recovery tries rule del.
		e.n.Cycle(context.Background())
		e.n.Cycle(context.Background())

		if got := promtest.ToFloat64(e.n.actions.WithLabelValues(checkEgress, "rule_del")); got != 0 {
			t.Fatalf("rule_del metric=%v want 0 on ip rule del failure", got)
		}
		if strings.Contains(logLines(t, e), "direct underlay (recovered)") {
			t.Fatalf("phantom recovery ACTION logged on ip rule del failure:\n%s", logLines(t, e))
		}
	})
}
