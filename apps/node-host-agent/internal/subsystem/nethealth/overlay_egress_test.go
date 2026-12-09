// overlay_egress_test.go — overlay egress direct/relay switching and drift heal.

package nethealth

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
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
	if !e.hasAddedRule(func(r netlinkx.Rule) bool { return isRelayRule(r, 1500, 100, "8.8.8.8") }) {
		t.Fatalf("relay rule not added, added=%+v", e.nlAdded)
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
	e.pingOK["8.8.8.8|true"] = true // underlay back (ICMP + TCP)
	e.tcpOK["8.8.8.8:53"] = true
	e.n.cfg.tcpProbeMarked = func(_ context.Context, ip, port string, _ time.Duration) (error, error) {
		if e.tcpOK[net.JoinHostPort(ip, port)] {
			return nil, nil
		}
		return errors.New("mock tcp fail"), nil
	}
	// Cycle 1: probe=direct, ctr 1 < 2 → stays relay.
	e.n.Cycle(context.Background())
	if e.hasDeletedRule(func(r netlinkx.Rule) bool { return isRelayRule(r, 1500, 100, "8.8.8.8") }) {
		t.Fatal("rule removed before hysteresis")
	}
	e.n.Cycle(context.Background())
	if !e.hasDeletedRule(func(r netlinkx.Rule) bool { return isRelayRule(r, 1500, 100, "8.8.8.8") }) {
		t.Fatalf("direct rule not restored, deleted=%+v", e.nlDeleted)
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
	if !e.hasAddedRule(func(r netlinkx.Rule) bool { return isRelayRule(r, 1500, 100, "8.8.8.8") }) {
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
	if e.hasAddedRule(func(r netlinkx.Rule) bool { return isRelayRule(r, 1500, 100, "8.8.8.8") }) {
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
		{Family: unix.AF_INET, Priority: 1390, Table: unix.RT_TABLE_MAIN, Mark: 0x2000},
		nlRule(1500, 100, "8.8.8.8"),
	}
	testutil.WriteFile(t, filepath.Join(e.state, "egress-state-8.8.8.8"), "relay\n")
	e.n.Cycle(context.Background())
	if !e.hasDeletedRule(isFwmark2000Rule) {
		t.Fatal("fwmark probe rule not removed")
	}
	if !e.hasDeletedRule(func(r netlinkx.Rule) bool { return isRelayRule(r, 1500, 100, "8.8.8.8") }) {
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
		{Family: unix.AF_INET, Priority: 0, Table: unix.RT_TABLE_LOCAL},
		{Family: unix.AF_INET, Priority: 32766, Table: unix.RT_TABLE_MAIN},
		{Family: unix.AF_INET, Priority: 32767, Table: unix.RT_TABLE_DEFAULT},
	}
	e.n.Cycle(context.Background())
	if e.hasDeletedRule(isFwmark2000Rule) {
		t.Fatalf("redundant netlink rule del pref 1390 ran when fwmark rule absent: %+v", e.nlDeleted)
	}
}

func TestEgressRemovedRelayCleaned(t *testing.T) {
	e := overlayEnv(t, nil)
	e.nlRules = []netlink.Rule{nlRule(1500, 100, "9.9.9.9")}
	testutil.WriteFile(t, filepath.Join(e.state, "egress-state-9.9.9.9"), "relay\n")
	e.pingOK["8.8.8.8|true"] = true
	e.n.Cycle(context.Background())
	if !e.hasDeletedRule(func(r netlinkx.Rule) bool { return isRelayRule(r, 1500, 100, "9.9.9.9") }) {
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
	if !e.hasDeletedRule(func(r netlinkx.Rule) bool { return isRelayRule(r, 1500, 100, "8.8.8.8") }) {
		t.Fatalf("rule not dropped for TCP probe window: deleted=%+v", e.nlDeleted)
	}
	if !e.hasAddedRule(func(r netlinkx.Rule) bool { return isRelayRule(r, 1500, 100, "8.8.8.8") }) {
		t.Fatalf("rule not restored after TCP probe: added=%+v", e.nlAdded)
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
	e.nlDelFail = func(netlinkx.Rule) error { return errCmdFail }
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
	if len(e.nlAdded) != 0 || len(e.nlDeleted) != 0 {
		t.Fatalf("rule churn on a failed listing: added=%+v deleted=%+v", e.nlAdded, e.nlDeleted)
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
	e.tcpOK["8.8.8.8:53"] = true
	e.n.checkOverlayEgress(context.Background())
	if !e.hasDeletedRule(func(r netlinkx.Rule) bool { return isRelayRule(r, 1500, 102, "8.8.8.8") }) {
		t.Fatalf("stale-table rule not pruned: deleted=%+v", e.nlDeleted)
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
	e.tcpOK["8.8.8.8:53"] = true
	e.n.checkOverlayEgress(context.Background())
	if !e.hasDeletedRule(func(r netlinkx.Rule) bool { return isRelayRule(r, 1500, 102, "8.8.8.8") }) {
		t.Fatalf("stale-table rule not pruned: deleted=%+v", e.nlDeleted)
	}
	if e.hasDeletedRule(func(r netlinkx.Rule) bool { return isRelayRule(r, 1500, 100, "8.8.8.8") }) {
		t.Fatalf("heal del'd the current-table rule the prune just removed: deleted=%+v",
			e.nlDeleted)
	}
	if strings.Contains(logLines(t, e), "heal egress") {
		t.Fatalf("bogus heal attempted on an already-direct relay:\n%s",
			logLines(t, e))
	}

	// Same live rule state, committed relay → the missing
	// current-table rule is real drift and gets healed in.
	testutil.WriteFile(t, filepath.Join(e.state, "egress-state-8.8.8.8"), "relay\n")
	e.n.checkOverlayEgress(context.Background())
	if !e.hasAddedRule(func(r netlinkx.Rule) bool { return isRelayRule(r, 1500, 100, "8.8.8.8") }) {
		t.Fatalf("committed relay without a current-table rule not healed: added=%+v",
			e.nlAdded)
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
	e.nlAddFail = func(netlinkx.Rule) error { return errCmdFail }
	e.n.checkOverlayEgress(context.Background())
	// Del + BOTH restore attempts ran (the inline retry).
	if got := e.countAddedRules(func(r netlinkx.Rule) bool {
		return isRelayRule(r, 1500, 100, "8.8.8.8")
	}); got != 2 {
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
	if !e.hasAddedRule(func(r netlinkx.Rule) bool { return isRelayRule(r, 1500, 100, "8.8.8.8") }) {
		t.Fatalf("relay rule not added despite commit failure: added=%+v", e.nlAdded)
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

	if markedCalls != egressTCPProbeCount {
		t.Fatalf("tcpProbeMarked calls = %d, want %d", markedCalls, egressTCPProbeCount)
	}
	isPref1500 := func(r netlinkx.Rule) bool { return r.Priority == 1500 }
	if e.hasAddedRule(isPref1500) || e.hasDeletedRule(isPref1500) {
		t.Fatalf("expected zero pref-1500 rule churn with SO_MARK probe, added=%+v deleted=%+v", e.nlAdded, e.nlDeleted)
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

	e.n.checkOverlayEgress(ctx)
	if !e.hasDeletedRule(func(r netlinkx.Rule) bool { return isRelayRule(r, 1500, 100, "8.8.8.8") }) {
		t.Fatalf("rule not dropped on EPERM fallback: deleted=%+v", e.nlDeleted)
	}
	if !e.hasAddedRule(func(r netlinkx.Rule) bool { return isRelayRule(r, 1500, 100, "8.8.8.8") }) {
		t.Fatalf("rule restore did not survive cancelled ctx: added=%+v", e.nlAdded)
	}
}

func TestRuleTablesForExcludesReservedTables(t *testing.T) {
	_, dst, _ := net.ParseCIDR("8.8.8.8/32")
	rules := []netlink.Rule{
		{Family: unix.AF_INET, Priority: 1500, Dst: dst, Table: 0},
		{Family: unix.AF_INET, Priority: 1500, Dst: dst, Table: 252},
		{Family: unix.AF_INET, Priority: 1500, Dst: dst, Table: 253},
		{Family: unix.AF_INET, Priority: 1500, Dst: dst, Table: 254},
		{Family: unix.AF_INET, Priority: 1500, Dst: dst, Table: 255},
		{Family: unix.AF_INET, Priority: 1500, Dst: dst, Table: 100},
		{Family: unix.AF_INET, Priority: 1500, Dst: dst, Table: 102},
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
		if len(e.nlAdded) != 0 || len(e.nlDeleted) != 0 {
			t.Fatalf("table %d mutated netlink rules: added=%+v deleted=%+v", tbl, e.nlAdded, e.nlDeleted)
		}
		if got := promtest.ToFloat64(e.n.cycles.WithLabelValues(checkEgress, "abort")); got != 1 {
			t.Fatalf("table %d abort=%v want 1", tbl, got)
		}
	}
}

func TestEgressRuleMutationErrorSuppressesActionAndMetric(t *testing.T) {
	t.Run("rule_add_failure_does_not_increment_metric_or_log_action", func(t *testing.T) {
		e := overlayEnv(t, nil)
		e.nlRules = []netlink.Rule{{Family: unix.AF_INET, Priority: 1390, Table: unix.RT_TABLE_MAIN, Mark: 0x2000}}
		e.pingOK["8.8.8.8|true"] = false
		e.tcpOK["8.8.8.8:53"] = false
		e.nlAddFail = func(netlinkx.Rule) error { return errCmdFail }

		e.n.Cycle(context.Background())

		if got := promtest.ToFloat64(e.n.actions.WithLabelValues(checkEgress, "rule_add")); got != 0 {
			t.Fatalf("rule_add metric=%v want 0 on netlink rule add failure", got)
		}
		if strings.Contains(logLines(t, e), "overlay relay table") {
			t.Fatalf("phantom ACTION logged on netlink rule add failure:\n%s", logLines(t, e))
		}
	})

	t.Run("rule_del_failure_does_not_increment_metric_or_log_action", func(t *testing.T) {
		e := overlayEnv(t, nil)
		e.nlRules = []netlink.Rule{
			{Family: unix.AF_INET, Priority: 1390, Table: unix.RT_TABLE_MAIN, Mark: 0x2000},
			nlRule(1500, 100, "8.8.8.8"),
		}
		testutil.WriteFile(t, filepath.Join(e.state, "egress-state-8.8.8.8"), "relay\n")
		e.pingOK["8.8.8.8|true"] = true
		e.tcpOK["8.8.8.8:53"] = true
		e.nlDelFail = func(netlinkx.Rule) error { return errCmdFail }

		// Reach ConsecNeeded=2 so recovery tries rule del.
		e.n.Cycle(context.Background())
		e.n.Cycle(context.Background())

		if got := promtest.ToFloat64(e.n.actions.WithLabelValues(checkEgress, "rule_del")); got != 0 {
			t.Fatalf("rule_del metric=%v want 0 on netlink rule del failure", got)
		}
		if strings.Contains(logLines(t, e), "direct underlay (recovered)") {
			t.Fatalf("phantom recovery ACTION logged on netlink rule del failure:\n%s", logLines(t, e))
		}
	})
}

func TestPlanEgressCleanupAndDriftRealisticKernelDump(t *testing.T) {
	dump := []netlink.Rule{
		{Family: unix.AF_INET, Priority: 0, Table: unix.RT_TABLE_LOCAL},
		{Family: unix.AF_INET, Priority: 1390, Table: unix.RT_TABLE_MAIN, Mark: 0x2000},
		nlRule(1500, 0, "8.8.8.8"),
		nlRule(1500, 252, "8.8.8.8"),
		nlRule(1500, 253, "8.8.8.8"),
		nlRule(1500, 254, "8.8.8.8"),
		nlRule(1500, 255, "8.8.8.8"),
		nlRule(1500, 102, "8.8.8.8"),
		nlRule(1500, 100, "8.8.8.8"),
		{Family: unix.AF_INET, Priority: 32766, Table: unix.RT_TABLE_MAIN},
		{Family: unix.AF_INET, Priority: 32767, Table: unix.RT_TABLE_DEFAULT},
	}

	cleanup := planEgressCleanup(dump, []string{"8.8.8.8"})
	if !cleanup.removeFwmark {
		t.Fatal("expected removeFwmark=true when mark 0x2000 rule present")
	}
	if len(cleanup.relayRules) != 2 || cleanup.relayRules[0].Table != 102 || cleanup.relayRules[1].Table != 100 {
		t.Fatalf("planEgressCleanup relayRules = %+v, want only non-reserved tables [102 100]", cleanup.relayRules)
	}
	for _, r := range cleanup.relayRules {
		if netlinkx.IsProtectedKernelRule(r) || netlinkx.IsReservedRouteTable(r.Table) {
			t.Fatalf("cleanup planned protected/reserved rule: %+v", r)
		}
	}

	stale, hasCurrent := planEgressDrift(prefRules(dump, 1500), "8.8.8.8", 100)
	if !hasCurrent {
		t.Fatal("expected hasCurrent=true when table 100 rule is present")
	}
	if len(stale) != 1 || stale[0].Table != 102 {
		t.Fatalf("planEgressDrift stale = %+v, want only table 102", stale)
	}
}

func TestOverlayEgressMixedIPv4IPv6KernelDumpAndFwmarkFamily(t *testing.T) {
	// Realistic mixed IPv4 + IPv6 kernel dump including kernel reserved rules
	// (pref 0 local=255, pref 32766 main=254, pref 32767 default=253) plus an
	// IPv6 fwmark 0x2000 rule and IPv6 pref-1500 rules.
	e := overlayEnv(t, nil)
	e.nlRules = []netlink.Rule{
		{Family: unix.AF_INET, Priority: 0, Table: unix.RT_TABLE_LOCAL},
		{Family: unix.AF_INET6, Priority: 0, Table: unix.RT_TABLE_LOCAL},
		{Family: unix.AF_INET6, Priority: 1390, Table: unix.RT_TABLE_MAIN, Mark: 0x2000}, // IPv6 must NOT satisfy IPv4 fwmark check
		nlRule(1500, 254, "8.8.8.8"),
		nlRule(1500, 255, "8.8.8.8"),
		nlRule(1500, 253, "8.8.8.8"),
		nlRule(1500, 100, "2001:4860:4860::8888"),
		{Family: unix.AF_INET, Priority: 32766, Table: unix.RT_TABLE_MAIN},
		{Family: unix.AF_INET6, Priority: 32766, Table: unix.RT_TABLE_MAIN},
		{Family: unix.AF_INET, Priority: 32767, Table: unix.RT_TABLE_DEFAULT},
	}

	if hasFwmark2000Rule(e.nlRules) {
		t.Fatal("IPv6 fwmark 0x2000 rule falsely satisfied IPv4 hasFwmark2000Rule")
	}
	if tables := ruleTablesFor(e.nlRules, "8.8.8.8"); len(tables) != 0 {
		t.Fatalf("ruleTablesFor(8.8.8.8) = %v, want [] (reserved + IPv6 excluded)", tables)
	}
	if tables := ruleTablesFor(e.nlRules, "2001:4860:4860::8888"); len(tables) != 1 || tables[0] != 100 {
		t.Fatalf("ruleTablesFor(v6) = %v, want [100]", tables)
	}

	e.n.Cycle(context.Background())
	if !e.hasAddedRule(isFwmark2000Rule) {
		t.Fatal("expected IPv4 fwmark 0x2000 rule to be added when only IPv6 fwmark 0x2000 exists")
	}
	for _, r := range e.nlDeleted {
		if netlinkx.IsProtectedKernelRule(r) || netlinkx.IsReservedRouteTable(r.Table) {
			t.Fatalf("overlay_egress deleted protected/reserved rule: %+v", r)
		}
	}
}

func TestEgressTCPFirstIgnoresICMPSuccessAndFailsOver(t *testing.T) {
	// LANIT transit TCP-SYN-only scrubbing: ICMP passes while TCP fails.
	// Must NOT short-circuit on ICMP success — immediately fails over to relay.
	e := overlayEnv(t, nil)
	e.pingOK["8.8.8.8|true"] = true
	e.tcpOK["8.8.8.8:53"] = false

	e.n.Cycle(context.Background())

	if !e.hasAddedRule(func(r netlinkx.Rule) bool { return isRelayRule(r, 1500, 100, "8.8.8.8") }) {
		t.Fatalf("expected failover to relay when TCP fails despite ICMP passing, added=%+v", e.nlAdded)
	}
	if got := fsx.ReadTrimmed(filepath.Join(e.state, "egress-state-8.8.8.8")); got != "relay" {
		t.Fatalf("committed=%q want relay", got)
	}
}

func TestEgressPartialTCPFailureTriggersRelayOnDirect(t *testing.T) {
	// Direct mode with 2/3 clean TCP connects and 3rd failing (partial SYN loss):
	// must fail over to relay even when ICMP succeeds.
	e := overlayEnv(t, nil)
	e.pingOK["8.8.8.8|true"] = true
	attempts := 0
	e.n.cfg.tcpProbe = func(_ context.Context, _, _ string, _ time.Duration) error {
		attempts++
		if attempts < 3 {
			return nil
		}
		return errors.New("i/o timeout")
	}

	e.n.Cycle(context.Background())

	if attempts != 3 {
		t.Fatalf("tcpProbe attempts = %d, want 3", attempts)
	}
	if !e.hasAddedRule(func(r netlinkx.Rule) bool { return isRelayRule(r, 1500, 100, "8.8.8.8") }) {
		t.Fatalf("partial TCP SYN loss did not fail over to relay, added=%+v", e.nlAdded)
	}
}

func TestEgressRecoveryRequiresThreeCleanTCPConnectsPerCycle(t *testing.T) {
	t.Run("marked_probe_2_of_3_clean_stays_relay_and_resets_counter", func(t *testing.T) {
		e := overlayEnv(t, nil)
		e.nlRules = []netlink.Rule{nlRule(1500, 100, "8.8.8.8")}
		testutil.WriteFile(t, filepath.Join(e.state, "egress-state-8.8.8.8"), "relay\n")
		e.pingOK["8.8.8.8|true"] = true

		cycleCall := 0
		failOnThird := true
		e.n.cfg.tcpProbeMarked = func(_ context.Context, _, _ string, _ time.Duration) (error, error) {
			cycleCall++
			if failOnThird && cycleCall == 3 {
				return errors.New("syn timeout"), nil
			}
			return nil, nil
		}

		// Cycle 1: all 3 clean -> ctr = 1 < 2 (stays relay).
		failOnThird = false
		cycleCall = 0
		e.n.Cycle(context.Background())
		if cycleCall != 3 {
			t.Fatalf("cycle 1 tcpProbeMarked calls = %d, want 3", cycleCall)
		}
		if e.hasDeletedRule(func(r netlinkx.Rule) bool { return isRelayRule(r, 1500, 100, "8.8.8.8") }) {
			t.Fatal("recovered after only 1 cycle")
		}

		// Cycle 2: 2 succeed, 3rd fails -> stays relay and resets ctr to 0!
		failOnThird = true
		cycleCall = 0
		e.n.Cycle(context.Background())
		if cycleCall != 3 {
			t.Fatalf("cycle 2 tcpProbeMarked calls = %d, want 3", cycleCall)
		}
		if got := fsx.ReadTrimmed(filepath.Join(e.state, "egress-state-8.8.8.8")); got != "relay" {
			t.Fatalf("committed=%q want relay after 2/3 TCP connects", got)
		}

		// Cycle 3: 3/3 clean -> ctr = 1 (was reset by cycle 2!) -> still relay.
		failOnThird = false
		cycleCall = 0
		e.n.Cycle(context.Background())
		if got := fsx.ReadTrimmed(filepath.Join(e.state, "egress-state-8.8.8.8")); got != "relay" {
			t.Fatalf("committed=%q want relay (counter should have reset on cycle 2)", got)
		}

		// Cycle 4: 3/3 clean -> ctr = 2 -> recovers to direct.
		cycleCall = 0
		e.n.Cycle(context.Background())
		if got := fsx.ReadTrimmed(filepath.Join(e.state, "egress-state-8.8.8.8")); got != "direct" {
			t.Fatalf("committed=%q want direct after 2 consecutive 3/3 cycles", got)
		}
		if !e.hasDeletedRule(func(r netlinkx.Rule) bool { return isRelayRule(r, 1500, 100, "8.8.8.8") }) {
			t.Fatalf("relay rule not deleted on recovery, deleted=%+v", e.nlDeleted)
		}
	})

	t.Run("rule_drop_fallback_runs_3_probes_inside_single_drop_window", func(t *testing.T) {
		e := overlayEnv(t, nil)
		e.nlRules = []netlink.Rule{
			{Family: unix.AF_INET, Priority: 1390, Table: unix.RT_TABLE_MAIN, Mark: 0x2000},
			nlRule(1500, 100, "8.8.8.8"),
		}
		testutil.WriteFile(t, filepath.Join(e.state, "egress-state-8.8.8.8"), "relay\n")
		e.pingOK["8.8.8.8|true"] = true

		calls := 0
		e.n.cfg.tcpProbe = func(_ context.Context, _, _ string, _ time.Duration) error {
			calls++
			if calls == 2 {
				return errors.New("transient syn drop")
			}
			return nil
		}

		e.n.Cycle(context.Background())

		// Stopped immediately on 2nd failure; rule dropped & restored exactly once.
		if calls != 2 {
			t.Fatalf("tcpProbe calls = %d, want 2 (fail-fast inside 3-attempt check)", calls)
		}
		isRelay := func(r netlinkx.Rule) bool { return isRelayRule(r, 1500, 100, "8.8.8.8") }
		if !e.hasDeletedRule(isRelay) {
			t.Fatal("relay rule not dropped for fallback probe window")
		}
		if got := e.countAddedRules(isRelay); got != 1 {
			t.Fatalf("relay rule restore count = %d, want 1", got)
		}
		if got := fsx.ReadTrimmed(filepath.Join(e.state, "egress-state-8.8.8.8")); got != "relay" {
			t.Fatalf("committed=%q want relay", got)
		}
	})
}

func TestEgressEmptyTCPPortUsesICMPOnly(t *testing.T) {
	e := overlayEnv(t, func(wd *watchdogconf.Config) {
		wd.OverlayEgressTCP = map[string]string{}
	})
	e.nlRules = []netlink.Rule{
		{Family: unix.AF_INET, Priority: 1390, Table: unix.RT_TABLE_MAIN, Mark: 0x2000},
		nlRule(1500, 100, "8.8.8.8"),
	}
	testutil.WriteFile(t, filepath.Join(e.state, "egress-state-8.8.8.8"), "relay\n")
	e.pingOK["8.8.8.8|true"] = true

	e.n.Cycle(context.Background())
	e.n.Cycle(context.Background())

	if got := fsx.ReadTrimmed(filepath.Join(e.state, "egress-state-8.8.8.8")); got != "direct" {
		t.Fatalf("committed=%q want direct for ICMP-only relay", got)
	}
}

func TestOverlayEgressRuleDropFallbackBlocksConcurrentRouteGuardRestore(t *testing.T) {
	// H-04: During the 5s rule-drop fallback TCP probe (after SO_MARK fails),
	// route-guard's 200ms debounce must NOT re-add pref 1500 for the probed relay.
	e := overlayEnv(t, nil)
	e.n.cfg.Watchdog.NetlinkRouteGuard = "on"
	e.n.cfg.Watchdog.OverlayActive = "nebula"
	e.n.cfg.Watchdog.NebulaNet = "interdc"
	e.n.cfg.Watchdog.NebulaDev = "neb1"

	// Create nebula-up.sh so restoreRouteGuard runs.
	nebDir := filepath.Join(t.TempDir(), "etc", "nebula", "interdc")
	if err := os.MkdirAll(nebDir, 0o755); err != nil {
		t.Fatal(err)
	}
	testutil.WriteFile(t, filepath.Join(nebDir, "nebula-up.sh"), "#!/bin/sh\nDEV=neb1\nPUB=100\nMARK=101\nip route replace default dev $DEV src 195.201.10.5 table $PUB\n")
	e.n.cfg.HostRoot = filepath.Dir(filepath.Dir(filepath.Dir(nebDir)))
	testutil.WriteFile(t, filepath.Join(e.state, "egress-state-8.8.8.8"), "relay\n")
	e.sd.On("is-active nebula@interdc", "active")

	var rulesMu sync.Mutex
	e.nlRules = []netlink.Rule{
		{Family: unix.AF_INET, Priority: 1390, Table: unix.RT_TABLE_MAIN, Mark: 0x2000},
		{Family: unix.AF_INET, Priority: 1400, Table: unix.RT_TABLE_MAIN, Mark: 0x1000},
		nlRule(1500, 100, "8.8.8.8"),
	}
	e.n.cfg.rulesFn = func(int) ([]netlink.Rule, error) {
		rulesMu.Lock()
		defer rulesMu.Unlock()
		return slices.Clone(e.nlRules), nil
	}
	e.n.cfg.ruleAddFn = func(_ int, ru netlinkx.Rule) error {
		rulesMu.Lock()
		e.nlAdded = append(e.nlAdded, ru)
		e.nlRules = append(e.nlRules, ru)
		rulesMu.Unlock()
		return nil
	}
	e.n.cfg.ruleDelFn = func(_ int, ru netlinkx.Rule) error {
		rulesMu.Lock()
		e.nlDeleted = append(e.nlDeleted, ru)
		e.nlRules = slices.DeleteFunc(e.nlRules, func(cur netlink.Rule) bool {
			return cur.Priority == ru.Priority && cur.Table == ru.Table && cur.Dst != nil && ru.Dst != nil && cur.Dst.IP.Equal(ru.Dst.IP)
		})
		rulesMu.Unlock()
		return nil
	}
	e.n.cfg.routesFn = func(int) ([]netlink.Route, error) {
		return []netlink.Route{{Table: 100, LinkIndex: 9, Src: net.ParseIP("195.201.10.5").To4()}}, nil
	}
	e.n.cfg.linkIndexFn = func(int, string) (int, error) { return 9, nil }
	e.n.cfg.routeReplaceDefaultFn = func(int, string, net.IP, int) error { return nil }

	probeStarted := make(chan struct{})
	releaseProbe := make(chan struct{})
	e.n.cfg.tcpProbe = func(context.Context, string, string, time.Duration) error {
		close(probeStarted)
		<-releaseProbe
		return errors.New("still unreachable")
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		probe, unprobeable := e.n.probeEgressUnderlay(context.Background(), "8.8.8.8", "relay", 100, "53")
		if probe != "relay" || unprobeable {
			t.Errorf("probe=(%q, %v), want (relay, false)", probe, unprobeable)
		}
	}()

	<-probeStarted
	if !e.n.isEgressProbeInFlight("8.8.8.8") {
		t.Fatal("expected egressProbeInFlight=true while rule-drop tcpProbe is running")
	}
	// Simulate 200ms route-guard firing mid-probe (NetlinkRouteGuard=on AND shell fallback).
	e.n.restoreRouteGuard(context.Background())
	e.n.cfg.Watchdog.NetlinkRouteGuard = "off"
	e.n.restoreRouteGuard(context.Background())
	e.n.cfg.Watchdog.NetlinkRouteGuard = "on"

	rulesMu.Lock()
	var pref1500DuringProbe int
	for _, ru := range e.nlAdded {
		if ru.Priority == 1500 && ru.Dst != nil && ru.Dst.IP.Equal(net.ParseIP("8.8.8.8")) {
			pref1500DuringProbe++
		}
	}
	unrelatedRestored := len(e.nlAdded)
	rulesMu.Unlock()
	if pref1500DuringProbe != 0 {
		t.Fatalf("route-guard re-added pref 1500 for 8.8.8.8 during in-flight egress probe: %d", pref1500DuringProbe)
	}
	if unrelatedRestored == 0 {
		t.Fatal("expected unrelated missing rules (pref 1499) to still restore while 8.8.8.8 is probing")
	}
	if e.host.Ran("nebula-up.sh") {
		t.Fatalf("nebula-up.sh ran during in-flight egress probe: %v", e.host.Cmds())
	}

	close(releaseProbe)
	<-done

	if e.n.isEgressProbeInFlight("8.8.8.8") {
		t.Fatal("expected egressProbeInFlight=false after probeEgressUnderlay returned")
	}
	rulesMu.Lock()
	var pref1500After int
	for _, ru := range e.nlAdded {
		if ru.Priority == 1500 && ru.Dst != nil && ru.Dst.IP.Equal(net.ParseIP("8.8.8.8")) {
			pref1500After++
		}
	}
	rulesMu.Unlock()
	if pref1500After != 1 {
		t.Fatalf("expected probeEgressUnderlay itself to restore relay rule once, got=%d", pref1500After)
	}
}
