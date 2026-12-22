package guards

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/journalwatch"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	// journaldVacuumAge is the --vacuum-time the A5 remedy passes.
	journaldVacuumAge = "3d"
	// journaldVacuumInterval bounds how often the A5 remedy runs —
	// journalctl --rotate is cheap but --vacuum-time does real IO.
	journaldVacuumInterval = 30 * time.Minute
	// journaldSuppressionUnit is the systemd unit under which systemd-journald
	// emits "Suppressed N messages from <unit>" rate-limit diagnostics.
	journaldSuppressionUnit = "systemd-journald.service"
	// journaldSuppressionWindow is the --since lookback for throttled
	// systemd-journald.service suppression polls.
	journaldSuppressionWindow = "-10 min"
	// journaldSuppressionInterval throttles systemd-journald.service polls to
	// at most once per 5m cadence.
	journaldSuppressionInterval = 5 * time.Minute
)

// --- Check: journald integrity (A5) ---
// After a hard-reboot (SNR) journald's binary files corrupt at the
// tail: `journalctl -u k0sworker` prints "corrupt" or returns
// abnormally empty while the unit is active — which also blinds the
// 05/06 journal-signature checks. An exec-level read ERROR is not
// corruption evidence (journald never answered — the
// journal-unreadable tracker owns that signal). The remedy is the
// operator's rotate+vacuum, bounded by a rate budget.
//
// The classification + streak + budget + rotate pipeline lives in the
// shared journalwatch.Integrity helper; this check wires its seams
// (JournalFn/JournalAnyFn probes, Systemd remedy transport,
// last-journald-vacuum budget, the State.AppendLog lines) and keeps
// the journal-unreadable accounting bespoke — the same probes feed it
// through noteJournalRead: when journald cannot answer at all (read
// error, "No journal files", or a journald-wide empty unfiltered
// reply) for JournalUnreadableNeeded consecutive reads AND journal
// storage exists, the state-journal-unreadable latch marks the
// blindness — the rotate+vacuum remedy only covers the CORRUPT
// subset, a dead or mute journald needs surfacing, not vacuuming.

var errJournalSnapshotFailed = errors.New("k0sworker journal snapshot failed")

// JournaldCheck is the A5 probe as a Check. The corrupt/empty streak
// lives inside the shared integrity helper (ex-c.fails).
type JournaldCheck struct {
	d  *wdeps.Deps
	ig *journalwatch.Integrity
	// once/ok are the cycle-shared k0sworker snapshot handle (05/06's
	// e.JournalOnce / e.JournalOK), swapped in at Run — nil (hand-built
	// envs) falls back to a direct JournalFn read.
	once func() string
	ok   func() bool
	// prevSuppressedLines / prevFallbackSuppressedLines track matching
	// rate-limit suppression lines seen in the previous rolling window
	// snapshot per source (primary systemd-journald.service vs fallback
	// k0sworker cycle snapshot) so overlapping 10m windows never double-count
	// node_host_agent_journald_suppressed_messages_total and transient primary
	// failures preserve primary dedup state without disabling fallback.
	prevSuppressedLines         map[string]int
	prevFallbackSuppressedLines map[string]int
	// lastSuppressionPoll / lastSuppressionFromSystemd throttle reads of
	// systemd-journald.service to a 5m cadence and track whether the primary
	// systemd-journald.service source answered.
	lastSuppressionPoll        time.Time
	lastSuppressionFromSystemd bool
}

// newJournaldIntegrity wires the shared pipeline to this check's
// seams. The probe + disambiguation closures read the JournalFn /
// JournalAnyFn seams at CALL time (tests re-stub them after New);
// StreakNeeded and the remedy transport freeze at construction —
// ApplyDefaults has already filled both by the time initChecks runs.
func newJournaldIntegrity(c *JournaldCheck) *journalwatch.Integrity {
	d := c.d
	var (
		remedy     func(ctx context.Context, args ...string) (string, error)
		deepRemedy func(ctx context.Context) (int, error)
	)
	if d.Cfg.HostExec != nil {
		hx := d.Cfg.HostExec
		remedy = func(ctx context.Context, args ...string) (string, error) {
			return hx.Exec(ctx, hostexec.NSAll, "journalctl", args...)
		}
		deepRemedy = func(ctx context.Context) (int, error) {
			if _, err := hx.Exec(ctx, hostexec.NSAll, "journalctl", "--rotate"); err != nil {
				return 0, err
			}
			// journalctl --verify exits non-zero whenever any corrupt file
			// is found and reports diagnostics on stderr+stdout; parse
			// verifyOut regardless of exit status.
			verifyOut, _ := hx.ExecCombined(ctx, hostexec.NSAll, "journalctl", "--verify")
			pruned, err := journalwatch.PruneCorruptJournalFiles(d.Cfg.HostRoot, verifyOut)
			if pruned > 0 {
				_, _ = hx.Exec(ctx, hostexec.NSAll, "journalctl", "--flush")
			}
			return pruned, err
		}
	}
	return journalwatch.NewIntegrity(journalwatch.IntegrityConfig{
		// The runner's shared -10min k0sworker snapshot (05/06) —
		// `journalctl -u k0sworker.service --since "-10 min"
		// --no-pager`, stderr folded in by the seam, so a
		// corrupt-file notice survives even a non-zero exit and
		// still counts here. Read through the CYCLE-SHARED handle
		// (Run swaps in e.JournalOnce) so 05/06 and this check
		// answer from ONE journald fork per cycle instead of two
		// identical ones — journald is slow on CPU-starved nodes
		// and two windows could disagree. A blank/failed snapshot
		// falls through to the direct seam read: the runner folds
		// exec errors away, and THIS check must still see them
		// (an exec failure reads as journal-unreadable/inconclusive,
		// never as a quiet unit or corruption evidence). A
		// hand-built env without the snapshot always direct-reads.
		Probe: func(ctx context.Context) (string, error) {
			if c.once != nil {
				out := c.once()
				if c.ok != nil && !c.ok() {
					return out, errJournalSnapshotFailed
				}
				return out, nil
			}
			return d.Cfg.Seams.Host.JournalFn(ctx)
		},
		// Only OUTPUT evidence counts as corruption: an exec-level
		// error (nsenter/journalctl timeout, transient host exec
		// failure) means journald never answered — that is
		// journal-UNREADABLE, not corrupt. Lumping err into "corrupt"
		// ran the rotate+vacuum remedy on every cooldown for a purely
		// transient failure.
		// "corrupt" alone is NOT safe: this probe reads k0sworker's
		// log, and kubelet logs the node-condition patch body verbatim
		// on every status-update retry — that body contains
		// "HardwareCorrupted", so a single failed node-status patch
		// armed the remedy. Each arming ran
		// `journalctl --rotate --vacuum-time=3d`, which DELETED the
		// three days of history the incident response needed
		// (2026-12-08, 12-14 05:51, 12-15 16:57 — every one right
		// after a k0s restart, i.e. exactly when the log is the only
		// evidence). Match journald's own diagnostics instead:
		// "File corruption detected", "is corrupt", "Invalid object",
		// "failed to open journal".
		Markers: []string{
			"file corruption detected",
			"invalid object",
			"failed to open journal",
		},
		// "No k0sworker lines in 10m" is ambiguous — a
		// healthy-but-quiet unit hits the same branch as real
		// corruption, and remediating it would rotate+vacuum every
		// cooldown forever. Second probe: the UNFILTERED journal.
		// Any answered line — including a "No journal files were
		// found." notice — means journald is fine and the unit is
		// just silent (EmptyQuiet): the pre-Integrity check cleared
		// the empty window on exactly this condition (non-blank, no
		// corrupt warning), so a files-gone notice stays a healthy
		// read, not a fault. An error, a literally empty reply or a
		// "corrupt" warning is journald-level anomaly (EmptyFault —
		// only then remediate). The detail feeds the unreadable
		// accounting below: the corrupt-warning case carries ""
		// because journald ANSWERED.
		DisambiguateEmpty: func(ctx context.Context) (journalwatch.EmptyClass, string) {
			unfiltered, uerr := d.Cfg.Seams.Host.JournalAnyFn(ctx)
			switch {
			case uerr != nil:
				return journalwatch.EmptyFault,
					fmt.Sprintf("unfiltered probe failed: %v", uerr)
			case isJournaldCorruptionDiagnostic(unfiltered):
				return journalwatch.EmptyFault, ""
			case strings.TrimSpace(unfiltered) == "":
				return journalwatch.EmptyFault, "journald-wide empty reply"
			default:
				return journalwatch.EmptyQuiet, ""
			}
		},
		StreakNeeded: d.Cfg.ConsecNeeded,
		VacuumAge:    journaldVacuumAge,
		Remedy:       remedy,
		DeepRemedy:   deepRemedy,
		// Atomic try-and-spend: a confirmed streak without budget is
		// skipped (and logged) without burning a slot.
		SpendBudget: func() bool {
			return d.State.RateTrySpend("last-journald-vacuum", journaldVacuumInterval)
		},
		Sink: journalwatch.IntegritySink{
			StreakPending: func(v journalwatch.Verdict, n, needed int) {
				d.State.AppendLog(fmt.Sprintf(
					"suspect: journald-integrity journal corrupt=%v empty=%v err=%v while k0sworker active%s",
					v.Corrupt, v.Empty, v.Err, subframe.Progress(n, needed)))
			},
			BudgetSkipped: func() {
				d.State.AppendLog("suspect: journald-integrity confirmed but vacuum " +
					"cooldown active — skip")
			},
			Action: func(v journalwatch.Verdict) {
				d.State.AppendLog(fmt.Sprintf(
					"ACTION: journalctl --rotate --vacuum-time=%s - journal corrupt=%v empty=%v err=%v for active k0sworker",
					journaldVacuumAge, v.Corrupt, v.Empty, v.Err))
			},
			RemedyFailed: func(out string, err error) {
				d.State.AppendLog(fmt.Sprintf(
					"suspect: journalctl --rotate --vacuum-time=%s failed: %v (%s)",
					journaldVacuumAge, err, strings.TrimSpace(out)))
			},
			RemedyDone: func() {
				d.Actions.WithLabelValues(wdeps.CheckJournald, "rotate_vacuum").Inc()
			},
			DeepAction: func(_ journalwatch.Verdict) {
				d.State.AppendLog("ACTION: journald deep-prune — rotating and removing corrupt archived journal files after rotate+vacuum failed to clear corruption")
			},
			DeepRemedyFailed: func(err error) {
				d.State.AppendLog(fmt.Sprintf("suspect: journald deep-prune failed: %v", err))
			},
			DeepRemedyDone: func(pruned int) {
				if pruned > 0 {
					d.State.AppendLog(fmt.Sprintf("ACTION: journald deep-prune removed %d corrupt archived file(s)", pruned))
					d.Actions.WithLabelValues(wdeps.CheckJournald, "prune_corrupt").Inc()
				} else {
					d.State.AppendLog("ACTION: journald deep-prune — no corrupt archived files found")
				}
			},
		},
	})
}

// isJournaldCorruptionDiagnostic anchors corruption detection on the unfiltered
// journal output to systemd-journald / journalctl diagnostics so arbitrary
// workload or kubelet log lines containing "corrupt" (e.g. "HardwareCorrupted")
// never false-trigger journal rotation.
func isJournaldCorruptionDiagnostic(out string) bool {
	for line := range strings.SplitSeq(out, "\n") {
		low := strings.ToLower(strings.TrimSpace(line))
		if low == "" {
			continue
		}
		if strings.Contains(low, "file corruption detected") ||
			strings.Contains(low, "failed to open journal") ||
			strings.Contains(low, "invalid object") {
			return true
		}
		if strings.Contains(low, "systemd-journald") && strings.Contains(low, "corrupt") {
			return true
		}
		if strings.Contains(low, "journal file") && strings.Contains(low, "corrupt") {
			return true
		}
	}
	return false
}

// Name returns the check label / WD_SIG key.
func (c *JournaldCheck) Name() string { return wdeps.CheckJournald }

var journaldSuppressedRE = regexp.MustCompile(`(?i)\bSuppressed\s+(\d+)\s+messages?\s+from\s+(\S+)`)

var criticalJournaldUnits = []string{"k0sworker", "k0scontroller", "containerd", "nebula"}

// normalizeJournaldSuppressedUnit maps a raw unit/cgroup token from
// systemd-journald's "Suppressed N messages from <unit>" line to a strictly
// bounded Prometheus label value.
func normalizeJournaldSuppressedUnit(raw string) string {
	s := strings.ToLower(strings.TrimRight(strings.TrimSpace(raw), ".,;:)]}'\""))
	if idx := strings.LastIndexByte(s, '/'); idx >= 0 {
		s = s[idx+1:]
	}
	s = strings.TrimSuffix(s, ".service")
	if at := strings.IndexByte(s, '@'); at >= 0 {
		s = s[:at]
	}
	switch {
	case strings.HasPrefix(s, "k0sworker"):
		return "k0sworker"
	case strings.HasPrefix(s, "k0scontroller"):
		return "k0scontroller"
	case strings.Contains(s, "containerd"):
		return "containerd"
	case strings.HasPrefix(s, "nebula"):
		return "nebula"
	case strings.HasPrefix(s, "kubelet"):
		return "kubelet"
	case strings.HasPrefix(s, "cilium"):
		return "cilium"
	default:
		return "other"
	}
}

func isCriticalJournaldUnit(unit string) bool {
	switch unit {
	case "k0sworker", "k0scontroller", "containerd", "nebula":
		return true
	default:
		return false
	}
}

type parsedSuppressionLine struct {
	unit  string
	count int64
}

// pollJournaldSuppressions reads systemd-journald.service on a 5m cadence via
// the existing Systemd.Journal seam (where systemd-journald actually emits
// "Suppressed N messages from <unit>"), falling back cleanly to fallbackOut
// when Systemd is nil or returns empty/unavailable output.
func (c *JournaldCheck) pollJournaldSuppressions(ctx context.Context, fallbackOut string, fallbackOK bool) {
	if c.d.Cfg.Systemd == nil {
		if fallbackOK {
			c.observeFallbackSuppressions(fallbackOut)
		}
		return
	}
	now := time.Now()
	if c.d.Cfg.Seams.Host.Clock != nil {
		now = c.d.Cfg.Seams.Host.Clock.Now()
	}
	if !c.lastSuppressionPoll.IsZero() {
		if age := now.Sub(c.lastSuppressionPoll); age >= 0 && age < journaldSuppressionInterval {
			if !c.lastSuppressionFromSystemd && fallbackOK {
				c.observeFallbackSuppressions(fallbackOut)
			}
			return
		}
	}
	c.lastSuppressionPoll = now
	out, err := c.d.Cfg.Systemd.Journal(ctx, journaldSuppressionUnit, journaldSuppressionWindow)
	if err == nil && strings.TrimSpace(out) != "" {
		c.lastSuppressionFromSystemd = true
		c.observePrimarySuppressions(out)
		return
	}
	// Preserve prevSuppressedLines across a transient primary journalctl
	// failure so the next successful 5m primary poll does not double-count the
	// rolling window, while still processing valid fallback evidence under
	// separate source state.
	c.lastSuppressionFromSystemd = false
	if err == nil {
		c.prevSuppressedLines = nil
	}
	if fallbackOK {
		c.observeFallbackSuppressions(fallbackOut)
	}
}

func (c *JournaldCheck) observePrimarySuppressions(out string) {
	c.observeJournaldSuppressions(out, &c.prevSuppressedLines, c.prevFallbackSuppressedLines)
}

func (c *JournaldCheck) observeFallbackSuppressions(out string) {
	c.observeJournaldSuppressions(out, &c.prevFallbackSuppressedLines, c.prevSuppressedLines)
}

// observeJournaldSuppressions scans journal output for systemd-journald
// rate-limit drop lines, increments
// node_host_agent_journald_suppressed_messages_total{unit} for newly seen
// lines (deduplicated against both the source's own prior window and the
// sibling source's prior window), and emits a structured suspect log for
// critical units.
func (c *JournaldCheck) observeJournaldSuppressions(out string, prev *map[string]int, otherPrev map[string]int) {
	if strings.TrimSpace(out) == "" {
		*prev = nil
		return
	}
	var (
		curLines map[string]int
		order    []string
		parsed   map[string]parsedSuppressionLine
	)
	for line := range strings.SplitSeq(out, "\n") {
		m := journaldSuppressedRE.FindStringSubmatch(line)
		if len(m) < 3 {
			continue
		}
		n, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil || n <= 0 {
			continue
		}
		key := strings.TrimSpace(line)
		if curLines == nil {
			curLines = map[string]int{}
			parsed = map[string]parsedSuppressionLine{}
		}
		if _, exists := curLines[key]; !exists {
			order = append(order, key)
			parsed[key] = parsedSuppressionLine{
				unit:  normalizeJournaldSuppressedUnit(m[2]),
				count: n,
			}
		}
		curLines[key]++
	}
	if len(curLines) == 0 {
		*prev = nil
		return
	}
	critAdded := map[string]int64{}
	for _, key := range order {
		seen := max((*prev)[key], otherPrev[key])
		delta := curLines[key] - seen
		if delta <= 0 {
			continue
		}
		p := parsed[key]
		added := int64(delta) * p.count
		if c.d.JournaldSuppressedMessages != nil {
			c.d.JournaldSuppressedMessages.WithLabelValues(p.unit).Add(float64(added))
		}
		if isCriticalJournaldUnit(p.unit) {
			critAdded[p.unit] += added
		}
	}
	*prev = curLines
	for _, u := range criticalJournaldUnits {
		if n := critAdded[u]; n > 0 {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: journald-suppression unit=%s suppressed=%d messages", u, n))
			logger().Warn("systemd-journald rate-limit suppression detected on critical unit",
				"unit", u,
				"suppressed_messages", n)
		}
	}
}

// Run executes one journald-integrity round.
func (c *JournaldCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckJournald) {
		return
	}
	// Bind THIS cycle's shared k0sworker snapshot (05/06's
	// e.JournalOnce) — nil in hand-built envs keeps the direct seam
	// read.
	c.once = e.JournalOnce
	c.ok = e.JournalOK
	v := c.ig.Classify(ctx)
	c.pollJournaldSuppressions(ctx, v.Out, v.Err == nil)
	// journal-unreadable accounting: when e.JournalOnce ran, it already
	// fed JournalReads on ClassOK, ClassFailed, and ClassFilesGone. Only
	// ClassEmpty (quiet/empty window disambiguated by JournalAnyFn) or a
	// hand-built env with c.once == nil has not yet been accounted.
	if c.once == nil || (v.Empty && v.Err == nil) {
		c.d.ClassifyAndTrackJournal(ctx, v.Out, v.Err, func(context.Context) (bool, string) {
			if v.Empty && v.Detail != "" {
				return false, v.Detail
			}
			return true, ""
		})
	}
	switch c.ig.Act(ctx, v) {
	case journalwatch.OutcomePending, journalwatch.OutcomeHealthy,
		journalwatch.OutcomeBudget, journalwatch.OutcomeRemediated:
		// Pending = streak still below ConsecNeeded (progress line
		// logged by the sink); Budget = confirmed but in cooldown
		// (skip line logged by the sink). Both report ok.
		c.d.CycleResult(wdeps.CheckJournald, "ok")
	case journalwatch.OutcomeInconclusive:
		// Exec failure without corruption evidence — inconclusive
		// (the unreadable tracker owns this signal): the streak is
		// held but never grown, and never vacuumed.
		c.d.CycleResult(wdeps.CheckJournald, "abort")
	case journalwatch.OutcomeGated:
		// Confirmed but no remedy transport wired (nil Systemd).
		c.d.CycleResult(wdeps.CheckJournald, "gated")
	}
}

// --- Check: cilium-envoy readiness + agent healthz (2.5 & B1) ---
// From cilium 1.16 the L7/xDS listener lives in a separate
// cilium-envoy container: an agent restart (sig9/15) can strand it
// holding a stale unix socket — L3/L4 still flows while Gateway API
// traffic 503s. The check probes the envoy admin port and reads the
// agent's /v1/healthz subsystem states for evidence; the kill fires
// when the agent was SIGKILLed this cycle or envoy stays unready
// for ConsecNeeded cycles.
