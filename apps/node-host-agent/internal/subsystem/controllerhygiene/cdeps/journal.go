// journal.go — the journal-read plumbing: JournalText (a read error
// maps to empty output — `journalctl ... 2>/dev/null | grep -c` == 0
// parity) feeding the journal-unreadable blindness accounting
// (classifyJournalRead + noteJournalRead + journalwatch.Tracker).
//
// The journal readers ride the single HostExecFn seam now —
// journalRead/journalAnyRead build the journalctl argv; the seam's
// default routes through the shared platform/systemd client,
// nsenter-wrapped to the HOST journald (the old raw exec read the
// container's journal view, empty in the DaemonSet).
package cdeps

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/journalwatch"
)

type journalCacheKey struct {
	unit    string
	since   string
	pattern string
}

type journalCacheEntry struct {
	out string
	err error
}

// BeginJournalCycle enables per-cycle deduplication of identical
// journalctl window reads across controllerhygiene checks.
func (d *Deps) BeginJournalCycle() {
	d.journalMu.Lock()
	d.journalCache = make(map[journalCacheKey]journalCacheEntry)
	d.journalMu.Unlock()
}

// EndJournalCycle clears the per-cycle journal read cache.
func (d *Deps) EndJournalCycle() {
	d.journalMu.Lock()
	d.journalCache = nil
	d.journalMu.Unlock()
}

func (d *Deps) cachedJournalGet(key journalCacheKey) (journalCacheEntry, bool) {
	d.journalMu.Lock()
	defer d.journalMu.Unlock()
	if d.journalCache == nil {
		return journalCacheEntry{}, false
	}
	ent, ok := d.journalCache[key]
	return ent, ok
}

func (d *Deps) cachedJournalPut(key journalCacheKey, out string, err error) {
	d.journalMu.Lock()
	if d.journalCache != nil {
		d.journalCache[key] = journalCacheEntry{out: out, err: err}
	}
	d.journalMu.Unlock()
}

// journalRead returns the unit journal window since `since` —
// `timeout 15 journalctl -u <unit> --since <ts> --no-pager` parity
// over the HostExecFn seam. stderr is folded in (combined=true) so
// journald's own corrupt/no-journal-files diagnostics stay visible
// to classifyJournalRead; hostexec's 16MiB capture cap is the old
// maxJournalBytes bound.
func (d *Deps) journalRead(ctx context.Context, unit string, since time.Time) (string, error) {
	sinceStr := since.Format(journalwatch.SinceLayout)
	key := journalCacheKey{unit: unit, since: sinceStr}
	if ent, ok := d.cachedJournalGet(key); ok {
		return ent.out, ent.err
	}
	cctx, cancel := context.WithTimeout(ctx, defaultJournalTimeout)
	defer cancel()
	argv := journalwatch.UnitWindowArgv(unit, sinceStr)
	out, err := d.Cfg.HostExecFn(cctx, true, 0, argv[0], argv[1:]...)
	d.cachedJournalPut(key, out, err)
	return out, err
}

// journalGrepRead is journalRead with a server-side MESSAGE filter —
// `--grep=<pattern>` (PCRE2, systemd ≥237) returns only matching
// entries, so a signature count pays for hits, not the whole unit
// window. Same stderr-fold + timeout contract.
func (d *Deps) journalGrepRead(ctx context.Context, unit string,
	since time.Time, pattern string) (string, error) {
	sinceStr := since.Format(journalwatch.SinceLayout)
	key := journalCacheKey{unit: unit, since: sinceStr, pattern: pattern}
	if ent, ok := d.cachedJournalGet(key); ok {
		return ent.out, ent.err
	}
	cctx, cancel := context.WithTimeout(ctx, defaultJournalTimeout)
	defer cancel()
	argv := journalwatch.UnitWindowGrepArgv(unit, sinceStr, pattern)
	out, err := d.Cfg.HostExecFn(cctx, true, 0, argv[0], argv[1:]...)
	// systemd >=255 `journalctl --grep=...` exits 1 with "-- No entries --"
	// when zero log lines match the filter (healthy state), unlike real read
	// errors or missing journal files. Treat it as a successful empty match
	// so healthy controllers do not trip state-journal-unreadable.
	if err != nil && isGrepNoEntries(out, err) {
		err = nil
	}
	d.cachedJournalPut(key, out, err)
	return out, err
}

func isGrepNoEntries(out string, err error) bool {
	if journalwatch.FilesGone(out) || !strings.Contains(strings.ToLower(out), "-- no entries --") {
		return false
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode() == 1
	}
	return err.Error() == "exit status 1"
}

// JournalTextGrep is JournalText's filtered sibling — the read error
// contract is identical (unreadable journal = inconclusive, never
// "0 hits"), only the returned window is pre-filtered to entries
// whose MESSAGE matches pattern.
func (d *Deps) JournalTextGrep(ctx context.Context, since time.Time,
	pattern string) (string, error) {
	return d.JournalTextGrepUnit(ctx, d.Cfg.JournalUnit, since, pattern)
}

// JournalTextGrepUnit runs a filtered journald read against a specific
// systemd unit (e.g. kine.service for standalone kine hosts) using the
// same blindness accounting and error contract as JournalTextGrep.
func (d *Deps) JournalTextGrepUnit(ctx context.Context, unit string,
	since time.Time, pattern string) (string, error) {
	if unit == "" {
		unit = d.Cfg.JournalUnit
	}
	out, err := d.journalGrepRead(ctx, unit, since, pattern)
	d.noteJournalRead(ctx, out, err)
	if err != nil {
		d.State.AppendLogWarn(fmt.Sprintf(
			"controllerhygiene: journal read failed (unit=%s): %v — journal checks see 0 hits",
			unit, err))
		return "", err
	}
	return out, nil
}

// JournalTextGrepObserve runs a per-cycle cached filtered journald read
// for secondary observe-only signals without double-counting into the
// journal-unreadable blindness streak (primary checks already track
// journald readability once per cycle).
func (d *Deps) JournalTextGrepObserve(ctx context.Context, since time.Time,
	pattern string) (string, error) {
	if d.Cfg.HostExecFn == nil {
		return "", nil
	}
	return d.journalGrepRead(ctx, d.Cfg.JournalUnit, since, pattern)
}

// journalAnyRead is the unfiltered second probe used to classify an
// empty unit-window read — `journalctl -n 1 --no-pager` with stderr
// folded in. A quiet unit on a healthy journald must NOT count as
// blindness; only when journald itself has nothing (or only "No
// journal files") to say does the empty window count.
func (d *Deps) journalAnyRead(ctx context.Context) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, defaultJournalTimeout)
	defer cancel()
	argv := journalwatch.AnyLineArgv()
	return d.Cfg.HostExecFn(cctx, true, 0, argv[0], argv[1:]...)
}

// JournalText returns the unit journal since `since` AND its read
// error — callers that gate latch clearing on journal evidence
// (kine_ttl) must see the failure: an unreadable journal is
// inconclusive, never "0 hits". Every read also feeds the
// journal-unreadable accounting: a journald that persistently
// answers nothing while journal storage exists blinds ALL
// journal-grep checks, and that blindness must latch+log, not stay
// a per-cycle warning line.
func (d *Deps) JournalText(ctx context.Context, since time.Time) (string, error) {
	out, err := d.journalRead(ctx, d.Cfg.JournalUnit, since)
	d.noteJournalRead(ctx, out, err)
	if err != nil {
		d.State.AppendLogWarn(fmt.Sprintf(
			"controllerhygiene: journal read failed (unit=%s): %v — journal checks see 0 hits",
			d.Cfg.JournalUnit, err))
		return "", err
	}
	return out, nil
}

// classifyJournalRead reduces one journal-read result to the
// readable/unreadable verdict the tracker counts via
// journalwatch.ClassifyReadWith.
func (d *Deps) classifyJournalRead(ctx context.Context, out string, err error) (bool, string) {
	return journalwatch.ClassifyReadWith(ctx, out, err, d.journalAnyRead)
}

// noteJournalRead feeds one classified journal read into the shared
// journalwatch.ClassifyAndTrack wrapper under OwnerControllerHygiene.
func (d *Deps) noteJournalRead(ctx context.Context, out string, err error) {
	const owner = journalwatch.OwnerControllerHygiene
	name := StateJournalUnreadable
	journalwatch.ClassifyAndTrack(ctx, journalwatch.BlindnessConfig{
		Tracker: &d.JournalReads,
		Store:   d.State,
		Owner:   owner,
		Latch:   name,
		DisambiguateEmpty: func(ctx context.Context) (bool, string) {
			return journalwatch.ClassifyReadWith(ctx, "", nil, d.journalAnyRead)
		},
		OnExit: func() { d.State.ClearSuspect(name) },
		OnBlind: func(enter, latched bool, detail string, fails int) {
			if enter || latched {
				d.State.EnterFrom(name, owner, detail)
				if enter {
					d.Cycles.WithLabelValues(CheckJournal, "journal_unreadable").Inc()
				}
			}
			if latched {
				d.State.SuspectLog(name, fmt.Sprintf(
					"suspect: journal-unreadable %s — %d consecutive journal "+
						"reads produced nothing while journal storage exists; "+
						"every journal-grep check is blind",
					detail, fails), d.Cfg.SuspectLogCadence)
			}
		},
	}, out, err)
}
