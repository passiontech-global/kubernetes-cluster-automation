// group_journald.go — journald persistence converge for standalone
// hosts (no kubelet hostPath to flip Storage=auto): the drop-in, the
// machine-id journal dir and the orphaned-journal fold, plus the
// cheap integrity probe groupBase runs every cycle (split out of
// group_base.go — pure move, same package).
package hostconfig

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/journalwatch"
)

// ---------- journald persistence (standalone hosts) ----------
//
// DaemonSet nodes get persistent journals as a mount side-effect:
// the pod's /var/log/journal hostPath is DirectoryOrCreate, and a
// Storage=auto journald goes persistent once the dir exists at its
// start. The standalone deployments (interdc hubs, k0s controllers,
// infra VMs) had no equivalent converge: a journald that started
// before the dir existed — or whose journal files were
// deleted/vacuumed under it — writes nowhere and never recovers on
// its own (cicd controller 103.186.101.30, 2026-11:
// /var/log/journal/<machine-id> existed but EMPTY, journalctl
// answered "No journal files were found." and the journal-unreadable
// watchdog latch fired with nothing remediating it). groupBase runs
// this on every standalone host before the integrity probe so a
// restart the probe prescribes lands on Storage=persistent.

// journaldPersistence converges the generic persistent-storage
// drop-in on standalone hosts — a no-op on DaemonSet nodes, where
// the /var/log/journal hostPath mount already flips Storage=auto.
func (c *cyc) journaldPersistence() {
	if !c.r.cfg.Standalone {
		return
	}
	// Retention: journald's defaults (SystemMaxUse=10% of /var/log,
	// no MaxRetentionSec) let a busy controller's journal grow to its
	// cap and then evict the OLDEST entries by size — on this fleet the
	// controller keeps only ~10 days, and a k0s restart storm can drop
	// the window to hours. Postmortems here start with "why did
	// everything restart at 02:20 last Tuesday", which needs the
	// previous boot, not the current one. SystemMaxUse is a hard cap
	// (no disk risk: 2G on a 50-99G root) and MaxRetentionSec bounds
	// age so a quiet host still rolls over.
	//
	// Both knobs are vars so a small disk can tighten them without an
	// agent release; an unsafe value is refused (charset gate) and the
	// line dropped rather than rendered verbatim.
	var b strings.Builder
	b.WriteString(`# Managed by node-config-agent — persistent journald on standalone
# hosts (no kubelet hostPath to flip Storage=auto). A journald that
# started before /var/log/journal existed, or lost its files under it,
# writes nowhere until restarted (cicd controller incident 2026-11).
[Journal]
Storage=persistent
`)
	if v := defStr(c.v("journald_system_max_use"), "2G"); c.cfgScalar("journald_system_max_use", v) {
		b.WriteString("SystemMaxUse=" + v + "\n")
	}
	if v := defStr(c.v("journald_max_retention"), "30d"); c.cfgScalar("journald_max_retention", v) {
		b.WriteString("MaxRetentionSec=" + v + "\n")
	}
	c.journaldStorage("/etc/systemd/journald.conf.d/50-node-config-agent.conf",
		[]byte(b.String()))
}

// journaldStorage converges one journald.conf.d drop-in plus the
// machine-id journal dir, restarts systemd-journald when the drop-in
// changed or the dir was missing — journald only re-scans storage on
// start, so a dir created under a running journald stays invisible
// without the bounce — and folds orphaned *.journal files (stale
// machine-id dirs, e.g. cloned images) into the live dir. The restart
// is recorded on c.journaldRestarted so journaldIntegrity does not
// spend its restart budget on a second bounce in the same cycle.
func (c *cyc) journaldStorage(dropinPath string, dropin []byte) {
	r, ctx := c.r, c.ctx
	_ = r.ensureDir("/etc/systemd/journald.conf.d", 0o755)
	ch, _ := r.writeManaged(dropinPath, dropin, 0o644)
	created := c.ensureJournalDir()
	if ch || created {
		r.restartService(ctx, "systemd-journald.service")
		c.journaldRestarted = true
	}
	c.journaldOrphanFold()
}

// ensureJournalDir creates /var/log/journal/<machine-id> with the
// 02755 root:systemd-journal shape journald expects (the same
// ownership systemd's own creation uses). Returns true when the dir
// was missing before this cycle — the caller restarts journald so
// the fresh dir is actually seen. chmod/chgrp failures are
// best-effort warns: drifted perms weaken the setup but never block
// the converge.
func (c *cyc) ensureJournalDir() bool {
	r, ctx := c.r, c.ctx
	mid := r.machineID()
	if mid == "" {
		return false
	}
	dir := "/var/log/journal/" + mid
	created := !r.fileExists(dir)
	if err := os.MkdirAll(r.hp(dir), 0o755); err != nil {
		logger().Warn("journald: journal dir create failed — persistence may not take effect",
			"dir", dir, "error", err)
		return created
	}
	// os.ModeSetgid|0755, not 0o2755: os.Chmod maps the abstract
	// FileMode flags — the raw 0o2000 bit is silently dropped (the
	// api-lb block this replaces had that latent bug).
	if err := os.Chmod(r.hp(dir), os.ModeSetgid|0o755); err != nil {
		logger().Warn("journald: chmod journal dir failed", "dir", dir, "error", err)
	}
	if _, err := r.run(ctx, "chgrp", "systemd-journal", dir); err != nil {
		logger().Warn("journald: chgrp journal dir failed", "dir", dir, "error", err)
	}
	return created
}

var machineIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// journaldOrphanFold moves *.journal files stranded under stale
// machine-id dirs into the live one — Go-native rename without shell
// interpolation (incident 2026-10-09 cloned-image journals).
func (c *cyc) journaldOrphanFold() {
	r := c.r
	mid := r.machineID()
	if mid == "" {
		return
	}
	liveDir := r.hp("/var/log/journal/" + mid)
	matches, err := filepath.Glob(r.hp("/var/log/journal/*/*.journal"))
	if err != nil {
		return
	}
	for _, src := range matches {
		if filepath.Base(filepath.Dir(src)) == mid {
			continue
		}
		base := filepath.Base(src)
		dest := filepath.Join(liveDir, base)
		if _, err := os.Lstat(dest); err == nil {
			dest = filepath.Join(liveDir, "orphan-"+base)
		}
		if err := os.Rename(src, dest); err != nil {
			logger().Warn("journald: could not fold orphan journal",
				"src", src, "dest", dest, "error", err)
		}
	}
}

// machineID reads and validates the host machine-id (32 lowercase hex
// chars per systemd machine-id(5)) — the journal storage dir name.
func (r *Reconciler) machineID() string {
	if b, err := os.ReadFile(r.hp("/etc/machine-id")); err == nil {
		mid := strings.TrimSpace(string(b))
		if machineIDRe.MatchString(mid) {
			return mid
		}
	}
	return ""
}

// ---------- journald integrity probe (groupBase, every cycle) ----------

// journaldRotateCooldown caps how often journaldIntegrity may run
// rotate+vacuum (last-journald-rotate latch in the watchdog state
// dir — last-* names are janitor-safe); journaldRestartCooldown is
// the same budget for the silent-journald restart remedy
// (last-journald-restart).
const (
	journaldRotateCooldown      = time.Hour
	journaldRestartCooldown     = time.Hour
	journaldRotateConsecCounter = "consecutive-journald-rotate"
)

// journaldIntegrity is the cheap journald probe groupBase runs every
// cycle. The probe → classify → budget → rotate pipeline is the
// shared journalwatch.Integrity helper; this site wires the
// host-wide `-n 5` probe, its three corruption markers, the
// filesystem-based empty disambiguation, act-on-first-read and the
// last-journald-rotate 1h budget. Three verdicts:
//
//   - CORRUPT — `journalctl` prints corruption markers, or returns
//     nothing at all while journal files are on disk (post
//     hard-reboot truncation). Remedy: `journalctl --rotate
//     --vacuum-time=3d` so journald recovers (last-journald-rotate
//     cooldown).
//   - SILENT — journalctl reports "No journal files" or produces
//     literally nothing while a journal storage root exists: journald
//     is running but writing nowhere (started before /var/log/journal
//     appeared, or lost its files under it — the cicd controller
//     incident, an empty /var/log/journal/<machine-id> + "No journal
//     files were found."). Rotate cannot create files; the remedy is
//     `systemctl restart systemd-journald`, which journaldStorage
//     has already pointed at persistent storage this cycle
//     (last-journald-restart cooldown). This verdict stays bespoke at
//     the call site — the helper only owns the corrupt/rotate half.
//     The storage-root gate keeps journald-less minimal hosts out —
//     there silence is configuration, not a fault.
//
// A missing journalctl or a failed read without corruption markers is
// NEITHER — the tool may simply be absent (minimal image) and either
// remedy would fail anyway.
func (c *cyc) journaldIntegrity() {
	r, ctx := c.r, c.ctx
	ig := journalwatch.NewIntegrity(journalwatch.IntegrityConfig{
		// No -q: --quiet suppresses "No journal files were found." —
		// the incident signature the SILENT verdict needs (the notice
		// is a journald diagnostic on stderr, folded into out by the
		// Runner).
		Probe: func(_ context.Context) (string, error) {
			return r.run(ctx, "journalctl", "-n", "5", "--no-pager")
		},
		// The corruption markers journald prints for damaged storage —
		// a superset of the workerhygiene A5 probe's set (that one
		// matches only "corrupt"; each site keeps its own).
		// "corrupt" as a bare substring is unsafe on the UNFILTERED
		// probe too: any application line containing it (kubelet's
		// "HardwareCorrupted" condition names, tetragon's
		// "may corrupt user memory") arms the rotate+vacuum remedy,
		// and `--vacuum-time=3d` then deletes the history needed for
		// incident response. journald's own diagnostics are specific.
		Markers: []string{
			"file corruption detected",
			"invalid object",
			"failed to open journal",
		},
		// An empty read is classified against the FILESYSTEM, not a
		// second exec probe: *.journal files on disk → corruption
		// evidence (post-hard-reboot truncation), a storage root
		// without files → the SILENT verdict (the bespoke restart
		// below), no storage at all → journald legitimately absent
		// (configuration, not a fault).
		DisambiguateEmpty: func(_ context.Context) (journalwatch.EmptyClass, string) {
			switch {
			case c.journalFilesExist():
				return journalwatch.EmptyCorrupt, ""
			case c.journalStoragePresent():
				return journalwatch.EmptySilent, ""
			default:
				return journalwatch.EmptyQuiet, ""
			}
		},
		// No streak: the cheap probe acts on the FIRST confirmed read
		// — the cooldown budget is the only rate limiter (unlike the
		// unit-scoped A5 probe's ConsecNeeded streak).
		StreakNeeded: 1,
		VacuumAge:    "3d",
		// Persist the consecutive-remedy count across cycles via
		// r.state so Round 2+ escalates to DeepRemedy when corruption
		// survives the initial rotate+vacuum without ever turning healthy.
		InitialConsecutiveRemedies: r.state.Counter(journaldRotateConsecCounter),
		// runLong: vacuum of a multi-GB journal on a slow disk blows
		// past the interactive command budget.
		Remedy: func(rctx context.Context, args ...string) (string, error) {
			return r.runLong(rctx, "journalctl", args...)
		},
		DeepRemedy: func(rctx context.Context) (int, error) {
			if _, err := r.run(rctx, "journalctl", "--rotate"); err != nil {
				return 0, err
			}
			verifyOut, _ := r.runLong(rctx, "journalctl", "--verify")
			pruned, err := journalwatch.PruneCorruptJournalFiles(r.cfg.HostRoot, verifyOut)
			if pruned > 0 {
				_, _ = r.run(rctx, "journalctl", "--flush")
			}
			return pruned, err
		},
		// Spend on the attempt: a failing rotate retries next cycle no
		// more than once per cooldown window. The last-* name is
		// janitor-safe (only state-* latches are swept).
		SpendBudget: func() bool {
			if !r.state.RateOK("last-journald-rotate", journaldRotateCooldown) {
				return false
			}
			_ = r.ensureDir(watchdogStateDir, 0o755)
			r.state.RateSpend("last-journald-rotate")
			return true
		},
		Sink: journalwatch.IntegritySink{
			// Cooldown latch like nethealth's last-* budgets: a
			// persistently corrupt (or false-positive) probe would
			// otherwise re-run rotate+vacuum — and re-fail — every
			// cycle, pinning errs and hammering the journal on every
			// converge.
			BudgetSkipped: func() {
				logger().Warn("base: journald journal still corrupt — rotate+vacuum in cooldown, skipping",
					"cooldown", journaldRotateCooldown.String())
			},
			Action: func(v journalwatch.Verdict) {
				logger().Warn("base: journald journal corrupt/abnormally empty — rotating + vacuuming",
					"action", "journalctl --rotate --vacuum-time=3d",
					"probe_out", v.Out)
				r.actions.WithLabelValues("journalctl --rotate --vacuum-time=3d").Inc()
			},
			RemedyFailed: func(out string, err error) {
				c.err("base: journalctl rotate/vacuum failed",
					"out", out, "error", err)
			},
			DeepAction: func(v journalwatch.Verdict) {
				logger().Warn("base: journald journal still corrupt after rotate+vacuum — deep-pruning corrupt archived files",
					"action", "journald-deep-prune",
					"probe_out", v.Out)
			},
			DeepRemedyFailed: func(err error) {
				c.err("base: journald deep-prune failed", "error", err)
			},
			DeepRemedyDone: func(pruned int) {
				if pruned > 0 {
					logger().Warn("base: journald deep-prune removed corrupt archived files",
						"action", "journald-deep-prune",
						"pruned", pruned)
					r.actions.WithLabelValues("journald-deep-prune").Inc()
				} else {
					logger().Info("base: journald deep-prune found no corrupt archived files")
				}
			},
		},
	})
	v := ig.Classify(ctx)
	// FilesGone counts even on a non-zero exit — the "No journal
	// files" notice is positive evidence journald has no storage,
	// unlike a bare exec failure. The EmptySilent half keeps the
	// err==nil gate inside the helper: a failed exec with empty output
	// is the missing-binary case, not blindness.
	silent := !v.Corrupt && !v.Empty && c.journalStoragePresent() &&
		(journalwatch.FilesGone(v.Out) || v.Resolved == journalwatch.EmptySilent)
	if !silent {
		// CORRUPT — immediate (StreakNeeded 1) and budget-gated; a
		// healthy or inconclusive read falls through the helper
		// without action.
		switch ig.Act(ctx, v) {
		case journalwatch.OutcomeHealthy:
			r.state.ResetCounter(journaldRotateConsecCounter)
		case journalwatch.OutcomeRemediated:
			_ = r.ensureDir(watchdogStateDir, 0o755)
			_ = r.state.Incr(journaldRotateConsecCounter)
		}
		return
	}
	if c.journaldRestarted {
		// journaldStorage already bounced journald this cycle —
		// give it the rest of the converge to open files; if the
		// probe is still silent next cycle the remedy fires then
		// (still inside the restart cooldown budget).
		logger().Info("base: journald silent — already restarted by the persistence converge this cycle")
		return
	}
	if !r.state.RateOK("last-journald-restart", journaldRestartCooldown) {
		logger().Warn("base: journald still writing no journal files — restart in cooldown, skipping",
			"cooldown", journaldRestartCooldown.String())
		return
	}
	logger().Warn("base: journald writing no journal files though storage exists — restarting",
		"action", "systemctl restart systemd-journald.service",
		"probe_out", v.Out)
	// Spend on the attempt: a failing restart retries no more
	// than once per cooldown window.
	_ = r.ensureDir(watchdogStateDir, 0o755)
	r.state.RateSpend("last-journald-restart")
	r.restartService(ctx, "systemd-journald.service")
}

// journalFilesExist reports whether any *.journal file lives under a
// machine-id dir — the "journald has storage to corrupt" witness the
// empty-read classification globs (HostRoot view).
func (c *cyc) journalFilesExist() bool {
	for _, pat := range []string{
		"/var/log/journal/*/*.journal*",
		"/run/log/journal/*/*.journal*",
	} {
		if m, gerr := filepath.Glob(c.r.hp(pat)); gerr == nil && len(m) > 0 {
			return true
		}
	}
	return false
}

// journalStoragePresent mirrors journalwatch.Tracker.Present for the
// HostRoot view: true while /var/log/journal or /run/log/journal
// exists — the "journald should be writing" witness that gates the
// SILENT verdict.
func (c *cyc) journalStoragePresent() bool {
	for _, d := range []string{"/var/log/journal", "/run/log/journal"} {
		if fi, err := os.Stat(c.r.hp(d)); err == nil && fi.IsDir() {
			return true
		}
	}
	return false
}
