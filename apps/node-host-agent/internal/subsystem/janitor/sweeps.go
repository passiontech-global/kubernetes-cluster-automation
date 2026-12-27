// sweeps.go — the three cleanup bodies the janitor's Sweep runs in
// order: A (stale state-latch reaper), B (ghost systemd units +
// orphan `ip monitor` reaper) and the /proc + legacy-name inventory
// they share.
package janitor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
)

// The registry of currently-producible state-<name> latch names
// (exact names + the parameterized families whose suffix is minted
// per target at write time) lives in internal/latchdefs —
// latchdefs.LatchDefs / latchdefs.KnownLatchName, cross-checked
// against every latch-write site. The janitor only consumes it: a
// reaped latch is classified rule=max-age for a registered name and
// rule=unknown for anything else.

// legacyUnitNames indexes watchdogconf.LegacyUnits for isLegacyUnit —
// the same single list hostconfig's unit-file prune consumes
// (hostconfig owns the FILES; the janitor owns the systemd RUNTIME
// records). It used to be a hand-copied mirror of hostconfig's
// private list; the mirror risk (one side edited, the other not —
// leaving either live files or un-reset ghosts) is why the list now
// lives once, in platform/watchdogconf.
var legacyUnitNames = func() map[string]bool {
	m := make(map[string]bool, len(watchdogconf.LegacyUnits))
	for _, u := range watchdogconf.LegacyUnits {
		m[u] = true
	}
	return m
}()

// legacyUnitPrefixes — legacy families listed by pattern: instantiated
// templates and the retired ansible-era node-config-agent units.
var legacyUnitPrefixes = []string{
	"node-watchdog-failed@", // instantiated template units
	"node-config-agent.",    // node-config-agent.service/.timer/...
}

// isLegacyUnit reports whether a unit name belongs to the retired
// watchdog/node-config-agent stack — the only names the janitor is
// allowed to reset-failed or stop.
func isLegacyUnit(unit string) bool {
	if legacyUnitNames[unit] {
		return true
	}
	for _, p := range legacyUnitPrefixes {
		if strings.HasPrefix(unit, p) {
			return true
		}
	}
	return false
}

// legacyProcMarkers — cmdline substrings identifying a process as a
// leftover of the retired shell stack (the route guard's monitor loop
// and the watchdog scripts it pruned).
var legacyProcMarkers = []string{
	"route-guard",
	"node-watchdog",
}

// --- A: stale state-latch reaper ---

// sweepLatches removes state-* files past LatchMaxAge — known latch
// names (owner gone/renamed) and unknown registry names alike (the
// age floor keeps a live foreign-schema writer's latch from
// flapping; see the package doc). last-* budgets, marker files and
// everything without the state- prefix are never touched.
func (j *Janitor) sweepLatches() {
	if bootID := j.proc.BootID(); bootID != "" {
		if res := j.state.ReconcileBoot(bootID); res.Rebooted {
			j.actions.WithLabelValues(checkLatchReaper, "reap").Add(float64(len(res.ClearedLatches)))
		}
	}
	entries, err := os.ReadDir(j.cfg.WatchdogStateDir)
	if err != nil {
		j.cycles.WithLabelValues(checkLatchReaper, "abort").Inc()
		j.state.AppendLog(fmt.Sprintf(
			"janitor: state dir %s unreadable: %v — latch sweep skipped",
			j.cfg.WatchdogStateDir, err))
		return
	}
	now := j.cfg.Clock.Now()
	for _, e := range entries {
		key, ok := strings.CutPrefix(e.Name(), latchdefs.LatchFilePrefix)
		if !ok {
			continue
		}
		if e.IsDir() {
			j.state.AppendLog(fmt.Sprintf(
				"suspect: state dir entry %s is a directory — skipped", e.Name()))
			continue
		}
		// age starts at -1 for "Info() failed": unknown-age entries
		// are skipped (fail closed — no reaping on a guess), so by
		// the reap below age is always a real duration.
		age := time.Duration(-1)
		if fi, err := e.Info(); err == nil {
			age = now.Sub(fi.ModTime())
		}
		var rule string
		switch {
		case age < 0 || age <= j.cfg.LatchMaxAge:
			continue
		case !latchdefs.KnownLatchName(key):
			rule = "unknown"
		default:
			rule = "max-age"
		}
		cutoff := now.Add(-j.cfg.LatchMaxAge)
		// ReapStaleLatchIfOlder re-Lstats under hoststate's shared mutex
		// and removes the file AND RAM owner holds atomically — preventing
		// a concurrent Enter/EnterFrom refresh between Info() and reap
		// from losing the active latch or wiping shared.owners.
		if !j.state.ReapStaleLatchIfOlder(key, cutoff) {
			if fi, err := os.Lstat(j.state.Path(key)); err == nil && fi.ModTime().Before(cutoff) {
				j.state.AppendLog(fmt.Sprintf(
					"suspect: rm stale latch %s failed", e.Name()))
			}
			continue
		}
		j.state.AppendLog(fmt.Sprintf(
			"ACTION: reaped stale latch %s (age=%.1fh, rule=%s)",
			e.Name(), age.Hours(), rule))
		j.actions.WithLabelValues(checkLatchReaper, "reap").Inc()
	}
	j.cycles.WithLabelValues(checkLatchReaper, "ok").Inc()
}

// --- B: ghost systemd units + orphan `ip monitor` ---

// sweepLegacyUnits lists ONE systemd unit inventory through
// systemd.Client.ListUnits (D-Bus ListUnits when the private bus is
// reachable, systemctl list-units otherwise) and heals the retired-
// unit records systemd keeps after their files are gone:
// Active=failed → reset-failed; LoadState=not-found but still
// active/activating → stop (retired code still running) +
// reset-failed. Only names on the legacy list are touched. The stop
// goes through Client.Stop — same blocking job-wait contract the
// forked `systemctl stop` had, without the fork.
func (j *Janitor) sweepLegacyUnits(ctx context.Context) {
	if j.cfg.Systemd == nil {
		j.cycles.WithLabelValues(checkLegacyUnits, "gated").Inc()
		return
	}
	units, err := j.cfg.Systemd.ListUnits(ctx)
	if err != nil {
		j.cycles.WithLabelValues(checkLegacyUnits, "abort").Inc()
		j.state.AppendLog(fmt.Sprintf(
			"janitor: systemd list-units failed: %v", err))
		return
	}
	for _, u := range units {
		unit, load, active := u.Name, u.LoadState, u.ActiveState
		if !isLegacyUnit(unit) {
			continue
		}
		switch {
		case active == "failed":
			j.resetFailedUnit(ctx, unit, load, active)
		case load == "not-found" && (active == "active" || active == "activating"):
			// Ghost still running retired code — stop it, then
			// clear any residual failure state.
			if serr := j.cfg.Systemd.Stop(ctx, unit); serr != nil {
				j.state.AppendLog(fmt.Sprintf(
					"suspect: stop ghost unit %s failed: %v",
					unit, serr))
				continue
			}
			j.state.AppendLog(fmt.Sprintf(
				"ACTION: stopped ghost unit %s (load=%s active=%s)",
				unit, load, active))
			j.actions.WithLabelValues(checkLegacyUnits, "stop").Inc()
			j.resetFailedUnit(ctx, unit, load, active)
		}
	}
	j.cycles.WithLabelValues(checkLegacyUnits, "ok").Inc()
}

func (j *Janitor) resetFailedUnit(ctx context.Context, unit, load, active string) {
	if err := j.cfg.Systemd.ResetFailed(ctx, unit); err != nil {
		j.state.AppendLog(fmt.Sprintf(
			"suspect: reset-failed %s failed: %v",
			unit, err))
		return
	}
	j.state.AppendLog(fmt.Sprintf(
		"ACTION: reset-failed ghost unit %s (load=%s active=%s)",
		unit, load, active))
	j.actions.WithLabelValues(checkLegacyUnits, "reset_failed").Inc()
}

// sweepIPMonitors kills stray `ip [-flags] monitor` processes left by
// the retired nebula-route-guard.service. The live route guard is
// in-agent (netlink socket, no forked monitor), so a standalone
// monitor is orphaned or foreign — killed only when ppid==1
// (reparented orphan) or the parent is itself a retired-script
// process; anything else is logged `suspect:` and skipped.
func (j *Janitor) sweepIPMonitors() {
	pids, err := j.proc.PIDs()
	if err != nil {
		j.state.AppendLog(fmt.Sprintf(
			"janitor: proc root %s unreadable: %v — ip monitor sweep skipped",
			j.cfg.ProcRoot, err))
		j.cycles.WithLabelValues(checkIPMonitor, "abort").Inc()
		return
	}
	for _, pid := range pids {
		// Comm pre-filter + single /proc/<pid>/stat read: only `ip`
		// (or a busybox-ip applet) procs can be monitors — every
		// other pid skips the cmdline read. An unreadable stat falls
		// through to the ppid-unreadable suspect branch.
		st, hasStat := j.proc.Stat(pid)
		if hasStat && st.HasComm &&
			st.Comm != "ip" && st.Comm != "busybox" {
			continue
		}
		argv := j.proc.CmdlineIfUnblocked(pid, st, hasStat)
		if !isIPMonitorArgv(argv) {
			continue
		}
		cmdline := strings.Join(argv, " ")
		if !hasStat || len(st.Fields) < 2 {
			j.state.AppendLog(fmt.Sprintf(
				"suspect: ip monitor pid=%d (%s) — ppid unreadable, skipping",
				pid, cmdline))
			continue
		}
		ppid, err := strconv.Atoi(st.Fields[1])
		if err != nil || ppid < 0 {
			j.state.AppendLog(fmt.Sprintf(
				"suspect: ip monitor pid=%d (%s) — ppid unreadable, skipping",
				pid, cmdline))
			continue
		}
		comm, startTime := statIdentity(st, hasStat)
		if comm == "" || startTime == "" {
			j.state.AppendLog(fmt.Sprintf(
				"suspect: ip monitor pid=%d (%s) — stat identity incomplete, skipping",
				pid, cmdline))
			continue
		}
		if ppid == 1 {
			if skip, why := j.ipMonitorCgroupProtected(pid); skip {
				j.state.AppendLog(fmt.Sprintf(
					"suspect: ip monitor pid=%d (%s) — %s, skipping",
					pid, cmdline, why))
				continue
			}
			j.killIPMonitor(pid, cmdline, "reparented to init", comm, startTime)
			continue
		}
		pst, hasPStat := j.proc.Stat(ppid)
		pcomm, pstart := statIdentity(pst, hasPStat)
		parent := strings.Join(j.proc.CmdlineIfUnblocked(ppid, pst, hasPStat), " ")
		switch {
		case parent == "":
			// Parent exited mid-scan — the kernel reparents the
			// monitor to init; the NEXT sweep reaps it as ppid==1.
			j.state.AppendLog(fmt.Sprintf(
				"suspect: ip monitor pid=%d ppid=%d vanished mid-scan — skipping",
				pid, ppid))
		case strings.Contains(parent, "node-host-agent"):
			// Should be impossible (the guard is in-process) — if a
			// future agent ever forks a monitor, this stays hands-off.
			j.state.AppendLog(fmt.Sprintf(
				"suspect: ip monitor pid=%d parented by agent pid=%d — skipping",
				pid, ppid))
		case isLegacyProcCmdline(parent):
			if skip, why := j.ipMonitorCgroupProtected(pid); skip {
				j.state.AppendLog(fmt.Sprintf(
					"suspect: ip monitor pid=%d (%s) — %s, skipping",
					pid, cmdline, why))
				continue
			}
			if skip, why := j.ipMonitorCgroupProtected(ppid); skip {
				j.state.AppendLog(fmt.Sprintf(
					"suspect: legacy parent pid=%d (%s) — %s, skipping",
					ppid, parent, why))
				continue
			}
			if !hasPStat || pcomm == "" || pstart == "" {
				j.state.AppendLog(fmt.Sprintf(
					"suspect: legacy parent pid=%d missing stat identity — skipping",
					ppid))
				continue
			}
			// Retired script still looping (e.g. the unit was torn
			// down but the shell survived): kill the loop first so
			// the monitor can't be respawned, then the monitor.
			if err := j.proc.KillPIDVerified(j.cfg.killFn, ppid, syscall.SIGKILL, pcomm, pstart); err != nil {
				j.state.AppendLog(fmt.Sprintf(
					"suspect: kill legacy script pid=%d failed: %v", ppid, err))
			} else {
				j.state.AppendLog(fmt.Sprintf(
					"ACTION: kill legacy script pid=%d (%s)", ppid, parent))
				j.actions.WithLabelValues(checkIPMonitor, "kill").Inc()
			}
			j.killIPMonitor(pid, cmdline,
				fmt.Sprintf("legacy parent pid=%d", ppid), comm, startTime)
		default:
			j.state.AppendLog(fmt.Sprintf(
				"suspect: ip monitor pid=%d has non-legacy parent pid=%d (%s) — skipping",
				pid, ppid, parent))
		}
	}
	j.cycles.WithLabelValues(checkIPMonitor, "ok").Inc()
}

func (j *Janitor) ipMonitorCgroupProtected(pid int) (bool, string) {
	raw, err := os.ReadFile(j.proc.File(pid, "cgroup"))
	if err != nil {
		if os.IsNotExist(err) {
			return false, ""
		}
		return true, fmt.Sprintf("cgroup unreadable (%v)", err)
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		idx := strings.LastIndexByte(line, ':')
		path := line
		if idx >= 0 {
			path = line[idx+1:]
		}
		for seg := range strings.SplitSeq(path, "/") {
			if seg == "" {
				continue
			}
			if strings.Contains(seg, "kubepods") {
				return true, "belongs to pod cgroup"
			}
			if strings.HasSuffix(seg, ".service") && !isLegacyUnit(seg) {
				return true, "managed by active systemd unit " + seg
			}
			if strings.HasSuffix(seg, ".scope") && !isLegacyUnit(seg) {
				return true, "belongs to systemd scope " + seg
			}
		}
	}
	return false, ""
}

func (j *Janitor) killIPMonitor(pid int, cmdline, why, comm, startTime string) {
	if err := j.proc.KillPIDVerified(j.cfg.killFn, pid, syscall.SIGKILL, comm, startTime); err != nil {
		j.state.AppendLog(fmt.Sprintf(
			"suspect: kill orphan ip monitor pid=%d failed: %v", pid, err))
		return
	}
	j.state.AppendLog(fmt.Sprintf(
		"ACTION: killed orphan ip monitor pid=%d (%s) cmdline=%q",
		pid, why, cmdline))
	j.actions.WithLabelValues(checkIPMonitor, "kill").Inc()
}

// isIPMonitorArgv matches a standalone iproute2 or BusyBox ip monitor:
// `<...>/ip [-flags...] monitor [objects...]` or
// `<...>/busybox ip [-flags...] monitor [objects...]`.
// Requiring the FIRST non-flag argument to be exactly "monitor" keeps
// `ip netns monitor`, `ip link show` etc. out — only the long-running
// event watcher matches.
func isIPMonitorArgv(argv []string) bool {
	if len(argv) < 2 {
		return false
	}
	var args []string
	switch filepath.Base(argv[0]) {
	case "ip":
		args = argv[1:]
	case "busybox":
		if len(argv) < 3 || argv[1] != "ip" {
			return false
		}
		args = argv[2:]
	default:
		return false
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return i+1 < len(args) && args[i+1] == "monitor"
		}
		if strings.HasPrefix(a, "-") {
			if isIPValueFlag(a) {
				i++ // skip the flag's value token (e.g. `ip -n monitor link`)
			}
			continue // -ts/-t/-s/-4/-o/-d flags precede the subcommand
		}
		return a == "monitor"
	}
	return false
}

// isIPValueFlag reports whether an ip(8) global option consumes the next argv
// element as its value (and is not already using an inline `=` form).
func isIPValueFlag(flag string) bool {
	switch flag {
	case "-f", "--family", "-family",
		"-n", "--netns", "-netns",
		"-b", "--batch", "-batch",
		"-rc", "--rcvbuf", "-rcvbuf",
		"-l", "--loops", "-loops":
		return true
	default:
		return false
	}
}

// isLegacyProcCmdline reports whether a parent cmdline belongs to the
// retired watchdog/route-guard shell stack.
func isLegacyProcCmdline(cmdline string) bool {
	for _, m := range legacyProcMarkers {
		if strings.Contains(cmdline, m) {
			return true
		}
	}
	return false
}

func statIdentity(st procfs.Stat, ok bool) (comm, startTime string) {
	if !ok {
		return "", ""
	}
	if st.HasComm {
		comm = st.Comm
	}
	if len(st.Fields) > 19 {
		startTime = st.Fields[19]
	}
	return comm, startTime
}
