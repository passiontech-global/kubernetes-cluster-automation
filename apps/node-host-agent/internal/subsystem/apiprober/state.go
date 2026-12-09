package apiprober

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

// backendState tracks per-backend consecutive-cycle counters — the
// restored $STATE_DIR contract of the shell script (qfail-, frozen-,
// fail-, ok-, drained- files). RAM stays authoritative during a run;
// the apibe-<counter>-<name> files in the watchdog state dir are the
// restart witness — loaded once per backend on its first cycle under
// a live dir (st.loaded) and flushed at every cycle end, so an agent
// restart resumes wedge streaks and the drained marker instead of
// re-arming them from zero. The family is namespaced apibe- for
// ownership clarity in the shared dir and keyed by backend NAME —
// the p.states key — not the dashed-IP suffix the cross-process
// files use: VIPs and static-only backends have no meaningful probe
// addr for an IP key to name. It is internal-only: the janitor
// reaps only state-* files and nothing else reads these, so the
// cross-process contract stays state-apiserver-backend-stale-*/
// apibe-gap-*.
type backendState struct {
	mu            sync.Mutex
	qfail         int   // consecutive query failures (TCP alive)
	frozen        int   // consecutive identical rv_cache while rv_now grows
	fail          int   // consecutive gap > GapMin
	ok            int   // consecutive fully-fresh cycles
	prevCache     int64 // last observed rv_cache — the frozen baseline
	hasPrev       bool
	drained       bool // we issued disable (or are tracking it)
	dryRunDrained bool // RAM-only dry-run VIP state (never alters enabled gauge or apibe-drained-*)
	// loaded latches once the on-disk apibe-* files have been folded
	// in — the load runs at most once per backend per process
	// lifetime (first cycle with a live watchdog dir); RAM-only
	// entries (dir unset/missing then) stay false — nothing to load.
	loaded bool
	// probeErr is the edge-latch key ("<cache class>|<live class>")
	// of the probe-side failure last Warn'd — the PROBE-ERR line
	// logs once on state-change (entering probe_error, or the class
	// pair changing), and a recovery line logs once when the cycle
	// stops being all-probe-side. A multi-hour credential outage
	// logs a handful of lines, not one per cycle. Deliberately
	// RAM-only — it dedupes LOG lines, carries no verdict state, and
	// a restart re-logging one line is correct behavior.
	probeErr string
	// foreignHold edge-latches the external drain-owner set holding
	// primary MAINT so repeated 30s cycles log once per episode.
	foreignHold string

	// On-disk witness sync state populated by loadState and kept in
	// sync by saveState so healthy steady-state cycles skip redundant
	// os.Remove syscalls and unchanged WriteFileAtomicBytes writes.
	diskDir   string
	diskQfail diskFileState
	diskFroz  diskFileState
	diskFail  diskFileState
	diskOK    diskFileState
	diskPrev  diskFileState
	diskDrain diskFileState
}

type diskFileState struct {
	known      bool
	present    bool
	val        int64
	hasVal     bool
	verifiedAt time.Time
}

const gapDiskVerifyInterval = 5 * time.Minute

func (p *Prober) clockNow() time.Time {
	if p.cfg.Clock != nil {
		return p.cfg.Clock.Now()
	}
	return time.Now()
}

func (p *Prober) stateFor(name string) *backendState {
	st, ok := p.states[name]
	if !ok {
		st = &backendState{}
		p.states[name] = st
	}
	return st
}

// pruneStaleBackends drops in-memory probe state, the persisted
// apibe-* counter files (when dir != "") and every per-backend
// metric series for names no longer present in discovery — a
// backend retired from api-local-lb would otherwise pin its
// p.states entry, its on-disk wedge streaks and its label values
// on the registry forever. Only runs when discovery returned rows
// — never on discover failure or an empty backend list.
func (p *Prober) pruneStaleBackends(dir string, backends []backend) {
	live := make(map[string]bool, len(backends))
	for _, b := range backends {
		live[b.Name] = true
	}
	for name := range p.states {
		if live[name] {
			continue
		}
		delete(p.states, name)
		if dir != "" {
			// The RAM prune owns the disk prune — both key on the
			// same backend name, and a departed backend's streak
			// must not resume if its name is ever reused.
			p.removeStateFiles(dir, name)
		}
		p.rvGap.DeleteLabelValues(name)
		p.enabled.DeleteLabelValues(name)
		logger().Info("apiprober: backend left HAProxy discovery — pruned "+
			"probe state, state files and metric series",
			"backend", name)
		// probeFailures/actions carry a second label (phase|action)
		// — drop every series whose backend label matches.
		p.probeFailures.DeletePartialMatch(prometheus.Labels{"backend": name})
		p.actions.DeletePartialMatch(prometheus.Labels{"backend": name})
	}
	p.pruneRetiredDrainClaims(live)
}

func (p *Prober) pruneRetiredDrainClaims(live map[string]bool) {
	if !p.drainArbitrationEnabled() || p.drainLedger == nil {
		return
	}
	snap := p.drainLedger.Snapshot()
	for be, srvs := range snap {
		for srv, owners := range srvs {
			if live[srv] || !slices.Contains(owners, hoststate.HAProxyOwnerAPIProber) {
				continue
			}
			_ = p.drainLedger.WithTargetLock(be, srv, func() error {
				_, _, err := p.drainLedger.ExitFrom(be, srv, hoststate.HAProxyOwnerAPIProber)
				return err
			})
		}
	}
}

// --- watchdog state files (module 34 parity) ---
// The host node-watchdog stack reads these: 06-kubelet-watch-wedge
// gates k0sworker restarts on state-apiserver-backend-stale-<ip>, and
// lib.sh prom_emit turns apibe-gap-<ip> into
// node_watchdog_apiserver_backend_gap{backend="<ip-dashed>"}. The
// suffix is the backend IP with dots replaced by dashes
// (shell ${beh//./-}) — NOT the server name.

// watchdogDir returns the configured state dir when it exists on disk
// this cycle, else "". An empty/missing dir disables all file ops
// silently — test environments and non-watchdog nodes.
func (p *Prober) watchdogDir() string {
	d := p.cfg.WatchdogStateDir
	if d == "" {
		return ""
	}
	if fi, err := os.Stat(d); err != nil || !fi.IsDir() {
		return ""
	}
	return d
}

// dashedIP delegates to hoststate.DashedHost ("10.0.0.1:6443" → "10-0-0-1").
func dashedIP(addr string) string { return hoststate.DashedHost(addr) }

// writeGapFile records the last measured rv gap for prom_emit.
// Best-effort: a write failure is logged, never fatal. The
// gapDisk cache records the last confirmed on-disk gap value so steady
// cycles avoid redundant ReadFile/WriteFile syscalls per backend every 30s.
func (p *Prober) writeGapFile(dir string, b backend, gap int64) {
	f := filepath.Join(dir, "apibe-gap-"+dashedIP(b.Addr))
	now := p.clockNow()
	p.gapDiskMu.Lock()
	defer p.gapDiskMu.Unlock()
	if p.gapDisk == nil {
		p.gapDisk = map[string]diskFileState{}
	}
	if df, ok := p.gapDisk[f]; ok {
		if df.known && df.present && df.hasVal && df.val == gap {
			age := now.Sub(df.verifiedAt)
			if !df.verifiedAt.IsZero() && age >= 0 && age < gapDiskVerifyInterval {
				return
			}
			if _, err := os.Stat(f); err == nil {
				df.verifiedAt = now
				p.gapDisk[f] = df
				return
			}
			delete(p.gapDisk, f)
		}
	} else {
		if _, df := readStateFile(f); df.hasVal && df.val == gap {
			df.verifiedAt = now
			p.gapDisk[f] = df
			return
		}
	}
	content := strconv.FormatInt(gap, 10) + "\n"
	// NoSync: the gap file is rewritten every cycle and re-read by
	// prom_emit — durability buys nothing a crash couldn't recover
	// next cycle, while the fsync pair fired every 30s per backend.
	if err := fsx.WriteFileAtomicNoSync(f, content); err != nil {
		delete(p.gapDisk, f)
		logger().Warn("watchdog gap file write failed",
			"file", f, "backend", b.Name, "error", err,
		)
		return
	}
	p.gapDisk[f] = diskFileState{known: true, present: true, val: gap, hasVal: true, verifiedAt: now}
}

// staleLatched reports whether b's stale latch file exists — a
// stat-only probe the healthy path uses to know whether the ok
// streak still has a latch to recover from (vs the tmp+rename+fsync
// a counter-file rewrite costs every cycle it keeps counting).
func (p *Prober) staleLatched(dir string, b backend) bool {
	_, err := os.Stat(filepath.Join(dir, latchdefs.LatchFilePrefix+
		latchdefs.LatchAPIServerBackendStalePrefix+dashedIP(b.Addr)))
	return err == nil
}

// latchStale creates state-apiserver-backend-stale-<ip> — state_enter
// semantics: create only if absent, content = current epoch. An
// existing latch gets its mtime refreshed (BUG-H6) — the janitor
// reaps state-* files older than 24h and a backend wedged for days
// must not lose its latch mid-episode (the prober has no clock seam;
// the same time.Now the epoch content carries keys the touch).
func (p *Prober) latchStale(dir string, b backend) {
	f := filepath.Join(dir, latchdefs.LatchFilePrefix+
		latchdefs.LatchAPIServerBackendStalePrefix+dashedIP(b.Addr))
	if fi, err := os.Stat(f); err == nil {
		now := p.cfg.Clock.Now()
		// Touch only once the mtime ages past LatchTouchMinInterval —
		// the janitor reaps at 24h; per-cycle utimensat was needless.
		if cerr := fsx.TouchIfDue(f, fi, now,
			latchdefs.LatchTouchMinInterval); cerr != nil {
			logger().Debug("watchdog stale latch touch failed",
				"file", f, "backend", b.Name, "error", cerr)
		}
		return
	}
	if err := fsx.WriteFileAtomicBytes(f,
		[]byte(strconv.FormatInt(p.cfg.Clock.Now().Unix(), 10)+"\n")); err != nil {
		logger().Warn("watchdog stale latch write failed",
			"file", f, "backend", b.Name, "error", err,
		)
	}
}

// clearStale removes the stale latch — state_exit semantics, called
// only on a fully-fresh cycle (hysteresis: inconclusive cycles keep
// whatever exists). not-exist is ignored.
func (p *Prober) clearStale(dir string, b backend) {
	f := filepath.Join(dir, latchdefs.LatchFilePrefix+
		latchdefs.LatchAPIServerBackendStalePrefix+dashedIP(b.Addr))
	if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
		logger().Warn("watchdog stale latch remove failed",
			"file", f, "backend", b.Name, "error", err,
		)
	}
}

// pruneWatchdogFiles deletes apibe-gap-* and state-apiserver-backend-
// stale-* files whose dashed-IP is no longer among the discovered
// direct backends — a backend retired from api-local-lb would
// otherwise leave its latch/gap file latched forever (false NPD/prom
// signal, the shell's prune block parity). Only runs when discovery
// returned rows — never on discover failure or an empty backend list.
func (p *Prober) pruneWatchdogFiles(dir string, backends []backend) {
	keep := make(map[string]bool, len(backends))
	for _, b := range backends {
		if !b.vip() {
			keep[dashedIP(b.Addr)] = true
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		logger().Warn("watchdog state dir scan failed — stale files not pruned",
			"dir", dir, "error", err)
		return
	}
	for _, e := range entries {
		name := e.Name()
		var suffix string
		switch {
		case strings.HasPrefix(name, "apibe-gap-"):
			suffix = strings.TrimPrefix(name, "apibe-gap-")
		case strings.HasPrefix(name, latchdefs.LatchFilePrefix+
			latchdefs.LatchAPIServerBackendStalePrefix):
			suffix = strings.TrimPrefix(name, latchdefs.LatchFilePrefix+
				latchdefs.LatchAPIServerBackendStalePrefix)
		default:
			continue
		}
		if !keep[suffix] {
			gapPath := filepath.Join(dir, name)
			if err := os.Remove(gapPath); err != nil {
				logger().Warn("watchdog stale file prune failed",
					"file", name, "dir", dir, "error", err,
				)
			} else if strings.HasPrefix(name, "apibe-gap-") {
				p.gapDiskMu.Lock()
				delete(p.gapDisk, gapPath)
				p.gapDiskMu.Unlock()
			}
		}
	}
}

// --- per-backend counter persistence (the restart witness) ---
// backendState's $STATE_DIR parity: the shell kept qfail-/frozen-/
// fail-/ok-/drained- files per backend under $STATE_DIR so a script
// re-run resumed the streak it died on; the agent mirrors the same
// family to apibe-<counter>-<name> files so an AGENT restart does
// the same — without it a restart re-armed every wedge streak from
// zero and forgot which backends it had drained (HAProxy's MAINT is
// the only surviving memory, and maint() cannot tell our drain from
// a deliberate manual one).
//
// Keying is by backend NAME — the p.states key — not the dashed-IP
// suffix the cross-process files use: VIPs (api_*_lb) and
// static-only backends have no meaningful probe Addr to dash, and
// the name is the identity every verdict path already uses. The
// family is internal-only — no other process reads it (the janitor
// reaps only state-*), and the cross-process contract is unchanged:
// state-apiserver-backend-stale-<ip> + apibe-gap-<ip>.

// apibeStatePrefixes is the persisted family per backend — suffix =
// stateFileKey(name). drained is a marker (presence = drained),
// prevcache an int64 baseline, the rest int counters.
var apibeStatePrefixes = []string{
	"apibe-qfail-", "apibe-frozen-", "apibe-fail-", "apibe-ok-",
	"apibe-drained-", "apibe-prevcache-",
}

// stateFileKey sanitizes a backend name for an apibe-* filename —
// any char outside [A-Za-z0-9._-] maps to '-'. Discovered svnames
// and API_BACKENDS names are already filename-safe; the map is the
// belt for a conf-carried name that is not.
func stateFileKey(name string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case 'a' <= r && r <= 'z', 'A' <= r && r <= 'Z',
			'0' <= r && r <= '9', r == '.', r == '_', r == '-':
			return r
		}
		return '-'
	}, name)
}

// loadState folds the persisted apibe-* files into st — the restart
// half of the witness. Runs at most once per backend per process
// (the caller gates on st.loaded): RAM is authoritative for the
// rest of the run. Absent/garbage reads collapse to zero — the
// hoststate rate_ok "garbage → 0" parity — so a hand-edited or torn
// file loses a streak rather than inventing one.
func (p *Prober) loadState(dir, name string, st *backendState) {
	if st.loaded || dir == "" {
		return
	}
	key := stateFileKey(name)
	st.diskDir = dir
	var v int64
	v, st.diskQfail = readStateFile(filepath.Join(dir, "apibe-qfail-"+key))
	st.qfail = int(v)
	v, st.diskFroz = readStateFile(filepath.Join(dir, "apibe-frozen-"+key))
	st.frozen = int(v)
	v, st.diskFail = readStateFile(filepath.Join(dir, "apibe-fail-"+key))
	st.fail = int(v)
	v, st.diskOK = readStateFile(filepath.Join(dir, "apibe-ok-"+key))
	st.ok = int(v)
	pv, pstate := readStateFile(filepath.Join(dir, "apibe-prevcache-"+key))
	st.diskPrev = pstate
	if pstate.hasVal {
		// Without the persisted baseline the first post-restart
		// cycle runs hasPrev=false — the frozen else-branch would
		// zero a streak that was mid-accumulation on disk.
		st.prevCache, st.hasPrev = pv, true
	}
	// The drained marker is presence-only — content (the epoch the
	// drain latched) is informational.
	if _, err := os.Stat(filepath.Join(dir, "apibe-drained-"+key)); err == nil {
		st.drained = true
		st.diskDrain = diskFileState{known: true, present: true}
	} else if errors.Is(err, os.ErrNotExist) {
		st.diskDrain = diskFileState{known: true, present: false}
	} else {
		st.diskDrain = diskFileState{known: true, present: true}
	}
	st.loaded = true
}

// saveState mirrors one backend's counters to its apibe-* files.
// Zero counters DELETE the file rather than writing "0" — absent
// reads as zero on load, so a healthy run leaves no litter. The
// drained marker mirrors st.drained (create-if-absent keeps the
// epoch the drain first latched — state_enter parity); prevcache
// exists only while hasPrev holds. Best-effort like writeGapFile —
// a failure is Warn'd, never fatal.
func (p *Prober) saveState(dir, name string, st *backendState) {
	if st.diskDir != dir {
		st.diskDir = dir
		st.diskQfail = diskFileState{}
		st.diskFroz = diskFileState{}
		st.diskFail = diskFileState{}
		st.diskOK = diskFileState{}
		st.diskPrev = diskFileState{}
		st.diskDrain = diskFileState{}
	}
	key := stateFileKey(name)
	// Cap persisted counter streaks at their effective decision thresholds
	// so saturated wedged/recovering counters stay idempotent on disk without
	// rewriting+fsyncing incremented numbers every 30s forever.
	qfailDisk := st.qfail
	if capFail := max(p.eff.failCycles, 1); qfailDisk > capFail {
		qfailDisk = capFail
	}
	frozDisk := st.frozen
	if capFroz := max(p.eff.frozen, 1); frozDisk > capFroz {
		frozDisk = capFroz
	}
	failDisk := st.fail
	if capFail := max(p.eff.failCycles, 1); failDisk > capFail {
		failDisk = capFail
	}
	okDisk := st.ok
	if capRec := max(p.eff.recoverC, 1); okDisk > capRec {
		okDisk = capRec
	}
	p.syncStateInt(filepath.Join(dir, "apibe-qfail-"+key), st.qfail > 0, int64(qfailDisk), &st.diskQfail)
	p.syncStateInt(filepath.Join(dir, "apibe-frozen-"+key), st.frozen > 0, int64(frozDisk), &st.diskFroz)
	p.syncStateInt(filepath.Join(dir, "apibe-fail-"+key), st.fail > 0, int64(failDisk), &st.diskFail)
	p.syncStateInt(filepath.Join(dir, "apibe-ok-"+key), st.ok > 0, int64(okDisk), &st.diskOK)
	prev := filepath.Join(dir, "apibe-prevcache-"+key)
	// The baseline only earns a restart witness while a verdict is
	// in flight — it exists to resume a frozen/gap/fail streak or a
	// drain recovery. A fully-healthy backend's rv_cache advances
	// every cycle, so persisting it was a tmp+rename+fsync every
	// 30s for nothing (the "healthy run leaves no litter" rule).
	wantPrev := st.hasPrev && (st.qfail > 0 || st.frozen > 0 || st.fail > 0 ||
		st.ok > 0 || st.drained)
	p.syncStateInt(prev, wantPrev, st.prevCache, &st.diskPrev)
	drained := filepath.Join(dir, "apibe-drained-"+key)
	if st.drained {
		if !st.diskDrain.known || !st.diskDrain.present {
			if _, err := os.Stat(drained); err == nil {
				st.diskDrain = diskFileState{known: true, present: true}
			} else if p.writeStateFile(drained, strconv.FormatInt(p.cfg.Clock.Now().Unix(), 10)) {
				st.diskDrain = diskFileState{known: true, present: true}
			} else {
				st.diskDrain = diskFileState{known: true, present: false}
			}
		}
	} else {
		if !st.diskDrain.known || st.diskDrain.present {
			if p.removeStateFile(drained) {
				st.diskDrain = diskFileState{known: true, present: false}
			} else {
				st.diskDrain = diskFileState{known: true, present: true}
			}
		}
	}
}

// flushStates mirrors every in-memory backend state to its apibe-*
// files — deferred at cycle end so the mid-loop ctx.Err() early
// return and a shutdown still persist the partial round's counters.
func (p *Prober) flushStates(dir string) {
	for name, st := range p.states {
		p.saveState(dir, name, st)
	}
}

// removeStateFiles deletes a departed backend's whole apibe-*
// family — called by pruneStaleBackends, which owns both halves of
// the per-backend state under the same name key.
func (p *Prober) removeStateFiles(dir, name string) {
	key := stateFileKey(name)
	for _, prefix := range apibeStatePrefixes {
		p.removeStateFile(filepath.Join(dir, prefix+key))
	}
}

// readStateFile reads an int64 state file and records whether a file
// exists on disk (including "0\n" or unparseable garbage so saveState
// cleans up pre-existing litter on cycle 1).
func readStateFile(path string) (int64, diskFileState) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, diskFileState{known: true, present: false}
		}
		return 0, diskFileState{known: true, present: true}
	}
	v, perr := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if perr != nil {
		return 0, diskFileState{known: true, present: true}
	}
	return v, diskFileState{known: true, present: true, val: v, hasVal: true}
}

func (p *Prober) syncStateInt(path string, wantPresent bool, val int64, df *diskFileState) {
	if !wantPresent {
		if df.known && !df.present {
			return
		}
		if p.removeStateFile(path) {
			*df = diskFileState{known: true, present: false}
		} else {
			*df = diskFileState{known: true, present: true}
		}
		return
	}
	if df.known && df.present && df.hasVal && df.val == val {
		return
	}
	if p.writeStateFile(path, strconv.FormatInt(val, 10)) {
		*df = diskFileState{known: true, present: true, val: val, hasVal: true}
	} else {
		*df = diskFileState{known: true, present: df.present}
	}
}

// writeStateFile mirrors one apibe-* file through the atomic
// tmp+rename contract — best-effort: a failed write only costs a
// restart some streak context.
func (p *Prober) writeStateFile(path, content string) bool {
	if err := fsx.WriteFileAtomicBytes(path,
		[]byte(content+"\n")); err != nil {
		logger().Warn("apiprober state file write failed",
			"file", path, "error", err,
		)
		return false
	}
	return true
}

// removeStateFile deletes one apibe-* file — not-exist is fine.
func (p *Prober) removeStateFile(path string) bool {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		logger().Warn("apiprober state file remove failed",
			"file", path, "error", err,
		)
		return false
	}
	return true
}
