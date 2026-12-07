// kubelet.go — the kubelet-health check family: shared probe/restart
// helpers plus the kubelet-stall (05) and kubelet-watch-wedge (06)
// checks. The T15 feeder/remediate lives in kubelet_feeder.go and
// the A4 syncloop/containerd-socket probes in kubelet_syncloop.go.
package kubelet

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hoststate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

// Kubelet-domain defaults — the 05/06 shell parity knobs plus the
// shared probe-series constants the other probe helpers reuse.
const (
	journalHitsThresh = 60 // shell JOURNAL_HITS_THRESHOLD
	PoddirThreshold   = 5  // shell PODDIR_THRESHOLD
	// k0sWorkerSettle mirrors the plan's k0sworker_settled >=180s gate:
	// a k0sworker restarted moments ago gets a settle window before
	// ANY new restart is spent on it — kubelet needs the window to
	// re-list pods / rebuild its watch stream.
	k0sWorkerSettle = 180 * time.Second
)

var (
	// Journal signatures (05/06) — grep -cE parity: count MATCHING
	// LINES, not occurrences.
	stallJournalRe = regexp.MustCompile(`node "[^"]+" not found|not registered yet`)
	watchJournalRe = regexp.MustCompile(`not registered|no relationship found between node`)
)

// countMatchingLines is grep -cE parity: lines matching re.
// strings.Cut iterates in place — no giant []string allocation on
// a multi-MiB journal snapshot.
func countMatchingLines(re *regexp.Regexp, s string) int {
	n := 0
	for rest := s; rest != ""; {
		line, after, _ := strings.Cut(rest, "\n")
		rest = after
		if re.MatchString(line) {
			n++
		}
	}
	return n
}

// dashedHost delegates to hoststate.DashedHost (state-apiserver-backend-stale-<dashed> keying).
func dashedHost(addr string) string { return hoststate.DashedHost(addr) }

// kubelet10250Alive runs the kubelet :10250 /healthz liveness series
// — the shell's `curl -ks` retry loop. ANY HTTP response proves the
// listener is alive; only a transport error/timeout counts as down.
// A 401/403 is kubelet answering an auth denial, NOT a dead listener
// — probing anonymously read that as "down" → kubelet-10250-down →
// k0sworker restarts spent on a healthy kubelet (same bug class the
// syncloop probe fixed by authenticating + treating unauth answers
// as non-verdicts). The SA bearer from KubeletTokenPath rides along
// so clusters requiring auth return the real healthz verdict; a
// missing token just falls back to anonymous, whose 401 still counts
// as alive.
func kubelet10250Alive(d *wdeps.Deps, ctx context.Context) bool {
	return d.ProbeHTTPStatusSeries(ctx, d.Cfg.Kubelet.HealthzURL,
		kubeletBearer(d), wdeps.ProbeAttempts, wdeps.ProbeTimeout,
		d.Cfg.ProbeGap, func(int) (bool, error) { return true, nil }) == nil
}

// podDirCountChecked counts kubelet pod dirs — the shell's
// `find $KUBELET_PODS_DIR -mindepth 1 -maxdepth 1 -type d | wc -l`.
// ok=false means the dir is unreadable (treated like missing);
// nonENOENT=true distinguishes permission/IO errors from an absent dir.
func podDirCountChecked(d *wdeps.Deps) (n int, ok, nonENOENT bool) {
	entries, err := os.ReadDir(d.Cfg.PodsDir)
	if err != nil {
		return 0, false, !os.IsNotExist(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			n++
		}
	}
	return n, true, false
}

// taskRecordCountChecked counts containerd task records — `ctr tasks ls |
// wc -l` parity for the phantom-pods signal: every task dir under the
// runtime + sandbox roots is a record, RUNNING or STOPPED alike.
// nonENOENT=true reports non-ENOENT read errors on either root so a
// permission/IO error cannot masquerade as tasks=0.
func taskRecordCountChecked(d *wdeps.Deps) (int, bool) {
	n := 0
	nonENOENT := false
	for _, root := range []string{d.Cfg.CtrTaskRoot, d.Cfg.SandboxCtlRoot} {
		entries, err := os.ReadDir(root)
		if err != nil {
			if !os.IsNotExist(err) {
				nonENOENT = true
			}
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				n++
			}
		}
	}
	return n, nonENOENT
}

// k0sWorkerSettled gates k0sworker restarts: the unit must have been
// continuously active for >=180s — restarting a kubelet that is still
// re-listing its pods turns a settle blip into a restart loop.
// nil Systemd (unwired/tests) can't answer → settled.
func k0sWorkerSettled(d *wdeps.Deps, ctx context.Context) bool {
	if d.Cfg.Systemd == nil {
		return true
	}
	age, err := d.Cfg.Systemd.ActiveAge(ctx, "k0sworker.service")
	return err == nil && age >= k0sWorkerSettle
}

// restartK0sWorker wraps Systemd.Restart — a nil client can't act
// (unwired agent) and reports so the action is logged not counted.
// The L1↔L3 stamp rides BEFORE the restart: LocalRemediationInProgress
// tells the cluster side to yield remote remediation while L1
// self-heals (best-effort, nil-Coord no-op). The maintenance HOLD
// itself is the callers' job — it must be checked before the
// last-restart budget is spent, never here after the spend.
// restartK0sWorkerWithForensics captures pre-restart diagnostics (containerd
// SIGUSR1 dump + bounded dmesg tail), stamps local remediation, and restarts
// k0sworker.service.
func restartK0sWorkerWithForensics(d *wdeps.Deps, ctx context.Context, check, detail string) error {
	if d.Cfg.Systemd == nil {
		return errors.New("no systemd client wired")
	}
	captureAndEscalatePreRestart(ctx, d, check, detail)
	d.StampLocalRemediation(ctx)
	return d.Cfg.Systemd.Restart(ctx, "k0sworker.service")
}

// --- Check: kubelet-stall (05-kubelet-stall.sh) ---

// StallCheck detects a zombie kubelet: informer-zombie journal
// spam, phantom pods (pod dirs but zero task records), or a dead
// :10250 listener. 2 consecutive cycles → latch kubelet-runtime-stall
// + restart k0sworker through the shared last-restart budget, gated
// on overload / API reachability / settle. Fails is the consecutive
// suspect-cycle streak (ex-Deps.StallFails) — tests poke it
// directly through the named Hygiene field.
type StallCheck struct {
	d     *wdeps.Deps
	Fails int
}

// Name returns the check label / WD_SIG key.
func (c *StallCheck) Name() string { return wdeps.CheckStall }

// k0sworkerJournal returns the cycle-shared k0sworker journal snapshot
// when present, falling back to the direct JournalFn seam for
// hand-built CycleEnvs where JournalOnce is nil.
func k0sworkerJournal(ctx context.Context, d *wdeps.Deps, e *wdeps.CycleEnv) string {
	if e != nil && e.JournalOnce != nil {
		return e.JournalOnce()
	}
	if d.Cfg.Seams.Host.JournalFn != nil {
		out, _ := d.Cfg.Seams.Host.JournalFn(ctx)
		return out
	}
	return ""
}

// Run executes one kubelet-stall round.
func (c *StallCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckStall) {
		return
	}
	if ctx.Err() != nil {
		c.d.CycleResult(wdeps.CheckStall, "abort")
		return
	}
	reason := ""
	if hits := countMatchingLines(stallJournalRe, k0sworkerJournal(ctx, c.d, e)); hits > journalHitsThresh {
		reason = fmt.Sprintf(latchdefs.ReasonInformerZombie+" hits=%d/10min", hits)
	}
	if reason == "" && ctx.Err() != nil {
		c.d.CycleResult(wdeps.CheckStall, "abort")
		return
	}
	podsDirErr := false
	if reason == "" {
		poddirs, ok, pdErr := podDirCountChecked(c.d)
		podsDirErr = pdErr
		if ok && poddirs >= PoddirThreshold {
			if _, err := os.ReadDir(c.d.Cfg.CtrTaskRoot); err != nil {
				if os.IsNotExist(err) {
					reason = fmt.Sprintf(latchdefs.ReasonPhantomPods+" poddirs=%d ctr=unreachable", poddirs)
				} else {
					podsDirErr = true
				}
			} else if nTasks, tErr := taskRecordCountChecked(c.d); !tErr && nTasks == 0 {
				reason = fmt.Sprintf(latchdefs.ReasonPhantomPods+" poddirs=%d tasks=0", poddirs)
			} else if tErr {
				podsDirErr = true
			}
		}
	}
	if reason == "" {
		// kubelet-10250-down: the listener may take 30-60s after a
		// k0sworker restart — all 3 probes must fail (curl -ks parity:
		// ANY HTTP response, even 401/403, means the listener is
		// alive).
		if !kubelet10250Alive(c.d, ctx) {
			if ctx.Err() != nil {
				c.d.CycleResult(wdeps.CheckStall, "abort")
				return
			}
			reason = "kubelet-10250-down"
		}
	}
	if reason == "" {
		if podsDirErr {
			c.d.CycleResult(wdeps.CheckStall, "abort")
			return
		}
		c.Fails = 0
		c.d.State.Exit(latchdefs.LatchKubeletRuntimeStall, nil)
		c.d.CycleResult(wdeps.CheckStall, "ok")
		return
	}
	if ctx.Err() != nil {
		c.d.CycleResult(wdeps.CheckStall, "abort")
		return
	}
	if c.d.StreakPending(&c.Fails, "suspect: "+reason) {
		c.d.CycleResult(wdeps.CheckStall, "ok")
		return
	}
	overloaded := c.d.State.Exists(latchdefs.LatchNodeOverloaded)
	if strings.HasPrefix(reason, latchdefs.ReasonPhantomPods) || strings.HasPrefix(reason, "kubelet-10250-down") {
		if !overloaded {
			c.d.State.Enter(latchdefs.LatchKubeletRuntimeStall, reason)
		} else if !c.d.State.Exists(latchdefs.LatchKubeletRuntimeStall) {
			// Wedge under CPU starvation is a symptom, not a dead
			// node — latching would kick NHC→SNR and dump 100% of
			// load onto the survivors (amplifier). Log-only.
			c.d.State.AppendLog("runtime-stall-suppressed-overloaded - " + reason)
		}
	} else {
		c.d.State.Exit(latchdefs.LatchKubeletRuntimeStall, nil)
	}
	if restartK0sWorkerGated(c.d, ctx, k0sWorkerRestartGate{
		env:          e,
		check:        wdeps.CheckStall,
		suspectTag:   reason,
		overloadTag:  reason,
		checkAPI:     true,
		apiOK:        e.APIOK,
		overloaded:   overloaded,
		actionDetail: fmt.Sprintf("%s (persisted %dx)", reason, c.Fails),
	}) {
		c.Fails = 0
	}
	c.d.CycleResult(wdeps.CheckStall, "ok")
}

type k0sWorkerRestartGate struct {
	env          *wdeps.CycleEnv
	check        string
	suspectTag   string
	overloadTag  string
	actionDetail string
	budget       string
	cooldown     time.Duration
	checkAPI     bool
	apiOK        bool
	overloaded   bool
}

// restartK0sWorkerGated enforces the shared overload / API / settle /
// maintenance-hold / rate-budget gate ladder before restarting
// k0sworker. Returns true when the restart attempt was triggered (so
// callers reset their streak counter).
func restartK0sWorkerGated(d *wdeps.Deps, ctx context.Context, g k0sWorkerRestartGate) bool {
	budget := g.budget
	if budget == "" {
		budget = "last-restart"
	}
	cooldown := g.cooldown
	if cooldown <= 0 {
		cooldown = d.Cfg.MinRestartInterval
	}
	switch {
	case g.overloaded:
		d.State.AppendLog(fmt.Sprintf(
			"suspect: %s - node overloaded, skip restart k0sworker", g.overloadTag))
		return false
	case g.checkAPI && !g.apiOK:
		d.State.AppendLog(fmt.Sprintf(
			"suspect: %s - API unreachable (isolated?), skip restart k0sworker", g.suspectTag))
		return false
	case !k0sWorkerSettled(d, ctx):
		d.State.AppendLog(fmt.Sprintf(
			"suspect: %s - k0sworker not settled (<180s), skip restart", g.suspectTag))
		return false
	case d.CycleHoldEmergencyHeal(ctx, g.env):
		d.State.AppendLog(fmt.Sprintf(
			"suspect: %s - emergency k0sworker restart held by maintenance window, skip", g.suspectTag))
		return false
	case !d.State.RateTrySpend(budget, cooldown):
		d.State.AppendLog(fmt.Sprintf(
			"suspect: %s - in restart cooldown (<%dm), skip", g.suspectTag, int(cooldown.Minutes())))
		return false
	default:
		d.State.AppendLog(latchdefs.ActionK0sworkerRestart + " - " + g.actionDetail)
		if err := restartK0sWorkerWithForensics(d, ctx, g.check, g.actionDetail); err != nil {
			d.State.AppendLog(fmt.Sprintf("k0sworker restart failed: %v", err))
		} else {
			d.Actions.WithLabelValues(g.check, "restart").Inc()
		}
		return true
	}
}

// --- Check: kubelet-watch-wedge (06-kubelet-watch-wedge.sh) ---

// WatchWedgeCheck detects a wedged kubelet pod-watch stream: pods
// assigned to this node (not Terminating, not terminal, older than
// KubeletWatchMinAge) whose kubelet pod dir was never created.
// Journal spam is early-warning only. 2 consecutive cycles → latch
// kubelet-watch-wedge + restart k0sworker — unless EVERY apiserver
// backend is stale (upstream wedge: the missing pods are a phantom of
// stale LIST data, restarting kubelet is useless churn). fails is the
// consecutive unseen-pods streak (ex-Hygiene.watchFails).
type WatchWedgeCheck struct {
	d     *wdeps.Deps
	Fails int
}

// Name returns the check label / WD_SIG key.
func (c *WatchWedgeCheck) Name() string { return wdeps.CheckWatch }

// Run executes one watch-wedge round.
func (c *WatchWedgeCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckWatch) {
		return
	}
	if spam := countMatchingLines(watchJournalRe, k0sworkerJournal(ctx, c.d, e)); spam > journalHitsThresh {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: kubelet-watch-wedge early-warn spam=%d/10min (not-registered/no-relationship)", spam))
	}
	if !e.APIOK {
		// Inconclusive — keep counters/latch exactly like the shell
		// (a flapping API must not clear wedge evidence). Only log
		// when there is something worth keeping.
		if c.d.State.Exists(latchdefs.LatchKubeletWatchWedge) || c.Fails > 0 {
			c.d.State.AppendLog("suspect: kubelet-watch-wedge pods query fail — inconclusive, keeping state")
		}
		c.d.CycleResult(wdeps.CheckWatch, "abort")
		return
	}
	// Stat the pods ROOT once before the per-pod sweep: with the dir
	// itself unreadable/vanished every per-pod stat fails and ALL
	// assigned pods count "missing" → false wedge latch + a k0sworker
	// restart spent on a filesystem blip. The IsDir half matters just
	// as much as the error half: a regular FILE at the path stats
	// cleanly but every per-pod join then fails ENOTDIR — the same
	// false wedge via a different syscall. Inconclusive — keep
	// counters/latch exactly like the !apiOK path.
	st, err := os.Stat(c.d.Cfg.PodsDir)
	if err != nil || !st.IsDir() {
		c.d.State.AppendLog(fmt.Sprintf(
			"suspect: kubelet pods dir %s unstatable or not a directory (isdir=%v, err=%v) — watch-wedge inconclusive, keeping state",
			c.d.Cfg.PodsDir, err == nil && st.IsDir(), err))
		c.d.CycleResult(wdeps.CheckWatch, "abort")
		return
	}
	now := c.d.Cfg.Seams.Host.Clock.Now()
	missing := 0
	for i := range e.Pods {
		p := &e.Pods[i]
		if p.DeletionTimestamp != nil ||
			p.Status.Phase == corev1.PodSucceeded ||
			p.Status.Phase == corev1.PodFailed {
			continue
		}
		ct := p.CreationTimestamp.Time
		if ct.IsZero() || now.Sub(ct) < c.d.Cfg.Kubelet.WatchMinAge {
			continue
		}
		st, err := os.Stat(filepath.Join(c.d.Cfg.PodsDir, string(p.UID)))
		if err != nil {
			if os.IsNotExist(err) {
				missing++
				continue
			}
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: kubelet pod dir %s/%s unstatable: %v — watch-wedge inconclusive, keeping state",
				c.d.Cfg.PodsDir, p.UID, err))
			c.d.CycleResult(wdeps.CheckWatch, "abort")
			return
		}
		if !st.IsDir() {
			missing++
		}
	}
	if missing == 0 {
		c.Fails = 0
		c.d.State.Exit(latchdefs.LatchKubeletWatchWedge, nil)
		c.d.CycleResult(wdeps.CheckWatch, "ok")
		return
	}
	if c.d.StreakPending(&c.Fails, fmt.Sprintf(
		"suspect: kubelet-watch-wedge %d pod(s) assigned but no pod dir on node",
		missing)) {
		c.d.CycleResult(wdeps.CheckWatch, "ok")
		return
	}
	c.d.State.Enter(latchdefs.LatchKubeletWatchWedge, fmt.Sprintf("unseen-pods=%d", missing))
	// Upstream gate: EVERY apiserver backend stale → the unseen pods
	// are stale-LIST fallout, not a kubelet wedge (sig14 latches the
	// state-apiserver-backend-stale-<ip> files).
	if len(c.d.Cfg.APIBackends) > 0 {
		nstale := 0
		for _, be := range c.d.Cfg.APIBackends {
			if c.d.State.Exists(latchdefs.LatchAPIServerBackendStalePrefix + dashedHost(be)) {
				nstale++
			}
		}
		if nstale == len(c.d.Cfg.APIBackends) {
			c.d.State.AppendLog(fmt.Sprintf(
				"suspect: kubelet-watch-wedge unseen=%d but %d/%d api backend stale — upstream wedge, skip restart k0sworker",
				missing, nstale, len(c.d.Cfg.APIBackends)))
			c.d.CycleResult(wdeps.CheckWatch, "ok")
			return
		}
	}
	tag := fmt.Sprintf("kubelet-watch-wedge unseen=%d", missing)
	if restartK0sWorkerGated(c.d, ctx, k0sWorkerRestartGate{
		env:          e,
		check:        wdeps.CheckWatch,
		suspectTag:   tag,
		overloadTag:  tag,
		overloaded:   c.d.State.Exists(latchdefs.LatchNodeOverloaded),
		actionDetail: fmt.Sprintf("kubelet-watch-wedge unseen-pods=%d (persisted %dx)", missing, c.Fails),
	}) {
		c.Fails = 0
	}
	c.d.CycleResult(wdeps.CheckWatch, "ok")
}
