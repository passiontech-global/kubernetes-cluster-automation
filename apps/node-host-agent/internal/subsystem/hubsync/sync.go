// sync.go — syncTarget, decomposed into explicit plan + execute stages
// (planTargetSync -> prepareHost -> syncArtifacts -> pruneRemoteMirrors
// -> reconcileService) — the hub_converge play order.
package hubsync

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostexec"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const staleRestartCooldown = 30 * time.Minute

// BatchProber is an optional fast path implemented by sshConn: one SSH
// session batches all mirror `ls -1pA` listings, orphan-tmp `find`
// scans, and the active service's running binary/start-time probe into
// a single round-trip so steady-state syncTarget keeps its <=4 session
// budget while catching partial-upgrade stale processes.
type BatchProber interface {
	ProbeHost(ctx context.Context, lsDirs, orphanDirs []string, svc, remoteBin, unitPath string) (ls, orphans map[string][]string, stale bool, err error)
}

type mirrorPlan struct {
	dirMirror
	names  []string
	rpaths []string
	err    error
}

type targetSyncPlan struct {
	prof       roleProfile
	svc        string
	varsNames  []string
	varsPaths  []string
	varsErr    error
	mPlans     []mirrorPlan
	orphanDirs []string
	allPaths   []string
}

type syncArtifactsResult struct {
	remoteUnitSum string
	binaryUpdated bool
}

// planTargetSync builds the pure local sync plan for t without touching
// the remote host: role profile, local mirror inventories, deduplicated
// orphan-sweep directories, and the batched remote sha256sum path list.
func planTargetSync(cfg Config, t Target, token []byte, useProber bool) targetSyncPlan {
	prof := roleProfileFor(cfg, t)
	varsNames, varsPaths, varsErr := readLocalMirror(cfg.VarsDir, cfg.RemoteVarsDir, nil)
	mPlans := make([]mirrorPlan, len(prof.mirrors))
	for i, m := range prof.mirrors {
		names, rpaths, merr := readLocalMirror(m.local, m.remote, m.keep)
		mPlans[i] = mirrorPlan{dirMirror: m, names: names, rpaths: rpaths, err: merr}
	}

	dirs := []string{path.Dir(cfg.RemoteBinary), path.Dir(cfg.UnitPath)}
	if prof.guard {
		dirs = append(dirs, cfg.GuardDir)
	}
	if useProber {
		dirs = append(dirs, cfg.RemoteVarsDir)
		for _, mp := range mPlans {
			dirs = append(dirs, mp.remote)
		}
	}
	orphanDirs := make([]string, 0, len(dirs))
	seen := map[string]bool{}
	for _, dir := range dirs {
		if dir == "" || dir == "." || seen[dir] {
			continue
		}
		seen[dir] = true
		orphanDirs = append(orphanDirs, dir)
	}

	allPaths := make([]string, 0, 2+len(varsPaths)+2)
	allPaths = append(allPaths, cfg.RemoteBinary, cfg.UnitPath)
	if varsErr == nil {
		allPaths = append(allPaths, varsPaths...)
	}
	for _, mp := range mPlans {
		if mp.err == nil {
			allPaths = append(allPaths, mp.rpaths...)
		}
	}
	if prof.guard && len(token) > 0 {
		allPaths = append(allPaths, path.Join(cfg.GuardDir, "token"), path.Join(cfg.GuardDir, "ca.crt"))
	}

	return targetSyncPlan{
		prof:       prof,
		svc:        unitName(cfg.UnitPath),
		varsNames:  varsNames,
		varsPaths:  varsPaths,
		varsErr:    varsErr,
		mPlans:     mPlans,
		orphanDirs: orphanDirs,
		allPaths:   allPaths,
	}
}

// syncTarget converges one host over SSH: binary, vars (+ nebula
// certs on interdc nodes), api-lb credentials, then the systemd unit
// and its enable/restart action. localSum is the caller's hash of
// LocalBinary — computed once per Cycle rather than per target; ""
// re-hashes here (tests, one-off callers).
func (s *Syncer) syncTarget(ctx context.Context, t Target, token, ca []byte, localSum string) error {
	cfg := s.cfg
	tctx, cancel := context.WithTimeout(ctx, cfg.TargetTimeout)
	defer cancel()

	conn, err := s.dialer.Dial(tctx, t)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	bp, useProber := conn.(BatchProber)
	plan := planTargetSync(cfg, t, token, useProber)

	if err := prepareHost(tctx, conn, cfg, t, plan.prof); err != nil {
		return err
	}
	art, err := s.syncArtifacts(tctx, conn, t, plan, token, ca, localSum, useProber)
	if err != nil {
		return err
	}
	staleRunning, staleChecked, err := s.pruneRemoteMirrors(tctx, conn, bp, plan)
	if err != nil {
		return err
	}
	return s.reconcileService(tctx, conn, t, plan.svc, art.remoteUnitSum, art.binaryUpdated, staleRunning, staleChecked)
}

// syncArtifacts probes remote SHA-256 digests in one session and uploads
// any drifted binary, vars/role mirrors, and api-lb guard credentials.
func (s *Syncer) syncArtifacts(ctx context.Context, conn Conn, t Target, plan targetSyncPlan, token, ca []byte, localSum string, useProber bool) (syncArtifactsResult, error) {
	cfg := s.cfg
	if !useProber {
		// Conn-only fallback: sweep non-mirror orphans before step a.
		for _, dir := range plan.orphanDirs {
			_ = s.sweepTmpOrphans(ctx, conn, dir)
		}
	}

	// Read-only probe session 1: unify remote SHA-256 checks across
	// binary, unit, vars mirror, role mirrors, and api-lb guard files
	// into a single batched sha256sum session.
	remoteSums, err := remoteSHA256All(ctx, conn, plan.allPaths)
	if err != nil {
		return syncArtifactsResult{}, err
	}
	res := syncArtifactsResult{remoteUnitSum: remoteSums[cfg.UnitPath]}
	if localSum == "" {
		localSum, err = s.localBinarySum(cfg.LocalBinary)
		if err != nil {
			return syncArtifactsResult{}, err
		}
	}
	if remoteSums[cfg.RemoteBinary] != localSum {
		f, err := os.Open(cfg.LocalBinary)
		if err != nil {
			return syncArtifactsResult{}, err
		}
		err = putAtomic(ctx, conn, cfg.RemoteBinary, f, "0755")
		// The streamed binary's pages were only needed for the put —
		// same every-cycle charge problem as sha256File below.
		hostexec.DropPageCache(f)
		_ = f.Close()
		if err != nil {
			return syncArtifactsResult{}, err
		}
		res.binaryUpdated = true
		cfg.Log.Info("hubsync: binary updated",
			"target", t.Name, "path", cfg.RemoteBinary)
	}

	// b. config dirs — per-file sha256 gating, atomic writes; the
	// role's extra mirrors (interdc certs) follow the shared vars
	// mirror, in profile order.
	if plan.varsErr != nil {
		return syncArtifactsResult{}, plan.varsErr
	}
	if err := syncMirrorFiles(ctx, conn, cfg.VarsDir, cfg.RemoteVarsDir, "0644", plan.varsNames, remoteSums); err != nil {
		return syncArtifactsResult{}, err
	}
	if !useProber {
		if err := s.pruneRemoteDir(ctx, conn, cfg.RemoteVarsDir, plan.varsNames); err != nil {
			return syncArtifactsResult{}, err
		}
	}
	for _, mp := range plan.mPlans {
		if mp.err != nil {
			return syncArtifactsResult{}, mp.err
		}
		if err := syncMirrorFiles(ctx, conn, mp.local, mp.remote, mp.mode, mp.names, remoteSums); err != nil {
			return syncArtifactsResult{}, err
		}
		if !useProber {
			if err := s.pruneRemoteDir(ctx, conn, mp.remote, mp.names); err != nil {
				return syncArtifactsResult{}, err
			}
		}
	}

	// c. api-lb guard credentials.
	if plan.prof.guard && len(token) > 0 {
		if err := putIfChangedWithSum(ctx, conn, path.Join(cfg.GuardDir, "token"), token, "0600", remoteSums[path.Join(cfg.GuardDir, "token")]); err != nil {
			return syncArtifactsResult{}, err
		}
		if err := putIfChangedWithSum(ctx, conn, path.Join(cfg.GuardDir, "ca.crt"), ca, "0600", remoteSums[path.Join(cfg.GuardDir, "ca.crt")]); err != nil {
			return syncArtifactsResult{}, err
		}
	}
	return res, nil
}

// pruneRemoteMirrors runs the batched BatchProber fast path (mirror ls,
// orphan-tmp find, and service staleness probe in one session) and
// removes stale mirror files and aged orphan staging files. When bp is
// nil, per-dir pruning already ran inside syncArtifacts.
func (s *Syncer) pruneRemoteMirrors(ctx context.Context, conn Conn, bp BatchProber, plan targetSyncPlan) (staleRunning, staleChecked bool, err error) {
	if bp == nil {
		return false, false, nil
	}
	cfg := s.cfg
	if len(plan.varsNames) == 0 {
		return false, false, fmt.Errorf("prune %s: refusing to empty remote dir — local kept-set empty",
			cfg.RemoteVarsDir)
	}
	lsDirs := make([]string, 0, 1+len(plan.mPlans))
	lsDirs = append(lsDirs, cfg.RemoteVarsDir)
	for _, mp := range plan.mPlans {
		if len(mp.names) == 0 {
			return false, false, fmt.Errorf("prune %s: refusing to empty remote dir — local kept-set empty",
				mp.remote)
		}
		lsDirs = append(lsDirs, mp.remote)
	}
	lsMap, orphanMap, staleRunning, err := bp.ProbeHost(ctx, lsDirs, plan.orphanDirs, plan.svc, cfg.RemoteBinary, cfg.UnitPath)
	if err != nil {
		return false, false, err
	}
	if err := s.removeStaleEntries(ctx, conn, cfg.RemoteVarsDir, plan.varsNames, lsMap[cfg.RemoteVarsDir]); err != nil {
		return false, false, err
	}
	for _, mp := range plan.mPlans {
		if err := s.removeStaleEntries(ctx, conn, mp.remote, mp.names, lsMap[mp.remote]); err != nil {
			return false, false, err
		}
	}
	for _, dir := range plan.orphanDirs {
		s.removeOrphanEntries(ctx, conn, dir, orphanMap[dir])
	}
	return staleRunning, true, nil
}

// reconcileService writes the systemd unit on drift, runs daemon-reload,
// checks for a stale running process when not already probed, and applies
// enable+restart or enable --now.
func (s *Syncer) reconcileService(ctx context.Context, conn Conn, t Target, svc, remoteUnitSum string, binaryUpdated, staleRunning, staleChecked bool) error {
	cfg := s.cfg
	unit, err := systemdUnit(t, cfg.RemoteBinary, cfg.RemoteVarsDir, cfg.RemoteCertsDir)
	if err != nil {
		return err
	}
	freshUnit := remoteUnitSum == ""
	unitSum := sha256.Sum256([]byte(unit))
	unitChanged := remoteUnitSum != hex.EncodeToString(unitSum[:])
	if unitChanged {
		if err := putAtomic(ctx, conn, cfg.UnitPath,
			bytes.NewReader([]byte(unit)), "0644"); err != nil {
			return err
		}
		cfg.Log.Info("hubsync: systemd unit updated",
			"target", t.Name, "path", cfg.UnitPath)
		if _, err := conn.Run(ctx, "systemctl daemon-reload"); err != nil {
			return err
		}
	}
	if !binaryUpdated && !unitChanged && !staleChecked {
		staleRunning, err = isRunningProcessStale(ctx, conn, svc, cfg.RemoteBinary, cfg.UnitPath)
		if err != nil {
			return err
		}
	}
	realUpdate := binaryUpdated || (unitChanged && !freshUnit)
	doRestart := realUpdate
	if !doRestart && staleRunning {
		if s.staleRestartCooling(t.Name) {
			cfg.Log.Warn("hubsync: skipping stale-process restart — target in cooldown",
				"target", t.Name, "unit", svc)
		} else {
			doRestart = true
		}
	}
	if doRestart {
		if _, err := conn.Run(ctx, "systemctl enable "+fsx.ShellQuote(svc)); err != nil {
			return err
		}
		if _, err := conn.Run(ctx, "systemctl restart "+fsx.ShellQuote(svc)); err != nil {
			return err
		}
		if staleRunning && !realUpdate {
			s.stampStaleRestart(t.Name)
		} else {
			s.clearStaleRestart(t.Name)
		}
		cfg.Log.Info("hubsync: service restarted after update",
			"target", t.Name, "unit", svc, "stale_running", staleRunning)
		return nil
	}
	if _, err := conn.Run(ctx, "systemctl enable --now "+fsx.ShellQuote(svc)); err != nil {
		return err
	}
	return nil
}

func (s *Syncer) staleRestartCooling(target string) bool {
	now := s.cfg.Clock.Now()
	s.staleMu.Lock()
	defer s.staleMu.Unlock()
	last, ok := s.staleRestartAt[target]
	if !ok {
		return false
	}
	age := now.Sub(last)
	if age < 0 {
		// Backward clock step — reset baseline instead of latching cooldown.
		s.staleRestartAt[target] = now
		return true
	}
	return age < staleRestartCooldown
}

func (s *Syncer) stampStaleRestart(target string) {
	now := s.cfg.Clock.Now()
	s.staleMu.Lock()
	defer s.staleMu.Unlock()
	if s.staleRestartAt == nil {
		s.staleRestartAt = map[string]time.Time{}
	}
	s.staleRestartAt[target] = now
}

func (s *Syncer) clearStaleRestart(target string) {
	s.staleMu.Lock()
	defer s.staleMu.Unlock()
	delete(s.staleRestartAt, target)
}

// staleProcessProbeScript builds a read-only shell snippet checking whether
// an active systemd service is still running an unlinked (" (deleted)")
// binary or started before the on-disk binary or unit file mtime.
func staleProcessProbeScript(svc, remoteBinary, unitPath string) string {
	qSvc := fsx.ShellQuote(svc)
	qBin := fsx.ShellQuote(remoteBinary)
	qUnit := fsx.ShellQuote(unitPath)
	return fmt.Sprintf(
		`state=$(systemctl show -p ActiveState --value %s 2>/dev/null || true); `+
			`pid=$(systemctl show -p MainPID --value %s 2>/dev/null || true); `+
			`exe=""; start_s=""; `+
			`if [ "$state" = "active" ] && [ -n "$pid" ] && [ "$pid" != "0" ]; then `+
			`exe=$(readlink "/proc/$pid/exe" 2>/dev/null || true); `+
			`ts=$(systemctl show -p ExecMainStartTimestamp --value %s 2>/dev/null || true); `+
			`if [ -n "$ts" ]; then start_s=$(date -d "$ts" +%%s 2>/dev/null || true); fi; `+
			`fi; `+
			`now_s=$(date +%%s 2>/dev/null || true); `+
			`bin_mtime=$(stat -c %%Y %s 2>/dev/null || true); `+
			`unit_mtime=$(stat -c %%Y %s 2>/dev/null || true); `+
			`printf 'state=%%s\npid=%%s\nexe=%%s\nstart=%%s\nnow=%%s\nbin_mtime=%%s\nunit_mtime=%%s\n' "$state" "$pid" "$exe" "$start_s" "$now_s" "$bin_mtime" "$unit_mtime"`,
		qSvc, qSvc, qSvc, qBin, qUnit)
}

func parseStaleProcessProbe(out string) bool {
	var state, exe string
	var startS, nowS, binMtime, unitMtime int64
	for line := range strings.SplitSeq(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "state":
			state = v
		case "exe":
			exe = v
		case "start":
			startS, _ = strconv.ParseInt(v, 10, 64)
		case "now":
			nowS, _ = strconv.ParseInt(v, 10, 64)
		case "bin_mtime":
			binMtime, _ = strconv.ParseInt(v, 10, 64)
		case "unit_mtime":
			unitMtime, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	if state != "" && state != "active" {
		return false
	}
	if strings.HasSuffix(exe, " (deleted)") {
		return true
	}
	// Ignore future mtimes (> remote now) caused by clock skew / NTP step-back.
	binNewer := startS > 0 && binMtime > startS && (nowS <= 0 || binMtime <= nowS)
	unitNewer := startS > 0 && unitMtime > startS && (nowS <= 0 || unitMtime <= nowS)
	return binNewer || unitNewer
}

func isRunningProcessStale(ctx context.Context, conn Conn, svc, remoteBinary, unitPath string) (bool, error) {
	out, err := conn.Run(ctx, "sh -c "+fsx.ShellQuote(staleProcessProbeScript(svc, remoteBinary, unitPath)))
	if err != nil {
		return false, err
	}
	return parseStaleProcessProbe(out), nil
}
