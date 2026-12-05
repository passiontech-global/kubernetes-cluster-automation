// canary.go — P0-1 3-layer hubsync rollout safety:
//
//   - Layer 1 (Canary-1 Soak): converge 1 canary target first (explicit
//     hubsync_canary: true target if present, else deterministic first target)
//     whenever binary localSum or managed vars fingerprint drifted, then soak
//     and verify over a FRESH SSH dial (systemd active, /readyz HTTP 200, and
//     journal hostconfig errors=0 with no fatal error loop).
//   - Layer 2 (Persistent Rollout Circuit Breaker): on canary or fresh-SSH
//     failure, persist a sha256-keyed breaker annotation on the existing Lease
//     node-ops/node-host-agent-hubsync (zero new RBAC), emit
//     node_host_agent_hubsync_rollout_halted{sha256}=1, log critical alert,
//     and halt targets 2..N until a new localSum or explicit reset annotation.
package hubsync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	coordv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const (
	breakerAnnotationKey       = "hubsync.node-ops.io/rollout-breaker-sha256"
	breakerReasonAnnotationKey = "hubsync.node-ops.io/rollout-breaker-reason"
	breakerResetAnnotationKey  = "hubsync.node-ops.io/rollout-breaker-reset"
)

var errCanaryAborted = errors.New("canary verification aborted")

const readyzProbeScript = `code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:9117/readyz 2>/dev/null || true); printf '%s\n' "$code"`

func journalProbeScript(svc string) string {
	return journalProbeScriptSince(svc, "")
}

func journalProbeScriptSince(svc, preSyncEpoch string) string {
	qSvc := fsx.ShellQuote(svc)
	if sinceEpoch := strings.TrimSpace(preSyncEpoch); sinceEpoch != "" {
		if n, err := strconv.ParseInt(sinceEpoch, 10, 64); err == nil && n > 0 {
			qSince := fsx.ShellQuote("@" + strconv.FormatInt(n, 10))
			return fmt.Sprintf(
				`inv=$(systemctl show -p InvocationID --value %s 2>/dev/null || true); `+
					`{ if [ -n "$inv" ] && [ "$inv" != "00000000000000000000000000000000" ]; then `+
					`journalctl -u %s _SYSTEMD_INVOCATION_ID="$inv" --since %s --no-pager; `+
					`else journalctl -u %s --since %s --no-pager; fi; } | `+
					`grep -E 'panic:|fatal error:|level=FATAL|"level":"FATAL"|status=1/FAILURE|level=ERROR|"level":"ERROR"| ERROR |hostconfig: cycle done|starting node-host-agent' || true`,
				qSvc, qSvc, qSince, qSvc, qSince)
		}
	}
	return fmt.Sprintf(
		`inv=$(systemctl show -p InvocationID --value %s 2>/dev/null || true); `+
			`{ if [ -n "$inv" ] && [ "$inv" != "00000000000000000000000000000000" ]; then `+
			`journalctl -u %s _SYSTEMD_INVOCATION_ID="$inv" --no-pager; `+
			`else since=$(systemctl show -p ExecMainStartTimestamp --value %s 2>/dev/null || true); `+
			`if [ -n "$since" ]; then journalctl -u %s --since "$since" --no-pager; `+
			`else journalctl -u %s --since '2 minutes ago' --no-pager; fi; fi; } | `+
			`grep -E 'panic:|fatal error:|level=FATAL|"level":"FATAL"|status=1/FAILURE|level=ERROR|"level":"ERROR"| ERROR |hostconfig: cycle done|starting node-host-agent' || true`,
		qSvc, qSvc, qSvc, qSvc, qSvc)
}

func cleanInvocationID(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" || v == "00000000000000000000000000000000" {
		return ""
	}
	return v
}

type canaryVerifyExpect struct {
	restarted           bool
	preSoakInvocationID string
	preSyncEpoch        string
	localSum            string
	remoteBinary        string
}

type canaryRuntimeProbe struct {
	nRestarts    int
	hasNRestarts bool
	invocationID string
	exe          string
	exeSum       string
	binSum       string
}

func canaryRuntimeProbeScript(svc, remoteBinary string) string {
	qSvc := fsx.ShellQuote(svc)
	qBin := fsx.ShellQuote(remoteBinary)
	return fmt.Sprintf(
		`nrestarts=$(systemctl show -p NRestarts --value %s 2>/dev/null || true); `+
			`inv=$(systemctl show -p InvocationID --value %s 2>/dev/null || true); `+
			`pid=$(systemctl show -p MainPID --value %s 2>/dev/null || true); `+
			`exe=""; exe_sum=""; `+
			`if [ -n "$pid" ] && [ "$pid" != "0" ]; then `+
			`exe=$(readlink "/proc/$pid/exe" 2>/dev/null || true); `+
			`exe_sum=$(sha256sum "/proc/$pid/exe" 2>/dev/null || true); `+
			`fi; `+
			`bin_sum=$(sha256sum %s 2>/dev/null || true); `+
			`printf 'nrestarts=%%s\ninv=%%s\nexe=%%s\nexe_sum=%%s\nbin_sum=%%s\n' "$nrestarts" "$inv" "$exe" "$exe_sum" "$bin_sum"`,
		qSvc, qSvc, qSvc, qBin)
}

func firstField(s string) string {
	f := strings.Fields(s)
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

func parseCanaryRuntimeProbe(out string) (canaryRuntimeProbe, error) {
	var p canaryRuntimeProbe
	for line := range strings.SplitSeq(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "nrestarts":
			if v = strings.TrimSpace(v); v != "" {
				n, err := strconv.Atoi(v)
				if err != nil {
					return p, fmt.Errorf("parse canary NRestarts %q: %w", v, err)
				}
				p.nRestarts = n
				p.hasNRestarts = true
			}
		case "inv":
			p.invocationID = cleanInvocationID(v)
		case "exe":
			p.exe = strings.TrimSpace(v)
		case "exe_sum":
			p.exeSum = firstField(v)
		case "bin_sum":
			p.binSum = firstField(v)
		}
	}
	return p, nil
}

func parseHostconfigMode(val string) envx.Mode {
	switch strings.ToLower(strings.Trim(strings.TrimSpace(val), `"'`)) {
	case "1", "true", "yes", "on":
		return envx.ModeOn
	case "0", "false", "no", "off":
		return envx.ModeOff
	default:
		return envx.ModeAuto
	}
}

func planHasHostconfig(varsNames []string, unitOrEnv string) bool {
	prefix := envnames.EnvEnableHostconfig + "="
	mode := envx.ModeAuto
	for tok := range strings.FieldsSeq(unitOrEnv) {
		// Handle both raw systemd `Environment="KEY=VAL"` and `systemctl show -p Environment --value` output.
		cleaned := strings.TrimPrefix(tok, `Environment=`)
		cleaned = strings.Trim(cleaned, `"'`)
		if val, ok := strings.CutPrefix(cleaned, prefix); ok {
			mode = parseHostconfigMode(val)
		}
	}
	switch mode {
	case envx.ModeOn:
		return true
	case envx.ModeOff:
		return false
	default:
		return slices.Contains(varsNames, "defaults.yaml")
	}
}

// orderTargetsForCanary returns a copy of targets with the designated
// canary target first: explicit hubsync_canary: true target if present,
// else first controller/InterDC target, else targets[0], preserving
// relative order of all remaining targets.
func orderTargetsForCanary(targets []Target) []Target {
	if len(targets) <= 1 {
		return slices.Clone(targets)
	}
	canaryIdx := -1
	for i, t := range targets {
		if t.Canary {
			canaryIdx = i
			break
		}
	}
	if canaryIdx < 0 {
		for i, t := range targets {
			if t.InterDC {
				canaryIdx = i
				break
			}
		}
	}
	if canaryIdx < 0 {
		canaryIdx = 0
	}
	out := make([]Target, 0, len(targets))
	out = append(out, targets[canaryIdx])
	out = append(out, targets[:canaryIdx]...)
	out = append(out, targets[canaryIdx+1:]...)
	return out
}

// localVarsFingerprint hashes all non-hidden files under varsDir and
// certsDir in sorted order so managed-vars changes trigger Canary-1
// verification even when the binary SHA-256 is unchanged.
func localVarsFingerprint(varsDir, certsDir string) string {
	h := sha256.New()
	for _, dir := range []string{varsDir, certsDir} {
		if dir == "" {
			continue
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		var names []string
		for _, e := range entries {
			if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			names = append(names, e.Name())
		}
		slices.Sort(names)
		for _, name := range names {
			data, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				continue
			}
			_, _ = fmt.Fprintf(h, "%s/%s:%d\n", dir, name, len(data))
			_, _ = h.Write(data)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (s *Syncer) verifyCanary(ctx context.Context, t Target, out syncOutcome, localSum string) error {
	if err := s.cfg.SleepFn(ctx, s.cfg.CanarySoak); err != nil {
		if ctx.Err() != nil || !s.leaseHeld() {
			return fmt.Errorf("%w: canary soak interrupted: %w", errCanaryAborted, err)
		}
		return fmt.Errorf("canary soak interrupted: %w", err)
	}
	if ctx.Err() != nil {
		return fmt.Errorf("%w: %w", errCanaryAborted, ctx.Err())
	}
	if !s.leaseHeld() {
		return fmt.Errorf("%w: lease lost during canary soak", errCanaryAborted)
	}

	vctx, cancel := context.WithTimeout(ctx, defaultCanaryVerifyTimeout)
	defer cancel()

	// Fresh SSH dial proves host networking/routing survived restart.
	conn, err := s.dialer.Dial(vctx, t)
	if err != nil {
		if ctx.Err() != nil || !s.leaseHeld() {
			return fmt.Errorf("%w: canary fresh SSH dial aborted: %w", errCanaryAborted, err)
		}
		return fmt.Errorf("canary fresh SSH dial failed: %w", err)
	}
	defer func() { _ = conn.Close() }()

	if ctx.Err() != nil {
		return fmt.Errorf("%w: %w", errCanaryAborted, ctx.Err())
	}
	if !s.leaseHeld() {
		return fmt.Errorf("%w: lease lost before canary verify", errCanaryAborted)
	}

	svc := unitName(s.cfg.UnitPath)
	hostconfigEnabled := out.hostconfigEnabled
	if envOut, envErr := conn.Run(vctx, "systemctl show -p Environment --value "+fsx.ShellQuote(svc)); envErr == nil && strings.TrimSpace(envOut) != "" {
		hostconfigEnabled = resolveHostconfigFromEnv(hostconfigEnabled, envOut)
	}
	verr := verifyTargetOnConn(vctx, conn, svc, hostconfigEnabled, true, canaryVerifyExpect{
		restarted:           out.restarted,
		preSoakInvocationID: out.invocationID,
		preSyncEpoch:        out.preSyncEpoch,
		localSum:            localSum,
		remoteBinary:        s.cfg.RemoteBinary,
	})
	if verr != nil && (ctx.Err() != nil || !s.leaseHeld()) {
		return fmt.Errorf("%w: %w", errCanaryAborted, verr)
	}
	return verr
}

func resolveHostconfigFromEnv(fallback bool, envOut string) bool {
	prefix := envnames.EnvEnableHostconfig + "="
	mode := envx.ModeAuto
	seen := false
	for tok := range strings.FieldsSeq(envOut) {
		cleaned := strings.Trim(tok, `"'`)
		if val, ok := strings.CutPrefix(cleaned, prefix); ok {
			mode = parseHostconfigMode(val)
			seen = true
		}
	}
	if !seen {
		return fallback
	}
	switch mode {
	case envx.ModeOn:
		return true
	case envx.ModeOff:
		return false
	default:
		return fallback
	}
}

func verifyCanaryRuntime(ctx context.Context, conn Conn, svc string, expect canaryVerifyExpect) error {
	runtimeOut, err := conn.Run(ctx, "sh -c "+fsx.ShellQuote(canaryRuntimeProbeScript(svc, expect.remoteBinary)))
	if err != nil {
		return fmt.Errorf("canary runtime probe failed: %w", err)
	}
	probe, err := parseCanaryRuntimeProbe(runtimeOut)
	if err != nil {
		return err
	}
	if expect.restarted && probe.hasNRestarts && probe.nRestarts > 0 {
		return fmt.Errorf("canary service restarted mid-soak (NRestarts=%d)", probe.nRestarts)
	}
	if expect.preSoakInvocationID != "" && probe.invocationID != expect.preSoakInvocationID {
		return fmt.Errorf("canary invocation ID changed mid-soak: got %q want %q", probe.invocationID, expect.preSoakInvocationID)
	}
	if strings.HasSuffix(probe.exe, " (deleted)") {
		return fmt.Errorf("canary running unlinked binary %q (possible rollback)", probe.exe)
	}
	if expect.localSum != "" && probe.exeSum != "" && probe.exeSum != expect.localSum {
		return fmt.Errorf("canary running binary sha256=%q want %q (possible rollback)", probe.exeSum, expect.localSum)
	}
	if expect.localSum != "" && expect.remoteBinary != "" {
		binSum := probe.binSum
		if binSum == "" {
			sums, serr := remoteSHA256All(ctx, conn, []string{expect.remoteBinary})
			if serr != nil {
				return fmt.Errorf("canary remote binary hash probe failed: %w", serr)
			}
			binSum = sums[expect.remoteBinary]
		}
		if binSum != expect.localSum {
			return fmt.Errorf("canary remote binary sha256=%q want %q (possible rollback)", binSum, expect.localSum)
		}
	}
	return nil
}

func verifyTargetOnConn(ctx context.Context, conn Conn, svc string, hostconfigEnabled, requireHostconfigCycle bool, expect canaryVerifyExpect) error {
	activeOut, err := conn.Run(ctx, "systemctl is-active "+fsx.ShellQuote(svc))
	if err != nil {
		return fmt.Errorf("canary systemctl is-active failed: %w (%s)", err, strings.TrimSpace(activeOut))
	}
	if got := strings.TrimSpace(activeOut); got != "active" {
		return fmt.Errorf("canary service state=%q, want active", got)
	}

	if err := verifyCanaryRuntime(ctx, conn, svc, expect); err != nil {
		return err
	}

	readyOut, err := conn.Run(ctx, "sh -c "+fsx.ShellQuote(readyzProbeScript))
	if err != nil {
		return fmt.Errorf("canary readyz probe failed: %w", err)
	}
	if code := strings.TrimSpace(readyOut); code != "200" {
		return fmt.Errorf("canary /readyz HTTP %q, want 200", code)
	}

	sinceEpoch := ""
	if !expect.restarted {
		sinceEpoch = expect.preSyncEpoch
	}
	journalOut, err := conn.Run(ctx, "sh -c "+fsx.ShellQuote(journalProbeScriptSince(svc, sinceEpoch)))
	if err != nil {
		return fmt.Errorf("canary journal probe failed: %w", err)
	}
	if err := verifyCanaryJournal(journalOut, hostconfigEnabled && requireHostconfigCycle); err != nil {
		return err
	}
	return nil
}

func journalShowsHostconfigOff(trimmed string) bool {
	if !strings.Contains(trimmed, "starting node-host-agent") {
		return false
	}
	for _, marker := range []string{`"off":[`, `off=[`} {
		_, rest, ok := strings.Cut(trimmed, marker)
		if !ok {
			continue
		}
		seg, _, ok := strings.Cut(rest, "]")
		if ok && strings.Contains(seg, "hostconfig") {
			return true
		}
	}
	return false
}

func verifyCanaryJournal(journalOut string, hostconfigEnabled bool) error {
	errorLines := 0
	hostconfigClean := false
	for line := range strings.SplitSeq(journalOut, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if journalShowsHostconfigOff(trimmed) {
			hostconfigEnabled = false
		}
		if strings.Contains(trimmed, "panic:") ||
			strings.Contains(trimmed, "fatal error:") ||
			strings.Contains(trimmed, "level=FATAL") ||
			strings.Contains(trimmed, `"level":"FATAL"`) ||
			strings.Contains(trimmed, "status=1/FAILURE") {
			return fmt.Errorf("canary journal contains fatal failure: %s", trimmed)
		}
		if strings.Contains(trimmed, "level=ERROR") ||
			strings.Contains(trimmed, `"level":"ERROR"`) ||
			strings.Contains(trimmed, " ERROR ") {
			errorLines++
		}
		if isHostconfigCycleClean(trimmed) {
			hostconfigClean = true
		}
	}
	if errorLines >= 3 {
		return fmt.Errorf("canary journal contains %d error lines (fatal error loop)", errorLines)
	}
	if hostconfigEnabled && !hostconfigClean {
		return errors.New("canary journal missing 'hostconfig: cycle done' with errors=0")
	}
	return nil
}

func isHostconfigCycleClean(trimmed string) bool {
	if !strings.Contains(trimmed, "hostconfig: cycle done") {
		return false
	}
	if idx := strings.IndexByte(trimmed, '{'); idx >= 0 {
		var rec struct {
			Msg    string `json:"msg"`
			Errors *int   `json:"errors"`
		}
		if err := json.Unmarshal([]byte(trimmed[idx:]), &rec); err == nil {
			return rec.Msg == "hostconfig: cycle done" && rec.Errors != nil && *rec.Errors == 0
		}
	}
	return slices.Contains(strings.Fields(trimmed), "errors=0")
}

func breakerResetMatches(resetVal, haltedSHA string) bool {
	v := strings.TrimSpace(resetVal)
	return v == "true" || v == "1" || v == "reset" || (haltedSHA != "" && v == haltedSHA)
}

func (s *Syncer) checkRolloutBreaker(ctx context.Context, localSum string) (bool, error) {
	s.lease.opMu.Lock()
	defer s.lease.opMu.Unlock()

	cur, err := s.lease.leaseGet(ctx)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	haltedSHA := strings.TrimSpace(cur.Annotations[breakerAnnotationKey])
	if haltedSHA == "" {
		return false, nil
	}
	if haltedSHA != localSum || breakerResetMatches(cur.Annotations[breakerResetAnnotationKey], haltedSHA) {
		if err := s.clearRolloutBreakerLocked(ctx, haltedSHA); err != nil {
			return false, err
		}
		return false, nil
	}
	s.rolloutHalted.WithLabelValues(localSum).Set(1)
	return true, nil
}

func (s *Syncer) clearRolloutBreakerLocked(ctx context.Context, prevSHA string) error {
	const maxRetries = 5
	for range maxRetries {
		cur, err := s.lease.leaseGet(ctx)
		if err != nil {
			if apierrors.IsNotFound(err) {
				s.rolloutHalted.WithLabelValues(prevSHA).Set(0)
				return nil
			}
			return err
		}
		if cur.Annotations == nil {
			s.rolloutHalted.WithLabelValues(prevSHA).Set(0)
			return nil
		}
		delete(cur.Annotations, breakerAnnotationKey)
		delete(cur.Annotations, breakerReasonAnnotationKey)
		delete(cur.Annotations, breakerResetAnnotationKey)
		if err := s.lease.leaseUpdate(ctx, cur); err != nil {
			if apierrors.IsConflict(err) {
				continue
			}
			return err
		}
		s.rolloutHalted.WithLabelValues(prevSHA).Set(0)
		s.cfg.Log.Info("hubsync: rollout circuit breaker cleared", "prev_sha256", prevSHA)
		return nil
	}
	return errors.New("clear rollout breaker: conflict retries exhausted")
}

func (s *Syncer) tripRolloutBreaker(ctx context.Context, localSum, reason string) error {
	if ctx.Err() != nil || !s.leaseHeld() {
		return fmt.Errorf("%w: refusing rollout breaker update without active lease", errCanaryAborted)
	}
	s.lease.opMu.Lock()
	defer s.lease.opMu.Unlock()

	if ctx.Err() != nil || !s.leaseHeld() {
		return fmt.Errorf("%w: refusing rollout breaker update without active lease", errCanaryAborted)
	}
	s.rolloutHalted.WithLabelValues(localSum).Set(1)
	const maxRetries = 5
	for range maxRetries {
		cur, err := s.lease.leaseGet(ctx)
		if apierrors.IsNotFound(err) {
			id := s.cfg.Identity
			nowMT := metav1.NewMicroTime(s.cfg.Clock.Now())
			dur := int32(s.cfg.LeaseDuration.Seconds())
			if dur <= 0 {
				dur = 1
			}
			l := &coordv1.Lease{
				ObjectMeta: metav1.ObjectMeta{
					Name: s.cfg.LeaseName,
					Annotations: map[string]string{
						breakerAnnotationKey:       localSum,
						breakerReasonAnnotationKey: reason,
					},
				},
				Spec: coordv1.LeaseSpec{
					HolderIdentity:       &id,
					LeaseDurationSeconds: &dur,
					AcquireTime:          &nowMT,
					RenewTime:            &nowMT,
				},
			}
			if cerr := s.lease.leaseCreate(ctx, l); cerr != nil {
				if apierrors.IsAlreadyExists(cerr) {
					continue
				}
				return cerr
			}
			return nil
		}
		if err != nil {
			return err
		}
		if cur.Annotations == nil {
			cur.Annotations = map[string]string{}
		}
		cur.Annotations[breakerAnnotationKey] = localSum
		cur.Annotations[breakerReasonAnnotationKey] = reason
		delete(cur.Annotations, breakerResetAnnotationKey)
		if uerr := s.lease.leaseUpdate(ctx, cur); uerr != nil {
			if apierrors.IsConflict(uerr) {
				continue
			}
			return uerr
		}
		return nil
	}
	return errors.New("trip rollout breaker: conflict retries exhausted")
}
