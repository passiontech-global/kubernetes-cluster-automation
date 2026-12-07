// canary.go — P0-1 3-layer hubsync rollout safety:
//
//   - Layer 1 (Canary-1 Soak): converge 1 canary target first (explicit
//     hubsync_canary: true target if present, else deterministic first target)
//     whenever binary localSum or managed vars fingerprint drifted, then soak
//     and verify over a FRESH SSH dial (systemd active, /readyz HTTP 200, and
//     journal hostconfig errors=0 with no fatal error loop).
//   - Layer 2 (Persistent Rollout Circuit Breaker, in canary_breaker.go): on
//     canary or fresh-SSH failure, persist a sha256-keyed breaker annotation on
//     the existing Lease node-ops/node-host-agent-hubsync, emit
//     node_host_agent_hubsync_rollout_halted{sha256}=1, and halt targets 2..N.
//   - Pure probe scripts, parsers, target ordering, and fingerprinting live in
//     canary_probe.go.
package hubsync

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

var (
	errCanaryAborted          = errors.New("canary verification aborted")
	errHostconfigCyclePending = errors.New("canary journal missing 'hostconfig: cycle done' with errors=0")
)

type canaryVerifyExpect struct {
	restarted           bool
	preSoakInvocationID string
	preSyncEpoch        string
	localSum            string
	remoteBinary        string
	journalGrace        time.Duration
	journalPoll         time.Duration
	sleepFn             func(context.Context, time.Duration) error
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

	grace := s.cfg.canaryJournalGrace()
	poll := s.cfg.canaryJournalPoll()
	verifyTimeout := defaultCanaryVerifyTimeout
	if !out.restarted && grace > 0 {
		verifyTimeout += grace
	}
	vctx, cancel := context.WithTimeout(ctx, verifyTimeout)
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
	sleep := func(sctx context.Context, d time.Duration) error {
		if err := s.cfg.SleepFn(sctx, d); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !s.leaseHeld() {
			return fmt.Errorf("%w: lease lost during canary journal poll", errCanaryAborted)
		}
		return nil
	}
	verr := verifyTargetOnConn(vctx, conn, svc, hostconfigEnabled, true, canaryVerifyExpect{
		restarted:           out.restarted,
		preSoakInvocationID: out.invocationID,
		preSyncEpoch:        out.preSyncEpoch,
		localSum:            localSum,
		remoteBinary:        s.cfg.RemoteBinary,
		journalGrace:        grace,
		journalPoll:         poll,
		sleepFn:             sleep,
	})
	if verr != nil && (ctx.Err() != nil || !s.leaseHeld()) {
		return fmt.Errorf("%w: %w", errCanaryAborted, verr)
	}
	return verr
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
	sinceEpoch := ""
	if !expect.restarted {
		sinceEpoch = validEpoch(expect.preSyncEpoch)
		if sinceEpoch == "" {
			sinceEpoch = captureRemoteEpoch(ctx, conn)
		}
	}
	sleepFn := expect.sleepFn
	if sleepFn == nil {
		sleepFn = sleepWithContext
	}
	grace := expect.journalGrace
	poll := expect.journalPoll
	if grace > 0 && poll <= 0 {
		poll = grace
	}
	var waited time.Duration
	for {
		err := verifyTargetOnceOnConn(ctx, conn, svc, hostconfigEnabled, requireHostconfigCycle, expect, sinceEpoch)
		if err == nil || expect.restarted || !errors.Is(err, errHostconfigCyclePending) {
			return err
		}
		if grace <= 0 || waited >= grace {
			return err
		}
		step := min(poll, grace-waited)
		if step <= 0 {
			return err
		}
		if serr := sleepFn(ctx, step); serr != nil {
			return serr
		}
		waited += step
	}
}

func verifyTargetOnceOnConn(ctx context.Context, conn Conn, svc string, hostconfigEnabled, requireHostconfigCycle bool, expect canaryVerifyExpect, sinceEpoch string) error {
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

	script := journalProbeScriptSince(svc, "")
	if !expect.restarted {
		script = journalProbeScriptBounded(svc, sinceEpoch)
	}
	journalOut, err := conn.Run(ctx, "sh -c "+fsx.ShellQuote(script))
	if err != nil {
		return fmt.Errorf("canary journal probe failed: %w", err)
	}
	if err := verifyCanaryJournal(journalOut, hostconfigEnabled && requireHostconfigCycle); err != nil {
		return err
	}
	return nil
}
