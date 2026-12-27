// feeder_wave1_test.go — Wave 1 P1 #15 unit tests: MainPID->0 re-enters
// waitMainPID (no remediate spam) and G4b fails closed on unreadable timestamp.
package feeder_test

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFeederMainPIDZeroReentersWaitMainPIDWithoutRemediateSpam(t *testing.T) {
	e := fixture(t)
	e.H.Cfg.Feeder.Enabled = true
	e.H.Cfg.Feeder.Interval = 2 * time.Millisecond
	e.H.Cfg.Feeder.GraceFails = 2
	e.H.Cfg.Feeder.MaxFail = 2
	e.SetActive("k0scontroller.service", "active")
	e.SetUnitStart("k0scontroller.service", time.Hour)
	e.Alive[e.H.Cfg.Feeder.ProbeURL] = false

	var pid atomic.Uint32
	pid.Store(4242)
	origExec := e.H.Cfg.HostExecFn
	e.H.Cfg.HostExecFn = func(ctx context.Context, combined bool, budget time.Duration, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) >= 4 && args[0] == "show" && args[3] == "MainPID" {
			if pid.Load() == 0 {
				return "0\n", nil
			}
			return "4242\n", nil
		}
		return origExec(ctx, combined, budget, name, args...)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { e.H.Feeder().Run(ctx); close(done) }()

	// Wait for initial startup log, then transition MainPID -> 0 (stopped unit).
	deadline := time.After(3 * time.Second)
	for !strings.Contains(e.LogLines(), "MainPID=4242") {
		select {
		case <-deadline:
			cancel()
			<-done
			t.Fatal("feeder never started tracking MainPID=4242")
		case <-time.After(5 * time.Millisecond):
		}
	}
	pid.Store(0)

	// Wait for transition log, then stay at MainPID=0 for several intervals and verify no remediate spam.
	deadline = time.After(3 * time.Second)
	for !strings.Contains(e.LogLines(), "MainPID transitioned (4242 -> 0)") {
		select {
		case <-deadline:
			cancel()
			<-done
			t.Fatalf("missing MainPID->0 wait log:\n%s", e.LogLines())
		case <-time.After(5 * time.Millisecond):
		}
	}
	remediatesBefore := strings.Count(e.LogLines(), "remediate: OnFailure")
	time.Sleep(50 * time.Millisecond)
	remediatesAfter := strings.Count(e.LogLines(), "remediate: OnFailure")
	cancel()
	<-done

	if remediatesAfter != remediatesBefore {
		t.Fatalf("feeder spammed RunRemediate while MainPID==0 (before=%d after=%d):\n%s",
			remediatesBefore, remediatesAfter, e.LogLines())
	}
}

func TestRemediateG4bFailsClosedOnUnreadableTimestamp(t *testing.T) {
	e := fixture(t)
	e.SetActive("k0scontroller.service", "active")
	e.H.Cfg.Hub.SelfAPI = "10.0.0.2:6443" // secondary (SelfAPI > PeerAPI) -> triggers G4b 90s hold
	e.H.Cfg.Hub.PeerAPI = "10.0.0.1:6443"
	e.Alive[e.H.Cfg.Feeder.ProbeURL] = false
	e.Alive["https://10.0.0.1:6443/readyz"] = false

	// First ActiveEnterTimestamp read (G3) succeeds (1h old); second read
	// (G4b post-hold recheck) fails with unreadable timestamp -> MUST fail closed!
	var tsReads atomic.Int32
	origExec := e.H.Cfg.HostExecFn
	e.H.Cfg.HostExecFn = func(ctx context.Context, combined bool, budget time.Duration, name string, args ...string) (string, error) {
		if name == "systemctl" && len(args) >= 4 && args[0] == "show" && args[3] == "ActiveEnterTimestamp" {
			if tsReads.Add(1) == 1 {
				return e.Now.Add(-time.Hour).Format("Mon 2006-01-02 15:04:05 MST") + "\n", nil
			}
			return "n/a\n", nil
		}
		return origExec(ctx, combined, budget, name, args...)
	}

	e.H.Feeder().RunRemediate(context.Background())
	if e.RstN() != 0 {
		t.Fatalf("G4b failed open and restarted despite unreadable ActiveEnterTimestamp: %v", e.Rst)
	}
	if !strings.Contains(e.LogLines(), "G4b recheck PASS: unreadable ActiveEnterTimestamp") {
		t.Fatalf("missing G4b fail-closed log:\n%s", e.LogLines())
	}
}
