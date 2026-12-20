// orchestrator_test.go — the remaining orchestrator-surface pieces
// the other parent suites don't drive: the Name/Check/Feeder
// accessors, the feederActive gate, Run's feeder spawn + cycle
// until ctx cancel, and the ConfigFromEnv forwarding alias.
package controllerhygiene

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
)

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestHygieneName(t *testing.T) {
	e := fixture(t)
	if got := e.H.Name(); got != "controllerhygiene" {
		t.Fatalf("Name=%q", got)
	}
}

func TestHygieneCheckLookup(t *testing.T) {
	e := fixture(t)
	if c := e.H.Check(cdeps.CheckOOMLoop); c == nil || c.Name() != "oomloop" {
		t.Fatalf("Check(oomloop)=%v", c)
	}
	if c := e.H.Check(cdeps.CheckKineStorage); c == nil ||
		c.Name() != cdeps.CheckKineStorage {
		t.Fatalf("Check(kine-storage)=%v", c)
	}
	if c := e.H.Check("no-such-check"); c != nil {
		t.Fatalf("unknown name returned %v", c)
	}
}

func TestHygieneFeederAccessor(t *testing.T) {
	e := fixture(t)
	if e.H.Feeder() == nil {
		t.Fatal("Feeder()=nil after New")
	}
}

func TestFeederActiveGate(t *testing.T) {
	e := fixture(t)
	fn := func(string) error { return nil }

	e.H.Cfg.Feeder.Enabled = false
	e.H.Cfg.NotifyFn = nil
	if e.H.feederActive() {
		t.Fatal("active with feeder disabled and no notify seam")
	}
	e.H.Cfg.Feeder.Enabled = true
	if e.H.feederActive() {
		t.Fatal("active without any notify path")
	}
	e.H.Cfg.NotifyFn = fn
	if !e.H.feederActive() {
		t.Fatal("inactive with feeder enabled and a notify seam")
	}
	e.H.Cfg.Feeder.Enabled = false
	if e.H.feederActive() {
		t.Fatal("active with only a notify seam")
	}
}

// Run starts the feeder goroutine (feeds WATCHDOG=1 while the
// apiserver probe answers) and cycles until ctx cancel.
func TestRunFeedsAndCyclesUntilCancel(t *testing.T) {
	e := fixture(t)
	e.SetProp("k0scontroller.service", "MainPID", "123")
	e.Alive["https://127.0.0.1:6443/readyz"] = true
	e.H.Cfg.Feeder.Enabled = true // NotifyFn is already bound by Bind
	notified := make(chan struct{}, 4)
	origNotify := e.H.Cfg.NotifyFn
	e.H.Cfg.NotifyFn = func(msg string) error {
		err := origNotify(msg)
		select {
		case notified <- struct{}{}:
		default:
		}
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		e.H.Run(ctx)
		close(done)
	}()

	select {
	case <-notified:
	case <-time.After(3 * time.Second):
		t.Fatal("feeder never fed WATCHDOG=1")
	}
	if got := e.NotifAt(0); got != "WATCHDOG=1" {
		t.Fatalf("notify=%q want WATCHDOG=1", got)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after ctx cancel")
	}
}

// A panic inside the feeder goroutine must be contained: Run's spawned
// closure recovers it, logs it to the watchdog tail (WATCHDOG=1 stops
// — the operator-visible failure), re-panics into Spawn's recover so
// the agent stays alive, and Run's own cycle loop keeps running until
// ctx is cancelled.
func TestRunFeederPanicContained(t *testing.T) {
	var logs syncLogBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	e := fixture(t)
	e.SetProp("k0scontroller.service", "MainPID", "123")
	e.H.Cfg.Feeder.Enabled = true
	e.H.Cfg.NotifyFn = func(string) error { panic("watchdog boom") }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.H.Run(ctx)
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && e.CountLogLines("feeder: PANIC") == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if e.CountLogLines("feeder: PANIC") == 0 {
		t.Fatalf("feeder panic not logged to the watchdog tail:\n%s", e.LogLines())
	}
	for time.Now().Before(deadline) && !strings.Contains(logs.String(), "feeder panicked") {
		time.Sleep(5 * time.Millisecond)
	}
	if out := logs.String(); !strings.Contains(out, "feeder panicked") || !strings.Contains(out, "stack=") {
		t.Fatalf("feeder panic slog missing stack trace:\n%s", out)
	}

	// The dispatcher loop itself must survive the feeder's death.
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after ctx cancel")
	}
}

func TestConfigFromEnvForwarding(t *testing.T) {
	cfg := ConfigFromEnv(EnvDeps{})
	if cfg.Interval != 60*time.Second {
		t.Fatalf("Interval=%s want the 60s default", cfg.Interval)
	}
	if cfg.K0sControllerUnitFile != "/etc/systemd/system/k0scontroller.service" {
		t.Fatalf("K0sControllerUnitFile=%s want the identity-joined default",
			cfg.K0sControllerUnitFile)
	}
}

func TestRunRespawnsFeederOnSupervisorRestart(t *testing.T) {
	e := fixture(t)
	e.SetProp("k0scontroller.service", "MainPID", "123")
	e.Alive["https://127.0.0.1:6443/readyz"] = true
	e.H.Cfg.Feeder.Enabled = true
	notified := make(chan struct{}, 8)
	origNotify := e.H.Cfg.NotifyFn
	e.H.Cfg.NotifyFn = func(msg string) error {
		err := origNotify(msg)
		select {
		case notified <- struct{}{}:
		default:
		}
		return err
	}

	for attempt := range 2 {
		for len(notified) > 0 {
			<-notified
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			e.H.Run(ctx)
			close(done)
		}()

		select {
		case <-notified:
		case <-time.After(3 * time.Second):
			cancel()
			<-done
			t.Fatalf("attempt %d: feeder did not emit WATCHDOG=1", attempt+1)
		}
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("attempt %d: Run did not exit after cancel", attempt+1)
		}
	}
}
