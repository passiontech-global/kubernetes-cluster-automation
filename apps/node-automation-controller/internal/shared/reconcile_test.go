package shared

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	ctrl "sigs.k8s.io/controller-runtime"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

// ---------------------------------------------------------------------------
// CountReconcile — the watch-side half of the IncError contract.
// ---------------------------------------------------------------------------

// A returned error must IncError the queue exactly once — the whole
// point of the wrapper is that a bare `return ctrl.Result{}, err`
// at a reconcile error path carries the same counting Periodic.Start
// gives periodic runs, so the ~20 hand-rolled `IncError + return`
// pairs can disappear.
func TestCountReconcileErrorIncrementsOnce(t *testing.T) {
	want := errors.New("boom")
	r := CountReconcile("test-counted-err",
		func(context.Context, reconcile.Request) (ctrl.Result, error) {
			return ctrl.Result{}, want
		})

	before := reconcileErrorCount(t, "test-counted-err")
	if _, err := r.Reconcile(ctx, FixedSweepRequest("test")[0]); !errors.Is(err, want) {
		t.Fatalf("Reconcile error = %v, want %v", err, want)
	}
	if got := reconcileErrorCount(t, "test-counted-err"); got != before+1 {
		t.Fatalf("error counter = %v, want %v", got, before+1)
	}
}

// A nil error must not move the counter — and the ctrl.Result
// (Requeue/RequeueAfter, the sweep modules' crontab safety-net)
// must pass through untouched.
func TestCountReconcileSuccessPassesResultThrough(t *testing.T) {
	want := ctrl.Result{Requeue: true, RequeueAfter: 42 * time.Minute}
	r := CountReconcile("test-counted-ok",
		func(context.Context, reconcile.Request) (ctrl.Result, error) {
			return want, nil
		})

	before := reconcileErrorCount(t, "test-counted-ok")
	got, err := r.Reconcile(ctx, FixedSweepRequest("test")[0])
	if err != nil {
		t.Fatalf("Reconcile error = %v, want nil", err)
	}
	if got != want {
		t.Fatalf("Reconcile result = %+v, want %+v", got, want)
	}
	if c := reconcileErrorCount(t, "test-counted-ok"); c != before {
		t.Fatalf("error counter = %v, want %v — a nil return must not IncError",
			c, before)
	}
}

type reconcileCaptureLogSink struct {
	errMsg string
	kv     []any
}

func (s *reconcileCaptureLogSink) Init(logr.RuntimeInfo)          {}
func (s *reconcileCaptureLogSink) Enabled(int) bool               { return true }
func (s *reconcileCaptureLogSink) Info(int, string, ...any)       {}
func (s *reconcileCaptureLogSink) WithValues(...any) logr.LogSink { return s }
func (s *reconcileCaptureLogSink) WithName(string) logr.LogSink   { return s }
func (s *reconcileCaptureLogSink) Error(_ error, msg string, keysAndValues ...any) {
	s.errMsg = msg
	s.kv = append(s.kv, keysAndValues...)
}

func TestCountReconcilePanicLogsStackAndIncrementsError(t *testing.T) {
	sink := &reconcileCaptureLogSink{}
	logCtx := logf.IntoContext(ctx, logr.New(sink))
	r := CountReconcile("test-counted-panic",
		func(context.Context, reconcile.Request) (ctrl.Result, error) {
			panic("boom-reconcile")
		})

	before := reconcileErrorCount(t, "test-counted-panic")
	_, err := r.Reconcile(logCtx, FixedSweepRequest("test")[0])
	if err == nil || !strings.Contains(err.Error(), "panic in reconcile: boom-reconcile") {
		t.Fatalf("Reconcile panic err = %v, want panic message", err)
	}
	if got := reconcileErrorCount(t, "test-counted-panic"); got != before+1 {
		t.Fatalf("error counter = %v, want %v", got, before+1)
	}
	var stack string
	for i := 0; i+1 < len(sink.kv); i += 2 {
		if sink.kv[i] == "stack" {
			stack, _ = sink.kv[i+1].(string)
		}
	}
	if !strings.Contains(stack, "TestCountReconcilePanicLogsStackAndIncrementsError") {
		t.Fatalf("expected stack trace in panic error log, got kv=%v", sink.kv)
	}
}
