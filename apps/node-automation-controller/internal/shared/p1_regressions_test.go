// p1_regressions_test.go — unit tests for tiny-interval Periodic/RequeueAfter jitter guards.
package shared

import (
	"context"
	"testing"
	"time"
)

func TestTinyDurationDoesNotPanic(t *testing.T) {
	for _, d := range []time.Duration{-time.Second, 0, time.Nanosecond, 4 * time.Nanosecond} {
		got := RequeueAfter(d)
		if got != d {
			t.Fatalf("RequeueAfter(%v) = %v, want %v", d, got, d)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	called := make(chan struct{}, 1)
	p := &Periodic{
		Name:     "tiny-interval-test",
		Interval: 5 * time.Nanosecond,
		Fn: func(context.Context) error {
			select {
			case called <- struct{}{}:
			default:
			}
			cancel()
			return nil
		},
	}
	if err := p.Start(ctx); err != nil {
		t.Fatalf("Periodic.Start tiny interval: %v", err)
	}
	<-called
}
