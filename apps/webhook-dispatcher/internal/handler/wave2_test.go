package handler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/webhook-dispatcher/internal/concourse"
)

func TestPreAuthPerIPByteBudgetAndRefusalMetrics(t *testing.T) {
	h := New(testSecret, &fakeBackend{})
	lim := h.preAuth

	beforeIPBytes := testutil.ToFloat64(preAuthRefusalsTotal.WithLabelValues(refusalPreAuthIPBytes))
	beforeGlobal := testutil.ToFloat64(preAuthRefusalsTotal.WithLabelValues(refusalPreAuthBytes))

	// One IP can reserve up to 16 MiB (DefaultMaxPreAuthBytesPerIP).
	if r := lim.tryReserveBytesForIP("203.0.113.1", 8<<20); r != "" {
		t.Fatalf("first 8 MiB for IP1 refused: %s", r)
	}
	if r := lim.tryReserveBytesForIP("203.0.113.1", 8<<20); r != "" {
		t.Fatalf("second 8 MiB for IP1 refused: %s", r)
	}
	// Third 8 MiB from same IP hits per-IP cap without starving global 32 MiB budget.
	if r := lim.tryReserveBytesForIP("203.0.113.1", 8<<20); r != refusalPreAuthIPBytes {
		t.Fatalf("third 8 MiB for IP1 got %q, want %q", r, refusalPreAuthIPBytes)
	}
	// Second IP can still reserve the remaining 16 MiB global budget.
	if r := lim.tryReserveBytesForIP("203.0.113.2", 16<<20); r != "" {
		t.Fatalf("16 MiB for IP2 refused: %s", r)
	}
	// Third IP hits global preauth_bytes cap.
	if r := lim.tryReserveBytesForIP("203.0.113.3", 1); r != refusalPreAuthBytes {
		t.Fatalf("1B for IP3 got %q, want %q", r, refusalPreAuthBytes)
	}

	// Verify refuseAdmission meters preauth refusal reasons distinctly.
	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
	h.refuseAdmission(rec1, req1, "d1", "push", refusalPreAuthIPBytes)
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/webhook", nil)
	h.refuseAdmission(rec2, req2, "d2", "push", refusalPreAuthBytes)

	if got := testutil.ToFloat64(preAuthRefusalsTotal.WithLabelValues(refusalPreAuthIPBytes)); got != beforeIPBytes+1 {
		t.Fatalf("preauth_ip_bytes metric = %v, want %v", got, beforeIPBytes+1)
	}
	if got := testutil.ToFloat64(preAuthRefusalsTotal.WithLabelValues(refusalPreAuthBytes)); got != beforeGlobal+1 {
		t.Fatalf("preauth_bytes metric = %v, want %v", got, beforeGlobal+1)
	}

	lim.releaseBytesForIP("203.0.113.1", 16<<20)
	lim.releaseBytesForIP("203.0.113.2", 16<<20)
	if lim.bytes.Load() != 0 {
		t.Fatalf("expected global bytes released to 0, got %d", lim.bytes.Load())
	}
}

func TestDedupGUIDLengthBoundedWithoutPrefixCollision(t *testing.T) {
	d := NewDeliveryDeduper(time.Minute)
	now := time.Unix(1_700_000_000, 0)
	prefix := strings.Repeat("a", 200)
	g1 := prefix + "-1"
	g2 := prefix + "-2"

	if len(normalizeDedupGUID(g1)) > maxDedupGUIDLen {
		t.Fatalf("normalized GUID length %d exceeds %d", len(normalizeDedupGUID(g1)), maxDedupGUIDLen)
	}
	if d.SeenOrMark(g1, now) {
		t.Fatal("first g1 should not be duplicate")
	}
	if !d.SeenOrMark(g1, now) {
		t.Fatal("second g1 should be duplicate")
	}
	if d.SeenOrMark(g2, now) {
		t.Fatal("distinct long GUID sharing prefix must not collide")
	}
	if !d.HasFresh(g1, now) || !d.HasFresh(g2, now) {
		t.Fatal("expected both long GUIDs fresh")
	}
}

func TestCheckOneRetriesTransientAndNeverRetries4xx(t *testing.T) {
	res := concourse.Resource{Team: "main", Pipeline: "p", Name: "r", Type: "git", Repo: "org/repo"}

	t.Run("retries_503_then_ok", func(t *testing.T) {
		var calls atomic.Int32
		retriesBefore := testutil.ToFloat64(fanoutRetriesTotal)
		b := &fakeBackend{
			checkFn: func(_ context.Context, _ concourse.Resource) (int, error) {
				if calls.Add(1) == 1 {
					return http.StatusServiceUnavailable, nil
				}
				return http.StatusCreated, nil
			},
		}
		h := New(testSecret, b)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if got := h.checkOne(ctx, res, "d-retry"); got != 1 {
			t.Fatalf("checkOne = %d, want 1", got)
		}
		if calls.Load() != 2 {
			t.Fatalf("calls = %d, want 2", calls.Load())
		}
		if got := testutil.ToFloat64(fanoutRetriesTotal); got != retriesBefore+1 {
			t.Fatalf("fanoutRetriesTotal = %v, want %v", got, retriesBefore+1)
		}
	})

	t.Run("retries_transport_error_then_ok", func(t *testing.T) {
		var calls atomic.Int32
		b := &fakeBackend{
			checkFn: func(_ context.Context, _ concourse.Resource) (int, error) {
				if calls.Add(1) == 1 {
					return 0, errors.New("connection reset by peer")
				}
				return http.StatusOK, nil
			},
		}
		h := New(testSecret, b)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if got := h.checkOne(ctx, res, "d-err"); got != 1 {
			t.Fatalf("checkOne = %d, want 1", got)
		}
		if calls.Load() != 2 {
			t.Fatalf("calls = %d, want 2", calls.Load())
		}
	})

	for _, status := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
		t.Run("no_retry_"+http.StatusText(status), func(t *testing.T) {
			var calls atomic.Int32
			b := &fakeBackend{
				checkFn: func(_ context.Context, _ concourse.Resource) (int, error) {
					calls.Add(1)
					return status, nil
				},
			}
			h := New(testSecret, b)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if got := h.checkOne(ctx, res, "d-4xx"); got != 0 {
				t.Fatalf("checkOne(%d) = %d, want 0", status, got)
			}
			if calls.Load() != 1 {
				t.Fatalf("calls for %d = %d, want 1 (must not retry)", status, calls.Load())
			}
		})
	}
}
