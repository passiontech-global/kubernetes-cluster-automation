package handler

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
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

func TestIsRetryableCheckWebhook(t *testing.T) {
	cases := []struct {
		name   string
		status int
		err    error
		want   bool
	}{
		{name: "status_200", status: http.StatusOK, want: false},
		{name: "status_400", status: http.StatusBadRequest, want: false},
		{name: "status_401", status: http.StatusUnauthorized, want: false},
		{name: "status_404", status: http.StatusNotFound, want: false},
		{name: "status_429", status: http.StatusTooManyRequests, want: true},
		{name: "status_500", status: http.StatusInternalServerError, want: false},
		{name: "status_502", status: http.StatusBadGateway, want: true},
		{name: "status_503", status: http.StatusServiceUnavailable, want: true},
		{name: "status_504", status: http.StatusGatewayTimeout, want: true},
		{name: "transient_err", err: errors.New("connection reset by peer"), want: true},
		{name: "url_err_wrapping_transient", err: &url.Error{Op: "Post", URL: "http://atc", Err: errors.New("EOF")}, want: true},
		{name: "context_canceled", err: context.Canceled, want: false},
		{name: "wrapped_context_canceled", err: &url.Error{Op: "Post", URL: "http://atc", Err: context.Canceled}, want: false},
		{name: "context_deadline_exceeded", err: context.DeadlineExceeded, want: false},
		{name: "wrapped_context_deadline", err: fmt.Errorf("do: %w", context.DeadlineExceeded), want: false},
		{name: "url_parse_err", err: &url.Error{Op: "parse", URL: "://bad", Err: errors.New("missing protocol scheme")}, want: false},
		{name: "url_err_nil_inner", err: &url.Error{Op: "Post", URL: "http://atc"}, want: false},
		{name: "invalid_host_err", err: url.InvalidHostError("bad host"), want: false},
		{name: "escape_err", err: url.EscapeError("%ZZ"), want: false},
		{name: "stripped_invalid_uri", err: errors.New("invalid URI for request"), want: false},
		{name: "stripped_cross_origin_redirect", err: errors.New("refusing cross-origin redirect from a to b"), want: false},
		{name: "url_err_cross_origin_redirect", err: &url.Error{Op: "Post", URL: "http://atc", Err: errors.New("refusing cross-origin redirect from a to b")}, want: false},
		{name: "stripped_invalid_redirect_origin", err: errors.New("refusing redirect: invalid origin"), want: false},
		{name: "too_many_redirects", err: errors.New("stopped after 10 redirects"), want: false},
		{name: "scheme_mismatch", err: http.ErrSchemeMismatch, want: false},
		{name: "wrapped_scheme_mismatch", err: &url.Error{Op: "Post", URL: "https://atc", Err: http.ErrSchemeMismatch}, want: false},
		{name: "x509_unknown_authority", err: x509.UnknownAuthorityError{}, want: false},
		{name: "wrapped_x509_unknown_authority", err: &url.Error{Op: "Post", URL: "https://atc", Err: x509.UnknownAuthorityError{}}, want: false},
		{name: "x509_certificate_invalid", err: x509.CertificateInvalidError{Reason: x509.Expired}, want: false},
		{name: "x509_hostname_error", err: x509.HostnameError{Host: "atc.example"}, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isRetryableCheckWebhook(tc.status, tc.err); got != tc.want {
				t.Fatalf("isRetryableCheckWebhook(%d, %v) = %v, want %v", tc.status, tc.err, got, tc.want)
			}
		})
	}
}

func TestCheckOneSkipsRetryOnPermanentErrors(t *testing.T) {
	res := concourse.Resource{Team: "main", Pipeline: "p", Name: "r", Type: "git", Repo: "org/repo"}

	permanentErrs := []struct {
		name string
		err  error
	}{
		{name: "context_canceled", err: context.Canceled},
		{name: "context_deadline_exceeded", err: context.DeadlineExceeded},
		{name: "url_parse_error", err: &url.Error{Op: "parse", URL: "://bad", Err: errors.New("missing protocol scheme")}},
		{name: "redirect_refusal", err: errors.New("refusing cross-origin redirect from atc to evil")},
		{name: "invalid_url", err: errors.New("invalid URL")},
	}
	for _, tc := range permanentErrs {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			retriesBefore := testutil.ToFloat64(fanoutRetriesTotal)
			b := &fakeBackend{
				checkFn: func(_ context.Context, _ concourse.Resource) (int, error) {
					calls.Add(1)
					return 0, tc.err
				},
			}
			h := New(testSecret, b)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if got := h.checkOne(ctx, res, "d-perm"); got != 0 {
				t.Fatalf("checkOne = %d, want 0", got)
			}
			if calls.Load() != 1 {
				t.Fatalf("calls = %d, want 1 (must not retry permanent error %v)", calls.Load(), tc.err)
			}
			if got := testutil.ToFloat64(fanoutRetriesTotal); got != retriesBefore {
				t.Fatalf("fanoutRetriesTotal = %v, want %v (no retry on permanent error)", got, retriesBefore)
			}
		})
	}

	t.Run("retries_429_then_ok", func(t *testing.T) {
		var calls atomic.Int32
		retriesBefore := testutil.ToFloat64(fanoutRetriesTotal)
		b := &fakeBackend{
			checkFn: func(_ context.Context, _ concourse.Resource) (int, error) {
				if calls.Add(1) == 1 {
					return http.StatusTooManyRequests, nil
				}
				return http.StatusOK, nil
			},
		}
		h := New(testSecret, b)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if got := h.checkOne(ctx, res, "d-429"); got != 1 {
			t.Fatalf("checkOne = %d, want 1", got)
		}
		if calls.Load() != 2 {
			t.Fatalf("calls = %d, want 2", calls.Load())
		}
		if got := testutil.ToFloat64(fanoutRetriesTotal); got != retriesBefore+1 {
			t.Fatalf("fanoutRetriesTotal = %v, want %v", got, retriesBefore+1)
		}
	})
}

func TestWaitBudgetExpiryDoesNotLeakWaiterGoroutine(t *testing.T) {
	h := New(testSecret, &fakeBackend{})
	h.fanoutReserve()
	h.fanoutStart()
	defer h.fanoutDone()

	before := runtime.NumGoroutine()
	for range 20 {
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		if dropped := h.Wait(ctx); dropped != 1 {
			cancel()
			t.Fatalf("Wait dropped = %d, want 1", dropped)
		}
		cancel()
	}
	after := runtime.NumGoroutine()
	if after > before+2 {
		t.Fatalf("Wait leaked goroutines across expired budgets: before=%d after=%d", before, after)
	}
}
