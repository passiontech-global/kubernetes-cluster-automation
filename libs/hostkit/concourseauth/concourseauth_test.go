package concourseauth

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

func TestNewTokenSourceDefaultHTTPClientIsBounded(t *testing.T) {
	t.Parallel()
	ts := NewTokenSource(Config{BaseURL: "https://ci.example.com"})
	if ts.client == nil || ts.client == http.DefaultClient {
		t.Fatal("expected dedicated bounded HTTP client instead of http.DefaultClient")
	}
	if ts.client.Timeout <= 0 {
		t.Fatalf("fallback HTTP client Timeout = %v, want > 0", ts.client.Timeout)
	}
	tr, ok := ts.client.Transport.(*http.Transport)
	if !ok || tr.MaxIdleConnsPerHost != 4 {
		t.Fatalf("fallback client Transport = %T (MaxIdleConnsPerHost), want *http.Transport with MaxIdleConnsPerHost=4", ts.client.Transport)
	}
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestParseLocalUsers(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		in        string
		user      string
		pass      string
		wantMulti bool
		wantErr   bool
	}{
		{"single", "admin:pw", "admin", "pw", false, false},
		{"surrounding_space", "  admin:pw  ", "admin", "pw", false, false},
		{"colon_in_password", "admin:pw:with:colons", "admin", "pw:with:colons", false, false},
		{"two_users_first_wins", "admin:pw,ops:secret", "admin", "pw", true, false},
		{"comma_in_password", "admin:pa,ss", "admin", "pa,ss", false, false},
		{"comma_in_password_then_user", "admin:pa,ss,ops:pw", "admin", "pa,ss", true, false},
		{"trailing_comma_dropped", "admin:pw,", "admin", "pw", false, false},
		{"trailing_comma_with_space_dropped", "admin:pw, , ", "admin", "pw", false, false},
		{"empty_segment_between_users", "u:p, ,v:q", "u", "p", true, false},
		{"leading_comma_dropped", ",admin:pw", "admin", "pw", false, false},
		{"space_only_prefix_dropped", " , admin:pw", "admin", "pw", false, false},
		{"first_invalid_second_valid", "broken,ops:pw", "ops", "pw", true, false},
		{"all_invalid", "a,b,c", "", "", false, true},
		{"no_colon", "admin", "", "", false, true},
		{"empty_user", ":pw", "", "", false, true},
		{"empty_pass", "admin:", "", "", false, true},
		{"empty", "", "", "", false, true},
		{"whitespace_only", "   ", "", "", false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			u, p, multi, err := ParseLocalUsers(tc.in)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ParseLocalUsers(%q) err=%v wantErr=%v", tc.in, err, tc.wantErr)
			}
			if tc.wantErr {
				return
			}
			if u != tc.user || p != tc.pass || multi != tc.wantMulti {
				t.Fatalf("ParseLocalUsers(%q) = (%q, %q, multi=%v), want (%q, %q, multi=%v)",
					tc.in, u, p, multi, tc.user, tc.pass, tc.wantMulti)
			}
		})
	}
}

func TestTokenSourceIssuerAndLegacyFallback(t *testing.T) {
	t.Parallel()

	t.Run("issuer_success_and_caches", func(t *testing.T) {
		t.Parallel()
		var mints atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/sky/issuer/token" || r.Method != http.MethodPost {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			u, p, ok := r.BasicAuth()
			if !ok || u != "fly" || p != "Zmx5" {
				t.Errorf("token basic auth = (%q, %q, %v), want fly/Zmx5", u, p, ok)
			}
			body, _ := io.ReadAll(r.Body)
			vals, err := url.ParseQuery(string(body))
			if err != nil {
				t.Fatalf("parse form: %v", err)
			}
			if vals.Get("grant_type") != "password" ||
				vals.Get("username") != "ci-user" ||
				vals.Get("password") != "ci:pass" ||
				vals.Get("scope") != "openid profile email federated:id groups" {
				t.Fatalf("unexpected token form: %v", vals)
			}
			n := mints.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"access_token":"tok-%d","expires_in":3600}`, n)
		}))
		defer srv.Close()

		clk := newFakeClock()
		ts := NewTokenSource(Config{
			BaseURL:    srv.URL + "/",
			User:       "ci-user",
			Password:   "ci:pass",
			HTTPClient: srv.Client(),
			Now:        clk.Now,
		})

		req1, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/api/v1/info", nil)
		tok1, err := ts.Authorize(t.Context(), req1)
		if err != nil || tok1 != "tok-1" || req1.Header.Get("Authorization") != "Bearer tok-1" {
			t.Fatalf("first Authorize = (%q, %q, %v)", tok1, req1.Header.Get("Authorization"), err)
		}
		if ts.Mode() != ModeBearer {
			t.Fatalf("Mode() = %v, want ModeBearer", ts.Mode())
		}

		// Cached before refresh window.
		clk.Advance(30 * time.Minute)
		req2, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/api/v1/info", nil)
		tok2, err := ts.Authorize(t.Context(), req2)
		if err != nil || tok2 != "tok-1" || mints.Load() != 1 {
			t.Fatalf("cached Authorize = (%q, mints=%d, err=%v)", tok2, mints.Load(), err)
		}

		// Refreshes once inside 60s expiry margin.
		clk.Advance(29*time.Minute + 1*time.Second)
		req3, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/api/v1/info", nil)
		tok3, err := ts.Authorize(t.Context(), req3)
		if err != nil || tok3 != "tok-2" || mints.Load() != 2 {
			t.Fatalf("refreshed Authorize = (%q, mints=%d, err=%v)", tok3, mints.Load(), err)
		}
	})

	t.Run("legacy_sky_token_fallback", func(t *testing.T) {
		t.Parallel()
		var legacyHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/sky/issuer/token":
				w.WriteHeader(http.StatusMethodNotAllowed)
			case "/sky/token":
				legacyHits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"access_token":"legacy-tok","expires_in":1800}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		ts := NewTokenSource(Config{BaseURL: srv.URL, User: "u", Password: "p", HTTPClient: srv.Client()})
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/x", nil)
		tok, err := ts.Authorize(t.Context(), req)
		if err != nil || tok != "legacy-tok" || legacyHits.Load() != 1 {
			t.Fatalf("legacy fallback = (%q, hits=%d, err=%v)", tok, legacyHits.Load(), err)
		}
	})

	t.Run("both_404_405_latch_basic_permanently", func(t *testing.T) {
		t.Parallel()
		var skyHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			skyHits.Add(1)
			if r.URL.Path == "/sky/issuer/token" {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(strings.Repeat("x", maxTokenBody+1024)))
				return
			}
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = w.Write([]byte(strings.Repeat("y", maxTokenBody+1024)))
		}))
		defer srv.Close()

		ts := NewTokenSource(Config{BaseURL: srv.URL, User: "admin", Password: "pw", HTTPClient: srv.Client()})
		for range 3 {
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/x", nil)
			tok, err := ts.Authorize(t.Context(), req)
			if err != nil || tok != "" {
				t.Fatalf("basic Authorize = (%q, %v)", tok, err)
			}
			wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:pw"))
			if got := req.Header.Get("Authorization"); got != wantAuth {
				t.Fatalf("Authorization = %q, want %q", got, wantAuth)
			}
		}
		if ts.Mode() != ModeBasic || skyHits.Load() != 2 {
			t.Fatalf("mode=%v skyHits=%d, want ModeBasic and 2", ts.Mode(), skyHits.Load())
		}
	})
}

func TestTokenSourceMintValidationAndClamps(t *testing.T) {
	t.Parallel()

	t.Run("short_ttl_caps_refresh_margin_to_half", func(t *testing.T) {
		t.Parallel()
		var mints atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			n := mints.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"access_token":"short-%d","expires_in":90}`, n)
		}))
		defer srv.Close()

		clk := newFakeClock()
		ts := NewTokenSource(Config{BaseURL: srv.URL, User: "u", Password: "p", HTTPClient: srv.Client(), Now: clk.Now})
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/x", nil)
		tok, err := ts.Authorize(t.Context(), req)
		if err != nil || tok != "short-1" {
			t.Fatalf("initial Authorize = (%q, %v)", tok, err)
		}

		// At +44s (< 45s half-TTL), still cached.
		clk.Advance(44 * time.Second)
		tok, err = ts.Authorize(t.Context(), req)
		if err != nil || tok != "short-1" || mints.Load() != 1 {
			t.Fatalf("at 44s = (%q, mints=%d, err=%v)", tok, mints.Load(), err)
		}

		// At +46s (>= 45s half-TTL), refreshes.
		clk.Advance(2 * time.Second)
		tok, err = ts.Authorize(t.Context(), req)
		if err != nil || tok != "short-2" || mints.Load() != 2 {
			t.Fatalf("at 46s = (%q, mints=%d, err=%v)", tok, mints.Load(), err)
		}
	})

	t.Run("expires_in_clamp", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			body    string
			wantMin time.Duration
			wantMax time.Duration
		}{
			{"huge_clamped_to_24h", fmt.Sprintf(`{"access_token":"t","expires_in":%d}`, int64(math.MaxInt64)), tokenMaxTTL - time.Minute, tokenMaxTTL},
			{"zero_defaults_to_1h", `{"access_token":"t","expires_in":0}`, tokenDefaultTTL - time.Minute, tokenDefaultTTL},
			{"negative_defaults_to_1h", `{"access_token":"t","expires_in":-5}`, tokenDefaultTTL - time.Minute, tokenDefaultTTL},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(tc.body))
				}))
				defer srv.Close()

				clk := newFakeClock()
				ts := NewTokenSource(Config{BaseURL: srv.URL, User: "u", Password: "p", HTTPClient: srv.Client(), Now: clk.Now})
				_, expires, basic, err := ts.mint(t.Context())
				if err != nil || basic {
					t.Fatalf("mint = (basic=%v, err=%v)", basic, err)
				}
				ttl := expires.Sub(clk.Now())
				if ttl < tc.wantMin || ttl > tc.wantMax {
					t.Fatalf("ttl=%v want [%v, %v]", ttl, tc.wantMin, tc.wantMax)
				}
			})
		}
	})

	t.Run("strict_json_empty_token_and_oversize_rejected", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name    string
			status  int
			body    []byte
			wantSub string
		}{
			{"duplicate_keys", http.StatusOK, []byte(`{"access_token":"a","access_token":"b","expires_in":60}`), "decode"},
			{"invalid_utf8", http.StatusOK, append(append([]byte(`{"access_token":"a`), 0xff), []byte(`"}`)...), "decode"},
			{"empty_token", http.StatusOK, []byte(`{"access_token":"","expires_in":60}`), "empty access_token"},
			{"oversized_200", http.StatusOK, []byte(`{"access_token":"` + strings.Repeat("a", maxTokenBody) + `"}`), httpx.ErrBodyTooLarge.Error()},
			{"status_500", http.StatusInternalServerError, []byte(`err`), "status 500"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(tc.status)
					_, _ = w.Write(tc.body)
				}))
				defer srv.Close()

				ts := NewTokenSource(Config{BaseURL: srv.URL, User: "u", Password: "p", HTTPClient: srv.Client()})
				req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/x", nil)
				_, err := ts.Authorize(t.Context(), req)
				if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
					t.Fatalf("Authorize err=%v, want substring %q", err, tc.wantSub)
				}
			})
		}
	})
}

func TestTokenSourceInvalidateAndRecovery(t *testing.T) {
	t.Parallel()

	t.Run("invalidate_compare_and_clear", func(t *testing.T) {
		t.Parallel()
		var mints atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			n := mints.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"access_token":"tok-%d","expires_in":3600}`, n)
		}))
		defer srv.Close()

		ts := NewTokenSource(Config{BaseURL: srv.URL, User: "u", Password: "p", HTTPClient: srv.Client()})
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/x", nil)
		tok1, err := ts.Authorize(t.Context(), req)
		if err != nil || tok1 != "tok-1" {
			t.Fatalf("first = (%q, %v)", tok1, err)
		}
		// Mismatched token does not wipe cache.
		ts.InvalidateToken("wrong-tok")
		ts.InvalidateToken("")
		tokStill, err := ts.Authorize(t.Context(), req)
		if err != nil || tokStill != "tok-1" || mints.Load() != 1 {
			t.Fatalf("mismatched invalidate wiped cache: (%q, mints=%d, err=%v)", tokStill, mints.Load(), err)
		}
		// Matching token clears cache and triggers remint.
		ts.InvalidateToken("tok-1")
		tok2, err := ts.Authorize(t.Context(), req)
		if err != nil || tok2 != "tok-2" || mints.Load() != 2 {
			t.Fatalf("post-invalidate = (%q, mints=%d, err=%v)", tok2, mints.Load(), err)
		}
	})

	t.Run("bearer_never_downgrades_and_basic_recovers_with_backoff", func(t *testing.T) {
		t.Parallel()
		var logBuf strings.Builder
		var logMu sync.Mutex
		logger := slog.New(slog.NewTextHandler(&syncWriter{mu: &logMu, dst: &logBuf}, nil))

		var tokenStatus atomic.Int32
		tokenStatus.Store(http.StatusNotFound)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			st := int(tokenStatus.Load())
			if st != http.StatusOK {
				w.WriteHeader(st)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"recovered","expires_in":3600}`))
		}))
		defer srv.Close()

		clk := newFakeClock()
		ts := NewTokenSource(Config{
			BaseURL:    srv.URL,
			User:       "u",
			Password:   "p",
			HTTPClient: srv.Client(),
			Now:        clk.Now,
			Logger:     logger,
		})
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/x", nil)

		// 1. Initial 404 latches ModeBasic.
		if tok, err := ts.Authorize(t.Context(), req); err != nil || tok != "" || ts.Mode() != ModeBasic {
			t.Fatalf("initial = (%q, mode=%v, err=%v)", tok, ts.Mode(), err)
		}
		// 2. RecoverBasicOn401 resets ModeBasic -> ModeAuto, rate-limited.
		if !ts.RecoverBasicOn401() || ts.Mode() != ModeAuto {
			t.Fatalf("RecoverBasicOn401 failed, mode=%v", ts.Mode())
		}
		// Probe still 404 -> back to ModeBasic.
		if _, err := ts.Authorize(t.Context(), req); err != nil || ts.Mode() != ModeBasic {
			t.Fatalf("re-probe = (mode=%v, err=%v)", ts.Mode(), err)
		}
		// Inside backoff window -> suppressed.
		clk.Advance(basicRecoveryBackoff / 2)
		if ts.RecoverBasicOn401() {
			t.Fatal("RecoverBasicOn401 succeeded inside backoff window")
		}
		// After backoff -> recovers to ModeBearer.
		clk.Advance(basicRecoveryBackoff)
		tokenStatus.Store(http.StatusOK)
		if !ts.RecoverBasicOn401() {
			t.Fatal("RecoverBasicOn401 failed after backoff")
		}
		if tok, err := ts.Authorize(t.Context(), req); err != nil || tok != "recovered" || ts.Mode() != ModeBearer {
			t.Fatalf("recovery Authorize = (%q, mode=%v, err=%v)", tok, ts.Mode(), err)
		}

		// 3. In ModeBearer, transient 404/405 fails without downgrading.
		tokenStatus.Store(http.StatusNotFound)
		clk.Advance(2 * time.Hour)
		if _, err := ts.Authorize(t.Context(), req); err == nil || ts.Mode() != ModeBearer {
			t.Fatalf("transient 404 in bearer mode: mode=%v err=%v", ts.Mode(), err)
		}
	})
}

func TestTokenSourceSingleflightCancelAndPanic(t *testing.T) {
	t.Parallel()

	t.Run("concurrent_singleflight_race", func(t *testing.T) {
		t.Parallel()
		var mints atomic.Int32
		gate := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			<-gate
			n := mints.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"access_token":"sf-%d","expires_in":3600}`, n)
		}))
		defer srv.Close()

		ts := NewTokenSource(Config{BaseURL: srv.URL, User: "u", Password: "p", HTTPClient: srv.Client()})
		const workers = 16
		var wg sync.WaitGroup
		errs := make(chan error, workers)
		toks := make(chan string, workers)
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/x", nil)
				tok, err := ts.Authorize(t.Context(), req)
				if err != nil {
					errs <- err
					return
				}
				toks <- tok
			}()
		}
		time.Sleep(15 * time.Millisecond)
		close(gate)
		wg.Wait()
		close(errs)
		close(toks)
		for err := range errs {
			t.Fatalf("concurrent Authorize error: %v", err)
		}
		for tok := range toks {
			if tok != "sf-1" {
				t.Fatalf("tok=%q want sf-1", tok)
			}
		}
		if mints.Load() != 1 {
			t.Fatalf("mints=%d want 1", mints.Load())
		}
	})

	t.Run("leader_cancel_does_not_abort_waiter", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			started := make(chan struct{})
			release := make(chan struct{})
			ts := NewTokenSource(Config{
				BaseURL:  "http://atc.example",
				User:     "u",
				Password: "p",
				HTTPClient: &http.Client{
					Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
						close(started)
						<-release
						if r.Context().Err() != nil {
							return nil, r.Context().Err()
						}
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     http.Header{"Content-Type": {"application/json"}},
							Body:       io.NopCloser(strings.NewReader(`{"access_token":"shared","expires_in":3600}`)),
							Request:    r,
						}, nil
					}),
				},
			})

			leaderCtx, cancelLeader := context.WithCancel(t.Context())
			leaderErr := make(chan error, 1)
			go func() {
				req, _ := http.NewRequestWithContext(leaderCtx, http.MethodGet, "http://atc.example/x", nil)
				_, err := ts.Authorize(leaderCtx, req)
				leaderErr <- err
			}()
			<-started

			waiterTok := make(chan string, 1)
			waiterErr := make(chan error, 1)
			go func() {
				req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://atc.example/x", nil)
				tok, err := ts.Authorize(t.Context(), req)
				waiterTok <- tok
				waiterErr <- err
			}()
			synctest.Wait()
			cancelLeader()
			if err := <-leaderErr; !errors.Is(err, context.Canceled) {
				t.Fatalf("leader err=%v want context.Canceled", err)
			}
			close(release)
			if err := <-waiterErr; err != nil {
				t.Fatalf("waiter err=%v", err)
			}
			if tok := <-waiterTok; tok != "shared" {
				t.Fatalf("waiter tok=%q want shared", tok)
			}
		})
	})

	t.Run("all_callers_cancel_cancels_mint_and_recovers", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			started := make(chan struct{})
			mintCancelled := make(chan struct{})
			var calls atomic.Int32
			ts := NewTokenSource(Config{
				BaseURL:  "http://atc.example",
				User:     "u",
				Password: "p",
				HTTPClient: &http.Client{
					Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
						if calls.Add(1) == 1 {
							close(started)
							<-r.Context().Done()
							close(mintCancelled)
							return nil, r.Context().Err()
						}
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     http.Header{"Content-Type": {"application/json"}},
							Body:       io.NopCloser(strings.NewReader(`{"access_token":"recovered-after-cancel","expires_in":3600}`)),
							Request:    r,
						}, nil
					}),
				},
			})

			c1, cancel1 := context.WithCancel(t.Context())
			c2, cancel2 := context.WithCancel(t.Context())
			errCh1 := make(chan error, 1)
			errCh2 := make(chan error, 1)

			go func() {
				req, _ := http.NewRequestWithContext(c1, http.MethodGet, "http://atc.example/x", nil)
				_, err := ts.Authorize(c1, req)
				errCh1 <- err
			}()
			<-started
			go func() {
				req, _ := http.NewRequestWithContext(c2, http.MethodGet, "http://atc.example/x", nil)
				_, err := ts.Authorize(c2, req)
				errCh2 <- err
			}()
			synctest.Wait()

			// Cancel caller 1: mint stays alive while caller 2 still waits.
			cancel1()
			if err := <-errCh1; !errors.Is(err, context.Canceled) {
				t.Fatalf("caller 1 err=%v, want context.Canceled", err)
			}
			synctest.Wait()
			select {
			case <-mintCancelled:
				t.Fatal("mint cancelled prematurely while caller 2 was still waiting")
			default:
			}

			// Cancel caller 2 (last waiter): mint HTTP request must cancel promptly.
			cancel2()
			if err := <-errCh2; !errors.Is(err, context.Canceled) {
				t.Fatalf("caller 2 err=%v, want context.Canceled", err)
			}
			select {
			case <-mintCancelled:
			case <-time.After(2 * time.Second):
				t.Fatal("background mint request did not cancel after all callers cancelled")
			}

			// Subsequent caller starts a fresh mint and succeeds.
			req3, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://atc.example/x", nil)
			tok, err := ts.Authorize(t.Context(), req3)
			if err != nil || tok != "recovered-after-cancel" {
				t.Fatalf("post-cancel Authorize = (%q, %v), want recovered-after-cancel", tok, err)
			}
		})
	})

	t.Run("mint_panic_recovers_and_unblocks", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			started := make(chan struct{})
			release := make(chan struct{})
			var calls atomic.Int32
			ts := NewTokenSource(Config{
				BaseURL:  "http://atc.example",
				User:     "u",
				Password: "p",
				Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
				HTTPClient: &http.Client{
					Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
						if calls.Add(1) == 1 {
							close(started)
							<-release
							panic("boom-mint")
						}
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     http.Header{"Content-Type": {"application/json"}},
							Body:       io.NopCloser(strings.NewReader(`{"access_token":"after-panic","expires_in":3600}`)),
							Request:    r,
						}, nil
					}),
				},
			})

			leaderErr := make(chan error, 1)
			go func() {
				req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://atc.example/x", nil)
				_, err := ts.Authorize(t.Context(), req)
				leaderErr <- err
			}()
			<-started

			waiterErr := make(chan error, 1)
			go func() {
				req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://atc.example/x", nil)
				_, err := ts.Authorize(t.Context(), req)
				waiterErr <- err
			}()
			synctest.Wait()
			close(release)

			for _, ch := range []chan error{leaderErr, waiterErr} {
				err := <-ch
				if err == nil || !strings.Contains(err.Error(), "panicked") {
					t.Fatalf("err=%v want panic error", err)
				}
			}

			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://atc.example/x", nil)
			tok, err := ts.Authorize(t.Context(), req)
			if err != nil || tok != "after-panic" {
				t.Fatalf("post-panic Authorize = (%q, %v)", tok, err)
			}
		})
	})

	t.Run("nil_request_and_url_error_stripped", func(t *testing.T) {
		t.Parallel()
		ts := NewTokenSource(Config{BaseURL: "http://user:secret@127.0.0.1:1", User: "u", Password: "p"})
		if strings.Contains(ts.baseURL, "secret") || strings.Contains(ts.safeBaseURL, "secret") {
			t.Fatalf("NewTokenSource retained userinfo in baseURL=%q safeBaseURL=%q", ts.baseURL, ts.safeBaseURL)
		}
		if _, err := ts.Authorize(t.Context(), nil); err == nil {
			t.Fatal("Authorize(nil) succeeded, want error")
		}
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://127.0.0.1:1/x", nil)
		_, err := ts.Authorize(t.Context(), req)
		if err == nil {
			t.Fatal("Authorize against dead port succeeded")
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			t.Fatalf("error still wraps *url.Error: %v", ue)
		}
	})

	t.Run("cross_origin_redirect_refused_without_credential_replay", func(t *testing.T) {
		t.Parallel()
		var evilHits atomic.Int32
		evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			evilHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer evil.Close()

		for _, code := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect, http.StatusFound} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, evil.URL+"/steal", code)
			}))

			// Both nil HTTPClient and caller HTTPClient with nil CheckRedirect must block.
			callerClient := &http.Client{Timeout: 5 * time.Second}
			for _, hc := range []*http.Client{nil, callerClient} {
				ts := NewTokenSource(Config{
					BaseURL:    srv.URL,
					User:       "ci-user",
					Password:   "super-secret-password",
					HTTPClient: hc,
				})
				req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/api/v1/info", nil)
				_, err := ts.Authorize(t.Context(), req)
				if err == nil {
					srv.Close()
					t.Fatalf("status %d cross-origin redirect succeeded, want error", code)
				}
			}
			if callerClient.CheckRedirect != nil {
				srv.Close()
				t.Fatal("NewTokenSource mutated caller HTTPClient.CheckRedirect")
			}
			srv.Close()
		}
		if evilHits.Load() != 0 {
			t.Fatalf("evil server received %d redirected requests, want 0", evilHits.Load())
		}
	})

	t.Run("same_origin_redirect_allowed_and_custom_policy_preserved", func(t *testing.T) {
		t.Parallel()
		var srvURL string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/sky/issuer/token":
				http.Redirect(w, r, srvURL+"/sky/issuer/v2/token", http.StatusTemporaryRedirect)
			case "/sky/issuer/v2/token":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"access_token":"redirected-tok","expires_in":3600}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()
		srvURL = srv.URL

		ts := NewTokenSource(Config{BaseURL: srv.URL, User: "u", Password: "p"})
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/api/v1/info", nil)
		tok, err := ts.Authorize(t.Context(), req)
		if err != nil || tok != "redirected-tok" {
			t.Fatalf("same-origin 307 Authorize = (%q, %v), want redirected-tok", tok, err)
		}

		customCalled := false
		customClient := &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				customCalled = true
				return http.ErrUseLastResponse
			},
		}
		tsCustom := NewTokenSource(Config{BaseURL: srv.URL, User: "u", Password: "p", HTTPClient: customClient})
		req2, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/api/v1/info", nil)
		_, _ = tsCustom.Authorize(t.Context(), req2)
		if !customCalled {
			t.Fatal("expected custom HTTPClient.CheckRedirect to be preserved")
		}
	})

	t.Run("strips_query_and_fragment_from_base_url", func(t *testing.T) {
		t.Parallel()
		var gotPath string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.RequestURI()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"clean-tok","expires_in":3600}`))
		}))
		defer srv.Close()

		ts := NewTokenSource(Config{BaseURL: srv.URL + "/?foo=bar#frag", User: "u", Password: "p"})
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/api/v1/info", nil)
		tok, err := ts.Authorize(t.Context(), req)
		if err != nil || tok != "clean-tok" {
			t.Fatalf("Authorize with query/frag BaseURL = (%q, %v), want clean-tok", tok, err)
		}
		if gotPath != "/sky/issuer/token" {
			t.Fatalf("token request URI = %q, want /sky/issuer/token", gotPath)
		}
	})
}

type syncWriter struct {
	mu  *sync.Mutex
	dst *strings.Builder
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.dst.Write(p)
}
