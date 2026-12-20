package fenceprobe

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func writeRedfishCAPEM(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	cert := srv.Certificate()
	if cert == nil {
		t.Fatal("httptest TLS server has nil certificate")
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: cert.Raw,
	})
	path := filepath.Join(t.TempDir(), "bmc-ca.pem")
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("write ca pem: %v", err)
	}
	return path
}

func TestParseInsecureFlagDefaultFalse(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw     string
		want    bool
		wantErr bool
	}{
		{"", false, false},
		{"false", false, false},
		{"0", false, false},
		{"no", false, false},
		{"off", false, false},
		{"  FALSE ", false, false},
		{"true", true, false},
		{"1", true, false},
		{"yes", true, false},
		{"on", true, false},
		{"maybe", false, true},
		{"2", false, true},
	}
	for _, tc := range cases {
		got, err := ParseInsecureFlagDefaultFalse(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseInsecureFlagDefaultFalse(%q) = (%v, nil), want error", tc.raw, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("ParseInsecureFlagDefaultFalse(%q) = (%v, %v), want (%v, nil)", tc.raw, got, err, tc.want)
		}
	}
}

func TestHTTPRetryBoundedTransientAndNever4xx(t *testing.T) {
	t.Parallel()

	t.Run("retries_429_502_503_up_to_3_attempts_with_body_replay", func(t *testing.T) {
		t.Parallel()
		for _, status := range []int{http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable} {
			var attempts atomic.Int32
			var bodies []string
			var mu sync.Mutex
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := attempts.Add(1)
				var payload map[string]string
				_ = json.UnmarshalRead(r.Body, &payload)
				mu.Lock()
				bodies = append(bodies, payload["action"])
				mu.Unlock()
				if n < 3 {
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(status)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"ok":true}`))
			}))
			defer srv.Close()

			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/act", strings.NewReader(`{"action":"reset"}`))
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			code, obj, err := DoJSONObject(srv.Client(), req, DefaultMaxBodyBytes, false)
			if err != nil {
				t.Fatalf("status=%d: expected retry success on 3rd attempt, got code=%d err=%v", status, code, err)
			}
			if attempts.Load() != 3 {
				t.Fatalf("status=%d: attempts=%d, want 3", status, attempts.Load())
			}
			if obj["ok"] != true {
				t.Fatalf("status=%d: unexpected obj=%v", status, obj)
			}
			mu.Lock()
			if len(bodies) != 3 || bodies[0] != "reset" || bodies[1] != "reset" || bodies[2] != "reset" {
				t.Fatalf("status=%d: body not replayed across retries: %v", status, bodies)
			}
			mu.Unlock()
		}
	})

	t.Run("stops_after_3_attempts_on_persistent_503", func(t *testing.T) {
		t.Parallel()
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts.Add(1)
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		code, _, err := DoJSONObject(srv.Client(), req, DefaultMaxBodyBytes, false)
		if err == nil || code != http.StatusServiceUnavailable {
			t.Fatalf("expected HTTP 503 error, got code=%d err=%v", code, err)
		}
		if attempts.Load() != 3 {
			t.Fatalf("attempts=%d, want 3", attempts.Load())
		}
	})

	t.Run("never_retries_400_401_403_404", func(t *testing.T) {
		t.Parallel()
		for _, status := range []int{
			http.StatusBadRequest,
			http.StatusUnauthorized,
			http.StatusForbidden,
			http.StatusNotFound,
		} {
			var attempts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				attempts.Add(1)
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(status)
			}))
			defer srv.Close()

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			code, _, err := DoJSONObject(srv.Client(), req, DefaultMaxBodyBytes, false)
			if err == nil || code != status {
				t.Fatalf("status=%d: got code=%d err=%v", status, code, err)
			}
			if attempts.Load() != 1 {
				t.Fatalf("status=%d: attempts=%d, want 1 (must NEVER retry)", status, attempts.Load())
			}
		}
	})

	t.Run("honors_retry_after_and_caps_by_context_deadline", func(t *testing.T) {
		t.Parallel()
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts.Add(1)
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		defer srv.Close()

		ctx, cancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
		defer cancel()
		start := time.Now()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		code, _, err := DoJSONObject(srv.Client(), req, DefaultMaxBodyBytes, false)
		elapsed := time.Since(start)
		if err == nil || code != http.StatusTooManyRequests {
			t.Fatalf("expected HTTP 429 error, got code=%d err=%v", code, err)
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("Retry-After: 60 was not bounded by 120ms ctx deadline; elapsed=%v", elapsed)
		}
		if attempts.Load() != 1 {
			t.Fatalf("expected 1 attempt when Retry-After exceeds remaining deadline, got %d", attempts.Load())
		}
	})

	t.Run("honors_short_retry_after_http_date_and_seconds", func(t *testing.T) {
		t.Parallel()
		now := time.Now().UTC().Truncate(time.Second)
		hdr := http.Header{"Retry-After": []string{now.Add(2 * time.Second).Format(http.TimeFormat)}}
		d, ok := ParseRetryAfter(hdr, now)
		if !ok || d != 2*time.Second {
			t.Fatalf("ParseRetryAfter HTTP-date = (%v, %v), want (2s, true)", d, ok)
		}

		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if attempts.Add(1) == 1 {
				w.Header().Set("Retry-After", "0.05")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer srv.Close()

		start := time.Now()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		_, obj, err := DoJSONObject(srv.Client(), req, DefaultMaxBodyBytes, false)
		elapsed := time.Since(start)
		if err != nil || obj["ok"] != true {
			t.Fatalf("expected success after Retry-After 0.05s, got obj=%v err=%v", obj, err)
		}
		if elapsed < 40*time.Millisecond {
			t.Fatalf("expected sleep honoring Retry-After 0.05s, elapsed=%v", elapsed)
		}
		if attempts.Load() != 2 {
			t.Fatalf("attempts=%d, want 2", attempts.Load())
		}
	})

	t.Run("retries_transport_error", func(t *testing.T) {
		t.Parallel()
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if attempts.Add(1) == 1 {
				if hj, ok := w.(http.Hijacker); ok {
					conn, _, err := hj.Hijack()
					if err == nil {
						_ = conn.Close()
						return
					}
				}
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer srv.Close()

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		_, obj, err := DoJSONObject(srv.Client(), req, DefaultMaxBodyBytes, false)
		if err != nil || obj["ok"] != true {
			t.Fatalf("expected transport retry success, got obj=%v err=%v", obj, err)
		}
		if attempts.Load() != 2 {
			t.Fatalf("attempts=%d, want 2", attempts.Load())
		}
	})
}

func TestRedfishTLSDefaultsAndCustomCA(t *testing.T) {
	t.Parallel()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/redfish/v1/SessionService/Sessions":
			w.Header().Set("X-Auth-Token", "tok-tls")
			w.Header().Set("Location", "/redfish/v1/SessionService/Sessions/1")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"Id":"1"}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/redfish/v1/SessionService/Sessions/1":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/Systems":
			_, _ = w.Write([]byte(`{"Members":[{"@odata.id":"/redfish/v1/Systems/System.Embedded.1"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/Systems/System.Embedded.1":
			_, _ = w.Write([]byte(`{"Id":"System.Embedded.1","HostName":"bm-node-1","PowerState":"On"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Default Insecure="" MUST default to false and reject untrusted self-signed cert.
	rcDefault, err := NewRedfishClient(RedfishConfig{
		BaseURL:  srv.URL,
		Username: "admin",
		Password: "secret",
		Timeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewRedfishClient default: %v", err)
	}
	defer func() { _ = rcDefault.Close() }()
	if err := rcDefault.CheckAuth(t.Context()); err == nil {
		t.Fatal("expected TLS verification failure when Insecure is omitted (default false)")
	}

	// Custom CAFile verifies the TLS server cleanly without Insecure.
	caPath := writeRedfishCAPEM(t, srv)
	var warnBuf bytes.Buffer
	rcCA, err := NewRedfishClient(RedfishConfig{
		BaseURL:       srv.URL,
		Username:      "admin",
		Password:      "secret",
		CAFile:        caPath,
		Timeout:       5 * time.Second,
		WarningWriter: &warnBuf,
	})
	if err != nil {
		t.Fatalf("NewRedfishClient with CAFile: %v", err)
	}
	readiness, err := rcCA.ProbeReadiness(t.Context())
	if err != nil {
		t.Fatalf("ProbeReadiness with CAFile: %v", err)
	}
	if err := rcCA.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if warnBuf.Len() != 0 {
		t.Fatalf("unexpected warning when using CAFile: %q", warnBuf.String())
	}
	if readiness.PowerState != PowerOn || readiness.SystemsCount != 1 || readiness.SessionFull {
		t.Fatalf("unexpected readiness: %+v", readiness)
	}
	wantNotAfter := srv.Certificate().NotAfter
	if !readiness.CertNotAfter.Equal(wantNotAfter) {
		t.Fatalf("CertNotAfter = %v, want %v", readiness.CertNotAfter, wantNotAfter)
	}

	// Explicit Insecure="true" emits warning and connects.
	warnBuf.Reset()
	rcInsecure, err := NewRedfishClient(RedfishConfig{
		BaseURL:       srv.URL,
		Username:      "admin",
		Password:      "secret",
		Insecure:      "true",
		Timeout:       5 * time.Second,
		WarningWriter: &warnBuf,
	})
	if err != nil {
		t.Fatalf("NewRedfishClient insecure=true: %v", err)
	}
	defer func() { _ = rcInsecure.Close() }()
	if !strings.Contains(warnBuf.String(), "TLS certificate verification is disabled") {
		t.Fatalf("expected insecure warning, got %q", warnBuf.String())
	}
	if err := rcInsecure.CheckAuth(t.Context()); err != nil {
		t.Fatalf("CheckAuth insecure=true: %v", err)
	}

	// Invalid Insecure value fails closed.
	if _, err := NewRedfishClient(RedfishConfig{
		BaseURL:  srv.URL,
		Insecure: "bogus",
	}); err == nil {
		t.Fatal("expected error for invalid Insecure value")
	}
}

func TestRedfishSessionLifecycleAndBasicAuthFallback(t *testing.T) {
	t.Parallel()

	t.Run("session_login_and_mandatory_delete_on_close_idempotent", func(t *testing.T) {
		t.Parallel()
		var loginCount, deleteCount atomic.Int32
		var deletedToken string
		var mu sync.Mutex

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/redfish/v1/SessionService/Sessions":
				loginCount.Add(1)
				var creds map[string]string
				_ = json.UnmarshalRead(r.Body, &creds)
				if creds["UserName"] != "root" || creds["Password"] != "calvin" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				w.Header().Set("X-Auth-Token", "sess-tok-42")
				w.Header().Set("Location", "/redfish/v1/SessionService/Sessions/42")
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"Id":"42"}`))
			case r.Method == http.MethodDelete && r.URL.Path == "/redfish/v1/SessionService/Sessions/42":
				deleteCount.Add(1)
				mu.Lock()
				deletedToken = r.Header.Get("X-Auth-Token")
				mu.Unlock()
				w.WriteHeader(http.StatusNoContent)
			case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/Systems":
				if r.Header.Get("X-Auth-Token") != "sess-tok-42" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				_, _ = w.Write([]byte(`{"Members":[{"@odata.id":"/redfish/v1/Systems/1"}]}`))
			case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/Systems/1":
				if r.Header.Get("X-Auth-Token") != "sess-tok-42" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				_, _ = w.Write([]byte(`{"Id":"1","HostName":"worker-bm-01","Name":"Dell PowerEdge","PowerState":"Off"}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		rc, err := NewRedfishClient(RedfishConfig{
			BaseURL:    srv.URL + "/redfish/v1", // also verifies /redfish/v1 suffix normalization
			Username:   "root",
			Password:   "calvin",
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("NewRedfishClient: %v", err)
		}

		// Auto-discover single system when SystemID and arg are empty.
		st, err := rc.SystemStatus(t.Context(), "")
		if err != nil || st != PowerOff {
			t.Fatalf("SystemStatus = (%q, %v), want (off, nil)", st, err)
		}
		// StatusLister ListInstances + GetPowerStatus by HostName.
		insts, err := rc.ListInstances(t.Context())
		if err != nil || len(insts) != 1 || insts[0].ID != "1" || insts[0].Alias != "worker-bm-01" {
			t.Fatalf("ListInstances = (%+v, %v)", insts, err)
		}
		st2, err := rc.GetPowerStatus(t.Context(), "worker-bm-01")
		if err != nil || st2 != PowerOff {
			t.Fatalf("GetPowerStatus(hostname) = (%q, %v), want (off, nil)", st2, err)
		}

		if err := rc.Close(); err != nil {
			t.Fatalf("first Close: %v", err)
		}
		// Second Close must be idempotent (no duplicate DELETE).
		if err := rc.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
		if loginCount.Load() != 1 {
			t.Fatalf("loginCount = %d, want 1", loginCount.Load())
		}
		if deleteCount.Load() != 1 {
			t.Fatalf("deleteCount = %d, want 1", deleteCount.Load())
		}
		mu.Lock()
		gotTok := deletedToken
		mu.Unlock()
		if gotTok != "sess-tok-42" {
			t.Fatalf("DELETE X-Auth-Token = %q, want sess-tok-42", gotTok)
		}
	})

	t.Run("basic_auth_fallback_on_404_405_501", func(t *testing.T) {
		t.Parallel()
		for _, fallbackStatus := range []int{http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented} {
			var deleteCalled atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/redfish/v1/SessionService/Sessions":
					w.WriteHeader(fallbackStatus)
				case r.Method == http.MethodDelete:
					deleteCalled.Add(1)
					w.WriteHeader(http.StatusNoContent)
				case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/Systems":
					u, p, ok := r.BasicAuth()
					if !ok || u != "admin" || p != "pass" {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					_, _ = w.Write([]byte(`{"Members":[{"@odata.id":"/redfish/v1/Systems/Self"}]}`))
				case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/Systems/Self":
					u, p, ok := r.BasicAuth()
					if !ok || u != "admin" || p != "pass" {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					_, _ = w.Write([]byte(`{"Id":"Self","PowerState":"On"}`))
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			rc, err := NewRedfishClient(RedfishConfig{
				BaseURL:    srv.URL,
				Username:   "admin",
				Password:   "pass",
				HTTPClient: srv.Client(),
			})
			if err != nil {
				t.Fatalf("status=%d: NewRedfishClient: %v", fallbackStatus, err)
			}
			st, err := rc.SystemStatus(t.Context(), "")
			if err != nil || st != PowerOn {
				t.Fatalf("status=%d: SystemStatus = (%q, %v), want (on, nil)", fallbackStatus, st, err)
			}
			if err := rc.Close(); err != nil {
				t.Fatalf("status=%d: Close: %v", fallbackStatus, err)
			}
			if deleteCalled.Load() != 0 {
				t.Fatalf("status=%d: unexpected DELETE during Basic Auth fallback", fallbackStatus)
			}
		}
	})

	t.Run("probe_readiness_detects_session_table_full_and_cert_expiry", func(t *testing.T) {
		t.Parallel()
		for _, fullStatus := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost && r.URL.Path == "/redfish/v1/SessionService/Sessions" {
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(fullStatus)
					_, _ = w.Write([]byte(`{"error":{"message":"Maximum number of sessions reached"}}`))
					return
				}
				http.NotFound(w, r)
			}))
			defer srv.Close()

			caPath := writeRedfishCAPEM(t, srv)
			rc, err := NewRedfishClient(RedfishConfig{
				BaseURL:  srv.URL,
				Username: "admin",
				Password: "secret",
				CAFile:   caPath,
				Timeout:  5 * time.Second,
			})
			if err != nil {
				t.Fatalf("status=%d: NewRedfishClient: %v", fullStatus, err)
			}
			defer func() { _ = rc.Close() }()

			readiness, err := rc.ProbeReadiness(t.Context())
			if err == nil {
				t.Fatalf("status=%d: expected ProbeReadiness error on session full", fullStatus)
			}
			if !readiness.SessionFull {
				t.Fatalf("status=%d: expected SessionFull=true, got %+v", fullStatus, readiness)
			}
			if !readiness.CertNotAfter.Equal(srv.Certificate().NotAfter) {
				t.Fatalf("status=%d: expected leaf CertNotAfter=%v even on session full, got %v",
					fullStatus, srv.Certificate().NotAfter, readiness.CertNotAfter)
			}
		}
	})

	t.Run("probe_readiness_detects_http_400_session_limit_exceeded", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name     string
			loginSt  int
			loginErr string
			sysSt    int
			sysErr   string
			wantFull bool
		}{
			{
				name:     "login_400_SessionLimitExceeded",
				loginSt:  http.StatusBadRequest,
				loginErr: `{"error":{"@Message.ExtendedInfo":[{"MessageId":"Base.1.8.SessionLimitExceeded"}]}}`,
				wantFull: true,
			},
			{
				name:     "login_400_other_error",
				loginSt:  http.StatusBadRequest,
				loginErr: `{"error":{"@Message.ExtendedInfo":[{"MessageId":"Base.1.8.PropertyMissing"}]}}`,
				wantFull: false,
			},
			{
				name:     "systems_400_SessionLimitExceeded",
				loginSt:  http.StatusNotFound, // Basic Auth fallback
				sysSt:    http.StatusBadRequest,
				sysErr:   `{"error":{"message":"SessionLimitExceeded on iDRAC"}}`,
				wantFull: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch {
					case r.Method == http.MethodPost && r.URL.Path == "/redfish/v1/SessionService/Sessions":
						w.WriteHeader(tc.loginSt)
						if tc.loginErr != "" {
							_, _ = w.Write([]byte(tc.loginErr))
						}
					case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/Systems":
						w.WriteHeader(tc.sysSt)
						if tc.sysErr != "" {
							_, _ = w.Write([]byte(tc.sysErr))
						}
					default:
						http.NotFound(w, r)
					}
				}))
				defer srv.Close()

				rc, err := NewRedfishClient(RedfishConfig{
					BaseURL:    srv.URL,
					Username:   "admin",
					Password:   "secret",
					HTTPClient: srv.Client(),
					Timeout:    5 * time.Second,
				})
				if err != nil {
					t.Fatalf("NewRedfishClient: %v", err)
				}
				defer func() { _ = rc.Close() }()

				readiness, err := rc.ProbeReadiness(t.Context())
				if err == nil {
					t.Fatal("expected ProbeReadiness error on HTTP 400")
				}
				if readiness.SessionFull != tc.wantFull {
					t.Fatalf("SessionFull = %v, want %v (err=%v)", readiness.SessionFull, tc.wantFull, err)
				}
				if strings.Contains(err.Error(), "SessionLimitExceeded") {
					t.Fatalf("raw 400 body leaked into error string: %v", err)
				}
			})
		}
	})

	t.Run("multi_system_requires_explicit_id_and_transitional_fails_closed", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/redfish/v1/SessionService/Sessions":
				w.WriteHeader(http.StatusNotFound) // Basic Auth fallback
			case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/Systems":
				_, _ = w.Write([]byte(`{"Members":[{"@odata.id":"/redfish/v1/Systems/blade-1"},{"@odata.id":"/redfish/v1/Systems/blade-2"}]}`))
			case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/Systems/blade-1":
				_, _ = w.Write([]byte(`{"Id":"blade-1","PowerState":"PoweringOff"}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		rc, err := NewRedfishClient(RedfishConfig{
			BaseURL:    srv.URL,
			Username:   "u",
			Password:   "p",
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("NewRedfishClient: %v", err)
		}
		defer func() { _ = rc.Close() }()

		if _, err := rc.SystemStatus(t.Context(), ""); err == nil || !strings.Contains(err.Error(), "multiple systems") {
			t.Fatalf("expected multiple systems error when SystemID empty, got %v", err)
		}
		if st, err := rc.SystemStatus(t.Context(), "blade-1"); err == nil || st != PowerUnknown {
			t.Fatalf("expected PowerUnknown error for transitional PoweringOff, got (%q, %v)", st, err)
		}
	})

	t.Run("rejects_cross_origin_session_location", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/redfish/v1/SessionService/Sessions" {
				w.Header().Set("X-Auth-Token", "tok")
				w.Header().Set("Location", "https://evil.example.com/redfish/v1/SessionService/Sessions/1")
				w.WriteHeader(http.StatusCreated)
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()

		rc, err := NewRedfishClient(RedfishConfig{
			BaseURL:    srv.URL,
			Username:   "u",
			Password:   "p",
			HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("NewRedfishClient: %v", err)
		}
		defer func() { _ = rc.Close() }()

		if err := rc.CheckAuth(t.Context()); err == nil || !strings.Contains(err.Error(), "cross-origin") {
			t.Fatalf("expected cross-origin session URI rejection, got %v", err)
		}
	})
}
