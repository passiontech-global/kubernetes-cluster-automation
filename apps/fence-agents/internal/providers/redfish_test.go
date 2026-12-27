package providers

import (
	"bytes"
	json "encoding/json/v2"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/fence-agents/internal/fencing"
)

func writeTLSServerCA(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: srv.Certificate().Raw,
	})
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatalf("write ca pem: %v", err)
	}
	return path
}

func TestRedfishEndToEndActionsAndSessionCleanup(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	powerState := "On"
	var resets []string
	var logins, deletes atomic.Int32

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/redfish/v1/SessionService/Sessions":
			var creds map[string]string
			_ = json.UnmarshalRead(r.Body, &creds)
			if creds["UserName"] != "bmcadmin" || creds["Password"] != "bmcpass" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			n := logins.Add(1)
			w.Header().Set("X-Auth-Token", "rf-tok")
			w.Header().Set("Location", "/redfish/v1/SessionService/Sessions/1")
			w.WriteHeader(http.StatusCreated)
			_ = json.MarshalWrite(w, map[string]any{"Id": n})
		case r.Method == http.MethodDelete && r.URL.Path == "/redfish/v1/SessionService/Sessions/1":
			if r.Header.Get("X-Auth-Token") != "rf-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			deletes.Add(1)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/Systems":
			if r.Header.Get("X-Auth-Token") != "rf-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"Members":[{"@odata.id":"/redfish/v1/Systems/System.Embedded.1"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/Systems/System.Embedded.1":
			if r.Header.Get("X-Auth-Token") != "rf-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			mu.Lock()
			ps := powerState
			mu.Unlock()
			_ = json.MarshalWrite(w, map[string]any{
				"Id":         "System.Embedded.1",
				"HostName":   "bm-worker-01",
				"PowerState": ps,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/redfish/v1/Systems/System.Embedded.1/Actions/ComputerSystem.Reset":
			if r.Header.Get("X-Auth-Token") != "rf-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			var reqBody map[string]string
			_ = json.UnmarshalRead(r.Body, &reqBody)
			rt := reqBody["ResetType"]
			mu.Lock()
			resets = append(resets, rt)
			switch rt {
			case "ForceOff":
				powerState = "Off"
			case "On":
				powerState = "On"
			}
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	caFile := writeTLSServerCA(t, srv)
	spec := RedfishSpec()

	run := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		base := []string{
			"--api-url=" + srv.URL,
			"--login=bmcadmin",
			"--password=bmcpass",
			"--ca-file=" + caFile,
			"--power-wait=0",
			"--power-timeout=5",
		}
		code := fencing.Run(t.Context(), spec, append(base, args...), "test", nil, &out, &errBuf)
		return code, out.String(), errBuf.String()
	}

	// validate-all
	if code, _, errStr := run("-o", "validate-all"); code != fencing.ExitOK {
		t.Fatalf("validate-all failed: code=%d err=%s", code, errStr)
	}
	// monitor (creates + deletes session)
	if code, _, errStr := run("-o", "monitor"); code != fencing.ExitOK {
		t.Fatalf("monitor failed: code=%d err=%s", code, errStr)
	}
	// list
	if code, outStr, errStr := run("-o", "list"); code != fencing.ExitOK || !strings.Contains(outStr, "System.Embedded.1,bm-worker-01") {
		t.Fatalf("list failed: code=%d out=%q err=%s", code, outStr, errStr)
	}
	// status without --plug (auto-discovers single system)
	if code, outStr, errStr := run("-o", "status"); code != fencing.ExitOK || !strings.Contains(outStr, "Status: ON") {
		t.Fatalf("status (auto-discover) failed: code=%d out=%q err=%s", code, outStr, errStr)
	}
	// off without --plug (auto-discovers single system)
	if code, _, errStr := run("-o", "off"); code != fencing.ExitOK {
		t.Fatalf("off failed: code=%d err=%s", code, errStr)
	}
	if code, outStr, errStr := run("-o", "status", "--port=bm-worker-01"); code != fencing.ExitStatusOff || !strings.Contains(outStr, "Status: OFF") {
		t.Fatalf("status after off failed: code=%d out=%q err=%s", code, outStr, errStr)
	}
	// on with explicit --plug
	if code, _, errStr := run("-o", "on", "-n", "System.Embedded.1"); code != fencing.ExitOK {
		t.Fatalf("on failed: code=%d err=%s", code, errStr)
	}
	// reboot with OffConfirmCount=2 and RebootOffDwell
	if code, _, errStr := run("-o", "reboot", "--off-confirm-count=2", "--reboot-off-dwell=0.01"); code != fencing.ExitOK {
		t.Fatalf("reboot failed: code=%d err=%s", code, errStr)
	}

	mu.Lock()
	gotResets := append([]string(nil), resets...)
	mu.Unlock()
	wantResets := []string{"ForceOff", "On", "ForceOff", "On"}
	if strings.Join(gotResets, ",") != strings.Join(wantResets, ",") {
		t.Fatalf("resets = %v, want %v", gotResets, wantResets)
	}
	if logins.Load() == 0 || logins.Load() != deletes.Load() {
		t.Fatalf("Redfish session leak: logins=%d deletes=%d (must match)", logins.Load(), deletes.Load())
	}
}

func TestRedfishDefaultInsecureFalseAndErrorRedactionAndPathEscape(t *testing.T) {
	t.Parallel()

	const secretMarker = "BMC_INTERNAL_STACK_SECRET"
	var escapedPath string
	var mu sync.Mutex

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/redfish/v1/SessionService/Sessions":
			w.WriteHeader(http.StatusNotFound) // Basic Auth fallback
		case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/Systems":
			_, _ = w.Write([]byte(`{"Members":[{"@odata.id":"/redfish/v1/Systems/sys%2F1%3Fa%3Db"}]}`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/redfish/v1/Systems/"):
			_, _ = w.Write([]byte(`{"Id":"sys/1?a=b","HostName":"weird-node","PowerState":"On"}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/Actions/ComputerSystem.Reset"):
			mu.Lock()
			escapedPath = r.URL.EscapedPath()
			mu.Unlock()
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"` + secretMarker + `"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	spec := RedfishSpec()

	// Without --ca-file or --insecure=true, default insecure=false MUST fail TLS verify!
	var out, errBuf bytes.Buffer
	code := fencing.Run(t.Context(), spec, []string{
		"--api-url=" + srv.URL,
		"--username=u",
		"--password=p",
		"-o", "monitor",
		"--shell-timeout=2",
	}, "test", nil, &out, &errBuf)
	if code != fencing.ExitError {
		t.Fatalf("expected TLS verification failure by default (insecure=false), got code=%d", code)
	}

	// Invalid --insecure fails validate-all.
	errBuf.Reset()
	code = fencing.Run(t.Context(), spec, []string{
		"--api-url=" + srv.URL,
		"--username=u",
		"--password=p",
		"--insecure=definitely",
		"-o", "validate-all",
	}, "test", nil, &out, &errBuf)
	if code != fencing.ExitError {
		t.Fatalf("expected validate-all failure on invalid --insecure, got code=%d", code)
	}

	// With --ca-file, verify PathEscape and includeErrBody=false on reset error.
	caFile := writeTLSServerCA(t, srv)
	sess, err := connectRedfish(t.Context(), map[string]string{
		"api-url":  srv.URL,
		"username": "u",
		"password": "p",
		"ca-file":  caFile,
		"action":   "off",
	})
	if err != nil {
		t.Fatalf("connectRedfish: %v", err)
	}
	defer func() { _ = sess.Close() }()

	err = sess.SetPowerStatus(fencing.WithCallerIdempotencyCheck(t.Context()), "weird-node", "off")
	if err == nil {
		t.Fatal("expected HTTP 500 error from reset")
	}
	if strings.Contains(err.Error(), secretMarker) {
		t.Fatalf("redfish reset error leaked response body: %v", err)
	}
	if !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("expected HTTP 500 in error, got: %v", err)
	}
	wantPath := "/redfish/v1/Systems/" + url.PathEscape("sys/1?a=b") + "/Actions/ComputerSystem.Reset"
	mu.Lock()
	got := escapedPath
	mu.Unlock()
	if got != wantPath {
		t.Fatalf("escaped reset path = %q, want %q", got, wantPath)
	}
}

func TestProviderPowerActionsDoNotRetryMutations(t *testing.T) {
	t.Parallel()

	t.Run("redfish_reset_does_not_retry_429_502_503", func(t *testing.T) {
		t.Parallel()
		var resetAttempts atomic.Int32
		var deletes atomic.Int32
		var statusToReturn atomic.Int32
		statusToReturn.Store(http.StatusTooManyRequests)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/redfish/v1/SessionService/Sessions":
				w.Header().Set("X-Auth-Token", "tok-r")
				w.Header().Set("Location", "/redfish/v1/SessionService/Sessions/9")
				w.WriteHeader(http.StatusCreated)
			case r.Method == http.MethodDelete && r.URL.Path == "/redfish/v1/SessionService/Sessions/9":
				deletes.Add(1)
				w.WriteHeader(http.StatusNoContent)
			case r.Method == http.MethodPost && r.URL.Path == "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset":
				resetAttempts.Add(1)
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(int(statusToReturn.Load()))
			case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/Systems/1":
				_, _ = w.Write([]byte(`{"Id":"1","PowerState":"On"}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		sess, err := connectRedfish(t.Context(), map[string]string{
			"api-url":  srv.URL,
			"username": "u",
			"password": "p",
			"plug":     "1",
			"action":   "off",
		})
		if err != nil {
			t.Fatalf("connectRedfish: %v", err)
		}
		for _, code := range []int{http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable} {
			resetAttempts.Store(0)
			statusToReturn.Store(int32(code))
			if err := sess.SetPowerStatus(fencing.WithCallerIdempotencyCheck(t.Context()), "1", "off"); err == nil {
				t.Fatalf("expected HTTP %d error on redfish reset", code)
			}
			if got := resetAttempts.Load(); got != 1 {
				t.Fatalf("HTTP %d: redfish resetAttempts = %d, want 1", code, got)
			}
		}
		if err := sess.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if deletes.Load() != 1 {
			t.Fatalf("session deletes = %d, want 1", deletes.Load())
		}
	})

	t.Run("contabo_power_action_does_not_retry_429_502_503_403", func(t *testing.T) {
		t.Parallel()
		authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"access_token":"c-tok"}`))
		}))
		defer authSrv.Close()

		var stopAttempts, startAttempts atomic.Int32
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/compute/instances":
				_, _ = w.Write([]byte(`{"data":[{"instanceId":101,"name":"n1","status":"running"}]}`))
			case r.Method == http.MethodGet && r.URL.Path == "/compute/instances/101":
				_, _ = w.Write([]byte(`{"data":[{"instanceId":101,"name":"n1","status":"running"}]}`))
			case r.Method == http.MethodPost && r.URL.Path == "/compute/instances/101/actions/stop":
				stopAttempts.Add(1)
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
			case r.Method == http.MethodPost && r.URL.Path == "/compute/instances/101/actions/start":
				startAttempts.Add(1)
				w.WriteHeader(http.StatusForbidden)
			default:
				http.NotFound(w, r)
			}
		}))
		defer apiSrv.Close()

		sess, err := connectContabo(t.Context(), map[string]string{
			"api-url":       apiSrv.URL,
			"auth-url":      authSrv.URL,
			"client-id":     "cid",
			"client-secret": "csec",
			"username":      "u",
			"password":      "p",
			"action":        "off",
		})
		if err != nil {
			t.Fatalf("connectContabo: %v", err)
		}
		defer func() { _ = sess.Close() }()

		if err := sess.SetPowerStatus(fencing.WithCallerIdempotencyCheck(t.Context()), "101", "off"); err == nil {
			t.Fatal("expected HTTP 429 error on contabo stop")
		}
		if stopAttempts.Load() != 1 {
			t.Fatalf("contabo stopAttempts = %d, want 1 (must not retry 429)", stopAttempts.Load())
		}
		if err := sess.SetPowerStatus(fencing.WithCallerIdempotencyCheck(t.Context()), "101", "on"); err == nil {
			t.Fatal("expected HTTP 403 error on contabo start")
		}
		if startAttempts.Load() != 1 {
			t.Fatalf("contabo startAttempts = %d, want 1 (must not retry 403)", startAttempts.Load())
		}
	})

	t.Run("datahub_power_action_does_not_retry_503", func(t *testing.T) {
		t.Parallel()
		var actionAttempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/portal/vps/services/55":
				_, _ = w.Write([]byte(`{"data":{"id":55,"hostname":"dh-1","status":"running"}}`))
			case r.Method == http.MethodPost && r.URL.Path == "/portal/vps/services/55/action":
				actionAttempts.Add(1)
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusServiceUnavailable)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		sess, err := connectDatahub(t.Context(), map[string]string{
			"api-url": srv.URL,
			"api-key": "dk",
			"action":  "off",
		})
		if err != nil {
			t.Fatalf("connectDatahub: %v", err)
		}
		defer func() { _ = sess.Close() }()

		if err := sess.SetPowerStatus(fencing.WithCallerIdempotencyCheck(t.Context()), "55", "off"); err == nil {
			t.Fatal("expected HTTP 503 error on datahub stop")
		}
		if actionAttempts.Load() != 1 {
			t.Fatalf("datahub actionAttempts = %d, want 1", actionAttempts.Load())
		}
	})

	t.Run("virtualizor_power_action_does_not_retry_502", func(t *testing.T) {
		t.Parallel()
		var powerAttempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Query().Get("act") == "listvs" {
				_, _ = w.Write([]byte(`{"vs":{"77":{"vpsid":"77","hostname":"vz-1","status":1}}}`))
				return
			}
			if r.Method == http.MethodPost {
				powerAttempts.Add(1)
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()

		sess, err := connectVirtualizor(t.Context(), map[string]string{
			"api-url":  srv.URL,
			"api-key":  "vk",
			"api-pass": "vp",
			"action":   "off",
		})
		if err != nil {
			t.Fatalf("connectVirtualizor: %v", err)
		}
		defer func() { _ = sess.Close() }()

		if err := sess.SetPowerStatus(fencing.WithCallerIdempotencyCheck(t.Context()), "vz-1", "off"); err == nil {
			t.Fatal("expected HTTP 502 error on virtualizor poweroff")
		}
		if powerAttempts.Load() != 1 {
			t.Fatalf("virtualizor powerAttempts = %d, want 1 (must not retry 502 or fall back to GET)", powerAttempts.Load())
		}
	})
}

func TestRedfishBasicAuthFallbackOnSessionFull(t *testing.T) {
	t.Parallel()

	newBMC := func(t *testing.T, sessionStatus int, sessionBody string) (*httptest.Server, *atomic.Int32, *[]string, *sync.Mutex) {
		t.Helper()
		var mu sync.Mutex
		powerState := "On"
		var resets []string
		var basicCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/redfish/v1/SessionService/Sessions":
				w.WriteHeader(sessionStatus)
				if sessionBody != "" {
					_, _ = w.Write([]byte(sessionBody))
				}
			case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/Systems":
				u, p, ok := r.BasicAuth()
				if !ok || u != "bmcadmin" || p != "bmcpass" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				basicCalls.Add(1)
				_, _ = w.Write([]byte(`{"Members":[{"@odata.id":"/redfish/v1/Systems/1"}]}`))
			case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/Systems/1":
				u, p, ok := r.BasicAuth()
				if !ok || u != "bmcadmin" || p != "bmcpass" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				basicCalls.Add(1)
				mu.Lock()
				ps := powerState
				mu.Unlock()
				_ = json.MarshalWrite(w, map[string]any{"Id": "1", "HostName": "bm-1", "PowerState": ps})
			case r.Method == http.MethodPost && r.URL.Path == "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset":
				u, p, ok := r.BasicAuth()
				if !ok || u != "bmcadmin" || p != "bmcpass" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				basicCalls.Add(1)
				var body map[string]string
				_ = json.UnmarshalRead(r.Body, &body)
				rt := body["ResetType"]
				mu.Lock()
				resets = append(resets, rt)
				if rt == "ForceOff" {
					powerState = "Off"
				} else if rt == "On" {
					powerState = "On"
				}
				mu.Unlock()
				w.WriteHeader(http.StatusNoContent)
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)
		return srv, &basicCalls, &resets, &mu
	}

	t.Run("503_off_falls_back_with_plug_and_warns", func(t *testing.T) {
		t.Parallel()
		srv, basicCalls, resets, mu := newBMC(t, http.StatusServiceUnavailable, "")
		var out, errBuf bytes.Buffer
		code := fencing.Run(t.Context(), RedfishSpec(), []string{
			"--api-url=" + srv.URL,
			"--username=bmcadmin",
			"--password=bmcpass",
			"--plug=1",
			"--power-wait=0",
			"--power-timeout=3",
			"-o", "off",
		}, "test", nil, &out, &errBuf)
		if code != fencing.ExitOK {
			t.Fatalf("expected ExitOK via Basic Auth fallback on 503, got %d (stderr=%q)", code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "Basic Auth") {
			t.Fatalf("expected Basic Auth fallback warning on stderr, got %q", errBuf.String())
		}
		if basicCalls.Load() == 0 {
			t.Fatal("expected Basic Auth calls during fallback")
		}
		mu.Lock()
		gotResets := append([]string(nil), (*resets)...)
		mu.Unlock()
		if strings.Join(gotResets, ",") != "ForceOff" {
			t.Fatalf("resets = %v, want [ForceOff]", gotResets)
		}
	})

	t.Run("400_SessionLimitExceeded_reboot_auto_discover_falls_back", func(t *testing.T) {
		t.Parallel()
		srv, _, resets, mu := newBMC(t, http.StatusBadRequest, `{"error":{"code":"Base.1.0.SessionLimitExceeded"}}`)
		var out, errBuf bytes.Buffer
		code := fencing.Run(t.Context(), RedfishSpec(), []string{
			"--api-url=" + srv.URL,
			"--username=bmcadmin",
			"--password=bmcpass",
			"--power-wait=0",
			"--power-timeout=3",
			"-o", "reboot",
		}, "test", nil, &out, &errBuf)
		if code != fencing.ExitOK {
			t.Fatalf("expected ExitOK via Basic Auth fallback on SessionLimitExceeded, got %d (stderr=%q)", code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "Basic Auth") {
			t.Fatalf("expected Basic Auth fallback warning on stderr, got %q", errBuf.String())
		}
		mu.Lock()
		gotResets := append([]string(nil), (*resets)...)
		mu.Unlock()
		if strings.Join(gotResets, ",") != "ForceOff,On" {
			t.Fatalf("resets = %v, want [ForceOff On]", gotResets)
		}
	})

	t.Run("non_emergency_actions_do_not_fall_back", func(t *testing.T) {
		t.Parallel()
		srv, basicCalls, _, _ := newBMC(t, http.StatusServiceUnavailable, "")
		for _, act := range []string{"monitor", "status", "on"} {
			var out, errBuf bytes.Buffer
			code := fencing.Run(t.Context(), RedfishSpec(), []string{
				"--api-url=" + srv.URL,
				"--username=bmcadmin",
				"--password=bmcpass",
				"--plug=1",
				"--power-wait=0",
				"-o", act,
			}, "test", nil, &out, &errBuf)
			if code != fencing.ExitError {
				t.Fatalf("action %s: expected ExitError on 503 session-full, got %d", act, code)
			}
		}
		if got := basicCalls.Load(); got != 0 {
			t.Fatalf("non-emergency actions must not fall back to Basic Auth, got %d Basic Auth calls", got)
		}
	})
}
