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

func TestProviderPowerActionsRetry429And503(t *testing.T) {
	t.Parallel()

	t.Run("redfish_reset_retries_429_and_succeeds", func(t *testing.T) {
		t.Parallel()
		var resetAttempts atomic.Int32
		var deletes atomic.Int32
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
				var body map[string]string
				_ = json.UnmarshalRead(r.Body, &body)
				if body["ResetType"] != "ForceOff" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if resetAttempts.Add(1) < 3 {
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(http.StatusTooManyRequests)
					return
				}
				w.WriteHeader(http.StatusNoContent)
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
		if err := sess.SetPowerStatus(fencing.WithCallerIdempotencyCheck(t.Context()), "1", "off"); err != nil {
			t.Fatalf("SetPowerStatus failed after 429 retries: %v", err)
		}
		if err := sess.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if resetAttempts.Load() != 3 {
			t.Fatalf("resetAttempts = %d, want 3", resetAttempts.Load())
		}
		if deletes.Load() != 1 {
			t.Fatalf("session deletes = %d, want 1", deletes.Load())
		}
	})

	t.Run("contabo_power_action_retries_429_and_never_retries_403", func(t *testing.T) {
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
				if stopAttempts.Add(1) < 2 {
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(http.StatusTooManyRequests)
					return
				}
				_, _ = w.Write([]byte(`{"data":[]}`))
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
		})
		if err != nil {
			t.Fatalf("connectContabo: %v", err)
		}
		defer func() { _ = sess.Close() }()

		if err := sess.SetPowerStatus(fencing.WithCallerIdempotencyCheck(t.Context()), "101", "off"); err != nil {
			t.Fatalf("contabo off 429 retry failed: %v", err)
		}
		if stopAttempts.Load() != 2 {
			t.Fatalf("contabo stopAttempts = %d, want 2", stopAttempts.Load())
		}
		if err := sess.SetPowerStatus(fencing.WithCallerIdempotencyCheck(t.Context()), "101", "on"); err == nil {
			t.Fatal("expected HTTP 403 error on contabo start")
		}
		if startAttempts.Load() != 1 {
			t.Fatalf("contabo startAttempts = %d, want 1 (must not retry 403)", startAttempts.Load())
		}
	})

	t.Run("datahub_power_action_retries_503_with_body_replay", func(t *testing.T) {
		t.Parallel()
		var actionAttempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/portal/vps/services/55":
				_, _ = w.Write([]byte(`{"data":{"id":55,"hostname":"dh-1","status":"running"}}`))
			case r.Method == http.MethodPost && r.URL.Path == "/portal/vps/services/55/action":
				var body map[string]string
				_ = json.UnmarshalRead(r.Body, &body)
				if body["action"] != "stop" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if actionAttempts.Add(1) < 2 {
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				_, _ = w.Write([]byte(`{"ok":true}`))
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

		if err := sess.SetPowerStatus(fencing.WithCallerIdempotencyCheck(t.Context()), "55", "off"); err != nil {
			t.Fatalf("datahub off 503 retry failed: %v", err)
		}
		if actionAttempts.Load() != 2 {
			t.Fatalf("datahub actionAttempts = %d, want 2", actionAttempts.Load())
		}
	})

	t.Run("virtualizor_power_action_retries_502", func(t *testing.T) {
		t.Parallel()
		var powerAttempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			act := r.URL.Query().Get("act")
			switch {
			case act == "listvs":
				_, _ = w.Write([]byte(`{"vs":{"77":{"vpsid":"77","hostname":"vz-1","status":1}}}`))
			case act == "poweroff" && r.URL.Query().Get("do") == "1":
				if powerAttempts.Add(1) < 2 {
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				_, _ = w.Write([]byte(`{"done":1}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		sess, err := connectVirtualizor(t.Context(), map[string]string{
			"api-url":  srv.URL,
			"api-key":  "vk",
			"api-pass": "vp",
			"insecure": "true",
			"action":   "off",
		})
		if err != nil {
			t.Fatalf("connectVirtualizor: %v", err)
		}
		defer func() { _ = sess.Close() }()

		if err := sess.SetPowerStatus(fencing.WithCallerIdempotencyCheck(t.Context()), "vz-1", "off"); err != nil {
			t.Fatalf("virtualizor off 502 retry failed: %v", err)
		}
		if powerAttempts.Load() != 2 {
			t.Fatalf("virtualizor powerAttempts = %d, want 2", powerAttempts.Load())
		}
	})
}
