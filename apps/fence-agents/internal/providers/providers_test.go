package providers

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/fence-agents/internal/fencing"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fenceprobe"
)

// TestContaboPostThenGetNotSticky verifies that issuing a POST power action
// (stop/start) followed by GET instance status polls sends exact POST then GET
// HTTP methods — proving zero sticky-POST pycurl regression.
func TestContaboPostThenGetNotSticky(t *testing.T) {
	var mu sync.Mutex
	var reqLog []string
	instanceStatus := "running"

	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "want POST", http.StatusMethodNotAllowed)
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"tok-123"}`))
	}))
	defer authSrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		reqLog = append(reqLog, r.Method+" "+r.URL.Path)
		st := instanceStatus
		mu.Unlock()

		switch {
		case r.URL.Path == "/compute/instances" && r.Method == http.MethodGet:
			_ = json.MarshalWrite(w, map[string]any{
				"_pagination": map[string]any{"totalPages": 1},
				"data": []map[string]any{
					{
						"instanceId":  3507437,
						"name":        "vmi3507437",
						"displayName": "vmi3507437",
						"status":      st,
						"ipConfig":    map[string]any{"v4": map[string]any{"ip": "147.93.159.10"}},
					},
				},
			})
		case r.URL.Path == "/compute/instances/3507437" && r.Method == http.MethodGet:
			_ = json.MarshalWrite(w, map[string]any{
				"data": []map[string]any{
					{"instanceId": 3507437, "name": "vmi3507437", "status": st},
				},
			})
		case r.URL.Path == "/compute/instances/3507437/actions/stop" && r.Method == http.MethodPost:
			mu.Lock()
			instanceStatus = "stopped"
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		case r.URL.Path == "/compute/instances/3507437/actions/start" && r.Method == http.MethodPost:
			mu.Lock()
			instanceStatus = "running"
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		default:
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusBadRequest)
		}
	}))
	defer apiSrv.Close()

	sess, err := ContaboSpec().Connect(t.Context(), map[string]string{
		"api-url":       apiSrv.URL,
		"auth-url":      authSrv.URL,
		"client-id":     "cid",
		"client-secret": "csec",
		"username":      "user",
		"password":      "pw",
		"shell-timeout": "5",
	})
	if err != nil {
		t.Fatalf("Contabo connect: %v", err)
	}
	defer func() { _ = sess.Close() }()

	if err := sess.SetPowerStatus(t.Context(), "vmi3507437", "off"); err != nil {
		t.Fatalf("SetPowerStatus off: %v", err)
	}
	st, err := sess.GetPowerStatus(t.Context(), "3507437")
	if err != nil || st != fencing.PowerOff {
		t.Fatalf("GetPowerStatus after off = (%q, %v)", st, err)
	}
	if err := sess.SetPowerStatus(t.Context(), "147.93.159.10", "on"); err != nil {
		t.Fatalf("SetPowerStatus on by IP: %v", err)
	}
	st, err = sess.GetPowerStatus(t.Context(), "vmi3507437")
	if err != nil || st != fencing.PowerOn {
		t.Fatalf("GetPowerStatus after on = (%q, %v)", st, err)
	}

	mu.Lock()
	logJoined := strings.Join(reqLog, " | ")
	mu.Unlock()
	if !strings.Contains(logJoined, "POST /compute/instances/3507437/actions/stop | GET /compute/instances/3507437") {
		t.Fatalf("expected non-sticky POST then GET, got: %s", logJoined)
	}
}

func TestDatahubPostThenGetAndIPResolution(t *testing.T) {
	var mu sync.Mutex
	var reqLog []string
	powerState := "running"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tmc-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		reqLog = append(reqLog, r.Method+" "+r.URL.Path)
		ps := powerState
		mu.Unlock()

		switch {
		case r.URL.Path == "/portal/vps/services" && r.Method == http.MethodGet:
			_ = json.MarshalWrite(w, map[string]any{
				"items": []map[string]any{
					{
						"vpsid":       52,
						"hostname":    "datahub-gsw-worker-nonprod-01",
						"ips":         []string{"103.186.101.23"},
						"power_state": ps,
						"status":      1,
					},
				},
				"total": 1,
			})
		case r.URL.Path == "/portal/vps/services/52" && r.Method == http.MethodGet:
			_ = json.MarshalWrite(w, map[string]any{
				"vpsid":       52,
				"hostname":    "datahub-gsw-worker-nonprod-01",
				"ips":         []string{"103.186.101.23"},
				"power_state": ps,
			})
		case r.URL.Path == "/portal/vps/services/52/action" && r.Method == http.MethodPost:
			var body map[string]string
			_ = json.UnmarshalRead(r.Body, &body)
			mu.Lock()
			if body["action"] == "stop" {
				powerState = "stopped"
			} else if body["action"] == "start" {
				powerState = "running"
			}
			mu.Unlock()
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.Error(w, "bad "+r.Method+" "+r.URL.Path, http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	sess, err := DatahubSpec().Connect(t.Context(), map[string]string{
		"api-url":       srv.URL,
		"api-key":       "tmc-secret",
		"shell-timeout": "5",
	})
	if err != nil {
		t.Fatalf("Datahub connect: %v", err)
	}
	defer func() { _ = sess.Close() }()

	if err := sess.SetPowerStatus(t.Context(), "103.186.101.23", "off"); err != nil {
		t.Fatalf("SetPowerStatus off: %v", err)
	}
	st, err := sess.GetPowerStatus(t.Context(), "52")
	if err != nil || st != fencing.PowerOff {
		t.Fatalf("GetPowerStatus after off = (%q, %v)", st, err)
	}

	mu.Lock()
	logJoined := strings.Join(reqLog, " | ")
	mu.Unlock()
	if !strings.Contains(logJoined, "POST /portal/vps/services/52/action | GET /portal/vps/services/52") {
		t.Fatalf("expected non-sticky POST then GET, got: %s", logJoined)
	}
}

func TestVirtualizorLifecycle(t *testing.T) {
	status := "1"
	var sawPoweroffPOST bool
	var poweroffRawQuery string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
		}
		getParam := func(k string) string {
			if r.Method == http.MethodPost {
				return r.PostForm.Get(k)
			}
			return r.URL.Query().Get(k)
		}
		if getParam("apikey") != "vk" || getParam("apipass") != "vp" || getParam("api") != "json" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		switch getParam("act") {
		case "listvs":
			_ = json.MarshalWrite(w, map[string]any{
				"vs": map[string]any{
					"54": map[string]any{
						"vpsid":    "54",
						"hostname": "datahub-gsw-controller-nonprod-01",
						"ips":      map[string]any{"0": "103.186.101.25"},
					},
				},
			})
		case "start":
			if getParam("do") == "1" {
				status = "1"
				_, _ = w.Write([]byte(`{"done":true}`))
				return
			}
			_ = json.MarshalWrite(w, map[string]any{"status": status})
		case "poweroff":
			if r.Method == http.MethodPost {
				sawPoweroffPOST = true
				poweroffRawQuery = r.URL.RawQuery
			}
			if getParam("do") == "1" {
				status = "0"
				_, _ = w.Write([]byte(`{"done":true}`))
				return
			}
			http.Error(w, "missing do=1", http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	sess, err := VirtualizorSpec().Connect(t.Context(), map[string]string{
		"api-url":       srv.URL,
		"api-key":       "vk",
		"api-pass":      "vp",
		"insecure":      "true",
		"shell-timeout": "5",
	})
	if err != nil {
		t.Fatalf("Virtualizor connect: %v", err)
	}
	defer func() { _ = sess.Close() }()

	if err := sess.SetPowerStatus(t.Context(), "datahub-gsw-controller-nonprod-01", "off"); err != nil {
		t.Fatalf("poweroff: %v", err)
	}
	if !sawPoweroffPOST || poweroffRawQuery != "" {
		t.Fatalf("expected poweroff via POST with empty query string, got post=%v rawQuery=%q", sawPoweroffPOST, poweroffRawQuery)
	}
	st, err := sess.GetPowerStatus(t.Context(), "103.186.101.25")
	if err != nil || st != fencing.PowerOff {
		t.Fatalf("GetPowerStatus after poweroff = (%q, %v)", st, err)
	}
	outlets, err := sess.List(t.Context())
	if err != nil || len(outlets) != 1 || outlets[0].ID != "54" {
		t.Fatalf("List = (%+v, %v)", outlets, err)
	}
}

func TestVirtualizorGetPowerStatusAllowlistAndError(t *testing.T) {
	var mu sync.Mutex
	var statusResp map[string]any

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("act") {
		case "listvs":
			_ = json.MarshalWrite(w, map[string]any{
				"vs": map[string]any{
					"54": map[string]any{"vpsid": "54", "hostname": "node-1"},
				},
			})
		case "start":
			mu.Lock()
			resp := statusResp
			mu.Unlock()
			_ = json.MarshalWrite(w, resp)
		}
	}))
	defer srv.Close()

	sess, err := VirtualizorSpec().Connect(t.Context(), map[string]string{
		"api-url":       srv.URL,
		"api-key":       "vk",
		"api-pass":      "vp",
		"insecure":      "true",
		"shell-timeout": "5",
	})
	if err != nil {
		t.Fatalf("Virtualizor connect: %v", err)
	}
	defer func() { _ = sess.Close() }()

	cases := []struct {
		name    string
		payload map[string]any
		want    fencing.PowerState
		wantErr bool
	}{
		{name: "string 0", payload: map[string]any{"status": "0"}, want: fencing.PowerOff},
		{name: "numeric 0", payload: map[string]any{"status": 0}, want: fencing.PowerOff},
		{name: "off", payload: map[string]any{"status": "off"}, want: fencing.PowerOff},
		{name: "stopped", payload: map[string]any{"status": " STOPPED "}, want: fencing.PowerOff},
		{name: "bool false", payload: map[string]any{"status": false}, want: fencing.PowerOff},
		{name: "string false", payload: map[string]any{"status": "false"}, want: fencing.PowerOff},
		{name: "string 1", payload: map[string]any{"status": "1"}, want: fencing.PowerOn},
		{name: "numeric 1", payload: map[string]any{"status": 1}, want: fencing.PowerOn},
		{name: "on", payload: map[string]any{"status": "on"}, want: fencing.PowerOn},
		{name: "running", payload: map[string]any{"status": "running"}, want: fencing.PowerOn},
		{name: "bool true", payload: map[string]any{"status": true}, want: fencing.PowerOn},
		{name: "string true", payload: map[string]any{"status": "TRUE"}, want: fencing.PowerOn},
		{name: "empty status fails closed", payload: map[string]any{"status": ""}, wantErr: true},
		{name: "missing status fails closed", payload: map[string]any{}, wantErr: true},
		{name: "unrecognized status fails closed", payload: map[string]any{"status": "unknown"}, wantErr: true},
		{name: "error status fails closed", payload: map[string]any{"status": "error"}, wantErr: true},
		{name: "numeric 2 fails closed", payload: map[string]any{"status": 2}, wantErr: true},
		{name: "error field with status 0 fails closed", payload: map[string]any{"status": "0", "error": "panel locked"}, wantErr: true},
		{name: "empty error string allowed", payload: map[string]any{"status": "0", "error": ""}, want: fencing.PowerOff},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			statusResp = tc.payload
			mu.Unlock()
			got, err := sess.GetPowerStatus(t.Context(), "54")
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %v, got state=%q", tc.payload, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %v: %v", tc.payload, err)
			}
			if got != tc.want {
				t.Fatalf("got state=%q, want %q", got, tc.want)
			}
		})
	}
}

func TestVirtualizorConnectValidation(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		wantErr bool
	}{
		{name: "error string rejected", body: `{"error":"invalid api key"}`, wantErr: true},
		{name: "error slice rejected", body: `{"error":["bad credentials"],"vs":{}}`, wantErr: true},
		{name: "missing vs structure rejected", body: `{"title":"login"}`, wantErr: true},
		{name: "empty object rejected", body: `{}`, wantErr: true},
		{name: "empty vs slice accepted", body: `{"vs":[]}`, wantErr: false},
		{name: "vps key accepted", body: `{"vps":{"54":{"vpsid":"54","hostname":"n1"}},"error":""}`, wantErr: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			sess, err := VirtualizorSpec().Connect(t.Context(), map[string]string{
				"api-url":       srv.URL,
				"api-key":       "vk",
				"api-pass":      "vp",
				"insecure":      "true",
				"shell-timeout": "5",
			})
			if tc.wantErr {
				if err == nil {
					_ = sess.Close()
					t.Fatalf("expected connect error for body %s", tc.body)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected connect error for body %s: %v", tc.body, err)
			}
			_ = sess.Close()
		})
	}
}

func TestProvidersRejectInvalidJSONOn2xx(t *testing.T) {
	t.Run("virtualizor HTML WAF page on 200", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><body>WAF Challenge</body></html>`))
		}))
		defer srv.Close()

		_, err := VirtualizorSpec().Connect(t.Context(), map[string]string{
			"api-url":       srv.URL,
			"api-key":       "vk",
			"api-pass":      "vp",
			"insecure":      "true",
			"shell-timeout": "5",
		})
		if err == nil || !strings.Contains(err.Error(), "invalid JSON") {
			t.Fatalf("expected invalid JSON error, got: %v", err)
		}
	})

	t.Run("contabo HTML error on 200 vs whitespace 201", func(t *testing.T) {
		authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"access_token":"tok"}`))
		}))
		defer authSrv.Close()

		badStop := false
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/compute/instances":
				_ = json.MarshalWrite(w, map[string]any{
					"_pagination": map[string]any{"totalPages": 1},
					"data":        []map[string]any{{"instanceId": 100, "name": "n1", "status": "running"}},
				})
			case "/compute/instances/100":
				_ = json.MarshalWrite(w, map[string]any{
					"data": []map[string]any{{"instanceId": 100, "name": "n1", "status": "running"}},
				})
			case "/compute/instances/100/actions/stop":
				if badStop {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`<html><body>Bad Gateway</body></html>`))
					return
				}
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte("  \n"))
			}
		}))
		defer apiSrv.Close()

		sess, err := ContaboSpec().Connect(t.Context(), map[string]string{
			"api-url":       apiSrv.URL,
			"auth-url":      authSrv.URL,
			"client-id":     "cid",
			"client-secret": "csec",
			"username":      "u",
			"password":      "p",
			"shell-timeout": "5",
		})
		if err != nil {
			t.Fatalf("Contabo connect: %v", err)
		}
		defer func() { _ = sess.Close() }()

		if err := sess.SetPowerStatus(t.Context(), "100", "off"); err != nil {
			t.Fatalf("expected whitespace 201 body to succeed, got: %v", err)
		}
		badStop = true
		if err := sess.SetPowerStatus(t.Context(), "100", "off"); err == nil || !strings.Contains(err.Error(), "invalid JSON") {
			t.Fatalf("expected invalid JSON error on HTML 200 body, got: %v", err)
		}
	})

	t.Run("datahub HTML error on 200 vs empty 204", func(t *testing.T) {
		badAction := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/portal/vps/services":
				_ = json.MarshalWrite(w, map[string]any{
					"items": []map[string]any{{"vpsid": 52, "hostname": "n1", "power_state": "running"}},
				})
			case "/portal/vps/services/52":
				_ = json.MarshalWrite(w, map[string]any{
					"vpsid": 52, "hostname": "n1", "power_state": "running",
				})
			case "/portal/vps/services/52/action":
				if badAction {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(`<html>PHP Fatal Error</html>`))
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}
		}))
		defer srv.Close()

		sess, err := DatahubSpec().Connect(t.Context(), map[string]string{
			"api-url":       srv.URL,
			"api-key":       "k",
			"shell-timeout": "5",
		})
		if err != nil {
			t.Fatalf("Datahub connect: %v", err)
		}
		defer func() { _ = sess.Close() }()

		if err := sess.SetPowerStatus(t.Context(), "52", "off"); err != nil {
			t.Fatalf("expected empty 204 body to succeed, got: %v", err)
		}
		badAction = true
		if err := sess.SetPowerStatus(t.Context(), "52", "off"); err == nil || !strings.Contains(err.Error(), "invalid JSON") {
			t.Fatalf("expected invalid JSON error on HTML 200 body, got: %v", err)
		}
	})
}

func TestDatahubTmcIsOffFallbackAndTrim(t *testing.T) {
	cases := []struct {
		name string
		svc  map[string]any
		want bool
	}{
		{name: "empty power_state falls back to status string", svc: map[string]any{"power_state": "", "status": "stopped"}, want: true},
		{name: "whitespace power_state falls back to status 0", svc: map[string]any{"power_state": "  ", "powerStatus": "", "status": 0}, want: true},
		{name: "empty power_state and empty status fall back to state", svc: map[string]any{"power_state": "", "status": "", "state": " shutoff "}, want: true},
		{name: "trimmed power_state", svc: map[string]any{"power_state": " stopped "}, want: true},
		{name: "non-empty status running beats state stopped", svc: map[string]any{"power_state": "", "status": "running", "state": "stopped"}, want: false},
		{name: "non-empty power_state running beats status 0", svc: map[string]any{"power_state": "running", "status": 0}, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := fenceprobe.TMCIsOff(tc.svc); got != tc.want {
				t.Fatalf("fenceprobe.TMCIsOff(%v) = %v, want %v", tc.svc, got, tc.want)
			}
		})
	}
}

func TestVirtualizorTLSAndDoneVariants(t *testing.T) {
	var mu sync.Mutex
	var doneVal any = true

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		act := r.URL.Query().Get("act")
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			act = r.PostForm.Get("act")
		}
		switch act {
		case "listvs":
			_ = json.MarshalWrite(w, map[string]any{
				"vs": map[string]any{
					"54": map[string]any{"vpsid": "54", "hostname": "node-1"},
				},
			})
		case "poweroff":
			mu.Lock()
			dv := doneVal
			mu.Unlock()
			_ = json.MarshalWrite(w, map[string]any{"done": dv})
		}
	}))
	defer srv.Close()

	// Default insecure=false enables TLS verification (rejecting self-signed srv) with no warning.
	var out, errBuf bytes.Buffer
	code := fencing.Run(t.Context(), VirtualizorSpec(), []string{
		"--api-url", srv.URL,
		"--api-key", "vk",
		"--api-pass", "vp",
		"-o", "monitor",
	}, "v1.0.0", nil, &out, &errBuf)
	if code != fencing.ExitError {
		t.Fatalf("default insecure=false monitor should reject self-signed TLS server, got code=%d err=%s", code, errBuf.String())
	}
	if strings.Contains(strings.ToLower(errBuf.String()), "disabled") {
		t.Fatalf("default insecure=false should not log TLS-disabled warning: %q", errBuf.String())
	}

	// Explicit --insecure=true connects to self-signed TLS server and warns on stderr (no DEPRECATION).
	errBuf.Reset()
	code = fencing.Run(t.Context(), VirtualizorSpec(), []string{
		"--api-url", srv.URL,
		"--api-key", "vk",
		"--api-pass", "vp",
		"--insecure=true",
		"-o", "monitor",
	}, "v1.0.0", nil, &out, &errBuf)
	if code != fencing.ExitOK {
		t.Fatalf("explicit insecure=true monitor failed: code=%d err=%s", code, errBuf.String())
	}
	if !strings.Contains(strings.ToLower(errBuf.String()), "tls") || !strings.Contains(strings.ToLower(errBuf.String()), "disabled") {
		t.Fatalf("expected TLS warning on stderr, got: %q", errBuf.String())
	}
	if strings.Contains(errBuf.String(), "DEPRECATION") {
		t.Fatalf("unexpected DEPRECATION warning on stderr: %q", errBuf.String())
	}

	// Explicit --insecure false / 0 / no must enable TLS verification (rejecting self-signed srv).
	for _, flagVal := range []string{"false", "0", "no"} {
		errBuf.Reset()
		code := fencing.Run(t.Context(), VirtualizorSpec(), []string{
			"--api-url", srv.URL,
			"--api-key", "vk",
			"--api-pass", "vp",
			"--insecure", flagVal,
			"-o", "monitor",
		}, "v1.0.0", nil, &out, &errBuf)
		if code != fencing.ExitError {
			t.Fatalf("--insecure %s should reject self-signed TLS server, got code=%d", flagVal, code)
		}
		if strings.Contains(strings.ToLower(errBuf.String()), "disabled") {
			t.Fatalf("--insecure %s should not log TLS-disabled warning: %q", flagVal, errBuf.String())
		}
	}

	// Invalid --insecure value must fail closed.
	errBuf.Reset()
	if _, err := VirtualizorSpec().Connect(fencing.WithStderr(t.Context(), &errBuf), map[string]string{
		"api-url":  srv.URL,
		"api-key":  "vk",
		"api-pass": "vp",
		"insecure": "maybe",
	}); err == nil {
		t.Fatal("expected error for invalid --insecure=maybe")
	}

	// Verify MetadataXML advertises insecure default="false".
	if meta := fencing.MetadataXML(VirtualizorSpec()); !strings.Contains(meta, `name="insecure"`) || !strings.Contains(meta, `default="false"`) {
		t.Fatalf("expected MetadataXML insecure default=\"false\", got:\n%s", meta)
	}

	// Verify SetPowerStatus done variants: bool true, numeric 1, string "1", string "true".
	errBuf.Reset()
	sess, err := VirtualizorSpec().Connect(fencing.WithStderr(t.Context(), &errBuf), map[string]string{
		"api-url":  srv.URL,
		"api-key":  "vk",
		"api-pass": "vp",
		"insecure": "true",
	})
	if err != nil {
		t.Fatalf("connect with explicit insecure=true: %v", err)
	}
	defer func() { _ = sess.Close() }()

	for _, dv := range []any{true, 1, "1", "true"} {
		mu.Lock()
		doneVal = dv
		mu.Unlock()
		if err := sess.SetPowerStatus(t.Context(), "54", "off"); err != nil {
			t.Fatalf("expected done=%v (%T) to succeed: %v", dv, dv, err)
		}
	}
	for _, dv := range []any{false, 0, "0", nil} {
		mu.Lock()
		doneVal = dv
		mu.Unlock()
		if err := sess.SetPowerStatus(t.Context(), "54", "off"); err == nil {
			t.Fatalf("expected done=%v (%T) to fail", dv, dv)
		}
	}
}

func TestContaboOAuthRefreshOn401(t *testing.T) {
	var authCalls atomic.Int32
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := authCalls.Add(1)
		tok := "tok-initial"
		if n > 1 {
			tok = "tok-refreshed"
		}
		_, _ = w.Write([]byte(`{"access_token":"` + tok + `"}`))
	}))
	defer authSrv.Close()

	var expireInitial atomic.Bool
	var forceAlways401 atomic.Bool
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if forceAlways401.Load() {
			http.Error(w, "still unauthorized", http.StatusUnauthorized)
			return
		}
		auth := r.Header.Get("Authorization")
		if expireInitial.Load() && auth == "Bearer tok-initial" {
			http.Error(w, "token expired", http.StatusUnauthorized)
			return
		}
		if auth != "Bearer tok-initial" && auth != "Bearer tok-refreshed" {
			http.Error(w, "bad token", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/compute/instances":
			_ = json.MarshalWrite(w, map[string]any{
				"_pagination": map[string]any{"totalPages": 1},
				"data":        []map[string]any{{"instanceId": 100, "name": "n1", "status": "stopped"}},
			})
		case "/compute/instances/100":
			_ = json.MarshalWrite(w, map[string]any{
				"data": []map[string]any{{"instanceId": 100, "name": "n1", "status": "stopped"}},
			})
		}
	}))
	defer apiSrv.Close()

	sess, err := ContaboSpec().Connect(t.Context(), map[string]string{
		"api-url":       apiSrv.URL,
		"auth-url":      authSrv.URL,
		"client-id":     "cid",
		"client-secret": "csec",
		"username":      "u",
		"password":      "p",
		"shell-timeout": "5",
	})
	if err != nil {
		t.Fatalf("Contabo connect: %v", err)
	}
	defer func() { _ = sess.Close() }()

	// Expire initial token; next call must refresh once and succeed.
	expireInitial.Store(true)
	st, err := sess.GetPowerStatus(t.Context(), "100")
	if err != nil || st != fencing.PowerOff {
		t.Fatalf("GetPowerStatus after 401 refresh = (%q, %v)", st, err)
	}
	if got := authCalls.Load(); got != 2 {
		t.Fatalf("expected 2 auth calls after single refresh, got %d", got)
	}

	// Persistent 401 must fail after 1 refresh attempt without looping.
	forceAlways401.Store(true)
	if _, err := sess.GetPowerStatus(t.Context(), "100"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected HTTP 401 error on persistent 401, got: %v", err)
	}
	if got := authCalls.Load(); got != 3 {
		t.Fatalf("expected exactly 1 refresh attempt on persistent 401 (total 3), got %d", got)
	}
}

func TestSessionCachesPlugToIDCyclingNoRepagination(t *testing.T) {
	t.Run("contabo", func(t *testing.T) {
		var listCalls, getIDCalls atomic.Int32
		status := "running"
		var mu sync.Mutex

		authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"access_token":"tok"}`))
		}))
		defer authSrv.Close()

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			st := status
			mu.Unlock()
			switch r.URL.Path {
			case "/compute/instances":
				listCalls.Add(1)
				_ = json.MarshalWrite(w, map[string]any{
					"_pagination": map[string]any{"totalPages": 1},
					"data":        []map[string]any{{"instanceId": 3507437, "name": "node-a", "status": st}},
				})
			case "/compute/instances/3507437":
				getIDCalls.Add(1)
				_ = json.MarshalWrite(w, map[string]any{
					"data": []map[string]any{{"instanceId": 3507437, "name": "node-a", "status": st}},
				})
			case "/compute/instances/3507437/actions/stop":
				mu.Lock()
				status = "stopped"
				mu.Unlock()
				w.WriteHeader(http.StatusCreated)
			default:
				http.Error(w, "unexpected "+r.URL.Path, http.StatusBadRequest)
			}
		}))
		defer apiSrv.Close()

		sess, err := ContaboSpec().Connect(t.Context(), map[string]string{
			"api-url":       apiSrv.URL,
			"auth-url":      authSrv.URL,
			"client-id":     "cid",
			"client-secret": "csec",
			"username":      "u",
			"password":      "p",
		})
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		defer func() { _ = sess.Close() }()

		listAfterConnect := listCalls.Load()
		if err := sess.SetPowerStatus(t.Context(), "node-a", "off"); err != nil {
			t.Fatalf("SetPowerStatus: %v", err)
		}
		for range 5 {
			st, err := sess.GetPowerStatus(t.Context(), "node-a")
			if err != nil || st != fencing.PowerOff {
				t.Fatalf("GetPowerStatus = (%q, %v)", st, err)
			}
		}
		// Only 1 list call after Connect (during SetPowerStatus); all 5 polls hit /instances/3507437 directly.
		if got := listCalls.Load() - listAfterConnect; got != 1 {
			t.Fatalf("expected 1 list call after Connect, got %d", got)
		}
		if got := getIDCalls.Load(); got != 5 {
			t.Fatalf("expected 5 direct ID GET calls, got %d", got)
		}
	})

	t.Run("datahub", func(t *testing.T) {
		var listCalls, getIDCalls atomic.Int32
		powerState := "running"
		var mu sync.Mutex

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			ps := powerState
			mu.Unlock()
			switch r.URL.Path {
			case "/portal/vps/services":
				listCalls.Add(1)
				_ = json.MarshalWrite(w, map[string]any{
					"items": []map[string]any{{"vpsid": 52, "hostname": "node-b", "ips": []string{"10.0.0.2"}, "power_state": ps}},
				})
			case "/portal/vps/services/52":
				getIDCalls.Add(1)
				_ = json.MarshalWrite(w, map[string]any{"vpsid": 52, "hostname": "node-b", "power_state": ps})
			case "/portal/vps/services/52/action":
				mu.Lock()
				powerState = "stopped"
				mu.Unlock()
				_, _ = w.Write([]byte(`{"ok":true}`))
			default:
				http.Error(w, "unexpected "+r.URL.Path, http.StatusBadRequest)
			}
		}))
		defer srv.Close()

		sess, err := DatahubSpec().Connect(t.Context(), map[string]string{
			"api-url": srv.URL,
			"api-key": "k",
		})
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		defer func() { _ = sess.Close() }()

		listAfterConnect := listCalls.Load()
		if err := sess.SetPowerStatus(t.Context(), "10.0.0.2", "off"); err != nil {
			t.Fatalf("SetPowerStatus: %v", err)
		}
		for range 5 {
			st, err := sess.GetPowerStatus(t.Context(), "10.0.0.2")
			if err != nil || st != fencing.PowerOff {
				t.Fatalf("GetPowerStatus = (%q, %v)", st, err)
			}
		}
		if got := listCalls.Load() - listAfterConnect; got != 1 {
			t.Fatalf("expected 1 list call after Connect, got %d", got)
		}
		if got := getIDCalls.Load(); got != 5 {
			t.Fatalf("expected 5 direct ID GET calls, got %d", got)
		}
	})

	t.Run("virtualizor", func(t *testing.T) {
		var listCalls, startPollCalls atomic.Int32
		status := "1"
		var mu sync.Mutex

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			act := r.URL.Query().Get("act")
			if r.Method == http.MethodPost {
				_ = r.ParseForm()
				act = r.PostForm.Get("act")
			}
			switch act {
			case "listvs":
				listCalls.Add(1)
				_ = json.MarshalWrite(w, map[string]any{
					"vs": map[string]any{"54": map[string]any{"vpsid": "54", "hostname": "node-c"}},
				})
			case "poweroff":
				mu.Lock()
				status = "0"
				mu.Unlock()
				_, _ = w.Write([]byte(`{"done":true}`))
			case "start":
				startPollCalls.Add(1)
				mu.Lock()
				st := status
				mu.Unlock()
				_ = json.MarshalWrite(w, map[string]any{"status": st})
			}
		}))
		defer srv.Close()

		sess, err := VirtualizorSpec().Connect(t.Context(), map[string]string{
			"api-url":  srv.URL,
			"api-key":  "vk",
			"api-pass": "vp",
			"insecure": "true",
		})
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		defer func() { _ = sess.Close() }()

		listAfterConnect := listCalls.Load()
		if err := sess.SetPowerStatus(t.Context(), "node-c", "off"); err != nil {
			t.Fatalf("SetPowerStatus: %v", err)
		}
		for range 5 {
			st, err := sess.GetPowerStatus(t.Context(), "node-c")
			if err != nil || st != fencing.PowerOff {
				t.Fatalf("GetPowerStatus = (%q, %v)", st, err)
			}
		}
		if got := listCalls.Load() - listAfterConnect; got != 1 {
			t.Fatalf("expected 1 listvs call after Connect, got %d", got)
		}
		if got := startPollCalls.Load(); got != 5 {
			t.Fatalf("expected 5 direct start poll calls, got %d", got)
		}
	})
}

func TestProvidersFailClosedOnAmbiguousAndUnknownPowerState(t *testing.T) {
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"tok"}`))
	}))
	defer authSrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/compute/instances":
			_ = json.MarshalWrite(w, map[string]any{
				"_pagination": map[string]any{"totalPages": 1},
				"data": []map[string]any{
					{"instanceId": 100, "name": "dup-node", "status": "stopping"},
					{"instanceId": 101, "name": "dup-node", "status": "running"},
					{"instanceId": 102, "name": "uniq-err", "status": "error"},
				},
			})
		case "/compute/instances/102":
			_ = json.MarshalWrite(w, map[string]any{
				"data": []map[string]any{{"instanceId": 102, "name": "uniq-err", "status": "error"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	sess, err := ContaboSpec().Connect(t.Context(), map[string]string{
		"api-url":       apiSrv.URL,
		"auth-url":      authSrv.URL,
		"client-id":     "cid",
		"client-secret": "csec",
		"username":      "u",
		"password":      "p",
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = sess.Close() }()

	// List returns PowerUnknown cleanly without failing.
	outlets, err := sess.List(t.Context())
	if err != nil || len(outlets) != 3 {
		t.Fatalf("List = (%+v, %v)", outlets, err)
	}
	if outlets[0].Status != fencing.PowerUnknown || outlets[1].Status != fencing.PowerOn || outlets[2].Status != fencing.PowerUnknown {
		t.Fatalf("unexpected outlet statuses: %+v", outlets)
	}

	// Ambiguous plug fails closed on both GetPowerStatus and SetPowerStatus.
	if _, err := sess.GetPowerStatus(t.Context(), "dup-node"); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ambiguity error on GetPowerStatus, got %v", err)
	}
	if err := sess.SetPowerStatus(t.Context(), "dup-node", "off"); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ambiguity error on SetPowerStatus, got %v", err)
	}

	// Transitional/error state fails closed on GetPowerStatus (both uncached and cached ID paths).
	if st, err := sess.GetPowerStatus(t.Context(), "uniq-err"); err == nil || st == fencing.PowerOn {
		t.Fatalf("expected error on uncached unknown state, got (%q, %v)", st, err)
	}
	if st, err := sess.GetPowerStatus(t.Context(), "uniq-err"); err == nil || st == fencing.PowerOn {
		t.Fatalf("expected error on cached unknown state, got (%q, %v)", st, err)
	}
}

func TestConnectSkipsRedundantListCheckAuthForNonMonitorActions(t *testing.T) {
	t.Run("datahub", func(t *testing.T) {
		var listCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/portal/vps/services":
				listCalls.Add(1)
				_ = json.MarshalWrite(w, map[string]any{
					"items": []map[string]any{{"vpsid": 52, "hostname": "n1", "power_state": "running"}},
				})
			case "/portal/vps/services/52":
				_ = json.MarshalWrite(w, map[string]any{"vpsid": 52, "hostname": "n1", "power_state": "running"})
			case "/portal/vps/services/52/action":
				_, _ = w.Write([]byte(`{"ok":true}`))
			}
		}))
		defer srv.Close()

		var out, errBuf bytes.Buffer
		code := fencing.Run(t.Context(), DatahubSpec(), []string{
			"--api-url", srv.URL,
			"--api-key", "k",
			"--plug", "n1",
			"-o", "status",
		}, "v1.0.0", nil, &out, &errBuf)
		if code != fencing.ExitOK {
			t.Fatalf("status failed: code=%d err=%s", code, errBuf.String())
		}
		if got := listCalls.Load(); got != 1 {
			t.Fatalf("datahub status list calls = %d, want 1 (no redundant CheckAuth)", got)
		}

		listCalls.Store(0)
		code = fencing.Run(t.Context(), DatahubSpec(), []string{
			"--api-url", srv.URL,
			"--api-key", "k",
			"-o", "monitor",
		}, "v1.0.0", nil, &out, &errBuf)
		if code != fencing.ExitOK || listCalls.Load() != 1 {
			t.Fatalf("datahub monitor = (code=%d, calls=%d), want (0, 1)", code, listCalls.Load())
		}
	})

	t.Run("virtualizor", func(t *testing.T) {
		var listCalls atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			switch q.Get("act") {
			case "listvs":
				listCalls.Add(1)
				_ = json.MarshalWrite(w, map[string]any{
					"vs": map[string]any{"54": map[string]any{"vpsid": "54", "hostname": "n1", "status": "1"}},
				})
			case "start":
				_ = json.MarshalWrite(w, map[string]any{"status": "1"})
			}
		}))
		defer srv.Close()

		var out, errBuf bytes.Buffer
		code := fencing.Run(t.Context(), VirtualizorSpec(), []string{
			"--api-url", srv.URL,
			"--api-key", "vk",
			"--api-pass", "vp",
			"--insecure", "true",
			"--plug", "n1",
			"-o", "status",
		}, "v1.0.0", nil, &out, &errBuf)
		if code != fencing.ExitOK {
			t.Fatalf("status failed: code=%d err=%s", code, errBuf.String())
		}
		if got := listCalls.Load(); got != 1 {
			t.Fatalf("virtualizor status listvs calls = %d, want 1 (no redundant CheckAuth)", got)
		}

		listCalls.Store(0)
		code = fencing.Run(t.Context(), VirtualizorSpec(), []string{
			"--api-url", srv.URL,
			"--api-key", "vk",
			"--api-pass", "vp",
			"--insecure", "true",
			"-o", "monitor",
		}, "v1.0.0", nil, &out, &errBuf)
		if code != fencing.ExitOK || listCalls.Load() != 1 {
			t.Fatalf("virtualizor monitor = (code=%d, calls=%d), want (0, 1)", code, listCalls.Load())
		}
	})
}

func TestProvidersIdempotentSetPowerStatusFA2(t *testing.T) {
	t.Run("contabo_already_stopped_and_reboot", func(t *testing.T) {
		var mu sync.Mutex
		status := "stopped"

		authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"access_token":"tok"}`))
		}))
		defer authSrv.Close()

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			st := status
			mu.Unlock()

			switch r.URL.Path {
			case "/compute/instances":
				_ = json.MarshalWrite(w, map[string]any{
					"_pagination": map[string]any{"totalPages": 1},
					"data":        []map[string]any{{"instanceId": 100, "name": "n1", "status": st}},
				})
			case "/compute/instances/100":
				_ = json.MarshalWrite(w, map[string]any{
					"data": []map[string]any{{"instanceId": 100, "name": "n1", "status": st}},
				})
			case "/compute/instances/100/actions/stop":
				if st == "stopped" {
					http.Error(w, `{"message":"instance already stopped"}`, http.StatusConflict)
					return
				}
				mu.Lock()
				status = "stopped"
				mu.Unlock()
				w.WriteHeader(http.StatusCreated)
			case "/compute/instances/100/actions/start":
				if st == "running" {
					http.Error(w, `{"message":"instance already running"}`, http.StatusConflict)
					return
				}
				mu.Lock()
				status = "running"
				mu.Unlock()
				w.WriteHeader(http.StatusCreated)
			default:
				http.NotFound(w, r)
			}
		}))
		defer apiSrv.Close()

		// Full reboot from already-stopped must tolerate 409 on stop and proceed to start.
		var out, errBuf bytes.Buffer
		code := fencing.Run(t.Context(), ContaboSpec(), []string{
			"--api-url", apiSrv.URL,
			"--auth-url", authSrv.URL,
			"--client-id", "cid",
			"--client-secret", "csec",
			"--username", "u",
			"--password", "p",
			"--plug", "n1",
			"--power-wait=0",
			"-o", "reboot",
		}, "v1.0.0", nil, &out, &errBuf)
		if code != fencing.ExitOK {
			t.Fatalf("contabo idempotent reboot failed: code=%d err=%s", code, errBuf.String())
		}

		// Now running: SetPowerStatus("on") tolerates 409 already-running.
		sess, err := ContaboSpec().Connect(t.Context(), map[string]string{
			"api-url": apiSrv.URL, "auth-url": authSrv.URL,
			"client-id": "cid", "client-secret": "csec", "username": "u", "password": "p",
		})
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		defer func() { _ = sess.Close() }()
		if err := sess.SetPowerStatus(t.Context(), "n1", "on"); err != nil {
			t.Fatalf("idempotent on failed: %v", err)
		}
	})

	t.Run("contabo_error_when_not_in_target_state_fails", func(t *testing.T) {
		authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"access_token":"tok"}`))
		}))
		defer authSrv.Close()

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/compute/instances":
				_ = json.MarshalWrite(w, map[string]any{
					"_pagination": map[string]any{"totalPages": 1},
					"data":        []map[string]any{{"instanceId": 100, "name": "n1", "status": "running"}},
				})
			case "/compute/instances/100":
				_ = json.MarshalWrite(w, map[string]any{
					"data": []map[string]any{{"instanceId": 100, "name": "n1", "status": "running"}},
				})
			case "/compute/instances/100/actions/stop":
				http.Error(w, `{"message":"server error"}`, http.StatusInternalServerError)
			}
		}))
		defer apiSrv.Close()

		sess, err := ContaboSpec().Connect(t.Context(), map[string]string{
			"api-url": apiSrv.URL, "auth-url": authSrv.URL,
			"client-id": "cid", "client-secret": "csec", "username": "u", "password": "p",
		})
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		defer func() { _ = sess.Close() }()
		if err := sess.SetPowerStatus(t.Context(), "n1", "off"); err == nil {
			t.Fatal("expected error when stop fails and instance is still running")
		}
	})

	t.Run("datahub_already_stopped_tolerated_running_rejected", func(t *testing.T) {
		var mu sync.Mutex
		ps := "stopped"
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			cur := ps
			mu.Unlock()
			switch r.URL.Path {
			case "/portal/vps/services":
				_ = json.MarshalWrite(w, map[string]any{
					"items": []map[string]any{{"vpsid": 52, "hostname": "n1", "power_state": cur}},
				})
			case "/portal/vps/services/52":
				_ = json.MarshalWrite(w, map[string]any{"vpsid": 52, "hostname": "n1", "power_state": cur})
			case "/portal/vps/services/52/action":
				http.Error(w, `{"error":"already in requested state"}`, http.StatusUnprocessableEntity)
			}
		}))
		defer srv.Close()

		sess, err := DatahubSpec().Connect(t.Context(), map[string]string{"api-url": srv.URL, "api-key": "k"})
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		defer func() { _ = sess.Close() }()

		if err := sess.SetPowerStatus(t.Context(), "n1", "off"); err != nil {
			t.Fatalf("expected idempotent off to succeed when power_state=stopped: %v", err)
		}
		mu.Lock()
		ps = "running"
		mu.Unlock()
		if err := sess.SetPowerStatus(t.Context(), "n1", "off"); err == nil {
			t.Fatal("expected error when power_state=running and action fails")
		}
	})

	t.Run("virtualizor_done_false_tolerated_when_already_off", func(t *testing.T) {
		var mu sync.Mutex
		status := "0"
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			cur := status
			mu.Unlock()
			act := r.URL.Query().Get("act")
			if r.Method == http.MethodPost {
				_ = r.ParseForm()
				act = r.PostForm.Get("act")
			}
			switch act {
			case "listvs":
				_ = json.MarshalWrite(w, map[string]any{
					"vs": map[string]any{"54": map[string]any{"vpsid": "54", "hostname": "n1", "status": cur}},
				})
			case "start":
				_ = json.MarshalWrite(w, map[string]any{"status": cur})
			case "poweroff":
				_ = json.MarshalWrite(w, map[string]any{"done": false})
			}
		}))
		defer srv.Close()

		sess, err := VirtualizorSpec().Connect(t.Context(), map[string]string{
			"api-url": srv.URL, "api-key": "vk", "api-pass": "vp", "insecure": "true",
		})
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		defer func() { _ = sess.Close() }()

		if err := sess.SetPowerStatus(t.Context(), "n1", "off"); err != nil {
			t.Fatalf("expected idempotent off when status=0 and done=false: %v", err)
		}
		mu.Lock()
		status = "1"
		mu.Unlock()
		if err := sess.SetPowerStatus(t.Context(), "n1", "off"); err == nil {
			t.Fatal("expected error when status=1 and done=false")
		}
	})
}

func TestProvidersSingleProbeOnFailureViaFencingRunFA2(t *testing.T) {
	t.Run("contabo_genuine_failure_probes_status_once", func(t *testing.T) {
		var statusCalls atomic.Int32
		authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"access_token":"tok"}`))
		}))
		defer authSrv.Close()

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/compute/instances":
				_ = json.MarshalWrite(w, map[string]any{
					"_pagination": map[string]any{"totalPages": 1},
					"data":        []map[string]any{{"instanceId": 100, "name": "n1", "status": "running"}},
				})
			case "/compute/instances/100":
				statusCalls.Add(1)
				_ = json.MarshalWrite(w, map[string]any{
					"data": []map[string]any{{"instanceId": 100, "name": "n1", "status": "running"}},
				})
			case "/compute/instances/100/actions/stop":
				http.Error(w, `{"message":"internal error"}`, http.StatusInternalServerError)
			default:
				http.NotFound(w, r)
			}
		}))
		defer apiSrv.Close()

		var out, errBuf bytes.Buffer
		code := fencing.Run(t.Context(), ContaboSpec(), []string{
			"--api-url", apiSrv.URL,
			"--auth-url", authSrv.URL,
			"--client-id", "cid",
			"--client-secret", "csec",
			"--username", "u",
			"--password", "p",
			"--plug", "n1",
			"--power-wait=0",
			"--power-timeout=0",
			"-o", "off",
		}, "v1.0.0", nil, &out, &errBuf)
		if code != fencing.ExitError {
			t.Fatalf("expected ExitError, got %d err=%s", code, errBuf.String())
		}
		if got := statusCalls.Load(); got != 1 {
			t.Fatalf("contabo GetPowerStatus calls on SetPowerStatus failure = %d, want 1", got)
		}
	})

	t.Run("datahub_genuine_failure_probes_status_once", func(t *testing.T) {
		var statusCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/portal/vps/services":
				_ = json.MarshalWrite(w, map[string]any{
					"items": []map[string]any{{"vpsid": 52, "hostname": "n1", "power_state": "running"}},
				})
			case "/portal/vps/services/52":
				statusCalls.Add(1)
				_ = json.MarshalWrite(w, map[string]any{"vpsid": 52, "hostname": "n1", "power_state": "running"})
			case "/portal/vps/services/52/action":
				http.Error(w, `{"error":"internal error"}`, http.StatusInternalServerError)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		var out, errBuf bytes.Buffer
		code := fencing.Run(t.Context(), DatahubSpec(), []string{
			"--api-url", srv.URL,
			"--api-key", "k",
			"--plug", "n1",
			"--power-wait=0",
			"--power-timeout=0",
			"-o", "off",
		}, "v1.0.0", nil, &out, &errBuf)
		if code != fencing.ExitError {
			t.Fatalf("expected ExitError, got %d err=%s", code, errBuf.String())
		}
		if got := statusCalls.Load(); got != 1 {
			t.Fatalf("datahub GetPowerStatus calls on SetPowerStatus failure = %d, want 1", got)
		}
	})

	t.Run("virtualizor_genuine_failure_probes_status_once", func(t *testing.T) {
		var statusCalls atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			act := r.URL.Query().Get("act")
			if r.Method == http.MethodPost {
				_ = r.ParseForm()
				act = r.PostForm.Get("act")
			}
			switch act {
			case "listvs":
				_ = json.MarshalWrite(w, map[string]any{
					"vs": map[string]any{"54": map[string]any{"vpsid": "54", "hostname": "n1", "status": "1"}},
				})
			case "start":
				statusCalls.Add(1)
				_ = json.MarshalWrite(w, map[string]any{"status": "1"})
			case "poweroff":
				_ = json.MarshalWrite(w, map[string]any{"done": false})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		var out, errBuf bytes.Buffer
		code := fencing.Run(t.Context(), VirtualizorSpec(), []string{
			"--api-url", srv.URL,
			"--api-key", "vk",
			"--api-pass", "vp",
			"--insecure=true",
			"--plug", "n1",
			"--power-wait=0",
			"--power-timeout=0",
			"-o", "off",
		}, "v1.0.0", nil, &out, &errBuf)
		if code != fencing.ExitError {
			t.Fatalf("expected ExitError, got %d err=%s", code, errBuf.String())
		}
		if got := statusCalls.Load(); got != 1 {
			t.Fatalf("virtualizor GetPowerStatus (act=start) calls on SetPowerStatus failure = %d, want 1", got)
		}
	})
}

func TestVirtualizorPostWithSafeGetFallback(t *testing.T) {
	t.Run("fallback_on_method_incompatible_status", func(t *testing.T) {
		for _, postStatus := range []int{http.StatusMethodNotAllowed, http.StatusNotImplemented} {
			var methods []string
			var mu sync.Mutex
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.Query().Get("act") == "listvs" {
					_ = json.MarshalWrite(w, map[string]any{"vs": map[string]any{"54": map[string]any{"vpsid": "54", "hostname": "n1", "status": 1}}})
					return
				}
				mu.Lock()
				methods = append(methods, r.Method)
				mu.Unlock()
				if r.Method == http.MethodPost {
					w.WriteHeader(postStatus)
					return
				}
				if r.URL.Query().Get("act") == "poweroff" && r.URL.Query().Get("apikey") == "vk" && r.URL.Query().Get("apipass") == "vp" {
					_ = json.MarshalWrite(w, map[string]any{"done": 1})
					return
				}
				http.Error(w, "bad fallback", http.StatusBadRequest)
			}))

			var errBuf bytes.Buffer
			sess, err := connectVirtualizor(fencing.WithStderr(t.Context(), &errBuf), map[string]string{
				"api-url":  srv.URL,
				"api-key":  "vk",
				"api-pass": "vp",
				"action":   "off",
			})
			if err != nil {
				t.Fatalf("postStatus=%d connect: %v", postStatus, err)
			}
			if err := sess.SetPowerStatus(fencing.WithCallerIdempotencyCheck(t.Context()), "n1", "off"); err != nil {
				t.Fatalf("postStatus=%d fallback off failed: %v", postStatus, err)
			}
			_ = sess.Close()
			srv.Close()

			mu.Lock()
			got := strings.Join(methods, ",")
			mu.Unlock()
			if got != "POST,GET" {
				t.Fatalf("postStatus=%d methods = %q, want POST,GET", postStatus, got)
			}
			if !strings.Contains(errBuf.String(), "falling back to GET") {
				t.Fatalf("postStatus=%d expected GET fallback warning, got %q", postStatus, errBuf.String())
			}
		}
	})

	t.Run("no_fallback_on_bad_request_or_not_found", func(t *testing.T) {
		for _, postStatus := range []int{http.StatusBadRequest, http.StatusNotFound} {
			var methods []string
			var mu sync.Mutex
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.Query().Get("act") == "listvs" {
					_ = json.MarshalWrite(w, map[string]any{"vs": map[string]any{"54": map[string]any{"vpsid": "54", "hostname": "n1", "status": 1}}})
					return
				}
				mu.Lock()
				methods = append(methods, r.Method)
				mu.Unlock()
				w.WriteHeader(postStatus)
			}))

			var errBuf bytes.Buffer
			sess, err := connectVirtualizor(fencing.WithStderr(t.Context(), &errBuf), map[string]string{
				"api-url":  srv.URL,
				"api-key":  "vk",
				"api-pass": "vp",
				"action":   "off",
			})
			if err != nil {
				t.Fatalf("postStatus=%d connect: %v", postStatus, err)
			}
			if err := sess.SetPowerStatus(fencing.WithCallerIdempotencyCheck(t.Context()), "n1", "off"); err == nil {
				_ = sess.Close()
				srv.Close()
				t.Fatalf("postStatus=%d expected error without GET fallback", postStatus)
			}
			_ = sess.Close()
			srv.Close()

			mu.Lock()
			got := strings.Join(methods, ",")
			mu.Unlock()
			if got != "POST" {
				t.Fatalf("postStatus=%d methods = %q, want POST only (no GET fallback)", postStatus, got)
			}
			if strings.Contains(errBuf.String(), "falling back to GET") {
				t.Fatalf("postStatus=%d unexpected GET fallback warning: %q", postStatus, errBuf.String())
			}
		}
	})

	t.Run("no_fallback_on_auth_or_server_errors", func(t *testing.T) {
		for _, postStatus := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable} {
			var powerCalls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.Query().Get("act") == "listvs" {
					_ = json.MarshalWrite(w, map[string]any{"vs": map[string]any{"54": map[string]any{"vpsid": "54", "hostname": "n1", "status": 1}}})
					return
				}
				powerCalls.Add(1)
				w.WriteHeader(postStatus)
			}))

			sess, err := connectVirtualizor(t.Context(), map[string]string{
				"api-url":  srv.URL,
				"api-key":  "vk",
				"api-pass": "vp",
				"action":   "off",
			})
			if err != nil {
				t.Fatalf("postStatus=%d connect: %v", postStatus, err)
			}
			if err := sess.SetPowerStatus(fencing.WithCallerIdempotencyCheck(t.Context()), "n1", "off"); err == nil {
				t.Fatalf("postStatus=%d expected error", postStatus)
			}
			_ = sess.Close()
			srv.Close()
			if got := powerCalls.Load(); got != 1 {
				t.Fatalf("postStatus=%d powerCalls = %d, want 1 (must not fall back to GET)", postStatus, got)
			}
		}
	})
}

func TestContaboCheckAuthGatedByAction(t *testing.T) {
	var listCalls atomic.Int32
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"tok"}`))
	}))
	defer authSrv.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/compute/instances":
			listCalls.Add(1)
			_ = json.MarshalWrite(w, map[string]any{
				"_pagination": map[string]any{"totalPages": 1},
				"data":        []map[string]any{{"instanceId": 100, "name": "n1", "status": "running"}},
			})
		case "/compute/instances/100":
			_ = json.MarshalWrite(w, map[string]any{
				"data": []map[string]any{{"instanceId": 100, "name": "n1", "status": "running"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	var out, errBuf bytes.Buffer
	code := fencing.Run(t.Context(), ContaboSpec(), []string{
		"--api-url", apiSrv.URL,
		"--auth-url", authSrv.URL,
		"--client-id", "cid",
		"--client-secret", "csec",
		"--username", "u",
		"--password", "p",
		"--plug", "n1",
		"-o", "status",
	}, "v1.0.0", nil, &out, &errBuf)
	if code != fencing.ExitOK {
		t.Fatalf("contabo status failed: code=%d err=%s", code, errBuf.String())
	}
	if got := listCalls.Load(); got != 1 {
		t.Fatalf("contabo status listCalls = %d, want 1 (CheckAuth must be skipped for non-monitor)", got)
	}

	listCalls.Store(0)
	code = fencing.Run(t.Context(), ContaboSpec(), []string{
		"--api-url", apiSrv.URL,
		"--auth-url", authSrv.URL,
		"--client-id", "cid",
		"--client-secret", "csec",
		"--username", "u",
		"--password", "p",
		"-o", "monitor",
	}, "v1.0.0", nil, &out, &errBuf)
	if code != fencing.ExitOK || listCalls.Load() != 1 {
		t.Fatalf("contabo monitor = (code=%d, calls=%d), want (0, 1)", code, listCalls.Load())
	}
}

func TestTolerateAlreadyInStateDoesNotSuppressAuthErrors(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		orig := &fenceprobe.HTTPError{StatusCode: code}
		probed := false
		err := tolerateAlreadyInState(t.Context(), "off", orig, func(context.Context) (fencing.PowerState, error) {
			probed = true
			return fencing.PowerOff, nil
		})
		if !errors.Is(err, orig) {
			t.Fatalf("HTTP %d: expected original auth error, got %v", code, err)
		}
		if probed {
			t.Fatalf("HTTP %d: should not probe status on auth error", code)
		}
	}
}
