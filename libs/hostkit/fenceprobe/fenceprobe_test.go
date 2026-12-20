package fenceprobe

import (
	"bytes"
	json "encoding/json/v2"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCompileTimeReadOnlySurface(t *testing.T) {
	t.Parallel()

	forbidden := []string{"setpower", "poweroff", "poweron", "reboot", "stop", "start", "kill", "delete", "mutate", "action"}
	types := []reflect.Type{
		reflect.TypeFor[StatusLister](),
		reflect.TypeFor[*ContaboClient](),
		reflect.TypeFor[*DatahubClient](),
		reflect.TypeFor[*VirtualizorClient](),
	}
	for _, tp := range types {
		for i := range tp.NumMethod() {
			name := strings.ToLower(tp.Method(i).Name)
			for _, bad := range forbidden {
				if strings.Contains(name, bad) {
					t.Fatalf("read-only type %v exposes forbidden method %q", tp, tp.Method(i).Name)
				}
			}
		}
	}
}

func TestContaboClientReadOnlyPaginationAndOAuthRefresh(t *testing.T) {
	t.Parallel()

	var authCalls atomic.Int32
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "want POST", http.StatusMethodNotAllowed)
			return
		}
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
	var mutationSeen atomic.Bool

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			mutationSeen.Store(true)
			http.Error(w, "unexpected mutation "+r.Method, http.StatusMethodNotAllowed)
			return
		}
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
		switch {
		case r.URL.Path == "/compute/instances" && r.URL.Query().Get("size") == "1":
			_ = json.MarshalWrite(w, map[string]any{"data": []any{}})
		case r.URL.Path == "/compute/instances" && r.URL.Query().Get("page") == "1":
			_ = json.MarshalWrite(w, map[string]any{
				"_pagination": map[string]any{"totalPages": 2},
				"data": []map[string]any{
					{
						"instanceId":  100,
						"name":        "node-a",
						"displayName": "display-a",
						"status":      "running",
						"ipConfig":    map[string]any{"v4": map[string]any{"ip": "10.0.0.10"}},
					},
				},
			})
		case r.URL.Path == "/compute/instances" && r.URL.Query().Get("page") == "2":
			_ = json.MarshalWrite(w, map[string]any{
				"_pagination": map[string]any{"totalPages": 2},
				"data": []map[string]any{
					{
						"instanceId": 200,
						"name":       "node-b",
						"status":     "stopped",
						"ipv4":       map[string]any{"ip": "10.0.0.20"},
					},
				},
			})
		case r.URL.Path == "/compute/instances/200":
			_ = json.MarshalWrite(w, map[string]any{
				"data": []map[string]any{{"instanceId": 200, "name": "node-b", "status": "stopped"}},
			})
		default:
			http.Error(w, "unexpected path "+r.URL.String(), http.StatusBadRequest)
		}
	}))
	defer apiSrv.Close()

	client, err := NewContaboClient(ContaboConfig{
		APIURL:       apiSrv.URL,
		AuthURL:      authSrv.URL,
		ClientID:     "cid",
		ClientSecret: "csec",
		Username:     "u",
		Password:     "p",
		Timeout:      5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewContaboClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	if err := client.CheckAuth(t.Context()); err != nil {
		t.Fatalf("CheckAuth: %v", err)
	}
	instances, err := client.ListInstances(t.Context())
	if err != nil || len(instances) != 2 {
		t.Fatalf("ListInstances = (%+v, %v), want 2", instances, err)
	}
	if instances[0].ID != "100" || instances[0].Status != PowerOn || !instances[0].MatchesPlug("10.0.0.10") || !instances[0].MatchesPlug("display-a") {
		t.Fatalf("unexpected instance[0]: %+v", instances[0])
	}
	if instances[1].ID != "200" || instances[1].Status != PowerOff || !instances[1].MatchesPlug("10.0.0.20") {
		t.Fatalf("unexpected instance[1]: %+v", instances[1])
	}

	// Expire initial token; next call must refresh once and succeed.
	expireInitial.Store(true)
	st, err := client.GetPowerStatus(t.Context(), "200")
	if err != nil || st != PowerOff {
		t.Fatalf("GetPowerStatus after 401 refresh = (%q, %v)", st, err)
	}
	if got := authCalls.Load(); got != 2 {
		t.Fatalf("expected 2 auth calls after single refresh, got %d", got)
	}
	// Resolve by IP across pages.
	if stIP, err := client.GetPowerStatus(t.Context(), "10.0.0.10"); err != nil || stIP != PowerOn {
		t.Fatalf("GetPowerStatus by IP = (%q, %v)", stIP, err)
	}

	// Persistent 401 must fail after 1 refresh attempt without looping.
	forceAlways401.Store(true)
	if _, err := client.GetPowerStatus(t.Context(), "200"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected HTTP 401 error on persistent 401, got: %v", err)
	}
	if got := authCalls.Load(); got != 3 {
		t.Fatalf("expected exactly 1 refresh attempt on persistent 401 (total 3), got %d", got)
	}
	if mutationSeen.Load() {
		t.Fatal("ContaboClient issued non-GET request to API server")
	}
}

func TestDatahubClientAndTMCIsOffFallback(t *testing.T) {
	t.Parallel()

	t.Run("tmc_is_off_fallback", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name string
			svc  map[string]any
			want bool
		}{
			{"empty power_state falls back to status string", map[string]any{"power_state": "", "status": "stopped"}, true},
			{"whitespace power_state falls back to status 0", map[string]any{"power_state": "  ", "powerStatus": "", "status": 0}, true},
			{"empty power_state and empty status fall back to state", map[string]any{"power_state": "", "status": "", "state": " shutoff "}, true},
			{"trimmed power_state", map[string]any{"power_state": " stopped "}, true},
			{"non-empty status running beats state stopped", map[string]any{"power_state": "", "status": "running", "state": "stopped"}, false},
			{"non-empty power_state running beats status 0", map[string]any{"power_state": "running", "status": 0}, false},
			{"bool status false", map[string]any{"status": false}, true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				if got := TMCIsOff(tc.svc); got != tc.want {
					t.Fatalf("TMCIsOff(%v) = %v, want %v", tc.svc, got, tc.want)
				}
			})
		}
	})

	t.Run("pagination_ip_first_and_invalid_json_rejected", func(t *testing.T) {
		t.Parallel()
		var returnHTML atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer tmc-secret" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if returnHTML.Load() {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html>PHP Fatal Error</html>`))
				return
			}
			switch r.URL.Path {
			case "/portal/vps/services":
				if r.URL.Query().Get("page") == "1" {
					_ = json.MarshalWrite(w, map[string]any{
						"meta": map[string]any{"last_page": 2},
						"items": []map[string]any{
							{"vpsid": 51, "hostname": "dup-host", "ips": []string{"10.1.0.1"}, "power_state": "running"},
						},
					})
					return
				}
				_ = json.MarshalWrite(w, map[string]any{
					"meta": map[string]any{"last_page": 2},
					"items": []map[string]any{
						{"vpsid": 52, "hostname": "dup-host", "ips": []string{"10.1.0.2"}, "power_state": "", "status": "stopped"},
					},
				})
			case "/portal/vps/services/52":
				_ = json.MarshalWrite(w, map[string]any{
					"data": map[string]any{"vpsid": 52, "hostname": "dup-host", "power_state": "stopped"},
				})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		client, err := NewDatahubClient(DatahubConfig{APIURL: srv.URL, APIKey: "tmc-secret"})
		if err != nil {
			t.Fatalf("NewDatahubClient: %v", err)
		}
		defer func() { _ = client.Close() }()

		if err := client.CheckAuth(t.Context()); err != nil {
			t.Fatalf("CheckAuth: %v", err)
		}
		list, err := client.ListInstances(t.Context())
		if err != nil || len(list) != 2 {
			t.Fatalf("ListInstances = (%+v, %v)", list, err)
		}
		if st, err := client.GetPowerStatus(t.Context(), "10.1.0.2"); err != nil || st != PowerOff {
			t.Fatalf("GetPowerStatus by IP = (%q, %v), want off", st, err)
		}
		if st, err := client.GetPowerStatus(t.Context(), "52"); err != nil || st != PowerOff {
			t.Fatalf("GetPowerStatus by ID = (%q, %v), want off", st, err)
		}

		returnHTML.Store(true)
		if _, err := client.ListInstances(t.Context()); err == nil || !strings.Contains(err.Error(), "invalid JSON") {
			t.Fatalf("expected invalid JSON error on HTML 200, got: %v", err)
		}
	})
}

func TestVirtualizorClientAllowlistTLSAndValidation(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var statusResp map[string]any
	var listBody string

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("do") != "" {
			http.Error(w, "mutation parameter forbidden in fenceprobe", http.StatusBadRequest)
			return
		}
		switch q.Get("act") {
		case "listvs":
			mu.Lock()
			lb := listBody
			mu.Unlock()
			if lb != "" {
				_, _ = w.Write([]byte(lb))
				return
			}
			_ = json.MarshalWrite(w, map[string]any{
				"vs": map[string]any{
					"54": map[string]any{"vpsid": "54", "hostname": "node-1", "ips": map[string]any{"0": "10.2.0.54"}},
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

	// Default empty insecure => false (verify TLS), rejecting self-signed server with no warning.
	var warnBuf bytes.Buffer
	defClient, err := NewVirtualizorClient(VirtualizorConfig{
		APIURL:        srv.URL,
		APIKey:        "vk",
		APIPass:       "vp",
		WarningWriter: &warnBuf,
	})
	if err != nil {
		t.Fatalf("NewVirtualizorClient default insecure: %v", err)
	}
	if warnBuf.Len() != 0 {
		_ = defClient.Close()
		t.Fatalf("default insecure emitted unexpected TLS warning: %q", warnBuf.String())
	}
	if err := defClient.CheckAuth(t.Context()); err == nil {
		_ = defClient.Close()
		t.Fatal("default insecure unexpectedly accepted self-signed TLS cert")
	}
	_ = defClient.Close()

	// Explicit true => skip TLS verification + security warning written to WarningWriter (no DEPRECATION).
	warnBuf.Reset()
	client, err := NewVirtualizorClient(VirtualizorConfig{
		APIURL:        srv.URL,
		APIKey:        "vk",
		APIPass:       "vp",
		Insecure:      "true",
		WarningWriter: &warnBuf,
	})
	if err != nil {
		t.Fatalf("NewVirtualizorClient insecure=true: %v", err)
	}
	defer func() { _ = client.Close() }()
	if !strings.Contains(strings.ToLower(warnBuf.String()), "tls") || !strings.Contains(strings.ToLower(warnBuf.String()), "disabled") {
		t.Fatalf("expected TLS warning, got %q", warnBuf.String())
	}
	if strings.Contains(warnBuf.String(), "DEPRECATION") {
		t.Fatalf("unexpected DEPRECATION prefix in insecure=true warning: %q", warnBuf.String())
	}
	if err := client.CheckAuth(t.Context()); err != nil {
		t.Fatalf("CheckAuth: %v", err)
	}

	// Explicit false / 0 / no must verify TLS and reject self-signed server without warning.
	for _, flagVal := range []string{"false", "0", "no", "off"} {
		warnBuf.Reset()
		strictClient, err := NewVirtualizorClient(VirtualizorConfig{
			APIURL:        srv.URL,
			APIKey:        "vk",
			APIPass:       "vp",
			Insecure:      flagVal,
			WarningWriter: &warnBuf,
		})
		if err != nil {
			t.Fatalf("NewVirtualizorClient(--insecure=%s): %v", flagVal, err)
		}
		if warnBuf.Len() != 0 {
			_ = strictClient.Close()
			t.Fatalf("--insecure=%s emitted TLS disabled warning: %q", flagVal, warnBuf.String())
		}
		if err := strictClient.CheckAuth(t.Context()); err == nil {
			_ = strictClient.Close()
			t.Fatalf("--insecure=%s unexpectedly accepted self-signed TLS cert", flagVal)
		}
		_ = strictClient.Close()
	}

	if _, err := NewVirtualizorClient(VirtualizorConfig{
		APIURL:   srv.URL,
		APIKey:   "vk",
		APIPass:  "vp",
		Insecure: "maybe",
	}); err == nil {
		t.Fatal("expected error for invalid --insecure=maybe")
	}

	// Allowlist & error check on GetPowerStatus.
	cases := []struct {
		name    string
		payload map[string]any
		want    PowerState
		wantErr bool
	}{
		{"string 0", map[string]any{"status": "0"}, PowerOff, false},
		{"numeric 0", map[string]any{"status": 0}, PowerOff, false},
		{"off", map[string]any{"status": "off"}, PowerOff, false},
		{"stopped", map[string]any{"status": " STOPPED "}, PowerOff, false},
		{"bool false", map[string]any{"status": false}, PowerOff, false},
		{"string false", map[string]any{"status": "false"}, PowerOff, false},
		{"string 1", map[string]any{"status": "1"}, PowerOn, false},
		{"numeric 1", map[string]any{"status": 1}, PowerOn, false},
		{"on", map[string]any{"status": "on"}, PowerOn, false},
		{"running", map[string]any{"status": "running"}, PowerOn, false},
		{"bool true", map[string]any{"status": true}, PowerOn, false},
		{"string true", map[string]any{"status": "TRUE"}, PowerOn, false},
		{"empty fails closed", map[string]any{"status": ""}, PowerUnknown, true},
		{"missing fails closed", map[string]any{}, PowerUnknown, true},
		{"unknown fails closed", map[string]any{"status": "unknown"}, PowerUnknown, true},
		{"error status fails closed", map[string]any{"status": "error"}, PowerUnknown, true},
		{"numeric 2 fails closed", map[string]any{"status": 2}, PowerUnknown, true},
		{"error field fails closed", map[string]any{"status": "0", "error": "panel locked"}, "", true},
		{"empty error allowed", map[string]any{"status": "0", "error": ""}, PowerOff, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			statusResp = tc.payload
			mu.Unlock()
			got, err := client.GetPowerStatus(t.Context(), "10.2.0.54")
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %v, got %q", tc.payload, got)
				}
				if tc.want != "" && got != tc.want {
					t.Fatalf("GetPowerStatus(%v) error state = %q, want %q", tc.payload, got, tc.want)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("GetPowerStatus(%v) = (%q, %v), want %q", tc.payload, got, err, tc.want)
			}
		})
	}

	// listvs structure & HTML WAF validation.
	for _, tc := range []struct {
		name    string
		body    string
		wantErr bool
	}{
		{"error string", `{"error":"invalid api key"}`, true},
		{"error slice", `{"error":["bad credentials"],"vs":{}}`, true},
		{"missing vs struct", `{"title":"login"}`, true},
		{"empty object", `{}`, true},
		{"html waf", `<html><body>WAF Challenge</body></html>`, true},
		{"empty vs slice", `{"vs":[]}`, false},
		{"vps map", `{"vps":{"54":{"vpsid":"54","hostname":"n1"}},"error":""}`, false},
	} {
		t.Run("listvs_"+tc.name, func(t *testing.T) {
			mu.Lock()
			listBody = tc.body
			mu.Unlock()
			_, err := client.ListInstances(t.Context())
			if (err != nil) != tc.wantErr {
				t.Fatalf("ListInstances(%s) err=%v wantErr=%v", tc.name, err, tc.wantErr)
			}
		})
	}
}

func TestHelpers(t *testing.T) {
	t.Parallel()

	if !IsDigits("0123456789") || IsDigits("") || IsDigits("12a") {
		t.Fatal("IsDigits unexpected result")
	}
	if n, ok := ToIntAny(" 42 "); !ok || n != 42 {
		t.Fatalf("ToIntAny string = (%d, %v)", n, ok)
	}
	if n, ok := ToIntAny(float64(7)); !ok || n != 7 {
		t.Fatalf("ToIntAny float64 = (%d, %v)", n, ok)
	}
	if AnyToString(nil) != "" || AnyToString(float64(123)) != "123" || AnyToString(int64(99)) != "99" {
		t.Fatal("AnyToString unexpected result")
	}
	if d := ParseTimeout("2.5", time.Second); d != 2500*time.Millisecond {
		t.Fatalf("ParseTimeout = %v", d)
	}
	if d := ParseTimeout("-1", 5*time.Second); d != 5*time.Second {
		t.Fatalf("ParseTimeout negative fallback = %v", d)
	}
	if m, err := DecodeJSONObject([]byte("   \n")); err != nil || len(m) != 0 {
		t.Fatalf("DecodeJSONObject empty = (%v, %v)", m, err)
	}
	if _, err := DecodeJSONObject([]byte("<html>oops</html>")); err == nil {
		t.Fatal("expected invalid JSON error")
	}
	if id := NewRequestID(); len(id) != 36 || strings.Count(id, "-") != 4 {
		t.Fatalf("NewRequestID = %q", id)
	}
}

func TestResolveInstanceAmbiguityFailsClosed(t *testing.T) {
	t.Parallel()

	t.Run("contabo_duplicate_name_and_ip", func(t *testing.T) {
		t.Parallel()
		authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"access_token":"tok"}`))
		}))
		defer authSrv.Close()

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/compute/instances" {
				_ = json.MarshalWrite(w, map[string]any{
					"_pagination": map[string]any{"totalPages": 1},
					"data": []map[string]any{
						{"instanceId": 101, "name": "dup-node", "status": "running", "ipv4": "10.0.0.1"},
						{"instanceId": 102, "name": "dup-node", "status": "stopped", "ipv4": "10.0.0.2"},
						{"instanceId": 103, "name": "uniq-node", "status": "running", "ipv4": "10.0.0.1"},
					},
				})
				return
			}
			http.NotFound(w, r)
		}))
		defer apiSrv.Close()

		c, err := NewContaboClient(ContaboConfig{APIURL: apiSrv.URL, AuthURL: authSrv.URL})
		if err != nil {
			t.Fatalf("NewContaboClient: %v", err)
		}
		defer func() { _ = c.Close() }()

		if _, err := c.ResolveInstance(t.Context(), "dup-node"); err == nil ||
			!strings.Contains(err.Error(), "ambiguous") ||
			!strings.Contains(err.Error(), "101") ||
			!strings.Contains(err.Error(), "102") {
			t.Fatalf("expected ambiguity error listing 101 & 102, got: %v", err)
		}
		if _, err := c.ResolveInstance(t.Context(), "10.0.0.1"); err == nil ||
			!strings.Contains(err.Error(), "ambiguous") ||
			!strings.Contains(err.Error(), "101") ||
			!strings.Contains(err.Error(), "103") {
			t.Fatalf("expected ambiguity error listing 101 & 103, got: %v", err)
		}
		inst, err := c.ResolveInstance(t.Context(), "uniq-node")
		if err != nil || inst.ID != "103" {
			t.Fatalf("expected unique instance 103, got (%+v, %v)", inst, err)
		}
	})

	t.Run("datahub_duplicate_hostname_and_ip", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/portal/vps/services" {
				_ = json.MarshalWrite(w, map[string]any{
					"items": []map[string]any{
						{"vpsid": 51, "hostname": "dup-host", "ips": []string{"10.1.0.1"}, "power_state": "running"},
						{"vpsid": 52, "hostname": "dup-host", "ips": []string{"10.1.0.2"}, "power_state": "stopped"},
						{"vpsid": 53, "hostname": "other-host", "ips": []string{"10.1.0.2"}, "power_state": "running"},
					},
				})
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()

		c, err := NewDatahubClient(DatahubConfig{APIURL: srv.URL, APIKey: "k"})
		if err != nil {
			t.Fatalf("NewDatahubClient: %v", err)
		}
		defer func() { _ = c.Close() }()

		if _, err := c.ResolveInstance(t.Context(), "dup-host"); err == nil ||
			!strings.Contains(err.Error(), "ambiguous") ||
			!strings.Contains(err.Error(), "51") ||
			!strings.Contains(err.Error(), "52") {
			t.Fatalf("expected ambiguity error listing 51 & 52, got: %v", err)
		}
		if _, err := c.ResolveInstance(t.Context(), "10.1.0.2"); err == nil ||
			!strings.Contains(err.Error(), "ambiguous") ||
			!strings.Contains(err.Error(), "52") ||
			!strings.Contains(err.Error(), "53") {
			t.Fatalf("expected ambiguity error listing 52 & 53, got: %v", err)
		}
		// Unique IP still resolves cleanly even when hostname is duplicated.
		inst, err := c.ResolveInstance(t.Context(), "10.1.0.1")
		if err != nil || inst.ID != "51" {
			t.Fatalf("expected IP-first unique match 51, got (%+v, %v)", inst, err)
		}
	})

	t.Run("virtualizor_duplicate_hostname_and_ip", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("act") == "listvs" {
				_ = json.MarshalWrite(w, map[string]any{
					"vs": map[string]any{
						"54": map[string]any{"vpsid": "54", "hostname": "dup-virt", "ips": []string{"10.2.0.1"}},
						"55": map[string]any{"vpsid": "55", "hostname": "dup-virt", "ips": []string{"10.2.0.2"}},
						"56": map[string]any{"vpsid": "56", "hostname": "uniq-virt", "ips": []string{"10.2.0.2"}},
					},
				})
			}
		}))
		defer srv.Close()

		c, err := NewVirtualizorClient(VirtualizorConfig{APIURL: srv.URL, APIKey: "vk", APIPass: "vp", Insecure: "true"})
		if err != nil {
			t.Fatalf("NewVirtualizorClient: %v", err)
		}
		defer func() { _ = c.Close() }()

		if _, err := c.ResolveInstance(t.Context(), "dup-virt"); err == nil ||
			!strings.Contains(err.Error(), "ambiguous") ||
			!strings.Contains(err.Error(), "54") ||
			!strings.Contains(err.Error(), "55") {
			t.Fatalf("expected ambiguity error listing 54 & 55, got: %v", err)
		}
		if _, err := c.ResolveInstance(t.Context(), "10.2.0.2"); err == nil ||
			!strings.Contains(err.Error(), "ambiguous") ||
			!strings.Contains(err.Error(), "55") ||
			!strings.Contains(err.Error(), "56") {
			t.Fatalf("expected ambiguity error listing 55 & 56, got: %v", err)
		}
		inst, err := c.ResolveInstance(t.Context(), "54")
		if err != nil || inst.ID != "54" {
			t.Fatalf("expected unique vps 54, got (%+v, %v)", inst, err)
		}
	})
}

func TestPowerUnknownAllowlistsAcrossProviders(t *testing.T) {
	t.Parallel()

	t.Run("contabo_unknown_states", func(t *testing.T) {
		t.Parallel()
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
						{"instanceId": 1, "name": "n-stop", "status": "stopping"},
						{"instanceId": 2, "name": "n-err", "status": "error"},
						{"instanceId": 3, "name": "n-empty", "status": ""},
						{"instanceId": 4, "name": "n-run", "status": "running"},
						{"instanceId": 5, "name": "n-off", "status": "stopped"},
					},
				})
			case "/compute/instances/1":
				_ = json.MarshalWrite(w, map[string]any{"data": []map[string]any{{"instanceId": 1, "name": "n-stop", "status": "stopping"}}})
			case "/compute/instances/2":
				_ = json.MarshalWrite(w, map[string]any{"data": []map[string]any{{"instanceId": 2, "name": "n-err", "status": "error"}}})
			case "/compute/instances/3":
				_ = json.MarshalWrite(w, map[string]any{"data": []map[string]any{{"instanceId": 3, "name": "n-empty"}}})
			}
		}))
		defer apiSrv.Close()

		c, err := NewContaboClient(ContaboConfig{APIURL: apiSrv.URL, AuthURL: authSrv.URL})
		if err != nil {
			t.Fatalf("NewContaboClient: %v", err)
		}
		defer func() { _ = c.Close() }()

		list, err := c.ListInstances(t.Context())
		if err != nil || len(list) != 5 {
			t.Fatalf("ListInstances = (%+v, %v)", list, err)
		}
		want := []PowerState{PowerUnknown, PowerUnknown, PowerUnknown, PowerOn, PowerOff}
		for i, w := range want {
			if list[i].Status != w {
				t.Fatalf("list[%d].Status = %q, want %q", i, list[i].Status, w)
			}
		}
		for _, plug := range []string{"1", "2", "3", "n-stop", "n-err", "n-empty"} {
			st, err := c.GetPowerStatus(t.Context(), plug)
			if err == nil || st == PowerOn || st == PowerOff {
				t.Fatalf("GetPowerStatus(%q) must fail closed on unknown state, got (%q, %v)", plug, st, err)
			}
		}
	})

	t.Run("datahub_unknown_states", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/portal/vps/services":
				_ = json.MarshalWrite(w, map[string]any{
					"items": []map[string]any{
						{"vpsid": 10, "hostname": "d-stopping", "power_state": "stopping"},
						{"vpsid": 11, "hostname": "d-err", "power_state": "error"},
						{"vpsid": 12, "hostname": "d-empty"},
						{"vpsid": 13, "hostname": "d-num2", "status": 2},
						{"vpsid": 14, "hostname": "d-on", "status": 1},
					},
				})
			case "/portal/vps/services/10":
				_ = json.MarshalWrite(w, map[string]any{"vpsid": 10, "hostname": "d-stopping", "power_state": "stopping"})
			case "/portal/vps/services/11":
				_ = json.MarshalWrite(w, map[string]any{"vpsid": 11, "hostname": "d-err", "power_state": "error"})
			case "/portal/vps/services/12":
				_ = json.MarshalWrite(w, map[string]any{"vpsid": 12, "hostname": "d-empty"})
			}
		}))
		defer srv.Close()

		c, err := NewDatahubClient(DatahubConfig{APIURL: srv.URL, APIKey: "k"})
		if err != nil {
			t.Fatalf("NewDatahubClient: %v", err)
		}
		defer func() { _ = c.Close() }()

		list, err := c.ListInstances(t.Context())
		if err != nil || len(list) != 5 {
			t.Fatalf("ListInstances = (%+v, %v)", list, err)
		}
		want := []PowerState{PowerUnknown, PowerUnknown, PowerUnknown, PowerUnknown, PowerOn}
		for i, w := range want {
			if list[i].Status != w {
				t.Fatalf("list[%d].Status = %q, want %q", i, list[i].Status, w)
			}
		}
		for _, plug := range []string{"10", "11", "12", "d-stopping", "d-err", "d-empty", "d-num2"} {
			st, err := c.GetPowerStatus(t.Context(), plug)
			if err == nil || st == PowerOn || st == PowerOff {
				t.Fatalf("GetPowerStatus(%q) must fail closed on unknown state, got (%q, %v)", plug, st, err)
			}
		}
		if TMCIsOff(map[string]any{"power_state": "stopping"}) ||
			TMCIsOff(map[string]any{"power_state": "error"}) ||
			TMCIsOff(map[string]any{"status": 0.5}) ||
			TMCIsOff(map[string]any{"status": -0.5}) ||
			TMCIsOff(map[string]any{"status": 1.9}) ||
			TMCIsOff(map[string]any{"status": math.NaN()}) ||
			TMCIsOff(map[string]any{}) {
			t.Fatal("TMCIsOff must return false for stopping/error/non-integer floats/empty")
		}
		if st := tmcPowerState(map[string]any{"status": 0.5}); st != PowerUnknown {
			t.Fatalf("tmcPowerState(0.5) = %q, want PowerUnknown", st)
		}
		if st := tmcPowerState(map[string]any{"status": -0.5}); st != PowerUnknown {
			t.Fatalf("tmcPowerState(-0.5) = %q, want PowerUnknown", st)
		}
		if st := tmcPowerState(map[string]any{"status": 1.9}); st != PowerUnknown {
			t.Fatalf("tmcPowerState(1.9) = %q, want PowerUnknown", st)
		}
		if st := tmcPowerState(map[string]any{"status": math.NaN()}); st != PowerUnknown {
			t.Fatalf("tmcPowerState(NaN) = %q, want PowerUnknown", st)
		}
	})

	t.Run("virtualizor_unknown_states", func(t *testing.T) {
		t.Parallel()
		var mu sync.Mutex
		statusByID := map[string]any{
			"60": "",
			"61": "stopping",
			"62": "0",
			"63": "1",
		}
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			switch q.Get("act") {
			case "listvs":
				_ = json.MarshalWrite(w, map[string]any{
					"vs": map[string]any{
						"60": map[string]any{"vpsid": "60", "hostname": "v-missing"},
						"61": map[string]any{"vpsid": "61", "hostname": "v-stopping", "status": "stopping"},
						"62": map[string]any{"vpsid": "62", "hostname": "v-off", "status": "0"},
						"63": map[string]any{"vpsid": "63", "hostname": "v-on", "status": "1"},
					},
				})
			case "start":
				mu.Lock()
				st := statusByID[q.Get("svs")]
				mu.Unlock()
				_ = json.MarshalWrite(w, map[string]any{"status": st})
			}
		}))
		defer srv.Close()

		c, err := NewVirtualizorClient(VirtualizorConfig{APIURL: srv.URL, APIKey: "vk", APIPass: "vp", Insecure: "true"})
		if err != nil {
			t.Fatalf("NewVirtualizorClient: %v", err)
		}
		defer func() { _ = c.Close() }()

		list, err := c.ListInstances(t.Context())
		if err != nil || len(list) != 4 {
			t.Fatalf("ListInstances = (%+v, %v)", list, err)
		}
		want := []PowerState{PowerUnknown, PowerUnknown, PowerOff, PowerOn}
		for i, w := range want {
			if list[i].Status != w {
				t.Fatalf("list[%d].Status = %q, want %q", i, list[i].Status, w)
			}
		}
		for _, plug := range []string{"60", "61", "v-missing", "v-stopping"} {
			st, err := c.GetPowerStatus(t.Context(), plug)
			if err == nil || st != PowerUnknown {
				t.Fatalf("GetPowerStatus(%q) must fail closed with PowerUnknown, got (%q, %v)", plug, st, err)
			}
		}
		if st, err := c.GetPowerStatus(t.Context(), "62"); err != nil || st != PowerOff {
			t.Fatalf("GetPowerStatus(62) = (%q, %v), want PowerOff", st, err)
		}
		if st, err := c.GetPowerStatus(t.Context(), "63"); err != nil || st != PowerOn {
			t.Fatalf("GetPowerStatus(63) = (%q, %v), want PowerOn", st, err)
		}
	})
}

func TestVirtualizorGetPowerStatusByIDAndDeterministicIPs(t *testing.T) {
	t.Parallel()

	var listCalls atomic.Int32
	var startCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch q.Get("act") {
		case "listvs":
			listCalls.Add(1)
			_ = json.MarshalWrite(w, map[string]any{
				"vs": map[string]any{
					"77": map[string]any{
						"vpsid":    "77",
						"hostname": "v-sorted",
						"status":   "1",
						"ips":      []any{"10.0.0.9", "10.0.0.2"},
						"ip":       "10.0.0.5",
					},
				},
			})
		case "start":
			startCalls.Add(1)
			switch q.Get("svs") {
			case "77":
				_ = json.MarshalWrite(w, map[string]any{"status": "1"})
			case "78":
				_ = json.MarshalWrite(w, map[string]any{"status": "0"})
			default:
				_ = json.MarshalWrite(w, map[string]any{"status": "migrating"})
			}
		}
	}))
	defer srv.Close()

	c, err := NewVirtualizorClient(VirtualizorConfig{APIURL: srv.URL, APIKey: "vk", APIPass: "vp", Insecure: "true"})
	if err != nil {
		t.Fatalf("NewVirtualizorClient: %v", err)
	}
	defer func() { _ = c.Close() }()

	if _, err := c.GetPowerStatusByID(t.Context(), "  "); err == nil {
		t.Fatal("expected error for empty ID")
	}
	if st, err := c.GetPowerStatusByID(t.Context(), "77"); err != nil || st != PowerOn {
		t.Fatalf("GetPowerStatusByID(77) = (%q, %v), want PowerOn", st, err)
	}
	if st, err := c.GetPowerStatusByID(t.Context(), " 77 "); err != nil || st != PowerOn {
		t.Fatalf("GetPowerStatusByID(\" 77 \") = (%q, %v), want PowerOn", st, err)
	}
	if st, err := c.GetPowerStatusByID(t.Context(), "78"); err != nil || st != PowerOff {
		t.Fatalf("GetPowerStatusByID(78) = (%q, %v), want PowerOff", st, err)
	}
	if st, err := c.GetPowerStatusByID(t.Context(), "79"); err == nil || st != PowerUnknown {
		t.Fatalf("GetPowerStatusByID(79) = (%q, %v), want PowerUnknown+err", st, err)
	}
	if listCalls.Load() != 0 || startCalls.Load() != 4 {
		t.Fatalf("expected GetPowerStatusByID to skip listvs: list=%d start=%d", listCalls.Load(), startCalls.Load())
	}

	list, err := c.ListInstances(t.Context())
	if err != nil || len(list) != 1 {
		t.Fatalf("ListInstances = (%+v, %v)", list, err)
	}
	wantIPs := []string{"10.0.0.2", "10.0.0.5", "10.0.0.9"}
	if !slices.Equal(list[0].IPs, wantIPs) {
		t.Fatalf("Virtualizor Instance.IPs = %v, want sorted %v", list[0].IPs, wantIPs)
	}
}

func TestDatahubDeterministicIPsAndContaboAuthClientReused(t *testing.T) {
	t.Parallel()

	ips := tmcServiceIPs(map[string]any{
		"ip":   "10.0.0.9",
		"ipv4": "10.0.0.2",
		"ips":  []any{"10.0.0.5", "10.0.0.1"},
	})
	wantIPs := []string{"10.0.0.1", "10.0.0.2", "10.0.0.5", "10.0.0.9"}
	if !slices.Equal(ips, wantIPs) {
		t.Fatalf("tmcServiceIPs = %v, want sorted %v", ips, wantIPs)
	}

	var authCalls atomic.Int32
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := authCalls.Add(1)
		_, _ = w.Write([]byte(`{"access_token":"tok-` + string(rune('0'+n)) + `"}`))
	}))
	defer authSrv.Close()

	c, err := NewContaboClient(ContaboConfig{
		APIURL:   "https://api.example.com/v1",
		AuthURL:  authSrv.URL,
		ClientID: "cid",
		Username: "u",
		Password: "p",
	})
	if err != nil {
		t.Fatalf("NewContaboClient: %v", err)
	}
	defer func() { _ = c.Close() }()
	if c.authClient == nil {
		t.Fatal("expected authClient initialized in NewContaboClient")
	}
	firstAuthClient := c.authClient
	if _, err := c.RefreshToken(t.Context(), ""); err != nil {
		t.Fatalf("first RefreshToken: %v", err)
	}
	if _, err := c.RefreshToken(t.Context(), "tok-1"); err != nil {
		t.Fatalf("second RefreshToken: %v", err)
	}
	if c.authClient != firstAuthClient || authCalls.Load() != 2 {
		t.Fatalf("expected same authClient across 2 fetches (calls=%d)", authCalls.Load())
	}
}

func TestParseTimeoutRejectsNonFiniteAndOverflow(t *testing.T) {
	t.Parallel()
	const def = 15 * time.Second
	if got := ParseTimeout("2.5", def); got != 2500*time.Millisecond {
		t.Fatalf("ParseTimeout(2.5) = %v, want 2.5s", got)
	}
	for _, raw := range []string{"", "0", "1e-12", "-1", "NaN", "+Inf", "-Inf", "1e20", "9223372036.854775807", "abc"} {
		if got := ParseTimeout(raw, def); got != def {
			t.Fatalf("ParseTimeout(%q) = %v, want default %v", raw, got, def)
		}
	}
}

func TestRegressionHK1HK2HK4AndErrBodyCap(t *testing.T) {
	t.Parallel()

	// HK-1: explicit power fields precede billing status/state, and 0/1/true/false strings work.
	hk1Cases := []struct {
		name string
		svc  map[string]any
		want PowerState
	}{
		{"power_status_overrides_billing_status", map[string]any{"status": 1, "power_status": "stopped"}, PowerOff},
		{"powerState_overrides_active_status", map[string]any{"status": "active", "powerState": "off"}, PowerOff},
		{"power_state_zero_string", map[string]any{"power_state": "0", "status": 1}, PowerOff},
		{"power_state_false_string", map[string]any{"power_state": "false", "status": "active"}, PowerOff},
		{"power_state_one_string", map[string]any{"power_state": "1", "status": 0}, PowerOn},
		{"power_state_true_string", map[string]any{"power_state": "true"}, PowerOn},
		{"power_state_numeric_zero", map[string]any{"power_state": 0, "status": 1}, PowerOff},
		{"power_state_stopping_does_not_fall_through", map[string]any{"power_state": "stopping", "status": 1}, PowerUnknown},
		{"empty_power_state_falls_through_to_powerState", map[string]any{"power_state": "", "powerState": "0"}, PowerOff},
		{"status_zero_string", map[string]any{"status": "0"}, PowerOff},
	}
	for _, tc := range hk1Cases {
		if got := tmcPowerState(tc.svc); got != tc.want {
			t.Errorf("HK-1 %s: tmcPowerState(%v) = %q, want %q", tc.name, tc.svc, got, tc.want)
		}
	}

	// HK-2: Virtualizor and common float64 helpers reject non-integral / non-finite floats.
	for _, raw := range []any{0.5, -0.5, 1.9, math.NaN(), math.Inf(1), math.Inf(-1), 2, "2"} {
		if got := virtPowerState(raw); got != PowerUnknown {
			t.Errorf("HK-2 virtPowerState(%v) = %q, want PowerUnknown", raw, got)
		}
	}
	if virtPowerState(0.0) != PowerOff || virtPowerState(1.0) != PowerOn || virtPowerState(false) != PowerOff || virtPowerState(true) != PowerOn {
		t.Fatal("HK-2 virtPowerState rejected valid 0/1/bool")
	}
	for _, raw := range []any{0.5, -0.5, 1.9, math.NaN(), math.Inf(1), 1e20, float64(math.MaxInt64)} {
		if n, ok := ToIntAny(raw); ok {
			t.Errorf("HK-2 ToIntAny(%v) = (%d, true), want (_, false)", raw, n)
		}
	}
	if n, ok := ToIntAny(42.0); !ok || n != 42 {
		t.Fatalf("HK-2 ToIntAny(42.0) = (%d, %v), want (42, true)", n, ok)
	}
	if got := AnyToString(0.5); got != "0.5" {
		t.Fatalf("HK-2 AnyToString(0.5) = %q, want 0.5", got)
	}
	if got := AnyToString(math.NaN()); got != "NaN" {
		t.Fatalf("HK-2 AnyToString(NaN) = %q, want NaN", got)
	}
	if got := AnyToString(7.0); got != "7" {
		t.Fatalf("HK-2 AnyToString(7.0) = %q, want 7", got)
	}

	// HK-4: Contabo stops on empty page even if totalPages is huge.
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"tok"}`))
	}))
	defer authSrv.Close()
	var contaboPages atomic.Int32
	contaboSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		contaboPages.Add(1)
		_ = json.MarshalWrite(w, map[string]any{
			"data":        []any{},
			"_pagination": map[string]any{"totalPages": 100000},
		})
	}))
	defer contaboSrv.Close()
	cc, err := NewContaboClient(ContaboConfig{APIURL: contaboSrv.URL, AuthURL: authSrv.URL})
	if err != nil {
		t.Fatalf("NewContaboClient: %v", err)
	}
	defer func() { _ = cc.Close() }()
	if _, err := cc.ListInstances(t.Context()); err != nil {
		t.Fatalf("HK-4 empty page ListInstances err = %v", err)
	}
	if contaboPages.Load() != 1 {
		t.Fatalf("HK-4 Contabo empty page fetched %d pages, want 1", contaboPages.Load())
	}

	// HK-4: Datahub hits hard pagination cap when server lies indefinitely.
	dhSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.MarshalWrite(w, map[string]any{
			"data":       []map[string]any{{"vpsid": 1}},
			"totalPages": 99999,
		})
	}))
	defer dhSrv.Close()
	dc, err := NewDatahubClient(DatahubConfig{APIURL: dhSrv.URL, APIKey: "k"})
	if err != nil {
		t.Fatalf("NewDatahubClient: %v", err)
	}
	defer func() { _ = dc.Close() }()
	if _, err := dc.ListInstances(t.Context()); err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("HK-4 Datahub unbounded pagination err = %v, want exceeded cap error", err)
	}

	// Error body excerpt cap (~512 B) + non-http scheme rejection.
	bigErrSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write(bytes.Repeat([]byte("WAF-BLOCK-"), 200))
	}))
	defer bigErrSrv.Close()
	dcErr, err := NewDatahubClient(DatahubConfig{APIURL: bigErrSrv.URL, APIKey: "k"})
	if err != nil {
		t.Fatalf("NewDatahubClient: %v", err)
	}
	defer func() { _ = dcErr.Close() }()
	if _, err := dcErr.ListInstances(t.Context()); err == nil || len(err.Error()) > 560 {
		t.Fatalf("expected capped error body, got len=%d err=%v", len(err.Error()), err)
	}
	if _, err := NewDatahubClient(DatahubConfig{APIURL: "ftp://user:secret@example.com/api"}); err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("expected ftp scheme rejected without leaking userinfo, got err=%v", err)
	}
}

func TestRegressionFA1FA3FA6(t *testing.T) {
	t.Parallel()

	// FA-1: explicit power keys precede billing status/state, and transitional/billing
	// "shutdown" and "suspended" fail closed as PowerUnknown.
	t.Run("FA-1_power_key_precedence_and_fail_closed_states", func(t *testing.T) {
		t.Parallel()
		// Split-brain hazard: billing status="suspended" while power_status="running".
		if got := tmcPowerState(map[string]any{"status": "suspended", "power_status": "running"}); got != PowerOn {
			t.Fatalf("expected PowerOn when power_status=running and status=suspended, got %q", got)
		}
		if TMCIsOff(map[string]any{"status": "suspended", "power_status": "running"}) {
			t.Fatal("TMCIsOff must be false when power_status=running even if status=suspended")
		}
		// Billing/transitional states without explicit off state must fail closed as PowerUnknown.
		for _, svc := range []map[string]any{
			{"status": "suspended"},
			{"status": "shutdown"},
			{"power_state": "shutdown"},
			{"power_status": "suspended"},
		} {
			if got := tmcPowerState(svc); got != PowerUnknown {
				t.Fatalf("tmcPowerState(%v) = %q, want PowerUnknown", svc, got)
			}
			if TMCIsOff(svc) {
				t.Fatalf("TMCIsOff(%v) = true, want false", svc)
			}
		}
		if got := contaboPowerState("shutdown"); got != PowerUnknown {
			t.Fatalf("contaboPowerState(shutdown) = %q, want PowerUnknown", got)
		}
	})

	// FA-3: both Contabo and Datahub enforce maxListPages = 100.
	t.Run("FA-3_max_list_pages_100", func(t *testing.T) {
		t.Parallel()
		authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"access_token":"tok"}`))
		}))
		defer authSrv.Close()

		var contaboCalls atomic.Int32
		contaboSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			contaboCalls.Add(1)
			_ = json.MarshalWrite(w, map[string]any{
				"data":        []map[string]any{{"instanceId": 1, "name": "n1", "status": "running"}},
				"_pagination": map[string]any{"totalPages": 500},
			})
		}))
		defer contaboSrv.Close()

		cc, err := NewContaboClient(ContaboConfig{APIURL: contaboSrv.URL, AuthURL: authSrv.URL})
		if err != nil {
			t.Fatalf("NewContaboClient: %v", err)
		}
		defer func() { _ = cc.Close() }()
		if _, err := cc.ListInstances(t.Context()); err == nil || !strings.Contains(err.Error(), "exceeded 100 pages") {
			t.Fatalf("Contabo pagination err = %v, want exceeded 100 pages", err)
		}
		if contaboCalls.Load() != 100 {
			t.Fatalf("Contabo calls = %d, want 100", contaboCalls.Load())
		}

		var dhCalls atomic.Int32
		dhSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			dhCalls.Add(1)
			_ = json.MarshalWrite(w, map[string]any{
				"data":       []map[string]any{{"vpsid": 1}},
				"totalPages": 500,
			})
		}))
		defer dhSrv.Close()

		dc, err := NewDatahubClient(DatahubConfig{APIURL: dhSrv.URL, APIKey: "k"})
		if err != nil {
			t.Fatalf("NewDatahubClient: %v", err)
		}
		defer func() { _ = dc.Close() }()
		if _, err := dc.ListInstances(t.Context()); err == nil || !strings.Contains(err.Error(), "exceeded 100 pages") {
			t.Fatalf("Datahub pagination err = %v, want exceeded 100 pages", err)
		}
		if dhCalls.Load() != 100 {
			t.Fatalf("Datahub calls = %d, want 100", dhCalls.Load())
		}
	})

	// FA-6: Virtualizor skips insecure-TLS warning when custom HTTPClient is provided,
	// CheckVirtualizorError formats float64 without %v scientific notation, and
	// Contabo token error bodies are capped to 512B.
	t.Run("FA-6_tls_warning_float_format_and_token_err_cap", func(t *testing.T) {
		t.Parallel()
		var warnBuf bytes.Buffer
		vc, err := NewVirtualizorClient(VirtualizorConfig{
			APIURL:        "https://panel.example.com:4083",
			APIKey:        "vk",
			APIPass:       "vp",
			HTTPClient:    &http.Client{Timeout: time.Second},
			WarningWriter: &warnBuf,
		})
		if err != nil {
			t.Fatalf("NewVirtualizorClient with HTTPClient: %v", err)
		}
		defer func() { _ = vc.Close() }()
		if warnBuf.Len() != 0 {
			t.Fatalf("expected no TLS-disabled warning when HTTPClient != nil, got %q", warnBuf.String())
		}

		if err := CheckVirtualizorError(map[string]any{"error": float64(1000000)}); err == nil || !strings.Contains(err.Error(), "1000000") {
			t.Fatalf("CheckVirtualizorError float64 = %v, want 1000000", err)
		}

		authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write(bytes.Repeat([]byte("AUTH-ERR-"), 200))
		}))
		defer authSrv.Close()
		cc, err := NewContaboClient(ContaboConfig{APIURL: "https://api.example.com/v1", AuthURL: authSrv.URL})
		if err != nil {
			t.Fatalf("NewContaboClient: %v", err)
		}
		defer func() { _ = cc.Close() }()
		if _, err := cc.Token(t.Context()); err == nil || len(err.Error()) > 560 {
			t.Fatalf("expected capped token error body, got len=%d err=%v", len(err.Error()), err)
		}
	})
}
