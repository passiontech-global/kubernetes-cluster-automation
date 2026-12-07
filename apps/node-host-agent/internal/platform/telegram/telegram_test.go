package telegram

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSendHTMLAndNoTokenLeak(t *testing.T) {
	var gotPath string
	var gotPayload map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotPayload)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	if err := SendHTML(t.Context(), srv.Client(), srv.URL, "", "-1001", "109", "hi"); err != nil {
		t.Fatalf("empty token should noop, got %v", err)
	}
	if gotPath != "" {
		t.Fatalf("expected no request on empty token, got %s", gotPath)
	}

	err := SendHTML(t.Context(), srv.Client(), srv.URL, "secret-token-xyz", "-1001", "844334", "<b>hello</b>")
	if err != nil {
		t.Fatalf("SendHTML: %v", err)
	}
	if gotPath != "/botsecret-token-xyz/sendMessage" {
		t.Fatalf("path = %q", gotPath)
	}
	if gotPayload["chat_id"] != "-1001" || gotPayload["parse_mode"] != "HTML" {
		t.Fatalf("payload = %+v", gotPayload)
	}
	if tid, ok := gotPayload["message_thread_id"].(float64); !ok || int64(tid) != 844334 {
		t.Fatalf("message_thread_id = %#v", gotPayload["message_thread_id"])
	}

	// Error must not leak token
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "bad chat", http.StatusBadRequest)
	}))
	defer errSrv.Close()
	err = SendHTML(t.Context(), errSrv.Client(), errSrv.URL, "secret-token-xyz", "-1001", "", "msg")
	if err == nil {
		t.Fatal("expected error on HTTP 400")
	}
	if strings.Contains(err.Error(), "secret-token-xyz") {
		t.Fatalf("error leaked bot token: %v", err)
	}

	if got := EscapeHTML(`a"b<c>&`); got != "a&quot;b&lt;c&gt;&amp;" {
		t.Fatalf("EscapeHTML = %q", got)
	}
	if err := SendHTML(t.Context(), srv.Client(), srv.URL, "tok", "-1001", "not-a-num", "hi"); err == nil {
		t.Fatal("expected error for invalid threadID")
	}

	var calls int
	okFalseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"ok":false,"description":"chat not found"}`))
	}))
	defer okFalseSrv.Close()
	err = SendHTML(t.Context(), okFalseSrv.Client(), okFalseSrv.URL, "tok", "-1001", "", "hi")
	if err == nil || !strings.Contains(err.Error(), "chat not found") || calls != 2 {
		t.Fatalf("got err=%v calls=%d, want 429 retry + ok:false error", err, calls)
	}
}
