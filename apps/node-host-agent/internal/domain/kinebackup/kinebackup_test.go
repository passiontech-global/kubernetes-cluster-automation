package kinebackup

import (
	"bytes"
	"context"
	json "encoding/json/v2"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"filippo.io/age"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/s3v4"
)

type mockR2Obj struct {
	body []byte
	lm   string
}

type mockR2 struct {
	mu            sync.Mutex
	objects       map[string]mockR2Obj
	writerList403 bool
	delete403Keys map[string]bool
	requests      []string
	// clock stamps uploads. Tests drive Run with a fixed Config.Now, so a
	// real-time stamp would make object freshness depend on when the
	// suite runs; callers that assert on staleness must pin it.
	clock func() time.Time
}

func newMockR2() *mockR2 {
	return &mockR2{
		objects:       map[string]mockR2Obj{},
		delete403Keys: map[string]bool{},
		clock:         time.Now,
	}
}

func (m *mockR2) add(key string, ageDays float64, now time.Time, body []byte) {
	ts := now.Add(-time.Duration(ageDays * float64(24*time.Hour))).UTC()
	m.mu.Lock()
	m.objects[key] = mockR2Obj{
		body: body,
		lm:   ts.Format("2006-01-02T15:04:05.000Z"),
	}
	m.mu.Unlock()
}

func (m *mockR2) accessKeyFromReq(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if _, after, ok := strings.Cut(auth, "Credential="); ok {
		ak, _, _ := strings.Cut(after, "/")
		return ak
	}
	return ""
}

func (m *mockR2) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ak := m.accessKeyFromReq(r)
	m.mu.Lock()
	m.requests = append(m.requests, fmt.Sprintf("%s %s (%s)", r.Method, r.URL.Path, ak))
	m.mu.Unlock()

	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 2)
	key := ""
	if len(parts) == 2 {
		key = parts[1]
	}

	switch r.Method {
	case http.MethodGet:
		if r.URL.Query().Get("list-type") == "2" {
			m.mu.Lock()
			if m.writerList403 && ak == "writer-ak" {
				m.mu.Unlock()
				http.Error(w, "<Error><Code>AccessDenied</Code></Error>", http.StatusForbidden)
				return
			}
			prefix := r.URL.Query().Get("prefix")
			type kv struct {
				k string
				v mockR2Obj
			}
			var items []kv
			for k, v := range m.objects {
				if strings.HasPrefix(k, prefix) {
					items = append(items, kv{k: k, v: v})
				}
			}
			m.mu.Unlock()
			var buf strings.Builder
			buf.WriteString(`<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IsTruncated>false</IsTruncated>`)
			for _, it := range items {
				fmt.Fprintf(&buf, `<Contents><Key>%s</Key><LastModified>%s</LastModified><Size>%d</Size></Contents>`,
					escapeXML(it.k), it.v.lm, len(it.v.body))
			}
			buf.WriteString(`</ListBucketResult>`)
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(buf.String()))
			return
		}
	case http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		m.mu.Lock()
		m.objects[key] = mockR2Obj{
			body: body,
			lm:   m.clock().UTC().Format("2006-01-02T15:04:05.000Z"),
		}
		m.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		return
	case http.MethodDelete:
		m.mu.Lock()
		deny := m.delete403Keys[key]
		_, ok := m.objects[key]
		if !deny && ok {
			delete(m.objects, key)
		}
		m.mu.Unlock()
		if deny {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		if ok {
			w.WriteHeader(http.StatusNoContent)
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
		return
	}
	http.Error(w, "unsupported", http.StatusMethodNotAllowed)
}

func escapeXML(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func setupSecretDir(t *testing.T, pgPW, wAK, wSK, rAK, rSK string) string {
	t.Helper()
	dir := t.TempDir()
	write := func(sub, file, val string) {
		if val == "" {
			return
		}
		p := filepath.Join(dir, sub, file)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(val), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("kine", "kine-pg-password", pgPW)
	write("kine-r2-writer", "access-key", wAK)
	write("kine-r2-writer", "secret-key", wSK)
	write("kine-r2-reader", "access-key", rAK)
	write("kine-r2-reader", "secret-key", rSK)
	return dir
}

func TestAgeEncryptDecryptRoundtrip(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "kine.dump")
	dst := filepath.Join(dir, "kine.dump.age")
	want := []byte("PGDMP-test-payload-0123456789abcdef")
	if err := os.WriteFile(src, want, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EncryptFile(src, dst, id.Recipient().String()); err != nil {
		t.Fatalf("EncryptFile: %v", err)
	}

	f, err := os.Open(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	r, err := age.Decrypt(f, id)
	if err != nil {
		t.Fatalf("age.Decrypt: %v", err)
	}
	got, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("roundtrip mismatch: got %q want %q", got, want)
	}
}

func TestPruneR2BackupsRetentionAndFallback(t *testing.T) {
	r2 := newMockR2()
	r2.writerList403 = true
	srv := httptest.NewServer(r2)
	defer srv.Close()

	now := time.Date(2026, 12, 3, 18, 0, 0, 0, time.UTC)
	for d := 1; d <= 10; d++ {
		ts := now.Add(-time.Duration(d) * 24 * time.Hour).Format("20060102T150405Z")
		r2.add(fmt.Sprintf("nonprod/kine/kine-nonprod-%s.dump.age", ts), float64(d), now, []byte("payload"))
	}

	writer := &s3v4.Client{Endpoint: srv.URL, Bucket: "b", AccessKey: "writer-ak", SecretKey: "wsk"}
	reader := &s3v4.Client{Endpoint: srv.URL, Bucket: "b", AccessKey: "reader-ak", SecretKey: "rsk"}

	res := PruneR2Backups(t.Context(), writer, reader, PruneConfig{
		Prefix:            "nonprod/kine/",
		Cluster:           "nonprod",
		RetentionDays:     7,
		RetentionMinCount: 3,
		Now:               now,
	})
	if res.PruneOK != 1 || res.PrunedCount != 3 || res.RetainedCount == nil || *res.RetainedCount != 7 {
		t.Fatalf("unexpected prune result: %+v", res)
	}
}

func TestRunFullSuccessFallbackAndLiveSafetySkip(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}

	// 1) Live-safety skip when secrets missing
	cs := fake.NewSimpleClientset()
	var out bytes.Buffer
	err = Run(t.Context(), Config{
		ClusterName: "nonprod",
		SecretsDir:  t.TempDir(),
		ScratchDir:  t.TempDir(),
		Kube:        cs,
		Out:         &out,
		ErrOut:      &out,
	})
	if err != nil {
		t.Fatalf("live-safety skip returned error: %v", err)
	}
	cm, err := cs.CoreV1().ConfigMaps("node-ops").Get(t.Context(), "kine-r2-backup-status", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected status ConfigMap created on skip: %v", err)
	}
	if cm.Data["state"] != "skipped" || cm.Data["enabled"] != "0" || cm.Data["last_run_ok"] != "1" {
		t.Fatalf("unexpected skip CM data: %+v", cm.Data)
	}

	// 2) Full backup run: pg_dump -> age.Encrypt -> R2 upload -> prune -> K8s CM upsert
	r2 := newMockR2()
	r2Srv := httptest.NewServer(r2)
	defer r2Srv.Close()

	var tgCalls int
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tgCalls++
		var p map[string]any
		_ = json.UnmarshalRead(r.Body, &p)
		w.WriteHeader(http.StatusOK)
	}))
	defer tgSrv.Close()

	now := time.Date(2026, 12, 3, 1, 0, 0, 0, time.UTC)
	// Pin upload stamps to the same fixed clock the runs use: steps 3 and 4
	// assert skipped_fresh at +2h and a stale-fallback + failed dump at +48h
	// against FallbackMaxAgeHours=20, so a real-time stamp would flip the
	// result depending on when the suite runs.
	r2.clock = func() time.Time { return now }
	r2.add("nonprod/kine/kine-nonprod-20261120T010000Z.dump.age", 13, now, []byte("old-13d"))
	r2.add("nonprod/kine/kine-nonprod-20261121T010000Z.dump.age", 12, now, []byte("old-12d"))
	r2.add("nonprod/kine/kine-nonprod-20261201T010000Z.dump.age", 2, now, []byte("keep-2d"))
	r2.add("nonprod/kine/kine-nonprod-20261202T010000Z.dump.age", 1, now, []byte("keep-1d"))

	secretsDir := setupSecretDir(t, "pgpass", "writer-ak", "writer-sk", "reader-ak", "reader-sk")
	scratchDir := t.TempDir()
	wantDump := []byte("PGDMP-kine-backup-payload")

	err = Run(t.Context(), Config{
		ClusterName:       "nonprod",
		DBHosts:           []string{"db.local:5432"},
		R2Endpoint:        r2Srv.URL,
		R2Bucket:          "passiontech-kine-backup",
		R2Prefix:          "nonprod/kine/",
		AgePublicKey:      id.Recipient().String(),
		RequireEncryption: true,
		Mode:              "always",
		RetentionDays:     7,
		RetentionMinCount: 3,
		Namespace:         "node-ops",
		StatusConfigMap:   "kine-r2-backup-status",
		ScratchDir:        scratchDir,
		SecretsDir:        secretsDir,
		Kube:              cs,
		Now:               func() time.Time { return now },
		DumpFunc: func(_ context.Context, _, _, _, dumpPath string) error {
			return os.WriteFile(dumpPath, wantDump, 0o600)
		},
		Out:    &out,
		ErrOut: &out,
	})
	if err != nil {
		t.Fatalf("full backup Run failed: %v\n%s", err, out.String())
	}

	cm, _ = cs.CoreV1().ConfigMaps("node-ops").Get(t.Context(), "kine-r2-backup-status", metav1.GetOptions{})
	if cm.Data["state"] != "ok" || cm.Data["last_run_ok"] != "1" || cm.Data["pruned_count"] != "2" || cm.Data["retained_count"] != "3" {
		t.Fatalf("unexpected ok CM data: %+v", cm.Data)
	}
	objKey := cm.Data["object_key"]
	r2.mu.Lock()
	uploadedObj, ok := r2.objects[objKey]
	r2.mu.Unlock()
	if !ok {
		t.Fatalf("uploaded object %q not found in R2", objKey)
	}
	decReader, err := age.Decrypt(bytes.NewReader(uploadedObj.body), id)
	if err != nil {
		t.Fatalf("decrypt uploaded R2 object: %v", err)
	}
	gotPlain, _ := io.ReadAll(decReader)
	if !bytes.Equal(gotPlain, wantDump) {
		t.Fatalf("uploaded decrypted content mismatch: got %q want %q", gotPlain, wantDump)
	}

	// 3) Fallback mode fresh -> skipped_fresh
	out.Reset()
	err = Run(t.Context(), Config{
		ClusterName:         "nonprod",
		R2Endpoint:          r2Srv.URL,
		R2Bucket:            "passiontech-kine-backup",
		R2Prefix:            "nonprod/kine/",
		Mode:                "fallback",
		FallbackMaxAgeHours: 20,
		RetentionDays:       7,
		RetentionMinCount:   3,
		Namespace:           "node-ops",
		StatusConfigMap:     "kine-r2-backup-status",
		ScratchDir:          scratchDir,
		SecretsDir:          secretsDir,
		Kube:                cs,
		Now:                 func() time.Time { return now.Add(2 * time.Hour) },
		DumpFunc: func(context.Context, string, string, string, string) error {
			return errors.New("should not dump when fresh")
		},
		Out:    &out,
		ErrOut: &out,
	})
	if err != nil {
		t.Fatalf("fallback fresh Run failed: %v", err)
	}
	cm, _ = cs.CoreV1().ConfigMaps("node-ops").Get(t.Context(), "kine-r2-backup-status", metav1.GetOptions{})
	if cm.Data["state"] != "skipped_fresh" {
		t.Fatalf("expected skipped_fresh, got %q", cm.Data["state"])
	}

	// 4) Fallback mode stale + pg_dump failure -> triggers Telegram notification & preserves last_success_ts
	prevSuccess := cm.Data["last_success_ts"]
	err = Run(t.Context(), Config{
		ClusterName:         "nonprod",
		DBHosts:             []string{"db.local:5432"},
		R2Endpoint:          r2Srv.URL,
		R2Bucket:            "passiontech-kine-backup",
		R2Prefix:            "nonprod/kine/",
		Mode:                "fallback",
		FallbackMaxAgeHours: 20,
		Namespace:           "node-ops",
		StatusConfigMap:     "kine-r2-backup-status",
		ScratchDir:          scratchDir,
		SecretsDir:          secretsDir,
		Kube:                cs,
		TelegramAPIBase:     tgSrv.URL,
		TelegramBotToken:    "tok",
		TelegramChatID:      "-1001",
		TelegramThreadID:    "844334",
		Now:                 func() time.Time { return now.Add(48 * time.Hour) },
		DumpFunc: func(context.Context, string, string, string, string) error {
			return errors.New("connection refused")
		},
		Out:    &out,
		ErrOut: &out,
	})
	if err == nil {
		t.Fatal("expected error when pg_dump fails")
	}
	if tgCalls != 1 {
		t.Fatalf("expected 1 telegram alert, got %d", tgCalls)
	}
	cm, _ = cs.CoreV1().ConfigMaps("node-ops").Get(t.Context(), "kine-r2-backup-status", metav1.GetOptions{})
	if cm.Data["state"] != "failed" || cm.Data["fallback_triggered"] != "1" || cm.Data["last_success_ts"] != prevSuccess {
		t.Fatalf("expected preserved last_success_ts=%s and failed state, got %+v", prevSuccess, cm.Data)
	}
}

func TestExporterPreservesMetricsAndServesHTTP(t *testing.T) {
	cs := fake.NewSimpleClientset(&corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "kine-r2-backup-status", Namespace: "node-ops"},
		Data: map[string]string{
			"cluster":         "production",
			"mode":            "always",
			"state":           "ok",
			"enabled":         "1",
			"last_success_ts": "1700000500",
			"last_run_ts":     "1700000500",
			"last_run_ok":     "1",
			"size_bytes":      "4096",
			"retained_count":  "5",
		},
	})
	h := NewMetricsHandler(ExporterConfig{
		Namespace:       "node-ops",
		StatusConfigMap: "kine-r2-backup-status",
		DefaultCluster:  "production",
		DefaultMode:     "always",
		Kube:            cs,
	})
	if err := h.RefreshOnce(t.Context()); err != nil {
		t.Fatalf("RefreshOnce: %v", err)
	}

	// Simulate failed subsequent run where prune_ok=0 and last_success_ts=0 in CM
	h.Update(map[string]string{
		"cluster":         "production",
		"mode":            "always",
		"state":           "failed",
		"enabled":         "1",
		"last_success_ts": "0",
		"last_run_ts":     "1700000900",
		"last_run_ok":     "0",
		"prune_ok":        "0",
		"retained_count":  "0",
	})

	srv := httptest.NewServer(h.ServeMux())
	defer srv.Close()

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/metrics", nil)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	text := string(body)

	for _, want := range []string{
		`passiontech_kine_r2_backup_last_success_timestamp_seconds{cluster="production",mode="always"} 1700000500`,
		`passiontech_kine_r2_backup_retained_count{cluster="production"} 5`,
		`passiontech_kine_r2_backup_last_run_ok{cluster="production"} 0`,
		`passiontech_kine_r2_backup_prune_ok{cluster="production"} 0`,
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("metrics missing %q:\n%s", want, text)
		}
	}
}

func TestRunRemovesPlaintextDumpOnEncryptionFailure(t *testing.T) {
	secretsDir := setupSecretDir(t, "pgpass", "writer-ak", "writer-sk", "", "")
	r2Srv := httptest.NewServer(newMockR2())
	defer r2Srv.Close()

	for _, tc := range []struct {
		name   string
		pubKey string
	}{
		{"empty_age_key", ""},
		{"invalid_age_key", "not-an-age-recipient"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scratchDir := t.TempDir()
			var out bytes.Buffer
			err := Run(t.Context(), Config{
				ClusterName:       "nonprod",
				DBHosts:           []string{"db.local:5432"},
				R2Endpoint:        r2Srv.URL,
				R2Bucket:          "passiontech-kine-backup",
				R2Prefix:          "nonprod/kine/",
				AgePublicKey:      tc.pubKey,
				RequireEncryption: true,
				Mode:              "always",
				Namespace:         "node-ops",
				StatusConfigMap:   "kine-r2-backup-status",
				ScratchDir:        scratchDir,
				SecretsDir:        secretsDir,
				Kube:              fake.NewSimpleClientset(),
				DumpFunc: func(_ context.Context, _, _, _, dumpPath string) error {
					return os.WriteFile(dumpPath, []byte("SECRET-KINE-DATA"), 0o600)
				},
				Out:    &out,
				ErrOut: &out,
			})
			if err == nil {
				t.Fatal("expected error when encryption cannot proceed")
			}
			if _, statErr := os.Stat(filepath.Join(scratchDir, "kine.dump")); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("plaintext kine.dump leaked on disk: %v", statErr)
			}
			if _, statErr := os.Stat(filepath.Join(scratchDir, "kine.dump.age")); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("partial kine.dump.age left on disk: %v", statErr)
			}
		})
	}
}

func TestUseExistingDumpPreservedAndCanceledCtxStillReports(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	for _, enc := range []bool{false, true} {
		mr := newMockR2()
		r2Srv := httptest.NewTLSServer(mr)
		defer r2Srv.Close()

		scratchDir := t.TempDir()
		secretsDir := setupSecretDir(t, "pw", "w-ak", "w-sk", "r-ak", "r-sk")

		dumpPath := filepath.Join(scratchDir, "kine.dump")
		if err := os.WriteFile(dumpPath, []byte("PRE-EXISTING-DUMP"), 0o600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		cs := fake.NewSimpleClientset()
		err := Run(t.Context(), Config{
			ClusterName:       "c1",
			R2Endpoint:        r2Srv.URL,
			R2Bucket:          "b",
			R2Prefix:          "p/",
			AgePublicKey:      id.Recipient().String(),
			RequireEncryption: enc,
			Mode:              "always",
			Namespace:         "node-ops",
			StatusConfigMap:   "kine-r2-backup-status",
			ScratchDir:        scratchDir,
			SecretsDir:        secretsDir,
			UseExistingDump:   true,
			Kube:              cs,
			HTTPClient:        r2Srv.Client(),
			Out:               &out,
			ErrOut:            &out,
		})
		if err != nil {
			t.Fatalf("UseExistingDump(enc=%v) err = %v", enc, err)
		}
		if b, rerr := os.ReadFile(dumpPath); rerr != nil || string(b) != "PRE-EXISTING-DUMP" {
			t.Fatalf("existing dump deleted/altered (enc=%v): got=%q err=%v", enc, b, rerr)
		}
	}

	// Pre-canceled ctx still reports failure ConfigMap + Telegram alert via ReportCtx.
	var tgCalls int
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		tgCalls++
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgSrv.Close()

	cs := fake.NewSimpleClientset()
	secretsDir := setupSecretDir(t, "pw", "w-ak", "w-sk", "r-ak", "r-sk")

	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out bytes.Buffer
	_ = Run(cctx, Config{
		ClusterName:       "c1",
		DBHosts:           []string{"::1"},
		R2Endpoint:        "https://127.0.0.1:1",
		R2Bucket:          "b",
		RequireEncryption: false,
		Mode:              "always",
		Namespace:         "node-ops",
		StatusConfigMap:   "kine-r2-backup-status",
		ScratchDir:        t.TempDir(),
		SecretsDir:        secretsDir,
		TelegramAPIBase:   tgSrv.URL,
		TelegramBotToken:  "tok",
		TelegramChatID:    "-1001",
		Kube:              cs,
		DumpFunc: func(ctx context.Context, _, _, _, _ string) error {
			return ctx.Err()
		},
		Out:    &out,
		ErrOut: &out,
	})
	if tgCalls != 1 {
		t.Fatalf("expected Telegram alert despite canceled ctx, got %d calls", tgCalls)
	}
	cm, err := cs.CoreV1().ConfigMaps("node-ops").Get(context.Background(), "kine-r2-backup-status", metav1.GetOptions{})
	if err != nil || cm.Data["state"] != "failed" {
		t.Fatalf("expected failed ConfigMap upsert despite canceled ctx: cm=%+v err=%v", cm, err)
	}
}

func TestFormatTelegramMessageTruncatesUTF8Safely(t *testing.T) {
	// 499 ASCII bytes + multi-byte runes straddling byte 500 must truncate by runes without invalid UTF-8.
	note := strings.Repeat("a", 499) + strings.Repeat("é", 10)
	msg := formatTelegramMessage("c1", "always", "failed", 0, note, "", 1)
	if !utf8.ValidString(msg) {
		t.Fatalf("formatTelegramMessage produced invalid UTF-8: %q", msg)
	}
}

func TestRunSweepsStalePgdmpTmpAtBackupStart(t *testing.T) {
	secretsDir := setupSecretDir(t, "pgpass", "writer-ak", "writer-sk", "", "")
	r2Srv := httptest.NewServer(newMockR2())
	defer r2Srv.Close()

	scratchDir := t.TempDir()
	stalePgdmp := filepath.Join(scratchDir, "kine-old.pgdmp.tmp")
	staleAgeTmp := filepath.Join(scratchDir, "kine.dump.age.tmp")
	keepUnrelated := filepath.Join(scratchDir, "notes.txt")
	for _, p := range []string{stalePgdmp, staleAgeTmp, keepUnrelated} {
		if err := os.WriteFile(p, []byte("data"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var out bytes.Buffer
	var sawStaleDuringDump bool
	err := Run(t.Context(), Config{
		ClusterName:       "nonprod",
		DBHosts:           []string{"db.local:5432"},
		R2Endpoint:        r2Srv.URL,
		R2Bucket:          "passiontech-kine-backup",
		R2Prefix:          "nonprod/kine/",
		RequireEncryption: false,
		Mode:              "always",
		Namespace:         "node-ops",
		StatusConfigMap:   "kine-r2-backup-status",
		ScratchDir:        scratchDir,
		SecretsDir:        secretsDir,
		Kube:              fake.NewSimpleClientset(),
		DumpFunc: func(_ context.Context, _, _, _, dumpPath string) error {
			if _, statErr := os.Stat(stalePgdmp); statErr == nil {
				sawStaleDuringDump = true
			}
			return os.WriteFile(dumpPath, []byte("PGDMP-DATA"), 0o600)
		},
		Out:    &out,
		ErrOut: &out,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sawStaleDuringDump {
		t.Fatal("stale .pgdmp.tmp was not swept BEFORE pg_dump started")
	}
	if _, err := os.Stat(stalePgdmp); !os.IsNotExist(err) {
		t.Fatalf("stale .pgdmp.tmp still exists: %v", err)
	}
	if _, err := os.Stat(staleAgeTmp); !os.IsNotExist(err) {
		t.Fatalf("stale .dump.age.tmp still exists: %v", err)
	}
	if _, err := os.Stat(keepUnrelated); err != nil {
		t.Fatalf("unrelated file removed: %v", err)
	}
}
