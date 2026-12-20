package drverify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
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

	"filippo.io/age"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

type mockR2Server struct {
	mu      sync.Mutex
	objects map[string]struct {
		data []byte
		lm   string
	}
}

func newMockR2Server() *mockR2Server {
	return &mockR2Server{
		objects: map[string]struct {
			data []byte
			lm   string
		}{},
	}
}

func (m *mockR2Server) put(key string, data []byte, ts time.Time) {
	m.mu.Lock()
	m.objects[key] = struct {
		data []byte
		lm   string
	}{data: data, lm: ts.UTC().Format("2006-01-02T15:04:05.000Z")}
	m.mu.Unlock()
}

func (m *mockR2Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 2)
	key := ""
	if len(parts) == 2 {
		key = parts[1]
	}
	if r.URL.Query().Get("list-type") == "2" {
		prefix := r.URL.Query().Get("prefix")
		m.mu.Lock()
		var buf strings.Builder
		buf.WriteString(`<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IsTruncated>false</IsTruncated>`)
		for k, v := range m.objects {
			if strings.HasPrefix(k, prefix) {
				var kb bytes.Buffer
				_ = xml.EscapeText(&kb, []byte(k))
				fmt.Fprintf(&buf, `<Contents><Key>%s</Key><LastModified>%s</LastModified><Size>%d</Size></Contents>`,
					kb.String(), v.lm, len(v.data))
			}
		}
		buf.WriteString(`</ListBucketResult>`)
		m.mu.Unlock()
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(buf.String()))
		return
	}
	m.mu.Lock()
	obj, ok := m.objects[key]
	m.mu.Unlock()
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	_, _ = w.Write(obj.data)
}

func encryptWithAge(t *testing.T, pub age.Recipient, plain []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestHelpersHeaderAndTOCFilter(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.dump")
	bad := filepath.Join(dir, "bad.dump")
	_ = os.WriteFile(good, []byte("PGDMPrest"), 0o600)
	_ = os.WriteFile(bad, []byte("NOTPG"), 0o600)
	if err := VerifyPGDMPHeader(good); err != nil {
		t.Fatalf("VerifyPGDMPHeader good failed: %v", err)
	}
	if err := VerifyPGDMPHeader(bad); err == nil {
		t.Fatal("VerifyPGDMPHeader bad succeeded, want error")
	}
	filtered := FilterTOCList("1; TABLE kine\n2; EXTENSION - pg_repack\n3; COMMENT - EXTENSION pg_repack\n4; INDEX kine_pkey\n")
	if strings.Contains(filtered, "pg_repack") || !strings.Contains(filtered, "TABLE kine") {
		t.Fatalf("unexpected FilterTOCList output: %q", filtered)
	}
}

func TestRunFullR2AgeDecryptAndLastOKPersistence(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}

	r2 := newMockR2Server()
	r2Srv := httptest.NewServer(r2)
	defer r2Srv.Close()

	var tgBodies []string
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		tgBodies = append(tgBodies, string(b))
		w.WriteHeader(http.StatusOK)
	}))
	defer tgSrv.Close()

	now := time.Date(2026, 12, 3, 2, 0, 0, 0, time.UTC)
	r2Plain := []byte("PGDMP-r2-decrypted-content")
	r2Enc := encryptWithAge(t, id.Recipient(), r2Plain)
	r2.put("nonprod/kine/kine-nonprod-20261203T010000Z.dump.age", r2Enc, now.Add(-1*time.Hour))

	secretsDir := t.TempDir()
	writeSecret := func(sub, file, val string) {
		p := filepath.Join(secretsDir, sub, file)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte(val), 0o600)
	}
	writeSecret("kine", "kine-pg-password", "pgpw")
	writeSecret("kine-r2", "access-key", "ak")
	writeSecret("kine-r2", "secret-key", "sk")
	writeSecret("kine-r2-age", "age.agekey", id.String()+"\n")

	statusDir := t.TempDir()
	keyBytes := []byte("databasus-secret-key-bytes")
	_ = os.WriteFile(filepath.Join(statusDir, "databasus-key-live"), keyBytes, 0o600)
	_ = os.WriteFile(filepath.Join(statusDir, "databasus-key-1p-b64"),
		[]byte(base64.StdEncoding.EncodeToString(keyBytes)), 0o600)

	cs := fake.NewSimpleClientset()
	var out bytes.Buffer

	var seenDBs []string
	err = Run(t.Context(), Config{
		ClusterName:      "nonprod",
		DBHosts:          []string{"db.local:5432"},
		R2Endpoint:       r2Srv.URL,
		R2Bucket:         "passiontech-kine-backup",
		R2Prefix:         "nonprod/kine/",
		R2MaxAgeHours:    36,
		Namespace:        "node-ops",
		StatusConfigMap:  "dr-restore-verifier-status",
		ScratchDir:       t.TempDir(),
		StatusDir:        statusDir,
		SecretsDir:       secretsDir,
		TelegramAPIBase:  tgSrv.URL,
		TelegramBotToken: "tg-tok",
		TelegramChatID:   "-1001",
		TelegramThreadID: "844334",
		Kube:             cs,
		Now:              func() time.Time { return now },
		DumpFunc: func(_ context.Context, _, _, _, dumpPath string) error {
			return os.WriteFile(dumpPath, []byte("PGDMP-live"), 0o600)
		},
		RestoreFunc: func(_ context.Context, dumpPath, dbName string) (int64, int64, error) {
			seenDBs = append(seenDBs, dbName)
			data, err := os.ReadFile(dumpPath)
			if err != nil {
				return 0, 0, err
			}
			if dbName == "dr_restore_r2_test" && !bytes.Equal(data, r2Plain) {
				return 0, 0, fmt.Errorf("unexpected decrypted R2 bytes: %q", data)
			}
			return 42, 17, nil
		},
		Out:    &out,
		ErrOut: &out,
	})
	if err != nil {
		t.Fatalf("dr-verify Run failed: %v\n%s", err, out.String())
	}
	if len(seenDBs) != 2 || seenDBs[0] != "dr_restore_test" || seenDBs[1] != "dr_restore_r2_test" {
		t.Fatalf("seenDBs = %v", seenDBs)
	}

	cm, err := cs.CoreV1().ConfigMaps("node-ops").Get(t.Context(), "dr-restore-verifier-status", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	wantTS := fmt.Sprintf("%d", now.Unix())
	if cm.Data["last_ok_kine"] != wantTS || cm.Data["last_ok_databasus"] != wantTS || cm.Data["r2_age_decrypted"] != "1" {
		t.Fatalf("unexpected CM data: %+v", cm.Data)
	}
	if !strings.Contains(cm.Data["metrics"], fmt.Sprintf(`passiontech_dr_restore_last_ok_timestamp_seconds{target="kine"} %s`, wantTS)) ||
		!strings.Contains(cm.Data["metrics"], `passiontech_dr_restore_r2_age_decrypted{target="kine"} 1`) ||
		strings.Contains(cm.Data["metrics"], `passiontech_dr_restore_last_ok_timestamp_seconds{target="etcd"}`) {
		t.Fatalf("unexpected CM metrics:\n%s", cm.Data["metrics"])
	}

	// Second run: R2 age decrypt fails + databasus key mismatch -> error returned,
	// BUT last_ok_kine and last_ok_databasus MUST persist from prior CM!
	later := now.Add(7 * 24 * time.Hour)
	r2.put("nonprod/kine/kine-nonprod-20261210T010000Z.dump.age", []byte("age-encryption.org/v1\ncorrupted"), later.Add(-1*time.Hour))
	wrongSum := sha256.Sum256([]byte("wrong-key"))
	_ = wrongSum
	_ = os.WriteFile(filepath.Join(statusDir, "databasus-key-1p-b64"),
		[]byte(base64.StdEncoding.EncodeToString([]byte("wrong-key"))), 0o600)

	err = Run(t.Context(), Config{
		ClusterName:      "nonprod",
		DBHosts:          []string{"db.local:5432"},
		R2Endpoint:       r2Srv.URL,
		R2Bucket:         "passiontech-kine-backup",
		R2Prefix:         "nonprod/kine/",
		R2MaxAgeHours:    36,
		Namespace:        "node-ops",
		StatusConfigMap:  "dr-restore-verifier-status",
		ScratchDir:       t.TempDir(),
		StatusDir:        statusDir,
		SecretsDir:       secretsDir,
		TelegramAPIBase:  tgSrv.URL,
		TelegramBotToken: "tg-tok",
		TelegramChatID:   "-1001",
		Kube:             cs,
		Now:              func() time.Time { return later },
		DumpFunc: func(_ context.Context, _, _, _, dumpPath string) error {
			return os.WriteFile(dumpPath, []byte("PGDMP-live"), 0o600)
		},
		RestoreFunc: func(context.Context, string, string) (int64, int64, error) {
			return 42, 17, nil
		},
		Out:    &out,
		ErrOut: &out,
	})
	if err == nil {
		t.Fatal("expected dr-verify error when R2 decrypt and databasus fail")
	}

	cm2, _ := cs.CoreV1().ConfigMaps("node-ops").Get(t.Context(), "dr-restore-verifier-status", metav1.GetOptions{})
	if cm2.Data["last_ok_kine"] != wantTS || cm2.Data["last_ok_databasus"] != wantTS || cm2.Data["r2_age_decrypted"] != "0" {
		t.Fatalf("last_ok should persist across failed run (want %s), got: %+v", wantTS, cm2.Data)
	}
	if !strings.Contains(cm2.Data["metrics"], `passiontech_dr_restore_verified_timestamp_seconds{target="kine",state="failed"} 0`) ||
		!strings.Contains(cm2.Data["metrics"], fmt.Sprintf(`passiontech_dr_restore_last_ok_timestamp_seconds{target="kine"} %s`, wantTS)) {
		t.Fatalf("unexpected failed-run metrics:\n%s", cm2.Data["metrics"])
	}
	if len(tgBodies) != 2 || !strings.Contains(tgBodies[1], "FAILED") {
		t.Fatalf("expected FAILED telegram alert on second run, got %v", tgBodies)
	}
}

func TestDrVerifyExporterPreservesLastOKAndServesHTTP(t *testing.T) {
	h := NewMetricsHandler(ExporterConfig{Namespace: "node-ops", StatusConfigMap: "dr-restore-verifier-status"})
	srv := httptest.NewServer(h.ServeMux())
	defer srv.Close()

	// 1) Cold start fallback
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/metrics", nil)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	cold, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(cold), `passiontech_dr_restore_verified_timestamp_seconds{target="kine",state="missing"} 0`) {
		t.Fatalf("cold metrics unexpected:\n%s", cold)
	}

	// 2) Ok snapshot followed by failed snapshot with 0 in CM -> last_ok preserved;
	// skipped target with last_ok=0 suppressed so DrRestoreVerificationStale does not false-fire.
	h.Update(map[string]string{
		"updated":           "1700000100",
		"last_ok_kine":      "1700000100",
		"last_ok_etcd":      "0",
		"last_ok_databasus": "1700000100",
		"r2_age_decrypted":  "1",
		"metrics": "passiontech_dr_restore_verified_timestamp_seconds{target=\"kine\",state=\"ok\"} 1700000100\n" +
			"passiontech_dr_restore_verified_timestamp_seconds{target=\"etcd\",state=\"skipped\"} 0",
	})
	h.Update(map[string]string{
		"updated":          "1700000900",
		"r2_age_decrypted": "0",
		"metrics": "passiontech_dr_restore_verified_timestamp_seconds{target=\"kine\",state=\"failed\"} 0\n" +
			"passiontech_dr_restore_verified_timestamp_seconds{target=\"etcd\",state=\"skipped\"} 0",
	})
	req2, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/metrics", nil)
	resp2, _ := srv.Client().Do(req2)
	got2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	text := string(got2)
	if !strings.Contains(text, `passiontech_dr_restore_last_ok_timestamp_seconds{target="kine"} 1700000100`) ||
		!strings.Contains(text, `passiontech_dr_restore_last_ok_timestamp_seconds{target="databasus"} 1700000100`) ||
		strings.Contains(text, `passiontech_dr_restore_last_ok_timestamp_seconds{target="etcd"}`) ||
		!strings.Contains(text, `passiontech_dr_restore_r2_age_decrypted{target="kine"} 0`) {
		t.Fatalf("metrics did not preserve/suppress last_ok properly:\n%s", text)
	}

	// Ensure errors package unused warning avoided
	_ = errors.New("")
}

func TestRunR2OnlySetsKineOKAndJoinsConfigMapError(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	r2 := newMockR2Server()
	r2Srv := httptest.NewServer(r2)
	defer r2Srv.Close()

	now := time.Date(2026, 12, 3, 2, 0, 0, 0, time.UTC)
	r2Plain := []byte("PGDMP-r2-only")
	r2.put("nonprod/kine/kine-nonprod-20261203T010000Z.dump.age", encryptWithAge(t, id.Recipient(), r2Plain), now.Add(-1*time.Hour))

	secretsDir := t.TempDir()
	writeSecret := func(sub, file, val string) {
		p := filepath.Join(secretsDir, sub, file)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte(val), 0o600)
	}
	// Omit kine/kine-pg-password so only R2 verification runs.
	writeSecret("kine-r2", "access-key", "ak")
	writeSecret("kine-r2", "secret-key", "sk")
	writeSecret("kine-r2-age", "age.agekey", id.String()+"\n")

	cs := fake.NewSimpleClientset()
	var out bytes.Buffer
	err = Run(t.Context(), Config{
		ClusterName:     "nonprod",
		R2Endpoint:      r2Srv.URL,
		R2Bucket:        "passiontech-kine-backup",
		R2Prefix:        "nonprod/kine/",
		R2MaxAgeHours:   36,
		Namespace:       "node-ops",
		StatusConfigMap: "dr-restore-verifier-status",
		ScratchDir:      t.TempDir(),
		StatusDir:       t.TempDir(),
		SecretsDir:      secretsDir,
		Kube:            cs,
		Now:             func() time.Time { return now },
		RestoreFunc: func(_ context.Context, _ string, _ string) (int64, int64, error) {
			return 10, 5, nil
		},
		Out:    &out,
		ErrOut: &out,
	})
	if err != nil {
		t.Fatalf("R2-only Run failed: %v\n%s", err, out.String())
	}
	cm, err := cs.CoreV1().ConfigMaps("node-ops").Get(t.Context(), "dr-restore-verifier-status", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	wantTS := fmt.Sprintf("%d", now.Unix())
	if cm.Data["last_ok_kine"] != wantTS || cm.Data["r2_age_decrypted"] != "1" {
		t.Fatalf("expected last_ok_kine=%s on R2-only success, got %+v", wantTS, cm.Data)
	}
	if !strings.Contains(cm.Data["metrics"], fmt.Sprintf(`passiontech_dr_restore_verified_timestamp_seconds{target="kine",state="ok"} %s`, wantTS)) {
		t.Fatalf("expected kine state=ok timestamp=%s in metrics:\n%s", wantTS, cm.Data["metrics"])
	}

	// Verify step 1a failure is NOT overwritten by R2 success, and ConfigMap unavailability error is joined when anyFailed.
	writeSecret("kine", "kine-pg-password", "pgpw")
	err = Run(t.Context(), Config{
		ClusterName:     "nonprod",
		DBHosts:         []string{"db.local:5432"},
		R2Endpoint:      r2Srv.URL,
		R2Bucket:        "passiontech-kine-backup",
		R2Prefix:        "nonprod/kine/",
		R2MaxAgeHours:   36,
		Namespace:       "node-ops",
		StatusConfigMap: "dr-restore-verifier-status",
		ScratchDir:      t.TempDir(),
		StatusDir:       t.TempDir(),
		SecretsDir:      secretsDir,
		Kube:            nil, // triggers runErr != nil
		Now:             func() time.Time { return now },
		DumpFunc: func(context.Context, string, string, string, string) error {
			return errors.New("dump failed")
		},
		RestoreFunc: func(context.Context, string, string) (int64, int64, error) {
			return 10, 5, nil
		},
		Out:    &out,
		ErrOut: &out,
	})
	if err == nil {
		t.Fatal("expected joined error")
	}
	if !strings.Contains(err.Error(), "dr-verify target failed (kine=failed") ||
		!strings.Contains(err.Error(), "kubernetes client unavailable") {
		t.Fatalf("expected both target failure and kube client error in joined err, got: %v", err)
	}
}

func TestPickLoopbackPortAndCanceledCtxStillReports(t *testing.T) {
	p, err := pickLoopbackPort(t.Context())
	if err != nil || p <= 0 {
		t.Fatalf("pickLoopbackPort = (%d, %v)", p, err)
	}
	dir := t.TempDir()
	if err := chownTree(dir, os.Geteuid(), os.Getegid()); err != nil {
		t.Fatalf("chownTree: %v", err)
	}

	var tgCalls int
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		tgCalls++
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer tgSrv.Close()

	secretsDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(secretsDir, "kine"), 0o755)
	_ = os.WriteFile(filepath.Join(secretsDir, "kine", "kine-pg-password"), []byte("pw"), 0o600)

	cs := fake.NewSimpleClientset()
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out bytes.Buffer
	err = Run(cctx, Config{
		ClusterName:      "nonprod",
		DBHosts:          []string{"::1"},
		Namespace:        "node-ops",
		StatusConfigMap:  "dr-restore-verifier-status",
		ScratchDir:       t.TempDir(),
		StatusDir:        t.TempDir(),
		SecretsDir:       secretsDir,
		TelegramAPIBase:  tgSrv.URL,
		TelegramBotToken: "tok",
		TelegramChatID:   "-1001",
		Kube:             cs,
		DumpFunc: func(ctx context.Context, _, _, _, _ string) error {
			return ctx.Err()
		},
		Out:    &out,
		ErrOut: &out,
	})
	if err == nil {
		t.Fatal("expected target failure on canceled dump")
	}
	if tgCalls != 1 {
		t.Fatalf("expected Telegram alert despite canceled ctx, got %d", tgCalls)
	}
	if _, cerr := cs.CoreV1().ConfigMaps("node-ops").Get(context.Background(), "dr-restore-verifier-status", metav1.GetOptions{}); cerr != nil {
		t.Fatalf("expected status ConfigMap upsert despite canceled ctx: %v", cerr)
	}
}

func TestScratchPGCtlOptsDisablesUnixSockets(t *testing.T) {
	opts := scratchPGCtlOpts(55432)
	if !strings.Contains(opts, "-c unix_socket_directories=''") {
		t.Fatalf("expected unix_socket_directories='' in %q", opts)
	}
	if !strings.Contains(opts, "-c port=55432") {
		t.Fatalf("expected port in %q", opts)
	}
}

func TestRunCorruptDatabasus1PasswordB64Fails(t *testing.T) {
	now := time.Date(2026, 12, 3, 2, 0, 0, 0, time.UTC)
	statusDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(statusDir, "databasus-key-live"), []byte("live-key"), 0o600)
	_ = os.WriteFile(filepath.Join(statusDir, "databasus-key-1p-b64"), []byte("!!!not-valid-base64!!!"), 0o600)

	cs := fake.NewSimpleClientset()
	var out bytes.Buffer
	err := Run(t.Context(), Config{
		ClusterName:     "cicd",
		Namespace:       "node-ops",
		StatusConfigMap: "dr-restore-verifier-status",
		ScratchDir:      t.TempDir(),
		StatusDir:       statusDir,
		SecretsDir:      t.TempDir(),
		Kube:            cs,
		Now:             func() time.Time { return now },
		Out:             &out,
		ErrOut:          &out,
	})
	if err == nil || !strings.Contains(err.Error(), "databasus=failed") {
		t.Fatalf("expected databasus=failed error on corrupt base64, got: %v\n%s", err, out.String())
	}
	cm, cerr := cs.CoreV1().ConfigMaps("node-ops").Get(t.Context(), "dr-restore-verifier-status", metav1.GetOptions{})
	if cerr != nil {
		t.Fatal(cerr)
	}
	if !strings.Contains(cm.Data["metrics"], `passiontech_dr_restore_verified_timestamp_seconds{target="databasus",state="failed"} 0`) {
		t.Fatalf("expected databasus state=failed in metrics, got:\n%s", cm.Data["metrics"])
	}
}

func TestStartScratchPostgresRedirectsLogAvoidsWaitDelay(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("fake pg_ctl in PATH requires non-root execution without su-exec/gosu")
	}
	binDir := t.TempDir()
	pgDir := t.TempDir()
	pidFile := filepath.Join(pgDir, "child.pid")
	argsFile := filepath.Join(pgDir, "args.txt")

	// Realistic fake pg_ctl that spawns a long-lived background child:
	// - when -l <log> is passed, redirects child stdio to the logfile (matching real pg_ctl -l)
	// - if -l were omitted, child would inherit stdout/stderr pipes and trigger exec.ErrWaitDelay
	script := `#!/bin/sh
printf '%s\n' "$*" > "` + argsFile + `"
log=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-l" ]; then
    log="$a"
  fi
  prev="$a"
done
if [ -n "$FAKE_PG_CTL_FAIL" ]; then
  if [ -n "$log" ]; then
    echo "FATAL: simulated postmaster startup failure" > "$log"
  fi
  echo "pg_ctl: could not start server" >&2
  exit 1
fi
if [ -z "$log" ]; then
  sleep 30 &
  echo $! > "` + pidFile + `"
  exit 0
fi
sleep 30 </dev/null >>"$log" 2>&1 &
echo $! > "` + pidFile + `"
echo "server started"
exit 0
`
	pgCtlPath := filepath.Join(binDir, "pg_ctl")
	if err := os.WriteFile(pgCtlPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if b, err := os.ReadFile(pidFile); err == nil {
			var pid int
			if _, err := fmt.Sscanf(strings.TrimSpace(string(b)), "%d", &pid); err == nil && pid > 0 {
				if p, err := os.FindProcess(pid); err == nil {
					_ = p.Kill()
				}
			}
		}
	})

	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	start := time.Now()
	if err := startScratchPostgres(t.Context(), pgDir, 55432); err != nil {
		t.Fatalf("startScratchPostgres failed (possible ErrWaitDelay from open pipe): %v", err)
	}
	if elapsed := time.Since(start); elapsed >= 3*time.Second {
		t.Fatalf("startScratchPostgres took %v — background child held pipe open", elapsed)
	}
	gotArgs, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	wantLog := filepath.Join(pgDir, "postmaster.log")
	if !strings.Contains(string(gotArgs), "-l "+wantLog) {
		t.Fatalf("pg_ctl args missing -l %s: %q", wantLog, string(gotArgs))
	}

	// Failure path must include postmaster.log tail for diagnostics.
	t.Setenv("FAKE_PG_CTL_FAIL", "1")
	err = startScratchPostgres(t.Context(), pgDir, 55432)
	if err == nil || !strings.Contains(err.Error(), "FATAL: simulated postmaster startup failure") {
		t.Fatalf("expected postmaster.log tail in error, got: %v", err)
	}
}
