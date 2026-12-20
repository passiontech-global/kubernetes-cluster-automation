package kdeps

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/hostctx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/promfile"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

// fixture builds a *Deps over a tempdir: stack .env, fake exec, the
// shell-mirroring paths — the same shape the kdepstest fixture gives
// consumers, but package-internal (kdepstest imports kdeps, so it
// cannot be imported here).
func fixture(t *testing.T, rules []testutil.ExecRule) (*Deps, *testutil.FakeExec, string) {
	t.Helper()
	dir := t.TempDir()
	envFile := filepath.Join(dir, ".env")
	if err := os.WriteFile(envFile,
		[]byte("POSTGRES_USER=postgres\nPOSTGRES_PASSWORD=secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fr := testutil.NewFakeExec(rules...)
	cfg := Config{
		EnvFile:       envFile,
		TextfileDir:   filepath.Join(dir, "textfile"),
		GuardStateDir: filepath.Join(dir, "guard"),
		Runtime:       "podman",
		Clock:         timex.NewCell(func() time.Time { return time.Unix(1700000000, 0) }),
		Run:           fr.RunStdin,
	}
	if err := cfg.ApplyDefaults(); err != nil {
		t.Fatal(err)
	}
	d, err := NewDeps(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return d, fr, dir
}

func TestFirstLine(t *testing.T) {
	for in, want := range map[string]string{
		"100|200\n":         "100|200",
		"\n  \n10|20\n":     "10|20",
		"":                  "",
		"\n\n":              "",
		"  spaced line  \n": "spaced line",
	} {
		if got := FirstLine(in); got != want {
			t.Fatalf("FirstLine(%q)=%q want %q", in, got, want)
		}
	}
}

func TestParsePairErrors(t *testing.T) {
	if _, _, err := ParsePair("one\n"); err == nil {
		t.Fatal("expected error on 1-field row")
	}
	if _, _, err := ParsePair("10|xx\n"); err == nil {
		t.Fatal("expected error on non-int field")
	}
}

func TestParseTripleErrors(t *testing.T) {
	a, b, c, err := ParseTriple(" 1 | 2 | 3 \n")
	if err != nil || a != 1 || b != 2 || c != 3 {
		t.Fatalf("triple=%d,%d,%d err=%v", a, b, c, err)
	}
	if _, _, _, err := ParseTriple("1|2\n"); err == nil {
		t.Fatal("expected error on 2-field row")
	}
	if _, _, _, err := ParseTriple("1|2|x\n"); err == nil {
		t.Fatal("expected error on non-int field")
	}
	if _, _, _, err := ParseTriple("1|x|3\n"); err == nil {
		t.Fatal("expected error on non-int middle field")
	}
}

func TestParseQuadErrors(t *testing.T) {
	a, b, c, d, err := ParseQuad("1|2|3|4\n")
	if err != nil || a != 1 || b != 2 || c != 3 || d != 4 {
		t.Fatalf("quad=%d,%d,%d,%d err=%v", a, b, c, d, err)
	}
	if _, _, _, _, err := ParseQuad("1|2|3\n"); err == nil {
		t.Fatal("expected error on 3-field row")
	}
	if _, _, _, _, err := ParseQuad("1|2|3|x\n"); err == nil {
		t.Fatal("expected error on non-int field")
	}
}

func TestEnvValueEmpty(t *testing.T) {
	if got := EnvValue("KEY=\n", "KEY"); got != "" {
		t.Fatalf("empty value=%q", got)
	}
	if got := EnvValue("", "KEY"); got != "" {
		t.Fatalf("missing=%q", got)
	}
}

func TestSQLQuoteIdent(t *testing.T) {
	if got := SQLQuote("it's"); got != `'it''s'` {
		t.Fatalf("SQLQuote=%q", got)
	}
	if got := SQLIdent(`ta"ble`); got != `"ta""ble"` {
		t.Fatalf("SQLIdent=%q", got)
	}
}

func TestFormatters(t *testing.T) {
	if IntOrNA(true, 42) != "42" || IntOrNA(false, 42) != "NA" {
		t.Fatal("IntOrNA wrong")
	}
	if ReasonOrDash("") != "-" || ReasonOrDash("vacuum") != "vacuum" {
		t.Fatal("ReasonOrDash wrong")
	}
}

func TestParseGIDs(t *testing.T) {
	got := ParseGIDs("1234\n  \n\nabc-9 \n")
	if len(got) != 2 || got[0] != "1234" || got[1] != "abc-9" {
		t.Fatalf("ParseGIDs=%v", got)
	}
	if ParseGIDs("") != nil {
		t.Fatal("expected nil on empty input")
	}
}

func TestIntFileRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "last-head")
	if _, err := ReadIntFile(path); err == nil {
		t.Fatal("expected error on missing file")
	}
	WriteIntFile(path, 12345)
	got, err := ReadIntFile(path)
	if err != nil || got != 12345 {
		t.Fatalf("read=%d err=%v", got, err)
	}
	if err := os.WriteFile(path, []byte("  77 \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _ := ReadIntFile(path); got != 77 {
		t.Fatalf("trimmed read=%d", got)
	}
	if err := os.WriteFile(path, []byte("nope\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadIntFile(path); err == nil {
		t.Fatal("expected error on non-int content")
	}
	// Failure branches are logged, not panicked: MkdirAll under a
	// regular file, and an unwritable target.
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	WriteIntFile(filepath.Join(blocker, "last-head"), 1)
	WriteIntFile(filepath.Join(blocker, "sub", "last-head"), 1)
}

func TestEmitTextfileLogsFailure(t *testing.T) {
	d, _, dir := fixture(t, nil)
	// TextfileDir is a regular file → WriteLogged fails on MkdirAll;
	// the failure must go through the injected logger, not panic.
	if err := os.WriteFile(filepath.Join(dir, "textfile"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.EmitTextfile("test.prom", &promfile.Builder{})
}

func TestExecBudgetsAndPiping(t *testing.T) {
	d, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "short", Out: "ok-short"},
		{Substr: "long", Out: "ok-long"},
	})
	out, err := d.Exec(context.Background(), []string{"podman", "short"}, "")
	if err != nil || out != "ok-short" {
		t.Fatalf("Exec=%q err=%v", out, err)
	}
	// Exec rides ExecEnv with nil env.
	out, err = d.ExecEnv(context.Background(), nil, []string{"podman", "short"}, "")
	if err != nil || out != "ok-short" {
		t.Fatalf("ExecEnv=%q err=%v", out, err)
	}
	// Env + stdin reach the runner.
	out, err = d.ExecEnv(context.Background(),
		[]string{"PGPASSWORD=secret"}, []string{"podman", "exec", "short"}, "script-body")
	if err != nil || out != "ok-short" {
		t.Fatalf("ExecEnv env=%q err=%v", out, err)
	}
	lastEnv := fr.Envs()[len(fr.Envs())-1]
	if len(lastEnv) != 1 || lastEnv[0] != "PGPASSWORD=secret" {
		t.Fatalf("child env=%v", lastEnv)
	}
	out, err = d.ExecLongEnv(context.Background(), nil, []string{"podman", "long"}, "stdin-body")
	if err != nil || out != "ok-long" {
		t.Fatalf("ExecLongEnv=%q err=%v", out, err)
	}
	// Budgets are observable through the ctx deadline the seam sees.
	// ExecEnv rides CmdTimeout, ExecLongEnv LongCmdTimeout.
	var seen map[string]time.Duration
	spy := func(ctx context.Context, _ []string, argv []string, _ string) (string, error) {
		d, _ := ctx.Deadline()
		seen[strings.Join(argv, " ")] = time.Until(d)
		return "", nil
	}
	d.Cfg.Run = spy
	seen = map[string]time.Duration{}
	_, _ = d.ExecEnv(context.Background(), nil, []string{"short-cmd"}, "")
	_, _ = d.ExecLongEnv(context.Background(), nil, []string{"long-cmd"}, "")
	if dl := seen["short-cmd"]; dl > d.Cfg.CmdTimeout+50*time.Millisecond {
		t.Fatalf("short budget=%v want ~%v", dl, d.Cfg.CmdTimeout)
	}
	if dl := seen["long-cmd"]; dl <= d.Cfg.CmdTimeout+50*time.Millisecond {
		t.Fatalf("long budget=%v want ~%v", dl, d.Cfg.LongCmdTimeout)
	}
	d.Cfg.Run = fr.RunStdin
}

// TestExecLongWrapper — ExecLong is the nil-env, stdin-passing
// convenience over ExecLongEnv the compact/vacuum/repack paths
// call: it must ride the LONG budget, never the short one.
func TestExecLongWrapper(t *testing.T) {
	d, _, _ := fixture(t, nil)
	var gotEnv []string
	var gotStdin, gotArgv string
	var gotBudget time.Duration
	d.Cfg.Run = func(ctx context.Context, env, argv []string, stdin string) (string, error) {
		gotEnv, gotStdin, gotArgv = env, stdin, strings.Join(argv, " ")
		dl, _ := ctx.Deadline()
		gotBudget = time.Until(dl)
		return "ok", nil
	}
	out, err := d.ExecLong(context.Background(),
		[]string{"podman", "exec", "pg", "vacuumdb"}, "sql-body")
	if err != nil || out != "ok" {
		t.Fatalf("ExecLong=%q err=%v", out, err)
	}
	if gotArgv != "podman exec pg vacuumdb" {
		t.Fatalf("argv=%q", gotArgv)
	}
	if gotEnv != nil {
		t.Fatalf("ExecLong env=%v want nil", gotEnv)
	}
	if gotStdin != "sql-body" {
		t.Fatalf("stdin=%q want sql-body", gotStdin)
	}
	if gotBudget <= d.Cfg.CmdTimeout {
		t.Fatalf("budget=%v — ExecLong must ride LongCmdTimeout, not CmdTimeout", gotBudget)
	}
}

func TestDiscoverContainerFallbacks(t *testing.T) {
	// Preferred exists → returned without scanning ps.
	d, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect kine-postgres", Out: "[]"},
		{Substr: "ps --format", Out: "other\n"},
	})
	if got := d.DiscoverContainer(context.Background(), "kine-postgres", rePGName, rePGExclude); got != "kine-postgres" {
		t.Fatalf("preferred not kept: %q", got)
	}
	if fr.Ran("ps --format") {
		t.Fatal("inspect success must skip the ps scan")
	}
	// Preferred missing, ps fails → preferred returned anyway.
	d, _, _ = fixture(t, []testutil.ExecRule{
		{Substr: "inspect kine-postgres", Err: errors.New("no such container")},
		{Substr: "ps --format", Err: errors.New("docker down")},
	})
	if got := d.DiscoverContainer(context.Background(), "kine-postgres", rePGName, rePGExclude); got != "kine-postgres" {
		t.Fatalf("ps-fail fallback=%q", got)
	}
}

func TestDiscoverContainerMatchExclude(t *testing.T) {
	d, _, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect preferred", Err: errors.New("gone")},
		{Substr: "ps --format", Out: "\nweb-1\npgbouncer-x\npercona-postgres\ncleanup-postgres\nnot-matching\n"},
	})
	got := d.DiscoverContainer(context.Background(), "preferred",
		regexp.MustCompile(`postgres`), regexp.MustCompile(`cleanup`))
	if got != "percona-postgres" {
		t.Fatalf("discovered=%q", got)
	}
	// Nothing matches → preferred returned.
	d, _, _ = fixture(t, []testutil.ExecRule{
		{Substr: "inspect preferred", Err: errors.New("gone")},
		{Substr: "ps --format", Out: "web-1\n"},
	})
	if got := d.DiscoverContainer(context.Background(), "preferred", rePGName, rePGExclude); got != "preferred" {
		t.Fatalf("no-match fallback=%q", got)
	}
}

func TestPGPGBContainerNames(t *testing.T) {
	// Configured names inspect fine → returned verbatim.
	d, _, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Out: "[]"},
	})
	if got := d.PGContainerName(context.Background()); got != "kine-postgres" {
		t.Fatalf("pg=%q", got)
	}
	if got := d.PGBContainerName(context.Background()); got != "kine-pgbouncer" {
		t.Fatalf("pgb=%q", got)
	}
	// pg name gone → auto-discovery picks the pgbouncer-looking name
	// only for PGB (pgb match), never for PG (pgbouncer excluded).
	d, _, _ = fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Err: errors.New("gone")},
		{Substr: "ps --format", Out: "pgbouncer-1\npercona-postgres\n"},
	})
	if got := d.PGContainerName(context.Background()); got != "percona-postgres" {
		t.Fatalf("pg auto=%q", got)
	}
	if got := d.PGBContainerName(context.Background()); got != "pgbouncer-1" {
		t.Fatalf("pgb auto=%q", got)
	}
}

// The name memo serves coincident probe/compact/maint resolutions
// from ONE discover exec for nameMemoTTL, then re-resolves — the
// rename-detection lag is bounded by the TTL, far under the ~2min
// cycle cadence.
func TestContainerNameMemoTTL(t *testing.T) {
	d, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect", Err: errors.New("gone")},
		{Substr: "ps --format", Out: "kine-postgres\n"},
	})
	ctx := context.Background()
	if got := d.PGContainerName(ctx); got != "kine-postgres" {
		t.Fatalf("pg=%q", got)
	}
	fr.ClearLog()
	if got := d.PGContainerName(ctx); got != "kine-postgres" {
		t.Fatalf("memoized pg=%q", got)
	}
	if fr.Ran("ps --format") {
		t.Fatal("in-TTL resolve re-ran discovery")
	}
	// Past the TTL the memo expires and discovery re-runs.
	d.Cfg.Clock.Set(func() time.Time {
		return time.Unix(1700000000, 0).Add(nameMemoTTL + time.Second)
	})
	if got := d.PGContainerName(ctx); got != "kine-postgres" {
		t.Fatalf("post-TTL pg=%q", got)
	}
	if !fr.Ran("ps --format") {
		t.Fatal("post-TTL resolve did not re-run discovery")
	}
}

func TestContainerRunning(t *testing.T) {
	d, _, _ := fixture(t, []testutil.ExecRule{
		{Substr: "inspect -f {{.State.Running}} up", Out: "true\n"},
		{Substr: "inspect -f {{.State.Running}} down", Out: "false\n"},
		{Substr: "inspect -f {{.State.Running}} dead", Err: errors.New("no such container")},
	})
	if !d.ContainerRunning(context.Background(), "up") {
		t.Fatal("running container reported not running")
	}
	if d.ContainerRunning(context.Background(), "down") {
		t.Fatal("stopped container reported running")
	}
	if d.ContainerRunning(context.Background(), "dead") {
		t.Fatal("inspect error reported running")
	}
}

func TestCreds(t *testing.T) {
	d, _, dir := fixture(t, nil)
	user, pass, ok := d.Creds()
	if !ok || user != "postgres" || pass != "secret" {
		t.Fatalf("creds=%q/%q ok=%v", user, pass, ok)
	}
	// Missing file → not ok.
	if err := os.Remove(d.Cfg.EnvFile); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := d.Creds(); ok {
		t.Fatal("missing env file reported ok")
	}
	// Either field blank → not ok.
	envFile := filepath.Join(dir, ".env2")
	if err := os.WriteFile(envFile,
		[]byte("POSTGRES_USER=postgres\nPOSTGRES_PASSWORD=\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.Cfg.EnvFile = envFile
	if _, _, ok := d.Creds(); ok {
		t.Fatal("empty password reported ok")
	}
}

func TestPsqlArgsAndPassEnv(t *testing.T) {
	d, _, _ := fixture(t, nil)
	argv := d.PsqlArgs("kine-postgres", "postgres", false, "-tAc", "select 1")
	want := []string{"podman", "exec", "-e", "PGPASSWORD", "-e", "PGAPPNAME", "kine-postgres",
		"psql", "-h", "127.0.0.1", "-U", "postgres", "-d", "postgres", "-tAc", "select 1"}
	if strings.Join(argv, " ") != strings.Join(want, " ") {
		t.Fatalf("PsqlArgs=%v", argv)
	}
	if got := d.PsqlArgs("pg", "u", true); !strings.Contains(strings.Join(got, " "), "exec -i -e PGPASSWORD -e PGAPPNAME") {
		t.Fatalf("interactive PsqlArgs=%v", got)
	}
	if got := PsqlPassEnv("s3cret", AppNameMaint); len(got) != 2 ||
		got[0] != "PGPASSWORD=s3cret" || got[1] != "PGAPPNAME="+AppNameMaint {
		t.Fatalf("PsqlPassEnv=%v", got)
	}
	if AppNameMaint != "nha_maint" || AppNameCompact != "nha_compact" || AppNameProbe != "nha_probe" {
		t.Fatalf("AppName consts drifted: %q %q %q", AppNameProbe, AppNameCompact, AppNameMaint)
	}
}

func TestPsqlQueryAndScript(t *testing.T) {
	d, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "-tA -v ON_ERROR_STOP=1 -f -", Out: "42\n"},
		{Substr: "-d postgres -v ON_ERROR_STOP=1", Out: "done\n"},
	})
	out, err := d.PsqlQuery(context.Background(), "kine-postgres", "postgres", "pw", AppNameMaint, "select 1")
	if err != nil || out != "42\n" {
		t.Fatalf("PsqlQuery=%q err=%v", out, err)
	}
	joined := fr.Joined()
	if strings.Contains(joined, "-tAc") {
		t.Fatalf("PsqlQuery must not pass -tAc (loses multi-stmt result sets): %s", joined)
	}
	if !strings.Contains(joined, "-tA -v ON_ERROR_STOP=1 -f -") {
		t.Fatalf("query argv missing -tA -v ON_ERROR_STOP=1 -f -: %s", joined)
	}
	if strings.Contains(joined, "select 1") {
		t.Fatalf("query SQL must travel via stdin, not argv: %s", joined)
	}
	if gotStdin := fr.LastStdin(); !strings.Contains(gotStdin, "select 1") || !strings.HasSuffix(strings.TrimSpace(gotStdin), ";") {
		t.Fatalf("query stdin=%q want select 1 terminated with ;", gotStdin)
	}
	if !strings.Contains(joined, "-e PGOPTIONS") {
		t.Fatalf("query argv missing -e PGOPTIONS: %s", joined)
	}
	envs := fr.Envs()
	lastEnv := envs[len(envs)-1]
	if len(envs) == 0 || len(lastEnv) != 3 ||
		lastEnv[0] != "PGPASSWORD=pw" || lastEnv[1] != "PGAPPNAME="+AppNameMaint ||
		!strings.HasPrefix(lastEnv[2], "PGOPTIONS=-c statement_timeout=") {
		t.Fatalf("query child env=%v", lastEnv)
	}
	out, err = d.PsqlScript(context.Background(), "kine-postgres", "postgres", "pw2", AppNameMaint, "LOCK; VACUUM;")
	if err != nil || out != "done\n" {
		t.Fatalf("PsqlScript=%q err=%v", out, err)
	}
	last := fr.Last()
	for _, want := range []string{"-i", "-v", "ON_ERROR_STOP=1", "-f", "-"} {
		if !strings.Contains(last, want) {
			t.Fatalf("script argv missing %q: %s", want, last)
		}
	}
}

func TestPsqlDirectQueryAndWithMaintLock(t *testing.T) {
	d, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "-tA -v ON_ERROR_STOP=1 -f -", Out: "1\n"},
	})
	// WireAddr set to an unreachable address must NOT be used by PsqlDirectQuery.
	d.Cfg.WireAddr = "127.0.0.1:1"
	d.Cfg.UseWire = true
	out, err := d.PsqlDirectQuery(context.Background(), "kine-postgres", "postgres", "pw", AppNameProbe, "select 1")
	if err != nil || out != "1\n" {
		t.Fatalf("PsqlDirectQuery=%q err=%v", out, err)
	}
	if fr.Count() != 1 {
		t.Fatalf("expected direct CLI execution, got %d calls", fr.Count())
	}

	// WithMaintLock unlocks via defer even if fn panics.
	func() {
		defer func() { _ = recover() }()
		d.WithMaintLock(func() {
			panic("boom")
		})
	}()
	if !d.MaintMu.TryLock() {
		t.Fatal("MaintMu remained locked after panic inside WithMaintLock")
	}
	d.MaintMu.Unlock()
}

func TestEmitTextfile(t *testing.T) {
	d, _, dir := fixture(t, nil)
	b := &promfile.Builder{}
	b.Gauge("kine_db_test_metric", "test", 7)
	d.EmitTextfile("test.prom", b)
	data, err := os.ReadFile(filepath.Join(dir, "textfile", "test.prom"))
	if err != nil {
		t.Fatalf("read textfile: %v", err)
	}
	if !strings.Contains(string(data), "kine_db_test_metric 7") {
		t.Fatalf("textfile=%q", data)
	}
}

func TestApplyDefaultsAndValidation(t *testing.T) {
	var cfg Config
	if err := cfg.ApplyDefaults(); err != nil {
		t.Fatalf("ApplyDefaults: %v", err)
	}
	if cfg.ProbeInterval != 2*time.Minute || cfg.GuardInterval != 10*time.Minute ||
		cfg.MaintInterval != 24*time.Hour || cfg.Table != "kine" ||
		cfg.Runtime == "" || cfg.EnvFile != DefaultEnvFile ||
		cfg.PGDataDir != "" || cfg.Clock == nil || cfg.Run == nil || cfg.StatFSFn == nil {
		t.Fatalf("defaults incomplete: %+v", cfg)
	}
	// Non-identifier table rejected.
	bad := Config{Table: "kine; drop table x"}
	if err := bad.ApplyDefaults(); err == nil {
		t.Fatal("expected table validation error")
	}
	// Explicit table kept, clock/seams preserved.
	cell := timex.NewCell(nil)
	keep := Config{Table: "kine2", Clock: cell,
		Run:    func(context.Context, []string, []string, string) (string, error) { return "", nil },
		WireFn: func(context.Context, string) bool { return true }}
	if err := keep.ApplyDefaults(); err != nil {
		t.Fatal(err)
	}
	if keep.Table != "kine2" || keep.Clock != cell {
		t.Fatalf("explicit values clobbered: %+v", keep)
	}
}

// compact-step-cap: the compact step-cap env (NODE_HOST_AGENT_KINEDB_GUARD_MAX_
// STEP_REVISIONS) — set to a positive integer it becomes the compact
// step cap; unset/0/garbage stays disabled.
func TestMaxStepRevisionsEnv(t *testing.T) {
	var absent Config
	if err := absent.ApplyDefaults(); err != nil {
		t.Fatal(err)
	}
	if absent.MaxStepRevisions != 0 {
		t.Fatalf("absent env: MaxStepRevisions=%d want 0 (disabled)", absent.MaxStepRevisions)
	}

	t.Setenv(envnames.EnvKinedbGuardMaxStepRevisions, "250000")
	// ApplyDefaults must stay pure (ConfigFromEnv owns the env contract).
	var direct Config
	if err := direct.ApplyDefaults(); err != nil {
		t.Fatal(err)
	}
	if direct.MaxStepRevisions != 0 {
		t.Fatalf("ApplyDefaults read env unexpectedly: MaxStepRevisions=%d want 0", direct.MaxStepRevisions)
	}
	if viaEnv := ConfigFromEnv(EnvDeps{}).MaxStepRevisions; viaEnv != 250000 {
		t.Fatalf("ConfigFromEnv: MaxStepRevisions=%d want 250000", viaEnv)
	}

	t.Setenv(envnames.EnvKinedbGuardMaxStepRevisions, "garbage")
	if viaEnv := ConfigFromEnv(EnvDeps{}).MaxStepRevisions; viaEnv != 0 {
		t.Fatalf("garbage env: MaxStepRevisions=%d want 0 (disabled)", viaEnv)
	}
}

func TestStatFSFree(t *testing.T) {
	ratio, err := statfsFree("/tmp")
	if err != nil || ratio <= 0 || ratio > 1 {
		t.Fatalf("statfs /tmp ratio=%v err=%v", ratio, err)
	}
	if _, err := statfsFree(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected error on missing path")
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv(envnames.EnvKinedbEnvFile, "/custom/.env")
	t.Setenv(envnames.EnvKinedbGuardStateDir, "/custom/guard")
	t.Setenv(envnames.EnvKinedbPgDataDir, "/custom/pgdata")
	t.Setenv(envnames.EnvKinedbBackupDir, "/custom/backups")
	t.Setenv(envnames.EnvKinedbBackupInterval, "30m")
	d := EnvDeps{Deps: hostctx.Deps{
		HostPath:    func(p string) string { return "/host" + p },
		TextfileDir: "/tf",
		Clock:       timex.NewCell(nil),
	}}
	cfg := ConfigFromEnv(d)
	if cfg.EnvFile != "/custom/.env" || cfg.GuardStateDir != "/custom/guard" ||
		cfg.PGDataDir != "/custom/pgdata" || cfg.BackupDir != "/custom/backups" ||
		cfg.BackupInterval != 30*time.Minute || cfg.TextfileDir != "/tf" || cfg.Clock == nil {
		t.Fatalf("env config: %+v", cfg)
	}
	// Env unset → host-root-joined defaults.
	t.Setenv(envnames.EnvKinedbEnvFile, "")
	t.Setenv(envnames.EnvKinedbGuardStateDir, "")
	t.Setenv(envnames.EnvKinedbBackupDir, "")
	os.Unsetenv(envnames.EnvKinedbBackupInterval)
	os.Unsetenv(envnames.EnvKinedbPgDataDir)
	cfg = ConfigFromEnv(d)
	if cfg.EnvFile != "/host"+DefaultEnvFile ||
		cfg.GuardStateDir != "/host/var/lib/kine-compact-guard" ||
		cfg.BackupDir != "/host/var/backups/kine" ||
		cfg.BackupInterval != 6*time.Hour || cfg.PGDataDir != "" {
		t.Fatalf("default env config: %+v", cfg)
	}
	// Nil HostPath → identity join.
	cfg = ConfigFromEnv(EnvDeps{})
	if cfg.EnvFile != DefaultEnvFile || cfg.GuardStateDir != "/var/lib/kine-compact-guard" {
		t.Fatalf("identity join config: %+v", cfg)
	}
}

func TestNewDepsBindsState(t *testing.T) {
	d, _, _ := fixture(t, nil)
	if d.M == nil || d.State == nil || d.Cfg.Runtime != "podman" {
		t.Fatalf("NewDeps incomplete: %+v", d.Cfg)
	}
	if _, err := NewDeps(Config{Table: "bad name"}); err == nil {
		t.Fatal("expected ApplyDefaults error to surface from NewDeps")
	}
}

func TestNewMetricsCollectors(t *testing.T) {
	m := NewMetrics()
	// Vec families gather only with children — populate each one.
	m.ProbeOK.WithLabelValues("containers").Set(1)
	m.ServerConns.WithLabelValues("active").Set(1)
	m.MaintOK.WithLabelValues("reindex").Set(1)
	m.MaintRelBytes.WithLabelValues("heap").Set(1)
	m.TopChurn.WithLabelValues("pods").Set(1)
	m.TopHotkey.WithLabelValues("apps/v1/ConfigMap/ns/cm").Set(1)
	m.Cycles.WithLabelValues("probe", "ok").Inc()
	if m == nil {
		t.Fatal("nil metrics")
	}
	reg := prometheus.NewRegistry()
	for _, c := range m.Collectors() {
		if err := reg.Register(c); err != nil {
			t.Fatalf("register: %v", err)
		}
	}
	fams, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range fams {
		names[f.GetName()] = true
	}
	for _, want := range []string{
		"kine_db_probe_ok", "kine_db_head_revision", "kine_db_guard_ok",
		"kine_db_maint_ok", "node_agent_kine_pg_idle_in_tx_terminated_total",
		"kine_db_seq_scans_total", "kine_db_seq_tuples_read_total",
		"kine_db_top_churn_revisions_5m", "kine_db_top_hotkey_revisions_5m",
		"kine_db_backup_valid",
		"node_host_agent_kinedb_cycles_total",
	} {
		if !names[want] {
			t.Fatalf("metric %q missing from gather (%d families)", want, len(names))
		}
	}
	// The seq-scan CounterFuncs must track their atomic values and be
	// settable through the domain-set surface.
	m.SeqScansVal.Store(11)
	m.SeqTupReadVal.Store(22)
	fams, _ = reg.Gather()
	vals := map[string]float64{}
	for _, f := range fams {
		for _, mf := range f.GetMetric() {
			vals[f.GetName()] = mf.GetCounter().GetValue()
		}
	}
	if vals["kine_db_seq_scans_total"] != 11 || vals["kine_db_seq_tuples_read_total"] != 22 {
		t.Fatalf("counterfunc values: %v", vals)
	}
}

func TestReapOrphanedMaintSessions(t *testing.T) {
	ctx := context.Background()

	d, _, _ := fixture(t, []testutil.ExecRule{
		{Substr: "-tA -v ON_ERROR_STOP=1 -f -", Out: "t\nf\n t \n\n"},
	})
	n, err := d.ReapOrphanedMaintSessions(ctx, "pg", "postgres", "secret", AppNameMaint, "pg_repack")
	if err != nil || n != 2 {
		t.Fatalf("ReapOrphanedMaintSessions = %d, %v; want 2, nil", n, err)
	}

	d, _, _ = fixture(t, []testutil.ExecRule{
		{Substr: "-tA -v ON_ERROR_STOP=1 -f -", Err: errors.New("exec timeout")},
	})
	if n, err := d.ReapOrphanedMaintSessions(ctx, "pg", "postgres", "secret", AppNameMaint, "pg_repack"); err == nil || n != 0 {
		t.Fatalf("ReapOrphanedMaintSessions on err = %d, %v; want 0, err", n, err)
	}
}

func TestQueryPGOptions(t *testing.T) {
	d, _, _ := fixture(t, nil)
	if got := d.queryPGOptions(); got != "-c statement_timeout=105000" {
		t.Fatalf("default 2m CmdTimeout queryPGOptions=%q want -c statement_timeout=105000", got)
	}
	d.Cfg.CmdTimeout = 20 * time.Second
	if got := d.queryPGOptions(); got != "-c statement_timeout=10000" {
		t.Fatalf("20s CmdTimeout floored queryPGOptions=%q want -c statement_timeout=10000", got)
	}
	d.Cfg.CmdTimeout = 5 * time.Second
	if got := d.queryPGOptions(); got != "-c statement_timeout=5000" {
		t.Fatalf("5s CmdTimeout queryPGOptions=%q want -c statement_timeout=5000", got)
	}
	d.Cfg.CmdTimeout = 0
	if got := d.queryPGOptions(); got != "-c statement_timeout=10000" {
		t.Fatalf("0 CmdTimeout queryPGOptions=%q want -c statement_timeout=10000", got)
	}
}

func TestMemoizedContainerNameBackwardClockStep(t *testing.T) {
	now := time.Unix(1700000000, 0)
	d, _, _ := fixture(t, nil)
	d.Cfg.Clock = timex.NewCell(func() time.Time { return now })
	calls := 0
	fn := func(context.Context) string {
		calls++
		if calls == 1 {
			return "pg-old"
		}
		return "pg-new"
	}
	if got := d.memoizedContainerName(context.Background(), "pg", fn); got != "pg-old" {
		t.Fatalf("first resolve=%q", got)
	}
	// Step clock backward before memoized timestamp: must immediately invalidate.
	now = now.Add(-5 * time.Second)
	if got := d.memoizedContainerName(context.Background(), "pg", fn); got != "pg-new" || calls != 2 {
		t.Fatalf("backward clock step kept stale memo: got=%q calls=%d", got, calls)
	}
}

func TestMemoizedContainerNameDoesNotBlockAcrossKeysOrCallers(t *testing.T) {
	d, _, _ := fixture(t, nil)
	started := make(chan struct{})
	release := make(chan struct{})
	doneA := make(chan string, 1)

	go func() {
		doneA <- d.memoizedContainerName(context.Background(), "pg", func(context.Context) string {
			close(started)
			<-release
			return "pg-slow"
		})
	}()
	<-started

	// Different key ("pgb") resolves immediately without waiting on "pg".
	if got := d.memoizedContainerName(context.Background(), "pgb", func(context.Context) string {
		return "pgb-fast"
	}); got != "pgb-fast" {
		t.Fatalf("pgb=%q want pgb-fast", got)
	}

	// Concurrent caller for the same key ("pg") also resolves immediately.
	if got := d.memoizedContainerName(context.Background(), "pg", func(context.Context) string {
		return "pg-fast"
	}); got != "pg-fast" {
		t.Fatalf("pg=%q want pg-fast", got)
	}

	close(release)
	// Double-check under lock returns the fresher cached entry "pg-fast".
	if gotA := <-doneA; gotA != "pg-fast" {
		t.Fatalf("slow caller got=%q want fresher cached pg-fast", gotA)
	}

	// Verify concurrent callers under -race.
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 10 {
				_ = d.memoizedContainerName(context.Background(), "pg", func(context.Context) string {
					return "pg-fast"
				})
				_ = d.memoizedContainerName(context.Background(), "pgb", func(context.Context) string {
					return "pgb-fast"
				})
			}
		})
	}
	wg.Wait()
}

func TestMemoizedContainerNameCancelledCtxNotCached(t *testing.T) {
	d, _, _ := fixture(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	got1 := d.memoizedContainerName(ctx, "pg", func(context.Context) string {
		calls++
		cancel()
		return "kine-postgres-fallback"
	})
	if got1 != "kine-postgres-fallback" {
		t.Fatalf("first call=%q want fallback", got1)
	}
	// Active ctx on next call must NOT receive the cancelled-ctx fallback from cache.
	got2 := d.memoizedContainerName(context.Background(), "pg", func(context.Context) string {
		calls++
		return "kine-postgres-real"
	})
	if got2 != "kine-postgres-real" || calls != 2 {
		t.Fatalf("cancelled ctx result was cached: got2=%q calls=%d", got2, calls)
	}
}

func TestDetectRuntimePrefersActiveDockerOverEmptyPodman(t *testing.T) {
	bin := t.TempDir()
	// Stub empty podman + active docker.
	podman := filepath.Join(bin, "podman")
	docker := filepath.Join(bin, "docker")
	if err := os.WriteFile(podman, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(docker, []byte("#!/bin/sh\necho abc123\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	if got := detectRuntime(nil); got != "docker" {
		t.Fatalf("detectRuntime()=%q want docker when podman has 0 containers", got)
	}
	// If podman has containers too, podman remains preferred.
	if err := os.WriteFile(podman, []byte("#!/bin/sh\necho def456\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := detectRuntime(nil); got != "podman" {
		t.Fatalf("detectRuntime()=%q want podman when podman has containers", got)
	}
}

func TestApplyDefaultsRuntimeDetectionUsesRunAndExplicitSkipsProbe(t *testing.T) {
	fakeBinDir := t.TempDir()
	for _, bin := range []string{"podman", "docker"} {
		p := filepath.Join(fakeBinDir, bin)
		if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", fakeBinDir)

	// (a) Auto-detection routes `ps -a -q` through cfg.Run and prefers docker
	// when podman reports 0 containers and docker reports containers.
	fr := testutil.NewFakeExec(
		testutil.ExecRule{Substr: "podman ps -a -q", Out: ""},
		testutil.ExecRule{Substr: "docker ps -a -q", Out: "abc123\n"},
	)
	cfg := Config{
		GuardStateDir: t.TempDir(),
		Run:           fr.RunStdin,
	}
	if err := cfg.ApplyDefaults(); err != nil {
		t.Fatalf("ApplyDefaults(auto): %v", err)
	}
	if cfg.Runtime != "docker" {
		t.Fatalf("cfg.Runtime=%q want docker", cfg.Runtime)
	}
	if fr.Count() != 2 || fr.Nth(0) != "podman ps -a -q" || fr.Nth(1) != "docker ps -a -q" {
		t.Fatalf("unexpected Run calls during detectRuntime: %v", fr.Cmds())
	}

	// (b) Explicit Runtime skips probing completely (0 Run calls).
	frExplicit := testutil.NewFakeExec()
	explicit := Config{
		GuardStateDir: t.TempDir(),
		Runtime:       "docker",
		Run:           frExplicit.RunStdin,
	}
	if err := explicit.ApplyDefaults(); err != nil {
		t.Fatalf("ApplyDefaults(explicit): %v", err)
	}
	if explicit.Runtime != "docker" {
		t.Fatalf("explicit.Runtime=%q want docker", explicit.Runtime)
	}
	if frExplicit.Count() != 0 {
		t.Fatalf("explicit Runtime probed unexpectedly: %v", frExplicit.Cmds())
	}
}

func TestConfigFromEnvRuntimeOverride(t *testing.T) {
	t.Setenv(envnames.EnvKinedbRuntime, "docker")
	cfg := ConfigFromEnv(EnvDeps{})
	if cfg.Runtime != "docker" {
		t.Fatalf("Runtime=%q want docker", cfg.Runtime)
	}
}

func TestPGDataDFFallsBackToPrintenvPGDATA(t *testing.T) {
	d, _, _ := fixture(t, []testutil.ExecRule{
		{Substr: "df -B1 --output=size " + DefaultPGDataDir, Err: errors.New("No such file or directory")},
		{Substr: "printenv PGDATA", Out: "/data/db\n"},
		{Substr: "df -B1 --output=size /data/db", Out: "Size\n1073741824\n"},
	})
	out, err := d.PGDataDF(context.Background(), "postgres-percona", "size")
	if err != nil {
		t.Fatalf("PGDataDF failed: %v", err)
	}
	if !strings.Contains(out, "1073741824") {
		t.Fatalf("PGDataDF out=%q", out)
	}
}

func TestApplyDefaultsRunEmptyArgv(t *testing.T) {
	cfg := Config{GuardStateDir: t.TempDir()}
	if err := cfg.ApplyDefaults(); err != nil {
		t.Fatalf("ApplyDefaults: %v", err)
	}
	if _, err := cfg.Run(context.Background(), nil, nil, ""); err == nil {
		t.Fatal("expected error for empty argv")
	}
}

func TestSSLModeResolutionAndPsqlPropagation(t *testing.T) {
	d, fr, _ := fixture(t, []testutil.ExecRule{
		{Substr: "-tA -v ON_ERROR_STOP=1 -f -", Out: "1\n"},
	})
	if got := d.PoolerSSLMode(); got != "prefer" {
		t.Fatalf("default PoolerSSLMode = %q, want prefer", got)
	}
	if got := d.DirectSSLMode(); got != "prefer" {
		t.Fatalf("default DirectSSLMode = %q, want prefer", got)
	}

	// PGBOUNCER_CLIENT_TLS_SSLMODE in EnvFile applies to PoolerSSLMode, not DirectSSLMode.
	if err := os.WriteFile(d.Cfg.EnvFile, []byte("POSTGRES_USER=postgres\nPOSTGRES_PASSWORD=pw\nPGBOUNCER_CLIENT_TLS_SSLMODE=require\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := d.PoolerSSLMode(); got != "require" {
		t.Fatalf("PoolerSSLMode with PGBOUNCER_CLIENT_TLS_SSLMODE=require = %q, want require", got)
	}
	if got := d.DirectSSLMode(); got != "prefer" {
		t.Fatalf("DirectSSLMode with only PGBOUNCER_CLIENT_TLS_SSLMODE=require = %q, want prefer", got)
	}

	// Explicit PGSSLMODE in EnvFile propagates to psql argv/env for direct commands too.
	if err := os.WriteFile(d.Cfg.EnvFile, []byte("POSTGRES_USER=postgres\nPOSTGRES_PASSWORD=pw\nPGSSLMODE=require\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := d.DirectSSLMode(); got != "require" {
		t.Fatalf("DirectSSLMode with PGSSLMODE=require = %q, want require", got)
	}
	if _, err := d.PsqlDirectQuery(context.Background(), "pg", "postgres", "pw", AppNameProbe, "SELECT 1"); err != nil {
		t.Fatalf("PsqlDirectQuery failed: %v", err)
	}
	if !strings.Contains(fr.Last(), "-e PGSSLMODE") {
		t.Fatalf("expected -e PGSSLMODE in PsqlDirectQuery argv: %s", fr.Last())
	}
	envs := fr.Envs()
	if len(envs) == 0 || !strings.Contains(strings.Join(envs[len(envs)-1], " "), "PGSSLMODE=require") {
		t.Fatalf("expected PGSSLMODE=require in PsqlDirectQuery env: %v", envs)
	}

	// Process env PGSSLMODE overrides EnvFile.
	t.Setenv("PGSSLMODE", "verify-full")
	if got := d.PoolerSSLMode(); got != "verify-full" {
		t.Fatalf("env PGSSLMODE override PoolerSSLMode = %q, want verify-full", got)
	}
	if got := d.DirectSSLMode(); got != "verify-full" {
		t.Fatalf("env PGSSLMODE override DirectSSLMode = %q, want verify-full", got)
	}
}

func TestEnvFileStatKeyCacheHitAndInvalidation(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0000 does not block root reads")
	}
	dir := t.TempDir()
	envPath := filepath.Join(dir, "stack.env")
	if err := os.WriteFile(envPath, []byte("POSTGRES_USER=kine\nPOSTGRES_PASSWORD=pw1\nPGSSLMODE=require\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := &Deps{Cfg: Config{EnvFile: envPath}}
	if err := d.Cfg.ApplyDefaults(); err != nil {
		t.Fatal(err)
	}

	u, p, ok := d.Creds()
	if !ok || u != "kine" || p != "pw1" {
		t.Fatalf("initial Creds = (%q, %q, %v)", u, p, ok)
	}
	if m := d.DirectSSLMode(); m != "require" {
		t.Fatalf("initial DirectSSLMode = %q, want require", m)
	}

	// Revoke read permissions without changing dev:ino:size:mtime_ns; cached calls
	// must still hit without reopening the file.
	if err := os.Chmod(envPath, 0o000); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(envPath, 0o600) }()

	u2, p2, ok2 := d.Creds()
	if !ok2 || u2 != "kine" || p2 != "pw1" {
		t.Fatalf("cached Creds = (%q, %q, %v)", u2, p2, ok2)
	}
	if m2 := d.DirectSSLMode(); m2 != "require" {
		t.Fatalf("cached DirectSSLMode = %q, want require", m2)
	}

	// Atomic replacement updates dev:ino:size:mtime_ns -> invalidates cache.
	if err := os.Chmod(envPath, 0o600); err != nil {
		t.Fatal(err)
	}
	tmpPath := envPath + ".tmp"
	if err := os.WriteFile(tmpPath, []byte("POSTGRES_USER=kine2\nPOSTGRES_PASSWORD=pw2_rotated\nPGSSLMODE=verify-full\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpPath, envPath); err != nil {
		t.Fatal(err)
	}
	u3, p3, ok3 := d.Creds()
	if !ok3 || u3 != "kine2" || p3 != "pw2_rotated" {
		t.Fatalf("post-rotate Creds = (%q, %q, %v)", u3, p3, ok3)
	}
	if m3 := d.DirectSSLMode(); m3 != "verify-full" {
		t.Fatalf("post-rotate DirectSSLMode = %q, want verify-full", m3)
	}

	// Removal invalidates cache immediately.
	if err := os.Remove(envPath); err != nil {
		t.Fatal(err)
	}
	if _, _, ok4 := d.Creds(); ok4 {
		t.Fatal("expected Creds ok=false after .env removal")
	}
}

func TestReapOrphanedMaintSessionsSparesIdlePooledSessions(t *testing.T) {
	var seenSQL string
	d, _, _ := fixture(t, nil)
	d.Cfg.Run = func(_ context.Context, _, _ []string, stdin string) (string, error) {
		seenSQL = stdin
		return "t\n", nil
	}
	n, err := d.ReapOrphanedMaintSessions(context.Background(), "pg", "postgres", "secret", AppNameMaint, AppNameProbe)
	if err != nil || n != 1 {
		t.Fatalf("ReapOrphanedMaintSessions = (%d, %v), want (1, nil)", n, err)
	}
	if !strings.Contains(seenSQL, "state <> 'idle'") {
		t.Fatalf("ReapOrphanedMaintSessions SQL must exclude idle pooled connections:\n%s", seenSQL)
	}
	if !strings.Contains(seenSQL, "state_change < now() - interval '1 minute'") {
		t.Fatalf("ReapOrphanedMaintSessions SQL must gate on state_change, not backend_start:\n%s", seenSQL)
	}
	if strings.Contains(seenSQL, "backend_start") {
		t.Fatalf("ReapOrphanedMaintSessions SQL must not use backend_start:\n%s", seenSQL)
	}

	// Mixed pooled (nha_maint) + single-shot (pg_repack): pooled requires
	// state <> 'idle' + state_change while single-shot uses backend_start
	// without state <> 'idle' so orphaned idle pg_repack control connections reap.
	seenSQL = ""
	n, err = d.ReapOrphanedMaintSessions(context.Background(), "pg", "postgres", "secret", AppNameMaint, "pg_repack")
	if err != nil || n != 1 {
		t.Fatalf("mixed ReapOrphanedMaintSessions = (%d, %v), want (1, nil)", n, err)
	}
	wantPooled := "(application_name IN ('nha_maint') AND state <> 'idle' AND state_change < now() - interval '1 minute')"
	wantSingle := "(application_name IN ('pg_repack') AND backend_start < now() - interval '1 minute')"
	if !strings.Contains(seenSQL, wantPooled) {
		t.Fatalf("mixed SQL missing pooled predicate %q:\n%s", wantPooled, seenSQL)
	}
	if !strings.Contains(seenSQL, wantSingle) {
		t.Fatalf("mixed SQL missing single-shot predicate %q:\n%s", wantSingle, seenSQL)
	}

	// Single-shot only (pg_dump) uses backend_start without state <> 'idle'.
	seenSQL = ""
	if _, err := d.ReapOrphanedMaintSessions(context.Background(), "pg", "postgres", "secret", "pg_dump"); err != nil {
		t.Fatalf("pg_dump ReapOrphanedMaintSessions err=%v", err)
	}
	if strings.Contains(seenSQL, "state <> 'idle'") || !strings.Contains(seenSQL, "backend_start < now() - interval '1 minute'") {
		t.Fatalf("single-shot pg_dump SQL wrong:\n%s", seenSQL)
	}
}

func TestHoldAdvisoryLockWallClockBoundedOnSlowLockPoll(t *testing.T) {
	d, _, _ := fixture(t, nil)
	d.Cfg.CmdTimeout = 30 * time.Second
	d.Cfg.Run = func(ctx context.Context, _, _ []string, stdin string) (string, error) {
		switch {
		case strings.Contains(stdin, "pg_try_advisory_lock"):
			// Hold session stays alive until cancelled.
			<-ctx.Done()
			return "", ctx.Err()
		case strings.Contains(stdin, "FROM pg_locks"):
			// Simulate stalled Postgres query that blocks until pollCtx expires.
			<-ctx.Done()
			return "", ctx.Err()
		default:
			// terminateHold best-effort cleanup.
			return "", nil
		}
	}

	start := time.Now()
	rel, held, err := d.HoldAdvisoryLock(context.Background(), "pg", "postgres", "secret", AppNameMaint, 150*time.Millisecond)
	elapsed := time.Since(start)
	if rel != nil || held || err != nil {
		t.Fatalf("HoldAdvisoryLock = (%v, %v, %v), want (nil, false, nil)", rel != nil, held, err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("HoldAdvisoryLock took %v for 150ms holdTimeout — poll loop not wall-clock bounded", elapsed)
	}
}
