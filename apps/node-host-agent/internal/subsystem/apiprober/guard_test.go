// guard_test.go — /etc/api-backend-guard.conf parsing
// (LoadGuardConf), the GuardReloader keep-last-good contract,
// and the mid-run conf overlay on the prober's effective config.
package apiprober

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/watchdogconf"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

// --- /etc/api-backend-guard.conf (LoadGuardConf) ---

func TestLoadGuardConfMissingFile(t *testing.T) {
	g, err := LoadGuardConf(filepath.Join(t.TempDir(), "absent.conf"))
	if err != nil {
		t.Fatalf("missing conf err=%v want nil (zero defaults)", err)
	}
	if g.SocketPath != "" || g.BackendName != "" || g.Mode != "" ||
		g.TokenFile != "" || g.CAFile != "" ||
		len(g.CompanionBackends) != 0 || len(g.StaticBackends) != 0 {
		t.Fatalf("missing conf guard=%+v want zero value", g)
	}
}

func TestLoadGuardConfParse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "api-backend-guard.conf")
	content := `# guard conf — comment lines skipped
MODE=enforce

# quoted list with an inline comment
API_BACKENDS="hub1=10.0.0.1:6443 hub2=10.0.0.2:6443 10.0.0.3:6443" # trailing

HAPROXY_BACKEND=kubeAPI_backend
HAPROXY_BACKENDS="kubeAPI_backend konnectivity_back"
HAPROXY_SOCKET=/run/haproxy-admin/admin.sock

TOKEN_FILE=/etc/api-backend-guard/token
CA_FILE='/etc/api-backend-guard/ca.crt'
export EXTRA=ignored
`
	testutil.WriteFile(t, path, content)
	g, err := LoadGuardConf(path)
	if err != nil {
		t.Fatal(err)
	}
	if g.Mode != "enforce" {
		t.Fatalf("Mode=%q want enforce", g.Mode)
	}
	if g.SocketPath != "/run/haproxy-admin/admin.sock" {
		t.Fatalf("SocketPath=%q", g.SocketPath)
	}
	if g.BackendName != "kubeAPI_backend" {
		t.Fatalf("BackendName=%q", g.BackendName)
	}
	// The primary backend is NOT a companion — HAPROXY_BACKENDS
	// includes it, and the prober already acts on BackendName.
	if len(g.CompanionBackends) != 1 || g.CompanionBackends[0] != "konnectivity_back" {
		t.Fatalf("CompanionBackends=%v want [konnectivity_back]", g.CompanionBackends)
	}
	want := []StaticBackend{
		{Name: "hub1", Addr: "10.0.0.1:6443"},
		{Name: "hub2", Addr: "10.0.0.2:6443"},
		// Bare "ip:port" entries name themselves (watchdogconf parity).
		{Name: "10.0.0.3:6443", Addr: "10.0.0.3:6443"},
	}
	if len(g.StaticBackends) != len(want) {
		t.Fatalf("StaticBackends=%v want %v", g.StaticBackends, want)
	}
	for i, sb := range want {
		if g.StaticBackends[i] != sb {
			t.Fatalf("StaticBackends[%d]=%+v want %+v", i, g.StaticBackends[i], sb)
		}
	}
	if g.TokenFile != "/etc/api-backend-guard/token" {
		t.Fatalf("TokenFile=%q", g.TokenFile)
	}
	if g.CAFile != "/etc/api-backend-guard/ca.crt" {
		t.Fatalf("CAFile=%q (single quotes must strip)", g.CAFile)
	}
}

func TestLoadGuardConfUnreadableErrors(t *testing.T) {
	// A path that exists but is a directory → real read error
	// (distinct from the absent-file zero-defaults contract).
	_, err := LoadGuardConf(t.TempDir())
	if err == nil {
		t.Fatal("LoadGuardConf on a directory want error")
	}
}

func TestLoadGuardConfOriginalKeySpelling(t *testing.T) {
	// The deployed ansible contract (api-backend-guard.conf.j2) —
	// VMs in the field carry ONLY this spelling.
	path := filepath.Join(t.TempDir(), "api-backend-guard.conf")
	content := `MODE=enforce
HAPROXY_SOCKET=/run/haproxy-admin/admin.sock
API_TOKEN_FILE=/etc/api-backend-guard/token
API_CA_FILE=/etc/api-backend-guard/ca.crt
GAP_MIN=10000
FAIL_CYCLES=2
FROZEN_CYCLES=2
RECOVER_CYCLES=3
`
	testutil.WriteFile(t, path, content)
	g, err := LoadGuardConf(path)
	if err != nil {
		t.Fatal(err)
	}
	if g.TokenFile != "/etc/api-backend-guard/token" {
		t.Fatalf("TokenFile=%q want API_TOKEN_FILE value", g.TokenFile)
	}
	if g.CAFile != "/etc/api-backend-guard/ca.crt" {
		t.Fatalf("CAFile=%q want API_CA_FILE value", g.CAFile)
	}
	if g.GapMin != 10000 || g.FailCycles != 2 || g.FrozenCycles != 2 || g.RecoverCycles != 3 {
		t.Fatalf("thresholds=%+v want 10000/2/2/3", g)
	}
}

func TestLoadGuardConfAPIPrefixWins(t *testing.T) {
	// Both spellings present → API_-prefixed (original contract) wins.
	path := filepath.Join(t.TempDir(), "api-backend-guard.conf")
	content := `TOKEN_FILE=/short/token
API_TOKEN_FILE=/orig/token
CA_FILE=/short/ca
API_CA_FILE=/orig/ca
`
	testutil.WriteFile(t, path, content)
	g, err := LoadGuardConf(path)
	if err != nil {
		t.Fatal(err)
	}
	if g.TokenFile != "/orig/token" || g.CAFile != "/orig/ca" {
		t.Fatalf("API_-prefixed keys must win: %+v", g)
	}
}

func TestGuardReloaderRefreshesAndKeepsLastGood(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.conf")
	rl := NewGuardReloader(path, GuardDefaults{})
	// Missing file → zero defaults.
	if g := rl.Get(); g.Mode != "" {
		t.Fatalf("missing conf Mode=%q want zero", g.Mode)
	}
	testutil.WriteFile(t, path, "MODE=dry-run\n")
	if g := rl.Get(); g.Mode != "dry-run" {
		t.Fatalf("Mode=%q want dry-run", g.Mode)
	}
	testutil.WriteFile(t, path, "MODE=enforce\n")
	if g := rl.Get(); g.Mode != "enforce" {
		t.Fatalf("edited conf not picked up: Mode=%q", g.Mode)
	}
	// Unreadable path (directory replaces the file) → last good kept.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if g := rl.Get(); g.Mode != "enforce" {
		t.Fatalf("unreadable conf must keep last good, Mode=%q", g.Mode)
	}
}

func TestGuardConfAppliesMidRun(t *testing.T) {
	// The incident shape: agent up before hostconfig renders the
	// conf. dry-run at startup; once the conf lands MODE=enforce
	// mid-run, the NEXT cycle drains — no restart.
	bad := newAPIStub(t)
	good := newAPIStub(t)
	ha := newFakeHAProxy(t,
		[2]string{"hub1", bad.addr()},
		[2]string{"hub2", good.addr()},
	)
	confPath := filepath.Join(t.TempDir(), "api-backend-guard.conf")
	p := fixtureExt(t, ha, ModeDryRun, nil, func(c *Config) {
		c.GuardSrc = NewGuardReloader(confPath, GuardDefaults{})
	})
	bad.set(100, 200) // frozen wedge signature
	good.set(500, 500)
	for i := 0; i < 3; i++ {
		p.Cycle(context.Background())
	}
	if hasCmd(ha.commands(), "disable server") {
		t.Fatalf("drain under dry-run: %v", ha.commands())
	}
	// hostconfig's first render lands mid-run.
	testutil.WriteFile(t, confPath, "MODE=enforce\n")
	p.Cycle(context.Background())
	if !hasCmd(ha.commands(), "disable server kube_apiserver/hub1") {
		t.Fatalf("enforce MODE from mid-run conf not applied: %v", ha.commands())
	}
}

func TestGuardConfOverlayFields(t *testing.T) {
	confPath := filepath.Join(t.TempDir(), "api-backend-guard.conf")
	content := `MODE=enforce
HAPROXY_SOCKET=/run/other.sock
HAPROXY_BACKEND=other_back
HAPROXY_BACKENDS="other_back extra_back"
API_BACKENDS="ctl1=10.0.0.9 ctl2=10.0.0.10:6443"
API_TOKEN_FILE=/g/token
API_CA_FILE=/g/ca
GAP_MIN=500
FAIL_CYCLES=4
`
	testutil.WriteFile(t, confPath, content)
	ha := newFakeHAProxy(t, [2]string{"hub1", "10.0.0.1:6443"})
	p := fixtureExt(t, ha, ModeDryRun, nil, func(c *Config) {
		c.GuardSrc = NewGuardReloader(confPath, GuardDefaults{})
		c.StaticBackends = []StaticBackend{{Name: "ctl1", Addr: "10.9.9.9:6443"}}
	})
	p.refreshGuard()
	if p.eff.mode != ModeEnforce || p.eff.socket != "/run/other.sock" ||
		p.eff.backend != "other_back" || p.eff.tokenFile != "/g/token" ||
		p.eff.caFile != "/g/ca" || p.eff.gapMin != 500 || p.eff.failCycles != 4 {
		t.Fatalf("eff=%+v", p.eff)
	}
	if len(p.eff.companions) != 1 || p.eff.companions[0] != "extra_back" {
		t.Fatalf("companions=%v", p.eff.companions)
	}
	// Conf ctl1 (10.0.0.9) wins over the startup ctl1 — first-seen
	// in the conf-first ordering.
	if len(p.eff.statics) != 2 || p.eff.statics[0].Addr != "10.0.0.9" {
		t.Fatalf("statics=%v want conf-first dedup", p.eff.statics)
	}
	if got := p.staticAddr("ctl1"); got != "10.0.0.9:443" {
		t.Fatalf("staticAddr=%q want conf addr + :443", got)
	}
}

// Env-set knobs must NOT be shadowed by the live conf overlay —
// the documented chain is env > guard.conf > default, but
// refreshGuard used to overlay the conf on top of env outright.
func TestEnvSetWinsOverGuardConfOverlay(t *testing.T) {
	confPath := filepath.Join(t.TempDir(), "api-backend-guard.conf")
	testutil.WriteFile(t, confPath, "MODE=enforce\nGAP_MIN=500\nHAPROXY_SOCKET=/run/other.sock\n")
	t.Setenv("NODE_HOST_AGENT_APIPROBER_MODE", "dry-run")
	t.Setenv("NODE_HOST_AGENT_APIPROBER_GAP_MIN", "123")
	cfg := ConfigFromEnv(EnvDeps{})
	cfg.HTTPClient = &http.Client{} // skip CA client build
	cfg.GuardSrc = NewGuardReloader(confPath, GuardDefaults{})
	p, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.eff.mode != "dry-run" {
		t.Fatalf("env-set mode shadowed by conf: %q", p.eff.mode)
	}
	if p.eff.gapMin != 123 {
		t.Fatalf("env-set gapMin shadowed by conf: %d", p.eff.gapMin)
	}
	// Env-unset fields still take the live conf overlay.
	if p.eff.socket != "/run/other.sock" {
		t.Fatalf("env-unset socket should take conf: %q", p.eff.socket)
	}
	// A mid-run conf edit still applies to env-unset fields and is
	// still ignored on env-set ones.
	testutil.WriteFile(t, confPath, "MODE=enforce\nGAP_MIN=500\nHAPROXY_SOCKET=/run/newer.sock\n")
	p.refreshGuard()
	if p.eff.socket != "/run/newer.sock" {
		t.Fatalf("conf edit not picked up: %q", p.eff.socket)
	}
	if p.eff.mode != "dry-run" || p.eff.gapMin != 123 {
		t.Fatalf("env-set fields moved on conf edit: mode=%q gapMin=%d",
			p.eff.mode, p.eff.gapMin)
	}
}

// writeGapFile must skip the atomic write when the on-disk content
// is already identical — a healthy backend rewrites the same gap
// value every 30s otherwise.
func TestWriteGapFileSkipsIdentical(t *testing.T) {
	dir := t.TempDir()
	p := &Prober{}
	b := backend{Name: "hub1", Addr: "10.0.0.1:6443"}
	p.writeGapFile(dir, b, 42)
	f := dir + "/apibe-gap-10-0-0-1"
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(f, old, old); err != nil {
		t.Fatal(err)
	}
	p.writeGapFile(dir, b, 42)
	fi, err := os.Stat(f)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.ModTime().Equal(old) {
		t.Fatal("identical gap content was rewritten")
	}
	// A real change still lands.
	p.writeGapFile(dir, b, 43)
	got, err := os.ReadFile(f)
	if err != nil || string(got) != "43\n" {
		t.Fatalf("gap file = %q err=%v want 43", got, err)
	}
	// Repeated identical writes hit p.gapDisk even if the file is absent
	// until pruneWatchdogFiles clears the entry.
	if err := os.Remove(f); err != nil {
		t.Fatal(err)
	}
	p.writeGapFile(dir, b, 43)
	if _, err := os.Stat(f); !os.IsNotExist(err) {
		t.Fatalf("expected p.gapDisk cache hit to avoid touching disk, stat=%v", err)
	}
	// Restore file so pruneWatchdogFiles observes and prunes it (retiring b).
	p.writeGapFile(dir, b, 44)
	p.pruneWatchdogFiles(dir, []backend{{Name: "other", Addr: "10.0.0.2:6443"}})
	p.writeGapFile(dir, b, 44)
	if got, err := os.ReadFile(f); err != nil || string(got) != "44\n" {
		t.Fatalf("after prune invalidation, writeGapFile did not rewrite: got=%q err=%v", got, err)
	}
}

// parseStaticBackend: the bare "ip:port" spelling self-names
// (watchdogconf parity), "name=addr" splits, and every malformed
// shape is rejected rather than guessed.
func TestParseStaticBackendEntries(t *testing.T) {
	if sb, ok := parseStaticBackend("ctl1=10.0.0.1:6443"); !ok ||
		sb.Name != "ctl1" || sb.Addr != "10.0.0.1:6443" {
		t.Fatalf("named entry = %+v, %v", sb, ok)
	}
	if sb, ok := parseStaticBackend("  10.0.0.1:6443  "); !ok ||
		sb.Name != "10.0.0.1:6443" || sb.Addr != "10.0.0.1:6443" {
		t.Fatalf("bare entry = %+v, %v (want self-named)", sb, ok)
	}
	for _, bad := range []string{"", "   ", "=", "ctl1=", "=10.0.0.1:6443"} {
		if sb, ok := parseStaticBackend(bad); ok {
			t.Fatalf("parseStaticBackend(%q) = %+v, true — want rejected", bad, sb)
		}
	}
}

// Env-set APIPROBER_COMPANION_BACKENDS must survive the conf overlay —
// the conf's HAPROXY_BACKENDS is a fallback layer only (env > conf >
// default), same as the other envSet-guarded knobs.
func TestEnvSetCompanionsWinOverGuardConf(t *testing.T) {
	confPath := filepath.Join(t.TempDir(), "guard.conf")
	testutil.WriteFile(t, confPath, "HAPROXY_BACKENDS=\"conf_comp other\"\n")
	t.Setenv(envnames.EnvAPIGuardConf, confPath)
	t.Setenv(envnames.EnvApiproberCompanionBackends, "env_comp")
	cfg := ConfigFromEnv(EnvDeps{})
	if cfg.GuardSrc != nil {
		t.Fatal("ConfigFromEnv must leave GuardSrc nil for New to auto-wire")
	}
	if len(cfg.CompanionBackends) != 1 || cfg.CompanionBackends[0] != "env_comp" {
		t.Fatalf("env companions = %v", cfg.CompanionBackends)
	}
	cfg.HTTPClient = &http.Client{} // skip the CA client build
	cfg.GuardSrc = NewGuardReloader(confPath, GuardDefaults{})
	p, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.eff.companions) != 1 || p.eff.companions[0] != "env_comp" {
		t.Fatalf("eff companions = %v — env set shadowed by conf", p.eff.companions)
	}
	// Without env, the conf set (primary stripped) applies.
	t.Setenv(envnames.EnvApiproberCompanionBackends, "")
	cfg2 := ConfigFromEnv(EnvDeps{})
	cfg2.HTTPClient = &http.Client{}
	cfg2.GuardSrc = NewGuardReloader(confPath, GuardDefaults{})
	p2, err := New(cfg2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(p2.eff.companions) != 2 ||
		p2.eff.companions[0] != "conf_comp" || p2.eff.companions[1] != "other" {
		t.Fatalf("conf companions = %v — conf layer missing", p2.eff.companions)
	}
}

func TestGuardConfAndWatchdogRemovalAndEditLive(t *testing.T) {
	// H20: startup guard.conf / node-watchdog.conf values must not
	// remain pinned in p.cfg when reloaders are active.
	dir := t.TempDir()
	guardPath := filepath.Join(dir, "guard.conf")
	wdPath := filepath.Join(dir, "node-watchdog.conf")
	testutil.WriteFile(t, guardPath, "MODE=enforce\nAPI_BACKENDS=\"ctl1=10.0.0.1:6443 ctl2=10.0.0.2:6443\"\n")
	testutil.WriteFile(t, wdPath, "API_BACKENDS=\"wd1=10.0.1.1:6443\"\n")

	t.Setenv(envnames.EnvAPIGuardConf, guardPath)
	wd, err := watchdogconf.Load(wdPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg := ConfigFromEnv(EnvDeps{
		Watchdog:    wd,
		WatchdogSrc: watchdogconf.NewReloader(wdPath, nil),
	})
	cfg.HTTPClient = &http.Client{}
	p, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.eff.mode != ModeEnforce {
		t.Fatalf("initial mode=%q want enforce", p.eff.mode)
	}

	// Delete MODE and remove ctl2 from guard.conf.
	testutil.WriteFile(t, guardPath, "API_BACKENDS=\"ctl1=10.0.0.1:6443\"\n")
	p.refreshGuard()
	if p.eff.mode != ModeDryRun {
		t.Fatalf("deleted MODE stayed pinned at %q want dry-run", p.eff.mode)
	}
	if len(p.eff.statics) != 1 || p.eff.statics[0].Name != "ctl1" {
		t.Fatalf("removed ctl2 stayed pinned: %+v", p.eff.statics)
	}

	// Remove all API_BACKENDS from guard.conf, edit wd1 IP & replace in node-watchdog.conf.
	testutil.WriteFile(t, guardPath, "")
	testutil.WriteFile(t, wdPath, "API_BACKENDS=\"wd1=10.0.1.9:6443 wd2=10.0.1.2:6443\"\n")
	p.refreshGuard()
	st := p.statics()
	if len(st) != 2 || st[0].Addr != "10.0.1.9:6443" || st[1].Name != "wd2" {
		t.Fatalf("edited watchdog statics shadowed by startup: %+v", st)
	}

	testutil.WriteFile(t, wdPath, "API_BACKENDS=\"wd2=10.0.1.2:6443\"\n")
	st = p.statics()
	if len(st) != 1 || st[0].Name != "wd2" {
		t.Fatalf("removed wd1 stayed pinned: %+v", st)
	}
}

func TestLoadGuardConfBackendsWithoutPrimaryBackend(t *testing.T) {
	// L3: HAPROXY_BACKENDS without HAPROXY_BACKEND must still strip the
	// default primary backend (and refreshGuard strips the effective primary).
	path := filepath.Join(t.TempDir(), "guard.conf")
	testutil.WriteFile(t, path, "HAPROXY_BACKENDS=\"api_local_back konn_back api_local_back\"\n")
	g, err := LoadGuardConf(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(g.CompanionBackends) != 1 || g.CompanionBackends[0] != "konn_back" {
		t.Fatalf("CompanionBackends=%v want [konn_back]", g.CompanionBackends)
	}

	t.Setenv(envnames.EnvAPIGuardConf, path)
	t.Setenv(envnames.EnvApiproberBackend, "custom_back")
	testutil.WriteFile(t, path, "HAPROXY_BACKENDS=\"custom_back konn_back\"\n")
	cfg := ConfigFromEnv(EnvDeps{})
	cfg.HTTPClient = &http.Client{}
	p, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.eff.companions) != 1 || p.eff.companions[0] != "konn_back" {
		t.Fatalf("eff.companions=%v want [konn_back]", p.eff.companions)
	}
}

func TestGuardAndWatchdogTLSServerNamePrecedenceAndReload(t *testing.T) {
	t.Setenv(envnames.EnvApiproberTLSServerName, "")
	_ = os.Unsetenv(envnames.EnvApiproberTLSServerName)
	dir := t.TempDir()
	guardPath := filepath.Join(dir, "guard.conf")
	wdPath := filepath.Join(dir, "node-watchdog.conf")

	testutil.WriteFile(t, wdPath, "API_PROBER_TLS_SERVER_NAME=\"k8s-wd.passiontech.dev\"\n")
	t.Setenv(envnames.EnvAPIGuardConf, guardPath)

	wd, err := watchdogconf.Load(wdPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg := ConfigFromEnv(EnvDeps{})
	cfg.Watchdog = wd
	cfg.WatchdogSrc = watchdogconf.NewReloader(wdPath, nil)
	p, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.eff.tlsServerName != "k8s-wd.passiontech.dev" {
		t.Fatalf("watchdog tlsServerName=%q want k8s-wd.passiontech.dev", p.eff.tlsServerName)
	}

	// guard.conf wins over node-watchdog.conf on next refresh.
	testutil.WriteFile(t, guardPath, "API_PROBER_TLS_SERVER_NAME='k8s-guard.passiontech.dev'\n")
	p.refreshGuard()
	if p.eff.tlsServerName != "k8s-guard.passiontech.dev" {
		t.Fatalf("guard.conf tlsServerName=%q want k8s-guard.passiontech.dev", p.eff.tlsServerName)
	}

	// Clearing guard.conf reverts to node-watchdog.conf, and clearing watchdog.conf reverts to empty.
	testutil.WriteFile(t, guardPath, "")
	p.refreshGuard()
	if p.eff.tlsServerName != "k8s-wd.passiontech.dev" {
		t.Fatalf("reverted tlsServerName=%q want k8s-wd.passiontech.dev", p.eff.tlsServerName)
	}
	testutil.WriteFile(t, wdPath, "")
	p.refreshGuard()
	if p.eff.tlsServerName != "" {
		t.Fatalf("cleared tlsServerName=%q want empty", p.eff.tlsServerName)
	}

	// Explicit env wins over both guard.conf and node-watchdog.conf.
	t.Setenv(envnames.EnvApiproberTLSServerName, "k8s-env.passiontech.dev")
	testutil.WriteFile(t, guardPath, "API_PROBER_TLS_SERVER_NAME=k8s-guard.passiontech.dev\n")
	testutil.WriteFile(t, wdPath, "API_PROBER_TLS_SERVER_NAME=k8s-wd.passiontech.dev\n")
	cfgEnv := ConfigFromEnv(EnvDeps{})
	cfgEnv.WatchdogSrc = watchdogconf.NewReloader(wdPath, nil)
	pEnv, err := New(cfgEnv, nil)
	if err != nil {
		t.Fatal(err)
	}
	if pEnv.eff.tlsServerName != "k8s-env.passiontech.dev" {
		t.Fatalf("env tlsServerName=%q want k8s-env.passiontech.dev", pEnv.eff.tlsServerName)
	}
}

// L-17: when guard.conf sets HAPROXY_BACKENDS without HAPROXY_BACKEND and env
// overrides the primary backend, defaultBackendName (api_local_back) must remain
// available as a companion.
func TestEnvPrimaryOverridePreservesDefaultBackendAsCompanion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard.conf")
	testutil.WriteFile(t, path, "HAPROXY_BACKENDS=\"api_local_back custom_back konn_back\"\n")
	t.Setenv(envnames.EnvAPIGuardConf, path)
	t.Setenv(envnames.EnvApiproberBackend, "custom_back")
	cfg := ConfigFromEnv(EnvDeps{})
	cfg.HTTPClient = &http.Client{}
	p, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"api_local_back", "konn_back"}
	if len(p.eff.companions) != len(want) || p.eff.companions[0] != want[0] || p.eff.companions[1] != want[1] {
		t.Fatalf("L-17: eff.companions=%v want %v", p.eff.companions, want)
	}
}

// L-19: gapDisk cache periodically re-verifies on-disk presence so externally
// deleted apibe-gap-* files are recreated even when gap stays steady.
func TestWriteGapFileRecreatesDeletedOnSteadyGapAfterVerifyInterval(t *testing.T) {
	dir := t.TempDir()
	now := time.Unix(1700000000, 0)
	p := &Prober{cfg: Config{Clock: timex.NewCell(func() time.Time { return now })}}
	b := backend{Name: "hub1", Addr: "10.0.0.1:6443"}
	f := filepath.Join(dir, "apibe-gap-10-0-0-1")

	p.writeGapFile(dir, b, 0)
	if _, err := os.Stat(f); err != nil {
		t.Fatalf("initial gap file missing: %v", err)
	}
	if err := os.Remove(f); err != nil {
		t.Fatal(err)
	}

	// Within verify interval, cache hit skips disk stat.
	now = now.Add(time.Minute)
	p.writeGapFile(dir, b, 0)
	if _, err := os.Stat(f); !os.IsNotExist(err) {
		t.Fatalf("expected cache hit within verify interval, stat=%v", err)
	}

	// Past gapDiskVerifyInterval (5m), steady gap re-stats and recreates the deleted file.
	now = now.Add(gapDiskVerifyInterval)
	p.writeGapFile(dir, b, 0)
	if got, err := os.ReadFile(f); err != nil || string(got) != "0\n" {
		t.Fatalf("L-19: deleted apibe-gap-* not recreated on steady gap: got=%q err=%v", got, err)
	}

	// Backward clock step (negative age) must also re-verify instead of suppressing os.Stat.
	if err := os.Remove(f); err != nil {
		t.Fatal(err)
	}
	now = now.Add(-time.Hour)
	p.writeGapFile(dir, b, 0)
	if got, err := os.ReadFile(f); err != nil || string(got) != "0\n" {
		t.Fatalf("L-19: deleted apibe-gap-* not recreated on backward clock step: got=%q err=%v", got, err)
	}
}
