package nebulasign

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/ops/opsx"
)

func caFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, f := range []string{"ca.crt", "ca.key"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("ca"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func varsFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range map[string]string{
		"defaults.yaml":      "interdc_nebula_enabled: true\ninterdc_marker_base: \"172.29.0\"\n",
		"cluster.yaml":       "interdc_ssh_default_user: admin\n",
		"interdc_nodes.yaml": "hub-a:\n  name: hub-a\n  ip: 10.0.0.1\n  marker_octet: 3\n  nebula_key: UHViQQ==\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func fakeCertScript(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	body := `#!/bin/sh
out=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-out-crt" ]; then out="$a"; fi
  prev="$a"
done
[ -n "$out" ] && printf 'CERTDATA\n' > "$out"
exit 0
`
	p := filepath.Join(dir, "nebula-cert")
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestCmdDispatch(t *testing.T) {
	ctx := context.Background()
	if code := Cmd(ctx, []string{"-h"}); code != opsx.ExitOK {
		t.Fatalf("-h exit=%d want %d", code, opsx.ExitOK)
	}
	if code := Cmd(ctx, []string{"--bogus"}); code != opsx.ExitUsage {
		t.Fatalf("bad flag exit=%d want %d", code, opsx.ExitUsage)
	}
	if code := Cmd(ctx, nil); code != opsx.ExitUsage {
		t.Fatalf("missing --ca-dir exit=%d want %d", code, opsx.ExitUsage)
	}
	t.Setenv("PATH", t.TempDir())
	if code := Cmd(ctx, []string{"--ca-dir", caFixture(t),
		"--vars-dir", varsFixture(t)}); code != opsx.ExitRuntime {
		t.Fatalf("no nebula-cert exit=%d want %d", code, opsx.ExitRuntime)
	}
}

func TestCmdSignsRegistryExitsZero(t *testing.T) {
	t.Setenv("PATH", fakeCertScript(t)+string(os.PathListSeparator)+os.Getenv("PATH"))
	varsDir := varsFixture(t)
	code := Cmd(context.Background(), []string{
		"--ca-dir", caFixture(t), "--vars-dir", varsDir,
	})
	if code != opsx.ExitOK {
		t.Fatalf("exit=%d want %d", code, opsx.ExitOK)
	}
	if b, err := os.ReadFile(filepath.Join(varsDir, "nebula-hub-a.crt")); err != nil ||
		string(b) != "CERTDATA\n" {
		t.Fatalf("crt=%q err=%v", b, err)
	}
}
