package main

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(thisFile))))))
}

func TestRunModes(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("go toolchain not in PATH: %v", err)
	}
	root := repoRoot(t)

	t.Run("invalid mode", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(t.Context(), []string{"-root", root, "-mode", "bogus"}, strings.NewReader(""), &stdout, &stderr)
		if code != 2 {
			t.Fatalf("exit = %d, want 2 (stderr=%s)", code, stderr.String())
		}
	})

	t.Run("docker empty", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(t.Context(), []string{"-root", root, "-mode", "docker"}, strings.NewReader("README.md\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit = %d, stderr=%s", code, stderr.String())
		}
		if got := strings.TrimSpace(stdout.String()); got != `{"app":[]}` {
			t.Fatalf("stdout = %q, want %q", got, `{"app":[]}`)
		}
	})

	t.Run("ko mise.toml", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(t.Context(), []string{"-root", root, "-mode", "ko"}, strings.NewReader("mise.toml\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit = %d, stderr=%s", code, stderr.String())
		}
		want := "node-automation-controller\nwebhook-dispatcher"
		if got := strings.TrimSpace(stdout.String()); got != want {
			t.Fatalf("stdout = %q, want %q", got, want)
		}
	})

	t.Run("govulncheck releaseglob", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(t.Context(), []string{"-root", root, "-mode", "govulncheck"}, strings.NewReader("libs/hostkit/releaseglob/cidetect.go\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit = %d, stderr=%s", code, stderr.String())
		}
		if got := strings.TrimSpace(stdout.String()); got != "libs/hostkit" {
			t.Fatalf("stdout = %q, want %q", got, "libs/hostkit")
		}
	})

	t.Run("json mise.toml", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(t.Context(), []string{"-root", root, "-mode", "json"}, strings.NewReader("mise.toml\n"), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("exit = %d, stderr=%s", code, stderr.String())
		}
		want := `{"ko":["node-automation-controller","webhook-dispatcher"],"docker_matrix":{"app":["fence-agents","holmesgpt-bridge","node-automation-controller","node-host-agent","webhook-dispatcher"]},"govulncheck":["libs/hostkit","libs/jinja","apps/fence-agents","apps/holmesgpt-bridge","apps/node-automation-controller","apps/node-host-agent","apps/webhook-dispatcher"]}`
		if got := strings.TrimSpace(stdout.String()); got != want {
			t.Fatalf("stdout = %q, want %q", got, want)
		}
	})
}
