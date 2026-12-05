package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunCLIVersionAndSearchRunbook(t *testing.T) {
	var out, errBuf bytes.Buffer
	code, serve := runCLI([]string{"holmesgpt-bridge", "--version"}, &out, &errBuf)
	if serve || code != 0 || strings.TrimSpace(out.String()) != version {
		t.Fatalf("unexpected --version result: code=%d serve=%v out=%q err=%q", code, serve, out.String(), errBuf.String())
	}

	rb := filepath.Join(t.TempDir(), "runbook.md")
	if err := os.WriteFile(rb, []byte("## 4. Alerts\n| Alert | Expr | Diag | Rem |\n| --- | --- | --- | --- |\n| `FooAlert` | `up == 0` | check pod | restart |\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errBuf.Reset()
	code, serve = runCLI([]string{"search_runbook", "--runbook=" + rb, "alert", "FooAlert"}, &out, &errBuf)
	if serve || code != 0 || !strings.Contains(out.String(), "restart") {
		t.Fatalf("unexpected search_runbook argv[0] result: code=%d serve=%v out=%q err=%q", code, serve, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code, serve = runCLI([]string{"holmesgpt-bridge", "search-runbook", "--runbook=" + rb, "search", "FooAlert", "--max-sections=2"}, &out, &errBuf)
	if serve || code != 0 || !strings.Contains(out.String(), "FooAlert") {
		t.Fatalf("unexpected search-runbook subcommand result: code=%d serve=%v out=%q err=%q", code, serve, out.String(), errBuf.String())
	}

	// BUG-25: multi-word positional query tokens + single-dash -max-sections flag.
	rbMulti := filepath.Join(t.TempDir(), "runbook-multi.md")
	rbContent := "## 3. Network\n\n### 3.1 Cilium NetworkPolicy Guard\n\nAvoid world entity bypass.\n\n### 3.2 Unrelated DNS Section\n\nDNS details.\n"
	if err := os.WriteFile(rbMulti, []byte(rbContent), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code, serve = runCLI([]string{"search_runbook", "--runbook=" + rbMulti, "search", "cilium", "network", "policy", "-max-sections", "1"}, &out, &errBuf)
	if serve || code != 0 {
		t.Fatalf("multi-word search with -max-sections failed: code=%d serve=%v out=%q err=%q", code, serve, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "Search Results for: cilium network policy (top 1)") || !strings.Contains(out.String(), "3.1 Cilium NetworkPolicy Guard") {
		t.Fatalf("expected full multi-word query & single-dash max-sections=1 in output:\n%s", out.String())
	}
}

func TestInstallBinary(t *testing.T) {
	dir := t.TempDir()
	var out, errBuf bytes.Buffer
	code, serve := runCLI([]string{"holmesgpt-bridge", "install", "--dir=" + dir}, &out, &errBuf)
	if serve || code != 0 {
		t.Fatalf("install failed: code=%d serve=%v err=%q", code, serve, errBuf.String())
	}

	primaryPath := filepath.Join(dir, "holmesgpt-bridge")
	primaryLstat, err := os.Lstat(primaryPath)
	if err != nil {
		t.Fatalf("missing primary binary: %v", err)
	}
	if !primaryLstat.Mode().IsRegular() {
		t.Fatalf("expected primary binary to be regular file, got mode %v", primaryLstat.Mode())
	}
	if primaryLstat.Mode()&0o111 == 0 {
		t.Fatalf("primary binary not executable: %v", primaryLstat.Mode())
	}

	for _, alias := range []string{"search_runbook", "search-runbook"} {
		linkPath := filepath.Join(dir, alias)
		linfo, err := os.Lstat(linkPath)
		if err != nil {
			t.Fatalf("missing alias %s: %v", alias, err)
		}
		if linfo.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("expected %s to be a symlink, got mode %v", alias, linfo.Mode())
		}
		target, err := os.Readlink(linkPath)
		if err != nil {
			t.Fatalf("readlink %s: %v", alias, err)
		}
		if target != "holmesgpt-bridge" {
			t.Fatalf("expected relative symlink target holmesgpt-bridge for %s, got %q", alias, target)
		}
		resolved, err := os.Stat(linkPath)
		if err != nil {
			t.Fatalf("stat resolved alias %s: %v", alias, err)
		}
		if resolved.Mode()&0o111 == 0 {
			t.Fatalf("resolved %s not executable: %v", alias, resolved.Mode())
		}
	}
}
