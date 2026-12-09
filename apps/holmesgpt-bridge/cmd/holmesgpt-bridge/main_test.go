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

	rbDir := t.TempDir()
	rb := filepath.Join(rbDir, "runbook.md")
	if err := os.WriteFile(rb, []byte("## 4. Alerts\n| Alert | Expr | Diag | Rem |\n| --- | --- | --- | --- |\n| `FooAlert` | `up == 0` | check pod | restart |\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOLMES_RUNBOOK_PATH", rb)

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
	rbMulti := filepath.Join(rbDir, "runbook-multi.md")
	rbContent := "## 3. Network\n\n### 3.1 Cilium NetworkPolicy Guard\n\nAvoid world entity bypass.\n\n### 3.2 Unrelated DNS Section\n\nDNS details.\n\n### 3.3 Kubectl Context\n\nRun kubectl -n kube-system get pods and check -oom logs or df -h output.\n"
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

	// HB-5: leading-dash query tokens (e.g. kubectl -n kube-system, -oom) are preserved, not parsed as sfs flags.
	out.Reset()
	errBuf.Reset()
	code, serve = runCLI([]string{"search_runbook", "--runbook=" + rbMulti, "search", "kubectl", "-n", "kube-system", "--max-sections", "2"}, &out, &errBuf)
	if serve || code != 0 {
		t.Fatalf("HB-5 search with -n failed: code=%d serve=%v out=%q err=%q", code, serve, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "Search Results for: kubectl -n kube-system") || !strings.Contains(out.String(), "3.3 Kubectl Context") {
		t.Fatalf("HB-5 expected kubectl -n kube-system query match:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code, serve = runCLI([]string{"search_runbook", "--runbook=" + rbMulti, "search", "df", "-h"}, &out, &errBuf)
	if serve || code != 0 {
		t.Fatalf("search df -h failed: code=%d serve=%v err=%q", code, serve, errBuf.String())
	}
	if !strings.Contains(out.String(), "Search Results for: df -h") || !strings.Contains(out.String(), "3.3 Kubectl Context") {
		t.Fatalf("expected df -h query to preserve -h after positional arg:\n%s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code, serve = runCLI([]string{"search_runbook", "search", "-h"}, &out, &errBuf)
	if serve || code != 0 {
		t.Fatalf("HB-5 search -h failed: code=%d serve=%v err=%q", code, serve, errBuf.String())
	}
}

func TestRunSearchCLIRunbookConfinementHB2(t *testing.T) {
	allowDir := t.TempDir()
	outsideDir := t.TempDir()

	defRB := filepath.Join(allowDir, "runbook.md")
	siblingRB := filepath.Join(allowDir, "extra.md")
	outsideSecret := filepath.Join(outsideDir, "secret.md")
	escapeLink := filepath.Join(allowDir, "escape.md")

	if err := os.WriteFile(defRB, []byte("## 3. Default\n\n### 3.1 Default Item\n\ndefault body\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(siblingRB, []byte("## 3. Sibling\n\n### 3.1 Sibling Item\n\nsibling body\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outsideSecret, []byte("## 3. Secret\n\n### 3.1 Secret Item\n\nleaked token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideSecret, escapeLink); err != nil {
		t.Fatal(err)
	}

	t.Setenv("HOLMES_RUNBOOK_PATH", defRB)

	var out, errBuf bytes.Buffer
	// Default path without --runbook succeeds.
	if code := runSearchCLI([]string{"search", "Default"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "default body") {
		t.Fatalf("default runbook failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	// Sibling file inside allowlisted dir succeeds.
	out.Reset()
	errBuf.Reset()
	if code := runSearchCLI([]string{"--runbook=" + siblingRB, "search", "Sibling"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "sibling body") {
		t.Fatalf("sibling runbook failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	// Outside path and traversal must be rejected.
	for _, bad := range []string{
		outsideSecret,
		filepath.Join(allowDir, "..", filepath.Base(outsideDir), "secret.md"),
		escapeLink,
		allowDir,
	} {
		out.Reset()
		errBuf.Reset()
		if code := runSearchCLI([]string{"--runbook=" + bad, "search", "Secret"}, &out, &errBuf); code == 0 || strings.Contains(out.String(), "leaked token") {
			t.Fatalf("HB-2 confinement allowed %q: code=%d out=%q err=%q", bad, code, out.String(), errBuf.String())
		}
	}

	// ConfigMap-style symlink at HOLMES_RUNBOOK_PATH itself is still allowed when unoverridden.
	cmDir := t.TempDir()
	cmTarget := filepath.Join(outsideDir, "cm-data.md")
	if err := os.WriteFile(cmTarget, []byte("## 4. Alerts\n| Alert | Expr | Diag | Rem |\n| --- | --- | --- | --- |\n| `CmAlert` | `up == 0` | diag | rem |\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmLink := filepath.Join(cmDir, "runbook.md")
	if err := os.Symlink(cmTarget, cmLink); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOLMES_RUNBOOK_PATH", cmLink)
	out.Reset()
	errBuf.Reset()
	if code := runSearchCLI([]string{"alert", "CmAlert"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "rem") {
		t.Fatalf("default symlinked HOLMES_RUNBOOK_PATH failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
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
