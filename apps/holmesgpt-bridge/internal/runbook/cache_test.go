package runbook

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLookupAlertNamesCachesAndInvalidates(t *testing.T) {
	ClearCache()
	p := filepath.Join(t.TempDir(), "runbook.md")
	initial := `# Runbook

## 4.1 Alerts

| Alert | Expr | Diag | Rem |
| --- | --- | --- | --- |
| ` + "`AlphaAlert`" + ` | up == 0 | alpha diag | alpha fix |
`
	if err := os.WriteFile(p, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	out, err := LookupAlertNames(p, []string{"MissingFirst", "AlphaAlert"})
	if err != nil {
		t.Fatalf("LookupAlertNames: %v", err)
	}
	if !strings.Contains(out, "alpha fix") {
		t.Fatalf("expected alpha fix, got:\n%s", out)
	}

	runbookCacheMu.RLock()
	cached1 := runbookCache[p]
	runbookCacheMu.RUnlock()
	if cached1 == nil {
		t.Fatal("expected runbook entry to be cached")
	}

	// Second call with unchanged file must reuse the exact cached struct pointer.
	if _, err := LookupAlertNames(p, []string{"AlphaAlert"}); err != nil {
		t.Fatalf("second LookupAlertNames: %v", err)
	}
	runbookCacheMu.RLock()
	cached2 := runbookCache[p]
	runbookCacheMu.RUnlock()
	if cached1 != cached2 {
		t.Fatal("expected cache hit reusing parsed runbook entry")
	}

	// Update file with different content & bumped mtime -> must invalidate and re-parse.
	updated := strings.ReplaceAll(initial, "alpha fix", "updated alpha remediation!")
	if err := os.WriteFile(p, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(p, future, future); err != nil {
		t.Fatal(err)
	}
	out2, err := LookupAlertNames(p, []string{"AlphaAlert"})
	if err != nil {
		t.Fatalf("LookupAlertNames after update: %v", err)
	}
	if !strings.Contains(out2, "updated alpha remediation!") {
		t.Fatalf("expected updated content after cache invalidation, got:\n%s", out2)
	}
}

func TestParseAlertTablesFallbackHeading(t *testing.T) {
	md := `# Runbook

## Alert Reference

| Alert | Expr | Diag | Rem |
| --- | --- | --- | --- |
| ` + "`RenumberedAlert`" + ` | err > 0 | check logs | restart pod |
`
	rows := ParseAlertTables(strings.Split(md, "\n"))
	if len(rows) != 1 || !strings.Contains(rows[0].Alert, "RenumberedAlert") {
		t.Fatalf("expected fallback heading scan to find RenumberedAlert, got %+v", rows)
	}
}
