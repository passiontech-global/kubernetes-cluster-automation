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

func TestLookupAlertNamesInvalidatesOnAtomicSwapSameSizeAndMTime(t *testing.T) {
	ClearCache()
	dir := t.TempDir()
	p := filepath.Join(dir, "runbook.md")
	initial := `# Runbook

## 4.1 Alerts

| Alert | Expr | Diag | Rem |
| --- | --- | --- | --- |
| ` + "`AlphaAlert`" + ` | up == 0 | diag A | remedy alpha1 |
`
	updated := strings.ReplaceAll(initial, "remedy alpha1", "remedy bravo2")
	if len(initial) != len(updated) {
		t.Fatalf("test setup error: len mismatch %d vs %d", len(initial), len(updated))
	}
	if err := os.WriteFile(p, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	fixedTime := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	if err := os.Chtimes(p, fixedTime, fixedTime); err != nil {
		t.Fatal(err)
	}

	out1, err := LookupAlertNames(p, []string{"AlphaAlert"})
	if err != nil {
		t.Fatalf("initial LookupAlertNames: %v", err)
	}
	if !strings.Contains(out1, "remedy alpha1") {
		t.Fatalf("expected remedy alpha1, got:\n%s", out1)
	}

	// Atomically replace with a new inode having identical byte size and mtime.
	tmp := filepath.Join(dir, "runbook.md.tmp")
	if err := os.WriteFile(tmp, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(tmp, fixedTime, fixedTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, p); err != nil {
		t.Fatal(err)
	}

	out2, err := LookupAlertNames(p, []string{"AlphaAlert"})
	if err != nil {
		t.Fatalf("LookupAlertNames after atomic swap: %v", err)
	}
	if !strings.Contains(out2, "remedy bravo2") {
		t.Fatalf("expected cache invalidation on inode change with same size/mtime, got:\n%s", out2)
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

func TestParseAlertTablesFallbackRequiresAlertHeader(t *testing.T) {
	md := `# Runbook

## Alerting Architecture

| Component | Endpoint | Timeout | Owner |
| --- | --- | --- | --- |
| Alertmanager | http://am:9093 | 10s | platform |

## Alert Reference

| Component | Endpoint | Timeout | Owner |
| --- | --- | --- | --- |
| IgnoreMe | http://ignored | 5s | ops |

| Alert | Expr | Diag | Rem |
| --- | --- | --- | --- |
| ` + "`ValidFallbackAlert`" + ` | err > 0 | check logs | restart pod |

| Name | Meaning | Action | Owner |
| --- | --- | --- | --- |
| AlsoIgnored | desc | noop | ops |

## Cluster Events

| Event Reason | Condition | Diag | Rem |
| --- | --- | --- | --- |
| ` + "`BackOff`" + ` | pod crashloop | describe pod | fix config |
`
	rows := ParseAlertTables(strings.Split(md, "\n"))
	if len(rows) != 2 {
		t.Fatalf("expected 2 valid fallback rows, got %d: %+v", len(rows), rows)
	}
	if !strings.Contains(rows[0].Alert, "ValidFallbackAlert") {
		t.Fatalf("expected row[0] ValidFallbackAlert, got %+v", rows[0])
	}
	if !strings.Contains(rows[1].Alert, "BackOff") {
		t.Fatalf("expected row[1] BackOff, got %+v", rows[1])
	}
}
