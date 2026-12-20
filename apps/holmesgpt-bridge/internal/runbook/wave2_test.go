package runbook

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

func TestReadRunbookBoundedRejectsOversizedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "huge.md")
	data := bytes.Repeat([]byte("a"), MaxRunbookBytes+1)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write oversized runbook: %v", err)
	}
	_, err := readRunbookBounded(path)
	if !errors.Is(err, httpx.ErrBodyTooLarge) {
		t.Fatalf("expected ErrBodyTooLarge, got %v", err)
	}

	exactPath := filepath.Join(dir, "exact.md")
	if err := os.WriteFile(exactPath, data[:MaxRunbookBytes], 0o600); err != nil {
		t.Fatalf("write exact-cap runbook: %v", err)
	}
	got, err := readRunbookBounded(exactPath)
	if err != nil {
		t.Fatalf("expected exact-cap file to succeed, got %v", err)
	}
	if len(got) != MaxRunbookBytes {
		t.Fatalf("len=%d want %d", len(got), MaxRunbookBytes)
	}
}

func TestParseSectionsTracksFenceLengthAndTilde(t *testing.T) {
	lines := strings.Split(strings.TrimSpace(`
## 1. Real Heading
intro
`+"````markdown"+`
`+"```"+`
## Not A Heading Inside 4-Backtick Fence
`+"```"+`
`+"````"+`
## 2. After Backtick Fence
~~~yaml
## Not A Heading Inside Tilde Fence
~~~
## 3. After Tilde Fence
body
`), "\n")

	secs := ParseSections(lines)
	if len(secs) != 3 {
		t.Fatalf("expected 3 sections, got %d: %+v", len(secs), secs)
	}
	wantTitles := []string{"1. Real Heading", "2. After Backtick Fence", "3. After Tilde Fence"}
	for i, w := range wantTitles {
		if secs[i].Title != w {
			t.Fatalf("section[%d].Title = %q, want %q", i, secs[i].Title, w)
		}
	}
}

func TestParseAlertTablesTracksFenceLengthAndTilde(t *testing.T) {
	lines := strings.Split(strings.TrimSpace(`
## 4.1 Alerts
~~~markdown
| FakeAlert | expr | diag | rem |
~~~
`+"````"+`
| FakeAlert2 | expr | diag | rem |
`+"```"+`
| FakeAlert3 | expr | diag | rem |
`+"````"+`
| RealAlert | up == 0 | down | restart |
`), "\n")

	rows := ParseAlertTables(lines)
	if len(rows) != 1 || rows[0].Alert != "RealAlert" {
		t.Fatalf("expected only RealAlert, got %+v", rows)
	}
}
