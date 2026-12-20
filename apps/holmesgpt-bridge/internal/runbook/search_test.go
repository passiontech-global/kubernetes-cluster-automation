package runbook

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const sampleRunbook = `# Operations Runbook

## 3. Architecture Guards

### 3.1 Cilium NetworkPolicy Guard

Never use ipBlock 0.0.0.0/0 with except on Cilium because it translates to world entity and breaks DNS.

### 3.2 Heading Inside Code Block

` + "```markdown\n## Fake Heading Inside Code\n### Fake Subheading\n```" + `

## 4. Alert Reference

### 4.1 Node & Network Alerts

| Alert | Expr / Condition | Quick Diagnosis | Remediation |
| --- | --- | --- | --- |
| ` + "`CiliumL2AnnouncementErrors`" + ` | ` + "`increase(cilium_operator_lbipam_err[5m]) > 0`" + ` | Check CiliumL2AnnouncementPolicy nodeSelector | Exclude control-plane from L2 policy |
| ` + "`NodeKernelKeysNearExhaustion` / `NodeKeysQuota`" + ` | ` + "`node_keys > 0.8 * limit`" + ` | Check /proc/keys per UID | Restart leaking pod or raise kernel.keys.maxkeys |
`

func writeSampleRunbook(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "runbook.md")
	if err := os.WriteFile(p, []byte(sampleRunbook), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParseSectionsIgnoresCodeFences(t *testing.T) {
	secs := ParseSections(strings.Split(sampleRunbook, "\n"))
	for _, s := range secs {
		if strings.Contains(s.Title, "Fake") {
			t.Fatalf("code fence heading should not be parsed: %+v", s)
		}
	}
}

func TestParseAlertTablesIgnoresCodeFences(t *testing.T) {
	md := `## 4. Alert Reference

### 4.1 Before Fence

| Alert | Expr | Diag | Rem |
| --- | --- | --- | --- |
| ` + "`PreFenceAlert`" + ` | ` + "`up == 0`" + ` | check | fix |

` + "```markdown\n## Fake Top Heading Exiting Section 4\n| FakeFenceAlert | expr | diag | rem |\n```" + `

### 4.2 After Fence

| Alert | Expr | Diag | Rem |
| --- | --- | --- | --- |
| ` + "`PostFenceAlert`" + ` | ` + "`err > 0`" + ` | inspect | restart |
`
	rows := ParseAlertTables(strings.Split(md, "\n"))
	if len(rows) != 2 {
		t.Fatalf("expected 2 real table rows (ignoring fence), got %d: %+v", len(rows), rows)
	}
	for _, r := range rows {
		if strings.Contains(r.Alert, "FakeFenceAlert") {
			t.Fatalf("code fence table row must be ignored: %+v", r)
		}
	}
	if !strings.Contains(rows[1].Alert, "PostFenceAlert") {
		t.Fatalf("expected PostFenceAlert after code fence, got %+v", rows[1])
	}
}

func TestLookupAlertExactAndSlashAlias(t *testing.T) {
	p := writeSampleRunbook(t)

	out, err := LookupAlert(p, "CiliumL2AnnouncementErrors")
	if err != nil {
		t.Fatalf("LookupAlert: %v", err)
	}
	if !strings.Contains(out, "Exclude control-plane from L2 policy") {
		t.Fatalf("expected remediation in output:\n%s", out)
	}
	if len(out) > AlertOutputMaxChars {
		t.Fatalf("output exceeded cap %d: %d", AlertOutputMaxChars, len(out))
	}

	aliasOut, err := LookupAlert(p, "NodeKeysQuota")
	if err != nil {
		t.Fatalf("LookupAlert alias: %v", err)
	}
	if !strings.Contains(aliasOut, "kernel.keys.maxkeys") {
		t.Fatalf("expected slash-alias match in output:\n%s", aliasOut)
	}
}

func TestSearchRunbookBounded(t *testing.T) {
	p := writeSampleRunbook(t)

	out, err := SearchRunbook(p, "Cilium NetworkPolicy", 2)
	if err != nil {
		t.Fatalf("SearchRunbook: %v", err)
	}
	if !strings.Contains(out, "3.1 Cilium NetworkPolicy Guard") {
		t.Fatalf("expected section 3.1 match:\n%s", out)
	}
	if len(out) > SearchOutputMaxChars {
		t.Fatalf("output exceeded cap %d: %d", SearchOutputMaxChars, len(out))
	}

	none, err := SearchRunbook(p, "nonexistent_token_xyz_123", 3)
	if err != nil {
		t.Fatalf("SearchRunbook empty: %v", err)
	}
	if !strings.Contains(none, "No runbook sections matched") {
		t.Fatalf("unexpected non-match message: %q", none)
	}
}

func TestSearchRunbookOutputCappedAtMaxChars(t *testing.T) {
	big := "## 3. Architecture\n\n### 3.1 Large Section\n\n" + strings.Repeat("cilium dns proxy guard details\n", 600)
	p := filepath.Join(t.TempDir(), "big.md")
	if err := os.WriteFile(p, []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := SearchRunbook(p, "cilium", 5)
	if err != nil {
		t.Fatalf("SearchRunbook: %v", err)
	}
	if len(out) > SearchOutputMaxChars {
		t.Fatalf("len(out)=%d exceeds %d", len(out), SearchOutputMaxChars)
	}
}

func TestRegressionHB5AndHB6(t *testing.T) {
	// HB-5: splitMDRow must only unescape \|, preserving PromQL regexes (\d, \s, \.) and trailing \|.
	cells := splitMDRow(`| ` + "`Http5xx`" + ` | ` + "`http_requests_total{code=~\"5\\d\\d\",path=~\"/api/v1\\.0\\|v2\\|3\"}`" + ` | check logs | run ` + "`awk -F'\\t'`" + ` \|`)
	if len(cells) != 4 {
		t.Fatalf("HB-5 cells len = %d, want 4: %#v", len(cells), cells)
	}
	if !strings.Contains(cells[1], `5\d\d`) || !strings.Contains(cells[1], `\.0`) || !strings.Contains(cells[1], `v2|3`) {
		t.Fatalf("HB-5 PromQL regex mangled: %q", cells[1])
	}
	if !strings.Contains(cells[3], `\t`) || !strings.HasSuffix(cells[3], "|") {
		t.Fatalf("HB-5 remediation escape or trailing pipe mangled: %q", cells[3])
	}

	// HB-6: LookupAlert excludes nested Section 4.* subsections from Related Sections and scores hyphenated names 100.
	md := `# Operations Runbook

## 3. Architecture Guards

### 3.1 Watchdog Guard

Details on node-watchdog-tripped architecture.

## 4. Alert Reference

### Flux Events

| Alert | Expr / Condition | Quick Diagnosis | Remediation |
| --- | --- | --- | --- |
| node-watchdog-tripped | ` + "`up == 0`" + ` | check systemd | restart unit |
| node-watchdog-tripped-extra | ` + "`up == 0`" + ` | check logs | inspect |
`
	p := filepath.Join(t.TempDir(), "rb.md")
	if err := os.WriteFile(p, []byte(md), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := LookupAlert(p, "node-watchdog-tripped")
	if err != nil {
		t.Fatalf("LookupAlert: %v", err)
	}
	if strings.Contains(out, "### Flux Events") {
		t.Fatalf("HB-6 Section 4 subsection leaked into Related Architecture sections:\n%s", out)
	}
	idxExact := strings.Index(out, "| Alert: node-watchdog-tripped\n")
	idxExtra := strings.Index(out, "| Alert: node-watchdog-tripped-extra\n")
	if idxExact < 0 || idxExtra < 0 || idxExact > idxExtra {
		t.Fatalf("HB-6 hyphenated exact alert did not outrank prefix match:\n%s", out)
	}

	// BUG-HB-4: even backslash runs before '|' escape the backslash, not the column delimiter.
	cellsEven := splitMDRow(`| AlertName | expr\\| diag | rem |`)
	if len(cellsEven) != 4 || cellsEven[1] != `expr\\` || cellsEven[2] != "diag" || cellsEven[3] != "rem" {
		t.Fatalf("even backslash run before | mangled columns: %#v", cellsEven)
	}
	cellsOdd := splitMDRow(`| AlertName | expr\\\|pipe | diag | rem |`)
	if len(cellsOdd) != 4 || cellsOdd[1] != `expr\\|pipe` || cellsOdd[2] != "diag" || cellsOdd[3] != "rem" {
		t.Fatalf("odd backslash run before | mangled escaped pipe: %#v", cellsOdd)
	}
}

func TestHB2NonRegularAndBoundedRead(t *testing.T) {
	dir := t.TempDir()

	// Reject directories and FIFOs immediately without hanging.
	if _, err := LookupAlert(dir, "FooAlert"); err == nil {
		t.Fatal("expected directory to be rejected by LookupAlert")
	}
	fifoPath := filepath.Join(dir, "runbook.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	if _, err := LookupAlert(fifoPath, "FooAlert"); err == nil {
		t.Fatal("expected FIFO to be rejected by LookupAlert")
	}
	if _, err := SearchRunbook(fifoPath, "cilium", 3); err == nil {
		t.Fatal("expected FIFO to be rejected by SearchRunbook")
	}

	// Cap reads via httpx.ReadAllBounded(..., 4<<20): oversized files return ErrBodyTooLarge explicitly
	// instead of silently truncating tail sections.
	largePath := filepath.Join(dir, "large.md")
	head := "## 3. Architecture\n\n### 3.1 Head Section\n\nheadmarker\n"
	tail := "\n### 3.2 Tail Section\n\ntailmarkerbeyondlimit\n"
	pad := strings.Repeat("x", MaxRunbookBytes-len(head)+128)
	if err := os.WriteFile(largePath, []byte(head+pad+tail), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := SearchRunbook(largePath, "headmarker", 3); !errors.Is(err, httpx.ErrBodyTooLarge) {
		t.Fatalf("expected ErrBodyTooLarge for oversized runbook, got err=%v", err)
	}
	if _, err := LookupAlert(largePath, "FooAlert"); !errors.Is(err, httpx.ErrBodyTooLarge) {
		t.Fatalf("expected ErrBodyTooLarge from LookupAlert for oversized runbook, got err=%v", err)
	}
}
