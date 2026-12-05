package runbook

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
