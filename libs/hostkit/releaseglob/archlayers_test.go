package releaseglob

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestGolangciYMLMatchesArchLayers(t *testing.T) {
	root := RepoRoot(t)
	archPath := filepath.Join(root, "arch-layers.yml")
	got, err := RenderGolangciYMLFromFile(archPath)
	if err != nil {
		t.Fatalf("RenderGolangciYMLFromFile(%s): %v", archPath, err)
	}
	const wantHeader = "# Code generated from arch-layers.yml; DO NOT EDIT.\n"
	if !strings.HasPrefix(string(got), wantHeader) {
		t.Fatalf("rendered .golangci.yml missing generated header %q", wantHeader)
	}

	golangciPath := filepath.Join(root, ".golangci.yml")
	committed, err := os.ReadFile(golangciPath)
	if err != nil {
		t.Fatalf("read %s: %v", golangciPath, err)
	}
	if !bytes.Equal(committed, got) {
		t.Fatalf(".golangci.yml is out of sync with arch-layers.yml; run scripts/gen-golangci.sh")
	}
}

func TestArchLayersMatricesCoverOnDiskPackages(t *testing.T) {
	root := RepoRoot(t)
	cfg, err := LoadArchLayers(filepath.Join(root, "arch-layers.yml"))
	if err != nil {
		t.Fatalf("LoadArchLayers: %v", err)
	}

	byName := map[string]CrossMatrix{}
	for _, m := range cfg.Depguard.Matrices {
		byName[m.Name] = m
	}

	nha := byName["nha-subsystems"]
	nhaOnDisk := readSubdirs(t, filepath.Join(root, "apps/node-host-agent/internal/subsystem"))
	slices.Sort(nhaOnDisk)
	nhaDeclared := slices.Clone(nha.Members)
	slices.Sort(nhaDeclared)
	if !slices.Equal(nhaOnDisk, nhaDeclared) {
		t.Fatalf("nha-subsystems mismatch:\n  on disk:  %v\n  declared: %v", nhaOnDisk, nhaDeclared)
	}

	nacDomains := byName["nac-domains"]
	for _, d := range nacDomains.Members {
		dir := filepath.Join(root, "apps/node-automation-controller/internal", d)
		if info, err := os.Stat(dir); err != nil || !info.IsDir() {
			t.Fatalf("nac-domains member %q missing directory %s", d, dir)
		}
	}

	nacHealth := byName["nac-health-branches"]
	healthOnDisk := readSubdirs(t, filepath.Join(root, "apps/node-automation-controller/internal/health"))
	var nonAggregators []string
	for _, d := range healthOnDisk {
		if d == "clusterhealthprobes" || d == "probetest" {
			continue
		}
		nonAggregators = append(nonAggregators, d)
	}
	slices.Sort(nonAggregators)
	healthDeclared := slices.Clone(nacHealth.Members)
	slices.Sort(healthDeclared)
	if !slices.Equal(nonAggregators, healthDeclared) {
		t.Fatalf("nac-health-branches mismatch:\n  on disk:  %v\n  declared: %v", nonAggregators, healthDeclared)
	}

	// Verify Wave 2's split subpackages under nodehealth/* and nethealth/*
	// are non-empty and governed by the generated branch isolation rules.
	rules, err := expandDepguardRules(cfg)
	if err != nil {
		t.Fatalf("expandDepguardRules: %v", err)
	}
	ruleFiles := map[string][]string{}
	for _, r := range rules {
		ruleFiles[r.name] = r.files
	}
	for _, branch := range []string{"nodehealth", "nethealth"} {
		subpkgs := readSubdirs(t, filepath.Join(root, "apps/node-automation-controller/internal/health", branch))
		if len(subpkgs) == 0 {
			t.Fatalf("expected Wave 2 subpackages under internal/health/%s", branch)
		}
		wantGlob := "**/node-automation-controller/internal/health/" + branch + "/**"
		gotFiles := ruleFiles["nac-health-branch-no-cross-"+branch]
		if !slices.Contains(gotFiles, wantGlob) {
			t.Fatalf("rule nac-health-branch-no-cross-%s files = %v, want %q", branch, gotFiles, wantGlob)
		}
	}
}

func TestParseAndRenderArchLayers(t *testing.T) {
	sample := `
version: "2"
module_prefix: "example.com/org/repo"
run:
  allow_parallel_runners: true
linters:
  default: standard
  enable:
    - depguard
  staticcheck_checks: ["all", "-QF*"]
  exclusions:
    - linters: [depguard]
      path: '^(apps/[^/]+/)?(cmd|internal)/.*_test\.go$'
    - linters: [staticcheck]
      path: '_test\.go$'
      text: "SA1019"
issues:
  max_issues_per_linter: 0
  max_same_issues: 0
formatters:
  enable:
    - gofmt
  gci_sections:
    - standard
    - default
depguard:
  matrices:
    - name: grp
      rule_prefix: grp-no-cross-
      files_template: "**/internal/{member}/**"
      pkg_template: "{mod}/internal/{member}"
      desc: "isolated"
      members: [alpha, beta, gamma]
  rules:
    - name: leaf
      files: ["**/leaf/**"]
      list_mode: strict
      allow:
        - "$gostd"
        - "{mod}/leaf"
    - name: sink
      files_matrices: [grp]
      deny:
        - {pkg: "os", desc: "no os"}
      deny_matrices: [grp]
    - name: zero_indent_seq
      files:
      - "**/zero/**"
      deny:
        - {pkg: "io", desc: "no io"}
`
	cfg, err := ParseArchLayers(sample)
	if err != nil {
		t.Fatalf("ParseArchLayers: %v", err)
	}
	out1, err := RenderGolangciYML(cfg)
	if err != nil {
		t.Fatalf("RenderGolangciYML(1): %v", err)
	}
	out2, err := RenderGolangciYML(cfg)
	if err != nil {
		t.Fatalf("RenderGolangciYML(2): %v", err)
	}
	if !bytes.Equal(out1, out2) {
		t.Fatal("RenderGolangciYML output is not deterministic")
	}
	text := string(out1)
	for _, want := range []string{
		"# Code generated from arch-layers.yml; DO NOT EDIT.",
		"grp-no-cross-alpha:",
		"grp-no-cross-beta:",
		"grp-no-cross-gamma:",
		`"example.com/org/repo/internal/alpha"`,
		`"example.com/org/repo/internal/beta"`,
		`"example.com/org/repo/internal/gamma"`,
		"example.com/org/repo/leaf",
		`- {pkg: "os", desc: "no os"}`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("rendered output missing %q\n%s", want, text)
		}
	}
}

func TestParseArchLayersValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{
			name: "duplicate key",
			src: `
version: "2"
version: "2"
`,
		},
		{
			name: "unknown top-level key",
			src: `
version: "2"
module_prefix: "m"
extra: true
`,
		},
		{
			name: "unknown deny_matrix",
			src: `
version: "2"
module_prefix: "m"
run:
  allow_parallel_runners: true
linters:
  default: standard
  enable: [depguard]
  staticcheck_checks: [all]
  exclusions: []
issues:
  max_issues_per_linter: 0
  max_same_issues: 0
formatters:
  enable: [gofmt]
  gci_sections: [standard]
depguard:
  matrices: []
  rules:
    - name: r
      files: ["**"]
      deny_matrices: [missing]
`,
		},
		{
			name: "non-scalar exclusion text",
			src: `
version: "2"
module_prefix: "m"
run:
  allow_parallel_runners: true
linters:
  default: standard
  enable: [depguard]
  staticcheck_checks: [all]
  exclusions:
    - linters: [staticcheck]
      path: '_test\.go$'
      text: ["SA1019"]
issues:
  max_issues_per_linter: 0
  max_same_issues: 0
formatters:
  enable: [gofmt]
  gci_sections: [standard]
depguard:
  matrices: []
  rules: []
`,
		},
		{
			name: "lone double quote scalar",
			src: `
version: "
`,
		},
		{
			name: "lone single quote scalar",
			src: `
version: '
`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseArchLayers(tc.src); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestParseYAMLInlineMaxDepth(t *testing.T) {
	deep := strings.Repeat("[", maxYAMLInlineDepth+2) + "1" + strings.Repeat("]", maxYAMLInlineDepth+2)
	if _, err := parseYAMLInlineValue(deep, 1); err == nil || !strings.Contains(err.Error(), "max depth") {
		t.Fatalf("expected max depth error, got %v", err)
	}
	okDepth := strings.Repeat("[", 4) + "1" + strings.Repeat("]", 4)
	if _, err := parseYAMLInlineValue(okDepth, 1); err != nil {
		t.Fatalf("expected shallow inline list to succeed, got %v", err)
	}
}

func readSubdirs(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", dir, err)
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		}
	}
	return dirs
}
