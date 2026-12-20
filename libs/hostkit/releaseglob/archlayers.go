// archlayers.go — parses declarative arch-layers.yml and renders the
// deterministic root .golangci.yml (including O(N^2) depguard matrices).
package releaseglob

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// ArchLayersConfig models the declarative architecture and lint config
// in arch-layers.yml.
type ArchLayersConfig struct {
	Version      string
	ModulePrefix string
	Run          RunConfig
	Linters      LintersConfig
	Issues       IssuesConfig
	Formatters   FormattersConfig
	Depguard     DepguardConfig
}

// RunConfig holds golangci-lint run settings.
type RunConfig struct {
	AllowParallelRunners bool
}

// LintersConfig holds enabled linters, staticcheck checks, and exclusions.
type LintersConfig struct {
	Default           string
	Enable            []string
	StaticcheckChecks []string
	GosecExcludes     []string
	Exclusions        []ExclusionRule
}

// ExclusionRule represents one linters.exclusions.rules entry.
type ExclusionRule struct {
	Linters []string
	Path    string
	Text    string
}

// IssuesConfig holds global issue cap settings.
type IssuesConfig struct {
	MaxIssuesPerLinter int
	MaxSameIssues      int
}

// FormattersConfig holds formatter enablement and gci section order.
type FormattersConfig struct {
	Enable      []string
	GCISections []string
}

// DepguardConfig holds cross-isolation matrices and explicit depguard rules.
type DepguardConfig struct {
	Matrices []CrossMatrix
	Rules    []DepguardRule
}

// CrossMatrix defines an N*(N-1) pairwise cross-isolation depguard group.
type CrossMatrix struct {
	Name          string
	RulePrefix    string
	FilesTemplate string
	PkgTemplate   string
	Desc          string
	Members       []string
}

// DepguardDeny represents one denied package prefix and diagnostic message.
type DepguardDeny struct {
	Pkg  string
	Desc string
}

// DepguardRule defines one explicit depguard rule in arch-layers.yml.
type DepguardRule struct {
	Name          string
	ListMode      string
	Files         []string
	FilesMatrices []string
	Allow         []string
	Deny          []DepguardDeny
	DenyMatrices  []string
}

// LoadArchLayers reads and validates arch-layers.yml from path.
func LoadArchLayers(path string) (ArchLayersConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ArchLayersConfig{}, fmt.Errorf("read %s: %w", path, err)
	}
	return ParseArchLayers(string(raw))
}

// ParseArchLayers parses and validates arch-layers.yml content.
func ParseArchLayers(src string) (ArchLayersConfig, error) {
	root, err := parseYAMLDocument(src)
	if err != nil {
		return ArchLayersConfig{}, fmt.Errorf("parse YAML: %w", err)
	}
	var cfg ArchLayersConfig
	if err := checkAllowedKeys(root, "root",
		"version", "module_prefix", "run", "linters", "issues", "formatters", "depguard"); err != nil {
		return cfg, err
	}
	if cfg.Version, err = reqString(root, "version"); err != nil {
		return cfg, err
	}
	if cfg.ModulePrefix, err = reqString(root, "module_prefix"); err != nil {
		return cfg, err
	}
	if cfg.Run, err = decodeRun(root); err != nil {
		return cfg, err
	}
	if cfg.Linters, err = decodeLinters(root); err != nil {
		return cfg, err
	}
	if cfg.Issues, err = decodeIssues(root); err != nil {
		return cfg, err
	}
	if cfg.Formatters, err = decodeFormatters(root); err != nil {
		return cfg, err
	}
	if cfg.Depguard, err = decodeDepguard(root); err != nil {
		return cfg, err
	}
	if err := validateArchLayers(&cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// RenderGolangciYMLFromFile loads path and renders .golangci.yml bytes.
func RenderGolangciYMLFromFile(path string) ([]byte, error) {
	cfg, err := LoadArchLayers(path)
	if err != nil {
		return nil, err
	}
	return RenderGolangciYML(cfg)
}

type renderedRule struct {
	name     string
	files    []string
	listMode string
	allow    []string
	deny     []DepguardDeny
}

// RenderGolangciYML expands all matrices and renders deterministic .golangci.yml output.
func RenderGolangciYML(cfg ArchLayersConfig) ([]byte, error) {
	if err := validateArchLayers(&cfg); err != nil {
		return nil, err
	}
	rules, err := expandDepguardRules(cfg)
	if err != nil {
		return nil, err
	}

	var b strings.Builder
	b.WriteString("# Code generated from arch-layers.yml; DO NOT EDIT.\n")
	b.WriteString("# Regenerate via: scripts/gen-golangci.sh\n\n")

	fmt.Fprintf(&b, "version: %q\n\n", cfg.Version)

	b.WriteString("run:\n")
	fmt.Fprintf(&b, "  allow-parallel-runners: %t\n\n", cfg.Run.AllowParallelRunners)

	b.WriteString("linters:\n")
	fmt.Fprintf(&b, "  default: %s\n\n", formatYAMLScalar(cfg.Linters.Default))
	b.WriteString("  enable:\n")
	for _, l := range cfg.Linters.Enable {
		fmt.Fprintf(&b, "    - %s\n", formatYAMLScalar(l))
	}

	b.WriteString("\n  settings:\n")
	b.WriteString("    depguard:\n")
	b.WriteString("      rules:\n")
	for _, r := range rules {
		fmt.Fprintf(&b, "        %s:\n", r.name)
		b.WriteString("          files:\n")
		for _, f := range r.files {
			fmt.Fprintf(&b, "            - %q\n", f)
		}
		if r.listMode != "" {
			fmt.Fprintf(&b, "          list-mode: %s\n", formatYAMLScalar(r.listMode))
		}
		if len(r.allow) > 0 {
			b.WriteString("          allow:\n")
			for _, a := range r.allow {
				fmt.Fprintf(&b, "            - %s\n", formatYAMLScalar(a))
			}
		}
		if len(r.deny) > 0 {
			b.WriteString("          deny:\n")
			for _, d := range r.deny {
				fmt.Fprintf(&b, "            - {pkg: %q, desc: %q}\n", d.Pkg, d.Desc)
			}
		}
	}

	b.WriteString("\n    staticcheck:\n")
	b.WriteString("      checks: ")
	writeInlineStringList(&b, cfg.Linters.StaticcheckChecks, true)
	b.WriteByte('\n')

	if len(cfg.Linters.GosecExcludes) > 0 {
		b.WriteString("\n    gosec:\n")
		b.WriteString("      excludes: ")
		writeInlineStringList(&b, cfg.Linters.GosecExcludes, false)
		b.WriteByte('\n')
	}

	b.WriteString("\n  exclusions:\n")
	b.WriteString("    rules:\n")
	for _, ex := range cfg.Linters.Exclusions {
		b.WriteString("      - linters: ")
		writeInlineStringList(&b, ex.Linters, false)
		b.WriteByte('\n')
		fmt.Fprintf(&b, "        path: %s\n", yamlRegexOrScalar(ex.Path))
		if ex.Text != "" {
			fmt.Fprintf(&b, "        text: %q\n", ex.Text)
		}
	}

	b.WriteString("\nissues:\n")
	fmt.Fprintf(&b, "  max-issues-per-linter: %d\n", cfg.Issues.MaxIssuesPerLinter)
	fmt.Fprintf(&b, "  max-same-issues: %d\n", cfg.Issues.MaxSameIssues)

	b.WriteString("\nformatters:\n")
	b.WriteString("  enable:\n")
	for _, f := range cfg.Formatters.Enable {
		fmt.Fprintf(&b, "    - %s\n", formatYAMLScalar(f))
	}
	b.WriteString("\n  settings:\n")
	b.WriteString("    gci:\n")
	b.WriteString("      sections:\n")
	for _, s := range cfg.Formatters.GCISections {
		fmt.Fprintf(&b, "        - %s\n", formatYAMLScalar(s))
	}

	return []byte(b.String()), nil
}

func expandDepguardRules(cfg ArchLayersConfig) ([]renderedRule, error) {
	matrices := make(map[string]CrossMatrix, len(cfg.Depguard.Matrices))
	for _, m := range cfg.Depguard.Matrices {
		matrices[m.Name] = m
	}

	expandMod := func(s string) string {
		return strings.ReplaceAll(s, "{mod}", cfg.ModulePrefix)
	}

	var out []renderedRule
	for _, r := range cfg.Depguard.Rules {
		rr := renderedRule{
			name:     r.Name,
			listMode: r.ListMode,
		}
		for _, mName := range r.FilesMatrices {
			m := matrices[mName]
			for _, member := range m.Members {
				rr.files = append(rr.files, strings.ReplaceAll(m.FilesTemplate, "{member}", member))
			}
		}
		rr.files = append(rr.files, r.Files...)
		for _, a := range r.Allow {
			rr.allow = append(rr.allow, expandMod(a))
		}
		for _, d := range r.Deny {
			rr.deny = append(rr.deny, DepguardDeny{
				Pkg:  expandMod(d.Pkg),
				Desc: d.Desc,
			})
		}
		for _, mName := range r.DenyMatrices {
			m := matrices[mName]
			for _, member := range m.Members {
				pkg := expandMod(strings.ReplaceAll(m.PkgTemplate, "{member}", member))
				rr.deny = append(rr.deny, DepguardDeny{Pkg: pkg, Desc: m.Desc})
			}
		}
		out = append(out, rr)
	}

	for _, m := range cfg.Depguard.Matrices {
		for i, self := range m.Members {
			rr := renderedRule{
				name:  m.RulePrefix + self,
				files: []string{strings.ReplaceAll(m.FilesTemplate, "{member}", self)},
			}
			for j, other := range m.Members {
				if i == j {
					continue
				}
				pkg := expandMod(strings.ReplaceAll(m.PkgTemplate, "{member}", other))
				rr.deny = append(rr.deny, DepguardDeny{Pkg: pkg, Desc: m.Desc})
			}
			out = append(out, rr)
		}
	}
	return out, nil
}

func validateArchLayers(cfg *ArchLayersConfig) error {
	if cfg.Version == "" {
		return errors.New("version must not be empty")
	}
	if cfg.ModulePrefix == "" {
		return errors.New("module_prefix must not be empty")
	}
	if cfg.Linters.Default == "" {
		return errors.New("linters.default must not be empty")
	}
	if len(cfg.Linters.Enable) == 0 {
		return errors.New("linters.enable must not be empty")
	}

	matrices := map[string]CrossMatrix{}
	ruleNames := map[string]bool{}
	for _, m := range cfg.Depguard.Matrices {
		if m.Name == "" {
			return errors.New("depguard matrix missing name")
		}
		if _, dup := matrices[m.Name]; dup {
			return fmt.Errorf("duplicate depguard matrix %q", m.Name)
		}
		if m.RulePrefix == "" {
			return fmt.Errorf("matrix %q missing rule_prefix", m.Name)
		}
		if !strings.Contains(m.FilesTemplate, "{member}") {
			return fmt.Errorf("matrix %q files_template %q must contain {member}", m.Name, m.FilesTemplate)
		}
		if !strings.Contains(m.PkgTemplate, "{member}") {
			return fmt.Errorf("matrix %q pkg_template %q must contain {member}", m.Name, m.PkgTemplate)
		}
		if m.Desc == "" {
			return fmt.Errorf("matrix %q missing desc", m.Name)
		}
		if len(m.Members) < 2 {
			return fmt.Errorf("matrix %q must have at least 2 members, got %d", m.Name, len(m.Members))
		}
		seenMembers := map[string]bool{}
		for _, member := range m.Members {
			if member == "" {
				return fmt.Errorf("matrix %q contains empty member", m.Name)
			}
			if seenMembers[member] {
				return fmt.Errorf("matrix %q has duplicate member %q", m.Name, member)
			}
			seenMembers[member] = true
			rn := m.RulePrefix + member
			if ruleNames[rn] {
				return fmt.Errorf("matrix %q generates duplicate rule name %q", m.Name, rn)
			}
			ruleNames[rn] = true
		}
		matrices[m.Name] = m
	}

	for _, r := range cfg.Depguard.Rules {
		if r.Name == "" {
			return errors.New("depguard rule missing name")
		}
		if ruleNames[r.Name] {
			return fmt.Errorf("duplicate depguard rule %q", r.Name)
		}
		ruleNames[r.Name] = true
		for _, fm := range r.FilesMatrices {
			if _, ok := matrices[fm]; !ok {
				return fmt.Errorf("rule %q references unknown files_matrix %q", r.Name, fm)
			}
		}
		for _, dm := range r.DenyMatrices {
			if _, ok := matrices[dm]; !ok {
				return fmt.Errorf("rule %q references unknown deny_matrix %q", r.Name, dm)
			}
		}
		if len(r.Files) == 0 && len(r.FilesMatrices) == 0 {
			return fmt.Errorf("rule %q must define files or files_matrices", r.Name)
		}
		if len(r.Allow) == 0 && len(r.Deny) == 0 && len(r.DenyMatrices) == 0 {
			return fmt.Errorf("rule %q must define allow, deny, or deny_matrices", r.Name)
		}
		if r.ListMode != "" && r.ListMode != "strict" && r.ListMode != "lax" {
			return fmt.Errorf("rule %q has unsupported list_mode %q", r.Name, r.ListMode)
		}
	}
	return nil
}

func decodeRun(root *yamlNode) (RunConfig, error) {
	m, err := reqMap(root, "run")
	if err != nil {
		return RunConfig{}, err
	}
	if err := checkAllowedKeys(m, "run", "allow_parallel_runners"); err != nil {
		return RunConfig{}, err
	}
	apr, err := reqBool(m, "allow_parallel_runners")
	if err != nil {
		return RunConfig{}, err
	}
	return RunConfig{AllowParallelRunners: apr}, nil
}

func decodeLinters(root *yamlNode) (LintersConfig, error) {
	m, err := reqMap(root, "linters")
	if err != nil {
		return LintersConfig{}, err
	}
	if err := checkAllowedKeys(m, "linters", "default", "enable", "staticcheck_checks", "gosec_excludes", "exclusions"); err != nil {
		return LintersConfig{}, err
	}
	var out LintersConfig
	if out.Default, err = reqString(m, "default"); err != nil {
		return out, err
	}
	if out.Enable, err = reqStringList(m, "enable"); err != nil {
		return out, err
	}
	if out.StaticcheckChecks, err = reqStringList(m, "staticcheck_checks"); err != nil {
		return out, err
	}
	if out.GosecExcludes, err = optStringList(m, "gosec_excludes"); err != nil {
		return out, err
	}
	exSeq, err := reqSeq(m, "exclusions")
	if err != nil {
		return out, err
	}
	for i, item := range exSeq {
		if item.kind != yamlMap {
			return out, fmt.Errorf("linters.exclusions[%d] (line %d): expected map", i, item.line)
		}
		if err := checkAllowedKeys(item, fmt.Sprintf("linters.exclusions[%d]", i), "linters", "path", "text"); err != nil {
			return out, err
		}
		lintersList, err := reqStringList(item, "linters")
		if err != nil {
			return out, err
		}
		pathVal, err := reqString(item, "path")
		if err != nil {
			return out, err
		}
		textVal, err := optString(item, "text")
		if err != nil {
			return out, err
		}
		out.Exclusions = append(out.Exclusions, ExclusionRule{
			Linters: lintersList,
			Path:    pathVal,
			Text:    textVal,
		})
	}
	return out, nil
}

func decodeIssues(root *yamlNode) (IssuesConfig, error) {
	m, err := reqMap(root, "issues")
	if err != nil {
		return IssuesConfig{}, err
	}
	if err := checkAllowedKeys(m, "issues", "max_issues_per_linter", "max_same_issues"); err != nil {
		return IssuesConfig{}, err
	}
	var out IssuesConfig
	if out.MaxIssuesPerLinter, err = reqInt(m, "max_issues_per_linter"); err != nil {
		return out, err
	}
	if out.MaxSameIssues, err = reqInt(m, "max_same_issues"); err != nil {
		return out, err
	}
	return out, nil
}

func decodeFormatters(root *yamlNode) (FormattersConfig, error) {
	m, err := reqMap(root, "formatters")
	if err != nil {
		return FormattersConfig{}, err
	}
	if err := checkAllowedKeys(m, "formatters", "enable", "gci_sections"); err != nil {
		return FormattersConfig{}, err
	}
	var out FormattersConfig
	if out.Enable, err = reqStringList(m, "enable"); err != nil {
		return out, err
	}
	if out.GCISections, err = reqStringList(m, "gci_sections"); err != nil {
		return out, err
	}
	return out, nil
}

func decodeDepguard(root *yamlNode) (DepguardConfig, error) {
	m, err := reqMap(root, "depguard")
	if err != nil {
		return DepguardConfig{}, err
	}
	if err := checkAllowedKeys(m, "depguard", "matrices", "rules"); err != nil {
		return DepguardConfig{}, err
	}
	var out DepguardConfig
	matSeq, err := reqSeq(m, "matrices")
	if err != nil {
		return out, err
	}
	for i, item := range matSeq {
		if item.kind != yamlMap {
			return out, fmt.Errorf("depguard.matrices[%d] (line %d): expected map", i, item.line)
		}
		ctx := fmt.Sprintf("depguard.matrices[%d]", i)
		if err := checkAllowedKeys(item, ctx, "name", "rule_prefix", "files_template", "pkg_template", "desc", "members"); err != nil {
			return out, err
		}
		var cm CrossMatrix
		if cm.Name, err = reqString(item, "name"); err != nil {
			return out, err
		}
		if cm.RulePrefix, err = reqString(item, "rule_prefix"); err != nil {
			return out, err
		}
		if cm.FilesTemplate, err = reqString(item, "files_template"); err != nil {
			return out, err
		}
		if cm.PkgTemplate, err = reqString(item, "pkg_template"); err != nil {
			return out, err
		}
		if cm.Desc, err = reqString(item, "desc"); err != nil {
			return out, err
		}
		if cm.Members, err = reqStringList(item, "members"); err != nil {
			return out, err
		}
		out.Matrices = append(out.Matrices, cm)
	}

	ruleSeq, err := reqSeq(m, "rules")
	if err != nil {
		return out, err
	}
	for i, item := range ruleSeq {
		if item.kind != yamlMap {
			return out, fmt.Errorf("depguard.rules[%d] (line %d): expected map", i, item.line)
		}
		ctx := fmt.Sprintf("depguard.rules[%d]", i)
		if err := checkAllowedKeys(item, ctx,
			"name", "list_mode", "files", "files_matrices", "allow", "deny", "deny_matrices"); err != nil {
			return out, err
		}
		var r DepguardRule
		if r.Name, err = reqString(item, "name"); err != nil {
			return out, err
		}
		if r.ListMode, err = optString(item, "list_mode"); err != nil {
			return out, err
		}
		if r.Files, err = optStringList(item, "files"); err != nil {
			return out, err
		}
		if r.FilesMatrices, err = optStringList(item, "files_matrices"); err != nil {
			return out, err
		}
		if r.Allow, err = optStringList(item, "allow"); err != nil {
			return out, err
		}
		if r.DenyMatrices, err = optStringList(item, "deny_matrices"); err != nil {
			return out, err
		}
		if denyNode, ok := item.lookup("deny"); ok {
			if denyNode.kind != yamlSeq {
				return out, fmt.Errorf("%s.deny (line %d): expected sequence", ctx, denyNode.line)
			}
			for j, dItem := range denyNode.seq {
				if dItem.kind != yamlMap {
					return out, fmt.Errorf("%s.deny[%d] (line %d): expected map", ctx, j, dItem.line)
				}
				if err := checkAllowedKeys(dItem, fmt.Sprintf("%s.deny[%d]", ctx, j), "pkg", "desc"); err != nil {
					return out, err
				}
				pkg, err := reqString(dItem, "pkg")
				if err != nil {
					return out, err
				}
				desc, err := reqString(dItem, "desc")
				if err != nil {
					return out, err
				}
				r.Deny = append(r.Deny, DepguardDeny{Pkg: pkg, Desc: desc})
			}
		}
		out.Rules = append(out.Rules, r)
	}
	return out, nil
}

func checkAllowedKeys(m *yamlNode, ctx string, allowed ...string) error {
	set := make(map[string]bool, len(allowed))
	for _, k := range allowed {
		set[k] = true
	}
	for _, e := range m.entries {
		if !set[e.key] {
			return fmt.Errorf("%s (line %d): unknown key %q", ctx, e.val.line, e.key)
		}
	}
	return nil
}

func reqMap(parent *yamlNode, key string) (*yamlNode, error) {
	n, ok := parent.lookup(key)
	if !ok {
		return nil, fmt.Errorf("missing required section %q", key)
	}
	if n.kind != yamlMap {
		return nil, fmt.Errorf("%q (line %d): expected map", key, n.line)
	}
	return n, nil
}

func reqSeq(parent *yamlNode, key string) ([]*yamlNode, error) {
	n, ok := parent.lookup(key)
	if !ok {
		return nil, fmt.Errorf("missing required list %q", key)
	}
	if n.kind != yamlSeq {
		return nil, fmt.Errorf("%q (line %d): expected list", key, n.line)
	}
	return n.seq, nil
}

func reqString(parent *yamlNode, key string) (string, error) {
	n, ok := parent.lookup(key)
	if !ok {
		return "", fmt.Errorf("missing required field %q", key)
	}
	if n.kind != yamlScalar {
		return "", fmt.Errorf("%q (line %d): expected scalar", key, n.line)
	}
	return n.scalar, nil
}

func optString(parent *yamlNode, key string) (string, error) {
	n, ok := parent.lookup(key)
	if !ok {
		return "", nil
	}
	if n.kind != yamlScalar {
		return "", fmt.Errorf("%q (line %d): expected scalar", key, n.line)
	}
	return n.scalar, nil
}

func reqBool(parent *yamlNode, key string) (bool, error) {
	s, err := reqString(parent, key)
	if err != nil {
		return false, err
	}
	v, err := strconv.ParseBool(s)
	if err != nil {
		return false, fmt.Errorf("%q: invalid bool %q: %w", key, s, err)
	}
	return v, nil
}

func reqInt(parent *yamlNode, key string) (int, error) {
	s, err := reqString(parent, key)
	if err != nil {
		return 0, err
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("%q: invalid int %q: %w", key, s, err)
	}
	return v, nil
}

func reqStringList(parent *yamlNode, key string) ([]string, error) {
	seq, err := reqSeq(parent, key)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(seq))
	for i, item := range seq {
		if item.kind != yamlScalar {
			return nil, fmt.Errorf("%q[%d] (line %d): expected scalar", key, i, item.line)
		}
		out = append(out, item.scalar)
	}
	return out, nil
}

func optStringList(parent *yamlNode, key string) ([]string, error) {
	if _, ok := parent.lookup(key); !ok {
		return nil, nil
	}
	return reqStringList(parent, key)
}

func writeInlineStringList(b *strings.Builder, items []string, alwaysQuote bool) {
	b.WriteByte('[')
	for i, item := range items {
		if i > 0 {
			b.WriteString(", ")
		}
		if alwaysQuote {
			fmt.Fprintf(b, "%q", item)
		} else {
			b.WriteString(formatYAMLScalar(item))
		}
	}
	b.WriteByte(']')
}

func formatYAMLScalar(s string) string {
	if s == "" {
		return `""`
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == '/' || c == '$' {
			continue
		}
		return strconv.Quote(s)
	}
	return s
}

func yamlRegexOrScalar(s string) string {
	if s == "" {
		return `""`
	}
	// Regexes with leading ^ or \ can stay unquoted when free of spaces/quotes,
	// matching existing .golangci.yml style unless quoting is safer.
	if strings.ContainsAny(s, " \t\"'#:[]{}") {
		return strconv.Quote(s)
	}
	return s
}
