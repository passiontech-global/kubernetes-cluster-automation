// Package releaseglob guards the monorepo's CI/release path contracts
// and provides the dynamic CI dependency resolver (`cidetect`) plus the
// declarative `arch-layers.yml` -> `.golangci.yml` generator.
//
// Each app's release-<app>.yml `paths:` globs (and `with.lib_paths`)
// must match what that app's `./cmd/...` actually imports under
// `GOWORK=off go list -deps ./cmd/...`.
//
// Test/tooling package (never imported by any app's `./cmd/...`);
// stdlib-only like the rest of libs/hostkit (depguard:
// hostkit-stdlib-only).
package releaseglob

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const modulePrefix = "github.com/passiontech-global/kubernetes-cluster-automation/"

// moduleFiles are libs/hostkit module files that subpackage globs
// never match but that change the module's dependency graph.
var moduleFiles = []string{"libs/hostkit/go.mod", "libs/hostkit/go.sum"}

// RepoRoot returns the repository root by walking up from this file's
// location (<root>/libs/hostkit/releaseglob/releaseglob.go).
func RepoRoot(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(thisFile))))
}

// AppLibImports runs `go list -deps ./cmd/...` inside apps/<app> with
// GOWORK=off and returns the libs/ subtrees it imports: "libs/jinja"
// or "libs/hostkit/<pkg>" (subpackages collapse to their pkg root —
// httpx/pprofx is covered by the libs/hostkit/httpx/ glob).
func AppLibImports(ctx context.Context, root, app string) (map[string]bool, error) {
	return appLibImportsWithMode(ctx, root, app, true)
}

func appLibImportsWithMode(ctx context.Context, root, app string, collapseHostkit bool) (map[string]bool, error) {
	cmd := exec.CommandContext(ctx, "go", "list", "-deps", "./cmd/...")
	cmd.Dir = filepath.Join(root, "apps", app)
	// Pin GOOS=linux and CGO_ENABLED=0 to match CI/Docker/release builds
	// regardless of the host OS running tests.
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOOS=linux", "CGO_ENABLED=0")
	out, err := cmd.Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return nil, fmt.Errorf("%s: go list -deps ./cmd/... failed: %w\n%s", app, err, ee.Stderr)
		}
		return nil, fmt.Errorf("%s: go list -deps ./cmd/... failed: %w", app, err)
	}
	imports := map[string]bool{}
	for line := range strings.FieldsSeq(string(out)) {
		rel, found := strings.CutPrefix(line, modulePrefix)
		if !found {
			continue
		}
		switch {
		case rel == "libs/jinja" || strings.HasPrefix(rel, "libs/jinja/"):
			imports["libs/jinja"] = true
		case strings.HasPrefix(rel, "libs/hostkit/"):
			rest := strings.TrimPrefix(rel, "libs/hostkit/")
			if collapseHostkit {
				pkg, _, _ := strings.Cut(rest, "/")
				if pkg == "" {
					return nil, fmt.Errorf("unexpected hostkit module import path %q", line)
				}
				imports["libs/hostkit/"+pkg] = true
			} else {
				if rest == "" {
					return nil, fmt.Errorf("unexpected hostkit module import path %q", line)
				}
				imports["libs/hostkit/"+rest] = true
			}
		}
	}
	return imports, nil
}

func appLibImports(t *testing.T, root, app string) map[string]bool {
	t.Helper()
	imports, err := AppLibImports(t.Context(), root, app)
	if err != nil {
		t.Fatal(err)
	}
	return imports
}

func appLibExactImports(t *testing.T, root, app string) map[string]bool {
	t.Helper()
	imports, err := appLibImportsWithMode(t.Context(), root, app, false)
	if err != nil {
		t.Fatal(err)
	}
	return imports
}

// CheckReleaseWorkflowGlobs asserts that .github/workflows/release-<app>.yml's
// libs/ `paths:` globs and `with.lib_paths` equal the hostkit/jinja
// subpackage roots imported by apps/<app>/./cmd/... (non-test deps),
// plus libs/hostkit's module files.
func CheckReleaseWorkflowGlobs(t *testing.T, app string) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("go toolchain not in PATH: %v", err)
	}
	root := RepoRoot(t)
	workflowGlob := "release-" + app + ".yml"
	workflowRel := ".github/workflows/" + workflowGlob

	raw, err := os.ReadFile(filepath.Join(root, workflowRel))
	if err != nil {
		t.Fatalf("read %s: %v", workflowRel, err)
	}
	declared, declaredLibPaths, err := parseReleaseWorkflowLibs(string(raw))
	if err != nil {
		t.Fatalf("parse %s: %v", workflowRel, err)
	}
	if len(declared) == 0 {
		t.Fatalf("no libs/ path entries found in %s — parser out of date?", workflowRel)
	}

	imported := appLibImports(t, root, app)
	if len(imported) == 0 {
		t.Fatal("go list reported no hostkit/jinja imports — modulePrefix out of date?")
	}

	expected := map[string]bool{}
	for k := range imported {
		expected[k] = true
	}
	for _, f := range moduleFiles {
		expected[f] = true
	}

	missing, stale := diffSets(expected, declared)
	if len(missing) > 0 || len(stale) > 0 {
		t.Fatalf("%s libs/ paths out of sync with go list -deps ./cmd/...\n  missing globs: %v\n  stale globs:   %v\n  imported roots: %v",
			workflowGlob, missing, stale, sortedKeys(imported))
	}

	// with.lib_paths feeds git-cliff --include-path — the same roots
	// must be declared there or release notes silently drop commits
	// that touched shared-library code the app actually consumes.
	lpMissing, lpStale := diffSets(expected, declaredLibPaths)
	if len(lpMissing) > 0 || len(lpStale) > 0 {
		t.Fatalf("%s with.lib_paths out of sync with go list -deps ./cmd/...\n  missing: %v\n  stale:   %v",
			workflowGlob, lpMissing, lpStale)
	}
}

// parseReleaseWorkflowLibs structurally extracts libs/ globs from
// on.push.paths and jobs.release.with.lib_paths using parseYAMLDocument,
// ignoring YAML comments and accepting any valid YAML scalar quoting.
func parseReleaseWorkflowLibs(src string) (pathsGlobs, libPathsGlobs map[string]bool, err error) {
	doc, err := parseYAMLDocument(src)
	if err != nil {
		return nil, nil, err
	}
	onNode, ok := doc.lookup("on")
	if !ok {
		return nil, nil, errors.New("missing top-level 'on' key")
	}
	pushNode, ok := onNode.lookup("push")
	if !ok {
		return nil, nil, errors.New("missing 'on.push' key")
	}
	pathsNode, ok := pushNode.lookup("paths")
	if !ok || pathsNode.kind != yamlSeq {
		return nil, nil, errors.New("missing or non-sequence 'on.push.paths' key")
	}
	pathsGlobs = map[string]bool{}
	for i, item := range pathsNode.seq {
		if item.kind != yamlScalar {
			return nil, nil, fmt.Errorf("on.push.paths[%d] (line %d): expected scalar", i, item.line)
		}
		if strings.HasPrefix(item.scalar, "!libs/") {
			return nil, nil, fmt.Errorf("on.push.paths[%d] (line %d): unexpected negated libs glob %q", i, item.line, item.scalar)
		}
		if strings.HasPrefix(item.scalar, "libs/") {
			norm, nerr := normalizeReleaseLibGlob(item.scalar)
			if nerr != nil {
				return nil, nil, fmt.Errorf("on.push.paths[%d] (line %d): %w", i, item.line, nerr)
			}
			pathsGlobs[norm] = true
		}
	}

	jobsNode, ok := doc.lookup("jobs")
	if !ok {
		return nil, nil, errors.New("missing top-level 'jobs' key")
	}
	relNode, ok := jobsNode.lookup("release")
	if !ok {
		return nil, nil, errors.New("missing 'jobs.release' key")
	}
	withNode, ok := relNode.lookup("with")
	if !ok {
		return nil, nil, errors.New("missing 'jobs.release.with' key")
	}
	lpNode, ok := withNode.lookup("lib_paths")
	if !ok || lpNode.kind != yamlScalar {
		return nil, nil, errors.New("missing or non-scalar 'jobs.release.with.lib_paths' key")
	}
	libPathsGlobs = map[string]bool{}
	for g := range strings.FieldsSeq(lpNode.scalar) {
		norm, nerr := normalizeReleaseLibGlob(g)
		if nerr != nil {
			return nil, nil, fmt.Errorf("jobs.release.with.lib_paths (line %d): %w", lpNode.line, nerr)
		}
		libPathsGlobs[norm] = true
	}
	return pathsGlobs, libPathsGlobs, nil
}

func normalizeReleaseLibGlob(raw string) (string, error) {
	if slices.Contains(moduleFiles, raw) {
		return raw, nil
	}
	if base, ok := strings.CutSuffix(raw, "/**"); ok {
		if slices.Contains(moduleFiles, base) {
			return "", fmt.Errorf("module file %q must not carry /** suffix", raw)
		}
		return base, nil
	}
	return "", fmt.Errorf("lib directory glob %q must end with /**", raw)
}

// CheckDockerfileHostkitCopies asserts that apps/<app>/Dockerfile copies
// libs/hostkit/go.* (not explicit go.sum which breaks if the empty file is
// tidied away) plus explicit per-subpackage COPY lines matching exactly the
// libs/hostkit/<pkg> roots imported by apps/<app>/./cmd/... (never copying
// all of libs/hostkit/ wholesale).
func CheckDockerfileHostkitCopies(t *testing.T, app string) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("go toolchain not in PATH: %v", err)
	}
	root := RepoRoot(t)
	dfRel := filepath.Join("apps", app, "Dockerfile")
	raw, err := os.ReadFile(filepath.Join(root, dfRel))
	if err != nil {
		t.Fatalf("read %s: %v", dfRel, err)
	}
	imported := appLibExactImports(t, root, app)
	if err := checkDockerfileHostkitCopies(string(raw), imported); err != nil {
		t.Fatalf("%s: %v", dfRel, err)
	}
}

func joinDockerfileContinuations(content string) []string {
	var logical []string
	var cur strings.Builder
	inCont := false
	for rawLine := range strings.SplitSeq(content, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || trimmed == "" {
			continue
		}
		if inCont {
			cur.WriteByte(' ')
		}
		trimmedRight := strings.TrimRight(line, " \t")
		if strings.HasSuffix(trimmedRight, "\\") {
			cur.WriteString(strings.TrimSuffix(trimmedRight, "\\"))
			inCont = true
			continue
		}
		cur.WriteString(line)
		logical = append(logical, cur.String())
		cur.Reset()
		inCont = false
	}
	if inCont && cur.Len() > 0 {
		logical = append(logical, cur.String())
	}
	return logical
}

func hostkitCopyCovers(decl, imp string) bool {
	return imp == decl || strings.HasPrefix(imp, decl+"/")
}

func diffHostkitCopySets(want, got map[string]bool) (missing, stale []string) {
	for imp := range want {
		covered := false
		for decl := range got {
			if hostkitCopyCovers(decl, imp) {
				covered = true
				break
			}
		}
		if !covered {
			missing = append(missing, imp)
		}
	}
	for decl := range got {
		used := false
		for imp := range want {
			if hostkitCopyCovers(decl, imp) {
				used = true
				break
			}
		}
		if !used {
			stale = append(stale, decl)
		}
	}
	slices.Sort(missing)
	slices.Sort(stale)
	return missing, stale
}

func checkDockerfileHostkitCopies(dockerfileContent string, imported map[string]bool) error {
	expected := map[string]bool{}
	for k := range imported {
		if strings.HasPrefix(k, "libs/hostkit/") {
			expected[k] = true
		}
	}
	if len(expected) == 0 {
		return errors.New("expected at least one libs/hostkit/* import")
	}

	declared := map[string]bool{}
	hasGoGlob := false
	hasExplicitGoModSum := false

	for _, rawLine := range joinDockerfileContinuations(dockerfileContent) {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Parse COPY instruction args (supporting both shell form and JSON-array
		// exec form COPY ["src", "dst"]), skipping leading --flags and ignoring
		// multi-stage COPY --from=... lines.
		rest := strings.TrimSpace(line)
		if len(rest) < 5 || !strings.EqualFold(rest[:4], "COPY") || (rest[4] != ' ' && rest[4] != '\t') {
			continue
		}
		rest = strings.TrimSpace(rest[4:])
		fromStage := false
		for strings.HasPrefix(rest, "--") {
			sp := strings.IndexAny(rest, " \t")
			var flag string
			if sp < 0 {
				flag = rest
				rest = ""
			} else {
				flag = rest[:sp]
				rest = strings.TrimSpace(rest[sp:])
			}
			if strings.HasPrefix(strings.ToLower(flag), "--from=") {
				fromStage = true
				break
			}
		}
		if fromStage || rest == "" {
			continue
		}
		var args []string
		if strings.HasPrefix(rest, "[") && strings.HasSuffix(rest, "]") {
			if err := json.Unmarshal([]byte(rest), &args); err != nil {
				return fmt.Errorf("invalid JSON-array COPY instruction %q: %w", line, err)
			}
		} else {
			args = strings.Fields(rest)
		}
		if len(args) < 2 {
			continue
		}
		srcs := args[:len(args)-1]
		for _, src := range srcs {
			trimmed := src
			for strings.HasPrefix(trimmed, "./") {
				trimmed = strings.TrimPrefix(trimmed, "./")
			}
			if trimmed == "libs/hostkit" || trimmed == "libs/hostkit/" {
				return fmt.Errorf("wholesale COPY %s copies unrelated hostkit packages; copy libs/hostkit/go.* and per-subpackage dirs instead", src)
			}
			if !strings.HasPrefix(trimmed, "libs/hostkit/") {
				continue
			}
			clean := path.Clean(trimmed)
			if clean == "libs/hostkit" || !strings.HasPrefix(clean, "libs/hostkit/") {
				return fmt.Errorf("wholesale COPY %s copies unrelated hostkit packages; copy libs/hostkit/go.* and per-subpackage dirs instead", src)
			}
			rest := strings.TrimPrefix(clean, "libs/hostkit/")
			switch {
			case rest == "go.*":
				hasGoGlob = true
			case rest == "go.mod" || rest == "go.sum":
				hasExplicitGoModSum = true
			default:
				declared[clean] = true
			}
		}
	}

	if !hasGoGlob {
		if hasExplicitGoModSum {
			return errors.New("COPY libs/hostkit/go.mod libs/hostkit/go.sum should use COPY libs/hostkit/go.*")
		}
		return errors.New("missing COPY libs/hostkit/go.* libs/hostkit/ line")
	}
	missing, stale := diffHostkitCopySets(expected, declared)
	if len(missing) > 0 || len(stale) > 0 {
		return fmt.Errorf("hostkit COPY lines out of sync with go list -deps ./cmd/...\n  missing: %v\n  stale:   %v", missing, stale)
	}
	return nil
}

func diffSets(want, got map[string]bool) (missing, stale []string) {
	for k := range want {
		if !got[k] {
			missing = append(missing, k)
		}
	}
	for k := range got {
		if !want[k] {
			stale = append(stale, k)
		}
	}
	slices.Sort(missing)
	slices.Sort(stale)
	return missing, stale
}

func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
