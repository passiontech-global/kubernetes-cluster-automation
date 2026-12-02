// ciyml.go — guards ci.yml's docker-detect consumers(), mise.toml
// consumers, and inline ko-detect case block against GOWORK=off
// `go list -deps ./cmd/...`.
package releaseglob

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const ciWorkflowRel = ".github/workflows/ci.yml"

var appsUnderTest = []string{
	"node-host-agent",
	"node-automation-controller",
	"webhook-dispatcher",
}

// consumerArm is one `elif (...) then [...]` branch of the jq
// consumers() function: match patterns plus the app list it yields.
type consumerArm struct {
	prefixes []string // startswith("...") literals
	exacts   []string // == "..." literals
	apps     []string // the then-[...] app names, in order
}

var (
	startswithRe = regexp.MustCompile(`startswith\("([^"]+)"\)`)
	exactRe      = regexp.MustCompile(`==\s*"([^"]+)"`)
	thenAppsRe   = regexp.MustCompile(`then\s*\[([^\]]*)\]`)
	quotedRe     = regexp.MustCompile(`"([^"]+)"`)
)

// parseConsumerArms extracts the elif arms of consumers() from ci.yml
// content, in file order (the jq elif chain is first-match-wins).
func parseConsumerArms(text string) ([]consumerArm, string) {
	// Split on `elif ` boundaries inside the consumers() jq block —
	// each chunk carries its condition patterns and `then [apps]`.
	start := strings.Index(text, "def consumers")
	if start < 0 {
		return nil, "consumers() not found"
	}
	block := text[start:]
	// LastIndex: the apps/ `if` arm carries its own `else [] end`
	// before the elif chain's terminal one.
	if end := strings.LastIndex(block, "else [] end"); end >= 0 {
		block = block[:end]
	}
	var arms []consumerArm
	chunks := strings.Split(block, "elif ")
	for i, chunk := range chunks {
		chunk = strings.TrimSpace(chunk)
		// chunks[0] holds `def consumers` + the `if` apps/ arm —
		// apps/ paths are not libs/ consumers.
		if i == 0 || chunk == "" {
			continue
		}
		m := thenAppsRe.FindStringSubmatch(chunk)
		if m == nil {
			continue
		}
		arm := consumerArm{
			prefixes: matchAll(startswithRe, chunk),
			exacts:   matchAll(exactRe, chunk),
		}
		for _, a := range quotedRe.FindAllStringSubmatch(m[1], -1) {
			arm.apps = append(arm.apps, a[1])
		}
		if len(arm.apps) > 0 {
			arms = append(arms, arm)
		}
	}
	if len(arms) == 0 {
		return nil, "no consumers() elif arms parsed"
	}
	return arms, ""
}

func readCIWorkflow(t *testing.T, root string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, ciWorkflowRel))
	if err != nil {
		t.Fatalf("read %s: %v", ciWorkflowRel, err)
	}
	return string(raw)
}

func readConsumerArms(t *testing.T, root string) []consumerArm {
	t.Helper()
	arms, errMsg := parseConsumerArms(readCIWorkflow(t, root))
	if errMsg != "" {
		t.Fatalf("%s in %s", errMsg, ciWorkflowRel)
	}
	return arms
}

func matchAll(re *regexp.Regexp, s string) []string {
	var out []string
	for _, m := range re.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	return out
}

// consumersFor simulates the jq first-match-wins elif chain for one
// changed path.
func consumersFor(arms []consumerArm, path string) []string {
	for _, arm := range arms {
		for _, p := range arm.prefixes {
			if strings.HasPrefix(path, p) {
				return arm.apps
			}
		}
		for _, p := range arm.exacts {
			if path == p {
				return arm.apps
			}
		}
	}
	return nil
}

// CheckDockerDetectMapping asserts consumers() in ci.yml routes every
// libs/ path to exactly the apps whose ./cmd/... imports it.
func CheckDockerDetectMapping(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("go toolchain not in PATH: %v", err)
	}
	root := RepoRoot(t)
	arms := readConsumerArms(t, root)

	// want[libdir] = apps whose cmd deps import it.
	want := map[string]map[string]bool{}
	for _, app := range appsUnderTest {
		for lib := range appLibImports(t, root, app) {
			if want[lib] == nil {
				want[lib] = map[string]bool{}
			}
			want[lib][app] = true
		}
	}
	// libs/hostkit/go.mod|go.sum change the whole module's dep graph:
	// every hostkit importer consumes them.
	var hostkitApps map[string]bool
	for lib, apps := range want {
		if strings.HasPrefix(lib, "libs/hostkit/") {
			if hostkitApps == nil {
				hostkitApps = map[string]bool{}
			}
			for a := range apps {
				hostkitApps[a] = true
			}
		}
	}

	checkProbe := func(probe string, importers map[string]bool) {
		got := map[string]bool{}
		for _, a := range consumersFor(arms, probe) {
			got[a] = true
		}
		if !slices.Equal(sortedKeys(got), sortedKeys(importers)) {
			t.Errorf("consumers(%q) = %v, want importers %v",
				probe, sortedKeys(got), sortedKeys(importers))
		}
	}

	// Forward: every imported libdir's file probe must route to
	// exactly its importers.
	for lib, importers := range want {
		checkProbe(lib+"/probe.go", importers)
	}
	// Module files route to every hostkit importer.
	for _, mf := range moduleFiles {
		checkProbe(mf, hostkitApps)
	}

	// Reverse: every libs/hostkit subdir + libs/jinja on disk must
	// route to its importers (empty set for test-only pkgs like
	// envdoc/releaseglob — the else [] arm covers them).
	for _, dir := range []string{"libs/hostkit", "libs/jinja"} {
		entries, err := os.ReadDir(filepath.Join(root, dir))
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		for _, e := range entries {
			if !e.IsDir() {
				// libs/jinja is a single flat package — its .go
				// files live at the module root, so there is no
				// subdir for this loop to visit. Route each root
				// source file through consumers() explicitly or a
				// jinja-only change escapes the reverse check.
				if dir == "libs/jinja" && strings.HasSuffix(e.Name(), ".go") &&
					!strings.HasSuffix(e.Name(), "_test.go") {
					checkProbe(dir+"/"+e.Name(), want["libs/jinja"])
				}
				continue
			}
			lib := dir + "/" + e.Name()
			importers := want[lib]
			if dir == "libs/jinja" {
				importers = want["libs/jinja"]
			}
			checkProbe(lib+"/probe.go", importers)
		}
	}
}

// CheckMiseTomlConsumers asserts that ci.yml's consumers() maps
// mise.toml to all three apps (a toolchain bump can change any app's
// image).
func CheckMiseTomlConsumers(t *testing.T) {
	t.Helper()
	arms := readConsumerArms(t, RepoRoot(t))
	if got := consumersFor(arms, "mise.toml"); !slices.Equal(got, appsUnderTest) {
		t.Fatalf("consumers(\"mise.toml\") = %v, want %v", got, appsUnderTest)
	}
}

func readDeclaredLibs(t *testing.T, root, rel string) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	out := map[string]bool{}
	for _, m := range pathEntryRe.FindAllStringSubmatch(string(raw), -1) {
		out[strings.TrimSuffix(m[1], "/**")] = true
	}
	if len(out) == 0 {
		t.Fatalf("no libs/ paths parsed from %s", rel)
	}
	return out
}

// CheckAppDockerDetectAgainstWorkflow asserts ci.yml's consumers()
// agrees with release-<app>.yml's declared libs/ paths for one app,
// avoiding redundant repo-wide `go list -deps` invocations in app tests.
func CheckAppDockerDetectAgainstWorkflow(t *testing.T, app string) {
	t.Helper()
	root := RepoRoot(t)
	declared := readDeclaredLibs(t, root, ".github/workflows/release-"+app+".yml")
	arms := readConsumerArms(t, root)

	check := func(probe, key string) {
		t.Helper()
		want := declared[key]
		got := slices.Contains(consumersFor(arms, probe), app)
		if got != want {
			t.Errorf("ci.yml consumers(%q) includes %s = %v, want %v", probe, app, got, want)
		}
	}

	for _, mf := range moduleFiles {
		check(mf, mf)
	}
	for _, dir := range []string{"libs/hostkit", "libs/jinja"} {
		entries, err := os.ReadDir(filepath.Join(root, dir))
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		for _, e := range entries {
			if !e.IsDir() {
				if dir == "libs/jinja" && strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
					check(dir+"/"+e.Name(), "libs/jinja")
				}
				continue
			}
			lib := dir + "/" + e.Name()
			key := lib
			if dir == "libs/jinja" {
				key = "libs/jinja"
			}
			check(lib+"/probe.go", key)
		}
	}
}

type rawCaseArm struct {
	patterns []*regexp.Regexp
	body     string
}

type koDetectArm struct {
	patterns   []*regexp.Regexp
	isContinue bool
	nac        bool
	wd         bool
}

type govulncheckArm struct {
	patterns   []*regexp.Regexp
	isContinue bool
	hk         bool
	jinja      bool
	whd        bool
	nac        bool
	nha        bool
}

func bashCasePatternToRegex(pat string) (*regexp.Regexp, error) {
	if pat == `""` {
		return regexp.Compile(`^$`)
	}
	var b strings.Builder
	b.WriteByte('^')
	for _, r := range pat {
		switch r {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteByte('.')
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteByte('$')
	return regexp.Compile(b.String())
}

func parseCaseBlock(text, anchor string) ([]rawCaseArm, string) {
	idx := strings.Index(text, anchor)
	if idx < 0 {
		return nil, anchor + " not found"
	}
	sub := text[idx:]
	caseIdx := strings.Index(sub, `case "$p" in`)
	if caseIdx < 0 {
		return nil, `case "$p" in not found under ` + anchor
	}
	body := sub[caseIdx+len(`case "$p" in`):]
	esacIdx := strings.Index(body, "esac")
	if esacIdx < 0 {
		return nil, "esac not found under " + anchor
	}

	var arms []rawCaseArm
	for rawArm := range strings.SplitSeq(body[:esacIdx], ";;") {
		trimmed := strings.TrimSpace(rawArm)
		if trimmed == "" {
			continue
		}
		paren := strings.IndexByte(trimmed, ')')
		if paren < 0 {
			return nil, "malformed case arm under " + anchor + ": " + trimmed
		}
		var arm rawCaseArm
		arm.body = strings.TrimSpace(trimmed[paren+1:])
		for p := range strings.SplitSeq(strings.TrimSpace(trimmed[:paren]), "|") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			re, err := bashCasePatternToRegex(p)
			if err != nil {
				return nil, "compile pattern " + p + ": " + err.Error()
			}
			arm.patterns = append(arm.patterns, re)
		}
		if len(arm.patterns) > 0 {
			arms = append(arms, arm)
		}
	}
	if len(arms) == 0 {
		return nil, "no case arms parsed under " + anchor
	}
	return arms, ""
}

func parseKoDetectArms(text string) ([]koDetectArm, string) {
	rawArms, errMsg := parseCaseBlock(text, "id: ko-detect")
	if errMsg != "" {
		return nil, errMsg
	}
	arms := make([]koDetectArm, 0, len(rawArms))
	for _, r := range rawArms {
		arms = append(arms, koDetectArm{
			patterns:   r.patterns,
			isContinue: strings.Contains(r.body, "continue"),
			nac:        strings.Contains(r.body, "nac=true"),
			wd:         strings.Contains(r.body, "wd=true"),
		})
	}
	return arms, ""
}

func parseGovulncheckArms(text string) ([]govulncheckArm, string) {
	rawArms, errMsg := parseCaseBlock(text, "name: Run govulncheck")
	if errMsg != "" {
		return nil, errMsg
	}
	arms := make([]govulncheckArm, 0, len(rawArms))
	for _, r := range rawArms {
		arms = append(arms, govulncheckArm{
			patterns:   r.patterns,
			isContinue: strings.Contains(r.body, "continue"),
			hk:         strings.Contains(r.body, "scan_hk=true"),
			jinja:      strings.Contains(r.body, "scan_jinja=true"),
			whd:        strings.Contains(r.body, "scan_whd=true"),
			nac:        strings.Contains(r.body, "scan_nac=true"),
			nha:        strings.Contains(r.body, "scan_nha=true"),
		})
	}
	return arms, ""
}

func readKoDetectArms(t *testing.T, root string) []koDetectArm {
	t.Helper()
	arms, errMsg := parseKoDetectArms(readCIWorkflow(t, root))
	if errMsg != "" {
		t.Fatalf("%s in %s", errMsg, ciWorkflowRel)
	}
	return arms
}

func koDetectFor(arms []koDetectArm, path string) (nac, wd bool) {
	for _, arm := range arms {
		for _, re := range arm.patterns {
			if re.MatchString(path) {
				if arm.isContinue {
					return false, false
				}
				return arm.nac, arm.wd
			}
		}
	}
	return false, false
}

// CheckKoDetect asserts ci.yml's inline ko-detect case block triggers
// nac/wd ko builds in exact agreement with GOWORK=off go list -deps
// ./cmd/... for both ko-built apps.
func CheckKoDetect(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("go toolchain not in PATH: %v", err)
	}
	root := RepoRoot(t)
	arms := readKoDetectArms(t, root)
	verifyKoDetectApp(t, arms, root, "node-automation-controller", appLibImports(t, root, "node-automation-controller"))
	verifyKoDetectApp(t, arms, root, "webhook-dispatcher", appLibImports(t, root, "webhook-dispatcher"))
}

// CheckAppKoDetectAgainstWorkflow asserts ci.yml's ko-detect case
// block agrees with release-<app>.yml's declared libs/ paths.
func CheckAppKoDetectAgainstWorkflow(t *testing.T, app string) {
	t.Helper()
	root := RepoRoot(t)
	arms := readKoDetectArms(t, root)
	declared := readDeclaredLibs(t, root, ".github/workflows/release-"+app+".yml")
	verifyKoDetectApp(t, arms, root, app, declared)
}

func verifyKoDetectApp(t *testing.T, arms []koDetectArm, root, app string, libs map[string]bool) {
	t.Helper()
	if app != "node-automation-controller" && app != "webhook-dispatcher" {
		t.Fatalf("unsupported ko app %q", app)
	}
	assertApp := func(path string, want bool) {
		t.Helper()
		nac, wd := koDetectFor(arms, path)
		got := nac
		if app == "webhook-dispatcher" {
			got = wd
		}
		if got != want {
			t.Errorf("ko-detect(%q) %s = %v, want %v", path, app, got, want)
		}
	}

	hasHostkit := false
	for lib := range libs {
		if strings.HasPrefix(lib, "libs/hostkit/") {
			hasHostkit = true
			break
		}
	}

	hkEntries, err := os.ReadDir(filepath.Join(root, "libs/hostkit"))
	if err != nil {
		t.Fatalf("read libs/hostkit: %v", err)
	}
	for _, e := range hkEntries {
		if !e.IsDir() {
			continue
		}
		lib := "libs/hostkit/" + e.Name()
		want := libs[lib]
		assertApp(lib+"/probe.go", want)
		assertApp(lib+"/sub/probe.go", want)
		assertApp(lib+"/probe_test.go", false)
	}
	for _, mf := range moduleFiles {
		assertApp(mf, hasHostkit)
	}

	jinjaEntries, err := os.ReadDir(filepath.Join(root, "libs/jinja"))
	if err != nil {
		t.Fatalf("read libs/jinja: %v", err)
	}
	for _, e := range jinjaEntries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		assertApp("libs/jinja/"+e.Name(), libs["libs/jinja"])
	}
	assertApp("libs/jinja/probe.go", libs["libs/jinja"])

	for _, other := range appsUnderTest {
		want := other == app
		assertApp("apps/"+other+"/cmd/probe.go", want)
		assertApp("apps/"+other+"/go.mod", want)
		assertApp("apps/"+other+"/cmd/probe_test.go", false)
		assertApp("apps/"+other+"/docs/env.md", false)
	}
	assertApp("mise.toml", true)
	assertApp("README.md", false)
}

func govulncheckFor(arms []govulncheckArm, path string) (hk, jinja, whd, nac, nha bool) {
	for _, arm := range arms {
		for _, re := range arm.patterns {
			if re.MatchString(path) {
				if arm.isContinue {
					return false, false, false, false, false
				}
				return arm.hk, arm.jinja, arm.whd, arm.nac, arm.nha
			}
		}
	}
	return false, false, false, false, false
}

// CheckGovulncheckMapping asserts ci.yml's PR govulncheck case block
// triggers scans for every module affected by a changed path, including
// ci.yml/mise.toml edits, all app consumers of libs/hostkit/* and
// libs/jinja, and test-only hostkit packages (envdoc, releaseglob).
func CheckGovulncheckMapping(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("go toolchain not in PATH: %v", err)
	}
	root := RepoRoot(t)
	arms, errMsg := parseGovulncheckArms(readCIWorkflow(t, root))
	if errMsg != "" {
		t.Fatalf("%s in %s", errMsg, ciWorkflowRel)
	}
	appLibs := map[string]map[string]bool{}
	for _, app := range appsUnderTest {
		appLibs[app] = appLibImports(t, root, app)
	}
	assertScan := func(path string, wantHK, wantJinja, wantWHD, wantNAC, wantNHA bool) {
		t.Helper()
		hk, jinja, whd, nac, nha := govulncheckFor(arms, path)
		if hk != wantHK || jinja != wantJinja || whd != wantWHD || nac != wantNAC || nha != wantNHA {
			t.Errorf("govulncheck(%q) = (hk=%v, jinja=%v, whd=%v, nac=%v, nha=%v), want (%v, %v, %v, %v, %v)",
				path, hk, jinja, whd, nac, nha, wantHK, wantJinja, wantWHD, wantNAC, wantNHA)
		}
	}
	assertScan("mise.toml", true, true, true, true, true)
	assertScan(".github/workflows/ci.yml", true, true, true, true, true)
	hkEntries, err := os.ReadDir(filepath.Join(root, "libs/hostkit"))
	if err != nil {
		t.Fatalf("read libs/hostkit: %v", err)
	}
	for _, e := range hkEntries {
		if !e.IsDir() {
			continue
		}
		lib := "libs/hostkit/" + e.Name()
		whd, nac, nha := appLibs["webhook-dispatcher"][lib], appLibs["node-automation-controller"][lib], appLibs["node-host-agent"][lib]
		assertScan(lib+"/probe.go", true, false, whd, nac, nha)
		assertScan(lib+"/sub/probe.go", true, false, whd, nac, nha)
	}
	for _, mf := range moduleFiles {
		assertScan(mf, true, false, true, true, true)
	}
	for _, p := range []string{"libs/jinja/probe.go", "libs/jinja/go.mod", "libs/jinja/go.sum"} {
		assertScan(p, false, true,
			appLibs["webhook-dispatcher"]["libs/jinja"],
			appLibs["node-automation-controller"]["libs/jinja"],
			appLibs["node-host-agent"]["libs/jinja"])
	}
	assertScan("apps/webhook-dispatcher/cmd/dispatcher/main.go", false, false, true, false, false)
	assertScan("apps/webhook-dispatcher/cmd/dispatcher/main_test.go", false, false, false, false, false)
	assertScan("apps/node-automation-controller/cmd/manager/main.go", false, false, false, true, false)
	assertScan("apps/node-automation-controller/internal/a/b/c/d/e/f.go", false, false, false, true, false)
	assertScan("apps/node-automation-controller/cmd/manager/main_test.go", false, false, false, false, false)
	assertScan("apps/node-host-agent/cmd/agent/main.go", false, false, false, false, true)
	assertScan("apps/node-host-agent/internal/a/b/c/d/e/f.go", false, false, false, false, true)
	assertScan("apps/node-host-agent/cmd/agent/main_test.go", false, false, false, false, false)
	assertScan("libs/hostkit/envx/envx_test.go", false, false, false, false, false)
	assertScan("libs/jinja/slice5a_fixes_test.go", false, false, false, false, false)
}
