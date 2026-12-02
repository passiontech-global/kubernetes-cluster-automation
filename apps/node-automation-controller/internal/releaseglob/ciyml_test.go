// ciyml_test.go — guards ci.yml's docker-detect consumers(), mise.toml
// consumers, and ko-detect rules for node-automation-controller against
// release-node-automation-controller.yml (pinned by releaseglob_test.go)
// without duplicating repo-wide go list -deps invocations.
package releaseglob

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	hkreleaseglob "github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/releaseglob"
)

const thisApp = "node-automation-controller"

func TestDockerDetectMappingMatchesDeps(t *testing.T) {
	root := hkreleaseglob.RepoRoot(t)
	declared := readDeclaredLibs(t, root, ".github/workflows/release-"+thisApp+".yml")
	ciRaw, err := os.ReadFile(filepath.Join(root, ".github/workflows/ci.yml"))
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	arms := parseConsumerArms(t, string(ciRaw))

	for _, mf := range []string{"libs/hostkit/go.mod", "libs/hostkit/go.sum"} {
		want := declared[mf]
		got := slices.Contains(consumersFor(arms, mf), thisApp)
		if got != want {
			t.Errorf("ci.yml consumers(%q) includes %s = %v, want %v", mf, thisApp, got, want)
		}
	}

	for _, dir := range []string{"libs/hostkit", "libs/jinja"} {
		entries, err := os.ReadDir(filepath.Join(root, dir))
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		for _, e := range entries {
			if !e.IsDir() {
				if dir == "libs/jinja" && strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
					probe := dir + "/" + e.Name()
					want := declared["libs/jinja"]
					got := slices.Contains(consumersFor(arms, probe), thisApp)
					if got != want {
						t.Errorf("ci.yml consumers(%q) includes %s = %v, want %v", probe, thisApp, got, want)
					}
				}
				continue
			}
			lib := dir + "/" + e.Name()
			want := declared[lib]
			if dir == "libs/jinja" {
				want = declared["libs/jinja"]
			}
			probe := lib + "/probe.go"
			got := slices.Contains(consumersFor(arms, probe), thisApp)
			if got != want {
				t.Errorf("ci.yml consumers(%q) includes %s = %v, want %v", probe, thisApp, got, want)
			}
		}
	}
}

func TestMiseTomlConsumers(t *testing.T) {
	hkreleaseglob.CheckMiseTomlConsumers(t)
}

func TestKoDetectMatchesCmdDeps(t *testing.T) {
	root := hkreleaseglob.RepoRoot(t)
	declared := readDeclaredLibs(t, root, ".github/workflows/release-"+thisApp+".yml")
	ciRaw, err := os.ReadFile(filepath.Join(root, ".github/workflows/ci.yml"))
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	arms := parseKoDetectArms(t, string(ciRaw))

	assertNAC := func(path string, want bool) {
		t.Helper()
		if got := koDetectNAC(arms, path); got != want {
			t.Errorf("ko-detect(%q) nac = %v, want %v", path, got, want)
		}
	}

	entries, err := os.ReadDir(filepath.Join(root, "libs/hostkit"))
	if err != nil {
		t.Fatalf("read libs/hostkit: %v", err)
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		lib := "libs/hostkit/" + e.Name()
		want := declared[lib]
		assertNAC(lib+"/probe.go", want)
		assertNAC(lib+"/sub/probe.go", want)
		assertNAC(lib+"/probe_test.go", false)
	}
	for _, mf := range []string{"libs/hostkit/go.mod", "libs/hostkit/go.sum"} {
		assertNAC(mf, declared[mf])
	}
	assertNAC("libs/jinja/probe.go", declared["libs/jinja"])
	assertNAC("apps/node-automation-controller/cmd/manager/main.go", true)
	assertNAC("apps/node-automation-controller/go.mod", true)
	assertNAC("apps/node-automation-controller/cmd/manager/main_test.go", false)
	assertNAC("apps/node-automation-controller/docs/env.md", false)
	assertNAC("apps/webhook-dispatcher/cmd/dispatcher/main.go", false)
	assertNAC("apps/node-host-agent/cmd/agent/main.go", false)
	assertNAC("mise.toml", true)
	assertNAC("README.md", false)
}

type consumerArm struct {
	prefixes []string
	exacts   []string
	apps     []string
}

type koDetectArm struct {
	patterns   []*regexp.Regexp
	isContinue bool
	nac        bool
}

var (
	pathEntryRe  = regexp.MustCompile(`-\s+"(libs/[^"]+)"`)
	startswithRe = regexp.MustCompile(`startswith\("([^"]+)"\)`)
	exactRe      = regexp.MustCompile(`==\s*"([^"]+)"`)
	thenAppsRe   = regexp.MustCompile(`then\s*\[([^\]]*)\]`)
	quotedRe     = regexp.MustCompile(`"([^"]+)"`)
)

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

func parseConsumerArms(t *testing.T, text string) []consumerArm {
	t.Helper()
	start := strings.Index(text, "def consumers")
	if start < 0 {
		t.Fatal("consumers() not found in ci.yml")
	}
	block := text[start:]
	if end := strings.LastIndex(block, "else [] end"); end >= 0 {
		block = block[:end]
	}
	var arms []consumerArm
	for i, chunk := range strings.Split(block, "elif ") {
		chunk = strings.TrimSpace(chunk)
		if i == 0 || chunk == "" {
			continue
		}
		m := thenAppsRe.FindStringSubmatch(chunk)
		if m == nil {
			continue
		}
		var arm consumerArm
		for _, pm := range startswithRe.FindAllStringSubmatch(chunk, -1) {
			arm.prefixes = append(arm.prefixes, pm[1])
		}
		for _, em := range exactRe.FindAllStringSubmatch(chunk, -1) {
			arm.exacts = append(arm.exacts, em[1])
		}
		for _, am := range quotedRe.FindAllStringSubmatch(m[1], -1) {
			arm.apps = append(arm.apps, am[1])
		}
		if len(arm.apps) > 0 {
			arms = append(arms, arm)
		}
	}
	if len(arms) == 0 {
		t.Fatal("no consumers() elif arms parsed from ci.yml")
	}
	return arms
}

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

func parseKoDetectArms(t *testing.T, text string) []koDetectArm {
	t.Helper()
	idIdx := strings.Index(text, "id: ko-detect")
	if idIdx < 0 {
		t.Fatal("id: ko-detect not found in ci.yml")
	}
	sub := text[idIdx:]
	caseIdx := strings.Index(sub, `case "$p" in`)
	if caseIdx < 0 {
		t.Fatal(`case "$p" in not found under ko-detect`)
	}
	body := sub[caseIdx+len(`case "$p" in`):]
	esacIdx := strings.Index(body, "esac")
	if esacIdx < 0 {
		t.Fatal("esac not found under ko-detect")
	}
	var arms []koDetectArm
	for rawArm := range strings.SplitSeq(body[:esacIdx], ";;") {
		trimmed := strings.TrimSpace(rawArm)
		if trimmed == "" {
			continue
		}
		paren := strings.IndexByte(trimmed, ')')
		if paren < 0 {
			t.Fatalf("malformed ko-detect arm: %s", trimmed)
		}
		armBody := strings.TrimSpace(trimmed[paren+1:])
		arm := koDetectArm{
			isContinue: strings.Contains(armBody, "continue"),
			nac:        strings.Contains(armBody, "nac=true"),
		}
		for p := range strings.SplitSeq(strings.TrimSpace(trimmed[:paren]), "|") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			var b strings.Builder
			b.WriteByte('^')
			if p == `""` {
				b.WriteByte('$')
			} else {
				for _, r := range p {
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
			}
			re, err := regexp.Compile(b.String())
			if err != nil {
				t.Fatalf("compile pattern %q: %v", p, err)
			}
			arm.patterns = append(arm.patterns, re)
		}
		if len(arm.patterns) > 0 {
			arms = append(arms, arm)
		}
	}
	return arms
}

func koDetectNAC(arms []koDetectArm, path string) bool {
	for _, arm := range arms {
		for _, re := range arm.patterns {
			if re.MatchString(path) {
				if arm.isContinue {
					return false
				}
				return arm.nac
			}
		}
	}
	return false
}
