package releaseglob

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

func testWorkspaceGraph() WorkspaceGraph {
	return WorkspaceGraph{
		Libs: []string{"hostkit", "jinja"},
		Apps: map[string]AppMeta{
			"fence-agents": {
				Name:          "fence-agents",
				HasKo:         false,
				HasDockerfile: true,
				LibImports: map[string]bool{
					"libs/hostkit/envx":  true,
					"libs/hostkit/fsx":   true,
					"libs/hostkit/httpx": true,
					"libs/hostkit/logx":  true,
				},
			},
			"holmesgpt-bridge": {
				Name:          "holmesgpt-bridge",
				HasKo:         false,
				HasDockerfile: true,
				LibImports: map[string]bool{
					"libs/hostkit/envx":  true,
					"libs/hostkit/fsx":   true,
					"libs/hostkit/httpx": true,
					"libs/hostkit/logx":  true,
				},
			},
			"node-automation-controller": {
				Name:          "node-automation-controller",
				HasKo:         true,
				HasDockerfile: true,
				LibImports: map[string]bool{
					"libs/hostkit/concourseauth": true,
					"libs/hostkit/envx":          true,
					"libs/hostkit/httpx":         true,
					"libs/hostkit/ledger":        true,
					"libs/hostkit/logx":          true,
					"libs/hostkit/nodecond":      true,
					"libs/hostkit/timex":         true,
				},
			},
			"node-host-agent": {
				Name:          "node-host-agent",
				HasKo:         false,
				HasDockerfile: true,
				LibImports: map[string]bool{
					"libs/hostkit/envx":     true,
					"libs/hostkit/fsx":      true,
					"libs/hostkit/httpx":    true,
					"libs/hostkit/ledger":   true,
					"libs/hostkit/logx":     true,
					"libs/hostkit/nodecond": true,
					"libs/hostkit/timex":    true,
					"libs/jinja":            true,
				},
			},
			"webhook-dispatcher": {
				Name:          "webhook-dispatcher",
				HasKo:         true,
				HasDockerfile: true,
				LibImports: map[string]bool{
					"libs/hostkit/concourseauth": true,
					"libs/hostkit/envx":          true,
					"libs/hostkit/httpx":         true,
					"libs/hostkit/logx":          true,
				},
			},
		},
	}
}

func TestResolveAffected(t *testing.T) {
	g := testWorkspaceGraph()
	allModules := []string{
		"libs/hostkit",
		"libs/jinja",
		"apps/fence-agents",
		"apps/holmesgpt-bridge",
		"apps/node-automation-controller",
		"apps/node-host-agent",
		"apps/webhook-dispatcher",
	}
	allDocker := []string{
		"fence-agents",
		"holmesgpt-bridge",
		"node-automation-controller",
		"node-host-agent",
		"webhook-dispatcher",
	}
	allKo := []string{
		"node-automation-controller",
		"webhook-dispatcher",
	}

	cases := []struct {
		name       string
		changed    []string
		wantKo     []string
		wantDocker []string
		wantMatrix string
		wantVuln   []string
	}{
		{
			name:       "empty diff",
			changed:    nil,
			wantMatrix: `{"app":[]}`,
		},
		{
			name: "docs and tests ignored",
			changed: []string{
				"",
				"README.md",
				"apps/node-host-agent/ENV.md",
				"apps/webhook-dispatcher/docs/env.md",
				"apps/node-automation-controller/cmd/manager/main_test.go",
				"libs/hostkit/envx/envx_test.go",
				"libs/jinja/slice5a_fixes_test.go",
			},
			wantMatrix: `{"app":[]}`,
		},
		{
			name:       "mise.toml triggers everything",
			changed:    []string{"mise.toml"},
			wantKo:     allKo,
			wantDocker: allDocker,
			wantMatrix: `{"app":["fence-agents","holmesgpt-bridge","node-automation-controller","node-host-agent","webhook-dispatcher"]}`,
			wantVuln:   allModules,
		},
		{
			name:       "moon workspace config triggers everything",
			changed:    []string{".moon/workspace.yml"},
			wantKo:     allKo,
			wantDocker: allDocker,
			wantMatrix: `{"app":["fence-agents","holmesgpt-bridge","node-automation-controller","node-host-agent","webhook-dispatcher"]}`,
			wantVuln:   allModules,
		},
		{
			name:       "moon task yaml triggers everything",
			changed:    []string{".moon/tasks/tag-go-hostkit-app.yml"},
			wantKo:     allKo,
			wantDocker: allDocker,
			wantMatrix: `{"app":["fence-agents","holmesgpt-bridge","node-automation-controller","node-host-agent","webhook-dispatcher"]}`,
			wantVuln:   allModules,
		},
		{
			name:       "nested or non-yml moon task file ignored",
			changed:    []string{".moon/tasks/nested/foo.yml", ".moon/tasks/notes.txt", ".moon/tasks/.yml"},
			wantMatrix: `{"app":[]}`,
		},
		{
			name:       "dockerignore triggers docker only",
			changed:    []string{".dockerignore"},
			wantDocker: allDocker,
			wantMatrix: `{"app":["fence-agents","holmesgpt-bridge","node-automation-controller","node-host-agent","webhook-dispatcher"]}`,
		},
		{
			name:       "ci workflow triggers govulncheck on all modules",
			changed:    []string{".github/workflows/ci.yml"},
			wantMatrix: `{"app":[]}`,
			wantVuln:   allModules,
		},
		{
			name:       "docker-buildx-push script triggers all docker builds",
			changed:    []string{"scripts/docker-buildx-push.sh"},
			wantDocker: allDocker,
			wantMatrix: `{"app":["fence-agents","holmesgpt-bridge","node-automation-controller","node-host-agent","webhook-dispatcher"]}`,
		},
		{
			name:       "github actions trigger all docker builds and govulncheck",
			changed:    []string{".github/actions/gha-cache-env/index.js"},
			wantDocker: allDocker,
			wantMatrix: `{"app":["fence-agents","holmesgpt-bridge","node-automation-controller","node-host-agent","webhook-dispatcher"]}`,
			wantVuln:   allModules,
		},
		{
			name:       "hostkit fsx affects fence-agents, holmesgpt-bridge, and node-host-agent",
			changed:    []string{"libs/hostkit/fsx/fsx.go"},
			wantDocker: []string{"fence-agents", "holmesgpt-bridge", "node-host-agent"},
			wantMatrix: `{"app":["fence-agents","holmesgpt-bridge","node-host-agent"]}`,
			wantVuln:   []string{"libs/hostkit", "apps/fence-agents", "apps/holmesgpt-bridge", "apps/node-host-agent"},
		},
		{
			name:       "hostkit concourseauth affects nac and whd",
			changed:    []string{"libs/hostkit/concourseauth/token.go"},
			wantKo:     []string{"node-automation-controller", "webhook-dispatcher"},
			wantDocker: []string{"node-automation-controller", "webhook-dispatcher"},
			wantMatrix: `{"app":["node-automation-controller","webhook-dispatcher"]}`,
			wantVuln:   []string{"libs/hostkit", "apps/node-automation-controller", "apps/webhook-dispatcher"},
		},
		{
			name:       "hostkit nested subpackage httpx/pprofx collapses to httpx",
			changed:    []string{"libs/hostkit/httpx/pprofx/pprofx.go"},
			wantKo:     allKo,
			wantDocker: allDocker,
			wantMatrix: `{"app":["fence-agents","holmesgpt-bridge","node-automation-controller","node-host-agent","webhook-dispatcher"]}`,
			wantVuln:   []string{"libs/hostkit", "apps/fence-agents", "apps/holmesgpt-bridge", "apps/node-automation-controller", "apps/node-host-agent", "apps/webhook-dispatcher"},
		},
		{
			name:       "unconsumed hostkit subpackages scan only hostkit",
			changed:    []string{"libs/hostkit/fenceprobe/contabo.go", "libs/hostkit/poolx/poolx.go", "libs/hostkit/k8sname/k8sname.go"},
			wantMatrix: `{"app":[]}`,
			wantVuln:   []string{"libs/hostkit"},
		},
		{
			name:       "test-only hostkit package releaseglob scans only hostkit",
			changed:    []string{"libs/hostkit/releaseglob/cidetect.go"},
			wantMatrix: `{"app":[]}`,
			wantVuln:   []string{"libs/hostkit"},
		},
		{
			name:       "test-only hostkit package envdoc scans only hostkit",
			changed:    []string{"libs/hostkit/envdoc/range.go"},
			wantMatrix: `{"app":[]}`,
			wantVuln:   []string{"libs/hostkit"},
		},
		{
			name:       "hostkit go.mod affects all hostkit consumers",
			changed:    []string{"libs/hostkit/go.mod"},
			wantKo:     allKo,
			wantDocker: allDocker,
			wantMatrix: `{"app":["fence-agents","holmesgpt-bridge","node-automation-controller","node-host-agent","webhook-dispatcher"]}`,
			wantVuln:   []string{"libs/hostkit", "apps/fence-agents", "apps/holmesgpt-bridge", "apps/node-automation-controller", "apps/node-host-agent", "apps/webhook-dispatcher"},
		},
		{
			name:       "hostkit non-Go root files do not trigger app rebuilds",
			changed:    []string{"libs/hostkit/moon.yml", "libs/jinja/moon.yml"},
			wantMatrix: `{"app":[]}`,
		},
		{
			name:       "libs/jinja affects only node-host-agent",
			changed:    []string{"libs/jinja/jinja.go"},
			wantDocker: []string{"node-host-agent"},
			wantMatrix: `{"app":["node-host-agent"]}`,
			wantVuln:   []string{"libs/jinja", "apps/node-host-agent"},
		},
		{
			name:       "app embedded template triggers docker without govulncheck",
			changed:    []string{"apps/node-host-agent/internal/subsystem/hostconfig/templates/unit.j2"},
			wantDocker: []string{"node-host-agent"},
			wantMatrix: `{"app":["node-host-agent"]}`,
		},
		{
			name:       "app Dockerfile triggers app ko/docker without govulncheck",
			changed:    []string{"apps/webhook-dispatcher/Dockerfile"},
			wantKo:     []string{"webhook-dispatcher"},
			wantDocker: []string{"webhook-dispatcher"},
			wantMatrix: `{"app":["webhook-dispatcher"]}`,
		},
		{
			name:       "path normalization and deduplication",
			changed:    []string{" ./apps/node-automation-controller/cmd/manager/main.go ", "/apps/node-automation-controller/go.mod"},
			wantKo:     []string{"node-automation-controller"},
			wantDocker: []string{"node-automation-controller"},
			wantMatrix: `{"app":["node-automation-controller"]}`,
			wantVuln:   []string{"apps/node-automation-controller"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ResolveAffected(tc.changed, g)
			if !slices.Equal(got.KoApps, tc.wantKo) {
				t.Errorf("KoApps = %v, want %v", got.KoApps, tc.wantKo)
			}
			if !slices.Equal(got.DockerApps, tc.wantDocker) {
				t.Errorf("DockerApps = %v, want %v", got.DockerApps, tc.wantDocker)
			}
			matrix, err := got.DockerMatrixJSON()
			if err != nil {
				t.Fatalf("DockerMatrixJSON: %v", err)
			}
			if matrix != tc.wantMatrix {
				t.Errorf("DockerMatrixJSON = %s, want %s", matrix, tc.wantMatrix)
			}
			if !slices.Equal(got.GovulncheckModules, tc.wantVuln) {
				t.Errorf("GovulncheckModules = %v, want %v", got.GovulncheckModules, tc.wantVuln)
			}
		})
	}
}

func TestCombinedJSON(t *testing.T) {
	res := AffectedResult{
		KoApps:             []string{"webhook-dispatcher"},
		DockerApps:         []string{"fence-agents", "webhook-dispatcher"},
		GovulncheckModules: []string{"libs/hostkit"},
	}
	got, err := res.CombinedJSON()
	if err != nil {
		t.Fatalf("CombinedJSON: %v", err)
	}
	want := `{"ko":["webhook-dispatcher"],"docker_matrix":{"app":["fence-agents","webhook-dispatcher"]},"govulncheck":["libs/hostkit"]}`
	if got != want {
		t.Fatalf("CombinedJSON = %s, want %s", got, want)
	}

	empty, err := (AffectedResult{}).CombinedJSON()
	if err != nil {
		t.Fatalf("empty CombinedJSON: %v", err)
	}
	wantEmpty := `{"ko":[],"docker_matrix":{"app":[]},"govulncheck":[]}`
	if empty != wantEmpty {
		t.Fatalf("empty CombinedJSON = %s, want %s", empty, wantEmpty)
	}
}

func TestReadChangedLines(t *testing.T) {
	lines, err := ReadChangedLines(strings.NewReader("a.go\nb.go\n"))
	if err != nil {
		t.Fatalf("ReadChangedLines: %v", err)
	}
	if !slices.Equal(lines, []string{"a.go", "b.go"}) {
		t.Fatalf("lines = %v, want [a.go b.go]", lines)
	}
}

func TestLoadWorkspaceGraphAndResolveLiveRepo(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("go toolchain not in PATH: %v", err)
	}
	root := RepoRoot(t)
	g, err := LoadWorkspaceGraph(t.Context(), root)
	if err != nil {
		t.Fatalf("LoadWorkspaceGraph: %v", err)
	}
	if !slices.Equal(g.Libs, []string{"hostkit", "jinja"}) {
		t.Fatalf("Libs = %v, want [hostkit jinja]", g.Libs)
	}
	for _, app := range []string{"fence-agents", "holmesgpt-bridge", "node-automation-controller", "node-host-agent", "webhook-dispatcher"} {
		meta, ok := g.Apps[app]
		if !ok {
			t.Fatalf("missing app %q in WorkspaceGraph", app)
		}
		if !meta.HasDockerfile {
			t.Errorf("%s expected HasDockerfile=true", app)
		}
		if wantKo := app == "node-automation-controller" || app == "webhook-dispatcher"; meta.HasKo != wantKo {
			t.Errorf("%s HasKo = %v, want %v", app, meta.HasKo, wantKo)
		}
	}

	// Test-only hostkit packages must never trigger app builds or app scans.
	for _, pkg := range []string{"envdoc", "releaseglob"} {
		res := ResolveAffected([]string{"libs/hostkit/" + pkg + "/probe.go"}, g)
		if len(res.KoApps) != 0 || len(res.DockerApps) != 0 {
			t.Errorf("%s unexpectedly affected apps: ko=%v docker=%v", pkg, res.KoApps, res.DockerApps)
		}
		if !slices.Equal(res.GovulncheckModules, []string{"libs/hostkit"}) {
			t.Errorf("%s GovulncheckModules = %v, want [libs/hostkit]", pkg, res.GovulncheckModules)
		}
	}

	// Dynamic consumer check: every hostkit/jinja package must route to
	// exactly the apps whose go list -deps ./cmd/... imports it.
	for _, pkg := range []string{"fsx", "ledger", "concourseauth", "envx"} {
		res := ResolveAffected([]string{"libs/hostkit/" + pkg + "/probe.go"}, g)
		var wantDocker, wantKo []string
		wantVuln := []string{"libs/hostkit"}
		for _, app := range []string{"fence-agents", "holmesgpt-bridge", "node-automation-controller", "node-host-agent", "webhook-dispatcher"} {
			if g.Apps[app].LibImports["libs/hostkit/"+pkg] {
				wantDocker = append(wantDocker, app)
				if g.Apps[app].HasKo {
					wantKo = append(wantKo, app)
				}
				wantVuln = append(wantVuln, "apps/"+app)
			}
		}
		if !slices.Equal(res.DockerApps, wantDocker) {
			t.Errorf("%s DockerApps = %v, want %v", pkg, res.DockerApps, wantDocker)
		}
		if !slices.Equal(res.KoApps, wantKo) {
			t.Errorf("%s KoApps = %v, want %v", pkg, res.KoApps, wantKo)
		}
		if !slices.Equal(res.GovulncheckModules, wantVuln) {
			t.Errorf("%s GovulncheckModules = %v, want %v", pkg, res.GovulncheckModules, wantVuln)
		}
	}
}
