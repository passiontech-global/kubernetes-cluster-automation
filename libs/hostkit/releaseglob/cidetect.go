// cidetect.go — dynamically resolves which ko builds, docker images,
// and govulncheck module scans a PR diff affects by combining
// workspace module discovery with `GOWORK=off go list -deps ./cmd/...`.
package releaseglob

import (
	"bufio"
	"context"
	json "encoding/json/v2"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// AppMeta captures the build artifacts and library dependencies of one
// Go application under apps/<Name>.
type AppMeta struct {
	Name          string
	HasKo         bool
	HasDockerfile bool
	LibImports    map[string]bool
}

// WorkspaceGraph describes the monorepo's apps and library modules.
type WorkspaceGraph struct {
	Apps map[string]AppMeta
	Libs []string
}

// AffectedResult holds the sorted targets affected by a set of changed files.
type AffectedResult struct {
	KoApps             []string
	DockerApps         []string
	GovulncheckModules []string
}

// DockerMatrixJSON returns the compact `{"app":[...]}` matrix JSON
// expected by `.github/workflows/ci.yml`'s `docker-build` job.
func (r AffectedResult) DockerMatrixJSON() (string, error) {
	apps := r.DockerApps
	if apps == nil {
		apps = []string{}
	}
	raw, err := json.Marshal(struct {
		App []string `json:"app"`
	}{App: apps})
	if err != nil {
		return "", fmt.Errorf("marshal docker matrix: %w", err)
	}
	return string(raw), nil
}

// CombinedJSON returns a single compact JSON object containing ko apps,
// docker_matrix, and govulncheck modules for unified CI detection.
func (r AffectedResult) CombinedJSON() (string, error) {
	ko := r.KoApps
	if ko == nil {
		ko = []string{}
	}
	docker := r.DockerApps
	if docker == nil {
		docker = []string{}
	}
	vuln := r.GovulncheckModules
	if vuln == nil {
		vuln = []string{}
	}
	raw, err := json.Marshal(struct {
		Ko           []string `json:"ko"`
		DockerMatrix struct {
			App []string `json:"app"`
		} `json:"docker_matrix"`
		Govulncheck []string `json:"govulncheck"`
	}{
		Ko: ko,
		DockerMatrix: struct {
			App []string `json:"app"`
		}{App: docker},
		Govulncheck: vuln,
	})
	if err != nil {
		return "", fmt.Errorf("marshal combined ci detect: %w", err)
	}
	return string(raw), nil
}

// LoadWorkspaceGraph discovers all Go modules under apps/ and libs/
// within root and resolves each app's non-test ./cmd/... library imports
// via `GOWORK=off go list -deps ./cmd/...`.
func LoadWorkspaceGraph(ctx context.Context, root string) (WorkspaceGraph, error) {
	g := WorkspaceGraph{
		Apps: map[string]AppMeta{},
	}

	appEntries, err := os.ReadDir(filepath.Join(root, "apps"))
	if err != nil {
		return WorkspaceGraph{}, fmt.Errorf("read apps dir: %w", err)
	}
	for _, e := range appEntries {
		if !e.IsDir() {
			continue
		}
		appDir := filepath.Join(root, "apps", e.Name())
		if !fileExists(filepath.Join(appDir, "go.mod")) {
			continue
		}
		imports, err := AppLibImports(ctx, root, e.Name())
		if err != nil {
			return WorkspaceGraph{}, err
		}
		g.Apps[e.Name()] = AppMeta{
			Name:          e.Name(),
			HasKo:         fileExists(filepath.Join(appDir, ".ko.yaml")),
			HasDockerfile: fileExists(filepath.Join(appDir, "Dockerfile")),
			LibImports:    imports,
		}
	}

	libEntries, err := os.ReadDir(filepath.Join(root, "libs"))
	if err != nil {
		return WorkspaceGraph{}, fmt.Errorf("read libs dir: %w", err)
	}
	for _, e := range libEntries {
		if !e.IsDir() {
			continue
		}
		if !fileExists(filepath.Join(root, "libs", e.Name(), "go.mod")) {
			continue
		}
		g.Libs = append(g.Libs, e.Name())
	}
	slices.Sort(g.Libs)

	return g, nil
}

// ReadChangedLines reads newline-delimited repo-relative paths from r.
func ReadChangedLines(r io.Reader) ([]string, error) {
	var paths []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		paths = append(paths, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read changed paths: %w", err)
	}
	return paths, nil
}

// ResolveAffected computes the affected ko apps, docker apps, and
// govulncheck modules for a slice of changed repo-relative paths.
func ResolveAffected(changed []string, g WorkspaceGraph) AffectedResult {
	koSet := map[string]bool{}
	dockerSet := map[string]bool{}
	vulnLibs := map[string]bool{}
	vulnApps := map[string]bool{}

	addAllKo := func() {
		for app, meta := range g.Apps {
			if meta.HasKo {
				koSet[app] = true
			}
		}
	}
	addAllDocker := func() {
		for app, meta := range g.Apps {
			if meta.HasDockerfile {
				dockerSet[app] = true
			}
		}
	}
	addAllModules := func() {
		for _, lib := range g.Libs {
			vulnLibs["libs/"+lib] = true
		}
		for app := range g.Apps {
			vulnApps["apps/"+app] = true
		}
	}

	for _, raw := range changed {
		p := normalizeChangedPath(raw)
		if p == "" || strings.HasSuffix(p, ".md") || strings.HasSuffix(p, "_test.go") {
			continue
		}
		switch {
		case p == "mise.toml" || p == ".moon/workspace.yml" || isMoonTaskFile(p):
			addAllKo()
			addAllDocker()
			addAllModules()
		case p == ".dockerignore" || p == "scripts/docker-buildx-push.sh":
			addAllDocker()
		case strings.HasPrefix(p, ".github/actions/"):
			addAllDocker()
			addAllModules()
		case strings.HasPrefix(p, ".github/workflows/"):
			addAllModules()
		case strings.HasPrefix(p, "apps/"):
			resolveAppPath(p, g, koSet, dockerSet, vulnApps)
		case strings.HasPrefix(p, "libs/"):
			resolveLibPath(p, g, koSet, dockerSet, vulnLibs, vulnApps)
		}
	}

	mods := append(sortedKeys(vulnLibs), sortedKeys(vulnApps)...)
	return AffectedResult{
		KoApps:             sortedKeys(koSet),
		DockerApps:         sortedKeys(dockerSet),
		GovulncheckModules: mods,
	}
}

func resolveAppPath(p string, g WorkspaceGraph, koSet, dockerSet, vulnApps map[string]bool) {
	rest := strings.TrimPrefix(p, "apps/")
	app, fileRel, hasSlash := strings.Cut(rest, "/")
	if !hasSlash || fileRel == "" {
		return
	}
	meta, ok := g.Apps[app]
	if !ok {
		return
	}
	if meta.HasKo {
		koSet[app] = true
	}
	if meta.HasDockerfile {
		dockerSet[app] = true
	}
	if isGoCodeOrMod(fileRel) {
		vulnApps["apps/"+app] = true
	}
}

func resolveLibPath(p string, g WorkspaceGraph, koSet, dockerSet, vulnLibs, vulnApps map[string]bool) {
	rest := strings.TrimPrefix(p, "libs/")
	lib, fileRel, hasSlash := strings.Cut(rest, "/")
	if !hasSlash || fileRel == "" || !slices.Contains(g.Libs, lib) {
		return
	}
	libMod := "libs/" + lib
	isGo := isGoCodeOrMod(fileRel)
	if isGo {
		vulnLibs[libMod] = true
	}

	// Module-level files (go.mod, go.sum, or root-package Go files such as
	// libs/jinja/*.go) affect every app that imports any package from
	// this library module. Non-Go root files (e.g. moon.yml) do not.
	hasSlashSub := strings.Contains(fileRel, "/")
	isModuleLevel := fileRel == "go.mod" || fileRel == "go.sum" || (!hasSlashSub && strings.HasSuffix(fileRel, ".go"))
	if !hasSlashSub && !isModuleLevel {
		return
	}
	pkg, _, _ := strings.Cut(fileRel, "/")
	pkgKey := libMod + "/" + pkg

	for app, meta := range g.Apps {
		var consumed bool
		if isModuleLevel {
			consumed = appUsesLibModule(meta, libMod)
		} else {
			consumed = meta.LibImports[pkgKey] || meta.LibImports[libMod]
		}
		if !consumed {
			continue
		}
		if meta.HasKo {
			koSet[app] = true
		}
		if meta.HasDockerfile {
			dockerSet[app] = true
		}
		if isGo {
			vulnApps["apps/"+app] = true
		}
	}
}

func appUsesLibModule(meta AppMeta, libMod string) bool {
	if meta.LibImports[libMod] {
		return true
	}
	prefix := libMod + "/"
	for imp := range meta.LibImports {
		if strings.HasPrefix(imp, prefix) {
			return true
		}
	}
	return false
}

func isMoonTaskFile(p string) bool {
	rest, ok := strings.CutPrefix(p, ".moon/tasks/")
	return ok && len(rest) > len(".yml") && strings.HasSuffix(rest, ".yml") && !strings.Contains(rest, "/")
}

func isGoCodeOrMod(rel string) bool {
	return strings.HasSuffix(rel, ".go") || rel == "go.mod" || rel == "go.sum"
}

func normalizeChangedPath(raw string) string {
	p := strings.TrimSpace(raw)
	p = filepath.ToSlash(p)
	p = strings.TrimPrefix(p, "./")
	p = strings.TrimPrefix(p, "/")
	return p
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
