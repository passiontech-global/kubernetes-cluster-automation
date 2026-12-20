// Package archguard holds source-level AST invariant tests that enforce
// controller safety-by-construction contracts across domain trees.
//
// The package intentionally ships only a _test.go file — nothing here
// is compiled into the operator binary.
package archguard

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	moduleRoot         = "../.."
	moduleImportPrefix = "github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/"

	healImportPath       = moduleImportPrefix + "internal/platform/heal"
	probefwImportPath    = moduleImportPrefix + "internal/probefw"
	guardstateImportPath = moduleImportPrefix + "internal/apiserver/webhookguard/guardstate"
	netHTTPImportPath    = "net/http"
)

var allDomainTrees = []string{
	"internal/health",
	"internal/integration",
	"internal/node",
	"internal/system",
	"internal/janitor",
	"internal/apiserver",
}

type parsedFile struct {
	relSlash string
	ast      *ast.File
	imports  map[string]string
}

func walkNonTestGoFiles(t *testing.T, relDirs ...string) (*token.FileSet, []parsedFile) {
	t.Helper()
	fset := token.NewFileSet()
	var files []parsedFile

	for _, root := range relDirs {
		absRoot := filepath.Join(moduleRoot, filepath.FromSlash(root))
		err := filepath.WalkDir(absRoot, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			rel, err := filepath.Rel(moduleRoot, path)
			if err != nil {
				return err
			}
			relSlash := filepath.ToSlash(rel)
			if d.IsDir() {
				if relSlash == "internal/health/probetest" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			fAST, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			files = append(files, parsedFile{
				relSlash: relSlash,
				ast:      fAST,
				imports:  fileImportMap(fAST),
			})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
	if len(files) == 0 {
		t.Fatalf("no Go files parsed under %v", relDirs)
	}
	return fset, files
}

func fileImportMap(f *ast.File) map[string]string {
	m := make(map[string]string, len(f.Imports))
	for _, imp := range f.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		local := filepath.Base(p)
		if imp.Name != nil {
			if imp.Name.Name == "_" || imp.Name.Name == "." {
				continue
			}
			local = imp.Name.Name
		}
		m[local] = p
	}
	return m
}

// TestNoDirectPodHealBypassInHealth forbids direct heal.DeletePod,
// heal.ForceDeletePod, heal.EvictPod, and probefw.EvictPodV calls in
// internal/health/** except for a tight, explicitly documented allowlist of
// genuine force-delete or multi-resource primitives that already call
// Census.MarkPodDeleted.
func TestNoDirectPodHealBypassInHealth(t *testing.T) {
	// allowlist maps relSlash -> allowed method name. Every entry MUST also
	// call MarkPodDeleted so SharedCensus stays consistent mid-sweep.
	allowlist := map[string]string{
		"internal/health/nodehealth/lifecycle/pod_sandbox_noip_heal.go":   "ForceDeletePod",
		"internal/health/watchdogs/rollout/daemonset_rollout_wedge.go":    "ForceDeletePod",
		"internal/health/storage/localpv/localpv_heals.go":                "DeletePod",
		"internal/health/datastore/postgres/cnpg_standby_reseed_exec.go":  "DeletePod",
		"internal/health/nethealth/linkerd/linkerd_endpoint_sync_heal.go": "DeletePod",
		"internal/health/watchdogs/apiserver/operator_leader_heal.go":     "DeletePod",
	}

	forbiddenHealCalls := map[string]bool{
		"DeletePod":      true,
		"ForceDeletePod": true,
		"EvictPod":       true,
	}

	fset, files := walkNonTestGoFiles(t, "internal/health")
	usedAllowlist := map[string]bool{}

	for _, pf := range files {
		healIdent := ""
		probefwIdent := ""
		for local, impPath := range pf.imports {
			switch impPath {
			case healImportPath:
				healIdent = local
			case probefwImportPath:
				probefwIdent = local
			}
		}

		hasMarkPodDeleted := false
		ast.Inspect(pf.ast, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if sel.Sel.Name == "MarkPodDeleted" {
				hasMarkPodDeleted = true
			}
			if sel.Sel.Name == "EvictPodV" {
				pos := fset.Position(call.Pos())
				t.Errorf("%s:%d: forbidden EvictPodV call in internal/health; use Deps.EvictPodHeal instead", pf.relSlash, pos.Line)
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok {
				if id.Name == probefwIdent && sel.Sel.Name == "EvictPodV" {
					pos := fset.Position(call.Pos())
					t.Errorf("%s:%d: forbidden probefw.EvictPodV call in internal/health; use Deps.EvictPodHeal instead", pf.relSlash, pos.Line)
					return true
				}
				if id.Name == healIdent && forbiddenHealCalls[sel.Sel.Name] {
					if allowed, ok := allowlist[pf.relSlash]; ok && allowed == sel.Sel.Name {
						usedAllowlist[pf.relSlash] = true
						return true
					}
					pos := fset.Position(call.Pos())
					t.Errorf("%s:%d: forbidden direct heal.%s call in internal/health; use Deps.DeletePodHeal / Deps.EvictPodHeal instead",
						pf.relSlash, pos.Line, sel.Sel.Name)
				}
			}
			return true
		})

		if _, ok := allowlist[pf.relSlash]; ok && !hasMarkPodDeleted {
			t.Errorf("%s: allowlisted direct pod-heal primitive must call Census.MarkPodDeleted", pf.relSlash)
		}
	}

	for path := range allowlist {
		if !usedAllowlist[path] {
			t.Errorf("stale allowlist entry in TestNoDirectPodHealBypassInHealth: %s", path)
		}
	}
}

// TestNoPackageGlobalHealStateInDomainTrees forbids package-global
// heal.WithTargetBreaker, heal.RecordTargetHealthy, heal.CheckDryRunAt, and
// heal.IsDryRunContext calls across all domain trees (internal/health,
// internal/integration, internal/node, internal/system, internal/janitor,
// internal/apiserver), preserving internal/healguard's heal.DryRunReason
// contract.
func TestNoPackageGlobalHealStateInDomainTrees(t *testing.T) {
	forbidden := map[string]bool{
		"WithTargetBreaker":   true,
		"RecordTargetHealthy": true,
		"CheckDryRunAt":       true,
		"IsDryRunContext":     true,
	}

	fset, files := walkNonTestGoFiles(t, allDomainTrees...)
	for _, pf := range files {
		healIdent := ""
		for local, impPath := range pf.imports {
			if impPath == healImportPath {
				healIdent = local
				break
			}
		}
		if healIdent == "" {
			continue
		}
		ast.Inspect(pf.ast, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == healIdent && forbidden[sel.Sel.Name] {
				pos := fset.Position(call.Pos())
				t.Errorf("%s:%d: forbidden package-global heal.%s call; use Deps / heal.ResolvePolicy(ctx, ...) instead",
					pf.relSlash, pos.Line, sel.Sel.Name)
			}
			return true
		})
	}
}

// TestNoDefaultHTTPClientInDomainTrees forbids unguarded http.DefaultClient
// references across all domain trees — callers must use a timeout-bounded
// pooled client (e.g. httpx.NewSameOriginClient / httpx.EnsureSameOriginClient).
func TestNoDefaultHTTPClientInDomainTrees(t *testing.T) {
	fset, files := walkNonTestGoFiles(t, allDomainTrees...)
	for _, pf := range files {
		httpIdent := ""
		for local, impPath := range pf.imports {
			if impPath == netHTTPImportPath {
				httpIdent = local
				break
			}
		}
		if httpIdent == "" {
			continue
		}
		ast.Inspect(pf.ast, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == httpIdent && sel.Sel.Name == "DefaultClient" {
				pos := fset.Position(sel.Pos())
				t.Errorf("%s:%d: forbidden http.DefaultClient usage in domain tree; use httpx.NewSameOriginClient / httpx.EnsureSameOriginClient instead",
					pf.relSlash, pos.Line)
			}
			return true
		})
	}
}

// TestWebhookGuardMutationPackagesUseSecurityAllowlist asserts that every
// webhookguard mutation package calls guardstate.IsSecurityAllowlistedObject
// so webhook-never-fail-open / security-critical objects cannot be bypassed.
func TestWebhookGuardMutationPackagesUseSecurityAllowlist(t *testing.T) {
	pkgDirs := []string{
		"internal/apiserver/webhookguard/circuitbreaker",
		"internal/apiserver/webhookguard/celpolicy",
		"internal/apiserver/webhookguard/timeoutclamp",
	}

	for _, pkgDir := range pkgDirs {
		_, files := walkNonTestGoFiles(t, pkgDir)
		found := false
		for _, pf := range files {
			gsIdent := ""
			for local, impPath := range pf.imports {
				if impPath == guardstateImportPath {
					gsIdent = local
					break
				}
			}
			if gsIdent == "" {
				continue
			}
			ast.Inspect(pf.ast, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == gsIdent && sel.Sel.Name == "IsSecurityAllowlistedObject" {
					found = true
				}
				return true
			})
		}
		if !found {
			t.Errorf("webhookguard mutation package %s must call guardstate.IsSecurityAllowlistedObject", pkgDir)
		}
	}
}
