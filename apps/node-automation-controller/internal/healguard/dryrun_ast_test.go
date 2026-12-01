// Package healguard holds a source-level AST guard test ensuring all
// Kubernetes mutating calls (Create, Update, UpdateStatus, Patch,
// Delete, DeleteCollection) in controller domain packages go through
// the centralized dry-run wrappers in internal/platform/heal or
// internal/platform/reap.
//
// The package intentionally ships only a _test.go file — nothing here
// is compiled into the operator binary.
package healguard

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const moduleRoot = "../.."

var scanRoots = []string{
	"internal/apiserver",
	"internal/health",
	"internal/integration",
	"internal/janitor",
	"internal/node",
	"internal/system",
}

// explicitAllowlist lists relative paths (slash-separated, relative to
// apps/node-automation-controller) that are intentionally exempt from
// dry-run wrapping.
var explicitAllowlist = map[string]string{
	"internal/health/watchdogs/security/kms_secret_canary_guard.go": "active KMS encryption canary probe",
}

var mutatingMethods = map[string]bool{
	"Create":           true,
	"Update":           true,
	"UpdateStatus":     true,
	"Patch":            true,
	"Delete":           true,
	"DeleteCollection": true,
}

var nonK8sReceivers = map[string]bool{
	"os":         true,
	"http":       true,
	"cache":      true,
	"metrics":    true,
	"prometheus": true,
	"prom":       true,
	"ledger":     true,
	"state":      true,
	"time":       true,
	"filepath":   true,
	"strings":    true,
	"bytes":      true,
	"fmt":        true,
	"errors":     true,
	"log":        true,
	"slog":       true,
	"reflect":    true,
	"sync":       true,
	"maps":       true,
	"slices":     true,
}

type parsedFile struct {
	relSlash string
	pkgDir   string
	ast      *ast.File
}

func TestNoUnguardedK8sMutations(t *testing.T) {
	fset := token.NewFileSet()
	var files []parsedFile

	for _, root := range scanRoots {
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

			fileAST, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			files = append(files, parsedFile{
				relSlash: relSlash,
				pkgDir:   filepath.ToSlash(filepath.Dir(rel)),
				ast:      fileAST,
			})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}

	if len(files) == 0 {
		t.Fatal("scanned 0 Go files — check scanRoots/moduleRoot")
	}

	pkgFiles := make(map[string][]parsedFile)
	for _, pf := range files {
		pkgFiles[pf.pkgDir] = append(pkgFiles[pf.pkgDir], pf)
	}

	var violations []string
	for pkgDir, group := range pkgFiles {
		_ = pkgDir
		violations = append(violations, scanPackage(fset, group, files)...)
	}

	if len(violations) > 0 {
		slices.Sort(violations)
		t.Fatalf("found %d unguarded Kubernetes mutating call(s) bypassing heal/reap dry-run wrappers:\n  %s",
			len(violations), strings.Join(violations, "\n  "))
	}
}

func scanPackage(fset *token.FileSet, pkgFiles, allFiles []parsedFile) []string {
	thinWrappers := findThinWrappers(pkgFiles)
	guardedFactories := findGuardedFactories(pkgFiles, thinWrappers)
	guardedFields := findGuardedPatchFields(allFiles, thinWrappers)

	var violations []string
	for _, pf := range pkgFiles {
		if _, ok := explicitAllowlist[pf.relSlash]; ok {
			continue
		}
		localWrappers := findLocalThinWrappers(pf.ast, thinWrappers)
		guardedVars := findGuardedFuncVars(pf.ast, thinWrappers, localWrappers)

		var stack []ast.Node
		ast.Inspect(pf.ast, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			stack = append(stack, n)

			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || !mutatingMethods[sel.Sel.Name] {
				return true
			}
			if isNonK8sCall(call, sel) {
				return true
			}
			if isInsideGuardedScope(stack, thinWrappers, localWrappers, guardedVars, guardedFactories, guardedFields) {
				return true
			}

			pos := fset.Position(call.Pos())
			violations = append(violations, pf.relSlash+":"+strconv.Itoa(pos.Line)+" (."+sel.Sel.Name+")")
			return true
		})
	}
	return violations
}

func isNonK8sCall(call *ast.CallExpr, sel *ast.SelectorExpr) bool {
	// All Kubernetes client-go/dynamic/controller-runtime mutating calls
	// take ctx plus at least one resource/name/options argument.
	if len(call.Args) < 2 {
		return true
	}
	if id, ok := sel.X.(*ast.Ident); ok && nonK8sReceivers[id.Name] {
		return true
	}
	// Allow direct Events(...).Create(...) calls as Event creation helpers.
	if sel.Sel.Name == "Create" && containsSelectorCall(sel.X, "Events") {
		return true
	}
	return false
}

func containsSelectorCall(expr ast.Expr, name string) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	if sel.Sel.Name == name {
		return true
	}
	return containsSelectorCall(sel.X, name)
}

func isInsideGuardedScope(
	stack []ast.Node,
	thinWrappers map[string]bool,
	localWrappers map[string]bool,
	guardedVars map[*ast.FuncLit]bool,
	guardedFactories map[string]bool,
	guardedFields map[string]bool,
) bool {
	for i := len(stack) - 1; i >= 0; i-- {
		lit, ok := stack[i].(*ast.FuncLit)
		if !ok {
			continue
		}
		if guardedVars[lit] {
			return true
		}
		for j := i - 1; j >= 0; j-- {
			switch p := stack[j].(type) {
			case *ast.CallExpr:
				if isWrapperCall(p, thinWrappers, localWrappers) && exprContainsNode(p, lit) {
					return true
				}
			case *ast.ReturnStmt:
				if fnName := enclosingFuncName(stack[:j]); fnName != "" && guardedFactories[fnName] {
					return true
				}
			case *ast.KeyValueExpr:
				if key, ok := p.Key.(*ast.Ident); ok && guardedFields[key.Name] && exprContainsNode(p, lit) {
					return true
				}
			case *ast.FuncDecl, *ast.FuncLit:
				j = -1
			}
		}
	}
	return false
}

func enclosingFuncName(stack []ast.Node) string {
	for i := len(stack) - 1; i >= 0; i-- {
		if fd, ok := stack[i].(*ast.FuncDecl); ok {
			return fd.Name.Name
		}
		if _, ok := stack[i].(*ast.FuncLit); ok {
			return ""
		}
	}
	return ""
}

func exprContainsNode(root, target ast.Node) bool {
	found := false
	ast.Inspect(root, func(n ast.Node) bool {
		if n == target {
			found = true
			return false
		}
		return !found
	})
	return found
}

func isWrapperCall(call *ast.CallExpr, thinWrappers, localWrappers map[string]bool) bool {
	if isSanctionedWrapperCall(call) {
		return true
	}
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return thinWrappers[fn.Name] || localWrappers[fn.Name]
	case *ast.SelectorExpr:
		return thinWrappers[fn.Sel.Name]
	}
	return false
}

func isSanctionedWrapperCall(call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	fn := sel.Sel.Name
	switch pkg.Name {
	case "heal":
		return fn == "PatchObject" ||
			fn == "DeleteObject" ||
			fn == "CreateObject" ||
			fn == "ForceDeletePod" ||
			fn == "FirstSeenPersisted" ||
			fn == "ClearPersistedFirstSeen" ||
			strings.HasPrefix(fn, "DeletePod") ||
			strings.HasPrefix(fn, "EvictPod") ||
			strings.HasPrefix(fn, "StampPersisted")
	case "reap":
		return fn == "Sweep"
	default:
		return false
	}
}

// findThinWrappers identifies package-level functions/methods that accept
// a callback parameter and pass it directly to a sanctioned heal.* call.
func findThinWrappers(pkgFiles []parsedFile) map[string]bool {
	out := make(map[string]bool)
	for _, pf := range pkgFiles {
		for _, decl := range pf.ast.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Type.Params == nil {
				continue
			}
			paramNames := funcParamNames(fd.Type.Params)
			if len(paramNames) == 0 {
				continue
			}
			if bodyPassesParamToSanctioned(fd.Body, paramNames) {
				out[fd.Name.Name] = true
			}
		}
	}
	return out
}

// findLocalThinWrappers identifies local closures (e.g. patchViaHeal := func(..., fn ...))
// that pass a callback parameter directly to a sanctioned heal.* call.
func findLocalThinWrappers(fileAST *ast.File, thinWrappers map[string]bool) map[string]bool {
	out := make(map[string]bool)
	ast.Inspect(fileAST, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
			return true
		}
		id, ok := as.Lhs[0].(*ast.Ident)
		if !ok {
			return true
		}
		lit, ok := as.Rhs[0].(*ast.FuncLit)
		if !ok || lit.Type.Params == nil {
			return true
		}
		paramNames := funcParamNames(lit.Type.Params)
		if len(paramNames) == 0 {
			return true
		}
		if bodyPassesParamToSanctioned(lit.Body, paramNames) {
			out[id.Name] = true
		}
		return true
	})
	_ = thinWrappers
	return out
}

func funcParamNames(params *ast.FieldList) map[string]bool {
	names := make(map[string]bool)
	for _, f := range params.List {
		if _, isFunc := f.Type.(*ast.FuncType); !isFunc {
			continue
		}
		for _, n := range f.Names {
			names[n.Name] = true
		}
	}
	return names
}

func bodyPassesParamToSanctioned(body *ast.BlockStmt, paramNames map[string]bool) bool {
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || !isSanctionedWrapperCall(call) {
			return !found
		}
		for _, arg := range call.Args {
			if id, ok := arg.(*ast.Ident); ok && paramNames[id.Name] {
				found = true
				return false
			}
		}
		return !found
	})
	return found
}

// findGuardedFuncVars finds local variables assigned a *ast.FuncLit where
// every reference to the variable is as an argument to a sanctioned wrapper.
func findGuardedFuncVars(fileAST *ast.File, thinWrappers, localWrappers map[string]bool) map[*ast.FuncLit]bool {
	out := make(map[*ast.FuncLit]bool)
	ast.Inspect(fileAST, func(n ast.Node) bool {
		fd, ok := n.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			return true
		}
		assigned := make(map[string]*ast.FuncLit)
		ast.Inspect(fd.Body, func(inner ast.Node) bool {
			as, ok := inner.(*ast.AssignStmt)
			if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
				return true
			}
			id, ok := as.Lhs[0].(*ast.Ident)
			if !ok {
				return true
			}
			if lit, ok := as.Rhs[0].(*ast.FuncLit); ok {
				assigned[id.Name] = lit
			}
			return true
		})
		for name, lit := range assigned {
			if allRefsAreWrapperArgs(fd.Body, name, thinWrappers, localWrappers) {
				out[lit] = true
			}
		}
		return false
	})
	return out
}

func allRefsAreWrapperArgs(body *ast.BlockStmt, varName string, thinWrappers, localWrappers map[string]bool) bool {
	var stack []ast.Node
	usedInWrapper := false
	unguardedUse := false

	ast.Inspect(body, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)

		id, ok := n.(*ast.Ident)
		if !ok || id.Name != varName {
			return true
		}
		// Skip the LHS of the assignment itself.
		if len(stack) >= 2 {
			if as, ok := stack[len(stack)-2].(*ast.AssignStmt); ok && as.Lhs[0] == id {
				return true
			}
		}
		// Must be an argument to a wrapper call.
		if len(stack) >= 2 {
			if call, ok := stack[len(stack)-2].(*ast.CallExpr); ok && isWrapperCall(call, thinWrappers, localWrappers) {
				for _, arg := range call.Args {
					if arg == id {
						usedInWrapper = true
						return true
					}
				}
			}
		}
		unguardedUse = true
		return false
	})

	return usedInWrapper && !unguardedUse
}

// findGuardedFactories finds package helpers that return a *ast.FuncLit and
// whose every call site in the package is passed directly to a wrapper call.
func findGuardedFactories(pkgFiles []parsedFile, thinWrappers map[string]bool) map[string]bool {
	candidates := make(map[string]bool)
	for _, pf := range pkgFiles {
		for _, decl := range pf.ast.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Type.Results == nil {
				continue
			}
			for _, r := range fd.Type.Results.List {
				if _, isFunc := r.Type.(*ast.FuncType); isFunc {
					candidates[fd.Name.Name] = true
				}
			}
		}
	}

	guarded := make(map[string]bool)
	for name := range candidates {
		calledInWrapper := false
		unguardedCall := false
		for _, pf := range pkgFiles {
			var stack []ast.Node
			ast.Inspect(pf.ast, func(n ast.Node) bool {
				if n == nil {
					stack = stack[:len(stack)-1]
					return true
				}
				stack = append(stack, n)
				call, ok := n.(*ast.CallExpr)
				if !ok || callName(call) != name {
					return true
				}
				if len(stack) >= 2 {
					if parent, ok := stack[len(stack)-2].(*ast.CallExpr); ok && isWrapperCall(parent, thinWrappers, nil) {
						calledInWrapper = true
						return true
					}
				}
				unguardedCall = true
				return false
			})
		}
		if calledInWrapper && !unguardedCall {
			guarded[name] = true
		}
	}
	return guarded
}

// findGuardedPatchFields finds struct closure fields (like patchFn or
// WebhookConfigView.Patch) whose every invocation across all scanned files
// occurs inside a sanctioned heal.* wrapper.
func findGuardedPatchFields(allFiles []parsedFile, thinWrappers map[string]bool) map[string]bool {
	fieldNames := []string{"patchFn", "Patch"}
	guarded := make(map[string]bool)

	for _, field := range fieldNames {
		called := false
		unguarded := false
		for _, pf := range allFiles {
			var stack []ast.Node
			ast.Inspect(pf.ast, func(n ast.Node) bool {
				if n == nil {
					stack = stack[:len(stack)-1]
					return true
				}
				stack = append(stack, n)
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != field {
					return true
				}
				// For "Patch", only match 3-arg WebhookConfigView.Patch(ctx, pt, payload)
				// calls, not 5-arg client-go Patch(ctx, name, pt, payload, opts).
				if field == "Patch" && len(call.Args) != 3 {
					return true
				}
				called = true
				if !hasEnclosingWrapper(stack, thinWrappers) {
					unguarded = true
					return false
				}
				return true
			})
		}
		if called && !unguarded {
			guarded[field] = true
		}
	}
	return guarded
}

func hasEnclosingWrapper(stack []ast.Node, thinWrappers map[string]bool) bool {
	for i := len(stack) - 1; i >= 0; i-- {
		lit, ok := stack[i].(*ast.FuncLit)
		if !ok {
			continue
		}
		for j := i - 1; j >= 0; j-- {
			switch p := stack[j].(type) {
			case *ast.CallExpr:
				if isWrapperCall(p, thinWrappers, nil) && exprContainsNode(p, lit) {
					return true
				}
			case *ast.FuncDecl, *ast.FuncLit:
				j = -1
			}
		}
	}
	return false
}

func callName(call *ast.CallExpr) string {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return fn.Name
	case *ast.SelectorExpr:
		return fn.Sel.Name
	}
	return ""
}
