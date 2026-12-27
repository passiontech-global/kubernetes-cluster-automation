// Package healguard holds a source-level AST guard test ensuring all
// Kubernetes mutating calls (Create, Update, UpdateStatus, UpdateApproval,
// Patch, Delete, DeleteCollection, DeleteAllOf, CreateOrUpdate,
// CreateOrPatch, and kube.TaintNode/UntaintNode/PatchNodeLabels/
// PodMergePatcher) in controller domain packages go through the
// centralized dry-run wrappers in internal/platform/heal.
//
// The package intentionally ships only a _test.go file — nothing here
// is compiled into the operator binary.
package healguard

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	moduleRoot         = "../.."
	moduleImportPrefix = "github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/"

	healImportPath = moduleImportPrefix + "internal/platform/heal"
	kubeImportPath = moduleImportPrefix + "internal/platform/kube"
	reapImportPath = moduleImportPrefix + "internal/platform/reap"
)

var scanRoots = []string{
	"internal/apiserver",
	"internal/health",
	"internal/integration",
	"internal/janitor",
	"internal/node",
	"internal/platform/helmprune",
	"internal/system",
}

// explicitAllowlist lists relative paths (slash-separated, relative to
// apps/node-automation-controller) that are intentionally exempt from
// dry-run wrapping.
var explicitAllowlist = map[string]string{}

var mutatingMethods = map[string]bool{
	"Create":           true,
	"Update":           true,
	"UpdateStatus":     true,
	"UpdateApproval":   true,
	"Patch":            true,
	"Delete":           true,
	"DeleteCollection": true,
	"DeleteAllOf":      true,
	"CreateOrUpdate":   true,
	"CreateOrPatch":    true,
	"Evict":            true,
	"EvictV1":          true,
}

var kubeNodeMutatingHelpers = map[string]bool{
	"TaintNode":       true,
	"UntaintNode":     true,
	"PatchNodeLabels": true,
	"PodMergePatcher": true,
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
	imports  map[string]string // local ident -> import path
}

type pkgAnalysis struct {
	thinWrappers map[string]map[int]bool // func/method name -> guarded callback param indices
	factories    map[string]bool         // func/method name returning guarded FuncLit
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
				imports:  fileImportMap(fileAST),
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

	violations := scanAllFiles(fset, files)
	if len(violations) > 0 {
		slices.Sort(violations)
		t.Fatalf("found %d unguarded Kubernetes mutating call(s) bypassing heal/reap dry-run wrappers:\n  %s",
			len(violations), strings.Join(violations, "\n  "))
	}
}

func scanAllFiles(fset *token.FileSet, files []parsedFile) []string {
	pkgFiles := make(map[string][]parsedFile)
	for _, pf := range files {
		pkgFiles[pf.pkgDir] = append(pkgFiles[pf.pkgDir], pf)
	}

	pkgAnalyses := make(map[string]pkgAnalysis, len(pkgFiles))
	for pkgDir, group := range pkgFiles {
		tw := findThinWrappers(group)
		pkgAnalyses[pkgDir] = pkgAnalysis{
			thinWrappers: tw,
			factories:    findGuardedFactories(group, tw),
		}
	}

	guardedFieldsByPkg := findGuardedPatchFields(files, pkgAnalyses)

	var violations []string
	for pkgDir, group := range pkgFiles {
		pa := pkgAnalyses[pkgDir]
		violations = append(violations, scanPackage(fset, group, pa.thinWrappers, pa.factories, guardedFieldsByPkg[pkgDir])...)
	}
	return violations
}

func fileImportMap(f *ast.File) map[string]string {
	out := make(map[string]string, len(f.Imports))
	for _, imp := range f.Imports {
		if imp.Path == nil {
			continue
		}
		impPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		var local string
		if imp.Name != nil {
			local = imp.Name.Name
		} else {
			local = path.Base(impPath)
		}
		if local != "_" && local != "." {
			out[local] = impPath
		}
	}
	return out
}

func scanPackage(
	fset *token.FileSet,
	pkgFiles []parsedFile,
	thinWrappers map[string]map[int]bool,
	guardedFactories map[string]bool,
	guardedFields map[string]bool,
) []string {
	var violations []string
	for _, pf := range pkgFiles {
		if _, ok := explicitAllowlist[pf.relSlash]; ok {
			continue
		}
		localWrappers := findLocalThinWrappers(pf)
		guardedVars := findGuardedFuncVars(pf, thinWrappers, localWrappers)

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
			if !ok {
				return true
			}

			isK8sMethod := mutatingMethods[sel.Sel.Name] && !isNonK8sCall(call, sel)
			isKubeHelper := isKubeMutatingHelperCall(pf, sel)
			if !isK8sMethod && !isKubeHelper {
				return true
			}

			fd := enclosingFuncDecl(stack)
			if isInsideGuardedScope(pf, stack, thinWrappers, localWrappers[fd], guardedVars[fd], guardedFactories, guardedFields) {
				return true
			}

			pos := fset.Position(call.Pos())
			label := "." + sel.Sel.Name
			if isKubeHelper {
				label = "kube." + sel.Sel.Name
			}
			violations = append(violations, pf.relSlash+":"+strconv.Itoa(pos.Line)+" ("+label+")")
			return true
		})
	}
	return violations
}

func isKubeMutatingHelperCall(pf parsedFile, sel *ast.SelectorExpr) bool {
	if !kubeNodeMutatingHelpers[sel.Sel.Name] {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	return pf.imports[id.Name] == kubeImportPath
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

func enclosingFuncDecl(stack []ast.Node) *ast.FuncDecl {
	for i := len(stack) - 1; i >= 0; i-- {
		if fd, ok := stack[i].(*ast.FuncDecl); ok {
			return fd
		}
	}
	return nil
}

func isInsideGuardedScope(
	pf parsedFile,
	stack []ast.Node,
	thinWrappers map[string]map[int]bool,
	localWrappers map[string]map[int]bool,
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
				if isCallbackArg(pf, p, lit, thinWrappers, localWrappers) {
					return true
				}
			case *ast.ReturnStmt:
				if fnName := enclosingFuncName(stack[:j]); fnName != "" && guardedFactories[fnName] &&
					slices.Contains(p.Results, ast.Expr(lit)) {
					return true
				}
			case *ast.KeyValueExpr:
				if key, ok := p.Key.(*ast.Ident); ok && p.Value == lit {
					if guardedFields[key.Name] || isSanctionedCallbackField(pf, stack[:j], key.Name) {
						return true
					}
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

// isCallbackArg reports whether node is passed directly in the callback
// argument position of a sanctioned wrapper, thin wrapper, or local wrapper.
func isCallbackArg(
	pf parsedFile,
	call *ast.CallExpr,
	node ast.Expr,
	thinWrappers map[string]map[int]bool,
	localWrappers map[string]map[int]bool,
) bool {
	if sanctionedIdx, ok := sanctionedCallbackIndices(pf, call); ok {
		for idx := range sanctionedIdx {
			if idx >= 0 && idx < len(call.Args) && call.Args[idx] == node {
				return true
			}
		}
		return false
	}

	if indices := wrapperCallbackIndices(call, thinWrappers, localWrappers); len(indices) > 0 {
		for idx := range indices {
			if idx >= 0 && idx < len(call.Args) && call.Args[idx] == node {
				return true
			}
		}
	}
	return false
}

func wrapperCallbackIndices(
	call *ast.CallExpr,
	thinWrappers map[string]map[int]bool,
	localWrappers map[string]map[int]bool,
) map[int]bool {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		if idx, ok := localWrappers[fn.Name]; ok {
			return idx
		}
		return thinWrappers[fn.Name]
	case *ast.SelectorExpr:
		return thinWrappers[fn.Sel.Name]
	}
	return nil
}

// sanctionedCallbackIndices returns the argument indices that hold the
// guarded callback for sanctioned heal wrappers.
func sanctionedCallbackIndices(pf parsedFile, call *ast.CallExpr) (map[int]bool, bool) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return nil, false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok {
		return nil, false
	}
	impPath := pf.imports[pkg.Name]
	fn := sel.Sel.Name
	if impPath == healImportPath {
		switch {
		case fn == "PatchObject" || fn == "DeleteObject" || fn == "CreateObject":
			return map[int]bool{2: true}, true
		case strings.HasPrefix(fn, "StampPersisted"):
			return map[int]bool{2: true}, true
		case fn == "ForceDeletePod" || strings.HasPrefix(fn, "DeletePod") || strings.HasPrefix(fn, "EvictPod"):
			return nil, true
		}
	}
	if impPath == reapImportPath && fn == "DeleteObjectAdapter" {
		return map[int]bool{2: true}, true
	}
	return nil, false
}

// isSanctionedCallbackField reports whether fieldName: funcLit is passed directly
// as PatchFn/StampFn in the WorkloadPatchOpts arg of heal.WorkloadPatchAndStamp.
func isSanctionedCallbackField(pf parsedFile, ancestors []ast.Node, fieldName string) bool {
	if (fieldName != "PatchFn" && fieldName != "StampFn") || len(ancestors) < 2 {
		return false
	}
	cl, ok := ancestors[len(ancestors)-1].(*ast.CompositeLit)
	if !ok {
		return false
	}
	call, ok := ancestors[len(ancestors)-2].(*ast.CallExpr)
	if !ok || len(call.Args) < 2 || call.Args[1] != cl {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	return pf.imports[pkg.Name] == healImportPath && sel.Sel.Name == "WorkloadPatchAndStamp"
}

// findThinWrappers identifies package-level functions/methods that accept
// a callback parameter whose every use in the body passes it directly as the
// callback argument of a sanctioned heal/reap call.
func findThinWrappers(pkgFiles []parsedFile) map[string]map[int]bool {
	out := make(map[string]map[int]bool)
	conflicted := make(map[string]bool)
	for _, pf := range pkgFiles {
		for _, decl := range pf.ast.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil || fd.Type.Params == nil {
				continue
			}
			paramIndices := funcParamIndices(fd.Type.Params)
			if len(paramIndices) == 0 {
				continue
			}
			guarded := guardedCallbackParams(pf, fd.Body, paramIndices)
			name := fd.Name.Name
			if len(guarded) == 0 {
				// If another declaration in the same package shares this name
				// without being a thin wrapper, do not treat the name as guarded.
				if _, exists := out[name]; exists {
					delete(out, name)
					conflicted[name] = true
				}
				continue
			}
			if conflicted[name] {
				continue
			}
			if prev, exists := out[name]; exists {
				// Keep only parameter indices guarded in all overloads/methods of this name.
				merged := intersectIntSets(prev, guarded)
				if len(merged) == 0 {
					delete(out, name)
					conflicted[name] = true
				} else {
					out[name] = merged
				}
				continue
			}
			out[name] = guarded
		}
	}
	return out
}

// findLocalThinWrappers identifies local closures scoped per FuncDecl
// (e.g. patchViaHeal := func(..., fn ...)) whose callback parameter is only
// passed as a callback argument to a sanctioned heal/reap call, and whose
// closure identifier is only invoked (never aliased/escaped).
func findLocalThinWrappers(pf parsedFile) map[*ast.FuncDecl]map[string]map[int]bool {
	out := make(map[*ast.FuncDecl]map[string]map[int]bool)
	for _, decl := range pf.ast.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		assignCount := countAssignmentsInBlock(fd.Body)
		candidates := make(map[string]map[int]bool)
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			as, ok := n.(*ast.AssignStmt)
			if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
				return true
			}
			id, ok := as.Lhs[0].(*ast.Ident)
			if !ok || assignCount[id.Name] != 1 {
				return true
			}
			lit, ok := as.Rhs[0].(*ast.FuncLit)
			if !ok || lit.Type.Params == nil {
				return true
			}
			paramIndices := funcParamIndices(lit.Type.Params)
			if len(paramIndices) == 0 {
				return true
			}
			if guarded := guardedCallbackParams(pf, lit.Body, paramIndices); len(guarded) > 0 &&
				allIdentRefsAreCalls(fd.Body, id.Name) {
				candidates[id.Name] = guarded
			}
			return true
		})
		if len(candidates) > 0 {
			out[fd] = candidates
		}
	}
	return out
}

func intersectIntSets(a, b map[int]bool) map[int]bool {
	out := make(map[int]bool)
	for k := range a {
		if b[k] {
			out[k] = true
		}
	}
	return out
}

func funcParamIndices(params *ast.FieldList) map[string]int {
	indices := make(map[string]int)
	idx := 0
	for _, f := range params.List {
		_, isFunc := f.Type.(*ast.FuncType)
		if len(f.Names) == 0 {
			idx++
			continue
		}
		for _, n := range f.Names {
			if isFunc && n.Name != "_" {
				indices[n.Name] = idx
			}
			idx++
		}
	}
	return indices
}

func guardedCallbackParams(pf parsedFile, body *ast.BlockStmt, paramIndices map[string]int) map[int]bool {
	out := make(map[int]bool)
	for name, idx := range paramIndices {
		if allIdentRefsAreSanctionedCallbackArgs(pf, body, name) {
			out[idx] = true
		}
	}
	return out
}

func allIdentRefsAreSanctionedCallbackArgs(pf parsedFile, body *ast.BlockStmt, paramName string) bool {
	var stack []ast.Node
	usedInSanctioned := false
	unguarded := false

	ast.Inspect(body, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)

		id, ok := n.(*ast.Ident)
		if !ok || id.Name != paramName {
			return true
		}
		if len(stack) >= 2 {
			if call, ok := stack[len(stack)-2].(*ast.CallExpr); ok {
				if isCallbackArg(pf, call, id, nil, nil) {
					usedInSanctioned = true
					return true
				}
			}
		}
		unguarded = true
		return false
	})

	return usedInSanctioned && !unguarded
}

func allIdentRefsAreCalls(body *ast.BlockStmt, varName string) bool {
	var stack []ast.Node
	okUse := true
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
		if len(stack) >= 2 {
			if as, ok := stack[len(stack)-2].(*ast.AssignStmt); ok && slices.Contains(as.Lhs, ast.Expr(id)) {
				return true
			}
			if call, ok := stack[len(stack)-2].(*ast.CallExpr); ok && call.Fun == id {
				return true
			}
		}
		okUse = false
		return false
	})
	return okUse
}

func countAssignmentsInBlock(body *ast.BlockStmt) map[string]int {
	counts := make(map[string]int)
	ast.Inspect(body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for _, lhs := range as.Lhs {
			if id, ok := lhs.(*ast.Ident); ok {
				counts[id.Name]++
			}
		}
		return true
	})
	return counts
}

// findGuardedFuncVars finds local variables scoped per FuncDecl assigned once to
// a *ast.FuncLit where every reference to the variable is as a callback
// argument to a sanctioned/thin wrapper.
func findGuardedFuncVars(
	pf parsedFile,
	thinWrappers map[string]map[int]bool,
	localWrappers map[*ast.FuncDecl]map[string]map[int]bool,
) map[*ast.FuncDecl]map[*ast.FuncLit]bool {
	out := make(map[*ast.FuncDecl]map[*ast.FuncLit]bool)
	for _, decl := range pf.ast.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || fd.Body == nil {
			continue
		}
		assignCount := countAssignmentsInBlock(fd.Body)
		assigned := make(map[string]*ast.FuncLit)
		ast.Inspect(fd.Body, func(inner ast.Node) bool {
			as, ok := inner.(*ast.AssignStmt)
			if !ok || len(as.Lhs) != 1 || len(as.Rhs) != 1 {
				return true
			}
			id, ok := as.Lhs[0].(*ast.Ident)
			if !ok || assignCount[id.Name] != 1 {
				return true
			}
			if lit, ok := as.Rhs[0].(*ast.FuncLit); ok {
				assigned[id.Name] = lit
			}
			return true
		})
		for name, lit := range assigned {
			if allRefsAreWrapperArgs(pf, fd.Body, name, thinWrappers, localWrappers[fd]) {
				if out[fd] == nil {
					out[fd] = make(map[*ast.FuncLit]bool)
				}
				out[fd][lit] = true
			}
		}
	}
	return out
}

func allRefsAreWrapperArgs(
	pf parsedFile,
	body *ast.BlockStmt,
	varName string,
	thinWrappers map[string]map[int]bool,
	localWrappers map[string]map[int]bool,
) bool {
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
		// Must be in the callback argument position of a wrapper call.
		if len(stack) >= 2 {
			if call, ok := stack[len(stack)-2].(*ast.CallExpr); ok && isCallbackArg(pf, call, id, thinWrappers, localWrappers) {
				usedInWrapper = true
				return true
			}
		}
		unguardedUse = true
		return false
	})

	return usedInWrapper && !unguardedUse
}

// findGuardedFactories finds package helpers that return a *ast.FuncLit and
// whose every call site in the package is passed directly as a callback
// argument to a wrapper call.
func findGuardedFactories(pkgFiles []parsedFile, thinWrappers map[string]map[int]bool) map[string]bool {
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
			localWrappers := findLocalThinWrappers(pf)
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
					if parent, ok := stack[len(stack)-2].(*ast.CallExpr); ok {
						fd := enclosingFuncDecl(stack)
						if isCallbackArg(pf, parent, call, thinWrappers, localWrappers[fd]) {
							calledInWrapper = true
							return true
						}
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

type patchFieldShape struct {
	counts      map[int]bool
	hasVariadic bool
	variadicMin int
}

func funcLitArgShape(lit *ast.FuncLit) (count int, variadic bool) {
	if lit == nil || lit.Type == nil || lit.Type.Params == nil {
		return 0, false
	}
	fields := lit.Type.Params.List
	for i, f := range fields {
		n := len(f.Names)
		if n == 0 {
			n = 1
		}
		if i == len(fields)-1 {
			if _, ok := f.Type.(*ast.Ellipsis); ok {
				variadic = true
				continue
			}
		}
		count += n
	}
	return count, variadic
}

func fileImportsPkgDir(pf parsedFile, targetPkgDir string) bool {
	want := moduleImportPrefix + targetPkgDir
	for _, impPath := range pf.imports {
		if impPath == want {
			return true
		}
	}
	return false
}

// findGuardedPatchFields finds struct closure fields (like patchFn or
// WebhookConfigView.Patch) scoped per defining package whose every matching
// invocation across the defining package (and its importers for exported
// fields) occurs directly inside a sanctioned heal.* wrapper callback.
func findGuardedPatchFields(allFiles []parsedFile, pkgAnalyses map[string]pkgAnalysis) map[string]map[string]bool {
	trackFields := map[string]bool{
		"patchFn": true,
		"Patch":   true,
	}

	shapesByPkg := make(map[string]map[string]*patchFieldShape)
	for _, pf := range allFiles {
		ast.Inspect(pf.ast, func(n ast.Node) bool {
			kv, ok := n.(*ast.KeyValueExpr)
			if !ok {
				return true
			}
			key, ok := kv.Key.(*ast.Ident)
			if !ok || !trackFields[key.Name] {
				return true
			}
			lit, ok := kv.Value.(*ast.FuncLit)
			if !ok {
				return true
			}
			if shapesByPkg[pf.pkgDir] == nil {
				shapesByPkg[pf.pkgDir] = make(map[string]*patchFieldShape)
			}
			sh := shapesByPkg[pf.pkgDir][key.Name]
			if sh == nil {
				sh = &patchFieldShape{counts: make(map[int]bool)}
				shapesByPkg[pf.pkgDir][key.Name] = sh
			}
			cnt, variadic := funcLitArgShape(lit)
			if variadic {
				if !sh.hasVariadic || cnt < sh.variadicMin {
					sh.variadicMin = cnt
				}
				sh.hasVariadic = true
			} else {
				sh.counts[cnt] = true
			}
			return true
		})
	}

	guarded := make(map[string]map[string]bool)
	for defPkgDir, fieldShapes := range shapesByPkg {
		for field, sh := range fieldShapes {
			exported := ast.IsExported(field)
			called := false
			unguarded := false
			for _, pf := range allFiles {
				if pf.pkgDir != defPkgDir && (!exported || !fileImportsPkgDir(pf, defPkgDir)) {
					continue
				}
				pa := pkgAnalyses[pf.pkgDir]
				localWrappers := findLocalThinWrappers(pf)
				var stack []ast.Node
				ast.Inspect(pf.ast, func(n ast.Node) bool {
					if n == nil {
						stack = stack[:len(stack)-1]
						return true
					}
					stack = append(stack, n)
					sel, ok := n.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != field {
						return true
					}
					// Must be the Fun of a CallExpr (reject aliasing cfg.Patch or p.patchFn as a value).
					if len(stack) < 2 {
						unguarded = true
						return false
					}
					call, isCallFun := stack[len(stack)-2].(*ast.CallExpr)
					if !isCallFun || call.Fun != sel {
						unguarded = true
						return false
					}
					matchesShape := sh.counts[len(call.Args)] || (sh.hasVariadic && len(call.Args) >= sh.variadicMin)
					if !matchesShape {
						return true
					}
					called = true
					fd := enclosingFuncDecl(stack)
					if !hasEnclosingWrapper(pf, stack, pa.thinWrappers, localWrappers[fd]) {
						unguarded = true
						return false
					}
					return true
				})
				if unguarded {
					break
				}
			}
			if called && !unguarded {
				if guarded[defPkgDir] == nil {
					guarded[defPkgDir] = make(map[string]bool)
				}
				guarded[defPkgDir][field] = true
			}
		}
	}
	return guarded
}

func hasEnclosingWrapper(
	pf parsedFile,
	stack []ast.Node,
	thinWrappers map[string]map[int]bool,
	localWrappers map[string]map[int]bool,
) bool {
	for i := len(stack) - 1; i >= 0; i-- {
		lit, ok := stack[i].(*ast.FuncLit)
		if !ok {
			continue
		}
		for j := i - 1; j >= 0; j-- {
			switch p := stack[j].(type) {
			case *ast.CallExpr:
				if isCallbackArg(pf, p, lit, thinWrappers, localWrappers) {
					return true
				}
			case *ast.KeyValueExpr:
				if key, ok := p.Key.(*ast.Ident); ok && p.Value == lit &&
					isSanctionedCallbackField(pf, stack[:j], key.Name) {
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

func TestDryrunASTGuardSoundness(t *testing.T) {
	fset := token.NewFileSet()
	parseSnippet := func(relSlash, src string) parsedFile {
		t.Helper()
		f, err := parser.ParseFile(fset, relSlash, src, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", relSlash, err)
		}
		return parsedFile{
			relSlash: relSlash,
			pkgDir:   filepath.ToSlash(filepath.Dir(relSlash)),
			ast:      f,
			imports:  fileImportMap(f),
		}
	}

	t.Run("catches DeleteAllOf, CreateOrUpdate, CreateOrPatch, and health kube helpers", func(t *testing.T) {
		files := []parsedFile{
			parseSnippet("internal/health/example/bad.go", `package example
import (
	"context"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)
func bad(ctx context.Context, c any) {
	c.DeleteAllOf(ctx, nil)
	c.CreateOrUpdate(ctx, nil, nil, nil)
	c.CreateOrPatch(ctx, nil, nil, nil)
	kube.TaintNode(ctx, nil, "n1", "k", "v", "")
	kube.UntaintNode(ctx, nil, "n1", "k")
	kube.PatchNodeLabels(ctx, nil, "n1", nil)
	kube.PodMergePatcher(nil, nil)
}
`),
		}
		got := scanAllFiles(fset, files)
		if len(got) != 7 {
			t.Fatalf("expected 7 violations, got %d: %v", len(got), got)
		}
	})

	t.Run("does not exempt nested FuncLit in non-callback arg or fake heal import", func(t *testing.T) {
		files := []parsedFile{
			parseSnippet("internal/health/example/nested.go", `package example
import (
	"context"
	h "`+healImportPath+`"
	fakeheal "example.com/fake/heal"
)
func bad(ctx context.Context, cs any) {
	h.PatchObject(ctx, h.MutationOpts{
		Obj: func() any { cs.Patch(ctx, "n", nil, nil, nil); return nil }(),
	}, func(pctx context.Context) error {
		cs.Patch(pctx, "n", nil, nil, nil)
		return nil
	})
	fakeheal.PatchObject(ctx, nil, func(pctx context.Context) error {
		cs.Delete(pctx, "n", nil)
		return nil
	})
}
`),
		}
		got := scanAllFiles(fset, files)
		if len(got) != 2 {
			t.Fatalf("expected 2 violations (nested IIFE + fake heal), got %d: %v", len(got), got)
		}
	})

	t.Run("local thin wrapper and reassigned func var do not leak", func(t *testing.T) {
		files := []parsedFile{
			parseSnippet("internal/health/example/scope.go", `package example
import (
	"context"
	h "`+healImportPath+`"
)
func one(ctx context.Context, cs any) {
	wrap := func(fn func(context.Context) error) {
		h.PatchObject(ctx, h.MutationOpts{}, fn)
	}
	wrap(func(pctx context.Context) error {
		cs.Patch(pctx, "n", nil, nil, nil)
		return nil
	})
}
func two(ctx context.Context, cs any) {
	wrap := func(fn func(context.Context) error) {
		_ = fn(ctx)
	}
	wrap(func(pctx context.Context) error {
		cs.Patch(pctx, "n", nil, nil, nil)
		return nil
	})
	v := func(pctx context.Context) error {
		cs.Delete(pctx, "n", nil)
		return nil
	}
	v = func(pctx context.Context) error { return nil }
	h.PatchObject(ctx, h.MutationOpts{}, v)
}
`),
		}
		got := scanAllFiles(fset, files)
		if len(got) != 2 {
			t.Fatalf("expected 2 violations (unwrapped local wrap + reassigned var), got %d: %v", len(got), got)
		}
	})

	t.Run("catches EvictV1 and Evict outside heal.EvictPod", func(t *testing.T) {
		files := []parsedFile{
			parseSnippet("internal/node/example/evict_bad.go", `package example
import "context"
func bad(ctx context.Context, cs any) {
	_ = cs.EvictV1(ctx, nil)
	_ = cs.Evict(ctx, nil)
}
`),
		}
		got := scanAllFiles(fset, files)
		if len(got) != 2 {
			t.Fatalf("expected 2 violations (EvictV1 + Evict), got %d: %v", len(got), got)
		}
	})

	t.Run("catches UpdateApproval and unwrapped reap.Sweep callbacks", func(t *testing.T) {
		files := []parsedFile{
			parseSnippet("internal/node/example/bad.go", `package example
import (
	"context"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/reap"
)
func bad(ctx context.Context, cs any) {
	cs.UpdateApproval(ctx, "csr-1", nil, nil)
	reap.Sweep(ctx, nil, []string{"x"}, reap.Options[string]{
		Delete: func(ctx context.Context, s string) error {
			return cs.Delete(ctx, s, nil)
		},
	})
}
`),
		}
		got := scanAllFiles(fset, files)
		if len(got) != 2 {
			t.Fatalf("expected 2 violations (UpdateApproval + unwrapped reap.Sweep Delete), got %d: %v", len(got), got)
		}
	})

	t.Run("does not leak guarded Patch field across packages or non-3-arg signatures", func(t *testing.T) {
		files := []parsedFile{
			parseSnippet("internal/apiserver/webhookguard/guardstate/webhooks.go", `package guardstate
import (
	"context"
	h "`+healImportPath+`"
)
type View struct{ Patch func(context.Context, int, []byte) error }
func makeView(cs any) View {
	return View{
		Patch: func(ctx context.Context, pt int, b []byte) error {
			return cs.Patch(ctx, "wh", pt, b, nil)
		},
	}
}
func callWrapped(ctx context.Context, v View) {
	h.PatchObject(ctx, h.MutationOpts{}, func(pctx context.Context) error {
		return v.Patch(pctx, 1, nil)
	})
}
`),
			parseSnippet("internal/health/example/unguarded_patch_field.go", `package example
import "context"
type evil struct{ Patch func(context.Context) error }
type evil3 struct{ Patch func(context.Context, int, []byte) error }
func bad(ctx context.Context, cs any) {
	e := evil{
		Patch: func(pctx context.Context) error {
			return cs.Delete(pctx, "p", nil)
		},
	}
	_ = e.Patch(ctx)
	e3 := evil3{
		Patch: func(pctx context.Context, _ int, _ []byte) error {
			return cs.Delete(pctx, "p2", nil)
		},
	}
	_ = e3
}
`),
		}
		got := scanAllFiles(fset, files)
		if len(got) != 2 {
			t.Fatalf("expected 2 violations (1-arg unguarded Patch + uncalled cross-pkg 3-arg Patch), got %d: %v", len(got), got)
		}
	})
}

var kineSQLWriteMethods = map[string]bool{
	"CompactChunk":          true,
	"VacuumAnalyze":         true,
	"DropIndexConcurrently": true,
	"ReindexConcurrently":   true,
}

// TestKineCNPGSQLWritesDryRunGuarded ensures all PostgreSQL write operations in
// internal/health/datastore/kinecnpg remain gated on heal.DryRunReason +
// CheckDryRun* + HealAllowed before execution, so dry-run and maintenance holds
// cannot be bypassed for SQL DDL/DML writes.
func TestKineCNPGSQLWritesDryRunGuarded(t *testing.T) {
	fset := token.NewFileSet()
	absDir := filepath.Join(moduleRoot, filepath.FromSlash("internal/health/datastore/kinecnpg"))
	entries, err := fs.ReadDir(os.DirFS(absDir), ".")
	if err != nil {
		t.Fatalf("readdir %s: %v", absDir, err)
	}
	var files []parsedFile
	for _, de := range entries {
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".go") || strings.HasSuffix(de.Name(), "_test.go") {
			continue
		}
		full := filepath.Join(absDir, de.Name())
		f, err := parser.ParseFile(fset, full, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", full, err)
		}
		files = append(files, parsedFile{
			relSlash: "internal/health/datastore/kinecnpg/" + de.Name(),
			pkgDir:   "internal/health/datastore/kinecnpg",
			ast:      f,
			imports:  fileImportMap(f),
		})
	}
	if len(files) == 0 {
		t.Fatal("parsed 0 files in internal/health/datastore/kinecnpg")
	}
	if violations := scanKineCNPGSQLWrites(fset, files); len(violations) > 0 {
		t.Fatalf("unguarded kinecnpg SQL write(s):\n  %s", strings.Join(violations, "\n  "))
	}

	t.Run("catches unguarded SQL writes and stray Exec calls", func(t *testing.T) {
		parseSnippet := func(relSlash, src string) parsedFile {
			t.Helper()
			f, err := parser.ParseFile(fset, relSlash, src, 0)
			if err != nil {
				t.Fatalf("parse %s: %v", relSlash, err)
			}
			return parsedFile{
				relSlash: relSlash,
				pkgDir:   "internal/health/datastore/kinecnpg",
				ast:      f,
				imports:  fileImportMap(f),
			}
		}
		badFiles := []parsedFile{
			parseSnippet("internal/health/datastore/kinecnpg/bad.go", `package kinecnpg
import "context"
type fakeSess struct{}
func (s *fakeSess) CompactChunk(ctx context.Context) error { return nil }
func runBad(ctx context.Context, s *fakeSess, conn any) {
	_ = s.CompactChunk(ctx)
	_, _ = conn.(interface{ Exec(context.Context, string) (any, error) }).Exec(ctx, "DELETE FROM kine")
}
`),
		}
		got := scanKineCNPGSQLWrites(fset, badFiles)
		if len(got) != 2 {
			t.Fatalf("expected 2 violations (unguarded CompactChunk + stray Exec), got %d: %v", len(got), got)
		}
	})
}

func scanKineCNPGSQLWrites(fset *token.FileSet, files []parsedFile) []string {
	dryHelpers := findKineDryRunHelpers(files)
	var violations []string
	for _, pf := range files {
		healIdent := importLocalIdent(pf, healImportPath)
		for _, decl := range pf.ast.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			isSessionMethod := funcHasRecvType(fd, "pgxSession") && kineSQLWriteMethods[fd.Name.Name]

			// Find first SQL write call and whether any Exec sits outside pgxSession write methods.
			var firstWritePos token.Pos
			for _, st := range fd.Body.List {
				ast.Inspect(st, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					if sel.Sel.Name == "Exec" && !isSessionMethod {
						pos := fset.Position(call.Pos())
						violations = append(violations, pf.relSlash+":"+strconv.Itoa(pos.Line)+" (unguarded .Exec)")
					}
					if kineSQLWriteMethods[sel.Sel.Name] && !isSessionMethod {
						if firstWritePos == token.NoPos {
							firstWritePos = call.Pos()
						}
					}
					return true
				})
			}
			if firstWritePos == token.NoPos {
				continue
			}
			if !hasPreWriteSQLGuard(fd.Body, firstWritePos, healIdent, dryHelpers) {
				pos := fset.Position(firstWritePos)
				violations = append(violations, pf.relSlash+":"+strconv.Itoa(pos.Line)+" (SQL write lacks preceding DryRunReason/HealAllowed guard)")
			}
		}
	}
	return violations
}

func findKineDryRunHelpers(files []parsedFile) map[string]bool {
	helpers := map[string]bool{}
	for _, pf := range files {
		healIdent := importLocalIdent(pf, healImportPath)
		if healIdent == "" {
			continue
		}
		for _, decl := range pf.ast.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			var hasDryReason, hasCheckDry, hasHealAllowed bool
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == healIdent {
					if sel.Sel.Name == "DryRunReason" {
						hasDryReason = true
					}
				}
				if sel.Sel.Name == "CheckDryRun" || sel.Sel.Name == "CheckDryRunAt" {
					hasCheckDry = true
				}
				if sel.Sel.Name == "HealAllowed" || sel.Sel.Name == "HealAllowedTracked" {
					hasHealAllowed = true
				}
				return true
			})
			if hasDryReason && hasCheckDry && hasHealAllowed {
				helpers[fd.Name.Name] = true
			}
		}
	}
	return helpers
}

func hasPreWriteSQLGuard(body *ast.BlockStmt, firstWritePos token.Pos, healIdent string, dryHelpers map[string]bool) bool {
	hasDry := false
	hasHeal := false
	for _, stmt := range body.List {
		if stmt.Pos() >= firstWritePos {
			break
		}
		ifStmt, ok := stmt.(*ast.IfStmt)
		if !ok || ifStmt.Else != nil || !blockEndsInReturn(ifStmt.Body) {
			continue
		}
		condCalls := func(target string, pkgIdent string) bool {
			found := false
			ast.Inspect(ifStmt.Cond, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if pkgIdent != "" {
					id, ok := sel.X.(*ast.Ident)
					if !ok || id.Name != pkgIdent {
						return true
					}
				}
				if sel.Sel.Name == target {
					found = true
				}
				return true
			})
			return found
		}
		for h := range dryHelpers {
			if condCalls(h, "") {
				return true
			}
		}
		if healIdent != "" && condCalls("DryRunReason", healIdent) {
			hasDry = true
		}
		if condCalls("HealAllowed", "") || condCalls("HealAllowedTracked", "") ||
			(healIdent != "" && (condCalls("Allowed", healIdent) || condCalls("AllowedTracked", healIdent))) {
			hasHeal = true
		}
		if hasDry && hasHeal {
			return true
		}
	}
	return false
}

func blockEndsInReturn(b *ast.BlockStmt) bool {
	if b == nil || len(b.List) == 0 {
		return false
	}
	_, ok := b.List[len(b.List)-1].(*ast.ReturnStmt)
	return ok
}

func funcHasRecvType(fd *ast.FuncDecl, typeName string) bool {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return false
	}
	expr := fd.Recv.List[0].Type
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == typeName
}

func importLocalIdent(pf parsedFile, wantPath string) string {
	for local, p := range pf.imports {
		if p == wantPath {
			return local
		}
	}
	return ""
}
