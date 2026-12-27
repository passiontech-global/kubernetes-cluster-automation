package clusterhealthprobes

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const nacModPrefix = "github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/"

func TestSliceReleaseCompletenessAST(t *testing.T) {
	t.Parallel()

	moduleRoot := filepath.Join("..", "..", "..")
	fset := token.NewFileSet()
	regPath := filepath.Join(moduleRoot, "internal", "registry", "registry_health.go")
	regAST, err := parser.ParseFile(fset, regPath, nil, 0)
	if err != nil {
		t.Fatalf("parse registry_health.go: %v", err)
	}

	imports := map[string]string{}
	for _, imp := range regAST.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		local := path.Base(p)
		if imp.Name != nil {
			local = imp.Name.Name
		}
		imports[local] = p
	}

	type checkTarget struct {
		checkName string
		pkgDir    string
		ctorName  string
	}
	var targets []checkTarget
	ast.Inspect(regAST, func(n ast.Node) bool {
		comp, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		var modName string
		var ctorSel *ast.SelectorExpr
		for _, elt := range comp.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			key, ok := kv.Key.(*ast.Ident)
			if !ok {
				continue
			}
			switch key.Name {
			case "Name":
				if lit, ok := kv.Value.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					modName, _ = strconv.Unquote(lit.Value)
				}
			case "CheckReg":
				if ue, ok := kv.Value.(*ast.UnaryExpr); ok {
					if crComp, ok := ue.X.(*ast.CompositeLit); ok {
						for _, crElt := range crComp.Elts {
							crKV, ok := crElt.(*ast.KeyValueExpr)
							if !ok {
								continue
							}
							if crKey, ok := crKV.Key.(*ast.Ident); ok && crKey.Name == "New" {
								ctorSel, _ = crKV.Value.(*ast.SelectorExpr)
							}
						}
					}
				}
			}
		}
		if modName != "" && ctorSel != nil {
			if pkgIdent, ok := ctorSel.X.(*ast.Ident); ok {
				if impPath := imports[pkgIdent.Name]; strings.HasPrefix(impPath, nacModPrefix) {
					relDir := strings.TrimPrefix(impPath, nacModPrefix)
					targets = append(targets, checkTarget{
						checkName: modName,
						pkgDir:    filepath.Join(moduleRoot, filepath.FromSlash(relDir)),
						ctorName:  ctorSel.Sel.Name,
					})
				}
			}
		}
		return true
	})

	if len(targets) != 168 {
		t.Fatalf("parsed %d CheckReg targets from registry_health.go, want 168", len(targets))
	}

	// Cache parsed non-test files per package directory.
	pkgCache := map[string]*pkgCallGraph{}
	managedCount := 0
	for _, tgt := range targets {
		cg, ok := pkgCache[tgt.pkgDir]
		if !ok {
			cg = parsePkgCallGraph(t, fset, tgt.pkgDir)
			pkgCache[tgt.pkgDir] = cg
		}
		if _, isManaged := cg.managed[tgt.ctorName]; isManaged {
			managedCount++
		}
		needed := cg.slicesUsedByCtor(tgt.ctorName)
		declared := checkSliceConsumers[tgt.checkName]
		for _, kind := range needed {
			if !slices.Contains(declared, kind) {
				t.Errorf("check %q consumes %s in AST but is missing it in slice_release.go checkSliceConsumers",
					tgt.checkName, sliceKindName(kind))
			}
		}
	}
	if managedCount == 0 {
		t.Fatal("expected AST analyzer to unwrap probefw.NewManagedCheck constructors")
	}
}

func sliceKindName(k probefw.SweepSliceKind) string {
	switch k {
	case probefw.SliceEvents:
		return "SliceEvents"
	case probefw.SliceJobs:
		return "SliceJobs"
	case probefw.SliceReplicaSets:
		return "SliceReplicaSets"
	case probefw.SliceSecretMeta:
		return "SliceSecretMeta"
	case probefw.SliceUnstructReads:
		return "SliceUnstructReads"
	case probefw.SliceCRDs:
		return "SliceCRDs"
	case probefw.SliceEndpoints:
		return "SliceEndpoints"
	case probefw.SliceConfigMapMeta:
		return "SliceConfigMapMeta"
	default:
		return "unknown"
	}
}

type funcNode struct {
	recvType string
	name     string
	calls    []callTarget
	slices   map[probefw.SweepSliceKind]bool
}

type callTarget struct {
	recvVar bool
	name    string
}

type managedTarget struct {
	recvType   string
	methodName string
	funcName   string
	inlineNode *funcNode
}

type pkgCallGraph struct {
	ctors   map[string]string               // ctorName -> struct type returned
	managed map[string]managedTarget        // ctorName -> NewManagedCheck Run target
	funcs   map[string]*funcNode            // package func name -> node
	methods map[string]map[string]*funcNode // recvType -> method name -> node
}

func parsePkgCallGraph(t *testing.T, fset *token.FileSet, dir string) *pkgCallGraph {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}
	cg := &pkgCallGraph{
		ctors:   map[string]string{},
		managed: map[string]managedTarget{},
		funcs:   map[string]*funcNode{},
		methods: map[string]map[string]*funcNode{},
	}
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".go") || strings.HasSuffix(ent.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, ent.Name()), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", ent.Name(), err)
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			recv := receiverTypeName(fd.Recv)
			fn := &funcNode{
				recvType: recv,
				name:     fd.Name.Name,
				slices:   map[probefw.SweepSliceKind]bool{},
			}
			if recv == "" && strings.HasPrefix(fd.Name.Name, "New") {
				if ret := returnedStructName(fd.Body); ret != "" {
					cg.ctors[fd.Name.Name] = ret
				} else if mt, ok := managedCheckTarget(fd.Body); ok {
					cg.managed[fd.Name.Name] = mt
				}
			}
			collectBodyCallsAndSlices(fd.Body, fn)
			if recv == "" {
				cg.funcs[fd.Name.Name] = fn
			} else {
				if cg.methods[recv] == nil {
					cg.methods[recv] = map[string]*funcNode{}
				}
				cg.methods[recv][fd.Name.Name] = fn
			}
		}
	}
	return cg
}

func collectBodyCallsAndSlices(body ast.Node, fn *funcNode) {
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fun := call.Fun.(type) {
		case *ast.Ident:
			fn.calls = append(fn.calls, callTarget{name: fun.Name})
		case *ast.SelectorExpr:
			switch fun.Sel.Name {
			case "AllEvents", "EventsWithReason":
				fn.slices[probefw.SliceEvents] = true
			case "AllJobs", "Job":
				fn.slices[probefw.SliceJobs] = true
			case "AllReplicaSets", "AllTypedReplicaSets", "ReplicaSet":
				fn.slices[probefw.SliceReplicaSets] = true
			case "AllSecretMeta", "AllHelmReleaseSecretMeta":
				fn.slices[probefw.SliceSecretMeta] = true
			case "AllConfigMapMeta":
				fn.slices[probefw.SliceConfigMapMeta] = true
			case "AllEndpoints":
				fn.slices[probefw.SliceEndpoints] = true
			case "AllCRDs":
				fn.slices[probefw.SliceCRDs] = true
			case "AllUnstructured", "AllUnstructuredFirst", "Unstructured", "SafeAllUnstructured", "ListOptionalCRD",
				// Transitive probefw helpers (FleetFaultCorrelator reads CAPI Machine/NodeHealthCheck CRs).
				"FleetFaultCorrelator", "CorrelateFleetFault", "AssessFleetFault", "CheckFleetFault", "CheckFleetCorrelation":
				fn.slices[probefw.SliceUnstructReads] = true
			case "OwnerGone":
				for _, arg := range call.Args {
					if lit, ok := arg.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						v, _ := strconv.Unquote(lit.Value)
						if v == "Job" {
							fn.slices[probefw.SliceJobs] = true
						}
						if v == "ReplicaSet" {
							fn.slices[probefw.SliceReplicaSets] = true
						}
					}
				}
			}
			fn.calls = append(fn.calls, callTarget{recvVar: true, name: fun.Sel.Name})
		}
		return true
	})
}

func managedCheckTarget(body *ast.BlockStmt) (managedTarget, bool) {
	var localStruct string
	var out managedTarget
	found := false
	ast.Inspect(body, func(n ast.Node) bool {
		if comp, ok := n.(*ast.CompositeLit); ok && localStruct == "" {
			if id, ok := comp.Type.(*ast.Ident); ok {
				localStruct = id.Name
			}
		}
		call, ok := n.(*ast.CallExpr)
		if !ok || found {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "NewManagedCheck" || len(call.Args) < 2 {
			return true
		}
		specComp, ok := call.Args[1].(*ast.CompositeLit)
		if !ok {
			return true
		}
		for _, elt := range specComp.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			key, ok := kv.Key.(*ast.Ident)
			if !ok || key.Name != "Run" {
				continue
			}
			switch v := kv.Value.(type) {
			case *ast.Ident:
				out.funcName = v.Name
				found = true
			case *ast.SelectorExpr:
				out.recvType = localStruct
				out.methodName = v.Sel.Name
				found = true
			case *ast.FuncLit:
				fn := &funcNode{recvType: localStruct, slices: map[probefw.SweepSliceKind]bool{}}
				collectBodyCallsAndSlices(v.Body, fn)
				out.recvType = localStruct
				out.inlineNode = fn
				found = true
			}
		}
		return true
	})
	return out, found
}

func receiverTypeName(fl *ast.FieldList) string {
	if fl == nil || len(fl.List) == 0 {
		return ""
	}
	t := fl.List[0].Type
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func returnedStructName(body *ast.BlockStmt) string {
	var out string
	ast.Inspect(body, func(n ast.Node) bool {
		if out != "" {
			return false
		}
		ret, ok := n.(*ast.ReturnStmt)
		if !ok || len(ret.Results) != 1 {
			return true
		}
		expr := ret.Results[0]
		if ue, ok := expr.(*ast.UnaryExpr); ok && ue.Op == token.AND {
			expr = ue.X
		}
		if comp, ok := expr.(*ast.CompositeLit); ok {
			if id, ok := comp.Type.(*ast.Ident); ok {
				out = id.Name
			}
		}
		return true
	})
	return out
}

func (cg *pkgCallGraph) slicesUsedByCtor(ctorName string) []probefw.SweepSliceKind {
	recvType := cg.ctors[ctorName]
	var entryNode *funcNode
	if recvType != "" {
		entryNode = cg.methods[recvType]["Run"]
	} else if mt, ok := cg.managed[ctorName]; ok {
		recvType = mt.recvType
		switch {
		case mt.inlineNode != nil:
			entryNode = mt.inlineNode
		case mt.funcName != "":
			entryNode = cg.funcs[mt.funcName]
		case mt.recvType != "" && mt.methodName != "":
			entryNode = cg.methods[mt.recvType][mt.methodName]
		}
	}
	if entryNode == nil {
		return nil
	}
	visited := map[*funcNode]bool{}
	used := map[probefw.SweepSliceKind]bool{}
	var walk func(fn *funcNode)
	walk = func(fn *funcNode) {
		if fn == nil || visited[fn] {
			return
		}
		visited[fn] = true
		for k := range fn.slices {
			used[k] = true
		}
		for _, c := range fn.calls {
			if !c.recvVar {
				walk(cg.funcs[c.name])
			} else {
				walk(cg.methods[recvType][c.name])
				// Also walk helper funcs in case method was invoked on a value/embedded type.
				walk(cg.funcs[c.name])
			}
		}
	}
	walk(entryNode)
	var out []probefw.SweepSliceKind
	for k := range used {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
