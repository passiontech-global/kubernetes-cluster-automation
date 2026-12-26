// archguard_test.go — AST-based architectural invariant guards for
// node-host-agent. Runs zero-cost at `go test` time so regressions in
// workerhygiene cycle gating, HoldLocalAction memoization, netlink
// namespace scoping, and cross-filesystem subtree removal guards fail
// CI immediately.
package archguard

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// moduleRoot is the node-host-agent module root relative to
// internal/archguard.
const moduleRoot = "../.."

type parsedFile struct {
	rel  string
	fset *token.FileSet
	file *ast.File
}

func parseDirTree(t *testing.T, relDir string) []parsedFile {
	t.Helper()
	root := filepath.Join(moduleRoot, relDir)
	var out []parsedFile
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "vendor" || name == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(moduleRoot, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return fmt.Errorf("parse %s: %w", rel, err)
		}
		out = append(out, parsedFile{rel: rel, fset: fset, file: file})
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", relDir, err)
	}
	slices.SortFunc(out, func(a, b parsedFile) int {
		return strings.Compare(a.rel, b.rel)
	})
	return out
}

func receiverTypeName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return ""
	}
	expr := fn.Recv.List[0].Type
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if id, ok := expr.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func callName(call *ast.CallExpr) (pkgOrRecv, fn string, ok bool) {
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return "", fun.Name, true
	case *ast.SelectorExpr:
		switch x := fun.X.(type) {
		case *ast.Ident:
			return x.Name, fun.Sel.Name, true
		case *ast.SelectorExpr:
			return x.Sel.Name, fun.Sel.Name, true
		default:
			return "", fun.Sel.Name, true
		}
	default:
		return "", "", false
	}
}

func hasCallNamed(node ast.Node, want string) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		_, fn, ok := callName(call)
		if ok && fn == want {
			found = true
			return false
		}
		return true
	})
	return found
}

// TestWorkerHygieneChecksCallGated asserts that every *Check.Run method
// under internal/subsystem/workerhygiene calls Gated(, except for the
// tight explicit allowlist of host-level checks whose own semantics
// disallow workerActive gating.
func TestWorkerHygieneChecksCallGated(t *testing.T) {
	// Checks that intentionally manage their own workerActive/systemd gating:
	// - CheckpointCheck: detects kubelet checkpoint mismatch when
	//   k0sworker.service is activating or failed (only gates on inactive).
	// - SystemdSessionCheck: detects frozen PID 1 even when k0sworker.service
	//   is intentionally stopped or D-Bus probing failed.
	gatedExempt := map[string]bool{
		"CheckpointCheck":     true,
		"SystemdSessionCheck": true,
	}

	files := parseDirTree(t, "internal/subsystem/workerhygiene")
	checked := 0
	var violations []string
	seenExempt := map[string]bool{}

	for _, pf := range files {
		for _, decl := range pf.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "Run" {
				continue
			}
			recv := receiverTypeName(fn)
			if !strings.HasSuffix(recv, "Check") {
				continue
			}
			checked++
			if gatedExempt[recv] {
				seenExempt[recv] = true
				continue
			}
			if fn.Body == nil || !hasCallNamed(fn.Body, "Gated") {
				pos := pf.fset.Position(fn.Pos())
				violations = append(violations, fmt.Sprintf("%s:%d (*%s).Run missing Gated(", pf.rel, pos.Line, recv))
			}
		}
	}

	if checked < 50 {
		t.Fatalf("scanned only %d *Check.Run methods (<50) — scanner drifted", checked)
	}
	for name := range gatedExempt {
		if !seenExempt[name] {
			t.Errorf("allowlist entry %q no longer matches any *Check.Run method — remove stale exception", name)
		}
	}
	if len(violations) > 0 {
		t.Fatalf("workerhygiene checks must call Gated( in Run:\n%s", strings.Join(violations, "\n"))
	}
}

// TestWorkerHygieneForbidsUnmemoizedHoldLocalAction ensures all checks in
// internal/subsystem/workerhygiene use CycleHoldLocalAction(ctx, e)
// instead of unmemoized HoldLocalAction(ctx, ...).
func TestWorkerHygieneForbidsUnmemoizedHoldLocalAction(t *testing.T) {
	const allowedDeclFile = "internal/subsystem/workerhygiene/wdeps/pods.go"

	files := parseDirTree(t, "internal/subsystem/workerhygiene")
	cycleCalls := 0
	var violations []string

	for _, pf := range files {
		ast.Inspect(pf.file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			_, fn, ok := callName(call)
			if !ok {
				return true
			}
			if fn == "CycleHoldLocalAction" {
				cycleCalls++
				return true
			}
			if fn == "HoldLocalAction" && pf.rel != allowedDeclFile {
				pos := pf.fset.Position(call.Pos())
				violations = append(violations, fmt.Sprintf("%s:%d unmemoized HoldLocalAction(", pf.rel, pos.Line))
			}
			return true
		})
	}

	if cycleCalls < 15 {
		t.Fatalf("found only %d CycleHoldLocalAction call sites (<15) — scanner drifted", cycleCalls)
	}
	if len(violations) > 0 {
		t.Fatalf("unmemoized HoldLocalAction calls forbidden under workerhygiene (use CycleHoldLocalAction):\n%s", strings.Join(violations, "\n"))
	}
}

func isNetnsNoneCall(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	pkg, fn, ok := callName(call)
	return ok && pkg == "netns" && fn == "None"
}

// TestNetlinkHandleAndSocketAtScopedToInNetNS forbids netlink.NewHandleAt
// everywhere and guarantees any nl.GetNetlinkSocketAt call lives under
// internal/platform/netlinkx inside an InNetNS-scoped callback using
// netns.None() rather than passing a foreign netns fd to vishvananda/nl.
func TestNetlinkHandleAndSocketAtScopedToInNetNS(t *testing.T) {
	files := parseDirTree(t, ".")
	socketAtCount := 0
	verifiedOpenTimedSocketInNS := false
	verifiedOpenConntrackSocketInNS := false
	var violations []string

	for _, pf := range files {
		for _, decl := range pf.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			if pf.rel == "internal/platform/netlinkx/conntrack_linux.go" {
				switch fn.Name.Name {
				case "openTimedSocketInNS":
					if !hasCallNamed(fn.Body, "inNetNSWith") {
						t.Errorf("%s: openTimedSocketInNS must invoke inNetNSWith", pf.rel)
					} else {
						verifiedOpenTimedSocketInNS = true
					}
				case "openConntrackSocketInNS":
					if !hasCallNamed(fn.Body, "openTimedSocketInNS") {
						t.Errorf("%s: openConntrackSocketInNS must invoke openTimedSocketInNS", pf.rel)
					} else {
						verifiedOpenConntrackSocketInNS = true
					}
				}
			}

			// Walk statements tracking enclosing CallExpr chain so we can see
			// if GetNetlinkSocketAt is passed inside openTimedSocketInNS(...)
			// or directly inside InNetNS/inNetNSWith.
			var stack []ast.Node
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if n == nil {
					if len(stack) > 0 {
						stack = stack[:len(stack)-1]
					}
					return false
				}
				stack = append(stack, n)

				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				_, callee, ok := callName(call)
				if !ok {
					return true
				}
				pos := pf.fset.Position(call.Pos())
				switch callee {
				case "NewHandleAt":
					violations = append(violations, fmt.Sprintf("%s:%d forbidden NewHandleAt call", pf.rel, pos.Line))
				case "GetNetlinkSocketAt":
					socketAtCount++
					if !strings.HasPrefix(pf.rel, "internal/platform/netlinkx/") {
						violations = append(violations, fmt.Sprintf("%s:%d GetNetlinkSocketAt outside internal/platform/netlinkx", pf.rel, pos.Line))
						return true
					}
					scoped := fn.Name.Name == "InNetNS" || fn.Name.Name == "inNetNSWith"
					if !scoped {
						for _, anc := range stack {
							ancCall, ok := anc.(*ast.CallExpr)
							if !ok {
								continue
							}
							_, ancName, ok := callName(ancCall)
							if ok && (ancName == "openTimedSocketInNS" || ancName == "openConntrackSocketInNS" || ancName == "InNetNS" || ancName == "inNetNSWith") {
								scoped = true
								break
							}
						}
					}
					if !scoped {
						violations = append(violations, fmt.Sprintf("%s:%d GetNetlinkSocketAt outside InNetNS/inNetNSWith/openTimedSocketInNS", pf.rel, pos.Line))
					}
					if len(call.Args) < 2 || !isNetnsNoneCall(call.Args[0]) || !isNetnsNoneCall(call.Args[1]) {
						violations = append(violations, fmt.Sprintf("%s:%d GetNetlinkSocketAt must pass (netns.None(), netns.None(), ...)", pf.rel, pos.Line))
					}
				}
				return true
			})
		}
	}

	if !verifiedOpenTimedSocketInNS || !verifiedOpenConntrackSocketInNS {
		t.Fatal("did not locate openTimedSocketInNS/openConntrackSocketInNS in internal/platform/netlinkx/conntrack_linux.go")
	}
	if socketAtCount == 0 {
		t.Fatal("expected >=1 nl.GetNetlinkSocketAt call in netlinkx — scanner drifted")
	}
	if len(violations) > 0 {
		t.Fatalf("netlink handle/socket scope violations:\n%s", strings.Join(violations, "\n"))
	}
}

func hasDevSelectorCheck(node ast.Node) bool {
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if found {
			return false
		}
		sel, ok := n.(*ast.SelectorExpr)
		if ok && sel.Sel.Name == "Dev" {
			found = true
			return false
		}
		return true
	})
	return found
}

// TestSubtreeRemovalsStayBehindStDevGuard asserts that concoursecache and
// sweeper never call os.RemoveAll or (*os.Root).RemoveAll and retain
// recursive one-filesystem st_dev boundary guards on subtree removal and
// recursive chmod helpers.
func TestSubtreeRemovalsStayBehindStDevGuard(t *testing.T) {
	targets := []string{
		"internal/subsystem/concoursecache",
		"internal/subsystem/sweeper",
	}

	var violations []string
	verifiedConcourseRemoveSameDev := false
	verifiedConcourseChmodSameDev := false
	verifiedTrashDelegates := false
	verifiedSweeperSameDev := false

	for _, dir := range targets {
		files := parseDirTree(t, dir)
		if len(files) == 0 {
			t.Fatalf("parsed 0 files in %s", dir)
		}
		for _, pf := range files {
			for _, decl := range pf.file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}

				switch {
				case pf.rel == "internal/subsystem/concoursecache/fsutil.go" && fn.Name.Name == "removeSubtreeOneFS":
					if hasDevSelectorCheck(fn.Body) {
						verifiedConcourseRemoveSameDev = true
					}
				case pf.rel == "internal/subsystem/concoursecache/fsutil.go" && fn.Name.Name == "chmodDirWritableRootFDSameDev":
					if hasDevSelectorCheck(fn.Body) {
						verifiedConcourseChmodSameDev = true
					}
				case pf.rel == "internal/subsystem/concoursecache/trash.go" && fn.Name.Name == "removeSubtreeGentleRootWithStat":
					if hasCallNamed(fn.Body, "removeSubtreeOneFS") {
						verifiedTrashDelegates = true
					}
				case pf.rel == "internal/subsystem/sweeper/sweep.go" && fn.Name.Name == "removeDirWithDev":
					if hasDevSelectorCheck(fn.Body) {
						verifiedSweeperSameDev = true
					}
				}

				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					recv, callee, ok := callName(call)
					if !ok || callee != "RemoveAll" {
						return true
					}
					pos := pf.fset.Position(call.Pos())
					if recv == "os" {
						violations = append(violations, fmt.Sprintf("%s:%d forbidden os.RemoveAll call", pf.rel, pos.Line))
					} else {
						violations = append(violations, fmt.Sprintf("%s:%d forbidden RemoveAll call in %s (must use one-FS st_dev walker)", pf.rel, pos.Line, fn.Name.Name))
					}
					return true
				})
			}
		}
	}

	if !verifiedConcourseRemoveSameDev {
		t.Error("concoursecache/fsutil.go:removeSubtreeOneFS missing .Dev st_dev guard")
	}
	if !verifiedConcourseChmodSameDev {
		t.Error("concoursecache/fsutil.go:chmodDirWritableRootFDSameDev missing .Dev st_dev guard")
	}
	if !verifiedTrashDelegates {
		t.Error("concoursecache/trash.go:removeSubtreeGentleRootWithStat must delegate to removeSubtreeOneFS")
	}
	if !verifiedSweeperSameDev {
		t.Error("sweeper/sweep.go:removeDirWithDev missing .Dev st_dev guard")
	}
	if len(violations) > 0 {
		t.Fatalf("subtree removal st_dev guard violations:\n%s", strings.Join(violations, "\n"))
	}
}

// TestGRPCNewClientSetsMaxCallRecvMsgSize enforces that every grpc.NewClient
// call across apps/* explicitly configures grpc.MaxCallRecvMsgSize so no
// client silently inherits gRPC's 4 MiB default and fails closed on large
// production nodes.
func TestGRPCNewClientSetsMaxCallRecvMsgSize(t *testing.T) {
	appsDir := filepath.Join(moduleRoot, "..")
	var files []parsedFile
	var checked int
	err := filepath.WalkDir(appsDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "vendor" || name == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(appsDir, path)
		if err != nil {
			return err
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return fmt.Errorf("parse %s: %w", rel, err)
		}
		files = append(files, parsedFile{rel: filepath.ToSlash(rel), fset: fset, file: file})
		return nil
	})
	if err != nil {
		t.Fatalf("walk apps/: %v", err)
	}

	var violations []string
	for _, pf := range files {
		ast.Inspect(pf.file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			recv, fn, ok := callName(call)
			if !ok || recv != "grpc" || fn != "NewClient" {
				return true
			}
			checked++
			if !hasCallNamed(call, "MaxCallRecvMsgSize") {
				pos := pf.fset.Position(call.Pos())
				violations = append(violations, fmt.Sprintf("%s:%d grpc.NewClient missing grpc.MaxCallRecvMsgSize option", pf.rel, pos.Line))
			}
			return true
		})
	}
	if checked == 0 {
		t.Fatal("expected at least 1 grpc.NewClient call under apps/, found 0")
	}
	if len(violations) > 0 {
		t.Fatalf("grpc.NewClient MaxCallRecvMsgSize guard violations:\n%s", strings.Join(violations, "\n"))
	}
}
