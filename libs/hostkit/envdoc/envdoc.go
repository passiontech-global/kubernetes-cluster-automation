// Package envdoc is the shared AST scanner behind the env-coverage
// tests that keep each app's env.md honest. Both
// apps/webhook-dispatcher and apps/node-automation-controller used to
// carry ~850 lines of near-identical go/ast walking in their
// internal/envdoc test packages; this package is the single
// implementation they now call.
//
// The scan collects every env-var name the module source can read:
//
//   - first arguments of envx helper calls (the lenient String/Bool/
//     Int family AND the strict Getenv*/Gate/*Knob set — the helper
//     set is derived by parsing the envx package's own sources, so a
//     new getter joins the scan the moment it lands);
//   - string literals inside `for _, k := range []string{...}` loops
//     whose bound variables feed an env read (the required-var check
//     shape);
//   - package-level string consts used as the key argument;
//   - GateEnv: "NAME" composite-literal fields inside the registry
//     dir (the module registration gates);
//   - raw os.Getenv/LookupEnv/ExpandEnv call sites — either collected
//     as ordinary env reads (AllowRawOS, the dispatcher's
//     required-var check) or reported on RawReads for the caller to
//     fail on (the controller bans raw reads outright).
//
// Range-bound variables are tracked with a proper AST scope stack —
// a `key` bound by `for _, key := range []string{...}` counts as
// covered ONLY inside that loop's body, so a same-named identifier
// elsewhere in the file can no longer leak coverage (and a
// non-literal range binding correctly shadows an outer literal one).
//
// Stdlib-only like the rest of libs/hostkit (depguard:
// hostkit-is-leaf).
package envdoc

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// EnvxImportPath is the import path whose first-arg-is-an-env-key
// helpers the scan recognizes — whatever local name a scanned file
// binds it to resolves through the file's import decl, so an aliased
// import cannot evade the scan.
const EnvxImportPath = "github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"

// envNameRE restricts collected string literals to tokens that look
// like env-var names — ALL_CAPS with digits/underscores — so ordinary
// string arguments never feed the coverage set.
var envNameRE = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// rawEnvReadNames are the os package members that pull values from
// the process environment — each one bypasses the envx helper layer.
var rawEnvReadNames = map[string]bool{
	"Getenv":    true,
	"LookupEnv": true,
	"ExpandEnv": true,
	"Environ":   true,
}

// Options configures one ScanTree run.
type Options struct {
	// Root is the module root the walk starts at; every position in
	// the result is rendered relative to it.
	Root string
	// EnvxDir is the directory holding the envx package sources —
	// EVERY *.go non-test file in it is parsed for the helper set
	// (envx.go AND knobs.go after the split), so moving helpers
	// between files cannot shrink coverage.
	EnvxDir string
	// AllowRawOS collects raw os.Getenv/LookupEnv/ExpandEnv first
	// args as ordinary env reads instead of reporting them on
	// Result.RawReads — true for the dispatcher (its required-var
	// check reads env this way on purpose), false for the
	// controller (raw reads are banned).
	AllowRawOS bool
	// RegistryDir, when non-empty, is the directory whose
	// `GateEnv: "NAME"` composite-literal fields are collected as
	// env reads (the module registration gates).
	RegistryDir string
	// SkipDir, when non-nil, is consulted with each directory's
	// slash-separated path relative to Root ("internal/envdoc") —
	// return true to prune the walk there.
	SkipDir func(rel string) bool
	// ContractDir, when non-empty, points to the env-contract package
	// directory (resolved relative to Root when relative, or absolute)
	// parsed via CollectContract. Enables *ast.SelectorExpr resolution
	// for constants imported from ContractImportPath.
	ContractDir string
	// ContractImportPath is the Go import path of ContractDir. Files
	// importing it resolve <alias>.<Const> selector expressions through
	// the parsed Contract (dot imports fail with an error).
	ContractImportPath string
	// ContractPrefix, when non-empty (e.g. "NODE_HOST_AGENT_"), enables
	// straggler raw-literal and duplicate-const-declaration detection
	// for string literals matching ^<ContractPrefix>[A-Z0-9_]+$ outside
	// ContractDir (and filters CollectContract to that prefix).
	ContractPrefix string
	// ContractConstPrefix optionally overrides the required constant
	// name prefix enforced by CollectContract (defaults to "Env" when
	// ContractPrefix is non-empty).
	ContractConstPrefix string
}

// Result is one ScanTree run's output.
type Result struct {
	// Referenced maps each env-var name to "rel/file.go:line" of one
	// use site — the failure-message payload for undocumented knobs.
	Referenced map[string]string
	// Unresolved lists "rel/file.go:line (ident)" sites whose env
	// key is an identifier that is neither a package-level string
	// const nor a range variable bound to a recorded literal — the
	// scanner cannot name the key, so the caller must fail on it.
	Unresolved []string
	// RawReads lists "rel/file.go:line" sites of raw
	// os.Getenv/LookupEnv/ExpandEnv calls seen while AllowRawOS was
	// false — each is an env read invisible to doc coverage.
	RawReads []string
	// Contract holds the parsed Contract when Options.ContractDir was set.
	Contract Contract
	// Stragglers lists `rel/file.go:line ("LITERAL")` sites where a raw
	// literal matching Options.ContractPrefix appeared outside ContractDir.
	Stragglers []string
	// DupDecls lists `rel/file.go:line (ConstName)` sites where a const
	// declaration outside ContractDir holds a ContractPrefix literal.
	DupDecls []string
	// PackageRefs groups every resolved reference by package dir
	// ("cmd/agent", "internal/subsystem/hubsync") -> env var name ->
	// base filename -> minimum line number referencing it in that file.
	PackageRefs map[string]map[string]map[string]int
}

// ScanTree walks every directory under opts.Root (pruned by
// opts.SkipDir), parses each directory's non-test .go files, and
// collects every env-var name the sources can read into a Result.
// Every failure is returned as an error — a coverage scan that
// quietly finds nothing is worse than no scan.
func ScanTree(opts Options) (Result, error) {
	res := Result{
		Referenced:  map[string]string{},
		PackageRefs: map[string]map[string]map[string]int{},
	}

	var helpers map[string]bool
	var err error
	if opts.EnvxDir != "" || opts.ContractDir == "" {
		helpers, err = EnvxHelpers(opts.EnvxDir)
		if err != nil {
			return res, err
		}
	}

	rootAbs, err := filepath.Abs(opts.Root)
	if err != nil {
		return res, fmt.Errorf("envdoc: abs root %s: %w", opts.Root, err)
	}
	envxDirAbs := ""
	if opts.EnvxDir != "" {
		envxDirAbs, err = filepath.Abs(opts.EnvxDir)
		if err != nil {
			return res, fmt.Errorf("envdoc: abs envx dir %s: %w", opts.EnvxDir, err)
		}
	}
	registryAbs := ""
	if opts.RegistryDir != "" {
		if registryAbs, err = filepath.Abs(filepath.Join(rootAbs, opts.RegistryDir)); err != nil {
			return res, fmt.Errorf("envdoc: abs registry dir %s: %w", opts.RegistryDir, err)
		}
	}

	contractAbs := ""
	constPrefix := opts.ContractConstPrefix
	if constPrefix == "" && opts.ContractPrefix != "" {
		constPrefix = "Env"
	}
	if opts.ContractDir != "" {
		contractAbs, err = resolveDirRelativeOrAbs(rootAbs, opts.ContractDir)
		if err != nil {
			return res, fmt.Errorf("envdoc: abs contract dir %s: %w", opts.ContractDir, err)
		}
		res.Contract, err = CollectContract(contractAbs, opts.ContractPrefix, constPrefix)
		if err != nil {
			return res, err
		}
	}
	contractRE := contractValueRegexp(opts.ContractPrefix)

	// Collect every directory under Root — the module's whole Go
	// surface (cmd/*, internal/*, …); *_test.go files and the
	// envdoc test package itself contribute nothing.
	var dirs []string
	err = filepath.WalkDir(rootAbs, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(rootAbs, path)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash != "." && opts.SkipDir != nil && opts.SkipDir(relSlash) {
			return filepath.SkipDir
		}
		dirs = append(dirs, path)
		return nil
	})
	if err != nil {
		return res, fmt.Errorf("envdoc: walk %s: %w", rootAbs, err)
	}
	slices.Sort(dirs)

	// site renders a position Root-relative so failure messages read
	// like every other path in the repo.
	site := func(fset *token.FileSet, pos token.Pos) string {
		p := fset.Position(pos)
		rel, err := filepath.Rel(rootAbs, p.Filename)
		if err != nil {
			rel = p.Filename
		}
		return fmt.Sprintf("%s:%d", filepath.ToSlash(rel), p.Line)
	}

	fset := token.NewFileSet()
	// Collect parsed files and per-package string consts across all dirs
	// first so cross-package same-module selectors (e.g. sdnotify.SocketEnv)
	// resolve regardless of directory sort order.
	modulePath := readGoModulePath(rootAbs)
	type parsedDir struct {
		dirAbs    string
		pkgDir    string
		files     []*ast.File
		filePaths []string
		consts    map[string]string
	}
	var parsedDirs []parsedDir
	pkgConsts := map[string]map[string]string{}

	for _, dir := range dirs {
		dirAbs, err := filepath.Abs(dir)
		if err != nil {
			return res, fmt.Errorf("envdoc: abs dir %s: %w", dir, err)
		}
		if contractAbs != "" && dirAbs == contractAbs {
			continue
		}

		entries, err := os.ReadDir(dir)
		if err != nil {
			return res, fmt.Errorf("envdoc: read dir %s: %w", dir, err)
		}

		var files []*ast.File
		var filePaths []string
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || filepath.Ext(name) != ".go" || strings.HasSuffix(name, "_test.go") {
				continue
			}
			fullPath := filepath.Join(dir, name)
			f, err := parser.ParseFile(fset, fullPath, nil, 0)
			if err != nil {
				return res, fmt.Errorf("envdoc: parse %s: %w", fullPath, err)
			}
			files = append(files, f)
			filePaths = append(filePaths, fullPath)
		}
		if len(files) == 0 {
			continue
		}
		relDir, err := filepath.Rel(rootAbs, dirAbs)
		if err != nil {
			relDir = dirAbs
		}
		pkgDir := filepath.ToSlash(relDir)
		consts := PackageStringConsts(files)
		parsedDirs = append(parsedDirs, parsedDir{
			dirAbs:    dirAbs,
			pkgDir:    pkgDir,
			files:     files,
			filePaths: filePaths,
			consts:    consts,
		})
		if modulePath != "" {
			importPath := modulePath
			if pkgDir != "." {
				importPath = modulePath + "/" + pkgDir
			}
			pkgConsts[importPath] = consts
		}
	}

	// One fileScan + rangeVisitor reused across the whole walk: the
	// fields a dir/file changes are reset in place, and the visitor
	// is one allocation for the run instead of one per AST node
	// (every Walk step used to escape-allocate a fresh rangeVisitor).
	// Scan output is untouched — every reset field was per-dir or
	// per-file state before, and the frame push/pop discipline is
	// identical (see rangeVisitor).
	scan := &fileScan{
		res:                &res,
		allowRawOS:         opts.AllowRawOS,
		helpers:            helpers,
		site:               site,
		contract:           res.Contract,
		contractImportPath: opts.ContractImportPath,
		contractConstPfx:   constPrefix,
		contractRE:         contractRE,
		pkgConsts:          pkgConsts,
	}
	scan.record = func(fset *token.FileSet, value string, pos token.Pos) {
		if !envNameRE.MatchString(value) {
			return
		}
		scan.addPackageRef(scan.pkgDir, value, pos)
		if _, seen := res.Referenced[value]; seen {
			return
		}
		res.Referenced[value] = site(fset, pos)
	}
	visitor := &rangeVisitor{s: scan}
	scan.fset = fset

	for _, pd := range parsedDirs {
		scan.consts = pd.consts
		scan.inRegistry = registryAbs != "" && pd.dirAbs == registryAbs
		scan.inEnvx = envxDirAbs != "" && pd.dirAbs == envxDirAbs
		scan.pkgDir = pd.pkgDir

		for idx, f := range pd.files {
			scan.envxNames, scan.envxDot = importLocalNames(f, EnvxImportPath)
			scan.osNames, scan.osDot = importLocalNames(f, "os")
			scan.importsByLocal = fileImportMap(f, pkgConsts)
			if opts.ContractImportPath != "" {
				var contractDot bool
				scan.contractNames, contractDot = importLocalNames(f, opts.ContractImportPath)
				if contractDot {
					return res, fmt.Errorf("envdoc: %s dot-imports %s — env consts must stay qualified so the coverage scan can see them", pd.filePaths[idx], opts.ContractImportPath)
				}
			} else {
				scan.contractNames = nil
			}
			scan.scanContractDupDecls(f)
			// Reset the per-file walk state instead of re-allocating
			// the scan (and a visitor per AST node) for every file —
			// the stack slices are balanced-empty between walks, so a
			// truncate keeps the backing arrays for reuse.
			scan.stack = scan.stack[:0]
			scan.scopes = scan.scopes[:0]
			clear(scan.pendingKnobs)
			visitor.frames = visitor.frames[:0]
			ast.Walk(visitor, f)
		}
	}

	return res, nil
}

func readGoModulePath(rootAbs string) string {
	raw, err := os.ReadFile(filepath.Join(rootAbs, "go.mod"))
	if err != nil {
		return ""
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(line, "module "); ok {
			return strings.Trim(strings.TrimSpace(rest), `"`)
		}
	}
	return ""
}

func fileImportMap(f *ast.File, pkgConsts map[string]map[string]string) map[string]string {
	if len(pkgConsts) == 0 {
		return nil
	}
	var out map[string]string
	for _, spec := range f.Imports {
		p := strings.Trim(spec.Path.Value, `"`)
		if _, ok := pkgConsts[p]; !ok {
			continue
		}
		var local string
		switch {
		case spec.Name == nil:
			local = p[strings.LastIndex(p, "/")+1:]
		case spec.Name.Name == "_" || spec.Name.Name == ".":
			continue
		default:
			local = spec.Name.Name
		}
		if out == nil {
			out = map[string]string{}
		}
		out[local] = p
	}
	return out
}
