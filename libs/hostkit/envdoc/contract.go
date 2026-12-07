package envdoc

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Contract holds the parsed environment-name contract package: ByConst
// maps each exported Env* const name to its env-var value, Values holds
// the set of env-var values, and Declared holds every const name
// declared in the contract package (env-valued or not) so references to
// non-env constants are skipped rather than reported as unresolved.
type Contract struct {
	ByConst  map[string]string
	Values   map[string]bool
	Declared map[string]bool
}

// CollectContract parses all non-test *.go files in dir and collects the
// package's string constants into a Contract. When envPrefix is
// non-empty (e.g. "NODE_HOST_AGENT_"), only values matching
// ^<envPrefix>[A-Z0-9_]+$ are recorded as contract env vars; otherwise
// any value matching envNameRE is accepted.
//
// constPrefix optionally specifies the required Go constant name prefix
// for contract env vars (omitted defaults to "Env" when envPrefix is
// non-empty; pass "" explicitly to disable the const-prefix check). An
// env-valued constant violating a non-empty constPrefix returns an error.
func CollectContract(dir, envPrefix string, constPrefix ...string) (Contract, error) {
	reqConstPrefix := ""
	if len(constPrefix) > 0 {
		reqConstPrefix = constPrefix[0]
	} else if envPrefix != "" {
		reqConstPrefix = "Env"
	}

	var valueRE *regexp.Regexp
	if envPrefix != "" {
		valueRE = regexp.MustCompile("^" + regexp.QuoteMeta(envPrefix) + "[A-Z0-9_]+$")
	} else {
		valueRE = envNameRE
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return Contract{}, fmt.Errorf("envdoc: read contract dir %s: %w", dir, err)
	}

	c := Contract{
		ByConst:  map[string]string{},
		Values:   map[string]bool{},
		Declared: map[string]bool{},
	}

	type parsedFile struct {
		path string
		file *ast.File
	}
	var parsed []parsedFile
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || filepath.Ext(name) != ".go" || strings.HasSuffix(name, "_test.go") {
			continue
		}
		path := filepath.Join(dir, name)
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return Contract{}, fmt.Errorf("envdoc: parse %s: %w", path, err)
		}
		parsed = append(parsed, parsedFile{path: path, file: f})
	}
	if len(parsed) == 0 {
		return Contract{}, fmt.Errorf("envdoc: no .go files under contract dir %s", dir)
	}

	astFiles := make([]*ast.File, len(parsed))
	for i, pf := range parsed {
		astFiles[i] = pf.file
	}
	pkgConsts := PackageStringConsts(astFiles)

	for _, pf := range parsed {
		for _, decl := range pf.file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			var vals []ast.Expr
			for _, spec := range gen.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				if len(vs.Values) > 0 {
					vals = vs.Values
				}
				for i, n := range vs.Names {
					c.Declared[n.Name] = true
					if i >= len(vals) {
						continue
					}
					v, ok := pkgConsts[n.Name]
					if !ok || !valueRE.MatchString(v) {
						continue
					}
					if reqConstPrefix != "" && !strings.HasPrefix(n.Name, reqConstPrefix) {
						return Contract{}, fmt.Errorf("envdoc: %s declares %s = %q — env-name consts "+
							"must use the %s* prefix (the const name IS "+
							"the contract handle)", pf.path, n.Name, v, reqConstPrefix)
					}
					c.ByConst[n.Name] = v
					c.Values[v] = true
				}
			}
		}
	}
	return c, nil
}

func contractValueRegexp(prefix string) *regexp.Regexp {
	if prefix == "" {
		return nil
	}
	return regexp.MustCompile("^" + regexp.QuoteMeta(prefix) + "[A-Z0-9_]+$")
}

func resolveDirRelativeOrAbs(rootAbs, dir string) (string, error) {
	if filepath.IsAbs(dir) {
		return filepath.Clean(dir), nil
	}
	if rootAbs != "" {
		joined := filepath.Join(rootAbs, dir)
		if _, err := os.Stat(joined); err == nil {
			return filepath.Abs(joined)
		}
		// If dir does not start with "..", prefer Root-relative so missing
		// paths like "internal/envnames" report the Root-joined location.
		if !strings.HasPrefix(filepath.Clean(dir), "..") {
			return filepath.Abs(joined)
		}
	}
	return filepath.Abs(dir)
}

func (s *fileScan) addPackageRef(pkgDir, name string, pos token.Pos) {
	if name == "" || pkgDir == "" || s.res.PackageRefs == nil {
		return
	}
	p := s.fset.Position(pos)
	vars := s.res.PackageRefs[pkgDir]
	if vars == nil {
		vars = map[string]map[string]int{}
		s.res.PackageRefs[pkgDir] = vars
	}
	files := vars[name]
	if files == nil {
		files = map[string]int{}
		vars[name] = files
	}
	base := filepath.Base(p.Filename)
	if cur, ok := files[base]; !ok || p.Line < cur {
		files[base] = p.Line
	}
}

func (s *fileScan) scanContractDupDecls(f *ast.File) {
	if s.contractRE == nil {
		return
	}
	for _, decl := range f.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		var vals []ast.Expr
		for _, spec := range gen.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			if len(vs.Values) > 0 {
				vals = vs.Values
			}
			for i, n := range vs.Names {
				if i >= len(vals) {
					continue
				}
				var val string
				var resolved bool
				if n.Name != "_" {
					val, resolved = s.consts[n.Name]
				}
				if !resolved {
					if lit, ok := vals[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if u, err := strconv.Unquote(lit.Value); err == nil {
							val, resolved = u, true
						}
					}
				}
				if resolved && s.contractRE.MatchString(val) {
					s.res.DupDecls = append(s.res.DupDecls,
						fmt.Sprintf("%s (%s)", s.site(s.fset, n.Pos()), n.Name))
					s.addPackageRef(s.pkgDir, val, n.Pos())
				}
			}
		}
	}
}
