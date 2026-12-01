// knob.go — envx.Knob literal scanning and Resolve-callback binding
// for ScanTree.
package envdoc

import (
	"go/ast"
	"go/token"
	"slices"
)

// isKnobType reports whether t names envx.Knob (or bare Knob when
// dot-imported or inside the envx package).
func (s *fileScan) isKnobType(t ast.Expr) bool {
	switch x := t.(type) {
	case *ast.SelectorExpr:
		recv, ok := x.X.(*ast.Ident)
		return ok && x.Sel.Name == "Knob" && slices.Contains(s.envxNames, recv.Name) && s.localDeclDepth(recv.Name) < 0
	case *ast.Ident:
		return (s.inEnvx || s.envxDot) && x.Name == "Knob" && s.localDeclDepth(x.Name) < 0
	}
	return false
}

// markKnobContainerElems marks untyped element literals inside []envx.Knob{...},
// [N]envx.Knob{...}, or map[K]envx.Knob{...} so elided `{Name, Resolve}` rows
// are recognized by scanKnobLit when ast.Walk visits them next.
func (s *fileScan) markKnobContainerElems(cl *ast.CompositeLit) {
	mark := func(expr ast.Expr) {
		elem, ok := expr.(*ast.CompositeLit)
		if !ok || elem.Type != nil {
			return
		}
		if s.pendingKnobs == nil {
			s.pendingKnobs = map[*ast.CompositeLit]bool{}
		}
		s.pendingKnobs[elem] = true
	}
	switch t := cl.Type.(type) {
	case *ast.ArrayType:
		if !s.isKnobType(t.Elt) {
			return
		}
		for _, elt := range cl.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				mark(kv.Value)
			} else {
				mark(elt)
			}
		}
	case *ast.MapType:
		if !s.isKnobType(t.Value) {
			return
		}
		for _, elt := range cl.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				mark(kv.Value)
			}
		}
	}
}

// scanKnobLit handles the documented `envx.Knob{Name: "ENV_VAR", Resolve: func(k string) { ... }}`
// (and elided-type slice/unkeyed variants) idiom: records the Name expression
// as an env key and, when Name resolved cleanly and Resolve is a single-param
// FuncLit, pushes a rangeFrame binding that parameter across Resolve.Body so
// `envx.String(k, ...)` inside Resolve does not falsely report k as Unresolved.
func (s *fileScan) scanKnobLit(cl *ast.CompositeLit) bool {
	isPending := s.pendingKnobs[cl]
	if isPending {
		delete(s.pendingKnobs, cl)
	}
	if !isPending && !s.isKnobType(cl.Type) {
		return false
	}
	var nameExpr ast.Expr
	var namePos token.Pos
	var resolveLit *ast.FuncLit
	hasKV := false
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		hasKV = true
		key, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		switch key.Name {
		case "Name":
			nameExpr = kv.Value
			namePos = kv.Pos()
		case "Resolve":
			if fn, ok := kv.Value.(*ast.FuncLit); ok {
				resolveLit = fn
			}
		}
	}
	if !hasKV && len(cl.Elts) == 2 {
		nameExpr = cl.Elts[0]
		namePos = cl.Elts[0].Pos()
		if fn, ok := cl.Elts[1].(*ast.FuncLit); ok {
			resolveLit = fn
		}
	}
	if nameExpr == nil {
		return false
	}
	unresolvedBefore := len(s.res.Unresolved)
	resolved := s.addKey(nameExpr, namePos)
	clean := resolved && len(s.res.Unresolved) == unresolvedBefore
	if !resolved && len(s.res.Unresolved) == unresolvedBefore {
		s.res.Unresolved = append(s.res.Unresolved,
			s.site(s.fset, namePos)+" (knob name)")
	}
	if resolveLit == nil || resolveLit.Body == nil || resolveLit.Type == nil || resolveLit.Type.Params == nil {
		return false
	}
	var paramName string
	for _, field := range resolveLit.Type.Params.List {
		for _, n := range field.Names {
			if paramName != "" {
				return false
			}
			paramName = n.Name
		}
	}
	if paramName == "" || paramName == "_" {
		return false
	}
	// Resolve's FuncLit pushes its own scope (+1) when entered, so the
	// binding's scopeDepth must exceed the FuncLit param scope (+1) so
	// addKey recognizes k as knob-bound rather than shadowed by the param,
	// while a top-level local declaration inside Resolve.Body (at +2) is
	// caught as shadowing k.
	s.stack = append(s.stack, &rangeFrame{
		body:       resolveLit.Body,
		names:      map[string]bindPos{paramName: bindValue},
		coverValue: clean,
		dynValue:   !clean,
		scopeDepth: len(s.scopes) + 1,
	})
	return true
}
