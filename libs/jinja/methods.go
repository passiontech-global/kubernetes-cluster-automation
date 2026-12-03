// methods.go — attribute/index lookup and bound-method dispatch
// (obj.items(), obj.append(), ...) over the string/list/dict value
// shapes, plus the deep-equality walker and mapping view those
// dispatchers share.
package jinja

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"
)

// boundMethod wraps obj.method calls (items/append/endswith/...).
type boundMethod struct {
	obj  any
	name string
}

var mapMethodNames = map[string]bool{
	"items": true, "keys": true, "values": true, "get": true,
}

var listMethodNames = map[string]bool{
	"append": true, "extend": true, "pop": true, "index": true,
}

var strMethodNames = map[string]bool{
	"endswith": true, "startswith": true, "split": true, "strip": true, "index": true,
}

func getAttr(v any, key string) any {
	if mv, ok := asMap(v); ok {
		if val, found := mv.get(key); found {
			return val
		}
		if mapMethodNames[key] {
			return boundMethod{v, key}
		}
		return Undefined{key}
	}
	if _, ok := asSeq(v); ok {
		if listMethodNames[key] {
			return boundMethod{v, key}
		}
		return Undefined{key}
	}
	if _, ok := v.(string); ok {
		if strMethodNames[key] {
			return boundMethod{v, key}
		}
		return Undefined{key}
	}
	return Undefined{key}
}

func getIndex(v any, k any) (any, error) {
	if mv, ok := asMap(v); ok {
		key := Stringify(k)
		if val, found := mv.get(key); found {
			return val, nil
		}
		return Undefined{key}, nil
	}
	if sv, ok := asSeq(v); ok {
		i, ok := ToInt(k)
		if !ok {
			return nil, fmt.Errorf("non-integer index %v", k)
		}
		n := int64(sv.len())
		if i < 0 {
			i += n
		}
		if i < 0 || i >= n {
			return Undefined{"index"}, nil
		}
		return sv.at(int(i)), nil
	}
	if t, ok := v.(string); ok {
		i, ok := ToInt(k)
		if !ok {
			return Undefined{"index"}, nil
		}
		// Rune-based indexing without allocating []rune(t).
		if i < 0 {
			n := int64(utf8.RuneCountInString(t))
			i += n
			if i < 0 || i >= n {
				return Undefined{"index"}, nil
			}
			if n == int64(len(t)) {
				return t[i : i+1], nil
			}
		}
		var cur int64
		for _, r := range t {
			if cur == i {
				return string(r), nil
			}
			cur++
		}
		return Undefined{"index"}, nil
	}
	return Undefined{"index"}, nil
}

func callValue(fn any, args []any, kw map[string]any, s *scope) (any, error) {
	if m, ok := fn.(boundMethod); ok {
		return m.call(args, s)
	}
	if name, ok := fn.(builtinFunc); ok {
		return name(args, kw, s)
	}
	return nil, fmt.Errorf("not callable: %v (%T)", fn, fn)
}

type builtinFunc func(args []any, kw map[string]any, s *scope) (any, error)

func (m boundMethod) call(args []any, s *scope) (any, error) {
	switch m.name {
	case "items":
		if mv, ok := asMap(m.obj); ok {
			keys := mv.keys()
			pairs := make([]any, 0, len(keys))
			for _, k := range keys {
				v, _ := mv.get(k)
				pairs = append(pairs, &List{[]any{k, v}})
			}
			return &List{pairs}, nil
		}
	case "append":
		if l, ok := m.obj.(*List); ok {
			if l == nil {
				return nil, errors.New("append: cannot mutate a nil *List")
			}
			if len(l.V)+len(args) > maxSeqElems {
				return nil, fmt.Errorf("append: list exceeds %d elements", maxSeqElems)
			}
			l.V = append(l.V, args...)
			return nil, nil
		}
		if sv, ok := asSeq(m.obj); ok {
			if sv.kind == seqStr {
				return nil, errors.New("append: cannot mutate a []string value")
			}
			return nil, errors.New("append: cannot mutate an immutable []any sequence (convert with | list first)")
		}
	case "extend":
		if len(args) != 1 {
			return nil, errors.New("extend: expected exactly one iterable argument")
		}
		if l, ok := m.obj.(*List); ok {
			if l == nil {
				return nil, errors.New("extend: cannot mutate a nil *List")
			}
			exts, err := toIterBounded(args[0], maxSeqElems)
			if err != nil {
				return nil, fmt.Errorf("extend: %w", err)
			}
			if len(l.V)+len(exts) > maxSeqElems {
				return nil, fmt.Errorf("extend: list exceeds %d elements", maxSeqElems)
			}
			l.V = append(l.V, exts...)
			return nil, nil
		}
		if sv, ok := asSeq(m.obj); ok {
			if sv.kind == seqStr {
				return nil, errors.New("extend: cannot mutate a []string value")
			}
			return nil, errors.New("extend: cannot mutate an immutable []any sequence (convert with | list first)")
		}
	case "keys":
		if mv, ok := asMap(m.obj); ok {
			return &List{mv.keysAny()}, nil
		}
	case "values":
		if mv, ok := asMap(m.obj); ok {
			keys := mv.keys()
			out := make([]any, 0, len(keys))
			for _, k := range keys {
				v, _ := mv.get(k)
				out = append(out, v)
			}
			return &List{out}, nil
		}
	case "get":
		if isMappingValue(m.obj) {
			if len(args) == 0 {
				return nil, errors.New("get: missing key argument")
			}
			if v, ok := mapLookup(m.obj, Stringify(args[0])); ok {
				return v, nil
			}
			if len(args) > 1 {
				return args[1], nil
			}
			return nil, nil
		}
	case "endswith", "startswith":
		str, ok := m.obj.(string)
		if !ok {
			break
		}
		if len(args) == 0 {
			return false, nil
		}
		if m.name == "endswith" {
			return strings.HasSuffix(str, Stringify(args[0])), nil
		}
		return strings.HasPrefix(str, Stringify(args[0])), nil
	case "split":
		str, ok := m.obj.(string)
		if !ok {
			break
		}
		if len(args) == 0 {
			parts, err := splitWSBounded(str)
			if err != nil {
				return nil, err
			}
			return &List{parts}, nil
		}
		parts, err := splitAnyBounded(str, Stringify(args[0]))
		if err != nil {
			return nil, err
		}
		return &List{parts}, nil
	case "strip":
		str, ok := m.obj.(string)
		if !ok {
			break
		}
		return strings.TrimSpace(str), nil
	case "index":
		if len(args) == 0 {
			return nil, errors.New("index: missing argument")
		}
		if str, ok := m.obj.(string); ok {
			sub := Stringify(args[0])
			idx := strings.Index(str, sub)
			if idx < 0 {
				return nil, errors.New("index: not found")
			}
			return int64(utf8.RuneCountInString(str[:idx])), nil
		}
		if sv, ok := asSeq(m.obj); ok {
			if sv.len() > maxSeqElems {
				return nil, fmt.Errorf("index: sequence exceeds max %d elements", maxSeqElems)
			}
			ops := s.getBudget().seqOpsPtr()
			for i := range sv.len() {
				eq, err := deepEqBudget(sv.at(i), args[0], ops, "index")
				if err != nil {
					return nil, err
				}
				if eq {
					return int64(i), nil
				}
			}
			return nil, errors.New("index: not found")
		}
	case "pop":
		if l, ok := m.obj.(*List); ok {
			if l == nil {
				return nil, errors.New("pop: cannot mutate a nil *List")
			}
			if len(l.V) == 0 {
				return nil, errors.New("pop: empty list")
			}
			i := int64(len(l.V)) - 1
			if len(args) > 0 {
				j, ok := ToInt(args[0])
				if !ok {
					return nil, errors.New("pop: index must be an integer")
				}
				i = j
				// python list.pop accepts negative indices.
				if i < 0 {
					i += int64(len(l.V))
				}
			}
			if i < 0 || i >= int64(len(l.V)) {
				return nil, fmt.Errorf("pop: index %d out of range", i)
			}
			v := l.V[i]
			l.V = slices.Delete(l.V, int(i), int(i)+1)
			return v, nil
		}
		if sv, ok := asSeq(m.obj); ok {
			if sv.kind == seqStr {
				return nil, errors.New("pop: cannot mutate a []string value")
			}
			return nil, errors.New("pop: cannot mutate an immutable []any sequence (convert with | list first)")
		}
	}
	return nil, fmt.Errorf("unknown method %q on %T", m.name, m.obj)
}

func splitWS(s string) []any {
	var out []any
	for f := range strings.FieldsSeq(s) {
		out = append(out, f)
	}
	return out
}

func splitWSBounded(s string) ([]any, error) {
	var out []any
	for f := range strings.FieldsSeq(s) {
		if len(out) >= maxSeqElems {
			return nil, fmt.Errorf("split: output exceeds %d elements", maxSeqElems)
		}
		out = append(out, f)
	}
	return out, nil
}

func splitAny(s, sep string) []any {
	parts := strings.Split(s, sep)
	out := make([]any, 0, len(parts))
	for _, p := range parts {
		out = append(out, p)
	}
	return out
}

func splitAnyBounded(s, sep string) ([]any, error) {
	var n int
	if sep == "" {
		n = utf8.RuneCountInString(s)
	} else {
		n = strings.Count(s, sep) + 1
	}
	if n > maxSeqElems {
		return nil, fmt.Errorf("split: output exceeds %d elements", maxSeqElems)
	}
	return splitAny(s, sep), nil
}

// isMappingValue reports whether v is any mapping shape the engine
// understands (*OMap, map[string]any, map[string]string).
func isMappingValue(v any) bool {
	_, ok := asMap(v)
	return ok
}

// mapLookup resolves one key on any mapping shape without allocating.
func mapLookup(v any, key string) (any, bool) {
	if mv, ok := asMap(v); ok {
		return mv.get(key)
	}
	return nil, false
}

// mappingLen reports the entry count for any mapping shape without allocating.
func mappingLen(v any) (int, bool) {
	mv, ok := asMap(v)
	return mv.len(), ok
}
