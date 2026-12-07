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
	"unicode"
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
		if len(kw) > 0 {
			return nil, fmt.Errorf("%s: keyword arguments are not supported", m.name)
		}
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
			return nil, immutableSeqErr("append", sv.kind)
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
			return nil, immutableSeqErr("extend", sv.kind)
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
		if sv, ok := asSeq(args[0]); ok {
			if sv.len() > maxSeqElems {
				return nil, fmt.Errorf("%s: prefix/suffix sequence exceeds %d elements", m.name, maxSeqElems)
			}
			for i := range sv.len() {
				pat := Stringify(sv.at(i))
				if m.name == "endswith" {
					if strings.HasSuffix(str, pat) {
						return true, nil
					}
				} else if strings.HasPrefix(str, pat) {
					return true, nil
				}
			}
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
		parts, err := splitStringBounded(str, args, nil)
		if err != nil {
			return nil, err
		}
		return &List{parts}, nil
	case "strip":
		str, ok := m.obj.(string)
		if !ok {
			break
		}
		if len(args) > 0 && !IsNilOrUndef(args[0]) {
			return strings.Trim(str, Stringify(args[0])), nil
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
			if sv.kind == seqRange {
				if idx, found, handled := rangeLookup(sv.rngVal, args[0]); handled {
					if !found {
						return nil, errors.New("index: not found")
					}
					return int64(idx), nil
				}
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
			return nil, immutableSeqErr("pop", sv.kind)
		}
	}
	return nil, fmt.Errorf("unknown method %q on %T", m.name, m.obj)
}

func immutableSeqErr(op string, kind seqKind) error {
	switch kind {
	case seqStr:
		return fmt.Errorf("%s: cannot mutate a []string value", op)
	case seqRange:
		return fmt.Errorf("%s: cannot mutate a range sequence (convert with | list first)", op)
	default:
		return fmt.Errorf("%s: cannot mutate an immutable []any sequence (convert with | list first)", op)
	}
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

func splitWSBoundedMax(s string, maxsplit int64) ([]any, error) {
	if maxsplit < 0 {
		return splitWSBounded(s)
	}
	var out []any
	i := 0
	for i < len(s) {
		r, size := utf8.DecodeRuneInString(s[i:])
		if !unicode.IsSpace(r) {
			break
		}
		i += size
	}
	if i >= len(s) {
		return nil, nil
	}
	for int64(len(out)) < maxsplit && i < len(s) {
		if len(out) >= maxSeqElems {
			return nil, fmt.Errorf("split: output exceeds %d elements", maxSeqElems)
		}
		j := i
		for j < len(s) {
			r, size := utf8.DecodeRuneInString(s[j:])
			if unicode.IsSpace(r) {
				break
			}
			j += size
		}
		out = append(out, s[i:j])
		i = j
		for i < len(s) {
			r, size := utf8.DecodeRuneInString(s[i:])
			if !unicode.IsSpace(r) {
				break
			}
			i += size
		}
	}
	if i < len(s) {
		if len(out) >= maxSeqElems {
			return nil, fmt.Errorf("split: output exceeds %d elements", maxSeqElems)
		}
		out = append(out, s[i:])
	}
	return out, nil
}

func splitStringBounded(s string, args []any, kw map[string]any) ([]any, error) {
	ap := argParser{args: args, kw: kw}
	sepVal, hasSep := ap.raw("sep", 0)
	maxVal, hasMax := ap.raw("maxsplit", 1)
	maxsplit := int64(-1)
	if hasMax && !IsNilOrUndef(maxVal) {
		ms, ok := ToInt(maxVal)
		if !ok {
			return nil, errors.New("split: maxsplit must be an integer")
		}
		maxsplit = ms
	}
	if !hasSep || sepVal == nil {
		return splitWSBoundedMax(s, maxsplit)
	}
	sep := Stringify(sepVal)
	if sep == "" {
		return nil, errors.New("split: empty separator")
	}
	if maxsplit < 0 {
		return splitAnyBounded(s, sep)
	}
	totalParts := int64(strings.Count(s, sep)) + 1
	outCount := totalParts
	if maxsplit < totalParts-1 {
		outCount = maxsplit + 1
	}
	if outCount > maxSeqElems {
		return nil, fmt.Errorf("split: output exceeds %d elements", maxSeqElems)
	}
	n := -1
	if maxsplit <= int64(len(s)) {
		n = int(maxsplit) + 1
	}
	raw := strings.SplitN(s, sep, n)
	out := make([]any, len(raw))
	for i, p := range raw {
		out[i] = p
	}
	return out, nil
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
