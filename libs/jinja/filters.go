// filters.go — applyFilter dispatch plus the scalar/string filter
// cases. Codec/indent filters live in filters_codec.go, regex filters
// in filters_regex.go / filters_regex_replace.go, the sequence/set
// family in filters_seq.go, |sort and its key machinery in
// filters_sort.go, printf-style format in filters_format.go, and the
// map/select/reject family in filters_select.go.
package jinja

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ---------------- filters ----------------

// errUnknownFilter marks an UNREGISTERED filter name. filterMap's
// getAttr fallback keys on it via errors.Is, so a known filter's
// runtime error (bad regex, bad JSON, divide by zero) surfaces
// instead of being swallowed into an Undefined attribute read.
var errUnknownFilter = errors.New("unsupported filter")

// hexish reports whether s looks like a hex number (0x/0X prefix,
// after python's sign/whitespace conventions): strconv.ParseFloat
// accepts "0x1p-2"-style hex floats python's float() rejects, so the
// |int decimal fallback must skip them.
func hexish(s string) bool {
	s = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "+"), "-"))
	return len(s) > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')
}

// parseIntBase parses s in the given base with Python 3 int(s, base)
// semantics: optional +/- followed by 0x/0X (base 16), 0o/0O (base 8),
// or 0b/0B (base 2), rejecting empty bodies ("0x"), inner signs
// ("0x-10", "0x+10"), and underscores ("1_000", "0x_10"). For base == 0,
// all-zero strings ("0", "000") parse as 0 while other leading-zero
// numbers without a base prefix ("010") are rejected.
func parseIntBase(s string, base int) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" || base < 0 || base == 1 || base > 36 {
		return 0, strconv.ErrSyntax
	}
	if strings.ContainsRune(s, '_') {
		return 0, strconv.ErrSyntax
	}
	sign := ""
	rest := s
	if rest[0] == '+' || rest[0] == '-' {
		sign = rest[:1]
		rest = rest[1:]
		if rest == "" {
			return 0, strconv.ErrSyntax
		}
	}
	if base == 0 {
		switch {
		case len(rest) >= 2 && rest[0] == '0' && (rest[1] == 'x' || rest[1] == 'X'):
			base = 16
			rest = rest[2:]
		case len(rest) >= 2 && rest[0] == '0' && (rest[1] == 'o' || rest[1] == 'O'):
			base = 8
			rest = rest[2:]
		case len(rest) >= 2 && rest[0] == '0' && (rest[1] == 'b' || rest[1] == 'B'):
			base = 2
			rest = rest[2:]
		case rest[0] == '0':
			for i := 1; i < len(rest); i++ {
				if rest[i] != '0' {
					return 0, strconv.ErrSyntax
				}
			}
			return 0, nil
		default:
			base = 10
		}
		if rest == "" || rest[0] == '+' || rest[0] == '-' {
			return 0, strconv.ErrSyntax
		}
		return strconv.ParseInt(sign+rest, base, 64)
	}
	if base == 2 || base == 8 || base == 16 {
		var p0, p1 byte
		switch base {
		case 2:
			p0, p1 = 'b', 'B'
		case 8:
			p0, p1 = 'o', 'O'
		case 16:
			p0, p1 = 'x', 'X'
		}
		if len(rest) >= 2 && rest[0] == '0' && (rest[1] == p0 || rest[1] == p1) {
			rest = rest[2:]
			if rest == "" || rest[0] == '+' || rest[0] == '-' {
				return 0, strconv.ErrSyntax
			}
		}
	}
	return strconv.ParseInt(sign+rest, base, 64)
}

// floatToInt64 converts NaN/±Inf-free floats into int64: Go's
// int64() on NaN/±Inf or an out-of-range value yields platform
// garbage (typically MinInt64), which |int must never return.
// Out-of-range on EITHER end reports false — callers fall back to
// the filter's default instead of a clamped lie (python's bignum
// has no int64 form here, so the default is the honest answer).
func floatToInt64(f float64) (int64, bool) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	// float64(math.MinInt64) is exactly -2^63 and float64(math.MaxInt64)
	// rounds UP to 2^63 — both bounds are exact powers of two, so a
	// strict compare keeps every in-range float (f == -2^63 still
	// yields MinInt64) and rejects genuine overflow on BOTH ends.
	// The old `f <= MinInt64` clamp reported MinInt64 for -1e300 —
	// a value no int64 holds; the filter's default is the honest
	// answer, same as positive overflow.
	if f < float64(math.MinInt64) || f >= float64(math.MaxInt64) {
		return 0, false
	}
	return int64(f), true
}

type filterFunc func(v any, args []any, kw map[string]any, s *scope) (any, error)

// filterTable maps filter names to their implementations. Initialized in
// init() to avoid a Go static initialization cycle through filterMap ->
// applyFilter -> filterTable.
var filterTable map[string]filterFunc

func init() {
	wrapTest := func(testName string) filterFunc {
		return func(v any, args []any, _ map[string]any, s *scope) (any, error) {
			return runTestInScope(testName, v, args, s)
		}
	}
	filterTable = map[string]filterFunc{
		"default": filterDefault,
		"d":       filterDefault,
		"basename": func(v any, _ []any, _ map[string]any, _ *scope) (any, error) {
			sv := Stringify(v)
			return sv[strings.LastIndex(sv, "/")+1:], nil
		},
		"join":   filterJoin,
		"list":   filterList,
		"length": filterLength,
		"count":  filterLength,
		"first":  filterFirst,
		"last":   filterLast,
		"sort": func(v any, args []any, kw map[string]any, s *scope) (any, error) {
			return filterSort(v, args, kw, s.getBudget().sortStepsPtr())
		},
		"unique": func(v any, _ []any, _ map[string]any, s *scope) (any, error) {
			b := s.getBudget()
			return filterUniqueBudget(v, b.seqOpsPtr(), b.seqElemsPtr())
		},
		"difference": func(v any, args []any, _ map[string]any, s *scope) (any, error) {
			b := s.getBudget()
			return filterDifferenceBudget(v, args, b.seqOpsPtr(), b.seqElemsPtr())
		},
		"union": func(v any, args []any, _ map[string]any, s *scope) (any, error) {
			b := s.getBudget()
			return filterUnionBudget(v, args, b.seqOpsPtr(), b.seqElemsPtr())
		},
		"dict2items": func(v any, _ []any, _ map[string]any, _ *scope) (any, error) { return filterDict2Items(v) },
		"items2dict": func(v any, args []any, kw map[string]any, _ *scope) (any, error) {
			return filterItems2Dict(v, args, kw)
		},
		"map": filterMap,
		"selectattr": func(v any, args []any, _ map[string]any, s *scope) (any, error) {
			return filterSelectAttr(v, args, true, s)
		},
		"rejectattr": func(v any, args []any, _ map[string]any, s *scope) (any, error) {
			return filterSelectAttr(v, args, false, s)
		},
		"reject": func(v any, args []any, _ map[string]any, s *scope) (any, error) { return filterTest(v, args, false, s) },
		"select": func(v any, args []any, _ map[string]any, s *scope) (any, error) { return filterTest(v, args, true, s) },
		"bool":   filterBool,
		"int":    filterInt,
		"float":  filterFloat,
		"string": func(v any, _ []any, _ map[string]any, _ *scope) (any, error) { return Stringify(v), nil },
		"trim": func(v any, args []any, kw map[string]any, _ *scope) (any, error) {
			ap := argParser{args: args, kw: kw}
			if chars, ok := ap.raw("chars", 0); ok && !IsNilOrUndef(chars) {
				return strings.Trim(Stringify(v), Stringify(chars)), nil
			}
			return strings.TrimSpace(Stringify(v)), nil
		},
		"split": filterSplit,
		"lower": func(v any, _ []any, _ map[string]any, _ *scope) (any, error) {
			return strings.ToLower(Stringify(v)), nil
		},
		"upper": func(v any, _ []any, _ map[string]any, _ *scope) (any, error) {
			return strings.ToUpper(Stringify(v)), nil
		},
		"regex_escape":  func(v any, _ []any, _ map[string]any, _ *scope) (any, error) { return filterRegexEscape(v) },
		"regex_replace": func(v any, args []any, _ map[string]any, _ *scope) (any, error) { return filterRegexReplace(v, args) },
		"regex_findall": func(v any, args []any, _ map[string]any, _ *scope) (any, error) { return filterRegexFindall(v, args) },
		"regex_search":  func(v any, args []any, _ map[string]any, _ *scope) (any, error) { return filterRegexSearch(v, args) },
		"ternary":       filterTernary,
		"to_json":       func(v any, _ []any, _ map[string]any, _ *scope) (any, error) { return filterToJSON(v) },
		"from_json":     func(v any, _ []any, _ map[string]any, _ *scope) (any, error) { return filterFromJSON(v) },
		"from_yaml":     func(v any, _ []any, _ map[string]any, _ *scope) (any, error) { return filterFromYAML(v) },
		"to_yaml":       func(v any, _ []any, _ map[string]any, _ *scope) (any, error) { return filterToYAML(v) },
		"to_nice_yaml":  func(v any, _ []any, _ map[string]any, _ *scope) (any, error) { return filterToYAML(v) },
		"b64decode":     func(v any, _ []any, _ map[string]any, _ *scope) (any, error) { return filterB64Decode(v) },
		"b64encode":     func(v any, _ []any, _ map[string]any, _ *scope) (any, error) { return filterB64Encode(v) },
		"hash": func(v any, args []any, kw map[string]any, _ *scope) (any, error) {
			return filterHash(v, args, kw)
		},
		"min": func(v any, _ []any, _ map[string]any, s *scope) (any, error) {
			return filterMinMax(v, "min", false, s.getBudget().sortStepsPtr())
		},
		"max": func(v any, _ []any, _ map[string]any, s *scope) (any, error) {
			return filterMinMax(v, "max", true, s.getBudget().sortStepsPtr())
		},
		"format": func(v any, args []any, _ map[string]any, _ *scope) (any, error) { return pyFormat(Stringify(v), args) },
		"indent": func(v any, args []any, kw map[string]any, _ *scope) (any, error) { return filterIndent(v, args, kw) },
		"flatten": func(v any, _ []any, _ map[string]any, s *scope) (any, error) {
			return filterFlattenBudget(v, s.getBudget().flattenStepsPtr())
		},
		"zip":       func(v any, args []any, _ map[string]any, _ *scope) (any, error) { return filterZip(v, args) },
		"equalto":   wrapTest("equalto"),
		"eq":        wrapTest("eq"),
		"search":    wrapTest("search"),
		"mandatory": filterMandatory,
	}
}

func applyFilter(name string, v any, args []any, kw map[string]any, s *scope) (any, error) {
	if fn, ok := filterTable[name]; ok {
		return fn(v, args, kw, s)
	}
	return nil, fmt.Errorf("%w: %q", errUnknownFilter, name)
}

func filterBool(v any, _ []any, _ map[string]any, _ *scope) (any, error) {
	if s, ok := v.(string); ok {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "true", "yes", "on", "1":
			return true, nil
		default:
			return false, nil
		}
	}
	return Truthy(v), nil
}

func filterDefault(v any, args []any, kw map[string]any, _ *scope) (any, error) {
	// jinja2 do_default(value, default_value='', boolean=False) —
	// the kwargs carry the same parameters the positional args do
	// (kwargs win, as the python call they mirror would enforce).
	ap := argParser{args: args, kw: kw}
	def := ap.anyArg("default_value", 0, "")
	useBool := ap.boolArg("boolean", 1, false)
	if IsNilOrUndef(v) {
		return def, nil
	}
	if useBool && !Truthy(v) {
		return def, nil
	}
	return v, nil
}

func filterJoin(v any, args []any, kw map[string]any, _ *scope) (any, error) {
	sep := Stringify(argParser{args: args, kw: kw}.anyArg("d", 0, ""))
	items, err := toIterBounded(v, maxSeqElems)
	if err != nil {
		return nil, fmt.Errorf("join: %w", err)
	}
	parts := make([]string, 0, len(items))
	total := 0
	for _, it := range items {
		p := Stringify(it)
		total += len(p)
		if total > maxStringBytes {
			return nil, fmt.Errorf("join: output exceeds %d bytes", maxStringBytes)
		}
		parts = append(parts, p)
	}
	// The separator bytes count toward the output too —
	// range(1e6) | join(sep_1MiB) passed the per-item check
	// while strings.Join allocated ~1 TiB. Guard len(sep) >
	// maxStringBytes before multiplying so large counts cannot
	// overflow int.
	if len(parts) > 1 && len(sep) > 0 {
		if len(sep) > maxStringBytes || len(parts)-1 > (maxStringBytes-total)/len(sep) {
			return nil, fmt.Errorf("join: output exceeds %d bytes", maxStringBytes)
		}
	}
	return strings.Join(parts, sep), nil
}

func filterList(v any, _ []any, _ map[string]any, _ *scope) (any, error) {
	// Clone: ToIter hands back the LIVE backing slice of a
	// *List/[]any — wrapping it unchecked let .pop()/.append()
	// on the result mutate the caller's original value.
	items, err := toIterBounded(v, maxSeqElems)
	if err != nil {
		return nil, fmt.Errorf("list: %w", err)
	}
	return &List{slices.Clone(items)}, nil
}

func filterLength(v any, _ []any, _ map[string]any, _ *scope) (any, error) {
	if t, ok := v.(string); ok {
		// Rune count, not bytes — s[i] indexing and for-loops
		// already operate in runes, so len() must agree or a
		// multibyte string reports ~3x its real length.
		return int64(utf8.RuneCountInString(t)), nil
	}
	if sv, ok := asSeq(v); ok {
		return int64(sv.len()), nil
	}
	if mv, ok := asMap(v); ok {
		return int64(mv.len()), nil
	}
	return int64(0), nil
}

func filterFirst(v any, _ []any, _ map[string]any, _ *scope) (any, error) {
	if s, ok := v.(string); ok {
		if s == "" {
			return Undefined{"first"}, nil
		}
		r, _ := utf8.DecodeRuneInString(s)
		return string(r), nil
	}
	if sv, ok := asSeq(v); ok {
		if sv.len() > maxSeqElems {
			return nil, fmt.Errorf("first: sequence exceeds max %d elements", maxSeqElems)
		}
		if sv.len() == 0 {
			return Undefined{"first"}, nil
		}
		return sv.at(0), nil
	}
	l, err := toIterBounded(v, maxSeqElems)
	if err != nil {
		return nil, fmt.Errorf("first: %w", err)
	}
	if len(l) == 0 {
		return Undefined{"first"}, nil
	}
	return l[0], nil
}

func filterLast(v any, _ []any, _ map[string]any, _ *scope) (any, error) {
	if s, ok := v.(string); ok {
		if s == "" {
			return Undefined{"last"}, nil
		}
		r, _ := utf8.DecodeLastRuneInString(s)
		return string(r), nil
	}
	if sv, ok := asSeq(v); ok {
		if sv.len() > maxSeqElems {
			return nil, fmt.Errorf("last: sequence exceeds max %d elements", maxSeqElems)
		}
		if sv.len() == 0 {
			return Undefined{"last"}, nil
		}
		return sv.at(sv.len() - 1), nil
	}
	l, err := toIterBounded(v, maxSeqElems)
	if err != nil {
		return nil, fmt.Errorf("last: %w", err)
	}
	if len(l) == 0 {
		return Undefined{"last"}, nil
	}
	return l[len(l)-1], nil
}

func filterInt(v any, args []any, kw map[string]any, _ *scope) (any, error) {
	// Python parity: the default is returned VERBATIM when
	// conversion fails — x|int(default="abc") yields "abc",
	// not ToInt("abc")==0. Keep it untyped so a non-numeric
	// default survives to the return.
	ap := argParser{args: args, kw: kw}
	def := ap.anyArg("default", 0, int64(0))
	base, ok := ap.intArg("base", 1, 10)
	if !ok {
		return def, nil
	}
	switch t := v.(type) {
	case int64:
		return t, nil
	case float64:
		if i, ok := floatToInt64(t); ok {
			return i, nil
		}
	case float32:
		if i, ok := floatToInt64(float64(t)); ok {
			return i, nil
		}
	case bool:
		if t {
			return int64(1), nil
		}
		return int64(0), nil
	case string:
		if base < 0 || base == 1 || base > 36 {
			return def, nil
		}
		i, err := parseIntBase(t, int(base))
		if err == nil {
			return i, nil
		}
		// The float fallback is a base-10 decimal convenience:
		// int("1.5") → 1. With base != 10 (int("1.5", 16) is a
		// ValueError in python), and never for a hex string or
		// underscore-separated string — Go's ParseFloat accepts
		// "0x1p-2" and "1_000", which must not bypass base rules.
		if base == 10 && !hexish(t) && !strings.ContainsRune(t, '_') {
			// TrimSpace like the ParseInt above — " 1.5 " | int
			// must not fail the decimal fallback on padding
			// python's float() tolerates.
			if f, err := strconv.ParseFloat(strings.TrimSpace(t), 64); err == nil {
				// NaN/±Inf/out-of-int64-range floats used to
				// truncate into platform garbage — the
				// default is the honest answer for those,
				// while finite underflow clamps (see
				// floatToInt64).
				if i, ok := floatToInt64(f); ok {
					return i, nil
				}
			}
		}
	default:
		// Every other Go integer type (int, int32, uint, ...).
		if i, ok := asInt64(v); ok {
			return i, nil
		}
	}
	return def, nil
}

func filterFloat(v any, args []any, kw map[string]any, _ *scope) (any, error) {
	// jinja2 do_float(value, default=0.0): the default is
	// returned VERBATIM on a failed conversion — the same
	// untyped-default quirk as |int, so x|float('n/a') yields
	// the string, not 0.
	def := argParser{args: args, kw: kw}.anyArg("default", 0, float64(0))
	if f, ok := toFloat(v); ok {
		return f, nil
	}
	return def, nil
}

func filterSplit(v any, args []any, kw map[string]any, _ *scope) (any, error) {
	parts, err := splitStringBounded(Stringify(v), args, kw)
	if err != nil {
		return nil, err
	}
	return &List{parts}, nil
}

func filterTernary(v any, args []any, _ map[string]any, _ *scope) (any, error) {
	if Truthy(v) && len(args) > 0 {
		return args[0], nil
	}
	if len(args) > 1 {
		return args[1], nil
	}
	return nil, nil
}

func filterMandatory(v any, _ []any, _ map[string]any, _ *scope) (any, error) {
	if IsNilOrUndef(v) {
		return nil, errors.New("mandatory: value undefined")
	}
	return v, nil
}

// argParser resolves filter parameters uniformly with precedence
// kw[name] > args[pos] > def.
type argParser struct {
	args []any
	kw   map[string]any
}

func (p argParser) raw(name string, pos int) (any, bool) {
	if name != "" {
		if v, ok := p.kw[name]; ok {
			return v, true
		}
	}
	if pos >= 0 && pos < len(p.args) {
		return p.args[pos], true
	}
	return nil, false
}

func (p argParser) anyArg(name string, pos int, def any) any {
	if v, ok := p.raw(name, pos); ok {
		return v
	}
	return def
}

func (p argParser) strArg(name string, pos int, def string) string {
	v, ok := p.raw(name, pos)
	if !ok || IsNilOrUndef(v) {
		return def
	}
	return Stringify(v)
}

func (p argParser) intArg(name string, pos int, def int64) (int64, bool) {
	if v, ok := p.raw(name, pos); ok {
		return ToInt(v)
	}
	return def, true
}

func (p argParser) boolArg(name string, pos int, def bool) bool {
	if v, ok := p.raw(name, pos); ok {
		return Truthy(v)
	}
	return def
}
