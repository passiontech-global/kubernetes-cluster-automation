// filters_regex.go — regex_escape, regex_replace, regex_findall,
// regex_search, AST classification, and bounded findall matchers.
// Bounded regex_replace matchers live in filters_regex_replace.go.
package jinja

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

func filterRegexEscape(v any) (any, error) {
	s := Stringify(v)
	if err := outputSizeCap(len(s), "regex_escape"); err != nil {
		return nil, err
	}
	if len(s) > maxStringBytes/2 {
		extra := 0
		for i := 0; i < len(s); i++ {
			switch s[i] {
			case '\\', '.', '+', '*', '?', '(', ')', '|', '[', ']', '{', '}', '^', '$':
				extra++
			}
		}
		if err := outputSizeCap(len(s)+extra, "regex_escape"); err != nil {
			return nil, err
		}
	}
	out := regexp.QuoteMeta(s)
	if err := outputSizeCap(len(out), "regex_escape"); err != nil {
		return nil, err
	}
	return out, nil
}

func filterRegexReplace(v any, args []any) (any, error) {
	if len(args) < 2 {
		return v, nil
	}
	entry, err := cachedRegexpEntry(Stringify(args[0]))
	if err != nil {
		return nil, err
	}
	s := Stringify(v)
	repl := Stringify(args[1])
	if len(s) > maxStringBytes {
		return nil, fmt.Errorf("regex_replace: input exceeds %d bytes", maxStringBytes)
	}
	return regexReplaceBounded(entry, s, repl)
}

func filterRegexFindall(v any, args []any) (any, error) {
	if len(args) == 0 {
		return &List{}, nil
	}
	entry, err := cachedRegexpEntry(Stringify(args[0]))
	if err != nil {
		return nil, err
	}
	s := Stringify(v)
	if len(s) > maxStringBytes {
		return nil, fmt.Errorf("regex_findall: input exceeds %d bytes", maxStringBytes)
	}
	return regexFindallBounded(entry, s)
}

func filterRegexSearch(v any, args []any) (any, error) {
	if len(args) == 0 {
		return Undefined{"regex_search"}, nil
	}
	re, err := cachedRegexp(Stringify(args[0]))
	if err != nil {
		return nil, err
	}
	s := Stringify(v)
	if len(s) > maxStringBytes {
		return nil, fmt.Errorf("regex_search: input exceeds %d bytes", maxStringBytes)
	}
	if re.NumSubexp() == 0 {
		if loc := re.FindStringIndex(s); loc != nil {
			return s[loc[0]:loc[1]], nil
		}
		return Undefined{"regex_search"}, nil
	}
	m := re.FindStringSubmatch(s)
	if len(m) > 1 {
		out := make([]any, 0, len(m)-1)
		for _, g := range m[1:] {
			out = append(out, g)
		}
		return &List{out}, nil
	}
	if m != nil {
		return m[0], nil
	}
	return Undefined{"regex_search"}, nil
}

const (
	regexLeftFree  = 0 // no ^ / \A / (?m)^ / \b / \B anywhere: safe for incremental s[pos:]
	regexLeftBegin = 1 // must start at text begin (pos == 0): at most one match via FindStringSubmatchIndex(s)
	regexLeftFull  = 2 // general left-context assertion ((?m)^, \b, \B, a|^b): bounded FindAll
)

func hasLeftAnchor(r *syntax.Regexp) bool {
	switch r.Op {
	case syntax.OpBeginText, syntax.OpBeginLine, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	}
	for _, sub := range r.Sub {
		if hasLeftAnchor(sub) {
			return true
		}
	}
	return false
}

func mustStartAtTextBegin(r *syntax.Regexp) bool {
	switch r.Op {
	case syntax.OpBeginText:
		return true
	case syntax.OpCapture, syntax.OpPlus:
		return len(r.Sub) > 0 && mustStartAtTextBegin(r.Sub[0])
	case syntax.OpRepeat:
		return r.Min >= 1 && len(r.Sub) > 0 && mustStartAtTextBegin(r.Sub[0])
	case syntax.OpConcat:
		return len(r.Sub) > 0 && mustStartAtTextBegin(r.Sub[0])
	case syntax.OpAlternate:
		if len(r.Sub) == 0 {
			return false
		}
		for _, sub := range r.Sub {
			if !mustStartAtTextBegin(sub) {
				return false
			}
		}
		return true
	}
	return false
}

func classifyRegexReplace(pat string, hasExpand bool) (mode int, lit string, isLit, isEmpty, isLinePrefix bool) {
	if !hasExpand && !strings.ContainsAny(pat, `^$\.*+?()[]{}|`) {
		if utf8.ValidString(pat) && pat != "" && !strings.ContainsRune(pat, utf8.RuneError) {
			return regexLeftFree, pat, true, false, false
		}
	}
	ast, err := syntax.Parse(pat, syntax.Perl)
	if err != nil {
		return regexLeftFull, "", false, false, false
	}
	return classifyRegexReplaceAST(pat, ast, hasExpand)
}

func classifyRegexReplaceAST(pat string, ast *syntax.Regexp, hasExpand bool) (mode int, lit string, isLit, isEmpty, isLinePrefix bool) {
	if !hasExpand && !strings.ContainsAny(pat, `^$\.*+?()[]{}|`) {
		if utf8.ValidString(pat) && pat != "" && !strings.ContainsRune(pat, utf8.RuneError) {
			return regexLeftFree, pat, true, false, false
		}
	}
	if ast == nil {
		return regexLeftFull, "", false, false, false
	}
	if ast.Op == syntax.OpEmptyMatch {
		return regexLeftFree, "", false, true, false
	}
	if !hasExpand {
		litNode := ast
		if litNode.Op == syntax.OpCapture && len(litNode.Sub) == 1 {
			litNode = litNode.Sub[0]
		}
		if litNode.Op == syntax.OpLiteral && (litNode.Flags&syntax.FoldCase) == 0 && len(litNode.Rune) > 0 {
			s := string(litNode.Rune)
			if !strings.ContainsRune(s, utf8.RuneError) {
				return regexLeftFree, s, true, false, false
			}
		}
		if ast.Op == syntax.OpConcat && len(ast.Sub) == 2 && ast.Sub[0].Op == syntax.OpBeginLine {
			sub := ast.Sub[1]
			if sub.Op == syntax.OpCapture && len(sub.Sub) == 1 {
				sub = sub.Sub[0]
			}
			if sub.Op == syntax.OpLiteral && (sub.Flags&syntax.FoldCase) == 0 && len(sub.Rune) > 0 {
				s := string(sub.Rune)
				if !strings.ContainsRune(s, utf8.RuneError) && !strings.ContainsRune(s, '\n') {
					return regexLeftFull, s, false, false, true
				}
			}
		}
	}
	if !hasLeftAnchor(ast) {
		return regexLeftFree, "", false, false, false
	}
	if mustStartAtTextBegin(ast) {
		return regexLeftBegin, "", false, false, false
	}
	return regexLeftFull, "", false, false, false
}

func singleLiteralCaptureAST(ast *syntax.Regexp) (string, bool) {
	if ast == nil || ast.Op != syntax.OpCapture || len(ast.Sub) != 1 {
		return "", false
	}
	sub := ast.Sub[0]
	if sub.Op != syntax.OpLiteral || (sub.Flags&syntax.FoldCase) != 0 || len(sub.Rune) == 0 {
		return "", false
	}
	s := string(sub.Rune)
	if strings.ContainsRune(s, utf8.RuneError) {
		return "", false
	}
	return s, true
}

type dotSpanSpec struct {
	active   bool
	begin    bool // ^ / \A anchored (at most 1 match at pos=0)
	dotAll   bool // (?s) matches '\n' too
	plus     bool // + instead of * (must match >= 1 byte)
	captured bool // true when NumSubexp() == 1 covering the full match
}

func classifyDotSpan(ast *syntax.Regexp, numSubexp int) dotSpanSpec {
	if numSubexp > 1 {
		return dotSpanSpec{}
	}
	cur := ast
	captured := false
	if cur.Op == syntax.OpCapture && len(cur.Sub) == 1 {
		captured = true
		cur = cur.Sub[0]
	}
	begin := false
	if cur.Op == syntax.OpConcat && len(cur.Sub) == 2 && cur.Sub[0].Op == syntax.OpBeginText {
		begin = true
		cur = cur.Sub[1]
		if !captured && cur.Op == syntax.OpCapture && len(cur.Sub) == 1 {
			captured = true
			cur = cur.Sub[0]
		}
	}
	if (numSubexp == 1) != captured || (cur.Flags&syntax.NonGreedy) != 0 || len(cur.Sub) != 1 {
		return dotSpanSpec{}
	}
	var plus bool
	switch cur.Op {
	case syntax.OpStar:
	case syntax.OpPlus:
		plus = true
	default:
		return dotSpanSpec{}
	}
	var dotAll bool
	switch cur.Sub[0].Op {
	case syntax.OpAnyChar:
		dotAll = true
	case syntax.OpAnyCharNotNL:
	default:
		return dotSpanSpec{}
	}
	return dotSpanSpec{
		active:   true,
		begin:    begin,
		dotAll:   dotAll,
		plus:     plus,
		captured: captured,
	}
}

func scanDotSpan(d dotSpanSpec, s string, withSubmatch bool, onMatch func(m []int) error) error {
	var mBuf [4]int
	m := mBuf[:2]
	if withSubmatch && d.captured {
		m = mBuf[:4]
	}
	emit := func(start, end int) error {
		m[0], m[1] = start, end
		if len(m) == 4 {
			m[2], m[3] = start, end
		}
		return onMatch(m)
	}
	if d.begin {
		end := len(s)
		if !d.dotAll {
			if nl := strings.IndexByte(s, '\n'); nl >= 0 {
				end = nl
			}
		}
		if d.plus && end == 0 {
			return nil
		}
		return emit(0, end)
	}
	if d.dotAll {
		if d.plus && len(s) == 0 {
			return nil
		}
		return emit(0, len(s))
	}
	pos := 0
	for pos <= len(s) {
		nl := strings.IndexByte(s[pos:], '\n')
		end := len(s)
		if nl >= 0 {
			end = pos + nl
		}
		if end > pos || !d.plus {
			if err := emit(pos, end); err != nil {
				return err
			}
		}
		if end == len(s) {
			break
		}
		pos = end + 1
	}
	return nil
}

const (
	runeAnchorNone   uint8 = 0
	runeAnchorText   uint8 = 1 // ^ (without ?m) or \A
	runeAnchorLine   uint8 = 2 // (?m)^
	runeAnchorWordB  uint8 = 3 // \b
	runeAnchorNoWord uint8 = 4 // \B
)

type runeClassSpec struct {
	active   bool
	anchor   uint8
	plus     bool
	captured bool
	allASCII bool
	anyChar  bool
	anyNoNL  bool
	ascii    [128]bool
	ranges   []rune // sorted inclusive [lo, hi] pairs
}

var wordByteTable = func() [256]bool {
	var t [256]bool
	for c := '0'; c <= '9'; c++ {
		t[c] = true
	}
	for c := 'A'; c <= 'Z'; c++ {
		t[c] = true
	}
	for c := 'a'; c <= 'z'; c++ {
		t[c] = true
	}
	t['_'] = true
	return t
}()

var asciiByteAny = func() [128]any {
	var t [128]any
	for i := range t {
		t[i] = string([]byte{byte(i)})
	}
	return t
}()

func anchorOpKind(op syntax.Op) (uint8, bool) {
	switch op {
	case syntax.OpBeginText:
		return runeAnchorText, true
	case syntax.OpBeginLine:
		return runeAnchorLine, true
	case syntax.OpWordBoundary:
		return runeAnchorWordB, true
	case syntax.OpNoWordBoundary:
		return runeAnchorNoWord, true
	default:
		return runeAnchorNone, false
	}
}

func classifyRuneClass(ast *syntax.Regexp, numSubexp int) runeClassSpec {
	if numSubexp > 1 {
		return runeClassSpec{}
	}
	cur := ast
	captured := false
	if cur.Op == syntax.OpCapture && len(cur.Sub) == 1 {
		captured = true
		cur = cur.Sub[0]
	}
	anchor := runeAnchorNone
	if cur.Op == syntax.OpConcat && len(cur.Sub) == 2 {
		if a, ok := anchorOpKind(cur.Sub[0].Op); ok {
			anchor = a
			cur = cur.Sub[1]
			if !captured && cur.Op == syntax.OpCapture && len(cur.Sub) == 1 {
				captured = true
				cur = cur.Sub[0]
			}
		}
	}
	if (numSubexp == 1) != captured {
		return runeClassSpec{}
	}
	plus := false
	if cur.Op == syntax.OpPlus {
		if (cur.Flags&syntax.NonGreedy) != 0 || len(cur.Sub) != 1 {
			return runeClassSpec{}
		}
		plus = true
		cur = cur.Sub[0]
	}

	spec := runeClassSpec{
		active:   true,
		anchor:   anchor,
		plus:     plus,
		captured: captured,
	}
	switch cur.Op {
	case syntax.OpAnyChar:
		spec.anyChar = true
		for i := range spec.ascii {
			spec.ascii[i] = true
		}
		return spec
	case syntax.OpAnyCharNotNL:
		spec.anyNoNL = true
		for i := range spec.ascii {
			if i != '\n' {
				spec.ascii[i] = true
			}
		}
		return spec
	case syntax.OpCharClass:
		if (cur.Flags&syntax.FoldCase) != 0 || len(cur.Rune) == 0 || len(cur.Rune)%2 != 0 {
			return runeClassSpec{}
		}
		spec.ranges = slices.Clone(cur.Rune)
	case syntax.OpLiteral:
		if len(cur.Rune) != 1 {
			return runeClassSpec{}
		}
		r0 := cur.Rune[0]
		if (cur.Flags & syntax.FoldCase) != 0 {
			var folded []rune
			for r := r0; ; {
				folded = append(folded, r)
				r = unicode.SimpleFold(r)
				if r == r0 {
					break
				}
			}
			slices.Sort(folded)
			spec.ranges = make([]rune, 0, len(folded)*2)
			for _, r := range folded {
				spec.ranges = append(spec.ranges, r, r)
			}
		} else {
			spec.ranges = []rune{r0, r0}
		}
	default:
		return runeClassSpec{}
	}

	spec.allASCII = true
	for i := 0; i < len(spec.ranges); i += 2 {
		lo, hi := spec.ranges[i], spec.ranges[i+1]
		if hi >= 128 {
			spec.allASCII = false
		}
		top := min(hi, 127)
		for r := lo; r <= top; r++ {
			spec.ascii[r] = true
		}
	}
	return spec
}

func (spec *runeClassSpec) matchNonASCII(r rune) bool {
	if spec.anyChar {
		return true
	}
	if spec.anyNoNL {
		return r != '\n'
	}
	if len(spec.ranges) <= 16 {
		for i := 0; i < len(spec.ranges); i += 2 {
			if r < spec.ranges[i] {
				return false
			}
			if r <= spec.ranges[i+1] {
				return true
			}
		}
		return false
	}
	lo, hi := 0, len(spec.ranges)/2
	for lo < hi {
		mid := lo + (hi-lo)/2
		if spec.ranges[mid*2+1] < r {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo < len(spec.ranges)/2 && r >= spec.ranges[lo*2]
}

func (spec *runeClassSpec) matchNonASCIIAt(s string, i int) (int, bool) {
	r, w := utf8.DecodeRuneInString(s[i:])
	if w <= 0 {
		w = 1
	}
	if spec.allASCII {
		return w, false
	}
	return w, spec.matchNonASCII(r)
}

func (spec *runeClassSpec) matchAt(s string, i int) (int, bool) {
	if i >= len(s) {
		return 0, false
	}
	b := s[i]
	var end int
	if b < 128 {
		if !spec.ascii[b] {
			return 0, false
		}
		end = i + 1
	} else {
		w, ok := spec.matchNonASCIIAt(s, i)
		if !ok {
			return 0, false
		}
		end = i + w
	}
	if spec.plus {
		end = spec.extendPlus(s, end)
	}
	return end, true
}

func (spec *runeClassSpec) extendPlus(s string, end int) int {
	for end < len(s) {
		b := s[end]
		if b < 128 {
			if !spec.ascii[b] {
				break
			}
			end++
			continue
		}
		w, ok := spec.matchNonASCIIAt(s, end)
		if !ok {
			break
		}
		end += w
	}
	return end
}

func scanRuneClass(spec *runeClassSpec, s string, withSubmatch bool, onMatch func(m []int) error) error {
	var mBuf [4]int
	m := mBuf[:2]
	if withSubmatch && spec.captured {
		m = mBuf[:4]
	}
	emit := func(start, end int) error {
		m[0], m[1] = start, end
		if len(m) == 4 {
			m[2], m[3] = start, end
		}
		return onMatch(m)
	}
	finishMatch := func(start, firstEnd int) (int, error) {
		end := firstEnd
		if spec.plus {
			end = spec.extendPlus(s, end)
		}
		if err := emit(start, end); err != nil {
			return 0, err
		}
		return end, nil
	}
	switch spec.anchor {
	case runeAnchorText:
		if end, ok := spec.matchAt(s, 0); ok {
			return emit(0, end)
		}
		return nil
	case runeAnchorLine:
		for i := 0; i < len(s); {
			if end, ok := spec.matchAt(s, i); ok {
				if err := emit(i, end); err != nil {
					return err
				}
				i = end
				if i < len(s) && s[i-1] == '\n' {
					continue
				}
			}
			nl := strings.IndexByte(s[i:], '\n')
			if nl < 0 {
				break
			}
			i += nl + 1
		}
		return nil
	case runeAnchorWordB, runeAnchorNoWord:
		wantDiff := spec.anchor == runeAnchorWordB
		for i := 0; i < len(s); {
			prevWord := i > 0 && wordByteTable[s[i-1]]
			b := s[i]
			if b < 128 {
				if (prevWord != wordByteTable[b]) == wantDiff && spec.ascii[b] {
					next, err := finishMatch(i, i+1)
					if err != nil {
						return err
					}
					i = next
					continue
				}
				i++
				continue
			}
			w, ok := spec.matchNonASCIIAt(s, i)
			// RE2 word chars are strictly ASCII [0-9A-Za-z_], so non-ASCII runes are non-word.
			if prevWord == wantDiff && ok {
				next, err := finishMatch(i, i+w)
				if err != nil {
					return err
				}
				i = next
				continue
			}
			i += w
		}
		return nil
	default:
		for i := 0; i < len(s); {
			b := s[i]
			if b < 128 {
				if spec.ascii[b] {
					next, err := finishMatch(i, i+1)
					if err != nil {
						return err
					}
					i = next
					continue
				}
				i++
				continue
			}
			w, ok := spec.matchNonASCIIAt(s, i)
			if ok {
				next, err := finishMatch(i, i+w)
				if err != nil {
					return err
				}
				i = next
				continue
			}
			i += w
		}
		return nil
	}
}

// scanRegexBatches iterates non-overlapping matches of re across s in
// bounded batches of 4096, mutating each match slice to absolute
// byte offsets in s before passing it to onMatch. Only valid when re
// has no left-context anchors (mode == regexLeftFree && !isEmpty).
func scanRegexBatches(re *regexp.Regexp, s string, submatch bool, onMatch func(m []int) error) error {
	const batchSize = 4096
	pos := 0
	prevMatchEnd := -1
	for pos <= len(s) {
		var batch [][]int
		if submatch {
			batch = re.FindAllStringSubmatchIndex(s[pos:], batchSize)
		} else {
			batch = re.FindAllStringIndex(s[pos:], batchSize)
		}
		if len(batch) == 0 {
			break
		}
		startPos := pos
		for i, m := range batch {
			for k := range m {
				if m[k] >= 0 {
					m[k] += startPos
				}
			}
			if i == 0 && m[1] == startPos && m[0] == prevMatchEnd {
				continue
			}
			if err := onMatch(m); err != nil {
				return err
			}
		}
		if len(batch) < batchSize {
			break
		}
		lastM := batch[len(batch)-1]
		prevMatchEnd = lastM[1]
		if lastM[0] == lastM[1] {
			if prevMatchEnd == len(s) {
				pos = len(s) + 1
			} else {
				_, w := utf8.DecodeRuneInString(s[prevMatchEnd:])
				if w <= 0 {
					w = 1
				}
				pos = prevMatchEnd + w
			}
		} else {
			pos = prevMatchEnd
		}
	}
	return nil
}

func regexFindallDotSpan(d dotSpanSpec, s string) (*List, error) {
	var out []any
	err := scanDotSpan(d, s, false, func(m []int) error {
		if len(out) >= maxSeqElems {
			return fmt.Errorf("regex_findall: match count exceeds %d", maxSeqElems)
		}
		out = append(out, s[m[0]:m[1]])
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return &List{}, nil
	}
	return &List{out}, nil
}

func regexFindallRuneClass(spec *runeClassSpec, s string) (*List, error) {
	var out []any
	asciiSingle := !spec.plus && spec.allASCII
	err := scanRuneClass(spec, s, false, func(m []int) error {
		if len(out) >= maxSeqElems {
			return fmt.Errorf("regex_findall: match count exceeds %d", maxSeqElems)
		}
		if asciiSingle {
			out = append(out, asciiByteAny[s[m[0]]])
		} else {
			out = append(out, s[m[0]:m[1]])
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return &List{}, nil
	}
	return &List{out}, nil
}

// regexFindallBounded evaluates |regex_findall while rejecting match counts >
// maxSeqElems without allocating 1,000,001 per-match []string submatch slices.
func regexFindallBounded(entry *regexEntry, s string) (*List, error) {
	re := entry.re
	mode, lit, isLit, isEmpty := entry.noExpand.mode, entry.noExpand.lit, entry.noExpand.isLit, entry.noExpand.isEmpty
	if re.NumSubexp() == 0 {
		if isLit {
			n := strings.Count(s, lit)
			if n > maxSeqElems {
				return nil, fmt.Errorf("regex_findall: match count exceeds %d", maxSeqElems)
			}
			if n == 0 {
				return &List{}, nil
			}
			out := make([]any, n)
			for i := range out {
				out[i] = lit
			}
			return &List{out}, nil
		}
		if entry.dotSpan.active {
			return regexFindallDotSpan(entry.dotSpan, s)
		}
		if entry.runeSpec.active {
			return regexFindallRuneClass(&entry.runeSpec, s)
		}
		if mode == regexLeftFree && !isEmpty {
			var out []any
			err := scanRegexBatches(re, s, false, func(m []int) error {
				if len(out) >= maxSeqElems {
					return fmt.Errorf("regex_findall: match count exceeds %d", maxSeqElems)
				}
				out = append(out, s[m[0]:m[1]])
				return nil
			})
			if err != nil {
				return nil, err
			}
			if len(out) == 0 {
				return &List{}, nil
			}
			return &List{out}, nil
		}
		strs := re.FindAllString(s, maxSeqElems+1)
		if len(strs) > maxSeqElems {
			return nil, fmt.Errorf("regex_findall: match count exceeds %d", maxSeqElems)
		}
		if len(strs) == 0 {
			return &List{}, nil
		}
		out := make([]any, len(strs))
		for i, m := range strs {
			out[i] = m
		}
		return &List{out}, nil
	}

	if re.NumSubexp() == 1 {
		if entry.hasLitCap {
			lit := entry.litCapture
			n := strings.Count(s, lit)
			if n > maxSeqElems {
				return nil, fmt.Errorf("regex_findall: match count exceeds %d", maxSeqElems)
			}
			if n == 0 {
				return &List{}, nil
			}
			out := make([]any, n)
			for i := range out {
				out[i] = lit
			}
			return &List{out}, nil
		}
		if entry.dotSpan.active && entry.dotSpan.captured {
			return regexFindallDotSpan(entry.dotSpan, s)
		}
		if entry.runeSpec.active && entry.runeSpec.captured {
			return regexFindallRuneClass(&entry.runeSpec, s)
		}
	}

	if mode == regexLeftFree && !isEmpty {
		var out []any
		err := scanRegexBatches(re, s, true, func(m []int) error {
			if len(out) >= maxSeqElems {
				return fmt.Errorf("regex_findall: match count exceeds %d", maxSeqElems)
			}
			out = appendSubmatchIndices(out, s, m, 0)
			return nil
		})
		if err != nil {
			return nil, err
		}
		if len(out) == 0 {
			return &List{}, nil
		}
		return &List{out}, nil
	}

	// Single-pass bounded submatch index scan avoids running two regex passes
	// or allocating intermediate []string slices when matches exceed maxSeqElems.
	matches := re.FindAllStringSubmatchIndex(s, maxSeqElems+1)
	if len(matches) > maxSeqElems {
		return nil, fmt.Errorf("regex_findall: match count exceeds %d", maxSeqElems)
	}
	if len(matches) == 0 {
		return &List{}, nil
	}
	out := make([]any, 0, len(matches))
	for _, m := range matches {
		out = appendSubmatchIndices(out, s, m, 0)
	}
	return &List{out}, nil
}

func appendSubmatchIndices(out []any, s string, m []int, offset int) []any {
	switch {
	case len(m) > 4:
		// Multiple capture groups — python findall yields a
		// tuple of ALL groups per match, not just group 1.
		grps := make([]any, 0, len(m)/2-1)
		for k := 2; k < len(m); k += 2 {
			if m[k] >= 0 {
				grps = append(grps, s[m[k]+offset:m[k+1]+offset])
			} else {
				grps = append(grps, "")
			}
		}
		return append(out, &List{grps})
	case len(m) == 4:
		if m[2] >= 0 {
			return append(out, s[m[2]+offset:m[3]+offset])
		}
		return append(out, "")
	default:
		return append(out, s[m[0]+offset:m[1]+offset])
	}
}
