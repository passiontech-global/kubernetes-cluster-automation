// filters_regex.go — regex_escape, regex_replace, regex_findall,
// regex_search, AST classification, and bounded findall matchers.
// Bounded regex_replace matchers live in filters_regex_replace.go.
package jinja

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"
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

func singleLiteralCapture(pat string) (string, bool) {
	ast, err := syntax.Parse(pat, syntax.Perl)
	if err != nil || ast.Op != syntax.OpCapture || len(ast.Sub) != 1 {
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
