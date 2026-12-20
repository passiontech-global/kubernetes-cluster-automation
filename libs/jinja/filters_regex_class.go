// filters_regex_class.go — rune-class fast-path classification and scanning
// for |regex_findall and |regex_replace.
package jinja

import (
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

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
