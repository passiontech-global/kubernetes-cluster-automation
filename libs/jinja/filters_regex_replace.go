// filters_regex_replace.go — bounded/fast-path match replacement for
// |regex_replace.
package jinja

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

func replaceLiteralBounded(s, lit, repl string) (string, error) {
	if lit == repl {
		return s, nil
	}
	n := strings.Count(s, lit)
	if n == 0 {
		return s, nil
	}
	diff := len(repl) - len(lit)
	if diff > 0 {
		if n > (maxStringBytes-len(s))/diff {
			return "", fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
		}
	} else if len(s)+n*diff > maxStringBytes {
		return "", fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
	}
	if len(lit) > 0 && n*len(lit) == len(s) {
		return strings.Repeat(repl, n), nil
	}
	if len(lit) == 1 && len(repl) == 1 && n > len(s)/32 {
		buf := []byte(s)
		oldB, newB := lit[0], repl[0]
		for i, c := range buf {
			if c == oldB {
				buf[i] = newB
			}
		}
		return string(buf), nil
	}
	return strings.ReplaceAll(s, lit, repl), nil
}

func replaceEmptyBounded(s, repl string) (string, error) {
	nMatches := utf8.RuneCountInString(s) + 1
	if nMatches > maxSeqElems {
		return "", fmt.Errorf("regex_replace: match count exceeds %d", maxSeqElems)
	}
	if len(repl) > 0 && nMatches > (maxStringBytes-len(s))/len(repl) {
		return "", fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
	}
	var b strings.Builder
	b.Grow(len(s) + nMatches*len(repl))
	for i := 0; i < len(s); {
		b.WriteString(repl)
		_, w := utf8.DecodeRuneInString(s[i:])
		if w <= 0 {
			w = 1
		}
		b.WriteString(s[i : i+w])
		i += w
	}
	b.WriteString(repl)
	return b.String(), nil
}

func replaceLinePrefixLiteralBounded(s, lit, repl string) (string, error) {
	var b strings.Builder
	last := 0
	pos := 0
	matches := 0
	for pos <= len(s) {
		if strings.HasPrefix(s[pos:], lit) {
			matches++
			if matches > maxSeqElems {
				return "", fmt.Errorf("regex_replace: match count exceeds %d", maxSeqElems)
			}
			if b.Len()+(pos-last)+len(repl) > maxStringBytes {
				return "", fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
			}
			if matches == 1 {
				b.Grow(min(len(s)+64, maxStringBytes))
			}
			b.WriteString(s[last:pos])
			b.WriteString(repl)
			last = pos + len(lit)
			pos = last
		}
		nl := strings.IndexByte(s[pos:], '\n')
		if nl < 0 {
			break
		}
		pos += nl + 1
	}
	if matches == 0 {
		return s, nil
	}
	if len(s)-last > maxStringBytes-b.Len() {
		return "", fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
	}
	b.WriteString(s[last:])
	return b.String(), nil
}

// regexReplaceBounded replaces matches incrementally without materializing an
// unbounded [][]int match slice, enforcing maxStringBytes before writes.
func regexReplaceBounded(entry *regexEntry, s, repl string) (string, error) {
	re := entry.re
	hasExpand := strings.ContainsRune(repl, '$')
	cls := entry.noExpand
	if hasExpand {
		cls = entry.withExpand
	}
	mode, lit, isLit, isEmpty, isLinePrefix := cls.mode, cls.lit, cls.isLit, cls.isEmpty, cls.isLinePrefix
	if isLit {
		return replaceLiteralBounded(s, lit, repl)
	}
	if isEmpty {
		// Handle empty-match regexes (OpEmptyMatch) explicitly so
		// scanRegexBatches' !isEmpty precondition always holds.
		if hasExpand {
			var eb strings.Builder
			if err := expandStringBounded(re, &eb, repl, "", []int{0, 0}); err != nil {
				return "", err
			}
			repl = eb.String()
		}
		return replaceEmptyBounded(s, repl)
	}
	if isLinePrefix {
		return replaceLinePrefixLiteralBounded(s, lit, repl)
	}

	// The expand plan is compiled lazily on the first match so a replacement
	// template that never matches the input never allocates its parts.
	var plan compiledExpand
	var planOK, planResolved bool
	var subexpNames []string

	var b strings.Builder
	last := 0
	totalMatches := 0
	writeMatch := func(m []int) error {
		rem := maxStringBytes - b.Len()
		gap := m[0] - last
		if gap > rem {
			return fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
		}
		rem -= gap
		var expLen int
		fallback := false
		if hasExpand {
			if !planResolved {
				planResolved = true
				plan, planOK = compileExpandTemplate(re, repl)
			}
			if planOK {
				var err error
				expLen, err = plan.measure(m, rem)
				if err != nil {
					return err
				}
			} else {
				// Oversized plan: stream the template per match instead of
				// pre-sizing; expandStringBounded enforces the cap against
				// b.Len() after the gap write below.
				fallback = true
			}
		} else {
			if len(repl) > rem {
				return fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
			}
			expLen = len(repl)
		}
		if !fallback {
			if totalMatches == 1 {
				initGrow := max(gap+expLen, min(len(s)+64, 64<<10))
				b.Grow(initGrow)
			} else if b.Cap()-b.Len() < gap+expLen {
				b.Grow(gap + expLen)
			}
		}
		b.WriteString(s[last:m[0]])
		switch {
		case !hasExpand:
			b.WriteString(repl)
		case fallback:
			if err := expandStringBoundedWithNames(re, &subexpNames, &b, repl, s, m); err != nil {
				return err
			}
		default:
			plan.write(&b, s, m)
		}
		last = m[1]
		return nil
	}

	switch {
	case entry.dotSpan.active:
		if err := scanDotSpan(entry.dotSpan, s, hasExpand, func(m []int) error {
			totalMatches++
			if totalMatches > maxSeqElems {
				return fmt.Errorf("regex_replace: match count exceeds %d", maxSeqElems)
			}
			return writeMatch(m)
		}); err != nil {
			return "", err
		}
	case entry.runeSpec.active:
		if err := scanRuneClass(&entry.runeSpec, s, hasExpand, func(m []int) error {
			totalMatches++
			if totalMatches > maxSeqElems {
				return fmt.Errorf("regex_replace: match count exceeds %d", maxSeqElems)
			}
			return writeMatch(m)
		}); err != nil {
			return "", err
		}
	case mode == regexLeftFree:
		if err := scanRegexBatches(re, s, hasExpand, func(m []int) error {
			totalMatches++
			if totalMatches > maxSeqElems {
				return fmt.Errorf("regex_replace: match count exceeds %d", maxSeqElems)
			}
			return writeMatch(m)
		}); err != nil {
			return "", err
		}
	case mode == regexLeftBegin:
		var m []int
		if hasExpand {
			m = re.FindStringSubmatchIndex(s)
		} else {
			m = re.FindStringIndex(s)
		}
		if m != nil {
			totalMatches = 1
			if err := writeMatch(m); err != nil {
				return "", err
			}
		}
	default:
		var matches [][]int
		if hasExpand {
			matches = re.FindAllStringSubmatchIndex(s, maxSeqElems+1)
		} else {
			matches = re.FindAllStringIndex(s, maxSeqElems+1)
		}
		if len(matches) > maxSeqElems {
			return "", fmt.Errorf("regex_replace: match count exceeds %d", maxSeqElems)
		}
		for _, m := range matches {
			totalMatches++
			if err := writeMatch(m); err != nil {
				return "", err
			}
		}
	}

	if totalMatches == 0 {
		return s, nil
	}
	if len(s)-last > maxStringBytes-b.Len() {
		return "", fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
	}
	b.WriteString(s[last:])
	return b.String(), nil
}

type expandPart struct {
	lit     string
	subIdx  int   // >= 0: single capture index; -1: resolve from indices; -2: literal
	indices []int // duplicate named group indices
}

type compiledExpand struct {
	parts []expandPart
}

// expandPlanMaxParts bounds the compiled expand plan independently of the
// replacement template size: templates needing more parts stream through
// expandStringBounded at match time instead of materializing a plan.
const expandPlanMaxParts = 4096

func compileExpandTemplate(re *regexp.Regexp, template string) (compiledExpand, bool) {
	var parts []expandPart
	// Literal runs accumulate in a builder: concatenating onto an immutable
	// string part would copy the run on every append (O(N^2) for N "$$" pairs).
	var lit strings.Builder
	addPart := func(p expandPart) bool {
		if len(parts) >= expandPlanMaxParts {
			return false
		}
		parts = append(parts, p)
		return true
	}
	flushLit := func() bool {
		if lit.Len() == 0 {
			return true
		}
		litStr := lit.String()
		lit.Reset()
		return addPart(expandPart{lit: litStr, subIdx: -2})
	}
	numSubexp := re.NumSubexp()
	var nameIdx map[string][]int
	for len(template) > 0 {
		before, after, ok := strings.Cut(template, "$")
		if !ok {
			break
		}
		lit.WriteString(before)
		template = after
		if template != "" && template[0] == '$' {
			lit.WriteString("$")
			template = template[1:]
			continue
		}
		name, num, rest, ok := extractRegexpVar(template)
		if !ok {
			lit.WriteString("$")
			continue
		}
		template = rest
		if num >= 0 {
			if num <= numSubexp {
				if !flushLit() || !addPart(expandPart{subIdx: num}) {
					return compiledExpand{}, false
				}
			}
			continue
		}
		if nameIdx == nil {
			// Resolve named captures once: rescanning SubexpNames per
			// reference and rebuilding the index slice would be O(N*M).
			subexpNames := re.SubexpNames()
			nameIdx = make(map[string][]int, len(subexpNames))
			for i, subName := range subexpNames {
				if subName == "" {
					continue
				}
				nameIdx[subName] = append(nameIdx[subName], i)
			}
		}
		idxs := nameIdx[name]
		if len(idxs) == 1 {
			if !flushLit() || !addPart(expandPart{subIdx: idxs[0]}) {
				return compiledExpand{}, false
			}
		} else if len(idxs) > 1 {
			if !flushLit() || !addPart(expandPart{subIdx: -1, indices: idxs}) {
				return compiledExpand{}, false
			}
		}
	}
	lit.WriteString(template)
	if !flushLit() {
		return compiledExpand{}, false
	}
	return compiledExpand{parts: parts}, true
}

func (p expandPart) span(match []int) (int, int, bool) {
	if p.subIdx >= 0 {
		if 2*p.subIdx+1 < len(match) && match[2*p.subIdx] >= 0 {
			return match[2*p.subIdx], match[2*p.subIdx+1], true
		}
		return 0, 0, false
	}
	for _, idx := range p.indices {
		if 2*idx+1 < len(match) && match[2*idx] >= 0 {
			return match[2*idx], match[2*idx+1], true
		}
	}
	return 0, 0, false
}

func (c compiledExpand) measure(match []int, rem int) (int, error) {
	total := 0
	for _, p := range c.parts {
		var segLen int
		if p.subIdx == -2 {
			segLen = len(p.lit)
		} else if start, end, ok := p.span(match); ok {
			segLen = end - start
		}
		if segLen > rem-total {
			return 0, fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
		}
		total += segLen
	}
	return total, nil
}

func (c compiledExpand) write(b *strings.Builder, src string, match []int) {
	for _, p := range c.parts {
		if p.subIdx == -2 {
			b.WriteString(p.lit)
		} else if start, end, ok := p.span(match); ok {
			b.WriteString(src[start:end])
		}
	}
}

// expandStringBounded mirrors (*regexp.Regexp).ExpandString while checking
// maxStringBytes - b.Len() before copying each literal span or submatch.
func expandStringBounded(re *regexp.Regexp, b *strings.Builder, template, src string, match []int) error {
	var subexpNames []string
	return expandStringBoundedWithNames(re, &subexpNames, b, template, src, match)
}

func expandStringBoundedWithNames(re *regexp.Regexp, subexpNames *[]string, b *strings.Builder, template, src string, match []int) error {
	writeBounded := func(chunk string) error {
		if len(chunk) > maxStringBytes-b.Len() {
			return fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
		}
		b.WriteString(chunk)
		return nil
	}
	for len(template) > 0 {
		before, after, ok := strings.Cut(template, "$")
		if !ok {
			break
		}
		if err := writeBounded(before); err != nil {
			return err
		}
		template = after
		if template != "" && template[0] == '$' {
			if err := writeBounded("$"); err != nil {
				return err
			}
			template = template[1:]
			continue
		}
		name, num, rest, ok := extractRegexpVar(template)
		if !ok {
			if err := writeBounded("$"); err != nil {
				return err
			}
			continue
		}
		template = rest
		if num >= 0 {
			if 2*num+1 < len(match) && match[2*num] >= 0 {
				if err := writeBounded(src[match[2*num]:match[2*num+1]]); err != nil {
					return err
				}
			}
			continue
		}
		if *subexpNames == nil {
			*subexpNames = re.SubexpNames()
		}
		// Match (*regexp.Regexp).ExpandString: pick the first participating
		// capture group with the given name so duplicate named groups across
		// alternations resolve to whichever branch matched.
		for i, subName := range *subexpNames {
			if subName == name && 2*i+1 < len(match) && match[2*i] >= 0 {
				if err := writeBounded(src[match[2*i]:match[2*i+1]]); err != nil {
					return err
				}
				break
			}
		}
	}
	return writeBounded(template)
}

// extractRegexpVar mirrors Go stdlib regexp.extract: parses a leading "name"
// or "{name}" after '$' and returns the capture index (num >= 0) for decimal
// names without leading zeros, or num = -1 for named captures.
func extractRegexpVar(str string) (name string, num int, rest string, ok bool) {
	if str == "" {
		return "", 0, "", false
	}
	brace := false
	if str[0] == '{' {
		brace = true
		str = str[1:]
	}
	i := 0
	for i < len(str) {
		r, size := utf8.DecodeRuneInString(str[i:])
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' {
			break
		}
		i += size
	}
	if i == 0 {
		return "", 0, "", false
	}
	name = str[:i]
	if brace {
		if i >= len(str) || str[i] != '}' {
			return "", 0, "", false
		}
		i++
	}
	num = 0
	for j := 0; j < len(name); j++ {
		if name[j] < '0' || '9' < name[j] || num >= 1e8 {
			num = -1
			break
		}
		num = num*10 + int(name[j]) - '0'
	}
	if name[0] == '0' && len(name) > 1 {
		num = -1
	}
	return name, num, str[i:], true
}
