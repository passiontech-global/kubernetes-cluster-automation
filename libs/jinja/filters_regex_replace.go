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
	if isEmpty && !hasExpand {
		return replaceEmptyBounded(s, repl)
	}
	if isLinePrefix {
		return replaceLinePrefixLiteralBounded(s, lit, repl)
	}

	var b strings.Builder
	last := 0
	totalMatches := 0
	writeMatch := func(m []int) error {
		if m[0]-last > maxStringBytes-b.Len() {
			return fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
		}
		b.WriteString(s[last:m[0]])
		if !hasExpand {
			if len(repl) > maxStringBytes-b.Len() {
				return fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
			}
			b.WriteString(repl)
		} else if err := expandStringBounded(re, &b, repl, s, m); err != nil {
			return err
		}
		last = m[1]
		return nil
	}

	switch mode {
	case regexLeftFree:
		b.Grow(min(len(s)+64, 64<<10))
		if err := scanRegexBatches(re, s, hasExpand, func(m []int) error {
			totalMatches++
			if totalMatches > maxSeqElems {
				return fmt.Errorf("regex_replace: match count exceeds %d", maxSeqElems)
			}
			return writeMatch(m)
		}); err != nil {
			return "", err
		}
	case regexLeftBegin:
		b.Grow(min(len(s)+64, maxStringBytes))
		var m []int
		if hasExpand {
			m = re.FindStringSubmatchIndex(s)
		} else {
			m = re.FindStringIndex(s)
		}
		if m != nil {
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
		b.Grow(min(len(s)+64, maxStringBytes))
		for _, m := range matches {
			if err := writeMatch(m); err != nil {
				return "", err
			}
		}
	}

	if len(s)-last > maxStringBytes-b.Len() {
		return "", fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
	}
	b.WriteString(s[last:])
	return b.String(), nil
}

// expandStringBounded mirrors (*regexp.Regexp).ExpandString while checking
// maxStringBytes - b.Len() before copying each literal span or submatch.
func expandStringBounded(re *regexp.Regexp, b *strings.Builder, template, src string, match []int) error {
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
		// Match (*regexp.Regexp).ExpandString: pick the first participating
		// capture group with the given name so duplicate named groups across
		// alternations resolve to whichever branch matched.
		for i, subName := range re.SubexpNames() {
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
