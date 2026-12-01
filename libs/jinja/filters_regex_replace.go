// filters_regex_replace.go — bounded/fast-path match replacement for
// |regex_replace.
package jinja

import (
	"fmt"
	"strings"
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
	if b.Len()+(len(s)-last) > maxStringBytes {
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

	const batchSize = 4096
	var b strings.Builder
	last := 0
	var exp []byte
	totalMatches := 0

	switch mode {
	case regexLeftFree:
		b.Grow(min(len(s)+64, 64<<10))
		pos := 0
		prevMatchEnd := -1
		for pos <= len(s) {
			var batch [][]int
			if hasExpand {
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
				totalMatches++
				if totalMatches > maxSeqElems {
					return "", fmt.Errorf("regex_replace: match count exceeds %d", maxSeqElems)
				}
				if b.Len()+(m[0]-last) > maxStringBytes {
					return "", fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
				}
				b.WriteString(s[last:m[0]])
				if !hasExpand {
					if b.Len()+len(repl) > maxStringBytes {
						return "", fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
					}
					b.WriteString(repl)
				} else {
					exp = re.ExpandString(exp[:0], repl, s, m)
					if b.Len()+len(exp) > maxStringBytes {
						return "", fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
					}
					b.Write(exp)
				}
				last = m[1]
			}
			if len(batch) < batchSize {
				break
			}
			lastM := batch[len(batch)-1]
			prevMatchEnd = lastM[1]
			if lastM[0] == lastM[1] {
				if lastM[1] == len(s) {
					pos = len(s) + 1
				} else {
					_, w := utf8.DecodeRuneInString(s[lastM[1]:])
					if w <= 0 {
						w = 1
					}
					pos = lastM[1] + w
				}
			} else {
				pos = lastM[1]
			}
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
			if b.Len()+(m[0]-last) > maxStringBytes {
				return "", fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
			}
			b.WriteString(s[last:m[0]])
			if !hasExpand {
				if b.Len()+len(repl) > maxStringBytes {
					return "", fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
				}
				b.WriteString(repl)
			} else {
				exp = re.ExpandString(exp[:0], repl, s, m)
				if b.Len()+len(exp) > maxStringBytes {
					return "", fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
				}
				b.Write(exp)
			}
			last = m[1]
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
			if b.Len()+(m[0]-last) > maxStringBytes {
				return "", fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
			}
			b.WriteString(s[last:m[0]])
			if !hasExpand {
				if b.Len()+len(repl) > maxStringBytes {
					return "", fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
				}
				b.WriteString(repl)
			} else {
				exp = re.ExpandString(exp[:0], repl, s, m)
				if b.Len()+len(exp) > maxStringBytes {
					return "", fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
				}
				b.Write(exp)
			}
			last = m[1]
		}
	}

	if b.Len()+(len(s)-last) > maxStringBytes {
		return "", fmt.Errorf("regex_replace: output exceeds %d bytes", maxStringBytes)
	}
	b.WriteString(s[last:])
	return b.String(), nil
}
