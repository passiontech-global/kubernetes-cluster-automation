// archlayers_yaml.go — stdlib-only YAML-subset parser for arch-layers.yml.
// libs/hostkit is Go-stdlib-only (depguard: hostkit-stdlib-only), so
// arch-layers.yml is parsed directly without go.yaml.in/yaml/v3.
package releaseglob

import (
	"fmt"
	"strconv"
	"strings"
)

type yamlKind int

const (
	yamlScalar yamlKind = iota
	yamlSeq
	yamlMap
)

type yamlEntry struct {
	key string
	val *yamlNode
}

type yamlNode struct {
	kind    yamlKind
	line    int
	scalar  string
	seq     []*yamlNode
	entries []yamlEntry
}

func (n *yamlNode) lookup(key string) (*yamlNode, bool) {
	if n == nil || n.kind != yamlMap {
		return nil, false
	}
	for _, e := range n.entries {
		if e.key == key {
			return e.val, true
		}
	}
	return nil, false
}

type yamlLine struct {
	num    int
	indent int
	text   string
}

func parseYAMLDocument(src string) (*yamlNode, error) {
	lines, err := tokenizeYAMLLines(src)
	if err != nil {
		return nil, err
	}
	if len(lines) == 0 {
		return &yamlNode{kind: yamlMap, line: 1}, nil
	}
	node, next, err := parseYAMLMap(lines, 0, lines[0].indent)
	if err != nil {
		return nil, err
	}
	if next < len(lines) {
		return nil, fmt.Errorf("line %d: unexpected trailing content %q", lines[next].num, lines[next].text)
	}
	return node, nil
}

func tokenizeYAMLLines(src string) ([]yamlLine, error) {
	var out []yamlLine
	rawLines := strings.Split(src, "\n")
	for i, raw := range rawLines {
		lineNum := i + 1
		raw = strings.TrimRight(raw, "\r")
		stripped := stripYAMLComment(raw)
		if strings.TrimSpace(stripped) == "" {
			continue
		}
		indent := 0
		for indent < len(stripped) {
			if stripped[indent] == ' ' {
				indent++
				continue
			}
			if stripped[indent] == '\t' {
				return nil, fmt.Errorf("line %d: tabs are not allowed for YAML indentation", lineNum)
			}
			break
		}
		out = append(out, yamlLine{
			num:    lineNum,
			indent: indent,
			text:   strings.TrimSpace(stripped[indent:]),
		})
	}
	return out, nil
}

func stripYAMLComment(s string) string {
	var inSingle, inDouble bool
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inDouble {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '#':
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return s[:i]
			}
		}
	}
	return s
}

func parseYAMLMap(lines []yamlLine, idx, indent int) (*yamlNode, int, error) {
	node := &yamlNode{kind: yamlMap, line: lines[idx].num}
	seen := map[string]int{}
	for idx < len(lines) {
		ln := lines[idx]
		if ln.indent < indent {
			break
		}
		if ln.indent > indent {
			return nil, idx, fmt.Errorf("line %d: unexpected indentation %d (expected %d)", ln.num, ln.indent, indent)
		}
		if ln.text == "-" || strings.HasPrefix(ln.text, "- ") {
			break
		}
		key, valText, ok := splitYAMLKeyValue(ln.text)
		if !ok {
			return nil, idx, fmt.Errorf("line %d: expected key: value, got %q", ln.num, ln.text)
		}
		key, err := parseYAMLScalar(key, ln.num)
		if err != nil {
			return nil, idx, err
		}
		if prevLine, dup := seen[key]; dup {
			return nil, idx, fmt.Errorf("line %d: duplicate key %q (first defined on line %d)", ln.num, key, prevLine)
		}
		seen[key] = ln.num

		var val *yamlNode
		if valText != "" {
			val, err = parseYAMLInlineValue(valText, ln.num)
			if err != nil {
				return nil, idx, err
			}
			idx++
		} else {
			idx++
			if idx >= len(lines) || lines[idx].indent < indent {
				val = &yamlNode{kind: yamlScalar, line: ln.num, scalar: ""}
			} else if lines[idx].indent == indent {
				if lines[idx].text == "-" || strings.HasPrefix(lines[idx].text, "- ") {
					val, idx, err = parseYAMLSeq(lines, idx, lines[idx].indent)
					if err != nil {
						return nil, idx, err
					}
				} else {
					val = &yamlNode{kind: yamlScalar, line: ln.num, scalar: ""}
				}
			} else {
				childIndent := lines[idx].indent
				if lines[idx].text == "-" || strings.HasPrefix(lines[idx].text, "- ") {
					val, idx, err = parseYAMLSeq(lines, idx, childIndent)
				} else {
					val, idx, err = parseYAMLMap(lines, idx, childIndent)
				}
				if err != nil {
					return nil, idx, err
				}
			}
		}
		node.entries = append(node.entries, yamlEntry{key: key, val: val})
	}
	return node, idx, nil
}

func parseYAMLSeq(lines []yamlLine, idx, indent int) (*yamlNode, int, error) {
	node := &yamlNode{kind: yamlSeq, line: lines[idx].num}
	for idx < len(lines) {
		ln := lines[idx]
		if ln.indent < indent {
			break
		}
		if ln.indent > indent {
			return nil, idx, fmt.Errorf("line %d: unexpected sequence indentation %d (expected %d)", ln.num, ln.indent, indent)
		}
		if ln.text != "-" && !strings.HasPrefix(ln.text, "- ") {
			break
		}
		rest := strings.TrimSpace(strings.TrimPrefix(ln.text, "-"))
		if rest == "" {
			idx++
			if idx >= len(lines) || lines[idx].indent <= indent {
				node.seq = append(node.seq, &yamlNode{kind: yamlScalar, line: ln.num, scalar: ""})
				continue
			}
			var item *yamlNode
			var err error
			if lines[idx].text == "-" || strings.HasPrefix(lines[idx].text, "- ") {
				item, idx, err = parseYAMLSeq(lines, idx, lines[idx].indent)
			} else {
				item, idx, err = parseYAMLMap(lines, idx, lines[idx].indent)
			}
			if err != nil {
				return nil, idx, err
			}
			node.seq = append(node.seq, item)
			continue
		}

		if key, valText, ok := splitYAMLKeyValue(rest); ok && !strings.HasPrefix(rest, "{") {
			item, next, err := parseYAMLSeqMapItem(lines, idx, indent, key, valText)
			if err != nil {
				return nil, idx, err
			}
			node.seq = append(node.seq, item)
			idx = next
			continue
		}

		item, err := parseYAMLInlineValue(rest, ln.num)
		if err != nil {
			return nil, idx, err
		}
		node.seq = append(node.seq, item)
		idx++
	}
	return node, idx, nil
}

func parseYAMLSeqMapItem(lines []yamlLine, idx, seqIndent int, firstKey, firstVal string) (*yamlNode, int, error) {
	ln := lines[idx]
	k, err := parseYAMLScalar(firstKey, ln.num)
	if err != nil {
		return nil, idx, err
	}
	item := &yamlNode{kind: yamlMap, line: ln.num}
	seen := map[string]int{k: ln.num}
	mapIndent := seqIndent + 2

	var val *yamlNode
	if firstVal != "" {
		val, err = parseYAMLInlineValue(firstVal, ln.num)
		if err != nil {
			return nil, idx, err
		}
		idx++
	} else {
		idx++
		if idx < len(lines) && (lines[idx].indent > mapIndent ||
			(lines[idx].indent == mapIndent && (lines[idx].text == "-" || strings.HasPrefix(lines[idx].text, "- ")))) {
			if lines[idx].text == "-" || strings.HasPrefix(lines[idx].text, "- ") {
				val, idx, err = parseYAMLSeq(lines, idx, lines[idx].indent)
			} else {
				val, idx, err = parseYAMLMap(lines, idx, lines[idx].indent)
			}
			if err != nil {
				return nil, idx, err
			}
		} else {
			val = &yamlNode{kind: yamlScalar, line: ln.num, scalar: ""}
		}
	}
	item.entries = append(item.entries, yamlEntry{key: k, val: val})

	if idx < len(lines) && lines[idx].indent > seqIndent && lines[idx].text != "-" && !strings.HasPrefix(lines[idx].text, "- ") {
		restMap, next, err := parseYAMLMap(lines, idx, lines[idx].indent)
		if err != nil {
			return nil, idx, err
		}
		for _, e := range restMap.entries {
			if prevLine, dup := seen[e.key]; dup {
				return nil, next, fmt.Errorf("line %d: duplicate key %q (first defined on line %d)", e.val.line, e.key, prevLine)
			}
			seen[e.key] = e.val.line
			item.entries = append(item.entries, e)
		}
		idx = next
	}
	return item, idx, nil
}

func splitYAMLKeyValue(s string) (key, val string, ok bool) {
	var inSingle, inDouble bool
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inDouble {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case ':':
			if i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t' {
				return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:]), true
			}
		}
	}
	return "", "", false
}

const maxYAMLInlineDepth = 32

func parseYAMLInlineValue(s string, line int) (*yamlNode, error) {
	return parseYAMLInlineValueAt(s, line, 0)
}

func parseYAMLInlineValueAt(s string, line, depth int) (*yamlNode, error) {
	if depth > maxYAMLInlineDepth {
		return nil, fmt.Errorf("line %d: inline collection nesting exceeds max depth %d", line, maxYAMLInlineDepth)
	}
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") {
		if !strings.HasSuffix(s, "]") {
			return nil, fmt.Errorf("line %d: unterminated inline list %q", line, s)
		}
		inner := strings.TrimSpace(s[1 : len(s)-1])
		node := &yamlNode{kind: yamlSeq, line: line}
		if inner == "" {
			return node, nil
		}
		parts, err := splitYAMLInlineItems(inner, line)
		if err != nil {
			return nil, err
		}
		for _, p := range parts {
			child, err := parseYAMLInlineValueAt(p, line, depth+1)
			if err != nil {
				return nil, err
			}
			node.seq = append(node.seq, child)
		}
		return node, nil
	}
	if strings.HasPrefix(s, "{") {
		if !strings.HasSuffix(s, "}") {
			return nil, fmt.Errorf("line %d: unterminated inline map %q", line, s)
		}
		inner := strings.TrimSpace(s[1 : len(s)-1])
		node := &yamlNode{kind: yamlMap, line: line}
		if inner == "" {
			return node, nil
		}
		parts, err := splitYAMLInlineItems(inner, line)
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, p := range parts {
			k, v, ok := splitYAMLKeyValue(p)
			if !ok {
				return nil, fmt.Errorf("line %d: expected key: value in inline map, got %q", line, p)
			}
			key, err := parseYAMLScalar(k, line)
			if err != nil {
				return nil, err
			}
			if seen[key] {
				return nil, fmt.Errorf("line %d: duplicate key %q in inline map", line, key)
			}
			seen[key] = true
			val, err := parseYAMLInlineValueAt(v, line, depth+1)
			if err != nil {
				return nil, err
			}
			node.entries = append(node.entries, yamlEntry{key: key, val: val})
		}
		return node, nil
	}
	sc, err := parseYAMLScalar(s, line)
	if err != nil {
		return nil, err
	}
	return &yamlNode{kind: yamlScalar, line: line, scalar: sc}, nil
}

func splitYAMLInlineItems(s string, line int) ([]string, error) {
	var out []string
	var inSingle, inDouble bool
	escaped := false
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inDouble {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		switch c {
		case '"':
			inDouble = true
		case '\'':
			inSingle = true
		case '[', '{':
			depth++
		case ']', '}':
			depth--
			if depth < 0 {
				return nil, fmt.Errorf("line %d: unmatched closing %q", line, c)
			}
		case ',':
			if depth == 0 {
				item := strings.TrimSpace(s[start:i])
				if item == "" {
					return nil, fmt.Errorf("line %d: empty item in inline collection", line)
				}
				out = append(out, item)
				start = i + 1
			}
		}
	}
	if depth != 0 || inSingle || inDouble {
		return nil, fmt.Errorf("line %d: unterminated inline collection", line)
	}
	last := strings.TrimSpace(s[start:])
	if last != "" {
		out = append(out, last)
	}
	return out, nil
}

// parseYAMLScalar decodes a YAML scalar using a strict subset (double-quoted
// strings use Go escape semantics via strconv.Unquote; single-quoted strings
// unescape ” to ').
func parseYAMLScalar(s string, line int) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) >= 1 && s[0] == '"' {
		if len(s) < 2 || s[len(s)-1] != '"' {
			return "", fmt.Errorf("line %d: unterminated double-quoted string %q", line, s)
		}
		unquoted, err := strconv.Unquote(s)
		if err != nil {
			return "", fmt.Errorf("line %d: invalid double-quoted string %q: %w", line, s, err)
		}
		return unquoted, nil
	}
	if len(s) >= 1 && s[0] == '\'' {
		if len(s) < 2 || s[len(s)-1] != '\'' {
			return "", fmt.Errorf("line %d: unterminated single-quoted string %q", line, s)
		}
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), nil
	}
	return s, nil
}
