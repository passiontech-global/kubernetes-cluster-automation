// bgp_selector_calico_parser.go — Calico nodeSelector expression AST and
// recursive-descent parser for P08 BGP Selector Posture Guard.
package routing

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// ---------------------------------------------------------------------------
// Calico nodeSelector expression parser (supports all(), global(), has(k),
// k == 'v', k != 'v', k in {'a','b'}, k not in {'a','b'}, &&, ||, !, (...)).
// ---------------------------------------------------------------------------

type calicoExpr interface {
	eval(lbls map[string]string) bool
}

type calicoConstExpr bool

func (c calicoConstExpr) eval(map[string]string) bool { return bool(c) }

type calicoNotExpr struct{ inner calicoExpr }

func (n calicoNotExpr) eval(lbls map[string]string) bool { return !n.inner.eval(lbls) }

type calicoAndExpr struct{ left, right calicoExpr }

func (a calicoAndExpr) eval(lbls map[string]string) bool {
	return a.left.eval(lbls) && a.right.eval(lbls)
}

type calicoOrExpr struct{ left, right calicoExpr }

func (o calicoOrExpr) eval(lbls map[string]string) bool {
	return o.left.eval(lbls) || o.right.eval(lbls)
}

type calicoHasExpr struct{ key string }

func (h calicoHasExpr) eval(lbls map[string]string) bool {
	_, ok := lbls[h.key]
	return ok
}

type calicoCmpExpr struct {
	key string
	eq  bool
	val string
}

func (c calicoCmpExpr) eval(lbls map[string]string) bool {
	v, ok := lbls[c.key]
	if c.eq {
		return ok && v == c.val
	}
	return !ok || v != c.val
}

type calicoInExpr struct {
	key  string
	not  bool
	vals map[string]bool
}

func (in calicoInExpr) eval(lbls map[string]string) bool {
	v, ok := lbls[in.key]
	hit := ok && in.vals[v]
	if in.not {
		return !hit
	}
	return hit
}

type calicoParser struct {
	src  string
	pos  int
	keys []string
}

func parseCalicoSelector(src string) (calicoExpr, []string, error) {
	p := &calicoParser{src: src}
	expr, err := p.parseOr()
	if err != nil {
		return nil, p.keys, err
	}
	p.skipWS()
	if p.pos < len(p.src) {
		return nil, p.keys, fmt.Errorf("unexpected trailing token at %d: %q", p.pos, p.src[p.pos:])
	}
	return expr, p.keys, nil
}

func (p *calicoParser) skipWS() {
	for p.pos < len(p.src) && unicode.IsSpace(rune(p.src[p.pos])) {
		p.pos++
	}
}

func (p *calicoParser) parseOr() (calicoExpr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for {
		p.skipWS()
		if !strings.HasPrefix(p.src[p.pos:], "||") {
			return left, nil
		}
		p.pos += 2
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = calicoOrExpr{left: left, right: right}
	}
}

func (p *calicoParser) parseAnd() (calicoExpr, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for {
		p.skipWS()
		if !strings.HasPrefix(p.src[p.pos:], "&&") {
			return left, nil
		}
		p.pos += 2
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = calicoAndExpr{left: left, right: right}
	}
}

func (p *calicoParser) parseUnary() (calicoExpr, error) {
	p.skipWS()
	if p.pos < len(p.src) && p.src[p.pos] == '!' {
		p.pos++
		inner, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return calicoNotExpr{inner: inner}, nil
	}
	return p.parsePrimary()
}

func (p *calicoParser) parsePrimary() (calicoExpr, error) {
	p.skipWS()
	if p.pos >= len(p.src) {
		return nil, errors.New("unexpected end of selector")
	}
	if p.src[p.pos] == '(' {
		p.pos++
		expr, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != ')' {
			return nil, errors.New("missing ')'")
		}
		p.pos++
		return expr, nil
	}

	ident := p.readIdent()
	if ident == "" {
		return nil, fmt.Errorf("expected identifier at %d", p.pos)
	}
	p.skipWS()
	if p.pos < len(p.src) && p.src[p.pos] == '(' {
		p.pos++
		switch ident {
		case "all", "global":
			p.skipWS()
			if p.pos >= len(p.src) || p.src[p.pos] != ')' {
				return nil, fmt.Errorf("expected ')' after %s(", ident)
			}
			p.pos++
			return calicoConstExpr(true), nil
		case "has":
			p.skipWS()
			key := p.readIdent()
			if key == "" {
				return nil, errors.New("expected label key in has()")
			}
			p.keys = append(p.keys, key)
			p.skipWS()
			if p.pos >= len(p.src) || p.src[p.pos] != ')' {
				return nil, fmt.Errorf("expected ')' after has(%s", key)
			}
			p.pos++
			return calicoHasExpr{key: key}, nil
		default:
			return nil, fmt.Errorf("unknown selector function %q", ident)
		}
	}

	p.keys = append(p.keys, ident)
	p.skipWS()
	switch {
	case strings.HasPrefix(p.src[p.pos:], "=="):
		p.pos += 2
		val, err := p.readLiteral()
		if err != nil {
			return nil, err
		}
		return calicoCmpExpr{key: ident, eq: true, val: val}, nil
	case strings.HasPrefix(p.src[p.pos:], "!="):
		p.pos += 2
		val, err := p.readLiteral()
		if err != nil {
			return nil, err
		}
		return calicoCmpExpr{key: ident, eq: false, val: val}, nil
	case p.matchWord("not"):
		p.skipWS()
		if !p.matchWord("in") {
			return nil, errors.New("expected 'in' after 'not'")
		}
		set, err := p.readStringSet()
		if err != nil {
			return nil, err
		}
		return calicoInExpr{key: ident, not: true, vals: set}, nil
	case p.matchWord("in"):
		set, err := p.readStringSet()
		if err != nil {
			return nil, err
		}
		return calicoInExpr{key: ident, not: false, vals: set}, nil
	default:
		return nil, fmt.Errorf("expected operator after %q", ident)
	}
}

func (p *calicoParser) readIdent() string {
	start := p.pos
	for p.pos < len(p.src) {
		ch := p.src[p.pos]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.' || ch == '/' {
			p.pos++
			continue
		}
		break
	}
	return p.src[start:p.pos]
}

func (p *calicoParser) matchWord(word string) bool {
	if !strings.HasPrefix(p.src[p.pos:], word) {
		return false
	}
	after := p.pos + len(word)
	if after < len(p.src) && (unicode.IsLetter(rune(p.src[after])) || unicode.IsDigit(rune(p.src[after])) || p.src[after] == '_') {
		return false
	}
	p.pos = after
	return true
}

func (p *calicoParser) readLiteral() (string, error) {
	p.skipWS()
	if p.pos >= len(p.src) {
		return "", errors.New("expected string literal")
	}
	quote := p.src[p.pos]
	if quote != '\'' && quote != '"' {
		return "", fmt.Errorf("expected quoted literal at %d", p.pos)
	}
	p.pos++
	start := p.pos
	for p.pos < len(p.src) && p.src[p.pos] != quote {
		p.pos++
	}
	if p.pos >= len(p.src) {
		return "", errors.New("unterminated string literal")
	}
	val := p.src[start:p.pos]
	p.pos++
	return val, nil
}

func (p *calicoParser) readStringSet() (map[string]bool, error) {
	p.skipWS()
	if p.pos >= len(p.src) || p.src[p.pos] != '{' {
		return nil, errors.New("expected '{'")
	}
	p.pos++
	out := map[string]bool{}
	for {
		p.skipWS()
		if p.pos < len(p.src) && p.src[p.pos] == '}' {
			p.pos++
			return out, nil
		}
		lit, err := p.readLiteral()
		if err != nil {
			return nil, err
		}
		out[lit] = true
		p.skipWS()
		if p.pos < len(p.src) && p.src[p.pos] == ',' {
			p.pos++
			continue
		}
		if p.pos < len(p.src) && p.src[p.pos] == '}' {
			p.pos++
			return out, nil
		}
		return nil, errors.New("expected ',' or '}' in set")
	}
}
