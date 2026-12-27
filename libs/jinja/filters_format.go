// filters_format.go — the python printf-style engine behind the
// |format filter (pyFormat) plus its spec validator.
package jinja

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// pyFormat implements the python printf-style subset used by the
// format filter: %s/%r/%v, %d, %x/%X, %f/%e/%g (+upper) with
// flags/width/precision, %c, %%. A conversion we cannot honour
// errors rather than emitting silently wrong output.
func pyFormat(format string, args []any) (string, error) {
	out := format
	argi := 0
	var b strings.Builder
	for i := 0; i < len(out); {
		pct := strings.IndexByte(out[i:], '%')
		if pct < 0 {
			lit := out[i:]
			if len(lit) > maxStringBytes-b.Len() {
				return "", fmt.Errorf("format: output exceeds %d bytes", maxStringBytes)
			}
			if i == 0 {
				if len(args) > 0 {
					return "", fmt.Errorf("format: not all arguments converted (%d given)", len(args))
				}
				return out, nil
			}
			b.WriteString(lit)
			break
		}
		if pct > 0 {
			lit := out[i : i+pct]
			if len(lit) > maxStringBytes-b.Len() {
				return "", fmt.Errorf("format: output exceeds %d bytes", maxStringBytes)
			}
			b.WriteString(lit)
			i += pct
		}
		if i+1 >= len(out) {
			if b.Len()+1 > maxStringBytes {
				return "", fmt.Errorf("format: output exceeds %d bytes", maxStringBytes)
			}
			b.WriteByte('%')
			break
		}
		// %% literal
		if out[i+1] == '%' {
			if b.Len()+1 > maxStringBytes {
				return "", fmt.Errorf("format: output exceeds %d bytes", maxStringBytes)
			}
			b.WriteByte('%')
			i += 2
			continue
		}
		j := i + 1
		// A spec is flags/width/precision then ONE conversion
		// letter — the first non-spec byte terminates it. Scanning
		// for "a letter we handle" let %o/%u/%p pass through
		// literally (or eat across text to the next real spec) and
		// left %F a dead case.
		for j < len(out) && strings.ContainsRune("0123456789-+. #", rune(out[j])) {
			j++
		}
		if j >= len(out) {
			// Trailing incomplete spec ("%5" at EOF) — emit as-is.
			if len(out)-i > maxStringBytes-b.Len() {
				return "", fmt.Errorf("format: output exceeds %d bytes", maxStringBytes)
			}
			b.WriteString(out[i:])
			break
		}
		spec := out[i+1 : j]
		conv := out[j]
		switch conv {
		case 's', 'd', 'v', 'r', 'x', 'X', 'f', 'F', 'e', 'E', 'g', 'G', 'c':
		default:
			return "", fmt.Errorf("format: unsupported conversion %%%c", conv)
		}
		if argi >= len(args) {
			return "", fmt.Errorf("format: not enough args for %%%s%c", spec, conv)
		}
		a := args[argi]
		argi++
		switch conv {
		case 'd':
			if !validFmtSpec(spec, true) {
				return "", fmt.Errorf("format: unsupported %%%s%c spec", spec, conv)
			}
			if err := writePyInt(&b, a, spec, 'd'); err != nil {
				return "", err
			}
		case 'x', 'X':
			if !validFmtSpec(spec, true) {
				return "", fmt.Errorf("format: unsupported %%%s%c spec", spec, conv)
			}
			if err := writePyInt(&b, a, spec, conv); err != nil {
				return "", err
			}
		case 'f', 'F', 'e', 'E', 'g', 'G':
			fv, ok := toFloat(a)
			if !ok {
				return "", fmt.Errorf("format: %%%s%c arg %v is not a number", spec, conv, a)
			}
			if !validFmtSpec(spec, true) {
				return "", fmt.Errorf("format: unsupported %%%s%c spec", spec, conv)
			}
			fmt.Fprintf(&b, "%"+safeFmtSpec(spec)+string(conv), fv)
		case 'c':
			// %c takes flags/width only — no precision.
			if !validFmtSpec(spec, false) {
				return "", fmt.Errorf("format: unsupported %%%s%c spec", spec, conv)
			}
			var ch string
			if s, ok := a.(string); ok {
				r, size := utf8.DecodeRuneInString(s)
				if s == "" || size != len(s) {
					return "", fmt.Errorf("format: %%c arg %q must be an int or single-character string", s)
				}
				ch = string(r)
			} else if iv, ok := asInt64(a); ok {
				if iv < 0 || iv > utf8.MaxRune {
					return "", fmt.Errorf("format: %%c arg %d out of Unicode range", iv)
				}
				ch = string(rune(iv))
			} else if u, ok := asUint64(a); ok {
				if u > utf8.MaxRune {
					return "", fmt.Errorf("format: %%c arg %d out of Unicode range", u)
				}
				ch = string(rune(u))
			} else {
				return "", fmt.Errorf("format: %%c arg %v must be an int or single-character string", a)
			}
			writePadded(&b, ch, spec)
		case 's', 'v', 'r':
			// Same flags→width→.precision order as the numeric
			// conversions — "%5-2s" used to slip through and
			// render Go's %!s(BAD) noise.
			if !validFmtSpec(spec, true) {
				return "", fmt.Errorf("format: unsupported %%%s%c spec", spec, conv)
			}
			var sv string
			if conv == 'r' {
				sv = pyRepr(a)
			} else {
				sv = Stringify(a)
			}
			// %.Ns truncates the string form (python precision
			// semantics on %s) — clamped like width so a huge
			// precision can't force an absurd rune slice.
			if digits, ok := specPrecDigits(spec); ok {
				if n := clampSpecNum(digits); n >= 0 {
					count := 0
					for idx := range sv {
						if count == n {
							sv = sv[:idx]
							break
						}
						count++
					}
				}
			}
			writePadded(&b, sv, spec)
		}
		i = j + 1
		if b.Len() > maxStringBytes {
			return "", fmt.Errorf("format: output exceeds %d bytes", maxStringBytes)
		}
	}
	// The in-loop check runs only after a % conversion — a format
	// made entirely of literal bytes (or with a large tail after the
	// last spec) would otherwise return an unbounded string. Pin the
	// final buffer too, so every output path is capped.
	if b.Len() > maxStringBytes {
		return "", fmt.Errorf("format: output exceeds %d bytes", maxStringBytes)
	}
	if argi < len(args) {
		return "", fmt.Errorf("format: not all arguments converted (%d given)", len(args))
	}
	return b.String(), nil
}

// writePyInt formats a %d/%x/%X integer conversion using Python's printf
// rules: zero with .0 precision still emits "0", # always emits 0x/0X even
// for zero, and the 0 pad flag pads width with zeros even when precision is
// present (unless '-' left-align is set).
func writePyInt(b *strings.Builder, a any, spec string, conv byte) error {
	var neg bool
	var mag uint64
	if u, ok := asUint64(a); ok {
		mag = u
	} else if iv, ok := ToInt(a); ok {
		if iv < 0 {
			neg = true
			//nolint:gosec // iv < 0 so -(iv+1) is in [0, math.MaxInt64]
			mag = uint64(-(iv + 1)) + 1
		} else {
			mag = uint64(iv)
		}
	} else {
		return fmt.Errorf("format: %%%s%c arg %v is not a number", spec, conv, a)
	}

	base := 10
	if conv == 'x' || conv == 'X' {
		base = 16
	}
	var buf [24]byte
	digits := strconv.AppendUint(buf[:0], mag, base)
	if conv == 'X' {
		for idx, ch := range digits {
			if ch >= 'a' && ch <= 'f' {
				digits[idx] = ch - ('a' - 'A')
			}
		}
	}

	if spec == "" {
		if neg {
			b.WriteByte('-')
		}
		b.Write(digits)
		return nil
	}

	var leftAlign, plus, space, alt, zeroPad bool
	for i := 0; i < len(spec) && isFlagByte(spec[i]); i++ {
		switch spec[i] {
		case '-':
			leftAlign = true
		case '+':
			plus = true
		case ' ':
			space = true
		case '#':
			alt = true
		case '0':
			zeroPad = true
		}
	}
	if leftAlign {
		zeroPad = false
	}

	width := specWidth(spec)
	prec := 0
	if precDigits, hasPrec := specPrecDigits(spec); hasPrec {
		prec = clampSpecNum(precDigits)
	}
	precZeros := max(0, prec-len(digits))

	var sign byte
	switch {
	case neg:
		sign = '-'
	case plus:
		sign = '+'
	case space:
		sign = ' '
	}

	altPrefix := ""
	if alt {
		switch conv {
		case 'x':
			altPrefix = "0x"
		case 'X':
			altPrefix = "0X"
		}
	}

	coreLen := len(altPrefix) + precZeros + len(digits)
	if sign != 0 {
		coreLen++
	}
	widthPad := max(0, width-coreLen)

	writePrefix := func() {
		if sign != 0 {
			b.WriteByte(sign)
		}
		if altPrefix != "" {
			b.WriteString(altPrefix)
		}
	}
	writeRepeated := func(ch byte, n int) {
		for range n {
			b.WriteByte(ch)
		}
	}

	switch {
	case leftAlign:
		writePrefix()
		writeRepeated('0', precZeros)
		b.Write(digits)
		writeRepeated(' ', widthPad)
	case zeroPad:
		writePrefix()
		writeRepeated('0', widthPad+precZeros)
		b.Write(digits)
	default:
		writeRepeated(' ', widthPad)
		writePrefix()
		writeRepeated('0', precZeros)
		b.Write(digits)
	}
	return nil
}

// pyRepr renders v in Python repr() style — strings are single-quoted
// (or double-quoted if they contain ' and no ") with standard escapes.
func writePadded(b *strings.Builder, s, spec string) {
	width := specWidth(spec)
	if width > 0 {
		if strings.Contains(spec, "-") {
			fmt.Fprintf(b, "%-*s", width, s)
		} else {
			fmt.Fprintf(b, "%*s", width, s)
		}
		return
	}
	b.WriteString(s)
}

func pyRepr(v any) string {
	s, ok := v.(string)
	if !ok {
		return Stringify(v)
	}
	quote := byte('\'')
	if strings.IndexByte(s, '\'') >= 0 && strings.IndexByte(s, '"') < 0 {
		quote = '"'
	}
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte(quote)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case quote:
			b.WriteByte('\\')
			b.WriteByte(quote)
		default:
			if c < 0x20 || c == 0x7f {
				const hexDigits = "0123456789abcdef"
				b.WriteString(`\x`)
				b.WriteByte(hexDigits[c>>4])
				b.WriteByte(hexDigits[c&0x0f])
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte(quote)
	return b.String()
}

// specDigits returns spec[i:j] — the run of characters satisfying
// pred starting at i — used to isolate the width/precision digit
// fields of a validated printf spec.
func specDigits(spec string, i int, pred func(byte) bool) string {
	j := i
	for j < len(spec) && pred(spec[j]) {
		j++
	}
	return spec[i:j]
}

func isDigitByte(c byte) bool { return c >= '0' && c <= '9' }
func isFlagByte(c byte) bool {
	return strings.ContainsRune("-+ #0", rune(c))
}

// specWidthDigits extracts the width digits of a validated spec —
// leading flag chars ("-+ #0") and any .precision are excluded.
func specWidthDigits(spec string) string {
	i := 0
	for i < len(spec) && isFlagByte(spec[i]) {
		i++
	}
	return specDigits(spec, i, isDigitByte)
}

// specPrecDigits extracts the precision digits (after '.') of a
// validated spec; ok=false when the spec carries no precision.
func specPrecDigits(spec string) (digits string, ok bool) {
	dot := strings.IndexByte(spec, '.')
	if dot < 0 {
		return "", false
	}
	return specDigits(spec, dot+1, isDigitByte), true
}

// clampSpecNum converts a spec digit field to int, capped at
// maxIndentWidth. Leading zeros are stripped first so "000001"
// isn't mistaken for a huge width; an absurd digit count short-
// circuits to the cap instead of overflowing Atoi.
func clampSpecNum(digits string) int {
	digits = strings.TrimLeft(digits, "0")
	if digits == "" {
		return 0
	}
	if len(digits) > 5 {
		return maxIndentWidth
	}
	n, err := strconv.Atoi(digits)
	if err != nil || n > maxIndentWidth {
		return maxIndentWidth
	}
	return n
}

// specWidth is the clamped numeric width of a validated spec.
func specWidth(spec string) int { return clampSpecNum(specWidthDigits(spec)) }

// safeFmtSpec rebuilds a validated spec with width/precision clamped
// to maxIndentWidth — passing the raw spec to fmt.Sprintf let
// "%999999999f" allocate ~1GB of output (OOM).
func safeFmtSpec(spec string) string {
	i := 0
	for i < len(spec) && isFlagByte(spec[i]) {
		i++
	}
	var b strings.Builder
	b.WriteString(spec[:i])
	if w := specWidth(spec); w > 0 {
		b.WriteString(strconv.Itoa(w))
	}
	if digits, ok := specPrecDigits(spec); ok {
		b.WriteByte('.')
		b.WriteString(strconv.Itoa(clampSpecNum(digits)))
	}
	return b.String()
}

// validFmtSpec reports whether spec (between % and the conversion
// letter) is flags → width → .precision IN ORDER — the flat
// char-set check used to accept "%5-2f", whose mid-spec '-' then
// rendered as Go's %!f(BAD) noise. precision requires dot.
func validFmtSpec(spec string, dot bool) bool {
	i := 0
	for i < len(spec) && strings.ContainsRune("-+ #0", rune(spec[i])) {
		i++ // flags
	}
	for i < len(spec) && spec[i] >= '0' && spec[i] <= '9' {
		i++ // width
	}
	if i < len(spec) && spec[i] == '.' {
		if !dot {
			return false
		}
		i++
		for i < len(spec) && spec[i] >= '0' && spec[i] <= '9' {
			i++ // precision
		}
	}
	return i == len(spec)
}
