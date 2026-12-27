// filters_codec.go — JSON/YAML/base64/hash/indent filters and
// shared input/output size caps.
package jinja

import (
	"crypto/md5"  //nolint:gosec // Ansible hash('md5') filter parity; not used for security
	"crypto/sha1" //nolint:gosec // Ansible hash('sha1') filter parity; not used for security
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	yaml3 "go.yaml.in/yaml/v3"
)

// maxIndentWidth caps the |indent width — strings.Repeat with a
// huge count allocates without bound (OOM). 10k spaces per line is
// already far past any sane template.
const maxIndentWidth = 10_000

// parseMaxBytes caps |from_json AND |from_yaml input — decoding a
// hostile multi-MB string through json.Unmarshal/yaml is an
// unbounded CPU/memory sink.
const parseMaxBytes = 4 << 20 // 4 MiB

// outputSizeCap is the post-serialization byte ceiling shared by
// the codec/format filters: a value that walked inside its step
// budget can still marshal to an unbounded document (YAML quotes,
// indentation and line breaks amplify every node). Kept as a tiny
// helper so the cap branch is testable without building a 16 MiB
// document under -race.
func outputSizeCap(n int, filter string) error {
	if n > maxStringBytes {
		return fmt.Errorf("%s: output exceeds %d bytes", filter, maxStringBytes)
	}
	return nil
}

func filterToJSON(v any) (string, error) {
	b, err := toJSON(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func filterFromJSON(v any) (any, error) {
	raw := Stringify(v)
	if len(raw) > parseMaxBytes {
		return nil, fmt.Errorf("from_json: input exceeds %d bytes", parseMaxBytes)
	}
	return decodeJSON(raw)
}

func filterFromYAML(v any) (any, error) {
	// Same input cap as |from_json — a hostile multi-MB YAML
	// string is the same unbounded decode sink.
	raw := Stringify(v)
	if len(raw) > parseMaxBytes {
		return nil, fmt.Errorf("from_yaml: input exceeds %d bytes", parseMaxBytes)
	}
	return DecodeYAML([]byte(raw))
}

func isPlainSafeASCIIYAML(s string) bool {
	if len(s) < 256 {
		return false
	}
	c0 := s[0]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || c0 == '_') {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func filterToYAML(v any) (string, error) {
	if s, ok := v.(string); ok {
		if len(s) >= maxStringBytes {
			return "", fmt.Errorf("to_yaml: output exceeds %d bytes", maxStringBytes)
		}
		if len(s) >= 256 && isPlainSafeASCIIYAML(s) {
			return s + "\n", nil
		}
	}
	node, err := toYAMLNode(v)
	if err != nil {
		return "", err
	}
	lw := yamlLimitWriter{max: maxStringBytes}
	enc := yaml3.NewEncoder(&lw)
	err = enc.Encode(node)
	if err == nil {
		err = enc.Close()
	}
	if lw.overflow {
		return "", fmt.Errorf("to_yaml: output exceeds %d bytes", maxStringBytes)
	}
	if err != nil {
		return "", err
	}
	// Marshal can amplify a wide-but-in-budget value well past
	// the string cap (quotes, indentation, line breaks). Fail
	// instead of returning an unbounded document — the same
	// contract |join / |regex_replace / ~ already honor.
	if err := outputSizeCap(lw.b.Len(), "to_yaml"); err != nil {
		return "", err
	}
	return lw.b.String(), nil
}

func filterB64Decode(v any) (string, error) {
	raw := strings.TrimSpace(Stringify(v))
	maxEnc := base64.StdEncoding.EncodedLen(maxStringBytes)
	if len(raw) > maxEnc*2 || (len(raw) > maxEnc && !strings.ContainsAny(raw, "\r\n")) {
		return "", fmt.Errorf("b64decode: output exceeds %d bytes", maxStringBytes)
	}
	dec := base64.NewDecoder(base64.StdEncoding, strings.NewReader(raw))
	b, err := io.ReadAll(io.LimitReader(dec, maxStringBytes+1))
	if err != nil {
		return "", err
	}
	if err := outputSizeCap(len(b), "b64decode"); err != nil {
		return "", err
	}
	return string(b), nil
}

func filterB64Encode(v any) (string, error) {
	s := Stringify(v)
	if len(s) > maxStringBytes {
		return "", fmt.Errorf("b64encode: output exceeds %d bytes", maxStringBytes)
	}
	encLen := base64.StdEncoding.EncodedLen(len(s))
	if err := outputSizeCap(encLen, "b64encode"); err != nil {
		return "", err
	}
	var sb strings.Builder
	sb.Grow(encLen)
	var inBuf [49152]byte // multiple of 3 -> no mid-stream padding
	var outBuf [65536]byte
	for off := 0; off < len(s); {
		n := copy(inBuf[:], s[off:])
		m := base64.StdEncoding.EncodedLen(n)
		base64.StdEncoding.Encode(outBuf[:m], inBuf[:n])
		sb.Write(outBuf[:m])
		off += n
	}
	return sb.String(), nil
}

func filterHash(v any, args []any, kw map[string]any) (string, error) {
	algo := strings.ToLower(argParser{args: args, kw: kw}.strArg("hashtype", 0, "sha256"))
	data := []byte(Stringify(v))
	switch algo {
	case "sha256":
		h := sha256.Sum256(data)
		return hex.EncodeToString(h[:]), nil
	case "sha384":
		h := sha512.Sum384(data)
		return hex.EncodeToString(h[:]), nil
	case "sha512":
		h := sha512.Sum512(data)
		return hex.EncodeToString(h[:]), nil
	case "sha1":
		h := sha1.Sum(data) //nolint:gosec // Ansible hash('sha1') filter parity; not used for security
		return hex.EncodeToString(h[:]), nil
	case "md5":
		h := md5.Sum(data) //nolint:gosec // Ansible hash('md5') filter parity; not used for security
		return hex.EncodeToString(h[:]), nil
	default:
		return "", fmt.Errorf("hash: unsupported algorithm %q", algo)
	}
}

func filterIndent(v any, args []any, kw map[string]any) (string, error) {
	ap := argParser{args: args, kw: kw}
	n, ok := ap.intArg("width", 0, 4)
	if !ok {
		return "", errors.New("indent: width must be an integer")
	}
	// A negative width is no indentation at all (python's
	// ' ' * -n is '') — and strings.Repeat PANICS on a negative
	// count, so clamp instead of passing it through.
	if n < 0 {
		n = 0
	}
	// Same for a huge width: strings.Repeat would allocate
	// width×lines bytes without bound (OOM) — cap it.
	if n > maxIndentWidth {
		n = maxIndentWidth
	}
	pad := strings.Repeat(" ", int(n))
	// jinja2 (2.10+) leaves EMPTY lines unindented unless
	// blank=true opts in; whitespace-only lines still count as
	// content (python `line` truthiness). This port keeps the
	// historical first-line indent the vendored templates are
	// rendered with — jinja2's own default is first=False.
	blank := ap.boolArg("blank", -1, false)
	s := Stringify(v)
	if len(s) > maxStringBytes {
		return "", fmt.Errorf("indent: output exceeds %d bytes", maxStringBytes)
	}
	// Output ≈ input + pad per indented line — a 16MiB input of
	// short lines (or newlines) under a 10KB indent is GiB-scale.
	// Count padded lines via strings.Count/scan BEFORE any split
	// or builder allocation so a 16 MiB string of '\n' cannot
	// allocate ~268 MiB before failing maxStringBytes.
	padded := 1 // first line is always indented
	if len(pad) > 0 {
		maxPadded := (maxStringBytes - len(s)) / len(pad)
		if padded > maxPadded {
			return "", fmt.Errorf("indent: output exceeds %d bytes", maxStringBytes)
		}
		if blank {
			padded += strings.Count(s, "\n")
			if padded > maxPadded {
				return "", fmt.Errorf("indent: output exceeds %d bytes", maxStringBytes)
			}
		} else {
			for i := 0; i < len(s); {
				nl := strings.IndexByte(s[i:], '\n')
				if nl < 0 {
					break
				}
				i += nl + 1
				for i < len(s) && s[i] == '\n' {
					i++
				}
				if i < len(s) {
					padded++
					if padded > maxPadded {
						return "", fmt.Errorf("indent: output exceeds %d bytes", maxStringBytes)
					}
				}
			}
			if padded == 1 {
				return pad + s, nil
			}
		}
	}
	var sb strings.Builder
	sb.Grow(len(s) + padded*len(pad))
	sb.WriteString(pad)
	first := true
	for i := 0; ; {
		nl := strings.IndexByte(s[i:], '\n')
		if nl < 0 {
			ln := s[i:]
			if !first && (ln != "" || blank) {
				sb.WriteString(pad)
			}
			sb.WriteString(ln)
			break
		}
		ln := s[i : i+nl]
		if !first && (ln != "" || blank) {
			sb.WriteString(pad)
		}
		sb.WriteString(ln)
		sb.WriteByte('\n')
		first = false
		i += nl + 1
	}
	return sb.String(), nil
}
