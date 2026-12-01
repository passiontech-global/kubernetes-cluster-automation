// hostsblock.go — shared /etc/hosts managed-block parsers and writers
// for subsystems that maintain delimited entries (hostconfig pins and
// nethealth DNS fallback).
package fileconf

import (
	"bytes"
	"strings"
)

// BlockSpec identifies a managed block in /etc/hosts by its exact
// trimmed BEGIN and END marker lines.
type BlockSpec struct {
	Begin string
	End   string
}

// AnsibleBlockSpecs returns both Ansible-style marker pairs used in
// /etc/hosts for mark: the modern `{mark} <name> managed block` pair
// and the legacy `ANSIBLE MANAGED BLOCK - <name>` pair.
func AnsibleBlockSpecs(mark string) []BlockSpec {
	return []BlockSpec{
		{
			Begin: "# BEGIN " + mark + " managed block",
			End:   "# END " + mark + " managed block",
		},
		{
			Begin: "# BEGIN ANSIBLE MANAGED BLOCK - " + mark,
			End:   "# END ANSIBLE MANAGED BLOCK - " + mark,
		},
	}
}

func matchBegin(line string, specs []BlockSpec) (BlockSpec, bool) {
	trimmed := strings.TrimSpace(line)
	for _, s := range specs {
		if trimmed == s.Begin {
			return s, true
		}
	}
	return BlockSpec{}, false
}

// ReplaceOrAppendHostsBlock replaces any terminated block matching
// specs in src with block (stripping duplicate blocks if more than one
// style is present). When block == "", all matching blocks are removed.
// When no matching block exists and block != "", block is appended.
func ReplaceOrAppendHostsBlock(src []byte, block string, specs ...BlockSpec) (next []byte, changed bool) {
	s := string(src)
	lines := strings.SplitAfter(s, "\n")
	var out strings.Builder
	out.Grow(len(src) + len(block))

	replaced := false
	inBlock := false
	var active BlockSpec
	var blockBuf strings.Builder

	for _, line := range lines {
		if line == "" {
			continue
		}
		if !inBlock {
			if spec, ok := matchBegin(line, specs); ok {
				inBlock = true
				active = spec
				blockBuf.Reset()
				blockBuf.WriteString(line)
				continue
			}
			out.WriteString(line)
			continue
		}
		blockBuf.WriteString(line)
		if strings.TrimSpace(line) == active.End {
			inBlock = false
			if !replaced && block != "" {
				out.WriteString(block)
			}
			replaced = true
			blockBuf.Reset()
		}
	}
	if inBlock {
		// Unterminated marker: preserve raw lines verbatim rather than
		// dropping tail content to EOF.
		out.WriteString(blockBuf.String())
	}
	if !replaced && block != "" {
		if out.Len() > 0 && !strings.HasSuffix(out.String(), "\n") && !strings.HasPrefix(block, "\n") {
			out.WriteByte('\n')
		}
		out.WriteString(block)
	}
	res := []byte(out.String())
	return res, !bytes.Equal(res, src)
}

// RenderTailHostsBlock strips every block delimited by spec from src
// and, when inner != "", appends a single fresh block at EOF. If an
// unterminated spec.Begin runs to EOF, rescue filters its body lines
// back into the kept content (nil keeps all non-marker tail lines).
func RenderTailHostsBlock(src string, spec BlockSpec, inner string, rescue func(tail []string) []string) (next string, changed bool) {
	var kept []string
	var tail []string
	inBlock := false
	hadBlock := false

	for line := range strings.SplitSeq(src, "\n") {
		switch strings.TrimSpace(line) {
		case spec.Begin:
			inBlock, hadBlock = true, true
			continue
		case spec.End:
			inBlock = false
			continue
		}
		if inBlock {
			tail = append(tail, line)
			continue
		}
		kept = append(kept, line)
	}
	if inBlock {
		if rescue != nil {
			kept = append(kept, rescue(tail)...)
		} else {
			kept = append(kept, tail...)
		}
	}

	body := strings.TrimRight(strings.Join(kept, "\n"), "\n")
	next = body + "\n"
	if inner != "" {
		next = body + "\n" + spec.Begin + "\n" + inner + spec.End + "\n"
	}
	if !hadBlock && inner == "" {
		return src, false
	}
	return next, next != src
}
