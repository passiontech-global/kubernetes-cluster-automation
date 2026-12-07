// hostsblock.go — shared /etc/hosts managed-block parsers and writers
// for subsystems that maintain delimited entries (hostconfig pins and
// nethealth DNS fallback).
package fileconf

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

var (
	hostsEditLocksMu sync.Mutex
	hostsEditLocks   = map[string]*sync.Mutex{}
)

func resolveHostsPath(path string) string {
	clean := filepath.Clean(path)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		return resolved
	}
	if resolvedDir, err := filepath.EvalSymlinks(filepath.Dir(clean)); err == nil {
		return filepath.Join(resolvedDir, filepath.Base(clean))
	}
	return clean
}

func hostsMutexFor(resolvedPath string) *sync.Mutex {
	hostsEditLocksMu.Lock()
	defer hostsEditLocksMu.Unlock()
	mu, ok := hostsEditLocks[resolvedPath]
	if !ok {
		mu = &sync.Mutex{}
		hostsEditLocks[resolvedPath] = mu
	}
	return mu
}

// EditHostsLocked serializes read-modify-write updates to a hosts file
// across both concurrent goroutines in this process (per-path mutex) and
// external processes such as one-shot host-converge runs (advisory flock on
// a sibling lock file, or directly on the target file with fstat==stat
// verification when the parent directory is read-only or bind-mounted). fn
// receives the current file bytes and whether the file existed; when changed
// is true and err is nil, next is written atomically.
func EditHostsLocked(ctx context.Context, path string, fn func(cur []byte, exists bool) (next []byte, changed bool, err error)) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	resolved := resolveHostsPath(path)
	mu := hostsMutexFor(resolved)
	mu.Lock()
	defer mu.Unlock()

	if err := ctx.Err(); err != nil {
		return err
	}
	lockPath := filepath.Join(filepath.Dir(resolved), "."+filepath.Base(resolved)+".lock")
	unlock, err := acquireHostsFlock(ctx, resolved, lockPath)
	if err != nil {
		return err
	}
	defer unlock()

	cur, rerr := os.ReadFile(resolved)
	exists := true
	if rerr != nil {
		if !os.IsNotExist(rerr) {
			return rerr
		}
		exists = false
		cur = nil
	}
	next, changed, err := fn(cur, exists)
	if err != nil || !changed {
		return err
	}
	return fsx.WriteFileAtomicBytes(resolved, next)
}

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
