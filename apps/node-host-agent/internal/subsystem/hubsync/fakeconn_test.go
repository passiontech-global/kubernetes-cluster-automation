package hubsync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"sync"
)

// exitErr simulates a non-zero remote exit (ExitError contract).
type exitErr struct{ status int }

func (e exitErr) Error() string   { return fmt.Sprintf("exit status %d", e.status) }
func (e exitErr) ExitStatus() int { return e.status }

// fakeConn is a Conn recording every operation in ops and emulating a
// tiny shell over the files map (sha256sum/mv/chmod/mkdir/systemctl).
// sudo mirrors sshConn.sudo: run ops are prefixed `sudo -n ` exactly
// like the real conn (the emulation strips it again).
type fakeConn struct {
	mu    sync.Mutex
	files map[string][]byte
	dirs  map[string]bool // seeded remote dirs (empty dirs the files map can't hold)
	// staleTmp names files the `find -mmin +15` sweep reports —
	// the fake has no mtimes, so tests mark a staging tmp "old"
	// explicitly; unlisted tmps count as in-flight/young.
	staleTmp map[string]bool
	ops      []string // ordered op log: "run:<cmd>" | "write:<path>"
	sudo     bool     // non-root resolved user → sudo -n prefix

	runHook func(cmd string) (string, error) // optional override
	closed  bool
}

func newFakeConn() *fakeConn {
	return &fakeConn{files: map[string][]byte{}, dirs: map[string]bool{},
		staleTmp: map[string]bool{}}
}

// seedFile plants remote content (pre-converged state).
func (f *fakeConn) seedFile(p string, data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files[p] = data
}

// seedDir plants a remote directory — `test -d`/`ls` consult it.
func (f *fakeConn) seedDir(p string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dirs[p] = true
}

// isDirLocked reports whether p is a remote directory: an explicit
// seedDir, or a path prefix over the files map. Caller holds mu.
func (f *fakeConn) isDirLocked(p string) bool {
	if f.dirs[p] {
		return true
	}
	for fpath := range f.files {
		if path.Dir(fpath) == p || strings.HasPrefix(fpath, p+"/") {
			return true
		}
	}
	return false
}

func (f *fakeConn) opsLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.ops...)
}

func (f *fakeConn) fileContent(p string) ([]byte, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.files[p]
	return b, ok
}

// unshq strips the single quotes shq adds (test paths never carry quotes).
func unshq(s string) string { return strings.Trim(s, "'") }

func unshqShell(s string) (string, bool) {
	if len(s) < 2 || s[0] != '\'' || s[len(s)-1] != '\'' {
		return "", false
	}
	return strings.ReplaceAll(s[1:len(s)-1], `'\''`, `'`), true
}

func (f *fakeConn) Run(_ context.Context, cmd string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sudo {
		cmd = "sudo -n " + cmd
	}
	f.ops = append(f.ops, "run:"+cmd)
	if f.runHook != nil {
		return f.runHook(cmd)
	}
	exec := strings.TrimPrefix(cmd, "sudo -n ")
	switch {
	case strings.HasPrefix(exec, "test -d "):
		p := unshq(strings.TrimPrefix(exec, "test -d "))
		if f.isDirLocked(p) {
			return "", nil
		}
		return "", exitErr{1}
	case strings.HasPrefix(exec, "sha256sum "):
		// One or more shq-quoted paths — the batched hash form
		// remoteSHA256All issues. Coreutils emulation: one
		// `<hash>  <path>` line per hashed file, a
		// `sha256sum: <path>: …` note per failure (absent →
		// "No such file or directory", a seeded dir →
		// "Is a directory"), exit 1 when any path failed.
		var b strings.Builder
		failed := false
		for q := range strings.SplitSeq(strings.TrimPrefix(exec, "sha256sum "), " ") {
			if q == "" {
				continue
			}
			p := unshq(q)
			if f.isDirLocked(p) {
				b.WriteString("sha256sum: " + p + ": Is a directory\n")
				failed = true
				continue
			}
			data, ok := f.files[p]
			if !ok {
				b.WriteString("sha256sum: " + p + ": No such file or directory\n")
				failed = true
				continue
			}
			sum := sha256.Sum256(data)
			b.WriteString(hex.EncodeToString(sum[:]) + "  " + p + "\n")
		}
		if failed {
			return b.String(), exitErr{1}
		}
		return b.String(), nil
	case strings.HasPrefix(exec, "cp -pf "):
		rest := strings.TrimPrefix(exec, "cp -pf ")
		if idx := strings.Index(rest, "' '"); idx >= 0 {
			src := unshq(rest[:idx+1])
			dst := unshq(rest[idx+3:])
			if b, ok := f.files[src]; ok {
				f.files[dst] = append([]byte(nil), b...)
			}
		}
		return "", nil
	case strings.HasPrefix(exec, "mv "):
		rest := strings.TrimPrefix(exec, "mv ")
		// two shq-quoted args
		src := unshq(rest[:strings.Index(rest, "' '")+1])
		dst := unshq(rest[strings.Index(rest, "' '")+3:])
		if b, ok := f.files[src]; ok {
			f.files[dst] = b
			delete(f.files, src)
		}
		return "", nil
	case strings.HasPrefix(exec, "ls -1p"):
		// `ls -1pA <dir>` — basenames incl. dotfiles; dirs get a
		// trailing '/' like the real -p flag.
		p := unshq(strings.TrimPrefix(strings.TrimPrefix(exec, "ls -1p"), "A "))
		var ns []string
		for fpath := range f.files {
			if path.Dir(fpath) == p {
				ns = append(ns, path.Base(fpath))
			}
		}
		for d := range f.dirs {
			if path.Dir(d) == p {
				ns = append(ns, path.Base(d)+"/")
			}
		}
		slices.Sort(ns)
		return strings.Join(ns, "\n"), nil
	case strings.HasPrefix(exec, "find "):
		// `find <dir> -maxdepth 1 -type f -name '.*.tmp*' -mmin +15
		// -printf '%f\n'` — the tmp-orphan sweep. The fake has no
		// mtimes, so staleTmp names the files find reports (tests
		// mark a tmp "old" explicitly); everything else is young.
		rest := strings.TrimPrefix(exec, "find ")
		dir := unshq(strings.SplitN(rest, " ", 2)[0])
		var ns []string
		for p := range f.staleTmp {
			if path.Dir(p) == dir {
				ns = append(ns, path.Base(p))
			}
		}
		slices.Sort(ns)
		return strings.Join(ns, "\n"), nil
	case strings.HasPrefix(exec, "sh -c "):
		inner, ok := unshqShell(strings.TrimPrefix(exec, "sh -c "))
		if !ok {
			return "", nil
		}
		if strings.Contains(inner, "cp -pf ") && strings.Contains(inner, " && mv -f ") {
			_, afterCp, _ := strings.Cut(inner, "cp -pf ")
			srcTok, _, _ := strings.Cut(afterCp, " ")
			_, afterMv, _ := strings.Cut(inner, "mv -f \"$tmp\" ")
			dstTok := strings.Fields(afterMv)[0]
			src := unshq(srcTok)
			dst := unshq(dstTok)
			if b, ok := f.files[src]; ok {
				f.files[dst] = append([]byte(nil), b...)
			}
		} else if strings.Contains(inner, "date -u +%s > ") && strings.Contains(inner, "mv -f ") {
			_, afterMv, _ := strings.Cut(inner, "mv -f \"$tmp\" ")
			dst := unshq(strings.Fields(afterMv)[0])
			f.files[dst] = []byte("1700000000\n")
		}
		return "", nil
	case strings.HasPrefix(exec, "rm -f "):
		rest := strings.TrimPrefix(exec, "rm -f ")
		for _, tok := range splitQuotedArgs(rest) {
			p := unshq(tok)
			delete(f.files, p)
			delete(f.staleTmp, p)
		}
		return "", nil
	default:
		// mkdir/chmod/systemctl/daemon-reload → success no-op.
		return "", nil
	}
}

func (f *fakeConn) Write(_ context.Context, remotePath string, r io.Reader) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ops = append(f.ops, "write:"+remotePath)
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	f.files[remotePath] = b
	return nil
}

func (f *fakeConn) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

// StageSuffix stays "" — fakes keep the deterministic `.tmp`
// staging path the command-sequence assertions pin.
func (f *fakeConn) StageSuffix() string { return "" }

func splitQuotedArgs(s string) []string {
	var out []string
	for len(s) > 0 {
		s = strings.TrimLeft(s, " ")
		if s == "" {
			break
		}
		if s[0] != '\'' {
			end := strings.IndexByte(s, ' ')
			if end < 0 {
				out = append(out, s)
				break
			}
			out = append(out, s[:end])
			s = s[end+1:]
			continue
		}
		// Scan shell-quoted token: '...' possibly with '\'' escapes.
		i := 1
		for i < len(s) {
			if s[i] == '\'' {
				if strings.HasPrefix(s[i:], `'\''`) {
					i += 4
					continue
				}
				i++
				break
			}
			i++
		}
		out = append(out, s[:i])
		s = s[i:]
	}
	return out
}

// fakeDialer hands out seeded conns per target IP and records dials.
type fakeDialer struct {
	mu      sync.Mutex
	conns   map[string]*fakeConn // by target IP — created lazily
	dialSeq []string             // IPs in dial order
	err     map[string]error     // optional per-IP dial failure
	// dialCh signals each recorded dial (cap 64, non-blocking send)
	// so tests wait on the observed call instead of polling dials().
	dialCh chan string
}

func newFakeDialer() *fakeDialer {
	return &fakeDialer{
		conns:  map[string]*fakeConn{},
		dialCh: make(chan string, 64),
	}
}

func (d *fakeDialer) Dial(_ context.Context, t Target) (Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err, ok := d.err[t.IP]; ok {
		return nil, err
	}
	d.dialSeq = append(d.dialSeq, t.IP)
	select {
	case d.dialCh <- t.IP:
	default:
	}
	c, ok := d.conns[t.IP]
	if !ok {
		c = newFakeConn()
		user := t.SSHUser
		if user == "" {
			user = "root"
		}
		c.sudo = needsSudo(user)
		d.conns[t.IP] = c
	}
	return c, nil
}

func (d *fakeDialer) conn(t Target) *fakeConn {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.conns[t.IP]
}

func (d *fakeDialer) dials() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.dialSeq...)
}
