// group_hosts.go — /etc/hosts managed-block helpers (ansible
// blockinfile parity, both marker styles) shared by the apilb
// cp_endpoint pin and the coredns interdc-zone-pins block, plus the
// hostname -> 127.0.1.1 pin groupBase converges every cycle (split
// out of group_base.go — pure move, same package).
package hostconfig

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/fileconf"
)

var hosts127011Re = regexp.MustCompile(`(?m)^([ \t]*127\.0\.1\.1[ \t]+)\S+(.*)$`)

func (c *cyc) editHostsLocked(what string, fn func(cur []byte, exists bool) ([]byte, bool, error)) error {
	hostsPath := c.r.hp("/etc/hosts")
	if err := os.MkdirAll(filepath.Dir(hostsPath), 0o755); err != nil {
		return err
	}
	wrote := false
	err := fileconf.EditHostsLocked(c.ctx, hostsPath, func(cur []byte, exists bool) ([]byte, bool, error) {
		next, changed, ferr := fn(cur, exists)
		if ferr != nil || !changed || bytes.Equal(next, cur) {
			return nil, false, ferr
		}
		wrote = true
		return next, true, nil
	})
	if err != nil {
		return err
	}
	if wrote {
		c.r.writes.WithLabelValues("/etc/hosts").Inc()
	}
	return nil
}

// blockInHosts upserts an ansible-style managed block in /etc/hosts.
func (c *cyc) blockInHosts(mark, block string) {
	if err := c.editHostsLocked("blockInHosts:"+mark, func(cur []byte, _ bool) ([]byte, bool, error) {
		// ENOENT is fine — a minimal image may ship no /etc/hosts at
		// all; write it containing just the managed block.
		nh, changed := fileconf.ReplaceOrAppendHostsBlock(cur, block, fileconf.AnsibleBlockSpecs(mark)...)
		return nh, changed, nil
	}); err != nil {
		c.err("hosts: cannot update /etc/hosts — managed block not written",
			"mark", mark, "error", err)
	}
}

func (c *cyc) removeFromHosts(mark string) {
	if err := c.editHostsLocked("removeFromHosts:"+mark, func(cur []byte, exists bool) ([]byte, bool, error) {
		if !exists {
			return nil, false, os.ErrNotExist
		}
		nh, changed := fileconf.ReplaceOrAppendHostsBlock(cur, "", fileconf.AnsibleBlockSpecs(mark)...)
		return nh, changed, nil
	}); err != nil {
		c.err("T12: cannot read /etc/hosts — managed block not removed",
			"mark", mark, "error", err)
	}
}

// pinHosts — blockinfile `# {mark} api-local-lb managed block`.
func (c *cyc) pinHosts() {
	// cp_endpoint lands verbatim on an /etc/hosts line — a newline
	// would splice arbitrary host entries (empty stays allowed,
	// same contract as before).
	ep := c.v("cp_endpoint")
	if ep != "" && !c.cfgScalar("cp_endpoint", ep) {
		return
	}
	block := "# BEGIN api-local-lb managed block\n127.0.0.1 " + ep +
		"\n# END api-local-lb managed block\n"
	c.blockInHosts("api-local-lb", block)
}

func (c *cyc) unpinHosts() {
	c.removeFromHosts("api-local-lb")
}

// hasAPILBPin reports whether /etc/hosts currently carries a
// 127.0.0.1 pin for cp_endpoint inside the api-local-lb managed block.
func (c *cyc) hasAPILBPin() bool {
	ep := strings.TrimSpace(c.v("cp_endpoint"))
	if ep == "" {
		return false
	}
	hosts, err := os.ReadFile(c.r.hp("/etc/hosts"))
	if err != nil {
		return false
	}
	specs := fileconf.AnsibleBlockSpecs("api-local-lb")
	inBlock := false
	for line := range strings.SplitSeq(string(hosts), "\n") {
		trimmed := strings.TrimSpace(line)
		if !inBlock {
			for _, s := range specs {
				if trimmed == s.Begin {
					inBlock = true
					break
				}
			}
			continue
		}
		isEnd := false
		for _, s := range specs {
			if trimmed == s.End {
				isEnd = true
				break
			}
		}
		if isEnd {
			inBlock = false
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 2 && fields[0] == "127.0.0.1" && slices.Contains(fields[1:], ep) {
			return true
		}
	}
	return false
}

// stripHostFromManagedBlock removes host entries inside a terminated
// ansible-style managed block in /etc/hosts without disturbing other
// records in the block or the rest of the file.
func (c *cyc) stripHostFromManagedBlock(mark, host string) {
	host = strings.TrimSpace(host)
	if host == "" {
		return
	}
	if err := c.editHostsLocked("stripHostFromManagedBlock:"+mark, func(hosts []byte, exists bool) ([]byte, bool, error) {
		if !exists {
			return nil, false, nil
		}
		specs := fileconf.AnsibleBlockSpecs(mark)
		lines := strings.SplitAfter(string(hosts), "\n")
		var out strings.Builder
		out.Grow(len(hosts))
		inBlock := false
		var active fileconf.BlockSpec
		var blockBuf strings.Builder
		changed := false

		for _, line := range lines {
			if line == "" {
				continue
			}
			if !inBlock {
				matched := false
				trimmed := strings.TrimSpace(line)
				for _, s := range specs {
					if trimmed == s.Begin {
						inBlock = true
						active = s
						blockBuf.Reset()
						blockBuf.WriteString(line)
						matched = true
						break
					}
				}
				if !matched {
					out.WriteString(line)
				}
				continue
			}
			trimmed := strings.TrimSpace(line)
			if trimmed == active.End {
				inBlock = false
				blockBuf.WriteString(line)
				out.WriteString(blockBuf.String())
				blockBuf.Reset()
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 && !strings.HasPrefix(fields[0], "#") && slices.Contains(fields[1:], host) {
				changed = true
				var kept []string
				for _, f := range fields[1:] {
					if f != host {
						kept = append(kept, f)
					}
				}
				if len(kept) > 0 {
					eol := ""
					if strings.HasSuffix(line, "\n") {
						eol = "\n"
					}
					blockBuf.WriteString(fields[0] + " " + strings.Join(kept, " ") + eol)
				}
				continue
			}
			blockBuf.WriteString(line)
		}
		if inBlock || !changed {
			// Unterminated block or no changes: keep raw lines unchanged.
			return nil, false, nil
		}
		return []byte(out.String()), true, nil
	}); err != nil {
		c.err("hosts: cannot read /etc/hosts — managed block host not stripped",
			"mark", mark, "host", host, "error", err)
	}
}

// ---------- hostname -> 127.0.1.1 pin (groupBase, every cycle) ----------

// hostnamePin pins the node's hostname to 127.0.1.1 in /etc/hosts
// (ansible lineinfile parity): replaces an existing 127.0.1.1 line
// that does not yet carry THIS hostname as a whole field, or appends
// the pin.
func (c *cyc) hostnamePin() {
	hn := c.r.cfg.NodeName
	if err := c.editHostsLocked("hostnamePin", func(hosts []byte, _ bool) ([]byte, bool, error) {
		line := "127.0.1.1 " + hn
		if m := hosts127011Re.Find(hosts); m != nil {
			pinned := slices.Contains(strings.Fields(string(m))[1:], hn)
			if pinned {
				return nil, false, nil
			}
			nh := hosts127011Re.ReplaceAllFunc(hosts, func(l []byte) []byte {
				sub := hosts127011Re.FindSubmatch(l)
				out := append([]byte{}, sub[1]...)
				out = append(out, []byte(hn)...)
				if len(sub) > 2 {
					out = append(out, sub[2]...)
				}
				return out
			})
			if string(nh) == string(hosts) {
				return nil, false, nil
			}
			return nh, true, nil
		}
		buf := slices.Clone(hosts)
		if len(buf) > 0 && buf[len(buf)-1] != '\n' {
			buf = append(buf, '\n')
		}
		nh := append(buf, []byte(line+"\n")...)
		return nh, true, nil
	}); err != nil {
		c.err("hosts: cannot update /etc/hosts — hostname pin not updated",
			"error", err)
	}
}
