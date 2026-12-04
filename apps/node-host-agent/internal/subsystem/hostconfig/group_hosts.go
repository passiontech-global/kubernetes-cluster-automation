// group_hosts.go — /etc/hosts managed-block helpers (ansible
// blockinfile parity, both marker styles) shared by the apilb
// cp_endpoint pin and the coredns interdc-zone-pins block, plus the
// hostname -> 127.0.1.1 pin groupBase converges every cycle (split
// out of group_base.go — pure move, same package).
package hostconfig

import (
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/fileconf"
)

var hosts127011Re = regexp.MustCompile(`(?m)^([ \t]*127\.0\.1\.1[ \t]+)\S+(.*)$`)

// blockInHosts upserts an ansible-style managed block in /etc/hosts.
func (c *cyc) blockInHosts(mark, block string) {
	hosts, err := os.ReadFile(c.r.hp("/etc/hosts"))
	if err != nil && !os.IsNotExist(err) {
		// Bail like removeFromHosts: appending after a failed read
		// would rewrite /etc/hosts to ONLY the managed block.
		c.err("hosts: cannot read /etc/hosts — managed block not written",
			"mark", mark, "error", err)
		return
	}
	// ENOENT is fine — a minimal image may ship no /etc/hosts at
	// all; write it containing just the managed block.
	nh, _ := fileconf.ReplaceOrAppendHostsBlock(hosts, block, fileconf.AnsibleBlockSpecs(mark)...)
	_, _ = c.r.writeManaged("/etc/hosts", nh, 0o644)
}

func (c *cyc) removeFromHosts(mark string) {
	hosts, err := os.ReadFile(c.r.hp("/etc/hosts"))
	if err != nil {
		c.err("T12: cannot read /etc/hosts — managed block not removed",
			"mark", mark, "error", err)
		return
	}
	if nh, changed := fileconf.ReplaceOrAppendHostsBlock(hosts, "", fileconf.AnsibleBlockSpecs(mark)...); changed {
		_, _ = c.r.writeManaged("/etc/hosts", nh, 0o644)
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
	hosts, err := os.ReadFile(c.r.hp("/etc/hosts"))
	if err != nil {
		if !os.IsNotExist(err) {
			c.err("hosts: cannot read /etc/hosts — managed block host not stripped",
				"mark", mark, "host", host, "error", err)
		}
		return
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
	if inBlock {
		// Unterminated block: keep raw lines unchanged.
		out.WriteString(blockBuf.String())
		return
	}
	if changed {
		_, _ = c.r.writeManaged("/etc/hosts", []byte(out.String()), 0o644)
	}
}

// ---------- hostname -> 127.0.1.1 pin (groupBase, every cycle) ----------

// hostnamePin pins the node's hostname to 127.0.1.1 in /etc/hosts
// (ansible lineinfile parity): replaces an existing 127.0.1.1 line
// that does not yet carry THIS hostname as a whole field, or appends
// the pin.
func (c *cyc) hostnamePin() {
	r := c.r
	hosts, hostsErr := os.ReadFile(r.hp("/etc/hosts"))
	if hostsErr != nil && !os.IsNotExist(hostsErr) {
		// Bail like blockInHosts: a failed read leaves hosts nil, the
		// Find below misses, and the append path would rewrite
		// /etc/hosts to ONLY the hostname pin — dropping every
		// unmanaged entry (node IP, registry mirrors, interdc) for
		// good. ENOENT stays fine: a minimal image may ship no
		// /etc/hosts at all, and writing the pin is then the whole
		// file.
		c.err("hosts: cannot read /etc/hosts — hostname pin not updated",
			"error", hostsErr)
		return
	}
	hn := c.r.cfg.NodeName
	// The separator must be a non-newline whitespace — bare `\s`
	// could eat the newline after a value-less `127.0.1.1` line and
	// let the match swallow the NEXT line on replace. Capture the
	// prefix (leading space + IP + separator) and the trailing
	// aliases so a re-pin swaps ONLY the hostname field — ansible
	// lineinfile parity keeps `127.0.1.1 <hn> alias1 alias2`'s
	// aliases alive across converges.
	line := "127.0.1.1 " + hn
	if m := hosts127011Re.Find(hosts); m != nil {
		// The pin must carry THIS hostname as a whole field — a
		// substring Contains matched "127.0.1.1 worker-10" when hn
		// was "worker-1" and left the wrong pin live.
		pinned := slices.Contains(strings.Fields(string(m))[1:], hn)
		if !pinned {
			nh := hosts127011Re.ReplaceAllFunc(hosts, func(l []byte) []byte {
				sub := hosts127011Re.FindSubmatch(l)
				// Copy — sub slices share hosts' backing array, and
				// appending into it would corrupt later matches.
				out := append([]byte{}, sub[1]...)
				out = append(out, []byte(hn)...)
				// Trailing empty submatches are truncated in
				// FindSubmatch's result — the no-alias line has no
				// group 2.
				if len(sub) > 2 {
					out = append(out, sub[2]...)
				}
				return out
			})
			if string(nh) != string(hosts) {
				_, _ = r.writeManaged("/etc/hosts", nh, 0o644)
			}
		}
	} else {
		// Glue guard: a hosts file without a trailing newline must
		// not fuse the pin onto the last existing line.
		if len(hosts) > 0 && hosts[len(hosts)-1] != '\n' {
			hosts = append(hosts, '\n')
		}
		nh := append(hosts, []byte(line+"\n")...)
		_, _ = r.writeManaged("/etc/hosts", nh, 0o644)
	}
}
