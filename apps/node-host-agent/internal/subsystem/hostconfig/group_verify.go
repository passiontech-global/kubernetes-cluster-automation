// group_verify.go — informational tail-group probes (ansible
// debug/assert parity): they only log, never count a group error.
package hostconfig

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
)

// ---------- verify (informational) ----------

// groupVerify is the informational tail group (ansible debug/assert
// parity) — its probes only log; they never count a group error.
func (c *cyc) groupVerify() {
	if addrs, err := c.r.cfg.ResolveHostFn(c.ctx, c.v("cp_endpoint")); err == nil && len(addrs) > 0 {
		logger().Info("hostconfig verify: cp_endpoint resolves", "addrs", strings.Join(addrs, ","))
	} else {
		logger().Warn("hostconfig verify: cp_endpoint does not resolve",
			"cp_endpoint", c.v("cp_endpoint"), "error", err)
	}
	if out, err := c.r.readCCAndQdisc(c.ctx); err == nil {
		logger().Info("hostconfig verify: cc/qdisc", "sysctl", out)
	} else {
		logger().Warn("hostconfig verify: cc/qdisc unreadable", "error", err)
	}
	c.auditNodePortOverlap()
}

// resolveHostAHosts replicates `getent ahosts <name>` in Go: IP literals
// return directly, <hostRoot>/etc/hosts is checked first so host-pinned
// entries (like api.test.internal) resolve even without NSS, and DNS
// queries fall back to net.DefaultResolver inside PID 1's netns in
// pod mode.
func resolveHostAHosts(ctx context.Context, hostRoot, name string) ([]string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("empty host")
	}
	if ip := net.ParseIP(name); ip != nil {
		return []string{ip.String()}, nil
	}
	if addrs := lookupEtcHosts(filepath.Join(hostRoot, "etc", "hosts"), name); len(addrs) > 0 {
		return addrs, nil
	}
	servers := parseResolvNameservers(filepath.Join(hostRoot, "etc", "resolv.conf"), hostRoot)
	if len(servers) == 0 {
		servers = []string{"127.0.0.1"}
	}
	lookup := func() ([]string, error) {
		var lastErr error
		for _, ns := range servers {
			addr := net.JoinHostPort(ns, "53")
			addrs, err := probeDNSServer(ctx, addr, name)
			if err == nil && len(addrs) > 0 {
				return addrs, nil
			}
			if err != nil {
				lastErr = err
			}
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, errors.New("dns lookup returned no addresses")
	}
	if hostRoot != "/" {
		var addrs []string
		err := netlinkx.InNetNS(1, func() error {
			var lerr error
			addrs, lerr = lookup()
			return lerr
		})
		return addrs, err
	}
	return lookup()
}

func parseResolvNameservers(path, hostRoot string) []string {
	if target, err := os.Readlink(path); err == nil && filepath.IsAbs(target) && hostRoot != "" && hostRoot != "/" {
		path = filepath.Join(hostRoot, target)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var servers []string
	seen := make(map[string]struct{})
	for line := range strings.SplitSeq(string(raw), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		if i := strings.IndexByte(line, ';'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		if ip := net.ParseIP(fields[1]); ip != nil {
			s := ip.String()
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				servers = append(servers, s)
			}
		}
	}
	return servers
}

func lookupEtcHosts(path, target string) []string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var addrs []string
	seen := make(map[string]struct{})
	for line := range strings.SplitSeq(string(raw), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || net.ParseIP(fields[0]) == nil {
			continue
		}
		for _, alias := range fields[1:] {
			if strings.EqualFold(alias, target) {
				if _, ok := seen[fields[0]]; !ok {
					seen[fields[0]] = struct{}{}
					addrs = append(addrs, fields[0])
				}
				break
			}
		}
	}
	return addrs
}
