// Package nebulapki implements Nebula PKI cert signing and on-node
// host.pub fetch over SSH — the domain engine behind ops/nebulasign.
package nebulapki

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/topology"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/jinja"
)

// SignJob is one cert request, mirroring sign.yaml's nebula_sign_jobs
// entries: Hostname is the registry key, Name the cert name.
type SignJob struct {
	Hostname string
	Name     string
	IPCIDR   string // marker/24 — the nebula cert IP
	Subnets  string // unsafe-route subnets: ip/32 + relay ips/32 (csv, sorted)
	Groups   []string
	Pub      string // bare base64 X25519 pubkey ("" until resolved)

	// SSH lookup fields — only used when Pub is empty.
	IP        string
	SSHUser   string
	ProxyJump string
}

// SignConfig carries the nebula-sign inputs.
type SignConfig struct {
	VarsDir  string
	CaDir    string
	Node     string // registry key filter; "" = every registry node
	Duration string
	SSHKey   string
	// InsecureIgnoreHostKey is the explicit opt-out for the
	// fail-closed known_hosts contract (ssh.go).
	InsecureIgnoreHostKey bool
}

// Sign loads topology from cfg.VarsDir, resolves missing pubkeys via
// SSH host.pub fetch, verifies all jobs have pubkeys, and signs+verifies
// each host certificate into <VarsDir>/nebula-<name>.crt.
func Sign(ctx context.Context, cfg SignConfig) error {
	certBin, err := exec.LookPath("nebula-cert")
	if err != nil {
		return fmt.Errorf("nebula-cert not found in PATH: %w", err)
	}
	for _, f := range []string{"ca.crt", "ca.key"} {
		if _, err := os.Stat(filepath.Join(cfg.CaDir, f)); err != nil {
			return fmt.Errorf("missing %s in %s — the CA key is read "+
				"from backup/ (gitignored), it never enters git: %w",
				f, cfg.CaDir, err)
		}
	}
	t, err := topology.Load(topology.Config{VarsDir: cfg.VarsDir})
	if err != nil {
		return fmt.Errorf("load vars: %w", err)
	}
	if len(t.Errors) > 0 {
		return fmt.Errorf("load vars: %s", strings.Join(t.Errors, "; "))
	}
	jobs, err := BuildSignJobs(t, cfg.Node)
	if err != nil {
		return err
	}
	// Resolve missing pubkeys (registry nebula_key → SSH host.pub
	// fetch), then fail EARLY listing every node still missing one —
	// sign.yaml's assert ran before any nebula-cert exec.
	nebulaNet := t.Vars.Str("interdc_nebula_net")
	if nebulaNet == "" {
		nebulaNet = "interdc"
	}
	// nebulaNet interpolates into a remote root shell command — it
	// is vars-derived, so gate it to a safe alphabet.
	if !nebulaNetRe.MatchString(nebulaNet) {
		return fmt.Errorf("invalid interdc_nebula_net %q — only "+
			"[A-Za-z0-9_-] is allowed", nebulaNet)
	}
	for i := range jobs {
		if jobs[i].Pub != "" {
			continue
		}
		pub, err := FetchHostPub(ctx, jobs[i], nebulaNet, cfg.SSHKey,
			cfg.InsecureIgnoreHostKey)
		if err != nil {
			fmt.Fprintf(os.Stderr,
				"nebula-sign: host.pub fetch failed for %s (%s): %v\n",
				jobs[i].Hostname, jobs[i].IP, err)
			continue
		}
		jobs[i].Pub = StripPubArmor(pub)
	}
	var missing []string
	for _, j := range jobs {
		if j.Pub == "" {
			missing = append(missing, fmt.Sprintf("%s (%s)", j.Hostname, j.Name))
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing nebula pubkey for %s — the node must "+
			"have keygen'd on-node (or be reachable over SSH); commit its "+
			"pubkey to the registry `nebula_key:` and retry",
			strings.Join(missing, ", "))
	}
	return SignAll(ctx, certBin, cfg, jobs)
}

// BuildSignJobs computes the cert request per registry node — the
// set_fact block of sign.yaml: marker = marker_base.marker_octet|ip
// last octet, subnets = ip/32 + each relay ip/32 (unique+sorted).
// Jobs are returned in registry order; only filters by registry key.
func BuildSignJobs(t *topology.Topology, only string) ([]SignJob, error) {
	base := t.Vars.Str("interdc_marker_base")
	if base == "" || base == "None" {
		base = "172.29.0"
	}
	overlayDefault := t.Vars.Str("interdc_overlay_default")
	if overlayDefault == "" || overlayDefault == "None" {
		overlayDefault = "nebula"
	}
	defUser := t.Vars.Str("interdc_ssh_default_user")
	if defUser == "" {
		defUser = "root"
	}
	// bySite is an arbitrary resolved value, not a key read — box it
	// into a one-key OMap so StrMap's flatten/empty-non-nil semantics
	// apply unchanged.
	bySiteBox := jinja.NewOMap()
	bySiteBox.Set("by_site", t.Vars.Get("interdc_ssh_user_by_site"))
	bySite := bySiteBox.StrMap("by_site")

	var jobs []SignJob
	var badNodes []string
	for _, k := range t.Nodes.Keys() {
		if only != "" && k != only {
			continue
		}
		nv, _ := t.Nodes.Get(k)
		om, _ := nv.(*jinja.OMap)
		if om == nil {
			continue
		}
		overlay := om.Str("overlay")
		if overlay == "" || overlay == "None" {
			overlay = overlayDefault
		}
		if overlay != "nebula" {
			continue
		}
		ip := om.Str("ip")
		octet := om.Str("marker_octet")
		if octet == "" && ip != "" {
			ipHost, _, _ := strings.Cut(ip, "/")
			octet = topology.LastOctet(ipHost)
		}
		var missingFields []string
		if ip == "" {
			missingFields = append(missingFields, "ip")
		}
		if octet == "" {
			missingFields = append(missingFields, "marker_octet")
		}
		if len(missingFields) > 0 {
			badNodes = append(badNodes, fmt.Sprintf("%s (missing %s)",
				k, strings.Join(missingFields, ", ")))
			continue
		}
		mainPfx, err := toCIDR(ip)
		if err != nil {
			return nil, fmt.Errorf("node %s: invalid ip %q: %w", k, ip, err)
		}
		subs := []string{mainPfx.String()}
		if rawPodCIDR := strings.TrimSpace(om.Str("pod_cidr")); rawPodCIDR != "" {
			podPfx, err := parsePodCIDR(rawPodCIDR)
			if err != nil {
				return nil, fmt.Errorf("node %s: invalid pod_cidr %q: %w", k, rawPodCIDR, err)
			}
			subs = append(subs, podPfx.String())
		}
		hasRelay := false
		for _, r := range om.Slice("relay") {
			var rip string
			if rm, ok := r.(*jinja.OMap); ok {
				rip = rm.Str("ip")
			} else {
				rip = jstr(r)
			}
			if strings.TrimSpace(rip) != "" {
				pfx, err := toCIDR(rip)
				if err != nil {
					return nil, fmt.Errorf("node %s: invalid relay %q: %w", k, rip, err)
				}
				subs = append(subs, pfx.String())
				hasRelay = true
			}
		}
		user := om.Str("ssh_user")
		if user == "" {
			if u := bySite[om.Str("site")]; u != "" {
				user = u
			} else {
				user = defUser
			}
		}
		name := om.Str("name")
		if name == "" {
			name = k
		}
		// The name lands in <varsDir>/nebula-<name>.crt — a registry
		// entry carrying '/', '\' or '..' would path-traverse out.
		if strings.ContainsAny(name, `/\`) ||
			strings.Contains(name, "..") {
			return nil, fmt.Errorf("node %s: cert name %q must not "+
				"contain path separators or \"..\"", k, name)
		}
		rawGroups, hasGroupsKey := om.Get("groups")
		var groupList []any
		hasExplicitGroups := false
		if hasGroupsKey && rawGroups != nil {
			if _, isUndef := rawGroups.(jinja.Undefined); !isUndef {
				groupList = om.Slice("groups")
				hasExplicitGroups = true
			}
		}
		groups := deriveGroups(hasExplicitGroups, groupList, om.Bool("hub"), om.Str("site"), hasRelay)
		jobs = append(jobs, SignJob{
			Hostname:  k,
			Name:      name,
			IPCIDR:    base + "." + octet + "/24",
			Subnets:   strings.Join(topology.UniqSorted(subs), ","),
			Groups:    groups,
			Pub:       StripPubArmor(om.Str("nebula_key")),
			IP:        ip,
			SSHUser:   user,
			ProxyJump: om.Str("ssh_proxyjump"),
		})
	}
	if len(badNodes) > 0 {
		return nil, fmt.Errorf("interdc_nodes.yaml nodes missing "+
			"required fields: %s", strings.Join(badNodes, ", "))
	}
	if only != "" && len(jobs) == 0 {
		return nil, fmt.Errorf("node %q not in interdc_nodes.yaml registry", only)
	}
	return jobs, nil
}

// SignAll runs `nebula-cert sign` + `verify` per job via the shared
// signAndVerifyCert helper (matching rotate.go's -networks / -unsafe-networks /
// -groups contract) in a per-node tmp dir and writes
// <varsDir>/nebula-<name>.crt (0644).
func SignAll(ctx context.Context, certBin string, cfg SignConfig, jobs []SignJob) error {
	caCrt := filepath.Join(cfg.CaDir, "ca.crt")
	caKey := filepath.Join(cfg.CaDir, "ca.key")
	for _, j := range jobs {
		if err := ctx.Err(); err != nil {
			return err
		}
		tmp, err := os.MkdirTemp("", "nebula-sign-")
		if err != nil {
			return err
		}
		var unsafe []string
		for _, s := range strings.Split(j.Subnets, ",") {
			if s = strings.TrimSpace(s); s != "" {
				unsafe = append(unsafe, s)
			}
		}
		spec := DesiredNodeSpec{
			Hostname:       j.Hostname,
			Name:           j.Name,
			PubkeyB64:      j.Pub,
			Network:        j.IPCIDR,
			UnsafeNetworks: unsafe,
			Groups:         j.Groups,
		}
		crtPath, err := signAndVerifyCert(ctx, spec, caCrt, caKey, tmp, cfg.Duration, certBin)
		if err != nil {
			_ = os.RemoveAll(tmp)
			return fmt.Errorf("%s: %w", j.Hostname, err)
		}
		crt, err := os.ReadFile(crtPath)
		_ = os.RemoveAll(tmp)
		if err != nil {
			return fmt.Errorf("%s: %w", j.Hostname, err)
		}
		dst := filepath.Join(cfg.VarsDir, "nebula-"+j.Name+".crt")
		// fsx.WriteFile: same-dir O_EXCL staging via os.CreateTemp so
		// concurrent writers or pre-planted symlinks cannot collide.
		if err := fsx.WriteFile(dst, crt, fsx.Opts{
			Mode: 0o644,
			Stage: func(dir string) (*os.File, error) {
				return os.CreateTemp(dir, ".nebula-*.tmp")
			},
		}); err != nil {
			return fmt.Errorf("%s: %w", j.Hostname, err)
		}
		fmt.Fprintf(os.Stderr, "nebula-sign: signed %s (%s) -> %s\n",
			j.Hostname, j.Name, dst)
	}
	return nil
}

// StripPubArmor normalizes a pubkey to bare base64: PEM armor lines
// and all whitespace are dropped (sign.yaml's reject(BEGIN|END)+join).
func StripPubArmor(s string) string {
	var b strings.Builder
	for line := range strings.SplitSeq(s, "\n") {
		line = strings.TrimSpace(line)
		// Armor lines start with "-----" (-----BEGIN/END ...-----).
		// Base64 content can legitimately contain "BEGIN"/"END" as
		// substrings, so match the armor prefix — never Contains.
		if line == "" || strings.HasPrefix(line, "-----") {
			continue
		}
		b.WriteString(line)
	}
	return b.String()
}

// jstr coerces a resolved template var to its string form.
func jstr(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		if t {
			return "true"
		}
		return ""
	case nil, map[string]any, []any, *jinja.OMap, *jinja.List:
		return ""
	}
	return fmt.Sprint(v)
}
