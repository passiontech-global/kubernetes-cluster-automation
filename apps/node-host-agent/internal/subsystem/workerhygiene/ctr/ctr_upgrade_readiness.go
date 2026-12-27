// ctr_upgrade_readiness.go — Wave 3 P2 #8 (global #10) observe-only
// containerd 2.x upgrade readiness & hosts.toml silent mirror fallback audit
// (wdeps.CheckCtrUpgradeReadiness).
//
// Audits containerd config TOML for legacy `version = 2`, deprecated
// `io.containerd.grpc.v1.cri` plugin blocks, and inline `registry.mirrors`,
// runs `ctr deprecations list` on a 30m HeavyCadence, and scans the cycle
// journal snapshot for silent `hosts.toml` registry mirror fallback lines
// (`falling back` / `trying next host`).
//
// Strictly observe-only: exports node_host_agent_containerd_deprecation_count
// and node_host_agent_registry_mirror_fallback_total{mirror} + Warning Event.
package ctr

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	ctrDeprecationsHeavyCadence = 30 * time.Minute
	ctrUpgradeEventCooldown     = 1 * time.Hour
	ctrMaxMirrorLabels          = 32
)

var (
	ctrConfigVersion2Re  = regexp.MustCompile(`(?m)^\s*version\s*=\s*2\b`)
	ctrDeprecatedCRIRe   = regexp.MustCompile(`io\.containerd\.grpc\.v1\.cri`)
	ctrInlineMirrorsRe   = regexp.MustCompile(`(?m)^\s*\[plugins\.[^\]]*registry\.mirrors`)
	ctrMirrorFallbackRe  = regexp.MustCompile(`(?i)(trying next host|mirror.*fall(?:ing)?\s+back|(?:registry|mirror|endpoint|hosts\.toml|host[=\s]+[^\s]+).*fall(?:ing)?\s+back\s+to|fall(?:ing)?\s+back\s+to\s+(?:https?://|registry|mirror|upstream|default\s+host|docker\.io|registry-1\.docker\.io))`)
	ctrMirrorURLRe       = regexp.MustCompile(`https?://[^\s"',\])]+`)
	ctrMirrorHostFieldRe = regexp.MustCompile(`(?i)\bhost=(?:"([^"]+)"|'([^']+)'|([^\s"',\])]+))`)
	ctrImportsBlockRe    = regexp.MustCompile(`(?ms)^\s*imports\s*=\s*\[([^\]]*)\]`)
	ctrQuotedStringRe    = regexp.MustCompile(`"([^"]+)"|'([^']+)'`)
)

// UpgradeReadinessCheck observes containerd 2.x config/deprecation drift and
// hosts.toml silent mirror fallbacks. Strictly observe-only.
type UpgradeReadinessCheck struct {
	d                 *wdeps.Deps
	lastDepListAt     time.Time
	lastDepListCount  int
	seenFallbackLines map[string]struct{}
	knownMirrors      map[string]struct{}
}

// NewUpgradeReadiness builds the Wave 3 containerd 2.x upgrade readiness check.
func NewUpgradeReadiness(d *wdeps.Deps) *UpgradeReadinessCheck {
	return &UpgradeReadinessCheck{d: d}
}

// Name returns the check label / WD_SIG key.
func (c *UpgradeReadinessCheck) Name() string { return wdeps.CheckCtrUpgradeReadiness }

// Run executes one observe-only containerd 2.x upgrade readiness pass.
func (c *UpgradeReadinessCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckCtrUpgradeReadiness) {
		return
	}
	now := c.d.Cfg.Seams.Host.Clock.Now()

	cfgFindings := c.auditContainerdConfig()
	cliDepCount := c.auditDeprecationsCLI(ctx, now)
	totalDeps := len(cfgFindings) + cliDepCount

	if c.d.ContainerdDeprecationCount != nil {
		c.d.ContainerdDeprecationCount.Set(float64(totalDeps))
	}
	if totalDeps > 0 {
		msg := fmt.Sprintf("containerd 2.x readiness: %d deprecation(s) detected (config=%v cli_deprecations=%d)",
			totalDeps, cfgFindings, cliDepCount)
		c.d.State.SuspectLog(wdeps.CheckCtrUpgradeReadiness+"-dep", "suspect: "+msg, ctrUpgradeEventCooldown)
	}

	if e != nil && e.JournalOnce != nil {
		journal := e.JournalOnce()
		if e.JournalOK == nil || e.JournalOK() {
			c.scanMirrorFallbacks(ctx, now, journal)
		}
	}

	c.d.CycleResult(wdeps.CheckCtrUpgradeReadiness, "ok")
}

func (c *UpgradeReadinessCheck) auditContainerdConfig() []string {
	text, ok := readContainerdConfigWithImports(c.d.Cfg.Ctr.ConfigPath, c.d.Cfg.HostRoot)
	if !ok {
		return nil
	}
	return ParseContainerdConfigDeprecations(text)
}

func containerdConfigCandidates(configured, hostRoot string) []string {
	if configured != "" {
		// Explicit ConfigPath set: never silently fall back to host default paths.
		return []string{configured}
	}
	var paths []string
	add := func(p string) {
		p = filepath.Clean(p)
		if p != "" && !slices.Contains(paths, p) {
			paths = append(paths, p)
		}
	}
	if hostRoot != "" && hostRoot != "/" {
		add(filepath.Join(hostRoot, "etc", "k0s", "containerd.toml"))
		add(filepath.Join(hostRoot, "run", "k0s", "containerd.toml"))
	}
	add("/etc/k0s/containerd.toml")
	add("/run/k0s/containerd.toml")
	if hostRoot != "" && hostRoot != "/" {
		add(filepath.Join(hostRoot, "etc", "containerd", "config.toml"))
	}
	add("/etc/containerd/config.toml")
	return paths
}

// stripTOMLComments removes `#` comments outside single/double quoted strings
// on each line so commented-out TOML blocks never false-match deprecation or
// runtime handler regexes.
func stripTOMLComments(tomlText string) string {
	var b strings.Builder
	b.Grow(len(tomlText))
	for line := range strings.SplitSeq(tomlText, "\n") {
		inDouble := false
		inSingle := false
		escaped := false
		cut := len(line)
		for i := 0; i < len(line); i++ {
			ch := line[i]
			if inDouble {
				if escaped {
					escaped = false
					continue
				}
				if ch == '\\' {
					escaped = true
				} else if ch == '"' {
					inDouble = false
				}
				continue
			}
			if inSingle {
				if ch == '\'' {
					inSingle = false
				}
				continue
			}
			switch ch {
			case '"':
				inDouble = true
			case '\'':
				inSingle = true
			case '#':
				cut = i
				i = len(line) // break
			}
		}
		b.WriteString(line[:cut])
		b.WriteByte('\n')
	}
	return b.String()
}

func parseTOMLImports(tomlText string) []string {
	cleaned := stripTOMLComments(tomlText)
	var out []string
	for _, blk := range ctrImportsBlockRe.FindAllStringSubmatch(cleaned, -1) {
		if len(blk) < 2 {
			continue
		}
		for _, q := range ctrQuotedStringRe.FindAllStringSubmatch(blk[1], -1) {
			if len(q) >= 2 && q[1] != "" {
				out = append(out, q[1])
			} else if len(q) >= 3 && q[2] != "" {
				out = append(out, q[2])
			}
		}
	}
	return out
}

// readContainerdConfigWithImports reads the primary containerd config TOML
// plus any drop-ins referenced via `imports = [...]` (and sibling
// `containerd.d/*.toml` / `<HostRoot>/etc/k0s/containerd.d/*.toml` when
// present), resolving host-absolute import patterns under hostRoot.
func readContainerdConfigWithImports(configured, hostRoot string) (string, bool) {
	candidates := containerdConfigCandidates(configured, hostRoot)
	var mainPath string
	var mainBytes []byte
	for _, p := range candidates {
		b, err := os.ReadFile(p) // #nosec G304 -- configured host containerd config path
		if err != nil {
			continue
		}
		mainPath = p
		mainBytes = b
		break
	}
	if mainPath == "" {
		return "", false
	}

	const maxFiles = 64
	const maxDepth = 4
	visited := map[string]bool{filepath.Clean(mainPath): true}
	var buf strings.Builder
	buf.Write(mainBytes)
	buf.WriteByte('\n')

	resolveImportGlob := func(baseDir, pat string) []string {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			return nil
		}
		var globs []string
		if filepath.IsAbs(pat) {
			if hostRoot != "" && hostRoot != "/" &&
				!strings.HasPrefix(pat, filepath.Clean(hostRoot)+string(filepath.Separator)) {
				globs = append(globs, filepath.Join(hostRoot, strings.TrimPrefix(pat, "/")))
			}
			globs = append(globs, pat)
		} else {
			globs = append(globs, filepath.Join(baseDir, pat))
		}
		var matches []string
		for _, g := range globs {
			if m, err := filepath.Glob(g); err == nil && len(m) > 0 {
				matches = append(matches, m...)
				break
			}
		}
		slices.Sort(matches)
		return matches
	}

	var walk func(baseDir, text string, depth int)
	walk = func(baseDir, text string, depth int) {
		if depth > maxDepth || len(visited) >= maxFiles {
			return
		}
		patterns := parseTOMLImports(text)
		// Also check k0s's drop-in directory alongside the config file (and
		// /etc/k0s/containerd.d/*.toml when using default auto-discovery).
		if depth == 0 {
			patterns = append(patterns, filepath.Join(baseDir, "containerd.d", "*.toml"))
			if configured == "" {
				patterns = append(patterns, "/etc/k0s/containerd.d/*.toml")
			}
		}
		for _, pat := range patterns {
			for _, match := range resolveImportGlob(baseDir, pat) {
				if len(visited) >= maxFiles {
					return
				}
				clean := filepath.Clean(match)
				if visited[clean] {
					continue
				}
				visited[clean] = true
				raw, err := os.ReadFile(clean) // #nosec G304 -- containerd config import drop-in
				if err != nil {
					continue
				}
				buf.Write(raw)
				buf.WriteByte('\n')
				walk(filepath.Dir(clean), string(raw), depth+1)
			}
		}
	}
	walk(filepath.Dir(mainPath), string(mainBytes), 0)
	return buf.String(), true
}

// ParseContainerdConfigDeprecations scans a containerd config TOML for
// containerd 2.x breaking deprecations (ignoring `#` TOML comments).
func ParseContainerdConfigDeprecations(tomlText string) []string {
	cleaned := stripTOMLComments(tomlText)
	var findings []string
	if ctrConfigVersion2Re.MatchString(cleaned) {
		findings = append(findings, "version=2")
	}
	if ctrDeprecatedCRIRe.MatchString(cleaned) {
		findings = append(findings, "io.containerd.grpc.v1.cri")
	}
	if ctrInlineMirrorsRe.MatchString(cleaned) {
		findings = append(findings, "inline_registry.mirrors")
	}
	return findings
}

func (c *UpgradeReadinessCheck) auditDeprecationsCLI(ctx context.Context, now time.Time) int {
	if c.d.Cfg.Seams.Ctr.ExecOut == nil {
		return c.lastDepListCount
	}
	if !c.lastDepListAt.IsZero() && now.Sub(c.lastDepListAt) >= 0 &&
		now.Sub(c.lastDepListAt) < ctrDeprecationsHeavyCadence {
		return c.lastDepListCount
	}
	c.lastDepListAt = now
	out, err := c.d.Cfg.Seams.Ctr.ExecOut(ctx, c.d.Cfg.Seams.Ctr.CtrCLIArgvGlobal("deprecations", "list")...)
	if err != nil {
		return c.lastDepListCount
	}
	c.lastDepListCount = ParseCtrDeprecationsList(out)
	return c.lastDepListCount
}

// ParseCtrDeprecationsList counts non-header warning rows from `ctr deprecations list`.
func ParseCtrDeprecationsList(out string) int {
	count := 0
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		upper0 := strings.ToUpper(fields[0])
		if upper0 == "ID" || upper0 == "WARNING" {
			continue
		}
		count++
	}
	return count
}

func (c *UpgradeReadinessCheck) scanMirrorFallbacks(ctx context.Context, now time.Time, journal string) {
	if journal == "" {
		return
	}
	if c.seenFallbackLines == nil {
		c.seenFallbackLines = make(map[string]struct{})
	}
	if c.knownMirrors == nil {
		c.knownMirrors = make(map[string]struct{})
	}

	newByMirror := map[string]int{}
	currentSeen := make(map[string]struct{})
	for line := range strings.SplitSeq(journal, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || !ctrMirrorFallbackRe.MatchString(trimmed) {
			continue
		}
		currentSeen[trimmed] = struct{}{}
		if _, already := c.seenFallbackLines[trimmed]; already {
			continue
		}
		mirror := c.boundMirrorLabel(extractMirrorLabel(trimmed))
		newByMirror[mirror]++
	}
	c.seenFallbackLines = currentSeen

	if len(newByMirror) == 0 {
		return
	}
	totalNew := 0
	var sampleMirror string
	for mirror, n := range newByMirror {
		totalNew += n
		if sampleMirror == "" || mirror < sampleMirror {
			sampleMirror = mirror
		}
		if c.d.RegistryMirrorFallbackTotal != nil {
			c.d.RegistryMirrorFallbackTotal.WithLabelValues(mirror).Add(float64(n))
		}
	}
	msg := fmt.Sprintf("containerd hosts.toml silent registry mirror fallback observed (%d event(s), sample mirror=%s)",
		totalNew, sampleMirror)
	c.d.State.SuspectLog(wdeps.CheckCtrUpgradeReadiness+"-mirror", "suspect: "+msg, ctrUpgradeEventCooldown)
	c.d.Actions.WithLabelValues(wdeps.CheckCtrUpgradeReadiness, "detect").Inc()

	if c.d.Cfg.Client != nil && c.d.Cfg.NodeName != "" &&
		c.d.State.RateTrySpend("last-ctr-mirror-fallback-event", ctrUpgradeEventCooldown) {
		_ = c.d.EmitCheckEvent(ctx, wdeps.CheckEvent{
			Name:      fmt.Sprintf("%s.ctr-mirror-fallback.%x", c.d.Cfg.NodeName, now.UnixNano()),
			Namespace: c.d.Cfg.Host.EventNamespace,
			Reason:    "ContainerdMirrorSilentFallback",
			Note:      msg,
			When:      now,
			Regarding: corev1.ObjectReference{
				APIVersion: "v1",
				Kind:       "Node",
				Name:       c.d.Cfg.NodeName,
			},
			Owner: "node " + c.d.Cfg.NodeName,
		})
	}
}

func extractMirrorLabel(line string) string {
	if raw := ctrMirrorURLRe.FindString(line); raw != "" {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			return strings.ToLower(u.Host)
		}
	}
	if m := ctrMirrorHostFieldRe.FindStringSubmatch(line); len(m) > 1 {
		for _, g := range m[1:] {
			h := strings.TrimSpace(g)
			if h == "" {
				continue
			}
			if u, err := url.Parse("http://" + h); err == nil && u.Host != "" {
				return strings.ToLower(u.Host)
			}
			return strings.ToLower(h)
		}
	}
	return "unknown"
}

func (c *UpgradeReadinessCheck) boundMirrorLabel(mirror string) string {
	if _, ok := c.knownMirrors[mirror]; ok {
		return mirror
	}
	if len(c.knownMirrors) >= ctrMaxMirrorLabels {
		return "other"
	}
	c.knownMirrors[mirror] = struct{}{}
	return mirror
}
