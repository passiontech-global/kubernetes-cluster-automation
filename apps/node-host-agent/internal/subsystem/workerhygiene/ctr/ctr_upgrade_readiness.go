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
	"regexp"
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
	ctrConfigVersion2Re = regexp.MustCompile(`(?m)^\s*version\s*=\s*2\b`)
	ctrDeprecatedCRIRe  = regexp.MustCompile(`io\.containerd\.grpc\.v1\.cri`)
	ctrInlineMirrorsRe  = regexp.MustCompile(`(?m)^\s*\[plugins\.[^\]]*registry\.mirrors`)
	ctrMirrorFallbackRe = regexp.MustCompile(`(?i)(mirror.*falling back|trying next host|fall(?:ing)?\s+back\s+to)`)
	ctrMirrorURLRe      = regexp.MustCompile(`https?://[^\s"',\])]+`)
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
	paths := containerdConfigCandidates(c.d.Cfg.Ctr.ConfigPath)
	for _, p := range paths {
		b, err := os.ReadFile(p) // #nosec G304 -- configured host containerd config path
		if err != nil {
			continue
		}
		return ParseContainerdConfigDeprecations(string(b))
	}
	return nil
}

func containerdConfigCandidates(configured string) []string {
	var paths []string
	if configured != "" {
		paths = append(paths, configured)
	}
	for _, fallback := range []string{
		"/host/etc/k0s/containerd.toml",
		"/host/run/k0s/containerd.toml",
		"/etc/k0s/containerd.toml",
		"/run/k0s/containerd.toml",
	} {
		if fallback != configured {
			paths = append(paths, fallback)
		}
	}
	return paths
}

// ParseContainerdConfigDeprecations scans a containerd config TOML for
// containerd 2.x breaking deprecations.
func ParseContainerdConfigDeprecations(tomlText string) []string {
	var findings []string
	if ctrConfigVersion2Re.MatchString(tomlText) {
		findings = append(findings, "version=2")
	}
	if ctrDeprecatedCRIRe.MatchString(tomlText) {
		findings = append(findings, "io.containerd.grpc.v1.cri")
	}
	if ctrInlineMirrorsRe.MatchString(tomlText) {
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
	out, err := c.d.Cfg.Seams.Ctr.ExecOut(ctx, "k0s", "ctr", "deprecations", "list")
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
