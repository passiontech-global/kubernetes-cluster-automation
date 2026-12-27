// kubelet_shutdown_inhibit.go — Wave 3 P1 #4 observe-only kubelet
// GracefulNodeShutdown / systemd-logind InhibitDelayMaxSec mismatch guard
// (wdeps.CheckKubeletShutdownInhibit).
//
// Compares kubelet's configured shutdownGracePeriod against systemd-logind's
// effective InhibitDelayMaxSec (logind.conf + logind.conf.d/*.conf, default 5s),
// checks active kubelet inhibitor lock presence via `systemd-inhibit --list`
// on a HeavyCadence when HostExecFn is wired, and scans the cycle journal
// snapshot for `Failed to start node shutdown manager` / logind inhibit errors.
// Strictly observe-only: never restarts systemd-logind or mutates host config.
package kubelet

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

const (
	defaultLogindInhibitDelayMax = 5 * time.Second
	shutdownInhibitCheckInterval = 15 * time.Minute
	shutdownInhibitEventCooldown = 1 * time.Hour
	shutdownInhibitCmdTimeout    = 5 * time.Second
)

var (
	shutdownGracePeriodRe = regexp.MustCompile(`(?m)^\s*shutdownGracePeriod\s*:\s*["']?([^"'\s#]+)["']?`)
	shutdownMgrErrRe      = regexp.MustCompile(`(?i)(Failed to start node shutdown manager|unable to update logind InhibitDelayMaxSec)`)
)

// ShutdownInhibitCheck observes GracefulNodeShutdown / systemd-logind
// InhibitDelayMaxSec mismatches, missing inhibitor locks, and shutdown-manager
// startup failures. Strictly observe-only.
type ShutdownInhibitCheck struct {
	d                 *wdeps.Deps
	lastInhibitProbe  time.Time
	lastInhibitHasKub bool
	lastInhibitOK     bool
}

// NewShutdownInhibit builds the Wave 3 GracefulNodeShutdown / logind mismatch check.
func NewShutdownInhibit(d *wdeps.Deps) *ShutdownInhibitCheck {
	return &ShutdownInhibitCheck{d: d}
}

// Name returns the check label / WD_SIG key.
func (c *ShutdownInhibitCheck) Name() string { return wdeps.CheckKubeletShutdownInhibit }

// Run executes one observe-only shutdown inhibitor check cycle.
func (c *ShutdownInhibitCheck) Run(ctx context.Context, e *wdeps.CycleEnv) {
	if c.d.Gated(e, wdeps.CheckKubeletShutdownInhibit) {
		return
	}
	now := c.d.Cfg.Seams.Host.Clock.Now()

	gracePeriod, hasGrace := c.readKubeletShutdownGracePeriod(e)
	inhibitMax := readLogindInhibitDelayMax(c.d.Cfg.Kubelet.LogindConfDir)

	var issues []string
	if hasGrace && gracePeriod > 0 {
		if inhibitMax < gracePeriod {
			issues = append(issues, fmt.Sprintf(
				"systemd-logind InhibitDelayMaxSec=%s < kubelet shutdownGracePeriod=%s",
				inhibitMax, gracePeriod))
		}
		if hasLock, probed := c.probeKubeletInhibitor(ctx, now); probed && !hasLock {
			issues = append(issues, "kubelet missing from `systemd-inhibit --list`")
		}
	}

	if e != nil && e.JournalOnce != nil {
		journal := e.JournalOnce()
		if (e.JournalOK == nil || e.JournalOK()) && shutdownMgrErrRe.MatchString(journal) {
			issues = append(issues, "journald reports kubelet node shutdown manager failure")
		}
	}

	if len(issues) == 0 {
		if c.d.KubeletShutdownInhibitMismatch != nil {
			c.d.KubeletShutdownInhibitMismatch.Set(0)
		}
		c.d.CycleResult(wdeps.CheckKubeletShutdownInhibit, "ok")
		return
	}

	if c.d.KubeletShutdownInhibitMismatch != nil {
		c.d.KubeletShutdownInhibitMismatch.Set(1)
	}
	msg := "kubelet GracefulNodeShutdown / logind mismatch: " + strings.Join(issues, "; ")
	c.d.State.SuspectLog(wdeps.CheckKubeletShutdownInhibit, "suspect: "+msg, shutdownInhibitEventCooldown)
	logger().Warn(msg)
	c.d.Actions.WithLabelValues(wdeps.CheckKubeletShutdownInhibit, "detect").Inc()

	if c.d.Cfg.Client != nil && c.d.Cfg.NodeName != "" &&
		c.d.State.RateTrySpend("last-kubelet-shutdown-inhibit-event", shutdownInhibitEventCooldown) {
		_ = c.d.EmitCheckEvent(ctx, wdeps.CheckEvent{
			Name:      fmt.Sprintf("%s.kubelet-shutdown-inhibit.%x", c.d.Cfg.NodeName, now.UnixNano()),
			Namespace: c.d.Cfg.Host.EventNamespace,
			Reason:    "KubeletShutdownInhibitMismatch",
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
	c.d.CycleResult(wdeps.CheckKubeletShutdownInhibit, "ok")
}

func (c *ShutdownInhibitCheck) probeKubeletInhibitor(ctx context.Context, now time.Time) (hasKubelet, probed bool) {
	if c.d.Cfg.Seams.Host.HostExecFn == nil {
		return false, false
	}
	if !c.lastInhibitProbe.IsZero() && now.Sub(c.lastInhibitProbe) >= 0 &&
		now.Sub(c.lastInhibitProbe) < shutdownInhibitCheckInterval {
		return c.lastInhibitHasKub, c.lastInhibitOK
	}
	c.lastInhibitProbe = now
	out, err := c.d.Cfg.Seams.Host.HostExecFn(ctx, shutdownInhibitCmdTimeout,
		"systemd-inhibit", "--list", "--no-legend")
	if err != nil {
		c.lastInhibitOK = false
		return false, false
	}
	c.lastInhibitOK = true
	c.lastInhibitHasKub = strings.Contains(strings.ToLower(out), "kubelet")
	return c.lastInhibitHasKub, true
}

func (c *ShutdownInhibitCheck) readKubeletShutdownGracePeriod(e *wdeps.CycleEnv) (time.Duration, bool) {
	for _, p := range c.d.KubeletConfigCandidates(e) {
		b, err := os.ReadFile(p) // #nosec G304 -- configured/discovered host kubelet config path
		if err != nil {
			continue
		}
		m := shutdownGracePeriodRe.FindSubmatch(b)
		if len(m) < 2 {
			return 0, false
		}
		d, err := time.ParseDuration(strings.TrimSpace(string(m[1])))
		if err != nil {
			return 0, false
		}
		return d, true
	}
	return 0, false
}

// readLogindInhibitDelayMax evaluates systemd-logind's effective
// InhibitDelayMaxSec across <dir>/logind.conf and sorted
// <dir>/logind.conf.d/*.conf drop-ins (last assignment wins, defaulting to 5s).
func readLogindInhibitDelayMax(systemdDir string) time.Duration {
	eff := defaultLogindInhibitDelayMax
	if systemdDir == "" {
		return eff
	}
	files := []string{filepath.Join(systemdDir, "logind.conf")}
	dropDir := filepath.Join(systemdDir, "logind.conf.d")
	if ents, err := os.ReadDir(dropDir); err == nil {
		var drops []string
		for _, ent := range ents {
			if !ent.IsDir() && strings.HasSuffix(ent.Name(), ".conf") {
				drops = append(drops, filepath.Join(dropDir, ent.Name()))
			}
		}
		slices.Sort(drops)
		files = append(files, drops...)
	}
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- configured systemd logind config path
		if err != nil {
			continue
		}
		if d, ok := parseLogindInhibitDelayMax(string(b)); ok {
			eff = d
		}
	}
	return eff
}

func parseLogindInhibitDelayMax(content string) (time.Duration, bool) {
	var found bool
	var out time.Duration
	inLogin := false
	for raw := range strings.SplitSeq(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inLogin = strings.EqualFold(line, "[Login]")
			continue
		}
		if !inLogin {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "InhibitDelayMaxSec") {
			continue
		}
		if d, pok := parseSystemdTimespan(strings.TrimSpace(v)); pok {
			out = d
			found = true
		}
	}
	return out, found
}

// parseSystemdTimespan parses common systemd.time(7) spans ("30", "30s", "2m",
// "2min", "1min 30s", "1h", "infinity"). Bare integers are seconds.
func parseSystemdTimespan(s string) (time.Duration, bool) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return 0, false
	}
	if s == "infinity" {
		return 24 * time.Hour, true
	}
	if sec, err := strconv.ParseFloat(s, 64); err == nil && sec >= 0 {
		return time.Duration(sec * float64(time.Second)), true
	}
	if d, err := time.ParseDuration(s); err == nil && d >= 0 {
		return d, true
	}
	// Multi-token systemd timespan like "1min 30s" or "2m 10sec".
	var total time.Duration
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return 0, false
	}
	for _, tok := range fields {
		i := 0
		for i < len(tok) && ((tok[i] >= '0' && tok[i] <= '9') || tok[i] == '.') {
			i++
		}
		if i == 0 {
			return 0, false
		}
		val, err := strconv.ParseFloat(tok[:i], 64)
		if err != nil || val < 0 {
			return 0, false
		}
		unit := tok[i:]
		switch unit {
		case "", "s", "sec", "second", "seconds":
			total += time.Duration(val * float64(time.Second))
		case "ms", "msec":
			total += time.Duration(val * float64(time.Millisecond))
		case "m", "min", "minute", "minutes":
			total += time.Duration(val * float64(time.Minute))
		case "h", "hr", "hour", "hours":
			total += time.Duration(val * float64(time.Hour))
		default:
			return 0, false
		}
	}
	return total, true
}
