// audit_guard.go — P1-3 Control-Plane kube-apiserver audit pipeline guard
// and opt-in emergency disk relief.
//
// Zero-fork inspection via Deps.Proc (/proc/<pid>/cmdline):
//   - Exports node_host_agent_apiserver_audit_blocking_mode = 1 when
//     --audit-webhook-mode is blocking or blocking-strict.
//   - Exports node_host_agent_apiserver_audit_rotation_unbounded = 1 when
//     --audit-log-path is configured without positive --audit-log-maxsize
//     or --audit-log-maxbackup.
//   - Stats active audit log file and parent FS free ratio.
//
// Opt-in emergency disk relief (DEFAULT OFF; WD_SIG_AUDIT_LOG_RELIEF=on or
// NODE_HOST_AGENT_AUDIT_LOG_RELIEF=true):
//   - Never modifies kube-apiserver manifests or compliance flags.
//   - Requires parent FS free < 12% AND audit log dir size > 20% of FS.
//   - Enforces strict symlink-resolved path confinement inside <HostRoot>/var/log/
//     or configured AuditLogDir (never touching etcd/kine/arbitrary paths).
//   - Respects 30m rate budget (last-audit-log-truncate) and maintenance hold.
//   - Step (a): delete oldest rotated `audit-*.log*` files keeping 2 newest.
//   - Step (b): if active open audit log is still > 2 GiB and FS free < 10%,
//     truncate active log in-place via os.Truncate(path, 0).
package apiserver

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/controllerhygiene/cdeps"
)

const (
	auditReliefSigName       = "audit-log-relief"
	auditReliefBudget        = "last-audit-log-truncate"
	auditReliefCooldown      = 30 * time.Minute
	auditFSFreeTriggerRatio  = 0.12
	auditDirShareTrigger     = 0.20
	auditFSFreeTruncateRatio = 0.10
	auditActiveTruncateBytes = int64(2) << 30 // 2 GiB
	auditKeepRotatedCount    = 2
	auditMaxDirEntries       = 4096
)

// AuditFlagFindings summarizes audit-related CLI flags parsed from kube-apiserver cmdline.
type AuditFlagFindings struct {
	WebhookBlocking   bool
	AuditLogPath      string
	HasMaxSize        bool
	MaxSizeMB         int
	HasMaxBackup      bool
	MaxBackup         int
	RotationUnbounded bool
}

// ParseAPIServerAuditFlags extracts audit webhook and audit log rotation
// posture from kube-apiserver's /proc/<pid>/cmdline argv slice.
func ParseAPIServerAuditFlags(argv []string) AuditFlagFindings {
	var f AuditFlagFindings
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		name, val, hasEq := strings.Cut(arg, "=")
		nextVal := func() string {
			if hasEq {
				return val
			}
			if i+1 < len(argv) {
				i++
				return argv[i]
			}
			return ""
		}
		switch name {
		case "--audit-webhook-mode":
			mode := strings.ToLower(strings.TrimSpace(nextVal()))
			if mode == "blocking" || mode == "blocking-strict" {
				f.WebhookBlocking = true
			}
		case "--audit-log-path":
			f.AuditLogPath = strings.TrimSpace(nextVal())
		case "--audit-log-maxsize":
			if n, err := strconv.Atoi(strings.TrimSpace(nextVal())); err == nil {
				f.HasMaxSize = true
				f.MaxSizeMB = n
			}
		case "--audit-log-maxbackup":
			if n, err := strconv.Atoi(strings.TrimSpace(nextVal())); err == nil {
				f.HasMaxBackup = true
				f.MaxBackup = n
			}
		}
	}
	if f.AuditLogPath != "" && f.AuditLogPath != "-" {
		f.RotationUnbounded = !f.HasMaxSize || f.MaxSizeMB <= 0 || !f.HasMaxBackup || f.MaxBackup <= 0
	}
	return f
}

// AuditGuardCheck monitors kube-apiserver audit pipeline flags and audit
// disk consumption, with fail-closed opt-in emergency disk relief.
type AuditGuardCheck struct {
	d *cdeps.Deps
}

// NewAuditGuard constructs the P1-3 apiserver audit pipeline guard.
func NewAuditGuard(d *cdeps.Deps) *AuditGuardCheck {
	return &AuditGuardCheck{d: d}
}

// Name returns the check label / WD_SIG key.
func (c *AuditGuardCheck) Name() string { return cdeps.CheckAuditGuard }

// Run executes one audit pipeline inspection & optional disk relief cycle.
func (c *AuditGuardCheck) Run(ctx context.Context) {
	if ctx.Err() != nil {
		c.d.Cycles.WithLabelValues(cdeps.CheckAuditGuard, "aborted").Inc()
		return
	}

	argv, ok := findAPIServerCmdline(c.d)
	if !ok {
		c.setFlagGauges(false, false)
		c.d.Cycles.WithLabelValues(cdeps.CheckAuditGuard, "ok").Inc()
		return
	}

	flags := ParseAPIServerAuditFlags(argv)
	c.setFlagGauges(flags.WebhookBlocking, flags.RotationUnbounded)

	if flags.WebhookBlocking {
		c.d.State.SuspectLog("apiserver-audit-blocking",
			"suspect: kube-apiserver --audit-webhook-mode=blocking|blocking-strict enabled (webhook outage can stall API writes)",
			c.d.Cfg.SuspectLogCadence)
	}
	if flags.RotationUnbounded {
		c.d.State.SuspectLog("apiserver-audit-rotation",
			fmt.Sprintf("suspect: kube-apiserver audit log rotation unbounded path=%s maxsize=%v maxbackup=%v",
				flags.AuditLogPath, flags.MaxSizeMB, flags.MaxBackup),
			c.d.Cfg.SuspectLogCadence)
	}

	if flags.AuditLogPath == "" || flags.AuditLogPath == "-" {
		c.d.Cycles.WithLabelValues(cdeps.CheckAuditGuard, "ok").Inc()
		return
	}

	activeReal, dirReal, confinedErr := c.resolveAndConfine(flags.AuditLogPath)
	if confinedErr != nil {
		if !os.IsNotExist(confinedErr) {
			c.d.State.SuspectLog("apiserver-audit-confine",
				fmt.Sprintf("suspect: audit-log path %q refused/unstatable: %v", flags.AuditLogPath, confinedErr),
				c.d.Cfg.SuspectLogCadence)
		}
		c.d.Cycles.WithLabelValues(cdeps.CheckAuditGuard, "ok").Inc()
		return
	}

	dirBytes, rotated, activeSize, scanErr := scanAuditDir(dirReal, filepath.Base(activeReal))
	if scanErr != nil {
		c.d.State.SuspectLog("apiserver-audit-scan",
			fmt.Sprintf("suspect: audit-log dir %s scan failed: %v", dirReal, scanErr),
			c.d.Cfg.SuspectLogCadence)
		c.d.Cycles.WithLabelValues(cdeps.CheckAuditGuard, "aborted").Inc()
		return
	}

	freeBytes, totalBytes, fsErr := c.d.Cfg.StatFSFn(dirReal)
	if fsErr != nil || totalBytes <= 0 || freeBytes < 0 {
		c.d.State.SuspectLog("apiserver-audit-statfs",
			fmt.Sprintf("suspect: audit-log statfs %s failed: %v", dirReal, fsErr),
			c.d.Cfg.SuspectLogCadence)
		c.d.Cycles.WithLabelValues(cdeps.CheckAuditGuard, "aborted").Inc()
		return
	}

	freeRatio := float64(freeBytes) / float64(totalBytes)
	dirRatio := float64(dirBytes) / float64(totalBytes)
	if freeRatio >= auditFSFreeTriggerRatio || dirRatio <= auditDirShareTrigger {
		c.d.Cycles.WithLabelValues(cdeps.CheckAuditGuard, "ok").Inc()
		return
	}

	c.d.State.SuspectLog("apiserver-audit-disk-pressure",
		fmt.Sprintf("suspect: audit-log disk pressure dir=%s free=%.1f%% dir_share=%.1f%% active_bytes=%d rotated=%d",
			dirReal, freeRatio*100, dirRatio*100, activeSize, len(rotated)),
		c.d.Cfg.SuspectLogCadence)

	if !c.reliefEnabled() {
		c.d.Cycles.WithLabelValues(cdeps.CheckAuditGuard, "ok").Inc()
		return
	}
	if c.d.HoldLocalAction(ctx) {
		c.d.State.SuspectLog("apiserver-audit-hold",
			"suspect: audit-log relief held by maintenance window",
			c.d.Cfg.SuspectLogCadence)
		c.d.Cycles.WithLabelValues(cdeps.CheckAuditGuard, "ok").Inc()
		return
	}
	if !c.d.State.RateOK(auditReliefBudget, auditReliefCooldown) {
		c.d.State.SuspectLog("apiserver-audit-budget",
			"suspect: audit-log relief 30m rate budget exhausted — skipping",
			c.d.Cfg.SuspectLogCadence)
		c.d.Cycles.WithLabelValues(cdeps.CheckAuditGuard, "ok").Inc()
		return
	}

	deleted := 0
	if len(rotated) > auditKeepRotatedCount {
		for _, r := range rotated[auditKeepRotatedCount:] {
			p := filepath.Join(dirReal, r.name)
			if err := os.Remove(p); err != nil {
				c.d.State.AppendLog(fmt.Sprintf("suspect: audit-log remove %s failed: %v", p, err))
				continue
			}
			deleted++
		}
	}

	truncated := false
	freeAfter := freeRatio
	if fb, tb, err := c.d.Cfg.StatFSFn(dirReal); err == nil && tb > 0 && fb >= 0 {
		freeAfter = float64(fb) / float64(tb)
	}
	if fi, err := os.Lstat(activeReal); err == nil && fi.Mode().IsRegular() {
		if fi.Size() > auditActiveTruncateBytes && freeAfter < auditFSFreeTruncateRatio {
			if c.activeLogOpenedWithoutAppend(activeReal) {
				c.d.State.AppendLog(fmt.Sprintf(
					"suspect: audit-log %s open without O_APPEND — skipping in-place truncate to avoid sparse file",
					activeReal))
			} else if err := os.Truncate(activeReal, 0); err != nil {
				c.d.State.AppendLog(fmt.Sprintf("suspect: audit-log truncate %s failed: %v", activeReal, err))
			} else {
				truncated = true
			}
		}
	}

	if deleted > 0 || truncated {
		c.d.State.RateSpend(auditReliefBudget)
		c.d.Actions.WithLabelValues(cdeps.CheckAuditGuard, "relief").Inc()
		c.d.State.AppendLog(fmt.Sprintf(
			"ACTION: audit-log-relief dir=%s deleted_rotated=%d truncated=%v free=%.1f%%",
			dirReal, deleted, truncated, freeAfter*100))
	}
	c.d.Cycles.WithLabelValues(cdeps.CheckAuditGuard, "ok").Inc()
}

func (c *AuditGuardCheck) setFlagGauges(blocking, unbounded bool) {
	if c.d.AuditBlockingMode != nil {
		if blocking {
			c.d.AuditBlockingMode.Set(1)
		} else {
			c.d.AuditBlockingMode.Set(0)
		}
	}
	if c.d.AuditRotationUnbounded != nil {
		if unbounded {
			c.d.AuditRotationUnbounded.Set(1)
		} else {
			c.d.AuditRotationUnbounded.Set(0)
		}
	}
}

func (c *AuditGuardCheck) reliefEnabled() bool {
	return c.d.Cfg.Watchdog.OptInActive(
		auditReliefSigName,
		c.d.Cfg.AuditLogReliefEnabled,
	)
}

func (c *AuditGuardCheck) resolveAndConfine(rawPath string) (activeReal, dirReal string, err error) {
	if !filepath.IsAbs(rawPath) {
		return "", "", fmt.Errorf("audit-log path must be absolute: %q", rawPath)
	}
	hostRoot := c.d.Cfg.HostRoot
	if hostRoot == "" {
		hostRoot = "/"
	}
	candidate, jerr := procfs.JoinConfinedHostPath(hostRoot, rawPath)
	if jerr != nil {
		return "", "", jerr
	}

	dirReal, err = filepath.EvalSymlinks(filepath.Dir(candidate))
	if err != nil {
		return "", "", err
	}
	base := filepath.Base(candidate)
	if base == "" || base == "." || base == ".." {
		return "", "", fmt.Errorf("invalid audit log basename %q", base)
	}
	activeCandidate := filepath.Join(dirReal, base)
	fi, lerr := os.Lstat(activeCandidate)
	if lerr != nil {
		return "", "", lerr
	}
	if !fi.Mode().IsRegular() {
		return "", "", fmt.Errorf("audit log target %s is not a regular file", activeCandidate)
	}
	activeReal = activeCandidate

	if hasForbiddenControlPlaneSegment(activeReal) {
		return "", "", fmt.Errorf("refusing control-plane storage path %s", activeReal)
	}

	var allowed bool
	varLogCandidate := filepath.Join(hostRoot, "var", "log")
	if varLogReal, verr := filepath.EvalSymlinks(varLogCandidate); verr == nil {
		if isStrictlyInsideDir(activeReal, varLogReal) {
			allowed = true
		}
	}
	if !allowed && c.d.Cfg.AuditLogDir != "" {
		if cfgReal, cerr := filepath.EvalSymlinks(c.d.Cfg.AuditLogDir); cerr == nil {
			if isStrictlyInsideDir(activeReal, cfgReal) {
				allowed = true
			}
		}
	}
	if !allowed {
		return "", "", fmt.Errorf("path %s escapes confined /var/log/ or AuditLogDir boundary", activeReal)
	}
	return activeReal, dirReal, nil
}

func isStrictlyInsideDir(target, base string) bool {
	rel, err := filepath.Rel(base, target)
	if err != nil || rel == "." || rel == ".." {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func hasForbiddenControlPlaneSegment(p string) bool {
	lower := strings.ToLower(p)
	for _, seg := range strings.Split(lower, string(filepath.Separator)) {
		if seg == "etcd" || seg == "kine" {
			return true
		}
	}
	for _, ext := range []string{".db", ".wal", ".snap", ".sqlite", ".sqlite-wal"} {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

type rotatedAuditFile struct {
	name    string
	modTime int64
}

func (c *AuditGuardCheck) activeLogOpenedWithoutAppend(activeReal string) bool {
	pid := c.d.FindAPIServerPID()
	if pid == 0 {
		return false
	}
	fdDir := c.d.Proc.File(pid, "fd")
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		// Fail closed on non-ENOENT errors (e.g. EACCES/EMFILE) so we never
		// truncate a non-O_APPEND audit log blindly.
		return !errors.Is(err, os.ErrNotExist)
	}
	// Strip HostRoot prefix when matching against host-namespace /proc/<pid>/fd targets.
	hostTarget := activeReal
	if hr := filepath.Clean(c.d.Cfg.HostRoot); hr != "" && hr != "/" {
		if rest, ok := strings.CutPrefix(activeReal, hr+string(filepath.Separator)); ok {
			hostTarget = string(filepath.Separator) + rest
		}
	}
	const oAppendFlag = 0o2000 // Linux O_APPEND octal bit in /proc/<pid>/fdinfo/<fd> flags
	for _, ent := range entries {
		link, lerr := os.Readlink(filepath.Join(fdDir, ent.Name()))
		if lerr != nil || (link != activeReal && link != hostTarget) {
			continue
		}
		info, rerr := os.ReadFile(c.d.Proc.File(pid, "fdinfo", ent.Name()))
		if rerr != nil {
			return true
		}
		foundFlags := false
		for line := range strings.SplitSeq(string(info), "\n") {
			if rest, ok := strings.CutPrefix(line, "flags:"); ok {
				flags, perr := strconv.ParseUint(strings.TrimSpace(rest), 8, 64)
				if perr != nil {
					return true
				}
				foundFlags = true
				if flags&oAppendFlag == 0 {
					return true
				}
				break
			}
		}
		if !foundFlags {
			return true
		}
	}
	return false
}

func isRotatedAuditName(name, activeBase string) bool {
	if name == activeBase {
		return false
	}
	if matched, _ := filepath.Match("audit-*.log*", name); matched {
		return true
	}
	if strings.HasPrefix(name, activeBase+".") {
		return true
	}
	if ext := filepath.Ext(activeBase); ext != "" {
		stem := strings.TrimSuffix(activeBase, ext)
		if stem != "" && strings.HasPrefix(name, stem+"-") {
			rest := name[len(stem)+1:]
			if strings.HasSuffix(rest, ext) || strings.Contains(rest, ext+".") {
				return true
			}
		}
	}
	return false
}

func scanAuditDir(dir, activeBase string) (dirBytes int64, rotated []rotatedAuditFile, activeSize int64, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, nil, 0, err
	}
	limit := min(len(entries), auditMaxDirEntries)
	for _, ent := range entries[:limit] {
		name := ent.Name()
		fi, lerr := os.Lstat(filepath.Join(dir, name))
		if lerr != nil || !fi.Mode().IsRegular() {
			continue
		}
		sz := fi.Size()
		dirBytes += sz
		if name == activeBase {
			activeSize = sz
			continue
		}
		if isRotatedAuditName(name, activeBase) {
			rotated = append(rotated, rotatedAuditFile{
				name:    name,
				modTime: fi.ModTime().UnixNano(),
			})
		}
	}
	slices.SortFunc(rotated, func(a, b rotatedAuditFile) int {
		if c := cmp.Compare(b.modTime, a.modTime); c != 0 {
			return c
		}
		return cmp.Compare(b.name, a.name)
	})
	return dirBytes, rotated, activeSize, nil
}
