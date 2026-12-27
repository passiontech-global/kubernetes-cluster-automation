// kernel_modules.go — Wave-14A kernel modules drift & reboot-required guard.
//
// Two sysfs/host-root checks:
//  1. <HostRoot>/lib/modules/<uname-r>/modules.dep: when <HostRoot>/lib/modules
//     exists (so non-modular kernels and bare test roots stay dormant) and
//     modules.dep for the running kernel is absent for 2 consecutive ticks,
//     enters LatchKernelModulesMissing (KernelModulesMissing, 2m hang precordon).
//  2. <HostRoot>/var/run/reboot-required (with pod-mode fallback to
//     <HostRoot>/run/reboot-required when /var/run is an absolute symlink):
//     when the marker's age is >= RebootRequiredMaxAge (default 7d), enters
//     LatchNodeRebootRequired (NodeRebootRequired, alert/heartbeat-only).
//
// Both latches exit cleanly on recovery; unreadable paths remain inconclusive.
package kernelfail

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fsx"
)

const (
	// DefaultRebootRequiredMaxAge is the grace window before an unresolved
	// /var/run/reboot-required marker latches NodeRebootRequired.
	DefaultRebootRequiredMaxAge = 7 * 24 * time.Hour

	kernelModulesMissingTicks = 2
	kernelModulesBaselineFile = "kernel-modules-baseline"
)

type kernelModulesState struct {
	missingStreak    int
	baselineCaptured bool
	baseline         map[string]bool
}

func (r *Runner) kernelRelease() (string, error) {
	if r.deps.KernelReleaseFn != nil {
		return r.deps.KernelReleaseFn()
	}
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return "", err
	}
	return unix.ByteSliceToString(uts.Release[:]), nil
}

func (r *Runner) hostRoot() string {
	if r.deps.HostRoot == "" {
		return "/"
	}
	return r.deps.HostRoot
}

func (r *Runner) updateKernelModules() {
	hostRoot := r.hostRoot()
	r.checkKernelModulesDep(hostRoot)
	r.checkRebootRequired(hostRoot)
	r.checkLoadedKernelModules()
}

func (r *Runner) checkKernelModulesDep(hostRoot string) {
	modulesRoot := filepath.Join(hostRoot, "lib", "modules")
	rootFI, err := os.Stat(modulesRoot)
	if err != nil {
		if os.IsNotExist(err) {
			// Monolithic kernel or test fixture without /lib/modules.
			r.kmods.missingStreak = 0
			if r.deps.Store != nil {
				r.deps.Store.Exit(latchdefs.LatchKernelModulesMissing, nil)
			}
			return
		}
		r.touchHeldLatch(latchdefs.LatchKernelModulesMissing)
		return
	}
	if !rootFI.IsDir() {
		r.touchHeldLatch(latchdefs.LatchKernelModulesMissing)
		return
	}

	release, err := r.kernelRelease()
	if err != nil || release == "" {
		r.touchHeldLatch(latchdefs.LatchKernelModulesMissing)
		return
	}

	depPath := filepath.Join(modulesRoot, release, "modules.dep")
	depFI, err := os.Stat(depPath)
	switch {
	case err == nil && !depFI.IsDir():
		r.kmods.missingStreak = 0
		if r.deps.Store != nil {
			r.deps.Store.Exit(latchdefs.LatchKernelModulesMissing, nil)
		}
	case os.IsNotExist(err) || (err == nil && depFI.IsDir()):
		r.kmods.missingStreak++
		if r.kmods.missingStreak >= kernelModulesMissingTicks {
			latchName := latchdefs.LatchFilePrefix + latchdefs.LatchKernelModulesMissing
			r.ensureStateLatch(r.statePath(latchName), latchName,
				fmt.Sprintf("missing %s (uname=%s, streak=%d)", depPath, release, r.kmods.missingStreak))
		}
	default:
		r.touchHeldLatch(latchdefs.LatchKernelModulesMissing)
	}
}

func (r *Runner) checkRebootRequired(hostRoot string) {
	maxAge := r.deps.RebootRequiredMaxAge
	if maxAge <= 0 {
		maxAge = DefaultRebootRequiredMaxAge
	}
	markerPath := filepath.Join(hostRoot, "var", "run", "reboot-required")
	fi, err := os.Stat(markerPath)
	if os.IsNotExist(err) && filepath.Clean(hostRoot) != "/" {
		alt := filepath.Join(hostRoot, "run", "reboot-required")
		if altFI, altErr := os.Stat(alt); altErr == nil || !os.IsNotExist(altErr) {
			markerPath, fi, err = alt, altFI, altErr
		}
	}

	switch {
	case os.IsNotExist(err):
		if r.deps.Store != nil {
			r.deps.Store.Exit(latchdefs.LatchNodeRebootRequired, nil)
		}
	case err != nil:
		r.touchHeldLatch(latchdefs.LatchNodeRebootRequired)
	default:
		now := r.deps.Clock.Now()
		age := now.Sub(fi.ModTime())
		if age >= maxAge {
			latchName := latchdefs.LatchFilePrefix + latchdefs.LatchNodeRebootRequired
			r.ensureStateLatch(r.statePath(latchName), latchName,
				fmt.Sprintf("%s age=%s (>=%s)", markerPath, age.Round(time.Minute), maxAge))
		} else if r.deps.Store != nil {
			r.deps.Store.Exit(latchdefs.LatchNodeRebootRequired, nil)
		}
	}
}

func (r *Runner) checkLoadedKernelModules() {
	procRoot := r.deps.ProcRoot
	if procRoot == "" {
		procRoot = "/proc"
	}
	data, err := os.ReadFile(filepath.Join(procRoot, "modules"))
	if err != nil {
		r.touchHeldLatch(latchdefs.LatchUnexpectedKernelModule)
		return
	}
	outOfTree := parseOutOfTreeModules(string(data))

	var allowed map[string]bool
	for _, m := range r.deps.KernelModuleAllowlist {
		if name := strings.ReplaceAll(strings.TrimSpace(m), "-", "_"); name != "" {
			if allowed == nil {
				allowed = make(map[string]bool, len(r.deps.KernelModuleAllowlist))
			}
			allowed[name] = true
		}
	}
	if allowed == nil {
		if !r.kmods.baselineCaptured {
			bootTag := r.kernelBootID()
			if bootTag != "" {
				if persisted, ok := r.loadKernelModulesBaseline(bootTag); ok {
					// Same boot across agent restart: reuse the persisted boot
					// baseline so rogue modules present at restart are NEVER
					// absorbed into the baseline.
					r.kmods.baseline = persisted
					r.kmods.baselineCaptured = true
				}
			}
			if !r.kmods.baselineCaptured {
				r.kmods.baseline = make(map[string]bool, len(outOfTree))
				for name := range outOfTree {
					r.kmods.baseline[name] = true
				}
				r.kmods.baselineCaptured = true
				// When kernel boot_id is unreadable, keep the baseline in
				// memory only so a constant placeholder never matches across reboots.
				if bootTag != "" {
					r.saveKernelModulesBaseline(bootTag, r.kmods.baseline)
				}
				if r.deps.Store != nil {
					r.deps.Store.Exit(latchdefs.LatchUnexpectedKernelModule, nil)
				}
				return
			}
		}
		allowed = r.kmods.baseline
	}

	var unexpected []string
	for name, taint := range outOfTree {
		if !allowed[name] {
			unexpected = append(unexpected, fmt.Sprintf("%s(%s)", name, taint))
		}
	}
	if len(unexpected) == 0 {
		if r.deps.Store != nil {
			r.deps.Store.Exit(latchdefs.LatchUnexpectedKernelModule, nil)
		}
		return
	}
	sort.Strings(unexpected)
	latchName := latchdefs.LatchFilePrefix + latchdefs.LatchUnexpectedKernelModule
	r.ensureStateLatch(r.statePath(latchName), latchName,
		"unexpected out-of-tree modules: "+strings.Join(unexpected, ","))
}

func (r *Runner) loadKernelModulesBaseline(bootTag string) (map[string]bool, bool) {
	if r.deps.StateDir == "" {
		return nil, false
	}
	data, err := os.ReadFile(r.statePath(kernelModulesBaselineFile))
	if err != nil {
		return nil, false
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "boot="+bootTag {
		return nil, false
	}
	base := make(map[string]bool, max(0, len(lines)-1))
	for _, line := range lines[1:] {
		if name := strings.TrimSpace(line); name != "" {
			base[name] = true
		}
	}
	return base, true
}

func (r *Runner) saveKernelModulesBaseline(bootTag string, base map[string]bool) {
	if r.deps.StateDir == "" {
		return
	}
	names := make([]string, 0, len(base))
	for name := range base {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString("boot=")
	b.WriteString(bootTag)
	b.WriteByte('\n')
	for _, name := range names {
		b.WriteString(name)
		b.WriteByte('\n')
	}
	p := r.statePath(kernelModulesBaselineFile)
	if err := fsx.WriteFileAtomicBytes(p, []byte(b.String())); err != nil {
		logger().Debug("hostmetrics: kernel-modules baseline write failed",
			"path", p, "error", err)
	}
}

func parseOutOfTreeModules(content string) map[string]string {
	res := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		last := fields[len(fields)-1]
		if !strings.HasPrefix(last, "(") || !strings.HasSuffix(last, ")") {
			continue
		}
		taints := last[1 : len(last)-1]
		if strings.ContainsAny(taints, "OE") {
			res[fields[0]] = taints
		}
	}
	return res
}
