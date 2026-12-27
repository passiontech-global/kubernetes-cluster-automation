// sweep_limits.go — pure fs-pressure calculation, cap-pair scaling/halving,
// escalation limits, and one-level root ownership/permission enforcement.
// Split out of sweep.go.
package concoursecache

import (
	"io/fs"
	"log/slog"
	"os"
	"syscall"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/concourse"
)

func halfMark(v int64) int64 {
	if v <= 0 {
		return v
	}
	return max(1, v/2)
}

func scaleMark(v int64, target, curTotal uint64) int64 {
	if v <= 0 || curTotal == 0 || target >= curTotal {
		return v
	}
	capped := min(v, int64(curTotal))
	scaled := int64(float64(capped) * (float64(target) / float64(curTotal)))
	return max(1, scaled)
}

func scaleGoModMark(v int64, target, curTotal uint64, floor int64) int64 {
	scaled := scaleMark(v, target, curTotal)
	if v >= ccGoModLowPressure {
		return max(scaled, min(v, floor))
	}
	return scaled
}

func scaleMarksForTarget(cfg Config, curTotal, target uint64) Config {
	origGoModHigh, origGoModLow := cfg.GoModHighMark, cfg.GoModLowMark
	for _, p := range cfg.capPairs() {
		*p.high = scaleMark(*p.high, target, curTotal)
		*p.low = scaleMark(*p.low, target, curTotal)
	}
	cfg.GoModHighMark = scaleGoModMark(origGoModHigh, target, curTotal, ccGoModGlobalHighFloor)
	cfg.GoModLowMark = scaleGoModMark(origGoModLow, target, curTotal, ccGoModGlobalLowFloor)
	return cfg
}

func prPartitionLimits(cfg Config) Config {
	for _, p := range cfg.capPairs() {
		*p.high = halfMark(*p.high)
		*p.low = halfMark(*p.low)
	}
	return cfg
}

// fsPressure returns the used percent of the filesystem holding
// path — the max of the block and inode ratios. Inode exhaustion
// (hundreds of thousands of tiny cache files) trips ENOSPC long
// before the byte count looks full, so either signal must escalate
// the prune. ok=false when statfs fails — the caller keeps the
// normal limits.
func (p *Pruner) fsPressure(path string) (pct float64, ok bool) {
	return fsPressureWith(p.currentConfig(), path)
}

func fsPressureWith(cfg Config, path string) (pct float64, ok bool) {
	var st syscall.Statfs_t
	if err := cfg.statfsFn(path, &st); err != nil {
		return 0, false
	}
	var diskPct, inodePct float64
	// Free > total wraps uint64 to ~2^64 → a bogus ratio that would
	// escalate to crit on a healthy fs (btrfs/XFS can report this).
	// Saturate instead of subtracting blind. The free-side field is
	// Bavail, not Bfree — blocks reserved for root don't count as
	// usable by the unprivileged task-container writers this prune
	// protects, so unprivileged-free is the safer signal (the same
	// choice workerhygiene's ctr-ingest-GC disk trigger makes).
	if st.Blocks > 0 && st.Bavail <= st.Blocks {
		diskPct = float64(st.Blocks-st.Bavail) / float64(st.Blocks) * 100
	}
	if st.Files > 0 && st.Ffree <= st.Files {
		inodePct = float64(st.Files-st.Ffree) / float64(st.Files) * 100
	}
	return max(diskPct, inodePct), true
}

func applyPressureLimits(eff Config, crit bool) Config {
	sdkBase := eff.AndroidSDKMaxAge
	if sdkBase <= 0 {
		sdkBase = eff.AndroidMaxAge
	}
	ages := []*time.Duration{
		&eff.GoBuildMaxAge, &eff.ArtifactMaxAge, &eff.StaleMaxAge,
		&eff.GraphMaxAge, &eff.ToolMaxAge, &eff.GoPathMaxAge,
		&eff.BunMaxAge,
		&eff.AndroidMaxAge, &eff.GradleMaxAge, &eff.BundleMaxAge,
		&eff.NodeDepsDirMaxAge,
	}
	for _, d := range ages {
		if crit {
			// Emergency: nearly every file in a prunable bucket is
			// stale. A small floor (not 0) keeps artifacts younger
			// than ccCritFloorAge — a lock file or staging dir being
			// written THIS minute by an in-flight install —
			// undeletable even under crit pressure.
			*d = ccCritFloorAge
		} else {
			*d /= 2 // high: prune twice as eagerly as scheduled
		}
	}
	// Preserve a >=30m floor on NodeDepsLockAge even at DiskCrit so slow
	// live CI builds do not have active staging dirs or lock files deleted
	// mid-flight (never raising a shorter explicitly configured override).
	if crit {
		if eff.NodeDepsLockAge <= 0 || eff.NodeDepsLockAge > ccNodeDepsLockCritFloor {
			eff.NodeDepsLockAge = ccNodeDepsLockCritFloor
		}
	} else {
		eff.NodeDepsLockAge = max(eff.NodeDepsLockAge/2, min(eff.NodeDepsLockAge, ccNodeDepsLockCritFloor))
	}
	// Preserve a >=15m floor on BunGraceAge even at DiskCrit so active bun
	// installs are not pruned mid-flight (never raising a shorter override).
	if crit {
		if eff.BunGraceAge <= 0 || eff.BunGraceAge > ccBunGraceCritFloor {
			eff.BunGraceAge = ccBunGraceCritFloor
		}
	} else {
		eff.BunGraceAge = max(eff.BunGraceAge/2, min(eff.BunGraceAge, ccBunGraceCritFloor))
	}
	if crit {
		casCrit := eff.CasPkgsCritMaxAge
		if casCrit <= 0 {
			casCrit = ccCasPkgsCritMaxAge
		}
		miseCrit := eff.MiseCritMaxAge
		if miseCrit <= 0 {
			miseCrit = ccMiseCritMaxAge
		}
		androidSDKCrit := eff.AndroidSDKCritMaxAge
		if androidSDKCrit <= 0 {
			androidSDKCrit = ccAndroidSDKCritMaxAge
		}
		eff.CasPkgsMaxAge = min(eff.CasPkgsMaxAge, casCrit)
		eff.MiseMaxAge = min(eff.MiseMaxAge, miseCrit)
		if sdkBase > 0 {
			eff.AndroidSDKMaxAge = min(sdkBase, androidSDKCrit)
		} else {
			eff.AndroidSDKMaxAge = androidSDKCrit
		}
	} else {
		eff.CasPkgsMaxAge /= 2
		eff.AndroidSDKMaxAge = sdkBase
	}
	// Size caps engage at their LOW marks — under pressure the trim
	// trigger and the trim target collapse to the low watermark.
	for _, p := range eff.capPairs() {
		if p.collapseOnPressure {
			*p.high = *p.low
		}
	}
	misePHigh := eff.MisePressureHighMark
	if misePHigh <= 0 {
		misePHigh = ccMiseHighPressure
	}
	misePLow := eff.MisePressureLowMark
	if misePLow <= 0 {
		misePLow = ccMiseLowPressure
	}
	goModPHigh := eff.GoModPressureHighMark
	if goModPHigh <= 0 {
		goModPHigh = ccGoModHighPressure
	}
	goModPLow := eff.GoModPressureLowMark
	if goModPLow <= 0 {
		goModPLow = ccGoModLowPressure
	}
	eff.MiseHighMark = min(eff.MiseHighMark, misePHigh)
	eff.MiseLowMark = min(eff.MiseLowMark, min(eff.MiseHighMark, misePLow))
	eff.GoModHighMark = min(eff.GoModHighMark, goModPHigh)
	eff.GoModLowMark = min(eff.GoModLowMark, min(eff.GoModHighMark, goModPLow))
	return eff
}

// escalatedLimits returns the effective prune config for one
// shared-cache: the configured knobs unchanged under normal fs
// pressure, tightened once DiskHighPct/DiskCritPct are crossed (see
// their doc). Pressure is measured on sc itself — every pvc-* dir
// could in principle sit on a different filesystem.
func (p *Pruner) escalatedLimits(sc string, log *slog.Logger) Config {
	eff, _, _ := p.escalatedLimitsWithStatus(sc, log)
	return eff
}

func (p *Pruner) escalatedLimitsWithStatus(sc string, log *slog.Logger) (Config, float64, bool) {
	return escalatedLimitsWithStatusCfg(p.currentConfig(), sc, log)
}

func escalatedLimitsWithStatusCfg(cfg Config, sc string, log *slog.Logger) (Config, float64, bool) {
	eff := cfg
	pct, ok := fsPressureWith(cfg, sc)
	if !ok || pct < eff.DiskHighPct {
		return eff, pct, false
	}
	crit := pct >= eff.DiskCritPct
	eff = applyPressureLimits(eff, crit)
	level := "high"
	if crit {
		level = "crit"
	}
	log.Warn("fs pressure — escalating shared-cache prune",
		"usedPct", pct, "pressureLevel", level)
	return eff, pct, true
}

// enforcePerms is `chown 4294967294:4294967294 "$SC" "$SC"/* &&
// chmod 0777` — roots only, never recursive (see header comment).
// Failures are best-effort like the script's `&&`, but Debug-logged:
// a silently unenforced ownership invariant is how cache writes
// start landing as root.
func (p *Pruner) enforcePerms(sc string, log *slog.Logger) {
	scRoot, err := openDirRootNoSymlink(sc)
	if err != nil {
		log.Debug("cannot open shared-cache root — perms not enforced",
			"cacheRoot", sc, "error", err)
		return
	}
	defer func() { _ = scRoot.Close() }()
	p.enforcePermsRoot(scRoot, log.With("cacheRoot", sc))
}

func (p *Pruner) enforcePermsRoot(scRoot *os.Root, log *slog.Logger) {
	enforcePermsRootWith(p.currentConfig(), scRoot, log)
}

func enforcePermsRootWith(cfg Config, scRoot *os.Root, log *slog.Logger) {
	targets := []string{"."}
	if entries, err := fs.ReadDir(scRoot.FS(), "."); err == nil {
		for _, e := range entries {
			name := e.Name()
			// Lstat each candidate relative to scRoot — only real
			// directories get the top-level perm invariant.
			fi, err := scRoot.Lstat(name)
			if err != nil {
				continue // raced away between ReadDir and Lstat
			}
			if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
				continue
			}
			targets = append(targets, name)
		}
	} else {
		log.Debug("cannot list shared-cache — perms enforced on root only",
			"error", err)
	}
	for _, t := range targets {
		mode := cfg.Mode
		switch t {
		case ".", "pr":
			mode = concourse.SharedRootPerm
		case "nx":
			mode = concourse.NxCachePerm
		}
		// fd-based: open O_NOFOLLOW relative to scRoot + Fchown/Fchmod
		// on the held fd — blocks both escaping and intra-root symlinks.
		if err := enforceDirPermsRootFD(scRoot, t, cfg.OwnerUID, cfg.OwnerGID, mode); err != nil {
			log.Debug("perm invariant not enforced",
				"path", t, "error", err)
		}
	}
}
