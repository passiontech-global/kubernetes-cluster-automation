package concoursecache

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"time"

	"go.yaml.in/yaml/v3"
)

const (
	maxPolicyGiB int64 = math.MaxInt64 >> 30
	maxPolicyMiB int64 = math.MaxInt64 >> 20
)

// policyFile defines the unified YAML/JSON policy schema loaded from
// NODE_HOST_AGENT_CONCOURSE_CACHE_CONFIG_PATH. All fields are optional
// pointers so omitted settings fall back cleanly to Config defaults.
type policyFile struct {
	Global       *policyGlobal       `yaml:"global" json:"global"`
	DiskPressure *policyDiskPressure `yaml:"disk_pressure" json:"disk_pressure"`
	Buckets      *policyBuckets      `yaml:"buckets" json:"buckets"`
}

type policyGlobal struct {
	HighGiB *int64 `yaml:"high_gib" json:"high_gib"`
	LowGiB  *int64 `yaml:"low_gib" json:"low_gib"`
}

type policyDiskPressure struct {
	HighPct             *float64 `yaml:"high_pct" json:"high_pct"`
	CritPct             *float64 `yaml:"crit_pct" json:"crit_pct"`
	SlowScanPressurePct *float64 `yaml:"slow_scan_pressure_pct" json:"slow_scan_pressure_pct"`
}

type policyBuckets struct {
	GoBuild          *policyGoBuild  `yaml:"go_build" json:"go_build"`
	CasPkgs          *policyCasPkgs  `yaml:"cas_pkgs" json:"cas_pkgs"`
	Mise             *policyMise     `yaml:"mise" json:"mise"`
	GoMod            *policyGoMod    `yaml:"go_mod" json:"go_mod"`
	Build            *policyCapAge   `yaml:"build" json:"build"`
	Turbo            *policyCap      `yaml:"turbo" json:"turbo"`
	NodeDeps         *policyNodeDeps `yaml:"node_deps" json:"node_deps"`
	GoPath           *policyCapAge   `yaml:"go_path" json:"go_path"`
	Bun              *policyCapAge   `yaml:"bun" json:"bun"`
	CiTool           *policyCiTool   `yaml:"ci_tool" json:"ci_tool"`
	CtrfLedgerMaxMiB *int64          `yaml:"ctrf_ledger_max_mib" json:"ctrf_ledger_max_mib"`
}

type policyGoBuild struct {
	HighGiB  *int64  `yaml:"high_gib" json:"high_gib"`
	LowGiB   *int64  `yaml:"low_gib" json:"low_gib"`
	GraceAge *string `yaml:"grace_age" json:"grace_age"`

	graceAgeParsed time.Duration
}

type policyCasPkgs struct {
	HighGiB    *int64  `yaml:"high_gib" json:"high_gib"`
	LowGiB     *int64  `yaml:"low_gib" json:"low_gib"`
	MaxAge     *string `yaml:"max_age" json:"max_age"`
	CritMaxAge *string `yaml:"crit_max_age" json:"crit_max_age"`

	maxAgeParsed     time.Duration
	critMaxAgeParsed time.Duration
}

type policyMise struct {
	HighGiB         *int64  `yaml:"high_gib" json:"high_gib"`
	LowGiB          *int64  `yaml:"low_gib" json:"low_gib"`
	PressureHighGiB *int64  `yaml:"pressure_high_gib" json:"pressure_high_gib"`
	PressureLowGiB  *int64  `yaml:"pressure_low_gib" json:"pressure_low_gib"`
	MaxAge          *string `yaml:"max_age" json:"max_age"`
	CritMaxAge      *string `yaml:"crit_max_age" json:"crit_max_age"`

	maxAgeParsed     time.Duration
	critMaxAgeParsed time.Duration
}

type policyGoMod struct {
	HighGiB         *int64 `yaml:"high_gib" json:"high_gib"`
	LowGiB          *int64 `yaml:"low_gib" json:"low_gib"`
	PressureHighGiB *int64 `yaml:"pressure_high_gib" json:"pressure_high_gib"`
	PressureLowGiB  *int64 `yaml:"pressure_low_gib" json:"pressure_low_gib"`
}

type policyCap struct {
	HighGiB *int64 `yaml:"high_gib" json:"high_gib"`
	LowGiB  *int64 `yaml:"low_gib" json:"low_gib"`
}

type policyCapAge struct {
	HighGiB *int64  `yaml:"high_gib" json:"high_gib"`
	LowGiB  *int64  `yaml:"low_gib" json:"low_gib"`
	MaxAge  *string `yaml:"max_age" json:"max_age"`

	maxAgeParsed time.Duration
}

type policyNodeDeps struct {
	HighGiB          *int64  `yaml:"high_gib" json:"high_gib"`
	LowGiB           *int64  `yaml:"low_gib" json:"low_gib"`
	ManifestsHighMiB *int64  `yaml:"manifests_high_mib" json:"manifests_high_mib"`
	ManifestsLowMiB  *int64  `yaml:"manifests_low_mib" json:"manifests_low_mib"`
	OverlaysHighMiB  *int64  `yaml:"overlays_high_mib" json:"overlays_high_mib"`
	OverlaysLowMiB   *int64  `yaml:"overlays_low_mib" json:"overlays_low_mib"`
	MaxAge           *string `yaml:"max_age" json:"max_age"`

	maxAgeParsed time.Duration
}

type policyCiTool struct {
	KeepCount *int    `yaml:"keep_count" json:"keep_count"`
	MinAge    *string `yaml:"min_age" json:"min_age"`

	minAgeParsed time.Duration
}

// envPolicyOverrides records explicit NODE_HOST_AGENT_CONCOURSE_* env
// overrides so precedence stays: defaults < YAML policy < explicit env.
type envPolicyOverrides struct {
	hasGlobalHigh bool
	globalHighGiB int
	hasGlobalLow  bool
	globalLowGiB  int
	hasGoBuild    bool
	goBuildCapGiB int
	hasCasPkgs    bool
	casPkgsCapGiB int
}

func parsePolicyYAML(data []byte) (*policyFile, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return &policyFile{}, nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var pf policyFile
	if err := dec.Decode(&pf); err != nil {
		if errors.Is(err, io.EOF) {
			return &policyFile{}, nil
		}
		return nil, fmt.Errorf("decode concourse-cache policy: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("decode concourse-cache policy: multiple YAML documents are not allowed")
	}
	if err := validatePolicyFile(&pf); err != nil {
		return nil, err
	}
	return &pf, nil
}

func requirePositiveInt64(name string, p *int64) error {
	if p != nil && *p <= 0 {
		return fmt.Errorf("concourse-cache policy: %s must be > 0 (got %d)", name, *p)
	}
	return nil
}

func requireBoundedInt64(name string, p *int64, maxVal int64) error {
	if err := requirePositiveInt64(name, p); err != nil {
		return err
	}
	if p != nil && *p > maxVal {
		return fmt.Errorf("concourse-cache policy: %s exceeds max %d (got %d)", name, maxVal, *p)
	}
	return nil
}

func requirePositiveDuration(name string, p *string, out *time.Duration) error {
	if p == nil {
		return nil
	}
	d, err := time.ParseDuration(*p)
	if err != nil {
		return fmt.Errorf("concourse-cache policy: %s invalid duration %q: %w", name, *p, err)
	}
	if d <= 0 {
		return fmt.Errorf("concourse-cache policy: %s must be > 0 (got %s)", name, *p)
	}
	*out = d
	return nil
}

func validatePolicyFile(pf *policyFile) error {
	if pf.Global != nil {
		if err := requireBoundedInt64("global.high_gib", pf.Global.HighGiB, maxPolicyGiB); err != nil {
			return err
		}
		if err := requireBoundedInt64("global.low_gib", pf.Global.LowGiB, maxPolicyGiB); err != nil {
			return err
		}
	}
	if pf.DiskPressure != nil {
		highPct := float64(ccDiskHighPct)
		critPct := float64(ccDiskCritPct)
		slowPct := ccSlowScanPressurePct
		if pf.DiskPressure.HighPct != nil {
			highPct = *pf.DiskPressure.HighPct
		}
		if pf.DiskPressure.CritPct != nil {
			critPct = *pf.DiskPressure.CritPct
		}
		if pf.DiskPressure.SlowScanPressurePct != nil {
			slowPct = *pf.DiskPressure.SlowScanPressurePct
		}
		if highPct <= 0 || highPct >= critPct || critPct > 100 {
			return fmt.Errorf("concourse-cache policy: disk_pressure requires 0 < high_pct (%.1f) < crit_pct (%.1f) <= 100", highPct, critPct)
		}
		if slowPct <= 0 || slowPct > 100 {
			return fmt.Errorf("concourse-cache policy: disk_pressure.slow_scan_pressure_pct must be in (0, 100] (got %.1f)", slowPct)
		}
	}
	if pf.Buckets == nil {
		return nil
	}
	b := pf.Buckets
	if b.GoBuild != nil {
		if err := requireBoundedInt64("buckets.go_build.high_gib", b.GoBuild.HighGiB, maxPolicyGiB); err != nil {
			return err
		}
		if err := requireBoundedInt64("buckets.go_build.low_gib", b.GoBuild.LowGiB, maxPolicyGiB); err != nil {
			return err
		}
		if err := requirePositiveDuration("buckets.go_build.grace_age", b.GoBuild.GraceAge, &b.GoBuild.graceAgeParsed); err != nil {
			return err
		}
	}
	if b.CasPkgs != nil {
		if err := requireBoundedInt64("buckets.cas_pkgs.high_gib", b.CasPkgs.HighGiB, maxPolicyGiB); err != nil {
			return err
		}
		if err := requireBoundedInt64("buckets.cas_pkgs.low_gib", b.CasPkgs.LowGiB, maxPolicyGiB); err != nil {
			return err
		}
		if err := requirePositiveDuration("buckets.cas_pkgs.max_age", b.CasPkgs.MaxAge, &b.CasPkgs.maxAgeParsed); err != nil {
			return err
		}
		if err := requirePositiveDuration("buckets.cas_pkgs.crit_max_age", b.CasPkgs.CritMaxAge, &b.CasPkgs.critMaxAgeParsed); err != nil {
			return err
		}
	}
	if b.Mise != nil {
		if err := requireBoundedInt64("buckets.mise.high_gib", b.Mise.HighGiB, maxPolicyGiB); err != nil {
			return err
		}
		if err := requireBoundedInt64("buckets.mise.low_gib", b.Mise.LowGiB, maxPolicyGiB); err != nil {
			return err
		}
		if err := requireBoundedInt64("buckets.mise.pressure_high_gib", b.Mise.PressureHighGiB, maxPolicyGiB); err != nil {
			return err
		}
		if err := requireBoundedInt64("buckets.mise.pressure_low_gib", b.Mise.PressureLowGiB, maxPolicyGiB); err != nil {
			return err
		}
		if err := requirePositiveDuration("buckets.mise.max_age", b.Mise.MaxAge, &b.Mise.maxAgeParsed); err != nil {
			return err
		}
		if err := requirePositiveDuration("buckets.mise.crit_max_age", b.Mise.CritMaxAge, &b.Mise.critMaxAgeParsed); err != nil {
			return err
		}
	}
	if b.GoMod != nil {
		if err := requireBoundedInt64("buckets.go_mod.high_gib", b.GoMod.HighGiB, maxPolicyGiB); err != nil {
			return err
		}
		if err := requireBoundedInt64("buckets.go_mod.low_gib", b.GoMod.LowGiB, maxPolicyGiB); err != nil {
			return err
		}
		if err := requireBoundedInt64("buckets.go_mod.pressure_high_gib", b.GoMod.PressureHighGiB, maxPolicyGiB); err != nil {
			return err
		}
		if err := requireBoundedInt64("buckets.go_mod.pressure_low_gib", b.GoMod.PressureLowGiB, maxPolicyGiB); err != nil {
			return err
		}
	}
	if b.Build != nil {
		if err := requireBoundedInt64("buckets.build.high_gib", b.Build.HighGiB, maxPolicyGiB); err != nil {
			return err
		}
		if err := requireBoundedInt64("buckets.build.low_gib", b.Build.LowGiB, maxPolicyGiB); err != nil {
			return err
		}
		if err := requirePositiveDuration("buckets.build.max_age", b.Build.MaxAge, &b.Build.maxAgeParsed); err != nil {
			return err
		}
	}
	if b.Turbo != nil {
		if err := requireBoundedInt64("buckets.turbo.high_gib", b.Turbo.HighGiB, maxPolicyGiB); err != nil {
			return err
		}
		if err := requireBoundedInt64("buckets.turbo.low_gib", b.Turbo.LowGiB, maxPolicyGiB); err != nil {
			return err
		}
	}
	if b.NodeDeps != nil {
		if err := requireBoundedInt64("buckets.node_deps.high_gib", b.NodeDeps.HighGiB, maxPolicyGiB); err != nil {
			return err
		}
		if err := requireBoundedInt64("buckets.node_deps.low_gib", b.NodeDeps.LowGiB, maxPolicyGiB); err != nil {
			return err
		}
		if err := requireBoundedInt64("buckets.node_deps.manifests_high_mib", b.NodeDeps.ManifestsHighMiB, maxPolicyMiB); err != nil {
			return err
		}
		if err := requireBoundedInt64("buckets.node_deps.manifests_low_mib", b.NodeDeps.ManifestsLowMiB, maxPolicyMiB); err != nil {
			return err
		}
		if err := requireBoundedInt64("buckets.node_deps.overlays_high_mib", b.NodeDeps.OverlaysHighMiB, maxPolicyMiB); err != nil {
			return err
		}
		if err := requireBoundedInt64("buckets.node_deps.overlays_low_mib", b.NodeDeps.OverlaysLowMiB, maxPolicyMiB); err != nil {
			return err
		}
		if err := requirePositiveDuration("buckets.node_deps.max_age", b.NodeDeps.MaxAge, &b.NodeDeps.maxAgeParsed); err != nil {
			return err
		}
	}
	if b.GoPath != nil {
		if err := requireBoundedInt64("buckets.go_path.high_gib", b.GoPath.HighGiB, maxPolicyGiB); err != nil {
			return err
		}
		if err := requireBoundedInt64("buckets.go_path.low_gib", b.GoPath.LowGiB, maxPolicyGiB); err != nil {
			return err
		}
		if err := requirePositiveDuration("buckets.go_path.max_age", b.GoPath.MaxAge, &b.GoPath.maxAgeParsed); err != nil {
			return err
		}
	}
	if b.Bun != nil {
		if err := requireBoundedInt64("buckets.bun.high_gib", b.Bun.HighGiB, maxPolicyGiB); err != nil {
			return err
		}
		if err := requireBoundedInt64("buckets.bun.low_gib", b.Bun.LowGiB, maxPolicyGiB); err != nil {
			return err
		}
		if err := requirePositiveDuration("buckets.bun.max_age", b.Bun.MaxAge, &b.Bun.maxAgeParsed); err != nil {
			return err
		}
	}
	if b.CiTool != nil {
		if b.CiTool.KeepCount != nil && *b.CiTool.KeepCount <= 0 {
			return fmt.Errorf("concourse-cache policy: buckets.ci_tool.keep_count must be > 0 (got %d)", *b.CiTool.KeepCount)
		}
		if err := requirePositiveDuration("buckets.ci_tool.min_age", b.CiTool.MinAge, &b.CiTool.minAgeParsed); err != nil {
			return err
		}
	}
	if err := requireBoundedInt64("buckets.ctrf_ledger_max_mib", b.CtrfLedgerMaxMiB, maxPolicyMiB); err != nil {
		return err
	}
	return nil
}

func shiftBytesClamped(v int64, shift uint) int64 {
	if v <= 0 {
		return 0
	}
	maxV := int64(math.MaxInt64) >> shift
	if v >= maxV {
		return math.MaxInt64
	}
	return v << shift
}

func applyCapPair(highPtr, lowPtr *int64, shift uint, highField, lowField *int64) {
	if highPtr != nil {
		*highField = shiftBytesClamped(*highPtr, shift)
		if lowPtr == nil && *lowField >= *highField {
			*lowField = halfMark(*highField)
		}
	}
	if lowPtr != nil {
		*lowField = shiftBytesClamped(*lowPtr, shift)
	}
	if *highField > 0 && *lowField >= *highField {
		*lowField = halfMark(*highField)
	}
}

// applyPolicy applies pf (when non-nil) onto a defaults-initialized base
// Config, then layers explicit NODE_HOST_AGENT_CONCOURSE_* env overrides
// on top so precedence is always: defaults < YAML policy < explicit env.
func applyPolicy(base Config, pf *policyFile, env envPolicyOverrides) Config {
	out := base
	out.applyDefaults()
	if pf != nil {
		if pf.Global != nil {
			if pf.Global.HighGiB != nil {
				out.GlobalHighMark = shiftBytesClamped(*pf.Global.HighGiB, 30)
				if pf.Global.LowGiB == nil {
					out.GlobalLowMark = 0
					out.applyDefaults()
				}
			}
			if pf.Global.LowGiB != nil {
				out.GlobalLowMark = shiftBytesClamped(*pf.Global.LowGiB, 30)
			}
			if out.GlobalLowMark >= out.GlobalHighMark {
				if out.GlobalHighMark > 1<<30 {
					out.GlobalLowMark = out.GlobalHighMark - (1 << 30)
				} else {
					out.GlobalLowMark = halfMark(out.GlobalHighMark)
				}
			}
		}
		if pf.DiskPressure != nil {
			if pf.DiskPressure.HighPct != nil {
				out.DiskHighPct = *pf.DiskPressure.HighPct
			}
			if pf.DiskPressure.CritPct != nil {
				out.DiskCritPct = *pf.DiskPressure.CritPct
			}
			if pf.DiskPressure.SlowScanPressurePct != nil {
				out.SlowScanPressurePct = *pf.DiskPressure.SlowScanPressurePct
			}
		}
		if pf.Buckets != nil {
			b := pf.Buckets
			if b.GoBuild != nil {
				applyCapPair(b.GoBuild.HighGiB, b.GoBuild.LowGiB, 30, &out.GoBuildHighMark, &out.GoBuildLowMark)
				if b.GoBuild.GraceAge != nil {
					out.GoBuildGraceAge = b.GoBuild.graceAgeParsed
				}
			}
			if b.CasPkgs != nil {
				applyCapPair(b.CasPkgs.HighGiB, b.CasPkgs.LowGiB, 30, &out.CasPkgsHighMark, &out.CasPkgsLowMark)
				if b.CasPkgs.MaxAge != nil {
					out.CasPkgsMaxAge = b.CasPkgs.maxAgeParsed
				}
				if b.CasPkgs.CritMaxAge != nil {
					out.CasPkgsCritMaxAge = b.CasPkgs.critMaxAgeParsed
				}
			}
			if b.Mise != nil {
				applyCapPair(b.Mise.HighGiB, b.Mise.LowGiB, 30, &out.MiseHighMark, &out.MiseLowMark)
				applyCapPair(b.Mise.PressureHighGiB, b.Mise.PressureLowGiB, 30, &out.MisePressureHighMark, &out.MisePressureLowMark)
				if b.Mise.MaxAge != nil {
					out.MiseMaxAge = b.Mise.maxAgeParsed
				}
				if b.Mise.CritMaxAge != nil {
					out.MiseCritMaxAge = b.Mise.critMaxAgeParsed
				}
			}
			if b.GoMod != nil {
				applyCapPair(b.GoMod.HighGiB, b.GoMod.LowGiB, 30, &out.GoModHighMark, &out.GoModLowMark)
				applyCapPair(b.GoMod.PressureHighGiB, b.GoMod.PressureLowGiB, 30, &out.GoModPressureHighMark, &out.GoModPressureLowMark)
			}
			if b.Build != nil {
				applyCapPair(b.Build.HighGiB, b.Build.LowGiB, 30, &out.BuildHighMark, &out.BuildLowMark)
				if b.Build.MaxAge != nil {
					out.ArtifactMaxAge = b.Build.maxAgeParsed
				}
			}
			if b.Turbo != nil {
				applyCapPair(b.Turbo.HighGiB, b.Turbo.LowGiB, 30, &out.TurboHighMark, &out.TurboLowMark)
			}
			if b.NodeDeps != nil {
				applyCapPair(b.NodeDeps.HighGiB, b.NodeDeps.LowGiB, 30, &out.NodeDepsHighMark, &out.NodeDepsLowMark)
				applyCapPair(b.NodeDeps.ManifestsHighMiB, b.NodeDeps.ManifestsLowMiB, 20, &out.NodeDepsManifestsHighMark, &out.NodeDepsManifestsLowMark)
				applyCapPair(b.NodeDeps.OverlaysHighMiB, b.NodeDeps.OverlaysLowMiB, 20, &out.NodeDepsOverlaysHighMark, &out.NodeDepsOverlaysLowMark)
				if b.NodeDeps.MaxAge != nil {
					out.NodeDepsDirMaxAge = b.NodeDeps.maxAgeParsed
				}
			}
			if b.GoPath != nil {
				applyCapPair(b.GoPath.HighGiB, b.GoPath.LowGiB, 30, &out.GoPathHighMark, &out.GoPathLowMark)
				if b.GoPath.MaxAge != nil {
					out.GoPathMaxAge = b.GoPath.maxAgeParsed
				}
			}
			if b.Bun != nil {
				applyCapPair(b.Bun.HighGiB, b.Bun.LowGiB, 30, &out.BunHighMark, &out.BunLowMark)
				if b.Bun.MaxAge != nil {
					out.BunMaxAge = b.Bun.maxAgeParsed
				}
			}
			if b.CiTool != nil {
				if b.CiTool.KeepCount != nil {
					out.CiToolKeepCount = *b.CiTool.KeepCount
				}
				if b.CiTool.MinAge != nil {
					out.CiToolMinAge = b.CiTool.minAgeParsed
				}
			}
			if b.CtrfLedgerMaxMiB != nil {
				out.CtrfLedgerMaxBytes = shiftBytesClamped(*b.CtrfLedgerMaxMiB, 20)
			}
		}
	}

	// Re-apply explicit env overrides so env always takes precedence over YAML.
	if env.hasGlobalHigh {
		out.GlobalHighMark = shiftBytesClamped(int64(env.globalHighGiB), 30)
		if !env.hasGlobalLow {
			if pf == nil || pf.Global == nil || pf.Global.LowGiB == nil {
				out.GlobalLowMark = defaultGlobalLowBytes(env.globalHighGiB)
			}
		}
	}
	if env.hasGlobalLow {
		out.GlobalLowMark = shiftBytesClamped(int64(env.globalLowGiB), 30)
	}
	if out.GlobalLowMark >= out.GlobalHighMark {
		if out.GlobalHighMark > 1<<30 {
			out.GlobalLowMark = out.GlobalHighMark - (1 << 30)
		} else {
			out.GlobalLowMark = halfMark(out.GlobalHighMark)
		}
	}
	if env.hasGoBuild {
		out.GoBuildHighMark = shiftBytesClamped(int64(env.goBuildCapGiB), 30)
		out.GoBuildLowMark = halfMark(out.GoBuildHighMark)
	}
	if env.hasCasPkgs {
		out.CasPkgsHighMark = shiftBytesClamped(int64(env.casPkgsCapGiB), 30)
		out.CasPkgsLowMark = defaultCasPkgsLowBytes(env.casPkgsCapGiB)
	}
	return out
}
