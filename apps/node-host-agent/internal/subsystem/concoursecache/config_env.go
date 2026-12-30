package concoursecache

import (
	"strings"
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/fileconf"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// The openebs hostdir root is envnames.DefaultSweepBaseDir —
// shared with sweeper (both read EnvSweepBaseDir) since the pruner
// walks the pvc-*/shared-cache children of the root the orphan
// sweeper cleans.

// Knobs bundles everything the caller needs to run the
// shared-cache pruner: the pruner Config plus the two env-resolved
// scheduling inputs a cycle.Every wraps pruner.Sweep in — the openebs
// root it sweeps and the cadence.
type Knobs struct {
	Config    Config
	CacheRoot string
	Interval  time.Duration
}

const (
	defaultGlobalCapGiB  = 45
	defaultGlobalLowGiB  = 35
	defaultGoBuildCapGiB = 12
	defaultCasPkgsCapGiB = 6
)

func positiveEnvInt(key string, def int) int {
	v := envx.Int(key, def)
	if v <= 0 || int64(v) > maxPolicyGiB {
		if int64(v) > maxPolicyGiB {
			logger().Warn("concourse-cache env cap overflows int64 GiB — using default",
				"key", key, "value", v, "default", def)
		}
		return def
	}
	return v
}

func defaultGlobalLowBytes(highGiB int) int64 {
	if highGiB == defaultGlobalCapGiB {
		return ccGlobalLow
	}
	if highGiB > 10 {
		return shiftBytesClamped(int64(highGiB-10), 30)
	}
	return max(1<<30, shiftBytesClamped(int64(highGiB/2), 30))
}

func defaultCasPkgsLowBytes(highGiB int) int64 {
	if highGiB == defaultCasPkgsCapGiB {
		return ccCasPkgsLow
	}
	high := shiftBytesClamped(int64(highGiB), 30)
	low := max(1, (high/3)*2)
	if low >= high {
		return halfMark(high)
	}
	return low
}

// ConfigFromEnv resolves the NODE_HOST_AGENT_* knobs the
// concourse-cache pruner reads. NODE_HOST_AGENT_SWEEP_BASE_DIR is
// shared with the orphan sweeper (same openebs root — the pruner
// walks its pvc-*/shared-cache children); the enable gate
// (NODE_HOST_AGENT_ENABLE_CONCOURSE_CACHE) stays in the caller.
//
// Policy precedence is: defaults < YAML/JSON policy file
// (NODE_HOST_AGENT_CONCOURSE_CACHE_CONFIG_PATH) < explicit
// NODE_HOST_AGENT_CONCOURSE_*_GIB environment overrides.
func ConfigFromEnv() Knobs {
	envOverrideGiB := func(key string) (int, bool) {
		if !envx.IsSet(key) {
			return 0, false
		}
		if v := positiveEnvInt(key, 0); v > 0 {
			return v, true
		}
		return 0, false
	}
	var env envPolicyOverrides
	if v, ok := envOverrideGiB(envnames.EnvConcourseCacheGlobalCapGiB); ok {
		env.hasGlobalHigh = true
		env.globalHighGiB = v
	}
	if v, ok := envOverrideGiB(envnames.EnvConcourseCacheGlobalLowGiB); ok {
		env.hasGlobalLow = true
		env.globalLowGiB = v
	}
	if v, ok := envOverrideGiB(envnames.EnvConcourseGoBuildCapGiB); ok {
		env.hasGoBuild = true
		env.goBuildCapGiB = v
	}
	if v, ok := envOverrideGiB(envnames.EnvConcourseCasPkgsCapGiB); ok {
		env.hasCasPkgs = true
		env.casPkgsCapGiB = v
	}

	configPath := strings.TrimSpace(envx.String(envnames.EnvConcourseCacheConfigPath, ""))
	rawBase := Config{
		ConfigPath:      configPath,
		PSIFile:         envx.String(envnames.EnvPsiFile, defaultPSIFile),
		TrashWorkers:    envx.Int(envnames.EnvConcourseTrashWorkers, ccTrashCalmWorkers),
		TrashYieldEvery: envx.Int(envnames.EnvConcourseTrashYieldEvery, ccTrashYieldEvery),
		TrashYieldSleep: envx.Duration(envnames.EnvConcourseTrashYieldSleep, ccTrashYieldSleep),
		WalkYieldEvery:  envx.Int(envnames.EnvConcourseCacheWalkYieldEvery, ccWalkYieldEvery),
		WalkYieldSleep:  envx.Duration(envnames.EnvConcourseCacheWalkYieldSleep, ccWalkYieldSleep),
	}
	if envx.IsSet(envnames.EnvConcourseCachePSICPUBackoff) {
		v := envx.GetenvFloat(envnames.EnvConcourseCachePSICPUBackoff, ccPSICPUBackoffPct)
		if v <= 0 {
			rawBase.PSICPUBackoffPct = -1 // explicit disable
		} else if v <= 100 {
			rawBase.PSICPUBackoffPct = v
		}
	}
	baseCfg := applyPolicy(rawBase, nil, env)

	var pf *policyFile
	finalCfg := baseCfg
	if configPath != "" {
		loaded, err := fileconf.Load(configPath, parsePolicyYAML)
		if err != nil {
			logger().Warn("concourse-cache: policy load failed — running on defaults/env",
				"path", configPath, "error", err)
		} else {
			pf = loaded
			finalCfg = applyPolicy(baseCfg, pf, env)
		}
	}
	finalCfg.baseNoFile = &baseCfg
	finalCfg.envOverrides = env
	finalCfg.loadedPolicy = pf
	finalCfg.ConfigPath = configPath

	return Knobs{
		Config: finalCfg,
		CacheRoot: envx.String(envnames.EnvSweepBaseDir,
			envnames.DefaultSweepBaseDir),
		Interval: envx.Duration(envnames.EnvConcourseCacheInterval,
			DefaultInterval),
	}
}
