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
		return int64(highGiB-10) << 30
	}
	return max(1<<30, int64(highGiB/2)<<30)
}

func defaultCasPkgsLowBytes(highGiB int) int64 {
	if highGiB == defaultCasPkgsCapGiB {
		return ccCasPkgsLow
	}
	high := int64(highGiB) << 30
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
	var env envPolicyOverrides
	if envx.IsSet(envnames.EnvConcourseCacheGlobalCapGiB) {
		if v := envx.Int(envnames.EnvConcourseCacheGlobalCapGiB, 0); v > 0 {
			env.hasGlobalHigh = true
			env.globalHighGiB = v
		}
	}
	if envx.IsSet(envnames.EnvConcourseCacheGlobalLowGiB) {
		if v := envx.Int(envnames.EnvConcourseCacheGlobalLowGiB, 0); v > 0 {
			env.hasGlobalLow = true
			env.globalLowGiB = v
		}
	}
	if envx.IsSet(envnames.EnvConcourseGoBuildCapGiB) {
		if v := envx.Int(envnames.EnvConcourseGoBuildCapGiB, 0); v > 0 {
			env.hasGoBuild = true
			env.goBuildCapGiB = v
		}
	}
	if envx.IsSet(envnames.EnvConcourseCasPkgsCapGiB) {
		if v := envx.Int(envnames.EnvConcourseCasPkgsCapGiB, 0); v > 0 {
			env.hasCasPkgs = true
			env.casPkgsCapGiB = v
		}
	}

	// Still invoke positiveEnvInt on the default path so invalid env
	// logs/parsing stay identical.
	_ = positiveEnvInt(envnames.EnvConcourseCacheGlobalCapGiB, defaultGlobalCapGiB)
	_ = positiveEnvInt(envnames.EnvConcourseGoBuildCapGiB, defaultGoBuildCapGiB)
	_ = positiveEnvInt(envnames.EnvConcourseCasPkgsCapGiB, defaultCasPkgsCapGiB)

	configPath := strings.TrimSpace(envx.String(envnames.EnvConcourseCacheConfigPath, ""))
	baseCfg := applyPolicy(Config{ConfigPath: configPath}, nil, env)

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
