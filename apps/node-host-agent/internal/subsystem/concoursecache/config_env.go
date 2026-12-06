package concoursecache

import (
	"time"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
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
	if v <= 0 {
		return def
	}
	return v
}

// ConfigFromEnv resolves the NODE_HOST_AGENT_* knobs the
// concourse-cache pruner reads. NODE_HOST_AGENT_SWEEP_BASE_DIR is
// shared with the orphan sweeper (same openebs root — the pruner
// walks its pvc-*/shared-cache children); the enable gate
// (NODE_HOST_AGENT_ENABLE_CONCOURSE_CACHE) stays in the caller.
//
// Unlike every other subsystem env loader this takes no EnvDeps:
// the pruner is pure host-fs work — nothing injectable (no kube
// client, watchdog conf, systemd or host-path seams) — so the env
// surface stays self-contained and callers have nothing to wire.
func ConfigFromEnv() Knobs {
	globalHighGiB := positiveEnvInt(envnames.EnvConcourseCacheGlobalCapGiB, defaultGlobalCapGiB)
	var globalLowGiB int
	if envx.IsSet(envnames.EnvConcourseCacheGlobalLowGiB) {
		globalLowGiB = envx.Int(envnames.EnvConcourseCacheGlobalLowGiB, 0)
	}
	if globalLowGiB <= 0 {
		if globalHighGiB == defaultGlobalCapGiB {
			globalLowGiB = defaultGlobalLowGiB
		} else if globalHighGiB > 10 {
			globalLowGiB = globalHighGiB - 10
		} else {
			globalLowGiB = max(1, globalHighGiB/2)
		}
	}
	if globalLowGiB >= globalHighGiB {
		globalLowGiB = max(1, globalHighGiB-1)
	}

	goBuildHighGiB := positiveEnvInt(envnames.EnvConcourseGoBuildCapGiB, defaultGoBuildCapGiB)
	goBuildHigh := int64(goBuildHighGiB) << 30
	goBuildLow := halfMark(goBuildHigh)

	casPkgsHighGiB := positiveEnvInt(envnames.EnvConcourseCasPkgsCapGiB, defaultCasPkgsCapGiB)
	casPkgsHigh := int64(casPkgsHighGiB) << 30
	var casPkgsLow int64
	if casPkgsHighGiB == defaultCasPkgsCapGiB {
		casPkgsLow = ccCasPkgsLow
	} else {
		casPkgsLow = max(1, casPkgsHigh*2/3)
		if casPkgsLow >= casPkgsHigh {
			casPkgsLow = halfMark(casPkgsHigh)
		}
	}

	return Knobs{
		Config: Config{
			GlobalHighMark:  int64(globalHighGiB) << 30,
			GlobalLowMark:   int64(globalLowGiB) << 30,
			GoBuildHighMark: goBuildHigh,
			GoBuildLowMark:  goBuildLow,
			CasPkgsHighMark: casPkgsHigh,
			CasPkgsLowMark:  casPkgsLow,
		},
		CacheRoot: envx.String(envnames.EnvSweepBaseDir,
			envnames.DefaultSweepBaseDir),
		Interval: envx.Duration(envnames.EnvConcourseCacheInterval,
			DefaultInterval),
	}
}
