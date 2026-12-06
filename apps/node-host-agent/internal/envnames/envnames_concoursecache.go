// envnames_concoursecache.go — the concoursecache subsystem's env
// contract. The openebs root it sweeps is EnvSweepBaseDir in
// envnames.go (shared with sweeper).
package envnames

const (
	EnvConcourseCacheConfigPath   = "NODE_HOST_AGENT_CONCOURSE_CACHE_CONFIG_PATH"
	EnvConcourseCacheInterval     = "NODE_HOST_AGENT_CONCOURSE_CACHE_INTERVAL"
	EnvConcourseCacheGlobalCapGiB = "NODE_HOST_AGENT_CONCOURSE_CACHE_GLOBAL_CAP_GIB"
	EnvConcourseCacheGlobalLowGiB = "NODE_HOST_AGENT_CONCOURSE_CACHE_GLOBAL_LOW_GIB"
	EnvConcourseGoBuildCapGiB     = "NODE_HOST_AGENT_CONCOURSE_GOBUILD_CAP_GIB"
	EnvConcourseCasPkgsCapGiB     = "NODE_HOST_AGENT_CONCOURSE_CAS_PKGS_CAP_GIB"
)
