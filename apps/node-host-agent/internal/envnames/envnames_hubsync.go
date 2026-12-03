// envnames_hubsync.go — the hubsync subsystem's env contract.
package envnames

const (
	// EnvHubsyncCanaryEnabled gates Canary-1 soak + persistent rollout circuit breaker (default true).
	EnvHubsyncCanaryEnabled = "NODE_HOST_AGENT_HUBSYNC_CANARY_ENABLED"
	// EnvHubsyncCanarySoak sets the post-restart canary soak duration before fresh-SSH verification (default 45s).
	EnvHubsyncCanarySoak = "NODE_HOST_AGENT_HUBSYNC_CANARY_SOAK"
	// EnvHubsyncRollbackEnabled gates remote .prev binary backup and systemd self-rollback guard (default true).
	EnvHubsyncRollbackEnabled = "NODE_HOST_AGENT_HUBSYNC_ROLLBACK_ENABLED"
)
