// envnames_selffence.go — P15 lightweight peer-consensus self-fencing env contract.
package envnames

const (
	// EnvSelfFenceEnabled opts into the P15 peer-consensus self-fencing
	// subsystem on worker nodes (default false; strictly forbidden on CP nodes).
	EnvSelfFenceEnabled = "NODE_HOST_AGENT_SELF_FENCE_ENABLED"
	// EnvSelfFenceListenAddr binds the peer-status HTTP handler (GET /v1/api-health)
	// strictly to the configured Nebula/mesh IP:port.
	EnvSelfFenceListenAddr = "NODE_HOST_AGENT_SELF_FENCE_LISTEN_ADDR"
	// EnvSelfFenceToken configures the optional shared bearer token required on
	// GET /v1/api-health and sent to peers.
	EnvSelfFenceToken = "NODE_HOST_AGENT_SELF_FENCE_TOKEN"
	// EnvSelfFencePeers is the comma-separated list of peer base URLs queried
	// for kube-apiserver reachability consensus.
	EnvSelfFencePeers = "NODE_HOST_AGENT_SELF_FENCE_PEERS"
	// EnvSelfFenceDryRun keeps self-fencing in log-only soak mode (default true).
	EnvSelfFenceDryRun = "NODE_HOST_AGENT_SELF_FENCE_DRY_RUN"
	// EnvSelfFenceInterval sets the peer-consensus check cadence.
	EnvSelfFenceInterval = "NODE_HOST_AGENT_SELF_FENCE_INTERVAL"
	// EnvSelfFenceLossThreshold sets how long kube-apiserver reachability must
	// be continuously lost before peer consensus can arm self-fencing (default 90s).
	EnvSelfFenceLossThreshold = "NODE_HOST_AGENT_SELF_FENCE_LOSS_THRESHOLD"
	// EnvSelfFenceGracePeriod sets the bounded post-arm grace timer re-checking
	// API reachability before firing (default 30s).
	EnvSelfFenceGracePeriod = "NODE_HOST_AGENT_SELF_FENCE_GRACE_PERIOD"
)
