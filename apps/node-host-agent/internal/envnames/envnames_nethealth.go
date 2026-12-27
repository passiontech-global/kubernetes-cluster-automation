// envnames_nethealth.go — the nethealth subsystem's env contract.
// The shared EnvHostResolvConf lives in envnames.go.
package envnames

const (
	EnvNethealthInterval        = "NODE_HOST_AGENT_NETHEALTH_INTERVAL"
	EnvNethealthMinRestart      = "NODE_HOST_AGENT_NETHEALTH_MIN_RESTART"
	EnvNethealthConsecNeeded    = "NODE_HOST_AGENT_NETHEALTH_CONSEC_NEEDED"
	EnvHostsFile                = "NODE_HOST_AGENT_HOSTS_FILE"
	EnvUptimeFile               = "NODE_HOST_AGENT_UPTIME_FILE"
	EnvProcNetUDP               = "NODE_HOST_AGENT_PROC_NET_UDP"
	EnvProcNetUDP6              = "NODE_HOST_AGENT_PROC_NET_UDP6"
	EnvNebulaDirectTCPPorts     = "NODE_HOST_AGENT_NEBULA_DIRECT_TCP_PORTS"
	EnvConntrackDeadPodUDPFlush = "NODE_HOST_AGENT_CONNTRACK_DEAD_POD_UDP_FLUSH"
	EnvConntrackPodCIDRs        = "NODE_HOST_AGENT_CONNTRACK_POD_CIDRS"
	EnvCNIPMTUGuardEnabled      = "NODE_HOST_AGENT_CNI_PMTU_GUARD_ENABLED"
	EnvCNIPMTUProbeInterval     = "NODE_HOST_AGENT_CNI_PMTU_PROBE_INTERVAL"
	EnvCNIPMTUConsecFails       = "NODE_HOST_AGENT_CNI_PMTU_CONSEC_FAILS"
	EnvOrphanKubeProxyCleanup   = "NODE_HOST_AGENT_ORPHAN_KUBEPROXY_CLEANUP"
	EnvOrphanKubeProxyBackupDir = "NODE_HOST_AGENT_ORPHAN_KUBEPROXY_BACKUP_DIR"
	EnvCiliumRuntimeConfig      = "NODE_HOST_AGENT_CILIUM_RUNTIME_CONFIG"
	EnvNetlinkRouteGuard        = "NODE_HOST_AGENT_NETLINK_ROUTEGUARD"
	EnvNetlinkConntrack         = "NODE_HOST_AGENT_NETLINK_CONNTRACK"
	// Wave 3 (#11): opt-in single-node kube-proxy pod bounce when firewalld/ufw
	// wipes `table ip kube-proxy` in nftables mode (default false: observe-only).
	EnvKubeProxyNFTBounceEnabled = "NODE_HOST_AGENT_KUBE_PROXY_NFT_BOUNCE"
	// Wave 3 (#12): optional dual-stack differential probe targets ("v4:port,v6:port")
	// for IPv6 egress blackhole observation (empty: firewall-only audit).
	EnvIPv6ProbeTarget = "NODE_HOST_AGENT_IPV6_PROBE_TARGET"
)
