# node-host-agent

Per-node agent (DaemonSet, or standalone systemd binary on API LB
VMs / control-plane / DB nodes — `NODE_HOST_AGENT_HOST_ROOT=/`).
Subsystems (env-gated `NODE_HOST_AGENT_ENABLE_*`, plus opt-in
`rebootexec` / `selffence`):

- `sweeper` — openebs orphan `pvc-*` dir cleanup + PV GC.
- `concourse-cache` — native pruner for
  `/var/openebs/local/pvc-*/shared-cache` every 15m (replaces the old
  CronJob + `pods/exec` janitor). It never removes a bun cache package a
  live build is linking from: `<shared-cache>/[pr/]bun/.install-lease` is
  flocked by the CI installer for the whole install (bucket skipped while
  held) and, outside that lease, an entry whose files reach `nlink > 1`
  (hard-linked into a live `node_modules`) is neither age-pruned nor
  LRU-evicted.
- `janitor` — reaper for stale `state-*` watchdog latches, legacy ghost
  systemd units, and orphan ip-monitor artifacts.
- `apiprober` — apiserver watch-cache wedge guard; drains/enables
  HAProxy `api-local-lb` servers over the admin socket, multi-backend
  (`CompanionBackends` + `API_BACKENDS` static config).
- `hostmetrics` — scrape-time collector: watchdog `state-*` latches,
  PSI/`node-overloaded`, cpu-delivered, fail2ban, nebula, k0s drift,
  clock/conntrack/inode/filefd/sockstat, **H8** inotify instances +
  watches used-ratio (`node_host_agent_inotify_instances_used_ratio`,
  `node_host_agent_inotify_watches_used_ratio`, top-3 consumer PIDs
  logged >80%), zombie count (`node_host_agent_processes_zombie_count`),
  cgroup pids ratio (`node_host_agent_cgroup_pids_used_ratio` for
  `k0sworker`/`k0scontroller`/`kubepods` slices), on-disk PKI expiry
  (`node_host_agent_pki_cert_days_left{path}` for `/var/lib/k0s/pki`,
  `/var/lib/k0s/pki/etcd`, `/var/lib/k0s/kubelet/pki/kubelet-client-current.pem`,
  `/etc/kine/pki`), and MTU drift
  (`node_host_agent_mtu_drift` — `cilium_net` vs `neb1`), and a
  clock-warp detector that compares each latch tick's elapsed
  wall-clock against the expected cadence (>2.0s delta →
  `clock-stepped-at` marker + `node_agent_clock_warp_events_total` +
  `ACTION clock-warp:` → `NodeClockWarpDetected` K8s Event), plus Wave 3
  collectors for cgroup v2 `kubepods.slice` `memory.min` overcommit
  (`node_host_agent_cgroup_kubepods_memory_min_*`), kubelet posture &
  K8s 1.35 readiness (`collect_kubelet_posture`, `collect_k8s135_readiness`),
  NIC IRQ/softnet CPU skew & `ksoftirqd` saturation (`collect_nic_skew`),
  `epoll`/`userns` limits, and local-PV usage. All
  descriptors are also registered for the standalone textfile
  (`*.prom`) mode used on VM-only targets.
- `workerhygiene` — worker watchdog checks (pod-teardown, konnectivity
  drift, kubelet stall/watch-wedge, ctr tasks, cilium health +
  init-stuck) plus: kubelet `/healthz/syncloop` PLEG probe and
  `containerd.sock` ping (`state-kubelet-syncloop-down`,
  `state-containerd-sock-down`), `39-ctr-ingest-gc` stale ingest GC
  (`mtime >3h`, triggered at >75% `/var/lib/k0s` or every 6h,
  `node_host_agent_workerhygiene_ctr_ingests_cleaned_total`) whose
  store-prune now also reaps orphan containerd leases (no
  `containerd.io/gc.expire` label, older than 2h) that pin content
  blobs,
  `journald-integrity` auto-rotate (`journalctl --rotate
--vacuum-time=3d` on corrupt/empty journal while the unit is
  active), zombie-storm detection (>500 `<defunct>` per container for
  ≥2 cycles → `ZombieProcessStorm` K8s Event with the pod UID),
  `cilium-envoy` readiness (`127.0.0.1:9964/ready`, ≥2 bad cycles or a
  `cilium-agent` SIGKILL → `SIGKILL` `cilium-envoy`,
  `state-cilium-envoy-down`), `/run/cilium/cilium.sock` datapath
  health, `kernel-net-shim-hygiene` (TcpExt `ListenDrops` +
  `softnet_stat` drop/`time_squeeze` rising ≥2 cycles or a
  `containerd-shim-runc-v2` over 200MiB / 1.5GiB total →
  `state-kernel-net-shim-degraded`, exporting
  `node_agent_kernel_listen_drops_total`,
  `node_agent_kernel_softnet_drops_total`,
  `node_agent_kernel_softnet_time_squeeze_total`,
  `node_agent_containerd_shim_max_rss_bytes`,
  `node_agent_containerd_shim_total_rss_bytes`), MTU drift
  checks (`state-cilium-mtu-drift` → `CiliumMTUExceedsOverlay`
  event), and Wave 3 checks: cgroup v2 `memory.max` direct-reclaim
  livelock (`cgroup-memory-max-livelock`, opt-in PDB-safe Deployment
  eviction), containerd 2.x upgrade readiness & `hosts.toml` silent
  mirror fallback (`ctr-upgrade-readiness`), `RuntimeClass` handler
  audit (`ctr-runtimeclass`), detached snapshot GC
  (`ctr-detached-snapshot-gc`), and kubelet shutdown-inhibitor drift
  (`kubelet-shutdown-inhibit`).
- `nethealth` — DNS fallback (managed `/etc/hosts` block),
  coredns-stub, overlay egress relays, nebula health, fail2ban,
  clock-sync, conntrack pressure; flushes stale Nebula UDP `:45670`
  conntrack **per affected peer IP** (`conntrack -D -p udp -d
<peerIP>`) when a peer is isolated or switched relays; plus Wave 3
  `kube-proxy-nftables` table-wipe guard (opt-in pod bounce) and
  observe-only `ipv6-blackhole` ICMPv6 PTB/NDP firewall & differential
  egress audit.
- `nodereporter` — syncs `state-*` latches to `NodeCondition`s + K8s
  Events + `problem_gauge`/`problem_counter` (replaces the NPD
  watchdog-state/filelog monitors); supports `NODE_HOST_AGENT_CONDITION_MODE`
  (`sparse` vs `full`) and off-node `NodeHealthReport` `coordination.k8s.io`
  Lease projection (`NODE_HOST_AGENT_HEALTH_LEASE_ENABLED`); filelog rules
  include the `ZombieProcessStorm` and `CiliumMTUExceedsOverlay` reasons.
- `controllerhygiene` (`auto` when `k0scontroller.service` exists) —
  apiserver wedge + kine TTL/pool guards, OOM-loop shield, sd_notify
  watchdog feeder, a verified pre-maintenance `etcdctl snapshot save`
  (hourly budget, into `EtcdBackupDir`) ahead of the etcdquota
  compact+defrag, KMSv2 provider health (`kmsv2-guard`), audit-log
  disk-pressure relief (`audit-guard`), live `:8132` konnectivity TLS
  SAN/expiry validation, and the konnectivity-server probe/heal (`:8091`
  metrics → `node_host_agent_controllerhygiene_konnectivity_ready_backends`,
  `-1` on scrape failure; missing UDS or zero backends ≥3 cycles with
  a Ready worker → SIGKILL the child under a 30-minute budget).
- `kinedb` — kine wire/auth/pool/horizon probes, advisory-lock
  compact-guard, daily reindex/repack, auto-widening narrow sequences
  (`NODE_HOST_AGENT_KINE_SEQ_WIDEN_ENABLED`), and HA sequence-hole burn
  storm detection (`KineSequenceHoleBurnStorm`). Standalone kine DB VMs
  can optionally provision `KUBECONFIG` (with RBAC to create
  `events.k8s.io/v1` Events in `NODE_HOST_AGENT_EVENT_NAMESPACE`,
  default `default`) so cross-host controllers observe DB-side burn storms.
- `hostconfig` (`auto` when the vars dir holds `defaults.yaml`) —
  declarative host converger (18 groups: sysctl, systemd drop-ins,
  resolved DNS, nftables, nebula mesh, coredns stub, api-local-lb,
  fail2ban, sshd, etcdctl, NIC rings, storage trim/swap/THP, opt-in
  `systemd-logind` `InhibitDelayMaxSec` drop-in…). The base group sizes the
  `nf_conntrack` hash table to `max(conntrack_max/4, 65536)` buckets
  (`/etc/modprobe.d/nf_conntrack.conf` + live hashsize grow), and the
  kine group renders mTLS flags (`kine_ca_file`,
  `kine_server_cert_file`, `kine_server_key_file`) plus a 30s TCP
  `ExecStartPost` readiness wait when `kine_listen_address` is
  `tcp://host:port`. Replacing the ansible `node-config-agent`
  DaemonSet + `hub-converge` CronJob. A clean cycle updates
  `node_host_agent_hostconfig_last_success_seconds` +
  `node_host_agent_hostconfig_cycles_total{result="ok"}`; `converge-once`
  exits `1` when any group errors (`CycleWithErrors`).
- `hubsync` (pod mode, when the converge SSH key is mounted) — SSH
  converge of the standalone targets (controller VMs, DB VMs, API-LB
  VMs: binary mirror, systemd unit, config push, restart) behind a
  `coordination.k8s.io` Lease (`node-ops/node-host-agent-hubsync`) so
  only one replica converges at a time. SSH host-key trust resolves
  per dialed host: `NODE_HOST_AGENT_HUBSYNC_SSH_HOST_KEY_FINGERPRINT`
  (single `SHA256:..` pin or a `host=fp,...,*=fp` map), then
  `known_hosts` next to the converge key
  (`/etc/node-converge-ssh/known_hosts`), then the persistent TOFU
  store `<watchdog-state-dir>/hubsync_known_hosts` (0600, atomic —
  first contact records the key, a later change hard-blocks); only
  with none of those does
  `NODE_HOST_AGENT_HUBSYNC_SSH_ALLOW_INSECURE_HOST_KEY=1` keep the
  historical accept-and-log behavior. Metrics:
  `node_host_agent_hubsync_target_up{target}`,
  `node_host_agent_hubsync_last_success_seconds`,
  `node_host_agent_hubsync_cycles_total`.
- `rebootexec` (opt-in, `NODE_HOST_AGENT_REBOOT_EXEC_ENABLED`) —
  host-side coordinated reboot executor honoring `nodecoord` holds.
- `selffence` (opt-in, pod-mode worker-only, `NODE_HOST_AGENT_SELF_FENCE_ENABLED`) —
  worker self-fencing guard (strictly forbidden on control-plane hosts).

Interface contract: `:9115/metrics`, `:8081/healthz|readyz` (the
DaemonSet passes `--health-probe-bind-address=:8091` to avoid a
`hostNetwork` clash with `liqo-fabric`), `--version`, node identity
via downward API (`NODE_NAME`, `POD_NAME`, `POD_NAMESPACE`). The hubsync-written
standalone unit binds its probe to `127.0.0.1:9117` — loopback only,
chosen because `liqo-fabric` owns `:8081` on those targets. The kube
client is built lazily — only when a subsystem that needs it
(sweeper, workerhygiene, nodereporter, hubsync, rebootexec, selffence,
or optional event emitters) is enabled, so the standalone binary runs
without one.
