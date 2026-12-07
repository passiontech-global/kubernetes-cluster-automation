// doc.go — package documentation for the coordinated maintenance reboot
// orchestrator (P13).
//
// rebootorchestrator drives a strictly single-node-at-a-time cluster-wide
// 5-state machine (ELIGIBLE -> LOCKED_AND_CORDONED -> DRAINING -> REBOOTING ->
// SOAKING -> COMPLETE) for worker nodes (and opt-in healthy N>=3 control-plane
// nodes) holding sustained reboot-worthy NodeConditions:
//   - NodeRebootRequired
//   - GPURowRemapPending
//   - DiskPreFail
//   - KernelSlabLeak
//   - CgroupDyingLeak
//   - FilesystemReadOnly
//
// Safety & anti-cascade invariants:
//   - Strictly opt-in at registration (NODE_REBOOT_ORCHESTRATOR_ENABLED=false).
//   - Control-plane nodes are excluded by default unless
//     NODE_REBOOT_ORCHESTRATOR_ALLOW_CP=true AND healthy_etcd == N && N >= 3.
//   - Mutual exclusion across the cluster via singleton coordination.k8s.io/v1
//     Lease (node-ops/node-reboot-orchestrator), degrading gracefully on 403
//     Forbidden RBAC without crashing.
//   - Pre-flight and mid-drain safety gates: PartitionGuard unfrozen,
//     StatefulDrainSafe hook (P07), no active kured lock, no active
//     autopilot.k0sproject.io Plan, and 24h per-node cooldown.
//   - PDB-respecting policy/v1 Eviction of non-DaemonSet pods bounded by a 15m
//     timeout; PDB deadlocks abort, emit RebootDrainBlocked, release the Lease,
//     and escalate with P03 forensics.
//   - Nonce-authenticated reboot directive (passiontech.dev/reboot-request-nonce
//     and passiontech.dev/reboot-request-boot-id) verified by node-host-agent.
//   - Post-reboot BootID change + Ready=True + 5m clean condition soak before
//     uncordoning, clearing annotations, and releasing the Lease.
//   - Every Kubernetes mutation runs through heal.PatchObject /
//     heal.CreateObject / heal.DeleteObject / heal.EvictPodNotFound so dry-run
//     and passiontech.dev/self-heal are enforced uniformly.
package rebootorchestrator
