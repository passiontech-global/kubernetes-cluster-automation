// Package watchdogs holds the shared root watchdog checks (mesh
// control-plane watchdog, observability pipeline/ring/cardinality
// guards, and 1Password Connect sync probe). Domain-scoped watchdog
// families live in subpackages: apiserver/, cronjob/, leases/,
// resources/, rollout/, security/, and sprawl/. Each check reports on
// the shared kuberhealthy_check series under its own check name.
package watchdogs
