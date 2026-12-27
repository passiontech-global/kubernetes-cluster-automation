// modes.go — ADR-108 Stage 2 convenience profiles mapping -mode=all|auditor|healer
// onto the existing -modules allowlist without duplicating module metadata.
//
// Stage 2 split-mode design scope:
//   - ModeAuditor owns the entire groupHealth tree (cluster-health-probes + all
//     168 CheckReg rows) plus the 4 auditorModuleRowNames (csr-watcher,
//     pdb-deadlock-watchdog, admission-webhook-guard, velero-backup-auditor)
//     and forces dry-run across all of them (strictly read-only ClusterRole).
//   - ModeHealer owns the disjoint remaining runnable modules (node lifecycle,
//     system patchers, janitors, integration unstuckers, apiserver-endpoint-guard,
//     apiservice-guard) with zero admission-policy write surface.
//   - Because Stage 2 keeps groupHealth + auditorModuleRowNames strictly
//     dry-run in split mode, clusters requiring active healing from
//     cluster-health-probes checks or those 4 modules should run -mode=all
//     or a dedicated Deployment with an explicit -modules allowlist.
package registry

import (
	"fmt"
	"strings"
)

const (
	// ModeAll runs the entire registry (backwards-compatible default).
	ModeAll = "all"
	// ModeAuditor runs passive auditors, admission posture checks, and
	// cluster-health-probes (paired with CEL_POLICY_MODE=audit and a
	// read-only ClusterRole/node-ops-auditor).
	ModeAuditor = "auditor"
	// ModeHealer runs active remediation/patcher/janitor/unstucker runnables
	// (disjoint from ModeAuditor; zero admission-policy write surface).
	ModeHealer = "healer"
)

// auditorModuleRowNames are the non-health moduleRows assigned to ModeAuditor.
var auditorModuleRowNames = map[string]bool{
	"csr-watcher":             true,
	"pdb-deadlock-watchdog":   true,
	"admission-webhook-guard": true,
	"velero-backup-auditor":   true,
}

// ResolveModeModules maps -mode to a deterministic list of module names for
// FilterModules. ModeAll (or empty) returns nil so the full registry runs.
// ModeAuditor and ModeHealer partition Modules cleanly (disjoint union == all).
func ResolveModeModules(mode string) ([]string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", ModeAll:
		return nil, nil
	case ModeAuditor:
		var out []string
		for _, m := range Modules {
			if m.Group == groupHealth || auditorModuleRowNames[m.Name] {
				out = append(out, m.Name)
			}
		}
		return out, nil
	case ModeHealer:
		var out []string
		for _, m := range Modules {
			if m.Group != groupHealth && !auditorModuleRowNames[m.Name] {
				out = append(out, m.Name)
			}
		}
		return out, nil
	default:
		return nil, fmt.Errorf("invalid -mode %q: must be one of %q, %q, %q",
			mode, ModeAll, ModeAuditor, ModeHealer)
	}
}
