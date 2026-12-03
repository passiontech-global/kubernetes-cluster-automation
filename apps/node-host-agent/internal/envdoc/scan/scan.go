// Package scan is the importable core of the ENV.md pipeline: it
// delegates envnames contract collection and the module AST walk to
// libs/hostkit/envdoc, and provides the app-specific ScanGates pass
// over cmd/agent/wiring.go's Descriptor registry for internal/envdoc
// and internal/envdoc/cmd/genenvdoc.
//
// Callers pass the node-host-agent module root as root ("." for the
// generator, "../.." for the test, whose package dir is two levels
// deeper). The package is never compiled into the agent, so depguard's
// platform-leaf rules do not apply.
package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	hostenvdoc "github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envdoc"
)

// EnvVarRE is the contract shape: NODE_HOST_AGENT_ plus at least one
// ALL_CAPS/digit/underscore segment. It deliberately requires a full
// match so prose tokens like `NODE_HOST_AGENT_*` or
// `NODE_HOST_AGENT_ENABLE_*` in ENV.md's header never collect.
var EnvVarRE = regexp.MustCompile(`^NODE_HOST_AGENT_[A-Z0-9_]+$`)

// envPrefix is the contract env-var prefix enforced by CollectContract
// and ScanSource.
const envPrefix = "NODE_HOST_AGENT_"

// envnamesImportPath lets the scanner resolve `envnames.EnvX` refs
// through each file's own import decl, so a future aliased import
// cannot evade the scan.
const envnamesImportPath = "github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"

// Contract is the parsed envnames package (aliased from
// libs/hostkit/envdoc.Contract).
type Contract = hostenvdoc.Contract

// ScanResult is everything the source walk collects in one pass
// (aliased from libs/hostkit/envdoc.Result).
type ScanResult = hostenvdoc.Result

// CollectContract parses internal/envnames/*.go (non-test) under root
// via libs/hostkit/envdoc.CollectContract.
func CollectContract(root string) (Contract, error) {
	return hostenvdoc.CollectContract(filepath.Join(root, "internal", "envnames"), envPrefix)
}

// ScanSource walks every non-test .go file under cmd/ and internal/
// (internal/envnames and internal/envdoc excluded) via
// libs/hostkit/envdoc.ScanTree, collecting envnames.Env* references,
// raw literals, duplicated const declarations, and PackageRefs.
func ScanSource(root string, _ Contract) (ScanResult, error) {
	for _, sub := range []string{"cmd", "internal"} {
		dir := filepath.Join(root, sub)
		info, err := os.Stat(dir)
		if err != nil || !info.IsDir() {
			return ScanResult{}, fmt.Errorf("walk %s: %w", dir, err)
		}
	}

	res, err := hostenvdoc.ScanTree(hostenvdoc.Options{
		Root:               root,
		ContractDir:        filepath.Join("internal", "envnames"),
		ContractImportPath: envnamesImportPath,
		ContractPrefix:     envPrefix,
		SkipDir: func(rel string) bool {
			if rel == "internal/envdoc" || rel == "internal/envnames" {
				return true
			}
			top, _, _ := strings.Cut(rel, "/")
			return top != "cmd" && top != "internal"
		},
	})
	if err != nil {
		return ScanResult{}, err
	}
	// Contract-only mode omits EnvxDir, but scanKnobLit still visits
	// envx.Knob rows whose Name is a non-envnames contract env (e.g.
	// sdnotify.SocketEnv for NOTIFY_SOCKET in cdeps/env.go), and
	// scanRangeLit records non-contract ALL_CAPS literals (e.g. iptables
	// chains in hostconfig). Restrict Referenced/PackageRefs to
	// NODE_HOST_AGENT_* and drop the sanctioned cdeps/env.go knob-name
	// false positive.
	res.Unresolved = slices.DeleteFunc(res.Unresolved, func(u string) bool {
		return strings.Contains(u, "cdeps/env.go:") && strings.HasSuffix(u, " (knob name)")
	})
	for k := range res.Referenced {
		if !EnvVarRE.MatchString(k) {
			delete(res.Referenced, k)
		}
	}
	for dir, byVar := range res.PackageRefs {
		for k := range byVar {
			if !EnvVarRE.MatchString(k) {
				delete(byVar, k)
			}
		}
		if len(byVar) == 0 {
			delete(res.PackageRefs, dir)
		}
	}
	return res, nil
}
