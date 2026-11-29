// Package envdoc holds a single source-coverage test keeping
// docs/env.md honest. docs/env.md is the operator-facing catalog of
// every env var the controller reads — the REGISTRATION gates in the
// internal/registry module table (the GateEnv column) plus the
// run-behavior knobs and sub-feature gates each module resolves
// through the envx.Getenv*/envx.Gate helpers in libs/hostkit/envx.
// The catalog is maintained by hand, so it drifts the moment a knob
// lands in code without a matching table row; TestEnvDocCoversSource
// scans the module source via libs/hostkit/envdoc.ScanTree, collects
// every env-var name the code can read, and fails with a list of any
// names missing from the doc.
//
// The scan itself lives in hostkit — this module only declares its
// shape (module root, envx source dir, registry GateEnv dir, raw-os
// ban) and keeps the doc-comparison assertions. The package
// intentionally ships only a _test.go file — there is nothing to
// compile into the operator; the coverage check is pure test code.
package envdoc

import (
	"path/filepath"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envdoc"
)

// moduleRoot is the Go module root relative to this package's
// directory — go test runs each package with its own dir as working
// directory, so "../.." lands on apps/node-automation-controller
// regardless of which package pattern was passed.
const moduleRoot = "../.."

// envxDir is libs/hostkit/envx relative to this package's dir —
// ScanTree derives the env-reading helper set by parsing EVERY
// non-test .go file there, so a helper moving between files cannot
// shrink coverage.
var envxDir = filepath.Join(moduleRoot, "..", "..",
	"libs", "hostkit", "envx")

// registryDir is internal/registry relative to moduleRoot (ScanTree
// joins RegistryDir onto Root) — ScanTree collects `GateEnv: "NAME"`
// composite-literal fields there (the module registration gates) as
// env reads.
var registryDir = filepath.Join("internal", "registry")

// knownGaps exempts env vars the code reads that deliberately have no
// docs/env.md row — each entry is name -> reason the doc must NOT list
// it. Empty today: every knob is user-facing and belongs in the
// catalog. Add an entry ONLY for an internal-only seam (e.g. a test
// hook living in non-test source); an undocumented user-facing knob
// is a bug this test exists to catch, so fix the doc instead.
var knownGaps = map[string]string{
	"NODE_AUTOMATION_TEST_NO_INITIAL_JITTER": "internal test-only seam read at Periodic registration to skip the 0-45s startup phase offset in cmd/manager E2E subprocesses",
}

// TestEnvDocCoversSource fails when source introduces an env knob not
// documented in docs/env.md. The scanner collects:
//
//   - `GateEnv: "NAME"` literals under internal/registry — the
//     registration gates on shared.Module registry rows;
//   - first arguments of envx.Getenv*/envx.Gate call sites anywhere
//     under the module root — string literals and package-level
//     string consts used as the key (partition-evictor keys its call
//     off `const partitionNSsEnv`);
//   - raw os.Getenv/LookupEnv/ExpandEnv call sites — AllowRawOS is
//     false here because raw env reads are depguard-banned under
//     internal/; any that slip through (e.g. a _test-adjacent seam the
//     depguard rule misses) land on Result.RawReads and fail below.
//
// *_test.go files are skipped by the scanner, and internal/envdoc
// itself is pruned — a stray literal in the checker must not feed
// back as a fake knob.
func TestEnvDocCoversSource(t *testing.T) {
	res, err := envdoc.ScanTree(envdoc.Options{
		Root:        moduleRoot,
		EnvxDir:     envxDir,
		AllowRawOS:  false,
		RegistryDir: registryDir,
		SkipDir: func(rel string) bool {
			return rel == "internal/envdoc"
		},
	})
	if err != nil {
		t.Fatalf("envdoc scan: %v — refusing to run with silently "+
			"reduced coverage", err)
	}
	envdoc.AssertDocCoverage(t, res, filepath.Join(moduleRoot, "docs", "env.md"), envdoc.DocCheckOptions{
		DocLabel:  "docs/env.md",
		KnownGaps: knownGaps,
		Required: []string{
			"PARTITION_EVICT_NAMESPACES",
			"FLUENTBIT_ROLLER_ENABLED",
			"CLUSTER_HEALTH_PROBES_ENABLED",
		},
		RequireNonEmpty: true,
	})
}
