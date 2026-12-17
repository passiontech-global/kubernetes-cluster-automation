// Package envdoc holds a single source-coverage test keeping
// docs/env.md honest. docs/env.md is the operator-facing catalog of
// every env var the dispatcher reads — the required-var check and the
// envx.String optional knobs in cmd/dispatcher/main.go (the only
// places env is read). The catalog is maintained by hand, so it
// drifts the moment a knob lands in code without a matching table
// row; TestEnvDocCoversSource scans the module source via
// libs/hostkit/envdoc.ScanTree, collects every env-var name the code
// can read, and fails with a list of any names missing from the doc.
//
// The scan itself lives in hostkit — this module only declares its
// shape (module root, envx source dir, raw-os allowance) and keeps
// the doc-comparison assertions. The package intentionally ships
// only a _test.go file — there is nothing to compile into the
// operator; the coverage check is pure test code.
package envdoc

import (
	"path/filepath"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envdoc"
)

// moduleRoot is the Go module root relative to this package's
// directory — go test runs each package with its own dir as working
// directory, so "../.." lands on apps/webhook-dispatcher regardless
// of which package pattern was passed.
const moduleRoot = "../.."

// envxDir is libs/hostkit/envx relative to this package's dir —
// ScanTree derives the env-reading helper set by parsing EVERY
// non-test .go file there (envx.go and its split siblings), so a
// helper moving between files cannot shrink coverage.
var envxDir = filepath.Join(moduleRoot, "..", "..",
	"libs", "hostkit", "envx")

// TestEnvDocCoversSource fails when source introduces an env knob
// not documented in docs/env.md. The scanner collects:
//
//   - first arguments of envx helper calls anywhere under the module
//     root — string literals and package-level string consts used as
//     the key;
//   - string literals inside `for _, k := range []string{...}` loops
//     whose bound variables feed an env read;
//   - raw os.Getenv/LookupEnv/ExpandEnv call sites — AllowRawOS is
//     true here because this module deliberately reads required vars
//     through os.Getenv in cmd/dispatcher/main.go (the required-var
//     check lists them explicitly); the names are collected for doc
//     coverage, not flagged.
//
// *_test.go files are skipped by the scanner, and internal/envdoc
// itself is pruned — a stray literal in the checker must not feed
// back as a fake knob.
func TestEnvDocCoversSource(t *testing.T) {
	res, err := envdoc.ScanTree(envdoc.Options{
		Root:       moduleRoot,
		EnvxDir:    envxDir,
		AllowRawOS: true,
		SkipDir: func(rel string) bool {
			return rel == "internal/envdoc"
		},
	})
	if err != nil {
		t.Fatalf("envdoc scan: %v — refusing to run with silently "+
			"reduced coverage", err)
	}

	envdoc.AssertDocCoverage(t, res, filepath.Join(moduleRoot, "docs", "env.md"), envdoc.DocCheckOptions{
		DocLabel: "docs/env.md",
		Required: []string{
			"GITHUB_WEBHOOK_SECRET", "CI_WEBHOOK_TOKEN", "LOCAL_USERS",
			"CONCOURSE_URL", "CONCOURSE_TEAM", "CONCOURSE_TEAMS", "LISTEN_ADDR", "METRICS_ADDR",
			"PPROF_ADDR", "TRUSTED_PROXY_CIDRS", "WEBHOOK_MAX_PREAUTH_PER_IP",
			"WEBHOOK_DEDUP_TTL",
		},
		RequireNonEmpty: true,
	})
}
