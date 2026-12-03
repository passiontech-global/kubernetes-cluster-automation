// Package envdoc verifies docs/env.md covers every env var read in fence-agents.
package envdoc

import (
	"path/filepath"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envdoc"
)

const moduleRoot = "../.."

var envxDir = filepath.Join(moduleRoot, "..", "..", "libs", "hostkit", "envx")

func TestEnvDocCoversSource(t *testing.T) {
	res, err := envdoc.ScanTree(envdoc.Options{
		Root:       moduleRoot,
		EnvxDir:    envxDir,
		AllowRawOS: false,
		SkipDir: func(rel string) bool {
			return rel == "internal/envdoc" || rel == "internal/releaseglob"
		},
	})
	if err != nil {
		t.Fatalf("envdoc scan: %v", err)
	}
	envdoc.AssertDocCoverage(t, res, filepath.Join(moduleRoot, "docs", "env.md"), envdoc.DocCheckOptions{
		DocLabel:        "docs/env.md",
		Required:        []string{"FENCE_AGENTS_INSTALL_DIR"},
		RequireNonEmpty: true,
	})
}
