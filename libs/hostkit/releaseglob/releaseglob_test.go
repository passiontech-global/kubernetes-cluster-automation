package releaseglob

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestRepoRoot(t *testing.T) {
	root := RepoRoot(t)
	if _, err := os.Stat(filepath.Join(root, "go.work")); err != nil {
		t.Fatalf("RepoRoot(%q) missing go.work: %v", root, err)
	}
}

func TestDiffSets(t *testing.T) {
	want := map[string]bool{"a": true, "b": true}
	got := map[string]bool{"b": true, "c": true}
	missing, stale := diffSets(want, got)
	if !slices.Equal(missing, []string{"a"}) {
		t.Fatalf("missing = %v, want [a]", missing)
	}
	if !slices.Equal(stale, []string{"c"}) {
		t.Fatalf("stale = %v, want [c]", stale)
	}
}

func TestParseReleaseWorkflowLibs(t *testing.T) {
	t.Run("ignores_comments_and_accepts_any_scalar_quoting", func(t *testing.T) {
		yml := `
name: Release demo
on:
  push:
    branches: [main]
    paths:
      - "apps/demo/**"
      # - "libs/hostkit/stale_commented/**"
      - 'libs/hostkit/envx/**'
      - libs/hostkit/logx/**
      - "libs/hostkit/go.mod"
      - 'libs/hostkit/go.sum'
      - '!**/*.md'
jobs:
  release:
    uses: ./.github/workflows/release-app.yml
    with:
      app: demo
      # lib_paths: "libs/hostkit/shadowed/**"
      lib_paths: 'libs/hostkit/envx/** libs/hostkit/logx/** libs/hostkit/go.mod libs/hostkit/go.sum'
`
		pathsGlobs, libPathsGlobs, err := parseReleaseWorkflowLibs(yml)
		if err != nil {
			t.Fatalf("parseReleaseWorkflowLibs: %v", err)
		}
		want := map[string]bool{
			"libs/hostkit/envx":   true,
			"libs/hostkit/logx":   true,
			"libs/hostkit/go.mod": true,
			"libs/hostkit/go.sum": true,
		}
		if m, s := diffSets(want, pathsGlobs); len(m) > 0 || len(s) > 0 {
			t.Fatalf("pathsGlobs mismatch: missing=%v stale=%v", m, s)
		}
		if m, s := diffSets(want, libPathsGlobs); len(m) > 0 || len(s) > 0 {
			t.Fatalf("libPathsGlobs mismatch: missing=%v stale=%v", m, s)
		}
	})

	t.Run("rejects_negated_libs_glob", func(t *testing.T) {
		yml := `
on:
  push:
    paths:
      - "libs/hostkit/envx/**"
      - "!libs/hostkit/envx/**"
jobs:
  release:
    with:
      lib_paths: "libs/hostkit/envx/**"
`
		if _, _, err := parseReleaseWorkflowLibs(yml); err == nil {
			t.Fatal("expected error for negated !libs/ glob, got nil")
		}
	})

	t.Run("rejects_missing_keys", func(t *testing.T) {
		yml := `
on:
  push:
    paths:
      - "libs/hostkit/envx/**"
jobs:
  release:
    with: {}
`
		if _, _, err := parseReleaseWorkflowLibs(yml); err == nil {
			t.Fatal("expected error for missing lib_paths, got nil")
		}
	})

	t.Run("rejects_bare_dir_without_glob_suffix", func(t *testing.T) {
		ymlPaths := `
on:
  push:
    paths:
      - "libs/hostkit/envx"
jobs:
  release:
    with:
      lib_paths: "libs/hostkit/envx/**"
`
		if _, _, err := parseReleaseWorkflowLibs(ymlPaths); err == nil {
			t.Fatal("expected error for bare directory in on.push.paths without /**")
		}
		ymlLibPaths := `
on:
  push:
    paths:
      - "libs/hostkit/envx/**"
jobs:
  release:
    with:
      lib_paths: "libs/hostkit/envx"
`
		if _, _, err := parseReleaseWorkflowLibs(ymlLibPaths); err == nil {
			t.Fatal("expected error for bare directory in with.lib_paths without /**")
		}
	})

	t.Run("rejects_glob_suffix_on_module_files", func(t *testing.T) {
		yml := `
on:
  push:
    paths:
      - "libs/hostkit/go.mod/**"
jobs:
  release:
    with:
      lib_paths: "libs/hostkit/go.mod"
`
		if _, _, err := parseReleaseWorkflowLibs(yml); err == nil {
			t.Fatal("expected error for /** on libs/hostkit/go.mod")
		}
	})
}

func TestAllAppDockerfilesHostkitCopies(t *testing.T) {
	for _, app := range []string{
		"fence-agents",
		"holmesgpt-bridge",
		"node-automation-controller",
		"node-host-agent",
		"webhook-dispatcher",
	} {
		t.Run(app, func(t *testing.T) {
			CheckDockerfileHostkitCopies(t, app)
		})
	}
}

func TestCheckDockerfileHostkitCopiesValidation(t *testing.T) {
	imported := map[string]bool{
		"libs/hostkit/envx": true,
		"libs/hostkit/logx": true,
		"libs/jinja":        true,
	}

	valid := `
FROM golang:1.27.4-alpine AS build
COPY libs/hostkit/go.* libs/hostkit/
COPY libs/hostkit/envx/ /src/libs/hostkit/envx/
COPY libs/hostkit/logx/ /src/libs/hostkit/logx/
COPY libs/jinja/ /src/libs/jinja/
`
	if err := checkDockerfileHostkitCopies(valid, imported); err != nil {
		t.Fatalf("valid Dockerfile rejected: %v", err)
	}

	wholesale := `
COPY libs/hostkit/go.* libs/hostkit/
COPY libs/hostkit/ /src/libs/hostkit/
`
	if err := checkDockerfileHostkitCopies(wholesale, imported); err == nil {
		t.Fatal("wholesale COPY libs/hostkit/ was accepted, want error")
	}

	explicitGoSum := `
COPY libs/hostkit/go.mod libs/hostkit/go.sum libs/hostkit/
COPY libs/hostkit/envx/ /src/libs/hostkit/envx/
COPY libs/hostkit/logx/ /src/libs/hostkit/logx/
`
	if err := checkDockerfileHostkitCopies(explicitGoSum, imported); err == nil {
		t.Fatal("explicit libs/hostkit/go.sum was accepted, want error")
	}

	missingSubpkg := `
COPY libs/hostkit/go.* libs/hostkit/
COPY libs/hostkit/envx/ /src/libs/hostkit/envx/
`
	if err := checkDockerfileHostkitCopies(missingSubpkg, imported); err == nil {
		t.Fatal("missing logx COPY was accepted, want error")
	}

	staleSubpkg := `
COPY libs/hostkit/go.* libs/hostkit/
COPY libs/hostkit/envx/ /src/libs/hostkit/envx/
COPY libs/hostkit/logx/ /src/libs/hostkit/logx/
COPY libs/hostkit/fsx/ /src/libs/hostkit/fsx/
`
	if err := checkDockerfileHostkitCopies(staleSubpkg, imported); err == nil {
		t.Fatal("stale fsx COPY was accepted, want error")
	}

	singleFile := `
COPY libs/hostkit/go.* libs/hostkit/
COPY libs/hostkit/envx/envx.go /src/libs/hostkit/envx/
COPY libs/hostkit/logx/ /src/libs/hostkit/logx/
`
	if err := checkDockerfileHostkitCopies(singleFile, imported); err == nil {
		t.Fatal("single-file libs/hostkit/envx/envx.go COPY was accepted, want error")
	}

	parentTraversal := `
COPY libs/hostkit/go.* libs/hostkit/
COPY libs/hostkit/envx/.. /src/libs/hostkit/
`
	if err := checkDockerfileHostkitCopies(parentTraversal, imported); err == nil {
		t.Fatal("parent-traversal COPY libs/hostkit/envx/.. was accepted, want error")
	}

	dotSlashWholesale := `
COPY libs/hostkit/go.* libs/hostkit/
COPY ./libs/hostkit/ /src/libs/hostkit/
`
	if err := checkDockerfileHostkitCopies(dotSlashWholesale, imported); err == nil {
		t.Fatal("wholesale COPY ./libs/hostkit/ was accepted, want error")
	}

	dotSlashSubpkgs := `
COPY ./libs/hostkit/go.* libs/hostkit/
COPY ./libs/hostkit/envx/ /src/libs/hostkit/envx/
COPY ././libs/hostkit/logx/ /src/libs/hostkit/logx/
`
	if err := checkDockerfileHostkitCopies(dotSlashSubpkgs, imported); err != nil {
		t.Fatalf("dot-slash prefixed COPY rejected: %v", err)
	}
}

func TestCheckDockerfileHostkitCopiesSubpackagesAndContinuations(t *testing.T) {
	t.Run("parent_copy_covers_subpackage", func(t *testing.T) {
		imported := map[string]bool{
			"libs/hostkit/httpx":        true,
			"libs/hostkit/httpx/pprofx": true,
		}
		df := `
COPY libs/hostkit/go.* libs/hostkit/
COPY libs/hostkit/httpx/ /src/libs/hostkit/httpx/
`
		if err := checkDockerfileHostkitCopies(df, imported); err != nil {
			t.Fatalf("parent COPY should cover httpx and httpx/pprofx: %v", err)
		}
	})

	t.Run("subpackage_copy_only_accepted_when_only_subpackage_imported", func(t *testing.T) {
		imported := map[string]bool{
			"libs/hostkit/httpx/pprofx": true,
		}
		dfExact := `
COPY libs/hostkit/go.* libs/hostkit/
COPY libs/hostkit/httpx/pprofx/ /src/libs/hostkit/httpx/pprofx/
`
		if err := checkDockerfileHostkitCopies(dfExact, imported); err != nil {
			t.Fatalf("exact subpackage COPY should cover httpx/pprofx: %v", err)
		}
		dfParent := `
COPY libs/hostkit/go.* libs/hostkit/
COPY libs/hostkit/httpx/ /src/libs/hostkit/httpx/
`
		if err := checkDockerfileHostkitCopies(dfParent, imported); err != nil {
			t.Fatalf("parent COPY should cover httpx/pprofx: %v", err)
		}
	})

	t.Run("subpackage_copy_must_not_claim_parent", func(t *testing.T) {
		imported := map[string]bool{
			"libs/hostkit/httpx":        true,
			"libs/hostkit/httpx/pprofx": true,
		}
		df := `
COPY libs/hostkit/go.* libs/hostkit/
COPY libs/hostkit/httpx/pprofx/ /src/libs/hostkit/httpx/pprofx/
`
		if err := checkDockerfileHostkitCopies(df, imported); err == nil {
			t.Fatal("COPY libs/hostkit/httpx/pprofx/ must NOT claim to cover libs/hostkit/httpx")
		}

		importedParentOnly := map[string]bool{
			"libs/hostkit/httpx": true,
		}
		if err := checkDockerfileHostkitCopies(df, importedParentOnly); err == nil {
			t.Fatal("COPY libs/hostkit/httpx/pprofx/ must fail when only libs/hostkit/httpx is imported")
		}
	})

	t.Run("sibling_prefix_is_not_treated_as_parent", func(t *testing.T) {
		imported := map[string]bool{
			"libs/hostkit/httpx2": true,
		}
		df := `
COPY libs/hostkit/go.* libs/hostkit/
COPY libs/hostkit/httpx/ /src/libs/hostkit/httpx/
`
		if err := checkDockerfileHostkitCopies(df, imported); err == nil {
			t.Fatal("COPY libs/hostkit/httpx/ must NOT cover libs/hostkit/httpx2")
		}
	})

	t.Run("backslash_line_continuations", func(t *testing.T) {
		imported := map[string]bool{
			"libs/hostkit/envx":         true,
			"libs/hostkit/httpx":        true,
			"libs/hostkit/httpx/pprofx": true,
			"libs/hostkit/logx":         true,
		}
		df := "# comment ending with \\\n" +
			"RUN echo hi \\\n" +
			"    && echo bye\n" +
			"COPY \\\r\n" +
			"  libs/hostkit/go.* \\\n" +
			"  libs/hostkit/\n" +
			"COPY --chown=1000:1000 \\\n" +
			"  # comment inside continuation\n" +
			"  libs/hostkit/envx/ \\\n" +
			"\n" +
			"   \t\r\n" +
			"  libs/hostkit/httpx/ \\\n" +
			"  libs/hostkit/logx/ \\\n" +
			"  /src/libs/hostkit/\n" +
			"COPY --from=build libs/hostkit/ /out/libs/hostkit/\n" +
			"COPY --from=build libs/hostkit/fsx/ /out/libs/hostkit/fsx/\n"
		if err := checkDockerfileHostkitCopies(df, imported); err != nil {
			t.Fatalf("continued COPY lines rejected: %v", err)
		}

		dfFromStageOnly := "COPY libs/hostkit/go.* libs/hostkit/\n" +
			"COPY --from=build libs/hostkit/envx/ /out/envx/\n" +
			"COPY --from=build libs/hostkit/httpx/ /out/httpx/\n" +
			"COPY --from=build libs/hostkit/logx/ /out/logx/\n"
		if err := checkDockerfileHostkitCopies(dfFromStageOnly, imported); err == nil {
			t.Fatal("COPY --from=build must not satisfy build-context libs/hostkit copies")
		}

		dfMissingOnCont := "COPY \\\n" +
			"  libs/hostkit/go.* \\\n" +
			"  libs/hostkit/\n" +
			"COPY \\\n" +
			"  libs/hostkit/envx/ \\\n" +
			"  libs/hostkit/httpx/pprofx/ \\\n" +
			"  libs/hostkit/logx/ \\\n" +
			"  /src/libs/hostkit/\n"
		if err := checkDockerfileHostkitCopies(dfMissingOnCont, imported); err == nil {
			t.Fatal("continued COPY with httpx/pprofx/ instead of httpx/ should fail")
		}

		dfJSONArray := "COPY [\"libs/hostkit/go.*\", \"libs/hostkit/\"]\n" +
			"COPY [\"libs/hostkit/envx/\", \"libs/hostkit/httpx/\", \"libs/hostkit/logx/\", \"/src/libs/hostkit/\"]\n"
		if err := checkDockerfileHostkitCopies(dfJSONArray, imported); err != nil {
			t.Fatalf("JSON-array COPY lines rejected: %v", err)
		}

		dfJSONBad := "COPY [\"libs/hostkit/go.*\", \"libs/hostkit/\"]\n" +
			"COPY [\"libs/hostkit/envx/\", \"/src/libs/hostkit/\"]\n"
		if err := checkDockerfileHostkitCopies(dfJSONBad, imported); err == nil {
			t.Fatal("JSON-array COPY missing httpx/ and logx/ should fail")
		}
	})
}
