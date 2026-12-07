// phase1_fixes_test.go — regression tests for envx.Knob{Name, Resolve},
// const expressions, binary computed keys, and range-var reassignment.
package envdoc

import (
	"path/filepath"
	"testing"
)

func TestScanTreeKnobStructConstExprAndRangeReassign(t *testing.T) {
	root := t.TempDir()
	envxDir := filepath.Join(root, "envxlib")
	fixtureEnvx(t, envxDir)
	modRoot := filepath.Join(root, "mod")

	writeFile(t, filepath.Join(modRoot, "cmd", "app", "main.go"), `package main

import "github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"

const (
	prefix = "MY_APP_"
	fullKey = prefix + "RATIO"
	aliasKey = fullKey
)

func main() {
	_ = envx.Getenv(aliasKey, "")
	_ = envx.Knob{
		Name: "KNOB_RESOLVE_ENV",
		Resolve: func(k string) {
			_ = envx.Getenv(k, "1")
		},
	}
	envx.Apply([]envx.Knob{
		{Name: "SLICE_KNOB_ENV", Resolve: func(k string) {
			_ = envx.Getenv(k, "1")
		}},
		{"UNKEYED_KNOB_ENV", func(k string) {
			_ = envx.Getenv(k, "1")
		}},
	})
	for _, k := range []string{"SHADOW_SAFE_ENV"} {
		if true {
			k := dynName()
			k = dynName()
			_ = k
		}
		_ = envx.Getenv(k, "")
	}
	for _, k := range []string{"REASSIGNED_ENV"} {
		k = dynName()
		_ = envx.Getenv(k, "")
	}
	for _, k := range []string{"COMPOUND_ASSIGN_ENV"} {
		k += "_SUFFIX"
		_ = envx.Getenv(k, "")
	}
	for _, k := range []string{"INNER_POST_ASSIGN_ENV"} {
		for range 2 {
			_ = envx.Getenv(k, "")
			k += "_STEP"
		}
	}
	for _, k := range []string{prefix + "RANGE_CONCAT"} {
		_ = envx.Getenv(k, "")
	}
	_ = envx.Getenv("DYN_" + dynName(), "")
}

func dynName() string { return "X" }
`)

	res, err := ScanTree(Options{
		Root:    modRoot,
		EnvxDir: envxDir,
	})
	if err != nil {
		t.Fatalf("ScanTree: %v", err)
	}
	for _, want := range []string{
		"MY_APP_RATIO",
		"MY_APP_RANGE_CONCAT",
		"KNOB_RESOLVE_ENV",
		"SLICE_KNOB_ENV",
		"UNKEYED_KNOB_ENV",
		"SHADOW_SAFE_ENV",
	} {
		if _, ok := res.Referenced[want]; !ok {
			t.Errorf("Referenced missing %q (got %v)", want, res.Referenced)
		}
	}
	if len(res.Unresolved) != 4 {
		t.Fatalf("Unresolved = %v (count=%d), want 4 (3 reassigned range vars + computed binary expr)", res.Unresolved, len(res.Unresolved))
	}
}

func TestScanTreeKnobTopLevelShadowAndDynamicName(t *testing.T) {
	root := t.TempDir()
	envxDir := filepath.Join(root, "envxlib")
	fixtureEnvx(t, envxDir)
	modRoot := filepath.Join(root, "mod")

	writeFile(t, filepath.Join(modRoot, "cmd", "app", "main.go"), `package main

import "github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"

func main() {
	_ = envx.Knob{
		Name: "KNOB_TOP_SHADOW_ENV",
		Resolve: func(k string) {
			k := dynName()
			_ = envx.Getenv(k, "1")
		},
	}
	_ = envx.Knob{
		Name: dynName(),
		Resolve: func(k string) {
			_ = envx.Getenv(k, "1")
		},
	}
	_ = envx.Knob{
		Name: dynName(),
	}
}

func dynName() string { return "X" }
`)

	res, err := ScanTree(Options{
		Root:    modRoot,
		EnvxDir: envxDir,
	})
	if err != nil {
		t.Fatalf("ScanTree: %v", err)
	}
	if _, ok := res.Referenced["KNOB_TOP_SHADOW_ENV"]; !ok {
		t.Fatalf("Referenced missing KNOB_TOP_SHADOW_ENV: %v", res.Referenced)
	}
	// Expect 4 unresolved entries:
	// 1. shadowed k inside KNOB_TOP_SHADOW_ENV's Resolve
	// 2. dynamic Knob.Name on first dynamic Knob
	// 3. unclean k inside first dynamic Knob's Resolve
	// 4. dynamic Knob.Name on second dynamic Knob (no Resolve)
	if len(res.Unresolved) != 4 {
		t.Fatalf("Unresolved = %v (count=%d), want 4", res.Unresolved, len(res.Unresolved))
	}
}

func TestScanTreeDynamicCallAndIndexLandInUnresolvedSelectorQuiet(t *testing.T) {
	root := t.TempDir()
	envxDir := filepath.Join(root, "envxlib")
	fixtureEnvx(t, envxDir)
	modRoot := filepath.Join(root, "mod")

	writeFile(t, filepath.Join(modRoot, "cmd", "app", "main.go"), `package main

import "github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"

type ext struct{}
func (ext) Key() string { return "X" }
var envnames = struct{ Foo string }{Foo: "FOO_ENV"}

func main() {
	keys := []string{"A"}
	_ = envx.Getenv(dynName(), "d")
	_ = envx.Getenv(keys[0], "d")
	_ = envx.Getenv(envnames.Foo, "d")
	_ = envx.Getenv(ext{}.Key(), "d")
}

func dynName() string { return "X" }
`)

	res, err := ScanTree(Options{
		Root:    modRoot,
		EnvxDir: envxDir,
	})
	if err != nil {
		t.Fatalf("ScanTree: %v", err)
	}
	// dynName(), keys[0], and ext{}.Key() must land in Unresolved, while
	// selector envnames.Foo stays quiet.
	if len(res.Unresolved) != 3 {
		t.Fatalf("Unresolved = %v (count=%d), want 3", res.Unresolved, len(res.Unresolved))
	}
}
