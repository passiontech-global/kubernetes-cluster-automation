package envdoc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCollectContractAndScanTreeContractMode(t *testing.T) {
	const contractImport = "example.com/app/internal/envnames"

	root := t.TempDir()
	writeFile(t, filepath.Join(root, "internal", "envnames", "envnames.go"), `package envnames

const (
	EnvEnableSweeper = "NODE_HOST_AGENT_ENABLE_SWEEPER"
	EnvProcRoot      = "NODE_HOST_AGENT_PROC_ROOT"
	EnvKnobResolved  = "NODE_HOST_AGENT_KNOB_RESOLVED"
)

const NotEnv = 42
const DefaultSweepBaseDir = "/var/openebs/local"
`)
	writeFile(t, filepath.Join(root, "internal", "envnames", "envnames_fake_test.go"), `package envnames

const EnvEnableSweeper = "NODE_HOST_AGENT_ENABLE_FAKE_TEST_ONLY"
`)
	writeFile(t, filepath.Join(root, "cmd", "agent", "main.go"), `package main

import (
	envnames "`+contractImport+`"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

var _ = envnames.EnvProcRoot
var _ = envnames.DefaultSweepBaseDir
var _ = envnames.EnvMissingConst

const stray = "NODE_HOST_AGENT_STRAY_LITERAL"
const dup = "NODE_HOST_AGENT_PROC_ROOT"

func main() {
	_ = envx.Knob{
		Name: envnames.EnvKnobResolved,
		Resolve: func(k string) {
			_ = envx.Getenv(k, "")
		},
	}
}
`)
	writeFile(t, filepath.Join(root, "internal", "other", "knob.go"), `package other

import en "`+contractImport+`"

var Raw = "NODE_HOST_AGENT_RAW_LITERAL"
var Ref = en.EnvEnableSweeper
var RefAgain = en.EnvEnableSweeper
`)
	writeFile(t, filepath.Join(root, "internal", "envdoc", "ignored.go"), `package envdoc

var Fake = "NODE_HOST_AGENT_FAKE_IN_ENVDOC"
`)

	envxDir := filepath.Join(t.TempDir(), "envxlib")
	fixtureEnvx(t, envxDir)

	res, err := ScanTree(Options{
		Root:               root,
		EnvxDir:            envxDir,
		ContractDir:        filepath.Join("internal", "envnames"),
		ContractImportPath: contractImport,
		ContractPrefix:     "NODE_HOST_AGENT_",
		SkipDir: func(rel string) bool {
			return rel == "internal/envdoc"
		},
	})
	if err != nil {
		t.Fatalf("ScanTree: %v", err)
	}

	if len(res.Contract.ByConst) != 3 {
		t.Fatalf("Contract.ByConst = %v, want 3 entries", res.Contract.ByConst)
	}
	if !res.Contract.Declared["DefaultSweepBaseDir"] || !res.Contract.Declared["NotEnv"] {
		t.Fatalf("Contract.Declared missing non-env consts: %v", res.Contract.Declared)
	}
	for _, want := range []string{
		"NODE_HOST_AGENT_PROC_ROOT",
		"NODE_HOST_AGENT_ENABLE_SWEEPER",
		"NODE_HOST_AGENT_KNOB_RESOLVED",
	} {
		if _, ok := res.Referenced[want]; !ok {
			t.Errorf("Referenced missing %q (got %v)", want, res.Referenced)
		}
	}
	if len(res.Unresolved) != 1 || !strings.Contains(res.Unresolved[0], "EnvMissingConst") {
		t.Errorf("Unresolved = %v, want single EnvMissingConst entry", res.Unresolved)
	}
	if len(res.Stragglers) != 3 {
		t.Fatalf("Stragglers = %v, want 3 entries", res.Stragglers)
	}
	if len(res.DupDecls) != 2 {
		t.Fatalf("DupDecls = %v, want 2 entries", res.DupDecls)
	}

	// PackageRefs groups by rel pkg dir -> var -> file -> min line.
	if got := res.PackageRefs["internal/other"]["NODE_HOST_AGENT_ENABLE_SWEEPER"]["knob.go"]; got != 6 {
		t.Errorf("PackageRefs min line for internal/other knob.go = %d, want 6", got)
	}
	if got := res.PackageRefs["cmd/agent"]["NODE_HOST_AGENT_KNOB_RESOLVED"]["main.go"]; got == 0 {
		t.Errorf("PackageRefs missing cmd/agent NODE_HOST_AGENT_KNOB_RESOLVED")
	}

	// CheckDocCoverage surfaces Stragglers and DupDecls in Failures().
	rep := CheckDocCoverage(res, []byte("NODE_HOST_AGENT_PROC_ROOT NODE_HOST_AGENT_ENABLE_SWEEPER NODE_HOST_AGENT_KNOB_RESOLVED"), DocCheckOptions{})
	if len(rep.Stragglers) != 3 || len(rep.DupDecls) != 2 {
		t.Fatalf("DocReport stragglers=%d dupDecls=%d, want 3/2", len(rep.Stragglers), len(rep.DupDecls))
	}
	if len(rep.Failures()) < 5 {
		t.Fatalf("DocReport.Failures() = %v, want stragglers+dups+unresolved", rep.Failures())
	}

	// Contract-only mode (EnvxDir omitted) works as well.
	resNoEnvx, err := ScanTree(Options{
		Root:               root,
		ContractDir:        filepath.Join("internal", "envnames"),
		ContractImportPath: contractImport,
		ContractPrefix:     "NODE_HOST_AGENT_",
		SkipDir:            func(rel string) bool { return rel == "internal/envdoc" },
	})
	if err != nil {
		t.Fatalf("ScanTree without EnvxDir: %v", err)
	}
	if _, ok := resNoEnvx.Referenced["NODE_HOST_AGENT_PROC_ROOT"]; !ok {
		t.Fatalf("ScanTree without EnvxDir missing NODE_HOST_AGENT_PROC_ROOT")
	}
}

func TestCollectContractRejectsNonEnvConstPrefixAndMissingDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "envnames")
	writeFile(t, filepath.Join(dir, "envnames.go"), `package envnames

const BadName = "NODE_HOST_AGENT_BAD_NAME"
`)
	if _, err := CollectContract(dir, "NODE_HOST_AGENT_"); err == nil || !strings.Contains(err.Error(), "BadName") {
		t.Fatalf("CollectContract err = %v, want BadName prefix error", err)
	}
	if _, err := CollectContract(filepath.Join(t.TempDir(), "missing"), "NODE_HOST_AGENT_"); err == nil {
		t.Fatal("expected error for missing contract dir")
	}
}

func TestScanTreeContractRejectsDotImport(t *testing.T) {
	const contractImport = "example.com/app/internal/envnames"
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "internal", "envnames", "envnames.go"), `package envnames
const EnvFoo = "NODE_HOST_AGENT_FOO"
`)
	writeFile(t, filepath.Join(root, "cmd", "app", "main.go"), `package main
import . "`+contractImport+`"
var _ = EnvFoo
`)
	_, err := ScanTree(Options{
		Root:               root,
		ContractDir:        filepath.Join("internal", "envnames"),
		ContractImportPath: contractImport,
		ContractPrefix:     "NODE_HOST_AGENT_",
	})
	if err == nil || !strings.Contains(err.Error(), "dot-imports") {
		t.Fatalf("ScanTree dot-import err = %v, want dot-imports error", err)
	}
	_ = os.RemoveAll(root)
}

func TestScanTreeDupDeclsCatchesConcatParensAndRepeatedRows(t *testing.T) {
	const contractImport = "example.com/app/internal/envnames"
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "internal", "envnames", "envnames.go"), `package envnames
const EnvFoo = "NODE_HOST_AGENT_FOO"
`)
	writeFile(t, filepath.Join(root, "internal", "other", "other.go"), `package other
const (
	dupConcat = "NODE_HOST_AGENT_" + "CONCAT"
	dupRepeat
	dupParen = ("NODE_HOST_AGENT_PAREN")
)
`)
	res, err := ScanTree(Options{
		Root:               root,
		ContractDir:        filepath.Join("internal", "envnames"),
		ContractImportPath: contractImport,
		ContractPrefix:     "NODE_HOST_AGENT_",
	})
	if err != nil {
		t.Fatalf("ScanTree: %v", err)
	}
	if len(res.DupDecls) != 3 {
		t.Fatalf("DupDecls = %v (count=%d), want 3 (dupConcat, dupRepeat, dupParen)", res.DupDecls, len(res.DupDecls))
	}
}
