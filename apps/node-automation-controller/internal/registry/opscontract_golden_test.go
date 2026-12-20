// opscontract_golden_test.go — golden pins for the byte-stable ops
// contract stored in testdata/opscontract.json: the module registry
// table (Name/Group in table order — row order IS the boot order and
// the health-sweep order), the CheckReg sweep order, the Prometheus
// metric family names (metric names are scraped by live
// PrometheusRules; a rename silently breaks alerts), and the
// annotation/label/taint key consts (internal/platform/kube/annos.go).
// Any drift — a renamed row, a re-grouped module, an inserted/reordered
// row, a renamed metric, a changed key value — fails here and may only
// ship with a conscious golden update via `go test ./internal/registry -update`.
package registry

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"
)

var updateGolden = flag.Bool("update", false, "update testdata/opscontract.json from live code")

var updateGoldenOnce sync.Once

type registryRowGolden struct {
	Name  string `json:"name"`
	Group string `json:"group"`
}

type annoKeyGolden struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type opsContractGolden struct {
	RegistryRows    []registryRowGolden `json:"registryRows"`
	CheckSweepOrder []string            `json:"checkSweepOrder"`
	MetricFamilies  []string            `json:"metricFamilies"`
	AnnoKeys        []annoKeyGolden     `json:"annoKeys"`
}

var goldenPath = filepath.Join("testdata", "opscontract.json")

func loadOpsContractGolden(t *testing.T) opsContractGolden {
	t.Helper()
	if *updateGolden {
		updateGoldenOnce.Do(func() {
			writeOpsContractGolden(t)
		})
	}
	raw, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read %s: %v", goldenPath, err)
	}
	var g opsContractGolden
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatalf("unmarshal %s: %v", goldenPath, err)
	}
	return g
}

func writeOpsContractGolden(t *testing.T) {
	t.Helper()
	rows := make([]registryRowGolden, 0, len(Modules))
	var sweepOrder []string
	for _, m := range Modules {
		rows = append(rows, registryRowGolden{Name: m.Name, Group: m.Group})
		if m.CheckReg != nil {
			sweepOrder = append(sweepOrder, m.CheckReg.Name)
		}
	}

	metricSet := map[string]struct{}{}
	for name := range goldenMetricNamesFromSource(t) {
		metricSet[name] = struct{}{}
	}
	for _, name := range gatherFamilies(t) {
		if strings.HasPrefix(name, "node_automation_") || strings.HasPrefix(name, "shell_operator_") {
			metricSet[name] = struct{}{}
		}
	}
	metrics := make([]string, 0, len(metricSet))
	for name := range metricSet {
		metrics = append(metrics, name)
	}
	slices.Sort(metrics)

	annos, _ := annoKeysFromAST(t)

	g := opsContractGolden{
		RegistryRows:    rows,
		CheckSweepOrder: sweepOrder,
		MetricFamilies:  metrics,
		AnnoKeys:        annos,
	}
	encoded, err := json.Marshal(g, json.Deterministic(true), jsontext.WithIndent("  "))
	if err != nil {
		t.Fatalf("marshal %s: %v", goldenPath, err)
	}
	encoded = append(encoded, '\n')
	if err := os.MkdirAll(filepath.Dir(goldenPath), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(goldenPath), err)
	}
	if err := os.WriteFile(goldenPath, encoded, 0o644); err != nil {
		t.Fatalf("write %s: %v", goldenPath, err)
	}
}

func TestGoldenRegistryRows(t *testing.T) {
	goldenRows := loadOpsContractGolden(t).RegistryRows
	if len(Modules) != len(goldenRows) {
		t.Fatalf("registry row count drifted: live=%d golden=%d (add/remove/reorder needs a conscious golden update)", len(Modules), len(goldenRows))
	}
	for i, want := range goldenRows {
		got := Modules[i]
		if got.Name != want.Name || got.Group != want.Group {
			t.Errorf("registry row %d drifted: live={%s %s} golden={%s %s} — row order IS the boot/sweep contract", i, got.Name, got.Group, want.Name, want.Group)
		}
	}
}

func gatherFamilies(t *testing.T) []string {
	t.Helper()
	mfs, err := ctrlmetrics.Registry.Gather()
	if err != nil {
		t.Fatalf("gather metrics registry: %v", err)
	}
	out := make([]string, 0, len(mfs))
	for _, mf := range mfs {
		out = append(out, mf.GetName())
	}
	slices.Sort(out)
	return out
}

func TestGoldenMetricFamilies(t *testing.T) {
	// Stability: two consecutive gathers of the live registry must
	// agree — init()-time registration is deterministic, so a
	// mismatch means nondeterministic registration crept in.
	first := gatherFamilies(t)
	second := gatherFamilies(t)
	if len(first) != len(second) {
		t.Fatalf("metric registry unstable across consecutive gathers: first=%d second=%d", len(first), len(second))
	}
	for i := range first {
		if first[i] != second[i] {
			t.Fatalf("metric registry unstable across consecutive gathers: first[%d]=%s second[%d]=%s", i, first[i], i, second[i])
		}
	}
	// Every fleet family visible at runtime must be a pinned golden
	// name — a live family absent from the golden is undeclared drift
	// (a new metric shipped without a conscious golden update). The
	// registry also carries controller-runtime's own go/process/
	// certwatcher families; those are not part of this ops contract
	// and are skipped here.
	goldenMetricFamilies := loadOpsContractGolden(t).MetricFamilies
	golden := map[string]bool{}
	for _, n := range goldenMetricFamilies {
		golden[n] = true
	}
	for _, n := range first {
		if !strings.HasPrefix(n, "node_automation_") && !strings.HasPrefix(n, "shell_operator_") {
			continue
		}
		if !golden[n] {
			t.Errorf("live metric family %q is not pinned in testdata/opscontract.json (empty-vec families are invisible to Gather, so the golden is the full static list)", n)
		}
	}
	// The golden list must match the source declarations exactly —
	// both directions — even for Vecs that hold no series in this
	// binary and are invisible to Gather: without the source walk a
	// renamed or deleted Name: opt would leave the stale golden
	// green forever (mirrors internal/envdoc's source coverage).
	declared := goldenMetricNamesFromSource(t)
	for name, path := range declared {
		if !golden[name] {
			t.Errorf("%s declares metric %q not pinned in testdata/opscontract.json — update the golden consciously", path, name)
		}
	}
	for _, n := range goldenMetricFamilies {
		if _, ok := declared[n]; !ok {
			t.Errorf("testdata/opscontract.json pins %q but no source declares it (renamed or deleted metric — update the golden consciously)", n)
		}
	}
	// A total registration regression must not pass vacuously.
	if len(first) == 0 {
		t.Fatal("live metric registry gathered zero families after importing internal/registry")
	}
}

// goldenMetricNamesFromSource collects every metric Name literal the
// non-test sources declare, keyed by declaring file, so the golden
// covers families that hold no series at gather time. Walks the
// package parent (internal/) — the only tree that declares metrics.
func goldenMetricNamesFromSource(t *testing.T) map[string]string {
	t.Helper()
	re := regexp.MustCompile(`Name:\s+"((?:node_automation|shell_operator)_[^"]+)"`)
	found := map[string]string{}
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range re.FindAllSubmatch(src, -1) {
			name := string(m[1])
			if _, dup := found[name]; !dup {
				found[name] = path
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("metric source walk failed: %v", err)
	}
	return found
}

func TestGoldenAnnoKeys(t *testing.T) {
	goldenAnnoKeys := loadOpsContractGolden(t).AnnoKeys
	ordered, liveByName := annoKeysFromAST(t)

	seen := make(map[string]bool, len(goldenAnnoKeys))
	for _, want := range goldenAnnoKeys {
		seen[want.Key] = true
		got, ok := liveByName[want.Key]
		if !ok {
			t.Errorf("golden key %s no longer exists as an exported const in internal/platform/kube/annos.go — update the golden consciously", want.Key)
			continue
		}
		if got != want.Value {
			t.Errorf("anno key %s drifted: live=%q golden=%q — external-contract values must never change", want.Key, got, want.Value)
		}
	}
	// Verify every exported string const in internal/platform/kube/annos.go
	// is pinned in testdata/opscontract.json so new keys cannot silently bypass coverage.
	for _, item := range ordered {
		if !seen[item.Key] {
			t.Errorf("exported const %s in internal/platform/kube/annos.go is missing from testdata/opscontract.json", item.Key)
		}
	}
}

// annoKeysFromAST reads every exported string const name and literal
// value directly from internal/platform/kube/annos.go via go/parser so
// TestGoldenAnnoKeys verifies values without a 190-case manual switch.
func annoKeysFromAST(t *testing.T) ([]annoKeyGolden, map[string]string) {
	t.Helper()
	fset := token.NewFileSet()
	path := filepath.Join("..", "platform", "kube", "annos.go")
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse annos.go: %v", err)
	}
	var ordered []annoKeyGolden
	byName := map[string]string{}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, ident := range vs.Names {
				if !ident.IsExported() {
					continue
				}
				if i >= len(vs.Values) {
					t.Fatalf("exported const %s in %s has no explicit value", ident.Name, path)
				}
				bl, ok := vs.Values[i].(*ast.BasicLit)
				if !ok || bl.Kind != token.STRING {
					t.Fatalf("exported const %s in %s is not a string literal (%T)", ident.Name, path, vs.Values[i])
				}
				val, err := strconv.Unquote(bl.Value)
				if err != nil {
					t.Fatalf("unquote const %s in %s: %v", ident.Name, path, err)
				}
				ordered = append(ordered, annoKeyGolden{Key: ident.Name, Value: val})
				byName[ident.Name] = val
			}
		}
	}
	return ordered, byName
}
