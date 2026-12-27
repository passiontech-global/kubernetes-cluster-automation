package health_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var (
	promMetricIdentRe = regexp.MustCompile(`\b((?:apiserver|etcd|otelcol|cilium|konnectivity)_[a-z0-9_]+|DCGM_FI_[A-Z0-9_]+)\b`)
	promByClauseRe    = regexp.MustCompile(`\b(?:by|without)\s*\([^)]*\)`)
	promSelectorRe    = regexp.MustCompile(`([a-z_][a-z0-9_]*)\s*\{([^}]*)\}`)
	promLabelMatchRe  = regexp.MustCompile(`([a-z_][a-z0-9_]*)\s*(=~|=|!=|!~)\s*"([^"]*)"`)
)

func TestPromQLRealSchemaContractsAST(t *testing.T) {
	t.Parallel()

	fset := token.NewFileSet()
	type querySite struct {
		file  string
		line  int
		query string
	}
	var sites []querySite

	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}

		// Collect package/file string constants for simple concatenation resolution.
		strConsts := map[string]string{}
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
				for i, name := range vs.Names {
					if i < len(vs.Values) {
						if v, ok := evalStringExpr(vs.Values[i], strConsts); ok {
							strConsts[name.Name] = v
						}
					}
				}
			}
		}

		seenLine := map[int]string{}
		record := func(pos token.Pos, q string) {
			if !promMetricIdentRe.MatchString(q) {
				return
			}
			line := fset.Position(pos).Line
			if seenLine[line] == q {
				return
			}
			seenLine[line] = q
			sites = append(sites, querySite{file: p, line: line, query: q})
		}

		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.ValueSpec:
				for i, val := range x.Values {
					name := ""
					if i < len(x.Names) {
						name = x.Names[i].Name
					}
					if !strings.Contains(strings.ToLower(name), "query") {
						continue
					}
					if q, ok := evalStringExpr(val, strConsts); ok {
						record(val.Pos(), q)
					}
				}
			case *ast.KeyValueExpr:
				if id, ok := x.Key.(*ast.Ident); ok && id.Name == "Query" {
					if q, ok := evalStringExpr(x.Value, strConsts); ok {
						record(x.Value.Pos(), q)
					}
				}
			case *ast.CallExpr:
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "PromQuery" && len(x.Args) >= 2 {
					if q, ok := evalStringExpr(x.Args[1], strConsts); ok {
						record(x.Args[1].Pos(), q)
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk internal/health: %v", err)
	}

	familyHits := map[string]int{}
	for _, s := range sites {
		metrics := extractPromQLMetrics(s.query)
		for _, m := range metrics {
			fam, _, _ := strings.Cut(m, "_")
			familyHits[fam]++
		}
		for _, issue := range checkPromQLRealSchema(s.query, metrics) {
			t.Errorf("%s:%d: %s", s.file, s.line, issue)
		}
	}

	for _, fam := range []string{"apiserver", "etcd", "otelcol", "cilium", "konnectivity"} {
		if familyHits[fam] == 0 {
			t.Fatalf("expected >=1 extracted PromQL query for %s_*, got 0", fam)
		}
	}
}

func TestPromQLRealSchemaContractDetector(t *testing.T) {
	t.Parallel()

	badQueries := []string{
		`histogram_quantile(0.99, sum by (le) (rate(apiserver_request_duration_seconds_bucket{verb=~"PUT|PATCH|CREATE",code=~"2.."}[5m])))`,
		`sum(rate(apiserver_request_total{verb=~"PUT|PATCH|CREATE"}[5m]))`,
		`sum by (namespace) (rate(apiserver_response_sizes_bytes_sum[5m]))`,
		`sum by (namespace, pod) (otelcol_exporter_queue_size) / clamp_min(sum by (namespace, pod) (otelcol_exporter_queue_capacity), 1) > 0.9`,
		`cilium_operator_ipam_used_ips`,
		`konnectivity_network_proxy_agent_open_server_connections`,
		`etcd_nonexistent_metric_total`,
		`time() - max by (node) (timestamp(DCGM_FI_DEV_GPU_TEMP)) > 300`,
	}
	for _, q := range badQueries {
		if issues := checkPromQLRealSchema(q, extractPromQLMetrics(q)); len(issues) == 0 {
			t.Fatalf("expected schema violation for %q, got none", q)
		}
	}
}

func extractPromQLMetrics(q string) []string {
	stripped := promByClauseRe.ReplaceAllString(q, "")
	stripped = promSelectorRe.ReplaceAllString(stripped, "$1{}")
	return promMetricIdentRe.FindAllString(stripped, -1)
}

func evalStringExpr(expr ast.Expr, consts map[string]string) (string, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind != token.STRING {
			return "", false
		}
		v, err := strconv.Unquote(e.Value)
		if err != nil {
			return "", false
		}
		return v, true
	case *ast.Ident:
		v, ok := consts[e.Name]
		return v, ok
	case *ast.ParenExpr:
		return evalStringExpr(e.X, consts)
	case *ast.BinaryExpr:
		if e.Op != token.ADD {
			return "", false
		}
		l, okL := evalStringExpr(e.X, consts)
		r, okR := evalStringExpr(e.Y, consts)
		if !okL || !okR {
			return "", false
		}
		return l + r, true
	default:
		return "", false
	}
}

var (
	allowedEtcdMetrics = map[string]bool{
		"etcd_mvcc_db_total_size_in_bytes":             true,
		"etcd_mvcc_db_total_size_in_use_in_bytes":      true,
		"etcd_server_quota_backend_bytes":              true,
		"etcd_disk_wal_fsync_duration_seconds_bucket":  true,
		"etcd_server_leader_changes_seen_total":        true,
		"etcd_server_has_leader":                       true,
		"etcd_server_is_learner":                       true,
		"etcd_server_has_alarm":                        true,
		"etcd_debugging_mvcc_db_compaction_keys_total": true,
	}
	allowedOtelcolMetrics = map[string]bool{
		"otelcol_processor_refused_spans_total":            true,
		"otelcol_processor_refused_metric_points_total":    true,
		"otelcol_processor_refused_log_records_total":      true,
		"otelcol_exporter_queue_size":                      true,
		"otelcol_exporter_queue_capacity":                  true,
		"otelcol_exporter_send_failed_spans_total":         true,
		"otelcol_exporter_send_failed_metric_points_total": true,
		"otelcol_exporter_send_failed_log_records_total":   true,
	}
	allowedCiliumMetrics = map[string]bool{
		"cilium_drop_count_total":                              true,
		"cilium_clustermesh_remote_clusters":                   true,
		"cilium_bpf_map_ops_total":                             true,
		"cilium_endpoint_regeneration_total":                   true,
		"cilium_unreachable_health_endpoints":                  true,
		"cilium_operator_ipam_used_ips":                        true,
		"cilium_operator_ipam_available_ips":                   true,
		"cilium_bpf_map_pressure":                              true,
		"cilium_datapath_conntrack_gc_duration_seconds_bucket": true,
	}
	allowedKonnectivityMetrics = map[string]bool{
		"konnectivity_network_proxy_agent_open_server_connections":    true,
		"konnectivity_network_proxy_server_ready_backend_connections": true,
	}
)

func checkPromQLRealSchema(q string, metrics []string) []string {
	var issues []string

	// 1. Validate metric names against documented real schemas.
	for _, m := range metrics {
		switch {
		case strings.HasPrefix(m, "etcd_"):
			if !allowedEtcdMetrics[m] {
				issues = append(issues, "undocumented etcd metric "+m+" in "+q)
			}
		case strings.HasPrefix(m, "otelcol_"):
			if !allowedOtelcolMetrics[m] {
				issues = append(issues, "undocumented otelcol metric "+m+" in "+q)
			}
		case strings.HasPrefix(m, "cilium_"):
			if !allowedCiliumMetrics[m] {
				issues = append(issues, "undocumented cilium metric "+m+" in "+q)
			}
		case strings.HasPrefix(m, "konnectivity_"):
			if !allowedKonnectivityMetrics[m] {
				issues = append(issues, "undocumented konnectivity metric "+m+" in "+q)
			}
		}
	}

	// 2. apiserver_* invariants (C2, H1).
	if strings.Contains(q, "apiserver_response_sizes_bytes_sum") && !strings.Contains(q, "apiserver_response_sizes_sum") {
		issues = append(issues, "apiserver_response_sizes_bytes_sum must pair with stock apiserver_response_sizes_sum: "+q)
	}
	for _, sel := range promSelectorRe.FindAllStringSubmatch(q, -1) {
		metric, body := sel[1], sel[2]
		for _, lm := range promLabelMatchRe.FindAllStringSubmatch(body, -1) {
			label, val := lm[1], lm[3]
			if metric == "apiserver_request_duration_seconds_bucket" {
				if label == "code" || label == "client" || label == "user" {
					issues = append(issues, metric+" has no "+label+" label on stock kube-apiserver: "+q)
				}
			}
			if strings.HasPrefix(metric, "apiserver_request_") && label == "verb" && strings.Contains(val, "CREATE") {
				issues = append(issues, "kube-apiserver emits verb=\"POST\", never \"CREATE\": "+q)
			}
		}
	}

	// 3. otelcol_* invariants (M34).
	if strings.Contains(q, "otelcol_exporter_queue_size") {
		if strings.Contains(q, "sum by (") {
			issues = append(issues, "otelcol_exporter_queue_size must not sum across exporters without preserving exporter: "+q)
		}
		if strings.Contains(q, "clamp_min") {
			issues = append(issues, "otelcol_exporter_queue_capacity should guard division with `> 0` instead of clamp_min: "+q)
		}
	}

	// 4. cilium_* invariants (M17).
	for _, m := range []string{"cilium_operator_ipam_used_ips", "cilium_operator_ipam_available_ips"} {
		if strings.Contains(q, m) && !strings.Contains(q, "max by (target_node)") {
			issues = append(issues, m+" must aggregate with `max by (target_node)` for HA cilium-operator: "+q)
		}
	}

	// 5. konnectivity_* invariants (M22).
	if strings.Contains(q, "konnectivity_network_proxy_agent_open_server_connections") {
		if !strings.Contains(q, `namespace="kube-system"`) || !strings.Contains(q, "max by (pod)") {
			issues = append(issues, "konnectivity_network_proxy_agent_open_server_connections must scope namespace=\"kube-system\" and aggregate `max by (pod)`: "+q)
		}
	}

	// 6. DCGM staleness invariants (W3 #9 M3): must use last_over_time lookback
	// and preserve Hostname/instance labels for stock dcgm-exporter.
	if strings.Contains(q, "DCGM_FI_DEV_GPU_TEMP") {
		if !strings.Contains(q, "last_over_time(") {
			issues = append(issues, "DCGM_FI_DEV_GPU_TEMP staleness query must use last_over_time(...) to exceed Prometheus 5m lookback-delta: "+q)
		}
		if !strings.Contains(q, "Hostname") || !strings.Contains(q, "instance") {
			issues = append(issues, "DCGM_FI_DEV_GPU_TEMP staleness query must preserve Hostname and instance labels: "+q)
		}
	}
	return issues
}
