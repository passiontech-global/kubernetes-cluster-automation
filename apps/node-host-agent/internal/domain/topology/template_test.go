package topology

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/jinja"
)

func TestTemplateContextAndWithProbeReachableImmutable(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("defaults.yaml", "interdc_nebula_enabled: true\ninterdc_nebula_port: 45670\ninterdc_nebula_mtu: 1300\ninterdc_nebula_table_pub: 100\ninterdc_nebula_table_marker: 101\n")
	mustWrite("cluster.yaml", "cp_endpoint: api.example.com\napi_lb_vip_ip: 203.0.113.10\n")
	mustWrite("interdc_nodes.yaml", `node-a:
  name: a
  ip: 10.0.1.10
  site: s1
  hub: true
node-b:
  name: b
  ip: 10.0.2.20
  site: s2
`)
	mustWrite("interdc_dns_zone.yaml", "zone: mesh.internal\nttl: 60\n")

	top, err := Load(Config{VarsDir: dir, NodeName: "node-b"})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	view := top.TemplateContext(TemplateOptions{
		Hostname:         "node-b",
		Fail2banIgnoreIP: "127.0.0.1/8 ::1",
	})
	baseMap := view.ToMap()
	if got := baseMap["api_lb_probe_reachable"].(*jinja.List); len(got.V) != 0 {
		t.Fatalf("base api_lb_probe_reachable = %v, want empty", got.V)
	}
	if facts, ok := baseMap["ansible_facts"].(map[string]any); !ok || facts["hostname"] != "node-b" {
		t.Fatalf("ansible_facts = %#v", baseMap["ansible_facts"])
	}
	if serial := baseMap["interdc_hub_zone_serial"].(int64); serial != top.ZoneSerial() {
		t.Fatalf("serial = %d, want %d", serial, top.ZoneSerial())
	}

	probed := view.WithProbeReachable([]string{"api_far"})
	probedMap := probed.ToMap()
	if got := probedMap["api_lb_probe_reachable"].(*jinja.List); len(got.V) != 1 || got.V[0] != "api_far" {
		t.Fatalf("probed api_lb_probe_reachable = %v, want [api_far]", got.V)
	}
	// Base view and previously materialized map must stay untouched.
	if got := view.ToMap()["api_lb_probe_reachable"].(*jinja.List); len(got.V) != 0 {
		t.Fatalf("WithProbeReachable mutated base view: %v", got.V)
	}
	if got := baseMap["api_lb_probe_reachable"].(*jinja.List); len(got.V) != 0 {
		t.Fatalf("WithProbeReachable mutated baseMap: %v", got.V)
	}
	// Default direct TCP ports when unset.
	ports := baseMap["nebula_direct_tcp_ports"].(*jinja.List).V
	var portStrs []string
	for _, p := range ports {
		portStrs = append(portStrs, p.(string))
	}
	if !slices.Equal(portStrs, []string{"22", "6443", "8132", "9443", "39901"}) {
		t.Fatalf("nebula_direct_tcp_ports = %v", portStrs)
	}
}

func TestTemplateContextRejectsReservedNebulaTables(t *testing.T) {
	dir := t.TempDir()
	mustWrite := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("defaults.yaml", "interdc_nebula_enabled: true\ninterdc_nebula_table_pub: 254\ninterdc_nebula_table_marker: main\n")
	mustWrite("cluster.yaml", "{}\n")
	mustWrite("interdc_nodes.yaml", "node-a:\n  name: a\n  ip: 10.0.1.10\n  site: s1\n")
	mustWrite("interdc_dns_zone.yaml", "zone: mesh.internal\n")
	top, err := Load(Config{VarsDir: dir, NodeName: "node-a"})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	m := top.TemplateContext(TemplateOptions{}).ToMap()
	if m["interdc_nebula_table_pub"] != "" {
		t.Fatalf("reserved table pub leaked into TemplateView: %#v", m["interdc_nebula_table_pub"])
	}
	if m["interdc_nebula_table_marker"] != "" {
		t.Fatalf("reserved table marker leaked into TemplateView: %#v", m["interdc_nebula_table_marker"])
	}
}
