package topology

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestDerivePodCIDRSubnetsAndSameSiteRoutes(t *testing.T) {
	dir := t.TempDir()
	nodes := `
node-a:
  name: datahub_01
  ip: "103.186.101.23"
  site: datahub
  marker_octet: 11
  pod_cidr: "10.242.11.0/24"
  overlay: nebula
node-b:
  name: datahub_02
  ip: "103.186.101.22"
  site: datahub
  marker_octet: 12
  pod_cidr: "10.242.12.0/24"
  overlay: nebula
node-c:
  name: lanit_04
  ip: "160.25.209.75"
  site: lanit
  marker_octet: 14
  pod_cidr: "10.242.14.0/24"
  overlay: nebula
`
	files := map[string]string{
		"interdc_nodes.yaml":    nodes,
		"defaults.yaml":         "interdc_nebula_enabled: true\ninterdc_overlay_default: nebula\ninterdc_marker_base: 172.29.0\n",
		"cluster.yaml":          "{}\n",
		"interdc_dns_zone.yaml": "{}\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	topo, err := Load(Config{VarsDir: dir, NodeName: "node-a"})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(topo.Errors) != 0 {
		t.Fatalf("unexpected topology errors: %v", topo.Errors)
	}
	if topo.PodCIDR != "10.242.11.0/24" {
		t.Fatalf("PodCIDR = %q, want 10.242.11.0/24", topo.PodCIDR)
	}
	if !slices.Contains(topo.CertSubnets, "10.242.11.0/24") {
		t.Fatalf("CertSubnets = %v, missing self pod_cidr", topo.CertSubnets)
	}
	wantPodRoutes := []UnsafeRoute{
		{Route: "10.242.12.0/24", Via: "172.29.0.12", Metric: 100},
		{Route: "10.242.14.0/24", Via: "172.29.0.14", Metric: 100},
	}
	if !slices.Equal(topo.PodCIDRRoutes, wantPodRoutes) {
		t.Fatalf("PodCIDRRoutes = %+v, want %+v (including same-site node-b)", topo.PodCIDRRoutes, wantPodRoutes)
	}
	for _, pr := range wantPodRoutes {
		if !slices.Contains(topo.UnsafeRoutes, pr) {
			t.Fatalf("UnsafeRoutes = %+v, missing %+v", topo.UnsafeRoutes, pr)
		}
	}
}

func TestDerivePodCIDRRejectsDefaultPrefix(t *testing.T) {
	dir := t.TempDir()
	nodes := `
node-a:
  name: datahub_01
  ip: "103.186.101.23"
  site: datahub
  marker_octet: 11
  pod_cidr: "0.0.0.0/0"
  overlay: nebula
node-b:
  name: datahub_02
  ip: "103.186.101.22"
  site: datahub
  marker_octet: 12
  pod_cidr: "0.0.0.0/0"
  overlay: nebula
`
	files := map[string]string{
		"interdc_nodes.yaml":    nodes,
		"defaults.yaml":         "interdc_nebula_enabled: true\ninterdc_overlay_default: nebula\ninterdc_marker_base: 172.29.0\n",
		"cluster.yaml":          "{}\n",
		"interdc_dns_zone.yaml": "{}\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	topo, err := Load(Config{VarsDir: dir, NodeName: "node-a"})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if topo.PodCIDR != "" {
		t.Fatalf("PodCIDR = %q, want empty for 0.0.0.0/0", topo.PodCIDR)
	}
	if len(topo.PodCIDRRoutes) != 0 {
		t.Fatalf("PodCIDRRoutes = %+v, want empty for 0.0.0.0/0", topo.PodCIDRRoutes)
	}
	for _, r := range topo.UnsafeRoutes {
		if r.Route == "0.0.0.0/0" {
			t.Fatalf("UnsafeRoutes leaked default prefix: %+v", topo.UnsafeRoutes)
		}
	}
	if len(topo.Errors) < 2 {
		t.Fatalf("Errors = %v, want errors for both self and peer 0.0.0.0/0", topo.Errors)
	}
}
