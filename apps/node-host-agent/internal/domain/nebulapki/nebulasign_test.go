package nebulapki

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/topology"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/jinja"
)

// --- sign-job derivation + pubkey normalization ---

func TestStripPubArmor(t *testing.T) {
	bare := "QUJDREVGRw=="
	if got := StripPubArmor(bare); got != bare {
		t.Fatalf("bare pubkey mangled: %q", got)
	}
	pem := "-----BEGIN NEBULA X25519 PUBLIC KEY-----\n" + bare +
		"\n-----END NEBULA X25519 PUBLIC KEY-----\n"
	if got := StripPubArmor(pem); got != bare {
		t.Fatalf("PEM strip=%q want %q", got, bare)
	}
	// Multi-line base64 joins.
	multi := "-----BEGIN NEBULA X25519 PUBLIC KEY-----\nQUJD\nREVGRw==\n-----END NEBULA X25519 PUBLIC KEY-----\n"
	if got := StripPubArmor(multi); got != bare {
		t.Fatalf("multiline PEM strip=%q want %q", got, bare)
	}
}

func TestBuildSignJobs(t *testing.T) {
	dir := t.TempDir()
	writeVars := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name),
			[]byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeVars("defaults.yaml",
		"interdc_nebula_enabled: true\ninterdc_marker_base: \"172.29.0\"\n")
	writeVars("cluster.yaml", "interdc_ssh_default_user: admin\n")
	writeVars("interdc_nodes.yaml", `hub-a:
  name: hub-a
  ip: 10.0.0.1
  marker_octet: 3
  pod_cidr: 10.242.11.0/24
  nebula_key: UHViQQ==
  relay:
    - ip: 203.0.113.5
    - 198.51.100.9
node-b:
  name: node-b
  ip: 10.0.0.2
  ssh_user: ops
  ssh_proxyjump: admin@203.0.113.1
`)

	topo, err := topology.Load(topology.Config{VarsDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	jobs, err := BuildSignJobs(topo, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 2 {
		t.Fatalf("jobs=%d want 2", len(jobs))
	}
	a, b := jobs[0], jobs[1]
	if a.IPCIDR != "172.29.0.3/24" {
		t.Fatalf("hub-a marker=%q want 172.29.0.3/24 (marker_octet)", a.IPCIDR)
	}
	// Subnets: ip/32 + pod_cidr + both relay ips/32, unique+sorted+csv.
	if a.Subnets != "10.0.0.1/32,10.242.11.0/24,198.51.100.9/32,203.0.113.5/32" {
		t.Fatalf("hub-a subnets=%q", a.Subnets)
	}
	if a.Pub != "UHViQQ==" {
		t.Fatalf("hub-a pub=%q want registry nebula_key", a.Pub)
	}
	// node-b: no marker_octet → last octet of ip; ssh chain resolved.
	if b.IPCIDR != "172.29.0.2/24" {
		t.Fatalf("node-b marker=%q want 172.29.0.2/24", b.IPCIDR)
	}
	if b.SSHUser != "ops" || b.ProxyJump != "admin@203.0.113.1" {
		t.Fatalf("node-b ssh=%q jump=%q", b.SSHUser, b.ProxyJump)
	}
	if b.Pub != "" {
		t.Fatalf("node-b pub=%q want empty (SSH fetch path)", b.Pub)
	}

	// --node filters by registry key.
	jobs, err = BuildSignJobs(topo, "node-b")
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 || jobs[0].Hostname != "node-b" {
		t.Fatalf("--node filter jobs=%v", jobs)
	}
	if _, err := BuildSignJobs(topo, "nope"); err == nil {
		t.Fatal("unknown --node want error")
	}
}

func TestBuildSignJobsCIDRRelays(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"defaults.yaml": "interdc_nebula_enabled: true\ninterdc_marker_base: \"172.29.0\"\n",
		"cluster.yaml":  "",
		"interdc_nodes.yaml": `hub-a:
  name: hub_a
  ip: 10.0.0.1
  marker_octet: 3
  nebula_key: UHViQQ==
  relay:
    - ip: 10.20.0.5/24
    - 198.51.100.9
    - 203.0.113.0/25
`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	topo, err := topology.Load(topology.Config{VarsDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	jobs, err := BuildSignJobs(topo, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 {
		t.Fatalf("jobs=%d want 1", len(jobs))
	}
	want := "10.0.0.1/32,10.20.0.0/24,198.51.100.9/32,203.0.113.0/25"
	if jobs[0].Subnets != want {
		t.Fatalf("Subnets = %q, want %q", jobs[0].Subnets, want)
	}
}

func TestBuildSignJobsOverlayFilterJinjaGroupsCIDRIPAndLoadErrors(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"defaults.yaml": "interdc_nebula_enabled: true\ninterdc_marker_base: \"172.29.0\"\ninterdc_overlay_default: nebula\n",
		"cluster.yaml":  "",
		"interdc_nodes.yaml": `neb-cidr:
  name: neb_cidr
  ip: 10.0.1.42/32
  nebula_key: UHViQQ==
  site: dc1
wg-node:
  name: wg_node
  overlay: wireguard
  ip: 10.0.1.99
  site: dc2
`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	topo, err := topology.Load(topology.Config{VarsDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	// Inject explicit groups as *jinja.List (as produced by Jinja template evaluation).
	if raw, ok := topo.Nodes.Get("neb-cidr"); ok {
		if om, ok := raw.(*jinja.OMap); ok {
			om.Set("groups", &jinja.List{V: []any{"custom-a", "custom-b"}})
		}
	}

	jobs, err := BuildSignJobs(topo, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 || jobs[0].Hostname != "neb-cidr" {
		t.Fatalf("expected non-nebula overlay node to be skipped, got jobs=%+v", jobs)
	}
	if jobs[0].IPCIDR != "172.29.0.42/24" {
		t.Fatalf("CIDR ip octet fallback mangled IPCIDR=%q want 172.29.0.42/24", jobs[0].IPCIDR)
	}
	if !slices.Equal(jobs[0].Groups, []string{"custom-a", "custom-b"}) {
		t.Fatalf("jinja.List groups dropped: got=%v want [custom-a custom-b]", jobs[0].Groups)
	}

	// Sign must fail when topology.Load reports non-fatal t.Errors (e.g. corrupt YAML).
	binDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(binDir, "nebula-cert"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	badVars := t.TempDir()
	caDir := t.TempDir()
	for _, f := range []string{"ca.crt", "ca.key"} {
		_ = os.WriteFile(filepath.Join(caDir, f), []byte("stub"), 0o600)
	}
	_ = os.WriteFile(filepath.Join(badVars, "defaults.yaml"), []byte(":\n  bad: [unclosed\n"), 0o644)
	err = Sign(context.Background(), SignConfig{VarsDir: badVars, CaDir: caDir})
	if err == nil || !strings.Contains(err.Error(), "load vars") {
		t.Fatalf("Sign err=%v, want load vars error on topology.Errors", err)
	}
}
