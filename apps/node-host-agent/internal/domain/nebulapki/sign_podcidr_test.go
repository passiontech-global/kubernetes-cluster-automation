// sign_podcidr_test.go — regression test for P1 #7: BuildSignJobs must NOT
// grant the "relay" group to a worker that only has pod_cidr and no relay.
package nebulapki

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/domain/topology"
)

func TestBuildSignJobsPodCIDRWithoutRelayDoesNotGrantRelayGroup(t *testing.T) {
	varsDir := t.TempDir()
	defaultsYAML := `interdc_marker_base: "172.29.0"
ssh_default_user: "root"
`
	nodesYAML := `worker-a:
  name: worker_a
  site: datahub
  ip: 198.51.100.11
  marker_octet: 11
  pod_cidr: 10.244.1.0/24
  nebula_key: "AAAA1111"
relay-b:
  name: relay_b
  site: datahub
  ip: 198.51.100.12
  marker_octet: 12
  pod_cidr: 10.244.2.0/24
  relay:
    - ip: 203.0.113.5
  nebula_key: "BBBB2222"
`
	if err := os.WriteFile(filepath.Join(varsDir, "defaults.yaml"), []byte(defaultsYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(varsDir, "cluster.yaml"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(varsDir, "interdc_nodes.yaml"), []byte(nodesYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	top, err := topology.Load(topology.Config{VarsDir: varsDir, NodeName: "worker-a"})
	if err != nil {
		t.Fatalf("topology.Load: %v", err)
	}
	jobs, err := BuildSignJobs(top, "")
	if err != nil {
		t.Fatalf("BuildSignJobs: %v", err)
	}
	byName := map[string]SignJob{}
	for _, j := range jobs {
		byName[j.Hostname] = j
	}

	worker := byName["worker-a"]
	if slices.Contains(worker.Groups, "relay") {
		t.Fatalf("worker-a with pod_cidr and NO relay must NOT have relay group: %v", worker.Groups)
	}
	if !slices.Equal(worker.Groups, []string{"site-datahub"}) {
		t.Fatalf("worker-a groups = %v, want [site-datahub]", worker.Groups)
	}

	relay := byName["relay-b"]
	if !slices.Contains(relay.Groups, "relay") {
		t.Fatalf("relay-b with relay entry must include relay group: %v", relay.Groups)
	}
}
