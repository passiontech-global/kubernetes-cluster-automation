package hostconfig

import (
	"os"
	"path/filepath"
	"testing"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
)

func seedProcPortSysctls(t *testing.T, procRoot, localRange, reserved string) {
	t.Helper()
	dir := filepath.Join(procRoot, "sys", "net", "ipv4")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ip_local_port_range"), []byte(localRange+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ip_local_reserved_ports"), []byte(reserved+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestAuditNodePortOverlap(t *testing.T) {
	t.Run("default_range_with_reserved_ports_is_clean", func(t *testing.T) {
		vars := writeVarsDir(t, "{}\n")
		hr := t.TempDir()
		procRoot := filepath.Join(hr, "proc")
		seedProcPortSysctls(t, procRoot, "10240 65535", "10248-10260,30000-32767")

		// Seed controller unit + default k0s.yaml.
		hostWrite(t, &Reconciler{cfg: Config{HostRoot: hr}}, "/etc/systemd/system/k0scontroller.service", "[Unit]\n")
		hostWrite(t, &Reconciler{cfg: Config{HostRoot: hr}}, "/etc/k0s/k0s.yaml", "spec:\n  api:\n    extraArgs:\n      service-node-port-range: 30000-32767\n")

		r, err := New(Config{
			NodeName:           "ctrl-1",
			HostRoot:           hr,
			ProcRoot:           procRoot,
			VarsDir:            vars,
			NebulaCertsDir:     t.TempDir(),
			WatchdogScriptsDir: t.TempDir(),
			Runner:             newScripted(nil, nil),
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := loadCyc(t, r, vars, "ctrl-1")
		c.auditNodePortOverlap()
		if got := promtest.ToFloat64(r.portOverlap); got != 0 {
			t.Fatalf("portOverlap=%v want 0 for default range", got)
		}
		if c.errs != 0 {
			t.Fatalf("audit must be observe-only (errs=%d)", c.errs)
		}
	})

	t.Run("non_default_nodeport_overlapping_ephemeral_without_reservation_flagged", func(t *testing.T) {
		vars := writeVarsDir(t, "{}\n")
		hr := t.TempDir()
		procRoot := filepath.Join(hr, "proc")
		seedProcPortSysctls(t, procRoot, "10240 65535", "30000-32767")

		r, err := New(Config{
			NodeName:           "ctrl-1",
			HostRoot:           hr,
			ProcRoot:           procRoot,
			VarsDir:            vars,
			NebulaCertsDir:     t.TempDir(),
			WatchdogScriptsDir: t.TempDir(),
			Runner:             newScripted(nil, nil),
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, "/etc/systemd/system/k0scontroller.service", "[Unit]\n")
		hostWrite(t, r, "/etc/k0s/k0s.yaml", "spec:\n  api:\n    extraArgs:\n      service-node-port-range: 28000-32767\n")

		c := loadCyc(t, r, vars, "ctrl-1")
		c.auditNodePortOverlap()
		if got := promtest.ToFloat64(r.portOverlap); got != 1 {
			t.Fatalf("portOverlap=%v want 1 when 28000-29999 unreserved", got)
		}
		if c.errs != 0 {
			t.Fatalf("observe-only audit must never increment errs, got %d", c.errs)
		}
		// Must NOT mutate sysctl file on disk.
		raw, _ := os.ReadFile(filepath.Join(procRoot, "sys", "net", "ipv4", "ip_local_reserved_ports"))
		if string(raw) != "30000-32767\n" {
			t.Fatalf("audit mutated reserved ports sysctl: %q", string(raw))
		}
	})

	t.Run("cilium_snat_overlap_flagged_even_on_worker_vars", func(t *testing.T) {
		vars := writeVarsDir(t, "service_node_port_range: 30000-32767\ncilium_bpf_snat_port_range: 32000-60000\n")
		hr := t.TempDir()
		procRoot := filepath.Join(hr, "proc")
		seedProcPortSysctls(t, procRoot, "10240 65535", "30000-32767")

		r, err := New(Config{
			NodeName:           "worker-1",
			HostRoot:           hr,
			ProcRoot:           procRoot,
			VarsDir:            vars,
			NebulaCertsDir:     t.TempDir(),
			WatchdogScriptsDir: t.TempDir(),
			Runner:             newScripted(nil, nil),
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := loadCyc(t, r, vars, "worker-1")
		c.auditNodePortOverlap()
		if got := promtest.ToFloat64(r.portOverlap); got != 1 {
			t.Fatalf("portOverlap=%v want 1 on Cilium SNAT overlap", got)
		}
		if c.errs != 0 {
			t.Fatalf("errs=%d want 0", c.errs)
		}
	})

	t.Run("k0smotron_child_worker_without_k0s_yaml_clean_noop", func(t *testing.T) {
		vars := writeVarsDir(t, "{}\n")
		hr := t.TempDir()
		procRoot := filepath.Join(hr, "proc")
		seedProcPortSysctls(t, procRoot, "10240 65535", "30000-32767")

		// Seed only k0sworker.service (no k0scontroller.service), and NO /etc/k0s/k0s.yaml!
		r, err := New(Config{
			NodeName:           "child-worker-1",
			HostRoot:           hr,
			ProcRoot:           procRoot,
			VarsDir:            vars,
			NebulaCertsDir:     t.TempDir(),
			WatchdogScriptsDir: t.TempDir(),
			Runner:             newScripted(nil, nil),
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		hostWrite(t, r, "/etc/systemd/system/k0sworker.service", "[Unit]\n")

		c := loadCyc(t, r, vars, "child-worker-1")
		c.auditNodePortOverlap()
		if got := promtest.ToFloat64(r.portOverlap); got != 0 {
			t.Fatalf("portOverlap=%v want 0 on child worker", got)
		}
		if c.errs != 0 {
			t.Fatalf("child worker missing /etc/k0s/k0s.yaml must NOT error, got errs=%d", c.errs)
		}
	})
}
