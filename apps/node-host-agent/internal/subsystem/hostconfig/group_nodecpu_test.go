// group_nodecpu_test.go — T8/T10 coverage: the wait-for-nodeip
// drop-in on plain workers, its absence on lighthouses, the CPU
// weight/quota drop-ins with best-effort live set-property (failure
// warn-only), and the un-found-registry skip.
package hostconfig

import (
	"strings"
	"testing"
)

// TestNodeCPUWorkerDropins — a plain worker gets the neb1 wait
// ExecStartPre, the CPUWeight drop-in, and the live set-property.
func TestNodeCPUWorkerDropins(t *testing.T) {
	vars := writeVarsDir(t, `critical_cpu_weight: 750
interdc_nebula_cpu_quota: 180%
`)
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/etc/systemd/system/k0sworker.service",
		"[Service]\nExecStart=/usr/bin/k0s worker\n")
	c := loadCyc(t, r, vars, "node-b")
	c.groupNodeCPU()

	wait := hostRead(t, r, "/etc/systemd/system/k0sworker.service.d/20-wait-nodeip.conf")
	if !strings.Contains(wait, "After=nebula@interdc.service") ||
		!strings.Contains(wait, "ip addr show dev neb1") {
		t.Fatalf("wait-nodeip drop-in wrong:\n%s", wait)
	}
	w := hostRead(t, r, "/etc/systemd/system/k0sworker.service.d/30-cpu-weight.conf")
	if !strings.Contains(w, "CPUWeight=750") {
		t.Fatalf("worker CPU weight wrong:\n%s", w)
	}
	for _, call := range []string{
		"systemctl set-property k0sworker.service CPUWeight=750",
		"systemctl set-property nebula@interdc.service CPUQuota=180%",
	} {
		if len(sr.CallsMatching(call)) == 0 {
			t.Fatalf("live set-property missing %q: %v", call, sr.Calls())
		}
	}
	q := hostRead(t, r, "/etc/systemd/system/nebula@interdc.service.d/10-cpu-quota.conf")
	if !strings.Contains(q, "CPUQuota=180%") {
		t.Fatalf("nebula quota wrong:\n%s", q)
	}
	if c.errs != 0 {
		t.Fatalf("happy nodecpu converge counted errors: %d", c.errs)
	}
}

// TestNodeCPULighthouseWorkerGetsWaitDropin — a worker that is also a
// Nebula lighthouse (hub: true) still waits for neb1 before k0sworker
// binds --node-ip when interdc_nebula_enabled is true.
func TestNodeCPULighthouseWorkerGetsWaitDropin(t *testing.T) {
	vars := writeVarsDir(t, "")
	patchVarsFile(t, vars, "interdc_nodes.yaml", `worker-lh:
  name: wl
  ip: 10.0.1.10
  site: s1
  hub: true
`)
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "worker-lh", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/etc/systemd/system/k0sworker.service",
		"[Service]\nExecStart=/usr/bin/k0s worker\n")
	c := loadCyc(t, r, vars, "worker-lh")
	if !c.t.AmLighthouse {
		t.Fatal("worker-lh expected AmLighthouse=true")
	}
	c.groupNodeCPU()
	wait := hostRead(t, r, "/etc/systemd/system/k0sworker.service.d/20-wait-nodeip.conf")
	if !strings.Contains(wait, "After=nebula@interdc.service") ||
		!strings.Contains(wait, "ip addr show dev neb1") {
		t.Fatalf("wait-nodeip drop-in missing/wrong on lighthouse worker:\n%s", wait)
	}
	if !hostExists(r, "/etc/systemd/system/k0sworker.service.d/30-cpu-weight.conf") {
		t.Fatal("CPU weight drop-in missing on a lighthouse worker")
	}
	if c.errs != 0 {
		t.Fatalf("lighthouse worker nodecpu counted errors: %d", c.errs)
	}
}

// TestNodeCPUNebulaDisabledSkipsWaitDropin — when interdc_nebula_enabled
// is false (e.g. passiontech-k0smotron), workers do not wait on neb1.
func TestNodeCPUNebulaDisabledSkipsWaitDropin(t *testing.T) {
	vars := writeVarsDir(t, "interdc_nebula_enabled: false\n")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/etc/systemd/system/k0sworker.service",
		"[Service]\nExecStart=/usr/bin/k0s worker\n")
	c := loadCyc(t, r, vars, "node-b")
	c.groupNodeCPU()
	if hostExists(r, "/etc/systemd/system/k0sworker.service.d/20-wait-nodeip.conf") {
		t.Fatal("wait-nodeip drop-in written despite interdc_nebula_enabled: false")
	}
	if !hostExists(r, "/etc/systemd/system/k0sworker.service.d/30-cpu-weight.conf") {
		t.Fatal("CPU weight drop-in missing when nebula disabled")
	}
}

// TestNodeCPUNebulaDisabledRemovesStaleWaitDropin verifies that turning
// interdc_nebula_enabled to false removes a pre-existing 20-wait-nodeip.conf
// and calls daemon-reload only when removal actually changed disk state.
func TestNodeCPUNebulaDisabledRemovesStaleWaitDropin(t *testing.T) {
	vars := writeVarsDir(t, "interdc_nebula_enabled: false\n")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/etc/systemd/system/k0sworker.service",
		"[Service]\nExecStart=/usr/bin/k0s worker\n")
	hostWrite(t, r, "/etc/systemd/system/k0sworker.service.d/20-wait-nodeip.conf",
		"[Unit]\nAfter=nebula@interdc.service\n")
	c := loadCyc(t, r, vars, "node-b")
	c.groupNodeCPU()
	if hostExists(r, "/etc/systemd/system/k0sworker.service.d/20-wait-nodeip.conf") {
		t.Fatal("stale 20-wait-nodeip.conf not removed when interdc_nebula_enabled is false")
	}
	if len(sr.CallsMatching("systemctl daemon-reload")) == 0 {
		t.Fatalf("expected daemon-reload after removing 20-wait-nodeip.conf: %v", sr.Calls())
	}

	// Second run when already absent (and 30-cpu-weight.conf unchanged) must not daemon-reload.
	sr2 := newScripted(nil, nil)
	r.cfg.Runner = sr2
	c2 := loadCyc(t, r, vars, "node-b")
	c2.groupNodeCPU()
	if len(sr2.CallsMatching("systemctl daemon-reload")) != 0 {
		t.Fatalf("unexpected daemon-reload when 20-wait-nodeip.conf already absent: %v", sr2.Calls())
	}
}

// TestNodeCPUSetPropertyFailureWarnOnly — the live apply failing
// leaves the drop-in converged and does NOT count (the unit applies
// it at the next natural restart).
func TestNodeCPUSetPropertyFailureWarnOnly(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	sr.FailOn("systemctl set-property", nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, r, "/etc/systemd/system/k0sworker.service",
		"[Service]\nExecStart=/usr/bin/k0s worker\n")
	c := loadCyc(t, r, vars, "node-b")
	c.groupNodeCPU()
	if c.errs != 0 {
		t.Fatalf("errs = %d — set-property failures are best-effort", c.errs)
	}
	if !strings.Contains(hostRead(t, r, "/etc/systemd/system/k0sworker.service.d/30-cpu-weight.conf"),
		"CPUWeight=500") {
		t.Fatal("default CPU weight drop-in not converged")
	}
}

// TestNodeCPUUnknownNodeSkipsQuota — no registry entry (t.Found
// false): no nebula quota drop-in.
func TestNodeCPUUnknownNodeSkipsQuota(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	r, err := New(Config{NodeName: "node-z", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-z")
	c.groupNodeCPU()
	if hostExists(r, "/etc/systemd/system/nebula@interdc.service.d/10-cpu-quota.conf") {
		t.Fatal("nebula quota written for an unknown node")
	}
}

// TestNodeCPURejectsShellMetacharDev — interdc_nebula_dev is
// interpolated into ExecStartPre=/bin/sh -c; metacharacters must be
// refused by shToken and skip the wait-nodeip drop-in while still
// converging CPU weight.
func TestNodeCPURejectsShellMetacharDev(t *testing.T) {
	badDevs := []string{
		"neb1;id",
		"neb1|cat",
		"neb1&whoami",
		"neb1$(id)",
		"neb1 foo",
		"neb1`id`",
	}
	for _, dev := range badDevs {
		t.Run(dev, func(t *testing.T) {
			vars := writeVarsDir(t, "interdc_nebula_dev: "+`"`+dev+`"`+"\n")
			sr := newScripted(nil, nil)
			r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
				VarsDir: vars, NebulaCertsDir: t.TempDir(), Runner: sr}, nil)
			if err != nil {
				t.Fatal(err)
			}
			hostWrite(t, r, "/etc/systemd/system/k0sworker.service",
				"[Service]\nExecStart=/usr/bin/k0s worker\n")
			c := loadCyc(t, r, vars, "node-b")
			c.groupNodeCPU()
			if hostExists(r, "/etc/systemd/system/k0sworker.service.d/20-wait-nodeip.conf") {
				t.Fatalf("wait-nodeip drop-in written for unsafe dev %q", dev)
			}
			if c.errs == 0 {
				t.Fatalf("expected cycle error for unsafe dev %q", dev)
			}
			if !hostExists(r, "/etc/systemd/system/k0sworker.service.d/30-cpu-weight.conf") {
				t.Fatalf("CPU weight drop-in skipped when dev %q was refused", dev)
			}
		})
	}
}
