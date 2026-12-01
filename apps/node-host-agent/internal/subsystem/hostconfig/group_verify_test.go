// group_verify_test.go — the informational tail group: failing
// probes warn without counting, succeeding ones log.
package hostconfig

import (
	"testing"
)

// TestVerifyProbesAreInformational — both probes failing must leave
// the cycle clean (ansible debug parity: log, never count).
func TestVerifyProbesAreInformational(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	sr.FailOn("getent ahosts", nil)
	sr.FailOn("sysctl -n", nil)
	r, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(),
		VarsDir: vars, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	c.groupVerify()
	if c.errs != 0 {
		t.Fatalf("errs = %d — the verify group is informational only", c.errs)
	}
	if len(sr.CallsMatching("getent ahosts api.test.internal")) == 0 {
		t.Fatal("cp_endpoint probe not issued")
	}

	// The healthy path issues both probes and stays clean too.
	sr.ClearFails()
	sr.On("getent ahosts api.test.internal", "203.0.113.14 STREAM api.test.internal\n")
	sr.On("sysctl -n", "bbr\nfq\n")
	c.groupVerify()
	if c.errs != 0 {
		t.Fatalf("healthy verify counted errors: %d", c.errs)
	}

	// Direct /proc/sys reads skip forking sysctl -n.
	beforeSysctl := len(sr.CallsMatching("sysctl -n"))
	hostWrite(t, r, "/proc/sys/net/ipv4/tcp_congestion_control", "bbr\n")
	hostWrite(t, r, "/proc/sys/net/core/default_qdisc", "fq\n")
	c.groupVerify()
	if got := len(sr.CallsMatching("sysctl -n")); got != beforeSysctl {
		t.Fatalf("sysctl -n forked despite /proc/sys files: %d -> %d", beforeSysctl, got)
	}
}
