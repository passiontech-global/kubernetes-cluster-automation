// group_verify_test.go — the informational tail group: failing
// probes warn without counting, succeeding ones log.
package hostconfig

import (
	"context"
	"errors"
	"testing"
)

// TestVerifyProbesAreInformational — both probes failing must leave
// the cycle clean (ansible debug parity: log, never count).
func TestVerifyProbesAreInformational(t *testing.T) {
	vars := writeVarsDir(t, "")
	sr := newScripted(nil, nil)
	sr.FailOn("sysctl -n", nil)
	var resolvedHost string
	resolveErr := errors.New("resolve failed")
	resolveOut := []string(nil)
	r, err := New(Config{
		NodeName: "node-b",
		HostRoot: t.TempDir(),
		VarsDir:  vars,
		Runner:   sr,
		ResolveHostFn: func(_ context.Context, name string) ([]string, error) {
			resolvedHost = name
			return resolveOut, resolveErr
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := loadCyc(t, r, vars, "node-b")
	c.groupVerify()
	if c.errs != 0 {
		t.Fatalf("errs = %d — the verify group is informational only", c.errs)
	}
	if resolvedHost != "api.test.internal" {
		t.Fatalf("resolvedHost = %q, want api.test.internal", resolvedHost)
	}
	if len(sr.CallsMatching("getent")) != 0 {
		t.Fatalf("unexpected getent fork: %v", sr.CallsMatching("getent"))
	}

	// The healthy path issues both probes and stays clean too.
	sr.ClearFails()
	resolveErr = nil
	resolveOut = []string{"203.0.113.14"}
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

	// Default ResolveHostFn resolves entries from <HostRoot>/etc/hosts without forking.
	rHosts, err := New(Config{NodeName: "node-b", HostRoot: t.TempDir(), VarsDir: vars, Runner: sr}, nil)
	if err != nil {
		t.Fatal(err)
	}
	hostWrite(t, rHosts, "/etc/hosts", "127.0.0.1 localhost\n203.0.113.14 api.test.internal\n")
	addrs, err := rHosts.cfg.ResolveHostFn(context.Background(), "api.test.internal")
	if err != nil || len(addrs) != 1 || addrs[0] != "203.0.113.14" {
		t.Fatalf("default ResolveHostFn = (%v, %v), want ([203.0.113.14], nil)", addrs, err)
	}
}
