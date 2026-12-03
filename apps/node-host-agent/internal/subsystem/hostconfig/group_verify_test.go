// group_verify_test.go — the informational tail group: failing
// probes warn without counting, succeeding ones log.
package hostconfig

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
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

func TestParseResolvNameserversAndProbeDNSServer(t *testing.T) {
	hostRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(hostRoot, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(hostRoot, "run/systemd/resolve"), 0o755); err != nil {
		t.Fatal(err)
	}
	stubPath := filepath.Join(hostRoot, "run/systemd/resolve/stub-resolv.conf")
	if err := os.WriteFile(stubPath, []byte("# comment\nnameserver 10.96.0.10 ; inline\nnameserver 10.96.0.10\nnameserver 2001:db8::53\nnameserver bogus\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	resolvPath := filepath.Join(hostRoot, "etc/resolv.conf")
	if err := os.Symlink("/run/systemd/resolve/stub-resolv.conf", resolvPath); err != nil {
		t.Fatal(err)
	}
	got := parseResolvNameservers(resolvPath, hostRoot)
	want := []string{"10.96.0.10", "2001:db8::53"}
	if !slices.Equal(got, want) {
		t.Fatalf("parseResolvNameservers = %v, want %v", got, want)
	}

	var lc net.ListenConfig
	pc, err := lc.ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	go func() {
		buf := make([]byte, 512)
		n, addr, rerr := pc.ReadFrom(buf)
		if rerr != nil || n < 12 {
			return
		}
		resp := make([]byte, n+16)
		copy(resp, buf[:n])
		resp[2] = 0x81 // QR=1
		resp[3] = 0x80
		binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
		copy(resp[n:], []byte{0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 198, 51, 100, 7})
		_, _ = pc.WriteTo(resp[:n+16], addr)
	}()
	addrs, err := probeDNSServer(context.Background(), pc.LocalAddr().String(), "api.test.internal")
	if err != nil || !slices.Equal(addrs, []string{"198.51.100.7"}) {
		t.Fatalf("probeDNSServer = (%v, %v), want ([198.51.100.7], nil)", addrs, err)
	}
}
