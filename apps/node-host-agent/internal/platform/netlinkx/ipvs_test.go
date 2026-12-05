package netlinkx

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/vishvananda/netlink"
)

func TestIPVSHelpersAndProtectedLinks(t *testing.T) {
	dir := t.TempDir()
	sysnet := filepath.Join(dir, "sysnet")
	if err := os.MkdirAll(filepath.Join(sysnet, "kube-ipvs0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysnet, "kube-ipvs0", "operstate"), []byte("unknown\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !IPVSLinkOperActive(sysnet, "kube-ipvs0") {
		t.Fatal("IPVSLinkOperActive = false for unknown operstate, want true")
	}
	if err := os.WriteFile(filepath.Join(sysnet, "kube-ipvs0", "operstate"), []byte("down\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if IPVSLinkOperActive(sysnet, "kube-ipvs0") {
		t.Fatal("IPVSLinkOperActive = true for down operstate, want false")
	}

	ipvsPath := filepath.Join(dir, "ip_vs")
	if err := os.WriteFile(ipvsPath, []byte("IP Virtual Server version 1.2.1 (size=4096)\nProt LocalAddress:Port Scheduler Flags\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if HasActiveIPVSServices(ipvsPath) {
		t.Fatal("header-only ip_vs returned true")
	}
	if err := os.WriteFile(ipvsPath, []byte("IP Virtual Server version 1.2.1 (size=4096)\nTCP  0A600001:01BB rr\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !HasActiveIPVSServices(ipvsPath) {
		t.Fatal("active TCP ip_vs returned false")
	}

	if HasAssignedIPs([]netlink.Addr{
		{IPNet: &net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)}},
		{IPNet: &net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)}},
	}) {
		t.Fatal("loopback/link-local only counted as assigned IP")
	}
	if !HasAssignedIPs([]netlink.Addr{
		{IPNet: &net.IPNet{IP: net.ParseIP("10.96.0.10"), Mask: net.CIDRMask(32, 32)}},
	}) {
		t.Fatal("10.96.0.10 not recognized as assigned IP")
	}
	if !IsProtectedLink("cilium_host") || !IsProtectedLink("neb1") || IsProtectedLink("kube-ipvs0") {
		t.Fatal("IsProtectedLink classification mismatch")
	}
}
