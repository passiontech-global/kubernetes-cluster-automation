// collect_filefd_sockstat_test.go — H6 file-nr and sockstat pressure series.

package hostmetrics

import (
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/netlinkx"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
)

// --- H6: FD + socket pressure (file-nr, sockstat) ---

// --- Mountinfo entries gauge ---

func TestMountinfoEntriesCount(t *testing.T) {
	cfg, _ := fixture(t)
	c := New(cfg)
	node := map[string]string{"node": "node-a"}
	// Absent file → no series (the collectFileFD rule: no fake 0).
	if _, ok := metricValue(t, c,
		"node_host_agent_mountinfo_entries_count", node); ok {
		t.Fatal("mountinfo gauge emitted without the file")
	}
	testutil.WriteFile(t, cfg.MountinfoFile,
		"36 35 98:0 / / rw - overlay x\n\n"+
			"37 35 98:1 / /proc rw - proc x\n"+
			"38 35 98:2 / /sys rw - sysfs x\n")
	if v, ok := metricValue(t, c,
		"node_host_agent_mountinfo_entries_count", node); !ok || v != 3 {
		t.Fatalf("mountinfo entries=%v ok=%v want 3 (blank lines skipped)", v, ok)
	}
}

func TestFileFDMetrics(t *testing.T) {
	cfg, _ := fixture(t)
	testutil.WriteFile(t, cfg.FileNRFile, "12345\t0\t9999999\n")
	c := New(cfg)
	node := map[string]string{"node": "node-a"}
	if v, ok := metricValue(t, c, "node_host_agent_filefd_allocated",
		node); !ok || v != 12345 {
		t.Fatalf("allocated=%v ok=%v want 12345", v, ok)
	}
	if v, ok := metricValue(t, c, "node_host_agent_filefd_maximum",
		node); !ok || v != 9999999 {
		t.Fatalf("maximum=%v ok=%v want 9999999", v, ok)
	}
	want := 12345.0 / 9999999.0
	if v, ok := metricValue(t, c, "node_host_agent_filefd_used_ratio",
		node); !ok || math.Abs(v-want) > 1e-9 {
		t.Fatalf("used_ratio=%v ok=%v want %v", v, ok, want)
	}
}

func TestFileFDAbsentOnMissingOrMalformed(t *testing.T) {
	cfg, _ := fixture(t)
	c := New(cfg)
	node := map[string]string{"node": "node-a"}
	names := []string{
		"node_host_agent_filefd_allocated",
		"node_host_agent_filefd_maximum",
		"node_host_agent_filefd_used_ratio",
	}
	for _, name := range names {
		if _, ok := metricValue(t, c, name, node); ok {
			t.Fatalf("%s emitted without the file", name)
		}
	}
	for _, content := range []string{
		"12345\n",         // too few fields
		"abc\t0\tdef\n",   // non-numeric
		"12345\t0\tmax\n", // non-numeric max
	} {
		testutil.WriteFile(t, cfg.FileNRFile, content)
		for _, name := range names {
			if _, ok := metricValue(t, c, name, node); ok {
				t.Fatalf("%s emitted for malformed %q", name, content)
			}
		}
	}
}

func TestFileFDZeroMaxSkipsRatio(t *testing.T) {
	cfg, _ := fixture(t)
	testutil.WriteFile(t, cfg.FileNRFile, "10\t0\t0\n")
	c := New(cfg)
	node := map[string]string{"node": "node-a"}
	if v, ok := metricValue(t, c, "node_host_agent_filefd_maximum",
		node); !ok || v != 0 {
		t.Fatalf("maximum=%v ok=%v want 0", v, ok)
	}
	if _, ok := metricValue(t, c, "node_host_agent_filefd_used_ratio",
		node); ok {
		t.Fatal("used_ratio emitted with a zero maximum (div-by-zero)")
	}
}

func TestSockstatMetrics(t *testing.T) {
	cfg, _ := fixture(t)
	testutil.WriteFile(t, cfg.SockstatFile,
		"sockets: used 1847\n"+
			"TCP: inuse 25 orphan 2 tw 4 alloc 1200 mem 456\n"+
			"UDP: inuse 10 mem 20\n"+
			"UDPLITE: inuse 0\n"+
			"RAW: inuse 0\n"+
			"FRAG: inuse 0 memory 0\n")
	c := New(cfg)
	node := map[string]string{"node": "node-a"}
	checks := map[string]float64{
		"node_host_agent_sockstat_sockets_used": 1847,
		"node_host_agent_sockstat_tcp_inuse":    25,
		"node_host_agent_sockstat_tcp_orphan":   2,
		"node_host_agent_sockstat_tcp_tw":       4,
	}
	for name, want := range checks {
		if v, ok := metricValue(t, c, name, node); !ok || v != want {
			t.Fatalf("%s=%v ok=%v want %v", name, v, ok, want)
		}
	}
}

func TestSockstatAbsentWithoutFile(t *testing.T) {
	cfg, _ := fixture(t)
	c := New(cfg)
	node := map[string]string{"node": "node-a"}
	for _, name := range []string{
		"node_host_agent_sockstat_sockets_used",
		"node_host_agent_sockstat_tcp_inuse",
		"node_host_agent_sockstat_tcp_orphan",
		"node_host_agent_sockstat_tcp_tw",
	} {
		if _, ok := metricValue(t, c, name, node); ok {
			t.Fatalf("%s emitted without sockstat", name)
		}
	}
}

func TestSockstatMissingAndMalformedSections(t *testing.T) {
	cfg, _ := fixture(t)
	// No TCP line at all — sockets_used still emits, the TCP series
	// stay absent rather than guessing 0.
	testutil.WriteFile(t, cfg.SockstatFile, "sockets: used 99\nUDP: inuse 3\n")
	c := New(cfg)
	node := map[string]string{"node": "node-a"}
	if v, ok := metricValue(t, c, "node_host_agent_sockstat_sockets_used",
		node); !ok || v != 99 {
		t.Fatalf("sockets_used=%v ok=%v want 99", v, ok)
	}
	if _, ok := metricValue(t, c, "node_host_agent_sockstat_tcp_inuse",
		node); ok {
		t.Fatal("tcp_inuse emitted without a TCP line")
	}

	// A malformed TCP line (odd field count / non-numeric value)
	// is skipped entirely — never emit junk.
	testutil.WriteFile(t, cfg.SockstatFile,
		"sockets: used 99\nTCP: inuse five orphan 0\nTCP: dangling\n")
	for _, name := range []string{
		"node_host_agent_sockstat_tcp_inuse",
		"node_host_agent_sockstat_tcp_orphan",
		"node_host_agent_sockstat_tcp_tw",
	} {
		if _, ok := metricValue(t, c, name, node); ok {
			t.Fatalf("%s emitted for malformed TCP lines", name)
		}
	}
}

// --- conntrack-port-pressure: ephemeral port saturation + CLOSE_WAIT count ---

func TestEphemeralPortSaturationRatio(t *testing.T) {
	cfg, _ := fixture(t)
	testutil.WriteFile(t, cfg.SockstatFile,
		"sockets: used 500\nTCP: inuse 100 orphan 0 tw 50 alloc 200 mem 10\n")
	dir := t.TempDir()
	cfg.LocalPortRangeFile = filepath.Join(dir, "ip_local_port_range")
	testutil.WriteFile(t, cfg.LocalPortRangeFile, "10240 65535\n")
	c := New(cfg)
	// width = 65535-10240+1 = 55296; (100+50)/55296.
	want := 150.0 / 55296.0
	if v, ok := metricValue(t, c,
		"node_sockstat_ephemeral_port_saturation_ratio",
		map[string]string{"node": "node-a"}); !ok || math.Abs(v-want) > 1e-9 {
		t.Fatalf("saturation=%v ok=%v want %v", v, ok, want)
	}
}

func TestEphemeralPortSaturationDefaultWidth(t *testing.T) {
	cfg, _ := fixture(t)
	testutil.WriteFile(t, cfg.SockstatFile,
		"TCP: inuse 14116 orphan 0 tw 14116 alloc 30000 mem 5\n")
	// Unreadable sysctl → the kernel's stock 28232-wide range.
	cfg.LocalPortRangeFile = filepath.Join(t.TempDir(), "missing")
	c := New(cfg)
	if v, ok := metricValue(t, c,
		"node_sockstat_ephemeral_port_saturation_ratio",
		map[string]string{"node": "node-a"}); !ok || math.Abs(v-1.0) > 1e-9 {
		t.Fatalf("saturation=%v ok=%v want 1.0 (28232/28232)", v, ok)
	}
}

func TestEphemeralPortSaturationNeedsBothLegs(t *testing.T) {
	cfg, _ := fixture(t)
	// sockstat with inuse but no tw → partial read stays absent.
	testutil.WriteFile(t, cfg.SockstatFile,
		"TCP: inuse 25 orphan 0 alloc 100 mem 5\n")
	cfg.LocalPortRangeFile = filepath.Join(t.TempDir(), "missing")
	c := New(cfg)
	if _, ok := metricValue(t, c,
		"node_sockstat_ephemeral_port_saturation_ratio",
		map[string]string{"node": "node-a"}); ok {
		t.Fatal("saturation emitted without the tw leg")
	}
}

func TestTCPCloseWaitSockets(t *testing.T) {
	cfg, _ := fixture(t)
	// One AF_INET ESTABLISHED + two CLOSE_WAIT, one AF_INET6
	// CLOSE_WAIT — the census fold counts both families into
	// States (the old two-table /proc scan counted both files).
	cfg.TCPCensusFn = func(int) (netlinkx.TCPCensus, error) {
		return netlinkx.TCPCensus{
			States: map[uint8]int{0x01: 1, 0x08: 3, 0x06: 1},
		}, nil
	}
	c := New(cfg)
	if v, ok := metricValue(t, c, "node_tcp_close_wait_sockets",
		map[string]string{"node": "node-a"}); !ok || v != 3 {
		t.Fatalf("close_wait=%v ok=%v want 3", v, ok)
	}
}

func TestTCPCloseWaitAbsentWithoutTables(t *testing.T) {
	cfg, _ := fixture(t) // default census seam errors
	c := New(cfg)
	if _, ok := metricValue(t, c, "node_tcp_close_wait_sockets",
		map[string]string{"node": "node-a"}); ok {
		t.Fatal("close_wait emitted from a failed sock_diag dump")
	}
	// A successful dump with zero CLOSE_WAIT still emits the
	// explicit 0 — zero is data, not absence.
	cfg.TCPCensusFn = func(int) (netlinkx.TCPCensus, error) {
		return netlinkx.TCPCensus{States: map[uint8]int{0x01: 1}}, nil
	}
	c = New(cfg)
	if v, ok := metricValue(t, c, "node_tcp_close_wait_sockets",
		map[string]string{"node": "node-a"}); !ok || v != 0 {
		t.Fatalf("close_wait=%v ok=%v want explicit 0", v, ok)
	}
}

// --- netstat/snmp kernel TCP/IP counters ---

const netstatFixture = `TcpExt: SyncookiesSent ListenOverflows ListenDrops TCPSynRetrans TCPTimeouts
TcpExt: 0 123 45 67 89
IpExt: InMcastPkts OutMcastPkts
IpExt: 1 2
`

const snmpFixture = `Ip: Forwarding DefaultTTL InReceives ReasmFails
Ip: 1 64 9999 13
Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors
Udp: 100 0 2 100 5 0
`

func TestNetstatSNMPMetrics(t *testing.T) {
	cfg, _ := fixture(t)
	testutil.WriteFile(t, cfg.NetstatFile, netstatFixture)
	testutil.WriteFile(t, cfg.SNMPFile, snmpFixture)
	c := New(cfg)
	node := map[string]string{"node": "node-a"}
	checks := map[string]float64{
		"node_host_agent_netstat_tcp_listen_overflows_total": 123,
		"node_host_agent_netstat_tcp_listen_drops_total":     45,
		"node_host_agent_netstat_tcp_syn_retrans_total":      67,
		"node_host_agent_netstat_tcp_timeouts_total":         89,
		"node_host_agent_snmp_ip_reasm_fails_total":          13,
		"node_host_agent_snmp_udp_rcvbuf_errors_total":       5,
	}
	for name, want := range checks {
		if v, ok := metricValue(t, c, name, node); !ok || v != want {
			t.Fatalf("%s=%v ok=%v want %v", name, v, ok, want)
		}
	}
}

func TestNetstatSNMPAbsentWithoutFiles(t *testing.T) {
	cfg, _ := fixture(t)
	c := New(cfg)
	node := map[string]string{"node": "node-a"}
	for _, name := range []string{
		"node_host_agent_netstat_tcp_listen_overflows_total",
		"node_host_agent_netstat_tcp_listen_drops_total",
		"node_host_agent_netstat_tcp_syn_retrans_total",
		"node_host_agent_netstat_tcp_timeouts_total",
		"node_host_agent_snmp_ip_reasm_fails_total",
		"node_host_agent_snmp_udp_rcvbuf_errors_total",
	} {
		if _, ok := metricValue(t, c, name, node); ok {
			t.Fatalf("%s emitted without the source file", name)
		}
	}
}

func TestNetstatSNMPMissingAndMalformedSections(t *testing.T) {
	cfg, _ := fixture(t)
	// A values line that doesn't line up with its header is
	// skipped; a section carrying only SOME keys emits just those.
	testutil.WriteFile(t, cfg.NetstatFile,
		"TcpExt: ListenOverflows ListenDrops\nTcpExt: 7 8\n"+
			"TcpExt: TCPSynRetrans extra\nTcpExt: notanumber x\n")
	testutil.WriteFile(t, cfg.SNMPFile,
		"Udp: InDatagrams RcvbufErrors\nUdp: 9 nope\n")
	c := New(cfg)
	node := map[string]string{"node": "node-a"}
	if v, ok := metricValue(t, c,
		"node_host_agent_netstat_tcp_listen_overflows_total",
		node); !ok || v != 7 {
		t.Fatalf("overflows=%v ok=%v want 7", v, ok)
	}
	if v, ok := metricValue(t, c,
		"node_host_agent_netstat_tcp_listen_drops_total",
		node); !ok || v != 8 {
		t.Fatalf("drops=%v ok=%v want 8", v, ok)
	}
	if _, ok := metricValue(t, c,
		"node_host_agent_netstat_tcp_syn_retrans_total", node); ok {
		t.Fatal("syn_retrans emitted for a malformed values line")
	}
	if _, ok := metricValue(t, c,
		"node_host_agent_snmp_udp_rcvbuf_errors_total", node); ok {
		t.Fatal("rcvbuf_errors emitted for a malformed values line")
	}
}

// --- aio-pressure: kernel AIO table gauges ---

// TestCollectAIO: aio-nr/aio-max-nr gauges plus the used ratio; the
// ratio is 0 when the max reads 0 (never a division by zero) and
// the series stay absent when the files don't parse.
func TestCollectAIO(t *testing.T) {
	cfg, _ := fixture(t)
	root := t.TempDir()
	nrFile := filepath.Join(root, "aio-nr")
	maxFile := filepath.Join(root, "aio-max-nr")
	cfg.aioNrFile, cfg.aioMaxFile = nrFile, maxFile

	testutil.WriteFile(t, nrFile, "314572\n")
	testutil.WriteFile(t, maxFile, "1048576\n")
	c := New(cfg)
	if got, ok := metricValue(t, c, "node_host_agent_aio_allocated",
		map[string]string{"node": "node-a"}); !ok || got != 314572 {
		t.Fatalf("aio_allocated=%v ok=%v want 314572", got, ok)
	}
	if got, ok := metricValue(t, c, "node_host_agent_aio_maximum",
		map[string]string{"node": "node-a"}); !ok || got != 1048576 {
		t.Fatalf("aio_maximum=%v ok=%v want 1048576", got, ok)
	}
	if got, ok := metricValue(t, c, "node_host_agent_aio_used_ratio",
		map[string]string{"node": "node-a"}); !ok || got != 314572.0/1048576.0 {
		t.Fatalf("aio_used_ratio=%v ok=%v want %v", got, ok, 314572.0/1048576.0)
	}
	// max 0 → ratio 0, never NaN.
	testutil.WriteFile(t, maxFile, "0\n")
	if got, ok := metricValue(t, c, "node_host_agent_aio_used_ratio",
		map[string]string{"node": "node-a"}); !ok || got != 0 {
		t.Fatalf("aio_used_ratio with max 0 =%v ok=%v want 0", got, ok)
	}
	// Unreadable sources → no series at all.
	testutil.WriteFile(t, nrFile, "garbage\n")
	if err := os.Remove(maxFile); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"node_host_agent_aio_allocated",
		"node_host_agent_aio_maximum",
		"node_host_agent_aio_used_ratio",
	} {
		if _, ok := metricValue(t, c, name, map[string]string{"node": "node-a"}); ok {
			t.Fatalf("%s emitted with unparseable sources", name)
		}
	}
}

// TestCollectAIOBump: past 75% of the table with headroom left, the
// latch tick's reconcileHostWrites doubles aio-max-nr in place
// (capped at the target) — Collect itself stays read-only and the
// maximum gauge shows the POST-bump ceiling on the next scrape. A
// failed sysctl write is silent: the gauges keep the truth.
func TestCollectAIOBump(t *testing.T) {
	cfg, _ := fixture(t)
	root := t.TempDir()
	nrFile := filepath.Join(root, "aio-nr")
	maxFile := filepath.Join(root, "aio-max-nr")
	cfg.aioNrFile, cfg.aioMaxFile = nrFile, maxFile
	labels := map[string]string{"node": "node-a"}

	// 100/100 → ratio 1.0 > 0.75 → reconcile doubles to 200.
	testutil.WriteFile(t, nrFile, "100\n")
	testutil.WriteFile(t, maxFile, "100\n")
	c := New(cfg)
	if got, ok := metricValue(t, c, "node_host_agent_aio_maximum", labels); !ok || got != 100 {
		t.Fatalf("aio_maximum pre-bump=%v ok=%v want the read truth 100", got, ok)
	}
	c.reconcileHostWrites()
	if got, ok := metricValue(t, c, "node_host_agent_aio_maximum", labels); !ok || got != 200 {
		t.Fatalf("aio_maximum after bump=%v ok=%v want 200", got, ok)
	}
	if got, ok := metricValue(t, c, "node_host_agent_aio_used_ratio", labels); !ok || got != 0.5 {
		t.Fatalf("aio_used_ratio after bump=%v ok=%v want 0.5", got, ok)
	}

	// Near the target the bump caps at aioMaxTarget instead of
	// overshooting it.
	testutil.WriteFile(t, nrFile, "3000000\n")
	testutil.WriteFile(t, maxFile, "3000000\n")
	c2 := New(cfg)
	c2.reconcileHostWrites()
	if got, ok := metricValue(t, c2, "node_host_agent_aio_maximum", labels); !ok || got != float64(aioMaxTarget) {
		t.Fatalf("aio_maximum capped=%v ok=%v want %d", got, ok, uint64(aioMaxTarget))
	}
	want := float64(3000000) / float64(aioMaxTarget)
	if got, ok := metricValue(t, c2, "node_host_agent_aio_used_ratio", labels); !ok || got != want {
		t.Fatalf("aio_used_ratio capped=%v ok=%v want %v", got, ok, want)
	}

	// An unwritable sysctl (read-only file) fails the bump silently —
	// the gauges still report the on-disk truth.
	roDir := filepath.Join(root, "ro")
	if err := os.MkdirAll(roDir, 0o755); err != nil {
		t.Fatal(err)
	}
	roNr := filepath.Join(roDir, "aio-nr")
	roMax := filepath.Join(roDir, "aio-max-nr")
	testutil.WriteFile(t, roNr, "3000000\n")
	testutil.WriteFile(t, roMax, "3000000\n")
	cfg3 := cfg
	cfg3.aioNrFile, cfg3.aioMaxFile = roNr, roMax
	if err := os.Chmod(roMax, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roMax, 0o644) })
	c3 := New(cfg3)
	c3.reconcileHostWrites()
	if got, ok := metricValue(t, c3, "node_host_agent_aio_maximum", labels); !ok || got != 3000000 {
		t.Fatalf("aio_maximum through a failed bump=%v ok=%v want the read truth 3000000", got, ok)
	}
}

// TestCollectUserNSGauge: the userns ceiling gauge emits only while
// /proc/sys/user/max_user_namespaces parses.
func TestCollectUserNSGauge(t *testing.T) {
	cfg, _ := fixture(t)
	f := filepath.Join(t.TempDir(), "max_user_namespaces")
	cfg.maxUserNSFile = f

	c := New(cfg)
	if _, ok := metricValue(t, c, "node_host_agent_max_user_namespaces",
		map[string]string{"node": "node-a"}); ok {
		t.Fatal("userns ceiling emitted without the sysctl file")
	}
	testutil.WriteFile(t, f, "65536\n")
	if got, ok := metricValue(t, c, "node_host_agent_max_user_namespaces",
		map[string]string{"node": "node-a"}); !ok || got != 65536 {
		t.Fatalf("max_user_namespaces=%v ok=%v want 65536", got, ok)
	}
}

// TestEphemeralPortWidthDefaults pins the sysctl fallbacks: missing,
// short, malformed and inverted ranges all yield the kernel's stock
// span, a valid range yields its width.
func TestEphemeralPortWidthDefaults(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ip_local_port_range")
	if got := ephemeralPortWidth(filepath.Join(dir, "missing")); got != defaultEphemeralPortWidth {
		t.Fatalf("missing range width=%v want %v", got, defaultEphemeralPortWidth)
	}
	testutil.WriteFile(t, p, "10240\n")
	if got := ephemeralPortWidth(p); got != defaultEphemeralPortWidth {
		t.Fatalf("single-field range width=%v want %v", got, defaultEphemeralPortWidth)
	}
	testutil.WriteFile(t, p, "abc def\n")
	if got := ephemeralPortWidth(p); got != defaultEphemeralPortWidth {
		t.Fatalf("malformed range width=%v want %v", got, defaultEphemeralPortWidth)
	}
	testutil.WriteFile(t, p, "65535 1024\n")
	if got := ephemeralPortWidth(p); got != defaultEphemeralPortWidth {
		t.Fatalf("inverted range width=%v want %v", got, defaultEphemeralPortWidth)
	}
	testutil.WriteFile(t, p, "10240 65535\n")
	if got := ephemeralPortWidth(p); got != 55296 {
		t.Fatalf("10240-65535 width=%v want 55296", got)
	}
}

// TestSockstatTCPStates: the NETLINK_SOCK_DIAG census emits every
// named state — a zero count is data, not absence — and the seam is
// invoked for pid 1 (the host init under hostPID:true, the same
// convention every /proc/1/net read in this domain follows).
func TestSockstatTCPStates(t *testing.T) {
	cfg, _ := fixture(t)
	var gotPID int
	cfg.TCPCensusFn = func(pid int) (netlinkx.TCPCensus, error) {
		gotPID = pid
		return netlinkx.TCPCensus{
			States: map[uint8]int{1: 42, 6: 7, 8: 3, 10: 1},
		}, nil
	}
	c := New(cfg)
	for _, s := range tcpStateNames {
		want := float64(0)
		switch s.name {
		case "established":
			want = 42
		case "time_wait":
			want = 7
		case "close_wait":
			want = 3
		case "listen":
			want = 1
		}
		if got, ok := metricValue(t, c,
			"node_host_agent_sockstat_tcp_state_sockets",
			map[string]string{"node": "node-a", "state": s.name}); !ok || got != want {
			t.Fatalf("tcp_state{%s}=%v ok=%v want %v", s.name, got, ok, want)
		}
	}
	if gotPID != 1 {
		t.Fatalf("TCPCensusFn pid=%d want 1", gotPID)
	}
}

// TestSockstatTCPStatesAbsentOnError: a failed sock_diag dump emits
// no series at all — inconclusive, never a fabricated zero census.
// (The fixture's default TCPCensusFn already errors.)
func TestSockstatTCPStatesAbsentOnError(t *testing.T) {
	cfg, _ := fixture(t)
	c := New(cfg)
	for _, s := range tcpStateNames {
		if _, ok := metricValue(t, c,
			"node_host_agent_sockstat_tcp_state_sockets",
			map[string]string{"node": "node-a", "state": s.name}); ok {
			t.Fatalf("tcp_state{%s} emitted on a failed dump", s.name)
		}
	}
}

// TestSockstatCloseWaitAliasAndMalformed: kernels reporting "cw"
// instead of "close_wait" still feed the close-wait gauge; short
// even-field lines and non-numeric values are skipped, not emitted
// as junk.
func TestSockstatCloseWaitAliasAndMalformed(t *testing.T) {
	cfg, _ := fixture(t)
	testutil.WriteFile(t, cfg.SockstatFile,
		"TCP: inuse 25 orphan 2 tw 4 cw 9\n"+
			"sockets: used\n"+ // even field count → skipped
			"X: bad notanumber\n"+ // non-numeric value → skipped
			"TCP: inuse 1 2\n") // even field count → skipped
	c := New(cfg)
	if got, ok := metricValue(t, c, "node_host_agent_sockstat_tcp_close_wait",
		map[string]string{"node": "node-a"}); !ok || got != 9 {
		t.Fatalf("tcp_close_wait via cw alias=%v ok=%v want 9", got, ok)
	}
	if got, ok := metricValue(t, c, "node_host_agent_sockstat_tcp_tw",
		map[string]string{"node": "node-a"}); !ok || got != 4 {
		t.Fatalf("tcp_tw=%v ok=%v want 4", got, ok)
	}
}

// --- A6: per-tuple ephemeral hot-spot + TCPTimeWaitOverflow ---

// TestPerTupleHotSpotThreshold: the per-endpoint counts come out of
// the same single census dump as the CLOSE_WAIT count; the max-tuple
// gauge always emits when the dump answers, the per-endpoint gauge
// only past the 40k threshold, and the dst label carries the decoded
// host-order address.
func TestPerTupleHotSpotThreshold(t *testing.T) {
	cfg, _ := fixture(t)
	// Keys are raw daddr + big-endian dport: 127.0.0.1:8080 one
	// socket below the threshold; 175.144.30.172:35898 with 40001
	// sockets (one over the 40k threshold).
	tupleKey := func(ip string, port uint16) string {
		key := net.ParseIP(ip).To4()
		return string(key) + string([]byte{byte(port >> 8), byte(port)})
	}
	per := map[string]int{
		tupleKey("127.0.0.1", 8080):       1,
		tupleKey("175.144.30.172", 35898): 40001,
	}
	cfg.TCPCensusFn = func(int) (netlinkx.TCPCensus, error) {
		return netlinkx.TCPCensus{
			States:   map[uint8]int{0x01: 40002, 0x08: 1},
			PerTuple: per,
		}, nil
	}
	c := New(cfg)
	node := map[string]string{"node": "node-a"}
	if v, ok := metricValue(t, c, "node_host_agent_tcp_per_tuple_max_sockets",
		node); !ok || v != 40001 {
		t.Fatalf("per-tuple max=%v ok=%v want 40001", v, ok)
	}
	dst := map[string]string{"node": "node-a", "dst": "175.144.30.172:35898"}
	if v, ok := metricValue(t, c, "node_host_agent_tcp_per_tuple_sockets",
		dst); !ok || v != 40001 {
		t.Fatalf("hot tuple gauge=%v ok=%v want 40001", v, ok)
	}
	// A below-threshold endpoint carries no labelled series.
	if _, ok := metricValue(t, c, "node_host_agent_tcp_per_tuple_sockets",
		map[string]string{"node": "node-a", "dst": "127.0.0.1:8080"}); ok {
		t.Fatal("below-threshold endpoint emitted a labelled series")
	}
	// The close-wait count still rides the same dump.
	if v, ok := metricValue(t, c, "node_tcp_close_wait_sockets",
		node); !ok || v != 1 {
		t.Fatalf("close_wait=%v ok=%v want 1 (same-pass census)", v, ok)
	}
}

func TestPerTupleMaxAbsentWithoutTables(t *testing.T) {
	cfg, _ := fixture(t) // default census seam errors
	c := New(cfg)
	if _, ok := metricValue(t, c, "node_host_agent_tcp_per_tuple_max_sockets",
		map[string]string{"node": "node-a"}); ok {
		t.Fatal("per-tuple max emitted from a failed sock_diag dump")
	}
}

func TestTCPTimeWaitOverflowCounter(t *testing.T) {
	cfg, _ := fixture(t)
	testutil.WriteFile(t, cfg.NetstatFile,
		"TcpExt: RcvPruned ListenOverflows ListenDrops TCPSynRetrans TCPTimeouts TCPTimeWaitOverflow\n"+
			"TcpExt: 0 12 3 45 67 89\n")
	testutil.WriteFile(t, cfg.SNMPFile,
		"Ip: Forwarding DefaultTTL InReceives ReasmFails\n"+
			"Ip: 1 64 100 4\n")
	c := New(cfg)
	node := map[string]string{"node": "node-a"}
	if v, ok := metricValue(t, c, "node_host_agent_netstat_tcp_tw_overflow_total",
		node); !ok || v != 89 {
		t.Fatalf("tw overflow=%v ok=%v want 89", v, ok)
	}
	if _, ok := metricValue(t, c, "node_host_agent_netstat_tcp_tw_overflow_total",
		node); !ok {
		t.Fatal("tw overflow vanished on second read")
	}
}

// TestDiagEndpointDecode: the census PerTuple keys (raw daddr bytes
// + big-endian dport) render byte-for-byte like the old /proc
// rem_address column decode did — including v4-mapped v6 endpoints
// (net.IP unpads them inside the brackets) and malformed passthrough.
func TestDiagEndpointDecode(t *testing.T) {
	key := func(ip string, port uint16) string {
		var raw net.IP
		if strings.Contains(ip, ":") {
			raw = net.ParseIP(ip).To16()
		} else {
			raw = net.ParseIP(ip).To4()
		}
		return string(raw) + string([]byte{byte(port >> 8), byte(port)})
	}
	for k, want := range map[string]string{
		key("127.0.0.1", 8080):        "127.0.0.1:8080",
		key("175.144.30.172", 35898):  "175.144.30.172:35898",
		key("::1", 22):                "[::1]:22",
		key("2001:db8::1", 8080):      "[2001:db8::1]:8080",
		key("::ffff:127.0.0.1", 8080): "[127.0.0.1]:8080",
		"junk":                        "junk",
		"0100007F":                    "0100007F",
	} {
		if got := netlinkx.DiagEndpoint(k); got != want {
			t.Fatalf("DiagEndpoint(%q)=%q want %q", k, got, want)
		}
	}
}

func TestMountinfoOver64KiBLineCounted(t *testing.T) {
	cfg, _ := fixture(t)
	longLower := strings.Repeat("/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1234/fs:", 1000)
	longLine := "42 29 0:45 / /var/lib/kubelet/pods/rootfs rw,relatime shared:100 - overlay overlay rw,lowerdir=" + longLower + "/base\n"
	if len(longLine) <= 64<<10 {
		t.Fatalf("fixture line too short: %d", len(longLine))
	}
	testutil.WriteFile(t, cfg.MountinfoFile,
		"22 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n"+
			longLine+
			"30 22 0:24 / /proc rw,nosuid - proc proc rw\n")

	c := New(cfg)
	v, ok := metricValue(t, c, "node_host_agent_mountinfo_entries_count", map[string]string{"node": "node-a"})
	if !ok || v != 3 {
		t.Fatalf("mountinfo_entries_count=%v ok=%v want 3", v, ok)
	}
}
