// netstack_tuning_test.go — unit tests for runtime RPS/RFS CPU steering,
// multi-queue NIC preservation, WireGuard overlay fq qdisc + txqueuelen
// remediation, and maintenance-hold suppression.
package nethealth

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/vishvananda/netlink"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func addSysNetIface(t *testing.T, sysClassNet, dev string, physical bool, txqlen string, rxQueues int, rpsCPUs, flowCnt string) {
	t.Helper()
	ifaceDir := filepath.Join(sysClassNet, dev)
	if err := os.MkdirAll(ifaceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if physical {
		if err := os.MkdirAll(filepath.Join(ifaceDir, "device"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if txqlen != "" {
		testutil.WriteFile(t, filepath.Join(ifaceDir, "tx_queue_len"), txqlen+"\n")
	}
	for i := range rxQueues {
		qDir := filepath.Join(ifaceDir, "queues", fmt.Sprintf("rx-%d", i))
		if err := os.MkdirAll(qDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if rpsCPUs != "" {
			testutil.WriteFile(t, filepath.Join(qDir, "rps_cpus"), rpsCPUs+"\n")
		}
		if flowCnt != "" {
			testutil.WriteFile(t, filepath.Join(qDir, "rps_flow_cnt"), flowCnt+"\n")
		}
	}
}

func readTrimmedSysFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func TestParseCPUListAndMask(t *testing.T) {
	cases := []struct {
		list     string
		wantCPUs []int
		wantMask string
	}{
		{"0-7\n", []int{0, 1, 2, 3, 4, 5, 6, 7}, "ff"},
		{"0-5", []int{0, 1, 2, 3, 4, 5}, "3f"},
		{"0-3,8-11", []int{0, 1, 2, 3, 8, 9, 10, 11}, "f0f"},
		{"4-7,0-3,2", []int{0, 1, 2, 3, 4, 5, 6, 7}, "ff"},
		{"0-31", func() []int {
			out := make([]int, 32)
			for i := range 32 {
				out[i] = i
			}
			return out
		}(), "ffffffff"},
		{"0-35", func() []int {
			out := make([]int, 36)
			for i := range 36 {
				out[i] = i
			}
			return out
		}(), "f,ffffffff"},
	}
	for _, tc := range cases {
		cpus, err := parseCPUList(tc.list)
		if err != nil {
			t.Fatalf("parseCPUList(%q) unexpected err: %v", tc.list, err)
		}
		if !slices.Equal(cpus, tc.wantCPUs) {
			t.Fatalf("parseCPUList(%q) = %v, want %v", tc.list, cpus, tc.wantCPUs)
		}
		words, err := cpuWordsFromList(cpus)
		if err != nil {
			t.Fatalf("cpuWordsFromList(%v) err: %v", cpus, err)
		}
		if got := formatCPUMaskWords(words); got != tc.wantMask {
			t.Fatalf("formatCPUMaskWords(%q) = %q, want %q", tc.list, got, tc.wantMask)
		}
		if !cpuMaskEqual(tc.wantMask+"\n", words) {
			t.Fatalf("cpuMaskEqual(%q, words) = false", tc.wantMask)
		}
		// Kernel sysfs files often zero-pad leading hex digits; equal must hold.
		padded := "0000" + strings.ReplaceAll(tc.wantMask, ",", ",0000")
		if strings.Contains(tc.wantMask, ",") {
			padded = "0000" + tc.wantMask
		}
		if !cpuMaskEqual(padded, words) {
			t.Fatalf("cpuMaskEqual(%q, words) = false", padded)
		}
	}

	if !cpuMaskEqual("000000ff\n", []uint32{0xff}) {
		t.Fatal("cpuMaskEqual(\"000000ff\", [0xff]) = false, want true")
	}
	if !cpuMaskEqual("00000000,000000ff\n", []uint32{0xff}) {
		t.Fatal("cpuMaskEqual(\"00000000,000000ff\", [0xff]) = false, want true")
	}
	if !cpuMaskEqual("0f,ffffffff\n", []uint32{0xffffffff, 0x0f}) {
		t.Fatal("cpuMaskEqual(\"0f,ffffffff\", [0xffffffff, 0x0f]) = false, want true")
	}
	if cpuMaskEqual("00\n", []uint32{0xff}) {
		t.Fatal("cpuMaskEqual(\"00\", [0xff]) = true, want false")
	}
	for _, bad := range []string{"", " , ", "7-2", "abc", "0-5000"} {
		if _, err := parseCPUList(bad); err == nil {
			t.Fatalf("parseCPUList(%q) = nil error, want error", bad)
		}
	}
}

func TestComputeRFSFlowCnt(t *testing.T) {
	cases := []struct {
		queues int
		want   int
	}{
		{0, 0},
		{1, 32768},
		{2, 16384},
		{3, 8192},
		{4, 8192},
		{8, 4096},
		{64, 1024},
	}
	for _, tc := range cases {
		if got := computeRFSFlowCnt(tc.queues); got != tc.want {
			t.Fatalf("computeRFSFlowCnt(%d) = %d, want %d", tc.queues, got, tc.want)
		}
	}
}

func TestNetstackTuning_CICDTopologyAndIdempotency(t *testing.T) {
	e := fixture(t, nil)
	testutil.WriteFile(t, e.n.cfg.sysCPUOnline, "0-7\n")

	// Realistic cicd VM topology: 8 vCPUs, 1-queue virtio eth0, wireguard.cali,
	// plus virtual interfaces that must be ignored.
	addSysNetIface(t, e.n.cfg.sysClassNet, "eth0", true, "1000", 1, "00", "0")
	addSysNetIface(t, e.n.cfg.sysClassNet, "wireguard.cali", false, "1000", 1, "00", "0")
	addSysNetIface(t, e.n.cfg.sysClassNet, "lo", false, "1000", 1, "00", "0")
	addSysNetIface(t, e.n.cfg.sysClassNet, "cali1234", false, "1000", 1, "00", "0")
	addSysNetIface(t, e.n.cfg.sysClassNet, "neb1", false, "4096", 1, "00", "0")
	addSysNetIface(t, e.n.cfg.sysClassNet, "eth0.100", true, "1000", 1, "00", "0")
	addSysNetIface(t, e.n.cfg.sysClassNet, "bond0", false, "1000", 1, "00", "0")

	qdiscState := map[string]string{
		"wireguard.cali": "noqueue",
		"eth0":           "fq_codel",
	}
	var sysfsWrites []string
	e.n.cfg.rootQdiscTypeFn = func(_ int, dev string) (string, error) {
		return qdiscState[dev], nil
	}
	e.n.cfg.ensureRootQdiscFqFn = func(_ int, dev string) (bool, error) {
		e.nlMu.Lock()
		e.qdiscCalls = append(e.qdiscCalls, dev)
		e.nlMu.Unlock()
		qdiscState[dev] = "fq"
		return true, nil
	}
	origWrite := e.n.cfg.writeSysfsFn
	e.n.cfg.writeSysfsFn = func(ctx context.Context, path, value string) error {
		sysfsWrites = append(sysfsWrites, filepath.Base(filepath.Dir(filepath.Dir(filepath.Dir(path))))+"/"+filepath.Base(path)+"="+value)
		return origWrite(ctx, path, value)
	}

	e.n.checkNetstackTuning(context.Background())

	if !slices.Equal(e.qdiscCalls, []string{"wireguard.cali"}) {
		t.Fatalf("qdiscCalls = %v, want [wireguard.cali] (physical eth0 qdisc must never be touched)", e.qdiscCalls)
	}
	if !slices.Equal(e.txqLenCalls, []string{"wireguard.cali=4096"}) {
		t.Fatalf("txqLenCalls = %v, want [wireguard.cali=4096]", e.txqLenCalls)
	}
	for _, dev := range []string{"eth0", "wireguard.cali"} {
		if got := readTrimmedSysFile(t, filepath.Join(e.n.cfg.sysClassNet, dev, "queues/rx-0/rps_cpus")); got != "ff" {
			t.Fatalf("%s rps_cpus = %q, want \"ff\"", dev, got)
		}
		if got := readTrimmedSysFile(t, filepath.Join(e.n.cfg.sysClassNet, dev, "queues/rx-0/rps_flow_cnt")); got != "32768" {
			t.Fatalf("%s rps_flow_cnt = %q, want \"32768\"", dev, got)
		}
	}
	for _, ignored := range []string{"lo", "cali1234", "neb1", "eth0.100", "bond0"} {
		if got := readTrimmedSysFile(t, filepath.Join(e.n.cfg.sysClassNet, ignored, "queues/rx-0/rps_cpus")); got != "00" {
			t.Fatalf("ignored interface %s rps_cpus = %q, want \"00\"", ignored, got)
		}
	}
	// Physical eth0 tx_queue_len stays 1000; simulate wireguard.cali tx_queue_len now 4096 + padded rps_cpus.
	testutil.WriteFile(t, filepath.Join(e.n.cfg.sysClassNet, "wireguard.cali/tx_queue_len"), "4096\n")
	testutil.WriteFile(t, filepath.Join(e.n.cfg.sysClassNet, "eth0/queues/rx-0/rps_cpus"), "000000ff\n")

	sysfsWrites = nil
	e.qdiscCalls = nil
	e.txqLenCalls = nil

	// Second cycle must be a complete no-op (even with zero-padded kernel rps_cpus format).
	e.n.checkNetstackTuning(context.Background())
	if len(e.qdiscCalls) != 0 || len(e.txqLenCalls) != 0 || len(sysfsWrites) != 0 {
		t.Fatalf("expected idempotent 2nd cycle, got qdisc=%v txq=%v writes=%v", e.qdiscCalls, e.txqLenCalls, sysfsWrites)
	}
	if got := promtest.ToFloat64(e.n.cycles.WithLabelValues(checkNetstackTuning, "ok")); got != 2 {
		t.Fatalf("cycles ok = %v, want 2", got)
	}
	if got := promtest.ToFloat64(e.n.actions.WithLabelValues(checkNetstackTuning, "wg_qdisc_fq")); got != 1 {
		t.Fatalf("wg_qdisc_fq actions = %v, want 1", got)
	}
	if got := promtest.ToFloat64(e.n.actions.WithLabelValues(checkNetstackTuning, "wg_txqueuelen")); got != 1 {
		t.Fatalf("wg_txqueuelen actions = %v, want 1", got)
	}
	if got := promtest.ToFloat64(e.n.actions.WithLabelValues(checkNetstackTuning, "rps")); got != 2 {
		t.Fatalf("rps actions = %v, want 2", got)
	}
	if got := promtest.ToFloat64(e.n.actions.WithLabelValues(checkNetstackTuning, "rfs")); got != 2 {
		t.Fatalf("rfs actions = %v, want 2", got)
	}
}

func TestNetstackTuning_MultiQueueNICAndCiliumWGPreserved(t *testing.T) {
	e := fixture(t, nil)
	testutil.WriteFile(t, e.n.cfg.sysCPUOnline, "0-5\n")

	// Multi-queue host (e.g. nonprod 6 vCPUs, 6 RX queues) must NOT enable RPS/RFS.
	addSysNetIface(t, e.n.cfg.sysClassNet, "eth0", true, "1000", 6, "00", "0")
	// cilium_wg0 already tuned to fq and tx_queue_len 4096 -> only 1-queue RPS applies.
	addSysNetIface(t, e.n.cfg.sysClassNet, "cilium_wg0", false, "4096", 1, "00", "0")

	e.n.cfg.rootQdiscTypeFn = func(_ int, dev string) (string, error) {
		if dev == "cilium_wg0" {
			return "fq", nil
		}
		return "", netlink.LinkNotFoundError{}
	}

	e.n.checkNetstackTuning(context.Background())

	if len(e.qdiscCalls) != 0 {
		t.Fatalf("expected no qdisc replacement when cilium_wg0 already has fq, got %v", e.qdiscCalls)
	}
	if len(e.txqLenCalls) != 0 {
		t.Fatalf("expected no txqueuelen raise when already 4096, got %v", e.txqLenCalls)
	}
	for i := range 6 {
		q := filepath.Join(e.n.cfg.sysClassNet, "eth0/queues", fmt.Sprintf("rx-%d", i))
		if got := readTrimmedSysFile(t, filepath.Join(q, "rps_cpus")); got != "00" {
			t.Fatalf("multi-queue eth0 rx-%d rps_cpus = %q, want \"00\" untouched", i, got)
		}
		if got := readTrimmedSysFile(t, filepath.Join(q, "rps_flow_cnt")); got != "0" {
			t.Fatalf("multi-queue eth0 rx-%d rps_flow_cnt = %q, want \"0\" untouched", i, got)
		}
	}
	if got := readTrimmedSysFile(t, filepath.Join(e.n.cfg.sysClassNet, "cilium_wg0/queues/rx-0/rps_cpus")); got != "3f" {
		t.Fatalf("cilium_wg0 rps_cpus = %q, want \"3f\"", got)
	}
	if got := readTrimmedSysFile(t, filepath.Join(e.n.cfg.sysClassNet, "cilium_wg0/queues/rx-0/rps_flow_cnt")); got != "32768" {
		t.Fatalf("cilium_wg0 rps_flow_cnt = %q, want \"32768\"", got)
	}
}

func TestNetstackTuning_HoldEmergencyHealSuppressesMutations(t *testing.T) {
	e := fixture(t, nil)
	testutil.WriteFile(t, e.n.cfg.sysCPUOnline, "0-7\n")
	addSysNetIface(t, e.n.cfg.sysClassNet, "eth0", true, "1000", 1, "00", "0")
	addSysNetIface(t, e.n.cfg.sysClassNet, "wireguard.cali", false, "1000", 1, "00", "0")

	e.n.cfg.rootQdiscTypeFn = func(int, string) (string, error) {
		return "noqueue", nil
	}
	e.n.cfg.Coord = &nodecoord.Coord{
		Now: func() time.Time { return e.now },
		GetAnnos: func(context.Context) (map[string]string, error) {
			return map[string]string{nodecond.KuredLockAnno: `{"nodeID":"other-node"}`}, nil
		},
	}

	e.n.checkNetstackTuning(context.Background())

	if len(e.qdiscCalls) != 0 || len(e.txqLenCalls) != 0 {
		t.Fatalf("holdEmergencyHeal allowed mutations: qdisc=%v txq=%v", e.qdiscCalls, e.txqLenCalls)
	}
	for _, dev := range []string{"eth0", "wireguard.cali"} {
		if got := readTrimmedSysFile(t, filepath.Join(e.n.cfg.sysClassNet, dev, "queues/rx-0/rps_cpus")); got != "00" {
			t.Fatalf("%s rps_cpus mutated under holdEmergencyHeal: %q", dev, got)
		}
	}
}

func TestNetstackTuning_CyclesErrorsAndWGv6(t *testing.T) {
	// Gated when sysClassNet is missing or empty.
	eMissing := fixture(t, nil)
	eMissing.n.cfg.sysClassNet = filepath.Join(t.TempDir(), "missing")
	eMissing.n.checkNetstackTuning(context.Background())
	if got := promtest.ToFloat64(eMissing.n.cycles.WithLabelValues(checkNetstackTuning, "gated")); got != 1 {
		t.Fatalf("missing sysClassNet gated = %v, want 1", got)
	}

	eEmpty := fixture(t, nil)
	eEmpty.n.cfg.sysClassNet = ""
	eEmpty.n.checkNetstackTuning(context.Background())
	if got := promtest.ToFloat64(eEmpty.n.cycles.WithLabelValues(checkNetstackTuning, "gated")); got != 1 {
		t.Fatalf("empty sysClassNet gated = %v, want 1", got)
	}

	// Aborted on cancelled context or unreadable sysClassNet (non-dir file).
	eCancel := fixture(t, nil)
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	eCancel.n.checkNetstackTuning(cctx)
	if got := promtest.ToFloat64(eCancel.n.cycles.WithLabelValues(checkNetstackTuning, "abort")); got != 1 {
		t.Fatalf("cancelled ctx abort = %v, want 1", got)
	}

	eNotDir := fixture(t, nil)
	notDir := filepath.Join(t.TempDir(), "not-a-dir")
	testutil.WriteFile(t, notDir, "x")
	eNotDir.n.cfg.sysClassNet = notDir
	eNotDir.n.checkNetstackTuning(context.Background())
	if got := promtest.ToFloat64(eNotDir.n.cycles.WithLabelValues(checkNetstackTuning, "abort")); got != 1 {
		t.Fatalf("non-dir sysClassNet abort = %v, want 1", got)
	}

	// Failing qdisc / txqueuelen mutations on wg-v6.cali must NOT log ACTION or count actions.
	eFail := fixture(t, nil)
	testutil.WriteFile(t, eFail.n.cfg.sysCPUOnline, "0-3\n")
	addSysNetIface(t, eFail.n.cfg.sysClassNet, "wg-v6.cali", false, "1000", 1, "00", "0")
	eFail.n.cfg.rootQdiscTypeFn = func(int, string) (string, error) {
		return "noqueue", nil
	}
	eFail.qdiscFail = func(string) error { return errors.New("netlink EPERM") }
	eFail.txqLenFail = func(string, int) error { return errors.New("netlink EPERM") }

	eFail.n.checkNetstackTuning(context.Background())

	if got := promtest.ToFloat64(eFail.n.actions.WithLabelValues(checkNetstackTuning, "wg_qdisc_fq")); got != 0 {
		t.Fatalf("wg_qdisc_fq action incremented on error: %v", got)
	}
	if got := promtest.ToFloat64(eFail.n.actions.WithLabelValues(checkNetstackTuning, "wg_txqueuelen")); got != 0 {
		t.Fatalf("wg_txqueuelen action incremented on error: %v", got)
	}
	if logs := logLines(t, eFail); strings.Contains(logs, "ACTION: netstack-tuning attached") || strings.Contains(logs, "ACTION: netstack-tuning raised") {
		t.Fatalf("phantom ACTION logged on netlink failures:\n%s", logs)
	}
	if got := readTrimmedSysFile(t, filepath.Join(eFail.n.cfg.sysClassNet, "wg-v6.cali/queues/rx-0/rps_cpus")); got != "f" {
		t.Fatalf("wg-v6.cali rps_cpus = %q, want \"f\"", got)
	}
}
