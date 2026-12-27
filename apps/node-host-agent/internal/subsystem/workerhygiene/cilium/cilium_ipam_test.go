// cilium_ipam_test.go — check 38 cilium-bpf-ipam leak/exhaustion
// latch + cilium.ParseCiliumIPAM shape coverage.
package cilium_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/cilium"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

// --- check: cilium-bpf-ipam (38) ---

// runningPod builds a Running pod on node-a; hostNetwork excludes it
// from the IPAM in-use count.
func runningPod(name, ns, uid string, hostNetwork bool) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: ns, UID: types.UID(uid),
		},
		Spec:   corev1.PodSpec{NodeName: "node-a", HostNetwork: hostNetwork},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	if !hostNetwork {
		// The IPAM check counts "pods holding an address" — a pod
		// without status.podIP is treated as not holding one.
		p.Status.PodIP = "10.0.0.1"
	}
	return p
}

func TestCiliumIPAMLeakedLatch(t *testing.T) {
	e := fixture(t)
	// 40 cilium-allocated IPs but only 5 in-use pods → 35 leaked.
	e.UnixBody = []byte(`{"ipam":{"ipv4":{"used":40,"available":100}}}`)
	latch := filepath.Join(e.StateDir, "state-cilium-ipam-exhausted")
	for i := 0; i < 5; i++ {
		p := runningPod(fmt.Sprintf("app-%d", i), "default",
			fmt.Sprintf("uid-%d", i), false)
		if _, err := e.CS.CoreV1().Pods("default").Create(context.Background(), p, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latch); !os.IsNotExist(err) {
		t.Fatal("latch on first suspect cycle")
	}
	if !strings.Contains(e.LogLines(t), "leaked=35") {
		t.Fatalf("missing suspect log:\n%s", e.LogLines(t))
	}
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latch); err != nil {
		t.Fatalf("latch missing after %d consecutive cycles: %v", 2, err)
	}
	if !strings.Contains(e.LogLines(t), "STATE-ENTER: cilium-ipam-exhausted") {
		t.Fatalf("missing STATE-ENTER log:\n%s", e.LogLines(t))
	}
	if got := testutil.ToFloat64(e.H.CiliumAllocated); got != 40 {
		t.Fatalf("allocated gauge=%v want 40", got)
	}
	if got := testutil.ToFloat64(e.H.CiliumLeaked); got != 35 {
		t.Fatalf("leaked gauge=%v want 35", got)
	}
}

func TestCiliumIPAMAvailableLowLatches(t *testing.T) {
	e := fixture(t)
	// Leak-free but the pool is nearly exhausted: available <=2 alone
	// arms the latch after ConsecNeeded.
	e.UnixBody = []byte(`{"ipam":{"ipv4":{"used":5,"available":2}}}`)
	for i := 0; i < 5; i++ {
		p := runningPod(fmt.Sprintf("app-%d", i), "default",
			fmt.Sprintf("uid-%d", i), false)
		if _, err := e.CS.CoreV1().Pods("default").Create(context.Background(), p, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	latch := filepath.Join(e.StateDir, "state-cilium-ipam-exhausted")
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latch); !os.IsNotExist(err) {
		t.Fatal("latch on first suspect cycle")
	}
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latch); err != nil {
		t.Fatalf("latch missing on available<=2: %v", err)
	}
	if got := testutil.ToFloat64(e.H.CiliumLeaked); got != 0 {
		t.Fatalf("leaked gauge=%v want 0", got)
	}
}

func TestCiliumIPAMHealthyClearsLatch(t *testing.T) {
	e := fixture(t)
	e.UnixBody = []byte(`{"ipam":{"ipv4":{"used":40,"available":100}}}`)
	latch := filepath.Join(e.StateDir, "state-cilium-ipam-exhausted")
	e.H.Cycle(context.Background())
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latch); err != nil {
		t.Fatalf("setup latch missing: %v", err)
	}
	// IPs reclaimed — leaked drops under the threshold.
	e.UnixBody = []byte(`{"ipam":{"ipv4":{"used":10,"available":130}}}`)
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latch); !os.IsNotExist(err) {
		t.Fatal("latch kept after IPAM recovered")
	}
	if wdepstest.Check[*cilium.CiliumIPAMCheck](e.H, wdeps.CheckCiliumIPAM).Fails != 0 {
		t.Fatalf("counter=%d want 0 after recovery", wdepstest.Check[*cilium.CiliumIPAMCheck](e.H, wdeps.CheckCiliumIPAM).Fails)
	}
	if !strings.Contains(e.LogLines(t), "STATE-EXIT: cilium-ipam-exhausted") {
		t.Fatalf("missing STATE-EXIT log:\n%s", e.LogLines(t))
	}
}

func TestCiliumIPAMHostNetworkExcludedFromInUse(t *testing.T) {
	e := fixture(t)
	// used=32, one normal Running pod, one hostNetwork pod — if
	// hostNetwork were counted in-use would be 2 → leaked 30 (no
	// latch); correct exclusion gives leaked=31 >30 → latch.
	e.UnixBody = []byte(`{"ipam":{"ipv4":{"used":32,"available":100}}}`)
	for _, p := range []*corev1.Pod{
		runningPod("app", "default", wdepstest.UIDA, false),
		runningPod("node-local-dns-x", "kube-system", wdepstest.UIDB, true),
	} {
		if _, err := e.CS.CoreV1().Pods(p.Namespace).Create(context.Background(), p, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	latch := filepath.Join(e.StateDir, "state-cilium-ipam-exhausted")
	e.H.Cycle(context.Background())
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latch); err != nil {
		t.Fatalf("latch missing — hostNetwork pod wrongly counted in-use: %v", err)
	}
	if got := testutil.ToFloat64(e.H.CiliumLeaked); got != 31 {
		t.Fatalf("leaked gauge=%v want 31 (hostNetwork excluded)", got)
	}
}

func TestCiliumIPAMInconclusiveKeepsCounter(t *testing.T) {
	e := fixture(t)
	e.UnixBody = []byte(`{"ipam":{"ipv4":{"used":40,"available":100}}}`)
	e.H.Cycle(context.Background())
	if wdepstest.Check[*cilium.CiliumIPAMCheck](e.H, wdeps.CheckCiliumIPAM).Fails != 1 {
		t.Fatalf("counter=%d want 1", wdepstest.Check[*cilium.CiliumIPAMCheck](e.H, wdeps.CheckCiliumIPAM).Fails)
	}
	// Socket fails → inconclusive: counter kept, not reset (same
	// hysteresis rule as checkCiliumInitStuck).
	e.UnixErr = errors.New("socket dead")
	e.H.Cycle(context.Background())
	if wdepstest.Check[*cilium.CiliumIPAMCheck](e.H, wdeps.CheckCiliumIPAM).Fails != 1 {
		t.Fatalf("counter=%d want 1 (inconclusive keeps)", wdepstest.Check[*cilium.CiliumIPAMCheck](e.H, wdeps.CheckCiliumIPAM).Fails)
	}
	if got := e.H.Cycles.WithLabelValues(wdeps.CheckCiliumIPAM, "abort"); testutil.ToFloat64(got) != 1 {
		t.Fatalf("abort=%v want 1", testutil.ToFloat64(got))
	}
	// Garbage body → same inconclusive path.
	e.UnixErr = nil
	e.UnixBody = []byte(`{"cilium":{"state":"Ok"}}`)
	e.H.Cycle(context.Background())
	if wdepstest.Check[*cilium.CiliumIPAMCheck](e.H, wdeps.CheckCiliumIPAM).Fails != 1 {
		t.Fatalf("counter=%d want 1 (unparseable keeps)", wdepstest.Check[*cilium.CiliumIPAMCheck](e.H, wdeps.CheckCiliumIPAM).Fails)
	}
}

func TestCiliumIPAMUpstreamArrayShape(t *testing.T) {
	e := fixture(t)
	// Real cilium healthz shape: ipam.ipv4 is the allocated-IP list
	// and allocations maps each IP to an owner-name STRING
	// ({"ip": "pod-a"}) — cluster-pool free slots appear as entries
	// with an empty-string owner. used=40 allocated, 2 free.
	ips := make([]string, 0, 40)
	var b strings.Builder
	b.WriteString(`{"ipam":{"ipv4":[`)
	for i := 0; i < 40; i++ {
		ip := fmt.Sprintf("10.0.0.%d", i+1)
		ips = append(ips, ip)
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, "%q", ip)
	}
	b.WriteString(`],"allocations":{`)
	for i, ip := range ips {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, "%q:%q", ip, fmt.Sprintf("pod-%d", i))
	}
	// Two pool entries with empty owner → available=2.
	b.WriteString(`,"10.0.0.250":"","10.0.0.251":""}}}`)
	e.UnixBody = []byte(b.String())
	latch := filepath.Join(e.StateDir, "state-cilium-ipam-exhausted")
	e.H.Cycle(context.Background())
	e.H.Cycle(context.Background())
	if _, err := os.Stat(latch); err != nil {
		t.Fatalf("latch missing (leaked=40>30 AND available=2): %v", err)
	}
	if got := testutil.ToFloat64(e.H.CiliumAllocated); got != 40 {
		t.Fatalf("allocated gauge=%v want 40 (array length)", got)
	}
}

func TestParseCiliumIPAMShapes(t *testing.T) {
	for _, tc := range []struct {
		name      string
		body      string
		wantUsed  int
		wantAvail int
		wantOK    bool
	}{
		{"object numbers", `{"ipam":{"ipv4":{"used":10,"available":3}}}`, 10, 3, true},
		{"object collections", `{"ipam":{"ipv4":{"used":["a","b"],"available":[]}}}`, 2, 0, true},
		{"object missing available", `{"ipam":{"ipv4":{"used":4}}}`, 4, -1, true},
		{"array", `{"ipam":{"ipv4":["10.0.0.1","10.0.0.2"]}}`, 2, -1, true},
		{"array real allocations", `{"ipam":{"ipv4":["10.0.0.1"],"allocations":{"10.0.0.1":"pod-a","10.0.0.9":""}}}`, 1, 1, true},
		{"array all-owned allocations without mode", `{"ipam":{"ipv4":["10.0.0.1"],"allocations":{"10.0.0.1":"pod-a"}}}`, 1, -1, true},
		{"array all-owned allocations in cluster-pool mode", `{"ipam":{"mode":"cluster-pool","ipv4":["10.0.0.1"],"allocations":{"10.0.0.1":"pod-a"}}}`, 1, 0, true},
		{"array all-owned allocations in multi-pool mode", `{"ipam":{"mode":"multi-pool","ipv4":["10.0.0.1"],"allocations":{"10.0.0.1":"pod-a"}}}`, 1, 0, true},
		{"array all-owned allocations in kubernetes non-pool mode", `{"ipam":{"mode":"kubernetes","ipv4":["10.0.0.1"],"allocations":{"10.0.0.1":"pod-a"}}}`, 1, -1, true},
		{"bare number", `{"ipam":{"ipv4":7}}`, 7, -1, true},
		{"no ipam", `{"cilium":{"state":"Ok"}}`, 0, -1, false},
		{"garbage", `not json`, 0, -1, false},
		{"empty ipv4", `{"ipam":{"status":"Ok"}}`, 0, -1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			used, avail, ok := cilium.ParseCiliumIPAM([]byte(tc.body))
			if ok != tc.wantOK || used != tc.wantUsed || avail != tc.wantAvail {
				t.Fatalf("cilium.ParseCiliumIPAM(%s)=(%d,%d,%v) want (%d,%d,%v)",
					tc.body, used, avail, ok, tc.wantUsed, tc.wantAvail, tc.wantOK)
			}
		})
	}
}

// --- Run gates, inconclusive rounds, and gauge clamping ---

// TestCiliumIPAMRunGatesKeepCounter: an API flake, an unreadable
// socket and an unparseable healthz body are all inconclusive — the
// exhausted streak is kept, never reset by missing evidence.
func TestCiliumIPAMRunGatesKeepCounter(t *testing.T) {
	cycle := func(e *env, apiok bool) *wdeps.CycleEnv {
		return &wdeps.CycleEnv{APIOK: apiok, WorkerActive: true}
	}
	// API unreachable → abort before the socket read.
	e := fixture(t)
	e.UnixBody = []byte(`{"ipam":{"ipv4":{"used":40,"available":0}}}`)
	c := wdepstest.Check[*cilium.CiliumIPAMCheck](e.H, wdeps.CheckCiliumIPAM)
	c.Fails = 1
	c.Run(context.Background(), cycle(e, false))
	if c.Fails != 1 {
		t.Fatalf("Fails=%d want 1 after the API abort", c.Fails)
	}

	// Socket unreadable → abort, counter kept.
	e = fixture(t)
	e.UnixBody = []byte(`{"ipam":{"ipv4":{"used":40,"available":0}}}`)
	e.UnixErr = errors.New("socket gone")
	c = wdepstest.Check[*cilium.CiliumIPAMCheck](e.H, wdeps.CheckCiliumIPAM)
	c.Fails = 1
	c.Run(context.Background(), cycle(e, true))
	if c.Fails != 1 {
		t.Fatalf("Fails=%d want 1 after the socket abort", c.Fails)
	}

	// No parseable ipam section → suspect line + abort, counter kept.
	e = fixture(t)
	e.UnixBody = []byte(`{"router":{"h":1}}`)
	c = wdepstest.Check[*cilium.CiliumIPAMCheck](e.H, wdeps.CheckCiliumIPAM)
	c.Fails = 1
	c.Run(context.Background(), cycle(e, true))
	if c.Fails != 1 {
		t.Fatalf("Fails=%d want 1 after the unparseable body", c.Fails)
	}
	if !strings.Contains(e.LogLines(t), "no parseable ipam.ipv4 data") {
		t.Fatalf("missing inconclusive line:\n%s", e.LogLines(t))
	}
}

// TestCiliumIPAMRunLeakedClampsToZero: more pods holding addresses
// than the agent reports allocated → leaked clamps at 0 (never a
// negative gauge), and the allocated gauge still publishes.
func TestCiliumIPAMRunLeakedClampsToZero(t *testing.T) {
	inUse := func(ip string) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "p" + ip, Namespace: "default"},
			Spec:       corev1.PodSpec{NodeName: "node-a"},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIP: ip},
		}
	}
	e := fixture(t, inUse("10.244.0.11"), inUse("10.244.0.12"))
	e.UnixBody = []byte(`{"ipam":{"ipv4":{"used":2,"available":10}}}`)
	e.H.Cycle(context.Background())
	if got := testutil.ToFloat64(e.H.CiliumLeaked); got != 0 {
		t.Fatalf("leaked gauge=%v want 0 (clamped)", got)
	}
	if got := testutil.ToFloat64(e.H.CiliumAllocated); got != 2 {
		t.Fatalf("allocated gauge=%v want 2", got)
	}
	if wdepstest.Check[*cilium.CiliumIPAMCheck](e.H, wdeps.CheckCiliumIPAM).Fails != 0 {
		t.Fatal("a clamped round must not arm the exhaustion streak")
	}
}

func TestCiliumIPAMEmptyIPV4ObjectAbortsPreservesLatch(t *testing.T) {
	used, avail, ok := cilium.ParseCiliumIPAM([]byte(`{"ipam":{"ipv4":{}}}`))
	if ok || used != 0 || avail != -1 {
		t.Fatalf("ParseCiliumIPAM(empty ipv4) = (%d,%d,%v), want (0,-1,false)", used, avail, ok)
	}

	e := fixture(t)
	e.UnixBody = []byte(`{"ipam":{"ipv4":{"used":40,"available":100}}}`)
	e.H.Cycle(context.Background())
	e.H.Cycle(context.Background())
	if !e.H.State.Exists(latchdefs.LatchCiliumIPAMExhausted) {
		t.Fatal("setup: LatchCiliumIPAMExhausted not armed")
	}

	// Empty ipv4 object must abort and preserve Fails, gauges, and latch.
	e.UnixBody = []byte(`{"ipam":{"ipv4":{}}}`)
	chk := wdepstest.Check[*cilium.CiliumIPAMCheck](e.H, wdeps.CheckCiliumIPAM)
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCiliumIPAM, "abort")); got != 1 {
		t.Fatalf("abort=%v want 1", got)
	}
	if !e.H.State.Exists(latchdefs.LatchCiliumIPAMExhausted) {
		t.Fatal("LatchCiliumIPAMExhausted falsely exited on empty ipam.ipv4 object")
	}
	if got := testutil.ToFloat64(e.H.CiliumAllocated); got != 40 {
		t.Fatalf("CiliumAllocated=%v want preserved 40", got)
	}
	if got := testutil.ToFloat64(e.H.CiliumLeaked); got != 40 {
		t.Fatalf("CiliumLeaked=%v want preserved 40", got)
	}

	// Valid healthy payload exits latch cleanly.
	e.UnixBody = []byte(`{"ipam":{"ipv4":{"used":1,"available":100}}}`)
	chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
	if e.H.State.Exists(latchdefs.LatchCiliumIPAMExhausted) {
		t.Fatal("LatchCiliumIPAMExhausted did not exit on healthy payload")
	}
}

func TestW019CiliumIPAMPeakZeroFreePreservesLatchWithoutFalseNonPool(t *testing.T) {
	mkPoolHealthz := func(mode string, usedCount, freeCount int) []byte {
		var b strings.Builder
		b.WriteString(`{"ipam":{`)
		if mode != "" {
			fmt.Fprintf(&b, `"mode":%q,`, mode)
		}
		b.WriteString(`"ipv4":[`)
		for i := range usedCount {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `"10.0.0.%d"`, i+1)
		}
		b.WriteString(`],"allocations":{`)
		first := true
		for i := range usedCount {
			if !first {
				b.WriteString(",")
			}
			first = false
			fmt.Fprintf(&b, `"10.0.0.%d":"pod-%d"`, i+1, i+1)
		}
		for i := range freeCount {
			if !first {
				b.WriteString(",")
			}
			first = false
			fmt.Fprintf(&b, `"10.0.1.%d":""`, i+1)
		}
		b.WriteString(`}}}`)
		return []byte(b.String())
	}
	mkRunningPods := func(n int) []corev1.Pod {
		pods := make([]corev1.Pod, n)
		for i := range n {
			pods[i] = corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("p-%d", i), Namespace: "default"},
				Spec:       corev1.PodSpec{NodeName: "node-a"},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIP: fmt.Sprintf("10.0.0.%d", i+1)},
			}
		}
		return pods
	}

	t.Run("omitted_mode_remembers_pool_after_empty_owner_so_peak_0_free_keeps_latch", func(t *testing.T) {
		e := fixture(t)
		chk := wdepstest.Check[*cilium.CiliumIPAMCheck](e.H, wdeps.CheckCiliumIPAM)
		pods := mkRunningPods(40)
		ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: pods}

		// Cycles 1-2: leaked=0, 1 free IP left -> arms exhaustion latch and records pool mode.
		e.UnixBody = mkPoolHealthz("", 40, 1)
		chk.Run(context.Background(), ce)
		chk.Run(context.Background(), ce)
		if !e.H.State.Exists(latchdefs.LatchCiliumIPAMExhausted) {
			t.Fatal("setup: LatchCiliumIPAMExhausted not armed at available=1")
		}

		// Cycle 3: peak exhaustion — remaining IP allocated (0 empty owners in allocations, leaked=0).
		// Must NOT clear the latch!
		pods41 := mkRunningPods(41)
		ce41 := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: pods41}
		e.UnixBody = mkPoolHealthz("", 41, 0)
		chk.Run(context.Background(), ce41)
		if !e.H.State.Exists(latchdefs.LatchCiliumIPAMExhausted) {
			t.Fatal("LatchCiliumIPAMExhausted cleared at peak 0 free IPs!")
		}
		if chk.Fails < 3 {
			t.Fatalf("Fails=%d want >=3 across peak exhaustion", chk.Fails)
		}

		// Cycle 4: pool recovers free IPs -> exits latch cleanly.
		e.UnixBody = mkPoolHealthz("", 35, 6)
		chk.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: mkRunningPods(35)})
		if e.H.State.Exists(latchdefs.LatchCiliumIPAMExhausted) {
			t.Fatal("LatchCiliumIPAMExhausted did not exit when pool freed IPs")
		}
	})

	t.Run("cluster_pool_mode_latches_at_0_free_from_first_cycle", func(t *testing.T) {
		e := fixture(t)
		chk := wdepstest.Check[*cilium.CiliumIPAMCheck](e.H, wdeps.CheckCiliumIPAM)
		ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: mkRunningPods(10)}
		e.UnixBody = mkPoolHealthz("cluster-pool", 10, 0)
		chk.Run(context.Background(), ce)
		chk.Run(context.Background(), ce)
		if !e.H.State.Exists(latchdefs.LatchCiliumIPAMExhausted) {
			t.Fatal("cluster-pool with 0 free IPs failed to latch exhaustion")
		}
	})

	t.Run("non_pool_mode_never_false_latches_on_all_owned_allocations", func(t *testing.T) {
		for _, mode := range []string{"", "kubernetes"} {
			t.Run("mode_"+mode, func(t *testing.T) {
				e := fixture(t)
				chk := wdepstest.Check[*cilium.CiliumIPAMCheck](e.H, wdeps.CheckCiliumIPAM)
				ce := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: mkRunningPods(10)}
				e.UnixBody = mkPoolHealthz(mode, 10, 0)
				chk.Run(context.Background(), ce)
				chk.Run(context.Background(), ce)
				if e.H.State.Exists(latchdefs.LatchCiliumIPAMExhausted) {
					t.Fatalf("non-pool mode %q false-latched exhaustion on all-owned dump", mode)
				}
				if chk.Fails != 0 {
					t.Fatalf("Fails=%d want 0 for non-pool mode %q", chk.Fails, mode)
				}
			})
		}
	})
}

func TestCiliumIPAMNonCiliumNodeQuietlyOK(t *testing.T) {
	e := fixture(t)
	e.UnixErr = os.ErrNotExist
	chk := wdepstest.Check[*cilium.CiliumIPAMCheck](e.H, wdeps.CheckCiliumIPAM)
	chk.Run(t.Context(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCiliumIPAM, "abort")); got != 0 {
		t.Fatalf("non-Cilium node should not abort, got abort=%v", got)
	}
	if got := testutil.ToFloat64(e.H.Cycles.WithLabelValues(wdeps.CheckCiliumIPAM, "ok")); got != 1 {
		t.Fatalf("non-Cilium node should record ok=1, got %v", got)
	}
}
