// cilium_internal_test.go — package-internal coverage for the
// unexported cilium helpers the external cilium_test suites can only
// reach through full Cycles: the WireGuard peer-count parser, the
// Ready-node fallback count, the BPF service-map desync detector and
// its EndpointSlice readiness source, plus the envoy xDS reject
// parser (exported, kept beside its package peers).
package cilium

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/latchdefs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/procfs"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/subframe"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

// cDeps builds a minimal *wdeps.Deps over the shared fixture — the
// same construction workerhygiene.New does, minus the parent
// package (importing it here would cycle).
func cDeps(t *testing.T, objs ...runtime.Object) (*wdeps.Deps, *wdepstest.Fixture) {
	t.Helper()
	f := wdepstest.New(t, objs...)
	cfg := f.Cfg
	cfg.ApplyDefaults()
	d := &wdeps.Deps{
		Cfg:  cfg,
		Proc: procfs.New(cfg.ProcRoot),
		State: subframe.StoreAt(cfg.WatchdogStateDir, cfg.WatchdogLogFile,
			cfg.Seams.Host.Clock,
			func() *slog.Logger {
				return slog.New(slog.NewTextHandler(io.Discard, nil))
			}),
	}
	d.Cycles, d.Actions = subframe.Counters("cilium-test",
		"test cycles", "test actions")
	f.Bind(d)
	return d, f
}

func readyNode(name string, labels map[string]string, ready bool) *corev1.Node {
	cond := corev1.NodeCondition{
		Type:   corev1.NodeReady,
		Status: corev1.ConditionFalse,
	}
	if ready {
		cond.Status = corev1.ConditionTrue
	}
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels},
		Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{cond}},
	}
}

func TestParseCiliumEncryptPeers(t *testing.T) {
	for name, tc := range map[string]struct {
		out  string
		want int
		ok   bool
	}{
		"json nested":     {out: `{"status":{"encryption":{"num-peers":5}}}`, want: 5, ok: true},
		"json snake":      {out: `{"num_peers":3}`, want: 3, ok: true},
		"json largest":    {out: `{"interfaces":[{"num-peers":2},{"num-peers":7}]}`, want: 7, ok: true},
		"json no field":   {out: `{"mode":"disabled"}`, want: 0, ok: false},
		"text numPeers":   {out: "Decryption: 1\nNumPeers: 4\n", want: 4, ok: true},
		"text num_peers=": {out: "num_peers=2\n", want: 2, ok: true},
		"text absent":     {out: "encryption: disabled\n", want: 0, ok: false},
		"garbage":         {out: "", want: 0, ok: false},
	} {
		got, ok := ParseCiliumEncryptPeers(tc.out)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("%s: ParseCiliumEncryptPeers=%d,%v want %d,%v",
				name, got, ok, tc.want, tc.ok)
		}
	}
}

func TestReadyNodeCountFiltersVirtualAndControlPlane(t *testing.T) {
	d, _ := cDeps(t,
		readyNode("w1", nil, true),
		readyNode("w2", nil, false),
		readyNode("cp", map[string]string{
			"node-role.kubernetes.io/control-plane": "true"}, true),
		readyNode("liqo", map[string]string{"liqo.io/type": "virtual-node"}, true),
		readyNode("vk", map[string]string{"virtual-kubelet.io/provider": "azure"}, true),
		readyNode("vk2", map[string]string{"type": "virtual-kubelet"}, true),
	)
	if got := readyNodeCount(d, context.Background()); got != 1 {
		t.Fatalf("readyNodeCount=%d want 1 (only w1)", got)
	}
}

func TestServiceReadyEndpoints(t *testing.T) {
	slice := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "kube-dns-abc",
			Namespace: "kube-system",
			Labels:    map[string]string{endpointSliceServiceLabel: "kube-dns"},
		},
		Endpoints: []discoveryv1.Endpoint{
			{Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}},
			{Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(false)}},
			{}, // nil Ready defaults ready
		},
	}
	d, _ := cDeps(t, slice)
	ctx := context.Background()
	c := &CiliumLRPCheck{d: d}
	ready, ok := c.serviceReadyEndpoints(ctx, "kube-system", "kube-dns")
	if !ok || ready != 2 {
		t.Fatalf("slice path ready=%d ok=%v want 2,true", ready, ok)
	}

	// Fallback: no slices → the legacy corev1.Endpoints object.
	d2, _ := cDeps(t, sliceFallbackEndpoints())
	c2 := &CiliumLRPCheck{d: d2}
	ready, ok = c2.serviceReadyEndpoints(ctx, "default", "kubernetes")
	if !ok || ready != 3 {
		t.Fatalf("endpoints fallback ready=%d ok=%v want 3,true", ready, ok)
	}

	// Unreadable: neither slices nor Endpoints exist.
	d3, _ := cDeps(t)
	c3 := &CiliumLRPCheck{d: d3}
	if ready, ok = c3.serviceReadyEndpoints(ctx, "x", "gone"); ok || ready != 0 {
		t.Fatalf("unreadable ready=%d ok=%v want 0,false", ready, ok)
	}
}

func sliceFallbackEndpoints() *corev1.Endpoints {
	return &corev1.Endpoints{
		ObjectMeta: metav1.ObjectMeta{Name: "kubernetes", Namespace: "default"},
		Subsets: []corev1.EndpointSubset{
			{Addresses: []corev1.EndpointAddress{{IP: "10.0.0.1"}, {IP: "10.0.0.2"}}},
			{Addresses: []corev1.EndpointAddress{{IP: "10.0.0.3"}}},
		},
	}
}

func TestServiceDesyncStreakAndReset(t *testing.T) {
	ctx := context.Background()
	// Both services synced: ready endpoints in the apiserver AND
	// backends in the BPF map.
	d, f := cDeps(t, dnsReadySlice())
	f.SvcBackends = map[string]int{
		"kube-system/kube-dns": 2,
		"default/kubernetes":   1,
	}
	c := NewCiliumLRP(d)
	e := &wdeps.CycleEnv{APIOK: true}

	if c.serviceDesync(ctx, e, nil) {
		t.Fatal("no desync evidence must return false")
	}
	// Flip kube-dns to 0 backends — first desync cycle is still
	// inside the streak-pending window (no agent kill attempted).
	f.SvcBackends = map[string]int{"default/kubernetes": 1, "kube-system/kube-dns": 0}
	if !c.serviceDesync(ctx, e, nil) {
		t.Fatal("desynced map must report true (caller skips nld section)")
	}
	// Reset: backends appear → streak cleared.
	f.SvcBackends = map[string]int{"kube-system/kube-dns": 2}
	if c.serviceDesync(ctx, e, nil) {
		t.Fatal("synced map must return false")
	}

	// Unreadable agent map — inconclusive, false.
	f.SvcErr = context.DeadlineExceeded
	if c.serviceDesync(ctx, e, nil) {
		t.Fatal("unreadable map must be inconclusive (false)")
	}
}

func dnsReadySlice() *discoveryv1.EndpointSlice {
	return &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "kube-dns-abc",
			Namespace: "kube-system",
			Labels:    map[string]string{endpointSliceServiceLabel: "kube-dns"},
		},
		Endpoints: []discoveryv1.Endpoint{
			{Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}},
		},
	}
}

func TestParseEnvoyXDSRejected(t *testing.T) {
	body := []byte(strings.Join([]string{
		"cluster.upstream_cx_total: 5",
		"cluster.cds.update_rejected: 3",
		"listener_manager.lds.update_rejected: 2",
		"cluster_manager.rds.update_rejected: 1",
		"cluster.update_rejected: 9", // no cds/lds/rds segment — excluded
		"cds.update_attempted: 100",  // not a rejected counter
		"listener_manager.lds.update_rejected: 4",
	}, "\n"))
	if got := ParseEnvoyXDSRejected(body); got != 10 {
		t.Fatalf("ParseEnvoyXDSRejected=%d want 10", got)
	}
	if got := ParseEnvoyXDSRejected(nil); got != 0 {
		t.Fatalf("empty body=%d want 0", got)
	}
}

// The xDS bookkeeping must die with the envoy container: no
// cilium-envoy task resets the streak AND the baseline, and a
// successful killCiliumEnvoy does the same — the replacement envoy's
// update_rejected counters start at zero, so a stale baseline would
// misread its first pushes.
func TestCiliumEnvoyXDSBookkeepingResets(t *testing.T) {
	d, f := cDeps(t)
	c := &CiliumEnvoyCheck{d: d}
	c.fails, c.xdsFails, c.xdsInit, c.xdsLast = 3, 2, true, 42

	// No cilium-envoy task in the fixture → Run's absent-envoy reset.
	c.Run(context.Background(), &wdeps.CycleEnv{WorkerActive: true})
	if c.fails != 0 || c.xdsFails != 0 || c.xdsInit {
		t.Fatalf("absent envoy did not reset: fails=%d xdsFails=%d xdsInit=%v",
			c.fails, c.xdsFails, c.xdsInit)
	}

	// A successful kill resets the same fields.
	f.MkLiveTask(t, wdepstest.UIDF, "cilium-envoy", 555)
	c.fails, c.xdsFails, c.xdsInit, c.xdsLast = 3, 2, true, 42
	c.killCiliumEnvoy(context.Background(), []wdeps.CtrTask{
		{ID: "task-cilium-envoy-" + wdepstest.UIDF[:8], Name: "cilium-envoy", Live: true, PID: 555, Comm: "fakeproc", StartTime: "12345"},
	}, "test")
	if c.fails != 0 || c.xdsFails != 0 || c.xdsInit {
		logb, _ := os.ReadFile(d.Cfg.WatchdogLogFile)
		t.Fatalf("kill did not reset: fails=%d xdsFails=%d xdsInit=%v log=%s",
			c.fails, c.xdsFails, c.xdsInit, string(logb))
	}
	killed := false
	for _, k := range f.Kills {
		if k.PID == 555 && k.Sig == syscall.SIGKILL {
			killed = true
		}
	}
	if !killed {
		t.Fatalf("envoy pid not SIGKILLed: %+v", f.Kills)
	}
}

// TestCiliumEnvoyXDSKillSkipsReadyProbe: when the xDS NACK streak
// crosses ConsecNeeded, killCiliumEnvoy must END the cycle. The
// missing return made Run fall through to the /ready probe of the
// process it had just SIGKILLed — probing the corpse burns a /ready
// fail on a restart the check itself ordered (and risks a second
// kill on a streak the restart was meant to clear). /ready stays
// HEALTHY here so the only ready-probe calls are the pre-kill
// cycles': a third call proves the fall-through.
func TestCiliumEnvoyXDSKillSkipsReadyProbe(t *testing.T) {
	d, f := cDeps(t)
	f.MkLiveTask(t, wdepstest.UIDF, "cilium-envoy", 555)

	// A growing update_rejected sum: the first read only baselines,
	// ConsecNeeded (2) positive deltas then fire the kill on the
	// 3rd Run.
	var pushes int
	d.Cfg.Seams.Probe.HTTPGetBody = func(_ context.Context, _ string,
		_ time.Duration) ([]byte, error) {
		pushes++
		return []byte(fmt.Sprintf(
			"cluster_manager.cds.update_rejected: %d\n"+
				"cluster_manager.lds.update_rejected: %d\n",
			pushes*5, pushes*3)), nil
	}
	readyCalls := 0
	origReady := d.Cfg.Seams.Probe.ProbeHTTPStatus
	d.Cfg.Seams.Probe.ProbeHTTPStatus = func(ctx context.Context,
		url, bearer string, timeout time.Duration) (int, error) {
		readyCalls++
		return origReady(ctx, url, bearer, timeout)
	}

	c := &CiliumEnvoyCheck{d: d}
	env := &wdeps.CycleEnv{WorkerActive: true}
	c.Run(context.Background(), env) // baseline
	c.Run(context.Background(), env) // delta 1 → xdsFails=1, still probes
	if readyCalls != 2 || c.xdsFails != 1 {
		t.Fatalf("pre-kill cycles: readyCalls=%d xdsFails=%d want 2/1",
			readyCalls, c.xdsFails)
	}
	c.Run(context.Background(), env) // delta 2 → xdsFails=2 → kill + return

	killed := false
	for _, k := range f.Kills {
		if k.PID == 555 && k.Sig == syscall.SIGKILL {
			killed = true
		}
	}
	if !killed {
		t.Fatalf("xDS streak must SIGKILL the envoy task: %+v", f.Kills)
	}
	if readyCalls != 2 {
		t.Fatalf("ready probe ran %d times — the kill cycle must return "+
			"before probing the just-killed process", readyCalls)
	}
}

func TestCiliumEnvoyXDSCooldownDoesNotSkipReadyProbe(t *testing.T) {
	d, f := cDeps(t)
	f.MkLiveTask(t, wdepstest.UIDF, "cilium-envoy", 555)
	// Spend the envoy restart cooldown so the xDS kill is skipped (killed=false).
	d.State.RateSpend("last-cilium-envoy-restart")

	var pushes int
	d.Cfg.Seams.Probe.HTTPGetBody = func(_ context.Context, _ string, _ time.Duration) ([]byte, error) {
		pushes++
		return []byte(fmt.Sprintf("cluster_manager.cds.update_rejected: %d\n", pushes*5)), nil
	}
	readyCalls := 0
	d.Cfg.Seams.Probe.ProbeHTTPStatus = func(_ context.Context, _ string, _ string, _ time.Duration) (int, error) {
		readyCalls++
		return http.StatusServiceUnavailable, nil
	}

	c := &CiliumEnvoyCheck{d: d}
	env := &wdeps.CycleEnv{WorkerActive: true}
	c.Run(context.Background(), env) // baseline + ready fail 1
	c.Run(context.Background(), env) // delta 1 (xdsFails=1) + ready fail 2 -> enters down latch
	c.Run(context.Background(), env) // delta 2 (xdsFails=2 -> cooldown skips kill) -> MUST still probe /ready!
	if readyCalls != 3 {
		t.Fatalf("ready probe skipped when xDS kill hit cooldown: readyCalls=%d want 3", readyCalls)
	}
	if !d.State.Exists(latchdefs.LatchCiliumEnvoyDown) {
		t.Fatal("expected LatchCiliumEnvoyDown when /ready=503 and xDS kill was skipped")
	}
}

// TestCiliumUnhealthySubsystems — the healthz walk behind the
// envoy-xds-lrp check: nested subsystem maps resolve to dotted
// paths, Ok/Disabled are healthy, invalid JSON is inconclusive.
func TestCiliumUnhealthySubsystems(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want []string
	}{
		{
			name: "all healthy",
			body: `{"cluster":{"cilium":{"state":"Ok"},"operator":{"state":"Disabled"}}}`,
			want: nil,
		},
		{
			name: "nested failure",
			body: `{"cluster":{"cilium":{"state":"Failure"}}}`,
			want: []string{"cluster.cilium=Failure"},
		},
		{
			name: "multiple bad sorted",
			body: `{"b":{"state":"Warning"},"a":{"state":"Failure"}}`,
			want: []string{"a=Failure", "b=Warning"},
		},
		{
			name: "state at top level",
			body: `{"state":"Ok","sub":{"state":"Stale"}}`,
			want: []string{"sub=Stale"},
		},
		{
			name: "invalid json",
			body: `{not json`,
			want: nil,
		},
		{
			name: "non-map json",
			body: `["state","Failure"]`,
			want: nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ciliumUnhealthySubsystems([]byte(tc.body))
			if len(got) != len(tc.want) {
				t.Fatalf("got %v want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("got %v want %v", got, tc.want)
				}
			}
		})
	}
}

// TestIPAMCountShapes — the healthz ipam value reader accepts a bare
// number, an array or an object (counted by length); null, empty and
// unparseable values report not-found.
func TestIPAMCountShapes(t *testing.T) {
	for _, tc := range []struct {
		in     string
		want   int
		wantOK bool
	}{
		{`7`, 7, true},
		{`3.9`, 3, true}, // JSON numbers are floats — the count truncates
		{`[{"ip":1},{"ip":2},{"ip":3}]`, 3, true},
		{`{"10.0.0.1":"pod-a","10.0.0.2":""}`, 2, true},
		{`null`, 0, false},
		{`   `, 0, false},
		{`garbage`, 0, false},
		{`{"nope"`, 0, false},
		{`[{"nope"`, 0, false},
	} {
		got, ok := ipamCount(jsontext.Value(tc.in))
		if got != tc.want || ok != tc.wantOK {
			t.Fatalf("ipamCount(%q)=%d,%v want %d,%v", tc.in, got, ok, tc.want, tc.wantOK)
		}
	}
}

// TestFreeIPAMPoolShapes — pool-mode allocations: empty owner strings
// are the free markers (string OR {"owner": ""} wire shapes), an
// all-owned map is indistinguishable from an allocated-only dump →
// not-found, and a missing map is not-found.
func TestFreeIPAMPoolShapes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		m      map[string]jsontext.Value
		want   int
		wantOK bool
	}{
		{"empty map", map[string]jsontext.Value{}, 0, false},
		{"all owned", map[string]jsontext.Value{
			"10.0.0.1": jsontext.Value(`"pod-a"`),
			"10.0.0.2": jsontext.Value(`"node-x"`),
		}, 0, false},
		{"mixed string owners", map[string]jsontext.Value{
			"10.0.0.1": jsontext.Value(`"pod-a"`),
			"10.0.0.2": jsontext.Value(`""`),
		}, 1, true},
		{"object owner shapes", map[string]jsontext.Value{
			"10.0.0.1": jsontext.Value(`{"owner":""}`),
			"10.0.0.2": jsontext.Value(`{"owner":"pod-b"}`),
		}, 1, true},
		{"garbage value skipped", map[string]jsontext.Value{
			"10.0.0.1": jsontext.Value(`garbage`),
		}, 0, false},
	} {
		got, ok := freeIPAMPool(tc.m)
		if got != tc.want || ok != tc.wantOK {
			t.Fatalf("%s: freeIPAMPool=%d,%v want %d,%v", tc.name, got, ok, tc.want, tc.wantOK)
		}
	}

	// Known pool mode (poolKnown=true) distinguishes 0 free IPs from absent pool info,
	// while still refusing all-garbage maps.
	allOwned := map[string]jsontext.Value{
		"10.0.0.1": jsontext.Value(`"pod-a"`),
		"10.0.0.2": jsontext.Value(`"pod-b"`),
	}
	if free, sawEmpty, ok := freeIPAMPoolMode(allOwned, true); free != 0 || sawEmpty || !ok {
		t.Fatalf("freeIPAMPoolMode(allOwned, true)=(%d,%v,%v) want (0,false,true)", free, sawEmpty, ok)
	}
	garbage := map[string]jsontext.Value{"10.0.0.1": jsontext.Value(`garbage`)}
	if free, sawEmpty, ok := freeIPAMPoolMode(garbage, true); free != 0 || sawEmpty || ok {
		t.Fatalf("freeIPAMPoolMode(garbage, true)=(%d,%v,%v) want (0,false,false)", free, sawEmpty, ok)
	}
}

// TestEvalEnvoyXDSPagesInconclusive — an unconfigured admin URL and
// an unreadable stats page are inconclusive: the baseline stays
// unestablished and no reject verdict is claimed.
func TestEvalEnvoyXDSPagesInconclusive(t *testing.T) {
	// Empty admin URL → inconclusive without touching the seam.
	d, _ := cDeps(t)
	d.Cfg.Cilium.EnvoyAdminURL = ""
	c := &CiliumEnvoyCheck{d: d}
	if _, incon := c.evalEnvoyXDS(context.Background()); !incon {
		t.Fatal("empty admin URL must read inconclusive")
	}
	if c.xdsInit {
		t.Fatal("inconclusive read must not establish the baseline")
	}

	// Stats page unreachable → inconclusive, baseline still unset.
	d, f := cDeps(t)
	f.MkLiveTask(t, wdepstest.UIDF, "cilium-envoy", 555)
	d.Cfg.Seams.Probe.HTTPGetBody = func(context.Context, string, time.Duration) ([]byte, error) {
		return nil, errors.New("connection refused")
	}
	if _, incon := c.evalEnvoyXDS(context.Background()); !incon {
		t.Fatal("unreadable stats page must read inconclusive")
	}
}

func TestCiliumLRPServiceReadyEndpointsUsesClusterCensus(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	sl := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system",
			Name:      "kube-dns-abc",
			Labels:    map[string]string{endpointSliceServiceLabel: "kube-dns"},
		},
		Endpoints: []discoveryv1.Endpoint{
			{Addresses: []string{"10.244.1.2"}, Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)}},
			{Addresses: []string{"10.244.1.3"}, Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(false)}},
			{Addresses: []string{"10.244.1.4"}},
		},
	}
	d, f := cDeps(t, sl)
	census := kubeutil.NewClusterCensus(f.CS, nil)
	census.Start(ctx)
	d.Cfg.Census = census
	d.Cfg.Client = nil // prove serviceReadyEndpoints uses Census without hitting Client
	c := &CiliumLRPCheck{d: d}
	ready, ok := c.serviceReadyEndpoints(ctx, "kube-system", "kube-dns")
	if !ok || ready != 2 {
		t.Fatalf("serviceReadyEndpoints=(%d, %v) want (2, true) via ClusterCensus", ready, ok)
	}
}
