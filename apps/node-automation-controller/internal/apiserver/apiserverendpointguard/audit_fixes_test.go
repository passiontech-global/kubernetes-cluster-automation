package apiserverendpointguard

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// H11: When Endpoints/EndpointSlices already match nextQuarantined (already-converged
// no-op on recovery or expiry), run() must commit g.memQuarantine / g.quarantineActive
// and expireQuarantine state instead of treating !executed as dry-run suppression.
// Conversely, genuine dry-run suppression on a real diff must NOT commit.
func TestH11AlreadyConvergedCommitsQuarantineExpiryWhileDryRunDefers(t *testing.T) {
	// Endpoints has already been rewritten by external reconciler without 10.0.0.1
	// and without the quarantine annotation, while g.memQuarantine still tracks 10.0.0.1.
	ep := kubeEndpoints([]string{"10.0.0.2", "10.0.0.3"}, nil, nil)
	slice := kubeMirrorSlice("kubernetes-m1", []string{"10.0.0.2", "10.0.0.3"})
	cs := fake.NewSimpleClientset(slice)
	dyn := testutil.NewDynamicClient(ep)
	fakeServerVersion(cs, "1", "30")

	g := newEndpointGuard(cs, dyn, probeTable{
		"10.0.0.1": {err: errors.New("gone")},
		"10.0.0.2": apiHealthyProbe(500),
		"10.0.0.3": apiHealthyProbe(500),
	})
	g.memQuarantine = map[string]bool{"10.0.0.1": true}
	g.quarantineActive = true
	g.backends["10.0.0.1"] = &backendProbeState{
		ip:        "10.0.0.1",
		errStreak: endpointGuardExpireCyc - 1,
	}

	if err := g.run(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(g.memQuarantine) != 0 || g.quarantineActive {
		t.Fatalf("expected memQuarantine cleared after already-converged expiry, got mem=%v active=%v",
			g.memQuarantine, g.quarantineActive)
	}
	if _, ok := g.backends["10.0.0.1"]; ok {
		t.Fatal("expected expired backend state committed and removed")
	}

	// Now verify real dry-run suppression does NOT commit memQuarantine removal.
	ep2 := kubeEndpoints([]string{"10.0.0.2", "10.0.0.3"}, nil, []string{"10.0.0.1"})
	slice2 := kubeMirrorSlice("kubernetes-m1", []string{"10.0.0.2", "10.0.0.3"})
	cs2 := fake.NewSimpleClientset(slice2)
	dyn2 := testutil.NewDynamicClient(ep2)
	fakeServerVersion(cs2, "1", "30")

	g2 := newEndpointGuard(cs2, dyn2, probeTable{
		"10.0.0.1": {err: errors.New("gone")},
		"10.0.0.2": apiHealthyProbe(500),
		"10.0.0.3": apiHealthyProbe(500),
	})
	g2.memQuarantine = map[string]bool{"10.0.0.1": true}
	g2.quarantineActive = true
	g2.backends["10.0.0.1"] = &backendProbeState{
		ip:        "10.0.0.1",
		errStreak: endpointGuardExpireCyc - 1,
	}
	if err := g2.run(heal.WithForceDryRun(ctx)); err != nil {
		t.Fatalf("dry-run: %v", err)
	}
	if !g2.memQuarantine["10.0.0.1"] || !g2.quarantineActive {
		t.Fatalf("dry-run must NOT commit memQuarantine removal, got mem=%v active=%v",
			g2.memQuarantine, g2.quarantineActive)
	}
}

// M4: A panicking probe worker inside evaluateBackends must recover cleanly and
// surface as a failed probe without crashing the controller process.
func TestM4BackendProbePanicRecoversSafely(t *testing.T) {
	ep := kubeEndpoints([]string{"10.0.0.1", "10.0.0.2"}, nil, nil)
	cs := fake.NewSimpleClientset()
	dyn := testutil.NewDynamicClient(ep)
	fakeServerVersion(cs, "1", "30")

	var calls atomic.Int32
	g := &apiServerEndpointGuard{
		cs:       cs,
		dyn:      dyn,
		queue:    "apiserver-endpoint-guard",
		backends: map[string]*backendProbeState{},
		probeFn: func(_ context.Context, ip string) apiProbeResult {
			calls.Add(1)
			if ip == "10.0.0.1" {
				panic("simulated transport panic")
			}
			return *apiHealthyProbe(500)
		},
	}
	// Use evaluateBackends directly to avoid touching run()'s full setup.
	results, _ := g.evaluateBackends(ctx, []string{"10.0.0.1", "10.0.0.2"}, []string{"10.0.0.1", "10.0.0.2"}, map[string]bool{})
	if calls.Load() != 2 {
		t.Fatalf("expected 2 probe calls, got %d", calls.Load())
	}
	if results["10.0.0.1"].healthy || g.backends["10.0.0.1"].errStreak != 1 {
		t.Fatalf("panicking probe must increment errStreak and not be healthy: outcome=%+v st=%+v",
			results["10.0.0.1"], g.backends["10.0.0.1"])
	}
	if !results["10.0.0.2"].healthy {
		t.Fatalf("sibling probe must remain healthy, got %+v", results["10.0.0.2"])
	}
}

// M19: sliceIdxForIP must return -1 when no slice matches ip's address family
// rather than falling back to index 0 and writing an IPv6 IP into an IPv4 slice.
func TestM19SliceIdxForIPNoCrossFamilyFallback(t *testing.T) {
	v4 := &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Name: "kubernetes-v4"},
		AddressType: discoveryv1.AddressTypeIPv4,
	}
	v6 := &discoveryv1.EndpointSlice{
		ObjectMeta:  metav1.ObjectMeta{Name: "kubernetes-v6"},
		AddressType: discoveryv1.AddressTypeIPv6,
	}
	if got := sliceIdxForIP([]*discoveryv1.EndpointSlice{v4}, "fd00::1"); got != -1 {
		t.Fatalf("IPv6 into IPv4-only slices = %d, want -1", got)
	}
	if got := sliceIdxForIP([]*discoveryv1.EndpointSlice{v6}, "10.0.0.1"); got != -1 {
		t.Fatalf("IPv4 into IPv6-only slices = %d, want -1", got)
	}
	if got := sliceIdxForIP([]*discoveryv1.EndpointSlice{v4, v6}, "fd00::1"); got != 1 {
		t.Fatalf("IPv6 into dual-stack slices = %d, want 1", got)
	}
}

func TestH11EndpointModeRetainsSliceModeOnTransientRefreshError(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	var minorErr atomic.Bool
	g := &apiServerEndpointGuard{
		now: func() time.Time { return now },
		serverMinorFn: func() (int, error) {
			if minorErr.Load() {
				return 0, errors.New("apiserver /version timeout")
			}
			return 33, nil
		},
	}
	useSlice, err := g.endpointMode()
	if err != nil || !useSlice {
		t.Fatalf("initial endpointMode = (%v, %v), want (true, nil)", useSlice, err)
	}
	// Expire TTL and inject transient /version error -> must retain sliceMode=true.
	now = now.Add(endpointModeRefreshTTL + time.Minute)
	minorErr.Store(true)
	useSlice, err = g.endpointMode()
	if err == nil || !useSlice {
		t.Fatalf("refreshed endpointMode on error = (%v, %v), want (true, err)", useSlice, err)
	}
}

func TestM6RePersistsClearedQuarantineAnnotationsFromMemQuarantine(t *testing.T) {
	// Reconciler wiped annotations from slice while wedged IP 10.0.0.1 is still
	// absent from active endpoints and held in g.memQuarantine.
	slice := kubeEndpointSlice([]string{"10.0.0.2", "10.0.0.3"})
	cs := fake.NewSimpleClientset(slice)
	dyn := testutil.NewDynamicClient()
	fakeServerVersion(cs, "1", "33")

	g := newEndpointGuard(cs, dyn, probeTable{
		"10.0.0.1": {err: errors.New("still wedged")},
		"10.0.0.2": apiHealthyProbe(500),
		"10.0.0.3": apiHealthyProbe(500),
	})
	g.memQuarantine = map[string]bool{"10.0.0.1": true}
	g.quarantineActive = true

	if err := g.run(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	got, err := cs.DiscoveryV1().EndpointSlices(endpointGuardNS).Get(ctx, endpointGuardName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Annotations[endpointGuardAnno] != "10.0.0.1" {
		t.Fatalf("expected quarantine annotation re-persisted, got %q", got.Annotations[endpointGuardAnno])
	}
}
