// guard_slice_mode_test.go — the >=v1.33 EndpointSlice SSOT path and
// the hosted mirror-slice discovery regressions.
package apiserverendpointguard

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	discoveryv1client "k8s.io/client-go/kubernetes/typed/discovery/v1"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// Same guard on the EndpointSlice SSOT: a Ready=false slice endpoint
// is probed (and could be pulled) but never counts as a healthy peer.
func TestEndpointGuardSliceModeNotReadyPeerCountsAsNoPeer(t *testing.T) {
	eps := kubeEndpointSlice([]string{"10.0.0.1"})
	down := false
	eps.Endpoints = append(eps.Endpoints, discoveryv1.Endpoint{
		Addresses:  []string{"10.0.0.2"},
		Conditions: discoveryv1.EndpointConditions{Ready: &down},
	})
	cs := fake.NewSimpleClientset(eps)
	dyn := testutil.NewDynamicClient()
	fakeServerVersion(cs, "1", "33")
	g := newEndpointGuard(cs, dyn, probeTable{
		"10.0.0.1": {err: errors.New("wedged")},
		"10.0.0.2": apiHealthyProbe(500),
	})
	for range endpointGuardErrCycles {
		if err := g.run(ctx); err != nil {
			t.Fatal(err)
		}
	}
	got := getKubeSlice(t, cs)
	if !sliceAddrSet(got)["10.0.0.1"] {
		t.Fatal("last Ready slice endpoint quarantined on a Ready=false peer's health")
	}
	if got.Annotations[endpointGuardAnno] != "" {
		t.Fatalf("annotation = %q, want empty", got.Annotations[endpointGuardAnno])
	}
}

// sliceIPs dedupes/sorts all endpoint addresses including Ready=false.
func TestEndpointGuardSliceIPs(t *testing.T) {
	eps := kubeEndpointSlice([]string{"10.0.0.3", "10.0.0.1"})
	notReady := false
	eps.Endpoints = append(eps.Endpoints, discoveryv1.Endpoint{
		Addresses:  []string{"10.0.0.2"},
		Conditions: discoveryv1.EndpointConditions{Ready: &notReady},
	})
	// A second endpoint repeating an IP must dedupe.
	eps.Endpoints = append(eps.Endpoints, discoveryv1.Endpoint{
		Addresses: []string{"10.0.0.1"},
	})
	got := sliceIPs(eps)
	want := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("sliceIPs = %v, want %v", got, want)
	}
}

// >=v1.33: the wedge verdict lands on the EndpointSlice — IP removed,
// annotation recorded — while corev1 Endpoints is never even read.
func TestEndpointGuardSliceModeQuarantine(t *testing.T) {
	cs := fake.NewSimpleClientset(
		kubeEndpointSlice([]string{"10.0.0.1", "10.0.0.2"}))
	dyn := testutil.NewDynamicClient(
		kubeEndpoints([]string{"10.0.0.1", "10.0.0.2"}, nil, nil))
	fakeServerVersion(cs, "1", "33")
	g := newEndpointGuard(cs, dyn, probeTable{
		"10.0.0.1": {err: errors.New("wedged")},
		"10.0.0.2": apiHealthyProbe(500),
	})
	for range endpointGuardErrCycles {
		if err := g.run(ctx); err != nil {
			t.Fatal(err)
		}
	}
	eps := getKubeSlice(t, cs)
	if sliceAddrSet(eps)["10.0.0.1"] {
		t.Fatal("wedged IP still in EndpointSlice")
	}
	if eps.Annotations[endpointGuardAnno] != "10.0.0.1" {
		t.Fatalf("slice annotation = %q, want 10.0.0.1",
			eps.Annotations[endpointGuardAnno])
	}
	// The deprecated object must stay untouched — no reads, no writes.
	if acts := actionResources(dyn)["endpoints"]; acts != 0 {
		t.Fatalf("%d endpoints actions on the slice path, want 0", acts)
	}
	ep := getKubeEndpoints(t, dyn)
	if !endpointAddrSet(ep)["10.0.0.1"] {
		t.Fatal("Endpoints object was mutated on the slice path")
	}
}

// A quarantined slice backend the reconciler still lists (its address
// stayed in the slice while the annotation held) probing healthy for 2
// cycles is dropped from its annotation — the re-add gate requires the
// IP to remain in the slice's endpoint set, since an absent quarantined
// IP is never re-added on streak alone (decommissioned-backend fix).
func TestEndpointGuardSliceModeReaddsRecovered(t *testing.T) {
	cs := fake.NewSimpleClientset(
		kubeSliceWithQuarantine([]string{"10.0.0.2", "10.0.0.1"}, []string{"10.0.0.1"}))
	dyn := testutil.NewDynamicClient()
	fakeServerVersion(cs, "1", "34")
	probes := probeTable{
		"10.0.0.1": apiHealthyProbe(1000),
		"10.0.0.2": apiHealthyProbe(1000),
	}
	g := newEndpointGuard(cs, dyn, probes)

	// Cycle 1: okStreak = 1 (< 2) -> re-listed quarantined 10.0.0.1 is pulled
	// back out of the slice while the quarantine annotation holds.
	if err := g.run(ctx); err != nil {
		t.Fatal(err)
	}
	eps := getKubeSlice(t, cs)
	if sliceAddrSet(eps)["10.0.0.1"] {
		t.Fatalf("re-listed quarantined backend left in slice before recovery: %v", sliceAddrSet(eps))
	}
	if eps.Annotations[endpointGuardAnno] != "10.0.0.1" {
		t.Fatalf("annotation dropped early: %q", eps.Annotations[endpointGuardAnno])
	}

	// Simulate the apiserver endpoint reconciler re-listing 10.0.0.1
	// before Cycle 2 reaches endpointGuardRecoverCyc (2).
	eps = eps.DeepCopy()
	ready := true
	eps.Endpoints = append(eps.Endpoints, discoveryv1.Endpoint{
		Addresses:  []string{"10.0.0.1"},
		Conditions: discoveryv1.EndpointConditions{Ready: &ready},
	})
	if _, err := cs.DiscoveryV1().EndpointSlices(endpointGuardNS).
		Update(ctx, eps, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}

	if err := g.run(ctx); err != nil {
		t.Fatal(err)
	}
	eps = getKubeSlice(t, cs)
	if !sliceAddrSet(eps)["10.0.0.1"] {
		t.Fatalf("recovered backend not re-added to slice: %v", sliceAddrSet(eps))
	}
	if _, ok := eps.Annotations[endpointGuardAnno]; ok {
		t.Fatalf("annotation left after recovery: %q",
			eps.Annotations[endpointGuardAnno])
	}
}

// Neither endpoints object existing fails the cycle — a missing slice
// alone falls back to Endpoints instead (below).
func TestEndpointGuardSliceModeMissingSlice(t *testing.T) {
	cs := fake.NewSimpleClientset()
	dyn := testutil.NewDynamicClient()
	fakeServerVersion(cs, "1", "33")
	g := newEndpointGuard(cs, dyn, probeTable{})
	if err := g.run(ctx); err == nil {
		t.Fatal("expected error when neither endpoints object exists")
	}
}

// On >=v1.33 a missing slice drops back to the Endpoints path rather
// than dead-looping — the deprecated object is still writable there.
func TestEndpointGuardSliceModeFallsBackToEndpoints(t *testing.T) {
	cs := fake.NewSimpleClientset()
	dyn := testutil.NewDynamicClient(
		kubeEndpoints([]string{"10.0.0.1", "10.0.0.2"}, nil, nil))
	fakeServerVersion(cs, "1", "33")
	g := newEndpointGuard(cs, dyn, probeTable{
		"10.0.0.1": {err: errors.New("wedged")},
		"10.0.0.2": apiHealthyProbe(500),
	})
	for range endpointGuardErrCycles {
		if err := g.run(ctx); err != nil {
			t.Fatal(err)
		}
	}
	ep := getKubeEndpoints(t, dyn)
	if ep.GetAnnotations()[endpointGuardAnno] != "10.0.0.1" {
		t.Fatalf("fallback did not run the Endpoints path, annotation = %q",
			ep.GetAnnotations()[endpointGuardAnno])
	}
}

// Slice-path fail-closed: a wedged IP with no healthy peer is never
// pulled — removing it would empty the slice.
func TestEndpointGuardSliceModeKeepsSoleHealthy(t *testing.T) {
	cs := fake.NewSimpleClientset(
		kubeSliceWithQuarantine([]string{"10.0.0.2"}, []string{"10.0.0.1"}))
	dyn := testutil.NewDynamicClient()
	fakeServerVersion(cs, "1", "33")
	g := newEndpointGuard(cs, dyn, probeTable{
		"10.0.0.1": {err: errors.New("still down")},
		"10.0.0.2": {err: errors.New("just wedged")},
	})
	if err := g.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := sliceAddrSet(getKubeSlice(t, cs)); !got["10.0.0.2"] {
		t.Fatal("sole remaining backend quarantined — slice would be empty")
	}
}

// A slice-update failure is the SSOT write failing — it aborts the
// cycle with an error (unlike the best-effort mirror on the old path).
func TestEndpointGuardSliceModeUpdateError(t *testing.T) {
	cs := fake.NewSimpleClientset(
		kubeEndpointSlice([]string{"10.0.0.1", "10.0.0.2"}))
	dyn := testutil.NewDynamicClient()
	fakeServerVersion(cs, "1", "33")
	g := newEndpointGuard(cs, dyn, probeTable{
		"10.0.0.1": {err: errors.New("wedged")},
		"10.0.0.2": apiHealthyProbe(500),
	})
	if err := g.run(ctx); err != nil {
		t.Fatal(err)
	}
	cs.PrependReactor("update", "endpointslices",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("update rejected")
		})
	if err := g.run(ctx); err == nil {
		t.Fatal("expected error when the EndpointSlice update fails")
	}
}

// ---------------------------------------------------------------------------
// Hosted control planes — the kubernetes slice is a generated-name mirror
// of Endpoints/kubernetes (k0smotron & co.). Regression tests for the
// sweep that hard-failed with `endpointslices "kubernetes" not found`.
// ---------------------------------------------------------------------------

// >=v1.33 hosted plane: the ONLY slice is a generated-name mirror owned
// by the endpointslicemirroring controller. The guard must discover it
// by label and run the Endpoints path — annotation + removal land on
// Endpoints (the mirror's source of truth), the mirror slice converges.
func TestEndpointGuardMirrorSliceEndpointsSSOT(t *testing.T) {
	cs := fake.NewSimpleClientset(
		kubeMirrorSlice("kubernetes-89b87", []string{"10.0.0.1", "10.0.0.2"}))
	dyn := testutil.NewDynamicClient(
		kubeEndpoints([]string{"10.0.0.1", "10.0.0.2"}, nil, nil))
	fakeServerVersion(cs, "1", "37")
	g := newEndpointGuard(cs, dyn, probeTable{
		"10.0.0.1": {err: errors.New("wedged")},
		"10.0.0.2": apiHealthyProbe(500),
	})
	for range endpointGuardErrCycles {
		if err := g.run(ctx); err != nil {
			t.Fatal(err)
		}
	}
	ep := getKubeEndpoints(t, dyn)
	if endpointAddrSet(ep)["10.0.0.1"] {
		t.Fatal("wedged IP still in Endpoints")
	}
	if ep.GetAnnotations()[endpointGuardAnno] != "10.0.0.1" {
		t.Fatalf("annotation not on the Endpoints SSOT: %q",
			ep.GetAnnotations()[endpointGuardAnno])
	}
	// The mirror slice converges too — the direct write beats the
	// mirror controller's own resync.
	s, err := cs.DiscoveryV1().EndpointSlices(endpointGuardNS).
		Get(ctx, "kubernetes-89b87", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if sliceAddrSet(s)["10.0.0.1"] {
		t.Fatal("wedged IP still in the mirror slice")
	}
}

// A generated-name slice that is NOT mirror-managed (exotic hosted
// setup writing slices directly) still runs the slice path on >=1.33 —
// label discovery replaces the fixed-name Get.
func TestEndpointGuardGeneratedNameSliceSSOT(t *testing.T) {
	eps := kubeEndpointSlice([]string{"10.0.0.1", "10.0.0.2"})
	eps.Name = "kubernetes-xy12z"
	cs := fake.NewSimpleClientset(eps)
	dyn := testutil.NewDynamicClient()
	fakeServerVersion(cs, "1", "34")
	g := newEndpointGuard(cs, dyn, probeTable{
		"10.0.0.1": {err: errors.New("wedged")},
		"10.0.0.2": apiHealthyProbe(500),
	})
	for range endpointGuardErrCycles {
		if err := g.run(ctx); err != nil {
			t.Fatal(err)
		}
	}
	got, err := cs.DiscoveryV1().EndpointSlices(endpointGuardNS).
		Get(ctx, "kubernetes-xy12z", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if sliceAddrSet(got)["10.0.0.1"] {
		t.Fatal("wedged IP still in the generated-name slice")
	}
	if got.Annotations[endpointGuardAnno] != "10.0.0.1" {
		t.Fatalf("slice annotation = %q, want 10.0.0.1",
			got.Annotations[endpointGuardAnno])
	}
}

// Degenerate hosted state: only a mirror slice exists (its owner
// Endpoints already gone). The guard uses what it has — the slice —
// instead of dead-looping on the missing Endpoints.
func TestEndpointGuardSliceOnlyFallback(t *testing.T) {
	cs := fake.NewSimpleClientset(
		kubeMirrorSlice("kubernetes-89b87", []string{"10.0.0.1", "10.0.0.2"}))
	dyn := testutil.NewDynamicClient()
	g := newEndpointGuard(cs, dyn, probeTable{
		"10.0.0.1": apiHealthyProbe(100),
		"10.0.0.2": apiHealthyProbe(100),
	})
	if err := g.run(ctx); err != nil {
		t.Fatalf("slice-only cluster must not error: %v", err)
	}
}

// A mirror slice never becomes the SSOT even on >=1.33 — its edits are
// rebuilt from the Endpoints object on the next mirror reconcile.
func TestEndpointGuardMirrorSliceIgnoredOnNewVersion(t *testing.T) {
	cs := fake.NewSimpleClientset(
		kubeMirrorSlice("kubernetes-89b87", []string{"10.0.0.1", "10.0.0.2"}))
	dyn := testutil.NewDynamicClient(
		kubeEndpoints([]string{"10.0.0.1", "10.0.0.2"}, nil, nil))
	fakeServerVersion(cs, "1", "34")
	probed := map[string]int{}
	var probedMu sync.Mutex // probes run in parallel per cycle
	g := &apiServerEndpointGuard{
		cs:  cs,
		dyn: dyn,
		probeFn: func(_ context.Context, ip string) apiProbeResult {
			probedMu.Lock()
			probed[ip]++
			probedMu.Unlock()
			return *apiHealthyProbe(100)
		},
		backends: map[string]*backendProbeState{},
	}
	if err := g.run(ctx); err != nil {
		t.Fatal(err)
	}
	if probed["10.0.0.1"] != 1 || probed["10.0.0.2"] != 1 {
		t.Fatalf("endpoints IPs not probed through the mirror-slice path: %v", probed)
	}
}

func TestEndpointGuardSliceModeRetryOnConflict(t *testing.T) {
	eps := kubeEndpointSlice([]string{"10.0.0.1", "10.0.0.2"})
	eps.ResourceVersion = "1"
	cs := fake.NewSimpleClientset(eps)
	dyn := testutil.NewDynamicClient()
	fakeServerVersion(cs, "1", "33")
	g := newEndpointGuard(cs, dyn, probeTable{
		"10.0.0.1": {err: errors.New("wedged")},
		"10.0.0.2": apiHealthyProbe(500),
	})
	for range endpointGuardErrCycles - 1 {
		if err := g.run(ctx); err != nil {
			t.Fatal(err)
		}
	}

	attempts := 0
	cs.PrependReactor("update", "endpointslices",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			attempts++
			if attempts == 1 {
				// Simulate the apiserver endpoint reconciler concurrently
				// adding a 3rd backend and bumping ResourceVersion before retry.
				// Use cs.Tracker().Get directly (calling cs.DiscoveryV1()...Get
				// inside a reactor deadlocks on Fake.Invokes's non-reentrant lock).
				obj, err := cs.Tracker().Get(
					discoveryv1.SchemeGroupVersion.WithResource("endpointslices"),
					endpointGuardNS, eps.Name,
				)
				if err != nil {
					t.Fatalf("tracker get: %v", err)
				}
				cur := obj.(*discoveryv1.EndpointSlice).DeepCopy()
				cur.ResourceVersion = "2"
				ready := true
				cur.Endpoints = append(cur.Endpoints, discoveryv1.Endpoint{
					Addresses:  []string{"10.0.0.3"},
					Conditions: discoveryv1.EndpointConditions{Ready: &ready},
				})
				if err := cs.Tracker().Update(
					discoveryv1.SchemeGroupVersion.WithResource("endpointslices"),
					cur, endpointGuardNS,
				); err != nil {
					t.Fatalf("tracker update: %v", err)
				}
				return true, nil, apierrors.NewConflict(
					schema.GroupResource{Group: "discovery.k8s.io", Resource: "endpointslices"},
					cur.Name, errors.New("resourceVersion mismatch"))
			}
			return false, nil, nil
		})

	if err := g.run(ctx); err != nil {
		t.Fatalf("slice-mode conflict retry failed: %v", err)
	}
	if attempts != 2 {
		t.Fatalf("update attempts = %d, want 2 (initial conflict + retry)", attempts)
	}
	got := getKubeSlice(t, cs)
	addrs := sliceAddrSet(got)
	if addrs["10.0.0.1"] {
		t.Fatal("wedged IP 10.0.0.1 still present after conflict retry")
	}
	if !addrs["10.0.0.2"] || !addrs["10.0.0.3"] {
		t.Fatalf("concurrent/healthy IPs lost after conflict retry: %v", addrs)
	}
	if got.Annotations[endpointGuardAnno] != "10.0.0.1" {
		t.Fatalf("annotation = %q, want 10.0.0.1", got.Annotations[endpointGuardAnno])
	}
}

type ssotSliceListRecorder struct {
	kubernetes.Interface
	opts []metav1.ListOptions
}

func (r *ssotSliceListRecorder) DiscoveryV1() discoveryv1client.DiscoveryV1Interface {
	return &recSSOTDiscovery{DiscoveryV1Interface: r.Interface.DiscoveryV1(), r: r}
}

type recSSOTDiscovery struct {
	discoveryv1client.DiscoveryV1Interface
	r *ssotSliceListRecorder
}

func (d *recSSOTDiscovery) EndpointSlices(ns string) discoveryv1client.EndpointSliceInterface {
	return &recSSOTEndpointSlices{EndpointSliceInterface: d.DiscoveryV1Interface.EndpointSlices(ns), r: d.r}
}

type recSSOTEndpointSlices struct {
	discoveryv1client.EndpointSliceInterface
	r *ssotSliceListRecorder
}

func (e *recSSOTEndpointSlices) List(ctx context.Context, opts metav1.ListOptions) (*discoveryv1.EndpointSliceList, error) {
	e.r.opts = append(e.r.opts, opts)
	return e.EndpointSliceInterface.List(ctx, opts)
}

func TestKubernetesSlicesUsesStrongRead(t *testing.T) {
	rec := &ssotSliceListRecorder{Interface: fake.NewSimpleClientset(kubeEndpointSlice([]string{"10.0.0.1"}))}
	g := &apiServerEndpointGuard{cs: rec}
	slices, err := g.kubernetesSlices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(slices) != 1 {
		t.Fatalf("slices = %d, want 1", len(slices))
	}
	if len(rec.opts) != 1 || rec.opts[0].ResourceVersion != "" {
		t.Fatalf("kubernetesSlices ListOptions = %+v, want strong read ResourceVersion=\"\"", rec.opts)
	}
}

func TestEndpointGuardDryRunDoesNotCorruptInMemoryState(t *testing.T) {
	t.Run("EndpointSlice dry-run preserves memQuarantine, quarantineActive, and backend expiry state", func(t *testing.T) {
		heal.ConfigureDryRun(false, map[string]bool{"apiserver-endpoint-guard": true})
		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })

		eps := kubeSliceWithQuarantine([]string{"10.0.0.2", "10.0.0.3"}, []string{"10.0.0.9"})
		cs := fake.NewSimpleClientset(eps)
		dyn := testutil.NewDynamicClient()
		fakeServerVersion(cs, "1", "33")
		var updates atomic.Int32
		cs.PrependReactor("update", "endpointslices", func(ktesting.Action) (bool, runtime.Object, error) {
			updates.Add(1)
			return false, nil, nil
		})

		g := newEndpointGuard(cs, dyn, probeTable{
			"10.0.0.2": {err: errors.New("wedged")},
			"10.0.0.3": apiHealthyProbe(500),
			"10.0.0.9": {err: errors.New("still dead")},
		})
		g.backends["10.0.0.9"] = &backendProbeState{errStreak: endpointGuardExpireCyc - 1}

		dctx := heal.WithModule(ctx, "apiserver-endpoint-guard")
		for range endpointGuardErrCycles {
			if err := g.run(dctx); err != nil {
				t.Fatalf("dry-run g.run: %v", err)
			}
		}
		if updates.Load() != 0 {
			t.Fatalf("expected 0 slice updates under dry-run, got %d", updates.Load())
		}
		// 10.0.0.2 must NOT enter g.memQuarantine; 10.0.0.9 must remain tracked & un-expired.
		if g.memQuarantine["10.0.0.2"] {
			t.Fatal("dry-run corrupted g.memQuarantine with unpersisted 10.0.0.2")
		}
		if !g.memQuarantine["10.0.0.9"] || !g.quarantineActive {
			t.Fatalf("existing quarantine lost under dry-run: mem=%v active=%v", g.memQuarantine, g.quarantineActive)
		}
		if g.backends["10.0.0.9"] == nil {
			t.Fatal("commitExpiredQuarantine ran despite dry-run suppressing SSOT write")
		}
	})

	t.Run("Endpoints self-heal audit preserves memQuarantine and quarantineActive", func(t *testing.T) {
		ep := kubeEndpoints([]string{"10.0.0.1", "10.0.0.2"}, nil, nil)
		ep.SetAnnotations(map[string]string{kube.AnnoSelfHeal: "audit"})
		slice := kubeMirrorSlice("kubernetes-89b87", []string{"10.0.0.1", "10.0.0.2"})
		slice.Annotations = map[string]string{kube.AnnoSelfHeal: "audit"}
		cs := fake.NewSimpleClientset(slice)
		dyn := testutil.NewDynamicClient(ep)
		fakeServerVersion(cs, "1", "37")

		var writes atomic.Int32
		cs.PrependReactor("update", "endpointslices", func(ktesting.Action) (bool, runtime.Object, error) {
			writes.Add(1)
			return false, nil, nil
		})
		dyn.PrependReactor("update", "endpoints", func(ktesting.Action) (bool, runtime.Object, error) {
			writes.Add(1)
			return false, nil, nil
		})

		g := newEndpointGuard(cs, dyn, probeTable{
			"10.0.0.1": {err: errors.New("wedged")},
			"10.0.0.2": apiHealthyProbe(500),
		})
		for range endpointGuardErrCycles {
			if err := g.run(ctx); err != nil {
				t.Fatalf("audit g.run: %v", err)
			}
		}
		if writes.Load() != 0 {
			t.Fatalf("expected 0 API writes under self-heal=audit, got %d", writes.Load())
		}
		if len(g.memQuarantine) != 0 || g.quarantineActive {
			t.Fatalf("self-heal=audit corrupted in-memory state: mem=%v active=%v", g.memQuarantine, g.quarantineActive)
		}
	})
}

func TestEndpointGuardDualStackSingleControllerAndMultiSliceQuarantine(t *testing.T) {
	t.Run("B10: dual-stack single-controller (1 IPv4 + 1 IPv6) stays probe-only and never quarantines", func(t *testing.T) {
		v4Slice := &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: endpointGuardNS, Name: "kubernetes-v4",
				Labels: map[string]string{discoveryv1.LabelServiceName: endpointGuardName},
			},
			AddressType: discoveryv1.AddressTypeIPv4,
			Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.1"}}},
		}
		v6Slice := &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: endpointGuardNS, Name: "kubernetes-v6",
				Labels: map[string]string{discoveryv1.LabelServiceName: endpointGuardName},
			},
			AddressType: discoveryv1.AddressTypeIPv6,
			Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"fd00::1"}}},
		}
		cs := fake.NewSimpleClientset(v4Slice, v6Slice)
		dyn := testutil.NewDynamicClient()
		fakeServerVersion(cs, "1", "34")

		var updates atomic.Int32
		cs.PrependReactor("update", "endpointslices", func(ktesting.Action) (bool, runtime.Object, error) {
			updates.Add(1)
			return false, nil, nil
		})

		g := newEndpointGuard(cs, dyn, probeTable{
			"10.0.0.1": {err: errors.New("v4 wedged")},
			"fd00::1":  apiHealthyProbe(500),
		})
		for range endpointGuardErrCycles {
			if err := g.run(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if updates.Load() != 0 {
			t.Fatalf("dual-stack single-controller triggered %d EndpointSlice updates, want 0", updates.Load())
		}
	})

	t.Run("B10: aggregates quarantine annotations across all EndpointSlices", func(t *testing.T) {
		v4Slice := &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: endpointGuardNS, Name: "kubernetes-v4",
				Labels: map[string]string{discoveryv1.LabelServiceName: endpointGuardName},
			},
			AddressType: discoveryv1.AddressTypeIPv4,
			Endpoints: []discoveryv1.Endpoint{
				{Addresses: []string{"10.0.0.1"}},
				{Addresses: []string{"10.0.0.2"}},
			},
		}
		v6Slice := &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: endpointGuardNS, Name: "kubernetes-v6",
				Labels:      map[string]string{discoveryv1.LabelServiceName: endpointGuardName},
				Annotations: map[string]string{endpointGuardAnno: "fd00::1"},
			},
			AddressType: discoveryv1.AddressTypeIPv6,
			Endpoints: []discoveryv1.Endpoint{
				{Addresses: []string{"fd00::1"}},
				{Addresses: []string{"fd00::2"}},
			},
		}
		cs := fake.NewSimpleClientset(v4Slice, v6Slice)
		dyn := testutil.NewDynamicClient()
		fakeServerVersion(cs, "1", "34")

		g := newEndpointGuard(cs, dyn, probeTable{
			"10.0.0.1": apiHealthyProbe(500),
			"10.0.0.2": apiHealthyProbe(500),
			"fd00::1":  apiHealthyProbe(500),
			"fd00::2":  apiHealthyProbe(500),
		})
		// Cycle 1: fd00::1 (aggregated from epsList[1]) has okStreak=1 < 2, so it is pulled from kubernetes-v6.
		if err := g.run(ctx); err != nil {
			t.Fatal(err)
		}
		gotV6, err := cs.DiscoveryV1().EndpointSlices(endpointGuardNS).Get(ctx, "kubernetes-v6", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if sliceAddrSet(gotV6)["fd00::1"] {
			t.Fatalf("fd00::1 quarantined on epsList[1] was not pulled on cycle 1: %v", sliceAddrSet(gotV6))
		}

		// Simulate reconciler re-listing fd00::1 before cycle 2 reaches recover threshold.
		gotV6 = gotV6.DeepCopy()
		ready := true
		gotV6.Endpoints = append(gotV6.Endpoints, discoveryv1.Endpoint{
			Addresses:  []string{"fd00::1"},
			Conditions: discoveryv1.EndpointConditions{Ready: &ready},
		})
		if _, err := cs.DiscoveryV1().EndpointSlices(endpointGuardNS).Update(ctx, gotV6, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := g.run(ctx); err != nil {
			t.Fatal(err)
		}
		gotV6, err = cs.DiscoveryV1().EndpointSlices(endpointGuardNS).Get(ctx, "kubernetes-v6", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !sliceAddrSet(gotV6)["fd00::1"] {
			t.Fatalf("fd00::1 quarantined on epsList[1] was not recovered: %v", sliceAddrSet(gotV6))
		}
		if _, left := gotV6.Annotations[endpointGuardAnno]; left {
			t.Fatalf("stale quarantine annotation left on kubernetes-v6: %v", gotV6.Annotations)
		}
	})

	mkDualSlices := func(v4IPs, v6IPs, v4Quar, v6Quar []string) (*discoveryv1.EndpointSlice, *discoveryv1.EndpointSlice) {
		mk := func(name string, addrType discoveryv1.AddressType, ips, quar []string) *discoveryv1.EndpointSlice {
			eps := &discoveryv1.EndpointSlice{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: endpointGuardNS, Name: name,
					Labels: map[string]string{discoveryv1.LabelServiceName: endpointGuardName},
				},
				AddressType: addrType,
			}
			if len(quar) > 0 {
				eps.Annotations = map[string]string{endpointGuardAnno: strings.Join(quar, ",")}
			}
			ready := true
			for _, ip := range ips {
				eps.Endpoints = append(eps.Endpoints, discoveryv1.Endpoint{
					Addresses:  []string{ip},
					Conditions: discoveryv1.EndpointConditions{Ready: &ready},
				})
			}
			return eps
		}
		return mk("kubernetes-v4", discoveryv1.AddressTypeIPv4, v4IPs, v4Quar),
			mk("kubernetes-v6", discoveryv1.AddressTypeIPv6, v6IPs, v6Quar)
	}

	t.Run("F3-1: healthy IPv6 backends never vouch for removing the last IPv4 backend", func(t *testing.T) {
		v4Slice, v6Slice := mkDualSlices([]string{"10.0.0.1", "10.0.0.2"}, []string{"fd00::1", "fd00::2"}, nil, nil)
		cs := fake.NewSimpleClientset(v4Slice, v6Slice)
		dyn := testutil.NewDynamicClient()
		fakeServerVersion(cs, "1", "34")

		g := newEndpointGuard(cs, dyn, probeTable{
			"10.0.0.1": {err: errors.New("v4-1 wedged")},
			"10.0.0.2": {err: errors.New("v4-2 wedged")},
			"fd00::1":  apiHealthyProbe(500),
			"fd00::2":  apiHealthyProbe(500),
		})
		for range endpointGuardErrCycles {
			if err := g.run(ctx); err != nil {
				t.Fatal(err)
			}
		}
		gotV4, err := cs.DiscoveryV1().EndpointSlices(endpointGuardNS).Get(ctx, "kubernetes-v4", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if got := sliceAddrSet(gotV4); !got["10.0.0.1"] || !got["10.0.0.2"] {
			t.Fatalf("IPv4 slice lost backends despite 0 healthy IPv4 peers: %v", got)
		}
		if ann := gotV4.Annotations[endpointGuardAnno]; ann != "" {
			t.Fatalf("quarantine annotation written when IPv4 had no healthy peer: %q", ann)
		}
	})

	t.Run("F3-1: healthy IPv4 backends never vouch for removing the sole IPv6 backend", func(t *testing.T) {
		v4Slice, v6Slice := mkDualSlices([]string{"10.0.0.1", "10.0.0.2"}, []string{"fd00::1"}, nil, nil)
		cs := fake.NewSimpleClientset(v4Slice, v6Slice)
		dyn := testutil.NewDynamicClient()
		fakeServerVersion(cs, "1", "34")

		g := newEndpointGuard(cs, dyn, probeTable{
			"10.0.0.1": apiHealthyProbe(500),
			"10.0.0.2": apiHealthyProbe(500),
			"fd00::1":  {err: errors.New("v6 wedged")},
		})
		for range endpointGuardErrCycles {
			if err := g.run(ctx); err != nil {
				t.Fatal(err)
			}
		}
		gotV6, err := cs.DiscoveryV1().EndpointSlices(endpointGuardNS).Get(ctx, "kubernetes-v6", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !sliceAddrSet(gotV6)["fd00::1"] {
			t.Fatalf("sole IPv6 backend removed via IPv4 healthy peers: %v", sliceAddrSet(gotV6))
		}
	})

	t.Run("F3-1: per-family quarantine removes one wedged backend per family while keeping one healthy per family", func(t *testing.T) {
		v4Slice, v6Slice := mkDualSlices([]string{"10.0.0.1", "10.0.0.2"}, []string{"fd00::1", "fd00::2"}, nil, nil)
		cs := fake.NewSimpleClientset(v4Slice, v6Slice)
		dyn := testutil.NewDynamicClient()
		fakeServerVersion(cs, "1", "34")

		g := newEndpointGuard(cs, dyn, probeTable{
			"10.0.0.1": {err: errors.New("v4 wedged")},
			"10.0.0.2": apiHealthyProbe(500),
			"fd00::1":  {err: errors.New("v6 wedged")},
			"fd00::2":  apiHealthyProbe(500),
		})
		for range endpointGuardErrCycles {
			if err := g.run(ctx); err != nil {
				t.Fatal(err)
			}
		}
		gotV4, _ := cs.DiscoveryV1().EndpointSlices(endpointGuardNS).Get(ctx, "kubernetes-v4", metav1.GetOptions{})
		gotV6, _ := cs.DiscoveryV1().EndpointSlices(endpointGuardNS).Get(ctx, "kubernetes-v6", metav1.GetOptions{})
		if addrs := sliceAddrSet(gotV4); addrs["10.0.0.1"] || !addrs["10.0.0.2"] {
			t.Fatalf("v4 slice = %v, want only 10.0.0.2", addrs)
		}
		if addrs := sliceAddrSet(gotV6); addrs["fd00::1"] || !addrs["fd00::2"] {
			t.Fatalf("v6 slice = %v, want only fd00::2", addrs)
		}
		if ann := gotV4.Annotations[endpointGuardAnno]; ann != "10.0.0.1,fd00::1" {
			t.Fatalf("primary annotation = %q, want 10.0.0.1,fd00::1", ann)
		}
	})

	t.Run("F3-1: re-listed quarantined IPv4 stays when sole active IPv4 is wedged despite healthy IPv6", func(t *testing.T) {
		v4Slice, v6Slice := mkDualSlices([]string{"10.0.0.1", "10.0.0.2"}, []string{"fd00::1", "fd00::2"}, []string{"10.0.0.1"}, nil)
		cs := fake.NewSimpleClientset(v4Slice, v6Slice)
		dyn := testutil.NewDynamicClient()
		fakeServerVersion(cs, "1", "34")

		g := newEndpointGuard(cs, dyn, probeTable{
			"10.0.0.1": apiHealthyProbe(500),
			"10.0.0.2": {err: errors.New("v4-2 wedged")},
			"fd00::1":  apiHealthyProbe(500),
			"fd00::2":  apiHealthyProbe(500),
		})
		for range endpointGuardErrCycles {
			if err := g.run(ctx); err != nil {
				t.Fatal(err)
			}
		}
		gotV4, _ := cs.DiscoveryV1().EndpointSlices(endpointGuardNS).Get(ctx, "kubernetes-v4", metav1.GetOptions{})
		if addrs := sliceAddrSet(gotV4); !addrs["10.0.0.1"] || !addrs["10.0.0.2"] {
			t.Fatalf("IPv4 slice emptied via IPv6 healthy peers: %v", addrs)
		}
	})

	t.Run("F3-2: single-controller dual-stack un-quarantines pre-existing quarantined IP while blocking new removals", func(t *testing.T) {
		v4Slice, v6Slice := mkDualSlices([]string{"10.0.0.1"}, []string{"fd00::1"}, []string{"fd00::1"}, nil)
		cs := fake.NewSimpleClientset(v4Slice, v6Slice)
		dyn := testutil.NewDynamicClient()
		fakeServerVersion(cs, "1", "34")

		g := newEndpointGuard(cs, dyn, probeTable{
			"10.0.0.1": {err: errors.New("v4 wedged")},
			"fd00::1":  apiHealthyProbe(500),
		})
		for range endpointGuardRecoverCyc {
			if err := g.run(ctx); err != nil {
				t.Fatal(err)
			}
		}
		gotV4, _ := cs.DiscoveryV1().EndpointSlices(endpointGuardNS).Get(ctx, "kubernetes-v4", metav1.GetOptions{})
		gotV6, _ := cs.DiscoveryV1().EndpointSlices(endpointGuardNS).Get(ctx, "kubernetes-v6", metav1.GetOptions{})
		if !sliceAddrSet(gotV4)["10.0.0.1"] {
			t.Fatalf("single-controller wedged 10.0.0.1 should not be removed: %v", sliceAddrSet(gotV4))
		}
		if !sliceAddrSet(gotV6)["fd00::1"] {
			t.Fatalf("recovered fd00::1 should remain in v6 slice: %v", sliceAddrSet(gotV6))
		}
		if ann, has := gotV4.Annotations[endpointGuardAnno]; has {
			t.Fatalf("pre-existing quarantine annotation not cleared on recovery: %q", ann)
		}
		if g.quarantineActive || len(g.memQuarantine) != 0 {
			t.Fatalf("quarantine state not cleared: active=%v mem=%v", g.quarantineActive, g.memQuarantine)
		}
	})

	t.Run("F3-2: single-controller dual-stack hosted plane re-adds absent quarantined IP via peer discovery", func(t *testing.T) {
		cpNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "cp-0",
				Labels: map[string]string{"node-role.kubernetes.io/control-plane": ""},
			},
			Status: corev1.NodeStatus{Addresses: []corev1.NodeAddress{
				{Type: corev1.NodeInternalIP, Address: "10.0.0.1"},
				{Type: corev1.NodeInternalIP, Address: "fd00::1"},
			}},
		}
		cs := fake.NewSimpleClientset(
			kubeMirrorSlice("kubernetes-89b87", []string{"10.0.0.1"}),
			cpNode)
		dyn := testutil.NewDynamicClient(
			kubeEndpoints([]string{"10.0.0.1"}, nil, []string{"fd00::1"}))
		fakeServerVersion(cs, "1", "37")

		g := newEndpointGuard(cs, dyn, probeTable{
			"10.0.0.1": {err: errors.New("v4 wedged")},
			"fd00::1":  apiHealthyProbe(500),
		})
		for range endpointGuardRecoverCyc {
			if err := g.run(ctx); err != nil {
				t.Fatal(err)
			}
		}
		ep := getKubeEndpoints(t, dyn)
		addrs := endpointAddrSet(ep)
		if !addrs["10.0.0.1"] || !addrs["fd00::1"] {
			t.Fatalf("endpoints = %v, want both 10.0.0.1 and fd00::1", addrs)
		}
		if ann := ep.GetAnnotations()[endpointGuardAnno]; ann != "" {
			t.Fatalf("quarantine annotation = %q, want empty", ann)
		}
	})
}

func TestEndpointGuardBug02LiveRecomputePreventsLastRoutableRemoval(t *testing.T) {
	t.Run("Endpoints probe-window race skips removal when sole peer vanishes mid-probe", func(t *testing.T) {
		slice := kubeMirrorSlice("kubernetes-89b87", []string{"10.0.0.1", "10.0.0.2"})
		ep := kubeEndpoints([]string{"10.0.0.1", "10.0.0.2"}, nil, nil)
		cs := fake.NewSimpleClientset(slice)
		dyn := testutil.NewDynamicClient(ep)
		fakeServerVersion(cs, "1", "30")

		probes := probeTable{
			"10.0.0.1": {err: errors.New("wedged")},
			"10.0.0.2": apiHealthyProbe(500),
		}
		g := newEndpointGuard(cs, dyn, probes)
		for range endpointGuardErrCycles - 1 {
			if err := g.run(ctx); err != nil {
				t.Fatal(err)
			}
		}

		var raced atomic.Bool
		g.probeFn = func(c context.Context, ip string) apiProbeResult {
			res := probes.fn(c, ip)
			if ip == "10.0.0.1" && raced.CompareAndSwap(false, true) {
				// Simulate another controller stripping 10.0.0.2 while probing runs.
				cur := getKubeEndpoints(t, dyn).DeepCopy()
				removeEndpointIP(cur, "10.0.0.2")
				if _, err := dyn.Resource(endpointsGVR).Namespace(endpointGuardNS).
					Update(ctx, cur, metav1.UpdateOptions{}); err != nil {
					t.Fatalf("concurrent endpoints update: %v", err)
				}
			}
			return res
		}
		if err := g.run(ctx); err != nil {
			t.Fatalf("run failed: %v", err)
		}
		got := getKubeEndpoints(t, dyn)
		if !endpointAddrSet(got)["10.0.0.1"] {
			t.Fatalf("sole surviving IP 10.0.0.1 was removed after probe-window race: %v", endpointAddrSet(got))
		}
		if ann := got.GetAnnotations()[endpointGuardAnno]; ann != "" {
			t.Fatalf("quarantine annotation = %q, want empty", ann)
		}
		gotSlice, err := cs.DiscoveryV1().EndpointSlices(endpointGuardNS).Get(ctx, "kubernetes-89b87", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !sliceAddrSet(gotSlice)["10.0.0.1"] {
			t.Fatalf("mirror slice dropped 10.0.0.1 after Endpoints abort: %v", sliceAddrSet(gotSlice))
		}
	})

	t.Run("Endpoints 409 conflict retry aborts removal when peer demoted to notReady", func(t *testing.T) {
		slice := kubeMirrorSlice("kubernetes-89b87", []string{"10.0.0.1", "10.0.0.2"})
		ep := kubeEndpoints([]string{"10.0.0.1", "10.0.0.2"}, nil, nil)
		ep.SetResourceVersion("1")
		cs := fake.NewSimpleClientset(slice)
		dyn := testutil.NewDynamicClient(ep)
		fakeServerVersion(cs, "1", "30")

		g := newEndpointGuard(cs, dyn, probeTable{
			"10.0.0.1": {err: errors.New("wedged")},
			"10.0.0.2": apiHealthyProbe(500),
		})
		for range endpointGuardErrCycles - 1 {
			if err := g.run(ctx); err != nil {
				t.Fatal(err)
			}
		}

		attempts := 0
		dyn.PrependReactor("update", "endpoints", func(a ktesting.Action) (bool, runtime.Object, error) {
			attempts++
			if attempts == 1 {
				// Simulate concurrent controller moving 10.0.0.2 to notReadyAddresses
				// and bumping ResourceVersion before returning 409 Conflict.
				updated := kubeEndpoints([]string{"10.0.0.1"}, []string{"10.0.0.2"}, nil)
				updated.SetResourceVersion("2")
				if err := dyn.Tracker().Update(endpointsGVR, updated, endpointGuardNS); err != nil {
					t.Fatalf("tracker update endpoints: %v", err)
				}
				return true, nil, apierrors.NewConflict(
					schema.GroupResource{Resource: "endpoints"},
					endpointGuardName, errors.New("resourceVersion mismatch"))
			}
			return true, nil, errors.New("unexpected second Endpoints update when removal must abort")
		})
		if err := g.run(ctx); err != nil {
			t.Fatalf("run failed: %v", err)
		}
		if attempts != 1 {
			t.Fatalf("endpoints update attempts = %d, want 1 (aborted on retry without second update)", attempts)
		}
		got := getKubeEndpoints(t, dyn)
		if !endpointAddrSet(got)["10.0.0.1"] {
			t.Fatalf("10.0.0.1 lost routability after 409 retry: %v", endpointAddrSet(got))
		}
		if ann := got.GetAnnotations()[endpointGuardAnno]; ann != "" {
			t.Fatalf("quarantine annotation = %q, want empty", ann)
		}
	})

	t.Run("EndpointSlice 409 conflict retry aborts removal when peer drops leaving 1 routable", func(t *testing.T) {
		eps := kubeEndpointSlice([]string{"10.0.0.1", "10.0.0.2"})
		eps.ResourceVersion = "1"
		cs := fake.NewSimpleClientset(eps)
		dyn := testutil.NewDynamicClient()
		fakeServerVersion(cs, "1", "33")
		g := newEndpointGuard(cs, dyn, probeTable{
			"10.0.0.1": {err: errors.New("wedged")},
			"10.0.0.2": apiHealthyProbe(500),
		})
		for range endpointGuardErrCycles - 1 {
			if err := g.run(ctx); err != nil {
				t.Fatal(err)
			}
		}

		attempts := 0
		cs.PrependReactor("update", "endpointslices", func(a ktesting.Action) (bool, runtime.Object, error) {
			attempts++
			if attempts == 1 {
				obj, err := cs.Tracker().Get(
					discoveryv1.SchemeGroupVersion.WithResource("endpointslices"),
					endpointGuardNS, eps.Name,
				)
				if err != nil {
					t.Fatalf("tracker get: %v", err)
				}
				cur := obj.(*discoveryv1.EndpointSlice).DeepCopy()
				cur.ResourceVersion = "2"
				removeSliceIP(cur, "10.0.0.2")
				if err := cs.Tracker().Update(
					discoveryv1.SchemeGroupVersion.WithResource("endpointslices"),
					cur, endpointGuardNS,
				); err != nil {
					t.Fatalf("tracker update: %v", err)
				}
				return true, nil, apierrors.NewConflict(
					schema.GroupResource{Group: "discovery.k8s.io", Resource: "endpointslices"},
					cur.Name, errors.New("resourceVersion mismatch"))
			}
			return true, nil, errors.New("unexpected second EndpointSlice update when removal must abort")
		})

		if err := g.run(ctx); err != nil {
			t.Fatalf("run failed: %v", err)
		}
		if attempts != 1 {
			t.Fatalf("slice update attempts = %d, want 1", attempts)
		}
		got := getKubeSlice(t, cs)
		if !sliceAddrSet(got)["10.0.0.1"] {
			t.Fatalf("sole surviving IP 10.0.0.1 removed on conflict retry: %v", sliceAddrSet(got))
		}
		if ann := got.Annotations[endpointGuardAnno]; ann != "" {
			t.Fatalf("quarantine annotation = %q, want empty", ann)
		}
	})

	t.Run("EndpointSlice multi-slice sibling race aborts removal without 409", func(t *testing.T) {
		s0 := &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: endpointGuardNS, Name: "kubernetes-a",
				Labels: map[string]string{discoveryv1.LabelServiceName: endpointGuardName},
			},
			AddressType: discoveryv1.AddressTypeIPv4,
			Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.1"}}},
		}
		s1 := &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: endpointGuardNS, Name: "kubernetes-b",
				Labels: map[string]string{discoveryv1.LabelServiceName: endpointGuardName},
			},
			AddressType: discoveryv1.AddressTypeIPv4,
			Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.2"}}},
		}
		cs := fake.NewSimpleClientset(s0, s1)
		dyn := testutil.NewDynamicClient()
		fakeServerVersion(cs, "1", "34")
		probes := probeTable{
			"10.0.0.1": {err: errors.New("wedged")},
			"10.0.0.2": apiHealthyProbe(500),
		}
		g := newEndpointGuard(cs, dyn, probes)
		for range endpointGuardErrCycles - 1 {
			if err := g.run(ctx); err != nil {
				t.Fatal(err)
			}
		}

		var raced atomic.Bool
		g.probeFn = func(c context.Context, ip string) apiProbeResult {
			res := probes.fn(c, ip)
			if ip == "10.0.0.1" && raced.CompareAndSwap(false, true) {
				// Concurrent controller empties sibling slice kubernetes-b while
				// kubernetes-a retains its original RV (no 409 on kubernetes-a).
				cur, err := cs.DiscoveryV1().EndpointSlices(endpointGuardNS).Get(ctx, "kubernetes-b", metav1.GetOptions{})
				if err != nil {
					t.Fatalf("get sibling slice: %v", err)
				}
				cur = cur.DeepCopy()
				cur.Endpoints = nil
				if _, err := cs.DiscoveryV1().EndpointSlices(endpointGuardNS).Update(ctx, cur, metav1.UpdateOptions{}); err != nil {
					t.Fatalf("update sibling slice: %v", err)
				}
			}
			return res
		}
		if err := g.run(ctx); err != nil {
			t.Fatalf("run failed: %v", err)
		}
		gotA, err := cs.DiscoveryV1().EndpointSlices(endpointGuardNS).Get(ctx, "kubernetes-a", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !sliceAddrSet(gotA)["10.0.0.1"] {
			t.Fatalf("sole surviving IP 10.0.0.1 removed across siblings: %v", sliceAddrSet(gotA))
		}
		if ann := gotA.Annotations[endpointGuardAnno]; ann != "" {
			t.Fatalf("quarantine annotation = %q, want empty", ann)
		}
	})
}

func TestEndpointGuardMultiSliceSplitBrainReconciliation(t *testing.T) {
	mkDual := func() (*discoveryv1.EndpointSlice, *discoveryv1.EndpointSlice) {
		ready := true
		v4 := &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: endpointGuardNS, Name: "kubernetes-v4",
				Labels: map[string]string{discoveryv1.LabelServiceName: endpointGuardName},
			},
			AddressType: discoveryv1.AddressTypeIPv4,
			Endpoints: []discoveryv1.Endpoint{
				{Addresses: []string{"10.0.0.1"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}},
				{Addresses: []string{"10.0.0.2"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}},
			},
		}
		v6 := &discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: endpointGuardNS, Name: "kubernetes-v6",
				Labels: map[string]string{discoveryv1.LabelServiceName: endpointGuardName},
			},
			AddressType: discoveryv1.AddressTypeIPv6,
			Endpoints: []discoveryv1.Endpoint{
				{Addresses: []string{"fd00::1"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}},
				{Addresses: []string{"fd00::2"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}},
			},
		}
		return v4, v6
	}

	setSiblingReady := func(t *testing.T, cs *fake.Clientset, sliceName, targetIP string, ready bool) {
		t.Helper()
		obj, err := cs.Tracker().Get(
			discoveryv1.SchemeGroupVersion.WithResource("endpointslices"),
			endpointGuardNS, sliceName,
		)
		if err != nil {
			t.Fatalf("tracker get %s: %v", sliceName, err)
		}
		cur := obj.(*discoveryv1.EndpointSlice).DeepCopy()
		for i := range cur.Endpoints {
			for _, a := range cur.Endpoints[i].Addresses {
				if a == targetIP {
					r := ready
					cur.Endpoints[i].Conditions.Ready = &r
				}
			}
		}
		if err := cs.Tracker().Update(
			discoveryv1.SchemeGroupVersion.WithResource("endpointslices"),
			cur, endpointGuardNS,
		); err != nil {
			t.Fatalf("tracker update %s: %v", sliceName, err)
		}
	}

	t.Run("single-slice quarantine performs exactly one EndpointSlice update", func(t *testing.T) {
		eps := kubeEndpointSlice([]string{"10.0.0.1", "10.0.0.2"})
		cs := fake.NewSimpleClientset(eps)
		dyn := testutil.NewDynamicClient()
		fakeServerVersion(cs, "1", "34")

		var updates atomic.Int32
		cs.PrependReactor("update", "endpointslices", func(ktesting.Action) (bool, runtime.Object, error) {
			updates.Add(1)
			return false, nil, nil
		})
		g := newEndpointGuard(cs, dyn, probeTable{
			"10.0.0.1": {err: errors.New("wedged")},
			"10.0.0.2": apiHealthyProbe(500),
		})
		for range endpointGuardErrCycles {
			if err := g.run(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if got := updates.Load(); got != 1 {
			t.Fatalf("single-slice EndpointSlice update count = %d, want 1", got)
		}
	})

	t.Run("NAC-R1-01: sibling becomes routable before slice 1 reconciles primary annotations and memory", func(t *testing.T) {
		v4, v6 := mkDual()
		cs := fake.NewSimpleClientset(v4, v6)
		dyn := testutil.NewDynamicClient()
		fakeServerVersion(cs, "1", "34")

		probes := probeTable{
			"10.0.0.1": apiHealthyProbe(500),
			"10.0.0.2": apiHealthyProbe(500),
			"fd00::1":  {err: errors.New("v6 wedged")},
			"fd00::2":  apiHealthyProbe(500),
		}
		g := newEndpointGuard(cs, dyn, probes)
		for range endpointGuardErrCycles - 1 {
			if err := g.run(ctx); err != nil {
				t.Fatal(err)
			}
		}

		// During the decisive cycle:
		// - Before idx==0 (Get kubernetes-v4): flip fd00::2 Ready=false so idx==0 sees no healthy v6 peer.
		// - Before idx==1 (Get kubernetes-v6): flip fd00::2 back Ready=true so idx==1 removes fd00::1.
		var flippedDown, flippedUp atomic.Bool
		cs.PrependReactor("get", "endpointslices", func(act ktesting.Action) (bool, runtime.Object, error) {
			ga := act.(ktesting.GetAction)
			switch ga.GetName() {
			case "kubernetes-v4":
				if flippedDown.CompareAndSwap(false, true) {
					setSiblingReady(t, cs, "kubernetes-v6", "fd00::2", false)
				}
			case "kubernetes-v6":
				if flippedUp.CompareAndSwap(false, true) {
					setSiblingReady(t, cs, "kubernetes-v6", "fd00::2", true)
				}
			}
			return false, nil, nil
		})

		if err := g.run(ctx); err != nil {
			t.Fatalf("run failed: %v", err)
		}
		gotV4, err := cs.DiscoveryV1().EndpointSlices(endpointGuardNS).Get(ctx, "kubernetes-v4", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		gotV6, err := cs.DiscoveryV1().EndpointSlices(endpointGuardNS).Get(ctx, "kubernetes-v6", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if sliceAddrSet(gotV6)["fd00::1"] {
			t.Fatalf("fd00::1 should have been removed from kubernetes-v6: %v", sliceAddrSet(gotV6))
		}
		if gotV4.Annotations[endpointGuardAnno] != "fd00::1" {
			t.Fatalf("primary annotation = %q, want %q (untracked blackhole!)", gotV4.Annotations[endpointGuardAnno], "fd00::1")
		}
		if gotV4.Annotations[endpointGuardPortsAnno] != "fd00::1="+defaultEndpointGuardPort {
			t.Fatalf("primary ports annotation = %q, want fd00::1=%s", gotV4.Annotations[endpointGuardPortsAnno], defaultEndpointGuardPort)
		}
		if !g.memQuarantine["fd00::1"] || !g.quarantineActive {
			t.Fatalf("in-memory quarantine missed fd00::1: mem=%v active=%v", g.memQuarantine, g.quarantineActive)
		}
		if g.memQuarantinedPorts["fd00::1"] != defaultEndpointGuardPort {
			t.Fatalf("in-memory quarantined ports = %v, want fd00::1=%s", g.memQuarantinedPorts, defaultEndpointGuardPort)
		}
	})

	t.Run("NAC-R1-01: sibling loses routability before slice 1 clears phantom quarantine on primary and memory", func(t *testing.T) {
		v4, v6 := mkDual()
		cs := fake.NewSimpleClientset(v4, v6)
		dyn := testutil.NewDynamicClient()
		fakeServerVersion(cs, "1", "34")

		probes := probeTable{
			"10.0.0.1": apiHealthyProbe(500),
			"10.0.0.2": apiHealthyProbe(500),
			"fd00::1":  {err: errors.New("v6 wedged")},
			"fd00::2":  apiHealthyProbe(500),
		}
		g := newEndpointGuard(cs, dyn, probes)
		for range endpointGuardErrCycles - 1 {
			if err := g.run(ctx); err != nil {
				t.Fatal(err)
			}
		}

		// During the decisive cycle:
		// - idx==0 (kubernetes-v4) updates first while fd00::2 is still Ready=true,
		//   stamping fd00::1 onto kubernetes-v4's quarantine annotations.
		// - Immediately before idx==1 (Get kubernetes-v6), fd00::2 becomes Ready=false,
		//   forcing idx==1 to abort removing fd00::1.
		var flippedDown atomic.Bool
		cs.PrependReactor("get", "endpointslices", func(act ktesting.Action) (bool, runtime.Object, error) {
			ga := act.(ktesting.GetAction)
			if ga.GetName() == "kubernetes-v6" && flippedDown.CompareAndSwap(false, true) {
				setSiblingReady(t, cs, "kubernetes-v6", "fd00::2", false)
			}
			return false, nil, nil
		})

		if err := g.run(ctx); err != nil {
			t.Fatalf("run failed: %v", err)
		}
		gotV4, err := cs.DiscoveryV1().EndpointSlices(endpointGuardNS).Get(ctx, "kubernetes-v4", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		gotV6, err := cs.DiscoveryV1().EndpointSlices(endpointGuardNS).Get(ctx, "kubernetes-v6", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !sliceAddrSet(gotV6)["fd00::1"] {
			t.Fatalf("sole routable IPv6 fd00::1 was wrongly removed: %v", sliceAddrSet(gotV6))
		}
		if ann := gotV4.Annotations[endpointGuardAnno]; ann != "" {
			t.Fatalf("phantom quarantine annotation left on kubernetes-v4: %q", ann)
		}
		if portsAnn := gotV4.Annotations[endpointGuardPortsAnno]; portsAnn != "" {
			t.Fatalf("phantom quarantine ports annotation left on kubernetes-v4: %q", portsAnn)
		}
		if len(g.memQuarantine) != 0 || len(g.memQuarantinedPorts) != 0 || g.quarantineActive {
			t.Fatalf("phantom quarantine left in memory: mem=%v ports=%v active=%v",
				g.memQuarantine, g.memQuarantinedPorts, g.quarantineActive)
		}
	})
}
