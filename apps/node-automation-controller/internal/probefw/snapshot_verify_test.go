// snapshot_verify_test.go — the post-sweep half of the mutation
// guard: VerifySweepSnapshotUnmutated re-checks every loaded memo's
// fingerprint after the checks finish (catching in-place writes
// that landed AFTER a memo's last read — invisible to the per-get
// guard), and PodNodes filters sweep-tombstoned pods on every read
// rather than serving a frozen first-read map.
package probefw

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// A clean sweep verifies silently — every loaded memo's fingerprint
// still matches its load-time state.
func TestVerifySweepSnapshotUnmutatedClean(t *testing.T) {
	EnableSnapshotVerify()
	cs := fake.NewSimpleClientset(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: "ns", Name: "p", UID: "u1"}})
	d := &Deps{CS: cs}
	sctx := WithSweepSnapshot(t.Context())

	if _, err := d.AllPods(sctx); err != nil {
		t.Fatal(err)
	}
	if _, err := d.PodNodes(sctx); err != nil {
		t.Fatal(err)
	}
	// Must not panic.
	VerifySweepSnapshotUnmutated(sctx)
}

// The gap the post-sweep verify closes: a census object mutated in
// place AFTER its memo's last read escapes every per-get check —
// the sweep's final checks never re-read it. VerifySweepSnapshot
// Unmutated re-fingerprints every loaded memo and panics on the
// first drift, same contract as the per-read guard.
func TestVerifySweepSnapshotUnmutatedCatchesLateMutation(t *testing.T) {
	EnableSnapshotVerify()
	cs := fake.NewSimpleClientset(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: "ns", Name: "p", UID: "u1"}})
	d := &Deps{CS: cs}
	sctx := WithSweepSnapshot(t.Context())

	pods, err := d.AllPods(sctx)
	if err != nil {
		t.Fatal(err)
	}
	// In-place write through the shared census slice — the exact
	// bug class the overlay exists to eliminate. No further census
	// read happens, so the per-get guard never fires.
	pods[0].Spec.NodeName = "mutated-node"

	defer func() {
		if r := recover(); r == nil {
			t.Fatal("VerifySweepSnapshotUnmutated missed an in-place " +
				"census mutation after the memo's last read")
		}
	}()
	VerifySweepSnapshotUnmutated(sctx)
}

// Outside a sweep ctx the verify is a no-op — each census call
// already saw fresh data, there is nothing memoized to check.
func TestVerifySweepSnapshotUnmutatedNoSnapshot(t *testing.T) {
	EnableSnapshotVerify()
	VerifySweepSnapshotUnmutated(t.Context()) // must not panic
}

// PodNodes filters tombstoned pods on EVERY read: the memoized
// placement map is built once, but a pod deleted mid-sweep via the
// O(1) MarkPodDeleted path (which deliberately does NOT invalidate
// the derived join) must drop out of every later PodNodes call.
func TestPodNodesExcludesTombstonedPods(t *testing.T) {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "ns", Name: "web-0", UID: "u-del"},
		Spec: corev1.PodSpec{NodeName: "w1"},
	}
	q := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "ns", Name: "web-1", UID: "u-live"},
		Spec: corev1.PodSpec{NodeName: "w2"},
	}
	d := &Deps{CS: fake.NewSimpleClientset(p, q)}
	sctx := WithSweepSnapshot(t.Context())

	m, err := d.PodNodes(sctx)
	if err != nil {
		t.Fatal(err)
	}
	if m["ns/web-0"] != "w1" || m["ns/web-1"] != "w2" {
		t.Fatalf("initial PodNodes = %v", m)
	}

	// Tombstone web-0 mid-sweep — the memoized map still holds its
	// entry, but every later read must filter it out.
	kube.MarkPodDeleted(sctx, "u-del")
	m, err = d.PodNodes(sctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m["ns/web-0"]; ok {
		t.Fatalf("tombstoned pod still placed: %v", m)
	}
	if m["ns/web-1"] != "w2" {
		t.Fatalf("live pod lost its placement: %v", m)
	}
	// AllPods agrees — the tombstone hides it from the census too.
	pods, err := d.AllPods(sctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, pod := range pods {
		if pod.Name == "web-0" {
			t.Fatal("AllPods returned a tombstoned pod")
		}
	}
}

func TestSweepDerivedMemoizesAndResetsOnInvalidate(t *testing.T) {
	EnableSnapshotVerify()
	type testKey struct{ name string }
	d := &Deps{CS: fake.NewSimpleClientset()}
	sctx := WithSweepSnapshot(t.Context(), d)

	var calls int
	build := func(context.Context) ([]string, error) {
		calls++
		return []string{"a", "b"}, nil
	}
	v1, err := SweepDerived(sctx, testKey{"k"}, build)
	if err != nil || len(v1) != 2 {
		t.Fatalf("first SweepDerived = (%v, %v)", v1, err)
	}
	v2, err := SweepDerived(sctx, testKey{"k"}, build)
	if err != nil || len(v2) != 2 {
		t.Fatalf("second SweepDerived = (%v, %v)", v2, err)
	}
	if calls != 1 {
		t.Fatalf("builder calls inside sweep = %d, want 1", calls)
	}
	VerifySweepSnapshotUnmutated(sctx)

	d.InvalidateSweep(sctx)
	if _, err := SweepDerived(sctx, testKey{"k"}, build); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("builder calls after InvalidateSweep = %d, want 2", calls)
	}

	// Outside sweep snapshot: runs fresh every call.
	if _, err := SweepDerived(t.Context(), testKey{"k"}, build); err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Fatalf("builder calls outside sweep = %d, want 3", calls)
	}
}

func TestSweepDerivedResetsOnWorkloadInvalidators(t *testing.T) {
	EnableSnapshotVerify()
	type testKey struct{ name string }

	cases := []struct {
		name       string
		invalidate func(d *Deps, ctx context.Context)
	}{
		{
			name:       "InvalidateDeployments",
			invalidate: func(d *Deps, ctx context.Context) { d.InvalidateDeployments(ctx) },
		},
		{
			name:       "InvalidateStatefulSets",
			invalidate: func(d *Deps, ctx context.Context) { d.InvalidateStatefulSets(ctx) },
		},
		{
			name:       "InvalidateDaemonSets",
			invalidate: func(d *Deps, ctx context.Context) { d.InvalidateDaemonSets(ctx) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := &Deps{CS: fake.NewSimpleClientset()}
			sctx := WithSweepSnapshot(t.Context(), d)

			var calls int
			build := func(context.Context) ([]string, error) {
				calls++
				return []string{"workload"}, nil
			}
			if _, err := SweepDerived(sctx, testKey{"drift"}, build); err != nil {
				t.Fatal(err)
			}
			if _, err := SweepDerived(sctx, testKey{"drift"}, build); err != nil {
				t.Fatal(err)
			}
			if calls != 1 {
				t.Fatalf("calls before %s = %d, want 1", tc.name, calls)
			}

			tc.invalidate(d, sctx)
			if _, err := SweepDerived(sctx, testKey{"drift"}, build); err != nil {
				t.Fatal(err)
			}
			if calls != 2 {
				t.Fatalf("calls after %s = %d, want 2", tc.name, calls)
			}
			VerifySweepSnapshotUnmutated(sctx)
		})
	}
}

func TestAllNodeHealthReportsMemoizesAndInvalidatesWithLeases(t *testing.T) {
	EnableSnapshotVerify()
	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)
	payload, err := nodecond.EncodeHealthReport(nodecond.NodeHealthReport{
		Node:      "w1",
		UpdatedAt: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	lease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Name:      nodecond.HealthReportLeaseName("w1"),
			Namespace: nodecond.HealthReportDefaultNamespace,
			Labels: map[string]string{
				nodecond.HealthReportProjectionLabel: nodecond.HealthReportProjectionValue,
			},
			Annotations: map[string]string{
				nodecond.HealthReportAnnoKey: payload,
			},
		},
	}

	cs := fake.NewSimpleClientset(lease)
	var leaseLists atomic.Int32
	cs.PrependReactor("list", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
		leaseLists.Add(1)
		return false, nil, nil
	})
	d := &Deps{CS: cs}
	sctx := WithSweepSnapshot(t.Context(), d)

	// 0 API calls until queried.
	if leaseLists.Load() != 0 {
		t.Fatalf("expected 0 lease LISTs before query, got %d", leaseLists.Load())
	}

	// Multiple AllNodeHealthReports + AllNodeHealthReportLeases share 1 LIST call.
	r1, err := d.AllNodeHealthReports(sctx)
	if err != nil || len(r1) != 1 {
		t.Fatalf("AllNodeHealthReports = (%v, %v)", r1, err)
	}
	l1, err := d.AllNodeHealthReportLeases(sctx)
	if err != nil || len(l1) != 1 {
		t.Fatalf("AllNodeHealthReportLeases = (%v, %v)", l1, err)
	}
	if _, err := d.AllNodeHealthReports(sctx); err != nil {
		t.Fatal(err)
	}
	if leaseLists.Load() != 1 {
		t.Fatalf("expected 1 memoized lease LIST, got %d", leaseLists.Load())
	}
	VerifySweepSnapshotUnmutated(sctx)

	// InvalidateLeases clears both nodeHealthLeases and nodeHealthReports.
	d.InvalidateLeases(sctx)
	if _, err := d.AllNodeHealthReports(sctx); err != nil {
		t.Fatal(err)
	}
	if leaseLists.Load() != 2 {
		t.Fatalf("expected 2 lease LISTs after InvalidateLeases, got %d", leaseLists.Load())
	}
}
