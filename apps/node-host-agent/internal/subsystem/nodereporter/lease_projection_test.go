package nodereporter

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	coordv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestHealthLeaseProjectionDeltaHeartbeatTombstoneAndOwnerRef(t *testing.T) {
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name: "n1",
			UID:  types.UID("node-uid-123"),
		},
	}
	e := fixture(t, node)
	e.now = time.Unix(1_700_000_000, 0)
	e.r.cfg.ConditionMode = ConditionModeSparse
	e.r.cfg.HealthLeaseEnabled = true
	e.r.cfg.HealthLeaseNamespace = "node-ops"

	var leaseWrites atomic.Int32
	for _, verb := range []string{"create", "update"} {
		e.cs.PrependReactor(verb, "leases", func(k8stesting.Action) (bool, runtime.Object, error) {
			leaseWrites.Add(1)
			return false, nil, nil
		})
	}

	// Cycle 1: initial healthy cycle creates Lease in node-ops with OwnerRef & WatchdogStale=False.
	e.cycle()
	if got := leaseWrites.Load(); got != 1 {
		t.Fatalf("cycle 1 lease writes = %d, want 1", got)
	}
	leaseName := nodecond.HealthReportLeaseName("n1")
	l, err := e.cs.CoordinationV1().Leases("node-ops").Get(context.Background(), leaseName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get projected lease: %v", err)
	}
	if l.Labels[nodecond.HealthReportProjectionLabel] != nodecond.HealthReportProjectionValue {
		t.Fatalf("missing projection label: %+v", l.Labels)
	}
	if l.Labels[nodecond.HealthReportNodeLabel] != "n1" {
		t.Fatalf("missing node label: %+v", l.Labels)
	}
	if l.Spec.HolderIdentity == nil || *l.Spec.HolderIdentity != "n1" {
		t.Fatalf("HolderIdentity = %v, want n1", l.Spec.HolderIdentity)
	}
	if len(l.OwnerReferences) != 1 || l.OwnerReferences[0].UID != "node-uid-123" || l.OwnerReferences[0].Kind != "Node" {
		t.Fatalf("OwnerReferences = %+v, want Node UID node-uid-123", l.OwnerReferences)
	}
	rep, err := nodecond.DecodeHealthReport(l.Annotations[nodecond.HealthReportAnnoKey])
	if err != nil {
		t.Fatalf("DecodeHealthReport: %v", err)
	}
	if rep.ConditionMode != ConditionModeSparse || rep.ActiveCount != 0 {
		t.Fatalf("unexpected report header: %+v", rep)
	}
	if rep.Diagnostics["total_evaluated"] != "97" || rep.Diagnostics["active_count"] != "0" {
		t.Fatalf("unexpected diagnostics: %+v", rep.Diagnostics)
	}
	if _, ok := nodecond.FindProjectedCondition(rep, nodecond.WatchdogStale); !ok {
		t.Fatalf("WatchdogStale missing from initial report: %+v", rep.Conditions)
	}
	if got := testutil.ToFloat64(e.r.healthLeaseWrites.WithLabelValues("ok")); got != 1 {
		t.Fatalf("writes{ok} = %v, want 1", got)
	}
	if got := testutil.ToFloat64(e.r.healthLeaseBytes); got <= 0 {
		t.Fatalf("healthLeaseBytes = %v, want > 0", got)
	}

	// Cycle 2 (+30s, inside 2m HeartbeatInterval, unchanged): MUST skip write!
	e.now = e.now.Add(30 * time.Second)
	e.cycle()
	if got := leaseWrites.Load(); got != 1 {
		t.Fatalf("steady-state cycle 2 should skip lease write, got writes=%d", got)
	}
	if got := testutil.ToFloat64(e.r.healthLeaseWrites.WithLabelValues("skipped")); got != 1 {
		t.Fatalf("writes{skipped} = %v, want 1", got)
	}

	// Cycle 3 (+10s): activate Tier-B condition -> immediate delta write!
	e.now = e.now.Add(10 * time.Second)
	e.writeFile("state-cpu-thermal-throttled", "1700000040")
	e.cycle()
	if got := leaseWrites.Load(); got != 2 {
		t.Fatalf("delta cycle 3 should write immediately, got writes=%d", got)
	}
	l, _ = e.cs.CoordinationV1().Leases("node-ops").Get(context.Background(), leaseName, metav1.GetOptions{})
	rep, err = nodecond.DecodeHealthReport(l.Annotations[nodecond.HealthReportAnnoKey])
	if err != nil {
		t.Fatalf("DecodeHealthReport cycle 3: %v", err)
	}
	if !nodecond.ProjectedConditionTrue(rep, nodecond.CPUThermalThrottled) || rep.ActiveCount != 1 {
		t.Fatalf("expected CPUThermalThrottled=True in report: %+v", rep)
	}

	// Cycle 4 (+2m, HeartbeatInterval elapsed with no change): heartbeat renewal write!
	e.now = e.now.Add(defaultHeartbeatInterval)
	e.cycle()
	if got := leaseWrites.Load(); got != 3 {
		t.Fatalf("heartbeat cycle 4 should renew lease, got writes=%d", got)
	}

	// Cycle 5 (+30s): clear Tier-B condition -> False tombstone kept in report for 24h.
	e.now = e.now.Add(30 * time.Second)
	if err := os.Remove(filepath.Join(e.dir, "state-cpu-thermal-throttled")); err != nil {
		t.Fatal(err)
	}
	e.cycle()
	if got := leaseWrites.Load(); got != 4 {
		t.Fatalf("clear cycle 5 should write tombstone immediately, got writes=%d", got)
	}
	l, _ = e.cs.CoordinationV1().Leases("node-ops").Get(context.Background(), leaseName, metav1.GetOptions{})
	rep, _ = nodecond.DecodeHealthReport(l.Annotations[nodecond.HealthReportAnnoKey])
	pc, ok := nodecond.FindProjectedCondition(rep, nodecond.CPUThermalThrottled)
	if !ok || pc.Status != "False" {
		t.Fatalf("expected False tombstone in report, got (%+v, %v)", pc, ok)
	}

	// Cycle 6 (+24h + 1m): tombstone expires and is dropped from report.
	e.now = e.now.Add(24*time.Hour + time.Minute)
	e.cycle()
	l, _ = e.cs.CoordinationV1().Leases("node-ops").Get(context.Background(), leaseName, metav1.GetOptions{})
	rep, _ = nodecond.DecodeHealthReport(l.Annotations[nodecond.HealthReportAnnoKey])
	if _, ok := nodecond.FindProjectedCondition(rep, nodecond.CPUThermalThrottled); ok {
		t.Fatalf("expected expired False tombstone to be dropped after 24h: %+v", rep.Conditions)
	}
}

func TestHealthLeaseProjectionFailSoftAndConflictRetry(t *testing.T) {
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name: "n1",
			UID:  types.UID("node-uid-1"),
		},
	}
	e := fixture(t, node)
	e.now = time.Unix(1_700_000_000, 0)
	e.r.cfg.HealthLeaseEnabled = true

	// 1. 403 Forbidden on Leases must be fail-soft: Node.status & problem_gauge still succeed!
	e.cs.PrependReactor("get", "leases", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "coordination.k8s.io", Resource: "leases"}, "node-health-n1", errors.New("rbac denied"))
	})
	e.writeFile("state-cpu-thermal-throttled", "1700000000")
	if err := e.r.syncConditions(context.Background()); err != nil {
		t.Fatalf("syncConditions failed when Lease API returned 403: %v", err)
	}
	if got := e.gauge(nodecond.CPUThermalThrottled, "CPUThermalThrottledDetected"); got != 1 {
		t.Fatalf("problem_gauge not updated on Lease 403: got %v", got)
	}
	if c := e.cond(t, corev1.NodeConditionType(nodecond.CPUThermalThrottled)); c.Status != corev1.ConditionTrue {
		t.Fatalf("Node.status condition not patched on Lease 403: %+v", c)
	}
	if got := testutil.ToFloat64(e.r.healthLeaseWrites.WithLabelValues("error")); got != 1 {
		t.Fatalf("writes{error} = %v, want 1", got)
	}

	// 2. Remove 403 reactor, seed existing Lease and inject one Conflict on Update -> retries and succeeds!
	e.cs.ReactionChain = e.cs.ReactionChain[1:]
	if _, err := e.cs.CoordinationV1().Leases("node-ops").Create(context.Background(), &coordv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Name: nodecond.HealthReportLeaseName("n1"), Namespace: "node-ops"},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	var conflicts atomic.Int32
	e.cs.PrependReactor("update", "leases", func(k8stesting.Action) (bool, runtime.Object, error) {
		if conflicts.Add(1) == 1 {
			return true, nil, apierrors.NewConflict(schema.GroupResource{Group: "coordination.k8s.io", Resource: "leases"}, "node-health-n1", errors.New("conflict"))
		}
		return false, nil, nil
	})
	if err := e.r.syncConditions(context.Background()); err != nil {
		t.Fatalf("syncConditions: %v", err)
	}
	if got := testutil.ToFloat64(e.r.healthLeaseWrites.WithLabelValues("ok")); got != 1 {
		t.Fatalf("writes{ok} after conflict retry = %v, want 1", got)
	}
}

func TestHealthLeaseSkipsVolatileWatchdogStaleAgeBetweenHeartbeats(t *testing.T) {
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "n1", UID: types.UID("node-uid-stale")},
	}
	e := fixture(t, node)
	e.now = time.Unix(1_700_005_000, 0)
	// Seed an old last-run so WatchdogStale=True with a growing "%ds" age message.
	e.writeFile("last-run", "1700000000")
	e.r.cfg.HealthLeaseEnabled = true
	e.r.cfg.HeartbeatInterval = 2 * time.Minute

	var leaseWrites atomic.Int32
	for _, verb := range []string{"create", "update"} {
		e.cs.PrependReactor(verb, "leases", func(k8stesting.Action) (bool, runtime.Object, error) {
			leaseWrites.Add(1)
			return false, nil, nil
		})
	}

	e.cycle()
	if got := leaseWrites.Load(); got != 1 {
		t.Fatalf("initial WatchdogStale=True write count = %d, want 1", got)
	}
	// +30s and +60s: WatchdogStale age string changes (5030s, 5060s), but
	// health state is unchanged and HeartbeatInterval (2m) has not elapsed.
	e.now = e.now.Add(30 * time.Second)
	e.cycle()
	e.now = e.now.Add(30 * time.Second)
	e.cycle()
	if got := leaseWrites.Load(); got != 1 {
		t.Fatalf("volatile WatchdogStale age forced extra Lease writes: got %d, want 1", got)
	}
	// +60s more (2m elapsed): heartbeat renewal writes.
	e.now = e.now.Add(60 * time.Second)
	e.cycle()
	if got := leaseWrites.Load(); got != 2 {
		t.Fatalf("expected heartbeat renewal write after HeartbeatInterval, got %d", got)
	}
}

func TestSwitchSparseToFullEvictsOrphanedNodeHealthDigest(t *testing.T) {
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "n1"},
	}
	e := fixture(t, node)
	e.r.cfg.ConditionMode = ConditionModeSparse
	e.cycle()

	// Verify NodeHealthDigest was materialized in sparse mode.
	hasDigest := func() bool {
		n := e.node(t)
		for _, c := range n.Status.Conditions {
			if c.Type == condNodeHealthDigest {
				return true
			}
		}
		return false
	}
	if !hasDigest() {
		t.Fatal("expected NodeHealthDigest condition in sparse mode")
	}

	// Switch sparse -> full: orphaned NodeHealthDigest must be evicted.
	e.r.cfg.ConditionMode = ConditionModeFull
	e.cycle()
	if hasDigest() {
		t.Fatal("orphaned NodeHealthDigest condition survived sparse -> full switch")
	}
}
