package sprawl

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func makeHealthReportLease(t *testing.T, nodeName string, reportAt, createdAt, renewAt time.Time) *coordinationv1.Lease {
	t.Helper()
	payload, err := nodecond.EncodeHealthReport(nodecond.NodeHealthReport{
		Node:          nodeName,
		UpdatedAt:     reportAt,
		ConditionMode: "sparse",
	})
	if err != nil {
		t.Fatalf("EncodeHealthReport(%s): %v", nodeName, err)
	}
	holder := nodeName
	return &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Name:              nodecond.HealthReportLeaseName(nodeName),
			Namespace:         nodecond.HealthReportDefaultNamespace,
			UID:               types.UID("uid-lease-" + nodeName),
			CreationTimestamp: metav1.NewTime(createdAt),
			Labels: map[string]string{
				nodecond.HealthReportProjectionLabel: nodecond.HealthReportProjectionValue,
				nodecond.HealthReportNodeLabel:       nodecond.HealthReportNodeLabelValue(nodeName),
			},
			Annotations: map[string]string{
				nodecond.HealthReportAnnoKey: payload,
			},
		},
		Spec: coordinationv1.LeaseSpec{
			HolderIdentity: &holder,
			RenewTime:      &metav1.MicroTime{Time: renewAt},
		},
	}
}

func TestNodeHealthReportLeaseMetricsAndBoundedOrphanGC(t *testing.T) {
	nodeHealthReportLeasesGauge.Reset()
	t.Cleanup(nodeHealthReportLeasesGauge.Reset)

	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)

	liveFreshNode := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "live-fresh", UID: "uid-live-fresh"}}
	liveStaleNode := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "live-stale", UID: "uid-live-stale"}}

	objs := []runtime.Object{
		liveFreshNode,
		liveStaleNode,
		// 1 fresh lease on live node
		makeHealthReportLease(t, "live-fresh", now.Add(-2*time.Minute), now.Add(-time.Hour), now.Add(-2*time.Minute)),
		// 1 stale lease on live node (>10m) — must NOT be deleted!
		makeHealthReportLease(t, "live-stale", now.Add(-20*time.Minute), now.Add(-time.Hour), now.Add(-20*time.Minute)),
		// 1 young orphan lease (age 5m <= 10m) — must NOT be raced/deleted!
		makeHealthReportLease(t, "orphan-young", now.Add(-5*time.Minute), now.Add(-5*time.Minute), now.Add(-5*time.Minute)),
	}
	// 25 aged orphan leases (>10m) -> cap 20/sweep must delete 20 and leave 5.
	for i := range 25 {
		name := fmt.Sprintf("orphan-old-%02d", i)
		objs = append(objs, makeHealthReportLease(t, name, now.Add(-20*time.Minute), now.Add(-20*time.Minute), now.Add(-20*time.Minute)))
	}

	cs := fake.NewSimpleClientset(objs...)
	var deletedUIDs []types.UID
	cs.PrependReactor("delete", "leases", func(a ktesting.Action) (bool, runtime.Object, error) {
		da := a.(ktesting.DeleteAction)
		opts := da.GetDeleteOptions()
		if opts.Preconditions == nil || opts.Preconditions.UID == nil || *opts.Preconditions.UID == "" {
			t.Errorf("delete on lease %s missing UID precondition", da.GetName())
		} else {
			deletedUIDs = append(deletedUIDs, *opts.Preconditions.UID)
		}
		return false, nil, nil
	})

	d := probetest.NewDeps(cs, sprawlDyn())
	d.Now = func() time.Time { return now }
	chk := newSprawlTestHarness(d)
	chk.kineCadence = probefw.HeavyCadence{Interval: 30 * time.Minute}
	chk.openAPIV3ProbeFn = func(context.Context) (int64, time.Duration, error) {
		return 1024, 10 * time.Millisecond, nil
	}

	res := probetest.Drive(t, t.Context(), d, chk)
	if res.Pass {
		t.Fatalf("expected FAIL while remaining orphan leases exist, got %+v", res)
	}
	if len(deletedUIDs) != healthReportLeaseMaxDeletes {
		t.Fatalf("deleted %d orphan leases, want cap %d", len(deletedUIDs), healthReportLeaseMaxDeletes)
	}

	// Verify fresh=1, stale=1, orphan=26 were observed on the gauge.
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_node_health_report_leases", map[string]string{"state": "fresh"}); !ok || v != 1 {
		t.Fatalf("fresh gauge = (%v, %v), want 1", v, ok)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_node_health_report_leases", map[string]string{"state": "stale"}); !ok || v != 1 {
		t.Fatalf("stale gauge = (%v, %v), want 1", v, ok)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_node_health_report_leases", map[string]string{"state": "orphan"}); !ok || v != 26 {
		t.Fatalf("orphan gauge = (%v, %v), want 26", v, ok)
	}

	// Live fresh, live stale, and young orphan MUST still exist.
	for _, keep := range []string{"live-fresh", "live-stale", "orphan-young"} {
		if _, err := cs.CoordinationV1().Leases(nodecond.HealthReportDefaultNamespace).Get(
			t.Context(), nodecond.HealthReportLeaseName(keep), metav1.GetOptions{}); err != nil {
			t.Fatalf("expected lease for %s to be preserved, got %v", keep, err)
		}
	}
}

func TestNodeHealthReportLeaseGCRespectsDryRunEmergencyFreezeAndMaintenance(t *testing.T) {
	nodeHealthReportLeasesGauge.Reset()
	t.Cleanup(nodeHealthReportLeasesGauge.Reset)

	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)
	liveNode := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "live-1"}}
	orphanLease := makeHealthReportLease(t, "orphan-aged", now.Add(-30*time.Minute), now.Add(-30*time.Minute), now.Add(-30*time.Minute))

	runGated := func(t *testing.T, configure func(cs *fake.Clientset, d *probefw.Deps, pol *heal.Policy)) int32 {
		t.Helper()
		cs := fake.NewSimpleClientset(liveNode.DeepCopy(), orphanLease.DeepCopy())
		var deletes atomic.Int32
		cs.PrependReactor("delete", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
			deletes.Add(1)
			return false, nil, nil
		})
		d := probetest.NewDeps(cs, sprawlDyn())
		d.Now = func() time.Time { return now }
		pol := heal.NewPolicy()
		d.Policy = pol
		configure(cs, d, pol)
		chk := newSprawlTestHarness(d)
		chk.kineCadence = probefw.HeavyCadence{Interval: 30 * time.Minute}
		chk.openAPIV3ProbeFn = func(context.Context) (int64, time.Duration, error) {
			return 1024, 10 * time.Millisecond, nil
		}
		_ = probetest.Drive(t, t.Context(), d, chk)
		return deletes.Load()
	}

	// 1. Dry-run blocks deletion.
	if got := runGated(t, func(_ *fake.Clientset, _ *probefw.Deps, pol *heal.Policy) {
		pol.ConfigureDryRun(true, nil)
	}); got != 0 {
		t.Fatalf("dry-run allowed %d lease deletes, want 0", got)
	}

	// 2. PartitionGuard freeze blocks deletion.
	if got := runGated(t, func(_ *fake.Clientset, _ *probefw.Deps, pol *heal.Policy) {
		pol.ConfigurePartitionGuard(heal.PartitionGuardConfig{
			Enabled:    true,
			TripRatio:  0.3,
			ClearRatio: 0.15,
			Window:     5 * time.Minute,
			MinNodes:   1,
			Now:        func() time.Time { return now },
		})
		pol.ObserveClusterNodes([]corev1.Node{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "w1"},
				Status: corev1.NodeStatus{
					Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
				},
			},
		}, now.Add(-time.Minute))
		pol.ObserveClusterNodes([]corev1.Node{
			{
				ObjectMeta: metav1.ObjectMeta{Name: "w1"},
				Status: corev1.NodeStatus{
					Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionUnknown}},
				},
			},
		}, now)
	}); got != 0 {
		t.Fatalf("partition freeze allowed %d lease deletes, want 0", got)
	}

	// 3. Emergency freeze ConfigMap (ClusterWide maintenance) blocks deletion.
	if got := runGated(t, func(cs *fake.Clientset, _ *probefw.Deps, _ *heal.Policy) {
		_, _ = cs.CoreV1().ConfigMaps(maintenance.DefaultFreezeNamespace).Create(t.Context(), &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      maintenance.FreezeConfigMapName,
				Namespace: maintenance.DefaultFreezeNamespace,
			},
			Data: map[string]string{
				"freeze":    "true",
				"expiresAt": now.Add(time.Hour).UTC().Format(time.RFC3339),
				"reason":    "test-freeze",
			},
		}, metav1.CreateOptions{})
	}); got != 0 {
		t.Fatalf("emergency freeze allowed %d lease deletes, want 0", got)
	}
}

func TestNodeHealthReportLeaseGCFailSoftOnForbidden(t *testing.T) {
	nodeHealthReportLeasesGauge.Reset()
	t.Cleanup(nodeHealthReportLeasesGauge.Reset)

	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)
	cs := fake.NewSimpleClientset(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "live-1"}})
	cs.PrependReactor("list", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "coordination.k8s.io", Resource: "leases"}, "", errors.New("forbidden"))
	})
	d := probetest.NewDeps(cs, sprawlDyn())
	d.Now = func() time.Time { return now }
	chk := newSprawlTestHarness(d)
	chk.kineCadence = probefw.HeavyCadence{Interval: 30 * time.Minute}
	chk.openAPIV3ProbeFn = func(context.Context) (int64, time.Duration, error) {
		return 1024, 10 * time.Millisecond, nil
	}
	res := probetest.Drive(t, t.Context(), d, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected fail-soft pass on Lease list 403, got %+v", res)
	}
}

func TestNodeHealthReportLeaseGCEdgeSafetyGuards(t *testing.T) {
	nodeHealthReportLeasesGauge.Reset()
	t.Cleanup(nodeHealthReportLeasesGauge.Reset)

	now := time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC)

	// 1. Empty AllNodes fails closed: 0 deletes, passes.
	{
		orphanLease := makeHealthReportLease(t, "orphan-aged", now.Add(-30*time.Minute), now.Add(-30*time.Minute), now.Add(-30*time.Minute))
		cs := fake.NewSimpleClientset(orphanLease)
		var deletes atomic.Int32
		cs.PrependReactor("delete", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
			deletes.Add(1)
			return false, nil, nil
		})
		d := probetest.NewDeps(cs, sprawlDyn())
		d.Now = func() time.Time { return now }
		chk := newSprawlTestHarness(d)
		chk.kineCadence = probefw.HeavyCadence{Interval: 30 * time.Minute}
		chk.openAPIV3ProbeFn = func(context.Context) (int64, time.Duration, error) {
			return 1024, 10 * time.Millisecond, nil
		}
		res := probetest.Drive(t, t.Context(), d, chk)
		if !res.Pass || deletes.Load() != 0 {
			t.Fatalf("empty AllNodes must fail closed: res=%+v deletes=%d", res, deletes.Load())
		}
	}

	// 2. Young-only orphan (<=10m) emits orphan=1, deletes 0, and PASSES check.
	{
		nodeHealthReportLeasesGauge.Reset()
		live := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "live-1"}}
		youngOrphan := makeHealthReportLease(t, "orphan-young", now.Add(-5*time.Minute), now.Add(-5*time.Minute), now.Add(-5*time.Minute))
		cs := fake.NewSimpleClientset(live, youngOrphan)
		var deletes atomic.Int32
		cs.PrependReactor("delete", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
			deletes.Add(1)
			return false, nil, nil
		})
		d := probetest.NewDeps(cs, sprawlDyn())
		d.Now = func() time.Time { return now }
		chk := newSprawlTestHarness(d)
		chk.kineCadence = probefw.HeavyCadence{Interval: 30 * time.Minute}
		chk.openAPIV3ProbeFn = func(context.Context) (int64, time.Duration, error) {
			return 1024, 10 * time.Millisecond, nil
		}
		res := probetest.Drive(t, t.Context(), d, chk)
		if !res.Pass || deletes.Load() != 0 {
			t.Fatalf("young-only orphan should pass without deletes: res=%+v deletes=%d", res, deletes.Load())
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_node_health_report_leases", map[string]string{"state": "orphan"}); !ok || v != 1 {
			t.Fatalf("orphan gauge = (%v, %v), want 1", v, ok)
		}
	}

	// 3. Live >63-char sanitized node with corrupt annotation + missing OwnerRef/HolderIdentity
	//    must NOT be misclassified or deleted as an orphan (matched via liveLeaseNames).
	{
		nodeHealthReportLeasesGauge.Reset()
		longNodeName := strings.Repeat("A", 70) + "_worker"
		live := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: longNodeName}}
		corruptLiveLease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Name:              nodecond.HealthReportLeaseName(longNodeName),
				Namespace:         nodecond.HealthReportDefaultNamespace,
				UID:               "uid-long-live",
				CreationTimestamp: metav1.NewTime(now.Add(-time.Hour)),
				Labels: map[string]string{
					nodecond.HealthReportProjectionLabel: nodecond.HealthReportProjectionValue,
					nodecond.HealthReportNodeLabel:       nodecond.HealthReportNodeLabelValue(longNodeName),
				},
				Annotations: map[string]string{
					nodecond.HealthReportAnnoKey: "{corrupt",
				},
			},
		}
		cs := fake.NewSimpleClientset(live, corruptLiveLease)
		var deletes atomic.Int32
		cs.PrependReactor("delete", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
			deletes.Add(1)
			return false, nil, nil
		})
		d := probetest.NewDeps(cs, sprawlDyn())
		d.Now = func() time.Time { return now }
		chk := newSprawlTestHarness(d)
		chk.kineCadence = probefw.HeavyCadence{Interval: 30 * time.Minute}
		chk.openAPIV3ProbeFn = func(context.Context) (int64, time.Duration, error) {
			return 1024, 10 * time.Millisecond, nil
		}
		res := probetest.Drive(t, t.Context(), d, chk)
		if !res.Pass || deletes.Load() != 0 {
			t.Fatalf("live >63-char node with corrupt lease must be preserved: res=%+v deletes=%d", res, deletes.Load())
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_node_health_report_leases", map[string]string{"state": "stale"}); !ok || v != 1 {
			t.Fatalf("stale gauge = (%v, %v), want 1", v, ok)
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_node_health_report_leases", map[string]string{"state": "orphan"}); !ok || v != 0 {
			t.Fatalf("orphan gauge = (%v, %v), want 0", v, ok)
		}
	}
}
