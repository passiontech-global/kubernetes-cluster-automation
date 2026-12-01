package pvc

import (
	"maps"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func volsyncTestFakeDyn(objs ...runtime.Object) *fake.FakeDynamicClient {
	kinds := maps.Clone(testutil.DynListKinds())
	kinds[volsyncReplicationSourceGVR] = "ReplicationSourceList"
	kinds[volsyncReplicationDestGVR] = "ReplicationDestinationList"
	return testutil.NewFakeDyn(kinds, objs...)
}

func volsyncTestCR(kind, ns, name, schedule string, lastSync *time.Time, created time.Time, paused bool) *unstructured.Unstructured {
	obj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "volsync.backube/v1alpha1",
		"kind":       kind,
		"metadata": map[string]any{
			"namespace":         ns,
			"name":              name,
			"creationTimestamp": created.UTC().Format(time.RFC3339),
		},
		"spec": map[string]any{
			"paused": paused,
			"trigger": map[string]any{
				"schedule": schedule,
			},
		},
	}}
	if lastSync != nil {
		_ = unstructured.SetNestedField(obj.Object, lastSync.UTC().Format(time.RFC3339), "status", "lastSyncTime")
	}
	return obj
}

func TestVolSyncScheduleIntervalAndThreshold(t *testing.T) {
	cases := []struct {
		sched string
		want  time.Duration
	}{
		{"*/5 * * * *", 30 * time.Minute},                      // 2*5m=10m -> min 30m
		{"*/20 * * * *", 40 * time.Minute},                     // 2*20m
		{"0 */4 * * *", 8 * time.Hour},                         // 2*4h
		{"0 2 * * *", 48 * time.Hour},                          // 2*24h
		{"15 * * * *", 2 * time.Hour},                          // 2*1h
		{"", 2 * time.Hour},                                    // fallback 1h -> 2h
		{"invalid-cron", 2 * time.Hour},                        // fallback 1h -> 2h
		{"@hourly", 2 * time.Hour},                             // 2*1h
		{"@daily", 48 * time.Hour},                             // 2*24h
		{"@monthly", 2 * 31 * 24 * time.Hour},                  // 2*31d
		{"@yearly", 2 * 365 * 24 * time.Hour},                  // 2*365d
		{"@annually", 2 * 365 * 24 * time.Hour},                // 2*365d
		{"CRON_TZ=UTC 0 2 * * *", 48 * time.Hour},              // stripped CRON_TZ -> 2*24h
		{"TZ=America/New_York */20 * * * *", 40 * time.Minute}, // stripped TZ -> 2*20m
		{"CRON_TZ=UTC @monthly", 2 * 31 * 24 * time.Hour},      // stripped CRON_TZ + macro
		{"*/15 2 * * *", 48 * time.Hour},                       // constrained hour -> daily, not 15m
		{"*/15 9-17 * * *", 48 * time.Hour},                    // constrained hour range -> daily, not 15m
		{"*/15 * 1 * *", 2 * 31 * 24 * time.Hour},              // constrained DOM -> monthly, not 15m
		{"*/15 * * * 1", 2 * 7 * 24 * time.Hour},               // constrained DOW -> weekly, not 15m
		{"0 2 1 * *", 2 * 31 * 24 * time.Hour},                 // non-* DOM -> monthly
		{"0 2 */5 * *", 2 * 5 * 24 * time.Hour},                // */5 DOM -> 2*5d
		{"0 2 1 1 *", 2 * 365 * 24 * time.Hour},                // non-* month -> yearly
		{"0 2 1 */3 *", 2 * 3 * 31 * 24 * time.Hour},           // */3 month -> 2*3*31d
	}
	for _, tc := range cases {
		if got := volsyncRPOThreshold(tc.sched); got != tc.want {
			t.Fatalf("volsyncRPOThreshold(%q) = %s, want %s", tc.sched, got, tc.want)
		}
	}
}

func TestVolSyncDRRPOGuardPresenceGate(t *testing.T) {
	t.Cleanup(func() { volsyncDRIssueGauge.Reset() })

	// Seed a stuck mover Job in CS to prove zero Jobs/Pods list calls run when both CRDs are absent.
	stuckJob := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "apps",
			Name:              "volsync-src-db",
			CreationTimestamp: metav1.NewTime(time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)),
		},
		Status: batchv1.JobStatus{Active: 1},
	}

	for _, tc := range []struct {
		name string
		err  error
	}{
		{"NotFound", apierrors.NewNotFound(schema.GroupResource{Group: "volsync.backube", Resource: "replicationsources"}, "")},
		{"NoResourceMatch", &meta.NoResourceMatchError{PartialResource: volsyncReplicationSourceGVR}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs := k8sfake.NewSimpleClientset(stuckJob)
			dyn := volsyncTestFakeDyn()
			dyn.PrependReactor("list", "*", func(action ktesting.Action) (bool, runtime.Object, error) {
				return true, nil, tc.err
			})
			p := probetest.NewCheckProber(cs, dyn, NewVolSyncDRRPOGuardCheck)
			chk := probetest.MustCheck[*volsyncDRRPOGuardCheck](t, p)

			res := probetest.RunCheck(ctx, p.Deps, chk)
			if !res.Pass || res.Infra != nil {
				t.Fatalf("expected Pass=true when both CRDs absent, got %+v", res)
			}
			if len(cs.Actions()) != 0 {
				t.Fatalf("expected ZERO cs.Actions() (no Jobs/Pods list) when both CRDs absent, got %v", cs.Actions())
			}
		})
	}
}

func TestVolSyncDRRPOGuardDetectionAndRecovery(t *testing.T) {
	base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	t.Cleanup(func() { volsyncDRIssueGauge.Reset() })

	// 1. Breached RPO: schedule */20 (threshold 40m), lastSync 45m ago -> RPO breach.
	lastOld := base.Add(-45 * time.Minute)
	rsBreach := volsyncTestCR(volsyncKindRepSource, "apps", "pg-data", "*/20 * * * *", &lastOld, base.Add(-5*time.Hour), false)
	// Healthy idle Synchronizing=False (Reason=WaitingForSchedule) must NOT trigger sync_failed.
	_ = unstructured.SetNestedSlice(rsBreach.Object, []any{
		map[string]any{
			"type":               "Synchronizing",
			"status":             "False",
			"reason":             "WaitingForSchedule",
			"lastTransitionTime": base.Add(-45 * time.Minute).UTC().Format(time.RFC3339),
		},
	}, "status", "conditions")

	// 2. Healthy within RPO: schedule 0 */4 * * * (threshold 8h), lastSync 2h ago.
	lastOK := base.Add(-2 * time.Hour)
	rdOK := volsyncTestCR(volsyncKindRepDest, "apps", "redis-dr", "0 */4 * * *", &lastOK, base.Add(-24*time.Hour), false)

	// 3. Paused CR with old lastSync -> ignored.
	rsPaused := volsyncTestCR(volsyncKindRepSource, "apps", "paused-src", "*/20 * * * *", &lastOld, base.Add(-5*time.Hour), true)

	// 4. Sync failed sustained >=30m (Synchronizing=False, Reason=SyncFailed, LastTransitionTime 35m ago).
	lastRecent := base.Add(-15 * time.Minute)
	rdFail := volsyncTestCR(volsyncKindRepDest, "dr", "media-dst", "0 * * * *", &lastRecent, base.Add(-10*time.Hour), false)
	_ = unstructured.SetNestedSlice(rdFail.Object, []any{
		map[string]any{
			"type":               "Synchronizing",
			"status":             "False",
			"reason":             "SyncFailed",
			"message":            "restic lock failed",
			"lastTransitionTime": base.Add(-35 * time.Minute).UTC().Format(time.RFC3339),
		},
	}, "status", "conditions")

	// 5. Mover Jobs: 1 stuck >=2h, 1 recent (<2h), 1 completed (>=2h old but finished), 1 unrelated Job.
	jobStuck := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "volsync-src-pg-data", UID: "j-stuck", CreationTimestamp: metav1.NewTime(base.Add(-3 * time.Hour))},
		Status:     batchv1.JobStatus{Active: 1, StartTime: &metav1.Time{Time: base.Add(-2*time.Hour - 10*time.Minute)}},
	}
	jobRecent := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "volsync-dst-redis", UID: "j-rec", CreationTimestamp: metav1.NewTime(base.Add(-30 * time.Minute))},
		Status:     batchv1.JobStatus{Active: 1, StartTime: &metav1.Time{Time: base.Add(-30 * time.Minute)}},
	}
	jobDone := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "volsync-src-old", UID: "j-done", CreationTimestamp: metav1.NewTime(base.Add(-4 * time.Hour))},
		Status: batchv1.JobStatus{
			CompletionTime: &metav1.Time{Time: base.Add(-3 * time.Hour)},
			Conditions:     []batchv1.JobCondition{{Type: batchv1.JobComplete, Status: corev1.ConditionTrue}},
		},
	}
	jobOther := &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "db-backup-1", UID: "j-other", CreationTimestamp: metav1.NewTime(base.Add(-5 * time.Hour))},
		Status:     batchv1.JobStatus{Active: 1},
	}

	cs := k8sfake.NewSimpleClientset(jobStuck, jobRecent, jobDone, jobOther)
	dyn := volsyncTestFakeDyn(rsBreach, rdOK, rsPaused, rdFail)
	p := probetest.NewCheckProber(cs, dyn, NewVolSyncDRRPOGuardCheck)
	probetest.FreezeNow(p.Deps, base)
	chk := probetest.MustCheck[*volsyncDRRPOGuardCheck](t, p)

	res := probetest.RunCheck(ctx, p.Deps, chk)
	if res.Pass {
		t.Fatal("expected Fail when RPO breach, sync_failed, and stuck mover Job exist")
	}

	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_volsync_dr_issue", map[string]string{
		"namespace": "apps", "kind": volsyncKindRepSource, "name": "pg-data", "reason": volsyncReasonRPOBreach,
	}); !ok || v != 1 {
		t.Fatalf("expected pg-data rpo_breach gauge=1, got (%v, %v)", v, ok)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_volsync_dr_issue", map[string]string{
		"namespace": "apps", "kind": volsyncKindRepSource, "name": "pg-data", "reason": volsyncReasonSyncFailed,
	}); ok {
		t.Fatal("WaitingForSchedule idle condition must NOT emit sync_failed")
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_volsync_dr_issue", map[string]string{
		"namespace": "dr", "kind": volsyncKindRepDest, "name": "media-dst", "reason": volsyncReasonSyncFailed,
	}); !ok || v != 1 {
		t.Fatalf("expected media-dst sync_failed gauge=1, got (%v, %v)", v, ok)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_volsync_dr_issue", map[string]string{
		"namespace": "apps", "kind": "Job", "name": "volsync-src-pg-data", "reason": volsyncReasonMoverStuck,
	}); !ok || v != 1 {
		t.Fatalf("expected stuck mover job gauge=1, got (%v, %v)", v, ok)
	}

	evsApps, _ := cs.EventsV1().Events("apps").List(ctx, metav1.ListOptions{})
	if len(evsApps.Items) != 2 {
		t.Fatalf("expected 2 events in apps (RPOBreach + MoverStuck), got %d", len(evsApps.Items))
	}

	// Recover everything -> Pass + pruned gauges.
	fresh := base.Add(-5 * time.Minute)
	rsFixed := volsyncTestCR(volsyncKindRepSource, "apps", "pg-data", "*/20 * * * *", &fresh, base.Add(-5*time.Hour), false)
	rdFixed := volsyncTestCR(volsyncKindRepDest, "dr", "media-dst", "0 * * * *", &fresh, base.Add(-10*time.Hour), false)
	_, _ = dyn.Resource(volsyncReplicationSourceGVR).Namespace("apps").Update(ctx, rsFixed, metav1.UpdateOptions{})
	_, _ = dyn.Resource(volsyncReplicationDestGVR).Namespace("dr").Update(ctx, rdFixed, metav1.UpdateOptions{})
	_ = cs.BatchV1().Jobs("apps").Delete(ctx, "volsync-src-pg-data", metav1.DeleteOptions{})

	probetest.FreezeNow(p.Deps, base.Add(5*time.Minute))
	res = probetest.RunCheck(ctx, p.Deps, chk)
	if !res.Pass {
		t.Fatalf("expected Pass after VolSync recovery, got %+v", res)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_volsync_dr_issue", map[string]string{
		"namespace": "apps", "kind": volsyncKindRepSource, "name": "pg-data", "reason": volsyncReasonRPOBreach,
	}); ok {
		t.Fatal("expected gauge pruned after recovery")
	}
}
