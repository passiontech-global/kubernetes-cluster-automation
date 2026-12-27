package pvc

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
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
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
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

	// Regression: "0-7" must span all 7 days (allDays=true, maxGap=1) and "1/2"
	// must apply step across the week (days 1,3,5 -> maxGap=3).
	if gap, all, ok := volsyncDOWMaxGapDays("0-7"); !ok || !all || gap != 1 {
		t.Fatalf("volsyncDOWMaxGapDays(\"0-7\") = (%d, %v, %v), want (1, true, true)", gap, all, ok)
	}
	if gap, all, ok := volsyncDOWMaxGapDays("1/2"); !ok || all || gap != 3 {
		t.Fatalf("volsyncDOWMaxGapDays(\"1/2\") = (%d, %v, %v), want (3, false, true)", gap, all, ok)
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
			p := probetest.NewDeps(cs, dyn)
			chk := NewVolSyncDRRPOGuardCheck(p)

			res := probetest.Drive(t, t.Context(), p, chk)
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
	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	chk := NewVolSyncDRRPOGuardCheck(p)

	res := probetest.Drive(t, t.Context(), p, chk)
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

	evsApps, _ := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if len(evsApps.Items) != 2 {
		t.Fatalf("expected 2 events in apps (RPOBreach + MoverStuck), got %d", len(evsApps.Items))
	}

	// Recover everything -> Pass + pruned gauges.
	fresh := base.Add(-5 * time.Minute)
	rsFixed := volsyncTestCR(volsyncKindRepSource, "apps", "pg-data", "*/20 * * * *", &fresh, base.Add(-5*time.Hour), false)
	rdFixed := volsyncTestCR(volsyncKindRepDest, "dr", "media-dst", "0 * * * *", &fresh, base.Add(-10*time.Hour), false)
	_, _ = dyn.Resource(volsyncReplicationSourceGVR).Namespace("apps").Update(t.Context(), rsFixed, metav1.UpdateOptions{})
	_, _ = dyn.Resource(volsyncReplicationDestGVR).Namespace("dr").Update(t.Context(), rdFixed, metav1.UpdateOptions{})
	_ = cs.BatchV1().Jobs("apps").Delete(t.Context(), "volsync-src-pg-data", metav1.DeleteOptions{})

	probetest.FreezeNow(p, base.Add(5*time.Minute))
	res = probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass {
		t.Fatalf("expected Pass after VolSync recovery, got %+v", res)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_volsync_dr_issue", map[string]string{
		"namespace": "apps", "kind": volsyncKindRepSource, "name": "pg-data", "reason": volsyncReasonRPOBreach,
	}); ok {
		t.Fatal("expected gauge pruned after recovery")
	}
}

func volsyncLockedSource(ns, name string, transAt time.Time, msg string) *unstructured.Unstructured {
	lastSync := transAt.Add(-5 * time.Minute)
	cr := volsyncTestCR(volsyncKindRepSource, ns, name, "0 * * * *", &lastSync, transAt.Add(-24*time.Hour), false)
	_ = unstructured.SetNestedField(cr.Object, map[string]any{"repository": "restic-secret"}, "spec", "restic")
	_ = unstructured.SetNestedSlice(cr.Object, []any{
		map[string]any{
			"type":               "Synchronizing",
			"status":             "False",
			"reason":             "SyncFailed",
			"message":            msg,
			"lastTransitionTime": transAt.UTC().Format(time.RFC3339),
		},
	}, "status", "conditions")
	return cr
}

func TestVolSyncDRRPOGuardAutoUnlockGuardsCooldownBreaker403AndDryRun(t *testing.T) {
	t.Cleanup(func() { volsyncDRIssueGauge.Reset() })

	base := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

	t.Run("<30m observe-only and active mover pod blocks unlock", func(t *testing.T) {
		volsyncDRIssueGauge.Reset()
		rsYoung := volsyncLockedSource("apps", "db-lock", base.Add(-15*time.Minute), "Fatal: Repo Already Locked by pid 1")
		dyn := volsyncTestFakeDyn(rsYoung)
		cs := k8sfake.NewSimpleClientset()
		var patches atomic.Int32
		dyn.PrependReactor("patch", "replicationsources", func(ktesting.Action) (bool, runtime.Object, error) {
			patches.Add(1)
			return false, nil, nil
		})
		d := probetest.NewDeps(cs, dyn)
		chk := NewVolSyncDRRPOGuardCheck(d)

		// <30m -> observe-only, 0 patches.
		probetest.FreezeNow(d, base)
		_ = probetest.Drive(t, t.Context(), d, chk)
		if patches.Load() != 0 {
			t.Fatalf("<30m lock must not patch, got %d patches", patches.Load())
		}

		// >=30m (at base+20m -> 35m total) WITH active Running mover pod -> blocked!
		activePod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps",
				Name:      "volsync-src-db-lock-abc",
				Labels:    map[string]string{"job-name": "volsync-src-db-lock"},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		_, _ = cs.CoreV1().Pods("apps").Create(t.Context(), activePod, metav1.CreateOptions{})
		probetest.FreezeNow(d, base.Add(20*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		if patches.Load() != 0 {
			t.Fatalf("active mover pod must block auto-unlock, got %d patches", patches.Load())
		}

		// Pending, Unknown, or empty-Phase mover pod must also block unlock!
		for _, ph := range []corev1.PodPhase{corev1.PodPending, corev1.PodUnknown, ""} {
			activePod.Status.Phase = ph
			_, _ = cs.CoreV1().Pods("apps").UpdateStatus(t.Context(), activePod, metav1.UpdateOptions{})
			probetest.FreezeNow(d, base.Add(25*time.Minute))
			_ = probetest.Drive(t, t.Context(), d, chk)
			if patches.Load() != 0 {
				t.Fatalf("%q phase mover pod must block auto-unlock, got %d patches", ph, patches.Load())
			}
		}
	})

	t.Run("non-restic source untouched and Synchronizing=True never resets TargetBreaker until completed success", func(t *testing.T) {
		volsyncDRIssueGauge.Reset()
		// 1. Non-restic ReplicationSource (rsync only, no spec.restic) -> 0 patches.
		rsRsync := volsyncLockedSource("apps", "rsync-src", base.Add(-45*time.Minute), "repo already locked")
		unstructured.RemoveNestedField(rsRsync.Object, "spec", "restic")
		_ = unstructured.SetNestedField(rsRsync.Object, map[string]any{"address": "rsync://dest"}, "spec", "rsync")
		dynRsync := volsyncTestFakeDyn(rsRsync)
		var rsyncPatches atomic.Int32
		dynRsync.PrependReactor("patch", "replicationsources", func(ktesting.Action) (bool, runtime.Object, error) {
			rsyncPatches.Add(1)
			return false, nil, nil
		})
		dRsync := probetest.NewDeps(k8sfake.NewSimpleClientset(), dynRsync)
		probetest.FreezeNow(dRsync, base)
		_ = probetest.Drive(t, t.Context(), dRsync, NewVolSyncDRRPOGuardCheck(dRsync))
		if rsyncPatches.Load() != 0 {
			t.Fatalf("non-restic source must not be patched, got %d patches", rsyncPatches.Load())
		}

		// 2. Trip unlockBreaker (2/24h), verify Synchronizing=True does NOT reset it,
		// then verify Synchronizing=False + SyncSuccessful + non-failed mover resets it!
		rs := volsyncLockedSource("apps", "db-reset", base.Add(-45*time.Minute), "repo already locked")
		dyn := volsyncTestFakeDyn(rs)
		var patchCount atomic.Int32
		dyn.PrependReactor("patch", "replicationsources", func(ktesting.Action) (bool, runtime.Object, error) {
			patchCount.Add(1)
			return false, nil, nil
		})
		d := probetest.NewDeps(k8sfake.NewSimpleClientset(), dyn)
		chk := NewVolSyncDRRPOGuardCheck(d)

		// Burn both 24h unlock tokens at T0 and T+6h05m.
		probetest.FreezeNow(d, base)
		_ = probetest.Drive(t, t.Context(), d, chk)
		probetest.FreezeNow(d, base.Add(6*time.Hour+5*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		if patchCount.Load() != 2 {
			t.Fatalf("expected 2 unlock patches before breaker trips, got %d", patchCount.Load())
		}

		// Mid-sync Synchronizing=True must NOT reset TargetBreaker!
		inProg, _ := dyn.Resource(volsyncReplicationSourceGVR).Namespace("apps").Get(t.Context(), "db-reset", metav1.GetOptions{})
		_ = unstructured.SetNestedSlice(inProg.Object, []any{
			map[string]any{
				"type": "Synchronizing", "status": "True",
				"reason": "SyncInProgress", "lastTransitionTime": base.Add(7 * time.Hour).UTC().Format(time.RFC3339),
			},
		}, "status", "conditions")
		_, _ = dyn.Resource(volsyncReplicationSourceGVR).Namespace("apps").UpdateStatus(t.Context(), inProg, metav1.UpdateOptions{})
		probetest.FreezeNow(d, base.Add(7*time.Hour))
		_ = probetest.Drive(t, t.Context(), d, chk)

		// Lock again at +12h15m -> still broken!
		relock, _ := dyn.Resource(volsyncReplicationSourceGVR).Namespace("apps").Get(t.Context(), "db-reset", metav1.GetOptions{})
		_ = unstructured.SetNestedSlice(relock.Object, []any{
			map[string]any{
				"type": "Synchronizing", "status": "False", "reason": "SyncFailed",
				"message": "repo already locked", "lastTransitionTime": base.Add(11 * time.Hour).UTC().Format(time.RFC3339),
			},
		}, "status", "conditions")
		_, _ = dyn.Resource(volsyncReplicationSourceGVR).Namespace("apps").UpdateStatus(t.Context(), relock, metav1.UpdateOptions{})
		probetest.FreezeNow(d, base.Add(12*time.Hour+15*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		if patchCount.Load() != 2 {
			t.Fatalf("Synchronizing=True must NOT reset TargetBreaker, got %d patches", patchCount.Load())
		}

		// Actual completed success resets TargetBreaker!
		doneCR, _ := dyn.Resource(volsyncReplicationSourceGVR).Namespace("apps").Get(t.Context(), "db-reset", metav1.GetOptions{})
		_ = unstructured.SetNestedField(doneCR.Object, base.Add(13*time.Hour).UTC().Format(time.RFC3339), "status", "lastSyncTime")
		_ = unstructured.SetNestedField(doneCR.Object, "Successful", "status", "latestMoverStatus", "result")
		_ = unstructured.SetNestedSlice(doneCR.Object, []any{
			map[string]any{
				"type": "Synchronizing", "status": "False", "reason": "SyncSuccessful",
				"lastTransitionTime": base.Add(13 * time.Hour).UTC().Format(time.RFC3339),
			},
		}, "status", "conditions")
		_, _ = dyn.Resource(volsyncReplicationSourceGVR).Namespace("apps").UpdateStatus(t.Context(), doneCR, metav1.UpdateOptions{})
		probetest.FreezeNow(d, base.Add(13*time.Hour+5*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)

		// New lock >30m after completion can unlock again!
		relock2, _ := dyn.Resource(volsyncReplicationSourceGVR).Namespace("apps").Get(t.Context(), "db-reset", metav1.GetOptions{})
		_ = unstructured.SetNestedSlice(relock2.Object, []any{
			map[string]any{
				"type": "Synchronizing", "status": "False", "reason": "SyncFailed",
				"message": "repo already locked", "lastTransitionTime": base.Add(14 * time.Hour).UTC().Format(time.RFC3339),
			},
		}, "status", "conditions")
		_, _ = dyn.Resource(volsyncReplicationSourceGVR).Namespace("apps").UpdateStatus(t.Context(), relock2, metav1.UpdateOptions{})
		probetest.FreezeNow(d, base.Add(19*time.Hour))
		_ = probetest.Drive(t, t.Context(), d, chk)
		if patchCount.Load() != 3 {
			t.Fatalf("completed SyncSuccessful must reset TargetBreaker allowing post-recovery unlock, got %d patches", patchCount.Load())
		}
	})

	t.Run(">=30m 0 active mover pods patches unlock, honors 6h cooldown and TargetBreaker 2/24h -> escalate", func(t *testing.T) {
		volsyncDRIssueGauge.Reset()
		var nowMu sync.Mutex
		curNow := base
		clock := func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return curNow
		}

		var escMu sync.Mutex
		var escEvts []heal.EscalationEvent
		escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var ev heal.EscalationEvent
			if json.UnmarshalRead(r.Body, &ev) == nil {
				escMu.Lock()
				escEvts = append(escEvts, ev)
				escMu.Unlock()
			}
			w.WriteHeader(http.StatusAccepted)
		}))
		defer escSrv.Close()

		pol := heal.NewPolicy()
		pol.ConfigureBudget(10, 48*time.Hour)
		if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL, Now: clock}); err != nil {
			t.Fatalf("configure escalation: %v", err)
		}

		rs := volsyncLockedSource("apps", "db-unlock", base.Add(-40*time.Minute), "Fatal: unable to create lock in backend: Repo Already Locked")
		// Completed pod must NOT block unlock (0 Running/Pending pods).
		oldPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "volsync-src-db-unlock-old"},
			Status:     corev1.PodStatus{Phase: corev1.PodSucceeded},
		}
		dyn := volsyncTestFakeDyn(rs)
		var patchCount atomic.Int32
		dyn.PrependReactor("patch", "replicationsources", func(ktesting.Action) (bool, runtime.Object, error) {
			patchCount.Add(1)
			return false, nil, nil
		})
		cs := k8sfake.NewSimpleClientset(oldPod)
		d := probetest.NewDeps(cs, dyn)
		d.Policy = pol
		chk := NewVolSyncDRRPOGuardCheck(d)

		// Attempt 1 at T0 -> patches spec.restic.unlock!
		nowMu.Lock()
		curNow = base
		nowMu.Unlock()
		probetest.FreezeNow(d, curNow)
		_ = probetest.Drive(t, t.Context(), d, chk)
		if patchCount.Load() != 1 {
			t.Fatalf("expected 1st unlock patch at T0, got %d", patchCount.Load())
		}
		gotRS, err := dyn.Resource(volsyncReplicationSourceGVR).Namespace("apps").Get(t.Context(), "db-unlock", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get unlocked RS: %v", err)
		}
		nonce1, ok, _ := unstructured.NestedString(gotRS.Object, "spec", "restic", "unlock")
		if !ok || nonce1 == "" {
			t.Fatalf("expected non-empty spec.restic.unlock, got %v", gotRS.Object)
		}

		// Within 6h cooldown (T+2h) -> must NOT patch!
		nowMu.Lock()
		curNow = base.Add(2 * time.Hour)
		nowMu.Unlock()
		probetest.FreezeNow(d, curNow)
		_ = probetest.Drive(t, t.Context(), d, chk)
		if patchCount.Load() != 1 {
			t.Fatalf("6h cooldown must block patch at T+2h, got %d", patchCount.Load())
		}

		// After 6h cooldown (T+6h05m) -> 2nd unlock succeeds!
		nowMu.Lock()
		curNow = base.Add(6*time.Hour + 5*time.Minute)
		nowMu.Unlock()
		probetest.FreezeNow(d, curNow)
		_ = probetest.Drive(t, t.Context(), d, chk)
		if patchCount.Load() != 2 {
			t.Fatalf("expected 2nd unlock patch at T+6h05m, got %d", patchCount.Load())
		}

		// After another 6h (T+12h10m) -> TargetBreaker (2/24h) trips & escalates, 0 more patches!
		nowMu.Lock()
		curNow = base.Add(12*time.Hour + 10*time.Minute)
		nowMu.Unlock()
		probetest.FreezeNow(d, curNow)
		_ = probetest.Drive(t, t.Context(), d, chk)
		if patchCount.Load() != 2 {
			t.Fatalf("TargetBreaker 2/24h must block 3rd unlock patch, got %d", patchCount.Load())
		}

		pol.ShutdownEscalation(context.Background())
		escMu.Lock()
		defer escMu.Unlock()
		if len(escEvts) != 1 || escEvts[0].TargetName != "db-unlock" {
			t.Fatalf("expected 1 TargetBreaker escalation for db-unlock, got %+v", escEvts)
		}
	})

	t.Run("403 RBAC fail-graceful and dry-run respected", func(t *testing.T) {
		volsyncDRIssueGauge.Reset()
		rs := volsyncLockedSource("apps", "db-rbac", base.Add(-45*time.Minute), "repo already locked")

		// 403 RBAC on patch -> fail-graceful (Infra == nil).
		dyn403 := volsyncTestFakeDyn(rs.DeepCopy())
		dyn403.PrependReactor("patch", "replicationsources", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(
				schema.GroupResource{Group: "volsync.backube", Resource: "replicationsources"},
				"db-rbac", apierrors.NewBadRequest("rbac denied"))
		})
		d403 := probetest.NewDeps(k8sfake.NewSimpleClientset(), dyn403)
		probetest.FreezeNow(d403, base)
		res403 := probetest.Drive(t, t.Context(), d403, NewVolSyncDRRPOGuardCheck(d403))
		if res403.Infra != nil {
			t.Fatalf("403 RBAC patch must fail gracefully without Infra error, got %+v", res403)
		}

		// Dry-run enabled -> 0 patches.
		dynDry := volsyncTestFakeDyn(rs.DeepCopy())
		var dryPatches atomic.Int32
		dynDry.PrependReactor("patch", "replicationsources", func(ktesting.Action) (bool, runtime.Object, error) {
			dryPatches.Add(1)
			return false, nil, nil
		})
		polDry := heal.NewPolicy()
		polDry.ConfigureDryRun(true, nil)
		dDry := probetest.NewDeps(k8sfake.NewSimpleClientset(), dynDry)
		dDry.Policy = polDry
		probetest.FreezeNow(dDry, base)
		_ = probetest.Drive(t, t.Context(), dDry, NewVolSyncDRRPOGuardCheck(dDry))
		if dryPatches.Load() != 0 {
			t.Fatalf("dry-run must execute 0 patches, got %d", dryPatches.Load())
		}

		// Unverifiable maintenance gate (list nodes error) -> IncError incremented.
		csUnv := k8sfake.NewSimpleClientset()
		csUnv.PrependReactor("list", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("nodes apiserver unavailable")
		})
		dUnv := probetest.NewDeps(csUnv, volsyncTestFakeDyn(rs.DeepCopy()))
		dUnv.Name = "volsync-unv-err-q"
		probetest.FreezeNow(dUnv, base)
		beforeUnv := testutil.QueueErrorCount(t, dUnv.Name)
		_ = probetest.Drive(t, t.Context(), dUnv, NewVolSyncDRRPOGuardCheck(dUnv))
		if got := testutil.QueueErrorCount(t, dUnv.Name) - beforeUnv; got != 1 {
			t.Fatalf("expected IncError delta=1 on unverifiable maintenance gate, got %v", got)
		}

		// Non-403/404/409 patch error (500 InternalError) -> IncError incremented.
		dyn500 := volsyncTestFakeDyn(rs.DeepCopy())
		dyn500.PrependReactor("patch", "replicationsources", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewInternalError(errors.New("etcd write timeout"))
		})
		d500 := probetest.NewDeps(k8sfake.NewSimpleClientset(), dyn500)
		d500.Name = "volsync-500-err-q"
		probetest.FreezeNow(d500, base)
		before500 := testutil.QueueErrorCount(t, d500.Name)
		_ = probetest.Drive(t, t.Context(), d500, NewVolSyncDRRPOGuardCheck(d500))
		if got := testutil.QueueErrorCount(t, d500.Name) - before500; got != 1 {
			t.Fatalf("expected IncError delta=1 on 500 patch error, got %v", got)
		}
	})

	t.Run("sibling prefix mover pod db-analytics does not block unlock for db (M7)", func(t *testing.T) {
		volsyncDRIssueGauge.Reset()
		rsDB := volsyncLockedSource("apps", "db", base.Add(-45*time.Minute), "repo already locked")
		dyn := volsyncTestFakeDyn(rsDB)
		var patched atomic.Int32
		dyn.PrependReactor("patch", "replicationsources", func(ktesting.Action) (bool, runtime.Object, error) {
			patched.Add(1)
			return false, nil, nil
		})
		siblingPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps",
				Name:      "volsync-src-db-analytics-xyz",
				Labels: map[string]string{
					"job-name":                   "volsync-src-db-analytics",
					"app.kubernetes.io/instance": "volsync-src-db-analytics",
					"volsync.backube/source":     "db-analytics",
				},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		cs := k8sfake.NewSimpleClientset(siblingPod)
		d := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(d, base)
		_ = probetest.Drive(t, t.Context(), d, NewVolSyncDRRPOGuardCheck(d))
		if patched.Load() != 1 {
			t.Fatalf("sibling db-analytics mover pod must not block db unlock, got %d patches", patched.Load())
		}
	})
}

func TestVolSyncDRRPOGuardSyncFailureMultiSweepPersistence(t *testing.T) {
	t.Cleanup(func() { volsyncDRIssueGauge.Reset() })

	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	lastOK := base.Add(-5 * time.Minute)
	rsFail := volsyncTestCR(volsyncKindRepSource, "apps", "db-src", "0 * * * *", &lastOK, base.Add(-10*time.Hour), false)
	// Synchronizing=False WITHOUT lastTransitionTime -> relies on FirstSeenLedger across sweeps.
	_ = unstructured.SetNestedSlice(rsFail.Object, []any{
		map[string]any{
			"type":    "Synchronizing",
			"status":  "False",
			"reason":  "SyncFailed",
			"message": "transient network error",
		},
	}, "status", "conditions")

	rdFail := volsyncTestCR(volsyncKindRepDest, "dr", "db-dst", "0 * * * *", &lastOK, base.Add(-10*time.Hour), false)
	_ = unstructured.SetNestedField(rdFail.Object, "Failed", "status", "latestMoverStatus", "result")

	cs := k8sfake.NewSimpleClientset()
	dyn := volsyncTestFakeDyn(rsFail, rdFail)
	var failSrcList atomic.Bool
	dyn.PrependReactor("list", "replicationsources", func(ktesting.Action) (bool, runtime.Object, error) {
		if failSrcList.Load() {
			return true, nil, apierrors.NewInternalError(errors.New("apiserver timeout"))
		}
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, dyn)
	chk := NewVolSyncDRRPOGuardCheck(p)

	// Sweep 1 (t=0): arms FirstSeenLedger, must not fire (<30m).
	probetest.FreezeNow(p, base)
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("t=0 must not fire sync_failed yet, got %+v", res)
	}

	// Sweep 2 (t=15m): FirstSeenLedger key must survive sc.Finish(), still <30m -> Pass.
	probetest.FreezeNow(p, base.Add(15*time.Minute))
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("t=15m must not fire sync_failed yet, got %+v", res)
	}

	// Sweep 3 (t=20m): ReplicationSource list errors -> must preserve ReplicationSource/* FirstSeen key!
	failSrcList.Store(true)
	probetest.FreezeNow(p, base.Add(20*time.Minute))
	res3 := probetest.Drive(t, t.Context(), p, chk)
	if res3.Infra == nil {
		t.Fatalf("expected Infra error on ReplicationSource list failure, got %+v", res3)
	}

	// Sweep 4 (t=31m): ReplicationSource recovers -> >=30m elapsed, both sync_failed findings must fire!
	failSrcList.Store(false)
	probetest.FreezeNow(p, base.Add(31*time.Minute))
	res4 := probetest.Drive(t, t.Context(), p, chk)
	if res4.Pass || res4.Infra != nil {
		t.Fatalf("expected clean FAIL at t=31m (>=30m), got %+v", res4)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_volsync_dr_issue", map[string]string{
		"namespace": "apps", "kind": volsyncKindRepSource, "name": "db-src", "reason": volsyncReasonSyncFailed,
	}); !ok || v != 1 {
		t.Fatalf("expected db-src sync_failed=1 after 31m persistence, got (%v, %v)", v, ok)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_volsync_dr_issue", map[string]string{
		"namespace": "dr", "kind": volsyncKindRepDest, "name": "db-dst", "reason": volsyncReasonSyncFailed,
	}); !ok || v != 1 {
		t.Fatalf("expected db-dst sync_failed=1 after 31m persistence, got (%v, %v)", v, ok)
	}
}

func TestVolSyncAutoUnlockInvalidatesReplicationSourceGVR(t *testing.T) {
	t.Setenv(EnvVolSyncUnlockEnabled, "true")
	t.Cleanup(func() { volsyncDRIssueGauge.Reset() })

	base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	rs := volsyncLockedSource("apps", "db-src", base.Add(-40*time.Minute), "unable to create lock in backend: repository is already locked")

	cs := k8sfake.NewSimpleClientset()
	dyn := volsyncTestFakeDyn(rs)
	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	chk := NewVolSyncDRRPOGuardCheck(p)
	sctx := probetest.SweepCtx(t.Context(), p)

	_ = chk.Run(sctx)
	postRS, err := p.AllUnstructured(sctx, volsyncReplicationSourceGVR)
	if err != nil || len(postRS) != 1 {
		t.Fatalf("post-unlock ReplicationSource list failed: len=%d err=%v", len(postRS), err)
	}
	unlockVal, _, _ := unstructured.NestedString(postRS[0].Object, "spec", "restic", "unlock")
	if unlockVal == "" {
		t.Fatal("M19 expected InvalidateUnstructuredGVR after ReplicationSource spec.restic.unlock patch")
	}
}

func TestVolSyncHasActiveMoverPodPaginates(t *testing.T) {
	cs := k8sfake.NewSimpleClientset()
	page := 0
	cs.PrependReactor("list", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		la := a.(ktesting.ListAction)
		if la.GetListRestrictions().Fields != nil {
			_ = la
		}
		page++
		if page == 1 {
			return true, &corev1.PodList{
				ListMeta: metav1.ListMeta{Continue: "tok-2"},
				Items: []corev1.Pod{{
					ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "other-pod"},
					Status:     corev1.PodStatus{Phase: corev1.PodRunning},
				}},
			}, nil
		}
		return true, &corev1.PodList{
			ListMeta: metav1.ListMeta{Continue: "tok-3"},
			Items: []corev1.Pod{{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: "apps",
					Name:      "volsync-src-db-src-abc",
					Labels:    map[string]string{"job-name": "volsync-src-db-src"},
				},
				Status: corev1.PodStatus{Phase: corev1.PodRunning},
			}},
		}, nil
	})
	active, err := volsyncHasActiveMoverPod(t.Context(), cs, "apps", "db-src")
	if err != nil || !active {
		t.Fatalf("volsyncHasActiveMoverPod = (%v, %v), want (true, nil)", active, err)
	}
	if page != 2 {
		t.Fatalf("paginated pages fetched = %d, want 2 (stopped early before tok-3)", page)
	}
}
