package velerobackupauditor

import (
	"errors"
	"testing"
	"time"

	"github.com/go-logr/logr"
	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	kfake "k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestH17CNPGUpstreamSpecClusterName(t *testing.T) {
	testutil.CleanupMetric(t, metrics.DBBackupUnhealthy, "data", "pg-main", "failed")
	now := time.Now()
	sb := testutil.Unstructured(
		cnpgScheduledBackupGVR.GroupVersion().WithKind("ScheduledBackup"),
		"data", "pg-daily",
		map[string]any{
			"spec": map[string]any{
				"cluster": map[string]any{"name": "pg-main"},
				"suspend": false,
			},
		})
	sb.SetCreationTimestamp(metav1.NewTime(now.Add(-48 * time.Hour)))

	b := testutil.Unstructured(
		cnpgBackupGVR.GroupVersion().WithKind("Backup"),
		"data", "pg-daily-b1",
		map[string]any{
			"spec": map[string]any{
				"cluster": map[string]any{"name": "pg-main"},
			},
			"status": map[string]any{
				"phase":     "failed",
				"startedAt": now.Add(-2 * time.Hour).UTC().Format(time.RFC3339),
				"stoppedAt": now.Add(-1 * time.Hour).UTC().Format(time.RFC3339),
			},
		})
	b.SetCreationTimestamp(metav1.NewTime(now.Add(-2 * time.Hour)))

	a := newVeleroAuditor(newDynFake(sb, b), now)
	if err := a.auditCNPGBackups(ctx); err != nil {
		t.Fatalf("auditCNPGBackups: %v", err)
	}
	if v, ok := cnpgSeries(t, "data", "pg-main", "failed"); !ok || v != 1 {
		t.Fatalf("DBBackupUnhealthy{data,pg-main,failed} = (%v,%v), want (1,true)", v, ok)
	}
}

func TestM21VeleroRestoreHealthyReplacementNotEvictedPast6h(t *testing.T) {
	base := time.Date(2026, 11, 22, 18, 0, 0, 0, time.UTC)
	testutil.CleanupMetric(t, metrics.VeleroRestoreStuck, "velero", "r-stuck")
	r := veleroRestore("velero", "r-stuck", "InProgress", base.Add(-15*time.Hour), base.Add(-15*time.Hour))
	// Replacement pod restarted 7h ago (AFTER r-stuck started 15h ago) and is Ready:
	// must NOT be evicted even though its age > 6h.
	srv := veleroServerPod("velero", "velero-replacement", base.Add(-7*time.Hour), true, true)
	cs := kfake.NewSimpleClientset(srv)
	testutil.EmulateEviction(cs)
	a := newVeleroAuditor(newDynFake(r), base)
	a.cs = cs
	a.queue = "velero-backup-auditor"

	if err := a.run(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	if !testutil.PodExists(t, cs, "velero", "velero-replacement") {
		t.Fatal("healthy replacement velero pod started after stuck restore was wrongly evicted")
	}
}

func TestM21CleanWedgedTransfer404DoesNotBounceNodeAgentOrLeakBudget(t *testing.T) {
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })
	heal.ConfigureBudget(1, time.Hour)

	now := time.Date(2026, 11, 22, 18, 0, 0, 0, time.UTC)
	pvb := testutil.Unstructured(
		veleroPVBGVR.GroupVersion().WithKind("PodVolumeBackup"),
		"apps", "pvb-gone",
		map[string]any{
			"spec": map[string]any{"node": "node-1"},
			"status": map[string]any{
				"phase":          "InProgress",
				"startTimestamp": now.Add(-8 * time.Hour).UTC().Format(time.RFC3339),
			},
		})
	pvb.SetUID(types.UID("uid-pvb-gone"))
	// node-agent pod is unready and predates PVB, so if cleanWedgedTransfer did
	// not stop on 404 it would bounce it unbudgeted.
	agent := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "velero",
			Name:              "node-agent-xyz",
			UID:               types.UID("uid-agent"),
			CreationTimestamp: metav1.NewTime(now.Add(-10 * time.Hour)),
			Labels:            map[string]string{"name": "node-agent"},
		},
		Spec: corev1.PodSpec{NodeName: "node-1"},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}},
		},
	}

	cs := kfake.NewSimpleClientset(agent)
	dyn := newDynFake() // PVB intentionally absent so Delete returns 404 NotFound
	dyn.PrependReactor("delete", "podvolumebackups", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(veleroPVBGVR.GroupResource(), "pvb-gone")
	})
	a := newVeleroAuditor(dyn, now)
	a.cs = cs
	a.queue = "velero-backup-auditor"

	acted, bounced := a.cleanWedgedTransfer(ctx, veleroPVBGVR, pvb, now.Add(-8*time.Hour), now, "pvb")
	if acted || bounced {
		t.Fatalf("cleanWedgedTransfer on 404 = (%v,%v), want (false,false)", acted, bounced)
	}
	if !testutil.PodExists(t, cs, "velero", "node-agent-xyz") {
		t.Fatal("node-agent pod must not be bounced after PVB Delete returned 404")
	}
	if proceed, unverifiable := heal.Gate(ctx, logr.Discard(), nil, cs, dyn, "next-heal", now.Add(time.Second)); !proceed || unverifiable {
		t.Fatalf("Gate after PVB 404 = (%v,%v), want (true,false) — grant leaked", proceed, unverifiable)
	}
}

func TestM21EverestSchedulesEnabledField(t *testing.T) {
	testutil.CleanupMetric(t, metrics.DBBackupUnhealthy, "data", "db-sched", "failed")
	now := time.Now()
	dc := testutil.Unstructured(
		everestDBClusterGVR.GroupVersion().WithKind("DatabaseCluster"),
		"data", "db-sched",
		map[string]any{
			"spec": map[string]any{
				"backup": map[string]any{
					"schedules": []any{
						map[string]any{"name": "daily", "enabled": true},
					},
				},
				"paused": false,
			},
		})
	b := everestBackup("data", "b-sched-fail", "db-sched", "Failed", time.Hour, "")
	a := newVeleroAuditor(newDynFake(dc, b), now)
	if err := a.auditEverestBackups(ctx); err != nil {
		t.Fatalf("auditEverestBackups: %v", err)
	}
	if v, ok := everestSeries(t, "data", "db-sched", "failed"); !ok || v != 1 {
		t.Fatalf("DBBackupUnhealthy{data,db-sched,failed} = (%v,%v), want (1,true)", v, ok)
	}
}

func TestBug14VeleroLiveReverifyPhaseUIDAndRVPreconditions(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	t.Run("cleanWedgedTransfer aborts and refunds grant when live PVB transitioned out of InProgress", func(t *testing.T) {
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		stalePVB := testutil.Unstructured(
			veleroPVBGVR.GroupVersion().WithKind("PodVolumeBackup"),
			"apps", "pvb-completed",
			map[string]any{
				"spec":   map[string]any{"node": "node-1"},
				"status": map[string]any{"phase": "InProgress"},
			})
		stalePVB.SetUID(types.UID("uid-pvb-1"))
		stalePVB.SetResourceVersion("10")

		livePVB := stalePVB.DeepCopy()
		livePVB.Object["status"] = map[string]any{"phase": "Completed"}
		livePVB.SetResourceVersion("11")

		cs := kfake.NewSimpleClientset()
		dyn := newDynFake(livePVB)
		var deletes int
		dyn.PrependReactor("delete", "podvolumebackups", func(ktesting.Action) (bool, runtime.Object, error) {
			deletes++
			return false, nil, nil
		})
		a := newVeleroAuditor(dyn, now)
		a.cs = cs

		acted, bounced := a.cleanWedgedTransfer(ctx, veleroPVBGVR, stalePVB, now.Add(-8*time.Hour), now, "pvb")
		if acted || bounced {
			t.Fatalf("cleanWedgedTransfer = (%v,%v), want (false,false)", acted, bounced)
		}
		if deletes != 0 {
			t.Fatalf("deletes = %d, want 0 when live phase transitioned to Completed", deletes)
		}
		if proceed, unver := heal.Gate(ctx, logr.Discard(), nil, cs, dyn, "after-pvb-abort", now.Add(time.Second)); !proceed || unver {
			t.Fatalf("budget grant leaked on live PVB abort: (%v,%v)", proceed, unver)
		}
	})

	t.Run("reinitStaleRepo aborts when live repo became Ready or UID changed and passes RV+UID on NotReady match", func(t *testing.T) {
		heal.ConfigureBudget(2, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		staleRepo := testutil.Unstructured(
			veleroRepoGVR.GroupVersion().WithKind("BackupRepository"),
			"velero", "repo-1",
			map[string]any{"status": map[string]any{"phase": "NotReady"}})
		staleRepo.SetUID(types.UID("uid-repo-1"))
		staleRepo.SetResourceVersion("42")

		liveReady := staleRepo.DeepCopy()
		liveReady.Object["status"] = map[string]any{"phase": "Ready"}
		liveReady.SetResourceVersion("43")

		cs := kfake.NewSimpleClientset()
		dyn := newDynFake(liveReady)
		var deletes int
		dyn.PrependReactor("delete", "backuprepositories", func(ktesting.Action) (bool, runtime.Object, error) {
			deletes++
			return false, nil, nil
		})
		a := newVeleroAuditor(dyn, now)
		a.cs = cs
		a.reinitStaleRepo(ctx, staleRepo, "velero", "repo-1")
		if deletes != 0 {
			t.Fatalf("deletes = %d, want 0 when live repo became Ready", deletes)
		}

		// Update live object to NotReady + UID match -> DeleteOptions must carry both UID & RV.
		if err := dyn.Tracker().Update(veleroRepoGVR, staleRepo, "velero"); err != nil {
			t.Fatal(err)
		}
		var gotUID types.UID
		var gotRV string
		dyn.PrependReactor("delete", "backuprepositories", func(act ktesting.Action) (bool, runtime.Object, error) {
			da := act.(ktesting.DeleteAction)
			if pre := da.GetDeleteOptions().Preconditions; pre != nil {
				if pre.UID != nil {
					gotUID = *pre.UID
				}
				if pre.ResourceVersion != nil {
					gotRV = *pre.ResourceVersion
				}
			}
			return false, nil, nil
		})
		a.reinitStaleRepo(ctx, staleRepo, "velero", "repo-1")
		if gotUID != "uid-repo-1" || gotRV != "42" {
			t.Fatalf("DeleteOptions Preconditions = (UID=%q, RV=%q), want (uid-repo-1, 42)", gotUID, gotRV)
		}
	})
}

func TestVeleroConflictDoesNotIncrementErrorMetric(t *testing.T) {
	now := time.Date(2026, 12, 6, 5, 0, 0, 0, time.UTC)

	t.Run("cleanWedgedTransfer treats 409 Conflict as benign deferral", func(t *testing.T) {
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		pvb := testutil.Unstructured(
			veleroPVBGVR.GroupVersion().WithKind("PodVolumeBackup"),
			"apps", "pvb-conflict",
			map[string]any{
				"spec": map[string]any{"node": "node-1"},
				"status": map[string]any{
					"phase":          "InProgress",
					"startTimestamp": now.Add(-8 * time.Hour).UTC().Format(time.RFC3339),
				},
			})
		pvb.SetUID(types.UID("uid-pvb-conflict"))
		pvb.SetResourceVersion("10")

		agent := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "velero",
				Name:              "node-agent-xyz",
				UID:               types.UID("uid-agent-conflict"),
				CreationTimestamp: metav1.NewTime(now.Add(-10 * time.Hour)),
				Labels:            map[string]string{"name": "node-agent"},
			},
			Spec: corev1.PodSpec{NodeName: "node-1"},
			Status: corev1.PodStatus{
				Phase:      corev1.PodRunning,
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}},
			},
		}

		cs := kfake.NewSimpleClientset(agent)
		dyn := newDynFake(pvb)
		dyn.PrependReactor("delete", "podvolumebackups", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewConflict(veleroPVBGVR.GroupResource(), "pvb-conflict", errConflictTest)
		})
		a := newVeleroAuditor(dyn, now)
		a.cs = cs
		a.queue = "velero-backup-auditor"

		before := testutil.QueueErrorCount(t, "velero-backup-auditor")
		acted, bounced := a.cleanWedgedTransfer(ctx, veleroPVBGVR, pvb, now.Add(-8*time.Hour), now, "pvb")
		if acted || bounced {
			t.Fatalf("cleanWedgedTransfer on 409 = (%v,%v), want (false,false)", acted, bounced)
		}
		if got := testutil.QueueErrorCount(t, "velero-backup-auditor") - before; got != 0 {
			t.Fatalf("409 Conflict incremented error metric by %v, want 0", got)
		}
		if !testutil.PodExists(t, cs, "velero", "node-agent-xyz") {
			t.Fatal("node-agent pod must not be bounced after PVB Delete returned 409")
		}
		if proceed, unver := heal.Gate(ctx, logr.Discard(), nil, cs, dyn, "after-pvb-409", now.Add(time.Second)); !proceed || unver {
			t.Fatalf("Gate after PVB 409 = (%v,%v), want (true,false) — grant leaked", proceed, unver)
		}
	})

	t.Run("reinitStaleRepo treats 409 Conflict as benign deferral", func(t *testing.T) {
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		repo := testutil.Unstructured(
			veleroRepoGVR.GroupVersion().WithKind("BackupRepository"),
			"velero", "repo-conflict",
			map[string]any{"status": map[string]any{"phase": "NotReady"}})
		repo.SetUID(types.UID("uid-repo-conflict"))
		repo.SetResourceVersion("42")

		cs := kfake.NewSimpleClientset()
		dyn := newDynFake(repo)
		dyn.PrependReactor("delete", "backuprepositories", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewConflict(veleroRepoGVR.GroupResource(), "repo-conflict", errConflictTest)
		})
		a := newVeleroAuditor(dyn, now)
		a.cs = cs
		a.queue = "velero-backup-auditor"

		before := testutil.QueueErrorCount(t, "velero-backup-auditor")
		a.reinitStaleRepo(ctx, repo, "velero", "repo-conflict")
		if got := testutil.QueueErrorCount(t, "velero-backup-auditor") - before; got != 0 {
			t.Fatalf("409 Conflict incremented error metric by %v, want 0", got)
		}
		if a.repoHealed.CooledDown("backuprepository/velero/repo-conflict", veleroRepoHealedCooldown, now.Add(time.Minute)) {
			t.Fatal("409 Conflict stamped repo cooldown — delete did not execute")
		}
		if proceed, unver := heal.Gate(ctx, logr.Discard(), nil, cs, dyn, "after-repo-409", now.Add(time.Second)); !proceed || unver {
			t.Fatalf("Gate after BackupRepository 409 = (%v,%v), want (true,false) — grant leaked", proceed, unver)
		}
	})
}

var errConflictTest = errors.New("resourceVersion mismatch")

func TestH6H14M27M28M29VeleroAuditFixes(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	t.Run("H6_pvbAgentPod_skips_failed_and_terminating_pods", func(t *testing.T) {
		term := metav1.NewTime(now.Add(-time.Minute))
		pods := []corev1.Pod{
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "velero", Name: "node-agent-failed", Labels: map[string]string{"name": "node-agent"}},
				Spec:       corev1.PodSpec{NodeName: "w1"},
				Status:     corev1.PodStatus{Phase: corev1.PodFailed},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "velero", Name: "node-agent-term", DeletionTimestamp: &term, Labels: map[string]string{"name": "node-agent"}},
				Spec:       corev1.PodSpec{NodeName: "w1"},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning},
			},
			{
				ObjectMeta: metav1.ObjectMeta{Namespace: "velero", Name: "node-agent-live", Labels: map[string]string{"name": "node-agent"}},
				Spec:       corev1.PodSpec{NodeName: "w1"},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning},
			},
		}
		pvb := testutil.Unstructured(veleroPVBGVR.GroupVersion().WithKind("PodVolumeBackup"), "velero", "pvb-1", map[string]any{
			"spec": map[string]any{"node": "w1"},
		})
		a := newVeleroAuditor(newDynFake(), now)
		got, err := a.pvbAgentPod(t.Context(), pvb, &veleroAgentPodCache{loaded: true, pods: pods})
		if err != nil {
			t.Fatalf("pvbAgentPod: %v", err)
		}
		if got == nil || got.Name != "node-agent-live" {
			t.Fatalf("pvbAgentPod = %v, want node-agent-live", got)
		}
	})

	t.Run("H14_velero_v112_stuck_phases_and_active_retry_block", func(t *testing.T) {
		defer metrics.VeleroBackupStuck.Reset()
		metrics.VeleroBackupStuck.Reset()
		bFinalizing := testutil.Unstructured(veleroBackupGVR.GroupVersion().WithKind("Backup"), "velero", "daily-final", map[string]any{
			"status": map[string]any{"phase": "Finalizing", "startTimestamp": now.Add(-7 * time.Hour).UTC().Format(time.RFC3339)},
		})
		bFinalizing.SetLabels(map[string]string{veleroScheduleLabel: "daily"})
		bWaitPlugin := testutil.Unstructured(veleroBackupGVR.GroupVersion().WithKind("Backup"), "velero", "daily-wait", map[string]any{
			"status": map[string]any{"phase": "WaitingForPluginOperationsPartiallyFailed", "startTimestamp": now.Add(-7 * time.Hour).UTC().Format(time.RFC3339)},
		})
		bWaitPlugin.SetLabels(map[string]string{veleroScheduleLabel: "daily2"})
		dyn := newDynFake(bFinalizing, bWaitPlugin)
		a := newVeleroAuditor(dyn, now)
		_, active, stuck, err := a.collectBackups(t.Context())
		if err != nil {
			t.Fatalf("collectBackups: %v", err)
		}
		if err := a.auditInFlightTransfers(t.Context(), stuck); err != nil {
			t.Fatalf("auditInFlightTransfers: %v", err)
		}
		if !active["velero/daily"] || !active["velero/daily2"] {
			t.Fatalf("activeSchedules = %v, want velero/daily and velero/daily2", active)
		}
		if got := ptestutil.ToFloat64(metrics.VeleroBackupStuck.WithLabelValues("velero", "daily-final")); got != 1 {
			t.Fatalf("VeleroBackupStuck Finalizing = %v, want 1", got)
		}
		if got := ptestutil.ToFloat64(metrics.VeleroBackupStuck.WithLabelValues("velero", "daily-wait")); got != 1 {
			t.Fatalf("VeleroBackupStuck WaitingForPluginOperationsPartiallyFailed = %v, want 1", got)
		}
	})

	t.Run("M27_custom_default_bsl_used_when_storageLocation_empty", func(t *testing.T) {
		sched := testutil.Unstructured(veleroScheduleGVR.GroupVersion().WithKind("Schedule"), "velero", "nightly", map[string]any{
			"spec": map[string]any{"schedule": "0 2 * * *"},
		})
		failed := testutil.Unstructured(veleroBackupGVR.GroupVersion().WithKind("Backup"), "velero", "nightly-failed", map[string]any{
			"status": map[string]any{"phase": "Failed", "completionTimestamp": now.Add(-2 * time.Hour).UTC().Format(time.RFC3339)},
		})
		failed.SetLabels(map[string]string{veleroScheduleLabel: "nightly"})
		failed.SetCreationTimestamp(metav1.NewTime(now.Add(-2 * time.Hour)))
		bsl := testutil.Unstructured(veleroBSLGVR.GroupVersion().WithKind("BackupStorageLocation"), "velero", "ceph-rgw", map[string]any{
			"spec":   map[string]any{"default": true},
			"status": map[string]any{"phase": "Available"},
		})
		dyn := newDynFake(sched, failed, bsl)
		a := newVeleroAuditor(dyn, now)
		a.retryEnabled = true
		if err := a.run(t.Context()); err != nil {
			t.Fatalf("run: %v", err)
		}
		list, _ := dyn.Resource(veleroBackupGVR).Namespace("velero").List(t.Context(), metav1.ListOptions{})
		if len(list.Items) != 2 {
			t.Fatalf("backups count = %d, want 2 (retry created using custom default BSL)", len(list.Items))
		}
	})

	t.Run("M28_cron_tz_and_every_parsing", func(t *testing.T) {
		for _, tc := range []struct {
			cron string
			want bool
		}{
			{"CRON_TZ=UTC 0 2 * * 0", true},
			{"TZ=America/New_York @weekly", true},
			{"CRON_TZ=UTC @every 48h", true},
			{"@every 12h", false},
			{"CRON_TZ=UTC 0 2 * * *", false},
		} {
			s := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"schedule": tc.cron}}}
			if got := scheduleRunsWeeklyOrMonthly(s); got != tc.want {
				t.Fatalf("scheduleRunsWeeklyOrMonthly(%q) = %v, want %v", tc.cron, got, tc.want)
			}
		}
	})

	t.Run("M29_cnpg_and_everest_stuck_phases_and_weekly_stale_exemption", func(t *testing.T) {
		defer metrics.DBBackupUnhealthy.Reset()
		metrics.DBBackupUnhealthy.Reset()
		sbWeekly := testutil.Unstructured(cnpgScheduledBackupGVR.GroupVersion().WithKind("ScheduledBackup"), "data", "pg-weekly", map[string]any{
			"spec": map[string]any{"schedule": "0 0 2 * * 0", "cluster": map[string]any{"name": "pg-main"}},
		})
		cnpgCompletedOld := testutil.Unstructured(cnpgBackupGVR.GroupVersion().WithKind("Backup"), "data", "pg-done", map[string]any{
			"spec":   map[string]any{"cluster": map[string]any{"name": "pg-main"}},
			"status": map[string]any{"phase": "completed", "stoppedAt": now.Add(-72 * time.Hour).UTC().Format(time.RFC3339), "backupId": "b1"},
		})
		cnpgCompletedOld.SetCreationTimestamp(metav1.NewTime(now.Add(-72 * time.Hour)))
		cnpgPending := testutil.Unstructured(cnpgBackupGVR.GroupVersion().WithKind("Backup"), "data", "pg-pend", map[string]any{
			"spec":   map[string]any{"cluster": map[string]any{"name": "pg-main"}},
			"status": map[string]any{"phase": "pending", "startedAt": now.Add(-7 * time.Hour).UTC().Format(time.RFC3339)},
		})
		cnpgPending.SetCreationTimestamp(metav1.NewTime(now.Add(-7 * time.Hour)))

		evWeekly := testutil.Unstructured(everestDBClusterGVR.GroupVersion().WithKind("DatabaseCluster"), "data", "ev-main", map[string]any{
			"spec": map[string]any{"backup": map[string]any{
				"enabled":   true,
				"schedules": []any{map[string]any{"enabled": true, "schedule": "0 2 * * 0"}},
			}},
		})
		evSucceededOld := testutil.Unstructured(everestDBBackupGVR.GroupVersion().WithKind("DatabaseClusterBackup"), "data", "ev-done", map[string]any{
			"spec":   map[string]any{"dbClusterName": "ev-main"},
			"status": map[string]any{"state": "Succeeded", "completionTime": now.Add(-72 * time.Hour).UTC().Format(time.RFC3339)},
		})
		evSucceededOld.SetCreationTimestamp(metav1.NewTime(now.Add(-72 * time.Hour)))
		evNewStuck := testutil.Unstructured(everestDBBackupGVR.GroupVersion().WithKind("DatabaseClusterBackup"), "data", "ev-new", map[string]any{
			"spec":   map[string]any{"dbClusterName": "ev-main"},
			"status": map[string]any{"state": "New"},
		})
		evNewStuck.SetCreationTimestamp(metav1.NewTime(now.Add(-7 * time.Hour)))

		dyn := newDynFake(sbWeekly, cnpgCompletedOld, cnpgPending, evWeekly, evSucceededOld, evNewStuck)
		a := newVeleroAuditor(dyn, now)
		if err := a.auditCNPGBackups(t.Context()); err != nil {
			t.Fatalf("auditCNPGBackups: %v", err)
		}
		if err := a.auditEverestBackups(t.Context()); err != nil {
			t.Fatalf("auditEverestBackups: %v", err)
		}
		if got := ptestutil.ToFloat64(metrics.DBBackupUnhealthy.WithLabelValues("data", "pg-main", "stale")); got != 0 {
			t.Fatalf("CNPG weekly stale = %v, want 0", got)
		}
		if got := ptestutil.ToFloat64(metrics.DBBackupUnhealthy.WithLabelValues("data", "pg-main", "stuck")); got != 1 {
			t.Fatalf("CNPG pending stuck = %v, want 1", got)
		}
		if got := ptestutil.ToFloat64(metrics.DBBackupUnhealthy.WithLabelValues("data", "ev-main", "stale")); got != 0 {
			t.Fatalf("Everest weekly stale = %v, want 0", got)
		}
		if got := ptestutil.ToFloat64(metrics.DBBackupUnhealthy.WithLabelValues("data", "ev-main", "stuck")); got != 1 {
			t.Fatalf("Everest New stuck = %v, want 1", got)
		}
	})
}

func TestVeleroWarmCensusReusedForAgentAndServerPods(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	agentPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "velero",
			Name:      "node-agent-abc",
			UID:       "uid-agent-1",
			Labels:    map[string]string{"name": "node-agent"},
		},
		Spec:   corev1.PodSpec{NodeName: "node-1"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	cs := kfake.NewSimpleClientset(agentPod)
	census := kube.NewSharedCensus(time.Minute)
	census.Now = func() time.Time { return now }
	if _, err := census.Pods(t.Context(), cs); err != nil {
		t.Fatalf("warm census.Pods: %v", err)
	}

	var podLists int
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		podLists++
		return false, nil, nil
	})

	a := newVeleroAuditor(newDynFake(), now)
	a.cs = cs
	a.census = census

	pvb := testutil.Unstructured(veleroPVBGVR.GroupVersion().WithKind("PodVolumeBackup"), "apps", "pvb-1", map[string]any{
		"spec": map[string]any{"node": "node-1"},
	})
	cache := &veleroAgentPodCache{}
	got, err := a.pvbAgentPod(t.Context(), pvb, cache)
	if err != nil {
		t.Fatalf("pvbAgentPod: %v", err)
	}
	if got == nil || got.Name != agentPod.Name {
		t.Fatalf("pvbAgentPod = %v, want %s", got, agentPod.Name)
	}
	if podLists != 0 {
		t.Fatalf("warm SharedCensus should avoid pod LISTs, got %d", podLists)
	}
}
