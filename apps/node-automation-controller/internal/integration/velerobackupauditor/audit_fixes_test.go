package velerobackupauditor

import (
	"errors"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	kfake "k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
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
