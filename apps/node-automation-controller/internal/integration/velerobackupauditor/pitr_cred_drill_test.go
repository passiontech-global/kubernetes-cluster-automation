// pitr_cred_drill_test.go — unit tests for Wave 19 #2 extensions in
// velerobackupauditor: CNPG firstRecoverabilityPoint/WAL continuity,
// Velero BSL credential Secret key existence/non-emptiness (403-safe),
// and Velero restore-drill staleness (>30d).
package velerobackupauditor

import (
	"errors"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	kfake "k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestCNPGPITRContinuityAudit(t *testing.T) {
	cnpgPITRContinuityGauge.Reset()
	t.Cleanup(cnpgPITRContinuityGauge.Reset)

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// 1. Aged cluster with continuous archiving and NULL firstRecoverabilityPoint -> flag.
	clMissing := testutil.Unstructured(k8smeta.GVRCNPGCluster.GroupVersion().WithKind("Cluster"), "db", "pg-missing-pitr", map[string]any{
		"spec": map[string]any{
			"backup": map[string]any{
				"barmanObjectStore": map[string]any{"destinationPath": "s3://backups/pg"},
			},
		},
		"status": map[string]any{
			"lastSuccessfulBackup": now.Add(-2 * time.Hour).Format(time.RFC3339),
		},
	})
	clMissing.SetCreationTimestamp(metav1.NewTime(now.Add(-72 * time.Hour)))

	// 2. Cluster with WAL continuity gap (firstRecoverabilityPoint > lastSuccessfulBackup) -> flag.
	clGap := testutil.Unstructured(k8smeta.GVRCNPGCluster.GroupVersion().WithKind("Cluster"), "db", "pg-wal-gap", map[string]any{
		"spec": map[string]any{
			"backup": map[string]any{
				"barmanObjectStore": map[string]any{"destinationPath": "s3://backups/pg2"},
			},
		},
		"status": map[string]any{
			"lastSuccessfulBackup":     now.Add(-6 * time.Hour).Format(time.RFC3339),
			"firstRecoverabilityPoint": now.Add(-2 * time.Hour).Format(time.RFC3339),
		},
	})
	clGap.SetCreationTimestamp(metav1.NewTime(now.Add(-72 * time.Hour)))

	// 3. Healthy cluster (firstRecoverabilityPoint <= lastSuccessfulBackup) -> clean.
	clHealthy := testutil.Unstructured(k8smeta.GVRCNPGCluster.GroupVersion().WithKind("Cluster"), "db", "pg-healthy", map[string]any{
		"spec": map[string]any{
			"backup": map[string]any{
				"barmanObjectStore": map[string]any{"destinationPath": "s3://backups/pg3"},
			},
		},
		"status": map[string]any{
			"firstRecoverabilityPoint": now.Add(-24 * time.Hour).Format(time.RFC3339),
			"lastSuccessfulBackup":     now.Add(-2 * time.Hour).Format(time.RFC3339),
		},
	})
	clHealthy.SetCreationTimestamp(metav1.NewTime(now.Add(-72 * time.Hour)))

	// 4. Plugin-only cluster with null legacy status fields and a completed method=plugin Backup CR -> clean.
	clPluginOK := testutil.Unstructured(k8smeta.GVRCNPGCluster.GroupVersion().WithKind("Cluster"), "kmc-forge", "cnpg-kine-forge", map[string]any{
		"spec": map[string]any{
			"plugins": []any{map[string]any{"name": "barman-cloud.cloudnative-pg.io", "isWALArchiver": true}},
		},
		"status": map[string]any{
			"conditions": []any{
				map[string]any{"type": "ContinuousArchiving", "status": "True"},
				map[string]any{"type": "LastBackupSucceeded", "status": "True"},
			},
		},
	})
	clPluginOK.SetCreationTimestamp(metav1.NewTime(now.Add(-72 * time.Hour)))

	bkPluginOK := testutil.Unstructured(cnpgBackupGVR.GroupVersion().WithKind("Backup"), "kmc-forge", "cnpg-kine-forge-daily-1", map[string]any{
		"spec": map[string]any{
			"method":  "plugin",
			"cluster": map[string]any{"name": "cnpg-kine-forge"},
		},
		"status": map[string]any{"phase": "completed"},
	})

	// 5. Plugin-only aged cluster with NO completed plugin Backup CRs -> flag missing_first_recoverability_point.
	clPluginMissing := testutil.Unstructured(k8smeta.GVRCNPGCluster.GroupVersion().WithKind("Cluster"), "kmc-empty", "cnpg-kine-empty", map[string]any{
		"spec": map[string]any{
			"plugins": []any{map[string]any{"name": "barman-cloud.cloudnative-pg.io", "isWALArchiver": true}},
		},
		"status": map[string]any{
			"conditions": []any{
				map[string]any{"type": "ContinuousArchiving", "status": "True"},
			},
		},
	})
	clPluginMissing.SetCreationTimestamp(metav1.NewTime(now.Add(-72 * time.Hour)))

	// 6. Plugin cluster populating *ByMethod maps with WAL continuity gap -> flag wal_continuity_gap.
	clByMethodGap := testutil.Unstructured(k8smeta.GVRCNPGCluster.GroupVersion().WithKind("Cluster"), "db", "pg-bymethod-gap", map[string]any{
		"spec": map[string]any{
			"plugins": []any{map[string]any{"name": "barman-cloud.cloudnative-pg.io", "isWALArchiver": true}},
		},
		"status": map[string]any{
			"firstRecoverabilityPointByMethod": map[string]any{"plugin": now.Add(-1 * time.Hour).Format(time.RFC3339)},
			"lastSuccessfulBackupByMethod":     map[string]any{"plugin": now.Add(-6 * time.Hour).Format(time.RFC3339)},
		},
	})
	clByMethodGap.SetCreationTimestamp(metav1.NewTime(now.Add(-72 * time.Hour)))

	dyn := newDynFake(clMissing, clGap, clHealthy, clPluginOK, bkPluginOK, clPluginMissing, clByMethodGap)
	a := newVeleroAuditor(dyn, now)
	if err := a.auditCNPGClustersPITR(t.Context()); err != nil {
		t.Fatalf("auditCNPGClustersPITR err = %v", err)
	}

	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_cnpg_pitr_continuity_issue", map[string]string{
		"namespace": "db", "cluster": "pg-missing-pitr", "reason": cnpgPITRReasonMissingFirstPoint,
	}); !ok || v != 1 {
		t.Fatalf("expected missing_first_recoverability_point=1, got (%v, %v)", v, ok)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_cnpg_pitr_continuity_issue", map[string]string{
		"namespace": "db", "cluster": "pg-wal-gap", "reason": cnpgPITRReasonWALContinuityGap,
	}); !ok || v != 1 {
		t.Fatalf("expected wal_continuity_gap=1, got (%v, %v)", v, ok)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_cnpg_pitr_continuity_issue", map[string]string{
		"namespace": "db", "cluster": "pg-healthy",
	}); ok {
		t.Fatal("healthy CNPG cluster must not emit PITR continuity issue")
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_cnpg_pitr_continuity_issue", map[string]string{
		"namespace": "kmc-forge", "cluster": "cnpg-kine-forge",
	}); ok {
		t.Fatal("plugin-only CNPG cluster with completed plugin Backup CR must not emit PITR continuity issue")
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_cnpg_pitr_continuity_issue", map[string]string{
		"namespace": "kmc-empty", "cluster": "cnpg-kine-empty", "reason": cnpgPITRReasonMissingFirstPoint,
	}); !ok || v != 1 {
		t.Fatalf("expected missing_first_recoverability_point=1 for plugin-only cluster with zero backups, got (%v, %v)", v, ok)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_cnpg_pitr_continuity_issue", map[string]string{
		"namespace": "db", "cluster": "pg-bymethod-gap", "reason": cnpgPITRReasonWALContinuityGap,
	}); !ok || v != 1 {
		t.Fatalf("expected wal_continuity_gap=1 for *ByMethod gap, got (%v, %v)", v, ok)
	}
}

func TestVeleroBSLCredentialSecretAuditAnd403GracefulSkip(t *testing.T) {
	veleroBSLCredentialIssueGauge.Reset()
	t.Cleanup(veleroBSLCredentialIssueGauge.Reset)

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	makeBSL := func(name, secName, secKey string) *unstructured.Unstructured {
		return testutil.Unstructured(veleroBSLGVR.GroupVersion().WithKind("BackupStorageLocation"), "velero", name, map[string]any{
			"spec": map[string]any{
				"credential": map[string]any{"name": secName, "key": secKey},
			},
			"status": map[string]any{"phase": "Available"},
		})
	}

	bslOK := makeBSL("bsl-ok", "cloud-creds-ok", "cloud")
	bslMissing := makeBSL("bsl-missing-sec", "nonexistent-secret", "cloud")
	bslEmptyKey := makeBSL("bsl-empty-key", "cloud-creds-empty", "cloud")
	bslForbidden := makeBSL("bsl-403", "forbidden-sec", "cloud")

	secOK := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "velero", Name: "cloud-creds-ok"},
		Data:       map[string][]byte{"cloud": []byte("[default]\naws_access_key_id=supersecret")},
	}
	secEmpty := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "velero", Name: "cloud-creds-empty"},
		Data:       map[string][]byte{"cloud": []byte("   ")},
	}

	cs := kfake.NewSimpleClientset(secOK, secEmpty)
	cs.PrependReactor("get", "secrets", func(act ktesting.Action) (bool, runtime.Object, error) {
		ga := act.(ktesting.GetAction)
		if ga.GetName() == "forbidden-sec" {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "forbidden-sec", errors.New("denied"))
		}
		return false, nil, nil
	})

	dyn := newDynFake(bslOK, bslMissing, bslEmptyKey, bslForbidden)
	a := &veleroBackupAuditor{cs: cs, dyn: dyn, now: func() time.Time { return now }}
	if _, err := a.auditBSLs(t.Context(), logr.Discard()); err != nil {
		t.Fatalf("auditBSLs err = %v", err)
	}

	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_velero_bsl_credential_issue", map[string]string{
		"namespace": "velero", "bsl": "bsl-missing-sec", "reason": veleroBSLCredReasonMissingSecret,
	}); !ok || v != 1 {
		t.Fatalf("expected missing_secret=1, got (%v, %v)", v, ok)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_velero_bsl_credential_issue", map[string]string{
		"namespace": "velero", "bsl": "bsl-empty-key", "reason": veleroBSLCredReasonEmptyKey,
	}); !ok || v != 1 {
		t.Fatalf("expected empty_or_missing_key=1, got (%v, %v)", v, ok)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_velero_bsl_credential_issue", map[string]string{
		"namespace": "velero", "bsl": "bsl-ok",
	}); ok {
		t.Fatal("valid BSL credential must not emit issue")
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_velero_bsl_credential_issue", map[string]string{
		"namespace": "velero", "bsl": "bsl-403",
	}); ok {
		t.Fatal("403 forbidden Secret Get must gracefully skip without false alerting")
	}
}

func TestVeleroRestoreDrillStaleness(t *testing.T) {
	veleroRestoreDrillStaleGauge.Reset()
	t.Cleanup(veleroRestoreDrillStaleGauge.Reset)

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// Stale namespace: newest Completed Restore was 45d ago (>30d).
	rStale := testutil.Unstructured(veleroRestoreGVR.GroupVersion().WithKind("Restore"), "velero-stale", "drill-old", map[string]any{
		"status": map[string]any{
			"phase":               "Completed",
			"completionTimestamp": now.Add(-45 * 24 * time.Hour).Format(time.RFC3339),
		},
	})
	// Fresh namespace: newest Completed Restore was 10d ago (<30d).
	rFresh := testutil.Unstructured(veleroRestoreGVR.GroupVersion().WithKind("Restore"), "velero-fresh", "drill-recent", map[string]any{
		"status": map[string]any{
			"phase":               "Completed",
			"completionTimestamp": now.Add(-10 * 24 * time.Hour).Format(time.RFC3339),
		},
	})

	cs := kfake.NewSimpleClientset()
	dyn := newDynFake(rStale, rFresh)
	a := &veleroBackupAuditor{cs: cs, dyn: dyn, now: func() time.Time { return now }}
	if err := a.auditRestores(t.Context()); err != nil {
		t.Fatalf("auditRestores err = %v", err)
	}

	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_velero_restore_drill_stale", map[string]string{
		"namespace": "velero-stale",
	}); !ok || v != 1 {
		t.Fatalf("expected stale restore drill gauge=1, got (%v, %v)", v, ok)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_velero_restore_drill_stale", map[string]string{
		"namespace": "velero-fresh",
	}); ok {
		t.Fatal("fresh restore drill (<30d) must not alert")
	}
	evs, _ := cs.EventsV1().Events("velero-stale").List(t.Context(), metav1.ListOptions{})
	if len(evs.Items) != 1 || evs.Items[0].Reason != veleroRestoreDrillEventReason {
		t.Fatalf("expected 1 %s event, got %+v", veleroRestoreDrillEventReason, evs.Items)
	}
}

func TestCNPGPITRPluginBackupRecencyAndCaseInsensitivePhase(t *testing.T) {
	cnpgPITRContinuityGauge.Reset()
	t.Cleanup(cnpgPITRContinuityGauge.Reset)

	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	mkPluginCluster := func(ns, name string) *unstructured.Unstructured {
		cl := testutil.Unstructured(k8smeta.GVRCNPGCluster.GroupVersion().WithKind("Cluster"), ns, name, map[string]any{
			"spec": map[string]any{
				"plugins": []any{
					map[string]any{"name": "barman-cloud.cloudnative-pg.io", "isWALArchiver": true},
				},
			},
		})
		cl.SetCreationTimestamp(metav1.NewTime(now.Add(-7 * 24 * time.Hour)))
		return cl
	}
	mkBackup := func(ns, cluster, name, phase string, stoppedAt time.Time) *unstructured.Unstructured {
		return testutil.Unstructured(cnpgBackupGVR.GroupVersion().WithKind("Backup"), ns, name, map[string]any{
			"spec": map[string]any{
				"method":  "plugin",
				"cluster": map[string]any{"name": cluster},
			},
			"status": map[string]any{
				"phase":     phase,
				"stoppedAt": stoppedAt.Format(time.RFC3339Nano),
			},
		})
	}

	clFresh := mkPluginCluster("kmc-fresh", "pg-fresh")
	clStale := mkPluginCluster("kmc-stale", "pg-stale")
	bFresh := mkBackup("kmc-fresh", "pg-fresh", "b-1", "Completed", now.Add(-6*time.Hour))
	bStale := mkBackup("kmc-stale", "pg-stale", "b-old", "completed", now.Add(-48*time.Hour))

	a := &veleroBackupAuditor{
		cs:  kfake.NewSimpleClientset(),
		dyn: newDynFake(clFresh, clStale, bFresh, bStale),
		now: func() time.Time { return now },
	}
	if err := a.auditCNPGClustersPITR(t.Context()); err != nil {
		t.Fatalf("auditCNPGClustersPITR err = %v", err)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_cnpg_pitr_continuity_issue", map[string]string{
		"namespace": "kmc-fresh", "cluster": "pg-fresh", "reason": cnpgPITRReasonMissingFirstPoint,
	}); ok {
		t.Fatal("fresh Completed plugin backup (<36h) must suppress missing_first_recoverability_point")
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_cnpg_pitr_continuity_issue", map[string]string{
		"namespace": "kmc-stale", "cluster": "pg-stale", "reason": cnpgPITRReasonMissingFirstPoint,
	}); !ok || v != 1 {
		t.Fatalf("stale plugin backup (>36h) must still emit missing_first_recoverability_point=1, got (%v, %v)", v, ok)
	}
}
