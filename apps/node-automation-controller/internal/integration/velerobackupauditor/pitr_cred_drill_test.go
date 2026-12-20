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

	dyn := newDynFake(clMissing, clGap, clHealthy)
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
