package velerobackupauditor

import (
	"fmt"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func makeSTSWithVCT(ns, name, vctName string, labels, annos map[string]string) *appsv1.StatefulSet {
	return &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   ns,
			Name:        name,
			Labels:      labels,
			Annotations: annos,
		},
		Spec: appsv1.StatefulSetSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
			},
			VolumeClaimTemplates: []corev1.PersistentVolumeClaim{{
				ObjectMeta: metav1.ObjectMeta{Name: vctName},
			}},
		},
	}
}

func makeBoundSTSPVC(ns, name string, labels, annos map[string]string) *corev1.PersistentVolumeClaim {
	return &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   ns,
			Name:        name,
			Labels:      labels,
			Annotations: annos,
		},
		Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
}

func TestAuditUnbackedStatefulPVCs(t *testing.T) {
	statefulPVCUnbackedGauge.Reset()
	t.Cleanup(statefulPVCUnbackedGauge.Reset)
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	// 1. Covered by Velero Schedule namespace + labelSelector.
	stsCovered := makeSTSWithVCT("prod", "redis", "data", map[string]string{"backup": "daily"}, nil)
	pvcCovered := makeBoundSTSPVC("prod", "data-redis-0", map[string]string{"backup": "daily"}, nil)

	// 2. Covered by CNPG ScheduledBackup.
	stsCNPG := makeSTSWithVCT("db", "pg-sts", "pgdata", map[string]string{"cnpg.io/cluster": "pg-main"}, nil)
	pvcCNPG := makeBoundSTSPVC("db", "pgdata-pg-sts-0", map[string]string{"cnpg.io/cluster": "pg-main"}, nil)

	// 3. Exempt via passiontech.dev/backup-exempt="true".
	stsExempt := makeSTSWithVCT("cache", "memcached", "data", nil, nil)
	pvcExempt := makeBoundSTSPVC("cache", "data-memcached-0", nil, map[string]string{kube.AnnoBackupExempt: "true"})

	// 4. Unbacked Bound StatefulSet PVC -> MUST emit node_automation_stateful_pvc_unbacked=1.
	stsUnbacked := makeSTSWithVCT("apps", "orders-db", "vol", map[string]string{"app": "orders"}, nil)
	pvcUnbacked := makeBoundSTSPVC("apps", "vol-orders-db-0", nil, nil)

	// 5. Standalone (non-StatefulSet) PVC -> ignored.
	pvcStandalone := makeBoundSTSPVC("apps", "scratch-pvc", nil, nil)

	velSched := testutil.Unstructured(
		veleroScheduleGVR.GroupVersion().WithKind("Schedule"), "velero", "prod-daily",
		map[string]any{
			"spec": map[string]any{
				"template": map[string]any{
					"includedNamespaces": []any{"prod"},
					"labelSelector": map[string]any{
						"matchLabels": map[string]any{"backup": "daily"},
					},
				},
			},
		},
	)
	cnpgSched := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": cnpgScheduledBackupGVR.GroupVersion().String(),
		"kind":       "ScheduledBackup",
		"metadata": map[string]any{
			"namespace":         "db",
			"name":              "pg-main-daily",
			"creationTimestamp": now.Add(-48 * time.Hour).UTC().Format(time.RFC3339),
		},
		"spec": map[string]any{
			"schedule":    "0 0 0 * * *",
			"cluster":     map[string]any{"name": "pg-main"},
			"clusterName": "pg-main",
		},
	}}
	cnpgBackup := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": cnpgBackupGVR.GroupVersion().String(),
		"kind":       "Backup",
		"metadata": map[string]any{
			"namespace":         "db",
			"name":              "pg-main-b1",
			"creationTimestamp": now.Add(-2 * time.Hour).UTC().Format(time.RFC3339),
		},
		"spec": map[string]any{"cluster": map[string]any{"name": "pg-main"}},
		"status": map[string]any{
			"phase":    "completed",
			"backupId": "b1",
			"beginWal": "000000010000000000000001",
		},
	}}

	cs := fake.NewSimpleClientset(
		stsCovered, pvcCovered,
		stsCNPG, pvcCNPG,
		stsExempt, pvcExempt,
		stsUnbacked, pvcUnbacked,
		pvcStandalone,
	)
	dyn := testutil.NewDynamicClient(velSched, cnpgSched, cnpgBackup)
	a := &veleroBackupAuditor{
		cs:    cs,
		dyn:   dyn,
		now:   func() time.Time { return now },
		queue: "velero-backup-auditor",
	}

	if err := a.run(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}

	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_stateful_pvc_unbacked",
		map[string]string{"namespace": "apps", "pvc": "vol-orders-db-0"}); !ok || v != 1 {
		t.Fatalf("expected unbacked gauge=1 for apps/vol-orders-db-0, got (%v, %v)", v, ok)
	}
	for _, covered := range []struct{ ns, pvc string }{
		{"prod", "data-redis-0"},
		{"db", "pgdata-pg-sts-0"},
		{"cache", "data-memcached-0"},
		{"apps", "scratch-pvc"},
	} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_stateful_pvc_unbacked",
			map[string]string{"namespace": covered.ns, "pvc": covered.pvc}); ok {
			t.Fatalf("expected no unbacked gauge for %s/%s, got %v", covered.ns, covered.pvc, v)
		}
	}

	// Mark orders-db backup-exempt -> gauge prunes cleanly.
	pvcCopy := pvcUnbacked.DeepCopy()
	pvcCopy.Annotations = map[string]string{kube.AnnoBackupExempt: "true"}
	if _, err := cs.CoreV1().PersistentVolumeClaims("apps").Update(ctx, pvcCopy, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := a.run(ctx); err != nil {
		t.Fatalf("run 2: %v", err)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_stateful_pvc_unbacked",
		map[string]string{"namespace": "apps", "pvc": "vol-orders-db-0"}); ok {
		t.Fatalf("expected pruned gauge after backup-exempt, got %v", v)
	}
}

func TestAuditUnbackedStatefulPVCsFailClosedOnBadSchedulesAndCNPGError(t *testing.T) {
	statefulPVCUnbackedGauge.Reset()
	t.Cleanup(statefulPVCUnbackedGauge.Reset)
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	t.Run("unparseable selector, FailedValidation, and terminating Schedules do not cover PVCs", func(t *testing.T) {
		statefulPVCUnbackedGauge.Reset()
		sts := makeSTSWithVCT("apps", "db", "data", map[string]string{"app": "db"}, nil)
		pvc := makeBoundSTSPVC("apps", "data-db-0", map[string]string{"app": "db"}, nil)

		badSelSched := testutil.Unstructured(
			veleroScheduleGVR.GroupVersion().WithKind("Schedule"), "velero", "bad-selector",
			map[string]any{
				"spec": map[string]any{
					"template": map[string]any{
						"includedNamespaces": []any{"apps"},
						"labelSelector": map[string]any{
							"matchExpressions": []any{map[string]any{
								"key": "app", "operator": "BogusOperator", "values": []any{"db"},
							}},
						},
					},
				},
			},
		)
		failedValSched := testutil.Unstructured(
			veleroScheduleGVR.GroupVersion().WithKind("Schedule"), "velero", "failed-validation",
			map[string]any{
				"spec": map[string]any{
					"template": map[string]any{"includedNamespaces": []any{"apps"}},
				},
				"status": map[string]any{"phase": "FailedValidation"},
			},
		)
		termSched := testutil.Unstructured(
			veleroScheduleGVR.GroupVersion().WithKind("Schedule"), "velero", "terminating",
			map[string]any{
				"spec": map[string]any{
					"template": map[string]any{"includedNamespaces": []any{"apps"}},
				},
			},
		)
		delTS := metav1.NewTime(now.Add(-time.Minute))
		termSched.SetDeletionTimestamp(&delTS)
		termSched.SetFinalizers([]string{"test/finalizer"})

		cs := fake.NewSimpleClientset(sts, pvc)
		dyn := testutil.NewDynamicClient(badSelSched, failedValSched, termSched)
		a := &veleroBackupAuditor{
			cs:    cs,
			dyn:   dyn,
			now:   func() time.Time { return now },
			queue: "velero-backup-auditor",
		}
		if err := a.run(ctx); err != nil {
			t.Fatalf("run: %v", err)
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_stateful_pvc_unbacked",
			map[string]string{"namespace": "apps", "pvc": "data-db-0"}); !ok || v != 1 {
			t.Fatalf("expected unbacked=1 when only malformed/failed/terminating schedules exist, got (%v, %v)", v, ok)
		}
	})

	t.Run("CNPG list failure skips auditUnbackedStatefulPVCs without false positives", func(t *testing.T) {
		statefulPVCUnbackedGauge.Reset()
		stsCNPG := makeSTSWithVCT("db", "pg-sts", "pgdata", map[string]string{"cnpg.io/cluster": "pg-main"}, nil)
		pvcCNPG := makeBoundSTSPVC("db", "pgdata-pg-sts-0", map[string]string{"cnpg.io/cluster": "pg-main"}, nil)

		cs := fake.NewSimpleClientset(stsCNPG, pvcCNPG)
		dyn := testutil.NewDynamicClient()
		dyn.PrependReactor("list", "scheduledbackups", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, fmt.Errorf("apiserver unavailable")
		})
		a := &veleroBackupAuditor{
			cs:    cs,
			dyn:   dyn,
			now:   func() time.Time { return now },
			queue: "velero-backup-auditor",
		}
		if err := a.run(ctx); err == nil {
			t.Fatal("expected error from CNPG list failure")
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_stateful_pvc_unbacked",
			map[string]string{"namespace": "db", "pvc": "pgdata-pg-sts-0"}); ok {
			t.Fatalf("CNPG list error must NOT emit false-positive stateful_pvc_unbacked=1, got %v", v)
		}
	})
}
