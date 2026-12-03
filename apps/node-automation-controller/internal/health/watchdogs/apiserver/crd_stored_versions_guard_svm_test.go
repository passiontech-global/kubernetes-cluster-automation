package apiserver

import (
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func makeTestSVM(name, uid, rv, group, resource string, created time.Time, condType, condStatus, reason, msg string) *unstructured.Unstructured {
	conds := []any{}
	if condType != "" {
		conds = append(conds, map[string]any{
			"type":    condType,
			"status":  condStatus,
			"reason":  reason,
			"message": msg,
		})
	}
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "storagemigration.k8s.io/v1beta1",
			"kind":       "StorageVersionMigration",
			"metadata": map[string]any{
				"name":              name,
				"uid":               uid,
				"resourceVersion":   rv,
				"creationTimestamp": created.UTC().Format(time.RFC3339),
			},
			"spec": map[string]any{
				"resource": map[string]any{
					"group":    group,
					"resource": resource,
				},
			},
			"status": map[string]any{
				"conditions": conds,
			},
		},
	}
}

func TestCRDStoredVersionsGuard_StorageVersionMigration(t *testing.T) {
	t.Cleanup(func() {
		crdStoredVerDriftGauge.Reset()
		svmStalledGauge.Reset()
		heal.ConfigureDryRun(false, nil)
		heal.ConfigureBudget(0, 0)
	})
	base := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	t.Run("detects Failed, 30m uncompleted timeout, and 3-sweep RV stall", func(t *testing.T) {
		svmStalledGauge.Reset()
		svmFailed := makeTestSVM("svm-fail", "u1", "10", "apps", "deployments", base.Add(-5*time.Minute), "Failed", "True", "TransientTimeout", "apiserver timeout")
		svmTimeout := makeTestSVM("svm-timeout", "u2", "20", "", "secrets", base.Add(-35*time.Minute), "Running", "True", "", "")
		svmRVStuck := makeTestSVM("svm-rv", "u3", "30", "batch", "jobs", base.Add(-2*time.Minute), "Running", "True", "", "")
		svmDone := makeTestSVM("svm-done", "u4", "40", "", "configmaps", base.Add(-time.Hour), "Succeeded", "True", "", "")

		dyn := testutil.NewDynamicClientWithCRDs(svmFailed, svmTimeout, svmRVStuck, svmDone)
		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, dyn)
		chkPCrdStoredVerCheck := NewCRDStoredVersionsGuardCheck(p).(*crdStoredVerCheck)
		probetest.FreezeNow(p, base)
		chk := chkPCrdStoredVerCheck
		// Sweep 1 & 2: svm-fail & svm-timeout flagged immediately; svm-rv needs 3 unchanged RV sweeps.
		res1 := probetest.Drive(t, t.Context(), p, chk)
		if res1.Pass {
			t.Fatalf("expected FAIL for failed and timed-out SVMs, got %+v", res1)
		}
		if g := probetest.FindMetric(t, "node_automation_storage_version_migration_stalled",
			map[string]string{"name": "svm-rv", "resource": "batch/jobs", "reason": svmReasonRVStalled}); g != nil {
			t.Fatalf("svm-rv should not flag on sweep 1, got %v", g)
		}
		probetest.FreezeNow(p, base.Add(5*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)

		// Sweep 3: svm-rv unchanged for 3 sweeps -> flagged!
		probetest.FreezeNow(p, base.Add(10*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)

		for _, tc := range []struct{ name, res, reason string }{
			{"svm-fail", "apps/deployments", svmReasonFailed},
			{"svm-timeout", "secrets", svmReasonTimeout},
			{"svm-rv", "batch/jobs", svmReasonRVStalled},
		} {
			if g := probetest.FindMetric(t, "node_automation_storage_version_migration_stalled",
				map[string]string{"name": tc.name, "resource": tc.res, "reason": tc.reason}); g == nil || g.GetGauge().GetValue() != 1 {
				t.Fatalf("expected SVM metric=1 for %+v, got %v", tc, g)
			}
		}
		if g := probetest.FindMetric(t, "node_automation_storage_version_migration_stalled",
			map[string]string{"name": "svm-done", "resource": "configmaps", "reason": svmReasonTimeout}); g != nil {
			t.Fatalf("Succeeded SVM should not be flagged, got %v", g)
		}
		evs, err := cs.EventsV1().Events(metav1.NamespaceDefault).List(t.Context(), metav1.ListOptions{})
		if err != nil || len(evs.Items) == 0 {
			t.Fatalf("H4: expected StorageVersionMigration WarningEvent in default namespace, got %d (err=%v)", len(evs.Items), err)
		}
	})

	t.Run("opt-in retry deletes and recreates transiently Failed SVM once per 1h cooldown", func(t *testing.T) {
		svmStalledGauge.Reset()
		t.Setenv("NODE_AUTOMATION_SVM_RETRY_ENABLED", "true")
		heal.ConfigureDryRun(false, nil)
		heal.ConfigureBudget(10, time.Minute)

		svmTransient := makeTestSVM("svm-retry", "u-r1", "11", "apps", "deployments", base.Add(-5*time.Minute), "Failed", "True", "Timeout", "etcd busy")
		svmPerm := makeTestSVM("svm-perm", "u-p1", "12", "apps", "deployments", base.Add(-5*time.Minute), "Failed", "True", "Forbidden", "RBAC forbidden")
		dyn := testutil.NewDynamicClientWithCRDs(svmTransient, svmPerm)
		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, dyn)
		chkPCrdStoredVerCheck := NewCRDStoredVersionsGuardCheck(p).(*crdStoredVerCheck)
		probetest.FreezeNow(p, base)
		chk := chkPCrdStoredVerCheck
		_ = probetest.Drive(t, t.Context(), p, chk)

		recreated, err := dyn.Resource(k8smeta.GVRStorageVersionMigrationV1Beta1).Get(t.Context(), "svm-retry", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("expected recreated svm-retry, err=%v", err)
		}
		if recreated.GetUID() == "u-r1" {
			t.Fatalf("expected new SVM without old UID u-r1 after delete+recreate")
		}
		permObj, err := dyn.Resource(k8smeta.GVRStorageVersionMigrationV1Beta1).Get(t.Context(), "svm-perm", metav1.GetOptions{})
		if err != nil || permObj.GetUID() != "u-p1" {
			t.Fatalf("permanent failure SVM must not be retried, err=%v uid=%v", err, permObj.GetUID())
		}
		if _, err := dyn.Resource(k8smeta.GVRStorageVersionMigrationV1Beta1).Get(t.Context(), "missing", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("sanity notfound err=%v", err)
		}
	})
}
