// hardening_test.go — focused unit tests for P1 #10 (restore drill !hasCompleted
// & absent-Schedule duplicate prune removal) and P2 #12 (transient BSL cred GET
// error preserves active gauge + IncErrors while 403 skips cleanly).
package velerobackupauditor

import (
	"errors"
	"testing"
	"time"

	"github.com/go-logr/logr"
	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	kfake "k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestP1RestoreDrillStaleFiresWhenNoneCompleted(t *testing.T) {
	veleroRestoreDrillStaleGauge.Reset()
	t.Cleanup(veleroRestoreDrillStaleGauge.Reset)

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// Failed restore only (no Completed restores in ns) -> MUST emit stale=1.
	rFailed := testutil.Unstructured(veleroRestoreGVR.GroupVersion().WithKind("Restore"), "ns-all-failed", "drill-fail-1", map[string]any{
		"status": map[string]any{
			"phase":               "Failed",
			"completionTimestamp": now.Add(-2 * time.Hour).Format(time.RFC3339),
		},
	})
	// Brand-new InProgress restore only -> must NOT false-alert yet.
	rFreshInProgress := testutil.Unstructured(veleroRestoreGVR.GroupVersion().WithKind("Restore"), "ns-new-inprog", "drill-running", map[string]any{
		"status": map[string]any{
			"phase":          "InProgress",
			"startTimestamp": now.Add(-5 * time.Minute).Format(time.RFC3339),
		},
	})

	cs := kfake.NewSimpleClientset()
	dyn := newDynFake(rFailed, rFreshInProgress)
	a := &veleroBackupAuditor{cs: cs, dyn: dyn, now: func() time.Time { return now }}
	if err := a.auditRestores(t.Context()); err != nil {
		t.Fatalf("auditRestores: %v", err)
	}

	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_velero_restore_drill_stale", map[string]string{
		"namespace": "ns-all-failed",
	}); !ok || v != 1 {
		t.Fatalf("expected restore drill stale=1 when all Restores failed (none Completed), got (%v, %v)", v, ok)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_velero_restore_drill_stale", map[string]string{
		"namespace": "ns-new-inprog",
	}); ok {
		t.Fatal("fresh InProgress Restore must not false-alert restore drill staleness")
	}
}

func TestP1AbsentScheduleCRDDoesNotDoublePruneBSLGauges(t *testing.T) {
	metrics.VeleroBSLUnavailable.Reset()
	veleroBSLCredentialIssueGauge.Reset()
	t.Cleanup(func() {
		metrics.VeleroBSLUnavailable.Reset()
		veleroBSLCredentialIssueGauge.Reset()
	})

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	bsl := testutil.Unstructured(veleroBSLGVR.GroupVersion().WithKind("BackupStorageLocation"), "velero", "default", map[string]any{
		"spec": map[string]any{
			"credential": map[string]any{"name": "missing-creds", "key": "cloud"},
		},
		"status": map[string]any{"phase": "Unavailable"},
	})
	dyn := newDynFake(bsl)
	dyn.PrependReactor("list", "schedules", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "velero.io", Resource: "schedules"}, "")
	})
	cs := kfake.NewSimpleClientset()
	a := &veleroBackupAuditor{cs: cs, dyn: dyn, now: func() time.Time { return now }}
	if err := a.run(t.Context()); err != nil {
		t.Fatalf("run: %v", err)
	}
	if v := promtestutil.ToFloat64(metrics.VeleroBSLUnavailable.WithLabelValues("velero", "default")); v != 1 {
		t.Fatalf("VeleroBSLUnavailable wiped by duplicate prune when Schedule CRD absent: got %v, want 1", v)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_velero_bsl_credential_issue", map[string]string{
		"namespace": "velero", "bsl": "default", "reason": veleroBSLCredReasonMissingSecret,
	}); !ok || v != 1 {
		t.Fatalf("veleroBSLCredentialIssueGauge wiped by duplicate prune when Schedule CRD absent: got (%v, %v)", v, ok)
	}
}

func TestP2BSLCredTransientErrorCarriesGaugeAndIncErrors(t *testing.T) {
	veleroBSLCredentialIssueGauge.Reset()
	t.Cleanup(veleroBSLCredentialIssueGauge.Reset)

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	bsl := testutil.Unstructured(veleroBSLGVR.GroupVersion().WithKind("BackupStorageLocation"), "velero", "default", map[string]any{
		"spec": map[string]any{
			"credential": map[string]any{"name": "cloud-creds", "key": "cloud"},
		},
		"status": map[string]any{"phase": "Available"},
	})
	cs := kfake.NewSimpleClientset()
	dyn := newDynFake(bsl)
	a := &veleroBackupAuditor{cs: cs, dyn: dyn, queue: "velero-p2-bsl-cred", now: func() time.Time { return now }}

	// Sweep 1: Secret NotFound -> emits missing_secret=1.
	a.seenBSL.Begin()
	a.seenBSLCred.Begin()
	if _, err := a.auditBSLs(t.Context(), logr.Discard()); err != nil {
		t.Fatalf("sweep 1: %v", err)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_velero_bsl_credential_issue", map[string]string{
		"namespace": "velero", "bsl": "default", "reason": veleroBSLCredReasonMissingSecret,
	}); !ok || v != 1 {
		t.Fatalf("sweep 1 missing_secret = (%v, %v), want (1, true)", v, ok)
	}

	// Sweep 2: transient apiserver 503 on Secret GET -> IncErrors + carries active gauge.
	cs.PrependReactor("get", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("apiserver 503")
	})
	before := testutil.QueueErrorCount(t, a.queue)
	a.seenBSL.Begin()
	a.seenBSLCred.Begin()
	if _, err := a.auditBSLs(t.Context(), logr.Discard()); err != nil {
		t.Fatalf("sweep 2: %v", err)
	}
	if delta := testutil.QueueErrorCount(t, a.queue) - before; delta != 1 {
		t.Fatalf("transient BSL cred GET IncError delta = %v, want 1", delta)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_velero_bsl_credential_issue", map[string]string{
		"namespace": "velero", "bsl": "default", "reason": veleroBSLCredReasonMissingSecret,
	}); !ok || v != 1 {
		t.Fatalf("transient BSL cred GET dropped active gauge: got (%v, %v)", v, ok)
	}

	// Sweep 3: 403 Forbidden -> skips cleanly with 0 IncError.
	cs.ReactionChain = cs.ReactionChain[1:]
	cs.PrependReactor("get", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "cloud-creds", errors.New("rbac"))
	})
	before403 := testutil.QueueErrorCount(t, a.queue)
	a.seenBSL.Begin()
	a.seenBSLCred.Begin()
	if _, err := a.auditBSLs(t.Context(), logr.Discard()); err != nil {
		t.Fatalf("sweep 3: %v", err)
	}
	if delta := testutil.QueueErrorCount(t, a.queue) - before403; delta != 0 {
		t.Fatalf("403 BSL cred GET IncError delta = %v, want 0", delta)
	}
	_ = metav1.GetOptions{}
}
