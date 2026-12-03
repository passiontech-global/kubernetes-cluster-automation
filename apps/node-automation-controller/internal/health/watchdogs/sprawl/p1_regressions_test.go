// p1_regressions_test.go — regression coverage for sprawl GC budget-exhausted findings.
package sprawl

import (
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestSprawlBudgetExhaustedDoesNotClaimGCd(t *testing.T) {
	// Fill the 20-delete per-sweep orphanBudget with 20 orphaned VulnerabilityReports,
	// plus 1 completed AnalysisRun that will hit orphanBudget <= 0.
	var objs []metav1.Object
	dyn := sprawlDyn()
	for i := range sprawlMaxOrphanDeletes {
		name := fmtName("vr-orphan", i)
		r := sprawlReport(k8smeta.GVRVulnerabilityReport, "VulnerabilityReport",
			"apps", name, 3*time.Hour, sprawlOwner("ReplicaSet", "gone-rs"))
		if _, err := dyn.Resource(k8smeta.GVRVulnerabilityReport).Namespace("apps").Create(t.Context(), r, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	_ = objs
	ar := testutil.Unstructured(k8smeta.GVRArgoAnalysisRun.GroupVersion().WithKind("AnalysisRun"), "apps", "ar-done", map[string]any{
		"status": map[string]any{"phase": "Successful"},
	})
	ar.SetCreationTimestamp(metav1.NewTime(time.Now().Add(-3 * time.Hour)))
	if _, err := dyn.Resource(k8smeta.GVRArgoAnalysisRun).Namespace("apps").Create(t.Context(), ar, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}

	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, dyn)
	chk := NewAPIObjectSprawlReportGCCheck(p).(*apiObjectSprawlReportGCCheck)
	res := probetest.Drive(t, t.Context(), p, chk)
	if strings.Contains(res.Why, "completed analysisruns GC'd") {
		t.Fatalf("exhausted orphanBudget must not falsely report analysisruns GC'd, got %q", res.Why)
	}
	if !strings.Contains(res.Why, "pending GC (budget exhausted)") {
		t.Fatalf("expected budget-exhausted finding for uncollected analysisrun, got %q", res.Why)
	}
}

func fmtName(prefix string, i int) string {
	return prefix + "-" + string(rune('a'+i/26)) + string(rune('a'+i%26))
}
