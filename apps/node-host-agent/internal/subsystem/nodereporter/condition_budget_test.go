// condition_budget_test.go — CI gate preventing unreviewed NodeCondition bloat
// plus unit tests for Tier-1 sparse condition mode (Tier-A Core, Tier-B
// active+24h tombstone eviction, NodeHealthDigest, problem_gauge parity).
package nodereporter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

const (
	// Wave 18 Tier-2 permanent NodeCondition freeze ceiling.
	// Future Wave 18+ diagnostics MUST project through NodeHealthReport Leases
	// (libs/hostkit/nodecond/health_report.go) instead of adding new permanent
	// corev1.Node conditions.
	nodeConditionDefBudget   = 95
	nodeConditionTotalBudget = 97
	tierACoreBudget          = 15
)

// TestNodeConditionBudget is the Wave 18 Tier-2 permanent freeze gate ensuring
// future Waves cannot expand the permanent NodeCondition surface past the
// frozen budget; new diagnostics must emit via NodeHealthReport Lease projection.
func TestNodeConditionBudget(t *testing.T) {
	if len(conditionOrder) > nodeConditionDefBudget {
		t.Fatalf("conditionOrder grew to %d > Wave 18 permanent freeze cap %d — project new diagnostics via NodeHealthReport Lease instead",
			len(conditionOrder), nodeConditionDefBudget)
	}
	if len(conditionDefs) > nodeConditionDefBudget {
		t.Fatalf("conditionDefs grew to %d > Wave 18 permanent freeze cap %d — project new diagnostics via NodeHealthReport Lease instead",
			len(conditionDefs), nodeConditionDefBudget)
	}
	e := fixture(t)
	total := len(conditionDefs) + len(e.r.monitors.EvalConditions())
	if total > nodeConditionTotalBudget {
		t.Fatalf("total evaluated permanent conditions = %d > Wave 18 permanent freeze cap %d — project new diagnostics via NodeHealthReport Lease instead",
			total, nodeConditionTotalBudget)
	}
	if len(tierACoreConditions) > tierACoreBudget {
		t.Fatalf("tierACoreConditions grew to %d > Wave 18 Tier-A freeze cap %d",
			len(tierACoreConditions), tierACoreBudget)
	}
	known := make(map[corev1.NodeConditionType]bool, total)
	for _, d := range conditionDefs {
		known[d.typ] = true
	}
	for _, m := range e.r.monitors.EvalConditions() {
		known[m.Type] = true
	}
	for typ := range tierACoreConditions {
		if !known[typ] {
			t.Fatalf("tierACoreConditions entry %q is not a known nodereporter condition", typ)
		}
	}
}

func TestSparseModeTierATierBTombstoneDigestAndGaugeParity(t *testing.T) {
	// Pre-populate node with kubelet Ready + third-party condition that must NEVER be touched.
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "n1"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{
					Type:               corev1.NodeReady,
					Status:             corev1.ConditionTrue,
					Reason:             "KubeletReady",
					Message:            "kubelet is posting ready status",
					LastHeartbeatTime:  metav1.NewTime(time.Unix(1_700_000_000, 0)),
					LastTransitionTime: metav1.NewTime(time.Unix(1_700_000_000, 0)),
				},
				{
					Type:               "ThirdPartyVendorHealthy",
					Status:             corev1.ConditionTrue,
					Reason:             "VendorOK",
					Message:            "preserve third-party condition",
					LastHeartbeatTime:  metav1.NewTime(time.Unix(1_700_000_000, 0)),
					LastTransitionTime: metav1.NewTime(time.Unix(1_700_000_000, 0)),
				},
			},
		},
	}
	e := fixture(t, node)
	e.now = time.Unix(1_700_000_000, 0)
	e.r.cfg.ConditionMode = ConditionModeSparse

	// Cycle 1: all latches healthy -> only 15 Tier-A Core + NodeHealthDigest + 2 preserved = 18 conditions.
	e.cycle()
	n := e.node(t)
	if got, want := len(n.Status.Conditions), len(tierACoreConditions)+3; got != want {
		t.Fatalf("sparse baseline condition count = %d, want %d", got, want)
	}
	// Third-party and Ready conditions preserved untouched.
	if c := e.cond(t, corev1.NodeReady); c.Reason != "KubeletReady" {
		t.Fatalf("Ready modified: %+v", c)
	}
	if c := e.cond(t, "ThirdPartyVendorHealthy"); c.Reason != "VendorOK" {
		t.Fatalf("third-party condition modified: %+v", c)
	}
	// Tier-B condition absent when False.
	for _, c := range n.Status.Conditions {
		if c.Type == corev1.NodeConditionType(nodecond.CPUThermalThrottled) {
			t.Fatalf("Tier-B condition %s should not be materialized while False", c.Type)
		}
	}
	// NodeHealthDigest is False with 0 active.
	digest := e.cond(t, condNodeHealthDigest)
	if digest.Status != corev1.ConditionFalse || !strings.Contains(digest.Message, "active=0/97 conditions=none") {
		t.Fatalf("digest when healthy = %+v", digest)
	}

	// Ops contract: problem_gauge MUST still emit all 97 series (including Tier-B).
	if got := e.gauge(nodecond.CPUThermalThrottled, "CPUThermalThrottledDetected"); got != 0 {
		t.Fatalf("Tier-B problem_gauge when False = %v, want 0", got)
	}

	// Cycle 2 (inside HeartbeatInterval): zero-churn.
	e.now = e.now.Add(30 * time.Second)
	e.cycle()
	if patches := e.patches(); patches != 1 {
		t.Fatalf("sparse steady-state churned: patches=%d want 1", patches)
	}

	// Cycle 3: activate a Tier-B signal (CPUThermalThrottled) -> materialized True + Digest flips True.
	e.now = e.now.Add(10 * time.Second)
	e.writeFile("state-cpu-thermal-throttled", "1700000040")
	e.cycle()
	tierB := e.cond(t, corev1.NodeConditionType(nodecond.CPUThermalThrottled))
	if tierB.Status != corev1.ConditionTrue {
		t.Fatalf("active Tier-B condition = %+v, want True", tierB)
	}
	if got := e.gauge(nodecond.CPUThermalThrottled, "CPUThermalThrottledDetected"); got != 1 {
		t.Fatalf("Tier-B problem_gauge when True = %v, want 1", got)
	}
	digest = e.cond(t, condNodeHealthDigest)
	if digest.Status != corev1.ConditionTrue || !strings.Contains(digest.Message, "active=1/97 conditions=CPUThermalThrottled") {
		t.Fatalf("digest when Tier-B active = %+v", digest)
	}

	// Cycle 4: clear Tier-B latch -> becomes False tombstone with LTT=e.now, Digest returns False.
	e.now = e.now.Add(time.Minute)
	if err := os.Remove(filepath.Join(e.dir, "state-cpu-thermal-throttled")); err != nil {
		t.Fatal(err)
	}
	e.cycle()
	tierB = e.cond(t, corev1.NodeConditionType(nodecond.CPUThermalThrottled))
	if tierB.Status != corev1.ConditionFalse || !tierB.LastTransitionTime.Time.Equal(e.now) {
		t.Fatalf("cleared Tier-B tombstone = %+v, want False at %v", tierB, e.now)
	}
	digest = e.cond(t, condNodeHealthDigest)
	if digest.Status != corev1.ConditionFalse {
		t.Fatalf("digest after clear = %+v, want False", digest)
	}

	// Cycle 5: 12h later -> tombstone STILL kept (< 24h TTL).
	e.now = e.now.Add(12 * time.Hour)
	e.cycle()
	if c := e.cond(t, corev1.NodeConditionType(nodecond.CPUThermalThrottled)); c.Status != corev1.ConditionFalse {
		t.Fatalf("tombstone at 12h = %+v, want False preserved", c)
	}

	// Cycle 6: past 24h TTL -> Tier-B tombstone is evicted from Node.status!
	e.now = e.now.Add(12*time.Hour + time.Minute)
	e.cycle()
	n = e.node(t)
	for _, c := range n.Status.Conditions {
		if c.Type == corev1.NodeConditionType(nodecond.CPUThermalThrottled) {
			t.Fatalf("expected Tier-B tombstone %s evicted after 24h TTL, still present: %+v", c.Type, c)
		}
	}
	// Ready + ThirdParty + Tier-A + Digest remain intact.
	if c := e.cond(t, "ThirdPartyVendorHealthy"); c.Reason != "VendorOK" {
		t.Fatalf("third-party condition lost after eviction: %+v", c)
	}
	if c := e.cond(t, corev1.NodeReady); c.Reason != "KubeletReady" {
		t.Fatalf("Ready lost after eviction: %+v", c)
	}
	// problem_gauge STILL emits 0 for evicted Tier-B condition.
	if got := e.gauge(nodecond.CPUThermalThrottled, "CPUThermalThrottledDetected"); got != 0 {
		t.Fatalf("Tier-B problem_gauge after eviction = %v, want 0", got)
	}
}
