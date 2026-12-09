// node_hang_precordon_test.go — coverage for the
// node-hang-precordon check (node-hang-precordon/clock-skew-precordon/kubelet-watch-wedge): cordon
// stamping, auto-uncordon, foreign-cordon safety, clock-skew fuse,
// and the expanded latch set.
package hang

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

// node-hang-precordon — a hung worker gets spec.unschedulable patched; an already-
// cordoned worker is left alone.
func TestCheckNodeHangPreCordon(t *testing.T) {
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w-hang", "KernelHungTasks", 5*time.Minute, false),
		probetest.ReadyWorkerNode("w-ok", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); res.Pass {
		t.Fatal("hung node did not fail the check")
	}
	n, err := cs.CoreV1().Nodes().Get(t.Context(), "w-hang", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !n.Spec.Unschedulable {
		t.Fatal("hung node not cordoned")
	}
	n2, err := cs.CoreV1().Nodes().Get(t.Context(), "w-ok", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if n2.Spec.Unschedulable {
		t.Fatal("healthy node cordoned")
	}
}

// node-hang-precordon — a latch that is too fresh does not trigger the cordon.
func TestCheckNodeHangPreCordonTooFresh(t *testing.T) {
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w1", "FilesystemReadOnly", time.Minute, false),
		probetest.ReadyWorkerNode("w2", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); !res.Pass {
		t.Fatalf("fresh latch failed the check: %+v", res)
	}
	n, _ := cs.CoreV1().Nodes().Get(t.Context(), "w1", metav1.GetOptions{})
	if n.Spec.Unschedulable {
		t.Fatal("fresh-latch node cordoned too early")
	}
}

// ---------------------------------------------------------------------------
// node-hang-precordon — pre-cordon annotation + auto-uncordon (clock-skew additions)
// ---------------------------------------------------------------------------

// A sustained hang latch cordons AND stamps the node so the
// auto-uncordon path can tell our cordon from a deliberate one.
func TestCheckNodeHangPreCordonStampsAnnotation(t *testing.T) {
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w-hang", "KernelHungTasks", 5*time.Minute, false),
		probetest.ReadyWorkerNode("w-ok", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); res.Pass {
		t.Fatal("hung node did not fail the check")
	}
	n, err := cs.CoreV1().Nodes().Get(t.Context(), "w-hang", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !n.Spec.Unschedulable {
		t.Fatal("hung node not cordoned")
	}
	if got := n.Annotations[nodeHangPreCordonAnno]; got != nodeHangPreCordonValue {
		t.Fatalf("pre-cordon stamp = %q, want %q", got, nodeHangPreCordonValue)
	}
}

// A stamped cordon lifts itself once every latch cleared — the
// transient-recovery / post-SNR-reboot shape.
func TestCheckNodeHangAutoUncordon(t *testing.T) {
	testutil.CleanupMetric(t, nodeHangUncordonsTotal, "w-recover")
	cs := fake.NewSimpleClientset(
		precordonedWorkerNode("w-recover", true),
		probetest.ReadyWorkerNode("w-ok", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); !res.Pass {
		t.Fatalf("cleared node must pass: %+v", res)
	}
	n, err := cs.CoreV1().Nodes().Get(t.Context(), "w-recover", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if n.Spec.Unschedulable {
		t.Fatal("cleared node still cordoned")
	}
	if _, ok := n.Annotations[nodeHangPreCordonAnno]; ok {
		t.Fatal("pre-cordon stamp not removed on uncordon")
	}
	m := probetest.FindMetric(t, "node_automation_node_hang_uncordons_total",
		map[string]string{"node": "w-recover"})
	if m == nil || m.GetCounter().GetValue() != 1 {
		t.Fatalf("uncordons_total=%v, want 1", m)
	}
}

// An unstamped cordon is never ours — kubectl cordon / NHC fencing
// must survive the sweep untouched.
func TestCheckNodeHangLeavesForeignCordon(t *testing.T) {
	foreign := probetest.ReadyWorkerNode("w-manual", "", 0, true) // unschedulable, no stamp
	cs := fake.NewSimpleClientset(foreign, probetest.ReadyWorkerNode("w-ok", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); !res.Pass {
		t.Fatalf("no latch must pass: %+v", res)
	}
	n, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-manual", metav1.GetOptions{})
	if !n.Spec.Unschedulable {
		t.Fatal("foreign cordon lifted by the auto-uncordon")
	}
}

// A latch that is True but still inside its cordon fuse keeps the
// pre-cordon — "active" for the uncordon guard is status, not age.
func TestCheckNodeHangUncordonBlockedByFreshLatch(t *testing.T) {
	n := probetest.ReadyWorkerNode("w-fresh", "FilesystemReadOnly", 30*time.Second, true)
	n.Annotations = map[string]string{
		nodeHangPreCordonAnno: nodeHangPreCordonValue,
	}
	cs := fake.NewSimpleClientset(n, probetest.ReadyWorkerNode("w-ok", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); !res.Pass {
		t.Fatalf("fresh latch must not fail the check: %+v", res)
	}
	got, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-fresh", metav1.GetOptions{})
	if !got.Spec.Unschedulable {
		t.Fatal("node uncordoned while a latch is still True")
	}
	if _, ok := got.Annotations[nodeHangPreCordonAnno]; !ok {
		t.Fatal("pre-cordon stamp removed while latch active")
	}
}

// A stamp left on a schedulable node (manual `kubectl uncordon`) is
// cleaned so a later deliberate cordon cannot inherit the
// auto-uncordon.
func TestCheckNodeHangStaleStampCleanup(t *testing.T) {
	n := precordonedWorkerNode("w-stale", false) // schedulable but still stamped
	cs := fake.NewSimpleClientset(n, probetest.ReadyWorkerNode("w-ok", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); !res.Pass {
		t.Fatalf("stale stamp must pass: %+v", res)
	}
	got, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-stale", metav1.GetOptions{})
	if got.Spec.Unschedulable {
		t.Fatal("schedulable node cordoned by stamp cleanup")
	}
	if _, ok := got.Annotations[nodeHangPreCordonAnno]; ok {
		t.Fatal("stale pre-cordon stamp not removed")
	}
}

// ---------------------------------------------------------------------------
// clock-skew-precordon — ClockUnsynchronized pre-cordon
// ---------------------------------------------------------------------------

// ClockUnsynchronized past the 10m fuse cordons with the same stamp;
// inside the fuse the NTP daemon gets its resync window.
// Keep <40% of workers affected so FleetFaultCorrelator's UpstreamNTPFault veto
// (>=2 workers and >=40%) does not suppress single-node clock skew testing.
func TestCheckNodeHangClockSkewCordon(t *testing.T) {
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w-skew", "ClockUnsynchronized", 15*time.Minute, false),
		probetest.ReadyWorkerNode("w-skew-fresh", "ClockUnsynchronized", 5*time.Minute, false),
		probetest.ReadyWorkerNode("w-ok-1", "", 0, false),
		probetest.ReadyWorkerNode("w-ok-2", "", 0, false),
		probetest.ReadyWorkerNode("w-ok-3", "", 0, false),
		probetest.ReadyWorkerNode("w-ok-4", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); res.Pass {
		t.Fatal("sustained clock skew did not fail the check")
	}
	old, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-skew", metav1.GetOptions{})
	if !old.Spec.Unschedulable ||
		old.Annotations[nodeHangPreCordonAnno] != nodeHangPreCordonValue {
		t.Fatal("sustained ClockUnsynchronized not cordoned+stamped")
	}
	fresh, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-skew-fresh", metav1.GetOptions{})
	if fresh.Spec.Unschedulable {
		t.Fatal("fresh ClockUnsynchronized cordoned inside the NTP resync window")
	}
}

// node-hang-extra-conds — ClockSkewDetected (chrony synced but >2s offset) rides
// the same 10m clock fuse as ClockUnsynchronized.
func TestCheckNodeHangClockSkewDetectedCordon(t *testing.T) {
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w-skew2", "ClockSkewDetected", 15*time.Minute, false),
		probetest.ReadyWorkerNode("w-skew2-fresh", "ClockSkewDetected", 5*time.Minute, false),
		probetest.ReadyWorkerNode("w-ok", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); res.Pass {
		t.Fatal("sustained ClockSkewDetected did not fail the check")
	}
	old, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-skew2", metav1.GetOptions{})
	if !old.Spec.Unschedulable ||
		old.Annotations[nodeHangPreCordonAnno] != nodeHangPreCordonValue {
		t.Fatal("sustained ClockSkewDetected not cordoned+stamped")
	}
	fresh, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-skew2-fresh", metav1.GetOptions{})
	if fresh.Spec.Unschedulable {
		t.Fatal("fresh ClockSkewDetected cordoned inside the resync window")
	}
}

// ---------------------------------------------------------------------------
// nodeHangConds coverage
// ---------------------------------------------------------------------------

// Every latch in nodeHangConds cordons a worker once True for
// >= nodeHangCondMinAge — same fuse as the original two.
func TestNodeHangPreCordonNewLatches(t *testing.T) {
	for i, cond := range nodeHangConds {
		name := "w-" + string(rune('a'+i))
		cs := fake.NewSimpleClientset(
			probetest.ReadyWorkerNode(name, cond, 5*time.Minute, false),
			probetest.ReadyWorkerNode("w-ok-"+string(rune('a'+i)), "", 0, false))
		p := probetest.NewDeps(cs, probetest.OpDyn())
		if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); res.Pass {
			t.Fatalf("%s latch did not fail the check", cond)
		}
		n, err := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !n.Spec.Unschedulable {
			t.Fatalf("%s node not cordoned", cond)
		}
		if got := n.Annotations[nodeHangPreCordonAnno]; got != nodeHangPreCordonValue {
			t.Fatalf("%s cordon missing pre-cordon stamp: %q", cond, got)
		}
	}
}

// ---------------------------------------------------------------------------
// InodePressure split (plan Component 2)
// ---------------------------------------------------------------------------

// InodePressure is agent-latched since inode-pressure (hostmetrics
// state-inode-pressure) and lives in both precordon sets — a
// sustained inode storm starves the node like any other latch
// (nodecond.HangPreCordonNames, gated on LastTransitionTime) and a
// frozen heartbeat on it is a dead reporter's zombie the
// condition-SWEEPER must reconcile (nodecond.HeartbeatSweptNames,
// see node_condition_sweeper_test.go).
func TestNodeHangPreCordonInodePressure(t *testing.T) {
	found := false
	for _, c := range nodeHangConds {
		if c == "InodePressure" {
			found = true
		}
	}
	if !found {
		t.Fatal("InodePressure left the precordon set")
	}
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w-inode", "InodePressure", 5*time.Minute, false),
		probetest.ReadyWorkerNode("w-ok", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); res.Pass {
		t.Fatal("sustained InodePressure did not fail the check")
	}
	n, err := cs.CoreV1().Nodes().Get(t.Context(), "w-inode", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !n.Spec.Unschedulable ||
		n.Annotations[nodeHangPreCordonAnno] != nodeHangPreCordonValue {
		t.Fatal("sustained InodePressure not cordoned+stamped")
	}
}

// ---------------------------------------------------------------------------
// Stale-heartbeat gate (2026-11-06 zombie-latch outage)
// ---------------------------------------------------------------------------

// A fused latch whose lastHeartbeatTime froze — the reporter may be
// dead and the True value a zombie — is NOT cordon evidence. This is
// the 2026-11-06 fleet shape: wedged node-host-agents left a
// ~70m-old KubeletPLEGUnhealthy latch live and precordoned half the
// workers.
func TestCheckNodeHangIgnoresStaleHeartbeat(t *testing.T) {
	stale := probetest.ReadyWorkerNode("w-zombie", "KubeletPLEGUnhealthy", 30*time.Minute, false)
	stale.Status.Conditions[1].LastHeartbeatTime =
		metav1.NewTime(time.Now().Add(-nodeHangCondHeartbeatMaxAge - time.Minute))
	cs := fake.NewSimpleClientset(stale, probetest.ReadyWorkerNode("w-ok", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); !res.Pass {
		t.Fatalf("stale-heartbeat latch must not fail the check: %+v", res)
	}
	n, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-zombie", metav1.GetOptions{})
	if n.Spec.Unschedulable {
		t.Fatal("zombie latch cordoned the node")
	}
}

// A latch with NO heartbeat at all is equally unproven — refused.
func TestCheckNodeHangIgnoresMissingHeartbeat(t *testing.T) {
	noHB := probetest.ReadyWorkerNode("w-nohb", "KernelHungTasks", 5*time.Minute, false)
	noHB.Status.Conditions[1].LastHeartbeatTime = metav1.Time{}
	cs := fake.NewSimpleClientset(noHB, probetest.ReadyWorkerNode("w-ok", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); !res.Pass {
		t.Fatalf("heartbeat-less latch must not fail the check: %+v", res)
	}
	n, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-nohb", metav1.GetOptions{})
	if n.Spec.Unschedulable {
		t.Fatal("heartbeat-less latch cordoned the node")
	}
}

// A stale latch on a second condition does not shield a live one —
// the fresh latch still cordons.
func TestCheckNodeHangStaleLatchDoesNotShieldLiveLatch(t *testing.T) {
	n := probetest.ReadyWorkerNode("w-mixed", "KernelHungTasks", 30*time.Minute, false)
	n.Status.Conditions[1].LastHeartbeatTime =
		metav1.NewTime(time.Now().Add(-nodeHangCondHeartbeatMaxAge - time.Minute))
	n.Status.Conditions = append(n.Status.Conditions, corev1.NodeCondition{
		Type:               "FilesystemReadOnly",
		Status:             corev1.ConditionTrue,
		LastTransitionTime: metav1.NewTime(time.Now().Add(-5 * time.Minute)),
		LastHeartbeatTime:  metav1.NewTime(time.Now()),
	})
	cs := fake.NewSimpleClientset(n, probetest.ReadyWorkerNode("w-ok", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); res.Pass {
		t.Fatal("a live latch beside a stale one must still fail the check")
	}
	got, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-mixed", metav1.GetOptions{})
	if !got.Spec.Unschedulable {
		t.Fatal("live latch not cordoned beside a stale one")
	}
}

// A stamped cordon stays cordoned while the latch is still True —
// even a frozen heartbeat: a dead reporter can't prove recovery, so
// the stale gate must not accidentally auto-uncordon.
func TestCheckNodeHangStaleLatchHoldsPreCordon(t *testing.T) {
	n := precordonedWorkerNode("w-held", true)
	n.Status.Conditions = append(n.Status.Conditions, corev1.NodeCondition{
		Type:               "KubeletPLEGUnhealthy",
		Status:             corev1.ConditionTrue,
		LastTransitionTime: metav1.NewTime(time.Now().Add(-30 * time.Minute)),
		LastHeartbeatTime:  metav1.NewTime(time.Now().Add(-nodeHangCondHeartbeatMaxAge - time.Minute)),
	})
	cs := fake.NewSimpleClientset(n, probetest.ReadyWorkerNode("w-ok", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); !res.Pass {
		t.Fatalf("stale latch is a warning, not a check failure: %+v", res)
	}
	got, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-held", metav1.GetOptions{})
	if !got.Spec.Unschedulable {
		t.Fatal("stale latch auto-uncordoned a possibly-hung node")
	}
	if _, ok := got.Annotations[nodeHangPreCordonAnno]; !ok {
		t.Fatal("pre-cordon stamp removed while latch still True")
	}
}

// ---------------------------------------------------------------------------
// Counter-series churn guard
// ---------------------------------------------------------------------------

// The cordon/uncordon counters must not leak {node} series on node
// churn (pool rotation): a node leaving the sweep census keeps its
// series for one sweep — a single missed list must not erase
// evidence — and loses both series on the second consecutive
// absence. Returning re-arms the absence streak.
func TestNodeHangCounterSeriesPrunedOnNodeGone(t *testing.T) {
	testutil.CleanupMetric(t, nodeHangCordonsTotal, "w-churn")
	testutil.CleanupMetric(t, nodeHangUncordonsTotal, "w-churn")

	// Sweep 1 — the sustained latch cordons w-churn: both Inc paths
	// book the node into the check's carry-forward ledger.
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w-churn", "KernelHungTasks", 5*time.Minute, false),
		probetest.ReadyWorkerNode("w-ok", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	check := NewNodeHangCheck(p)
	if res := probetest.Drive(t, t.Context(), p, check); res.Pass {
		t.Fatal("hung node did not fail the check")
	}
	if got := ptestutil.ToFloat64(nodeHangCordonsTotal.WithLabelValues("w-churn")); got != 1 {
		t.Fatalf("cordons_total = %v, want 1", got)
	}

	// Sweep 2 — the node left the cluster: first absence, series kept.
	if err := cs.CoreV1().Nodes().Delete(t.Context(), "w-churn", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if res := probetest.Drive(t, t.Context(), p, check); !res.Pass {
		t.Fatalf("node-less roster must pass: %+v", res)
	}
	if got := ptestutil.ToFloat64(nodeHangCordonsTotal.WithLabelValues("w-churn")); got != 1 {
		t.Fatalf("first absence pruned the cordon series: %v", got)
	}

	// Sweep 3 — the node object is back in its post-reboot shape
	// (stamped cordon, latch cleared): the auto-uncordon Inc's the
	// uncordon series and the sighting re-arms the streak.
	if _, err := cs.CoreV1().Nodes().Create(t.Context(),
		precordonedWorkerNode("w-churn", true), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if res := probetest.Drive(t, t.Context(), p, check); !res.Pass {
		t.Fatalf("auto-uncordon sweep must pass: %+v", res)
	}
	if got := ptestutil.ToFloat64(nodeHangUncordonsTotal.WithLabelValues("w-churn")); got != 1 {
		t.Fatalf("uncordons_total = %v, want 1", got)
	}

	// Sweep 4 — gone again: first absence carries BOTH series.
	if err := cs.CoreV1().Nodes().Delete(t.Context(), "w-churn", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if res := probetest.Drive(t, t.Context(), p, check); !res.Pass {
		t.Fatalf("node-less roster must pass: %+v", res)
	}
	if got := ptestutil.ToFloat64(nodeHangCordonsTotal.WithLabelValues("w-churn")); got != 1 {
		t.Fatalf("cordon series pruned on first absence: %v", got)
	}
	if got := ptestutil.ToFloat64(nodeHangUncordonsTotal.WithLabelValues("w-churn")); got != 1 {
		t.Fatalf("uncordon series pruned on first absence: %v", got)
	}

	// Sweep 5 — second consecutive absence: both series deleted. The
	// DeleteLabelValues bool is the absence proof (WithLabelValues
	// would silently re-create the series at 0); label-scoped on
	// w-churn because sibling tests share the registered vecs.
	if res := probetest.Drive(t, t.Context(), p, check); !res.Pass {
		t.Fatalf("node-less roster must pass: %+v", res)
	}
	if nodeHangCordonsTotal.DeleteLabelValues("w-churn") {
		t.Fatal("cordon series survived two consecutive absences")
	}
	if nodeHangUncordonsTotal.DeleteLabelValues("w-churn") {
		t.Fatal("uncordon series survived two consecutive absences")
	}
}

// precordonedWorkerNode builds a worker node carrying our pre-cordon stamp —
// unschedulable with passiontech.dev/precordoned-by=node-hang-precordon and
// no active latch (the auto-uncordon shape).
func precordonedWorkerNode(name string, unschedulable bool) *corev1.Node {
	n := probetest.ReadyWorkerNode(name, "", 0, unschedulable)
	n.Annotations = map[string]string{
		nodeHangPreCordonAnno: nodeHangPreCordonValue,
	}
	return n
}

// ---------------------------------------------------------------------------
// 35% cap — off-by-one fix (clocksource-unstable) + first-cordon exception
// ---------------------------------------------------------------------------

// Two-worker cluster: floor(0.35*2)=0, so the ratio math alone would
// block every precordon there. The FIRST cordon (cordoned == 0) is
// exempt — a hung 2-node fleet must still be precordonable — and the
// SECOND hung worker must then be capped (invariant: at most
// max(1, floor(0.35*workers)) = 1 worker cordoned after the sweep).
func TestCheckNodeHangPreCordonTwoWorkerFirstCordon(t *testing.T) {
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w-a", nodecond.KubeletPLEGUnhealthy, 5*time.Minute, false),
		probetest.ReadyWorkerNode("w-b", nodecond.KubeletPLEGUnhealthy, 5*time.Minute, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); res.Pass {
		t.Fatal("hung workers did not fail the check")
	}
	a, err := cs.CoreV1().Nodes().Get(t.Context(), "w-a", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !a.Spec.Unschedulable {
		t.Fatal("first cordon in a 2-worker cluster was blocked by the ratio cap")
	}
	b, err := cs.CoreV1().Nodes().Get(t.Context(), "w-b", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if b.Spec.Unschedulable {
		t.Fatal("second cordon in a 2-worker cluster exceeded the cap invariant (max 1)")
	}
}

// The off-by-one: at exactly the cap (3/10 workers already cordoned)
// the old pre-increment test (3/10 >= 0.35 is false) let a FOURTH
// cordon through, leaving 4/10 = 40% cordoned. The post-increment
// test blocks it. One below the cap (2/10) still cordons a third —
// landing exactly on max(1, floor(0.35*10)) = 3.
func TestCheckNodeHangPreCordonCapBoundary(t *testing.T) {
	// alreadyCordoned = foreign-cordoned workers; hungCordoned says
	// whether the hung worker may be precordoned: at the cap
	// (3/10) the old pre-increment test (3/10 >= 0.35 is false)
	// let a FOURTH cordon through, leaving 4/10 = 40% cordoned —
	// the post-increment test blocks it. One below the cap (2/10)
	// still cordons a third, landing exactly on
	// max(1, floor(0.35*10)) = 3.
	cases := []struct {
		alreadyCordoned int
		hungCordoned    bool
	}{
		{alreadyCordoned: 3, hungCordoned: false},
		{alreadyCordoned: 2, hungCordoned: true},
	}
	for _, tc := range cases {
		nodes := []corev1.Node{*probetest.ReadyWorkerNode("w-hang", "KernelHungTasks", 5*time.Minute, false)}
		for i := range tc.alreadyCordoned {
			nodes = append(nodes, *probetest.ReadyWorkerNode(fmt.Sprintf("w-manual-%d", i), "", 0, true))
		}
		for i := tc.alreadyCordoned + 1; len(nodes) < 10; i++ {
			nodes = append(nodes, *probetest.ReadyWorkerNode(fmt.Sprintf("w-ok-%d", i), "", 0, false))
		}
		objs := make([]runtime.Object, len(nodes))
		for i := range nodes {
			objs[i] = &nodes[i]
		}
		cs := fake.NewSimpleClientset(objs...)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); res.Pass {
			t.Fatalf("alreadyCordoned=%d: hung node did not fail the check", tc.alreadyCordoned)
		}
		n, err := cs.CoreV1().Nodes().Get(t.Context(), "w-hang", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if n.Spec.Unschedulable != tc.hungCordoned {
			t.Fatalf("alreadyCordoned=%d: unschedulable = %v, want %v",
				tc.alreadyCordoned, n.Spec.Unschedulable, tc.hungCordoned)
		}
		testutil.CleanupMetric(t, nodeHangCordonsTotal, "w-hang")
	}
}

// All three patch paths — uncordon, stale-stamp clear, cordon — must
// invalidate ONLY the node census: a sweep-wide InvalidateSweep here
// wiped the pod/... caches a node spec/annotation patch cannot stale,
// re-listing the whole snapshot for every later check.
func TestNodeHangPatchInvalidatesNodesOnly(t *testing.T) {
	held := precordonedWorkerNode("w-held", true)                                        // stamped + cordon, latch cleared → uncordon
	stamp := precordonedWorkerNode("w-stamp", false)                                     // stamped + schedulable → stale-stamp clear
	hung := probetest.ReadyWorkerNode("w-hang", "KernelHungTasks", 5*time.Minute, false) // live latch → cordon
	cs := fake.NewSimpleClientset(held, stamp, hung,
		probetest.PendingUnscheduledPod("apps", "witness", time.Minute, true))
	var podLists, nodeLists int
	cs.PrependReactor("list", "pods",
		func(ktesting.Action) (bool, runtime.Object, error) {
			podLists++
			return false, nil, nil
		})
	cs.PrependReactor("list", "nodes",
		func(ktesting.Action) (bool, runtime.Object, error) {
			nodeLists++
			return false, nil, nil
		})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewNodeHangCheck(p)
	sweepCtx := probefw.WithSweepSnapshot(t.Context())
	if _, err := p.AllPods(sweepCtx); err != nil {
		t.Fatal(err)
	}
	if _, err := p.AllNodes(sweepCtx); err != nil {
		t.Fatal(err)
	}
	if podLists != 1 || nodeLists != 1 {
		t.Fatalf("warm-up lists pods=%d nodes=%d, want 1/1", podLists, nodeLists)
	}
	if res := chk.Run(sweepCtx); res.Pass {
		t.Fatalf("sustained hang latch did not fail the check: %+v", res)
	}
	// Three node patches landed; re-reading the pod census must hit
	// the memoized snapshot — a sweep-wide wipe would re-LIST here.
	if _, err := p.AllPods(sweepCtx); err != nil {
		t.Fatal(err)
	}
	if podLists != 1 {
		t.Fatalf("node patches re-listed pods %d time(s) — sweep-wide wipe, want 0", podLists-1)
	}
	// The next node census is the armed direct-CS re-read carrying
	// every patch: uncordon, stamp clears, and the fresh cordon.
	fresh, err := p.AllNodes(sweepCtx)
	if err != nil {
		t.Fatal(err)
	}
	if nodeLists != 2 {
		t.Fatalf("node census reads=%d, want 2 (memo + one armed re-read)", nodeLists)
	}
	got := map[string]*corev1.Node{}
	for i := range fresh {
		got[fresh[i].Name] = &fresh[i]
	}
	if got["w-held"].Spec.Unschedulable {
		t.Fatal("post-patch census still carries the held cordon")
	}
	if _, ok := got["w-held"].Annotations[nodeHangPreCordonAnno]; ok {
		t.Fatal("post-patch census still carries the lifted stamp")
	}
	if _, ok := got["w-stamp"].Annotations[nodeHangPreCordonAnno]; ok {
		t.Fatal("post-patch census still carries the stale stamp")
	}
	if !got["w-hang"].Spec.Unschedulable {
		t.Fatal("post-patch census misses the fresh cordon")
	}
}

// ---------------------------------------------------------------------------
// Remaining Run branches — control-plane skip, clock-skew heartbeat
// gate, latch-active clock fuse, patch failures, already-cordoned skip
// ---------------------------------------------------------------------------

// Control-plane nodes are excluded from BOTH the worker count and the
// latch scan — a cp node carrying a sustained latch is never a
// precordon candidate (it runs no kubelet workload anyway).
func TestCheckNodeHangControlPlaneSkipped(t *testing.T) {
	cp := probetest.ReadyWorkerNode("w-cp", "KernelHungTasks", 5*time.Minute, false)
	cp.Labels = map[string]string{"node-role.kubernetes.io/control-plane": ""}
	cs := fake.NewSimpleClientset(cp,
		probetest.ReadyWorkerNode("w-hang", "KernelHungTasks", 5*time.Minute, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); res.Pass {
		t.Fatal("hung worker did not fail the check")
	}
	got, err := cs.CoreV1().Nodes().Get(t.Context(), "w-cp", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Spec.Unschedulable {
		t.Fatal("control-plane node cordoned — it is not a worker")
	}
	if _, ok := got.Annotations[nodeHangPreCordonAnno]; ok {
		t.Fatal("control-plane node stamped")
	}
}

// A fused clock-skew latch with a frozen heartbeat is the same zombie
// shape as the hang latches — warn, don't cordon. This exercises the
// clock-skew half of nodeHangLatch's stale reporting.
func TestCheckNodeHangClockSkewStaleHeartbeat(t *testing.T) {
	skew := probetest.ReadyWorkerNode("w-cpskew", "ClockUnsynchronized", 15*time.Minute, false)
	skew.Status.Conditions[1].LastHeartbeatTime =
		metav1.NewTime(time.Now().Add(-nodeHangCondHeartbeatMaxAge - time.Minute))
	cs := fake.NewSimpleClientset(skew, probetest.ReadyWorkerNode("w-ok", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); !res.Pass {
		t.Fatalf("stale-heartbeat clock latch must not fail the check: %+v", res)
	}
	n, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-cpskew", metav1.GetOptions{})
	if n.Spec.Unschedulable {
		t.Fatal("zombie clock latch cordoned the node")
	}
}

// nodeHangLatchActive's clock-skew half: a stamped cordon stays while
// ANY clock latch is True — here ClockSkewDetected is the only active
// condition and it is still inside its 10m fuse (not cordon evidence,
// but it IS uncordon evidence).
func TestCheckNodeHangClockLatchHoldsPreCordon(t *testing.T) {
	n := precordonedWorkerNode("w-clockheld", true)
	n.Status.Conditions = append(n.Status.Conditions, corev1.NodeCondition{
		Type:               "ClockSkewDetected",
		Status:             corev1.ConditionTrue,
		LastTransitionTime: metav1.NewTime(time.Now().Add(-30 * time.Second)),
		LastHeartbeatTime:  metav1.NewTime(time.Now()),
	})
	cs := fake.NewSimpleClientset(n, probetest.ReadyWorkerNode("w-ok", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); !res.Pass {
		t.Fatalf("fresh clock latch must not fail the check: %+v", res)
	}
	got, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-clockheld", metav1.GetOptions{})
	if !got.Spec.Unschedulable {
		t.Fatal("uncordoned while a clock latch is still True")
	}
	if _, ok := got.Annotations[nodeHangPreCordonAnno]; !ok {
		t.Fatal("pre-cordon stamp removed while clock latch active")
	}
}

// A failed node List is an Infra result — the check cannot tell
// "no hang" from "never looked".
func TestCheckNodeHangInfraError(t *testing.T) {
	cs := fake.NewSimpleClientset(probetest.ReadyWorkerNode("w-ok", "", 0, false))
	cs.PrependReactor("list", "nodes",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
	if res.Infra == nil {
		t.Fatalf("node list failure must surface as Infra, got %+v", res)
	}
}

// Patch failures are tolerated per-node: the uncordon patch error
// leaves the node cordoned+stamped and IncErrors once — the next
// sweep retries.
func TestCheckNodeHangUncordonPatchError(t *testing.T) {
	cs := fake.NewSimpleClientset(
		precordonedWorkerNode("w-held", true),
		probetest.ReadyWorkerNode("w-ok", "", 0, false))
	cs.PrependReactor("patch", "nodes",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("patch rejected")
		})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	before := testutil.QueueErrorCount(t, "cluster-health-probes")
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); !res.Pass {
		t.Fatalf("a failed uncordon must not fabricate a finding: %+v", res)
	}
	got, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-held", metav1.GetOptions{})
	if !got.Spec.Unschedulable {
		t.Fatal("uncordon reported delivered on a rejected patch")
	}
	if _, ok := got.Annotations[nodeHangPreCordonAnno]; !ok {
		t.Fatal("stamp removed although the uncordon patch failed")
	}
	if d := testutil.QueueErrorCount(t, "cluster-health-probes") - before; d != 1 {
		t.Fatalf("uncordon patch failure IncError delta = %v, want 1", d)
	}
}

// Same tolerance on the stale-stamp clear: the patch error keeps the
// stamp (a later sweep retries the cleanup) and IncErrors once.
func TestCheckNodeHangStaleStampPatchError(t *testing.T) {
	cs := fake.NewSimpleClientset(
		precordonedWorkerNode("w-stale", false),
		probetest.ReadyWorkerNode("w-ok", "", 0, false))
	cs.PrependReactor("patch", "nodes",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("patch rejected")
		})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	before := testutil.QueueErrorCount(t, "cluster-health-probes")
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); !res.Pass {
		t.Fatalf("a failed stamp clear must not fabricate a finding: %+v", res)
	}
	got, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-stale", metav1.GetOptions{})
	if _, ok := got.Annotations[nodeHangPreCordonAnno]; !ok {
		t.Fatal("stale stamp removed although the patch failed")
	}
	if d := testutil.QueueErrorCount(t, "cluster-health-probes") - before; d != 1 {
		t.Fatalf("stale-stamp patch failure IncError delta = %v, want 1", d)
	}
}

// The cordon patch itself failing leaves the node schedulable — the
// finding still reports (the latch IS live) and the error is metered.
func TestCheckNodeHangCordonPatchError(t *testing.T) {
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w-hang", "KernelHungTasks", 5*time.Minute, false),
		probetest.ReadyWorkerNode("w-ok", "", 0, false))
	cs.PrependReactor("patch", "nodes",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("patch rejected")
		})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	before := testutil.QueueErrorCount(t, "cluster-health-probes")
	res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
	if res.Pass {
		t.Fatal("live latch must still fail the check on a patch error")
	}
	got, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-hang", metav1.GetOptions{})
	if got.Spec.Unschedulable {
		t.Fatal("node cordoned although the patch was rejected")
	}
	if _, ok := got.Annotations[nodeHangPreCordonAnno]; ok {
		t.Fatal("pre-cordon stamp written although the patch was rejected")
	}
	if d := testutil.QueueErrorCount(t, "cluster-health-probes") - before; d != 1 {
		t.Fatalf("cordon patch failure IncError delta = %v, want 1", d)
	}
}

// A manually cordoned node carrying a live latch emits the finding
// but is NOT re-patched — spec.unschedulable is already true, so the
// sweep must not stack our stamp onto somebody else's cordon.
func TestCheckNodeHangSkipsAlreadyCordoned(t *testing.T) {
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w-manual-hang", "KernelHungTasks", 5*time.Minute, true),
		probetest.ReadyWorkerNode("w-ok", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
	if res.Pass {
		t.Fatal("live latch on a cordoned node must still fail the check")
	}
	if !strings.Contains(res.Why, "w-manual-hang") {
		t.Fatalf("why missing the latched node: %q", res.Why)
	}
	got, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-manual-hang", metav1.GetOptions{})
	if _, ok := got.Annotations[nodeHangPreCordonAnno]; ok {
		t.Fatal("pre-cordon stamp stacked onto a foreign cordon")
	}
}

// ---------------------------------------------------------------------------
// disk-pre-fail-precordon — DiskPreFail's own 15m fuse
// ---------------------------------------------------------------------------

// DiskPreFail rides its own 15-minute fuse — longer than the 2m hang
// fuse because a pre-fail disk often recovers (remount, controller
// reset). At 10m the node is still inside the corroboration window;
// at 20m it cordons with the same stamp.
func TestCheckNodeHangDiskPreFailCordon(t *testing.T) {
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w-disk", "DiskPreFail", 20*time.Minute, false),
		probetest.ReadyWorkerNode("w-disk-fresh", "DiskPreFail", 10*time.Minute, false),
		probetest.ReadyWorkerNode("w-ok", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); res.Pass {
		t.Fatal("sustained DiskPreFail did not fail the check")
	}
	old, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-disk", metav1.GetOptions{})
	if !old.Spec.Unschedulable ||
		old.Annotations[nodeHangPreCordonAnno] != nodeHangPreCordonValue {
		t.Fatal("sustained DiskPreFail not cordoned+stamped")
	}
	fresh, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-disk-fresh", metav1.GetOptions{})
	if fresh.Spec.Unschedulable {
		t.Fatal("DiskPreFail cordoned inside the 15m corroboration window")
	}
}

// DiskPreFail must NOT sit in nodeHangConds — its fuse differs, and
// a 2m hang-fuse membership would cordon a recoverable disk far too
// early.
func TestNodeHangDiskPreFailNotInHangSet(t *testing.T) {
	for _, c := range nodeHangConds {
		if c == "DiskPreFail" {
			t.Fatal("DiskPreFail leaked into the 2m hang fuse set")
		}
	}
	found := false
	for _, c := range nodeDiskPreFailConds {
		if c == "DiskPreFail" {
			found = true
		}
	}
	if !found {
		t.Fatal("DiskPreFail missing from nodeDiskPreFailConds")
	}
}

// A fused DiskPreFail with a frozen heartbeat is the same zombie
// shape — warn, don't cordon.
func TestCheckNodeHangDiskPreFailStaleHeartbeat(t *testing.T) {
	disk := probetest.ReadyWorkerNode("w-dzombie", "DiskPreFail", 30*time.Minute, false)
	disk.Status.Conditions[1].LastHeartbeatTime =
		metav1.NewTime(time.Now().Add(-nodeHangCondHeartbeatMaxAge - time.Minute))
	cs := fake.NewSimpleClientset(disk, probetest.ReadyWorkerNode("w-ok", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); !res.Pass {
		t.Fatalf("stale-heartbeat DiskPreFail must not fail the check: %+v", res)
	}
	n, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-dzombie", metav1.GetOptions{})
	if n.Spec.Unschedulable {
		t.Fatal("zombie DiskPreFail cordoned the node")
	}
}

// A stamped cordon stays while DiskPreFail is still True — the
// auto-uncordon guard scans the disk-pre-fail set too, so a
// recovering-then-relapsing disk cannot lose its cordon early.
func TestCheckNodeHangDiskPreFailHoldsPreCordon(t *testing.T) {
	n := precordonedWorkerNode("w-diskheld", true)
	n.Status.Conditions = append(n.Status.Conditions, corev1.NodeCondition{
		Type:               "DiskPreFail",
		Status:             corev1.ConditionTrue,
		LastTransitionTime: metav1.NewTime(time.Now().Add(-30 * time.Second)),
		LastHeartbeatTime:  metav1.NewTime(time.Now()),
	})
	cs := fake.NewSimpleClientset(n, probetest.ReadyWorkerNode("w-ok", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); !res.Pass {
		t.Fatalf("fresh DiskPreFail must not fail the check: %+v", res)
	}
	got, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-diskheld", metav1.GetOptions{})
	if !got.Spec.Unschedulable {
		t.Fatal("uncordoned while DiskPreFail is still True")
	}
	if _, ok := got.Annotations[nodeHangPreCordonAnno]; !ok {
		t.Fatal("pre-cordon stamp removed while DiskPreFail active")
	}
}

// ---------------------------------------------------------------------------
// wave self-healing conditions — HardwareCorrupted / GPUHardwareError /
// InotifyPressure ride the standard 2m hang fuse
// ---------------------------------------------------------------------------

// The three wave conditions are members of nodeHangConds and fuse at
// nodeHangCondMinAge like every other hang latch — at 5m each
// cordons; the set-membership assertion keeps a future refactor from
// silently dropping them onto a different fuse.
func TestCheckNodeHangWaveConditions(t *testing.T) {
	for _, cond := range []string{
		"HardwareCorrupted", "GPUHardwareError", "InotifyPressure",
	} {
		found := false
		for _, c := range nodeHangConds {
			if c == corev1.NodeConditionType(cond) {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s missing from nodeHangConds", cond)
		}
		name := "w-" + strings.ToLower(cond)
		cs := fake.NewSimpleClientset(
			probetest.ReadyWorkerNode(name, corev1.NodeConditionType(cond), 5*time.Minute, false),
			probetest.ReadyWorkerNode(name+"-ok", "", 0, false))
		p := probetest.NewDeps(cs, probetest.OpDyn())
		if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); res.Pass {
			t.Fatalf("%s latch did not fail the check", cond)
		}
		n, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
		if !n.Spec.Unschedulable {
			t.Fatalf("%s node not cordoned", cond)
		}
		testutil.CleanupMetric(t, nodeHangCordonsTotal, name)
	}
}

func TestCheckNodeHangYieldsToActiveLocalRemediation(t *testing.T) {
	now := time.Now()
	hungNode := func(name string) *corev1.Node {
		n := probetest.ReadyWorkerNode(name, "KernelHungTasks", 5*time.Minute, false)
		// Anchor conditions to `now` so FreezeNow clock advances match cleanly.
		for i := range n.Status.Conditions {
			if n.Status.Conditions[i].Type == "KernelHungTasks" {
				n.Status.Conditions[i].LastTransitionTime = metav1.NewTime(now.Add(-5 * time.Minute))
				n.Status.Conditions[i].LastHeartbeatTime = metav1.NewTime(now)
			}
		}
		return n
	}

	t.Run("active LocalRemediationInProgress condition defers cordon", func(t *testing.T) {
		n := hungNode("w-l1-cond")
		n.Status.Conditions = append(n.Status.Conditions, corev1.NodeCondition{
			Type:               corev1.NodeConditionType(nodecond.CondLocalRemediation),
			Status:             corev1.ConditionTrue,
			LastHeartbeatTime:  metav1.NewTime(now.Add(-time.Minute)),
			LastTransitionTime: metav1.NewTime(now.Add(-time.Minute)),
		})
		cs := fake.NewSimpleClientset(n, probetest.ReadyWorkerNode("w-ok", "", 0, false))
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewNodeHangCheck(p)
		probetest.FreezeNow(p, now)
		before := ptestutil.ToFloat64(nodeHangCordonsTotal.WithLabelValues("w-l1-cond"))

		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("sustained hang latch must still report finding while yielding to L1")
		}
		got, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-l1-cond", metav1.GetOptions{})
		if got.Spec.Unschedulable {
			t.Fatal("node cordoned while L1 LocalRemediationInProgress lease is active")
		}
		if _, ok := got.Annotations[nodeHangPreCordonAnno]; ok {
			t.Fatal("pre-cordon stamp written while yielding to L1")
		}
		if delta := ptestutil.ToFloat64(nodeHangCordonsTotal.WithLabelValues("w-l1-cond")) - before; delta != 0 {
			t.Fatalf("cordons_total delta = %v, want 0", delta)
		}
	})

	t.Run("expired LocalRemediationInProgress condition cordons normally", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			cond corev1.NodeCondition
		}{
			{"hb >= 3m", corev1.NodeCondition{
				Type:               corev1.NodeConditionType(nodecond.CondLocalRemediation),
				Status:             corev1.ConditionTrue,
				LastHeartbeatTime:  metav1.NewTime(now.Add(-nodeHangLocalRemediationLease)),
				LastTransitionTime: metav1.NewTime(now.Add(-nodeHangLocalRemediationLease)),
			}},
			{"status false", corev1.NodeCondition{
				Type:               corev1.NodeConditionType(nodecond.CondLocalRemediation),
				Status:             corev1.ConditionFalse,
				LastHeartbeatTime:  metav1.NewTime(now.Add(-time.Minute)),
				LastTransitionTime: metav1.NewTime(now.Add(-time.Minute)),
			}},
			{"zero hb", corev1.NodeCondition{
				Type:               corev1.NodeConditionType(nodecond.CondLocalRemediation),
				Status:             corev1.ConditionTrue,
				LastTransitionTime: metav1.NewTime(now.Add(-time.Minute)),
			}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				n := hungNode("w-l1-exp")
				n.Status.Conditions = append(n.Status.Conditions, tc.cond)
				cs := fake.NewSimpleClientset(n, probetest.ReadyWorkerNode("w-ok", "", 0, false))
				p := probetest.NewDeps(cs, probetest.OpDyn())
				chk := NewNodeHangCheck(p)
				probetest.FreezeNow(p, now)
				testutil.CleanupMetric(t, nodeHangCordonsTotal, "w-l1-exp")

				res := probetest.Drive(t, t.Context(), p, chk)
				if res.Pass {
					t.Fatal("sustained hang latch must fail")
				}
				got, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-l1-exp", metav1.GetOptions{})
				if !got.Spec.Unschedulable || got.Annotations[nodeHangPreCordonAnno] != nodeHangPreCordonValue {
					t.Fatal("expired/inactive L1 remediation must fall through to precordon")
				}
			})
		}
	})

	t.Run("AnnoLocalRemediationUntil active defers and expired cordons", func(t *testing.T) {
		nActive := probetest.ReadyWorkerNode("w-anno-active", nodecond.KubeletPLEGUnhealthy, 5*time.Minute, false)
		nActive.Annotations = map[string]string{
			nodecond.AnnoLocalRemediationUntil: now.Add(2 * time.Minute).UTC().Format(time.RFC3339),
		}
		nExpired := probetest.ReadyWorkerNode("w-anno-expired", nodecond.KubeletPLEGUnhealthy, 5*time.Minute, false)
		nExpired.Annotations = map[string]string{
			nodecond.AnnoLocalRemediationUntil: now.Add(-time.Second).UTC().Format(time.RFC3339),
		}
		for _, n := range []*corev1.Node{nActive, nExpired} {
			for i := range n.Status.Conditions {
				if n.Status.Conditions[i].Type == corev1.NodeConditionType(nodecond.KubeletPLEGUnhealthy) {
					n.Status.Conditions[i].LastTransitionTime = metav1.NewTime(now.Add(-5 * time.Minute))
					n.Status.Conditions[i].LastHeartbeatTime = metav1.NewTime(now)
				}
			}
		}
		cs := fake.NewSimpleClientset(
			nActive, nExpired,
			probetest.ReadyWorkerNode("w-ok1", "", 0, false),
			probetest.ReadyWorkerNode("w-ok2", "", 0, false),
			probetest.ReadyWorkerNode("w-ok3", "", 0, false),
		)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewNodeHangCheck(p)
		probetest.FreezeNow(p, now)
		testutil.CleanupMetric(t, nodeHangCordonsTotal, "w-anno-expired")

		_ = probetest.Drive(t, t.Context(), p, chk)
		gotActive, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-anno-active", metav1.GetOptions{})
		if gotActive.Spec.Unschedulable {
			t.Fatal("node with active AnnoLocalRemediationUntil was cordoned")
		}
		gotExp, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-anno-expired", metav1.GetOptions{})
		if !gotExp.Spec.Unschedulable || gotExp.Annotations[nodeHangPreCordonAnno] != nodeHangPreCordonValue {
			t.Fatal("node with expired AnnoLocalRemediationUntil was not cordoned")
		}
	})

	t.Run("yielding node does not consume 35% cap", func(t *testing.T) {
		// 3 workers total, 0 cordoned: max(1, floor(0.35*3)) = 1 cordon allowed.
		// w-a yields to L1 (alphabetically first); w-b must still be cordoned!
		nA := probetest.ReadyWorkerNode("w-a", nodecond.KubeletPLEGUnhealthy, 5*time.Minute, false)
		nB := probetest.ReadyWorkerNode("w-b", nodecond.KubeletPLEGUnhealthy, 5*time.Minute, false)
		for _, n := range []*corev1.Node{nA, nB} {
			for i := range n.Status.Conditions {
				if n.Status.Conditions[i].Type == corev1.NodeConditionType(nodecond.KubeletPLEGUnhealthy) {
					n.Status.Conditions[i].LastTransitionTime = metav1.NewTime(now.Add(-5 * time.Minute))
					n.Status.Conditions[i].LastHeartbeatTime = metav1.NewTime(now)
				}
			}
		}
		nA.Status.Conditions = append(nA.Status.Conditions, corev1.NodeCondition{
			Type:               corev1.NodeConditionType(nodecond.CondLocalRemediation),
			Status:             corev1.ConditionTrue,
			LastHeartbeatTime:  metav1.NewTime(now.Add(-time.Minute)),
			LastTransitionTime: metav1.NewTime(now.Add(-time.Minute)),
		})
		nC := probetest.ReadyWorkerNode("w-c", "", 0, false)
		cs := fake.NewSimpleClientset(nA, nB, nC)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewNodeHangCheck(p)
		probetest.FreezeNow(p, now)
		testutil.CleanupMetric(t, nodeHangCordonsTotal, "w-b")

		_ = probetest.Drive(t, t.Context(), p, chk)
		gotA, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-a", metav1.GetOptions{})
		gotB, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-b", metav1.GetOptions{})
		if gotA.Spec.Unschedulable {
			t.Fatal("yielding node w-a was cordoned")
		}
		if !gotB.Spec.Unschedulable {
			t.Fatal("node w-b was blocked from cordoning — yielding node must not consume cap")
		}
	})
}

// CiliumIPAMExhausted joins nodeHangConds (2m hang fuse): a node
// whose Cilium IPAM pool is exhausted cannot start new pods and must
// be precordoned until IPAM recovers, then auto-uncordoned once
// CiliumIPAMExhausted clears.
func TestNodeHangPreCordonCiliumIPAMExhausted(t *testing.T) {
	found := false
	for _, c := range nodeHangConds {
		if c == nodecond.CiliumIPAMExhausted {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("CiliumIPAMExhausted missing from nodeHangConds")
	}

	testutil.CleanupMetric(t, nodeHangCordonsTotal, "w-ipam")
	testutil.CleanupMetric(t, nodeHangUncordonsTotal, "w-ipam")

	// Fresh (<2m) CiliumIPAMExhausted must not cordon yet.
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w-ipam", nodecond.CiliumIPAMExhausted, time.Minute, false),
		probetest.ReadyWorkerNode("w-ok", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewNodeHangCheck(p)
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("fresh CiliumIPAMExhausted must pass: %+v", res)
	}
	n, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-ipam", metav1.GetOptions{})
	if n.Spec.Unschedulable {
		t.Fatal("fresh CiliumIPAMExhausted cordoned inside the 2m hang fuse")
	}

	// Sustained (>=2m) CiliumIPAMExhausted cordons and stamps the node.
	for i := range n.Status.Conditions {
		if n.Status.Conditions[i].Type == nodecond.CiliumIPAMExhausted {
			n.Status.Conditions[i].LastTransitionTime = metav1.NewTime(time.Now().Add(-5 * time.Minute))
			n.Status.Conditions[i].LastHeartbeatTime = metav1.NewTime(time.Now())
		}
	}
	if _, err := cs.CoreV1().Nodes().UpdateStatus(t.Context(), n, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatal("sustained CiliumIPAMExhausted did not fail the check")
	}
	n, _ = cs.CoreV1().Nodes().Get(t.Context(), "w-ipam", metav1.GetOptions{})
	if !n.Spec.Unschedulable || n.Annotations[nodeHangPreCordonAnno] != nodeHangPreCordonValue {
		t.Fatalf("sustained CiliumIPAMExhausted not cordoned+stamped: unsched=%v annos=%v",
			n.Spec.Unschedulable, n.Annotations)
	}

	// Clearing CiliumIPAMExhausted to False triggers auto-uncordon and removes the stamp.
	for i := range n.Status.Conditions {
		if n.Status.Conditions[i].Type == nodecond.CiliumIPAMExhausted {
			n.Status.Conditions[i].Status = corev1.ConditionFalse
			n.Status.Conditions[i].LastTransitionTime = metav1.NewTime(time.Now())
			n.Status.Conditions[i].LastHeartbeatTime = metav1.NewTime(time.Now())
		}
	}
	if _, err := cs.CoreV1().Nodes().UpdateStatus(t.Context(), n, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("cleared CiliumIPAMExhausted must pass: %+v", res)
	}
	n, _ = cs.CoreV1().Nodes().Get(t.Context(), "w-ipam", metav1.GetOptions{})
	if n.Spec.Unschedulable {
		t.Fatal("node stayed cordoned after CiliumIPAMExhausted cleared")
	}
	if _, ok := n.Annotations[nodeHangPreCordonAnno]; ok {
		t.Fatal("pre-cordon stamp not removed on auto-uncordon")
	}
}

// ---------------------------------------------------------------------------
// network-mount-hung-precordon — NetworkMountHung rides a 5m fuse
// ---------------------------------------------------------------------------

func TestNodeHangNetworkMountHungNotInHangSet(t *testing.T) {
	for _, c := range nodeHangConds {
		if c == nodecond.CondNetworkMountHung {
			t.Fatal("NetworkMountHung leaked into the 2m hang fuse set")
		}
	}
	found := false
	for _, c := range nodeNetworkMountHungConds {
		if c == nodecond.CondNetworkMountHung {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("NetworkMountHung missing from nodeNetworkMountHungConds")
	}
}

func TestCheckNodeHangNetworkMountHungCordonAndAutoUncordon(t *testing.T) {
	testutil.CleanupMetric(t, nodeHangCordonsTotal, "w-nfs")
	testutil.CleanupMetric(t, nodeHangUncordonsTotal, "w-nfs")

	// Sub-5m single worker does not cordon.
	csFresh := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w-nfs-fresh", nodecond.CondNetworkMountHung, 3*time.Minute, false),
		probetest.ReadyWorkerNode("w-ok", "", 0, false),
	)
	pFresh := probetest.NewDeps(csFresh, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), pFresh, NewNodeHangCheck(pFresh)); !res.Pass {
		t.Fatalf("fresh NetworkMountHung (<5m) must pass, got %+v", res)
	}
	fresh, _ := csFresh.CoreV1().Nodes().Get(t.Context(), "w-nfs-fresh", metav1.GetOptions{})
	if fresh.Spec.Unschedulable {
		t.Fatal("NetworkMountHung cordoned inside the 5m fuse window")
	}

	// >=5m single worker cordons + stamps; clearing auto-uncordons.
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w-nfs", nodecond.CondNetworkMountHung, 6*time.Minute, false),
		probetest.ReadyWorkerNode("w-ok", "", 0, false),
	)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewNodeHangCheck(p)

	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatal("sustained NetworkMountHung did not fail the check")
	}
	old, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-nfs", metav1.GetOptions{})
	if !old.Spec.Unschedulable || old.Annotations[nodeHangPreCordonAnno] != nodeHangPreCordonValue {
		t.Fatalf("sustained NetworkMountHung not cordoned+stamped: unsched=%v annos=%v", old.Spec.Unschedulable, old.Annotations)
	}

	// Clearing NetworkMountHung to False auto-uncordons w-nfs and removes the stamp.
	for i := range old.Status.Conditions {
		if old.Status.Conditions[i].Type == nodecond.CondNetworkMountHung {
			old.Status.Conditions[i].Status = corev1.ConditionFalse
			old.Status.Conditions[i].LastTransitionTime = metav1.NewTime(time.Now())
			old.Status.Conditions[i].LastHeartbeatTime = metav1.NewTime(time.Now())
		}
	}
	if _, err := cs.CoreV1().Nodes().UpdateStatus(t.Context(), old, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("cleared NetworkMountHung must pass: %+v", res)
	}
	got, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-nfs", metav1.GetOptions{})
	if got.Spec.Unschedulable {
		t.Fatal("node stayed cordoned after NetworkMountHung cleared")
	}
	if _, ok := got.Annotations[nodeHangPreCordonAnno]; ok {
		t.Fatal("pre-cordon stamp not removed on auto-uncordon")
	}
}

func TestCheckNodeHangNetworkMountHungStaleHeartbeatAndHolds(t *testing.T) {
	zombie := probetest.ReadyWorkerNode("w-nfs-zombie", nodecond.CondNetworkMountHung, 20*time.Minute, false)
	zombie.Status.Conditions[1].LastHeartbeatTime =
		metav1.NewTime(time.Now().Add(-nodeHangCondHeartbeatMaxAge - time.Minute))

	held := precordonedWorkerNode("w-nfs-held", true)
	held.Status.Conditions = append(held.Status.Conditions, corev1.NodeCondition{
		Type:               nodecond.CondNetworkMountHung,
		Status:             corev1.ConditionTrue,
		LastTransitionTime: metav1.NewTime(time.Now().Add(-30 * time.Second)),
		LastHeartbeatTime:  metav1.NewTime(time.Now()),
	})

	cs := fake.NewSimpleClientset(zombie, held, probetest.ReadyWorkerNode("w-ok", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); !res.Pass {
		t.Fatalf("stale-heartbeat + fresh held NetworkMountHung must pass: %+v", res)
	}
	gotZ, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-nfs-zombie", metav1.GetOptions{})
	if gotZ.Spec.Unschedulable {
		t.Fatal("zombie NetworkMountHung cordoned the node")
	}
	gotH, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-nfs-held", metav1.GetOptions{})
	if !gotH.Spec.Unschedulable {
		t.Fatal("uncordoned while NetworkMountHung is still True")
	}
}

func TestCheckNodeHangNetworkMountHungRatioCapAndL1Yield(t *testing.T) {
	now := time.Now()
	testutil.CleanupMetric(t, nodeHangCordonsTotal, "w-nfs-a")
	testutil.CleanupMetric(t, nodeHangCordonsTotal, "w-nfs-b")
	testutil.CleanupMetric(t, nodeHangCordonsTotal, "w-nfs-c")

	// 3 workers: max(1, floor(0.35*3)) = 1 cordon allowed.
	// w-nfs-a yields to L1 remediation; w-nfs-b cordons; w-nfs-c hits 35% cap.
	// (Use KubeletPLEGUnhealthy so FleetFaultCorrelator SharedStorageFault does not veto >=2 storage workers.)
	nA := probetest.ReadyWorkerNode("w-nfs-a", nodecond.KubeletPLEGUnhealthy, 10*time.Minute, false)
	nA.Status.Conditions = append(nA.Status.Conditions, corev1.NodeCondition{
		Type:               corev1.NodeConditionType(nodecond.CondLocalRemediation),
		Status:             corev1.ConditionTrue,
		LastHeartbeatTime:  metav1.NewTime(now.Add(-time.Minute)),
		LastTransitionTime: metav1.NewTime(now.Add(-time.Minute)),
	})
	nB := probetest.ReadyWorkerNode("w-nfs-b", nodecond.KubeletPLEGUnhealthy, 10*time.Minute, false)
	nC := probetest.ReadyWorkerNode("w-nfs-c", nodecond.KubeletPLEGUnhealthy, 10*time.Minute, false)

	cs := fake.NewSimpleClientset(nA, nB, nC)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)

	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); res.Pass {
		t.Fatal("sustained NetworkMountHung expected to fail check")
	}
	gotA, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-nfs-a", metav1.GetOptions{})
	gotB, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-nfs-b", metav1.GetOptions{})
	gotC, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-nfs-c", metav1.GetOptions{})
	if gotA.Spec.Unschedulable {
		t.Fatal("L1-remediating node w-nfs-a must yield and not cordon")
	}
	if !gotB.Spec.Unschedulable {
		t.Fatal("w-nfs-b must cordon (yielding node must not consume cap)")
	}
	if gotC.Spec.Unschedulable {
		t.Fatal("w-nfs-c must be held back by 35% max cordoned ratio cap")
	}
}

// ---------------------------------------------------------------------------
// thin-pool-precordon — StorageThinPoolPressure rides a 5m fuse
// ---------------------------------------------------------------------------

func TestNodeHangThinPoolNotInHangSet(t *testing.T) {
	condThinPool := corev1.NodeConditionType(nodecond.StorageThinPoolPressure)
	for _, c := range nodeHangConds {
		if c == condThinPool {
			t.Fatal("StorageThinPoolPressure leaked into the 2m hang fuse set")
		}
	}
	found := false
	for _, c := range nodeThinPoolConds {
		if c == condThinPool {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("StorageThinPoolPressure missing from nodeThinPoolConds")
	}
}

func TestCheckNodeHangThinPoolCordonAndAutoUncordon(t *testing.T) {
	testutil.CleanupMetric(t, nodeHangCordonsTotal, "w-tp")
	testutil.CleanupMetric(t, nodeHangUncordonsTotal, "w-tp")

	condThinPool := corev1.NodeConditionType(nodecond.StorageThinPoolPressure)
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w-tp", condThinPool, 6*time.Minute, false),
		probetest.ReadyWorkerNode("w-tp-fresh", condThinPool, 3*time.Minute, false),
		probetest.ReadyWorkerNode("w-ok", "", 0, false),
	)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewNodeHangCheck(p)

	// >=5m cordons + stamps; <5m does not cordon.
	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatal("sustained StorageThinPoolPressure did not fail the check")
	}
	old, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-tp", metav1.GetOptions{})
	if !old.Spec.Unschedulable || old.Annotations[nodeHangPreCordonAnno] != nodeHangPreCordonValue {
		t.Fatalf("sustained StorageThinPoolPressure not cordoned+stamped: unsched=%v annos=%v", old.Spec.Unschedulable, old.Annotations)
	}
	fresh, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-tp-fresh", metav1.GetOptions{})
	if fresh.Spec.Unschedulable {
		t.Fatal("StorageThinPoolPressure cordoned inside the 5m fuse window")
	}

	// Clearing StorageThinPoolPressure to False auto-uncordons w-tp and removes the stamp.
	for i := range old.Status.Conditions {
		if old.Status.Conditions[i].Type == condThinPool {
			old.Status.Conditions[i].Status = corev1.ConditionFalse
			old.Status.Conditions[i].LastTransitionTime = metav1.NewTime(time.Now())
			old.Status.Conditions[i].LastHeartbeatTime = metav1.NewTime(time.Now())
		}
	}
	if _, err := cs.CoreV1().Nodes().UpdateStatus(t.Context(), old, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("cleared StorageThinPoolPressure must pass: %+v", res)
	}
	got, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-tp", metav1.GetOptions{})
	if got.Spec.Unschedulable {
		t.Fatal("node stayed cordoned after StorageThinPoolPressure cleared")
	}
	if _, ok := got.Annotations[nodeHangPreCordonAnno]; ok {
		t.Fatal("pre-cordon stamp not removed on auto-uncordon")
	}
}

func TestCheckNodeHangThinPoolStaleHeartbeatAndHolds(t *testing.T) {
	condThinPool := corev1.NodeConditionType(nodecond.StorageThinPoolPressure)
	zombie := probetest.ReadyWorkerNode("w-tp-zombie", condThinPool, 20*time.Minute, false)
	zombie.Status.Conditions[1].LastHeartbeatTime =
		metav1.NewTime(time.Now().Add(-nodeHangCondHeartbeatMaxAge - time.Minute))

	held := precordonedWorkerNode("w-tp-held", true)
	held.Status.Conditions = append(held.Status.Conditions, corev1.NodeCondition{
		Type:               condThinPool,
		Status:             corev1.ConditionTrue,
		LastTransitionTime: metav1.NewTime(time.Now().Add(-30 * time.Second)),
		LastHeartbeatTime:  metav1.NewTime(time.Now()),
	})

	cs := fake.NewSimpleClientset(zombie, held, probetest.ReadyWorkerNode("w-ok", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p)); !res.Pass {
		t.Fatalf("stale-heartbeat + fresh held StorageThinPoolPressure must pass: %+v", res)
	}
	gotZ, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-tp-zombie", metav1.GetOptions{})
	if gotZ.Spec.Unschedulable {
		t.Fatal("zombie StorageThinPoolPressure cordoned the node")
	}
	gotH, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-tp-held", metav1.GetOptions{})
	if !gotH.Spec.Unschedulable {
		t.Fatal("uncordoned while StorageThinPoolPressure is still True")
	}
}

// ---------------------------------------------------------------------------
// storage-fabric-precordon — StorageFabricDegraded rides a 5m fuse
// ---------------------------------------------------------------------------

func TestNodeHangStorageFabricNotInHangSetAndNonCordonWave13AConds(t *testing.T) {
	condSF := corev1.NodeConditionType(nodecond.StorageFabricDegraded)
	for _, c := range nodeHangConds {
		if c == condSF {
			t.Fatal("StorageFabricDegraded leaked into the 2m hang fuse set")
		}
	}
	found := false
	for _, c := range nodeStorageFabricConds {
		if c == condSF {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("StorageFabricDegraded missing from nodeStorageFabricConds")
	}

	// Ensure RAIDArrayDegraded, CgroupFrozenWedge, and PodCgroupPidsPressure never precordon.
	for _, nonCordon := range []string{
		nodecond.RAIDArrayDegraded,
		nodecond.CgroupFrozenWedge,
		nodecond.PodCgroupPidsPressure,
	} {
		t.Run("no_precordon_"+nonCordon, func(t *testing.T) {
			cs := fake.NewSimpleClientset(
				probetest.ReadyWorkerNode("w-nc", corev1.NodeConditionType(nonCordon), 30*time.Minute, false),
				probetest.ReadyWorkerNode("w-ok", "", 0, false),
			)
			p := probetest.NewDeps(cs, probetest.OpDyn())
			res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
			if !res.Pass {
				t.Fatalf("%s must not trigger precordon, got %+v", nonCordon, res)
			}
			got, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-nc", metav1.GetOptions{})
			if got.Spec.Unschedulable {
				t.Fatalf("%s must NEVER precordon worker", nonCordon)
			}
		})
	}
}

func TestCheckNodeHangStorageFabricCordonAndAutoUncordon(t *testing.T) {
	testutil.CleanupMetric(t, nodeHangCordonsTotal, "w-sf")
	testutil.CleanupMetric(t, nodeHangUncordonsTotal, "w-sf")

	condSF := corev1.NodeConditionType(nodecond.StorageFabricDegraded)
	// Sub-5m single worker does not cordon.
	csFresh := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w-sf-fresh", condSF, 3*time.Minute, false),
		probetest.ReadyWorkerNode("w-ok-1", "", 0, false),
		probetest.ReadyWorkerNode("w-ok-2", "", 0, false),
	)
	pFresh := probetest.NewDeps(csFresh, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), pFresh, NewNodeHangCheck(pFresh)); !res.Pass {
		t.Fatalf("fresh StorageFabricDegraded (<5m) must pass, got %+v", res)
	}
	fresh, _ := csFresh.CoreV1().Nodes().Get(t.Context(), "w-sf-fresh", metav1.GetOptions{})
	if fresh.Spec.Unschedulable {
		t.Fatal("StorageFabricDegraded cordoned inside the 5m fuse window")
	}

	// >=5m single worker cordons + stamps (1 worker < SharedStorageFault >=2 threshold).
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w-sf", condSF, 6*time.Minute, false),
		probetest.ReadyWorkerNode("w-ok-1", "", 0, false),
		probetest.ReadyWorkerNode("w-ok-2", "", 0, false),
		probetest.ReadyWorkerNode("w-ok-3", "", 0, false),
	)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewNodeHangCheck(p)

	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatal("sustained StorageFabricDegraded did not fail the check")
	}
	old, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-sf", metav1.GetOptions{})
	if !old.Spec.Unschedulable || old.Annotations[nodeHangPreCordonAnno] != nodeHangPreCordonValue {
		t.Fatalf("sustained StorageFabricDegraded not cordoned+stamped: unsched=%v annos=%v", old.Spec.Unschedulable, old.Annotations)
	}

	// Clearing StorageFabricDegraded to False auto-uncordons w-sf and removes the stamp.
	for i := range old.Status.Conditions {
		if old.Status.Conditions[i].Type == condSF {
			old.Status.Conditions[i].Status = corev1.ConditionFalse
			old.Status.Conditions[i].LastTransitionTime = metav1.NewTime(time.Now())
			old.Status.Conditions[i].LastHeartbeatTime = metav1.NewTime(time.Now())
		}
	}
	if _, err := cs.CoreV1().Nodes().UpdateStatus(t.Context(), old, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}

	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("cleared StorageFabricDegraded must pass: %+v", res)
	}
	got, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-sf", metav1.GetOptions{})
	if got.Spec.Unschedulable {
		t.Fatal("node stayed cordoned after StorageFabricDegraded cleared")
	}
	if _, ok := got.Annotations[nodeHangPreCordonAnno]; ok {
		t.Fatal("pre-cordon stamp not removed on auto-uncordon")
	}
}

// P0-5: DaemonFDPressure=True triggers pre-cordon only after 5m (not 2m),
// respects the 35% fleet cap, and auto-uncordons on recovery.
func TestCheckNodeHangDaemonFDPressurePreCordonAndRecovery(t *testing.T) {
	testutil.CleanupMetric(t, nodeHangCordonsTotal, "w-fd-old")
	testutil.CleanupMetric(t, nodeHangUncordonsTotal, "w-fd-old")

	condFD := corev1.NodeConditionType(nodecond.CondDaemonFDPressure)
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w-fd-old", condFD, 6*time.Minute, false),
		probetest.ReadyWorkerNode("w-fd-fresh", condFD, 3*time.Minute, false),
		probetest.ReadyWorkerNode("w-ok-1", "", 0, false),
		probetest.ReadyWorkerNode("w-ok-2", "", 0, false),
	)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewNodeHangCheck(p)

	// >=5m cordons + stamps; <5m (3m) does not cordon; 1/4 = 25% <= 35% cap.
	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatal("sustained DaemonFDPressure did not fail the check")
	}
	old, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-fd-old", metav1.GetOptions{})
	if !old.Spec.Unschedulable || old.Annotations[nodeHangPreCordonAnno] != nodeHangPreCordonValue {
		t.Fatalf("sustained DaemonFDPressure not cordoned+stamped: unsched=%v annos=%v", old.Spec.Unschedulable, old.Annotations)
	}
	fresh, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-fd-fresh", metav1.GetOptions{})
	if fresh.Spec.Unschedulable {
		t.Fatal("DaemonFDPressure cordoned inside the 5m fuse window")
	}

	// Clearing DaemonFDPressure to False auto-uncordons w-fd-old and removes the stamp.
	for _, name := range []string{"w-fd-old", "w-fd-fresh"} {
		n, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
		for i := range n.Status.Conditions {
			if n.Status.Conditions[i].Type == condFD {
				n.Status.Conditions[i].Status = corev1.ConditionFalse
				n.Status.Conditions[i].LastTransitionTime = metav1.NewTime(time.Now())
				n.Status.Conditions[i].LastHeartbeatTime = metav1.NewTime(time.Now())
			}
		}
		if _, err := cs.CoreV1().Nodes().UpdateStatus(t.Context(), n, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("cleared DaemonFDPressure must pass: %+v", res)
	}
	got, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-fd-old", metav1.GetOptions{})
	if got.Spec.Unschedulable {
		t.Fatal("node stayed cordoned after DaemonFDPressure cleared")
	}
	if _, ok := got.Annotations[nodeHangPreCordonAnno]; ok {
		t.Fatal("pre-cordon stamp not removed on DaemonFDPressure recovery")
	}
}

func TestCheckNodeHangDaemonFDPressureRespects35PctFleetCap(t *testing.T) {
	condFD := corev1.NodeConditionType(nodecond.CondDaemonFDPressure)
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w-1", condFD, 6*time.Minute, false),
		probetest.ReadyWorkerNode("w-2", condFD, 6*time.Minute, false),
		probetest.ReadyWorkerNode("w-3", "", 0, false),
	)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewNodeHangCheck(p)

	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatal("expected check FAIL with DaemonFDPressure active")
	}
	// 1/3 = 33.3% <= 35% cap -> 1st cordoned, 2nd would be 66.7% > 35% -> blocked!
	cordoned := 0
	for _, name := range []string{"w-1", "w-2", "w-3"} {
		n, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
		if n.Spec.Unschedulable {
			cordoned++
		}
	}
	if cordoned != 1 {
		t.Fatalf("cordoned = %d, want 1 under 35%% fleet cap", cordoned)
	}
}

func TestCheckNodeHangH9UncordonGuards(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	makeStampedWorker := func(name string, taints []corev1.Taint, extraAnnos map[string]string) *corev1.Node {
		n := probetest.ReadyWorkerNode(name, "", 0, true)
		n.Annotations = map[string]string{nodeHangPreCordonAnno: nodeHangPreCordonValue}
		for k, v := range extraAnnos {
			n.Annotations[k] = v
		}
		n.Spec.Taints = taints
		return n
	}

	// 1. Fence taint blocks uncordon.
	nFence := makeStampedWorker("w-fence", []corev1.Taint{{Key: "node.kubernetes.io/out-of-service", Effect: corev1.TaintEffectNoExecute}}, nil)
	// 2. Maintenance-until annotation blocks uncordon via EvaluateCoord.
	nMaint := makeStampedWorker("w-maint", nil, map[string]string{
		nodecond.AnnoClusterMaintenanceUntil: now.Add(time.Hour).UTC().Format(time.RFC3339),
	})
	// 3. kured DaemonSet lock holding w-kured blocks uncordon.
	nKured := makeStampedWorker("w-kured", nil, nil)
	// 4. Clean cleared worker uncordon proceeds normally.
	nClear := makeStampedWorker("w-clear", nil, nil)

	kuredDS := &corev1.Node{}
	_ = kuredDS
	cs := fake.NewSimpleClientset(nFence, nMaint, nKured, nClear, &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   kuredDaemonSetNS,
			Name:        kuredDaemonSetName,
			Annotations: map[string]string{nodecond.KuredLockAnno: `{"nodeID":"w-kured"}`},
		},
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	chk := NewNodeHangCheck(p)

	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("expected Pass=true with healthy workers, got %+v", res)
	}

	for _, blocked := range []string{"w-fence", "w-maint", "w-kured"} {
		got, _ := cs.CoreV1().Nodes().Get(t.Context(), blocked, metav1.GetOptions{})
		if !got.Spec.Unschedulable {
			t.Fatalf("H9 expected %s to remain cordoned while guard active", blocked)
		}
	}
	gotClear, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-clear", metav1.GetOptions{})
	if gotClear.Spec.Unschedulable {
		t.Fatal("H9 expected clean w-clear to be uncordoned")
	}
}

func TestCheckNodeHangH7UncordonSafetyGates(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

	makeStampedWorker := func(name string, ready bool, extraAnnos map[string]string) *corev1.Node {
		var n *corev1.Node
		if ready {
			n = probetest.ReadyWorkerNode(name, "", 0, true)
		} else {
			n = testutil.Node(name, corev1.ConditionFalse, nil)
			n.Spec.Unschedulable = true
		}
		n.Annotations = map[string]string{nodeHangPreCordonAnno: nodeHangPreCordonValue}
		for k, v := range extraAnnos {
			n.Annotations[k] = v
		}
		return n
	}

	// 1. NotReady node must NOT be uncordoned even when hang latches cleared.
	nNotReady := makeStampedWorker("w-notready", false, nil)
	// 2. Node with active node-host-agent local remediation lease must NOT be uncordoned.
	nLocalRem := makeStampedWorker("w-localrem", true, map[string]string{
		nodecond.AnnoLocalRemediationUntil: now.Add(2 * time.Minute).UTC().Format(time.RFC3339),
	})
	// 3. Node with active NodeMaintenance CR must NOT be uncordoned.
	nNMO := makeStampedWorker("w-nmo", true, nil)
	// 4. Clean Ready node without locks/maintenance MUST be uncordoned.
	nClean := makeStampedWorker("w-clean", true, nil)

	nmoCR := probetest.UnstructuredObj("nodemaintenance.medik8s.io/v1beta1", "NodeMaintenance", "", "w-nmo", 1, 1)
	nmoCR.SetCreationTimestamp(metav1.NewTime(now.Add(-5 * time.Minute)))

	cs := fake.NewSimpleClientset(nNotReady, nLocalRem, nNMO, nClean)
	dyn := testutil.NewFakeDyn(testutil.DynListKinds(), nmoCR)
	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, now)
	chk := NewNodeHangCheck(p)

	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("expected Pass=true, got %+v", res)
	}

	for _, blocked := range []string{"w-notready", "w-localrem", "w-nmo"} {
		got, _ := cs.CoreV1().Nodes().Get(t.Context(), blocked, metav1.GetOptions{})
		if !got.Spec.Unschedulable {
			t.Fatalf("H7: expected %s to remain cordoned", blocked)
		}
	}
	gotClean, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-clean", metav1.GetOptions{})
	if gotClean.Spec.Unschedulable {
		t.Fatal("H7: expected clean Ready worker w-clean to be uncordoned")
	}
}

func TestNodeHangPrecordonFleetCorrelatorVetoesAndOrthogonalPassthrough(t *testing.T) {
	now := time.Now()
	condAt := func(ct string, age time.Duration, msg string) corev1.NodeCondition {
		return corev1.NodeCondition{
			Type:               corev1.NodeConditionType(ct),
			Status:             corev1.ConditionTrue,
			Message:            msg,
			LastTransitionTime: metav1.NewTime(now.Add(-age)),
			LastHeartbeatTime:  metav1.NewTime(now),
		}
	}

	t.Run("SharedStorageFault freezes KernelHungTasks and NetworkMountHung while orthogonal KubeletPLEGUnhealthy still cordons", func(t *testing.T) {
		w1 := probetest.ReadyWorkerNode("w1", nodecond.KernelHungTasks, 5*time.Minute, false)
		w1.Status.Conditions[1].Message = "wchan_class=remote_storage rpc_wait_bit"
		w2 := probetest.ReadyWorkerNode("w2", nodecond.CondNetworkMountHung, 10*time.Minute, false)
		w3 := probetest.ReadyWorkerNode("w3", nodecond.KubeletPLEGUnhealthy, 5*time.Minute, false)
		w4 := probetest.ReadyWorkerNode("w4", "", 0, false)

		cs := fake.NewSimpleClientset(w1, w2, w3, w4)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, now)
		res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
		if res.Pass {
			t.Fatal("expected FAIL due to orthogonal KubeletPLEGUnhealthy on w3")
		}
		for _, name := range []string{"w1", "w2"} {
			n, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
			if n.Spec.Unschedulable {
				t.Fatalf("SharedStorageFault must freeze precordon on %s", name)
			}
		}
		n3, _ := cs.CoreV1().Nodes().Get(t.Context(), "w3", metav1.GetOptions{})
		if !n3.Spec.Unschedulable {
			t.Fatal("orthogonal single-node KubeletPLEGUnhealthy on w3 must still cordon")
		}
	})

	t.Run("UpstreamNTPFault freezes ClockUnsynchronized while orthogonal DiskPreFail still cordons", func(t *testing.T) {
		w1 := probetest.ReadyWorkerNode("w1", nodecond.ClockUnsynchronized, 15*time.Minute, false)
		w2 := probetest.ReadyWorkerNode("w2", nodecond.ClockUnsynchronized, 15*time.Minute, false)
		w3 := probetest.ReadyWorkerNode("w3", nodecond.DiskPreFail, 20*time.Minute, false)
		w4 := probetest.ReadyWorkerNode("w4", "", 0, false)

		cs := fake.NewSimpleClientset(w1, w2, w3, w4)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, now)
		res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
		if res.Pass {
			t.Fatal("expected FAIL due to orthogonal DiskPreFail on w3")
		}
		for _, name := range []string{"w1", "w2"} {
			n, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
			if n.Spec.Unschedulable {
				t.Fatalf("UpstreamNTPFault must freeze ClockUnsynchronized cordon on %s", name)
			}
		}
		n3, _ := cs.CoreV1().Nodes().Get(t.Context(), "w3", metav1.GetOptions{})
		if !n3.Spec.Unschedulable {
			t.Fatal("orthogonal DiskPreFail on w3 must still cordon")
		}
	})

	t.Run("ZoneFault freezes cordons in degraded zone while healthy sibling zone node still cordons", func(t *testing.T) {
		za1 := probetest.ReadyWorkerNode("za-1", nodecond.KubeletPLEGUnhealthy, 5*time.Minute, false)
		za1.Labels = map[string]string{corev1.LabelTopologyZone: "az-a"}
		za2 := probetest.ReadyWorkerNode("za-2", nodecond.KubeletRuntimeStall, 5*time.Minute, false)
		za2.Labels = map[string]string{corev1.LabelTopologyZone: "az-a"}
		zb1 := probetest.ReadyWorkerNode("zb-1", "", 0, false)
		zb1.Labels = map[string]string{corev1.LabelTopologyZone: "az-b"}
		zb2 := probetest.ReadyWorkerNode("zb-2", "", 0, false)
		zb2.Labels = map[string]string{corev1.LabelTopologyZone: "az-b"}
		zb3 := probetest.ReadyWorkerNode("zb-3", "", 0, false)
		zb3.Labels = map[string]string{corev1.LabelTopologyZone: "az-b"}
		zb4 := probetest.ReadyWorkerNode("zb-4", "", 0, false)
		zb4.Labels = map[string]string{corev1.LabelTopologyZone: "az-b"}
		zb5 := probetest.ReadyWorkerNode("zb-5", "", 0, false)
		zb5.Labels = map[string]string{corev1.LabelTopologyZone: "az-b"}
		zb6 := probetest.ReadyWorkerNode("zb-6", nodecond.KernelDeadlock, 5*time.Minute, false)
		zb6.Labels = map[string]string{corev1.LabelTopologyZone: "az-b"}
		_ = condAt

		cs := fake.NewSimpleClientset(za1, za2, zb1, zb2, zb3, zb4, zb5, zb6)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, now)
		res := probetest.Drive(t, t.Context(), p, NewNodeHangCheck(p))
		if res.Pass {
			t.Fatal("expected FAIL from healthy-zone orthogonal node zb-6")
		}
		for _, name := range []string{"za-1", "za-2"} {
			n, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
			if n.Spec.Unschedulable {
				t.Fatalf("ZoneFault(az-a) must freeze precordon on %s", name)
			}
		}
		nB6, _ := cs.CoreV1().Nodes().Get(t.Context(), "zb-6", metav1.GetOptions{})
		if !nB6.Spec.Unschedulable {
			t.Fatal("orthogonal node zb-6 in healthy az-b must still cordon")
		}
	})
}

func TestNodeHangAutoUncordonRecoveryPacerWavesAndEmergencyBypass(t *testing.T) {
	t.Run("paces >=3 cleared workers in 10pct/5m alphabetical waves", func(t *testing.T) {
		now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
		var objs []runtime.Object
		// 20 workers total: 15 healthy Ready, 5 cleared precordoned (w-01..w-05).
		// Ready schedulable = 15/20 = 75% (>=50%), waveSize = ceil(20*0.10) = 2.
		for i := 1; i <= 5; i++ {
			objs = append(objs, precordonedWorkerNode(fmt.Sprintf("w-%02d", i), true))
		}
		for i := 6; i <= 20; i++ {
			objs = append(objs, probetest.ReadyWorkerNode(fmt.Sprintf("w-%02d", i), "", 0, false))
		}
		cs := fake.NewSimpleClientset(objs...)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, now)
		chk := NewNodeHangCheck(p)

		// Wave 1 (t=0): w-01, w-02 uncordoned; w-03..w-05 deferred.
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("wave 1 failed: %+v", res)
		}
		for _, name := range []string{"w-01", "w-02"} {
			n, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
			if n.Spec.Unschedulable {
				t.Fatalf("expected %s uncordoned in wave 1", name)
			}
		}
		for _, name := range []string{"w-03", "w-04", "w-05"} {
			n, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
			if !n.Spec.Unschedulable {
				t.Fatalf("expected %s deferred in wave 1", name)
			}
		}

		// Wave 2 (t=5m): w-03, w-04 uncordoned; w-05 deferred.
		probetest.FreezeNow(p, now.Add(5*time.Minute))
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("wave 2 failed: %+v", res)
		}
		for _, name := range []string{"w-03", "w-04"} {
			n, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
			if n.Spec.Unschedulable {
				t.Fatalf("expected %s uncordoned in wave 2", name)
			}
		}
		n5, _ := cs.CoreV1().Nodes().Get(t.Context(), "w-05", metav1.GetOptions{})
		if !n5.Spec.Unschedulable {
			t.Fatal("expected w-05 still deferred until wave 3")
		}

		// Wave 3 (t=10m): w-05 uncordoned.
		probetest.FreezeNow(p, now.Add(10*time.Minute))
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("wave 3 failed: %+v", res)
		}
		n5, _ = cs.CoreV1().Nodes().Get(t.Context(), "w-05", metav1.GetOptions{})
		if n5.Spec.Unschedulable {
			t.Fatal("expected w-05 uncordoned in wave 3")
		}
	})

	t.Run("emergency capacity override <50pct uncordons all immediately", func(t *testing.T) {
		now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
		var objs []runtime.Object
		// 10 workers total: 6 cleared precordoned (40% Ready schedulable < 50%).
		for i := 1; i <= 6; i++ {
			objs = append(objs, precordonedWorkerNode(fmt.Sprintf("w-%02d", i), true))
		}
		for i := 7; i <= 10; i++ {
			objs = append(objs, probetest.ReadyWorkerNode(fmt.Sprintf("w-%02d", i), "", 0, false))
		}
		cs := fake.NewSimpleClientset(objs...)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, now)
		chk := NewNodeHangCheck(p)

		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("emergency bypass sweep failed: %+v", res)
		}
		for i := 1; i <= 6; i++ {
			name := fmt.Sprintf("w-%02d", i)
			n, _ := cs.CoreV1().Nodes().Get(t.Context(), name, metav1.GetOptions{})
			if n.Spec.Unschedulable {
				t.Fatalf("expected %s uncordoned immediately under <50%% emergency capacity override", name)
			}
		}
	})
}
