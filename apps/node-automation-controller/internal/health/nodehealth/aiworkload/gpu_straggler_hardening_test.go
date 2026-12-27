package aiworkload

import (
	"errors"
	"testing"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestGPUDCGMPartialPromQLFailureCarriesMetricsStaleGauge(t *testing.T) {
	gpuDCGMExporterStaleGauge.Reset()
	t.Cleanup(gpuDCGMExporterStaleGauge.Reset)

	base := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	gpuNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "gpu-w1"},
		Status: corev1.NodeStatus{
			Conditions:  []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Allocatable: corev1.ResourceList{gpuResourceNvidia: resource.MustParse("1")},
		},
	}
	cs := fake.NewSimpleClientset(gpuNode)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(d, base)

	c := &gpuFleetStragglerGuardCheck{}
	nodeByName := map[string]*corev1.Node{"gpu-w1": gpuNode}

	var rep1, sum1 probefw.SweepReport
	c.evaluateDCGMExporterStaleness(t.Context(), d, logr.Discard(), base, nil, nodeByName, nil, nil,
		true, nil, nil,
		[]promq.Sample{{Metric: map[string]string{"node": "gpu-w1"}, Value: 600}}, nil,
		&rep1, &sum1, nil)
	rep1.Close(&c.dcgmStaleEmitted, gpuDCGMExporterStaleGauge.DeleteLabelValues)
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_gpu_dcgm_exporter_stale", map[string]string{
		"node": "gpu-w1", "reason": gpuDCGMReasonMetricsStale,
	}); !ok || v != 1 {
		t.Fatalf("expected metrics_stale=1 on sweep 1, got (%v, %v)", v, ok)
	}

	var rep2, sum2 probefw.SweepReport
	c.evaluateDCGMExporterStaleness(t.Context(), d, logr.Discard(), base.Add(5*time.Minute), nil, nodeByName, nil, nil,
		true, nil, nil,
		nil, errors.New("promql timeout"),
		&rep2, &sum2, nil)
	rep2.Close(&c.dcgmStaleEmitted, gpuDCGMExporterStaleGauge.DeleteLabelValues)
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_gpu_dcgm_exporter_stale", map[string]string{
		"node": "gpu-w1", "reason": gpuDCGMReasonMetricsStale,
	}); !ok || v != 1 {
		t.Fatalf("partial PromQL failure MUST carry active metrics_stale=1, got (%v, %v)", v, ok)
	}
}

func TestGPUStragglerTaint403SuppressesIncError(t *testing.T) {
	base := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	gpuNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "gpu-w1"},
		Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	cs := fake.NewSimpleClientset(gpuNode)
	cs.PrependReactor("patch", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, "gpu-w1", nil)
	})
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Name = "test-gpu-403"
	probetest.FreezeNow(d, base)
	before := testutil.QueueErrorCount(t, d.Name)

	reconcileStragglerTaints(t.Context(), d, logr.Discard(), base,
		[]corev1.Node{*gpuNode}, map[string]*corev1.Node{"gpu-w1": gpuNode},
		map[string]map[string]string{"gpu-w1": {"thermal_throttle": "hot"}},
		nil, nil, false, true, false)

	after := testutil.QueueErrorCount(t, d.Name)
	if after != before {
		t.Fatalf("403 node taint must NOT call IncError, got delta=%v", after-before)
	}
}

func TestWorkflowComputeGuardBuildPlaneRolloutPersistenceAndBenignDeleteRaces(t *testing.T) {
	metrics.BuildPlaneDegraded.Reset()
	t.Cleanup(metrics.BuildPlaneDegraded.Reset)

	base := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	bkPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ci", Name: "buildkitd-0", CreationTimestamp: metav1.NewTime(base.Add(-1 * time.Minute))},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "buildkitd"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
	}
	bkDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ci", Name: "buildkitd", Generation: 2},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(3))},
		Status: appsv1.DeploymentStatus{
			ObservedGeneration: 2,
			UpdatedReplicas:    2,
			ReadyReplicas:      2,
			Conditions: []appsv1.DeploymentCondition{{
				Type:           appsv1.DeploymentProgressing,
				Status:         corev1.ConditionTrue,
				Reason:         "ReplicaSetUpdated",
				LastUpdateTime: metav1.NewTime(base.Add(-1 * time.Minute)),
			}},
		},
	}
	cs := fake.NewSimpleClientset(bkPod, bkDep)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(d, base)
	chk := NewWorkflowComputeGuardCheck(d)

	// Sweep 1 during active rollout -> suppressed while inside 5m persistence window.
	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
		t.Fatalf("expected active buildkitd rollout inside 5m persistence window to PASS, got %+v", res)
	}
	// Sweep 2 after 6m persistence -> flags ready_shortfall.
	probetest.FreezeNow(d, base.Add(6*time.Minute))
	if res := probetest.Drive(t, t.Context(), d, chk); res.Pass {
		t.Fatal("expected buildkitd rollout stuck >5m to FAIL with ready_shortfall")
	}

	// Verify 404/409 delete race on orphan executor pod does NOT call IncError.
	orphanPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "batch", Name: "spark-exec-1", UID: "pod-1"}}
	csDel := fake.NewSimpleClientset(orphanPod)
	csDel.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Resource: "pods"}, "spark-exec-1")
	})
	dDel := probetest.NewDeps(csDel, probetest.OpDyn())
	dDel.Name = "test-wfcomp-404"
	before := testutil.QueueErrorCount(t, dDel.Name)
	deleteOrphanExecutorPods(t.Context(), dDel, logr.Discard(), base, []wfCompOrphanPodCand{{pod: orphanPod, ownerNS: "batch", ownerName: "job"}})
	if after := testutil.QueueErrorCount(t, dDel.Name); after != before {
		t.Fatalf("404 delete race must NOT call IncError, got delta=%v", after-before)
	}
}
