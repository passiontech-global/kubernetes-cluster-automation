package pvc

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func makeZoneBoundPodPVCAndPV(ns, podName, pvcName, pvName, zone string, scheduledAt time.Time, tolerations ...corev1.Toleration) (*corev1.Pod, *corev1.PersistentVolumeClaim, *corev1.PersistentVolume) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: podName},
		Spec: corev1.PodSpec{
			Tolerations: tolerations,
			Volumes: []corev1.Volume{{
				Name: "data",
				VolumeSource: corev1.VolumeSource{
					PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: pvcName},
				},
			}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			Conditions: []corev1.PodCondition{{
				Type:               corev1.PodScheduled,
				Status:             corev1.ConditionFalse,
				Reason:             "Unschedulable",
				Message:            "0/3 nodes are available: 3 node(s) had volume node affinity conflict.",
				LastTransitionTime: metav1.NewTime(scheduledAt),
			}},
		},
	}
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: pvcName},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: pvName},
		Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	pv := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: pvName},
		Spec: corev1.PersistentVolumeSpec{
			NodeAffinity: &corev1.VolumeNodeAffinity{
				Required: &corev1.NodeSelector{
					NodeSelectorTerms: []corev1.NodeSelectorTerm{{
						MatchExpressions: []corev1.NodeSelectorRequirement{{
							Key:      corev1.LabelTopologyZone,
							Operator: corev1.NodeSelectorOpIn,
							Values:   []string{zone},
						}},
					}},
				},
			},
		},
	}
	return pod, pvc, pv
}

func TestPVCLifecycleGuard_PVZoneAffinityStranding(t *testing.T) {
	t.Cleanup(func() { pvZoneAffinityStrandedGauge.Reset() })
	base := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	t.Run("classifies zone_zero_nodes, zone_all_cordoned, and node_taint_mismatch", func(t *testing.T) {
		pvZoneAffinityStrandedGauge.Reset()
		stuckAt := base.Add(-15 * time.Minute)

		podZero, pvcZero, pvZero := makeZoneBoundPodPVCAndPV("apps", "db-zero-0", "data-zero", "pv-zero", "us-east-1z", stuckAt)
		podCord, pvcCord, pvCord := makeZoneBoundPodPVCAndPV("apps", "db-cord-0", "data-cord", "pv-cord", "us-east-1b", stuckAt)
		podTaint, pvcTaint, pvTaint := makeZoneBoundPodPVCAndPV("apps", "db-taint-0", "data-taint", "pv-taint", "us-east-1c", stuckAt)
		podFresh, pvcFresh, pvFresh := makeZoneBoundPodPVCAndPV("apps", "db-fresh-0", "data-fresh", "pv-fresh", "us-east-1z", base.Add(-5*time.Minute))

		cordonedNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "n-1b", Labels: map[string]string{corev1.LabelTopologyZone: "us-east-1b"}},
			Spec:       corev1.NodeSpec{Unschedulable: true},
		}
		taintedNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "n-1c", Labels: map[string]string{corev1.LabelTopologyZone: "us-east-1c"}},
			Spec: corev1.NodeSpec{
				Taints: []corev1.Taint{{Key: "dedicated", Value: "gpu", Effect: corev1.TaintEffectNoSchedule}},
			},
		}

		cs := fake.NewSimpleClientset(
			podZero, pvcZero, pvZero,
			podCord, pvcCord, pvCord,
			podTaint, pvcTaint, pvTaint,
			podFresh, pvcFresh, pvFresh,
			cordonedNode, taintedNode,
		)
		p := probetest.NewCheckProber(cs, testutil.NewDynamicClient(), NewPVCLifecycleGuardCheck)
		probetest.FreezeNow(p.Deps, base)
		chk := probetest.MustCheck[*pvcLifecycleGuardCheck](t, p)

		res := probetest.RunCheck(t.Context(), p.Deps, chk)
		if res.Pass {
			t.Fatalf("expected FAIL for stranded PV zone affinity pods, got %+v", res)
		}

		for _, tc := range []struct{ pod, pv, zone, reason string }{
			{"db-zero-0", "pv-zero", "us-east-1z", pvZoneReasonZeroNodes},
			{"db-cord-0", "pv-cord", "us-east-1b", pvZoneReasonAllCordoned},
			{"db-taint-0", "pv-taint", "us-east-1c", pvZoneReasonTaintMismatch},
		} {
			val, ok := testutil.GaugeSeriesValue(t, "node_automation_pv_zone_affinity_stranded",
				map[string]string{"namespace": "apps", "pod": tc.pod, "pv": tc.pv, "zone": tc.zone, "reason": tc.reason})
			if !ok || val != 1 {
				t.Fatalf("expected gauge=1 for %+v, got (%v, %v)", tc, val, ok)
			}
		}
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_pv_zone_affinity_stranded",
			map[string]string{"namespace": "apps", "pod": "db-fresh-0", "pv": "pv-fresh", "zone": "us-east-1z", "reason": pvZoneReasonZeroNodes}); ok {
			t.Fatal("fresh <10m pending pod must not be flagged")
		}
	})
}
