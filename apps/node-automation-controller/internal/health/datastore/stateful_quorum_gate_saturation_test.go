// stateful_quorum_gate_saturation_test.go — unit tests for Wave 19 #8
// Rook-Ceph deep saturation & Longhorn instance-manager OOM drain veto
// inside stateful-quorum-maintenance-gate.
package datastore

import (
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestStatefulQuorumGateVetoesDrainOnCephPromSaturationAndLonghornOOM(t *testing.T) {
	resetStatefulQuorumGauges(t)

	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	cephCRD := crdMarker("ceph.rook.io", "cephclusters", "CephCluster")
	lhCRD := crdMarker("longhorn.io", "volumes", "Volume")

	cephCluster := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "ceph.rook.io/v1",
		"kind":       "CephCluster",
		"metadata":   map[string]any{"namespace": "rook-ceph", "name": "rook-ceph"},
		"status": map[string]any{
			"ceph": map[string]any{
				"health": "HEALTH_OK", // PromQL deep saturation must still veto drain!
			},
		},
	}}
	lhVol := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "longhorn.io/v1beta2",
		"kind":       "Volume",
		"metadata":   map[string]any{"namespace": "longhorn-system", "name": "vol-1"},
		"status": map[string]any{
			"state":      "attached",
			"robustness": "healthy", // Healthy volume, but instance-manager OOMKilled must veto drain!
		},
	}}
	imPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "longhorn-system", Name: "instance-manager-r-123"},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:         "instance-manager",
				RestartCount: 2,
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{
						Reason:     "OOMKilled",
						ExitCode:   137,
						FinishedAt: metav1.NewTime(base.Add(-10 * time.Minute)),
					},
				},
			}},
		},
	}

	srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, "MON_CLOCK_SKEW") {
			// Include external K8s `cluster="prod-eu"` label (distinct from CephCluster CR name "rook-ceph")
			// to prove the drain veto still fires without cluster-label mismatch!
			return []probetest.PromTestSample{{
				Labels: map[string]string{
					"namespace": "rook-ceph",
					"cluster":   "prod-eu",
					"name":      "OSD_SLOW_OPS",
				},
				Value: 1,
			}}
		}
		if strings.Contains(q, "ceph_osd_op_r_latency_sum") && strings.Contains(q, "clamp_min") {
			t.Errorf("Ceph OSD read latency PromQL must not use clamp_min, got %q", q)
		}
		return nil
	})

	cs := fake.NewSimpleClientset(makeStatefulCPNode("cp-1", false), imPod)
	dyn := statefulQuorumTestDyn(cephCRD, lhCRD, cephCluster, lhVol)
	p := probetest.NewDeps(cs, dyn)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	probetest.FreezeNow(p, base)

	res := probetest.Drive(t, t.Context(), p, NewStatefulQuorumGate(p))
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected drain veto FAIL on Ceph saturation & Longhorn OOM, got %+v", res)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_stateful_drain_safe", map[string]string{
		"engine": "rook-ceph", "namespace": "rook-ceph", "cluster": "rook-ceph",
	}); !ok || v != 0 {
		t.Fatalf("expected CephCluster drain_safe=0 veto, got (%v, %v)", v, ok)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_stateful_drain_safe", map[string]string{
		"engine": "longhorn", "namespace": "longhorn-system", "cluster": "instance-manager-r-123",
	}); !ok || v != 0 {
		t.Fatalf("expected Longhorn instance-manager drain_safe=0 veto on OOM, got (%v, %v)", v, ok)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_cluster_stateful_drain_safe", nil); !ok || v != 0 {
		t.Fatalf("expected cluster_stateful_drain_safe=0 veto, got (%v, %v)", v, ok)
	}
}
