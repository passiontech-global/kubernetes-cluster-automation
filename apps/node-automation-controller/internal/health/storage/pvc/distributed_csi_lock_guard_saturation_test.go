// distributed_csi_lock_guard_saturation_test.go — unit tests for Wave 19 #8
// deep Rook-Ceph & Longhorn saturation observe-only guards inside
// distributed-csi-lock-guard (verifying ZERO OSD/instance-manager bounces).
package pvc

import (
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestDistributedCSILockGuardDeepCephPromSaturationAndPGAutoStreak(t *testing.T) {
	distCSICephClusterDegradedGauge.Reset()
	t.Cleanup(distCSICephClusterDegradedGauge.Reset)

	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)

	cephCluster := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "ceph.rook.io/v1",
		"kind":       "CephCluster",
		"metadata":   map[string]any{"namespace": "rook-ceph", "name": "rook-ceph", "uid": "ceph-1"},
		"status": map[string]any{
			"ceph": map[string]any{
				"health": "HEALTH_WARN",
			},
		},
	}}
	osdPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "rook-ceph", Name: "rook-ceph-osd-0"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}

	srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		switch {
		case strings.Contains(q, "MON_CLOCK_SKEW"):
			return []probetest.PromTestSample{
				{Labels: map[string]string{"name": "MON_CLOCK_SKEW"}, Value: 1},
				{Labels: map[string]string{"name": "OSD_SLOW_OPS"}, Value: 1},
				{Labels: map[string]string{"name": "BLUESTORE_SPURIOUS_READ_ERRORS"}, Value: 1},
			}
		case strings.Contains(q, "changes(ceph_osd_up"):
			return []probetest.PromTestSample{{Labels: map[string]string{"ceph_daemon": "osd.0"}, Value: 4}}
		case strings.Contains(q, "ceph_pool_pg_num"):
			if !strings.Contains(q, "changes(ceph_pool_pg_num[1h]) >= 3") {
				t.Errorf("PG autoscaler query must use changes(ceph_pool_pg_num[1h]) >= 3, got %q", q)
			}
			return []probetest.PromTestSample{{Labels: map[string]string{"pool_id": "1"}, Value: 4}}
		case strings.Contains(q, "ceph_osd_op_r_latency_sum"):
			if strings.Contains(q, "clamp_min") {
				t.Errorf("Ceph OSD read latency query must not use clamp_min distortion, got %q", q)
			}
			return []probetest.PromTestSample{{Labels: map[string]string{"ceph_daemon": "osd.0"}, Value: 0.25}}
		default:
			return nil
		}
	})

	scheme := runtime.NewScheme()
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		distCSIGVRCephCluster:     "CephClusterList",
		k8smeta.GVRLonghornVolume: "VolumeList",
		distCSIGVRLonghornEngine:  "EngineList",
	}, cephCluster)
	cs := fake.NewSimpleClientset(osdPod)
	p := probetest.NewDeps(cs, dyn)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	chk := NewDistributedCSILockGuard(p)

	// Sweep 1 & 2: immediate deep signals fire, PG autoscaler thrash requires >=3 sweeps.
	probetest.FreezeNow(p, base)
	_ = probetest.Drive(t, t.Context(), p, chk)
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_ceph_cluster_degraded", map[string]string{
		"namespace": "rook-ceph", "cluster": "rook-ceph", "reason": distCSICephReasonPGAutoscalerThrash,
	}); ok {
		t.Fatal("pg_autoscaler_thrash must not fire on sweep 1 (<3 sweeps)")
	}
	for _, r := range []string{
		distCSICephReasonMonClockSkew,
		distCSICephReasonOSDSlowOps,
		distCSICephReasonBlueStoreError,
		distCSICephReasonOSDFlapping,
		distCSICephReasonOSDReadLatencyHigh,
	} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ceph_cluster_degraded", map[string]string{
			"namespace": "rook-ceph", "cluster": "rook-ceph", "reason": r,
		}); !ok || v != 1 {
			t.Fatalf("expected ceph degraded gauge=1 for reason %s, got (%v, %v)", r, v, ok)
		}
	}

	probetest.FreezeNow(p, base.Add(2*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	probetest.FreezeNow(p, base.Add(4*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)

	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ceph_cluster_degraded", map[string]string{
		"namespace": "rook-ceph", "cluster": "rook-ceph", "reason": distCSICephReasonPGAutoscalerThrash,
	}); !ok || v != 1 {
		t.Fatalf("expected pg_autoscaler_thrash=1 after 3 consecutive sweeps, got (%v, %v)", v, ok)
	}

	// Strictly observe-only: NEVER delete or restart Ceph OSD pods.
	for _, act := range cs.Actions() {
		if act.GetVerb() == "delete" || act.GetVerb() == "patch" || act.GetVerb() == "update" {
			t.Fatalf("unexpected mutating action %s on %s", act.GetVerb(), act.GetResource().Resource)
		}
	}
}

func TestDistributedCSILockGuardLonghornSaturationObserveOnly(t *testing.T) {
	distCSILonghornSaturationGauge.Reset()
	t.Cleanup(distCSILonghornSaturationGauge.Reset)

	base := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)

	imPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: distCSILonghornNamespace, Name: "instance-manager-abc", UID: "im-1"},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:         "instance-manager",
				RestartCount: 1,
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{
						Reason:     "OOMKilled",
						ExitCode:   137,
						FinishedAt: metav1.NewTime(base.Add(-5 * time.Minute)),
					},
				},
			}},
		},
	}
	lhMgrPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: distCSILonghornNamespace,
			Name:      "longhorn-manager-xyz",
			Labels:    map[string]string{"app": "longhorn-manager"},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name:  "longhorn-manager",
				Image: "longhornio/longhorn-manager:v1.7.2",
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	makeRebuildingVol := func(name string) *unstructured.Unstructured {
		return &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "longhorn.io/v1beta2",
			"kind":       "Volume",
			"metadata":   map[string]any{"namespace": distCSILonghornNamespace, "name": name},
			"status":     map[string]any{"robustness": "degraded", "state": "attached"},
		}}
	}
	makeEngine := func(name, specImg, curImg string, rebuilding bool) *unstructured.Unstructured {
		rs := map[string]any{}
		if rebuilding {
			rs["r1"] = map[string]any{"isRebuilding": true}
		}
		return &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "longhorn.io/v1beta2",
			"kind":       "Engine",
			"metadata":   map[string]any{"namespace": distCSILonghornNamespace, "name": name, "uid": "eng-" + name},
			"spec":       map[string]any{"image": specImg},
			"status": map[string]any{
				"currentImage":  curImg,
				"rebuildStatus": rs,
			},
		}}
	}

	srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, "instance-manager") {
			if strings.Count(q, "by (namespace, pod, container)") < 2 {
				t.Errorf("Longhorn instance-manager memory PromQL must aggregate both sides by (namespace, pod, container), got %q", q)
			}
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": distCSILonghornNamespace, "pod": "instance-manager-abc"},
				Value:  0.88,
			}}
		}
		return nil
	})

	scheme := runtime.NewScheme()
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		distCSIGVRCephCluster:     "CephClusterList",
		k8smeta.GVRLonghornVolume: "VolumeList",
		distCSIGVRLonghornEngine:  "EngineList",
	},
		makeRebuildingVol("pvc-1"), makeRebuildingVol("pvc-2"), makeRebuildingVol("pvc-3"),
		makeEngine("pvc-1-e", "longhornio/longhorn-engine:v1.7.2", "longhornio/longhorn-engine:v1.6.0", true),
		makeEngine("pvc-2-e", "longhornio/longhorn-engine:v1.7.2", "longhornio/longhorn-engine:v1.7.2", true),
		makeEngine("pvc-3-e", "longhornio/longhorn-engine:v1.7.2", "longhornio/longhorn-engine:v1.7.2", true),
	)
	cs := fake.NewSimpleClientset(imPod, lhMgrPod)
	p := probetest.NewDeps(cs, dyn)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	probetest.FreezeNow(p, base)

	res := probetest.Drive(t, t.Context(), p, NewDistributedCSILockGuard(p))
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on Longhorn saturation, got %+v", res)
	}

	for _, want := range []struct{ target, reason string }{
		{"instance-manager-abc", distCSILonghornReasonIMOOM},
		{"instance-manager-abc", distCSILonghornReasonIMMemHigh},
		{"cluster", distCSILonghornReasonRebuildSat},
		{"pvc-1-e", distCSILonghornReasonEngineSkew},
	} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_longhorn_saturation", map[string]string{
			"namespace": distCSILonghornNamespace, "target": want.target, "reason": want.reason,
		}); !ok || v != 1 {
			t.Fatalf("expected longhorn saturation gauge=1 for %+v, got (%v, %v)", want, v, ok)
		}
	}

	// Strictly observe-only: NEVER bounce/delete instance-manager pods!
	for _, act := range cs.Actions() {
		if act.GetVerb() == "delete" || act.GetVerb() == "patch" || act.GetVerb() == "update" {
			t.Fatalf("MUST NEVER mutate or bounce Longhorn pods, got %s on %s", act.GetVerb(), act.GetResource().Resource)
		}
	}
}

func TestDistributedCSILockGuardLonghornEngine403CarriesActiveGauges(t *testing.T) {
	distCSILonghornSaturationGauge.Reset()
	t.Cleanup(distCSILonghornSaturationGauge.Reset)

	base := time.Date(2026, 12, 27, 13, 0, 0, 0, time.UTC)
	eng := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "longhorn.io/v1beta2",
		"kind":       "Engine",
		"metadata":   map[string]any{"namespace": distCSILonghornNamespace, "name": "pvc-1-e", "uid": "eng-1"},
		"spec":       map[string]any{"image": "longhornio/longhorn-engine:v1.7.2"},
		"status":     map[string]any{"currentImage": "longhornio/longhorn-engine:v1.6.0"},
	}}
	scheme := runtime.NewScheme()
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		distCSIGVRCephCluster:     "CephClusterList",
		k8smeta.GVRLonghornVolume: "VolumeList",
		distCSIGVRLonghornEngine:  "EngineList",
	}, eng)
	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	chk := NewDistributedCSILockGuard(p)

	// Sweep 1: engine image skew emits gauge=1.
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass {
		t.Fatalf("sweep 1 expected FAIL on engine image skew, got %+v", res1)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_longhorn_saturation", map[string]string{
		"namespace": distCSILonghornNamespace, "target": "pvc-1-e", "reason": distCSILonghornReasonEngineSkew,
	}); !ok || v != 1 {
		t.Fatalf("sweep 1 gauge = (%v, %v), want (1, true)", v, ok)
	}

	// Sweep 2: transient 403 Forbidden listing Longhorn Engines must carry the active gauge!
	dyn.PrependReactor("list", "engines", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "longhorn.io", Resource: "engines"}, "", nil)
	})
	probetest.FreezeNow(p, base.Add(2*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass {
		t.Fatalf("sweep 2 expected carried FAIL on 403 Forbidden listing Longhorn engines, got %+v", res2)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_longhorn_saturation", map[string]string{
		"namespace": distCSILonghornNamespace, "target": "pvc-1-e", "reason": distCSILonghornReasonEngineSkew,
	}); !ok || v != 1 {
		t.Fatalf("sweep 2 active engine_image_skew gauge was pruned on 403 Forbidden: got (%v, %v), want (1, true)", v, ok)
	}
}
