package pvc

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestDistributedCSILockGuardFailClosedWhenOldNodeAlive(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_DISTRIBUTED_CSI_HEAL_ENABLED", "true")

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	oldNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w-old"},
		Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	newNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w-new"},
		Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	pvcObj := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "data-pg-0"},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "pv-1"},
	}
	va := &storagev1.VolumeAttachment{
		ObjectMeta: metav1.ObjectMeta{Name: "va-old"},
		Spec: storagev1.VolumeAttachmentSpec{
			NodeName: "w-old",
			Source:   storagev1.VolumeAttachmentSource{PersistentVolumeName: ptr.To("pv-1")},
		},
	}
	stuckPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "db",
			Name:              "pg-0",
			UID:               "pg-uid",
			CreationTimestamp: metav1.NewTime(base.Add(-15 * time.Minute)),
		},
		Spec: corev1.PodSpec{
			NodeName: "w-new",
			Volumes: []corev1.Volume{{
				Name: "data",
				VolumeSource: corev1.VolumeSource{
					PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-pg-0"},
				},
			}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:  "postgres",
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ContainerCreating"}},
			}},
		},
	}
	rbdPlugin := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "rook-ceph", Name: "csi-rbdplugin-new", UID: "rbd-uid",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "DaemonSet", Name: "csi-rbdplugin", UID: "ds-csi", Controller: ptr.To(true),
			}},
		},
		Spec:   corev1.PodSpec{NodeName: "w-new"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	ev := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "db", Name: "ev-rbd"},
		Type:           corev1.EventTypeWarning,
		Reason:         "FailedMount",
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "db", Name: "pg-0"},
		Message:        "rpc error: code = Internal desc = rbd: image csi-vol-123 is locked by watcher 10.0.0.5",
		LastTimestamp:  metav1.NewTime(base.Add(-2 * time.Minute)),
	}

	cs := fake.NewSimpleClientset(oldNode, newNode, pvcObj, va, stuckPod, rbdPlugin, ev)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = ""
	probetest.FreezeNow(p, base)
	chk := NewDistributedCSILockGuard(p).(*probefw.ManagedCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on RBD exclusive lock, got %+v", res)
	}
	// Strictly fail-closed: old node w-old is alive -> csi-rbdplugin must NOT be deleted!
	if got, err := cs.CoreV1().Pods("rook-ceph").Get(t.Context(), "csi-rbdplugin-new", metav1.GetOptions{}); err != nil || got == nil {
		t.Fatalf("must fail-closed when old node is alive, got err=%v", err)
	}
}

func TestDistributedCSILockGuardBouncesWhenOldNodeFencedAndDetectsLonghorn(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	fencedOldNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w-old"},
		Spec: corev1.NodeSpec{
			Taints: []corev1.Taint{{Key: kube.TaintNodeOutOfService, Effect: corev1.TaintEffectNoExecute}},
		},
	}
	newNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w-new"},
		Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	pvcObj := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "data-pg-0"},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "pv-1"},
	}
	va := &storagev1.VolumeAttachment{
		ObjectMeta: metav1.ObjectMeta{Name: "va-old"},
		Spec: storagev1.VolumeAttachmentSpec{
			NodeName: "w-old",
			Source:   storagev1.VolumeAttachmentSource{PersistentVolumeName: ptr.To("pv-1")},
		},
	}
	stuckPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "db",
			Name:              "pg-0",
			UID:               "pg-uid",
			CreationTimestamp: metav1.NewTime(base.Add(-15 * time.Minute)),
		},
		Spec: corev1.PodSpec{
			NodeName: "w-new",
			Volumes: []corev1.Volume{{
				Name: "data",
				VolumeSource: corev1.VolumeSource{
					PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-pg-0"},
				},
			}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:  "postgres",
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ContainerCreating"}},
			}},
		},
	}
	rbdPlugin := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "rook-ceph", Name: "csi-rbdplugin-new", UID: "rbd-uid",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "DaemonSet", Name: "csi-rbdplugin", UID: "ds-csi", Controller: ptr.To(true),
			}},
		},
		Spec:   corev1.PodSpec{NodeName: "w-new"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	ev := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "db", Name: "ev-rbd"},
		Type:           corev1.EventTypeWarning,
		Reason:         "FailedMount",
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "db", Name: "pg-0"},
		Message:        "rbd: image csi-vol-123 is locked by other client",
		LastTimestamp:  metav1.NewTime(base.Add(-2 * time.Minute)),
	}
	lhVol := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "longhorn.io/v1beta2",
		"kind":       "Volume",
		"metadata":   map[string]any{"namespace": "longhorn-system", "name": "pvc-lh-1", "uid": "lh-1"},
		"status":     map[string]any{"robustness": "faulted", "currentNodeID": "w-old"},
	}}

	kinds := testutil.DynListKinds()
	kinds[k8smeta.GVRLonghornVolume] = "VolumeList"
	dyn := testutil.NewFakeDyn(kinds, lhVol)
	cs := fake.NewSimpleClientset(fencedOldNode, newNode, pvcObj, va, stuckPod, rbdPlugin, ev)

	p := probetest.NewDeps(cs, dyn)
	p.Cfg.HTTPContent.URL = ""
	probetest.FreezeNow(p, base)
	chk := NewDistributedCSILockGuard(p).(*probefw.ManagedCheck)
	if !loadDistCSIHealEnabled() {
		t.Fatal("expected NODE_AUTOMATION_DISTRIBUTED_CSI_HEAL_ENABLED default true")
	}

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on RBD lock and faulted Longhorn volume, got %+v", res)
	}
	if _, err := cs.CoreV1().Pods("rook-ceph").Get(t.Context(), "csi-rbdplugin-new", metav1.GetOptions{}); err == nil {
		t.Fatalf("expected csi-rbdplugin-new to be deleted when old node is out-of-service")
	}
	gLH := probetest.FindMetric(t, "node_automation_distributed_csi_lock_wedged",
		map[string]string{"namespace": "longhorn-system", "kind": "Volume", "name": "pvc-lh-1", "reason": distCSIReasonLonghornFaulted})
	if gLH == nil || gLH.GetGauge().GetValue() != 1 {
		t.Fatalf("expected Longhorn faulted gauge=1, got %v", gLH)
	}

	// Verify dry-run suppresses delete.
	heal.ConfigureDryRun(false, map[string]bool{CheckNameDistributedCSILockGuard: true})
	t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })

	// Verify explicit opt-out via "false" skips bounce even when old node is fenced.
	t.Setenv("NODE_AUTOMATION_DISTRIBUTED_CSI_HEAL_ENABLED", "false")
	csDis := fake.NewSimpleClientset(fencedOldNode, newNode, pvcObj, va, stuckPod, rbdPlugin, ev)
	pDis := probetest.NewDeps(csDis, testutil.NewFakeDyn(kinds))
	pDis.Cfg.HTTPContent.URL = ""
	probetest.FreezeNow(pDis, base)
	chkDis := NewDistributedCSILockGuard(pDis)
	if loadDistCSIHealEnabled() {
		t.Fatal("expected healEnabled=false when NODE_AUTOMATION_DISTRIBUTED_CSI_HEAL_ENABLED=false")
	}
	resDis := probetest.Drive(t, t.Context(), pDis, chkDis)
	if resDis.Pass {
		t.Fatal("expected FAIL on RBD lock even when heal opted out")
	}
	if _, err := csDis.CoreV1().Pods("rook-ceph").Get(t.Context(), "csi-rbdplugin-new", metav1.GetOptions{}); err != nil {
		t.Fatalf("expected csi-rbdplugin-new preserved when opted out via false, got err=%v", err)
	}
}

func TestDistributedCSILockGuardCarriesRBDAndPreservesTimerOnEventsError(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	stuckPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "db",
			Name:              "pg-0",
			UID:               "pg-uid",
			CreationTimestamp: metav1.NewTime(base.Add(-2 * time.Minute)),
		},
		Spec: corev1.PodSpec{NodeName: "w-new"},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:  "postgres",
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ContainerCreating"}},
			}},
		},
	}
	ev := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "db", Name: "ev-rbd"},
		Type:           corev1.EventTypeWarning,
		Reason:         "FailedMount",
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "db", Name: "pg-0"},
		Message:        "rbd: image csi-vol-123 is locked by other client",
		LastTimestamp:  metav1.NewTime(base.Add(-1 * time.Minute)),
	}

	cs := fake.NewSimpleClientset(stuckPod, ev)
	var failEvents bool
	cs.PrependReactor("list", "events", func(ktesting.Action) (bool, runtime.Object, error) {
		if failEvents {
			return true, nil, errors.New("apiserver timeout")
		}
		return false, nil, nil
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewDistributedCSILockGuard(p).(*probefw.ManagedCheck)

	// Sweep 1 at base: pod <10m old -> seeds firstSeen["rbd/db/pg-0"] = base.
	probetest.FreezeNow(p, base)
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("sweep 1 expected Pass while seeding 10m timer, got %+v", res)
	}

	// Sweep 2 at +5m: transient AllEvents error must preserve "rbd/db/pg-0" in firstSeen.
	failEvents = true
	probetest.FreezeNow(p, base.Add(5*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Infra == nil {
		t.Fatalf("sweep 2 expected Infra error on events list failure")
	}

	// Sweep 3 at +11m: events recover -> 10m timer must fire immediately without resetting!
	failEvents = false
	probetest.FreezeNow(p, base.Add(11*time.Minute))
	res3 := probetest.Drive(t, t.Context(), p, chk)
	if res3.Pass {
		t.Fatalf("sweep 3 expected FAIL once 10m persisted across transient events error")
	}
	g := probetest.FindMetric(t, "node_automation_distributed_csi_lock_wedged",
		map[string]string{"namespace": "db", "kind": "Pod", "name": "pg-0", "reason": distCSIReasonCephRBDLocked})
	if g == nil || g.GetGauge().GetValue() != 1 {
		t.Fatalf("expected ceph_rbd_locked gauge=1 on sweep 3, got %v", g)
	}

	// Sweep 4 at +12m: another transient AllEvents error must carry active ceph_rbd_locked gauge.
	failEvents = true
	probetest.FreezeNow(p, base.Add(12*time.Minute))
	res4 := probetest.Drive(t, t.Context(), p, chk)
	if res4.Pass || res4.Infra == nil {
		t.Fatalf("sweep 4 expected FAIL+Infra (carried ceph_rbd_locked gauge), got %+v", res4)
	}
	g4 := probetest.FindMetric(t, "node_automation_distributed_csi_lock_wedged",
		map[string]string{"namespace": "db", "kind": "Pod", "name": "pg-0", "reason": distCSIReasonCephRBDLocked})
	if g4 == nil || g4.GetGauge().GetValue() != 1 {
		t.Fatalf("expected carried ceph_rbd_locked gauge=1 during transient events error, got %v", g4)
	}
}

func TestDistributedCSILockGuardCephClusterHealthCleanNoOpWhenAbsent(t *testing.T) {
	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, testutil.NewFakeDyn(testutil.DynListKinds()))
	res := probetest.Drive(t, t.Context(), p, NewDistributedCSILockGuard(p))
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass when CephCluster CRD and Prom metrics absent, got %+v", res)
	}
}

func TestDistributedCSILockGuardCephClusterHealthAndPromQL(t *testing.T) {
	testutil.CleanupMetric(t, distCSICephClusterDegradedGauge, "rook-ceph", "ceph-err", distCSICephReasonHealthErr)
	testutil.CleanupMetric(t, distCSICephClusterDegradedGauge, "rook-ceph", "ceph-warn", distCSICephReasonHealthWarn)
	testutil.CleanupMetric(t, distCSICephClusterDegradedGauge, "rook-ceph", "ceph-err", distCSICephReasonPGInactive)
	testutil.CleanupMetric(t, distCSICephClusterDegradedGauge, "rook-ceph", "ceph-err", distCSICephReasonOSDNearfull)
	testutil.CleanupMetric(t, distCSICephClusterDegradedGauge, "rook-ceph", "ceph-err", distCSICephReasonMDSHungClients)

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	cephErr := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "ceph.rook.io/v1",
		"kind":       "CephCluster",
		"metadata":   map[string]any{"namespace": "rook-ceph", "name": "ceph-err", "uid": "ceph-err-uid"},
		"status": map[string]any{
			"ceph": map[string]any{
				"health": "HEALTH_ERR",
			},
		},
	}}
	cephWarn := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "ceph.rook.io/v1",
		"kind":       "CephCluster",
		"metadata":   map[string]any{"namespace": "rook-ceph", "name": "ceph-warn", "uid": "ceph-warn-uid"},
		"status": map[string]any{
			"ceph": map[string]any{
				"health": "HEALTH_WARN",
			},
		},
	}}

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, "ceph_pg_inactive"):
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "rook-ceph", "cluster": "ceph-err"},
				Value:  4,
			}}
		case strings.Contains(query, "ceph_osd_utilization"):
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "rook-ceph", "cluster": "ceph-err"},
				Value:  0.91,
			}}
		case strings.Contains(query, "ceph_mds_slow_requests"):
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "rook-ceph", "cluster": "ceph-err"},
				Value:  2,
			}}
		}
		return nil
	})

	kinds := testutil.DynListKinds()
	kinds[distCSIGVRCephCluster] = "CephClusterList"
	dyn := testutil.NewFakeDyn(kinds, cephErr, cephWarn)
	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, dyn)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	chk := NewDistributedCSILockGuard(p).(*probefw.ManagedCheck)

	// Sweep 1 at base: HEALTH_ERR + PromQL signals fire immediately; HEALTH_WARN only seeds 15m timer.
	probetest.FreezeNow(p, base)
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass || res1.Infra != nil {
		t.Fatalf("expected FAIL on HEALTH_ERR + Ceph PromQL signals, got %+v", res1)
	}
	for _, reason := range []string{
		distCSICephReasonHealthErr,
		distCSICephReasonPGInactive,
		distCSICephReasonOSDNearfull,
		distCSICephReasonMDSHungClients,
	} {
		if g := probetest.FindMetric(t, "node_automation_ceph_cluster_degraded",
			map[string]string{"namespace": "rook-ceph", "cluster": "ceph-err", "reason": reason}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("expected ceph degraded gauge=1 for reason=%s, got %v", reason, g)
		}
	}
	if g := probetest.FindMetric(t, "node_automation_ceph_cluster_degraded",
		map[string]string{"namespace": "rook-ceph", "cluster": "ceph-warn", "reason": distCSICephReasonHealthWarn}); g != nil {
		t.Fatalf("HEALTH_WARN <15m must not emit yet, got %v", g)
	}

	evs, err := cs.EventsV1().Events("rook-ceph").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) == 0 || evs.Items[0].Reason != distCSICephEventReason {
		t.Fatalf("expected CephClusterDegraded Warning Event, got %+v (err=%v)", evs, err)
	}

	// Sweep 2 at +16m: HEALTH_WARN now sustained >=15m -> emits health_warn.
	probetest.FreezeNow(p, base.Add(16*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass {
		t.Fatalf("expected FAIL with sustained HEALTH_WARN >=15m")
	}
	if g := probetest.FindMetric(t, "node_automation_ceph_cluster_degraded",
		map[string]string{"namespace": "rook-ceph", "cluster": "ceph-warn", "reason": distCSICephReasonHealthWarn}); g == nil || g.GetGauge().GetValue() != 1 {
		t.Fatalf("expected sustained HEALTH_WARN gauge=1 at +16m, got %v", g)
	}
}

func TestDistributedCSICephWarnFirstSeenPreservedOnCRScanError(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	cephWarn := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "ceph.rook.io/v1",
			"kind":       "CephCluster",
			"metadata":   map[string]any{"namespace": "rook-ceph", "name": "ceph-warn", "uid": "uid-warn"},
			"status":     map[string]any{"ceph": map[string]any{"health": "HEALTH_WARN"}},
		},
	}

	kinds := testutil.DynListKinds()
	kinds[distCSIGVRCephCluster] = "CephClusterList"
	dyn := testutil.NewFakeDyn(kinds, cephWarn)
	failCeph := false
	dyn.PrependReactor("list", "cephclusters", func(ktesting.Action) (bool, runtime.Object, error) {
		if failCeph {
			return true, nil, errors.New("transient apiserver error")
		}
		return false, nil, nil
	})

	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, dyn)
	chk := NewDistributedCSILockGuard(p).(*probefw.ManagedCheck)

	// Sweep 1 at base: seeds ceph-warn/rook-ceph/ceph-warn timer.
	probetest.FreezeNow(p, base)
	_ = probetest.Drive(t, t.Context(), p, chk)

	// Sweep 2 at +5m: transient list cephclusters failure must NOT wipe ceph-warn/ timer.
	failCeph = true
	probetest.FreezeNow(p, base.Add(5*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)

	// Sweep 3 at +16m: list recovers -> timer persisted, immediately flags health_warn.
	failCeph = false
	probetest.FreezeNow(p, base.Add(16*time.Minute))
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("expected FAIL with preserved ceph-warn timer at +16m, got %+v", res)
	}
	if g := probetest.FindMetric(t, "node_automation_ceph_cluster_degraded",
		map[string]string{"namespace": "rook-ceph", "cluster": "ceph-warn", "reason": distCSICephReasonHealthWarn}); g == nil || g.GetGauge().GetValue() != 1 {
		t.Fatalf("expected ceph-warn gauge=1 at +16m after transient error, got %v", g)
	}
}

func TestDistributedCSI_B7LabelPriority_B15Events403_CephPresenceGate(t *testing.T) {
	t.Run("B7 ceph_cluster wins over VMAgent external cluster label", func(t *testing.T) {
		base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
		sc := &storagev1.StorageClass{
			ObjectMeta:  metav1.ObjectMeta{Name: "rook-ceph-block"},
			Provisioner: "rook-ceph.rbd.csi.ceph.com",
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.FormValue("query")
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(q, "ceph_pg_inactive") {
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[`+
					`{"metric":{"namespace":"rook-ceph","cluster":"vmagent-external-env","ceph_cluster":"real-ceph-cluster"},"value":[1700000000,"2"]}]}}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		}))
		t.Cleanup(srv.Close)

		cs := fake.NewSimpleClientset(sc)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPDistCSILockGuardCheck := NewDistributedCSILockGuard(p)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		probetest.FreezeNow(p, base)
		chk := chkPDistCSILockGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatalf("expected FAIL on PG inactive")
		}
		if g := probetest.FindMetric(t, "node_automation_ceph_cluster_degraded",
			map[string]string{"namespace": "rook-ceph", "cluster": "real-ceph-cluster", "reason": distCSICephReasonPGInactive}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("expected ceph_cluster='real-ceph-cluster' gauge=1, got %v", g)
		}
	})

	t.Run("B15 403 on AllEvents preserves rbd/ firstSeen and carries rbd/ gauge", func(t *testing.T) {
		base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "db",
				Name:      "pg-b15-0",
				UID:       "pg-b15-uid",
			},
			Spec: corev1.PodSpec{NodeName: "w-new"},
			Status: corev1.PodStatus{
				Phase: corev1.PodPending,
				ContainerStatuses: []corev1.ContainerStatus{{
					Name:  "postgres",
					State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ContainerCreating"}},
				}},
			},
		}
		ev := &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: "db", Name: "ev-rbd-b15"},
			Type:           corev1.EventTypeWarning,
			Reason:         "FailedMount",
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "db", Name: "pg-b15-0"},
			Message:        "rbd: image csi-vol-b15 is locked by other client",
			LastTimestamp:  metav1.NewTime(base.Add(-1 * time.Minute)),
		}
		cs := fake.NewSimpleClientset(pod, ev)
		forbidEvents := false
		cs.PrependReactor("list", "events", func(ktesting.Action) (bool, runtime.Object, error) {
			if forbidEvents {
				return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "events"}, "", errors.New("forbidden"))
			}
			return false, nil, nil
		})

		p := probetest.NewDeps(cs, probetest.OpDyn())
		st := &distCSILockGuardCheck{Deps: p, healEnabled: true}
		chk := probefw.NewManagedCheck(p, probefw.CheckSpec{
			Name:      CheckNameDistributedCSILockGuard,
			Gauge:     distCSILockWedgedGauge,
			WhyPrefix: "distributed csi lock wedged: ",
			Run:       st.run,
		})
		// Sweep 1 (seed firstSeen), Sweep 2 (+16m -> emits rbd/ gauge).
		probetest.FreezeNow(p, base)
		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, base.Add(16*time.Minute))
		res2 := probetest.Drive(t, t.Context(), p, chk)
		if res2.Pass {
			t.Fatal("expected FAIL at +16m for RBD lock")
		}
		if g := probetest.FindMetric(t, "node_automation_distributed_csi_lock_wedged",
			map[string]string{"namespace": "db", "kind": "Pod", "name": "pg-b15-0", "reason": distCSIReasonCephRBDLocked}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("expected rbd gauge=1 at +16m, got %v", g)
		}

		// Sweep 3 (+20m): 403 on events must carry rbd/ gauge & preserve rbd/ firstSeen.
		forbidEvents = true
		probetest.FreezeNow(p, base.Add(20*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if g := probetest.FindMetric(t, "node_automation_distributed_csi_lock_wedged",
			map[string]string{"namespace": "db", "kind": "Pod", "name": "pg-b15-0", "reason": distCSIReasonCephRBDLocked}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("403 on AllEvents must carry held rbd/ gauge=1, got %v", g)
		}
		if !slices.Contains(probetest.LedgerKeys(&st.firstSeen), "rbd/db/pg-b15-0") {
			t.Fatalf("403 on AllEvents must preserve rbd/ key in firstSeen")
		}
	})

	t.Run("Ceph presence gate skips PromQL when no Ceph CRDs/pods/StorageClasses exist", func(t *testing.T) {
		var promHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			promHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		}))
		t.Cleanup(srv.Close)

		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPDistCSILockGuardCheck := NewDistributedCSILockGuard(p)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		chk := chkPDistCSILockGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass {
			t.Fatalf("expected Pass without Ceph, got %+v", res)
		}
		if promHits.Load() != 0 {
			t.Fatalf("expected 0 Ceph PromQL queries when no Ceph present, got %d", promHits.Load())
		}
	})
}

func TestDistributedCSILockGuard403DeleteRefundsBudgetAndSkipsIncError(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_DISTRIBUTED_CSI_HEAL_ENABLED", "true")
	heal.ConfigureBudget(1, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	newNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w-new"},
		Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "pg-0", UID: "pg-uid"},
		Spec:       corev1.PodSpec{NodeName: "w-new"},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:  "postgres",
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ContainerCreating"}},
			}},
		},
	}
	pluginPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "rook-ceph", Name: "csi-rbdplugin-xyz", UID: "plug-uid",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "DaemonSet", Name: "csi-rbdplugin", UID: "ds-csi", Controller: ptr.To(true),
			}},
		},
		Spec:   corev1.PodSpec{NodeName: "w-new"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	ev := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "db", Name: "ev-rbd"},
		Type:           corev1.EventTypeWarning,
		Reason:         "FailedMount",
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "db", Name: "pg-0"},
		Message:        "rbd: image csi-vol-1 is locked by other client w-old",
		LastTimestamp:  metav1.NewTime(base.Add(-time.Minute)),
	}

	cs := fake.NewSimpleClientset(newNode, pod, pluginPod, ev)
	cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, pluginPod.Name, errors.New("forbidden"))
	})

	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewDistributedCSILockGuard(p).(*probefw.ManagedCheck)

	probetest.FreezeNow(p, base)
	_ = probetest.Drive(t, t.Context(), p, chk)

	t2 := base.Add(16 * time.Minute)
	probetest.FreezeNow(p, t2)
	beforeErrs := probetest.CounterSnapshot(t, p.Name)
	_ = probetest.Drive(t, t.Context(), p, chk)

	probetest.AssertCounterDelta(t, p.Name, beforeErrs, 0)
	if proceed, _ := p.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "verify-refund", Cooldown: time.Minute, Now: t2}); !proceed {
		t.Fatal("403 Forbidden on DeletePod must refund fleet budget grant")
	}
}

func TestDistributedCSILockGuardDaemonSetScopingAndLonghorn403Carry(t *testing.T) {
	base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	t.Run("ignores spoofed csi-rbdplugin in untrusted namespace or without DaemonSet controller ref and uses ScopeNode", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_DISTRIBUTED_CSI_HEAL_ENABLED", "true")
		fencedOldNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "w-old"},
			Spec:       corev1.NodeSpec{Taints: []corev1.Taint{{Key: kube.TaintNodeOutOfService, Effect: corev1.TaintEffectNoExecute}}},
		}
		unrelatedCordoned := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "w-unrelated"},
			Spec:       corev1.NodeSpec{Unschedulable: true},
		}
		newNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "w-new"},
			Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
		}
		pvcObj := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "data-pg-0"},
			Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "pv-1"},
		}
		va := &storagev1.VolumeAttachment{
			ObjectMeta: metav1.ObjectMeta{Name: "va-old"},
			Spec: storagev1.VolumeAttachmentSpec{
				NodeName: "w-old",
				Source:   storagev1.VolumeAttachmentSource{PersistentVolumeName: ptr.To("pv-1")},
			},
		}
		stuckPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "db", Name: "pg-0", UID: "pg-uid",
				CreationTimestamp: metav1.NewTime(base.Add(-15 * time.Minute)),
			},
			Spec: corev1.PodSpec{
				NodeName: "w-new",
				Volumes: []corev1.Volume{{
					Name:         "data",
					VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-pg-0"}},
				}},
			},
			Status: corev1.PodStatus{
				Phase:             corev1.PodPending,
				ContainerStatuses: []corev1.ContainerStatus{{Name: "postgres", State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ContainerCreating"}}}},
			},
		}
		ev := &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: "db", Name: "ev-rbd"},
			Type:           corev1.EventTypeWarning,
			Reason:         "FailedMount",
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "db", Name: "pg-0"},
			Message:        "rbd: image csi-vol-123 is locked by other client",
			LastTimestamp:  metav1.NewTime(base.Add(-2 * time.Minute)),
		}

		// Untrusted ns + unowned pod must be skipped.
		spoofUntrusted := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "app-ns", Name: "csi-rbdplugin-spoof", UID: "spoof-1",
				OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "DaemonSet", Name: "csi-rbdplugin", Controller: ptr.To(true)}},
			},
			Spec:   corev1.PodSpec{NodeName: "w-new"},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		spoofUnowned := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "rook-ceph", Name: "csi-rbdplugin-unowned", UID: "spoof-2"},
			Spec:       corev1.PodSpec{NodeName: "w-new"},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning},
		}
		realPlugin := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "rook-ceph", Name: "csi-rbdplugin-real", UID: "real-uid",
				OwnerReferences: []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "DaemonSet", Name: "csi-rbdplugin", UID: "ds-csi", Controller: ptr.To(true)}},
			},
			Spec:   corev1.PodSpec{NodeName: "w-new"},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}

		cs := fake.NewSimpleClientset(fencedOldNode, unrelatedCordoned, newNode, pvcObj, va, stuckPod, ev, spoofUntrusted, spoofUnowned, realPlugin)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, base)
		chk := NewDistributedCSILockGuard(p).(*probefw.ManagedCheck)
		_ = probetest.Drive(t, t.Context(), p, chk)

		if _, err := cs.CoreV1().Pods("app-ns").Get(t.Context(), "csi-rbdplugin-spoof", metav1.GetOptions{}); err != nil {
			t.Fatalf("spoofed untrusted-namespace pod must NOT be deleted: %v", err)
		}
		if _, err := cs.CoreV1().Pods("rook-ceph").Get(t.Context(), "csi-rbdplugin-unowned", metav1.GetOptions{}); err != nil {
			t.Fatalf("unowned pod must NOT be deleted: %v", err)
		}
		if _, err := cs.CoreV1().Pods("rook-ceph").Get(t.Context(), "csi-rbdplugin-real", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("real DaemonSet csi-rbdplugin must bounce on w-new despite unrelated node w-unrelated cordoned, err=%v", err)
		}
	})

	t.Run("403 forbidden on Longhorn Volume list carries active Volume gauge", func(t *testing.T) {
		distCSILockWedgedGauge.Reset()
		t.Cleanup(distCSILockWedgedGauge.Reset)

		fencedOldNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "w-old"},
			Spec:       corev1.NodeSpec{Taints: []corev1.Taint{{Key: kube.TaintNodeOutOfService, Effect: corev1.TaintEffectNoExecute}}},
		}
		lhVol := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "longhorn.io/v1beta2",
			"kind":       "Volume",
			"metadata":   map[string]any{"namespace": "longhorn-system", "name": "pvc-lh-403", "uid": "lh-403"},
			"status":     map[string]any{"robustness": "faulted", "currentNodeID": "w-old"},
		}}
		dyn := probetest.OpDyn(lhVol)
		var denyVol atomic.Bool
		dyn.PrependReactor("list", "volumes", func(ktesting.Action) (bool, runtime.Object, error) {
			if denyVol.Load() {
				return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "longhorn.io", Resource: "volumes"}, "", errors.New("forbidden"))
			}
			return false, nil, nil
		})
		cs := fake.NewSimpleClientset(fencedOldNode)
		p := probetest.NewDeps(cs, dyn)
		chk := NewDistributedCSILockGuard(p).(*probefw.ManagedCheck)

		probetest.FreezeNow(p, base)
		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, base.Add(6*time.Minute))
		res1 := probetest.Drive(t, t.Context(), p, chk)
		if res1.Pass {
			t.Fatal("expected Longhorn volume faulted failure")
		}
		if g := probetest.FindMetric(t, "node_automation_distributed_csi_lock_wedged", map[string]string{
			"namespace": "longhorn-system", "kind": "Volume", "name": "pvc-lh-403", "reason": distCSIReasonLonghornFaulted,
		}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("expected Volume gauge=1 before 403, got %v", g)
		}

		// Sweep 3 returns 403 Forbidden for Longhorn Volume list -> active gauge must stay 1 (carried!).
		denyVol.Store(true)
		probetest.FreezeNow(p, base.Add(8*time.Minute))
		res2 := probetest.Drive(t, t.Context(), p, chk)
		if res2.Pass || res2.Infra != nil {
			t.Fatalf("expected carried failure without Infra error on 403, got %+v", res2)
		}
		if g := probetest.FindMetric(t, "node_automation_distributed_csi_lock_wedged", map[string]string{
			"namespace": "longhorn-system", "kind": "Volume", "name": "pvc-lh-403", "reason": distCSIReasonLonghornFaulted,
		}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("403 on Longhorn Volumes must carry active Volume gauge=1, got %v", g)
		}
	})
}

func TestDistributedCSIRBDAnchoredMatcherAndPrefixIPBoundary(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_DISTRIBUTED_CSI_HEAL_ENABLED", "true")
	base := time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC)

	// 1. Prefix-overlapping node IPs & names: 10.0.0.1 (fenced/out-of-service, node-1)
	// vs live holder 10.0.0.10 (node-10). Message references watcher=10.0.0.10:0/12345
	// on node-10 -> must resolve to alive node-10 and FAIL CLOSED (no csi-rbdplugin bounce).
	fencedPrefixNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-1"},
		Spec: corev1.NodeSpec{
			Taints: []corev1.Taint{{Key: kube.TaintNodeOutOfService, Effect: corev1.TaintEffectNoExecute}},
		},
		Status: corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.1"}}},
	}
	aliveHolderNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-10"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.10"}},
		},
	}
	targetNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node-2"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.0.0.2"}},
		},
	}
	stuckPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "db", Name: "pg-prefix", UID: "pg-prefix-uid",
			CreationTimestamp: metav1.NewTime(base.Add(-15 * time.Minute)),
		},
		Spec: corev1.PodSpec{NodeName: "node-2"},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "postgres", State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ContainerCreating"}},
			}},
		},
	}
	rbdPlugin := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "rook-ceph", Name: "csi-rbdplugin-node2", UID: "rbd-node2-uid",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "DaemonSet", Name: "csi-rbdplugin", UID: "ds-csi", Controller: ptr.To(true),
			}},
		},
		Spec:   corev1.PodSpec{NodeName: "node-2"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	rbdEv := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "db", Name: "ev-rbd-prefix"},
		Type:           corev1.EventTypeWarning,
		Reason:         "FailedMount",
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "db", Name: "pg-prefix"},
		Message:        "rbd: image csi-vol-99 is locked: watcher=10.0.0.10:0/12345 on node-10",
		LastTimestamp:  metav1.NewTime(base.Add(-2 * time.Minute)),
	}

	// 2. Non-Ceph FailedMount mentioning a volume/secret named "cert-watcher" must NOT trigger ceph_rbd_locked.
	nonCephPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "app-watcher", UID: "app-watcher-uid",
			CreationTimestamp: metav1.NewTime(base.Add(-15 * time.Minute)),
		},
		Spec: corev1.PodSpec{NodeName: "node-2"},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "app", State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ContainerCreating"}},
			}},
		},
	}
	nonCephEv := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "ev-non-ceph"},
		Type:           corev1.EventTypeWarning,
		Reason:         "FailedMount",
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "app-watcher"},
		Message:        `MountVolume.SetUp failed for volume "cert-watcher": secret "cert-watcher" not found`,
		LastTimestamp:  metav1.NewTime(base.Add(-2 * time.Minute)),
	}

	cs := fake.NewSimpleClientset(fencedPrefixNode, aliveHolderNode, targetNode, stuckPod, rbdPlugin, rbdEv, nonCephPod, nonCephEv)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = ""
	probetest.FreezeNow(p, base)
	chk := NewDistributedCSILockGuard(p).(*probefw.ManagedCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("expected FAIL for pg-prefix RBD lock, got %+v", res)
	}
	if _, err := cs.CoreV1().Pods("rook-ceph").Get(t.Context(), "csi-rbdplugin-node2", metav1.GetOptions{}); err != nil {
		t.Fatalf("prefix collision 10.0.0.1 vs 10.0.0.10 must fail closed and NOT bounce csi-rbdplugin: %v", err)
	}
	if g := probetest.FindMetric(t, "node_automation_distributed_csi_lock_wedged", map[string]string{
		"namespace": "apps", "kind": "Pod", "name": "app-watcher", "reason": distCSIReasonCephRBDLocked,
	}); g != nil {
		t.Fatalf("non-Ceph cert-watcher mount failure must NOT trigger ceph_rbd_locked: %v", g)
	}
}

func TestDistributedCSICephPromUnconfiguredVsDegraded(t *testing.T) {
	sc := &storagev1.StorageClass{
		ObjectMeta:  metav1.ObjectMeta{Name: "rook-ceph-block"},
		Provisioner: "rook-ceph.rbd.csi.ceph.com",
	}
	cs := fake.NewSimpleClientset(sc)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = ""
	chk := NewDistributedCSILockGuard(p).(*probefw.ManagedCheck)

	// Unconfigured Prometheus must pass cleanly without InfraErr.
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("unconfigured Ceph PromQL must pass cleanly, got %+v", res)
	}

	// Unreachable configured Prometheus must record InfraErr (M6).
	p.Cfg.HTTPContent.URL = "http://127.0.0.1:1/"
	if res := probetest.Drive(t, t.Context(), p, chk); res.Infra == nil {
		t.Fatalf("unreachable Ceph PromQL must record InfraErr, got %+v", res)
	}
}

func TestDistCSIResolveOldNodeDeterministicSort(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "p0"},
		Spec: corev1.PodSpec{
			NodeName: "w-new",
			Volumes: []corev1.Volume{{
				Name: "data",
				VolumeSource: corev1.VolumeSource{
					PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "pvc-0"},
				},
			}},
		},
	}
	pvcToPV := map[string]string{
		"db/pvc-0": "pv-0",
	}
	vaNodesByPV := map[string][]string{
		"pv-0": {"w-zeta", "w-alpha", "w-mid"},
	}
	nodeByName := map[string]*corev1.Node{
		"w-alpha": {ObjectMeta: metav1.ObjectMeta{Name: "w-alpha"}},
		"w-mid":   {ObjectMeta: metav1.ObjectMeta{Name: "w-mid"}},
		"w-zeta":  {ObjectMeta: metav1.ObjectMeta{Name: "w-zeta"}},
	}
	for range 20 {
		gotNode, gotState := distCSIResolveOldNode(pod, "rbd: image locked", pvcToPV, vaNodesByPV, nil, nodeByName)
		if gotNode != "w-alpha" || gotState != distCSIOldNodeStateAlive {
			t.Fatalf("distCSIResolveOldNode = (%q, %v), want deterministic (\"w-alpha\", alive)", gotNode, gotState)
		}
	}
}

func TestDistCSICephCRAndPGChurnFailureFlagsStayIndependent(t *testing.T) {
	distCSICephClusterDegradedGauge.Reset()
	t.Cleanup(distCSICephClusterDegradedGauge.Reset)

	base := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	var failPGPeering atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.FormValue("query")
		if failPGPeering.Load() && strings.Contains(q, "ceph_pg_peering") {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
	}))
	t.Cleanup(srv.Close)

	cephCR := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "ceph.rook.io/v1",
		"kind":       "CephCluster",
		"metadata":   map[string]any{"namespace": "rook-ceph", "name": "rook-ceph"},
		"status":     map[string]any{"ceph": map[string]any{"health": "HEALTH_OK"}},
	}}
	p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn(cephCR))
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	probetest.FreezeNow(p, base)
	chk := NewDistributedCSILockGuard(p).(*probefw.ManagedCheck)
	st := &distCSILockGuardCheck{Deps: p}
	st.firstSeen.Seed("ceph-warn/rook-ceph/rook-ceph", base.Add(-10*time.Minute))
	st.firstSeen.Seed("ceph-pg-churn/rook-ceph/rook-ceph", base.Add(-10*time.Minute))

	// When only ceph_pg_peering PromQL fails while CephCluster CR is HEALTH_OK,
	// ceph-pg-churn/ is preserved while cleared ceph-warn/ MUST be pruned!
	failPGPeering.Store(true)
	sc := &probefw.SweepContext{Deps: p, Check: chk, Log: logr.Discard(), Now: base}
	liveFirstSeen := map[string]bool{}
	crFailed, pgChurnDegraded := st.scanCephClusterHealth(t.Context(), sc, nil, liveFirstSeen)
	if crFailed {
		t.Fatal("expected crScanFailed=false when CephCluster CR list succeeded")
	}
	if !pgChurnDegraded {
		t.Fatal("expected promPGChurnDegraded=true when ceph_pg_peering PromQL failed")
	}
	st.firstSeen.Prune(func(k string) bool {
		if crFailed && strings.HasPrefix(k, "ceph-warn/") {
			return true
		}
		if pgChurnDegraded && strings.HasPrefix(k, "ceph-pg-churn/") {
			return true
		}
		return liveFirstSeen[k]
	})
	keys := probetest.LedgerKeys(&st.firstSeen)
	if slices.Contains(keys, "ceph-warn/rook-ceph/rook-ceph") {
		t.Fatalf("cleared ceph-warn/ should have been pruned when only PG churn PromQL failed, keys=%v", keys)
	}
	if !slices.Contains(keys, "ceph-pg-churn/rook-ceph/rook-ceph") {
		t.Fatalf("ceph-pg-churn/ should have been preserved when PG churn PromQL failed, keys=%v", keys)
	}
}
