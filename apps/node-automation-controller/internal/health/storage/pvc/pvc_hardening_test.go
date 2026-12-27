package pvc

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	internaltestutil "github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestVolsyncWeekdayCronInterval(t *testing.T) {
	if got := volsyncScheduleInterval("0 2 * * 1-5"); got != 3*24*time.Hour {
		t.Fatalf("weekday cron 0 2 * * 1-5 = %s, want 72h (not 7d)", got)
	}
	if got := volsyncScheduleInterval("0 2 * * 0"); got != 7*24*time.Hour {
		t.Fatalf("weekly cron 0 2 * * 0 = %s, want 168h", got)
	}
	if got := volsyncScheduleInterval("0 2 * * 0-6"); got != 24*time.Hour {
		t.Fatalf("daily 0-6 cron = %s, want 24h", got)
	}
	if got := volsyncScheduleInterval("*/15 * * * 0-6"); got != 15*time.Minute {
		t.Fatalf("15m 0-6 cron = %s, want 15m", got)
	}
}

func TestCSIReadonlyFailsClosedOnCorrelatorNodeError(t *testing.T) {
	t.Cleanup(func() { csiReadonlyDetectedGauge.Reset() })
	t.Setenv(EnvCSIReadonlyEvictEnabled, "true")

	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"node":"w1","pod_uid":"uid-ro","pv":"pv-ro"},"value":[1700000000,"1"]}]}}`)
	}))
	t.Cleanup(promSrv.Close)

	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "web-0", UID: types.UID("uid-ro"),
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "web-rs", UID: "rs-1", Controller: ptr.To(true)}},
		},
		Spec: corev1.PodSpec{NodeName: "w1"},
	}
	cs := fake.NewSimpleClientset(pod)
	cs.PrependReactor("list", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("apiserver node list down")
	})
	var evicted atomic.Int32
	cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		if a.GetSubresource() == "eviction" {
			evicted.Add(1)
		}
		return false, nil, nil
	})

	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Policy = heal.NewPolicy()
	d.Cfg.HTTPContent.URL = promSrv.URL
	d.HTTPClient = promSrv.Client()
	res := probetest.Drive(t, t.Context(), d, NewCSIReadonlyVolumeGuardCheck(d))
	if res.Infra == nil {
		t.Fatalf("expected InfraErr when FleetFaultCorrelator/AllNodes fails, got %+v", res)
	}
	if evicted.Load() != 0 {
		t.Fatalf("must fail closed with 0 evictions on node list error, got %d", evicted.Load())
	}
}

func TestStaleMountEvictGuardControllerKeyAndTargetBreaker(t *testing.T) {
	t.Cleanup(func() { staleMountDetectedGauge.Reset() })
	t.Setenv(EnvStaleMountEvictEnabled, "true")

	var activePodUID atomic.Value
	activePodUID.Store("uid-1")
	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		uid, _ := activePodUID.Load().(string)
		if uid == "" {
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"node":"w1","pod_uid":%q,"fstype":"nfs"},"value":[1700000000,"1"]}]}}`, uid)
	}))
	t.Cleanup(promSrv.Close)

	owner := []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "app-rs", UID: "rs-1", Controller: ptr.To(true)}}
	pod1 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "app-aaa", UID: "uid-1", OwnerReferences: owner},
		Spec:       corev1.PodSpec{NodeName: "w1"},
	}
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w1"},
		Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	cs := fake.NewSimpleClientset(node, pod1)
	var evicts atomic.Int32
	cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		if a.GetSubresource() == "eviction" {
			evicts.Add(1)
			return true, nil, nil
		}
		return false, nil, nil
	})

	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Policy = heal.NewPolicy()
	d.Policy.ConfigureTargetBreaker(1, 24*time.Hour)
	d.Cfg.HTTPContent.URL = promSrv.URL
	d.HTTPClient = promSrv.Client()
	base := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	probetest.FreezeNow(d, base)
	chk := NewStaleMountEvictGuardCheck(d)

	// Sweep 1: evicts pod1 (count=1).
	_ = probetest.Drive(t, t.Context(), d, chk)
	if evicts.Load() != 1 {
		t.Fatalf("sweep 1 evicts = %d, want 1", evicts.Load())
	}

	// Recreated pod with DIFFERENT pod name under SAME controller within 30m cooldown -> blocked by controller-keyed cooldown!
	pod2 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "app-bbb", UID: "uid-2", OwnerReferences: owner},
		Spec:       corev1.PodSpec{NodeName: "w1"},
	}
	_, _ = cs.CoreV1().Pods("apps").Create(t.Context(), pod2, metav1.CreateOptions{})
	activePodUID.Store("uid-2")
	probetest.FreezeNow(d, base.Add(5*time.Minute))
	_ = probetest.Drive(t, t.Context(), d, chk)
	if evicts.Load() != 1 {
		t.Fatalf("controller-keyed cooldown must block recreated pod eviction, got %d", evicts.Load())
	}

	// Past 30m cooldown (+40m), TargetBreaker(limit=1/24h) still blocks!
	probetest.FreezeNow(d, base.Add(40*time.Minute))
	_ = probetest.Drive(t, t.Context(), d, chk)
	if evicts.Load() != 1 {
		t.Fatalf("TargetBreaker must block 2nd eviction on same controller, got %d", evicts.Load())
	}

	// Clean healthy sweep resets TargetBreaker via RecordTargetHealthy!
	activePodUID.Store("")
	probetest.FreezeNow(d, base.Add(50*time.Minute))
	_ = probetest.Drive(t, t.Context(), d, chk)

	// Subsequent fault after recovery is allowed again!
	activePodUID.Store("uid-2")
	probetest.FreezeNow(d, base.Add(90*time.Minute))
	_ = probetest.Drive(t, t.Context(), d, chk)
	if evicts.Load() != 2 {
		t.Fatalf("expected RecordTargetHealthy to reset TargetBreaker after recovery, got %d evicts", evicts.Load())
	}
}

func TestPVCAutoExpandRawHeadroomFailClosedCephVetoAndExt4InodeStagnation(t *testing.T) {
	t.Cleanup(func() {
		pvcLowFreeSpaceGauge.Reset()
		pvcLowFreeInodesGauge.Reset()
		pvcBurnRateGauge.Reset()
		pvcInodeStagnationGauge.Reset()
	})

	t.Run("fails closed when ceph_headroom_raw query returns error", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED", "true")
		promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.FormValue("query")
			if strings.Contains(q, "ceph_pool_avail_bytes") && !strings.Contains(q, "ceph_pool_metadata") {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			if strings.Contains(q, "kubelet_volume_stats_available_bytes") && !strings.Contains(q, "predict_linear") {
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"apps","persistentvolumeclaim":"data-0"},"value":[1700000000,"0.05"]}]}}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		}))
		t.Cleanup(promSrv.Close)

		sc := &storagev1.StorageClass{
			ObjectMeta:           metav1.ObjectMeta{Name: "ceph-rbd"},
			Provisioner:          "rook-ceph.rbd.csi.ceph.com",
			AllowVolumeExpansion: ptr.To(true),
		}
		pvc := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "data-0", UID: "pvc-1"},
			Spec: corev1.PersistentVolumeClaimSpec{
				StorageClassName: ptr.To("ceph-rbd"),
				Resources:        corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("10Gi")}},
			},
			Status: corev1.PersistentVolumeClaimStatus{
				Phase:    corev1.ClaimBound,
				Capacity: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("10Gi")},
			},
		}
		cs := fake.NewSimpleClientset(sc, pvc)
		var patched atomic.Int32
		cs.PrependReactor("patch", "persistentvolumeclaims", func(ktesting.Action) (bool, runtime.Object, error) {
			patched.Add(1)
			return false, nil, nil
		})
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Policy = heal.NewPolicy()
		d.Cfg.HTTPContent.URL = promSrv.URL
		d.HTTPClient = promSrv.Client()
		base := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
		probetest.FreezeNow(d, base)
		chk := NewPVCAutoExpandCheck(d)

		_ = probetest.Drive(t, t.Context(), d, chk)
		probetest.FreezeNow(d, base.Add(12*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		if patched.Load() != 0 {
			t.Fatalf("ceph_headroom_raw error must fail closed without expanding PVC, got %d patches", patched.Load())
		}
	})

	t.Run("Wave 3 ext4_inode_stagnation detects ineffective inode expansion, escalates, and vetoes further expansions", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED", "true")

		var mu sync.Mutex
		var escEvents []heal.EscalationEvent
		escCh := make(chan heal.EscalationEvent, 4)
		escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var ev heal.EscalationEvent
			if err := json.UnmarshalRead(r.Body, &ev); err == nil {
				mu.Lock()
				escEvents = append(escEvents, ev)
				mu.Unlock()
				escCh <- ev
			}
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(escSrv.Close)

		inodesTotal := 100000.0
		promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.FormValue("query")
			w.Header().Set("Content-Type", "application/json")
			switch {
			case q == pvcInodeExpandQuery:
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"apps","persistentvolumeclaim":"ext4-pvc"},"value":[1700000000,"0.04"]}]}}`)
			case q == pvcInodesTotalQuery:
				_, _ = fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"apps","persistentvolumeclaim":"ext4-pvc"},"value":[1700000000,"%.0f"]}]}}`, inodesTotal)
			default:
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
			}
		}))
		t.Cleanup(promSrv.Close)

		sc := &storagev1.StorageClass{
			ObjectMeta:           metav1.ObjectMeta{Name: "fast"},
			Provisioner:          "ebs.csi.aws.com",
			AllowVolumeExpansion: ptr.To(true),
		}
		pvc := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "ext4-pvc", UID: "pvc-ext4"},
			Spec: corev1.PersistentVolumeClaimSpec{
				StorageClassName: ptr.To("fast"),
				Resources:        corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("10Gi")}},
			},
			Status: corev1.PersistentVolumeClaimStatus{
				Phase:    corev1.ClaimBound,
				Capacity: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("10Gi")},
			},
		}
		cs := fake.NewSimpleClientset(sc, pvc)
		var patchCount atomic.Int32
		cs.PrependReactor("patch", "persistentvolumeclaims", func(ktesting.Action) (bool, runtime.Object, error) {
			patchCount.Add(1)
			return false, nil, nil
		})

		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Policy = heal.NewPolicy()
		base := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
		probetest.FreezeNow(d, base)
		if err := d.Policy.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL, Now: func() time.Time { return d.Now() }}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Policy.ShutdownEscalation(context.Background()) })

		d.Cfg.HTTPContent.URL = promSrv.URL
		d.HTTPClient = promSrv.Client()
		chk := NewPVCAutoExpandCheck(d)

		// Sweep 1 (seed first-seen) + Sweep 2 (+12m -> expands 10Gi -> 12.5Gi, records baseline inodes=100000).
		_ = probetest.Drive(t, t.Context(), d, chk)
		probetest.FreezeNow(d, base.Add(12*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		if patchCount.Load() != 1 {
			t.Fatalf("expected 1st inode-triggered expansion, got %d patches", patchCount.Load())
		}

		// Simulate expansion completing (status.capacity grew to 13Gi) while ext4 inodes grew only 1% (101000 < 105000).
		updated, err := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), "ext4-pvc", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		updated.Status.Capacity = corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("13Gi")}
		updated.Spec.Resources.Requests = corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("13Gi")}
		if _, err := cs.CoreV1().PersistentVolumeClaims("apps").Update(t.Context(), updated, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		inodesTotal = 101000.0

		// Sweep 3 (+14m, 2m after expand): capacity grew, settles clock starts;
		// must NOT latch immediately before 5m settle delay.
		probetest.FreezeNow(d, base.Add(14*time.Minute))
		if res := probetest.Drive(t, t.Context(), d, chk); strings.Contains(res.Why, pvcInodeStagnationReasonLabel) {
			t.Fatalf("must not latch ext4_inode_stagnation before post-resize settle delay, got %+v", res)
		}

		// Sweep 4 (+20m, 6m after settle): 1st settled stagnation sweep (need >=2).
		probetest.FreezeNow(d, base.Add(20*time.Minute))
		if res := probetest.Drive(t, t.Context(), d, chk); strings.Contains(res.Why, pvcInodeStagnationReasonLabel) {
			t.Fatalf("must require >=2 settled sweeps before latching ext4_inode_stagnation, got %+v", res)
		}

		// Sweep 5: Advance past 6h cooldown (+7h): 2nd settled sweep latches
		// ext4_inode_stagnation, escalates ONCE, emits Event, and VETOES 2nd inode-only expansion!
		probetest.FreezeNow(d, base.Add(7*time.Hour))
		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass || !strings.Contains(res.Why, pvcInodeStagnationReasonLabel) {
			t.Fatalf("expected ext4_inode_stagnation finding, got %+v", res)
		}
		if patchCount.Load() != 1 {
			t.Fatalf("ext4_inode_stagnation must veto further inode-only expansions, got %d patches", patchCount.Load())
		}
		if got := testutil.ToFloat64(pvcInodeStagnationGauge.WithLabelValues("apps", "ext4-pvc", pvcInodeStagnationReasonLabel)); got != 1 {
			t.Fatalf("pvcInodeStagnationGauge = %v, want 1", got)
		}
		select {
		case ev := <-escCh:
			if ev.GuardrailReason != pvcInodeStagnationReasonLabel {
				t.Fatalf("escalation reason = %q, want %q", ev.GuardrailReason, pvcInodeStagnationReasonLabel)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for ext4_inode_stagnation escalation")
		}
		// Sweep 6 (+7h2m): escalation must be deduped (no second escalation).
		probetest.FreezeNow(d, base.Add(7*time.Hour+2*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		select {
		case ev := <-escCh:
			t.Fatalf("unexpected duplicate escalation on subsequent sweep: %+v", ev)
		case <-time.After(150 * time.Millisecond):
		}

		// Sweep 7 (+7h5m): once total inodes grow >=5% (106000 >= 105000), baseline clears and gauge resets!
		inodesTotal = 106000.0
		probetest.FreezeNow(d, base.Add(7*time.Hour+5*time.Minute))
		resClear := probetest.Drive(t, t.Context(), d, chk)
		if strings.Contains(resClear.Why, pvcInodeStagnationReasonLabel) {
			t.Fatalf("expected ext4_inode_stagnation to clear after inode growth, got %+v", resClear)
		}
		if got := testutil.ToFloat64(pvcInodeStagnationGauge.WithLabelValues("apps", "ext4-pvc", pvcInodeStagnationReasonLabel)); got != 0 {
			t.Fatalf("pvcInodeStagnationGauge after recovery = %v, want 0", got)
		}
		evList, _ := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
		foundEvent := false
		for _, ev := range evList.Items {
			if ev.Reason == pvcInodeStagnationEventReason {
				foundEvent = true
				break
			}
		}
		if !foundEvent {
			t.Fatalf("expected %s Warning Event, got %+v", pvcInodeStagnationEventReason, evList.Items)
		}
	})

	t.Run("Wave 3 vetoes Ceph PVC auto-expand when OSD >=85% or PG storm active", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_PVC_AUTO_EXPAND_HEAL_ENABLED", "true")
		promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.FormValue("query")
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.Contains(q, "kubelet_volume_stats_available_bytes") && !strings.Contains(q, "predict_linear"):
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"apps","persistentvolumeclaim":"ceph-pvc"},"value":[1700000000,"0.05"]}]}}`)
			case strings.Contains(q, "ceph_osd_stat_bytes_used"):
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"ceph_daemon":"osd.9"},"value":[1700000000,"0.89"]}]}}`)
			default:
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
			}
		}))
		t.Cleanup(promSrv.Close)

		sc := &storagev1.StorageClass{
			ObjectMeta:           metav1.ObjectMeta{Name: "ceph-rbd"},
			Provisioner:          "rook-ceph.rbd.csi.ceph.com",
			AllowVolumeExpansion: ptr.To(true),
		}
		pvc := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "ceph-pvc", UID: "pvc-ceph"},
			Spec: corev1.PersistentVolumeClaimSpec{
				StorageClassName: ptr.To("ceph-rbd"),
				Resources:        corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("10Gi")}},
			},
			Status: corev1.PersistentVolumeClaimStatus{
				Phase:    corev1.ClaimBound,
				Capacity: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("10Gi")},
			},
		}
		cs := fake.NewSimpleClientset(sc, pvc)
		var patched atomic.Int32
		cs.PrependReactor("patch", "persistentvolumeclaims", func(ktesting.Action) (bool, runtime.Object, error) {
			patched.Add(1)
			return false, nil, nil
		})
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Policy = heal.NewPolicy()
		d.Cfg.HTTPContent.URL = promSrv.URL
		d.HTTPClient = promSrv.Client()
		base := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
		probetest.FreezeNow(d, base)
		chk := NewPVCAutoExpandCheck(d)

		_ = probetest.Drive(t, t.Context(), d, chk)
		probetest.FreezeNow(d, base.Add(12*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		if patched.Load() != 0 {
			t.Fatalf("hot Ceph OSD >=85%% must veto pvc-auto-expand, got %d patches", patched.Load())
		}
	})
}

func TestDistributedCSILockGuardMultiPVCAndWave3CephLonghornAudits(t *testing.T) {
	t.Cleanup(func() {
		distCSICephClusterDegradedGauge.Reset()
		distCSILonghornSnapshotChainBloatGauge.Reset()
	})

	t.Run("multi-PVC VA misattribution fails closed when ambiguous", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "multi-0"},
			Spec: corev1.PodSpec{
				NodeName: "node-new",
				Volumes: []corev1.Volume{
					{Name: "v1", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "pvc-dead"}}},
					{Name: "v2", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "pvc-live"}}},
				},
			},
		}
		pvcToPV := map[string]string{"apps/pvc-dead": "pv-dead", "apps/pvc-live": "pv-live"}
		vaNodesByPV := map[string][]string{"pv-dead": {"node-missing"}, "pv-live": {"node-alive"}}
		nodeByName := map[string]*corev1.Node{
			"node-new":   {ObjectMeta: metav1.ObjectMeta{Name: "node-new"}},
			"node-alive": {ObjectMeta: metav1.ObjectMeta{Name: "node-alive"}},
		}
		// Ambiguous message naming neither PV nor watcher IP must NOT attribute to node-missing.
		_, st := distCSIResolveOldNode(pod, "rbd: image is locked by exclusive lock", pvcToPV, vaNodesByPV, nil, nodeByName)
		if st == distCSIOldNodeStateMissing {
			t.Fatalf("ambiguous multi-PVC pod must not attribute lock to unrelated missing node, got %q", st)
		}
		// Message naming pv-live resolves specifically to node-alive.
		n, st2 := distCSIResolveOldNode(pod, "rbd: image pv-live is locked by exclusive lock", pvcToPV, vaNodesByPV, nil, nodeByName)
		if n != "node-alive" || st2 != distCSIOldNodeStateAlive {
			t.Fatalf("expected pv-live -> node-alive:alive, got %s:%s", n, st2)
		}
	})

	t.Run("Wave 3 Longhorn deep snapshot chain (>100/>200) and space amplification (>2.5x) observe-only", func(t *testing.T) {
		volCrit := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "longhorn.io/v1beta2",
			"kind":       "Volume",
			"metadata":   map[string]any{"namespace": "longhorn-system", "name": "vol-crit"},
			"spec":       map[string]any{"size": "10737418240"}, // 10 GiB
			"status":     map[string]any{"actualSize": int64(32212254720), "robustness": "healthy"},
		}}
		objs := []runtime.Object{volCrit}
		for i := range 205 {
			objs = append(objs, &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "longhorn.io/v1beta2",
				"kind":       "Snapshot",
				"metadata":   map[string]any{"namespace": "longhorn-system", "name": fmt.Sprintf("snap-%03d", i)},
				"spec":       map[string]any{"volume": "vol-crit"},
			}})
		}
		kinds := internaltestutil.DynListKinds()
		kinds[distCSIGVRLonghornEngine] = "EngineList"
		kinds[distCSIGVRLonghornSnapshot] = "SnapshotList"
		kinds[distCSIGVRCephCluster] = "CephClusterList"
		dyn := internaltestutil.NewFakeDyn(kinds, objs...)
		cs := fake.NewSimpleClientset()

		escCh := make(chan heal.EscalationEvent, 4)
		escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var ev heal.EscalationEvent
			if err := json.UnmarshalRead(r.Body, &ev); err == nil {
				escCh <- ev
			}
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(escSrv.Close)

		d := probetest.NewDeps(cs, dyn)
		d.Policy = heal.NewPolicy()
		if err := d.Policy.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Policy.ShutdownEscalation(context.Background()) })

		res := probetest.Drive(t, t.Context(), d, NewDistributedCSILockGuard(d))
		if res.Pass || res.Infra != nil {
			t.Fatalf("expected snapshot chain & space amp findings, got %+v", res)
		}
		if got := testutil.ToFloat64(distCSILonghornSnapshotChainBloatGauge.WithLabelValues("longhorn-system", "vol-crit", distCSILonghornReasonSnapDepth, "critical")); got != 1 {
			t.Fatalf("snapshot_chain_depth critical gauge = %v, want 1", got)
		}
		if got := testutil.ToFloat64(distCSILonghornSnapshotChainBloatGauge.WithLabelValues("longhorn-system", "vol-crit", distCSILonghornReasonSpaceAmp, "warning")); got != 1 {
			t.Fatalf("space_amplification warning gauge = %v, want 1", got)
		}
		evList, _ := cs.EventsV1().Events("longhorn-system").List(t.Context(), metav1.ListOptions{})
		foundEv := false
		for _, ev := range evList.Items {
			if ev.Reason == distCSILonghornSnapEventReason {
				foundEv = true
				break
			}
		}
		if !foundEv {
			t.Fatalf("expected %s Warning Event, got %+v", distCSILonghornSnapEventReason, evList.Items)
		}
		select {
		case <-escCh:
		case <-time.After(2 * time.Second):
			t.Fatal("expected Longhorn snapshot bloat escalation")
		}
	})

	t.Run("Wave 3 Ceph per-OSD nearfull skew + PG peering/backfill >30m + MDS trim lag", func(t *testing.T) {
		promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.FormValue("query")
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.Contains(q, "ceph_osd_stat_bytes_used"):
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"rook-ceph","ceph_daemon":"osd.42"},"value":[1700000000,"0.91"]}]}}`)
			case strings.Contains(q, "ceph_pg_peering"):
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"rook-ceph"},"value":[1700000000,"5"]}]}}`)
			case strings.Contains(q, "ceph_mds_cache_num_strays"):
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"rook-ceph"},"value":[1700000000,"250000"]}]}}`)
			default:
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
			}
		}))
		t.Cleanup(promSrv.Close)

		cephCR := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "ceph.rook.io/v1",
			"kind":       "CephCluster",
			"metadata":   map[string]any{"namespace": "rook-ceph", "name": "rook-ceph"},
			"status":     map[string]any{"phase": "Ready", "ceph": map[string]any{"health": "HEALTH_OK"}},
		}}
		kinds := internaltestutil.DynListKinds()
		kinds[distCSIGVRCephCluster] = "CephClusterList"
		kinds[distCSIGVRLonghornEngine] = "EngineList"
		kinds[distCSIGVRLonghornSnapshot] = "SnapshotList"
		dyn := internaltestutil.NewFakeDyn(kinds, cephCR)
		cs := fake.NewSimpleClientset()

		var escMu sync.Mutex
		var escs []heal.EscalationEvent
		escCh := make(chan heal.EscalationEvent, 8)
		escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var ev heal.EscalationEvent
			if err := json.UnmarshalRead(r.Body, &ev); err == nil {
				escMu.Lock()
				escs = append(escs, ev)
				escMu.Unlock()
				escCh <- ev
			}
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(escSrv.Close)

		d := probetest.NewDeps(cs, dyn)
		d.Policy = heal.NewPolicy()
		base := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
		probetest.FreezeNow(d, base)
		if err := d.Policy.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL, Now: func() time.Time { return d.Now() }}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Policy.ShutdownEscalation(context.Background()) })

		d.Cfg.HTTPContent.URL = promSrv.URL
		d.HTTPClient = promSrv.Client()
		chk := NewDistributedCSILockGuard(d)

		// Sweep 1: osd_nearfull (with hot osd.42) + mds_trim_lag fire; pg_peering_backfill seeds 30m window.
		res1 := probetest.Drive(t, t.Context(), d, chk)
		if res1.Pass || !strings.Contains(res1.Why, "osd.42") || !strings.Contains(res1.Why, "MDS trim lag") {
			t.Fatalf("sweep 1 expected osd.42 + MDS trim lag, got %+v", res1)
		}

		// Sweep 2 (+35m): pg_peering_backfill_churn fires!
		probetest.FreezeNow(d, base.Add(35*time.Minute))
		res2 := probetest.Drive(t, t.Context(), d, chk)
		if res2.Pass || !strings.Contains(res2.Why, "PG peering/backfill") {
			t.Fatalf("sweep 2 expected pg_peering_backfill_churn after >30m, got %+v", res2)
		}
		if got := testutil.ToFloat64(distCSICephClusterDegradedGauge.WithLabelValues("rook-ceph", "rook-ceph", distCSICephReasonPGPeeringBackfill)); got != 1 {
			t.Fatalf("pg_peering_backfill_churn gauge = %v, want 1", got)
		}
		if got := testutil.ToFloat64(distCSICephClusterDegradedGauge.WithLabelValues("rook-ceph", "rook-ceph", distCSICephReasonMDSTrimLag)); got != 1 {
			t.Fatalf("mds_trim_lag gauge = %v, want 1", got)
		}
		select {
		case <-escCh:
		case <-time.After(2 * time.Second):
			t.Fatal("expected Ceph Wave 3 escalation")
		}
		_ = apierrors.IsForbidden
		_ = k8smeta.GVRLonghornVolume
	})
}
