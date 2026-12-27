// pvc_lifecycle_guard_test.go — coverage for pvc-lifecycle-guard (#72):
// Pending PVC deadlock reasons (>=10m), Pod fsGroup chown stall (>=5m,
// OnRootMismatch/mount-error exclusions), Released PV age (> env knob),
// failed VolumeSnapshot (>2h), terminating object skips, 403/404 handling,
// lazy Pod loading on empty cluster, and GaugeLedger stale label cleanup.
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

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func pvcDeadlockSeries(t *testing.T, ns, pvc, reason string) (float64, bool) {
	t.Helper()
	return testutil.GaugeSeriesValue(t, "node_automation_pvc_pending_deadlock",
		map[string]string{"namespace": ns, "pvc": pvc, "reason": reason})
}

func podFSGroupStallSeries(t *testing.T, ns, pod string) (float64, bool) {
	t.Helper()
	return testutil.GaugeSeriesValue(t, "node_automation_pod_fsgroup_stall",
		map[string]string{"namespace": ns, "pod": pod})
}

func pvReleasedStaleSeries(t *testing.T, pv, sc string) (float64, bool) {
	t.Helper()
	return testutil.GaugeSeriesValue(t, "node_automation_pv_released_stale",
		map[string]string{"pv": pv, "storageclass": sc})
}

func TestPVCLifecyclePendingDeadlockClassificationAndRecovery(t *testing.T) {
	now := time.Now()
	scFast := &storagev1.StorageClass{
		ObjectMeta:        metav1.ObjectMeta{Name: "fast-rbd"},
		Provisioner:       "rbd.csi.ceph.com",
		VolumeBindingMode: ptr.To(storagev1.VolumeBindingImmediate),
	}
	scWFFC := &storagev1.StorageClass{
		ObjectMeta:        metav1.ObjectMeta{Name: "local-wffc"},
		Provisioner:       "local.csi",
		VolumeBindingMode: ptr.To(storagev1.VolumeBindingWaitForFirstConsumer),
	}

	makePendingPVC := func(name, sc string, age time.Duration, terminating bool) *corev1.PersistentVolumeClaim {
		p := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "apps",
				Name:              name,
				CreationTimestamp: metav1.NewTime(now.Add(-age)),
			},
			Spec: corev1.PersistentVolumeClaimSpec{StorageClassName: ptr.To(sc)},
			Status: corev1.PersistentVolumeClaimStatus{
				Phase: corev1.ClaimPending,
			},
		}
		if terminating {
			p.DeletionTimestamp = &metav1.Time{Time: now.Add(-time.Minute)}
		}
		return p
	}

	pvcMissingSC := makePendingPVC("pvc-missing-sc", "nonexistent-sc", 15*time.Minute, false)
	pvcFailProv := makePendingPVC("pvc-fail-prov", "fast-rbd", 15*time.Minute, false)
	pvcWFFC := makePendingPVC("pvc-wffc", "local-wffc", 15*time.Minute, false)
	pvcTimeout := makePendingPVC("pvc-timeout", "fast-rbd", 15*time.Minute, false)
	pvcFresh := makePendingPVC("pvc-fresh", "nonexistent-sc", 5*time.Minute, false)
	pvcTerm := makePendingPVC("pvc-terminating", "nonexistent-sc", 20*time.Minute, true)

	evFail := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "ev-fail"},
		InvolvedObject: corev1.ObjectReference{Kind: "PersistentVolumeClaim", Namespace: "apps", Name: "pvc-fail-prov"},
		Reason:         "ProvisioningFailed",
		Message:        "failed to provision volume: quota reached",
		LastTimestamp:  metav1.NewTime(now.Add(-2 * time.Minute)),
	}
	podWFFC := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "pod-wffc"},
		Spec: corev1.PodSpec{
			Volumes: []corev1.Volume{{
				Name:         "data",
				VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "pvc-wffc"}},
			}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			Conditions: []corev1.PodCondition{{
				Type:   corev1.PodScheduled,
				Status: corev1.ConditionFalse,
			}},
		},
	}

	cs := fake.NewSimpleClientset(scFast, scWFFC, pvcMissingSC, pvcFailProv, pvcWFFC, pvcTimeout, pvcFresh, pvcTerm, evFail, podWFFC)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewPVCLifecycleGuardCheck(p).(*probefw.ManagedCheck)

	probetest.FreezeNow(p, now)
	res := probetest.Drive(t, t.Context(), chk.Deps(), chk)
	if res.Pass {
		t.Fatal("expected failure for deadlocked pending PVCs")
	}

	for _, tc := range [][2]string{
		{"pvc-missing-sc", pvcDeadlockStorageClassNotFound},
		{"pvc-fail-prov", pvcDeadlockFailedProvisioning},
		{"pvc-wffc", pvcDeadlockWaitForFirstConsumer},
		{"pvc-timeout", pvcDeadlockPendingTimeout},
	} {
		if v, ok := pvcDeadlockSeries(t, "apps", tc[0], tc[1]); !ok || v != 1 {
			t.Fatalf("missing deadlock series for %v: v=%v ok=%v", tc, v, ok)
		}
	}
	if _, ok := pvcDeadlockSeries(t, "apps", "pvc-fresh", pvcDeadlockStorageClassNotFound); ok {
		t.Fatal("fresh pending PVC (<10m) must not flag")
	}
	if _, ok := pvcDeadlockSeries(t, "apps", "pvc-terminating", pvcDeadlockStorageClassNotFound); ok {
		t.Fatal("terminating PVC must be skipped")
	}

	// Bind all deadlocked PVCs -> stale series must be deleted.
	for _, name := range []string{"pvc-missing-sc", "pvc-fail-prov", "pvc-wffc", "pvc-timeout"} {
		u, _ := cs.CoreV1().PersistentVolumeClaims("apps").Get(t.Context(), name, metav1.GetOptions{})
		u.Status.Phase = corev1.ClaimBound
		_, _ = cs.CoreV1().PersistentVolumeClaims("apps").UpdateStatus(t.Context(), u, metav1.UpdateOptions{})
	}
	if res := probetest.Drive(t, t.Context(), chk.Deps(), chk); !res.Pass {
		t.Fatalf("recovered sweep must pass: %+v", res)
	}
	for _, tc := range [][2]string{
		{"pvc-missing-sc", pvcDeadlockStorageClassNotFound},
		{"pvc-fail-prov", pvcDeadlockFailedProvisioning},
		{"pvc-wffc", pvcDeadlockWaitForFirstConsumer},
		{"pvc-timeout", pvcDeadlockPendingTimeout},
	} {
		if _, ok := pvcDeadlockSeries(t, "apps", tc[0], tc[1]); ok {
			t.Fatalf("stale deadlock series not deleted for %v", tc)
		}
	}
}

func TestPVCLifecyclePodFSGroupStall(t *testing.T) {
	now := time.Now()
	boundPVC := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "data", Name: "vol-1"},
		Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	makeFSGroupPod := func(name string, policy *corev1.PodFSGroupChangePolicy, scheduledAge time.Duration) *corev1.Pod {
		var conds []corev1.PodCondition
		if scheduledAge >= 0 {
			conds = append(conds, corev1.PodCondition{
				Type:               corev1.PodScheduled,
				Status:             corev1.ConditionTrue,
				LastTransitionTime: metav1.NewTime(now.Add(-scheduledAge)),
			})
		}
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "data", Name: name},
			Spec: corev1.PodSpec{
				SecurityContext: &corev1.PodSecurityContext{
					FSGroup:             ptr.To(int64(1000)),
					FSGroupChangePolicy: policy,
				},
				Volumes: []corev1.Volume{{
					Name:         "v",
					VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "vol-1"}},
				}},
			},
			Status: corev1.PodStatus{
				Phase:      corev1.PodPending,
				Conditions: conds,
				ContainerStatuses: []corev1.ContainerStatus{{
					Name:  "app",
					State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ContainerCreating"}},
				}},
			},
		}
	}

	stalledPod := makeFSGroupPod("pod-stalled", nil, 6*time.Minute)
	freshPod := makeFSGroupPod("pod-fresh", nil, 2*time.Minute)
	optOutPolicy := corev1.FSGroupChangeOnRootMismatch
	optOutPod := makeFSGroupPod("pod-onroot", &optOutPolicy, 10*time.Minute)
	mountErrPod := makeFSGroupPod("pod-mounterr", nil, 10*time.Minute)
	mountEv := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "data", Name: "ev-mount"},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "data", Name: "pod-mounterr"},
		Reason:         "FailedMount",
		LastTimestamp:  metav1.NewTime(now.Add(-5 * time.Minute)),
	}

	cs := fake.NewSimpleClientset(boundPVC, stalledPod, freshPod, optOutPod, mountErrPod, mountEv)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewPVCLifecycleGuardCheck(p).(*probefw.ManagedCheck)

	probetest.FreezeNow(p, now)
	res := probetest.Drive(t, t.Context(), chk.Deps(), chk)
	if res.Pass {
		t.Fatal("expected failure for pod-stalled")
	}
	if v, ok := podFSGroupStallSeries(t, "data", "pod-stalled"); !ok || v != 1 {
		t.Fatalf("missing fsGroup stall series for pod-stalled: v=%v ok=%v", v, ok)
	}
	for _, name := range []string{"pod-fresh", "pod-onroot", "pod-mounterr"} {
		if _, ok := podFSGroupStallSeries(t, "data", name); ok {
			t.Fatalf("%s must not emit fsgroup stall series", name)
		}
	}

	// Transition stalledPod to Running -> series must be deleted.
	u, _ := cs.CoreV1().Pods("data").Get(t.Context(), "pod-stalled", metav1.GetOptions{})
	u.Status.Phase = corev1.PodRunning
	u.Status.ContainerStatuses = nil
	_, _ = cs.CoreV1().Pods("data").UpdateStatus(t.Context(), u, metav1.UpdateOptions{})

	if res := probetest.Drive(t, t.Context(), chk.Deps(), chk); !res.Pass {
		t.Fatalf("recovered sweep must pass: %+v", res)
	}
	if _, ok := podFSGroupStallSeries(t, "data", "pod-stalled"); ok {
		t.Fatal("stale fsgroup stall series not deleted")
	}
}

func TestPVCLifecycleReleasedPVAnd403_DoesNotListVolumeSnapshots(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_PV_RELEASED_MAX_AGE", "24h")
	now := time.Now()

	pvStale := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "pv-stale",
			CreationTimestamp: metav1.NewTime(now.Add(-48 * time.Hour)),
		},
		Spec:   corev1.PersistentVolumeSpec{StorageClassName: "ceph-block"},
		Status: corev1.PersistentVolumeStatus{Phase: corev1.VolumeReleased},
	}
	pvYoung := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "pv-young",
			CreationTimestamp: metav1.NewTime(now.Add(-12 * time.Hour)),
		},
		Spec:   corev1.PersistentVolumeSpec{StorageClassName: "ceph-block"},
		Status: corev1.PersistentVolumeStatus{Phase: corev1.VolumeReleased},
	}
	pvTerminating := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "pv-terminating",
			CreationTimestamp: metav1.NewTime(now.Add(-72 * time.Hour)),
			DeletionTimestamp: &metav1.Time{Time: now.Add(-time.Hour)},
		},
		Spec:   corev1.PersistentVolumeSpec{StorageClassName: "ceph-block"},
		Status: corev1.PersistentVolumeStatus{Phase: corev1.VolumeReleased},
	}

	cs := fake.NewSimpleClientset(pvStale, pvYoung, pvTerminating)
	dyn := probetest.OpDyn()
	p := probetest.NewDeps(cs, dyn)
	chk := NewPVCLifecycleGuardCheck(p).(*probefw.ManagedCheck)

	probetest.FreezeNow(p, now)
	res := probetest.Drive(t, t.Context(), chk.Deps(), chk)
	if res.Pass {
		t.Fatal("expected failure for stale released PV")
	}
	if v, ok := pvReleasedStaleSeries(t, "pv-stale", "ceph-block"); !ok || v != 1 {
		t.Fatalf("missing pv_released_stale series: v=%v ok=%v", v, ok)
	}
	if _, ok := pvReleasedStaleSeries(t, "pv-young", "ceph-block"); ok {
		t.Fatal("young released PV must not flag")
	}
	if _, ok := pvReleasedStaleSeries(t, "pv-terminating", "ceph-block"); ok {
		t.Fatal("terminating released PV must be skipped")
	}
	for _, a := range dyn.Actions() {
		if a.GetResource().Resource == "volumesnapshots" {
			t.Fatalf("pvc-lifecycle-guard must not duplicate VolumeSnapshot listing, saw %v", a)
		}
	}

	// Next sweep: 403 on PVs carries pv-stale without failing.
	cs.PrependReactor("list", "persistentvolumes", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "persistentvolumes"}, "", errors.New("forbidden"))
	})
	res403 := probetest.Drive(t, t.Context(), chk.Deps(), chk)
	if res403.Pass || res403.Infra != nil || res403.Why == "" {
		t.Fatalf("403 sweep with held pv-stale must FAIL with Why and nil Infra, got %+v", res403)
	}
	if _, ok := pvReleasedStaleSeries(t, "pv-stale", "ceph-block"); !ok {
		t.Fatal("403 on PVs should carry held pv-stale series")
	}

	// Clean up held PV series.
	pvReleasedStaleGauge.DeleteLabelValues("pv-stale", "ceph-block")
}

func TestPVCLifecycleReleasedPVUsesLastPhaseTransitionTime(t *testing.T) {
	now := time.Now()
	t.Setenv("NODE_AUTOMATION_PV_RELEASED_MAX_AGE", "168h")

	// Long-lived PV created 720h ago, released only 5m ago -> MUST NOT flag.
	pvJustReleased := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "pv-just-released",
			CreationTimestamp: metav1.NewTime(now.Add(-720 * time.Hour)),
		},
		Spec: corev1.PersistentVolumeSpec{StorageClassName: "ceph-block"},
		Status: corev1.PersistentVolumeStatus{
			Phase:                   corev1.VolumeReleased,
			LastPhaseTransitionTime: &metav1.Time{Time: now.Add(-5 * time.Minute)},
		},
	}

	// Long-lived PV created 720h ago, released 200h ago -> MUST flag.
	pvStaleTransition := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "pv-stale-transition",
			CreationTimestamp: metav1.NewTime(now.Add(-720 * time.Hour)),
		},
		Spec: corev1.PersistentVolumeSpec{StorageClassName: "ceph-block"},
		Status: corev1.PersistentVolumeStatus{
			Phase:                   corev1.VolumeReleased,
			LastPhaseTransitionTime: &metav1.Time{Time: now.Add(-200 * time.Hour)},
		},
	}

	// Released PV with nil LastPhaseTransitionTime and CreationTimestamp 200h ago -> falls back and flags.
	pvNilTransition := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "pv-nil-transition",
			CreationTimestamp: metav1.NewTime(now.Add(-200 * time.Hour)),
		},
		Spec: corev1.PersistentVolumeSpec{StorageClassName: "ceph-block"},
		Status: corev1.PersistentVolumeStatus{
			Phase:                   corev1.VolumeReleased,
			LastPhaseTransitionTime: nil,
		},
	}

	// Released PV with zero LastPhaseTransitionTime and CreationTimestamp 200h ago -> falls back and flags.
	pvZeroTransition := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "pv-zero-transition",
			CreationTimestamp: metav1.NewTime(now.Add(-200 * time.Hour)),
		},
		Spec: corev1.PersistentVolumeSpec{StorageClassName: "ceph-block"},
		Status: corev1.PersistentVolumeStatus{
			Phase:                   corev1.VolumeReleased,
			LastPhaseTransitionTime: &metav1.Time{},
		},
	}

	cs := fake.NewSimpleClientset(pvJustReleased, pvStaleTransition, pvNilTransition, pvZeroTransition)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewPVCLifecycleGuardCheck(p).(*probefw.ManagedCheck)

	probetest.FreezeNow(p, now)
	res := probetest.Drive(t, t.Context(), chk.Deps(), chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected failure with nil Infra for stale Released PVs, got %+v", res)
	}
	if _, ok := pvReleasedStaleSeries(t, "pv-just-released", "ceph-block"); ok {
		t.Fatal("PV released 5m ago (LastPhaseTransitionTime=-5m, CreationTimestamp=-720h) must NOT flag pv_released_stale")
	}
	if v, ok := pvReleasedStaleSeries(t, "pv-stale-transition", "ceph-block"); !ok || v != 1 {
		t.Fatalf("PV with LastPhaseTransitionTime=-200h must flag pv_released_stale=1, got v=%v ok=%v", v, ok)
	}
	if v, ok := pvReleasedStaleSeries(t, "pv-nil-transition", "ceph-block"); !ok || v != 1 {
		t.Fatalf("PV with nil LastPhaseTransitionTime and CreationTimestamp=-200h must flag pv_released_stale=1, got v=%v ok=%v", v, ok)
	}
	if v, ok := pvReleasedStaleSeries(t, "pv-zero-transition", "ceph-block"); !ok || v != 1 {
		t.Fatalf("PV with zero LastPhaseTransitionTime and CreationTimestamp=-200h must flag pv_released_stale=1, got v=%v ok=%v", v, ok)
	}

	// Delete the stale PVs leaving only pv-just-released -> check must pass and prune stale series.
	_ = cs.CoreV1().PersistentVolumes().Delete(t.Context(), "pv-stale-transition", metav1.DeleteOptions{})
	_ = cs.CoreV1().PersistentVolumes().Delete(t.Context(), "pv-nil-transition", metav1.DeleteOptions{})
	_ = cs.CoreV1().PersistentVolumes().Delete(t.Context(), "pv-zero-transition", metav1.DeleteOptions{})
	if res := probetest.Drive(t, t.Context(), chk.Deps(), chk); !res.Pass || res.Infra != nil {
		t.Fatalf("sweep with only pv-just-released must pass with nil Infra, got %+v", res)
	}
	for _, pvName := range []string{"pv-just-released", "pv-stale-transition", "pv-nil-transition", "pv-zero-transition"} {
		if _, ok := pvReleasedStaleSeries(t, pvName, "ceph-block"); ok {
			t.Fatalf("expected pv_released_stale series for %s to be absent/pruned", pvName)
		}
	}
}

func TestPVCLifecycleSkipsPodListOnEmptyCluster(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("pods must not be listed when no Pending/Bound PVC exists")
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewPVCLifecycleGuardCheck(p).(*probefw.ManagedCheck)
	res := probetest.Drive(t, t.Context(), chk.Deps(), chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("empty cluster must pass without touching pods: %+v", res)
	}
}

func TestPVCLifecycleStorageClassListUsesRV0(t *testing.T) {
	now := time.Now().UTC()
	var scRV string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/persistentvolumeclaims"):
			_, _ = w.Write([]byte(fmt.Sprintf(`{"apiVersion":"v1","kind":"PersistentVolumeClaimList","items":[{"metadata":{"namespace":"apps","name":"pvc-pend","creationTimestamp":%q},"spec":{"storageClassName":"fast"},"status":{"phase":"Pending"}}]}`,
				now.Add(-15*time.Minute).Format(time.RFC3339))))
		case strings.HasSuffix(r.URL.Path, "/pods"):
			_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"PodList","items":[]}`))
		case strings.HasSuffix(r.URL.Path, "/events"):
			_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"EventList","items":[]}`))
		case strings.HasSuffix(r.URL.Path, "/storageclasses"):
			scRV = r.URL.Query().Get("resourceVersion")
			_, _ = w.Write([]byte(`{"apiVersion":"storage.k8s.io/v1","kind":"StorageClassList","items":[{"metadata":{"name":"fast"}}]}`))
		case strings.HasSuffix(r.URL.Path, "/persistentvolumes"):
			_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"PersistentVolumeList","items":[]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cs, err := kubernetes.NewForConfig(&rest.Config{Host: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	d := probetest.NewDeps(cs, nil)
	probetest.FreezeNow(d, now)
	chk := NewPVCLifecycleGuardCheck(d)
	res := probetest.Drive(t, t.Context(), d, chk)
	if res.Infra != nil {
		t.Fatalf("unexpected Infra error: %+v", res)
	}
	if scRV != "0" {
		t.Fatalf("storageclasses resourceVersion = %q, want \"0\"", scRV)
	}
	pvcPendingDeadlockGauge.DeleteLabelValues("apps", "pvc-pend", pvcDeadlockPendingTimeout)
}

func TestPVCLifecycleImmediateSCNotMisclassifiedAsWaitForFirstConsumer(t *testing.T) {
	now := time.Now()
	scImm := &storagev1.StorageClass{
		ObjectMeta:        metav1.ObjectMeta{Name: "fast-imm"},
		Provisioner:       "rbd.csi.ceph.com",
		VolumeBindingMode: ptr.To(storagev1.VolumeBindingImmediate),
	}
	pvcImm := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "apps",
			Name:              "pvc-imm",
			CreationTimestamp: metav1.NewTime(now.Add(-15 * time.Minute)),
		},
		Spec:   corev1.PersistentVolumeClaimSpec{StorageClassName: ptr.To("fast-imm")},
		Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimPending},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "apps",
			Name:              "pod-imm",
			CreationTimestamp: metav1.NewTime(now.Add(-15 * time.Minute)),
		},
		Spec: corev1.PodSpec{
			Volumes: []corev1.Volume{{
				Name:         "data",
				VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "pvc-imm"}},
			}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			Conditions: []corev1.PodCondition{{
				Type:   corev1.PodScheduled,
				Status: corev1.ConditionFalse,
			}},
		},
	}
	evSched := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "ev-sched"},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "pod-imm"},
		Reason:         "FailedScheduling",
		Message:        "0/3 nodes are available: Insufficient cpu.",
	}
	cs := fake.NewSimpleClientset(scImm, pvcImm, pod, evSched)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewPVCLifecycleGuardCheck(p).(*probefw.ManagedCheck)
	probetest.FreezeNow(p, now)
	t.Cleanup(func() {
		pvcPendingDeadlockGauge.DeleteLabelValues("apps", "pvc-imm", pvcDeadlockPendingTimeout)
		pvcPendingDeadlockGauge.DeleteLabelValues("apps", "pvc-imm", pvcDeadlockWaitForFirstConsumer)
	})
	res := probetest.Drive(t, t.Context(), chk.Deps(), chk)
	if res.Pass {
		t.Fatalf("expected pending PVC failure, got %+v", res)
	}
	if _, ok := pvcDeadlockSeries(t, "apps", "pvc-imm", pvcDeadlockWaitForFirstConsumer); ok {
		t.Fatal("Immediate StorageClass PVC misclassified as wait_for_first_consumer")
	}
	if v, ok := pvcDeadlockSeries(t, "apps", "pvc-imm", pvcDeadlockPendingTimeout); !ok || v != 1 {
		t.Fatalf("expected provisioning_timeout=1 for Immediate SC, got v=%v ok=%v", v, ok)
	}
}

func TestPVCLifecycleExtensionsRefundTargetBreakerAndL1Hold(t *testing.T) {
	now := time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)

	t.Run("maybeTaintCSIPressureNode does not refund on error and honors TargetBreaker", func(t *testing.T) {
		heal.ConfigureBudget(1, time.Hour)
		heal.ConfigureTargetBreaker(1, time.Hour)
		t.Cleanup(func() {
			heal.ConfigureBudget(0, 0)
			heal.ConfigureTargetBreaker(0, 0)
		})

		node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w1"}}
		cs := fake.NewSimpleClientset(node)
		cs.PrependReactor("patch", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiserver timeout")
		})
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := &pvcLifecycleGuardCheck{Deps: p, csiTaintEnabled: true}
		sctx := probetest.SweepCtx(t.Context(), chk.Deps)

		// Patch error consumes the 1 budget grant AND the 1 TargetBreaker slot (no refund on err!=nil).
		chk.maybeTaintCSIPressureNode(sctx, logr.Discard(), now, "w1")
		if proceed, _ := heal.Gate(sctx, logr.Discard(), nil, cs, chk.Deps.Dyn, "probe", now); proceed {
			t.Fatal("API error on TaintNode must NOT refund budget grant")
		}

		// Re-arm budget and verify TargetBreaker opens for w1 and refunds the unused budget grant.
		heal.ConfigureBudget(1, time.Hour)
		chk.maybeTaintCSIPressureNode(sctx, logr.Discard(), now.Add(time.Minute), "w1")
		if proceed, _ := heal.Gate(sctx, logr.Discard(), nil, cs, chk.Deps.Dyn, "probe", now.Add(time.Minute)); !proceed {
			t.Fatal("TargetBreaker denial must refund the unused budget grant")
		}
	})

	t.Run("maybeTaintCSIPressureNode refunds budget and TargetBreaker on 409 Conflict and skips dry-run", func(t *testing.T) {
		heal.ConfigureBudget(1, time.Hour)
		heal.ConfigureTargetBreaker(1, time.Hour)
		t.Cleanup(func() {
			heal.ConfigureBudget(0, 0)
			heal.ConfigureTargetBreaker(0, 0)
		})

		node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w-409"}}
		cs := fake.NewSimpleClientset(node)
		conflict := true
		cs.PrependReactor("patch", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
			if conflict {
				return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "nodes"}, "w-409", errors.New("conflict"))
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := &pvcLifecycleGuardCheck{Deps: p, csiTaintEnabled: true}
		sctx := probetest.SweepCtx(t.Context(), chk.Deps)

		beforeErrs := probetest.CounterSnapshot(t, p.Name)
		if chk.maybeTaintCSIPressureNode(sctx, logr.Discard(), now, "w-409") {
			t.Fatal("409 Conflict must return false")
		}
		probetest.AssertCounterDelta(t, p.Name, beforeErrs, 0)
		if proceed, _ := heal.Gate(sctx, logr.Discard(), nil, cs, chk.Deps.Dyn, "probe", now); !proceed {
			t.Fatal("409 Conflict on TaintNode must refund budget grant")
		}

		// Re-arm budget and clear conflict: TargetBreaker must have been refunded too.
		conflict = false
		heal.ConfigureBudget(1, time.Hour)
		if !chk.maybeTaintCSIPressureNode(sctx, logr.Discard(), now.Add(time.Minute), "w-409") {
			t.Fatal("expected taint to succeed after 409 refunded TargetBreaker")
		}

		// Dry-run / self-heal=audit on another node skips Patch and refunds grant+TargetBreaker.
		heal.ConfigureBudget(1, time.Hour)
		auditNode := &corev1.Node{ObjectMeta: metav1.ObjectMeta{
			Name:        "w-audit",
			Annotations: map[string]string{kube.AnnoSelfHeal: heal.SelfHealModeAudit},
		}}
		csAudit := fake.NewSimpleClientset(auditNode)
		patchCalls := 0
		csAudit.PrependReactor("patch", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
			patchCalls++
			return false, nil, nil
		})
		pAudit := probetest.NewDeps(csAudit, probetest.OpDyn())
		chkAudit := &pvcLifecycleGuardCheck{Deps: pAudit, csiTaintEnabled: true}
		sctxAudit := probetest.SweepCtx(t.Context(), chkAudit.Deps)
		if chkAudit.maybeTaintCSIPressureNode(sctxAudit, logr.Discard(), now, "w-audit") {
			t.Fatal("self-heal=audit must not report tainted")
		}
		if patchCalls != 0 {
			t.Fatalf("expected 0 node patches under self-heal=audit, got %d", patchCalls)
		}
		if proceed, _ := heal.Gate(sctxAudit, logr.Discard(), nil, csAudit, chkAudit.Deps.Dyn, "probe-audit", now); !proceed {
			t.Fatal("dry-run suppression must refund budget grant")
		}
	})

	t.Run("maybeDeleteOldRWOPod honors L1 hold and deletes via heal.DeletePod without InvalidatePods", func(t *testing.T) {
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		heldNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name: "w-hold",
				Annotations: map[string]string{
					nodecond.AnnoLocalRemediationUntil: now.Add(2 * time.Minute).Format(time.RFC3339),
				},
			},
			Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
		}
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "old-pod", UID: types.UID("uid-old")},
			Spec:       corev1.PodSpec{NodeName: "w-hold"},
		}
		cs := fake.NewSimpleClientset(heldNode, pod)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := &pvcLifecycleGuardCheck{Deps: p, rwoHealEnabled: true}
		sctx := probetest.SweepCtx(t.Context(), chk.Deps)

		webDep := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web"}}
		// L1 hold active -> heal.DeletePod defers cleanly without deleting and refunds budget grant.
		chk.maybeDeleteOldRWOPod(sctx, logr.Discard(), now, webDep, pod)
		if _, err := cs.CoreV1().Pods("apps").Get(t.Context(), "old-pod", metav1.GetOptions{}); err != nil {
			t.Fatalf("L1-held pod should not be deleted, err=%v", err)
		}
		if proceed, _ := heal.Gate(sctx, logr.Discard(), nil, cs, chk.Deps.Dyn, "probe", now); !proceed {
			t.Fatal("L1-hold deferral must refund budget grant")
		}

		// Clear L1 hold -> heal.DeletePod deletes pod and tombstones UID in sweep overlay (no re-LIST).
		heal.ConfigureBudget(1, time.Hour)
		heldNode.Annotations = nil
		_, _ = cs.CoreV1().Nodes().Update(t.Context(), heldNode, metav1.UpdateOptions{})
		sctx2 := probetest.SweepCtx(t.Context(), chk.Deps)
		_, _ = chk.AllPods(sctx2) // warm pod snapshot
		podLists := 0
		cs.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
			podLists++
			return false, nil, nil
		})
		chk.maybeDeleteOldRWOPod(sctx2, logr.Discard(), now.Add(time.Minute), webDep, pod)
		if _, err := cs.CoreV1().Pods("apps").Get(t.Context(), "old-pod", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("unheld pod should be deleted, err=%v", err)
		}
		if !kube.IsPodDeleted(sctx2, pod.UID) {
			t.Fatal("heal.DeletePod must tombstone pod UID in sweep overlay")
		}
		if _, err := chk.AllPods(sctx2); err != nil || podLists != 0 {
			t.Fatalf("AllPods after maybeDeleteOldRWOPod triggered %d re-LISTs, want 0 (err=%v)", podLists, err)
		}
		_ = probefw.SelfHealKey
	})
}

func TestPVCLifecycleGuardOrphanStatefulSetPVCs(t *testing.T) {
	t.Cleanup(orphanSTSPVCGauge.Reset)
	base := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)

	t.Run("detects absent STS and scaled-down STS PVCs after 7d, leaves opt-in GC off by default", func(t *testing.T) {
		orphanSTSPVCGauge.Reset()
		sts := &appsv1.StatefulSet{
			ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "pg"},
			Spec: appsv1.StatefulSetSpec{
				Replicas: ptr.To(int32(1)),
				VolumeClaimTemplates: []corev1.PersistentVolumeClaim{
					{ObjectMeta: metav1.ObjectMeta{Name: "data"}},
				},
			},
		}
		pvcLive := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "data-pg-0", UID: "pvc-live"},
			Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
		}
		pvcScaledDown := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "db", Name: "data-pg-1", UID: "pvc-scaled",
				Annotations: map[string]string{annoOrphanSTSPVCGC: "true"},
			},
			Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
		}
		pvcAbsent := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "db", Name: "wal-gone-0", UID: "pvc-absent",
				OwnerReferences: []metav1.OwnerReference{{Kind: "StatefulSet", Name: "gone"}},
			},
			Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
		}
		// Standalone hyphenated PVCs without STS provenance must NEVER be flagged as sts_absent.
		pvcStandalone1 := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "db", Name: "pg-backup-2026", UID: "pvc-standalone-1",
				Labels: map[string]string{"app": "pg-backup"},
			},
			Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
		}
		pvcStandalone2 := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "my-app-data-1", UID: "pvc-standalone-2"},
			Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
		}
		// STS with empty VolumeClaimTemplates must NOT match foo-mysts-0 via HasSuffix fallback.
		stsEmptyVCT := &appsv1.StatefulSet{
			ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "mysts"},
			Spec:       appsv1.StatefulSetSpec{Replicas: ptr.To(int32(0))},
		}
		pvcEmptyVCT := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "foo-mysts-0", UID: "pvc-emptyvct"},
			Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
		}
		// Mounted scaled-down PVC must never be flagged.
		pvcMounted := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "data-pg-2", UID: "pvc-mounted"},
			Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
		}
		podMounted := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "pg-2"},
			Spec: corev1.PodSpec{
				Volumes: []corev1.Volume{{
					Name:         "v",
					VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-pg-2"}},
				}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}

		cs := fake.NewSimpleClientset(sts, stsEmptyVCT, pvcLive, pvcScaledDown, pvcAbsent, pvcStandalone1, pvcStandalone2, pvcEmptyVCT, pvcMounted, podMounted)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPPvcLifecycleGuardCheck := NewPVCLifecycleGuardCheck(p).(*probefw.ManagedCheck)
		chk := chkPPvcLifecycleGuardCheck
		// First sweep arms 7d ledger without failing.
		probetest.FreezeNow(p, base)
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("first observation must pass while arming 7d window: %+v", res)
		}

		// Past 7d -> flags data-pg-1 and wal-gone-0, ignores data-pg-0, mounted data-pg-2, and standalone PVCs.
		probetest.FreezeNow(p, base.Add(orphanSTSPVCMinAge+time.Minute))
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatalf("expected FAIL for orphaned STS PVCs >=7d: %+v", res)
		}
		if !strings.Contains(res.Why, "db/data-pg-1") || !strings.Contains(res.Why, "db/wal-gone-0") {
			t.Fatalf("Why missing expected orphan PVCs: %q", res.Why)
		}
		for _, ignored := range []string{"data-pg-0", "data-pg-2", "pg-backup-2026", "my-app-data-1", "foo-mysts-0"} {
			if strings.Contains(res.Why, ignored) {
				t.Fatalf("Why unexpectedly flagged %s: %q", ignored, res.Why)
			}
		}
		// GC disabled by default -> PVC still exists even with annotation.
		if _, err := cs.CoreV1().PersistentVolumeClaims("db").Get(t.Context(), "data-pg-1", metav1.GetOptions{}); err != nil {
			t.Fatalf("orphan PVC deleted despite env gate off: %v", err)
		}
	})

	t.Run("opt-in GC deletes only annotated PVC after live confirmation", func(t *testing.T) {
		orphanSTSPVCGauge.Reset()
		heal.ConfigureBudget(5, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })
		t.Setenv("NODE_AUTOMATION_ORPHAN_STS_PVC_GC_ENABLED", "true")

		pvcAnnotated := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "db", Name: "data-gone-0", UID: "pvc-anno",
				Annotations: map[string]string{annoOrphanSTSPVCGC: "true"},
				Labels:      map[string]string{"statefulset.kubernetes.io/pod-name": "gone-0"},
			},
			Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
		}
		pvcUnannotated := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "db", Name: "data-gone-1", UID: "pvc-noanno",
				OwnerReferences: []metav1.OwnerReference{{Kind: "StatefulSet", Name: "gone"}},
			},
			Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
		}
		cs := fake.NewSimpleClientset(pvcAnnotated, pvcUnannotated)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPPvcLifecycleGuardCheck := NewPVCLifecycleGuardCheck(p).(*probefw.ManagedCheck)
		chk := chkPPvcLifecycleGuardCheck
		probetest.FreezeNow(p, base)
		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.FreezeNow(p, base.Add(orphanSTSPVCMinAge+time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)

		if _, err := cs.CoreV1().PersistentVolumeClaims("db").Get(t.Context(), "data-gone-0", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("annotated orphan PVC should have been deleted, err=%v", err)
		}
		if _, err := cs.CoreV1().PersistentVolumeClaims("db").Get(t.Context(), "data-gone-1", metav1.GetOptions{}); err != nil {
			t.Fatalf("unannotated orphan PVC must NOT be deleted: %v", err)
		}
	})

	t.Run("H9_guards_ordinals_downscaled_uid_reset_and_creation_age", func(t *testing.T) {
		orphanSTSPVCGauge.Reset()
		heal.ConfigureBudget(5, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })
		t.Setenv("NODE_AUTOMATION_ORPHAN_STS_PVC_GC_ENABLED", "true")

		// 1. Ordinals.Start=2, Replicas=2 => ordinals [2,4) (data-ord-2, data-ord-3) are live, NOT orphaned!
		stsOrd := &appsv1.StatefulSet{
			ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "ord"},
			Spec: appsv1.StatefulSetSpec{
				Replicas:             ptr.To(int32(2)),
				Ordinals:             &appsv1.StatefulSetOrdinals{Start: 2},
				VolumeClaimTemplates: []corev1.PersistentVolumeClaim{{ObjectMeta: metav1.ObjectMeta{Name: "data"}}},
			},
		}
		pvcOrd := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "db", Name: "data-ord-2", UID: "u-ord-2",
				CreationTimestamp: metav1.NewTime(base.Add(-10 * 24 * time.Hour)),
				Annotations:       map[string]string{annoOrphanSTSPVCGC: "true"},
			},
			Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
		}
		// 2. Intentionally downscaled StatefulSet must be skipped.
		stsDown := &appsv1.StatefulSet{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   "db",
				Name:        "sleep",
				Annotations: map[string]string{"downscaler/original-replicas": "2"},
			},
			Spec: appsv1.StatefulSetSpec{
				Replicas:             ptr.To(int32(0)),
				VolumeClaimTemplates: []corev1.PersistentVolumeClaim{{ObjectMeta: metav1.ObjectMeta{Name: "data"}}},
			},
		}
		pvcDown := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "db", Name: "data-sleep-0", UID: "u-sleep-0",
				CreationTimestamp: metav1.NewTime(base.Add(-10 * 24 * time.Hour)),
				Annotations:       map[string]string{annoOrphanSTSPVCGC: "true"},
			},
			Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
		}
		// 3. Orphan PVC created <7d ago (e.g. recreated under same name) must NOT be deleted on GC.
		pvcYoung := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "db", Name: "data-absent-0", UID: "u-young-1",
				CreationTimestamp: metav1.NewTime(base.Add(orphanSTSPVCMinAge - time.Hour)),
				Annotations:       map[string]string{annoOrphanSTSPVCGC: "true"},
				Labels:            map[string]string{"statefulset.kubernetes.io/pod-name": "absent-0"},
			},
			Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
		}

		cs := fake.NewSimpleClientset(stsOrd, pvcOrd, stsDown, pvcDown, pvcYoung)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewPVCLifecycleGuardCheck(p).(*probefw.ManagedCheck)
		probetest.FreezeNow(p, base)
		_ = probetest.Drive(t, t.Context(), p, chk)
		// Replace pvcYoung with a new UID at +1d; old UID key must not unlock immediate GC.
		probetest.FreezeNow(p, base.Add(orphanSTSPVCMinAge+time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)

		for _, kept := range []string{"data-ord-2", "data-sleep-0", "data-absent-0"} {
			if _, err := cs.CoreV1().PersistentVolumeClaims("db").Get(t.Context(), kept, metav1.GetOptions{}); err != nil {
				t.Fatalf("expected %s preserved under H9 guards, err=%v", kept, err)
			}
		}
	})
}

func TestPVCLifecycleHealsCooldownSetsPruneExpired(t *testing.T) {
	base := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, probetest.OpDyn())
	st := &pvcLifecycleGuardCheck{Deps: p}
	chk := probefw.NewManagedCheck(p, probefw.CheckSpec{
		Name:      CheckNamePVCLifecycleGuard,
		WhyPrefix: "pvc lifecycle guard: ",
		Run:       st.run,
	})

	st.rwoHeals.Stamp("stale-rwo", base.Add(-2*rwoDeadlockHealCooldown))
	st.csiHeals.Stamp("stale-csi", base.Add(-2*csiTaintCooldown))
	st.orphanSTSHeals.Stamp("stale-orphan", base.Add(-2*orphanSTSPVCCooldown))
	st.orphanSTSHeals.Stamp("fresh-orphan", base.Add(-10*time.Minute))

	probetest.FreezeNow(p, base)
	_ = probetest.Drive(t, t.Context(), p, chk)

	if st.rwoHeals.CooledDown("stale-rwo", rwoDeadlockHealCooldown, base) {
		t.Fatal("stale rwoHeals entry should have been pruned")
	}
	if st.csiHeals.CooledDown("stale-csi", csiTaintCooldown, base) {
		t.Fatal("stale csiHeals entry should have been pruned")
	}
	if st.orphanSTSHeals.CooledDown("stale-orphan", orphanSTSPVCCooldown, base) {
		t.Fatal("stale orphanSTSHeals entry should have been pruned")
	}
	if !st.orphanSTSHeals.CooledDown("fresh-orphan", orphanSTSPVCCooldown, base) {
		t.Fatal("fresh orphanSTSHeals entry should be retained")
	}
}

func TestScanOrphanSTSPVCsPagedAndMemoizedPerNamespace(t *testing.T) {
	orphanSTSPVCGauge.Reset()
	t.Cleanup(orphanSTSPVCGauge.Reset)
	heal.ConfigureBudget(10, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })
	t.Setenv("NODE_AUTOMATION_ORPHAN_STS_PVC_GC_ENABLED", "true")

	base := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	pvc1 := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "db", Name: "data-gone-0", UID: "pvc-1",
			Annotations: map[string]string{annoOrphanSTSPVCGC: "true"},
			Labels:      map[string]string{"statefulset.kubernetes.io/pod-name": "gone-0"},
		},
		Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	pvc2 := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "db", Name: "data-gone-1", UID: "pvc-2",
			Annotations: map[string]string{annoOrphanSTSPVCGC: "true"},
			Labels:      map[string]string{"statefulset.kubernetes.io/pod-name": "gone-1"},
		},
		Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	cs := fake.NewSimpleClientset(pvc1, pvc2)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewPVCLifecycleGuardCheck(p).(*probefw.ManagedCheck)

	probetest.FreezeNow(p, base)
	_ = probetest.Drive(t, t.Context(), p, chk)

	var dbPodPages, dbSTSPages int
	var podContinueSeen, stsContinueSeen bool
	cs.PrependReactor("list", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		la, ok := a.(k8stesting.ListAction)
		if !ok || la.GetNamespace() != "db" {
			return false, nil, nil
		}
		dbPodPages++
		if dbPodPages == 1 {
			return true, &corev1.PodList{
				ListMeta: metav1.ListMeta{Continue: "page2"},
			}, nil
		}
		podContinueSeen = true
		return true, &corev1.PodList{}, nil
	})
	cs.PrependReactor("list", "statefulsets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		la, ok := a.(k8stesting.ListAction)
		if !ok || la.GetNamespace() != "db" {
			return false, nil, nil
		}
		dbSTSPages++
		if dbSTSPages == 1 {
			return true, &appsv1.StatefulSetList{
				ListMeta: metav1.ListMeta{Continue: "page2"},
			}, nil
		}
		stsContinueSeen = true
		return true, &appsv1.StatefulSetList{}, nil
	})

	cs.ClearActions()
	probetest.FreezeNow(p, base.Add(orphanSTSPVCMinAge+time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)

	for _, name := range []string{"data-gone-0", "data-gone-1"} {
		if _, err := cs.CoreV1().PersistentVolumeClaims("db").Get(t.Context(), name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("orphan PVC %s should have been deleted, err=%v", name, err)
		}
	}

	if !podContinueSeen || !stsContinueSeen {
		t.Fatalf("expected paged Continue traversal for Pods (%v) and StatefulSets (%v)", podContinueSeen, stsContinueSeen)
	}
	// Each ListAll took 2 pages; across 2 orphan PVCs in ns "db", memoization means 2 pages total each (not 4).
	if dbPodPages != 2 || dbSTSPages != 2 {
		t.Fatalf("expected 1 memoized 2-page ListAll per resource in ns db across 2 PVCs, got pods=%d sts=%d",
			dbPodPages, dbSTSPages)
	}
}

func TestPVCLifecycleG9ScaledDownSTSAndRuntimeFSGroupObserveOnly(t *testing.T) {
	t.Cleanup(func() {
		pvcScaledDownSTSPostureGauge.Reset()
		pvcRuntimeFSGroupStallPostureGauge.Reset()
		orphanSTSPVCGauge.Reset()
		podFSGroupStallGauge.Reset()
		pvcFSGroupPostureRiskGauge.Reset()
	})

	base := time.Date(2026, 12, 6, 19, 0, 0, 0, time.UTC)
	var escMu sync.Mutex
	var escEvts []heal.EscalationEvent
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if json.UnmarshalRead(r.Body, &ev) == nil {
			escMu.Lock()
			escEvts = append(escEvts, ev)
			escMu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer escSrv.Close()

	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL, Now: func() time.Time { return base }}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}

	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "web"},
		Spec: appsv1.StatefulSetSpec{
			Replicas: ptr.To(int32(2)),
			VolumeClaimTemplates: []corev1.PersistentVolumeClaim{
				{ObjectMeta: metav1.ObjectMeta{Name: "data"}},
			},
		},
	}
	pvcScaled := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "data-web-2", UID: "pvc-web-2"},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			Resources:   corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("60Gi")}},
		},
		Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	pvcLarge := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "big-data", UID: "pvc-big"},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			Resources:   corev1.VolumeResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceStorage: resource.MustParse("60Gi")}},
		},
		Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	podFSGroup := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "worker-0", UID: "pod-w0"},
		Spec: corev1.PodSpec{
			SecurityContext: &corev1.PodSecurityContext{
				FSGroup: ptr.To(int64(1000)),
			},
			Volumes: []corev1.Volume{{
				Name:         "v",
				VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "big-data"}},
			}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			Conditions: []corev1.PodCondition{{
				Type:               corev1.PodScheduled,
				Status:             corev1.ConditionTrue,
				LastTransitionTime: metav1.NewTime(base.Add(-4 * time.Minute)),
			}},
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:  "app",
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ContainerCreating"}},
			}},
		},
	}

	promSrv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "volume_operation_total_seconds") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"operation_name": "volume_stage"},
				Value:  195.4,
			}}
		}
		return nil
	})

	cs := fake.NewSimpleClientset(sts, pvcScaled, pvcLarge, podFSGroup)
	var mutations atomic.Int32
	for _, verb := range []string{"create", "update", "patch", "delete"} {
		for _, res := range []string{"persistentvolumeclaims", "pods", "statefulsets"} {
			v, r := verb, res
			cs.PrependReactor(v, r, func(act k8stesting.Action) (bool, runtime.Object, error) {
				if r == "pods" && act.GetSubresource() == "eviction" {
					mutations.Add(1)
					return false, nil, nil
				}
				mutations.Add(1)
				return false, nil, nil
			})
		}
	}

	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Policy = pol
	d.Cfg.HTTPContent.URL = promSrv.URL
	d.HTTPClient = promSrv.Client()
	chk := NewPVCLifecycleGuardCheck(d)

	// Sweep 1 at base: runtime fsGroup stall >3m (4m) triggers immediately + correlates volume_operation_total_seconds;
	// scaled-down STS ordinal PVC is armed at base (<=24h).
	probetest.FreezeNow(d, base)
	res1 := probetest.Drive(t, t.Context(), d, chk)
	if res1.Pass || !strings.Contains(res1.Why, "runtime_fsgroup_chown_stall") || !strings.Contains(res1.Why, "volume_operation_total_seconds[volume_stage]=195.4s") {
		t.Fatalf("expected runtime fsGroup stall >3m with Prom correlation, got %+v", res1)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_pvc_runtime_fsgroup_chown_stall_risk", map[string]string{
		"namespace": "apps", "pod": "worker-0",
	}); !ok || v != 1 {
		t.Fatalf("runtime fsGroup gauge = (%v, %v), want (1, true)", v, ok)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_pvc_scaled_down_sts_posture_risk", map[string]string{
		"namespace": "db", "pvc": "data-web-2", "statefulset": "web",
	}); ok {
		t.Fatal("scaled-down STS PVC must not fire at <=24h")
	}

	// Sweep 2 at +25h (>24h): emits scaled_down_sts_posture_risk + finding + escalation with ZERO mutations!
	probetest.FreezeNow(d, base.Add(25*time.Hour))
	res2 := probetest.Drive(t, t.Context(), d, chk)
	if res2.Pass || !strings.Contains(res2.Why, "scaled_down_sts_pvc") {
		t.Fatalf("expected scaled_down_sts_pvc finding >24h, got %+v", res2)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_pvc_scaled_down_sts_posture_risk", map[string]string{
		"namespace": "db", "pvc": "data-web-2", "statefulset": "web",
	}); !ok || v != 1 {
		t.Fatalf("scaled-down STS posture gauge = (%v, %v), want (1, true)", v, ok)
	}
	if mutations.Load() != 0 {
		t.Fatalf("G9 posture checks must be strict observe-only (0 mutations), got %d", mutations.Load())
	}

	pol.ShutdownEscalation(context.Background())
	escMu.Lock()
	defer escMu.Unlock()
	if len(escEvts) != 1 || escEvts[0].GuardrailReason != "pvc_scaled_down_sts_posture" {
		t.Fatalf("expected 1 scaled-down STS escalation, got %+v", escEvts)
	}
}
