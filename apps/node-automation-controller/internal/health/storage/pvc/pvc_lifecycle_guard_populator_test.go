package pvc

import (
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func pvcPopulatorListKinds() map[schema.GroupVersionResource]string {
	kinds := maps.Clone(testutil.DynListKinds())
	kinds[pvcGVRVolumePopulator] = "VolumePopulatorList"
	return kinds
}

func TestPVCLifecycleGuardVolumePopulatorMissingAndHealthy(t *testing.T) {
	pvcPopulatorMissingGauge.Reset()
	t.Cleanup(pvcPopulatorMissingGauge.Reset)
	now := time.Date(2026, 12, 1, 21, 0, 0, 0, time.UTC)

	pvcMissing := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "apps",
			Name:              "pvc-pop-missing",
			UID:               "pvc-1",
			CreationTimestamp: metav1.NewTime(now.Add(-15 * time.Minute)),
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			DataSourceRef: &corev1.TypedObjectReference{
				APIGroup: ptr.To("example.io"),
				Kind:     "HelloSource",
				Name:     "src-1",
			},
		},
		Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimPending},
	}
	pvcYoung := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "apps",
			Name:              "pvc-pop-young",
			UID:               "pvc-2",
			CreationTimestamp: metav1.NewTime(now.Add(-3 * time.Minute)),
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			DataSourceRef: &corev1.TypedObjectReference{
				APIGroup: ptr.To("example.io"),
				Kind:     "HelloSource",
				Name:     "src-2",
			},
		},
		Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimPending},
	}
	// Built-in VolumeSnapshot dataSourceRef must NOT trigger populator_missing.
	pvcSnap := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "apps",
			Name:              "pvc-snap-builtin",
			UID:               "pvc-3",
			CreationTimestamp: metav1.NewTime(now.Add(-15 * time.Minute)),
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			DataSourceRef: &corev1.TypedObjectReference{
				APIGroup: ptr.To("snapshot.storage.k8s.io"),
				Kind:     "VolumeSnapshot",
				Name:     "snap-1",
			},
		},
		Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimPending},
	}

	// Unready populator controller + matching VolumePopulator CR -> still populator_missing.
	vp := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "populator.storage.k8s.io/v1beta1",
		"kind":       "VolumePopulator",
		"metadata":   map[string]any{"name": "hello-pop"},
		"sourceKind": map[string]any{"group": "example.io", "kind": "HelloSource"},
	}}
	popPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "storage", Name: "hello-populator-0"},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}},
		},
	}

	cs := fake.NewSimpleClientset(pvcMissing, pvcYoung, pvcSnap, popPod)
	dyn := testutil.NewFakeDyn(pvcPopulatorListKinds(), vp)
	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, now)
	chk := NewPVCLifecycleGuardCheck(p).(*pvcLifecycleGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on unready populator, got %+v", res)
	}
	if strings.Contains(res.Why, "pvc-pop-young") {
		t.Fatalf("young PVC <10m should not trigger populator_missing: %s", res.Why)
	}
	if g := probetest.FindMetric(t, "node_automation_pvc_populator_missing", map[string]string{
		"namespace": "apps", "pvc": "pvc-pop-missing", "reason": pvcPopulatorMissingReason,
	}); g == nil || g.GetGauge().GetValue() != 1 {
		t.Fatalf("expected populator_missing gauge=1, got %v", g)
	}
	if g := probetest.FindMetric(t, "node_automation_pvc_populator_missing", map[string]string{
		"namespace": "apps", "pvc": "pvc-snap-builtin", "reason": pvcPopulatorMissingReason,
	}); g != nil {
		t.Fatalf("built-in VolumeSnapshot dataSourceRef must not trigger populator_missing, got %v", g)
	}

	evs, err := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 1 || evs.Items[0].Reason != pvcPopulatorEventReason {
		t.Fatalf("expected 1 VolumePopulatorMissing event, got %d (err=%v)", len(evs.Items), err)
	}

	// Make populator pod Ready and remove Pending PVCs -> recovers and prunes.
	popPod.Status.Conditions[0].Status = corev1.ConditionTrue
	_, _ = cs.CoreV1().Pods("storage").UpdateStatus(t.Context(), popPod, metav1.UpdateOptions{})
	_ = cs.CoreV1().PersistentVolumeClaims("apps").Delete(t.Context(), "pvc-snap-builtin", metav1.DeleteOptions{})
	probetest.FreezeNow(p, now.Add(5*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if g := probetest.FindMetric(t, "node_automation_pvc_populator_missing", map[string]string{
		"namespace": "apps", "pvc": "pvc-pop-missing", "reason": pvcPopulatorMissingReason,
	}); g != nil {
		t.Fatalf("expected populator_missing gauge pruned once populator Ready, got %v", g)
	}
}

func TestPVCLifecycleGuardCSIStorageCapacity(t *testing.T) {
	csiStorageCapacityGauge.Reset()
	t.Cleanup(csiStorageCapacityGauge.Reset)
	now := time.Date(2026, 12, 1, 22, 0, 0, 0, time.UTC)

	liveNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "worker-1",
			Labels: map[string]string{"kubernetes.io/hostname": "worker-1"},
		},
	}
	cscZero := &storagev1.CSIStorageCapacity{
		ObjectMeta:       metav1.ObjectMeta{Namespace: "kube-system", Name: "csc-zero", UID: "csc-1"},
		StorageClassName: "local-csi",
		Capacity:         resource.NewQuantity(0, resource.BinarySI),
		NodeTopology:     &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/hostname": "worker-1"}},
	}
	cscOrphan := &storagev1.CSIStorageCapacity{
		ObjectMeta:       metav1.ObjectMeta{Namespace: "kube-system", Name: "csc-orphan", UID: "csc-2"},
		StorageClassName: "local-csi",
		Capacity:         resource.NewQuantity(10<<30, resource.BinarySI),
		NodeTopology:     &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/hostname": "deleted-node"}},
	}
	cscHealthy := &storagev1.CSIStorageCapacity{
		ObjectMeta:       metav1.ObjectMeta{Namespace: "kube-system", Name: "csc-ok", UID: "csc-3"},
		StorageClassName: "local-csi",
		Capacity:         resource.NewQuantity(50<<30, resource.BinarySI),
		NodeTopology:     &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/hostname": "worker-1"}},
	}

	cs := fake.NewSimpleClientset(liveNode, cscZero, cscOrphan, cscHealthy)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	chk := NewPVCLifecycleGuardCheck(p).(*pvcLifecycleGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on zero/orphaned CSIStorageCapacity, got %+v", res)
	}

	if g := probetest.FindMetric(t, "node_automation_csi_storage_capacity_issue", map[string]string{
		"namespace": "kube-system", "name": "csc-zero", "reason": csiCapacityReasonZero,
	}); g == nil || g.GetGauge().GetValue() != 1 {
		t.Fatalf("expected zero_capacity gauge=1, got %v", g)
	}
	if g := probetest.FindMetric(t, "node_automation_csi_storage_capacity_issue", map[string]string{
		"namespace": "kube-system", "name": "csc-orphan", "reason": csiCapacityReasonOrphanedNode,
	}); g == nil || g.GetGauge().GetValue() != 1 {
		t.Fatalf("expected orphaned_node gauge=1, got %v", g)
	}
	if g := probetest.FindMetric(t, "node_automation_csi_storage_capacity_issue", map[string]string{
		"namespace": "kube-system", "name": "csc-ok", "reason": csiCapacityReasonZero,
	}); g != nil {
		t.Fatalf("healthy CSIStorageCapacity must not emit gauge, got %v", g)
	}

	evs, err := cs.EventsV1().Events("kube-system").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 2 {
		t.Fatalf("expected 2 CSIStorageCapacityIssue Warning Events, got %d (err=%v)", len(evs.Items), err)
	}

	// Clean up bad objects -> Pass + gauges pruned.
	_ = cs.StorageV1().CSIStorageCapacities("kube-system").Delete(t.Context(), "csc-zero", metav1.DeleteOptions{})
	_ = cs.StorageV1().CSIStorageCapacities("kube-system").Delete(t.Context(), "csc-orphan", metav1.DeleteOptions{})
	probetest.FreezeNow(p, now.Add(5*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if !res2.Pass || res2.Infra != nil {
		t.Fatalf("expected Pass after cleanup, got %+v", res2)
	}
}

func TestPVCLifecycleGuardPopulatorGroupMatchAndCapacity403Carry(t *testing.T) {
	pvcPopulatorMissingGauge.Reset()
	csiStorageCapacityGauge.Reset()
	t.Cleanup(func() {
		pvcPopulatorMissingGauge.Reset()
		csiStorageCapacityGauge.Reset()
	})
	now := time.Date(2026, 12, 1, 22, 30, 0, 0, time.UTC)

	t.Run("generic csi prefix pod ebs-csi-node does not satisfy csi.example.com populator", func(t *testing.T) {
		pvc := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "apps",
				Name:              "pvc-csi-pop",
				UID:               "pvc-csi-1",
				CreationTimestamp: metav1.NewTime(now.Add(-15 * time.Minute)),
			},
			Spec: corev1.PersistentVolumeClaimSpec{
				DataSourceRef: &corev1.TypedObjectReference{
					APIGroup: ptr.To("csi.example.com"),
					Kind:     "DataSeed",
					Name:     "seed-1",
				},
			},
			Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimPending},
		}
		ebsCSIPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "ebs-csi-node-abc12"},
			Status: corev1.PodStatus{
				Phase:      corev1.PodRunning,
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			},
		}
		vp := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "populator.storage.k8s.io/v1beta1",
			"kind":       "VolumePopulator",
			"metadata":   map[string]any{"name": "example-pop"},
			"sourceKind": map[string]any{"group": "csi.example.com", "kind": "DataSeed"},
		}}

		cs := fake.NewSimpleClientset(pvc, ebsCSIPod)
		dyn := testutil.NewFakeDyn(pvcPopulatorListKinds(), vp)
		p := probetest.NewDeps(cs, dyn)
		chkPPvcLifecycleGuardCheck := NewPVCLifecycleGuardCheck(p).(*pvcLifecycleGuardCheck)
		probetest.FreezeNow(p, now)
		chk := chkPPvcLifecycleGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected populator_missing FAIL when only ebs-csi-node pod exists")
		}
		if g := probetest.FindMetric(t, "node_automation_pvc_populator_missing", map[string]string{
			"namespace": "apps", "pvc": "pvc-csi-pop", "reason": pvcPopulatorMissingReason,
		}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("expected populator_missing gauge=1, got %v", g)
		}

		// A ready pod matching the full group ("csi-example-com-controller-0") satisfies it.
		popCtrl := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "storage", Name: "csi-example-com-controller-0"},
			Status: corev1.PodStatus{
				Phase:      corev1.PodRunning,
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			},
		}
		_, _ = cs.CoreV1().Pods("storage").Create(t.Context(), popCtrl, metav1.CreateOptions{})
		probetest.FreezeNow(p, now.Add(2*time.Minute))
		res2 := probetest.Drive(t, t.Context(), p, chk)
		if strings.Contains(res2.Why, pvcPopulatorMissingReason) {
			t.Fatalf("expected populator_missing cleared once csi-example-com-controller pod is Ready, got %+v", res2)
		}
		if g := probetest.FindMetric(t, "node_automation_pvc_populator_missing", map[string]string{
			"namespace": "apps", "pvc": "pvc-csi-pop", "reason": pvcPopulatorMissingReason,
		}); g != nil {
			t.Fatalf("expected populator_missing gauge pruned once csi-example-com-controller Ready, got %v", g)
		}
	})

	t.Run("403 on CSIStorageCapacity list carries active capacityEmitted ledger without InfraErr", func(t *testing.T) {
		liveNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "worker-1",
				Labels: map[string]string{"kubernetes.io/hostname": "worker-1"},
			},
		}
		cscZero := &storagev1.CSIStorageCapacity{
			ObjectMeta:       metav1.ObjectMeta{Namespace: "kube-system", Name: "csc-403", UID: "csc-403"},
			StorageClassName: "local-csi",
			Capacity:         resource.NewQuantity(0, resource.BinarySI),
			NodeTopology:     &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/hostname": "worker-1"}},
		}

		cs := fake.NewSimpleClientset(liveNode, cscZero)
		forbid := false
		cs.PrependReactor("list", "csistoragecapacities", func(k8stesting.Action) (bool, runtime.Object, error) {
			if forbid {
				return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "storage.k8s.io", Resource: "csistoragecapacities"}, "", errors.New("rbac"))
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPPvcLifecycleGuardCheck := NewPVCLifecycleGuardCheck(p).(*pvcLifecycleGuardCheck)
		probetest.FreezeNow(p, now)
		chk := chkPPvcLifecycleGuardCheck
		// Sweep 1: emit csc-403 gauge.
		res1 := probetest.Drive(t, t.Context(), p, chk)
		if res1.Pass {
			t.Fatal("expected initial FAIL for zero-capacity CSIStorageCapacity")
		}

		// Sweep 2: 403 Forbidden must carry c.capacityEmitted without wiping gauge or setting InfraErr.
		forbid = true
		probetest.FreezeNow(p, now.Add(time.Minute))
		res2 := probetest.Drive(t, t.Context(), p, chk)
		if res2.Pass || res2.Infra != nil {
			t.Fatalf("403 must carry active capacityEmitted tuple without InfraErr, got %+v", res2)
		}
		if g := probetest.FindMetric(t, "node_automation_csi_storage_capacity_issue", map[string]string{
			"namespace": "kube-system", "name": "csc-403", "reason": csiCapacityReasonZero,
		}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("expected carried csi_storage_capacity_issue gauge=1 on 403, got %v", g)
		}
	})

	t.Run("node list error carries held orphaned_node capacityEmitted tuple (L9)", func(t *testing.T) {
		liveNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "worker-live",
				Labels: map[string]string{"kubernetes.io/hostname": "worker-live"},
			},
		}
		cscOrphan := &storagev1.CSIStorageCapacity{
			ObjectMeta:       metav1.ObjectMeta{Namespace: "kube-system", Name: "csc-orphan-carry", UID: "csc-oc"},
			StorageClassName: "local-csi",
			Capacity:         resource.NewQuantity(1024, resource.BinarySI),
			NodeTopology:     &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/hostname": "worker-gone"}},
		}
		cs := fake.NewSimpleClientset(liveNode, cscOrphan)
		var denyNodes bool
		cs.PrependReactor("list", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
			if denyNodes {
				return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "nodes"}, "", errors.New("forbidden"))
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewPVCLifecycleGuardCheck(p).(*pvcLifecycleGuardCheck)
		probetest.FreezeNow(p, now)
		if res1 := probetest.Drive(t, t.Context(), p, chk); res1.Pass {
			t.Fatal("expected initial FAIL for orphaned node CSIStorageCapacity")
		}
		denyNodes = true
		p.InvalidateNodes(t.Context())
		probetest.FreezeNow(p, now.Add(time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if g := probetest.FindMetric(t, "node_automation_csi_storage_capacity_issue", map[string]string{
			"namespace": "kube-system", "name": "csc-orphan-carry", "reason": csiCapacityReasonOrphanedNode,
		}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("expected carried orphaned_node gauge=1 when node list fails (L9), got %v", g)
		}
	})
}
