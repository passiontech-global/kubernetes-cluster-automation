package autoscaler

import (
	"errors"
	"maps"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func kubevirtListKinds() map[schema.GroupVersionResource]string {
	kinds := maps.Clone(testutil.DynListKinds())
	kinds[kubevirtGVRVMI] = "VirtualMachineInstanceList"
	kinds[kubevirtGVRVMIMigration] = "VirtualMachineInstanceMigrationList"
	return kinds
}

func kubevirtMakeVMI(ns, name, nodeName, liveMigratable string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubevirt.io/v1",
		"kind":       "VirtualMachineInstance",
		"metadata": map[string]any{
			"namespace": ns,
			"name":      name,
			"uid":       "vmi-" + ns + "-" + name,
		},
		"status": map[string]any{
			"phase":    "Running",
			"nodeName": nodeName,
			"conditions": []any{map[string]any{
				"type":   "LiveMigratable",
				"status": liveMigratable,
			}},
		},
	}}
}

func kubevirtMakeMigration(ns, name, vmiName, phase string, since time.Time) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubevirt.io/v1",
		"kind":       "VirtualMachineInstanceMigration",
		"metadata": map[string]any{
			"namespace":         ns,
			"name":              name,
			"uid":               "mig-" + ns + "-" + name,
			"creationTimestamp": since.Format(time.RFC3339),
		},
		"spec": map[string]any{
			"vmiName": vmiName,
		},
		"status": map[string]any{
			"phase": phase,
			"phaseTransitionTimestamps": []any{map[string]any{
				"phase":                    phase,
				"phaseTransitionTimestamp": since.Format(time.RFC3339),
			}},
		},
	}}
}

func TestKubeVirtVMIMigrationGuardStrictPresenceGate(t *testing.T) {
	kubevirtDegradedGauge.Reset()
	t.Cleanup(kubevirtDegradedGauge.Reset)

	var nodeLists, podLists atomic.Int32
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
		nodeLists.Add(1)
		return false, nil, nil
	})
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		podLists.Add(1)
		return false, nil, nil
	})
	dyn := testutil.NewFakeDyn(kubevirtListKinds())
	dyn.PrependReactor("list", "virtualmachineinstances", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "kubevirt.io", Resource: "virtualmachineinstances"}, "")
	})
	dyn.PrependReactor("list", "virtualmachineinstancemigrations", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "kubevirt.io", Resource: "virtualmachineinstancemigrations"}, "")
	})

	p := probetest.NewDeps(cs, dyn)
	chk := NewKubeVirtVMIMigrationGuardCheck(p).(*kubevirtGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass when KubeVirt absent, got %+v", res)
	}
	if nodeLists.Load() != 0 || podLists.Load() != 0 {
		t.Fatalf("expected ZERO node/pod lists when KubeVirt absent, got nodes=%d pods=%d", nodeLists.Load(), podLists.Load())
	}
}

func TestKubeVirtVMIMigrationGuardDetectionAndPruning(t *testing.T) {
	kubevirtDegradedGauge.Reset()
	t.Cleanup(kubevirtDegradedGauge.Reset)
	t.Setenv(kubevirtHealEnv, "false")
	now := time.Date(2026, 12, 1, 18, 0, 0, 0, time.UTC)

	cordonedNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "virt-node-1"},
		Spec:       corev1.NodeSpec{Unschedulable: true},
	}
	activeNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "virt-node-2"},
	}
	vmiBlocked := kubevirtMakeVMI("vms", "win-vm", "virt-node-1", "False")
	vmiOK := kubevirtMakeVMI("vms", "linux-vm", "virt-node-2", "True")
	migStuck := kubevirtMakeMigration("vms", "mig-stuck", "linux-vm", "Running", now.Add(-35*time.Minute))
	migYoung := kubevirtMakeMigration("vms", "mig-young", "linux-vm", "Running", now.Add(-10*time.Minute))

	handlerUnready := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kubevirt",
			Name:      "virt-handler-n2",
			UID:       "vh-2",
			Labels:    map[string]string{"kubevirt.io": "virt-handler"},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "DaemonSet", Name: "virt-handler", UID: "ds-vh", Controller: ptr.To(true),
			}},
		},
		Spec: corev1.PodSpec{NodeName: "virt-node-2"},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			Conditions: []corev1.PodCondition{{
				Type:               corev1.PodReady,
				Status:             corev1.ConditionFalse,
				LastTransitionTime: metav1.NewTime(now.Add(-6 * time.Minute)),
			}},
		},
	}

	cs := fake.NewSimpleClientset(cordonedNode, activeNode, handlerUnready)
	dyn := testutil.NewFakeDyn(kubevirtListKinds(), vmiBlocked, vmiOK, migStuck, migYoung)
	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, now)
	chk := NewKubeVirtVMIMigrationGuardCheck(p).(*kubevirtGuardCheck)
	if chk.healEnabled {
		t.Fatalf("expected healEnabled=false when %s=false", kubevirtHealEnv)
	}

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL, got %+v", res)
	}
	if strings.Contains(res.Why, "mig-young") {
		t.Fatalf("young migration <=30m should not trigger: %s", res.Why)
	}

	for _, want := range []struct{ kind, ns, name, reason string }{
		{"VirtualMachineInstanceMigration", "vms", "mig-stuck", kubevirtReasonMigrationStuck},
		{"VirtualMachineInstance", "vms", "win-vm", kubevirtReasonVMIBlockingDrain},
		{"Pod", "kubevirt", "virt-handler-n2", kubevirtReasonHandlerUnready},
	} {
		if g := probetest.FindMetric(t, "node_automation_kubevirt_migration_degraded", map[string]string{
			"kind": want.kind, "namespace": want.ns, "name": want.name, "reason": want.reason,
		}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("expected gauge=1 for %+v, got %v", want, g)
		}
	}

	// Recover all -> Pass + pruned gauges.
	_ = dyn.Resource(kubevirtGVRVMIMigration).Namespace("vms").Delete(t.Context(), "mig-stuck", metav1.DeleteOptions{})
	_ = dyn.Resource(kubevirtGVRVMI).Namespace("vms").Delete(t.Context(), "win-vm", metav1.DeleteOptions{})
	handlerUnready.Status.Conditions[0].Status = corev1.ConditionTrue
	_, _ = cs.CoreV1().Pods("kubevirt").UpdateStatus(t.Context(), handlerUnready, metav1.UpdateOptions{})

	probetest.FreezeNow(p, now.Add(5*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if !res2.Pass || res2.Infra != nil {
		t.Fatalf("expected Pass after recovery, got %+v", res2)
	}
}

func TestKubeVirtVMIMigrationGuardOptInHealAndNeverKillVMI(t *testing.T) {
	now := time.Date(2026, 12, 1, 19, 0, 0, 0, time.UTC)

	t.Run("cancels stuck migration and bounces virt-handler by default while never deleting live VMI", func(t *testing.T) {
		kubevirtDegradedGauge.Reset()
		t.Cleanup(kubevirtDegradedGauge.Reset)

		// Node is cordoned >45m ago so it does not trip maintenance hold, allowing
		// drain-unblock / migration cancel testing while verifying live VMI is untouched.
		oldCordoned := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "virt-node-1"},
			Spec: corev1.NodeSpec{
				Unschedulable: true,
				Taints: []corev1.Taint{{
					Key:       corev1.TaintNodeUnschedulable,
					Effect:    corev1.TaintEffectNoSchedule,
					TimeAdded: &metav1.Time{Time: now.Add(-2 * time.Hour)},
				}},
			},
		}
		vmiBlocked := kubevirtMakeVMI("vms", "win-vm", "virt-node-1", "False")
		migStuck := kubevirtMakeMigration("vms", "mig-stuck", "win-vm", "PreparingTarget", now.Add(-40*time.Minute))
		handlerUnready := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "kubevirt",
				Name:      "virt-handler-n1",
				UID:       "vh-1",
				Labels:    map[string]string{"kubevirt.io": "virt-handler"},
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "apps/v1", Kind: "DaemonSet", Name: "virt-handler", UID: "ds-vh", Controller: ptr.To(true),
				}},
			},
			Spec: corev1.PodSpec{NodeName: "virt-node-1"},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				Conditions: []corev1.PodCondition{{
					Type:               corev1.PodReady,
					Status:             corev1.ConditionFalse,
					LastTransitionTime: metav1.NewTime(now.Add(-6 * time.Minute)),
				}},
			},
		}

		cs := fake.NewSimpleClientset(oldCordoned, handlerUnready)
		var evicts atomic.Int32
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evicts.Add(1)
				return true, act.(ktesting.CreateAction).GetObject(), nil
			}
			return false, nil, nil
		})

		dyn := testutil.NewFakeDyn(kubevirtListKinds(), vmiBlocked, migStuck)
		var vmiDeletes atomic.Int32
		dyn.PrependReactor("delete", "virtualmachineinstances", func(ktesting.Action) (bool, runtime.Object, error) {
			vmiDeletes.Add(1)
			return false, nil, nil
		})

		p := probetest.NewDeps(cs, dyn)
		chkPKubevirtGuardCheck := NewKubeVirtVMIMigrationGuardCheck(p).(*kubevirtGuardCheck)
		probetest.FreezeNow(p, now)
		chk := chkPKubevirtGuardCheck
		if !chk.healEnabled {
			t.Fatalf("expected %s default true", kubevirtHealEnv)
		}

		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected FAIL verdict")
		}
		if vmiDeletes.Load() != 0 {
			t.Fatalf("CRITICAL: live VirtualMachineInstance must NEVER be deleted, got %d deletes", vmiDeletes.Load())
		}
		// Migration CR must be cancelled (deleted).
		migs, err := dyn.Resource(kubevirtGVRVMIMigration).Namespace("vms").List(t.Context(), metav1.ListOptions{})
		if err != nil || len(migs.Items) != 0 {
			t.Fatalf("expected stuck migration CR deleted, got %d (err=%v)", len(migs.Items), err)
		}
		// Live VMI must still exist.
		vmis, err := dyn.Resource(kubevirtGVRVMI).Namespace("vms").List(t.Context(), metav1.ListOptions{})
		if err != nil || len(vmis.Items) != 1 {
			t.Fatalf("expected live VMI preserved, got %d (err=%v)", len(vmis.Items), err)
		}
		if evicts.Load() != 1 {
			t.Fatalf("expected 1 virt-handler eviction, got %d", evicts.Load())
		}
	})

	t.Run("dry-run suppresses migration delete and virt-handler eviction", func(t *testing.T) {
		kubevirtDegradedGauge.Reset()
		t.Cleanup(kubevirtDegradedGauge.Reset)
		t.Setenv(kubevirtHealEnv, "true")
		heal.ConfigureDryRun(false, map[string]bool{CheckNameKubeVirtVMIMigrationGuard: true})
		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })

		node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "virt-node-2"}}
		vmi := kubevirtMakeVMI("vms", "linux-vm", "virt-node-2", "True")
		migStuck := kubevirtMakeMigration("vms", "mig-stuck", "linux-vm", "Running", now.Add(-40*time.Minute))
		handlerUnready := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "kubevirt",
				Name:      "virt-handler-n2",
				UID:       "vh-2",
				Labels:    map[string]string{"kubevirt.io": "virt-handler"},
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "apps/v1", Kind: "DaemonSet", Name: "virt-handler", UID: "ds-vh", Controller: ptr.To(true),
				}},
			},
			Spec: corev1.PodSpec{NodeName: "virt-node-2"},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				Conditions: []corev1.PodCondition{{
					Type:               corev1.PodReady,
					Status:             corev1.ConditionFalse,
					LastTransitionTime: metav1.NewTime(now.Add(-6 * time.Minute)),
				}},
			},
		}

		cs := fake.NewSimpleClientset(node, handlerUnready)
		var evicts atomic.Int32
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evicts.Add(1)
			}
			return false, nil, nil
		})
		dyn := testutil.NewFakeDyn(kubevirtListKinds(), vmi, migStuck)
		p := probetest.NewDeps(cs, dyn)
		chkPKubevirtGuardCheck := NewKubeVirtVMIMigrationGuardCheck(p).(*kubevirtGuardCheck)
		probetest.FreezeNow(p, now)
		chk := chkPKubevirtGuardCheck
		_ = probetest.Drive(t, t.Context(), p, chk)
		if evicts.Load() != 0 {
			t.Fatalf("expected 0 evictions under dry-run, got %d", evicts.Load())
		}
		migs, _ := dyn.Resource(kubevirtGVRVMIMigration).Namespace("vms").List(t.Context(), metav1.ListOptions{})
		if len(migs.Items) != 1 {
			t.Fatalf("expected migration CR preserved under dry-run, got %d", len(migs.Items))
		}
	})

	t.Run("transient virt-handler unready does not evict until sustained >= 5m and 403 releases disruption slot", func(t *testing.T) {
		kubevirtDegradedGauge.Reset()
		t.Cleanup(kubevirtDegradedGauge.Reset)
		t.Setenv(kubevirtHealEnv, "true")

		node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "virt-node-3"}}
		vmi := kubevirtMakeVMI("vms", "linux-vm-3", "virt-node-3", "True")
		// Zero LastTransitionTime & CreationTimestamp: must wait for 5m firstSeen persistence window.
		handlerTransient := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "kubevirt",
				Name:      "virt-handler-n3",
				UID:       "vh-3",
				Labels:    map[string]string{"kubevirt.io": "virt-handler"},
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "apps/v1", Kind: "DaemonSet", Name: "virt-handler", UID: "ds-vh", Controller: ptr.To(true),
				}},
			},
			Spec: corev1.PodSpec{NodeName: "virt-node-3"},
			Status: corev1.PodStatus{
				Phase:      corev1.PodRunning,
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}},
			},
		}

		cs := fake.NewSimpleClientset(node, handlerTransient)
		var evicts atomic.Int32
		return403 := true
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evicts.Add(1)
				if return403 {
					return true, nil, apierrors.NewForbidden(corev1.Resource("pods"), "virt-handler-n3", errors.New("rbac"))
				}
				return true, act.(ktesting.CreateAction).GetObject(), nil
			}
			return false, nil, nil
		})
		dyn := testutil.NewFakeDyn(kubevirtListKinds(), vmi)
		p := probetest.NewDeps(cs, dyn)
		chkPKubevirtGuardCheck := NewKubeVirtVMIMigrationGuardCheck(p).(*kubevirtGuardCheck)
		probetest.FreezeNow(p, now)
		chk := chkPKubevirtGuardCheck
		// Cycle 1 (T=0): transient unready -> Pass=true, 0 evictions.
		res1 := probetest.Drive(t, t.Context(), p, chk)
		if !res1.Pass || evicts.Load() != 0 {
			t.Fatalf("1st transient unready cycle must not emit or evict, got res=%+v evicts=%d", res1, evicts.Load())
		}

		// Cycle 2 (T+5m): sustained >=5m -> detects virt_handler_unready, attempts eviction; 403 releases disruption slot.
		probetest.FreezeNow(p, now.Add(5*time.Minute))
		sctx2 := probetest.SweepCtx(t.Context(), chk.Deps)
		res2 := chk.Run(sctx2)
		if res2.Pass {
			t.Fatal("sustained >=5m unready virt-handler must FAIL")
		}
		if evicts.Load() != 1 {
			t.Fatalf("expected 1 eviction attempt at >=5m, got %d", evicts.Load())
		}
		if !kube.TryReserveWorkloadDisruption(sctx2, handlerTransient) {
			t.Fatal("403 Forbidden virt-handler eviction must release workload disruption slot")
		}
		probetest.VerifySweep(sctx2)

		// Cycle 3 (T+6m): 403 cleared -> succeeds.
		return403 = false
		probetest.FreezeNow(p, now.Add(6*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if evicts.Load() != 2 {
			t.Fatalf("expected 2nd eviction attempt to succeed after 403 refund, got %d", evicts.Load())
		}
	})

	t.Run("H5 DaemonSet virt-handler cooldown and TargetBreaker survive pod rename on same node", func(t *testing.T) {
		kubevirtDegradedGauge.Reset()
		t.Cleanup(kubevirtDegradedGauge.Reset)
		t.Setenv(kubevirtHealEnv, "true")

		node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "virt-node-h5"}}
		vmi := kubevirtMakeVMI("vms", "vm-h5", "virt-node-h5", "True")
		ds := &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Namespace: "kubevirt", Name: "virt-handler"}}
		mkHandler := func(name, uid string, since time.Time) *corev1.Pod {
			return &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: "kubevirt",
					Name:      name,
					UID:       types.UID("uid-" + uid),
					Labels:    map[string]string{"kubevirt.io": "virt-handler"},
					OwnerReferences: []metav1.OwnerReference{{
						APIVersion: "apps/v1", Kind: "DaemonSet", Name: ds.Name, UID: "ds-uid", Controller: ptr.To(true),
					}},
				},
				Spec: corev1.PodSpec{NodeName: "virt-node-h5"},
				Status: corev1.PodStatus{
					Phase: corev1.PodRunning,
					Conditions: []corev1.PodCondition{{
						Type:               corev1.PodReady,
						Status:             corev1.ConditionFalse,
						LastTransitionTime: metav1.NewTime(since),
					}},
				},
			}
		}

		pod1 := mkHandler("virt-handler-aaa11", "p1", now.Add(-6*time.Minute))
		cs := fake.NewSimpleClientset(node, ds, pod1)
		var evicts atomic.Int32
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evicts.Add(1)
				return true, act.(ktesting.CreateAction).GetObject(), nil
			}
			return false, nil, nil
		})
		dyn := testutil.NewFakeDyn(kubevirtListKinds(), vmi)
		p := probetest.NewDeps(cs, dyn)
		p.Policy = heal.NewPolicy()
		probetest.FreezeNow(p, now)
		chk := NewKubeVirtVMIMigrationGuardCheck(p).(*kubevirtGuardCheck)

		// Sweep 1: evicts virt-handler-aaa11 and stamps cooldown on DS+node.
		_ = probetest.Drive(t, t.Context(), p, chk)
		if evicts.Load() != 1 {
			t.Fatalf("expected 1 eviction on sweep 1, got %d", evicts.Load())
		}

		// DaemonSet recreates pod with new suffix within 30m cooldown -> must NOT evict again.
		_ = cs.CoreV1().Pods("kubevirt").Delete(t.Context(), "virt-handler-aaa11", metav1.DeleteOptions{})
		pod2 := mkHandler("virt-handler-bbb22", "p2", now.Add(10*time.Minute).Add(-6*time.Minute))
		_, _ = cs.CoreV1().Pods("kubevirt").Create(t.Context(), pod2, metav1.CreateOptions{})
		probetest.FreezeNow(p, now.Add(10*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if evicts.Load() != 1 {
			t.Fatalf("H5: recreated DaemonSet pod on same node must respect 30m cooldown, got evicts=%d", evicts.Load())
		}
	})

	t.Run("rejects unowned and untrusted-namespace virt-handler pods", func(t *testing.T) {
		kubevirtDegradedGauge.Reset()
		t.Cleanup(kubevirtDegradedGauge.Reset)
		t.Setenv(kubevirtHealEnv, "true")

		node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "virt-node-sec"}}
		vmi := kubevirtMakeVMI("vms", "linux-vm-sec", "virt-node-sec", "True")
		unownedHandler := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "kubevirt", Name: "virt-handler-unowned", UID: "vh-unowned",
				Labels: map[string]string{"kubevirt.io": "virt-handler"},
			},
			Spec: corev1.PodSpec{NodeName: "virt-node-sec"},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				Conditions: []corev1.PodCondition{{
					Type: corev1.PodReady, Status: corev1.ConditionFalse,
					LastTransitionTime: metav1.NewTime(now.Add(-10 * time.Minute)),
				}},
			},
		}
		wrongNSHandler := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "default", Name: "virt-handler-spoof", UID: "vh-spoof",
				Labels: map[string]string{"kubevirt.io": "virt-handler"},
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "apps/v1", Kind: "DaemonSet", Name: "virt-handler", UID: "ds-spoof", Controller: ptr.To(true),
				}},
			},
			Spec:   unownedHandler.Spec,
			Status: unownedHandler.Status,
		}

		cs := fake.NewSimpleClientset(node, unownedHandler, wrongNSHandler)
		var evicts atomic.Int32
		cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			if act.GetSubresource() == "eviction" {
				evicts.Add(1)
			}
			return false, nil, nil
		})
		dyn := testutil.NewFakeDyn(kubevirtListKinds(), vmi)
		p := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(p, now)
		res := probetest.Drive(t, t.Context(), p, NewKubeVirtVMIMigrationGuardCheck(p))
		if !res.Pass || evicts.Load() != 0 {
			t.Fatalf("unowned or wrong-namespace virt-handler must be ignored and never evicted, got res=%+v evicts=%d", res, evicts.Load())
		}
	})
}
