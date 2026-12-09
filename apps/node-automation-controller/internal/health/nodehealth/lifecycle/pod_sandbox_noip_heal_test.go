package lifecycle

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
)

func sandboxNoIPPod(ns, name, uid, node string, owner *metav1.OwnerReference, transAt time.Time) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID(uid),
		},
		Spec: corev1.PodSpec{
			NodeName: node,
			Containers: []corev1.Container{{
				Name:  "app",
				Image: "nginx:latest",
			}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			Conditions: []corev1.PodCondition{{
				Type:               corev1.PodReadyToStartContainers,
				Status:             corev1.ConditionFalse,
				Reason:             "PodSandboxNotReady",
				Message:            "pod sandbox has no IP address",
				LastTransitionTime: metav1.NewTime(transAt),
			}},
		},
	}
	if owner != nil {
		p.OwnerReferences = []metav1.OwnerReference{*owner}
	}
	return p
}

func sandboxReadyNode(name string) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name, UID: types.UID("node-" + name)},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
			{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
		}},
	}
}

func TestPodSandboxNoIPAutoRemediation(t *testing.T) {
	base := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

	t.Run("transient startup PodSandboxNotReady under threshold stays untouched", func(t *testing.T) {
		t.Cleanup(func() {
			podTerminatingStuckGauge.Reset()
			heal.ConfigureBudget(0, 0)
		})
		heal.ConfigureBudget(10, time.Minute)
		rsOwner := &metav1.OwnerReference{
			APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-7f9b8c", UID: "rs-1", Controller: ptr.To(true),
		}
		transient := sandboxNoIPPod("apps", "web-7f9b8c-abc", "u-trans", "worker-1", rsOwner, base.Add(-2*time.Minute))
		cs := fake.NewSimpleClientset(sandboxReadyNode("worker-1"), transient)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewPodTerminatingSigkillGuard(p)
		probetest.FreezeNow(p, base)

		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass {
			t.Fatalf("transient <4m PodSandboxNotReady must pass, got %+v", res)
		}
		if _, err := cs.CoreV1().Pods("apps").Get(t.Context(), transient.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("transient startup pod must not be deleted: %v", err)
		}
	})

	t.Run("standalone non-controller pod stays untouched even when persistent", func(t *testing.T) {
		t.Cleanup(func() {
			podTerminatingStuckGauge.Reset()
			heal.ConfigureBudget(0, 0)
		})
		heal.ConfigureBudget(10, time.Minute)
		bare := sandboxNoIPPod("apps", "bare-debug", "u-bare", "worker-1", nil, base.Add(-15*time.Minute))
		cs := fake.NewSimpleClientset(sandboxReadyNode("worker-1"), bare)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewPodTerminatingSigkillGuard(p)
		probetest.FreezeNow(p, base)

		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass {
			t.Fatalf("standalone pod should be untouched without failing controller remediation, got %+v", res)
		}
		if _, err := cs.CoreV1().Pods("apps").Get(t.Context(), bare.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("standalone pod must survive: %v", err)
		}
	})

	t.Run("persistent multi-replica StatefulSet recycles rate-limited 1 pod per sweep", func(t *testing.T) {
		t.Cleanup(func() {
			podTerminatingStuckGauge.Reset()
			heal.ConfigureBudget(0, 0)
		})
		heal.ConfigureBudget(10, time.Minute)
		stsOwner := &metav1.OwnerReference{
			APIVersion: "apps/v1", Kind: "StatefulSet", Name: "rabbitmq-passiontech-server", UID: "sts-rmq", Controller: ptr.To(true),
		}
		pod0 := sandboxNoIPPod("rabbitmq", "rabbitmq-passiontech-server-0", "u-rmq-0", "worker-1", stsOwner, base.Add(-10*time.Minute))
		pod1 := sandboxNoIPPod("rabbitmq", "rabbitmq-passiontech-server-1", "u-rmq-1", "worker-2", stsOwner, base.Add(-10*time.Minute))
		cs := fake.NewSimpleClientset(sandboxReadyNode("worker-1"), sandboxReadyNode("worker-2"), pod0, pod1)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewPodTerminatingSigkillGuard(p)
		probetest.FreezeNow(p, base)

		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected failure verdict while StatefulSet pods lack sandbox IP")
		}
		if _, err := cs.CoreV1().Pods("rabbitmq").Get(t.Context(), "rabbitmq-passiontech-server-0", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected first StatefulSet replica -0 recycled, err=%v", err)
		}
		if _, err := cs.CoreV1().Pods("rabbitmq").Get(t.Context(), "rabbitmq-passiontech-server-1", metav1.GetOptions{}); err != nil {
			t.Fatalf("rate-limiting must preserve second replica -1 on the same sweep: %v", err)
		}

		// Next sweep after cooldown elapses recycles -1 cleanly.
		probetest.FreezeNow(p, base.Add(5*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if _, err := cs.CoreV1().Pods("rabbitmq").Get(t.Context(), "rabbitmq-passiontech-server-1", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected second replica -1 recycled on next sweep after cooldown, err=%v", err)
		}
	})

	t.Run("ReplicaSet and DaemonSet persistent IP-less sandbox pods are cleanly recycled", func(t *testing.T) {
		t.Cleanup(func() {
			podTerminatingStuckGauge.Reset()
			heal.ConfigureBudget(0, 0)
		})
		heal.ConfigureBudget(10, time.Minute)
		rsOwner := &metav1.OwnerReference{
			APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "api-6c7d8", UID: "rs-api", Controller: ptr.To(true),
		}
		dsOwner := &metav1.OwnerReference{
			APIVersion: "apps/v1", Kind: "DaemonSet", Name: "node-exporter", UID: "ds-ne", Controller: ptr.To(true),
		}
		rsPod := sandboxNoIPPod("apps", "api-6c7d8-1", "u-rs1", "worker-1", rsOwner, base.Add(-6*time.Minute))
		dsPod := sandboxNoIPPod("monitoring", "node-exporter-w1", "u-ds1", "worker-1", dsOwner, base.Add(-6*time.Minute))
		cs := fake.NewSimpleClientset(sandboxReadyNode("worker-1"), rsPod, dsPod)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewPodTerminatingSigkillGuard(p)
		probetest.FreezeNow(p, base)

		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected failure on persistent PodSandboxNotReady")
		}
		if _, err := cs.CoreV1().Pods("apps").Get(t.Context(), rsPod.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected ReplicaSet pod recycled, err=%v", err)
		}
		if _, err := cs.CoreV1().Pods("monitoring").Get(t.Context(), dsPod.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected DaemonSet pod recycled, err=%v", err)
		}
	})

	t.Run("Terminating IP-less sandbox pods stuck on hung preStop or past grace force-delete only without PVCs", func(t *testing.T) {
		t.Cleanup(func() {
			podTerminatingStuckGauge.Reset()
			heal.ConfigureBudget(0, 0)
		})
		heal.ConfigureBudget(10, time.Minute)
		rsOwner := &metav1.OwnerReference{
			APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "worker-rs", UID: "rs-w", Controller: ptr.To(true),
		}
		stsOwner := &metav1.OwnerReference{
			APIVersion: "apps/v1", Kind: "StatefulSet", Name: "rmq", UID: "sts-rmq2", Controller: ptr.To(true),
		}
		// 1) Volume-free pod with long 604800s preStop requested 10m ago -> safely force-deleted (grace=0).
		delReq := base.Add(-10 * time.Minute)
		futureTerm := metav1.NewTime(delReq.Add(604800 * time.Second))
		noPVCTerm := sandboxNoIPPod("apps", "worker-hung-prestop", "u-hung", "worker-1", rsOwner, delReq)
		noPVCTerm.DeletionTimestamp = &futureTerm
		noPVCTerm.DeletionGracePeriodSeconds = ptr.To(int64(604800))
		noPVCTerm.Spec.TerminationGracePeriodSeconds = ptr.To(int64(604800))
		noPVCTerm.Spec.Containers[0].Lifecycle = &corev1.Lifecycle{
			PreStop: &corev1.LifecycleHandler{Exec: &corev1.ExecAction{Command: []string{"sh", "-c", "sleep 604800"}}},
		}

		// 2) PVC-claiming StatefulSet pod stuck Terminating -> observed via gauge, NOT grace-0 force-deleted.
		pvcClaim := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Namespace: "rabbitmq", Name: "data-rmq-0"},
			Spec: corev1.PersistentVolumeClaimSpec{
				AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			},
			Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
		}
		pvcTerm := sandboxNoIPPod("rabbitmq", "rmq-0", "u-pvc-term", "worker-1", stsOwner, delReq)
		pvcTerm.DeletionTimestamp = &futureTerm
		pvcTerm.DeletionGracePeriodSeconds = ptr.To(int64(604800))
		pvcTerm.Spec.TerminationGracePeriodSeconds = ptr.To(int64(604800))
		pvcTerm.Spec.Volumes = []corev1.Volume{{
			Name:         "data",
			VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-rmq-0"}},
		}}
		pvcTerm.Spec.Containers[0].Lifecycle = &corev1.Lifecycle{
			PreStop: &corev1.LifecycleHandler{Exec: &corev1.ExecAction{Command: []string{"rabbitmq-queues", "await"}}},
		}

		cs := fake.NewSimpleClientset(sandboxReadyNode("worker-1"), pvcClaim, noPVCTerm, pvcTerm)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewPodTerminatingSigkillGuard(p)
		probetest.FreezeNow(p, base)

		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected failure reporting Terminating PodSandboxNotReady pods")
		}
		if _, err := cs.CoreV1().Pods("apps").Get(t.Context(), noPVCTerm.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected volume-free hung preStop pod force-deleted, err=%v", err)
		}
		if _, err := cs.CoreV1().Pods("rabbitmq").Get(t.Context(), pvcTerm.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("PVC-claiming Terminating pod must NOT be grace-0 force-deleted: %v", err)
		}

		sawGraceZero := false
		for _, a := range cs.Actions() {
			da, ok := a.(ktesting.DeleteAction)
			if !ok || da.GetResource().Resource != "pods" || da.GetName() != noPVCTerm.Name {
				continue
			}
			opts := da.GetDeleteOptions()
			if opts.GracePeriodSeconds != nil && *opts.GracePeriodSeconds == 0 &&
				opts.Preconditions != nil && opts.Preconditions.UID != nil && *opts.Preconditions.UID == noPVCTerm.UID {
				sawGraceZero = true
			}
		}
		if !sawGraceZero {
			t.Fatal("expected UID-preconditioned GracePeriodSeconds=0 delete on hung preStop pod")
		}
	})

	t.Run("fsGroup PVC pod with VolumePermissionChangeInProgress or Initialized=False stays untouched", func(t *testing.T) {
		t.Cleanup(func() {
			podTerminatingStuckGauge.Reset()
			heal.ConfigureBudget(0, 0)
		})
		heal.ConfigureBudget(10, time.Minute)
		stsOwner := &metav1.OwnerReference{
			APIVersion: "apps/v1", Kind: "StatefulSet", Name: "buildkitd", UID: "sts-bk", Controller: ptr.To(true),
		}
		boundPVC := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Namespace: "concourse-buildkit", Name: "buildkit-state-buildkitd-0"},
			Spec:       corev1.PersistentVolumeClaimSpec{AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce}},
			Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
		}

		// Case A: Initialized=False + empty PodSandboxNotReady message (kubelet fsGroup walk pre-sandbox).
		podInitFalse := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:       "concourse-buildkit",
				Name:            "buildkitd-0",
				UID:             types.UID("u-bk-0"),
				OwnerReferences: []metav1.OwnerReference{*stsOwner},
			},
			Spec: corev1.PodSpec{
				NodeName:        "worker-1",
				SecurityContext: &corev1.PodSecurityContext{FSGroup: ptr.To(int64(1000))},
				Volumes: []corev1.Volume{{
					Name:         "state",
					VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: boundPVC.Name}},
				}},
				Containers: []corev1.Container{{Name: "buildkitd", Image: "moby/buildkit:v0.35.1-rootless"}},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodPending,
				Conditions: []corev1.PodCondition{
					{
						Type:               corev1.PodInitialized,
						Status:             corev1.ConditionFalse,
						Reason:             "ContainersNotInitialized",
						LastTransitionTime: metav1.NewTime(base.Add(-10 * time.Minute)),
					},
					{
						Type:               corev1.PodReadyToStartContainers,
						Status:             corev1.ConditionFalse,
						Reason:             "PodSandboxNotReady",
						LastTransitionTime: metav1.NewTime(base.Add(-10 * time.Minute)),
					},
				},
			},
		}

		// Case B: VolumePermissionChangeInProgress event protects even without Initialized=False.
		podEv := sandboxNoIPPod("concourse-buildkit", "buildkitd-1", "u-bk-1", "worker-1", stsOwner, base.Add(-10*time.Minute))
		podEv.Spec.SecurityContext = &corev1.PodSecurityContext{FSGroup: ptr.To(int64(1000))}
		podEv.Spec.Volumes = podInitFalse.Spec.Volumes
		volEv := &corev1.Event{
			ObjectMeta: metav1.ObjectMeta{Namespace: "concourse-buildkit", Name: "vol-perm-ev"},
			InvolvedObject: corev1.ObjectReference{
				Kind: "Pod", Namespace: "concourse-buildkit", Name: "buildkitd-1", UID: podEv.UID,
			},
			Reason:        "VolumePermissionChangeInProgress",
			Type:          corev1.EventTypeNormal,
			LastTimestamp: metav1.NewTime(base.Add(-2 * time.Minute)),
		}

		cs := fake.NewSimpleClientset(sandboxReadyNode("worker-1"), boundPVC, podInitFalse, podEv, volEv)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewPodTerminatingSigkillGuard(p)
		probetest.FreezeNow(p, base)

		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass {
			t.Fatalf("fsGroup volume setup in progress should not fail or delete pods, got %+v", res)
		}
		for _, name := range []string{"buildkitd-0", "buildkitd-1"} {
			if _, err := cs.CoreV1().Pods("concourse-buildkit").Get(t.Context(), name, metav1.GetOptions{}); err != nil {
				t.Fatalf("pod %s mid-fsGroup walk must NOT be deleted: %v", name, err)
			}
		}
	})

	t.Run("fsGroup PVC pod WITH explicit CNI error and no volume-permission event IS still recycled", func(t *testing.T) {
		t.Cleanup(func() {
			podTerminatingStuckGauge.Reset()
			heal.ConfigureBudget(0, 0)
		})
		heal.ConfigureBudget(10, time.Minute)
		stsOwner := &metav1.OwnerReference{
			APIVersion: "apps/v1", Kind: "StatefulSet", Name: "buildkitd", UID: "sts-bk2", Controller: ptr.To(true),
		}
		boundPVC := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Namespace: "concourse-buildkit", Name: "buildkit-state-buildkitd-0"},
			Spec:       corev1.PersistentVolumeClaimSpec{AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce}},
			Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
		}
		cniBroken := sandboxNoIPPod("concourse-buildkit", "buildkitd-0", "u-bk-cni", "worker-1", stsOwner, base.Add(-10*time.Minute))
		cniBroken.Spec.SecurityContext = &corev1.PodSecurityContext{FSGroup: ptr.To(int64(1000))}
		cniBroken.Spec.Volumes = []corev1.Volume{{
			Name:         "state",
			VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: boundPVC.Name}},
		}}
		cniBroken.Status.Conditions = append(cniBroken.Status.Conditions, corev1.PodCondition{
			Type:               corev1.PodInitialized,
			Status:             corev1.ConditionFalse,
			Reason:             "ContainersNotInitialized",
			LastTransitionTime: metav1.NewTime(base.Add(-10 * time.Minute)),
		})
		cs := fake.NewSimpleClientset(sandboxReadyNode("worker-1"), boundPVC, cniBroken)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewPodTerminatingSigkillGuard(p)
		probetest.FreezeNow(p, base)

		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected failure verdict when pod has explicit CNI error")
		}
		if _, err := cs.CoreV1().Pods("concourse-buildkit").Get(t.Context(), "buildkitd-0", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected CNI-broken pod recycled, err=%v", err)
		}
	})

	t.Run("H8 and H10 protect system/k0smotron pods, recognize cilium namespace CNI, and pass NodeName", func(t *testing.T) {
		heal.ConfigureBudget(10, time.Minute)
		dsOwner := &metav1.OwnerReference{
			APIVersion: "apps/v1", Kind: "DaemonSet", Name: "cilium", UID: "ds-cilium", Controller: ptr.To(true),
		}
		rsOwner := &metav1.OwnerReference{
			APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "ctrl-rs", UID: "rs-ctrl", Controller: ptr.To(true),
		}
		// cilium namespace agent -> CNI agent skipped entirely.
		ciliumPod := sandboxNoIPPod("cilium", "cilium-abc", "u-cilium", "worker-1", dsOwner, base.Add(-10*time.Minute))
		ciliumPod.Labels = map[string]string{"k8s-app": "cilium"}
		// kube-system non-CNI non-terminating pod -> reported but NEVER deleted.
		kubeSysPod := sandboxNoIPPod("kube-system", "coredns-0", "u-ks", "worker-1", rsOwner, base.Add(-10*time.Minute))
		// kmc-child k0smotron CP non-terminating pod -> reported but NEVER deleted.
		kmcPod := sandboxNoIPPod("kmc-prod", "k0s-cp-0", "u-kmc", "worker-1", rsOwner, base.Add(-10*time.Minute))
		// Terminating DaemonSet pod on node-held worker (H8 NodeName gate): ScopeNode + NodeName blocks force-delete when node is under maintenance.
		dsAppOwner := &metav1.OwnerReference{
			APIVersion: "apps/v1", Kind: "DaemonSet", Name: "node-agent", UID: "ds-node-agent", Controller: ptr.To(true),
		}
		termPod := sandboxNoIPPod("apps", "stuck-term", "u-term", "worker-held", dsAppOwner, base.Add(-10*time.Minute))
		delAt := metav1.NewTime(base.Add(-6 * time.Minute))
		termPod.DeletionTimestamp = &delAt
		termPod.DeletionGracePeriodSeconds = ptr.To(int64(30))
		heldNode := sandboxReadyNode("worker-held")
		heldNode.Spec.Unschedulable = true
		heldNode.Spec.Taints = []corev1.Taint{{
			Key:       corev1.TaintNodeUnschedulable,
			Effect:    corev1.TaintEffectNoSchedule,
			TimeAdded: ptr.To(metav1.NewTime(base.Add(-5 * time.Minute))),
		}}

		cs := fake.NewSimpleClientset(sandboxReadyNode("worker-1"), heldNode, ciliumPod, kubeSysPod, kmcPod, termPod)
		var deleted []string
		cs.PrependReactor("delete", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			da := a.(ktesting.DeleteAction)
			deleted = append(deleted, da.GetNamespace()+"/"+da.GetName())
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewPodTerminatingSigkillGuard(p)
		probetest.FreezeNow(p, base)

		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected failure finding for protected kube-system/kmc pods")
		}
		if len(deleted) != 0 {
			t.Fatalf("H8/H10 expected 0 deletions for cilium/kube-system/kmc/held-node pods, got %v", deleted)
		}
	})

	t.Run("M14 excludes StatefulSet, DB-quorum, and hostPath terminating pods from grace-0 force-delete", func(t *testing.T) {
		t.Cleanup(func() {
			podTerminatingStuckGauge.Reset()
			heal.ConfigureBudget(0, 0)
		})
		heal.ConfigureBudget(10, time.Minute)
		delReq := base.Add(-10 * time.Minute)
		futureTerm := metav1.NewTime(delReq.Add(604800 * time.Second))
		stsOwner := &metav1.OwnerReference{
			APIVersion: "apps/v1", Kind: "StatefulSet", Name: "cache", UID: "sts-cache", Controller: ptr.To(true),
		}
		rsOwner := &metav1.OwnerReference{
			APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "app-rs", UID: "rs-app", Controller: ptr.To(true),
		}

		// 1) Volume-free StatefulSet pod stuck Terminating.
		stsTerm := sandboxNoIPPod("apps", "cache-0", "u-sts-term", "worker-1", stsOwner, delReq)
		stsTerm.DeletionTimestamp = &futureTerm
		stsTerm.DeletionGracePeriodSeconds = ptr.To(int64(604800))

		// 2) DB-quorum ReplicaSet pod without PVCs stuck Terminating.
		dbTerm := sandboxNoIPPod("apps", "dragonfly-node-0", "u-db-term", "worker-1", rsOwner, delReq)
		dbTerm.Labels = map[string]string{"app.kubernetes.io/name": "dragonfly"}
		dbTerm.DeletionTimestamp = &futureTerm
		dbTerm.DeletionGracePeriodSeconds = ptr.To(int64(604800))

		// 3) ReplicaSet pod with hostPath volume stuck Terminating.
		hpTerm := sandboxNoIPPod("apps", "collector-0", "u-hp-term", "worker-1", rsOwner, delReq)
		hpTerm.DeletionTimestamp = &futureTerm
		hpTerm.DeletionGracePeriodSeconds = ptr.To(int64(604800))
		hpTerm.Spec.Volumes = []corev1.Volume{{
			Name:         "varlog",
			VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/log"}},
		}}

		cs := fake.NewSimpleClientset(sandboxReadyNode("worker-1"), stsTerm, dbTerm, hpTerm)
		var deleted []string
		cs.PrependReactor("delete", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			da := a.(ktesting.DeleteAction)
			deleted = append(deleted, da.GetNamespace()+"/"+da.GetName())
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewPodTerminatingSigkillGuard(p)
		probetest.FreezeNow(p, base)

		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected failure finding for terminating PodSandboxNotReady pods")
		}
		if len(deleted) != 0 {
			t.Fatalf("M14 expected 0 grace-0 deletions for StatefulSet/DB-quorum/hostPath pods, got %v", deleted)
		}
	})
}
