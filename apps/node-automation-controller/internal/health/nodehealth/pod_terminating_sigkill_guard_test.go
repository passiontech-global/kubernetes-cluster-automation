package nodehealth

import (
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func TestPodTerminatingAndNonOOMSigkillDetection(t *testing.T) {
	base := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		podTerminatingStuckGauge.DeleteLabelValues("apps", "stuck-pod", "worker-1")
		podNonOOMSigkillGauge.DeleteLabelValues("apps", "sigkill-pod", "worker")
	})

	readyNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1", UID: "n1"},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
			{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
			{Type: corev1.NodeConditionType(nodecond.PodTeardownWedged), Status: corev1.ConditionTrue},
		}},
	}
	notReadyNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-dead", UID: "n2"},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
			{Type: corev1.NodeReady, Status: corev1.ConditionFalse},
		}},
	}

	// Stuck 20m past 30s grace on Ready node -> detected.
	stuckPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "stuck-pod", UID: "pod-stuck",
			DeletionTimestamp:          new(metav1.NewTime(base.Add(-21 * time.Minute))),
			DeletionGracePeriodSeconds: ptr.To(int64(30)),
		},
		Spec: corev1.PodSpec{NodeName: "worker-1"},
	}
	// Stuck on NotReady node -> ignored by this Ready-node check.
	notReadyPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "dead-node-pod", UID: "pod-dead-node",
			DeletionTimestamp:          new(metav1.NewTime(base.Add(-40 * time.Minute))),
			DeletionGracePeriodSeconds: ptr.To(int64(30)),
		},
		Spec: corev1.PodSpec{NodeName: "worker-dead"},
	}
	// Non-OOM SIGKILL container -> detected; OOMKilled container -> ignored.
	sigkillPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "sigkill-pod", UID: "pod-sigkill",
			DeletionTimestamp:          new(metav1.NewTime(base.Add(-35 * time.Second))),
			DeletionGracePeriodSeconds: ptr.To(int64(30)),
		},
		Spec: corev1.PodSpec{NodeName: "worker-1"},
		Status: corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{
				{
					Name: "worker",
					State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
						ExitCode:   137,
						Reason:     "Error",
						StartedAt:  metav1.NewTime(base.Add(-10 * time.Minute)),
						FinishedAt: metav1.NewTime(base.Add(-5 * time.Second)),
					}},
				},
				{
					Name: "oom-helper",
					LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
						ExitCode:   137,
						Reason:     "OOMKilled",
						FinishedAt: metav1.NewTime(base.Add(-2 * time.Minute)),
					}},
				},
			},
		},
	}

	cs := fake.NewSimpleClientset(readyNode, notReadyNode, stuckPod, notReadyPod, sigkillPod)
	p := probetest.NewCheckProber(cs, nil, NewPodTerminatingSigkillGuard)
	chk := probetest.MustCheck[*podTerminatingSigkillGuardCheck](t, p)
	probetest.FreezeNow(p.Deps, base)

	res := probetest.RunCheck(ctx, p.Deps, chk)
	if res.Pass {
		t.Fatalf("expected failure, got Pass")
	}
	if strings.Contains(res.Why, "dead-node-pod") || strings.Contains(res.Why, "oom-helper") {
		t.Fatalf("unexpected pod/container in Why: %s", res.Why)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_pod_terminating_stuck", map[string]string{
		"namespace": "apps", "pod": "stuck-pod", "node": "worker-1",
	}); !ok || v != 1 {
		t.Fatalf("terminating stuck gauge = (%v, %v), want (1, true)", v, ok)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_pod_non_oom_sigkill", map[string]string{
		"namespace": "apps", "pod": "sigkill-pod", "container": "worker",
	}); !ok || v != 1 {
		t.Fatalf("sigkill gauge = (%v, %v), want (1, true)", v, ok)
	}

	evs, err := cs.EventsV1().Events("apps").List(ctx, metav1.ListOptions{})
	if err != nil || len(evs.Items) != 2 {
		t.Fatalf("expected 2 Warning events, got %d err=%v", len(evs.Items), err)
	}
}

func TestPodTerminatingOptInCleanupSafetyGuards(t *testing.T) {
	base := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		podTerminatingStuckGauge.DeleteLabelValues("apps", "eligible", "worker-1")
		podTerminatingStuckGauge.DeleteLabelValues("apps", "too-young", "worker-1")
		podTerminatingStuckGauge.DeleteLabelValues("apps", "has-va", "worker-1")
		podTerminatingStuckGauge.DeleteLabelValues("apps", "has-fin", "worker-1")
	})

	readyNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1"},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{
			{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
		}},
	}
	// >30m past grace, no VA, no storage finalizer -> eligible.
	eligible := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "eligible", UID: "u-eligible",
			DeletionTimestamp:          new(metav1.NewTime(base.Add(-40 * time.Minute))),
			DeletionGracePeriodSeconds: ptr.To(int64(30)),
		},
		Spec: corev1.PodSpec{NodeName: "worker-1"},
	}
	// 20m past grace -> observed, NOT eligible for force-delete (must be >30m).
	tooYoung := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "too-young", UID: "u-young",
			DeletionTimestamp:          new(metav1.NewTime(base.Add(-21 * time.Minute))),
			DeletionGracePeriodSeconds: ptr.To(int64(30)),
		},
		Spec: corev1.PodSpec{NodeName: "worker-1"},
	}
	// >30m past grace, has attached PVC via VolumeAttachment -> blocked.
	hasVA := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "has-va", UID: "u-va",
			DeletionTimestamp:          new(metav1.NewTime(base.Add(-45 * time.Minute))),
			DeletionGracePeriodSeconds: ptr.To(int64(30)),
		},
		Spec: corev1.PodSpec{
			NodeName: "worker-1",
			Volumes: []corev1.Volume{{
				Name:         "data",
				VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "claim-1"}},
			}},
		},
	}
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "claim-1"},
		Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "pv-1"},
	}
	va := &storagev1.VolumeAttachment{
		ObjectMeta: metav1.ObjectMeta{Name: "va-1"},
		Spec: storagev1.VolumeAttachmentSpec{
			NodeName: "worker-1",
			Source:   storagev1.VolumeAttachmentSource{PersistentVolumeName: ptr.To("pv-1")},
		},
	}
	// >30m past grace, has storage-protection finalizer -> blocked.
	hasFin := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "has-fin", UID: "u-fin",
			DeletionTimestamp:          new(metav1.NewTime(base.Add(-45 * time.Minute))),
			DeletionGracePeriodSeconds: ptr.To(int64(30)),
			Finalizers:                 []string{"kubernetes.io/pvc-protection"},
		},
		Spec: corev1.PodSpec{NodeName: "worker-1"},
	}

	// Verify maintenance mutex blocks cleanup first.
	t.Setenv("NODE_AUTOMATION_READY_TERMINATING_CLEANUP_ENABLED", "true")
	maintNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-maint"},
		Spec:       corev1.NodeSpec{Unschedulable: true},
	}

	cs := fake.NewSimpleClientset(readyNode, maintNode, eligible, tooYoung, hasVA, pvc, va, hasFin)
	p := probetest.NewCheckProber(cs, nil, NewPodTerminatingSigkillGuard)
	chk := probetest.MustCheck[*podTerminatingSigkillGuardCheck](t, p)
	probetest.FreezeNow(p.Deps, base)

	// Under maintenance hold: eligible must survive.
	_ = probetest.RunCheck(ctx, p.Deps, chk)
	if _, err := cs.CoreV1().Pods("apps").Get(ctx, "eligible", metav1.GetOptions{}); err != nil {
		t.Fatalf("maintenance hold must block force-delete: %v", err)
	}

	// Without maintenance hold: eligible is UID-preconditioned force-deleted (GracePeriodSeconds=0).
	cs2 := fake.NewSimpleClientset(readyNode, eligible, tooYoung, hasVA, pvc, va, hasFin)
	p2 := probetest.NewCheckProber(cs2, nil, NewPodTerminatingSigkillGuard)
	chk2 := probetest.MustCheck[*podTerminatingSigkillGuardCheck](t, p2)
	probetest.FreezeNow(p2.Deps, base)
	_ = probetest.RunCheck(ctx, p2.Deps, chk2)

	if _, err := cs2.CoreV1().Pods("apps").Get(ctx, "eligible", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected eligible pod force-deleted, got err=%v", err)
	}
	for _, kept := range []string{"too-young", "has-va", "has-fin"} {
		if _, err := cs2.CoreV1().Pods("apps").Get(ctx, kept, metav1.GetOptions{}); err != nil {
			t.Fatalf("pod %s must NOT be force-deleted: %v", kept, err)
		}
	}

	foundForceDelete := false
	for _, a := range cs2.Actions() {
		da, ok := a.(ktesting.DeleteAction)
		if !ok || da.GetResource().Resource != "pods" || da.GetName() != "eligible" {
			continue
		}
		opts := da.GetDeleteOptions()
		if opts.GracePeriodSeconds == nil || *opts.GracePeriodSeconds != 0 {
			t.Fatalf("expected GracePeriodSeconds=0, got %v", opts.GracePeriodSeconds)
		}
		if opts.Preconditions == nil || opts.Preconditions.UID == nil || *opts.Preconditions.UID != eligible.UID {
			t.Fatalf("expected UID precondition %s, got %+v", eligible.UID, opts.Preconditions)
		}
		foundForceDelete = true
	}
	if !foundForceDelete {
		t.Fatal("expected DeleteAction on eligible pod")
	}
}

func TestPodTerminatingDeletionTimestampGraceAndExpandedSafetyGuards(t *testing.T) {
	base := time.Date(2026, 11, 29, 13, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		podTerminatingStuckGauge.Reset()
		podNonOOMSigkillGauge.Reset()
		heal.ConfigureBudget(0, 0)
	})
	heal.ConfigureBudget(20, time.Hour)
	t.Setenv("NODE_AUTOMATION_READY_TERMINATING_CLEANUP_ENABLED", "true")

	readyNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1"},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			VolumesInUse: []corev1.UniqueVolumeName{
				"kubernetes.io/rbd/rbd-pool:img-1",
			},
		},
	}

	// High #1: DeletionTimestamp is already end of grace. 16m past DeletionTimestamp
	// with DeletionGracePeriodSeconds=600 (10m) MUST be detected (>=15m), not 6m.
	stuckLongGrace := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "stuck-long-grace", UID: "u-lg",
			DeletionTimestamp:          new(metav1.NewTime(base.Add(-16 * time.Minute))),
			DeletionGracePeriodSeconds: ptr.To(int64(600)),
		},
		Spec: corev1.PodSpec{NodeName: "worker-1"},
	}

	// High #1: sigkill FinishedAt within -2s of DeletionTimestamp -> grace_exhausted=true;
	// FinishedAt 20s before DeletionTimestamp -> grace_exhausted=false.
	sigExhausted := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "sig-exhausted", UID: "u-se",
			DeletionTimestamp:          new(metav1.NewTime(base.Add(-5 * time.Second))),
			DeletionGracePeriodSeconds: ptr.To(int64(30)),
		},
		Spec: corev1.PodSpec{NodeName: "worker-1"},
		Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{
			Name: "app",
			State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
				ExitCode: 137, Reason: "Error",
				FinishedAt: metav1.NewTime(base.Add(-6 * time.Second)),
			}},
		}}},
	}
	sigEarly := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "sig-early", UID: "u-searly",
			DeletionTimestamp:          new(metav1.NewTime(base.Add(-5 * time.Second))),
			DeletionGracePeriodSeconds: ptr.To(int64(30)),
		},
		Spec: corev1.PodSpec{NodeName: "worker-1"},
		Status: corev1.PodStatus{ContainerStatuses: []corev1.ContainerStatus{{
			Name: "app",
			State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
				ExitCode: 137, Reason: "Error",
				FinishedAt: metav1.NewTime(base.Add(-20 * time.Second)),
			}},
		}}},
	}

	// High #2 guards (all >30m past DeletionTimestamp, all must be KEPT):
	// 1) Bound RWO PVC with NO VolumeAttachment (attachRequired: false).
	pvcRWO := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "rwo-no-va"},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteOnce},
			VolumeName:  "pv-rwo-nova",
		},
		Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	podRWONoVA := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "pod-rwo-nova", UID: "u-rwo",
			DeletionTimestamp: new(metav1.NewTime(base.Add(-40 * time.Minute))),
		},
		Spec: corev1.PodSpec{
			NodeName: "worker-1",
			Volumes: []corev1.Volume{{
				Name:         "d",
				VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "rwo-no-va"}},
			}},
		},
	}
	// 2) Inline v.CSI volume.
	podInlineCSI := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "pod-inline-csi", UID: "u-icsi",
			DeletionTimestamp: new(metav1.NewTime(base.Add(-40 * time.Minute))),
		},
		Spec: corev1.PodSpec{
			NodeName: "worker-1",
			Volumes: []corev1.Volume{{
				Name:         "secrets",
				VolumeSource: corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{Driver: "secrets-store.csi.k8s.io"}},
			}},
		},
	}
	// 3) In-tree RBD PV matching node.Status.VolumesInUse (RWX PVC without VA).
	pvcRBD := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "rbd-claim"},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteMany},
			VolumeName:  "pv-rbd",
		},
		Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	pvRBD := &corev1.PersistentVolume{
		ObjectMeta: metav1.ObjectMeta{Name: "pv-rbd"},
		Spec: corev1.PersistentVolumeSpec{
			PersistentVolumeSource: corev1.PersistentVolumeSource{
				RBD: &corev1.RBDPersistentVolumeSource{RBDPool: "rbd-pool", RBDImage: "img-1"},
			},
		},
	}
	podRBD := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "pod-rbd", UID: "u-rbd",
			DeletionTimestamp: new(metav1.NewTime(base.Add(-40 * time.Minute))),
		},
		Spec: corev1.PodSpec{
			NodeName: "worker-1",
			Volumes: []corev1.Volume{{
				Name:         "d",
				VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "rbd-claim"}},
			}},
		},
	}
	// 4) RWX PVC with kubernetes.io/pvc-protection finalizer on PVC (not Pod).
	pvcFin := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "rwx-fin",
			Finalizers: []string{"kubernetes.io/pvc-protection"},
		},
		Spec: corev1.PersistentVolumeClaimSpec{
			AccessModes: []corev1.PersistentVolumeAccessMode{corev1.ReadWriteMany},
		},
	}
	podPVCFin := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "pod-pvc-fin", UID: "u-pvcfin",
			DeletionTimestamp: new(metav1.NewTime(base.Add(-40 * time.Minute))),
		},
		Spec: corev1.PodSpec{
			NodeName: "worker-1",
			Volumes: []corev1.Volume{{
				Name:         "d",
				VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "rwx-fin"}},
			}},
		},
	}
	// 5) Protected system namespace, DB quorum workload, and StatefulSet pod.
	podSys := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system", Name: "sys-pod", UID: "u-sys",
			DeletionTimestamp: new(metav1.NewTime(base.Add(-40 * time.Minute))),
		},
		Spec: corev1.PodSpec{NodeName: "worker-1"},
	}
	podDB := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "db-pod", UID: "u-db",
			Labels:            map[string]string{"postgresql.cnpg.io/cluster": "pg-main"},
			DeletionTimestamp: new(metav1.NewTime(base.Add(-40 * time.Minute))),
		},
		Spec: corev1.PodSpec{NodeName: "worker-1"},
	}
	podSTS := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "sts-0", UID: "u-sts",
			OwnerReferences:   []metav1.OwnerReference{{Kind: "StatefulSet", Name: "sts", Controller: ptr.To(true)}},
			DeletionTimestamp: new(metav1.NewTime(base.Add(-40 * time.Minute))),
		},
		Spec: corev1.PodSpec{NodeName: "worker-1"},
	}

	cs := fake.NewSimpleClientset(
		readyNode, stuckLongGrace, sigExhausted, sigEarly,
		pvcRWO, podRWONoVA, podInlineCSI, pvcRBD, pvRBD, podRBD, pvcFin, podPVCFin,
		podSys, podDB, podSTS,
	)
	p := probetest.NewCheckProber(cs, nil, NewPodTerminatingSigkillGuard)
	chk := probetest.MustCheck[*podTerminatingSigkillGuardCheck](t, p)
	probetest.FreezeNow(p.Deps, base)

	res := probetest.RunCheck(ctx, p.Deps, chk)
	if res.Pass {
		t.Fatal("expected failure")
	}
	if !strings.Contains(res.Why, "apps/stuck-long-grace") {
		t.Fatalf("stuck-long-grace must be detected past DeletionTimestamp+15m without double-counting grace: %s", res.Why)
	}
	if !strings.Contains(res.Why, "sigkill137:apps/sig-exhausted/app(reason=Error,grace_exhausted=true)") {
		t.Fatalf("sig-exhausted must have grace_exhausted=true: %s", res.Why)
	}
	if !strings.Contains(res.Why, "sigkill137:apps/sig-early/app(reason=Error,grace_exhausted=false)") {
		t.Fatalf("sig-early must have grace_exhausted=false: %s", res.Why)
	}

	for _, tc := range []struct{ ns, name string }{
		{"apps", "pod-rwo-nova"},
		{"apps", "pod-inline-csi"},
		{"apps", "pod-rbd"},
		{"apps", "pod-pvc-fin"},
		{"kube-system", "sys-pod"},
		{"apps", "db-pod"},
		{"apps", "sts-0"},
	} {
		if _, err := cs.CoreV1().Pods(tc.ns).Get(ctx, tc.name, metav1.GetOptions{}); err != nil {
			t.Fatalf("guarded pod %s/%s must NOT be force-deleted: %v", tc.ns, tc.name, err)
		}
	}
}
