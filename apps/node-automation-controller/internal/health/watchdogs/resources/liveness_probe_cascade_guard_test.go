package resources

import (
	"testing"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

func makeLivenessCascadePod(ns, name, rsName string, uid types.UID, restarts int32, finishedAt time.Time) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       uid,
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       rsName,
				Controller: ptr.To(true),
			}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:         "app",
				RestartCount: restarts,
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{
						FinishedAt: metav1.NewTime(finishedAt),
					},
				},
			}},
		},
	}
}

func makeLivenessEvent(ns, name, podName string, at time.Time) *corev1.Event {
	return &corev1.Event{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
		},
		Type:   corev1.EventTypeWarning,
		Reason: "Unhealthy",
		InvolvedObject: corev1.ObjectReference{
			Kind:      "Pod",
			Namespace: ns,
			Name:      podName,
			FieldPath: "spec.containers{app}",
		},
		Message:       "Liveness probe failed: HTTP probe failed with statuscode: 503",
		LastTimestamp: metav1.NewTime(at),
	}
}

func TestLivenessProbeCascadeGuardDetectsBreaksAndAutoClears(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_LIVENESS_CASCADE_BREAK_ENABLED", "true")

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api", UID: "dep-1"},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(3))},
		Status:     appsv1.DeploymentStatus{ReadyReplicas: 1},
	}
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "prod",
			Name:      "api-rs",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "Deployment",
				Name:       "api",
				Controller: ptr.To(true),
			}},
		},
	}
	p1 := makeLivenessCascadePod("prod", "api-1", "api-rs", "u1", 2, base.Add(-2*time.Minute))
	p2 := makeLivenessCascadePod("prod", "api-2", "api-rs", "u2", 3, base.Add(-1*time.Minute))
	p3 := makeLivenessCascadePod("prod", "api-3", "api-rs", "u3", 0, time.Time{})
	ev1 := makeLivenessEvent("prod", "ev-1", "api-1", base.Add(-2*time.Minute))
	ev2 := makeLivenessEvent("prod", "ev-2", "api-2", base.Add(-1*time.Minute))

	cs := fake.NewSimpleClientset(dep, rs, p1, p2, p3, ev1, ev2)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	chk := NewLivenessProbeCascadeGuard(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected cascade detection FAIL, got %+v", res)
	}
	g := probetest.FindMetric(t, "node_automation_liveness_probe_cascade",
		map[string]string{"namespace": "prod", "kind": "Deployment", "name": "api"})
	if g == nil || g.GetGauge().GetValue() != 1 {
		t.Fatalf("expected liveness cascade gauge=1, got %v", g)
	}

	updatedDep, err := cs.AppsV1().Deployments("prod").Get(t.Context(), "api", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get deployment: %v", err)
	}
	if !updatedDep.Spec.Paused {
		t.Fatalf("expected Deployment spec.paused=true on cascade break")
	}
	if updatedDep.Annotations[kube.AnnoLivenessCascadeHold] == "" ||
		updatedDep.Annotations[kube.AnnoLivenessCascadePausedBy] != CheckNameLivenessProbeCascadeGuard {
		t.Fatalf("missing cascade hold/paused-by annotations: %v", updatedDep.Annotations)
	}

	// Simulate recovery after 10m: events aged out, replicas ready=3.
	later := base.Add(10 * time.Minute)
	probetest.FreezeNow(p, later)
	updatedDep.Status.ReadyReplicas = 3
	if _, err := cs.AppsV1().Deployments("prod").UpdateStatus(t.Context(), updatedDep, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("update status: %v", err)
	}

	res2 := probetest.Drive(t, t.Context(), p, chk)
	if !res2.Pass || res2.Infra != nil {
		t.Fatalf("expected Pass after cascade recovery, got %+v", res2)
	}
	clearedDep, err := cs.AppsV1().Deployments("prod").Get(t.Context(), "api", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get cleared deployment: %v", err)
	}
	if clearedDep.Spec.Paused {
		t.Fatalf("expected Deployment to be auto-unpaused after recovery")
	}
	if clearedDep.Annotations[kube.AnnoLivenessCascadeHold] != "" ||
		clearedDep.Annotations[kube.AnnoLivenessCascadePausedBy] != "" {
		t.Fatalf("expected cascade annotations cleared, got %v", clearedDep.Annotations)
	}
}

func TestLivenessProbeCascadeGuardRespectsDryRunAndProtectedSystemNS(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_LIVENESS_CASCADE_BREAK_ENABLED", "true")
	heal.ConfigureDryRun(false, map[string]bool{CheckNameLivenessProbeCascadeGuard: true})
	t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "kube-system",
			Name:        "coredns",
			Annotations: map[string]string{kube.AnnoLivenessCascadeBreakOptIn: "true"},
		},
		Spec: appsv1.DeploymentSpec{Replicas: ptr.To(int32(2))},
	}
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system",
			Name:      "coredns-rs",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "Deployment", Name: "coredns", Controller: ptr.To(true),
			}},
		},
	}
	p1 := makeLivenessCascadePod("kube-system", "coredns-1", "coredns-rs", "u1", 1, base.Add(-1*time.Minute))
	p2 := makeLivenessCascadePod("kube-system", "coredns-2", "coredns-rs", "u2", 1, base.Add(-1*time.Minute))
	ev1 := makeLivenessEvent("kube-system", "ev1", "coredns-1", base.Add(-1*time.Minute))
	ev2 := makeLivenessEvent("kube-system", "ev2", "coredns-2", base.Add(-1*time.Minute))

	cs := fake.NewSimpleClientset(dep, rs, p1, p2, ev1, ev2)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	chk := NewLivenessProbeCascadeGuard(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("expected FAIL on cascade even under dry-run, got %+v", res)
	}
	gotDep, err := cs.AppsV1().Deployments("kube-system").Get(t.Context(), "coredns", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get dep: %v", err)
	}
	if gotDep.Spec.Paused {
		t.Fatalf("dry-run must suppress Deployment pause")
	}
}

func TestLivenessProbeCascadeGuardSkipsNoOpHoldClear(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_LIVENESS_CASCADE_BREAK_ENABLED", "true")

	stsWithPausedBy := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "prod",
			Name:        "db",
			UID:         "sts-1",
			Annotations: map[string]string{kube.AnnoLivenessCascadePausedBy: CheckNameLivenessProbeCascadeGuard},
		},
		Spec:   appsv1.StatefulSetSpec{Replicas: ptr.To(int32(1))},
		Status: appsv1.StatefulSetStatus{ReadyReplicas: 1},
	}
	depForeignPausedBy := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "prod",
			Name:        "web",
			UID:         "dep-foreign",
			Annotations: map[string]string{kube.AnnoLivenessCascadePausedBy: "external-operator"},
		},
		Spec:   appsv1.DeploymentSpec{Replicas: ptr.To(int32(1))},
		Status: appsv1.DeploymentStatus{ReadyReplicas: 1},
	}

	cs := fake.NewSimpleClientset(stsWithPausedBy, depForeignPausedBy)
	var patchCount int
	cs.PrependReactor("patch", "*", func(ktesting.Action) (bool, runtime.Object, error) {
		patchCount++
		return false, nil, nil
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	chk := NewLivenessProbeCascadeGuard(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass, got %+v", res)
	}
	if patchCount != 0 {
		t.Fatalf("expected 0 no-op patches for StatefulSet / foreign pausedBy Deployment without hold annotation, got %d", patchCount)
	}
}

func TestLivenessProbeCascadeGuardHonorsSeriesLastObservedTime(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 10, 0, 0, time.UTC)
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "api", UID: "dep-1"},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To(int32(2))},
	}
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       "prod",
			Name:            "api-rs",
			UID:             "rs-1",
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(dep, appsv1.SchemeGroupVersion.WithKind("Deployment"))},
		},
	}
	mkPod := func(name, uid string) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:       "prod",
				Name:            name,
				UID:             types.UID(uid),
				OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(rs, appsv1.SchemeGroupVersion.WithKind("ReplicaSet"))},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				ContainerStatuses: []corev1.ContainerStatus{{
					Name:         "api",
					RestartCount: 4,
					LastTerminationState: corev1.ContainerState{
						Terminated: &corev1.ContainerStateTerminated{
							ExitCode:   137,
							FinishedAt: metav1.NewTime(base.Add(-2 * time.Minute)),
						},
					},
				}},
			},
		}
	}
	// Event series started 20m ago (EventTime old) but updated 1m ago (Series.LastObservedTime fresh).
	mkEv := func(name, podName string) *corev1.Event {
		return &corev1.Event{
			ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: name},
			Type:       corev1.EventTypeWarning,
			Reason:     "Unhealthy",
			EventTime:  metav1.NewMicroTime(base.Add(-20 * time.Minute)),
			Series: &corev1.EventSeries{
				Count:            10,
				LastObservedTime: metav1.NewMicroTime(base.Add(-1 * time.Minute)),
			},
			InvolvedObject: corev1.ObjectReference{
				Kind:      "Pod",
				Namespace: "prod",
				Name:      podName,
				FieldPath: "spec.containers{api}",
			},
			Message: "Liveness probe failed: HTTP probe failed with statuscode: 500",
		}
	}

	cs := fake.NewSimpleClientset(dep, rs, mkPod("api-pod-0", "pod-0"), mkPod("api-pod-1", "pod-1"),
		mkEv("ev-series-0", "api-pod-0"), mkEv("ev-series-1", "api-pod-1"))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	chk := NewLivenessProbeCascadeGuard(p)
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("expected liveness cascade detection via Series.LastObservedTime (H36b), got Pass=true")
	}
}

func TestLivenessProbeCascadeGuardRecoveryUnpauseBypassesNodeHoldBudgetAndPartition(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 10, 0, 0, time.UTC)
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "prod",
			Name:      "api",
			UID:       "dep-1",
			Annotations: map[string]string{
				kube.AnnoLivenessCascadeHold:     "true",
				kube.AnnoLivenessCascadePausedBy: CheckNameLivenessProbeCascadeGuard,
			},
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(2)),
			Paused:   true,
		},
		Status: appsv1.DeploymentStatus{ReadyReplicas: 2},
	}
	// Single-node cordon maintenance hold on worker-1.
	cordonedNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "worker-1"},
		Spec: corev1.NodeSpec{
			Unschedulable: true,
			Taints: []corev1.Taint{{
				Key:       corev1.TaintNodeUnschedulable,
				Effect:    corev1.TaintEffectNoSchedule,
				TimeAdded: ptr.To(metav1.NewTime(base.Add(-5 * time.Minute))),
			}},
		},
	}

	pol := heal.NewPolicy()
	// Exhaust fleet heal budget completely (limit=1, already spent) and trip PartitionGuard.
	pol.ConfigureBudget(1, time.Hour)
	pol.ConfigurePartitionGuard(heal.DefaultPartitionGuardConfig())
	n2 := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w-2"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}}}
	n3 := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w-3"}, Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}}}
	pol.ObserveClusterNodes([]corev1.Node{*cordonedNode, *n2, *n3}, base.Add(-time.Minute))
	n2Bad := n2.DeepCopy()
	n2Bad.Status.Conditions[0].Status = corev1.ConditionFalse
	n3Bad := n3.DeepCopy()
	n3Bad.Status.Conditions[0].Status = corev1.ConditionFalse
	pol.ObserveClusterNodes([]corev1.Node{*cordonedNode, *n2Bad, *n3Bad}, base)
	if frozen, _ := pol.PartitionFrozen(); !frozen {
		t.Fatal("expected PartitionGuard frozen")
	}

	cs := fake.NewSimpleClientset(dep, cordonedNode, n2Bad, n3Bad)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Policy = pol
	probetest.FreezeNow(p, base)
	// Spend the sole budget grant (skipping PartitionGuard) before running recovery unpause.
	if ok, _ := p.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Scope: heal.ScopeClusterWideOnly, SkipPartitionGuard: true, Key: "pre-spent", Now: base}); !ok {
		t.Fatal("expected pre-spend budget grant to succeed")
	}

	chk := NewLivenessProbeCascadeGuard(p)
	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass {
		t.Fatalf("expected clean Pass on recovered deployment, got %+v", res)
	}
	got, err := cs.AppsV1().Deployments("prod").Get(t.Context(), "api", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get deployment: %v", err)
	}
	if got.Spec.Paused {
		t.Fatal("M18: recovery unpause must succeed despite single-node hold, exhausted budget, and frozen PartitionGuard")
	}
}
