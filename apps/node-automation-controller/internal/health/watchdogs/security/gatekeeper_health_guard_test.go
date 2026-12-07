package security

import (
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func gatekeeperTestDyn(objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	kinds := maps.Clone(testutil.DynListKinds())
	kinds[gatekeeperGVRConstraintTemplate] = "ConstraintTemplateList"
	kinds[schema.GroupVersionResource{Group: "constraints.gatekeeper.sh", Version: "v1beta1", Resource: "k8srequiredlabelss"}] = "K8sRequiredLabelsList"
	kinds[schema.GroupVersionResource{Group: "constraints.gatekeeper.sh", Version: "v1beta1", Resource: "k8srequiredlabels"}] = "K8sRequiredLabelsList"
	kinds[schema.GroupVersionResource{Group: "constraints.gatekeeper.sh", Version: "v1beta1", Resource: "k8suniqueingresshosts"}] = "K8sUniqueIngressHostList"
	return testutil.NewFakeDyn(kinds, objs...)
}

func gatekeeperPod(name string, ready bool, creation time.Time, status corev1.ContainerStatus) *corev1.Pod {
	readyCond := corev1.ConditionFalse
	if ready {
		readyCond = corev1.ConditionTrue
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "gatekeeper-system",
			Name:              name,
			UID:               types.UID("uid-" + name),
			CreationTimestamp: metav1.NewTime(creation),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       "gatekeeper-rs",
				UID:        "rs-uid",
				Controller: ptr.To(true),
			}},
		},
		Spec: corev1.PodSpec{NodeName: "w1"},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			Conditions: []corev1.PodCondition{{
				Type:   corev1.PodReady,
				Status: readyCond,
			}},
			ContainerStatuses: []corev1.ContainerStatus{status},
		},
	}
}

func TestGatekeeperHealthGuardPresenceGatedNoOp(t *testing.T) {
	gatekeeperUnhealthyGauge.Reset()
	t.Cleanup(gatekeeperUnhealthyGauge.Reset)

	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, fmt.Errorf("pods must not be listed when ConstraintTemplate CRD is absent")
	})
	// Empty scheme without ConstraintTemplate -> SafeAllUnstructured maps panic to NotFound.
	dyn := testutil.NewFakeDyn(map[schema.GroupVersionResource]string{})
	d := probetest.NewDeps(cs, dyn)
	chk := NewGatekeeperHealthGuardCheck(d)
	res := probetest.Drive(t, t.Context(), d, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass when ConstraintTemplate CRD absent, got %+v", res)
	}

	// Also verify 403 on ConstraintTemplate skips cleanly without Infra error.
	dyn403 := gatekeeperTestDyn()
	dyn403.PrependReactor("list", "constrainttemplates", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "templates.gatekeeper.sh", Resource: "constrainttemplates"}, "", fmt.Errorf("forbidden"))
	})
	d403 := probetest.NewDeps(cs, dyn403)
	res403 := probetest.Drive(t, t.Context(), d403, NewGatekeeperHealthGuardCheck(d403))
	if !res403.Pass || res403.Infra != nil {
		t.Fatalf("expected clean Pass on 403 ConstraintTemplate, got %+v", res403)
	}
}

func TestGatekeeperHealthGuardDetectsAllSignalsAndSafetyGate(t *testing.T) {
	gatekeeperUnhealthyGauge.Reset()
	t.Cleanup(gatekeeperUnhealthyGauge.Reset)
	base := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	ctBad := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "templates.gatekeeper.sh/v1",
		"kind":       "ConstraintTemplate",
		"metadata": map[string]any{
			"name":              "k8srequiredlabels",
			"uid":               "ct-bad-uid",
			"creationTimestamp": base.Add(-20 * time.Minute).UTC().Format(time.RFC3339),
		},
		"spec": map[string]any{
			"crd": map[string]any{
				"spec": map[string]any{
					"names": map[string]any{
						"kind":   "K8sRequiredLabels",
						"plural": "k8srequiredlabels",
					},
				},
			},
		},
		"status": map[string]any{"created": false},
	}}
	ctGood := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "templates.gatekeeper.sh/v1",
		"kind":       "ConstraintTemplate",
		"metadata":   map[string]any{"name": "k8suniqueingresshost"},
		"spec": map[string]any{
			"crd": map[string]any{
				"spec": map[string]any{
					"names": map[string]any{"kind": "K8sUniqueIngressHost"},
				},
			},
		},
		"status": map[string]any{"created": true},
	}}
	constraintStale := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "constraints.gatekeeper.sh/v1beta1",
		"kind":       "K8sUniqueIngressHost",
		"metadata":   map[string]any{"name": "must-have-owner", "uid": "c-stale-uid"},
		"status": map[string]any{
			"auditTimestamp": base.Add(-3 * time.Hour).UTC().Format(time.RFC3339),
		},
	}}

	// Single Ready controller replica -> MUST NOT bounce even when heal is enabled.
	ctrlSingleReady := gatekeeperPod("gatekeeper-controller-manager-1", true, base.Add(-30*time.Minute),
		corev1.ContainerStatus{Name: "manager", Ready: true})
	ctrlCrashing := gatekeeperPod("gatekeeper-controller-manager-2", false, base.Add(-15*time.Minute),
		corev1.ContainerStatus{
			Name:         "manager",
			Ready:        false,
			RestartCount: 4,
			State:        corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
			LastTerminationState: corev1.ContainerState{
				Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled"},
			},
		})
	auditPod := gatekeeperPod("gatekeeper-audit-0", true, base.Add(-1*time.Hour),
		corev1.ContainerStatus{Name: "audit", Ready: true})
	auditPod.OwnerReferences[0].Name = "gatekeeper-audit-rs"
	auditPod.OwnerReferences[0].UID = "audit-rs-uid"

	dyn := gatekeeperTestDyn(ctBad, ctGood, constraintStale)
	cs := fake.NewSimpleClientset(ctrlSingleReady, ctrlCrashing, auditPod)
	d := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(d, base)
	chk := NewGatekeeperHealthGuardCheck(d)

	res := probetest.Drive(t, t.Context(), d, chk)
	if res.Pass {
		t.Fatal("expected FAIL when template not created, audit stale, and controller OOM/crash looping")
	}
	for _, want := range []map[string]string{
		{"kind": "ConstraintTemplate", "namespace": "", "name": "k8srequiredlabels", "reason": gatekeeperReasonTemplateNotCreated},
		{"kind": "K8sUniqueIngressHost", "namespace": "", "name": "must-have-owner", "reason": gatekeeperReasonAuditStale},
		{"kind": "Pod", "namespace": "gatekeeper-system", "name": "gatekeeper-controller-manager-2", "reason": gatekeeperReasonCtrlOOMLoop},
	} {
		if m := probetest.FindMetric(t, "node_automation_gatekeeper_unhealthy", want); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected gatekeeper_unhealthy=1 for %v, got %v", want, m)
		}
	}

	// Only 1 Ready controller replica -> zero evictions allowed (protect last Ready webhook replica!).
	for _, act := range cs.Actions() {
		if act.GetVerb() == "create" && act.GetSubresource() == "eviction" {
			t.Fatalf("must NEVER bounce when Ready replicas < 2, saw eviction %+v", act)
		}
	}
}

func TestGatekeeperHealthGuardEvictOnlyWithTwoReadyAndEnvOptOut(t *testing.T) {
	gatekeeperUnhealthyGauge.Reset()
	t.Cleanup(gatekeeperUnhealthyGauge.Reset)
	base := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	ctBad := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "templates.gatekeeper.sh/v1",
		"kind":       "ConstraintTemplate",
		"metadata": map[string]any{
			"name":              "k8srequiredlabels",
			"creationTimestamp": base.Add(-20 * time.Minute).UTC().Format(time.RFC3339),
		},
		"status": map[string]any{"created": false},
	}}
	ctrl1 := gatekeeperPod("gatekeeper-controller-manager-1", true, base.Add(-40*time.Minute),
		corev1.ContainerStatus{Name: "manager", Ready: true})
	ctrl2 := gatekeeperPod("gatekeeper-controller-manager-2", true, base.Add(-20*time.Minute),
		corev1.ContainerStatus{Name: "manager", Ready: true})

	// 1. Opt-out via NODE_AUTOMATION_GATEKEEPER_HEAL_ENABLED=false -> zero evictions.
	t.Setenv(gatekeeperHealEnv, "false")
	csNoHeal := fake.NewSimpleClientset(ctrl1, ctrl2)
	dNoHeal := probetest.NewDeps(csNoHeal, gatekeeperTestDyn(ctBad))
	probetest.FreezeNow(dNoHeal, base)
	resNoHeal := probetest.Drive(t, t.Context(), dNoHeal, NewGatekeeperHealthGuardCheck(dNoHeal))
	if resNoHeal.Pass {
		t.Fatal("expected FAIL on stalled ConstraintTemplate")
	}
	for _, act := range csNoHeal.Actions() {
		if act.GetVerb() == "create" && act.GetSubresource() == "eviction" {
			t.Fatalf("expected 0 evictions when %s=false", gatekeeperHealEnv)
		}
	}

	// 2. Default-on with >= 2 Ready replicas -> evicts oldest Running controller pod via EvictPodHeal.
	t.Setenv(gatekeeperHealEnv, "true")
	csHeal := fake.NewSimpleClientset(ctrl1, ctrl2)
	evictCount := 0
	evictedName := ""
	csHeal.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
		if act.GetSubresource() == "eviction" {
			ca := act.(ktesting.CreateAction)
			evictCount++
			evictedName = ca.GetObject().(metav1.Object).GetName()
			return true, ca.GetObject(), nil
		}
		return false, nil, nil
	})
	dHeal := probetest.NewDeps(csHeal, gatekeeperTestDyn(ctBad))
	probetest.FreezeNow(dHeal, base)
	resHeal := probetest.Drive(t, t.Context(), dHeal, NewGatekeeperHealthGuardCheck(dHeal))
	if resHeal.Pass || !strings.Contains(resHeal.Why, "ConstraintTemplate k8srequiredlabels") {
		t.Fatalf("unexpected result: %+v", resHeal)
	}
	if evictCount != 1 || evictedName != "gatekeeper-controller-manager-1" {
		t.Fatalf("expected 1 eviction of oldest controller pod gatekeeper-controller-manager-1, got count=%d name=%q", evictCount, evictedName)
	}
}

func TestGatekeeperHealthGuardOOMRecencyAndReadyGate(t *testing.T) {
	gatekeeperUnhealthyGauge.Reset()
	t.Cleanup(gatekeeperUnhealthyGauge.Reset)
	base := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	t.Run("healthy Ready pod with historical or recent OOM is never evicted", func(t *testing.T) {
		ctrl1 := gatekeeperPod("gatekeeper-controller-manager-1", true, base.Add(-4*time.Hour),
			corev1.ContainerStatus{
				Name:         "manager",
				Ready:        true,
				RestartCount: 2,
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{
						Reason:     "OOMKilled",
						FinishedAt: metav1.NewTime(base.Add(-2 * time.Minute)),
					},
				},
			})
		ctrl2 := gatekeeperPod("gatekeeper-controller-manager-2", true, base.Add(-4*time.Hour),
			corev1.ContainerStatus{
				Name:         "manager",
				Ready:        true,
				RestartCount: 1,
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{
						Reason:     "OOMKilled",
						FinishedAt: metav1.NewTime(base.Add(-2 * time.Hour)),
					},
				},
			})

		cs := fake.NewSimpleClientset(ctrl1, ctrl2)
		d := probetest.NewDeps(cs, gatekeeperTestDyn())
		probetest.FreezeNow(d, base)
		res := probetest.Drive(t, t.Context(), d, NewGatekeeperHealthGuardCheck(d))
		if !res.Pass {
			t.Fatalf("healthy Running pods with past OOMs must pass, got %+v", res)
		}
		for _, act := range cs.Actions() {
			if act.GetVerb() == "create" && act.GetSubresource() == "eviction" {
				t.Fatalf("must never evict healthy Ready Gatekeeper pods, saw %+v", act)
			}
		}
	})

	t.Run("unready pod with stale FinishedAt outside OOM window does not trigger OOM loop", func(t *testing.T) {
		stalePod := gatekeeperPod("gatekeeper-controller-manager-3", false, base.Add(-4*time.Hour),
			corev1.ContainerStatus{
				Name:         "manager",
				Ready:        false,
				RestartCount: 2,
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{
						Reason:     "OOMKilled",
						FinishedAt: metav1.NewTime(base.Add(-2 * time.Hour)),
					},
				},
			})
		cs := fake.NewSimpleClientset(stalePod)
		d := probetest.NewDeps(cs, gatekeeperTestDyn())
		probetest.FreezeNow(d, base)
		res := probetest.Drive(t, t.Context(), d, NewGatekeeperHealthGuardCheck(d))
		if !res.Pass {
			t.Fatalf("stale OOMKilled outside 30m window (< threshold restarts, not CrashLoopBackOff) must pass, got %+v", res)
		}
	})

	t.Run("unready pod with recent OOMKilled triggers controller_oom_loop", func(t *testing.T) {
		recentPod := gatekeeperPod("gatekeeper-controller-manager-4", false, base.Add(-4*time.Hour),
			corev1.ContainerStatus{
				Name:         "manager",
				Ready:        false,
				RestartCount: 1,
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{
						Reason:     "OOMKilled",
						FinishedAt: metav1.NewTime(base.Add(-5 * time.Minute)),
					},
				},
			})
		cs := fake.NewSimpleClientset(recentPod)
		d := probetest.NewDeps(cs, gatekeeperTestDyn())
		probetest.FreezeNow(d, base)
		res := probetest.Drive(t, t.Context(), d, NewGatekeeperHealthGuardCheck(d))
		if res.Pass {
			t.Fatal("unready pod with recent OOMKilled inside 30m window must FAIL")
		}
		if m := probetest.FindMetric(t, "node_automation_gatekeeper_unhealthy", map[string]string{
			"kind": "Pod", "namespace": "gatekeeper-system",
			"name": "gatekeeper-controller-manager-4", "reason": gatekeeperReasonCtrlOOMLoop,
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected controller_oom_loop metric=1, got %v", m)
		}
	})

	t.Run("early match on container 0 preserves sibling container OOM baselines", func(t *testing.T) {
		pod := gatekeeperPod("gatekeeper-controller-manager-5", false, base.Add(-4*time.Hour),
			corev1.ContainerStatus{
				Name:         "manager",
				Ready:        false,
				RestartCount: 1,
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{
						Reason:     "OOMKilled",
						FinishedAt: metav1.NewTime(base.Add(-3 * time.Minute)),
					},
				},
			})
		pod.Status.ContainerStatuses = append(pod.Status.ContainerStatuses,
			corev1.ContainerStatus{
				Name:         "istio-proxy",
				Ready:        true,
				RestartCount: 1,
				LastTerminationState: corev1.ContainerState{
					Terminated: &corev1.ContainerStateTerminated{
						Reason:     "OOMKilled",
						FinishedAt: metav1.NewTime(base.Add(-2 * time.Hour)),
					},
				},
			})
		cs := fake.NewSimpleClientset(pod)
		d := probetest.NewDeps(cs, gatekeeperTestDyn())
		chk := NewGatekeeperHealthGuardCheck(d)
		probetest.FreezeNow(d, base)
		if res := probetest.Drive(t, t.Context(), d, chk); res.Pass {
			t.Fatal("expected manager OOM loop failure")
		}
		// Sweep 2: manager recovers; istio-proxy restarts once with OOMKilled and zero
		// FinishedAt on a >30m-old pod. This only triggers if Sweep 1's sibling baseline
		// was preserved across manager's early match on container 0.
		pod.Status.ContainerStatuses[0].Ready = true
		pod.Status.ContainerStatuses[0].LastTerminationState = corev1.ContainerState{}
		pod.Status.ContainerStatuses[1].Ready = false
		pod.Status.ContainerStatuses[1].RestartCount = 2
		pod.Status.ContainerStatuses[1].LastTerminationState.Terminated.FinishedAt = metav1.Time{}
		if _, err := cs.CoreV1().Pods(pod.Namespace).UpdateStatus(t.Context(), pod, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		probetest.FreezeNow(d, base.Add(time.Minute))
		if res := probetest.Drive(t, t.Context(), d, chk); res.Pass {
			t.Fatal("expected sibling container OOM failure from preserved baseline")
		}
	})

	t.Run("constraint audit skips dynamic lists inside HeavyCadence while preserving stale gauge", func(t *testing.T) {
		gatekeeperUnhealthyGauge.Reset()
		ct := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "templates.gatekeeper.sh/v1",
			"kind":       "ConstraintTemplate",
			"metadata":   map[string]any{"name": "k8suniqueingresshost"},
			"spec": map[string]any{
				"crd": map[string]any{"spec": map[string]any{"names": map[string]any{"kind": "K8sUniqueIngressHost"}}},
			},
			"status": map[string]any{"created": true},
		}}
		constraintStale := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "constraints.gatekeeper.sh/v1beta1",
			"kind":       "K8sUniqueIngressHost",
			"metadata":   map[string]any{"name": "must-have-owner", "uid": "c-stale-uid"},
			"status": map[string]any{
				"auditTimestamp": base.Add(-3 * time.Hour).UTC().Format(time.RFC3339),
			},
		}}
		auditPod := gatekeeperPod("gatekeeper-audit-0", true, base.Add(-1*time.Hour),
			corev1.ContainerStatus{Name: "audit", Ready: true})
		var constraintLists int
		dyn := gatekeeperTestDyn(ct, constraintStale)
		dyn.PrependReactor("list", "k8suniqueingresshosts", func(ktesting.Action) (bool, runtime.Object, error) {
			constraintLists++
			return false, nil, nil
		})
		cs := fake.NewSimpleClientset(auditPod)
		d := probetest.NewDeps(cs, dyn)
		chk := NewGatekeeperHealthGuardCheck(d)

		probetest.FreezeNow(d, base)
		if res := probetest.Drive(t, t.Context(), d, chk); res.Pass {
			t.Fatal("expected auditTimestamp stale failure on sweep 1")
		}
		if constraintLists != 1 {
			t.Fatalf("sweep 1 constraint lists = %d, want 1", constraintLists)
		}

		// Within 30m HeavyCadence: skips Constraint LIST while retaining active audit_timestamp_stale gauge.
		probetest.FreezeNow(d, base.Add(10*time.Minute))
		if res := probetest.Drive(t, t.Context(), d, chk); res.Pass {
			t.Fatal("expected carried auditTimestamp stale failure on skipped HeavyCadence tick")
		}
		if constraintLists != 1 {
			t.Fatalf("skipped HeavyCadence tick must not re-list constraints, got %d", constraintLists)
		}
		if m := probetest.FindMetric(t, "node_automation_gatekeeper_unhealthy", map[string]string{
			"kind": "K8sUniqueIngressHost", "namespace": "", "name": "must-have-owner", "reason": gatekeeperReasonAuditStale,
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected carried audit_timestamp_stale=1 gauge, got %v", m)
		}
	})
}
