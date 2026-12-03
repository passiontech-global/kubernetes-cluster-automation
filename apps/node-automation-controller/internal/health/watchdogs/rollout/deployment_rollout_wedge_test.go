// deployment_rollout_wedge_test.go — coverage for the
// deployment-rollout-wedge check: the 20-minute persistence window
// applied to BOTH ProgressDeadlineExceeded and ReplicaFailure,
// the intentionally-downscaled skip, and the Flux patch gate on
// the stage-3 template nudge.
package rollout

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

// wedgeDep builds a Deployment whose Progressing condition carries
// the given reason/status/age.
func wedgeDep(ns, name string, replicas int32, reason string,
	status corev1.ConditionStatus, age time.Duration) *appsv1.Deployment {

	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(replicas),
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": name}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": name}},
			},
		},
		Status: appsv1.DeploymentStatus{
			Conditions: []appsv1.DeploymentCondition{{
				Type:               appsv1.DeploymentProgressing,
				Status:             status,
				Reason:             reason,
				LastTransitionTime: metav1.NewTime(time.Now().Add(-age)),
			}},
		},
	}
}

// wedgeRS builds a ReplicaSet owned by depUID carrying an aged
// ReplicaFailure condition.
func wedgeRS(ns, name string, depUID types.UID, depName string,
	failedFor time.Duration) *appsv1.ReplicaSet {
	return &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns, Name: name,
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "Deployment",
				Name: depName, UID: depUID, Controller: ptr.To(true),
			}},
		},
		Spec: appsv1.ReplicaSetSpec{Replicas: ptr.To(int32(1))},
		Status: appsv1.ReplicaSetStatus{
			Conditions: []appsv1.ReplicaSetCondition{{
				Type:               appsv1.ReplicaSetReplicaFailure,
				Status:             corev1.ConditionTrue,
				LastTransitionTime: metav1.NewTime(time.Now().Add(-failedFor)),
			}},
		},
	}
}

func templateNudged(t *testing.T, cs *fake.Clientset, ns, name string) bool {
	t.Helper()
	got, err := cs.AppsV1().Deployments(ns).Get(t.Context(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get deployment %s/%s: %v", ns, name, err)
	}
	_, ok := got.Spec.Template.Annotations[kube.RestartedAtAnno]
	return ok
}

func TestRolloutWedgeProgressDeadlineWindow(t *testing.T) {
	dep := wedgeDep("apps", "wedged", 3, "ProgressDeadlineExceeded",
		corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
	cs := fake.NewSimpleClientset(dep)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	ch := &deploymentRolloutWedgeCheck{Deps: d}

	res := probetest.Drive(t, t.Context(), ch.Deps, ch)
	if res.Pass {
		t.Fatal("aged ProgressDeadlineExceeded must flag")
	}
	// A FRESH PDE (just flipped) must not flag — the window exists
	// to spare slow rollouts.
	fresh := wedgeDep("apps", "slow", 3, "ProgressDeadlineExceeded",
		corev1.ConditionFalse, time.Minute)
	cs2 := fake.NewSimpleClientset(fresh)
	d2 := probetest.NewDeps(cs2, probetest.OpDyn())
	ch2 := &deploymentRolloutWedgeCheck{Deps: d2}
	if res := probetest.Drive(t, t.Context(), ch2.Deps, ch2); res.Pass != true {
		t.Fatalf("fresh PDE inside window must pass: %+v", res)
	}
}

func TestRolloutWedgeReplicaFailureNeedsSameWindow(t *testing.T) {
	// ReplicaFailure just flipped is a rollout in progress — the
	// same 20m persistence window as PDE must apply (the review
	// found it fired on first sight).
	dep := wedgeDep("apps", "dep", 3, "Available", corev1.ConditionTrue, 0)
	dep.UID = "dep-uid"
	freshRS := wedgeRS("apps", "dep-rs", "dep-uid", "dep", time.Minute)
	csFresh := fake.NewSimpleClientset(dep, freshRS)
	d1 := probetest.NewDeps(csFresh, probetest.OpDyn())
	ch1 := &deploymentRolloutWedgeCheck{Deps: d1}
	if res := probetest.Drive(t, t.Context(), ch1.Deps, ch1); res.Pass != true {
		t.Fatalf("fresh ReplicaFailure must not flag: %+v", res)
	}

	// A second Deployment whose RS failure is aged past the window.
	dep2 := wedgeDep("apps", "dep2", 3, "Available", corev1.ConditionTrue, 0)
	dep2.UID = "dep2-uid"
	agedRS2 := wedgeRS("apps", "dep2-rs", "dep2-uid", "dep2",
		rolloutWedgeMinAge+time.Minute)
	csAged := fake.NewSimpleClientset(dep2, agedRS2)
	d2 := probetest.NewDeps(csAged, probetest.OpDyn())
	ch2 := &deploymentRolloutWedgeCheck{Deps: d2}
	if res := probetest.Drive(t, t.Context(), ch2.Deps, ch2); res.Pass {
		t.Fatal("aged ReplicaFailure must flag")
	}
}

func TestRolloutWedgeSkipsIntentionallyDownscaled(t *testing.T) {
	// A Deployment the downscaler parked at 0 replicas — the wedge
	// signature is EXPECTED there; stage 3 must not nudge.
	dep := wedgeDep("apps", "asleep", 0, "ProgressDeadlineExceeded",
		corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
	dep.Annotations = map[string]string{
		"downscaler/uptime": "Mon-Fri 08:00-20:00",
	}
	cs := fake.NewSimpleClientset(dep)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	ch := &deploymentRolloutWedgeCheck{Deps: d}
	probetest.Drive(t, t.Context(), ch.Deps, ch)
	if templateNudged(t, cs, "apps", "asleep") {
		t.Fatal("template nudge landed on an intentionally-downscaled Deployment")
	}
}

// An explicit replicas=0 is skipped even WITHOUT downscaler
// annotations — there is no roll to wedge and no stage may act.
func TestRolloutWedgeSkipsZeroReplicaDeployment(t *testing.T) {
	dep := wedgeDep("apps", "zeroed", 0, "ProgressDeadlineExceeded",
		corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
	cs := fake.NewSimpleClientset(dep)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	ch := &deploymentRolloutWedgeCheck{Deps: d}
	if res := probetest.Drive(t, t.Context(), ch.Deps, ch); !res.Pass {
		t.Fatalf("zero-replica Deployment must not flag: %+v", res)
	}
	if templateNudged(t, cs, "apps", "zeroed") {
		t.Fatal("zero-replica Deployment was nudged")
	}
}

func rsReplicas(t *testing.T, cs *fake.Clientset, ns, name string) int32 {
	t.Helper()
	got, err := cs.AppsV1().ReplicaSets(ns).Get(t.Context(), name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get replicaset %s/%s: %v", ns, name, err)
	}
	if got.Spec.Replicas == nil {
		return 1 // apiserver default
	}
	return *got.Spec.Replicas
}

// A sweep that deleted a terminal pod must NOT also zero a stale
// ReplicaSet or nudge the template: each stage invalidates the census
// it derived from, so the next sweep re-derives from fresh state.
func TestRolloutWedgeRunsOneStagePerSweep(t *testing.T) {
	dep := wedgeDep("apps", "staged", 3, "ProgressDeadlineExceeded",
		corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
	dep.UID = "staged-uid"
	rsOld := wedgeRS("apps", "staged-old", "staged-uid", "staged", 0)
	rsOld.UID = "rs-old-uid"
	rsOld.Annotations = map[string]string{"deployment.kubernetes.io/revision": "1"}
	rsNew := wedgeRS("apps", "staged-new", "staged-uid", "staged", 0)
	rsNew.UID = "rs-new-uid"
	rsNew.Annotations = map[string]string{"deployment.kubernetes.io/revision": "2"}
	terminal := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "staged-old-abc", UID: "terminal-uid",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "ReplicaSet",
				Name: rsOld.Name, UID: rsOld.UID, Controller: ptr.To(true),
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodFailed},
	}
	cs := fake.NewSimpleClientset(dep, rsOld, rsNew, terminal)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	ch := &deploymentRolloutWedgeCheck{Deps: d}

	// Sweep 1 — Stage 1 GC only.
	probetest.Drive(t, t.Context(), ch.Deps, ch)
	if _, err := cs.CoreV1().Pods("apps").Get(t.Context(), "staged-old-abc", metav1.GetOptions{}); err == nil {
		t.Fatal("terminal pod survived stage 1")
	}
	if got := rsReplicas(t, cs, "apps", "staged-old"); got != 1 {
		t.Fatalf("stage 2 ran in the same sweep: stale RS replicas=%d", got)
	}
	if templateNudged(t, cs, "apps", "staged") {
		t.Fatal("stage 3 ran in the same sweep as stage 1")
	}

	// Sweep 2 — Stage 2 zero only; stage 3 must wait for sweep 3.
	probetest.Drive(t, t.Context(), ch.Deps, ch)
	if got := rsReplicas(t, cs, "apps", "staged-old"); got != 0 {
		t.Fatalf("stage 2 did not zero the stale RS: replicas=%d", got)
	}
	if templateNudged(t, cs, "apps", "staged") {
		t.Fatal("stage 3 ran in the same sweep as stage 2")
	}
}

func TestRolloutWedgeFluxGateBlocksNudge(t *testing.T) {
	// Arm the conflict loop at threshold 1 — the FIRST sighting of
	// a Flux-owned key is already the ping-pong repeat, so the gate
	// denies and the template nudge must not land.
	heal.ConfigureFluxConflictLoop(1, 30*time.Minute)
	defer heal.ConfigureFluxConflictLoop(0, 0)

	dep := wedgeDep("apps", "gitops", 3, "ProgressDeadlineExceeded",
		corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
	dep.ManagedFields = []metav1.ManagedFieldsEntry{{
		Manager:    "kustomize-controller",
		Operation:  metav1.ManagedFieldsOperationApply,
		APIVersion: "apps/v1",
	}}
	cs := fake.NewSimpleClientset(dep)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	ch := &deploymentRolloutWedgeCheck{Deps: d}
	probetest.Drive(t, t.Context(), ch.Deps, ch)
	if templateNudged(t, cs, "apps", "gitops") {
		t.Fatal("template nudge landed past the Flux patch gate")
	}
}

func TestRolloutWedgeNudgeLandsOnPlainDeployment(t *testing.T) {
	// Control case: same aged wedge on a non-Flux, non-downscaled
	// Deployment — the stage-3 nudge must land (detection passed
	// the window, no gate objects it).
	dep := wedgeDep("apps", "plain", 3, "ProgressDeadlineExceeded",
		corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
	cs := fake.NewSimpleClientset(dep)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	ch := &deploymentRolloutWedgeCheck{Deps: d}
	res := probetest.Drive(t, t.Context(), ch.Deps, ch)
	if res.Pass {
		t.Fatal("aged wedge must flag")
	}
	if !templateNudged(t, cs, "apps", "plain") {
		t.Fatal("template nudge did not land on an eligible Deployment")
	}
}

func TestRolloutWedgeTerminalDeleteUsesTombstoneWithoutReList(t *testing.T) {
	dep := wedgeDep("apps", "staged", 3, "ProgressDeadlineExceeded",
		corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
	dep.UID = "staged-uid"
	rsOld := wedgeRS("apps", "staged-old", "staged-uid", "staged", 1)
	rsOld.UID = "rs-old-uid"
	terminal := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "staged-old-abc", UID: "terminal-uid",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "ReplicaSet",
				Name: rsOld.Name, UID: rsOld.UID, Controller: ptr.To(true),
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodFailed},
	}
	cs := fake.NewSimpleClientset(dep, rsOld, terminal)
	var podLists int
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		podLists++
		return false, nil, nil
	})
	d := probetest.NewDeps(cs, probetest.OpDyn())
	ch := &deploymentRolloutWedgeCheck{Deps: d}

	sctx := probetest.SweepCtx(t.Context(), ch.Deps)
	ch.Run(sctx)

	podsInSweep, err := ch.Deps.AllPods(sctx)
	if err != nil {
		t.Fatalf("AllPods in same sweep: %v", err)
	}
	if podLists != 1 {
		t.Fatalf("pod list count = %d, want 1 (no InvalidatePods re-list)", podLists)
	}
	for i := range podsInSweep {
		if podsInSweep[i].Name == terminal.Name {
			t.Fatal("tombstoned terminal pod still visible in same sweep")
		}
	}
}

func TestRolloutWedgeAllTypedReplicaSetsAndLazyPodsIn(t *testing.T) {
	t.Run("memoizes typed ReplicaSets and skips PodsIn when no Deployment is wedged", func(t *testing.T) {
		healthy := wedgeDep("apps", "healthy", 2, "Available", corev1.ConditionTrue, time.Hour)
		cs := fake.NewSimpleClientset(healthy)
		var rsLists, podLists int
		cs.PrependReactor("list", "replicasets", func(ktesting.Action) (bool, runtime.Object, error) {
			rsLists++
			return false, nil, nil
		})
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			podLists++
			return false, nil, nil
		})
		d := probetest.NewDeps(cs, probetest.OpDyn())
		ch := &deploymentRolloutWedgeCheck{Deps: d}
		sctx := probetest.SweepCtx(t.Context(), ch.Deps)

		res := ch.Run(sctx)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("healthy deployment should pass cleanly: %+v", res)
		}
		if _, err := ch.Deps.AllTypedReplicaSets(sctx); err != nil {
			t.Fatalf("AllTypedReplicaSets in sweep: %v", err)
		}
		if rsLists != 1 {
			t.Fatalf("replicasets list count = %d, want 1 (memoized via AllTypedReplicaSets)", rsLists)
		}
		if podLists != 0 {
			t.Fatalf("pods list count = %d, want 0 when no Deployment is wedged", podLists)
		}
	})

	t.Run("Stage 2 invalidates ReplicaSets after scaling down stale RS", func(t *testing.T) {
		dep := wedgeDep("apps", "staged", 3, "ProgressDeadlineExceeded",
			corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
		dep.UID = "staged-uid"
		rsOld := wedgeRS("apps", "staged-old", "staged-uid", "staged", 0)
		rsOld.UID = "rs-old-uid"
		rsOld.Annotations = map[string]string{"deployment.kubernetes.io/revision": "1"}
		rsNew := wedgeRS("apps", "staged-new", "staged-uid", "staged", 0)
		rsNew.UID = "rs-new-uid"
		rsNew.Annotations = map[string]string{"deployment.kubernetes.io/revision": "2"}
		cs := fake.NewSimpleClientset(dep, rsOld, rsNew)
		var rsLists int
		cs.PrependReactor("list", "replicasets", func(ktesting.Action) (bool, runtime.Object, error) {
			rsLists++
			return false, nil, nil
		})
		d := probetest.NewDeps(cs, probetest.OpDyn())
		ch := &deploymentRolloutWedgeCheck{Deps: d}
		sctx := probetest.SweepCtx(t.Context(), ch.Deps)

		ch.Run(sctx)
		if _, err := ch.Deps.AllTypedReplicaSets(sctx); err != nil {
			t.Fatalf("AllTypedReplicaSets after Stage 2: %v", err)
		}
		if rsLists != 2 {
			t.Fatalf("replicasets list count = %d, want 2 (InvalidateReplicaSets called after Stage 2)", rsLists)
		}
	})

	t.Run("PodsIn error inside unwedgeDeployment surfaces as Infra error", func(t *testing.T) {
		dep := wedgeDep("apps", "wedged", 3, "ProgressDeadlineExceeded",
			corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
		cs := fake.NewSimpleClientset(dep)
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("pod list failed")
		})
		d := probetest.NewDeps(cs, probetest.OpDyn())
		ch := &deploymentRolloutWedgeCheck{Deps: d}
		res := probetest.Drive(t, t.Context(), ch.Deps, ch)
		if res.Infra == nil || !strings.Contains(res.Infra.Error(), "list pods") {
			t.Fatalf("expected Infra error wrapping list pods, got %+v", res)
		}
	})

	t.Run("AllTypedReplicaSets wire request uses ResourceVersion=0", func(t *testing.T) {
		var rsRV string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.HasSuffix(r.URL.Path, "/deployments"):
				_, _ = w.Write([]byte(`{"apiVersion":"apps/v1","kind":"DeploymentList","items":[]}`))
			case strings.HasSuffix(r.URL.Path, "/replicasets"):
				rsRV = r.URL.Query().Get("resourceVersion")
				_, _ = w.Write([]byte(`{"apiVersion":"apps/v1","kind":"ReplicaSetList","items":[]}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()
		cs, err := kubernetes.NewForConfig(&rest.Config{Host: srv.URL})
		if err != nil {
			t.Fatal(err)
		}
		d := probetest.NewDeps(cs, probetest.OpDyn())
		ch := &deploymentRolloutWedgeCheck{Deps: d}
		res := probetest.Drive(t, t.Context(), ch.Deps, ch)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("unexpected result: %+v", res)
		}
		if rsRV != "0" {
			t.Fatalf("replicasets resourceVersion = %q, want \"0\"", rsRV)
		}
	})
}

func TestRolloutWedgeStage3GateOrderingRefundAndReservation(t *testing.T) {
	fluxManaged := []metav1.ManagedFieldsEntry{{
		Manager:    "kustomize-controller",
		Operation:  metav1.ManagedFieldsOperationApply,
		APIVersion: "apps/v1",
	}}

	t.Run("cooldown suppresses FluxPatchGate sightings", func(t *testing.T) {
		heal.ConfigureFluxConflictLoop(2, 2*time.Hour)
		var hookCalls int
		heal.SetFluxConflictHook(func(heal.FluxConflictSignal) { hookCalls++ })
		t.Cleanup(func() {
			heal.ConfigureFluxConflictLoop(0, 0)
			heal.SetFluxConflictHook(nil)
		})

		dep := wedgeDep("apps", "gitops-cool", 3, "ProgressDeadlineExceeded",
			corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
		dep.ManagedFields = fluxManaged
		cs := fake.NewSimpleClientset(dep)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		ch := &deploymentRolloutWedgeCheck{Deps: d}
		base := time.Now()

		// Stamp cooldown before sweeps.
		ck := probefw.SelfHealKey(CheckNameDeploymentRolloutWedge, "apps/gitops-cool")
		ch.nudgeHeals.Stamp(ck, base)

		probetest.FreezeNow(d, base.Add(time.Minute))
		probetest.Drive(t, t.Context(), ch.Deps, ch)
		probetest.FreezeNow(d, base.Add(2*time.Minute))
		probetest.Drive(t, t.Context(), ch.Deps, ch)

		if hookCalls != 0 {
			t.Fatalf("FluxConflictHook fired %d times during cooldown, want 0", hookCalls)
		}
		if templateNudged(t, cs, "apps", "gitops-cool") {
			t.Fatal("deployment nudged while on cooldown")
		}

		// Past cooldown: 1st unblocked nudge must succeed at LOOP_MAX=2.
		probetest.FreezeNow(d, base.Add(rolloutWedgeNudgeCooldown+time.Minute))
		probetest.Drive(t, t.Context(), ch.Deps, ch)
		if !templateNudged(t, cs, "apps", "gitops-cool") {
			t.Fatal("post-cooldown nudge blocked — cooldown leaked phantom FluxPatchGate sightings")
		}
	})

	t.Run("TryReserveWorkloadKey denial refunds budget and skips FluxPatchGate", func(t *testing.T) {
		heal.ConfigureBudget(1, time.Hour)
		heal.ConfigureFluxConflictLoop(2, 30*time.Minute)
		t.Cleanup(func() {
			heal.ConfigureBudget(0, 0)
			heal.ConfigureFluxConflictLoop(0, 0)
		})

		depReserved := wedgeDep("apps", "a-reserved", 3, "ProgressDeadlineExceeded",
			corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
		depReserved.ManagedFields = fluxManaged
		depFree := wedgeDep("apps", "b-free", 3, "ProgressDeadlineExceeded",
			corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
		cs := fake.NewSimpleClientset(depReserved, depFree)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		ch := &deploymentRolloutWedgeCheck{Deps: d}
		base := time.Now()
		probetest.FreezeNow(d, base)

		sctx := probetest.SweepCtx(t.Context(), ch.Deps)
		if !kube.TryReserveWorkloadKey(sctx, "apps/Deployment/a-reserved") {
			t.Fatal("failed to pre-reserve workload key")
		}
		ch.Run(sctx)

		if templateNudged(t, cs, "apps", "a-reserved") {
			t.Fatal("pre-reserved deployment was nudged")
		}
		if !templateNudged(t, cs, "apps", "b-free") {
			t.Fatal("sibling deployment b-free did not get refunded budget grant")
		}

		// Verify FluxPatchGate was NOT stamped for a-reserved while reserved.
		heal.ConfigureBudget(1, time.Hour)
		sctx2 := probetest.SweepCtx(t.Context(), ch.Deps)
		probetest.FreezeNow(d, base.Add(time.Minute))
		ch.Run(sctx2)
		if !templateNudged(t, cs, "apps", "a-reserved") {
			t.Fatal("a-reserved failed on next sweep — reservation denial leaked FluxPatchGate hit")
		}
	})

	t.Run("FluxPatchGate denial releases workload key, refunds budget, and uses duty-prefixed key", func(t *testing.T) {
		heal.ConfigureBudget(1, time.Hour)
		heal.ConfigureFluxConflictLoop(2, 30*time.Minute)
		t.Cleanup(func() {
			heal.ConfigureBudget(0, 0)
			heal.ConfigureFluxConflictLoop(0, 0)
		})

		depFlux := wedgeDep("apps", "a-flux", 3, "ProgressDeadlineExceeded",
			corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
		depFlux.ManagedFields = fluxManaged
		depFree := wedgeDep("apps", "b-free", 3, "ProgressDeadlineExceeded",
			corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
		depIsolated := wedgeDep("apps", "c-iso", 3, "ProgressDeadlineExceeded",
			corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
		depIsolated.ManagedFields = fluxManaged
		base := time.Now()

		// Pre-exhaust a-flux under the duty-prefixed key (1 hit at max=2 -> next call denies),
		// and exhaust c-iso ONLY under sibling/legacy keys (must NOT block c-iso).
		heal.FluxPatchGate("deployment", depFlux, CheckNameDeploymentRolloutWedge+":apps/a-flux", base)
		heal.FluxPatchGate("deployment", depIsolated, "other-duty:apps/c-iso", base)
		heal.FluxPatchGate("deployment", depIsolated, "apps/c-iso", base)

		// First sweep: a-flux denied by FluxPatchGate -> releases key + refunds grant -> b-free nudged.
		cs1 := fake.NewSimpleClientset(depFlux, depFree)
		d1 := probetest.NewDeps(cs1, probetest.OpDyn())
		ch1 := &deploymentRolloutWedgeCheck{Deps: d1}
		probetest.FreezeNow(d1, base)
		sctx1 := probetest.SweepCtx(t.Context(), ch1.Deps)
		ch1.Run(sctx1)

		if templateNudged(t, cs1, "apps", "a-flux") {
			t.Fatal("a-flux must be blocked by FluxPatchGate")
		}
		if !kube.TryReserveWorkloadKey(sctx1, "apps/Deployment/a-flux") {
			t.Fatal("FluxPatchGate denial leaked workload key reservation")
		}
		if !templateNudged(t, cs1, "apps", "b-free") {
			t.Fatal("sibling b-free did not receive refunded grant after FluxPatchGate denial")
		}

		// Second check: c-iso is unaffected by sibling/bare keys (budget=2 or fresh budget).
		heal.ConfigureBudget(1, time.Hour)
		cs2 := fake.NewSimpleClientset(depIsolated)
		d2 := probetest.NewDeps(cs2, probetest.OpDyn())
		ch2 := &deploymentRolloutWedgeCheck{Deps: d2}
		probetest.FreezeNow(d2, base)
		probetest.Drive(t, t.Context(), ch2.Deps, ch2)
		if !templateNudged(t, cs2, "apps", "c-iso") {
			t.Fatal("c-iso was wrongly blocked by sibling/unprefixed FluxPatchGate key")
		}
	})

	t.Run("Stage 3 Patch failure releases workload key without refunding budget", func(t *testing.T) {
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		depFail := wedgeDep("apps", "a-fail", 3, "ProgressDeadlineExceeded",
			corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
		depOther := wedgeDep("apps", "b-other", 3, "ProgressDeadlineExceeded",
			corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
		cs := fake.NewSimpleClientset(depFail, depOther)
		cs.PrependReactor("patch", "deployments", func(action ktesting.Action) (bool, runtime.Object, error) {
			pa := action.(ktesting.PatchAction)
			if pa.GetName() == "a-fail" {
				return true, nil, errors.New("apiserver patch error")
			}
			return false, nil, nil
		})
		d := probetest.NewDeps(cs, probetest.OpDyn())
		ch := &deploymentRolloutWedgeCheck{Deps: d}
		probetest.FreezeNow(d, time.Now())
		sctx := probetest.SweepCtx(t.Context(), ch.Deps)
		ch.Run(sctx)

		if !kube.TryReserveWorkloadKey(sctx, "apps/Deployment/a-fail") {
			t.Fatal("Patch failure leaked workload key reservation")
		}
		if templateNudged(t, cs, "apps", "b-other") {
			t.Fatal("failed Patch must NOT refund budget grant to sibling b-other")
		}
	})
}

func TestRolloutWedgeDoesNotLeakGaugeOnPodsInInfraError(t *testing.T) {
	t.Cleanup(deploymentRolloutWedgeGauge.Reset)
	dep := wedgeDep("apps", "wedged-leak", 3, "ProgressDeadlineExceeded",
		corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
	cs := fake.NewSimpleClientset(dep)
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("pod list failed")
	})
	d := probetest.NewDeps(cs, probetest.OpDyn())
	ch := &deploymentRolloutWedgeCheck{Deps: d}

	res := probetest.Drive(t, t.Context(), ch.Deps, ch)
	if res.Infra == nil {
		t.Fatalf("expected Infra error, got %+v", res)
	}

	// Recover Deployment and PodsIn on next sweep -> reconciled ledger must delete gauge.
	cs.ReactionChain = cs.ReactionChain[1:]
	healthy := wedgeDep("apps", "wedged-leak", 3, "Available", corev1.ConditionTrue, time.Hour)
	_, _ = cs.AppsV1().Deployments("apps").Update(t.Context(), healthy, metav1.UpdateOptions{})
	if res2 := probetest.Drive(t, t.Context(), ch.Deps, ch); !res2.Pass {
		t.Fatalf("expected PASS after recovery, got %+v", res2)
	}
	if m := probetest.FindMetric(t, "node_automation_deployment_rollout_wedged", map[string]string{
		"namespace": "apps", "deployment": "wedged-leak", "reason": "progress_deadline_exceeded",
	}); m != nil {
		t.Fatalf("orphaned gauge leaked after PodsIn Infra error: %v", m)
	}
}

func TestRolloutWedgeStage2ErrorDoesNotRefundGrant(t *testing.T) {
	heal.ConfigureBudget(1, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

	now := time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)
	dep := wedgeDep("apps", "stage2-err", 2, "ProgressDeadlineExceeded",
		corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
	oldRS := wedgeRS("apps", "stage2-err-1", dep.UID, "stage2-err", rolloutWedgeMinAge+time.Minute)
	oldRS.Annotations = map[string]string{"deployment.kubernetes.io/revision": "1"}
	oldRS.CreationTimestamp = metav1.NewTime(now.Add(-2 * time.Hour))
	newRS := wedgeRS("apps", "stage2-err-2", dep.UID, "stage2-err", rolloutWedgeMinAge+time.Minute)
	newRS.Annotations = map[string]string{"deployment.kubernetes.io/revision": "2"}
	newRS.CreationTimestamp = metav1.NewTime(now.Add(-time.Hour))
	cs := fake.NewSimpleClientset(dep, oldRS, newRS)
	cs.PrependReactor("patch", "replicasets", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("apiserver patch error")
	})

	d := probetest.NewDeps(cs, probetest.OpDyn())
	ch := &deploymentRolloutWedgeCheck{Deps: d}
	probetest.FreezeNow(d, now)
	sctx := probetest.SweepCtx(t.Context(), ch.Deps)
	ch.Run(sctx)

	if templateNudged(t, cs, "apps", "stage2-err") {
		t.Fatal("Stage 2 API error must NOT refund budget grant to Stage 3 nudge")
	}
}

func TestRolloutWedgeAntiAffinityMaxSurgeDeadlock(t *testing.T) {
	t.Cleanup(func() {
		deploymentRolloutWedgeGauge.Reset()
		deploymentAntiAffinityWedgeGauge.Reset()
	})
	now := time.Now()

	makeWorkerNode := func(name string) *corev1.Node {
		return &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			},
		}
	}
	makeDeadlockFixture := func(ns, name string, tplLabels, depLabels map[string]string, extraObjs ...runtime.Object) (*fake.Clientset, *deploymentRolloutWedgeCheck) {
		dep := wedgeDep(ns, name, 2, "ProgressDeadlineExceeded", corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
		dep.UID = types.UID("dep-" + name)
		dep.Labels = depLabels
		dep.Spec.Template.Labels = tplLabels
		dep.Spec.Strategy = appsv1.DeploymentStrategy{
			Type: appsv1.RollingUpdateDeploymentStrategyType,
			RollingUpdate: &appsv1.RollingUpdateDeployment{
				MaxSurge:       ptr.To(intstr.FromInt32(1)),
				MaxUnavailable: ptr.To(intstr.FromInt32(0)),
			},
		}
		oldRS := wedgeRS(ns, name+"-1", dep.UID, name, rolloutWedgeMinAge+time.Minute)
		oldRS.UID = types.UID("rs-old-" + name)
		oldRS.Annotations = map[string]string{"deployment.kubernetes.io/revision": "1"}
		oldRS.CreationTimestamp = metav1.NewTime(now.Add(-2 * time.Hour))
		oldRS.Spec.Replicas = ptr.To(int32(2))
		oldRS.Status.ReadyReplicas = 2
		newRS := wedgeRS(ns, name+"-2", dep.UID, name, rolloutWedgeMinAge+time.Minute)
		newRS.UID = types.UID("rs-new-" + name)
		newRS.Annotations = map[string]string{"deployment.kubernetes.io/revision": "2"}
		newRS.CreationTimestamp = metav1.NewTime(now.Add(-time.Hour))
		newRS.Spec.Replicas = ptr.To(int32(1))
		newRS.Status.ReadyReplicas = 0
		pendingPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: ns, Name: name + "-new-pod", UID: types.UID("pod-" + name),
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "apps/v1", Kind: "ReplicaSet", Name: newRS.Name, UID: newRS.UID, Controller: ptr.To(true),
				}},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodPending,
				Conditions: []corev1.PodCondition{{
					Type:    corev1.PodScheduled,
					Status:  corev1.ConditionFalse,
					Message: "0/2 nodes are available: 2 node(s) didn't match pod anti-affinity rules.",
				}},
			},
		}
		objs := append([]runtime.Object{
			makeWorkerNode("w1"), makeWorkerNode("w2"),
			dep, oldRS, newRS, pendingPod,
		}, extraObjs...)
		cs := fake.NewSimpleClientset(objs...)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(d, now)
		return cs, NewDeploymentRolloutWedgeCheck(d).(*deploymentRolloutWedgeCheck)
	}

	t.Run("observes and emits event without scaling when gate is off", func(t *testing.T) {
		cs, chk := makeDeadlockFixture("apps", "aa-obs", map[string]string{"app": "aa-obs"}, nil)
		res := probetest.Drive(t, t.Context(), chk.Deps, chk)
		if res.Pass || !strings.Contains(res.Why, "antiaffinity_maxsurge_deadlock") {
			t.Fatalf("expected antiaffinity_maxsurge_deadlock failure, got %+v", res)
		}
		if templateNudged(t, cs, "apps", "aa-obs") {
			t.Fatal("anti-affinity deadlock must not apply Stage 3 template nudge")
		}
		rsOld, _ := cs.AppsV1().ReplicaSets("apps").Get(t.Context(), "aa-obs-1", metav1.GetOptions{})
		if *rsOld.Spec.Replicas != 2 {
			t.Fatalf("old RS replicas changed to %d with gate disabled", *rsOld.Spec.Replicas)
		}
		evs, _ := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
		if len(evs.Items) == 0 || evs.Items[0].Reason != "DeploymentAntiAffinityWedge" {
			t.Fatalf("expected DeploymentAntiAffinityWedge event, got %+v", evs.Items)
		}
	})

	t.Run("opt-in scales down old RS by 1 when PDB allows and skips DB/blocking-PDB", func(t *testing.T) {
		heal.ConfigureBudget(5, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })
		t.Setenv("NODE_AUTOMATION_DEPLOYMENT_ANTIAFFINITY_UNWEDGE_ENABLED", "true")

		// 1. Safe non-DB deployment with PDB allowing 1 disruption -> scaled 2 -> 1.
		pdbOK := &policyv1.PodDisruptionBudget{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "ok-pdb"},
			Spec:       policyv1.PodDisruptionBudgetSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "aa-heal"}}},
			Status:     policyv1.PodDisruptionBudgetStatus{DisruptionsAllowed: 1},
		}
		cs1, chk1 := makeDeadlockFixture("apps", "aa-heal", map[string]string{"app": "aa-heal"}, nil, pdbOK)
		_ = probetest.Drive(t, t.Context(), chk1.Deps, chk1)
		rsOld1, _ := cs1.AppsV1().ReplicaSets("apps").Get(t.Context(), "aa-heal-1", metav1.GetOptions{})
		if *rsOld1.Spec.Replicas != 1 {
			t.Fatalf("expected old RS scaled from 2 to 1, got %d", *rsOld1.Spec.Replicas)
		}

		// 2. Blocking PDB (DisruptionsAllowed==0) -> skipped.
		pdbBlock := &policyv1.PodDisruptionBudget{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "block-pdb"},
			Spec:       policyv1.PodDisruptionBudgetSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "aa-pdb"}}},
			Status:     policyv1.PodDisruptionBudgetStatus{DisruptionsAllowed: 0},
		}
		cs2, chk2 := makeDeadlockFixture("apps", "aa-pdb", map[string]string{"app": "aa-pdb"}, nil, pdbBlock)
		_ = probetest.Drive(t, t.Context(), chk2.Deps, chk2)
		rsOld2, _ := cs2.AppsV1().ReplicaSets("apps").Get(t.Context(), "aa-pdb-1", metav1.GetOptions{})
		if *rsOld2.Spec.Replicas != 2 {
			t.Fatalf("blocking PDB must prevent old RS scale-down, got %d", *rsOld2.Spec.Replicas)
		}

		// 3. DB quorum workload -> skipped.
		cs3, chk3 := makeDeadlockFixture("apps", "aa-db", map[string]string{"cnpg.io/cluster": "pg"}, nil)
		_ = probetest.Drive(t, t.Context(), chk3.Deps, chk3)
		rsOld3, _ := cs3.AppsV1().ReplicaSets("apps").Get(t.Context(), "aa-db-1", metav1.GetOptions{})
		if *rsOld3.Spec.Replicas != 2 {
			t.Fatalf("DB workload must prevent anti-affinity RS scale-down, got %d", *rsOld3.Spec.Replicas)
		}

		// 4. Protected system namespace -> skipped.
		csSys, chkSys := makeDeadlockFixture("kube-system", "aa-sys", map[string]string{"app": "aa-sys"}, nil)
		_ = probetest.Drive(t, t.Context(), chkSys.Deps, chkSys)
		rsOldSys, _ := csSys.AppsV1().ReplicaSets("kube-system").Get(t.Context(), "aa-sys-1", metav1.GetOptions{})
		if *rsOldSys.Spec.Replicas != 2 {
			t.Fatalf("protected system namespace must prevent anti-affinity RS scale-down, got %d", *rsOldSys.Spec.Replicas)
		}

		// 5. 1-replica maxUnavailable:0 old RS -> refuses scaling 1 -> 0.
		dep1 := wedgeDep("apps", "aa-one", 1, "ProgressDeadlineExceeded", corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
		dep1.UID = "dep-aa-one"
		dep1.Spec.Template.Labels = map[string]string{"app": "aa-one"}
		dep1.Spec.Strategy = appsv1.DeploymentStrategy{
			Type: appsv1.RollingUpdateDeploymentStrategyType,
			RollingUpdate: &appsv1.RollingUpdateDeployment{
				MaxSurge:       ptr.To(intstr.FromInt32(1)),
				MaxUnavailable: ptr.To(intstr.FromInt32(0)),
			},
		}
		oldRS1 := wedgeRS("apps", "aa-one-1", dep1.UID, "aa-one", rolloutWedgeMinAge+time.Minute)
		oldRS1.UID = "rs-old-aa-one"
		oldRS1.Annotations = map[string]string{"deployment.kubernetes.io/revision": "1"}
		oldRS1.CreationTimestamp = metav1.NewTime(now.Add(-2 * time.Hour))
		oldRS1.Spec.Replicas = ptr.To(int32(1))
		oldRS1.Status.ReadyReplicas = 1
		newRS1 := wedgeRS("apps", "aa-one-2", dep1.UID, "aa-one", rolloutWedgeMinAge+time.Minute)
		newRS1.UID = "rs-new-aa-one"
		newRS1.Annotations = map[string]string{"deployment.kubernetes.io/revision": "2"}
		newRS1.CreationTimestamp = metav1.NewTime(now.Add(-time.Hour))
		newRS1.Spec.Replicas = ptr.To(int32(1))
		newRS1.Status.ReadyReplicas = 0
		pending1 := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps", Name: "aa-one-new-pod", UID: "pod-aa-one",
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "apps/v1", Kind: "ReplicaSet", Name: newRS1.Name, UID: newRS1.UID, Controller: ptr.To(true),
				}},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodPending,
				Conditions: []corev1.PodCondition{{
					Type:    corev1.PodScheduled,
					Status:  corev1.ConditionFalse,
					Message: "0/1 nodes are available: 1 node(s) didn't match pod anti-affinity rules.",
				}},
			},
		}
		csOne := fake.NewSimpleClientset(makeWorkerNode("w1"), dep1, oldRS1, newRS1, pending1)
		dOne := probetest.NewDeps(csOne, probetest.OpDyn())
		probetest.FreezeNow(dOne, now)
		chkOne := NewDeploymentRolloutWedgeCheck(dOne).(*deploymentRolloutWedgeCheck)
		_ = probetest.Drive(t, t.Context(), chkOne.Deps, chkOne)
		gotOldRS1, _ := csOne.AppsV1().ReplicaSets("apps").Get(t.Context(), "aa-one-1", metav1.GetOptions{})
		if *gotOldRS1.Spec.Replicas != 1 {
			t.Fatalf("1-replica old RS must never scale 1 -> 0, got %d", *gotOldRS1.Spec.Replicas)
		}
	})

	t.Run("403 Forbidden on anti-affinity RS Patch exempts metrics.IncError and refunds grant", func(t *testing.T) {
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })
		t.Setenv("NODE_AUTOMATION_DEPLOYMENT_ANTIAFFINITY_UNWEDGE_ENABLED", "true")

		cs, chk := makeDeadlockFixture("apps", "aa-rbac", map[string]string{"app": "aa-rbac"}, nil)
		chk.Deps.Name = "test-rollout-wedge-aa-403-refund"
		cs.PrependReactor("patch", "replicasets", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "apps", Resource: "replicasets"}, "aa-rbac-1", errors.New("rbac"))
		})
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)

		if m := probetest.FindMetric(t, "node_automation_reconcile_errors_total", map[string]string{"controller": chk.Deps.Name}); m != nil && m.GetCounter().GetValue() != 0 {
			t.Fatalf("403 RS Patch must not call metrics.IncError, got %v", m.GetCounter().GetValue())
		}
		if proceed, unverifiable := chk.Deps.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "after", Now: now}); unverifiable || !proceed {
			t.Fatalf("403 RS Patch must refund fleet budget grant (proceed=%v unverifiable=%v)", proceed, unverifiable)
		}
	})
}

func TestRolloutWedgeStage3H1DryRunBeforeFluxAndH36dInRamStampOnStampErr(t *testing.T) {
	base := time.Now()
	fluxManaged := []metav1.ManagedFieldsEntry{{
		Manager:    "kustomize-controller",
		Operation:  metav1.ManagedFieldsOperationApply,
		APIVersion: "apps/v1",
	}}
	heal.ConfigureFluxConflictLoop(1, 2*time.Hour)
	var fluxHits int
	heal.SetFluxConflictHook(func(heal.FluxConflictSignal) { fluxHits++ })
	t.Cleanup(func() {
		heal.ConfigureFluxConflictLoop(0, 0)
		heal.SetFluxConflictHook(nil)
	})

	dep := wedgeDep("apps", "flux-dry", 3, "ProgressDeadlineExceeded",
		corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
	dep.ManagedFields = fluxManaged
	cs := fake.NewSimpleClientset(dep)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(d, base)
	chk := &deploymentRolloutWedgeCheck{Deps: d}

	// H1: dry-run must skip before FluxPatchGate so fluxHits stays 0.
	sctxDR := heal.WithForceDryRun(probetest.SweepCtx(t.Context(), d))
	_ = chk.Run(sctxDR)
	probetest.VerifySweep(sctxDR)
	if fluxHits != 0 {
		t.Fatalf("H1 dry-run must not trigger FluxPatchGate, got fluxHits=%d", fluxHits)
	}

	// H36d: if the first nudge patch executes and the follow-up StampPersisted patch fails,
	// p.nudgeHeals must STILL be stamped in RAM.
	depStamp := wedgeDep("apps", "stamp-fail", 3, "ProgressDeadlineExceeded",
		corev1.ConditionFalse, rolloutWedgeMinAge+time.Minute)
	cs2 := fake.NewSimpleClientset(depStamp)
	var patchCount int
	cs2.PrependReactor("patch", "deployments", func(ktesting.Action) (bool, runtime.Object, error) {
		patchCount++
		if patchCount == 2 {
			return true, nil, errors.New("transient stamp error")
		}
		return false, nil, nil
	})
	d2 := probetest.NewDeps(cs2, probetest.OpDyn())
	probetest.FreezeNow(d2, base)
	chk2 := &deploymentRolloutWedgeCheck{Deps: d2}
	_ = probetest.Drive(t, t.Context(), d2, chk2)
	ck := probefw.SelfHealKey(CheckNameDeploymentRolloutWedge, "apps/stamp-fail")
	if !chk2.nudgeHeals.CooledDown(ck, rolloutWedgeNudgeCooldown, base.Add(time.Minute)) {
		t.Fatal("H36d: nudgeHeals must be stamped in RAM even when StampPersisted returns error")
	}
}
