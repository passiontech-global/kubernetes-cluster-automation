// localpv_heals_test.go — coverage for the localpv-stranded-pods
// auto-heals (localpv-stranded-pods): the ephemeral PVC+pod rescue's
// cooldown and error paths — each tolerated failure must be counted
// and must leave the survivors untouched.
package localpv

import (
	"errors"
	"testing"
	"time"

	"github.com/go-logr/logr"
	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// strandedFixture builds the pod+PVC pair one strandedHeal carries —
// the pod opted into disposable localpv via the annotation the sweep
// gates on.
func strandedFixture(ns, name string) (*corev1.Pod, *corev1.PersistentVolumeClaim) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   ns,
			Name:        name,
			UID:         types.UID("pod-" + name),
			Annotations: map[string]string{localPVEphemeralAnno: "true"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	pvc := &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns, Name: name, UID: types.UID("pvc-" + name),
		},
		Status: corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
	}
	return pod, pvc
}

func strandedProber(cs *fake.Clientset) (*probefw.Deps, *localPVStrandedCheck) {
	p := probetest.NewDeps(cs, probetest.OpDyn())
	return p, &localPVStrandedCheck{deps: p}
}

func strandedRunErrors(t *testing.T, p *probefw.Deps) float64 {
	t.Helper()
	m := probetest.FindMetric(t, "shell_operator_hook_run_errors_total",
		map[string]string{"queue": p.Name})
	if m == nil {
		return 0
	}
	return m.GetCounter().GetValue()
}

// An RBAC-denied PVC delete is permanent for this check (the claim
// delete is only granted via the concourse Role) — the heal stamps
// the cooldown instead of error-looping every sweep, keeps the pod,
// and surfaces once.
func TestHealStrandedEphemeralForbiddenPVCStamps(t *testing.T) {
	pod, pvc := strandedFixture("app", "data-0")
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w1", "", 0, false), pod, pvc)
	cs.PrependReactor("delete", "persistentvolumeclaims",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(
				schema.GroupResource{Resource: "persistentvolumeclaims"},
				"data-0", errors.New("rbac deny"))
		})
	p, ch := strandedProber(cs)
	now := time.Now()
	before := strandedRunErrors(t, p)
	ch.healStrandedEphemeral(t.Context(), logr.Discard(),
		[]strandedHeal{{pod: pod, pvc: pvc, node: "dead-1",
			reason: "missing-node"}}, now)

	if _, err := cs.CoreV1().Pods("app").Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
		t.Fatal("pod deleted although the claim release was refused")
	}
	if _, ok := ch.localPVHealed.Last("app/data-0"); !ok {
		t.Fatal("forbidden PVC delete did not stamp the cooldown — the check will error-loop every sweep")
	}
	if got := strandedRunErrors(t, p) - before; got != 0 {
		t.Fatalf("run_errors delta = %v, want 0 — 403 Forbidden skips cleanly without IncError", got)
	}
}

// A transient PVC delete failure is counted and NOT stamped — the
// next sweep must retry rather than sit out the cooldown window.
func TestHealStrandedEphemeralPVCErrorRetries(t *testing.T) {
	pod, pvc := strandedFixture("app", "data-0")
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w1", "", 0, false), pod, pvc)
	cs.PrependReactor("delete", "persistentvolumeclaims",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
	p, ch := strandedProber(cs)
	before := strandedRunErrors(t, p)
	ch.healStrandedEphemeral(t.Context(), logr.Discard(),
		[]strandedHeal{{pod: pod, pvc: pvc, node: "dead-1",
			reason: "missing-node"}}, time.Now())

	if _, err := cs.CoreV1().Pods("app").Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
		t.Fatal("pod deleted although the claim release failed")
	}
	if _, ok := ch.localPVHealed.Last("app/data-0"); ok {
		t.Fatal("transient PVC delete failure stamped the cooldown — the heal would be suppressed for 30m")
	}
	if got := strandedRunErrors(t, p) - before; got != 1 {
		t.Fatalf("run_errors delta = %v, want 1", got)
	}
}

// The pod half failing after a delivered claim release is counted
// and unstamped — the release already landed so the retry window
// stays open for the orphaned pod.
func TestHealStrandedEphemeralPodErrorRetries(t *testing.T) {
	pod, pvc := strandedFixture("app", "data-0")
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w1", "", 0, false), pod, pvc)
	cs.PrependReactor("delete", "pods",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
	p, ch := strandedProber(cs)
	before := strandedRunErrors(t, p)
	ch.healStrandedEphemeral(t.Context(), logr.Discard(),
		[]strandedHeal{{pod: pod, pvc: pvc, node: "dead-1",
			reason: "missing-node"}}, time.Now())

	if _, err := cs.CoreV1().PersistentVolumeClaims("app").
		Get(t.Context(), pvc.Name, metav1.GetOptions{}); err == nil {
		t.Fatal("PVC kept although its delete succeeded")
	}
	if _, err := cs.CoreV1().Pods("app").Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
		t.Fatal("pod deleted although the apiserver rejected it")
	}
	if _, ok := ch.localPVHealed.Last("app/data-0"); ok {
		t.Fatal("pod delete failure stamped the cooldown — the orphaned pod would wait 30m for a retry")
	}
	if got := strandedRunErrors(t, p) - before; got != 1 {
		t.Fatalf("run_errors delta = %v, want 1", got)
	}
}

// The second half of the rescue re-confirms the pod on the live
// apiserver: a pod that got scheduled onto a live node in the minutes
// since the census is a live workload, not a stranded orphan — the
// PVC release stands but the pod must not be killed.
func TestHealStrandedEphemeralScheduledPodKept(t *testing.T) {
	pod, pvc := strandedFixture("app", "data-0")
	pod.Spec.NodeName = "live-1"
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w1", "", 0, false), pod, pvc)
	p, ch := strandedProber(cs)
	before := strandedRunErrors(t, p)
	ch.healStrandedEphemeral(t.Context(), logr.Discard(),
		[]strandedHeal{{pod: pod, pvc: pvc, node: "dead-1",
			reason: "missing-node"}}, time.Now())

	if _, err := cs.CoreV1().Pods("app").Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
		t.Fatal("pod deleted after it was scheduled onto a live node")
	}
	if got := strandedRunErrors(t, p) - before; got != 0 {
		t.Fatalf("legitimate live-confirm veto metered as an error: delta = %v", got)
	}
}

// A same-name pod recreated under a new UID must not inherit the
// dead pod's heal verdict.
func TestHealStrandedEphemeralPodUIDMismatchKept(t *testing.T) {
	pod, pvc := strandedFixture("app", "data-0")
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w1", "", 0, false), pod, pvc)
	cs.PrependReactor("get", "pods",
		func(ktesting.Action) (bool, runtime.Object, error) {
			live := pod.DeepCopy()
			live.UID = types.UID("pod-recreated")
			return true, live, nil
		})
	p, ch := strandedProber(cs)
	before := strandedRunErrors(t, p)
	ch.healStrandedEphemeral(t.Context(), logr.Discard(),
		[]strandedHeal{{pod: pod, pvc: pvc, node: "dead-1",
			reason: "missing-node"}}, time.Now())

	if _, err := cs.CoreV1().Pods("app").Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
		t.Fatal("recreated pod deleted on the old pod's verdict")
	}
	if got := strandedRunErrors(t, p) - before; got != 0 {
		t.Fatalf("UID-mismatch veto metered as an error: delta = %v", got)
	}
}

// An unverifiable live confirm fails closed: the pod stays and the
// tolerated API failure is metered once (the run absorbs it).
func TestHealStrandedEphemeralPodConfirmErrorFailsClosed(t *testing.T) {
	pod, pvc := strandedFixture("app", "data-0")
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w1", "", 0, false), pod, pvc)
	failGet := true
	cs.PrependReactor("get", "pods",
		func(ktesting.Action) (bool, runtime.Object, error) {
			if failGet {
				return true, nil, errors.New("api down")
			}
			return false, nil, nil
		})
	p, ch := strandedProber(cs)
	before := strandedRunErrors(t, p)
	ch.healStrandedEphemeral(t.Context(), logr.Discard(),
		[]strandedHeal{{pod: pod, pvc: pvc, node: "dead-1",
			reason: "missing-node"}}, time.Now())
	failGet = false

	if _, err := cs.CoreV1().Pods("app").Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
		t.Fatal("pod deleted while its live confirm failed")
	}
	if got := strandedRunErrors(t, p) - before; got != 1 {
		t.Fatalf("failed live confirm not metered once: delta = %v", got)
	}
}

// A stamped cooldown short-circuits before the mutex preamble — no
// delete is attempted, nothing is counted.
func TestHealStrandedEphemeralCooldownSkips(t *testing.T) {
	pod, pvc := strandedFixture("app", "data-0")
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w1", "", 0, false), pod, pvc)
	p, ch := strandedProber(cs)
	now := time.Now()
	ch.localPVHealed.Stamp("app/data-0", now.Add(-time.Minute))
	before := strandedRunErrors(t, p)
	ch.healStrandedEphemeral(t.Context(), logr.Discard(),
		[]strandedHeal{{pod: pod, pvc: pvc, node: "dead-1",
			reason: "missing-node"}}, now)

	if _, err := cs.CoreV1().PersistentVolumeClaims("app").
		Get(t.Context(), pvc.Name, metav1.GetOptions{}); err != nil {
		t.Fatal("PVC deleted inside the heal cooldown")
	}
	if _, err := cs.CoreV1().Pods("app").Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
		t.Fatal("pod deleted inside the heal cooldown")
	}
	if got := strandedRunErrors(t, p) - before; got != 0 {
		t.Fatalf("run_errors delta = %v, want 0 — a cooled target attempts nothing", got)
	}
}

// A 409 Conflict on the PVC delete is a race with the claim's owner,
// not an apiserver failure: no error count, and the unused heal grant
// is handed back so the next target in the same sweep can still heal
// (budget=1 here would otherwise deny it).
func TestHealStrandedEphemeralPVCConflictRefundsGrant(t *testing.T) {
	heal.ConfigureBudget(1, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

	podA, pvcA := strandedFixture("app", "raced-0")
	podB, pvcB := strandedFixture("app", "next-0")
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w1", "", 0, false), podA, pvcA, podB, pvcB)
	cs.PrependReactor("delete", "persistentvolumeclaims",
		func(a ktesting.Action) (bool, runtime.Object, error) {
			if a.(ktesting.DeleteAction).GetName() == pvcA.Name {
				return true, nil, apierrors.NewConflict(
					schema.GroupResource{Resource: "persistentvolumeclaims"},
					pvcA.Name, errors.New("uid changed"))
			}
			return false, nil, nil
		})
	p, ch := strandedProber(cs)
	before := strandedRunErrors(t, p)
	ch.healStrandedEphemeral(t.Context(), logr.Discard(), []strandedHeal{
		{pod: podA, pvc: pvcA, node: "dead-1", reason: "missing-node"},
		{pod: podB, pvc: pvcB, node: "dead-1", reason: "missing-node"},
	}, time.Now())

	if got := strandedRunErrors(t, p) - before; got != 0 {
		t.Fatalf("409 Conflict must not IncError: delta = %v", got)
	}
	if _, err := cs.CoreV1().Pods("app").Get(t.Context(), podA.Name, metav1.GetOptions{}); err != nil {
		t.Fatal("pod of the raced claim was deleted")
	}
	if _, err := cs.CoreV1().Pods("app").Get(t.Context(), podB.Name, metav1.GetOptions{}); err == nil {
		t.Fatal("second heal was denied — the conflicted grant was not refunded")
	}
}

// The pod vanished after the claim release: heal.DeletePod reports
// (false, nil). That still freed the stranded slot, so the cooldown
// is stamped and the heal counted instead of re-detecting forever.
func TestHealStrandedEphemeralPodVanishesStillCounts(t *testing.T) {
	pod, pvc := strandedFixture("app", "gone-0")
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w1", "", 0, false), pod, pvc)
	// The live confirm finds the pod; the delete races with its
	// removal and heal.DeletePod swallows NotFound into (false, nil).
	cs.PrependReactor("delete", "pods",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewNotFound(
				schema.GroupResource{Resource: "pods"}, pod.Name)
		})
	_, ch := strandedProber(cs)
	testutil.CleanupMetric(t, localPVEphemeralHealsTotal,
		"app", "gone-0", "dead-1")
	before := promtest.ToFloat64(
		localPVEphemeralHealsTotal.WithLabelValues("app", "gone-0", "dead-1"))
	ch.healStrandedEphemeral(t.Context(), logr.Discard(),
		[]strandedHeal{{pod: pod, pvc: pvc, node: "dead-1",
			reason: "missing-node"}}, time.Now())

	if _, ok := ch.localPVHealed.Last("app/gone-0"); !ok {
		t.Fatal("vanished pod did not stamp the heal cooldown")
	}
	if got := promtest.ToFloat64(
		localPVEphemeralHealsTotal.WithLabelValues("app", "gone-0", "dead-1")) - before; got != 1 {
		t.Fatalf("vanished pod heal not counted: delta = %v", got)
	}
}

func TestHealStrandedEphemeralSelfHealOptOutAndLiveAnnotationReconfirm(t *testing.T) {
	t.Run("pod self-heal=disabled or audit prevents PVC deletion and leaves budget unspent", func(t *testing.T) {
		for _, mode := range []string{heal.SelfHealModeDisabled, heal.SelfHealModeAudit} {
			t.Run(mode, func(t *testing.T) {
				pod, pvc := strandedFixture("app", "optout-0")
				pod.Annotations = map[string]string{kube.AnnoSelfHeal: mode}
				pvc.Annotations = map[string]string{localPVEphemeralAnno: "true"}

				cs := fake.NewSimpleClientset(probetest.ReadyWorkerNode("w1", "", 0, false), pod, pvc)
				p, ch := strandedProber(cs)
				pol := heal.NewPolicy()
				pol.ConfigureBudget(1, time.Hour)
				p.Policy = pol
				now := time.Now()

				ch.healStrandedEphemeral(t.Context(), logr.Discard(),
					[]strandedHeal{{pod: pod, pvc: pvc, node: "dead-1", reason: "missing_node"}}, now)

				if _, err := cs.CoreV1().PersistentVolumeClaims("app").Get(t.Context(), pvc.Name, metav1.GetOptions{}); err != nil {
					t.Fatalf("H6: PVC deleted despite pod self-heal=%s: %v", mode, err)
				}
				if _, err := cs.CoreV1().Pods("app").Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
					t.Fatalf("H6: pod deleted despite pod self-heal=%s: %v", mode, err)
				}
				if proceed, _ := p.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "after-optout", Now: now}); !proceed {
					t.Fatalf("H6: budget grant was consumed on pod self-heal=%s", mode)
				}
			})
		}
	})

	t.Run("live confirm rejects stale snapshot when ephemeral removed or self-heal added mid-sweep", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			mutate func(livePod *corev1.Pod, livePVC *corev1.PersistentVolumeClaim)
		}{
			{
				name: "ephemeral-localpv removed on live pod and pvc",
				mutate: func(livePod *corev1.Pod, livePVC *corev1.PersistentVolumeClaim) {
					delete(livePod.Annotations, localPVEphemeralAnno)
					delete(livePVC.Annotations, localPVEphemeralAnno)
				},
			},
			{
				name: "self-heal=disabled added on live pod mid-sweep",
				mutate: func(livePod *corev1.Pod, _ *corev1.PersistentVolumeClaim) {
					livePod.Annotations[kube.AnnoSelfHeal] = heal.SelfHealModeDisabled
				},
			},
			{
				name: "self-heal=audit added on live pvc mid-sweep",
				mutate: func(_ *corev1.Pod, livePVC *corev1.PersistentVolumeClaim) {
					if livePVC.Annotations == nil {
						livePVC.Annotations = map[string]string{}
					}
					livePVC.Annotations[kube.AnnoSelfHeal] = heal.SelfHealModeAudit
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				snapPod, snapPVC := strandedFixture("app", "stale-0")
				livePod := snapPod.DeepCopy()
				livePVC := snapPVC.DeepCopy()
				tc.mutate(livePod, livePVC)

				cs := fake.NewSimpleClientset(probetest.ReadyWorkerNode("w1", "", 0, false), livePod, livePVC)
				p, ch := strandedProber(cs)
				pol := heal.NewPolicy()
				pol.ConfigureBudget(1, time.Hour)
				p.Policy = pol
				now := time.Now()

				ch.healStrandedEphemeral(t.Context(), logr.Discard(),
					[]strandedHeal{{pod: snapPod, pvc: snapPVC, node: "dead-1", reason: "missing_node"}}, now)

				if _, err := cs.CoreV1().PersistentVolumeClaims("app").Get(t.Context(), livePVC.Name, metav1.GetOptions{}); err != nil {
					t.Fatalf("H6: live PVC deleted on stale snapshot (%s): %v", tc.name, err)
				}
				if _, err := cs.CoreV1().Pods("app").Get(t.Context(), livePod.Name, metav1.GetOptions{}); err != nil {
					t.Fatalf("H6: live pod deleted on stale snapshot (%s): %v", tc.name, err)
				}
				if proceed, _ := p.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "after-stale", Now: now}); !proceed {
					t.Fatalf("H6: budget grant was not refunded (%s)", tc.name)
				}
			})
		}
	})

	t.Run("healStrandedEphemeral wires p.deps.Policy via WithPolicy before DeletePod", func(t *testing.T) {
		pod, pvc := strandedFixture("app", "pol-dry-0")
		// Simulate PVC already gone so execution reaches heal.DeletePod directly.
		cs := fake.NewSimpleClientset(probetest.ReadyWorkerNode("w1", "", 0, false), pod)
		p, ch := strandedProber(cs)
		pol := heal.NewPolicy()
		pol.ConfigureDryRun(true, nil)
		pol.ConfigureBudget(1, time.Hour)
		p.Policy = pol
		now := time.Now()

		ch.healStrandedEphemeral(t.Context(), logr.Discard(),
			[]strandedHeal{{pod: pod, pvc: pvc, node: "dead-1", reason: "missing_node"}}, now)

		if _, err := cs.CoreV1().Pods("app").Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("H6: pod deleted despite isolated p.deps.Policy dry-run: %v", err)
		}
		if proceed, _ := p.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "after-dry", Now: now}); !proceed {
			t.Fatal("H6: budget grant not refunded when DeletePod suppressed by p.deps.Policy dry-run")
		}
	})
}

// A provisioner pod that is still Pending (or already terminal) is
// not the wedged controller the bounce exists to restart — only a
// Running replica may be picked.
func TestPVCStalledProvisionerBounceSkipsNonRunningPods(t *testing.T) {
	t.Cleanup(func() {
		pvcProvisioningStalledGauge.DeleteLabelValues("apps", "data-x", "openebs-hostpath")
		pvcProvisionerHealsTotal.DeleteLabelValues(openebsProvisionerName)
	})
	base := time.Now()
	owner := []metav1.OwnerReference{{
		APIVersion: "apps/v1", Kind: "ReplicaSet",
		Name: "openebs-localpv-provisioner-7d9f", UID: "rs-p1",
		Controller: ptr.To(true),
	}}
	prov := func(name string, phase corev1.PodPhase) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: openebsProvisionerNS, Name: name, UID: types.UID(name),
				OwnerReferences: owner,
			},
			Status: corev1.PodStatus{Phase: phase},
		}
	}
	pending := prov("openebs-localpv-provisioner-pending", corev1.PodPending)
	running := prov("openebs-localpv-provisioner-running", corev1.PodRunning)
	dep := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{
		Namespace: openebsProvisionerNS, Name: openebsProvisionerName}}
	cs := fake.NewSimpleClientset(testutil.Node("w1", corev1.ConditionTrue, nil),
		pending, running, dep,
		pendingPodForPVC("apps", "web-0", "data-x", 20*time.Minute, base),
		stalledHostpathPVC("apps", "data-x"))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Now = func() time.Time { return base }
	probetest.Drive(t, t.Context(), p, NewLocalPVStrandedCheck(p))

	if _, err := cs.CoreV1().Pods(openebsProvisionerNS).
		Get(t.Context(), pending.Name, metav1.GetOptions{}); err != nil {
		t.Fatal("Pending provisioner pod was bounced")
	}
	if _, err := cs.CoreV1().Pods(openebsProvisionerNS).
		Get(t.Context(), running.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("Running provisioner pod was not bounced: %v", err)
	}
}

// An unverifiable maintenance verdict fails every target in the
// batch closed — counted once per target, nothing touched.
func TestHealStrandedEphemeralUnverifiable(t *testing.T) {
	pod, pvc := strandedFixture("app", "data-0")
	cs := fake.NewSimpleClientset(
		probetest.ReadyWorkerNode("w1", "", 0, false), pod, pvc)
	cs.PrependReactor("list", "nodes",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
	p, ch := strandedProber(cs)
	before := strandedRunErrors(t, p)
	ch.healStrandedEphemeral(t.Context(), logr.Discard(),
		[]strandedHeal{{pod: pod, pvc: pvc, node: "dead-1",
			reason: "missing-node"}}, time.Now())

	if _, err := cs.CoreV1().PersistentVolumeClaims("app").
		Get(t.Context(), pvc.Name, metav1.GetOptions{}); err != nil {
		t.Fatal("PVC deleted while the maintenance check was unverifiable")
	}
	if _, err := cs.CoreV1().Pods("app").Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
		t.Fatal("pod deleted while the maintenance check was unverifiable")
	}
	if got := strandedRunErrors(t, p) - before; got != 1 {
		t.Fatalf("run_errors delta = %v, want 1 — fail closed is counted", got)
	}
}

func TestLocalPVStrandedPrunesAbsentPVCCounterSeries(t *testing.T) {
	localPVEphemeralHealsTotal.DeleteLabelValues("concourse", "concourse-work-dir-concourse-worker-0", "dead-node")
	t.Cleanup(func() {
		localPVStrandedPodsGauge.DeleteLabelValues(
			"concourse", "concourse-worker-0", "concourse-work-dir-concourse-worker-0", "dead-node", strandedReasonMissingNode)
		localPVEphemeralHealsTotal.DeleteLabelValues("concourse", "concourse-work-dir-concourse-worker-0", "dead-node")
	})
	base := time.Now()
	cs := fake.NewSimpleClientset(
		pendingPodForPVC("concourse", "concourse-worker-0",
			"concourse-work-dir-concourse-worker-0", 12*time.Minute, base),
		testPVC("concourse", "concourse-work-dir-concourse-worker-0",
			"pvc-aaa", "", corev1.ClaimBound),
		nodePinnedPV("pvc-aaa", "dead-node"))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Now = func() time.Time { return base }
	chk := NewLocalPVStrandedCheck(p)

	_ = probetest.Drive(t, t.Context(), p, chk)
	if m := probetest.FindMetric(t, "node_automation_localpv_ephemeral_heals_total",
		map[string]string{"namespace": "concourse",
			"pvc": "concourse-work-dir-concourse-worker-0", "node": "dead-node"}); m == nil {
		t.Fatal("expected ephemeral heals counter series present after heal")
	}

	// Subsequent sweep sees the deleted PVC is absent and preserves the monotonic _total CounterVec series.
	p.Now = func() time.Time { return base.Add(2 * time.Minute) }
	_ = probetest.Drive(t, t.Context(), p, chk)
	if m := probetest.FindMetric(t, "node_automation_localpv_ephemeral_heals_total",
		map[string]string{"namespace": "concourse",
			"pvc": "concourse-work-dir-concourse-worker-0", "node": "dead-node"}); m == nil {
		t.Fatal("expected monotonic _total CounterVec series preserved after PVC deletion")
	}
}

func TestHealLocalPVProvisionerHonorsSelfHealDisabled(t *testing.T) {
	t.Cleanup(func() { pvcProvisionerHealsTotal.DeleteLabelValues(openebsProvisionerName) })
	now := time.Now()
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: openebsProvisionerNS, Name: openebsProvisionerName,
			Annotations: map[string]string{kube.AnnoSelfHeal: "disabled"},
		},
	}
	owner := []metav1.OwnerReference{{
		APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "openebs-localpv-provisioner-7d9f", UID: "rs-p1", Controller: ptr.To(true),
	}}
	provPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: openebsProvisionerNS, Name: openebsProvisionerPrefix + "abc", UID: "u-prov",
			OwnerReferences: owner,
		},
		Spec:   corev1.PodSpec{NodeName: "worker-1"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	cs := fake.NewSimpleClientset(dep, provPod)
	_, ch := strandedProber(cs)
	ch.healLocalPVProvisioner(t.Context(), logr.Discard(), now)
	if _, err := cs.CoreV1().Pods(openebsProvisionerNS).Get(t.Context(), provPod.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("provisioner pod must NOT bounce when Deployment carries self-heal=disabled (L9): %v", err)
	}
}

func TestHealStrandedEphemeralLiveConfirmBeforePVCDeleteH6(t *testing.T) {
	t.Run("rescheduled pod aborts BEFORE deleting PVC", func(t *testing.T) {
		pod, pvc := strandedFixture("app", "sched-0")
		pod.Spec.NodeName = "live-1"
		cs := fake.NewSimpleClientset(
			probetest.ReadyWorkerNode("w1", "", 0, false), pod, pvc)
		p, ch := strandedProber(cs)
		before := strandedRunErrors(t, p)
		ch.healStrandedEphemeral(t.Context(), logr.Discard(),
			[]strandedHeal{{pod: pod, pvc: pvc, node: "dead-1", reason: "missing-node"}}, time.Now())

		if _, err := cs.CoreV1().PersistentVolumeClaims("app").Get(t.Context(), pvc.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("H6: PVC was deleted even though live confirm showed pod scheduled on %s: %v", pod.Spec.NodeName, err)
		}
		if _, err := cs.CoreV1().Pods("app").Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("pod was deleted: %v", err)
		}
		if got := strandedRunErrors(t, p) - before; got != 0 {
			t.Fatalf("run_errors delta = %v, want 0", got)
		}
	})

	t.Run("pod live confirm failure aborts BEFORE deleting PVC", func(t *testing.T) {
		pod, pvc := strandedFixture("app", "err-0")
		cs := fake.NewSimpleClientset(
			probetest.ReadyWorkerNode("w1", "", 0, false), pod, pvc)
		cs.PrependReactor("get", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiserver timeout")
		})
		p, ch := strandedProber(cs)
		before := strandedRunErrors(t, p)
		ch.healStrandedEphemeral(t.Context(), logr.Discard(),
			[]strandedHeal{{pod: pod, pvc: pvc, node: "dead-1", reason: "missing-node"}}, time.Now())

		if _, err := cs.CoreV1().PersistentVolumeClaims("app").Get(t.Context(), pvc.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("H6: PVC was deleted when live pod confirm failed: %v", err)
		}
		if got := strandedRunErrors(t, p) - before; got != 1 {
			t.Fatalf("run_errors delta = %v, want 1", got)
		}
	})

	t.Run("PVC UID mismatch aborts BEFORE deleting PVC or pod", func(t *testing.T) {
		pod, pvc := strandedFixture("app", "pvc-uid-0")
		cs := fake.NewSimpleClientset(
			probetest.ReadyWorkerNode("w1", "", 0, false), pod, pvc)
		cs.PrependReactor("get", "persistentvolumeclaims", func(ktesting.Action) (bool, runtime.Object, error) {
			live := pvc.DeepCopy()
			live.UID = types.UID("pvc-recreated")
			return true, live, nil
		})
		p, ch := strandedProber(cs)
		before := strandedRunErrors(t, p)
		ch.healStrandedEphemeral(t.Context(), logr.Discard(),
			[]strandedHeal{{pod: pod, pvc: pvc, node: "dead-1", reason: "missing-node"}}, time.Now())

		for _, act := range cs.Actions() {
			if act.GetVerb() == "delete" {
				t.Fatalf("H6: unexpected delete %s/%s after PVC UID mismatch", act.GetResource().Resource, act.(ktesting.DeleteAction).GetName())
			}
		}
		if got := strandedRunErrors(t, p) - before; got != 0 {
			t.Fatalf("run_errors delta = %v, want 0", got)
		}
	})

	t.Run("absent provisioner Deployment skips StampPersisted without Patch or IncError", func(t *testing.T) {
		t.Cleanup(func() { pvcProvisionerHealsTotal.DeleteLabelValues(openebsProvisionerName) })
		owner := []metav1.OwnerReference{{
			APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "openebs-localpv-provisioner-7d9f", UID: "rs-p1", Controller: ptr.To(true),
		}}
		provPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: openebsProvisionerNS, Name: openebsProvisionerPrefix + "abc", UID: "u-prov",
				OwnerReferences: owner,
			},
			Spec:   corev1.PodSpec{NodeName: "worker-1"},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		cs := fake.NewSimpleClientset(probetest.ReadyWorkerNode("w1", "", 0, false), provPod)
		p, ch := strandedProber(cs)
		before := strandedRunErrors(t, p)
		ch.healLocalPVProvisioner(t.Context(), logr.Discard(), time.Now())

		for _, act := range cs.Actions() {
			if act.GetVerb() == "patch" && act.GetResource().Resource == "deployments" {
				t.Fatalf("H6: unexpected deployment patch when Deployment is nil: %+v", act)
			}
		}
		if got := strandedRunErrors(t, p) - before; got != 0 {
			t.Fatalf("run_errors delta = %v, want 0 when Deployment is nil", got)
		}
	})
}
