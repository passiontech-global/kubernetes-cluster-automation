// pvc_resize_stall_guard_test.go — coverage for the
// pvc-resize-stall-guard check: both stall condition types past and
// inside the window, the zero-timestamp ledger path, and the
// resolve-time series prune.
package pvc

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// pvcWithCondition builds a Bound PVC carrying one resize condition
// transitioned `age` ago (age<0 leaves lastTransitionTime zero — the
// can't-tell timestamp path).
func pvcWithCondition(ns, name string,
	condType corev1.PersistentVolumeClaimConditionType,
	age time.Duration) *corev1.PersistentVolumeClaim {

	c := corev1.PersistentVolumeClaimCondition{
		Type:   condType,
		Status: corev1.ConditionTrue,
	}
	if age >= 0 {
		c.LastTransitionTime = metav1.NewTime(time.Now().Add(-age))
	}
	return &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns, Name: name,
			UID: types.UID("uid-" + ns + "-" + name),
		},
		Status: corev1.PersistentVolumeClaimStatus{
			Phase:      corev1.ClaimBound,
			Conditions: []corev1.PersistentVolumeClaimCondition{c},
		},
	}
}

// pvcStalledSeries reads the stall gauge without instantiating the
// tuple — the bool distinguishes "emitted 0" from "no series".
func pvcStalledSeries(t *testing.T, ns, pvc, cond string) (float64, bool) {
	t.Helper()
	return testutil.GaugeSeriesValue(t, "node_automation_pvc_resize_stalled",
		map[string]string{"namespace": ns, "pvc": pvc, "condition": cond})
}

// A FileSystemResizePending=True condition a hour old is wedged past
// the 30m window — the check fails and flags the series.
func TestPVCFileSystemResizePendingStalled(t *testing.T) {
	pvc := pvcWithCondition("db", "data-pg-0",
		corev1.PersistentVolumeClaimFileSystemResizePending, time.Hour)
	p := probetest.NewDeps(fake.NewSimpleClientset(pvc), probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewPVCResizeStallGuardCheck(p))
	if res.Pass {
		t.Fatalf("stalled resize must fail: %+v", res)
	}
	if !strings.Contains(res.Why, "FileSystemResizePending") {
		t.Fatalf("why missing the condition type: %q", res.Why)
	}
	if v, ok := pvcStalledSeries(t, "db", "data-pg-0",
		"FileSystemResizePending"); !ok || v != 1 {
		t.Fatalf("stalled series = %v,%v want 1,true", v, ok)
	}
}

// The control-plane Resizing=True marker flags on its own condition
// label once it holds past the window.
func TestPVCResizingConditionStalled(t *testing.T) {
	pvc := pvcWithCondition("data", "vol-1",
		corev1.PersistentVolumeClaimResizing, 45*time.Minute)
	p := probetest.NewDeps(fake.NewSimpleClientset(pvc), probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewPVCResizeStallGuardCheck(p))
	if res.Pass {
		t.Fatalf("stalled Resizing must fail: %+v", res)
	}
	if v, ok := pvcStalledSeries(t, "data", "vol-1",
		"Resizing"); !ok || v != 1 {
		t.Fatalf("stalled series = %v,%v want 1,true", v, ok)
	}
}

// Inside the window an expansion is still in-flight — no fail, no
// series. A resolved condition (False or gone) flags nothing either.
func TestPVCResizeInsideWindowPasses(t *testing.T) {
	fresh := pvcWithCondition("db", "fresh",
		corev1.PersistentVolumeClaimFileSystemResizePending, 10*time.Minute)
	// A False condition is a resolved resize — never a stall.
	done := pvcWithCondition("db", "done",
		corev1.PersistentVolumeClaimResizing, 2*time.Hour)
	done.Status.Conditions[0].Status = corev1.ConditionFalse
	p := probetest.NewDeps(fake.NewSimpleClientset(fresh, done), probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewPVCResizeStallGuardCheck(p))
	if !res.Pass {
		t.Fatalf("in-window/resolved conditions must pass: %+v", res)
	}
	for _, tc := range [][3]string{
		{"db", "fresh", "FileSystemResizePending"},
		{"db", "done", "Resizing"},
	} {
		if _, ok := pvcStalledSeries(t, tc[0], tc[1], tc[2]); ok {
			t.Fatalf("%s/%s/%s produced a series", tc[0], tc[1], tc[2])
		}
	}
}

// A condition that carries NO lastTransitionTime cannot prove its
// age — the first-seen ledger measures it instead: first sight arms
// the clock (pass), a second sight past the window flags.
func TestPVCResizeZeroTimestampLedger(t *testing.T) {
	now := time.Now()
	pvc := pvcWithCondition("db", "notime",
		corev1.PersistentVolumeClaimResizing, -1)
	cs := fake.NewSimpleClientset(pvc)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewPVCResizeStallGuardCheck(p).(*probefw.ManagedCheck)

	probetest.FreezeNow(p, now)
	if res := probetest.Drive(t, t.Context(), chk.Deps(), chk); !res.Pass {
		t.Fatalf("zero-timestamp condition must arm, not flag: %+v", res)
	}
	probetest.FreezeNow(p, now.Add(31*time.Minute))
	res := probetest.Drive(t, t.Context(), chk.Deps(), chk)
	if res.Pass {
		t.Fatal("zero-timestamp condition held past the window must fail")
	}
	if v, ok := pvcStalledSeries(t, "db", "notime",
		"Resizing"); !ok || v != 1 {
		t.Fatalf("stalled series = %v,%v want 1,true", v, ok)
	}
}

// Resolving the condition prunes the series on the next sweep — a
// completed expansion must not keep the stall flag pinned.
func TestPVCResizeResolvedPrunesSeries(t *testing.T) {
	pvc := pvcWithCondition("db", "heals",
		corev1.PersistentVolumeClaimFileSystemResizePending, time.Hour)
	cs := fake.NewSimpleClientset(pvc)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewPVCResizeStallGuardCheck(p).(*probefw.ManagedCheck)

	if res := probetest.Drive(t, t.Context(), chk.Deps(), chk); res.Pass {
		t.Fatal("stalled condition must fail first")
	}
	if _, ok := pvcStalledSeries(t, "db", "heals",
		"FileSystemResizePending"); !ok {
		t.Fatal("stall series missing before the resolve")
	}

	u, err := cs.CoreV1().PersistentVolumeClaims("db").
		Get(t.Context(), "heals", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	u.Status.Conditions = nil
	if _, err := cs.CoreV1().PersistentVolumeClaims("db").
		UpdateStatus(t.Context(), u, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}

	if res := probetest.Drive(t, t.Context(), chk.Deps(), chk); !res.Pass {
		t.Fatalf("resolved condition must pass: %+v", res)
	}
	if pvcResizeStalledGauge.DeleteLabelValues("db", "heals",
		"FileSystemResizePending") {
		t.Fatal("stall series kept after the condition resolved")
	}
}

// A terminating claim's lingering conditions are teardown noise —
// deleting PVCs flag nothing.
func TestPVCTerminatingClaimSkipped(t *testing.T) {
	pvc := pvcWithCondition("db", "dying",
		corev1.PersistentVolumeClaimResizing, 2*time.Hour)
	pvc.DeletionTimestamp = &metav1.Time{Time: time.Now().Add(-time.Minute)}
	p := probetest.NewDeps(fake.NewSimpleClientset(pvc), probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewPVCResizeStallGuardCheck(p))
	if !res.Pass {
		t.Fatalf("terminating claim must not flag: %+v", res)
	}
}

func makePVCStallPod(ns, name, pvcName string, owner *metav1.OwnerReference, annos map[string]string) *corev1.Pod {
	var owners []metav1.OwnerReference
	if owner != nil {
		owners = []metav1.OwnerReference{*owner}
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       ns,
			Name:            name,
			UID:             types.UID("uid-" + ns + "-" + name),
			OwnerReferences: owners,
			Annotations:     annos,
		},
		Spec: corev1.PodSpec{
			NodeName: "worker-1",
			Volumes: []corev1.Volume{{
				Name: "data",
				VolumeSource: corev1.VolumeSource{
					PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
						ClaimName: pvcName,
					},
				},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
}

func capturePVCStallEvictions(cs *fake.Clientset, react func(ev *policyv1.Eviction) (bool, error)) *[]string {
	var evicted []string
	cs.PrependReactor("create", "pods", func(action ktesting.Action) (bool, runtime.Object, error) {
		if action.GetSubresource() != "eviction" {
			return false, nil, nil
		}
		ev := action.(ktesting.CreateAction).GetObject().(*policyv1.Eviction)
		if react != nil {
			if handled, err := react(ev); handled {
				return true, nil, err
			}
		}
		evicted = append(evicted, ev.Namespace+"/"+ev.Name)
		return true, ev, nil
	})
	return &evicted
}

func TestPVCResizeBounceEnvAndAnnotationOptIn(t *testing.T) {
	base := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	ctrlTrue := true
	stsOwner := &metav1.OwnerReference{Kind: "StatefulSet", Name: "pg", UID: "sts-uid-1", Controller: &ctrlTrue}

	t.Run("env opt-in bounces at most 1 owned pod per PVC and skips standalone/kube-system/mirror/opt-out", func(t *testing.T) {
		pvcResizeStalledGauge.Reset()
		t.Setenv("NODE_AUTOMATION_PVC_RESIZE_BOUNCE_ENABLED", "true")

		pvc := pvcWithCondition("db", "data-pg-0", corev1.PersistentVolumeClaimFileSystemResizePending, time.Hour)
		pvc.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-time.Hour))

		pvcKS := pvcWithCondition("kube-system", "ks-pvc", corev1.PersistentVolumeClaimFileSystemResizePending, time.Hour)
		pvcKS.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-time.Hour))

		standalone := makePVCStallPod("db", "aaa-standalone", "data-pg-0", nil, nil)
		mirror := makePVCStallPod("db", "aab-mirror", "data-pg-0", stsOwner, map[string]string{
			"kubernetes.io/config.mirror": "node-1",
		})
		optedOut := makePVCStallPod("db", "aac-optout", "data-pg-0", stsOwner, map[string]string{
			pvcResizeBounceAnno: "false",
		})
		eligible1 := makePVCStallPod("db", "pg-0", "data-pg-0", stsOwner, nil)
		eligible2 := makePVCStallPod("db", "pg-1", "data-pg-0", stsOwner, nil)
		ksPod := makePVCStallPod("kube-system", "ks-0", "ks-pvc", stsOwner, nil)

		cs := fake.NewSimpleClientset(pvc, pvcKS, standalone, mirror, optedOut, eligible1, eligible2, ksPod)
		var gotUID types.UID
		evicted := capturePVCStallEvictions(cs, func(ev *policyv1.Eviction) (bool, error) {
			if ev.DeleteOptions != nil && ev.DeleteOptions.Preconditions != nil && ev.DeleteOptions.Preconditions.UID != nil {
				gotUID = *ev.DeleteOptions.Preconditions.UID
			}
			return false, nil
		})
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPPvcResizeStallGuardCheck := NewPVCResizeStallGuardCheck(p).(*probefw.ManagedCheck)
		probetest.FreezeNow(p, base)
		chk := chkPPvcResizeStallGuardCheck
		res := probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if res.Pass {
			t.Fatal("stalled PVC must still fail check")
		}
		if len(*evicted) != 1 || (*evicted)[0] != "db/pg-0" {
			t.Fatalf("evicted = %v, want [db/pg-0]", *evicted)
		}
		if gotUID != eligible1.UID {
			t.Fatalf("UID precondition = %q, want %q", gotUID, eligible1.UID)
		}
	})

	t.Run("annotation opt-in on PVC or Pod works when env is false", func(t *testing.T) {
		pvcResizeStalledGauge.Reset()
		t.Setenv("NODE_AUTOMATION_PVC_RESIZE_BOUNCE_ENABLED", "false")

		stsOwner2 := &metav1.OwnerReference{Kind: "StatefulSet", Name: "pg-2", UID: "sts-uid-2", Controller: &ctrlTrue}
		pvcAnno := pvcWithCondition("db", "pvc-anno", corev1.PersistentVolumeClaimFileSystemResizePending, time.Hour)
		pvcAnno.Annotations = map[string]string{pvcResizeBounceAnno: "true"}
		pvcAnno.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-time.Hour))
		pod1 := makePVCStallPod("db", "app-0", "pvc-anno", stsOwner, nil)

		pvcPlain := pvcWithCondition("db", "pod-anno", corev1.PersistentVolumeClaimFileSystemResizePending, time.Hour)
		pvcPlain.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-time.Hour))
		pod2 := makePVCStallPod("db", "app-1", "pod-anno", stsOwner2, map[string]string{pvcResizeBounceAnno: "true"})

		cs := fake.NewSimpleClientset(pvcAnno, pod1, pvcPlain, pod2)
		evicted := capturePVCStallEvictions(cs, nil)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPPvcResizeStallGuardCheck := NewPVCResizeStallGuardCheck(p).(*probefw.ManagedCheck)
		probetest.FreezeNow(p, base)
		chk := chkPPvcResizeStallGuardCheck
		_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if len(*evicted) != 2 {
			t.Fatalf("evicted = %v, want 2 pods via PVC and Pod annotations", *evicted)
		}
	})
}

func TestPVCResizeBouncePDBCooldownAndHold(t *testing.T) {
	base := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	ctrlTrue := true
	stsOwner := &metav1.OwnerReference{Kind: "StatefulSet", Name: "pg", UID: "sts-uid-1", Controller: &ctrlTrue}

	t.Run("PDB 429 refunds budget and 30m per-PVC cooldown suppresses repeat bounce", func(t *testing.T) {
		pvcResizeStalledGauge.Reset()
		t.Setenv("NODE_AUTOMATION_PVC_RESIZE_BOUNCE_ENABLED", "true")
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		pvcA := pvcWithCondition("db", "a-pvc", corev1.PersistentVolumeClaimFileSystemResizePending, time.Hour)
		pvcA.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-time.Hour))
		podA := makePVCStallPod("db", "a-0", "a-pvc", stsOwner, nil)
		pvcB := pvcWithCondition("db", "b-pvc", corev1.PersistentVolumeClaimFileSystemResizePending, time.Hour)
		pvcB.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-time.Hour))
		podB := makePVCStallPod("db", "b-0", "b-pvc", &metav1.OwnerReference{
			Kind: "StatefulSet", Name: "pg-b", UID: "sts-uid-2", Controller: &ctrlTrue,
		}, nil)

		cs := fake.NewSimpleClientset(pvcA, podA, pvcB, podB)
		evicted := capturePVCStallEvictions(cs, func(ev *policyv1.Eviction) (bool, error) {
			if ev.Name == "a-0" {
				return true, apierrors.NewTooManyRequests("pdb blocked", 0)
			}
			return false, nil
		})
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPPvcResizeStallGuardCheck := NewPVCResizeStallGuardCheck(p).(*probefw.ManagedCheck)
		probetest.FreezeNow(p, base)
		chk := chkPPvcResizeStallGuardCheck
		// Sweep 1: a-0 gets 429 and refunds budget -> b-0 receives the single grant!
		_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if len(*evicted) != 1 || (*evicted)[0] != "db/b-0" {
			t.Fatalf("evicted = %v, want [db/b-0] (429 did not refund budget)", *evicted)
		}

		// Sweep 2 (+15m, inside 30m cooldown): b-pvc cooled down, no re-evict even with budget reset.
		heal.ConfigureBudget(5, time.Hour)
		probetest.FreezeNow(p, base.Add(15*time.Minute))
		// Re-create b-0 without 429 on a-0 -> only a-0 should bounce, b-0 cooled down!
		cs2 := fake.NewSimpleClientset(pvcB, podB)
		ev2 := capturePVCStallEvictions(cs2, nil)
		chk.Deps().CS = cs2
		_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if len(*ev2) != 0 {
			t.Fatalf("30m per-PVC cooldown did not suppress repeat bounce: %v", *ev2)
		}

		// Sweep 3 (+31m): cooldown expired -> b-0 bounces again.
		probetest.FreezeNow(p, base.Add(31*time.Minute))
		_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if len(*ev2) != 1 || (*ev2)[0] != "db/b-0" {
			t.Fatalf("post-cooldown bounce = %v, want [db/b-0]", *ev2)
		}
	})

	t.Run("maintenance hold skips eviction", func(t *testing.T) {
		pvcResizeStalledGauge.Reset()
		t.Setenv("NODE_AUTOMATION_PVC_RESIZE_BOUNCE_ENABLED", "true")

		pvc := pvcWithCondition("db", "hold-pvc", corev1.PersistentVolumeClaimFileSystemResizePending, time.Hour)
		pod := makePVCStallPod("db", "hold-0", "hold-pvc", stsOwner, nil)
		cs := fake.NewSimpleClientset(
			pvc, pod,
			&appsv1.DaemonSet{
				ObjectMeta: metav1.ObjectMeta{
					Namespace:   "kube-system",
					Name:        "kured",
					Annotations: map[string]string{"weave.works/kured-node-lock": "upgrade"},
				},
			},
		)
		evicted := capturePVCStallEvictions(cs, nil)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPPvcResizeStallGuardCheck := NewPVCResizeStallGuardCheck(p).(*probefw.ManagedCheck)
		probetest.FreezeNow(p, base)
		chk := chkPPvcResizeStallGuardCheck
		_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if len(*evicted) != 0 {
			t.Fatalf("maintenance hold allowed eviction: %v", *evicted)
		}
	})

	t.Run("Job pods and PVC false opt-out precedence skipped", func(t *testing.T) {
		pvcResizeStalledGauge.Reset()
		t.Setenv("NODE_AUTOMATION_PVC_RESIZE_BOUNCE_ENABLED", "true")

		jobOwner := &metav1.OwnerReference{Kind: "Job", Name: "migrate-db", UID: "job-uid-1", Controller: &ctrlTrue}
		pvcJob := pvcWithCondition("db", "job-pvc", corev1.PersistentVolumeClaimFileSystemResizePending, time.Hour)
		jobPod := makePVCStallPod("db", "migrate-db-abc", "job-pvc", jobOwner, nil)

		pvcFalse := pvcWithCondition("db", "pvc-false", corev1.PersistentVolumeClaimFileSystemResizePending, time.Hour)
		pvcFalse.Annotations = map[string]string{pvcResizeBounceAnno: "false"}
		stsPodTrue := makePVCStallPod("db", "sts-true-0", "pvc-false", stsOwner, map[string]string{pvcResizeBounceAnno: "true"})

		cs := fake.NewSimpleClientset(pvcJob, jobPod, pvcFalse, stsPodTrue)
		evicted := capturePVCStallEvictions(cs, nil)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPPvcResizeStallGuardCheck := NewPVCResizeStallGuardCheck(p).(*probefw.ManagedCheck)
		probetest.FreezeNow(p, base)
		chk := chkPPvcResizeStallGuardCheck
		_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if len(*evicted) != 0 {
			t.Fatalf("expected Job pod and PVC false-vetoed pod skipped, got evicted=%v", *evicted)
		}
	})

	t.Run("protected system namespaces and DB quorum workloads are never evicted; eviction error refunds target breaker", func(t *testing.T) {
		pvcResizeStalledGauge.Reset()
		t.Setenv("NODE_AUTOMATION_PVC_RESIZE_BOUNCE_ENABLED", "true")

		// Protected namespace PVC + DB quorum pod in tenant namespace.
		pvcMon := pvcWithCondition("kube-system", "prom-pvc", corev1.PersistentVolumeClaimFileSystemResizePending, time.Hour)
		pvcMon.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-time.Hour))
		monPod := makePVCStallPod("kube-system", "prom-0", "prom-pvc", stsOwner, nil)

		pvcDB := pvcWithCondition("db", "pg-data-0", corev1.PersistentVolumeClaimFileSystemResizePending, time.Hour)
		pvcDB.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-time.Hour))
		quorumPod := makePVCStallPod("db", "pg-0", "pg-data-0", stsOwner, nil)
		quorumPod.Labels = map[string]string{"cnpg.io/cluster": "pg"}

		// Eligible tenant PVC whose first eviction returns 403 -> must refund target breaker.
		pvcApp := pvcWithCondition("apps", "app-pvc", corev1.PersistentVolumeClaimFileSystemResizePending, time.Hour)
		pvcApp.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-time.Hour))
		appPod := makePVCStallPod("apps", "web-0", "app-pvc", stsOwner, nil)

		failFirst := true
		cs := fake.NewSimpleClientset(pvcMon, monPod, pvcDB, quorumPod, pvcApp, appPod)
		evicted := capturePVCStallEvictions(cs, func(ev *policyv1.Eviction) (bool, error) {
			if ev.Namespace == "apps" && failFirst {
				failFirst = false
				return true, apierrors.NewForbidden(corev1.Resource("pods"), ev.Name, nil)
			}
			return false, nil
		})

		heal.ConfigureTargetBreaker(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureTargetBreaker(0, 0) })

		p := probetest.NewDeps(cs, probetest.OpDyn())
		chkPPvcResizeStallGuardCheck := NewPVCResizeStallGuardCheck(p).(*probefw.ManagedCheck)
		probetest.FreezeNow(p, base)
		chk := chkPPvcResizeStallGuardCheck
		_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if len(*evicted) != 0 {
			t.Fatalf("expected 0 evictions on first sweep (mon/quorum skipped, app 403), got %v", *evicted)
		}

		// With target breaker limit=1, a non-refunded 403 would block apps/app-pvc on sweep 2.
		probetest.FreezeNow(p, base.Add(31*time.Minute))
		_ = probetest.Drive(t, t.Context(), chk.Deps(), chk)
		if len(*evicted) != 1 || (*evicted)[0] != "apps/web-0" {
			t.Fatalf("expected refunded target breaker to allow apps/web-0 on sweep 2, got %v", *evicted)
		}
	})

	t.Run("k0smotron, capi-system, and kmc-* pods/PVCs are never evicted", func(t *testing.T) {
		pvcResizeStalledGauge.Reset()
		t.Setenv("NODE_AUTOMATION_PVC_RESIZE_BOUNCE_ENABLED", "true")

		var objs []runtime.Object
		for _, ns := range []string{"k0smotron", "capi-system", "kmc-prod"} {
			pvc := pvcWithCondition(ns, "data-0", corev1.PersistentVolumeClaimFileSystemResizePending, time.Hour)
			pvc.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-time.Hour))
			pod := makePVCStallPod(ns, "cp-0", "data-0", stsOwner, nil)
			objs = append(objs, pvc, pod)
		}
		cs := fake.NewSimpleClientset(objs...)
		evicted := capturePVCStallEvictions(cs, nil)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, base)
		chk := NewPVCResizeStallGuardCheck(p)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if len(*evicted) != 0 {
			t.Fatalf("k0smotron/capi-system/kmc-* pods must never be evicted, got %v", *evicted)
		}
	})
}

func makeCNPGResizeRecycleFixture(ns, cluster, podName string, readyInstances int64, curPrimary string, base time.Time, crashMsg string) (*unstructured.Unstructured, *corev1.PersistentVolumeClaim, *corev1.Pod) {
	cr := testutil.Unstructured(
		k8smeta.GVRCNPGCluster.GroupVersion().WithKind("Cluster"), ns, cluster,
		map[string]any{
			"status": map[string]any{
				"phase":          "Healthy",
				"instances":      readyInstances,
				"readyInstances": readyInstances,
				"currentPrimary": curPrimary,
				"targetPrimary":  curPrimary,
			},
		},
	)
	pvc := pvcWithCondition(ns, podName, corev1.PersistentVolumeClaimFileSystemResizePending, time.Hour)
	pvc.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-time.Hour))
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      podName,
			UID:       types.UID("uid-" + ns + "-" + podName),
			Labels: map[string]string{
				"cnpg.io/cluster": cluster,
				"role":            "primary",
			},
		},
		Spec: corev1.PodSpec{
			NodeName: "worker-1",
			Volumes: []corev1.Volume{{
				Name: "pgdata",
				VolumeSource: corev1.VolumeSource{
					PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: podName},
				},
			}},
			Containers: []corev1.Container{{Name: "postgres"}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "postgres",
				State: corev1.ContainerState{
					Waiting: &corev1.ContainerStateWaiting{
						Reason:  "CrashLoopBackOff",
						Message: crashMsg,
					},
				},
			}},
		},
	}
	return cr, pvc, pod
}

func TestPVCResizeStallCNPGPrimaryRecycleGatesAndBreaker(t *testing.T) {
	base := time.Date(2026, 12, 6, 13, 0, 0, 0, time.UTC)

	t.Run("opt-in default false does not recycle CNPG primary", func(t *testing.T) {
		pvcResizeStalledGauge.Reset()
		t.Cleanup(pvcResizeStalledGauge.Reset)

		cr, pvc, pod := makeCNPGResizeRecycleFixture("db", "pg", "pg-1", 2, "pg-1", base, "ENOSPC: no space left on device")
		cs := fake.NewSimpleClientset(pvc, pod)
		var podDeletes atomic.Int32
		cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			podDeletes.Add(1)
			return false, nil, nil
		})
		d := probetest.NewDeps(cs, probetest.OpDyn(cr))
		probetest.FreezeNow(d, base)

		_ = probetest.Drive(t, t.Context(), d, NewPVCResizeStallGuardCheck(d))
		if podDeletes.Load() != 0 {
			t.Fatalf("default opt-in false must not delete CNPG primary, got %d deletes", podDeletes.Load())
		}
	})

	t.Run("enabled + readyInstances==1 is blocked", func(t *testing.T) {
		pvcResizeStalledGauge.Reset()
		t.Cleanup(pvcResizeStalledGauge.Reset)
		t.Setenv(EnvCNPGPrimaryResizeRecycleEnabled, "true")

		cr, pvc, pod := makeCNPGResizeRecycleFixture("db", "pg-single", "pg-single-1", 1, "pg-single-1", base, "no space left on device")
		cs := fake.NewSimpleClientset(pvc, pod)
		var podDeletes atomic.Int32
		cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			podDeletes.Add(1)
			return false, nil, nil
		})
		d := probetest.NewDeps(cs, probetest.OpDyn(cr))
		probetest.FreezeNow(d, base)

		_ = probetest.Drive(t, t.Context(), d, NewPVCResizeStallGuardCheck(d))
		if podDeletes.Load() != 0 {
			t.Fatalf("readyInstances==1 must block CNPG primary recycle, got %d deletes", podDeletes.Load())
		}
	})

	t.Run("enabled + readyInstances>=2 recycles once with UIDDeleteOptions (including kmc-*) and TargetBreaker blocks 2nd", func(t *testing.T) {
		pvcResizeStalledGauge.Reset()
		t.Cleanup(pvcResizeStalledGauge.Reset)
		t.Setenv(EnvCNPGPrimaryResizeRecycleEnabled, "true")

		crApp, pvcApp, podApp := makeCNPGResizeRecycleFixture("db", "pg-ha", "pg-ha-1", 2, "pg-ha-1", base, "ENOSPC")
		crKMC, pvcKMC, podKMC := makeCNPGResizeRecycleFixture("kmc-prod", "kine-pg", "kine-pg-1", 2, "kine-pg-1", base, "CrashLoopBackOff")

		cs := fake.NewSimpleClientset(pvcApp, podApp, pvcKMC, podKMC)
		var uidPrecondOK atomic.Int32
		var pvcDeletes atomic.Int32
		cs.PrependReactor("delete", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			da := act.(ktesting.DeleteAction)
			if opts := da.GetDeleteOptions(); opts.Preconditions != nil && opts.Preconditions.UID != nil && *opts.Preconditions.UID != "" {
				uidPrecondOK.Add(1)
			}
			return false, nil, nil
		})
		cs.PrependReactor("delete", "persistentvolumeclaims", func(ktesting.Action) (bool, runtime.Object, error) {
			pvcDeletes.Add(1)
			return false, nil, nil
		})

		pol := heal.NewPolicy()
		pol.ConfigureBudget(10, 48*time.Hour)
		d := probetest.NewDeps(cs, probetest.OpDyn(crApp, crKMC))
		d.Policy = pol
		chk := NewPVCResizeStallGuardCheck(d)

		probetest.FreezeNow(d, base)
		_ = probetest.Drive(t, t.Context(), d, chk)

		if _, err := cs.CoreV1().Pods("db").Get(t.Context(), "pg-ha-1", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected db/pg-ha-1 recycled, get err=%v", err)
		}
		if _, err := cs.CoreV1().Pods("kmc-prod").Get(t.Context(), "kine-pg-1", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected kmc-prod/kine-pg-1 recycled, get err=%v", err)
		}
		if uidPrecondOK.Load() != 2 {
			t.Fatalf("expected 2 UIDDeleteOptions pod deletes, got %d", uidPrecondOK.Load())
		}
		if pvcDeletes.Load() != 0 {
			t.Fatalf("must NEVER delete PVCs/WAL files, got %d pvc deletes", pvcDeletes.Load())
		}

		// Recreate podApp past 30m cooldown (at +1h, still inside 24h breaker window): TargetBreaker max 1 stops 2nd recycle!
		podApp2 := podApp.DeepCopy()
		podApp2.UID = "uid-db-pg-ha-1-recreated"
		_, _ = cs.CoreV1().Pods("db").Create(t.Context(), podApp2, metav1.CreateOptions{})
		probetest.FreezeNow(d, base.Add(time.Hour))
		_ = probetest.Drive(t, t.Context(), d, chk)

		if _, err := cs.CoreV1().Pods("db").Get(t.Context(), "pg-ha-1", metav1.GetOptions{}); err != nil {
			t.Fatalf("TargetBreaker max 1 must block 2nd recycle within 24h, got err=%v", err)
		}
	})

	t.Run("dry-run and maintenance block primary recycle", func(t *testing.T) {
		pvcResizeStalledGauge.Reset()
		t.Cleanup(pvcResizeStalledGauge.Reset)
		t.Setenv(EnvCNPGPrimaryResizeRecycleEnabled, "true")

		cr, pvc, pod := makeCNPGResizeRecycleFixture("db", "pg-dry", "pg-dry-1", 2, "pg-dry-1", base, "ENOSPC")
		cs := fake.NewSimpleClientset(pvc, pod)
		polDry := heal.NewPolicy()
		polDry.ConfigureDryRun(true, nil)
		d := probetest.NewDeps(cs, probetest.OpDyn(cr))
		d.Policy = polDry
		probetest.FreezeNow(d, base)
		_ = probetest.Drive(t, t.Context(), d, NewPVCResizeStallGuardCheck(d))
		if _, err := cs.CoreV1().Pods("db").Get(t.Context(), "pg-dry-1", metav1.GetOptions{}); err != nil {
			t.Fatalf("dry-run must preserve CNPG primary pod, got err=%v", err)
		}

		// Cordon node worker-1 -> ScopeNode maintenance hold blocks recycle.
		nodeCordoned := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "worker-1"},
			Spec: corev1.NodeSpec{
				Unschedulable: true,
				Taints: []corev1.Taint{{
					Key:       corev1.TaintNodeUnschedulable,
					Effect:    corev1.TaintEffectNoSchedule,
					TimeAdded: ptrMetaTime(metav1.NewTime(base.Add(-5 * time.Minute))),
				}},
			},
		}
		csMaint := fake.NewSimpleClientset(nodeCordoned, pvc, pod)
		dMaint := probetest.NewDeps(csMaint, probetest.OpDyn(cr))
		probetest.FreezeNow(dMaint, base)
		_ = probetest.Drive(t, t.Context(), dMaint, NewPVCResizeStallGuardCheck(dMaint))
		if _, err := csMaint.CoreV1().Pods("db").Get(t.Context(), "pg-dry-1", metav1.GetOptions{}); err != nil {
			t.Fatalf("maintenance hold must preserve CNPG primary pod, got err=%v", err)
		}

		// ScopeAny: cordoned standby node (different from primary pod's node) also blocks primary recycle!
		nodeStandbyCordoned := nodeCordoned.DeepCopy()
		nodeStandbyCordoned.Name = "standby-node"
		podOnW1 := pod.DeepCopy()
		podOnW1.Spec.NodeName = "worker-uncordoned"
		csScopeAny := fake.NewSimpleClientset(nodeStandbyCordoned, pvc, podOnW1)
		dScopeAny := probetest.NewDeps(csScopeAny, probetest.OpDyn(cr))
		probetest.FreezeNow(dScopeAny, base)
		_ = probetest.Drive(t, t.Context(), dScopeAny, NewPVCResizeStallGuardCheck(dScopeAny))
		if _, err := csScopeAny.CoreV1().Pods("db").Get(t.Context(), "pg-dry-1", metav1.GetOptions{}); err != nil {
			t.Fatalf("ScopeAny must block CNPG primary recycle when another node is cordoned, got err=%v", err)
		}

		// Non-empty cnpg.io/fencedInstances OR Cluster self-heal="false" also block recycle!
		crFenced := cr.DeepCopy()
		crFenced.SetAnnotations(map[string]string{"cnpg.io/fencedInstances": `["pg-dry-2"]`})
		csFenced := fake.NewSimpleClientset(pvc, pod)
		dFenced := probetest.NewDeps(csFenced, probetest.OpDyn(crFenced))
		probetest.FreezeNow(dFenced, base)
		_ = probetest.Drive(t, t.Context(), dFenced, NewPVCResizeStallGuardCheck(dFenced))
		if _, err := csFenced.CoreV1().Pods("db").Get(t.Context(), "pg-dry-1", metav1.GetOptions{}); err != nil {
			t.Fatalf("non-empty fencedInstances must block CNPG primary recycle, got err=%v", err)
		}

		crSelfHealFalse := cr.DeepCopy()
		crSelfHealFalse.SetAnnotations(map[string]string{"passiontech.dev/self-heal": "false"})
		csOptOut := fake.NewSimpleClientset(pvc, pod)
		dOptOut := probetest.NewDeps(csOptOut, probetest.OpDyn(crSelfHealFalse))
		probetest.FreezeNow(dOptOut, base)
		_ = probetest.Drive(t, t.Context(), dOptOut, NewPVCResizeStallGuardCheck(dOptOut))
		if _, err := csOptOut.CoreV1().Pods("db").Get(t.Context(), "pg-dry-1", metav1.GetOptions{}); err != nil {
			t.Fatalf("passiontech.dev/self-heal=false on CNPG Cluster must block primary recycle, got err=%v", err)
		}
	})

	t.Run("currentPrimary empty with targetPrimary set blocks recycle despite primary pod label", func(t *testing.T) {
		pvcResizeStalledGauge.Reset()
		t.Cleanup(pvcResizeStalledGauge.Reset)
		t.Setenv(EnvCNPGPrimaryResizeRecycleEnabled, "true")

		for _, tc := range []struct {
			name       string
			tgtPrimary string
		}{
			{name: "targetPrimary set during failover", tgtPrimary: "pg-failover-2"},
			{name: "targetPrimary empty (no elected primary)", tgtPrimary: ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cr, pvc, pod := makeCNPGResizeRecycleFixture("db", "pg-failover", "pg-failover-1", 2, "", base, "ENOSPC")
				_ = unstructured.SetNestedField(cr.Object, tc.tgtPrimary, "status", "targetPrimary")
				pod.Labels["role"] = "primary"
				pod.Labels["cnpg.io/instanceRole"] = "primary"

				cs := fake.NewSimpleClientset(pvc, pod)
				var deletes atomic.Int32
				cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
					deletes.Add(1)
					return false, nil, nil
				})
				d := probetest.NewDeps(cs, probetest.OpDyn(cr))
				pol := heal.NewPolicy()
				pol.ConfigureBudget(10, 48*time.Hour)
				d.Policy = pol
				probetest.FreezeNow(d, base)

				_ = probetest.Drive(t, t.Context(), d, NewPVCResizeStallGuardCheck(d))
				if deletes.Load() != 0 {
					t.Fatalf("empty currentPrimary (%s) must block recycle even with primary pod label, got %d deletes", tc.name, deletes.Load())
				}
				if _, err := cs.CoreV1().Pods("db").Get(t.Context(), "pg-failover-1", metav1.GetOptions{}); err != nil {
					t.Fatalf("pod must survive when currentPrimary is empty: %v", err)
				}
			})
		}
	})
}

func ptrMetaTime(t metav1.Time) *metav1.Time { return &t }
