// volumesnapshot_lifecycle_guard_test.go — table-driven unit and probetest
// coverage for volumesnapshot-lifecycle-guard (R6-K2).
package pvc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func makeVSObj(ns, name string, createdAt *time.Time, deletedAt *time.Time, finalizers []any, ready bool, statusErr any) *unstructured.Unstructured {
	metaMap := map[string]any{
		"namespace": ns,
		"name":      name,
		"uid":       string("uid-" + ns + "-" + name),
	}
	if createdAt != nil {
		metaMap["creationTimestamp"] = createdAt.UTC().Format(time.RFC3339)
	}
	if deletedAt != nil {
		metaMap["deletionTimestamp"] = deletedAt.UTC().Format(time.RFC3339)
	}
	if len(finalizers) > 0 {
		metaMap["finalizers"] = finalizers
	}
	status := map[string]any{"readyToUse": ready}
	if statusErr != nil {
		status["error"] = statusErr
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "snapshot.storage.k8s.io/v1",
		"kind":       "VolumeSnapshot",
		"metadata":   metaMap,
		"status":     status,
	}}
}

func makeVSCObj(name string, createdAt *time.Time, deletedAt *time.Time, finalizers []any, ready bool, statusErr any) *unstructured.Unstructured {
	metaMap := map[string]any{
		"name": name,
		"uid":  string("uid-vsc-" + name),
	}
	if createdAt != nil {
		metaMap["creationTimestamp"] = createdAt.UTC().Format(time.RFC3339)
	}
	if deletedAt != nil {
		metaMap["deletionTimestamp"] = deletedAt.UTC().Format(time.RFC3339)
	}
	if len(finalizers) > 0 {
		metaMap["finalizers"] = finalizers
	}
	status := map[string]any{"readyToUse": ready}
	if statusErr != nil {
		status["error"] = statusErr
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "snapshot.storage.k8s.io/v1",
		"kind":       "VolumeSnapshotContent",
		"metadata":   metaMap,
		"status":     status,
	}}
}

func makeSnapCtrlPod(ns, name, uid string, ready bool, age time.Duration, now time.Time, labels map[string]string, image string) *corev1.Pod {
	readyStatus := corev1.ConditionFalse
	if ready {
		readyStatus = corev1.ConditionTrue
	}
	ctrlTrue := true
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			UID:               types.UID(uid),
			Labels:            labels,
			CreationTimestamp: metav1.NewTime(now.Add(-age)),
			OwnerReferences: []metav1.OwnerReference{{
				Kind:       "ReplicaSet",
				Name:       "snap-ctrl-rs",
				UID:        "rs-uid",
				Controller: &ctrlTrue,
			}},
		},
		Spec: corev1.PodSpec{
			NodeName:   "worker-1",
			Containers: []corev1.Container{{Name: "ctrl", Image: image}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			Conditions: []corev1.PodCondition{{
				Type:   corev1.PodReady,
				Status: readyStatus,
			}},
		},
	}
}

func TestVolumeSnapshotLifecycleRequireDyn(t *testing.T) {
	volumeSnapshotStuckGauge.Reset()
	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewVolumeSnapshotLifecycleGuardCheck(p).(*volumeSnapshotLifecycleGuardCheck)
	chk.Dyn = nil

	res := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if res.Pass || res.Infra == nil {
		t.Fatalf("RequireDyn with Dyn=nil = %+v, want Pass=false Infra!=nil", res)
	}
}

func TestVolumeSnapshotLifecycleCRDAbsentAutoSkip(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{
			name: "404 NotFound",
			err:  apierrors.NewNotFound(schema.GroupResource{Group: "snapshot.storage.k8s.io", Resource: "volumesnapshots"}, ""),
		},
		{
			name: "NoResourceMatchError",
			err:  &meta.NoResourceMatchError{PartialResource: schema.GroupVersionResource{Group: "snapshot.storage.k8s.io", Version: "v1", Resource: "volumesnapshots"}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			volumeSnapshotStuckGauge.Reset()
			cs := fake.NewSimpleClientset()
			cs.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, errors.New("AllPods must not be called when snapshot CRDs are absent")
			})
			dyn := probetest.OpDyn()
			dyn.PrependReactor("list", "volumesnapshots", func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, tc.err
			})
			dyn.PrependReactor("list", "volumesnapshotcontents", func(k8stesting.Action) (bool, runtime.Object, error) {
				return true, nil, tc.err
			})

			p := probetest.NewDeps(cs, dyn)
			chk := NewVolumeSnapshotLifecycleGuardCheck(p).(*volumeSnapshotLifecycleGuardCheck)
			res := probetest.Drive(t, t.Context(), chk.Deps, chk)
			if !res.Pass || res.Infra != nil {
				t.Fatalf("CRD absent Run = %+v, want Pass=true Infra=nil", res)
			}
		})
	}
}

func TestVolumeSnapshotLifecycle403ForbiddenGraceful(t *testing.T) {
	volumeSnapshotStuckGauge.Reset()
	now := time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)
	old := now.Add(-30 * time.Minute)

	cs := fake.NewSimpleClientset()
	dyn := probetest.OpDyn(makeVSObj("apps", "snap-stuck", &old, nil, nil, false, nil))
	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, now)
	chk := NewVolumeSnapshotLifecycleGuardCheck(p).(*volumeSnapshotLifecycleGuardCheck)

	res1 := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if res1.Pass {
		t.Fatal("expected initial stuck snapshot to FAIL")
	}

	// Next sweep gets 403 Forbidden -> must pass with Infra=nil and carry held tuple.
	dyn403 := probetest.OpDyn()
	dyn403.PrependReactor("list", "volumesnapshots", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "snapshot.storage.k8s.io", Resource: "volumesnapshots"}, "", errors.New("forbidden"))
	})
	chk.Dyn = dyn403
	before := probetest.CounterSnapshot(t, p.Name)
	res2 := probetest.Drive(t, t.Context(), chk.Deps, chk)
	probetest.AssertCounterDelta(t, p.Name, before, 0)
	if res2.Pass || res2.Infra != nil || res2.Why == "" {
		t.Fatalf("403 Run with held tuple = %+v, want Pass=false Why!=empty Infra=nil", res2)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_volumesnapshot_stuck",
		map[string]string{"kind": "VolumeSnapshot", "namespace": "apps", "name": "snap-stuck", "reason": vsReasonNotReady}); !ok || v != 1 {
		t.Fatalf("expected carried gauge series on 403, got v=%v ok=%v", v, ok)
	}
}

func TestVolumeSnapshotLifecycleDetectionAndRecovery(t *testing.T) {
	now := time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)
	old := now.Add(-30 * time.Minute)
	fresh := now.Add(-5 * time.Minute)

	cases := []struct {
		name       string
		objs       []runtime.Object
		wantPass   bool
		wantKind   string
		wantNS     string
		wantObj    string
		wantReason string
	}{
		{
			name:     "healthy ready VolumeSnapshot and VolumeSnapshotContent",
			objs:     []runtime.Object{makeVSObj("apps", "ok-vs", &old, nil, nil, true, nil), makeVSCObj("ok-vsc", &old, nil, nil, true, nil)},
			wantPass: true,
		},
		{
			name:     "fresh VolumeSnapshot under 15m passes",
			objs:     []runtime.Object{makeVSObj("apps", "fresh-vs", &fresh, nil, nil, false, nil)},
			wantPass: true,
		},
		{
			name:     "terminating VolumeSnapshot without finalizers ignored",
			objs:     []runtime.Object{makeVSObj("apps", "no-fin", &old, &old, nil, false, nil)},
			wantPass: true,
		},
		{
			name:       "non-terminating VolumeSnapshot not_ready",
			objs:       []runtime.Object{makeVSObj("apps", "stuck-vs", &old, nil, nil, false, nil)},
			wantPass:   false,
			wantKind:   "VolumeSnapshot",
			wantNS:     "apps",
			wantObj:    "stuck-vs",
			wantReason: vsReasonNotReady,
		},
		{
			name:       "non-terminating VolumeSnapshot status_error map",
			objs:       []runtime.Object{makeVSObj("apps", "err-vs", &old, nil, nil, false, map[string]any{"message": "csi timeout"})},
			wantPass:   false,
			wantKind:   "VolumeSnapshot",
			wantNS:     "apps",
			wantObj:    "err-vs",
			wantReason: vsReasonStatusError,
		},
		{
			name:       "non-terminating VolumeSnapshotContent not_ready",
			objs:       []runtime.Object{makeVSCObj("stuck-vsc", &old, nil, nil, false, nil)},
			wantPass:   false,
			wantKind:   "VolumeSnapshotContent",
			wantNS:     "",
			wantObj:    "stuck-vsc",
			wantReason: vsReasonNotReady,
		},
		{
			name:       "terminating VolumeSnapshot overdue with finalizer",
			objs:       []runtime.Object{makeVSObj("apps", "term-vs", &old, &old, []any{"snapshot.storage.kubernetes.io/volumesnapshot-as-source-protection"}, false, nil)},
			wantPass:   false,
			wantKind:   "VolumeSnapshot",
			wantNS:     "apps",
			wantObj:    "term-vs",
			wantReason: vsReasonTerminatingStuck,
		},
		{
			name:       "terminating VolumeSnapshotContent overdue with finalizer",
			objs:       []runtime.Object{makeVSCObj("term-vsc", &old, &old, []any{"snapshot.storage.kubernetes.io/volumesnapshotcontent-bound-protection"}, false, nil)},
			wantPass:   false,
			wantKind:   "VolumeSnapshotContent",
			wantNS:     "",
			wantObj:    "term-vsc",
			wantReason: vsReasonTerminatingStuck,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			volumeSnapshotStuckGauge.Reset()
			cs := fake.NewSimpleClientset()
			if tc.wantPass {
				cs.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
					return true, nil, errors.New("AllPods must not be called when no stuck snapshots exist")
				})
			}
			dyn := probetest.OpDyn(tc.objs...)
			p := probetest.NewDeps(cs, dyn)
			chkPVolumeSnapshotLifecycleGuardCheck := NewVolumeSnapshotLifecycleGuardCheck(p).(*volumeSnapshotLifecycleGuardCheck)
			probetest.FreezeNow(p, now)
			chk := chkPVolumeSnapshotLifecycleGuardCheck
			res := probetest.Drive(t, t.Context(), chk.Deps, chk)
			if res.Pass != tc.wantPass || res.Infra != nil {
				t.Fatalf("Run = %+v, want Pass=%v Infra=nil", res, tc.wantPass)
			}
			if !tc.wantPass {
				v, ok := testutil.GaugeSeriesValue(t, "node_automation_volumesnapshot_stuck",
					map[string]string{"kind": tc.wantKind, "namespace": tc.wantNS, "name": tc.wantObj, "reason": tc.wantReason})
				if !ok || v != 1 {
					t.Fatalf("stuck gauge = (%v,%v), want (1,true)", v, ok)
				}
			}
		})
	}

	t.Run("recovery prunes gauge and zero creationTimestamp uses firstSeen fallback", func(t *testing.T) {
		volumeSnapshotStuckGauge.Reset()
		cs := fake.NewSimpleClientset()
		dyn := probetest.OpDyn(makeVSObj("apps", "no-ct", nil, nil, nil, false, nil))
		p := probetest.NewDeps(cs, dyn)
		chkPVolumeSnapshotLifecycleGuardCheck := NewVolumeSnapshotLifecycleGuardCheck(p).(*volumeSnapshotLifecycleGuardCheck)
		chk := chkPVolumeSnapshotLifecycleGuardCheck
		// T=0: stamps firstSeen, passes.
		probetest.FreezeNow(p, now)
		sctx1 := probetest.SweepCtx(t.Context(), chk.Deps)
		if res := chk.Run(sctx1); !res.Pass {
			t.Fatalf("T=0 Run = %+v, want Pass", res)
		}
		probetest.VerifySweep(sctx1)

		// T+16m: firstSeen threshold crossed -> FAIL.
		probetest.FreezeNow(p, now.Add(16*time.Minute))
		sctx2 := probetest.SweepCtx(t.Context(), chk.Deps)
		if res := chk.Run(sctx2); res.Pass {
			t.Fatal("T+16m Run must FAIL")
		}
		probetest.VerifySweep(sctx2)

		// Snapshot becomes ready -> PASS and gauge pruned.
		chk.Dyn = probetest.OpDyn(makeVSObj("apps", "no-ct", nil, nil, nil, true, nil))
		sctx3 := probetest.SweepCtx(t.Context(), chk.Deps)
		if res := chk.Run(sctx3); !res.Pass {
			t.Fatalf("recovered Run = %+v, want Pass", res)
		}
		probetest.VerifySweep(sctx3)
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_volumesnapshot_stuck",
			map[string]string{"kind": "VolumeSnapshot", "namespace": "apps", "name": "no-ct", "reason": vsReasonNotReady}); ok {
			t.Fatal("recovered VolumeSnapshot gauge series was not pruned")
		}
	})
}

func TestVolumeSnapshotLifecycleControllerBounceAndEventDedup(t *testing.T) {
	now := time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC)
	old := now.Add(-30 * time.Minute)

	captureEvictions := func(cs *fake.Clientset, react func(ev *policyv1.Eviction) (bool, error)) *[]string {
		var evicted []string
		cs.PrependReactor("create", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
			if action.GetSubresource() != "eviction" {
				return false, nil, nil
			}
			ev := action.(k8stesting.CreateAction).GetObject().(*policyv1.Eviction)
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

	t.Run("evicts snapshot-controller, excludes webhook, honors cooldown, dedups events", func(t *testing.T) {
		volumeSnapshotStuckGauge.Reset()
		webhookPod := makeSnapCtrlPod("kube-system", "snapshot-validation-webhook-abc", "uid-wh", false, time.Hour, now,
			map[string]string{"app.kubernetes.io/name": "snapshot-controller"}, "registry.k8s.io/sig-storage/snapshot-validation-webhook:v8.0.0")
		ctrlPod := makeSnapCtrlPod("kube-system", "snapshot-controller-0", "uid-ctrl", true, time.Hour, now,
			map[string]string{"app.kubernetes.io/name": "snapshot-controller"}, "registry.k8s.io/sig-storage/snapshot-controller:v8.0.0")

		cs := fake.NewSimpleClientset(webhookPod, ctrlPod)
		evicted := captureEvictions(cs, nil)
		dyn := probetest.OpDyn(makeVSObj("apps", "snap-stuck", &old, nil, nil, false, nil))
		p := probetest.NewDeps(cs, dyn)
		chkPVolumeSnapshotLifecycleGuardCheck := NewVolumeSnapshotLifecycleGuardCheck(p).(*volumeSnapshotLifecycleGuardCheck)
		probetest.FreezeNow(p, now)
		chk := chkPVolumeSnapshotLifecycleGuardCheck
		before := ptestutil.ToFloat64(metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNameVolumeSnapshotLifecycleGuard))
		res1 := probetest.Drive(t, t.Context(), chk.Deps, chk)
		if res1.Pass {
			t.Fatal("expected FAIL")
		}
		if len(*evicted) != 1 || (*evicted)[0] != "kube-system/snapshot-controller-0" {
			t.Fatalf("evicted = %v, want [kube-system/snapshot-controller-0] (webhook must be excluded)", *evicted)
		}
		after := ptestutil.ToFloat64(metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNameVolumeSnapshotLifecycleGuard))
		if after-before != 1 {
			t.Fatalf("ControlPlanePodHealsTotal delta = %v, want 1", after-before)
		}

		evs1, err := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
		if err != nil || len(evs1.Items) != 1 || evs1.Items[0].Reason != volumeSnapshotEventReason {
			t.Fatalf("events = %+v (err=%v), want 1 VolumeSnapshotStuck event", evs1.Items, err)
		}

		// Immediate repeat at +5m: cooldown blocks both controller bounce and duplicate event.
		probetest.FreezeNow(p, now.Add(5*time.Minute))
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)
		if len(*evicted) != 1 {
			t.Fatalf("expected cooldown to block second eviction, got %v", *evicted)
		}
		evs2, _ := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
		if len(evs2.Items) != 1 {
			t.Fatalf("expected cooldown to dedup Warning Event, got %d", len(evs2.Items))
		}
	})

	t.Run("maintenance hold skips bounce and PDB 429 refunds grant", func(t *testing.T) {
		volumeSnapshotStuckGauge.Reset()
		ctrlPod := makeSnapCtrlPod("kube-system", "csi-snapshot-controller-0", "uid-ctrl-hold", true, time.Hour, now,
			map[string]string{"app": "csi-snapshot-controller"}, "snapshot-controller:v8.0.0")
		csHold := fake.NewSimpleClientset(
			&appsv1.DaemonSet{
				ObjectMeta: metav1.ObjectMeta{
					Namespace:   "kube-system",
					Name:        "kured",
					Annotations: map[string]string{"weave.works/kured-node-lock": "upgrade"},
				},
			},
			ctrlPod,
		)
		evHold := captureEvictions(csHold, nil)
		pHold := probetest.NewDeps(csHold, probetest.OpDyn(makeVSObj("apps", "snap-hold", &old, nil, nil, false, nil)))
		probetest.FreezeNow(pHold, now)
		chkHold := NewVolumeSnapshotLifecycleGuardCheck(pHold).(*volumeSnapshotLifecycleGuardCheck)
		_ = probetest.Drive(t, t.Context(), chkHold.Deps, chkHold)
		if len(*evHold) != 0 {
			t.Fatalf("maintenance hold must skip bounce, got %v", *evHold)
		}

		// PDB 429 refunds grant.
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })
		cs429 := fake.NewSimpleClientset(ctrlPod)
		_ = captureEvictions(cs429, func(*policyv1.Eviction) (bool, error) {
			return true, apierrors.NewTooManyRequests("pdb blocked", 0)
		})
		p429 := probetest.NewDeps(cs429, probetest.OpDyn(makeVSObj("apps", "snap-429", &old, nil, nil, false, nil)))
		probetest.FreezeNow(p429, now)
		chk429 := NewVolumeSnapshotLifecycleGuardCheck(p429).(*volumeSnapshotLifecycleGuardCheck)
		beforeHeals := ptestutil.ToFloat64(metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNameVolumeSnapshotLifecycleGuard))
		sctx429 := probetest.SweepCtx(t.Context(), p429)
		_ = chk429.Run(sctx429)
		probetest.VerifySweep(sctx429)
		afterHeals := ptestutil.ToFloat64(metrics.ControlPlanePodHealsTotal.WithLabelValues(CheckNameVolumeSnapshotLifecycleGuard))
		if afterHeals-beforeHeals != 0 {
			t.Fatalf("ControlPlanePodHealsTotal delta = %v, want 0", afterHeals-beforeHeals)
		}

		if proceed, _ := chk429.HealAllowed(sctx429, logr.Discard(), heal.GateOpts{Key: "after-429-refund", Cooldown: time.Minute, Now: now}); !proceed {
			t.Fatal("PDB 429 did not refund heal budget grant")
		}
	})

	t.Run("env knobs resolve minAge and healEnabled", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_VOLUMESNAPSHOT_MIN_AGE", "5m")
		t.Setenv("NODE_AUTOMATION_VOLUMESNAPSHOT_HEAL_ENABLED", "false")
		chk := NewVolumeSnapshotLifecycleGuardCheck(probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())).(*volumeSnapshotLifecycleGuardCheck)
		if chk.minAge != 5*time.Minute || chk.healEnabled {
			t.Fatalf("env knobs = (%v, %v), want (5m, false)", chk.minAge, chk.healEnabled)
		}

		// Invalid/non-positive minAge falls back to 15m.
		t.Setenv("NODE_AUTOMATION_VOLUMESNAPSHOT_MIN_AGE", "-10s")
		chk2 := NewVolumeSnapshotLifecycleGuardCheck(probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())).(*volumeSnapshotLifecycleGuardCheck)
		if chk2.minAge != 15*time.Minute {
			t.Fatalf("fallback minAge = %v, want 15m", chk2.minAge)
		}
	})

	t.Run("tenant_pod_ignored_and_status_error_does_not_evict_ready_controller", func(t *testing.T) {
		volumeSnapshotStuckGauge.Reset()
		// Tenant plants an unready pod masquerading as snapshot-controller; must never be selected or suppress kube-system controller.
		tenantFake := makeSnapCtrlPod("tenant-a", "snapshot-controller-fake", "uid-fake", false, time.Hour, now,
			map[string]string{"app": "snapshot-controller"}, "registry.k8s.io/sig-storage/snapshot-controller:v8.0.0")
		realCtrl := makeSnapCtrlPod("kube-system", "snapshot-controller-0", "uid-real", true, time.Hour, now,
			map[string]string{"app.kubernetes.io/name": "snapshot-controller"}, "registry.k8s.io/sig-storage/snapshot-controller:v8.0.0")

		// 1) Tenant VolumeSnapshot with status.error only -> FAIL metric, NO eviction of Ready controller.
		csErr := fake.NewSimpleClientset(tenantFake, realCtrl)
		evErr := captureEvictions(csErr, nil)
		dynErr := probetest.OpDyn(makeVSObj("tenant-a", "bad-pvc-snap", &old, nil, nil, false, map[string]any{"message": "PVC not found"}))
		pErr := probetest.NewDeps(csErr, dynErr)
		probetest.FreezeNow(pErr, now)
		chkErr := NewVolumeSnapshotLifecycleGuardCheck(pErr).(*volumeSnapshotLifecycleGuardCheck)
		sctxErr := probetest.SweepCtx(t.Context(), chkErr.Deps)
		if res := chkErr.Run(sctxErr); res.Pass {
			t.Fatal("expected FAIL on VolumeSnapshot status_error")
		}
		probetest.VerifySweep(sctxErr)
		if len(*evErr) != 0 {
			t.Fatalf("tenant status_error must not evict Ready snapshot-controller, got %v", *evErr)
		}

		// 2) Genuine not_ready wedge -> evicts kube-system controller, ignoring tenant-a unready spoof pod.
		csWedge := fake.NewSimpleClientset(tenantFake, realCtrl)
		evWedge := captureEvictions(csWedge, nil)
		dynWedge := probetest.OpDyn(makeVSObj("apps", "stuck-vs", &old, nil, nil, false, nil))
		pWedge := probetest.NewDeps(csWedge, dynWedge)
		probetest.FreezeNow(pWedge, now)
		chkWedge := NewVolumeSnapshotLifecycleGuardCheck(pWedge).(*volumeSnapshotLifecycleGuardCheck)
		_ = probetest.Drive(t, t.Context(), chkWedge.Deps, chkWedge)
		if len(*evWedge) != 1 || (*evWedge)[0] != "kube-system/snapshot-controller-0" {
			t.Fatalf("evicted = %v, want [kube-system/snapshot-controller-0] (tenant pod must be ignored)", *evWedge)
		}
	})

	t.Run("volumesnapshot_failed metric (>2h, excludes terminating/ready/<=2h) and 403/404 handling", func(t *testing.T) {
		volumeSnapshotStuckGauge.Reset()
		volumeSnapshotFailedGauge.Reset()
		t.Cleanup(func() {
			volumeSnapshotStuckGauge.Reset()
			volumeSnapshotFailedGauge.Reset()
		})

		tooOld := now.Add(-3 * time.Hour)
		fresh := now.Add(-time.Hour)
		delAt := now.Add(-time.Minute)

		vsFailed := makeVSObj("apps", "vs-failed", &tooOld, nil, nil, false, map[string]any{"message": "snapshot error"})
		vsReadyOK := makeVSObj("apps", "vs-ok", &tooOld, nil, nil, true, nil)
		vsFresh := makeVSObj("apps", "vs-fresh", &fresh, nil, nil, false, nil)
		vsTerm := makeVSObj("apps", "vs-term", &tooOld, &delAt, []any{"snap.finalizer"}, false, nil)

		cs := fake.NewSimpleClientset()
		dyn := probetest.OpDyn(vsFailed, vsReadyOK, vsFresh, vsTerm)
		p := probetest.NewDeps(cs, dyn)
		chkPVolumeSnapshotLifecycleGuardCheck := NewVolumeSnapshotLifecycleGuardCheck(p).(*volumeSnapshotLifecycleGuardCheck)
		probetest.FreezeNow(p, now)
		chk := chkPVolumeSnapshotLifecycleGuardCheck
		res := probetest.Drive(t, t.Context(), chk.Deps, chk)
		if res.Pass {
			t.Fatal("expected FAIL on failed VolumeSnapshot")
		}

		failedSeries := func(snap string) (float64, bool) {
			return testutil.GaugeSeriesValue(t, "node_automation_volumesnapshot_failed",
				map[string]string{"namespace": "apps", "snapshot": snap})
		}
		if v, ok := failedSeries("vs-failed"); !ok || v != 1 {
			t.Fatalf("missing volumesnapshot_failed series for vs-failed: v=%v ok=%v", v, ok)
		}
		for _, skip := range []string{"vs-ok", "vs-fresh", "vs-term"} {
			if _, ok := failedSeries(skip); ok {
				t.Fatalf("%s must not emit volumesnapshot_failed", skip)
			}
		}

		// 403 carries held volumesnapshot_failed series.
		dyn403 := probetest.OpDyn()
		dyn403.PrependReactor("list", "volumesnapshots", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "snapshot.storage.k8s.io", Resource: "volumesnapshots"}, "", errors.New("forbidden"))
		})
		chk.Dyn = dyn403
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)
		if _, ok := failedSeries("vs-failed"); !ok {
			t.Fatal("403 on VolumeSnapshot must carry held vs-failed series")
		}

		// 404 (CRD absent) prunes stale volumesnapshot_failed series.
		dyn404 := probetest.OpDyn()
		dyn404.PrependReactor("list", "volumesnapshots", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "snapshot.storage.k8s.io", Resource: "volumesnapshots"}, "")
		})
		chk.Dyn = dyn404
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)
		if _, ok := failedSeries("vs-failed"); ok {
			t.Fatal("404 on VolumeSnapshot must prune stale vs-failed series")
		}
	})

	t.Run("eviction error refunds target breaker instead of swallowing failure", func(t *testing.T) {
		volumeSnapshotStuckGauge.Reset()
		volumeSnapshotFailedGauge.Reset()
		t.Cleanup(func() {
			volumeSnapshotStuckGauge.Reset()
			volumeSnapshotFailedGauge.Reset()
		})

		old := now.Add(-45 * time.Minute)
		ctrlPod := makeSnapCtrlPod("kube-system", "snapshot-controller-0", "uid-ctrl-err", false, time.Hour, now,
			map[string]string{"app": "snapshot-controller"}, "registry.k8s.io/sig-storage/snapshot-controller:v8.0.0")
		cs := fake.NewSimpleClientset(ctrlPod)
		failFirst := true
		evicted := captureEvictions(cs, func(ev *policyv1.Eviction) (bool, error) {
			if failFirst {
				failFirst = false
				return true, apierrors.NewForbidden(corev1.Resource("pods"), ev.Name, errors.New("forbidden"))
			}
			return false, nil
		})
		dyn := probetest.OpDyn(makeVSObj("apps", "stuck-vs", &old, nil, nil, false, nil))
		heal.ConfigureTargetBreaker(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureTargetBreaker(0, 0) })

		p := probetest.NewDeps(cs, dyn)
		chkPVolumeSnapshotLifecycleGuardCheck := NewVolumeSnapshotLifecycleGuardCheck(p).(*volumeSnapshotLifecycleGuardCheck)
		p.Name = "test-vs-403"
		probetest.FreezeNow(p, now)
		chk := chkPVolumeSnapshotLifecycleGuardCheck
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })
		errBefore := probetest.CounterSnapshot(t, p.Name)

		sctx1 := probetest.SweepCtx(t.Context(), chk.Deps)
		_ = chk.Run(sctx1)
		if len(*evicted) != 0 {
			t.Fatalf("expected 0 evictions on 403, got %v", *evicted)
		}
		probetest.AssertCounterDelta(t, p.Name, errBefore, 0)
		if !kube.TryReserveWorkloadDisruption(sctx1, ctrlPod) {
			t.Fatal("403 Forbidden eviction must release workload disruption slot")
		}
		probetest.VerifySweep(sctx1)
		if proceed, _ := chk.HealAllowed(sctx1, logr.Discard(), heal.GateOpts{Key: "after-403-refund", Cooldown: time.Minute, Now: now}); !proceed {
			t.Fatal("403 Forbidden eviction must refund heal budget grant")
		}
		// Re-arm budget consumed by the assertion above before testing retry eviction.
		heal.ConfigureBudget(1, time.Hour)

		// With target breaker limit=1, refunded target grant allows eviction on next sweep.
		probetest.FreezeNow(p, now.Add(31*time.Minute))
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)
		if len(*evicted) != 1 || (*evicted)[0] != "kube-system/snapshot-controller-0" {
			t.Fatalf("expected refunded target breaker to allow retry eviction, got %v", *evicted)
		}
	})

	t.Run("bound uploading VolumeSnapshot never increments wedgeCount or bounces controller", func(t *testing.T) {
		volumeSnapshotStuckGauge.Reset()
		volumeSnapshotFailedGauge.Reset()
		t.Cleanup(func() {
			volumeSnapshotStuckGauge.Reset()
			volumeSnapshotFailedGauge.Reset()
		})

		old := now.Add(-2 * time.Hour) // long upload in progress
		ctrlPod := makeSnapCtrlPod("kube-system", "snapshot-controller-0", "uid-ctrl-upload", true, time.Hour, now,
			map[string]string{"app": "snapshot-controller"}, "registry.k8s.io/sig-storage/snapshot-controller:v8.0.0")
		cs := fake.NewSimpleClientset(ctrlPod)
		evicted := captureEvictions(cs, nil)

		vsUploading := makeVSObj("apps", "big-db-snap", &old, nil, nil, false, nil)
		_ = unstructured.SetNestedField(vsUploading.Object, "snapcontent-big-db", "status", "boundVolumeSnapshotContentName")
		vscHealthy := makeVSCObj("snapcontent-big-db", &old, nil, nil, false, nil)

		dyn := probetest.OpDyn(vsUploading, vscHealthy)
		p := probetest.NewDeps(cs, dyn)
		chkPVolumeSnapshotLifecycleGuardCheck := NewVolumeSnapshotLifecycleGuardCheck(p).(*volumeSnapshotLifecycleGuardCheck)
		probetest.FreezeNow(p, now)
		chk := chkPVolumeSnapshotLifecycleGuardCheck
		res := probetest.Drive(t, t.Context(), chk.Deps, chk)
		if res.Pass {
			t.Fatalf("expected still-not-ready snapshot to emit stuck gauge (Fail), got Pass")
		}
		if len(*evicted) != 0 {
			t.Fatalf("legitimately uploading bound VolumeSnapshot with healthy VSC must NOT bounce snapshot-controller, got evictions=%v", *evicted)
		}
	})

	t.Run("terminating_stuck >=30m and unbound missing VSC >=15m bounce Ready controller", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			obj       *unstructured.Unstructured
			wantEvict int
		}{
			{
				name:      "terminating_stuck 20m (<30m) does not bounce controller",
				obj:       makeVSObj("apps", "vs-term-20m", ptrTime(now.Add(-time.Hour)), ptrTime(now.Add(-20*time.Minute)), []any{"snapshot.storage.kubernetes.io/volumesnapshot-as-source-protection"}, false, nil),
				wantEvict: 0,
			},
			{
				name:      "terminating_stuck 35m (>=30m) bounces controller",
				obj:       makeVSObj("apps", "vs-term-35m", ptrTime(now.Add(-time.Hour)), ptrTime(now.Add(-35*time.Minute)), []any{"snapshot.storage.kubernetes.io/volumesnapshot-as-source-protection"}, false, nil),
				wantEvict: 1,
			},
			{
				name:      "unbound missing VSC 20m (>=15m) bounces controller",
				obj:       makeVSObj("apps", "vs-unbound-20m", ptrTime(now.Add(-20*time.Minute)), nil, nil, false, nil),
				wantEvict: 1,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				volumeSnapshotStuckGauge.Reset()
				volumeSnapshotFailedGauge.Reset()
				ctrlPod := makeSnapCtrlPod("kube-system", "snapshot-controller-0", "uid-ctrl-"+tc.name, true, time.Hour, now,
					map[string]string{"app": "snapshot-controller"}, "registry.k8s.io/sig-storage/snapshot-controller:v8.0.0")
				cs := fake.NewSimpleClientset(ctrlPod)
				evicted := captureEvictions(cs, nil)
				dyn := probetest.OpDyn(tc.obj)
				p := probetest.NewDeps(cs, dyn)
				chkPVolumeSnapshotLifecycleGuardCheck := NewVolumeSnapshotLifecycleGuardCheck(p).(*volumeSnapshotLifecycleGuardCheck)
				probetest.FreezeNow(p, now)
				chk := chkPVolumeSnapshotLifecycleGuardCheck
				_ = probetest.Drive(t, t.Context(), chk.Deps, chk)
				if len(*evicted) != tc.wantEvict {
					t.Fatalf("%s: evictions = %v, want %d", tc.name, *evicted, tc.wantEvict)
				}
			})
		}
	})
}

func ptrTime(t time.Time) *time.Time { return &t }

func TestVolumeSnapshotLifecycleG9OrphanRetainObserveOnly(t *testing.T) {
	t.Cleanup(func() {
		volumeSnapshotStuckGauge.Reset()
		volumeSnapshotFailedGauge.Reset()
		volumeSnapshotOrphanRetainGauge.Reset()
	})

	base := time.Date(2026, 12, 6, 20, 0, 0, 0, time.UTC)
	var escMu sync.Mutex
	var escEvts []heal.EscalationEvent
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if json.NewDecoder(r.Body).Decode(&ev) == nil {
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

	makeRetainVSC := func(name, policy, refNS, refName string) *unstructured.Unstructured {
		vsc := makeVSCObj(name, ptrTime(base.Add(-48*time.Hour)), nil, nil, true, nil)
		_ = unstructured.SetNestedField(vsc.Object, policy, "spec", "deletionPolicy")
		_ = unstructured.SetNestedField(vsc.Object, refNS, "spec", "volumeSnapshotRef", "namespace")
		_ = unstructured.SetNestedField(vsc.Object, refName, "spec", "volumeSnapshotRef", "name")
		return vsc
	}

	vscOrphanRetain := makeRetainVSC("vsc-orphan-retain", "Retain", "apps", "deleted-snap")
	vscLiveRetain := makeRetainVSC("vsc-live-retain", "Retain", "apps", "live-snap")
	vscDeletePolicy := makeRetainVSC("vsc-delete-policy", "Delete", "apps", "deleted-snap-2")
	vsLive := makeVSObj("apps", "live-snap", ptrTime(base.Add(-48*time.Hour)), nil, nil, true, nil)

	dyn := probetest.OpDyn(vscOrphanRetain, vscLiveRetain, vscDeletePolicy, vsLive)
	var mutatingCalls atomic.Int32
	for _, verb := range []string{"create", "update", "patch", "delete"} {
		v := verb
		dyn.PrependReactor(v, "*", func(k8stesting.Action) (bool, runtime.Object, error) {
			mutatingCalls.Add(1)
			return false, nil, nil
		})
	}
	ctrlPod := makeSnapCtrlPod("kube-system", "snapshot-controller-0", "uid-ctrl-g9", true, time.Hour, base,
		map[string]string{"app": "snapshot-controller"}, "registry.k8s.io/sig-storage/snapshot-controller:v8.0.0")
	cs := fake.NewSimpleClientset(ctrlPod)
	for _, verb := range []string{"create", "update", "patch", "delete"} {
		v := verb
		cs.PrependReactor(v, "*", func(act k8stesting.Action) (bool, runtime.Object, error) {
			if act.GetResource().Resource == "events" {
				return false, nil, nil
			}
			mutatingCalls.Add(1)
			return false, nil, nil
		})
	}

	d := probetest.NewDeps(cs, dyn)
	d.Policy = pol
	chk := NewVolumeSnapshotLifecycleGuardCheck(d)

	// Sweep 1 at base: arms >24h orphan Retain clock without firing yet.
	probetest.FreezeNow(d, base)
	res1 := probetest.Drive(t, t.Context(), d, chk)
	if !res1.Pass {
		t.Fatalf("orphan Retain <=24h must pass while arming, got %+v", res1)
	}

	// Sweep 2 at +25h (>24h): emits posture gauge + finding + escalation with ZERO mutations or controller evictions!
	probetest.FreezeNow(d, base.Add(25*time.Hour))
	res2 := probetest.Drive(t, t.Context(), d, chk)
	if res2.Pass || !strings.Contains(res2.Why, "vsc-orphan-retain") {
		t.Fatalf("expected FAIL mentioning vsc-orphan-retain >24h, got %+v", res2)
	}
	if mutatingCalls.Load() != 0 {
		t.Fatalf("orphan Retain audit must perform 0 mutations/evictions, got mutations=%d", mutatingCalls.Load())
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_volumesnapshot_content_orphan_retain_risk", map[string]string{
		"content": "vsc-orphan-retain", "snapshot_namespace": "apps", "snapshot_name": "deleted-snap",
	}); !ok || v != 1 {
		t.Fatalf("orphan Retain gauge = (%v, %v), want (1, true)", v, ok)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_volumesnapshot_content_orphan_retain_risk", map[string]string{
		"content": "vsc-live-retain", "snapshot_namespace": "apps", "snapshot_name": "live-snap",
	}); ok {
		t.Fatal("vsc-live-retain with existing VolumeSnapshot must not fire")
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_volumesnapshot_content_orphan_retain_risk", map[string]string{
		"content": "vsc-delete-policy", "snapshot_namespace": "apps", "snapshot_name": "deleted-snap-2",
	}); ok {
		t.Fatal("vsc-delete-policy must not trigger Retain-only orphan audit")
	}

	pol.ShutdownEscalation(context.Background())
	escMu.Lock()
	if len(escEvts) != 1 || escEvts[0].TargetName != "vsc-orphan-retain" {
		escMu.Unlock()
		t.Fatalf("expected 1 escalation for vsc-orphan-retain, got %+v", escEvts)
	}
	escMu.Unlock()

	// Sweep 3 at +26h with 403 on volumesnapshotcontents: carries gauge=1 AND Pass=false, Infra=nil!
	dyn403 := probetest.OpDyn()
	dyn403.PrependReactor("list", "volumesnapshotcontents", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "snapshot.storage.k8s.io", Resource: "volumesnapshotcontents"}, "", context.DeadlineExceeded)
	})
	chk.(*volumeSnapshotLifecycleGuardCheck).Deps.Dyn = dyn403
	probetest.FreezeNow(d, base.Add(26*time.Hour))
	res403 := probetest.Drive(t, t.Context(), d, chk)
	if res403.Pass || res403.Infra != nil {
		t.Fatalf("403 with held orphan Retain VSC must return Pass=false Infra=nil, got %+v", res403)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_volumesnapshot_content_orphan_retain_risk", map[string]string{
		"content": "vsc-orphan-retain", "snapshot_namespace": "apps", "snapshot_name": "deleted-snap",
	}); !ok || v != 1 {
		t.Fatalf("403 carry orphan Retain gauge = (%v, %v), want (1, true)", v, ok)
	}

	// Sweep 4 at +27h with 404 CRD-absent: prunes orphanRetainSeen & deletes stale gauge (Pass=true)!
	dyn404 := probetest.OpDyn()
	dyn404.PrependReactor("list", "volumesnapshotcontents", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "snapshot.storage.k8s.io", Resource: "volumesnapshotcontents"}, "")
	})
	chk.(*volumeSnapshotLifecycleGuardCheck).Deps.Dyn = dyn404
	probetest.FreezeNow(d, base.Add(27*time.Hour))
	res404 := probetest.Drive(t, t.Context(), d, chk)
	if !res404.Pass || res404.Infra != nil {
		t.Fatalf("404 CRD-absent must pass cleanly and prune orphan Retain gauge, got %+v", res404)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_volumesnapshot_content_orphan_retain_risk", map[string]string{
		"content": "vsc-orphan-retain", "snapshot_namespace": "apps", "snapshot_name": "deleted-snap",
	}); ok {
		t.Fatal("404 CRD-absent must prune stale orphan Retain gauge")
	}
}
