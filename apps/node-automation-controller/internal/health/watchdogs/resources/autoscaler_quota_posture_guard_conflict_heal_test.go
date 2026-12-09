package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	autoscalingv2 "k8s.io/api/autoscaling/v2"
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
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func conflictCPUHPA(ns, name, targetKind, targetName string) *autoscalingv2.HorizontalPodAutoscaler {
	return &autoscalingv2.HorizontalPodAutoscaler{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID("uid-hpa-" + name)},
		Spec: autoscalingv2.HorizontalPodAutoscalerSpec{
			ScaleTargetRef: autoscalingv2.CrossVersionObjectReference{
				APIVersion: "apps/v1", Kind: targetKind, Name: targetName,
			},
			MinReplicas: ptr.To(int32(2)),
			MaxReplicas: 10,
			Metrics: []autoscalingv2.MetricSpec{{
				Type: autoscalingv2.ResourceMetricSourceType,
				Resource: &autoscalingv2.ResourceMetricSource{
					Name: corev1.ResourceCPU,
				},
			}},
		},
	}
}

func flappingScaleEvents(ns, deployName, rsName string, now time.Time) []runtime.Object {
	// 8 alternating scale up/down events = 7 flips within trailing 1h.
	out := make([]runtime.Object, 0, 8)
	for i := range 8 {
		msg := fmt.Sprintf("Scaled up replica set %s to 5", rsName)
		if i%2 == 1 {
			msg = fmt.Sprintf("Scaled down replica set %s to 2", rsName)
		}
		out = append(out, &corev1.Event{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: ns,
				Name:      fmt.Sprintf("%s-scale-%d", deployName, i),
			},
			InvolvedObject: corev1.ObjectReference{
				APIVersion: "apps/v1",
				Kind:       "Deployment",
				Namespace:  ns,
				Name:       deployName,
			},
			Reason:        "ScalingReplicaSet",
			Message:       msg,
			LastTimestamp: metav1.NewTime(now.Add(-time.Duration(10-i) * time.Minute)),
		})
	}
	return out
}

func TestAutoscalerVPAConflictFlapHealOptInAndGuards(t *testing.T) {
	autoscalerPostureFlapConflictGauge.Reset()
	t.Cleanup(autoscalerPostureFlapConflictGauge.Reset)
	now := time.Date(2026, 12, 6, 14, 30, 0, 0, time.UTC)

	t.Run("default-off opt-in false only observes and emits flapping conflict gauge", func(t *testing.T) {
		autoscalerPostureFlapConflictGauge.Reset()
		hpa := conflictCPUHPA("apps", "web-hpa", "Deployment", "web")
		vpa := autoscalerPostureTestVPA("apps", "web-vpa", "Auto", "Deployment", "web", nil)
		objs := append([]runtime.Object{hpa}, flappingScaleEvents("apps", "web", "web-abc", now)...)
		cs := fake.NewSimpleClientset(objs...)
		kinds := maps.Clone(testutil.DynListKinds())
		kinds[autoscalerPostureVPAGVR] = "VerticalPodAutoscalerList"
		dyn := testutil.NewFakeDyn(kinds, vpa)

		d := probetest.NewDeps(cs, dyn)
		chk := NewAutoscalerQuotaPostureGuardCheck(d)
		probetest.FreezeNow(d, now)

		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass {
			t.Fatalf("expected FAIL for VPA+HPA flapping conflict, got %+v", res)
		}
		if m := probetest.FindMetric(t, "node_automation_vpa_hpa_flapping_conflict", map[string]string{
			"namespace": "apps", "vpa": "web-vpa", "target": "Deployment/web", "resources": "cpu",
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected vpa_hpa_flapping_conflict gauge=1, got %v", m)
		}
		gotVPA, _ := dyn.Resource(autoscalerPostureVPAGVR).Namespace("apps").Get(t.Context(), "web-vpa", metav1.GetOptions{})
		mode, _, _ := unstructured.NestedString(gotVPA.Object, "spec", "updatePolicy", "updateMode")
		if mode != "Auto" {
			t.Fatalf("default-off must NOT modify VPA updateMode, got %q", mode)
		}
	})

	t.Run("opt-in enabled patches VPA updateMode to Off with restore anno and escalates", func(t *testing.T) {
		autoscalerPostureFlapConflictGauge.Reset()
		t.Setenv(autoscalerVPAConflictDisableEnv, "true")

		var mu sync.Mutex
		var escalations []heal.EscalationEvent
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer r.Body.Close()
			var ev heal.EscalationEvent
			if err := json.NewDecoder(r.Body).Decode(&ev); err == nil {
				mu.Lock()
				escalations = append(escalations, ev)
				mu.Unlock()
			}
			w.WriteHeader(http.StatusAccepted)
		}))
		defer srv.Close()

		hpa := conflictCPUHPA("apps", "web-hpa", "Deployment", "web")
		vpa := autoscalerPostureTestVPA("apps", "web-vpa", "Recreate", "Deployment", "web", nil)
		objs := append([]runtime.Object{hpa}, flappingScaleEvents("apps", "web", "web-abc", now)...)
		cs := fake.NewSimpleClientset(objs...)
		kinds := maps.Clone(testutil.DynListKinds())
		kinds[autoscalerPostureVPAGVR] = "VerticalPodAutoscalerList"
		dyn := testutil.NewFakeDyn(kinds, vpa)

		d := probetest.NewDeps(cs, dyn)
		pol := heal.NewPolicy()
		pol.ConfigureBudget(5, time.Hour)
		pol.ConfigureTargetBreaker(3, time.Hour)
		pol.ConfigureFluxConflictLoop(3, time.Hour)
		pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: srv.URL, Cooldown: time.Millisecond})
		d.Policy = pol
		chk := NewAutoscalerQuotaPostureGuardCheck(d)
		probetest.FreezeNow(d, now)

		_ = probetest.Drive(t, t.Context(), d, chk)

		gotVPA, _ := dyn.Resource(autoscalerPostureVPAGVR).Namespace("apps").Get(t.Context(), "web-vpa", metav1.GetOptions{})
		mode, _, _ := unstructured.NestedString(gotVPA.Object, "spec", "updatePolicy", "updateMode")
		if mode != "Off" {
			t.Fatalf("expected VPA updateMode patched to Off, got %q", mode)
		}
		if gotVPA.GetAnnotations()[autoscalerVPAOffPrevModeAnno] != "Recreate" {
			t.Fatalf("expected restore annotation = Recreate, got %+v", gotVPA.GetAnnotations())
		}

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			nEsc := len(escalations)
			mu.Unlock()
			if nEsc >= 1 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(escalations) == 0 || escalations[0].GuardrailReason != "vpa_hpa_flapping_conflict_disabled" {
			t.Fatalf("expected holmesgpt escalation for VPA Off patch, got %+v", escalations)
		}
	})

	t.Run("compacted overlapping Count scaling events correlate with VPA conflict and patch Off", func(t *testing.T) {
		autoscalerPostureFlapConflictGauge.Reset()
		t.Setenv(autoscalerVPAConflictDisableEnv, "true")

		hpa := conflictCPUHPA("apps", "api-hpa", "Deployment", "api")
		vpa := autoscalerPostureTestVPA("apps", "api-vpa", "Auto", "Deployment", "api", nil)
		// Overlapping FirstTimestamp..LastTimestamp intervals with Count=4 -> correlatedScaleFlips >= 6.
		evUp := &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "api-up"},
			InvolvedObject: corev1.ObjectReference{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "apps", Name: "api"},
			Reason:         "ScalingReplicaSet",
			Message:        "Scaled up replica set api-7f8b to 6",
			Count:          4,
			FirstTimestamp: metav1.NewTime(now.Add(-20 * time.Minute)),
			LastTimestamp:  metav1.NewTime(now.Add(-2 * time.Minute)),
		}
		evDown := &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "api-down"},
			InvolvedObject: corev1.ObjectReference{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "apps", Name: "api"},
			Reason:         "ScalingReplicaSet",
			Message:        "Scaled down replica set api-7f8b to 2",
			Count:          4,
			FirstTimestamp: metav1.NewTime(now.Add(-18 * time.Minute)),
			LastTimestamp:  metav1.NewTime(now.Add(-time.Minute)),
		}
		cs := fake.NewSimpleClientset(hpa, evUp, evDown)
		kinds := maps.Clone(testutil.DynListKinds())
		kinds[autoscalerPostureVPAGVR] = "VerticalPodAutoscalerList"
		dyn := testutil.NewFakeDyn(kinds, vpa)

		d := probetest.NewDeps(cs, dyn)
		pol := heal.NewPolicy()
		pol.ConfigureBudget(5, time.Hour)
		pol.ConfigureTargetBreaker(3, time.Hour)
		d.Policy = pol
		chk := NewAutoscalerQuotaPostureGuardCheck(d)
		probetest.FreezeNow(d, now)

		_ = probetest.Drive(t, t.Context(), d, chk)
		gotVPA, _ := dyn.Resource(autoscalerPostureVPAGVR).Namespace("apps").Get(t.Context(), "api-vpa", metav1.GetOptions{})
		mode, _, _ := unstructured.NestedString(gotVPA.Object, "spec", "updatePolicy", "updateMode")
		if mode != "Off" {
			t.Fatalf("compacted Count overlapping scale flaps must trigger VPA updateMode=Off, got %q", mode)
		}
	})

	t.Run("sequential CI rollout and monotonic 1-up+4-down do NOT false-trigger VPA Off, and >=2 VPAs do not mutate snapshot", func(t *testing.T) {
		autoscalerPostureFlapConflictGauge.Reset()
		t.Setenv(autoscalerVPAConflictDisableEnv, "true")

		// 1) Sequential CI rollout across distinct ReplicaSets + 2) Monotonic 1-up + 4-down overlapping burst.
		hpaCI := conflictCPUHPA("apps", "ci-hpa", "Deployment", "ci-app")
		hpaMono := conflictCPUHPA("apps", "mono-hpa", "Deployment", "mono-app")
		vpaCI := autoscalerPostureTestVPA("apps", "z-ci-vpa", "Auto", "Deployment", "ci-app", nil)
		vpaMono := autoscalerPostureTestVPA("apps", "a-mono-vpa", "Auto", "Deployment", "mono-app", nil)

		var evObjs []runtime.Object
		for i := range 8 {
			rs := fmt.Sprintf("ci-app-rs%d", i)
			msg := fmt.Sprintf("Scaled up replica set %s to 3", rs)
			if i%2 == 1 {
				msg = fmt.Sprintf("Scaled down replica set %s-old to 0", rs)
			}
			evObjs = append(evObjs, &corev1.Event{
				ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: fmt.Sprintf("ci-%d", i)},
				InvolvedObject: corev1.ObjectReference{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "apps", Name: "ci-app"},
				Reason:         "ScalingReplicaSet",
				Message:        msg,
				LastTimestamp:  metav1.NewTime(now.Add(-time.Duration(10-i) * time.Minute)),
			})
		}
		evObjs = append(evObjs,
			&corev1.Event{
				ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "mono-up"},
				InvolvedObject: corev1.ObjectReference{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "apps", Name: "mono-app"},
				Reason:         "ScalingReplicaSet",
				Message:        "Scaled up replica set mono-app-1 to 6",
				Count:          1,
				FirstTimestamp: metav1.NewTime(now.Add(-20 * time.Minute)),
				LastTimestamp:  metav1.NewTime(now.Add(-2 * time.Minute)),
			},
			&corev1.Event{
				ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "mono-down"},
				InvolvedObject: corev1.ObjectReference{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "apps", Name: "mono-app"},
				Reason:         "ScalingReplicaSet",
				Message:        "Scaled down replica set mono-app-1 to 2",
				Count:          4,
				FirstTimestamp: metav1.NewTime(now.Add(-18 * time.Minute)),
				LastTimestamp:  metav1.NewTime(now.Add(-time.Minute)),
			},
			hpaCI, hpaMono,
		)

		cs := fake.NewSimpleClientset(evObjs...)
		kinds := maps.Clone(testutil.DynListKinds())
		kinds[autoscalerPostureVPAGVR] = "VerticalPodAutoscalerList"
		// Unsorted order (z-ci-vpa before a-mono-vpa) verifies slices.Clone protects memoized snapshot slice.
		dyn := testutil.NewFakeDyn(kinds, vpaCI, vpaMono)
		d := probetest.NewDeps(cs, dyn)
		chk := NewAutoscalerQuotaPostureGuardCheck(d)
		probetest.FreezeNow(d, now)

		_ = probetest.Drive(t, t.Context(), d, chk)

		for _, vName := range []string{"z-ci-vpa", "a-mono-vpa"} {
			gotVPA, _ := dyn.Resource(autoscalerPostureVPAGVR).Namespace("apps").Get(t.Context(), vName, metav1.GetOptions{})
			mode, _, _ := unstructured.NestedString(gotVPA.Object, "spec", "updatePolicy", "updateMode")
			if mode != "Auto" {
				t.Fatalf("%s must NOT be disabled on CI rollout or monotonic 1-up+4-down, got %q", vName, mode)
			}
		}
	})

	t.Run("respects dry-run and fails graceful on 403 RBAC", func(t *testing.T) {
		autoscalerPostureFlapConflictGauge.Reset()
		t.Setenv(autoscalerVPAConflictDisableEnv, "true")

		hpa := conflictCPUHPA("apps", "web-hpa", "Deployment", "web")
		vpa := autoscalerPostureTestVPA("apps", "web-vpa", "Auto", "Deployment", "web", nil)
		objs := append([]runtime.Object{hpa}, flappingScaleEvents("apps", "web", "web-abc", now)...)
		kinds := maps.Clone(testutil.DynListKinds())
		kinds[autoscalerPostureVPAGVR] = "VerticalPodAutoscalerList"

		// Dry-run blocks patch.
		csDry := fake.NewSimpleClientset(objs...)
		dynDry := testutil.NewFakeDyn(kinds, vpa)
		dDry := probetest.NewDeps(csDry, dynDry)
		polDry := heal.NewPolicy()
		polDry.ConfigureDryRun(false, map[string]bool{CheckNameAutoscalerQuotaPostureGuard: true})
		dDry.Policy = polDry
		chkDry := NewAutoscalerQuotaPostureGuardCheck(dDry)
		probetest.FreezeNow(dDry, now)
		_ = probetest.Drive(t, t.Context(), dDry, chkDry)
		gotDry, _ := dynDry.Resource(autoscalerPostureVPAGVR).Namespace("apps").Get(t.Context(), "web-vpa", metav1.GetOptions{})
		modeDry, _, _ := unstructured.NestedString(gotDry.Object, "spec", "updatePolicy", "updateMode")
		if modeDry != "Auto" {
			t.Fatalf("dry-run must NOT patch VPA updateMode, got %q", modeDry)
		}

		// 403 RBAC patch failure is fail-graceful (Infra == nil).
		cs403 := fake.NewSimpleClientset(objs...)
		dyn403 := testutil.NewFakeDyn(kinds, vpa)
		dyn403.PrependReactor("patch", "verticalpodautoscalers", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: k8smeta.GVRVerticalPodAutoscaler.Group, Resource: "verticalpodautoscalers"}, "web-vpa", errors.New("forbidden"))
		})
		d403 := probetest.NewDeps(cs403, dyn403)
		pol403 := heal.NewPolicy()
		pol403.ConfigureBudget(5, time.Hour)
		d403.Policy = pol403
		chk403 := NewAutoscalerQuotaPostureGuardCheck(d403)
		probetest.FreezeNow(d403, now)
		res403 := probetest.Drive(t, t.Context(), d403, chk403)
		if res403.Infra != nil {
			t.Fatalf("expected nil Infra on 403 RBAC failure, got %+v", res403)
		}
	})

	t.Run("StatefulSet HPA SuccessfulRescale events match VPA target and patch updateMode=Off", func(t *testing.T) {
		autoscalerPostureFlapConflictGauge.Reset()
		t.Setenv(autoscalerVPAConflictDisableEnv, "true")

		hpa := conflictCPUHPA("apps", "db-hpa", "StatefulSet", "db")
		vpa := autoscalerPostureTestVPA("apps", "db-vpa", "Auto", "StatefulSet", "db", nil)

		var objs []runtime.Object
		objs = append(objs, hpa)
		for i := range 8 {
			msg := "New size: 4; reason: cpu resource utilization (percentage of request) above target"
			if i%2 == 1 {
				msg = "New size: 2; reason: All metrics below target"
			}
			objs = append(objs, &corev1.Event{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: "apps",
					Name:      fmt.Sprintf("db-hpa-rescale-%d", i),
				},
				// Leave InvolvedObject.Namespace empty to exercise cmp.Or(ev.InvolvedObject.Namespace, ev.Namespace).
				InvolvedObject: corev1.ObjectReference{
					APIVersion: "autoscaling/v2",
					Kind:       "HorizontalPodAutoscaler",
					Name:       "db-hpa",
				},
				Reason:        "SuccessfulRescale",
				Message:       msg,
				LastTimestamp: metav1.NewTime(now.Add(-time.Duration(10-i) * time.Minute)),
			})
		}

		cs := fake.NewSimpleClientset(objs...)
		kinds := maps.Clone(testutil.DynListKinds())
		kinds[autoscalerPostureVPAGVR] = "VerticalPodAutoscalerList"
		dyn := testutil.NewFakeDyn(kinds, vpa)

		d := probetest.NewDeps(cs, dyn)
		pol := heal.NewPolicy()
		pol.ConfigureBudget(5, time.Hour)
		pol.ConfigureTargetBreaker(3, time.Hour)
		d.Policy = pol
		chk := NewAutoscalerQuotaPostureGuardCheck(d)
		probetest.FreezeNow(d, now)

		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass {
			t.Fatalf("expected FAIL for StatefulSet HPA+VPA SuccessfulRescale flapping, got %+v", res)
		}
		if m := probetest.FindMetric(t, "node_automation_vpa_hpa_flapping_conflict", map[string]string{
			"namespace": "apps", "vpa": "db-vpa", "target": "StatefulSet/db", "resources": "cpu",
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected StatefulSet flapping conflict gauge=1, got %v", m)
		}
		gotVPA, _ := dyn.Resource(autoscalerPostureVPAGVR).Namespace("apps").Get(t.Context(), "db-vpa", metav1.GetOptions{})
		mode, _, _ := unstructured.NestedString(gotVPA.Object, "spec", "updatePolicy", "updateMode")
		if mode != "Off" {
			t.Fatalf("expected StatefulSet VPA updateMode patched to Off, got %q", mode)
		}
	})

	t.Run("L15 VPA Off patch records annotation overlay and invalidates VPA GVR snapshot", func(t *testing.T) {
		autoscalerPostureFlapConflictGauge.Reset()
		t.Setenv(autoscalerVPAConflictDisableEnv, "true")

		hpa := conflictCPUHPA("apps", "ovl-hpa", "Deployment", "ovl")
		vpa := autoscalerPostureTestVPA("apps", "ovl-vpa", "Auto", "Deployment", "ovl", nil)
		objs := append([]runtime.Object{hpa}, flappingScaleEvents("apps", "ovl", "ovl-rs", now)...)
		cs := fake.NewSimpleClientset(objs...)
		kinds := maps.Clone(testutil.DynListKinds())
		kinds[autoscalerPostureVPAGVR] = "VerticalPodAutoscalerList"
		dyn := testutil.NewFakeDyn(kinds, vpa)

		d := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(d, now)
		chk := NewAutoscalerQuotaPostureGuardCheck(d)
		sctx := probetest.SweepCtx(t.Context(), d)

		// Warm VPA snapshot before Drive.
		preVPAs, err := d.AllUnstructured(sctx, autoscalerPostureVPAGVR)
		if err != nil || len(preVPAs) != 1 {
			t.Fatalf("pre-warm VPA snapshot failed: len=%d err=%v", len(preVPAs), err)
		}
		origVPA := &preVPAs[0]

		_ = chk.Run(sctx)
		if got := kube.EffectiveAnno(sctx, origVPA, autoscalerVPAOffPrevModeAnno); got != "Auto" {
			t.Fatalf("L15 expected EffectiveAnno %s=Auto on sweep overlay, got %q", autoscalerVPAOffPrevModeAnno, got)
		}
		postVPAs, err := d.AllUnstructured(sctx, autoscalerPostureVPAGVR)
		if err != nil || len(postVPAs) != 1 {
			t.Fatalf("post-patch VPA snapshot read failed: len=%d err=%v", len(postVPAs), err)
		}
		mode, _, _ := unstructured.NestedString(postVPAs[0].Object, "spec", "updatePolicy", "updateMode")
		if mode != "Off" {
			t.Fatalf("L15 expected invalidated VPA GVR snapshot to reflect updateMode=Off, got %q", mode)
		}
	})
}
