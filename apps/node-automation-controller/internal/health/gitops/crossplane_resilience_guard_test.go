// crossplane_resilience_guard_test.go — unit and race tests for
// crossplane-resilience-guard (clean no-op when providers CRD absent,
// Provider/ProviderRevision unhealthy + auth-storm >=10m, Managed CR
// mass-delete cascade >=5 deleting without Orphan, default-ON fail-safe
// auto-pause via heal.PatchObject, opt-out env, dry-run/maintenance/cooldown/
// budget-refund/target-breaker guards, provider pod bounce max 1/sweep, and
// gauge cleanup).
package gitops

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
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
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

var crossplaneTestBucketGVR = schema.GroupVersionResource{
	Group:    "s3.aws.upbound.io",
	Version:  "v1beta1",
	Resource: "buckets",
}

func crossplaneNewDyn(extraKinds map[schema.GroupVersionResource]string, objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	kinds := maps.Clone(testutil.DynListKinds())
	kinds[k8smeta.GVRCustomResourceDefinition] = "CustomResourceDefinitionList"
	kinds[crossplaneGVRProvider] = "ProviderList"
	kinds[crossplaneGVRProviderRevision] = "ProviderRevisionList"
	kinds[crossplaneTestBucketGVR] = "BucketList"
	for k, v := range extraKinds {
		kinds[k] = v
	}
	return testutil.NewFakeDyn(kinds, objs...)
}

func crossplaneProviderObj(name, condType, status, reason, msg string, ltt time.Time) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "pkg.crossplane.io/v1",
			"kind":       "Provider",
			"metadata": map[string]any{
				"name": name,
				"uid":  "uid-prov-" + name,
			},
			"status": map[string]any{
				"conditions": []any{
					map[string]any{
						"type":               condType,
						"status":             status,
						"reason":             reason,
						"message":            msg,
						"lastTransitionTime": ltt.UTC().Format(time.RFC3339),
					},
				},
			},
		},
	}
}

func crossplaneManagedCRD(name, group, version, plural, kind, provider string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "apiextensions.k8s.io/v1",
			"kind":       "CustomResourceDefinition",
			"metadata": map[string]any{
				"name":   name,
				"labels": map[string]any{crossplaneProviderLabel: provider},
			},
			"spec": map[string]any{
				"group": group,
				"scope": "Cluster",
				"names": map[string]any{
					"plural": plural,
					"kind":   kind,
				},
				"versions": []any{
					map[string]any{
						"name":    version,
						"served":  true,
						"storage": true,
						"schema": map[string]any{
							"openAPIV3Schema": map[string]any{
								"properties": map[string]any{
									"spec": map[string]any{
										"properties": map[string]any{
											"deletionPolicy": map[string]any{"type": "string"},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}
}

func crossplaneBucketCR(name, delPolicy string, deleting bool, paused bool, ts time.Time) *unstructured.Unstructured {
	meta := map[string]any{
		"name": name,
		"uid":  "uid-bucket-" + name,
	}
	if deleting {
		meta["deletionTimestamp"] = ts.UTC().Format(time.RFC3339)
		meta["finalizers"] = []any{"finalizer.managedresource.crossplane.io"}
	}
	if paused {
		meta["annotations"] = map[string]any{crossplanePausedAnno: "true"}
	}
	spec := map[string]any{}
	if delPolicy != "" {
		spec["deletionPolicy"] = delPolicy
	}
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "s3.aws.upbound.io/v1beta1",
			"kind":       "Bucket",
			"metadata":   meta,
			"spec":       spec,
		},
	}
}

func crossplaneNode(name string, ready bool) *corev1.Node {
	st := corev1.ConditionTrue
	if !ready {
		st = corev1.ConditionFalse
	}
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: st}},
		},
	}
}

func crossplaneProviderPod(name, provider, node string, created time.Time, owned bool) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "crossplane-system",
			Name:              name,
			UID:               types.UID("uid-" + name),
			CreationTimestamp: metav1.NewTime(created),
			Labels:            map[string]string{crossplaneProviderLabel: provider},
		},
		Spec: corev1.PodSpec{NodeName: node},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			Conditions: []corev1.PodCondition{{
				Type:   corev1.PodReady,
				Status: corev1.ConditionTrue,
			}},
		},
	}
	if owned {
		p.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: "apps/v1",
			Kind:       "Deployment",
			Name:       provider,
			UID:        types.UID("uid-dep-" + provider),
			Controller: ptr.To(true),
		}}
	}
	return p
}

func TestCrossplaneResilienceGuardAbsentCRDNoOp(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	cs := fake.NewSimpleClientset()
	// OpDyn does not register pkg.crossplane.io/v1 providers -> panic recovered as NotFound -> clean no-op.
	dyn := probetest.OpDyn()

	p := probetest.NewDeps(cs, dyn)
	chk := NewCrossplaneResilienceGuardCheck(p)
	probetest.FreezeNow(p, now)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean no-op Pass when Crossplane CRD absent, got %+v", res)
	}
}

func TestCrossplaneMassDeleteCascadeAndAutoPause(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	prov := crossplaneProviderObj("provider-aws-s3", "Healthy", "True", "", "", now.Add(-1*time.Hour))
	crd := crossplaneManagedCRD("buckets.s3.aws.upbound.io", "s3.aws.upbound.io", "v1beta1", "buckets", "Bucket", "provider-aws-s3")

	var objs []runtime.Object
	objs = append(objs, prov, crd)
	// 5 deleting Buckets with default/Delete policy -> triggers cascade.
	for i := range 5 {
		objs = append(objs, crossplaneBucketCR(fmt.Sprintf("del-bucket-%d", i), "", true, false, now.Add(-2*time.Minute)))
	}
	// 2 deleting Buckets with Orphan policy -> do NOT count, but verify non-paused live CRs get paused.
	liveCR1 := crossplaneBucketCR("live-bucket-1", "Delete", false, false, now)
	liveCR2 := crossplaneBucketCR("live-bucket-2", "Delete", false, true, now) // already paused
	objs = append(objs, liveCR1, liveCR2)

	cs := fake.NewSimpleClientset()
	dyn := crossplaneNewDyn(nil, objs...)
	p := probetest.NewDeps(cs, dyn)
	chk := NewCrossplaneResilienceGuardCheck(p)
	probetest.FreezeNow(p, now)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on Crossplane mass-delete cascade, got %+v", res)
	}
	if !strings.Contains(res.Why, "mass-delete") {
		t.Fatalf("expected mass-delete in Why, got %q", res.Why)
	}
	if m := probetest.FindMetric(t, "node_automation_crossplane_mass_delete_detected", map[string]string{
		"provider": "provider-aws-s3", "kind": "Bucket",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected mass_delete_detected gauge=1, got %v", m)
	}

	// Verify liveCR1 was auto-paused via crossplane.io/paused="true".
	updated, err := dyn.Resource(crossplaneTestBucketGVR).Get(t.Context(), "live-bucket-1", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get live-bucket-1: %v", err)
	}
	if got := updated.GetAnnotations()[crossplanePausedAnno]; got != "true" {
		t.Fatalf("expected live-bucket-1 paused annotation=true, got %q", got)
	}

	// Verify Warning Event emitted (cluster-scoped Regarding posts in "default").
	evts, err := cs.EventsV1().Events(metav1.NamespaceDefault).List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evts.Items) == 0 || evts.Items[0].Reason != crossplaneEventMassDelete {
		t.Fatalf("expected CrossplaneMassDeleteDetected event, got len=%d err=%v", len(evts.Items), err)
	}

	// Clean up deleting buckets. Within HeavyCadence (10m) cached findings carry forward;
	// after HeavyScanInterval (31m) Managed CRs re-scan and clear the gauge.
	for i := range 5 {
		_ = dyn.Resource(crossplaneTestBucketGVR).Delete(t.Context(), fmt.Sprintf("del-bucket-%d", i), metav1.DeleteOptions{})
	}
	probetest.FreezeNow(p, now.Add(10*time.Minute))
	resCached := probetest.Drive(t, t.Context(), p, chk)
	if resCached.Pass {
		t.Fatalf("expected carried mass-delete finding within HeavyCadence, got %+v", resCached)
	}

	probetest.FreezeNow(p, now.Add(probefw.HeavyScanInterval+time.Minute))
	res = probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass {
		t.Fatalf("expected Pass after cascade cleared and HeavyCadence elapsed, got %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_crossplane_mass_delete_detected", map[string]string{
		"provider": "provider-aws-s3", "kind": "Bucket",
	}); m != nil {
		t.Fatalf("expected mass_delete_detected gauge cleared, got %v", m)
	}
}

func TestCrossplaneMassDeleteOrphanExemptAndPauseGuards(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	t.Run("Orphan deletionPolicy exempt from cascade threshold", func(t *testing.T) {
		prov := crossplaneProviderObj("provider-aws", "Healthy", "True", "", "", now.Add(-1*time.Hour))
		var objs []runtime.Object
		objs = append(objs, prov)
		for i := range 6 {
			objs = append(objs, crossplaneBucketCR(fmt.Sprintf("orphan-%d", i), "Orphan", true, false, now))
		}
		live := crossplaneBucketCR("live-keep", "Delete", false, false, now)
		objs = append(objs, live)

		cs := fake.NewSimpleClientset()
		dyn := crossplaneNewDyn(nil, objs...)
		chk := NewCrossplaneResilienceGuardCheck(probetest.NewDeps(cs, dyn)).(*crossplaneResilienceGuardCheck)
		chk.managedGVRsFn = func(context.Context) ([]crossplaneManagedGVR, error) {
			return []crossplaneManagedGVR{{GVR: crossplaneTestBucketGVR, Kind: "Bucket", Provider: "provider-aws"}}, nil
		}
		probetest.FreezeNow(chk.Deps, now)

		res := probetest.Drive(t, t.Context(), chk.Deps, chk)
		if !res.Pass {
			t.Fatalf("expected Pass when deleting CRs have Orphan policy, got %+v", res)
		}
		got, _ := dyn.Resource(crossplaneTestBucketGVR).Get(t.Context(), "live-keep", metav1.GetOptions{})
		if got.GetAnnotations()[crossplanePausedAnno] == "true" {
			t.Fatal("expected live-keep NOT paused when Orphan CRs deleted")
		}
	})

	t.Run("pause opt-out env disables auto-pause", func(t *testing.T) {
		t.Setenv(crossplanePauseEnv, "false")
		prov := crossplaneProviderObj("provider-aws", "Healthy", "True", "", "", now.Add(-1*time.Hour))
		var objs []runtime.Object
		objs = append(objs, prov)
		for i := range 5 {
			objs = append(objs, crossplaneBucketCR(fmt.Sprintf("del-%d", i), "Delete", true, false, now))
		}
		live := crossplaneBucketCR("live-nopause", "Delete", false, false, now)
		objs = append(objs, live)

		cs := fake.NewSimpleClientset()
		dyn := crossplaneNewDyn(nil, objs...)
		chk := NewCrossplaneResilienceGuardCheck(probetest.NewDeps(cs, dyn)).(*crossplaneResilienceGuardCheck)
		chk.managedGVRsFn = func(context.Context) ([]crossplaneManagedGVR, error) {
			return []crossplaneManagedGVR{{GVR: crossplaneTestBucketGVR, Kind: "Bucket", Provider: "provider-aws"}}, nil
		}
		probetest.FreezeNow(chk.Deps, now)

		res := probetest.Drive(t, t.Context(), chk.Deps, chk)
		if res.Pass {
			t.Fatal("expected FAIL detection even with pause disabled")
		}
		got, _ := dyn.Resource(crossplaneTestBucketGVR).Get(t.Context(), "live-nopause", metav1.GetOptions{})
		if got.GetAnnotations()[crossplanePausedAnno] == "true" {
			t.Fatal("expected live-nopause NOT paused when env is false")
		}
	})

	t.Run("dry-run suppresses pause and refunds budget", func(t *testing.T) {
		heal.ConfigureDryRun(true, nil)
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() {
			heal.ConfigureDryRun(false, nil)
			heal.ConfigureBudget(0, 0)
		})

		prov := crossplaneProviderObj("provider-aws", "Healthy", "True", "", "", now.Add(-1*time.Hour))
		var objs []runtime.Object
		objs = append(objs, prov)
		for i := range 5 {
			objs = append(objs, crossplaneBucketCR(fmt.Sprintf("del-dr-%d", i), "Delete", true, false, now))
		}
		live := crossplaneBucketCR("live-dryrun", "Delete", false, false, now)
		objs = append(objs, live)

		cs := fake.NewSimpleClientset()
		dyn := crossplaneNewDyn(nil, objs...)
		chk := NewCrossplaneResilienceGuardCheck(probetest.NewDeps(cs, dyn)).(*crossplaneResilienceGuardCheck)
		chk.managedGVRsFn = func(context.Context) ([]crossplaneManagedGVR, error) {
			return []crossplaneManagedGVR{{GVR: crossplaneTestBucketGVR, Kind: "Bucket", Provider: "provider-aws"}}, nil
		}
		probetest.FreezeNow(chk.Deps, now)

		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)
		got, _ := dyn.Resource(crossplaneTestBucketGVR).Get(t.Context(), "live-dryrun", metav1.GetOptions{})
		if got.GetAnnotations()[crossplanePausedAnno] == "true" {
			t.Fatal("expected live-dryrun NOT paused during dry-run")
		}
		// Budget grant must have been refunded because dry-run suppressed the write.
		heal.ConfigureDryRun(false, nil)
		proceed, _ := chk.Deps.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "verify-refund", Cooldown: time.Minute, Now: now})
		if !proceed {
			t.Fatal("expected fleet heal budget grant refunded after dry-run suppression")
		}
	})
}

func TestCrossplaneProviderDegradedAndPodBounce(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	provAuth := crossplaneProviderObj(
		"provider-aws", "Healthy", "False", "CredentialsError", "401 Unauthorized: invalid token", now.Add(-15*time.Minute),
	)
	provWedged := crossplaneProviderObj(
		"provider-gcp", "Installed", "False", "InstallPackageError", "reconcile stalled", now.Add(-20*time.Minute),
	)

	w1 := crossplaneNode("worker-1", true)
	pod1 := crossplaneProviderPod("provider-aws-aaa", "provider-aws", "worker-1", now.Add(-2*time.Hour), true)
	pod2 := crossplaneProviderPod("provider-gcp-bbb", "provider-gcp", "worker-1", now.Add(-1*time.Hour), true)

	cs := fake.NewSimpleClientset(w1, pod1, pod2)
	dyn := crossplaneNewDyn(nil, provAuth, provWedged)
	p := probetest.NewDeps(cs, dyn)
	chk := NewCrossplaneResilienceGuardCheck(p)
	probetest.FreezeNow(p, now)

	// Sweep 1: both degraded >=10m -> gauges emitted, max 1 provider pod bounced (oldest pod1).
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on degraded Crossplane providers, got %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_crossplane_provider_degraded", map[string]string{
		"provider": "provider-aws", "reason": crossplaneReasonAuthStorm,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected provider_degraded auth_storm=1 for provider-aws, got %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_crossplane_provider_degraded", map[string]string{
		"provider": "provider-gcp", "reason": crossplaneReasonProviderNotInstalled,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected provider_degraded provider_not_installed=1 for provider-gcp, got %v", m)
	}

	if _, err := cs.CoreV1().Pods("crossplane-system").Get(t.Context(), pod1.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected oldest wedged provider pod1 bounced, got err=%v", err)
	}
	if _, err := cs.CoreV1().Pods("crossplane-system").Get(t.Context(), pod2.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("expected max 1 pod bounce per sweep (pod2 preserved): %v", err)
	}

	// Recover both providers and verify gauges clean up.
	_ = unstructured.SetNestedSlice(provAuth.Object, []any{
		map[string]any{"type": "Healthy", "status": "True"},
		map[string]any{"type": "Installed", "status": "True"},
	}, "status", "conditions")
	_ = unstructured.SetNestedSlice(provWedged.Object, []any{
		map[string]any{"type": "Healthy", "status": "True"},
		map[string]any{"type": "Installed", "status": "True"},
	}, "status", "conditions")
	_, _ = dyn.Resource(crossplaneGVRProvider).Update(t.Context(), provAuth, metav1.UpdateOptions{})
	_, _ = dyn.Resource(crossplaneGVRProvider).Update(t.Context(), provWedged, metav1.UpdateOptions{})

	probetest.FreezeNow(p, now.Add(5*time.Minute))
	res = probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass {
		t.Fatalf("expected Pass after Crossplane providers recover, got %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_crossplane_provider_degraded", map[string]string{
		"provider": "provider-aws", "reason": crossplaneReasonAuthStorm,
	}); m != nil {
		t.Fatalf("expected provider_degraded gauge cleared, got %v", m)
	}
}

func TestCrossplanePauseManagedCRsBudgetRefund(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	t.Run("CR 1 returns 404 and CR 2 succeeds keeps budget consumed", func(t *testing.T) {
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		prov := crossplaneProviderObj("provider-aws", "Healthy", "True", "", "", now.Add(-1*time.Hour))
		var objs []runtime.Object
		objs = append(objs, prov)
		for i := range 5 {
			objs = append(objs, crossplaneBucketCR(fmt.Sprintf("del-%d", i), "Delete", true, false, now))
		}
		cr1 := crossplaneBucketCR("live-1", "Delete", false, false, now)
		cr2 := crossplaneBucketCR("live-2", "Delete", false, false, now)
		objs = append(objs, cr1, cr2)

		cs := fake.NewSimpleClientset()
		dyn := crossplaneNewDyn(nil, objs...)
		dyn.PrependReactor("patch", "buckets", func(action ktesting.Action) (bool, runtime.Object, error) {
			pa := action.(ktesting.PatchAction)
			if pa.GetName() == "live-1" {
				return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: crossplaneTestBucketGVR.Group, Resource: "buckets"}, "live-1")
			}
			return false, nil, nil
		})

		chk := NewCrossplaneResilienceGuardCheck(probetest.NewDeps(cs, dyn)).(*crossplaneResilienceGuardCheck)
		chk.managedGVRsFn = func(context.Context) ([]crossplaneManagedGVR, error) {
			return []crossplaneManagedGVR{{GVR: crossplaneTestBucketGVR, Kind: "Bucket", Provider: "provider-aws"}}, nil
		}
		probetest.FreezeNow(chk.Deps, now)

		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)

		got2, _ := dyn.Resource(crossplaneTestBucketGVR).Get(t.Context(), "live-2", metav1.GetOptions{})
		if got2.GetAnnotations()[crossplanePausedAnno] != "true" {
			t.Fatal("expected live-2 to be paused")
		}
		// Budget of 1 must remain spent because CR #2 executed a write.
		proceed, _ := chk.Deps.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "verify-spent", Cooldown: time.Minute, Now: now})
		if proceed {
			t.Fatal("expected fleet budget to remain consumed after CR #2 succeeded")
		}
	})

	t.Run("all CRs return 404 refunds budget once", func(t *testing.T) {
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		prov := crossplaneProviderObj("provider-aws", "Healthy", "True", "", "", now.Add(-1*time.Hour))
		var objs []runtime.Object
		objs = append(objs, prov)
		for i := range 5 {
			objs = append(objs, crossplaneBucketCR(fmt.Sprintf("del-%d", i), "Delete", true, false, now))
		}
		cr1 := crossplaneBucketCR("live-1", "Delete", false, false, now)
		cr2 := crossplaneBucketCR("live-2", "Delete", false, false, now)
		objs = append(objs, cr1, cr2)

		cs := fake.NewSimpleClientset()
		dyn := crossplaneNewDyn(nil, objs...)
		dyn.PrependReactor("patch", "buckets", func(action ktesting.Action) (bool, runtime.Object, error) {
			pa := action.(ktesting.PatchAction)
			return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: crossplaneTestBucketGVR.Group, Resource: "buckets"}, pa.GetName())
		})

		chk := NewCrossplaneResilienceGuardCheck(probetest.NewDeps(cs, dyn)).(*crossplaneResilienceGuardCheck)
		chk.managedGVRsFn = func(context.Context) ([]crossplaneManagedGVR, error) {
			return []crossplaneManagedGVR{{GVR: crossplaneTestBucketGVR, Kind: "Bucket", Provider: "provider-aws"}}, nil
		}
		probetest.FreezeNow(chk.Deps, now)

		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)

		// Budget must be refunded once when every CR returned 404.
		proceed, _ := chk.Deps.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "verify-refund", Cooldown: time.Minute, Now: now})
		if !proceed {
			t.Fatal("expected fleet budget refunded once when all CRs returned 404")
		}
	})
}

func TestCrossplaneCRDIdentityFilterAndRVZeroAndSelfHealContinue(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	t.Run("non-Crossplane CRD with deletionPolicy is ignored; managed category accepted; RV=0 used", func(t *testing.T) {
		nonCrossplaneCRD := &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "apiextensions.k8s.io/v1",
				"kind":       "CustomResourceDefinition",
				"metadata":   map[string]any{"name": "widgets.example.com"},
				"spec": map[string]any{
					"group": "example.com",
					"scope": "Namespaced",
					"names": map[string]any{"plural": "widgets", "kind": "Widget"},
					"versions": []any{map[string]any{
						"name": "v1", "served": true, "storage": true,
						"schema": map[string]any{"openAPIV3Schema": map[string]any{
							"properties": map[string]any{"spec": map[string]any{
								"properties": map[string]any{"deletionPolicy": map[string]any{"type": "string"}},
							}},
						}},
					}},
				},
			},
		}
		if _, ok := crossplaneCRDToManagedGVR(nonCrossplaneCRD, []string{"provider-aws"}); ok {
			t.Fatal("non-Crossplane CRD without provider label or managed category must not match")
		}

		managedCatCRD := &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "apiextensions.k8s.io/v1",
				"kind":       "CustomResourceDefinition",
				"metadata":   map[string]any{"name": "buckets.s3.aws.upbound.io"},
				"spec": map[string]any{
					"group": "s3.aws.upbound.io",
					"scope": "Cluster",
					"names": map[string]any{
						"plural":     "buckets",
						"kind":       "Bucket",
						"categories": []any{"crossplane", "managed"},
					},
					"versions": []any{map[string]any{"name": "v1beta1", "served": true, "storage": true}},
				},
			},
		}
		mg, ok := crossplaneCRDToManagedGVR(managedCatCRD, []string{"provider-aws"})
		if !ok || mg.Provider != "provider-aws" {
			t.Fatalf("expected managed-category CRD to match, got ok=%v mg=%+v", ok, mg)
		}

		prov := crossplaneProviderObj("provider-aws-s3", "Healthy", "True", "", "", now.Add(-1*time.Hour))
		cs := fake.NewSimpleClientset()
		dyn := crossplaneNewDyn(nil, prov, nonCrossplaneCRD, managedCatCRD)
		var sawBucketList bool
		dyn.PrependReactor("list", "buckets", func(ktesting.Action) (bool, runtime.Object, error) {
			sawBucketList = true
			return false, nil, nil
		})
		chk := NewCrossplaneResilienceGuardCheck(probetest.NewDeps(cs, dyn)).(*crossplaneResilienceGuardCheck)
		probetest.FreezeNow(chk.Deps, now)
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)
		if !sawBucketList {
			t.Fatal("expected managed bucket CRD to be listed")
		}
		if opts := crossplaneManagedCRListOpts(); opts.ResourceVersion != "0" {
			t.Fatalf("expected ResourceVersion=0 on managed CR list options, got %q", opts.ResourceVersion)
		}
	})

	t.Run("self-heal=false on one provider pod does not block bouncing next eligible pod", func(t *testing.T) {
		provAuth := crossplaneProviderObj("provider-aws", "Healthy", "False", "CredentialsError", "401 Unauthorized", now.Add(-15*time.Minute))
		provWedged := crossplaneProviderObj("provider-gcp", "Installed", "False", "InstallPackageError", "stalled", now.Add(-20*time.Minute))
		w1 := crossplaneNode("worker-1", true)
		podOptOut := crossplaneProviderPod("provider-aws-optout", "provider-aws", "worker-1", now.Add(-2*time.Hour), true)
		podOptOut.Annotations = map[string]string{kube.AnnoSelfHeal: heal.SelfHealModeDisabled}
		podEligible := crossplaneProviderPod("provider-gcp-eligible", "provider-gcp", "worker-1", now.Add(-1*time.Hour), true)

		cs := fake.NewSimpleClientset(w1, podOptOut, podEligible)
		dyn := crossplaneNewDyn(nil, provAuth, provWedged)
		p := probetest.NewDeps(cs, dyn)
		chk := NewCrossplaneResilienceGuardCheck(p)
		probetest.FreezeNow(p, now)

		_ = probetest.Drive(t, t.Context(), p, chk)

		if _, err := cs.CoreV1().Pods("crossplane-system").Get(t.Context(), podOptOut.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("self-heal=false pod must stay untouched: %v", err)
		}
		if _, err := cs.CoreV1().Pods("crossplane-system").Get(t.Context(), podEligible.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected next eligible pod to be bounced when earlier pod has self-heal=false, got err=%v", err)
		}
	})

	t.Run("firstSeen timers preserved across providerrevision and GVR list failures", func(t *testing.T) {
		prov := crossplaneProviderObj("provider-aws", "Healthy", "True", "", "", now.Add(-1*time.Hour))
		rev := &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "pkg.crossplane.io/v1",
				"kind":       "ProviderRevision",
				"metadata":   map[string]any{"name": "provider-aws-rev1"},
				"status": map[string]any{
					"conditions": []any{map[string]any{"type": "Healthy", "status": "False", "reason": "Err"}},
				},
			},
		}
		cs := fake.NewSimpleClientset()
		dyn := crossplaneNewDyn(nil, prov, rev)
		failRev := false
		dyn.PrependReactor("list", "providerrevisions", func(ktesting.Action) (bool, runtime.Object, error) {
			if failRev {
				return true, nil, fmt.Errorf("transient apiserver error")
			}
			return false, nil, nil
		})

		chk := NewCrossplaneResilienceGuardCheck(probetest.NewDeps(cs, dyn)).(*crossplaneResilienceGuardCheck)
		probetest.FreezeNow(chk.Deps, now)
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)

		// Transient revision list error must NOT wipe providerrev/ firstSeen timer.
		failRev = true
		probetest.FreezeNow(chk.Deps, now.Add(5*time.Minute))
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)

		// Recover after 11m -> timer persisted, immediately flags ProviderRevision.
		failRev = false
		probetest.FreezeNow(chk.Deps, now.Add(11*time.Minute))
		res := probetest.Drive(t, t.Context(), chk.Deps, chk)
		if res.Pass || !strings.Contains(res.Why, "ProviderRevision/provider-aws-rev1") {
			t.Fatalf("expected preserved firstSeen timer to flag ProviderRevision at 11m, got %+v", res)
		}
	})

	t.Run("unrelated pod matching provider prefix in app namespace is never deleted", func(t *testing.T) {
		provAuth := crossplaneProviderObj("provider-aws", "Healthy", "False", "CredentialsError", "401 Unauthorized", now.Add(-15*time.Minute))
		w1 := crossplaneNode("worker-1", true)
		unrelated := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "app",
				Name:              "provider-aws-helper",
				UID:               "uid-app-helper",
				CreationTimestamp: metav1.NewTime(now.Add(-time.Hour)),
			},
			Spec: corev1.PodSpec{NodeName: "worker-1"},
			Status: corev1.PodStatus{
				Phase:      corev1.PodRunning,
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			},
		}
		unrelated.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: "apps/v1", Kind: "Deployment", Name: "provider-aws-helper",
			UID: "uid-dep-helper", Controller: ptr.To(true),
		}}

		cs := fake.NewSimpleClientset(w1, unrelated)
		dyn := crossplaneNewDyn(nil, provAuth)
		p := probetest.NewDeps(cs, dyn)
		chk := NewCrossplaneResilienceGuardCheck(p)
		probetest.FreezeNow(p, now)

		_ = probetest.Drive(t, t.Context(), p, chk)

		if _, err := cs.CoreV1().Pods("app").Get(t.Context(), "provider-aws-helper", metav1.GetOptions{}); err != nil {
			t.Fatalf("unrelated app/provider-aws-helper pod must NEVER be deleted: %v", err)
		}
	})

	t.Run("B9 cached MR auth storm emits gauge between 30m cadence without bouncing recovered provider", func(t *testing.T) {
		crossplaneMassDeleteGauge.Reset()
		crossplaneProviderDegradedGauge.Reset()

		// Healthy provider already recovered, but cached MR auth storm from previous
		// managed cadence window is held in lastMRAuthStorms.
		provHealthy := crossplaneProviderObj("provider-aws", "Healthy", "True", "", "", now.Add(-1*time.Hour))
		w1 := crossplaneNode("worker-1", true)
		provPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "crossplane-system",
				Name:              "provider-aws-abcde",
				UID:               "uid-prov-pod-b9",
				Labels:            map[string]string{"pkg.crossplane.io/provider": "provider-aws"},
				CreationTimestamp: metav1.NewTime(now.Add(-time.Hour)),
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "apps/v1", Kind: "Deployment", Name: "provider-aws",
					UID: "uid-dep-aws", Controller: ptr.To(true),
				}},
			},
			Spec: corev1.PodSpec{NodeName: "worker-1"},
			Status: corev1.PodStatus{
				Phase:      corev1.PodRunning,
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			},
		}
		siblingPod := provPod.DeepCopy()
		siblingPod.Name = "provider-aws-fghij"
		siblingPod.UID = "uid-prov-pod-b9-sib"

		cs := fake.NewSimpleClientset(w1, provPod, siblingPod)
		dyn := crossplaneNewDyn(nil, provHealthy)
		chk := NewCrossplaneResilienceGuardCheck(probetest.NewDeps(cs, dyn)).(*crossplaneResilienceGuardCheck)
		chk.lastMRAuthStorms = map[string]string{"provider-aws": "CachedAuthError"}
		chk.managedCadence.Record(now.Add(-5*time.Minute), probefw.Result{Pass: false})

		probetest.FreezeNow(chk.Deps, now)
		res := probetest.Drive(t, t.Context(), chk.Deps, chk)
		if res.Pass {
			t.Fatalf("expected cached MR auth storm to keep reporting failure between cadence windows")
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_crossplane_provider_degraded",
			map[string]string{"provider": "provider-aws", "reason": crossplaneReasonAuthStorm}); !ok || v != 1 {
			t.Fatalf("expected cached provider_degraded gauge=1, got (%v, %v)", v, ok)
		}
		for _, name := range []string{provPod.Name, siblingPod.Name} {
			if _, err := cs.CoreV1().Pods("crossplane-system").Get(t.Context(), name, metav1.GetOptions{}); err != nil {
				t.Fatalf("cached MR auth storm must NOT bounce recovered provider pod %s: %v", name, err)
			}
		}
	})

	t.Run("B9 concurrent managed GVR listing detects cascades across multiple GVRs", func(t *testing.T) {
		crossplaneMassDeleteGauge.Reset()
		crossplaneProviderDegradedGauge.Reset()

		gvrQueue := schema.GroupVersionResource{Group: "sqs.aws.upbound.io", Version: "v1beta1", Resource: "queues"}
		provHealthy := crossplaneProviderObj("provider-aws", "Healthy", "True", "", "", now.Add(-1*time.Hour))
		crdBucket := crossplaneManagedCRD("buckets.s3.aws.upbound.io", "s3.aws.upbound.io", "v1beta1", "buckets", "Bucket", "provider-aws")
		crdQueue := crossplaneManagedCRD("queues.sqs.aws.upbound.io", "sqs.aws.upbound.io", "v1beta1", "queues", "Queue", "provider-aws")

		objs := []runtime.Object{provHealthy, crdBucket, crdQueue}
		delAt := now.Add(-15 * time.Minute).UTC().Format(time.RFC3339)
		for i := range 5 {
			objs = append(objs, &unstructured.Unstructured{
				Object: map[string]any{
					"apiVersion": "s3.aws.upbound.io/v1beta1",
					"kind":       "Bucket",
					"metadata": map[string]any{
						"name":              fmt.Sprintf("b-%d", i),
						"deletionTimestamp": delAt,
						"finalizers":        []any{"finalizer.managedresource.crossplane.io"},
					},
				},
			}, &unstructured.Unstructured{
				Object: map[string]any{
					"apiVersion": "sqs.aws.upbound.io/v1beta1",
					"kind":       "Queue",
					"metadata": map[string]any{
						"name":              fmt.Sprintf("q-%d", i),
						"deletionTimestamp": delAt,
						"finalizers":        []any{"finalizer.managedresource.crossplane.io"},
					},
				},
			})
		}

		cs := fake.NewSimpleClientset()
		dyn := crossplaneNewDyn(map[schema.GroupVersionResource]string{gvrQueue: "QueueList"}, objs...)
		p := probetest.NewDeps(cs, dyn)
		chk := NewCrossplaneResilienceGuardCheck(p)
		probetest.FreezeNow(p, now)

		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatalf("expected mass-delete failure across concurrent GVRs")
		}
		for _, kind := range []string{"Bucket", "Queue"} {
			if v, ok := testutil.GaugeSeriesValue(t, "node_automation_crossplane_mass_delete_detected",
				map[string]string{"provider": "provider-aws", "kind": kind}); !ok || v != 1 {
				t.Fatalf("expected mass-delete gauge for %s, got (%v, %v)", kind, v, ok)
			}
		}
	})

	t.Run("GVR list failure preserves lastMRAuthStorms and eg panic recovers cleanly (M4/M16)", func(t *testing.T) {
		crossplaneProviderDegradedGauge.Reset()

		gvrQueue := schema.GroupVersionResource{Group: "sqs.aws.upbound.io", Version: "v1beta1", Resource: "queues"}
		provHealthy := crossplaneProviderObj("provider-aws", "Healthy", "True", "", "", now.Add(-1*time.Hour))
		crdQueue := crossplaneManagedCRD("queues.sqs.aws.upbound.io", "sqs.aws.upbound.io", "v1beta1", "queues", "Queue", "provider-aws")

		cs := fake.NewSimpleClientset()
		dyn := crossplaneNewDyn(map[schema.GroupVersionResource]string{gvrQueue: "QueueList"}, provHealthy, crdQueue)
		dyn.PrependReactor("list", "queues", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "sqs.aws.upbound.io", Resource: "queues"}, "", errors.New("forbidden"))
		})
		p := probetest.NewDeps(cs, dyn)
		chk := NewCrossplaneResilienceGuardCheck(p).(*crossplaneResilienceGuardCheck)
		chk.lastMRAuthStorms = map[string]string{"provider-aws": "PriorAuthError"}
		probetest.FreezeNow(p, now)

		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatalf("expected preserved cached MR auth storm failure across GVR 403, got %+v", res)
		}
		if chk.lastMRAuthStorms["provider-aws"] != "PriorAuthError" {
			t.Fatalf("expected lastMRAuthStorms preserved when GVR list failed, got %v", chk.lastMRAuthStorms)
		}

		// M4: panic inside managed-resource fan-out recovers cleanly as error rather than crashing.
		dynPanic := crossplaneNewDyn(map[schema.GroupVersionResource]string{gvrQueue: "QueueList"}, provHealthy, crdQueue)
		dynPanic.PrependReactor("list", "queues", func(ktesting.Action) (bool, runtime.Object, error) {
			panic("simulated client panic")
		})
		pPanic := probetest.NewDeps(cs, dynPanic)
		chkPanic := NewCrossplaneResilienceGuardCheck(pPanic).(*crossplaneResilienceGuardCheck)
		probetest.FreezeNow(pPanic, now)
		resPanic := probetest.Drive(t, t.Context(), pPanic, chkPanic)
		if resPanic.Infra == nil {
			t.Fatalf("expected recovered panic surfaced as Infra error, got %+v", resPanic)
		}
	})
}

func TestCrossplaneIsAuthErrorTextAnchoring(t *testing.T) {
	shouldMatch := []string{
		"HTTP 401",
		"HTTP/1.1 403 Forbidden",
		"status code: 401",
		"status=403",
		"code=403",
		"received 401 from upstream",
		"401",
		"403",
		"Unauthorized",
		"Unauthenticated",
		"InvalidClientTokenId",
	}
	for _, s := range shouldMatch {
		if !crossplaneIsAuthErrorText(s) {
			t.Errorf("crossplaneIsAuthErrorText(%q) = false, want true", s)
		}
	}

	shouldNotMatch := []string{
		"request took 401ms",
		"403ms latency",
		"arn:aws:iam::123401567890:role/app",
		"arn:aws:iam::987403111222:role/app",
		"version v1.403.0",
		"certificate authority sync",
		"auth-proxy deployment ready",
		"port 4030 unreachable",
	}
	for _, s := range shouldNotMatch {
		if crossplaneIsAuthErrorText(s) {
			t.Errorf("crossplaneIsAuthErrorText(%q) = true, want false", s)
		}
	}
}
