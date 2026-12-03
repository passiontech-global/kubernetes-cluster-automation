package resources

import (
	"errors"
	"maps"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func gangListKinds() map[schema.GroupVersionResource]string {
	kinds := maps.Clone(testutil.DynListKinds())
	kinds[gvrPodGroupV1Alpha2] = "PodGroupList"
	kinds[gvrPodGroupV1Alpha1] = "PodGroupList"
	kinds[gvrKueueWorkload] = "WorkloadList"
	kinds[gvrKueueClusterQueueV1Beta2] = "ClusterQueueList"
	kinds[gvrKueueClusterQueueV1Beta1] = "ClusterQueueList"
	kinds[gvrKueueLocalQueueV1Beta2] = "LocalQueueList"
	kinds[gvrKueueLocalQueueV1Beta1] = "LocalQueueList"
	return kinds
}

func TestK8sUpgradeGangGuardDetectionAndPruning(t *testing.T) {
	base := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)

	podGit := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "legacy-pod", UID: "p1"},
		Spec: corev1.PodSpec{
			Volumes: []corev1.Volume{{
				Name:         "repo",
				VolumeSource: corev1.VolumeSource{GitRepo: &corev1.GitRepoVolumeSource{Repository: "https://example.com/r.git"}}, //nolint:staticcheck // testing deprecated gitRepo detection
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	depGit := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "legacy-dep", UID: "d1"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Volumes: []corev1.Volume{{
						Name:         "repo",
						VolumeSource: corev1.VolumeSource{GitRepo: &corev1.GitRepoVolumeSource{Repository: "https://example.com/r.git"}}, //nolint:staticcheck // testing deprecated gitRepo detection
					}},
				},
			},
		},
	}

	pgStuck := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "scheduling.k8s.io/v1alpha2",
		"kind":       "PodGroup",
		"metadata":   map[string]any{"namespace": "ml", "name": "pg-stuck", "uid": "pg1"},
		"status": map[string]any{
			"conditions": []any{map[string]any{
				"type":               "PodGroupScheduled",
				"status":             "False",
				"reason":             "PreEnqueue",
				"lastTransitionTime": base.Add(-20 * time.Minute).Format(time.RFC3339),
			}},
		},
	}}
	kwStuck := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kueue.x-k8s.io/v1beta1",
		"kind":       "Workload",
		"metadata":   map[string]any{"namespace": "ml", "name": "wl-stuck", "uid": "kw1"},
		"status": map[string]any{
			"conditions": []any{map[string]any{
				"type":               "QuotaReserved",
				"status":             "False",
				"reason":             "Inadmissible",
				"lastTransitionTime": base.Add(-20 * time.Minute).Format(time.RFC3339),
			}},
		},
	}}
	kwYoung := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kueue.x-k8s.io/v1beta1",
		"kind":       "Workload",
		"metadata":   map[string]any{"namespace": "ml", "name": "wl-young", "uid": "kw2"},
		"status": map[string]any{
			"conditions": []any{map[string]any{
				"type":               "QuotaReserved",
				"status":             "False",
				"reason":             "Inadmissible",
				"lastTransitionTime": base.Add(-5 * time.Minute).Format(time.RFC3339),
			}},
		},
	}}

	cs := fake.NewSimpleClientset(podGit, depGit)
	dyn := testutil.NewFakeDyn(gangListKinds(), pgStuck, kwStuck, kwYoung)
	p := probetest.NewDeps(cs, dyn)
	chk := NewK8sUpgradeGangGuardCheck(p).(*k8sUpgradeGangGuardCheck)
	probetest.FreezeNow(p, base)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("expected failure, got pass")
	}
	if strings.Contains(res.Why, "wl-young") {
		t.Fatalf("young Kueue workload should not trigger before 15m: %s", res.Why)
	}
	for _, want := range []struct{ ns, kind, name, reason string }{
		{"apps", "Pod", "legacy-pod", reasonDeprecatedGitRepo},
		{"apps", "Deployment", "legacy-dep", reasonDeprecatedGitRepo},
		{"ml", "PodGroup", "pg-stuck", reasonGangPodGroupStuck},
		{"ml", "Workload", "wl-stuck", reasonKueueWorkloadStuck},
	} {
		if m := probetest.FindMetric(t, "node_automation_k8s_upgrade_gang_issue", map[string]string{
			"namespace": want.ns, "kind": want.kind, "name": want.name, "reason": want.reason,
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected gauge=1 for %+v, got %v", want, m)
		}
	}

	// Resolve all -> pass + pruned gauges.
	_ = cs.CoreV1().Pods("apps").Delete(t.Context(), "legacy-pod", metav1.DeleteOptions{})
	_ = cs.AppsV1().Deployments("apps").Delete(t.Context(), "legacy-dep", metav1.DeleteOptions{})
	_ = dyn.Resource(gvrPodGroupV1Alpha2).Namespace("ml").Delete(t.Context(), "pg-stuck", metav1.DeleteOptions{})
	_ = dyn.Resource(gvrKueueWorkload).Namespace("ml").Delete(t.Context(), "wl-stuck", metav1.DeleteOptions{})

	probetest.FreezeNow(p, base.Add(2*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if !res2.Pass {
		t.Fatalf("expected pass after resolution, got %+v", res2)
	}
	if m := probetest.FindMetric(t, "node_automation_k8s_upgrade_gang_issue", map[string]string{
		"namespace": "ml", "kind": "Workload", "name": "wl-stuck", "reason": reasonKueueWorkloadStuck,
	}); m != nil {
		t.Fatalf("expected pruned gauge, got %v", m)
	}
}

func TestK8sUpgradeGangGuardCRDAbsentAnd403Skip(t *testing.T) {
	// Default OpDyn has no PodGroup / Kueue Workload registered -> must skip cleanly without panic/error.
	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewK8sUpgradeGangGuardCheck(p).(*k8sUpgradeGangGuardCheck)
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("expected graceful pass when PodGroup/Workload CRDs absent, got %+v", res)
	}

	// Explicit 404 and 403 on PodGroups/Workloads -> graceful skip.
	dyn := testutil.NewFakeDyn(gangListKinds())
	dyn.PrependReactor("list", "podgroups", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "scheduling.k8s.io", Resource: "podgroups"}, "")
	})
	dyn.PrependReactor("list", "workloads", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, &apierrors.StatusError{ErrStatus: metav1.Status{
			Status: metav1.StatusFailure,
			Code:   http.StatusForbidden,
			Reason: metav1.StatusReasonForbidden,
		}}
	})
	p2 := probetest.NewDeps(cs, dyn)
	chk2 := NewK8sUpgradeGangGuardCheck(p2).(*k8sUpgradeGangGuardCheck)
	if res := probetest.Drive(t, t.Context(), p2, chk2); !res.Pass || res.Infra != nil {
		t.Fatalf("expected graceful pass on 404/403, got %+v", res)
	}
}

func TestK8sUpgradeGangGuardPartialScanErrorCarriesActiveGauges(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	pgStuck := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "scheduling.k8s.io/v1alpha2",
		"kind":       "PodGroup",
		"metadata":   map[string]any{"namespace": "ml", "name": "pg-carry", "uid": "pg-c1"},
		"status": map[string]any{
			"conditions": []any{map[string]any{
				"type":               "PodGroupScheduled",
				"status":             "False",
				"reason":             "PreEnqueue",
				"lastTransitionTime": base.Add(-20 * time.Minute).Format(time.RFC3339),
			}},
		},
	}}

	cs := fake.NewSimpleClientset()
	dyn := testutil.NewFakeDyn(gangListKinds(), pgStuck)
	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	chk := NewK8sUpgradeGangGuardCheck(p).(*k8sUpgradeGangGuardCheck)

	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass {
		t.Fatal("expected FAIL on stuck PodGroup")
	}

	// Inject transient 500 on podgroups list -> PodGroup gauge must be carried, not pruned!
	dyn.PrependReactor("list", "podgroups", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewInternalError(apierrors.NewBadRequest("boom"))
	})
	p.InvalidateUnstructuredGVR(t.Context(), gvrPodGroupV1Alpha2)
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Infra == nil {
		t.Fatal("expected Infra error on podgroups list failure")
	}
	if m := probetest.FindMetric(t, "node_automation_k8s_upgrade_gang_issue", map[string]string{
		"namespace": "ml", "kind": "PodGroup", "name": "pg-carry", "reason": reasonGangPodGroupStuck,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected PodGroup gauge carried across partial scan error, got %v", m)
	}
}

func TestK8sUpgradeGangGuardKueueV1Beta2PreferredAndV1Beta1Fallback(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	k8sUpgradeGangIssueGauge.Reset()
	t.Cleanup(k8sUpgradeGangIssueGauge.Reset)

	// 1) v1beta2 served -> detects stuck Workload under kueue.x-k8s.io/v1beta2 without touching v1beta1.
	kwV1Beta2 := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kueue.x-k8s.io/v1beta2",
		"kind":       "Workload",
		"metadata":   map[string]any{"namespace": "ml", "name": "wl-v1beta2", "uid": "kw-v1b2"},
		"status": map[string]any{
			"conditions": []any{map[string]any{
				"type":               "QuotaReserved",
				"status":             "False",
				"reason":             "Inadmissible",
				"lastTransitionTime": base.Add(-20 * time.Minute).Format(time.RFC3339),
			}},
		},
	}}
	kinds := gangListKinds()
	kinds[gvrKueueWorkloadV1Beta2] = "WorkloadList"
	dyn := testutil.NewFakeDyn(kinds, kwV1Beta2)
	var v1beta1Listed bool
	dyn.PrependReactor("list", "workloads", func(act ktesting.Action) (bool, runtime.Object, error) {
		if act.GetResource().Version == "v1beta1" {
			v1beta1Listed = true
		}
		return false, nil, nil
	})

	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	chk := NewK8sUpgradeGangGuardCheck(p).(*k8sUpgradeGangGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected failure for stuck v1beta2 Kueue Workload, got %+v", res)
	}
	if v1beta1Listed {
		t.Fatal("expected v1beta2 served to skip v1beta1 fallback list")
	}
	if m := probetest.FindMetric(t, "node_automation_k8s_upgrade_gang_issue", map[string]string{
		"namespace": "ml", "kind": "Workload", "name": "wl-v1beta2", "reason": reasonKueueWorkloadStuck,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected gauge=1 for v1beta2 Workload, got %v", m)
	}

	// 2) v1beta2 returns 404 NotFound -> falls back cleanly to v1beta1.
	kwV1Beta1 := kwV1Beta2.DeepCopy()
	kwV1Beta1.SetAPIVersion("kueue.x-k8s.io/v1beta1")
	kwV1Beta1.SetName("wl-v1beta1")
	dyn2 := testutil.NewFakeDyn(kinds, kwV1Beta1)
	dyn2.PrependReactor("list", "workloads", func(act ktesting.Action) (bool, runtime.Object, error) {
		if act.GetResource().Version == "v1beta2" {
			return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "kueue.x-k8s.io", Resource: "workloads"}, "")
		}
		return false, nil, nil
	})
	p2 := probetest.NewDeps(fake.NewSimpleClientset(), dyn2)
	probetest.FreezeNow(p2, base)
	chk2 := NewK8sUpgradeGangGuardCheck(p2).(*k8sUpgradeGangGuardCheck)
	res2 := probetest.Drive(t, t.Context(), p2, chk2)
	if res2.Pass || res2.Infra != nil {
		t.Fatalf("expected failure for stuck v1beta1 fallback Workload, got %+v", res2)
	}
	if m := probetest.FindMetric(t, "node_automation_k8s_upgrade_gang_issue", map[string]string{
		"namespace": "ml", "kind": "Workload", "name": "wl-v1beta1", "reason": reasonKueueWorkloadStuck,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected gauge=1 for v1beta1 fallback Workload, got %v", m)
	}
}

func TestK8sUpgradeGangGuardKueueQueuesAndCohortStarvation(t *testing.T) {
	base := time.Date(2026, 12, 1, 23, 0, 0, 0, time.UTC)
	k8sUpgradeGangIssueGauge.Reset()
	t.Cleanup(k8sUpgradeGangIssueGauge.Reset)

	cqInactive := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kueue.x-k8s.io/v1beta2",
		"kind":       "ClusterQueue",
		"metadata":   map[string]any{"name": "cq-inactive", "uid": "cq-1"},
		"status": map[string]any{
			"conditions": []any{map[string]any{"type": "Active", "status": "False"}},
		},
	}}
	cqStarved := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kueue.x-k8s.io/v1beta2",
		"kind":       "ClusterQueue",
		"metadata":   map[string]any{"name": "cq-starved", "uid": "cq-2"},
		"spec":       map[string]any{"cohort": "gpu-cohort"},
		"status": map[string]any{
			"conditions":        []any{map[string]any{"type": "Active", "status": "True"}},
			"pendingWorkloads":  int64(4),
			"admittedWorkloads": int64(0),
		},
	}}
	lqDangling := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kueue.x-k8s.io/v1beta2",
		"kind":       "LocalQueue",
		"metadata":   map[string]any{"namespace": "ml", "name": "lq-bad", "uid": "lq-1"},
		"spec":       map[string]any{"clusterQueue": "deleted-cq"},
	}}
	lqOK := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kueue.x-k8s.io/v1beta2",
		"kind":       "LocalQueue",
		"metadata":   map[string]any{"namespace": "ml", "name": "lq-ok", "uid": "lq-2"},
		"spec":       map[string]any{"clusterQueue": "cq-starved"},
	}}

	cs := fake.NewSimpleClientset()
	dyn := testutil.NewFakeDyn(gangListKinds(), cqInactive, cqStarved, lqDangling, lqOK)
	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	chk := NewK8sUpgradeGangGuardCheck(p).(*k8sUpgradeGangGuardCheck)

	// Sweep 1 (T0): cq-inactive + lq-bad fire immediately; cq-starved arms firstSeen (needs >=30m).
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass || res1.Infra != nil {
		t.Fatalf("expected FAIL on inactive CQ and dangling LQ, got %+v", res1)
	}
	if strings.Contains(res1.Why, "cq-starved") || strings.Contains(res1.Why, "lq-ok") {
		t.Fatalf("cq-starved (<30m) and lq-ok must not fire at T0: %s", res1.Why)
	}
	for _, want := range []struct{ ns, kind, name, reason string }{
		{"", "ClusterQueue", "cq-inactive", reasonKueueClusterQueueInactive},
		{"ml", "LocalQueue", "lq-bad", reasonKueueLocalQueueMissingCQ},
	} {
		if m := probetest.FindMetric(t, "node_automation_k8s_upgrade_gang_issue", map[string]string{
			"namespace": want.ns, "kind": want.kind, "name": want.name, "reason": want.reason,
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected gauge=1 for %+v, got %v", want, m)
		}
	}

	// Sweep 2 (+31m): cohort starvation now >=30m -> fires!
	probetest.FreezeNow(p, base.Add(31*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass || !strings.Contains(res2.Why, "cq-starved") {
		t.Fatalf("expected cq-starved cohort starvation after 31m, got %+v", res2)
	}
	if m := probetest.FindMetric(t, "node_automation_k8s_upgrade_gang_issue", map[string]string{
		"namespace": "", "kind": "ClusterQueue", "name": "cq-starved", "reason": reasonKueueCohortStarvation,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected gauge=1 for cohort starvation, got %v", m)
	}

	// Verify v1beta1 fallback when v1beta2 ClusterQueue/LocalQueue returns 404.
	cqV1B1 := cqInactive.DeepCopy()
	cqV1B1.SetAPIVersion("kueue.x-k8s.io/v1beta1")
	cqV1B1.SetName("cq-v1b1")
	dyn2 := testutil.NewFakeDyn(gangListKinds(), cqV1B1)
	dyn2.PrependReactor("list", "clusterqueues", func(act ktesting.Action) (bool, runtime.Object, error) {
		if act.GetResource().Version == "v1beta2" {
			return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "kueue.x-k8s.io", Resource: "clusterqueues"}, "")
		}
		return false, nil, nil
	})
	p2 := probetest.NewDeps(fake.NewSimpleClientset(), dyn2)
	probetest.FreezeNow(p2, base)
	chk2 := NewK8sUpgradeGangGuardCheck(p2).(*k8sUpgradeGangGuardCheck)
	res3 := probetest.Drive(t, t.Context(), p2, chk2)
	if res3.Pass || !strings.Contains(res3.Why, "cq-v1b1") {
		t.Fatalf("expected v1beta1 fallback ClusterQueue detection, got %+v", res3)
	}
}

func TestK8sUpgradeGangGuardKueue403CarriesLedgersAndPreservesCohortFirstSeen(t *testing.T) {
	base := time.Date(2026, 12, 1, 23, 30, 0, 0, time.UTC)
	k8sUpgradeGangIssueGauge.Reset()
	t.Cleanup(k8sUpgradeGangIssueGauge.Reset)

	cqInactive := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kueue.x-k8s.io/v1beta2",
		"kind":       "ClusterQueue",
		"metadata":   map[string]any{"name": "cq-inactive", "uid": "cq-1"},
		"status": map[string]any{
			"conditions": []any{map[string]any{"type": "Active", "status": "False"}},
		},
	}}
	cqStarving := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kueue.x-k8s.io/v1beta2",
		"kind":       "ClusterQueue",
		"metadata":   map[string]any{"name": "cq-starving", "uid": "cq-2"},
		"spec":       map[string]any{"cohort": "gpu-cohort"},
		"status": map[string]any{
			"conditions":        []any{map[string]any{"type": "Active", "status": "True"}},
			"pendingWorkloads":  int64(2),
			"admittedWorkloads": int64(0),
		},
	}}
	lqDangling := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kueue.x-k8s.io/v1beta2",
		"kind":       "LocalQueue",
		"metadata":   map[string]any{"namespace": "ml", "name": "lq-bad", "uid": "lq-1"},
		"spec":       map[string]any{"clusterQueue": "deleted-cq"},
	}}

	var forbidQueues atomic.Bool
	dyn := testutil.NewFakeDyn(gangListKinds(), cqInactive, cqStarving, lqDangling)
	dyn.PrependReactor("list", "clusterqueues", func(ktesting.Action) (bool, runtime.Object, error) {
		if forbidQueues.Load() {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "kueue.x-k8s.io", Resource: "clusterqueues"}, "", errors.New("rbac"))
		}
		return false, nil, nil
	})
	dyn.PrependReactor("list", "localqueues", func(ktesting.Action) (bool, runtime.Object, error) {
		if forbidQueues.Load() {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "kueue.x-k8s.io", Resource: "localqueues"}, "", errors.New("rbac"))
		}
		return false, nil, nil
	})

	p := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
	probetest.FreezeNow(p, base)
	chk := NewK8sUpgradeGangGuardCheck(p).(*k8sUpgradeGangGuardCheck)

	// Sweep 1 (T0): emit cq-inactive + lq-bad and arm kueue-cohort/cq-starving firstSeen.
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass || res1.Infra != nil {
		t.Fatalf("expected FAIL on Sweep 1, got %+v", res1)
	}
	if _, ok := chk.firstSeen.Seen("kueue-cohort/cq-starving", base); !ok {
		t.Fatal("expected kueue-cohort/cq-starving firstSeen entry to be armed")
	}

	// Sweep 2 (+15m): 403 Forbidden on ClusterQueue & LocalQueue must carry gauges without InfraErr and preserve kueue-cohort/ firstSeen.
	forbidQueues.Store(true)
	probetest.FreezeNow(p, base.Add(15*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass || res2.Infra != nil {
		t.Fatalf("403 must carry active ClusterQueue/LocalQueue tuples without InfraErr, got %+v", res2)
	}
	for _, want := range []struct{ ns, kind, name, reason string }{
		{"", "ClusterQueue", "cq-inactive", reasonKueueClusterQueueInactive},
		{"ml", "LocalQueue", "lq-bad", reasonKueueLocalQueueMissingCQ},
	} {
		if m := probetest.FindMetric(t, "node_automation_k8s_upgrade_gang_issue", map[string]string{
			"namespace": want.ns, "kind": want.kind, "name": want.name, "reason": want.reason,
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected carried gauge=1 for %+v on 403, got %v", want, m)
		}
	}
	if _, ok := chk.firstSeen.Seen("kueue-cohort/cq-starving", base.Add(15*time.Minute)); !ok {
		t.Fatal("403 on ClusterQueue must preserve kueue-cohort/ firstSeen entry")
	}

	// Sweep 3 (+31m): 403 clears -> cq-starving fires immediately because firstSeen was preserved from T0!
	forbidQueues.Store(false)
	probetest.FreezeNow(p, base.Add(31*time.Minute))
	res3 := probetest.Drive(t, t.Context(), p, chk)
	if res3.Pass || !strings.Contains(res3.Why, "cq-starving") {
		t.Fatalf("expected cq-starving to fire after 31m with preserved firstSeen, got %+v", res3)
	}
}
