package externalsecretnudge

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func makeESOCtrlPod(name string, created time.Time) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         esoNamespace,
			Name:              name,
			UID:               "uid-" + corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name}}.UID,
			CreationTimestamp: metav1.NewTime(created),
			Labels:            map[string]string{"app.kubernetes.io/name": "external-secrets", "app.kubernetes.io/component": "controller"},
			OwnerReferences:   []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "eso-rs", Controller: ptr.To(true)}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			Conditions: []corev1.PodCondition{{
				Type:   corev1.PodReady,
				Status: corev1.ConditionTrue,
			}},
		},
	}
}

func makeESObj(ns, name, storeKind, storeName, delPolicy, refreshInterval, refreshTime, readyStatus, readyMsg string) *unstructured.Unstructured {
	spec := map[string]any{
		"secretStoreRef": map[string]any{
			"kind": storeKind,
			"name": storeName,
		},
	}
	if delPolicy != "" {
		spec["target"] = map[string]any{"deletionPolicy": delPolicy}
	}
	if refreshInterval != "" {
		spec["refreshInterval"] = refreshInterval
	}
	status := map[string]any{
		"conditions": []any{map[string]any{
			"type":    "Ready",
			"status":  readyStatus,
			"message": readyMsg,
		}},
	}
	if refreshTime != "" {
		status["refreshTime"] = refreshTime
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "external-secrets.io/v1",
		"kind":       "ExternalSecret",
		"metadata":   map[string]any{"namespace": ns, "name": name, "uid": "es-" + ns + "-" + name},
		"spec":       spec,
		"status":     status,
	}}
}

func makeStoreObj(kind, ns, name, readyStatus, msg string) *unstructured.Unstructured {
	meta := map[string]any{"name": name, "uid": "st-" + name}
	if ns != "" {
		meta["namespace"] = ns
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "external-secrets.io/v1",
		"kind":       kind,
		"metadata":   meta,
		"status": map[string]any{
			"conditions": []any{map[string]any{
				"type":    "Ready",
				"status":  readyStatus,
				"message": msg,
			}},
		},
	}}
}

func TestESOHardeningControllerBounceDeletionPolicyAndStaleRefresh(t *testing.T) {
	ESOStoreDeletionPolicyRisk.Reset()
	esoStaleRefreshGauge.Reset()
	t.Cleanup(func() {
		ESOStoreDeletionPolicyRisk.Reset()
		esoStaleRefreshGauge.Reset()
	})

	now := time.Date(2026, 12, 2, 15, 0, 0, 0, time.UTC)
	storeA := makeStoreObj("ClusterSecretStore", "", "aws-a", "False", "ExpiredTokenException: token expired")
	storeB := makeStoreObj("ClusterSecretStore", "", "aws-b", "False", "ExpiredTokenException: token expired")
	storeHealthy := makeStoreObj("ClusterSecretStore", "", "ok-store", "True", "Ready")

	esDelRisk := makeESObj("apps", "es-del", "ClusterSecretStore", "aws-a", "Delete", "1h", now.Add(-10*time.Minute).Format(time.RFC3339), "False", "ExpiredTokenException")
	esStale := makeESObj("apps", "es-stale", "ClusterSecretStore", "ok-store", "Retain", "10m", now.Add(-35*time.Minute).Format(time.RFC3339), "True", "SecretSynced")
	esSafe := makeESObj("apps", "es-safe", "ClusterSecretStore", "ok-store", "Delete", "10m", now.Add(-5*time.Minute).Format(time.RFC3339), "True", "SecretSynced")

	podOldest := makeESOCtrlPod("external-secrets-ctrl-old", now.Add(-2*time.Hour))
	podOldest.UID = "uid-old"
	podNewer := makeESOCtrlPod("external-secrets-ctrl-new", now.Add(-30*time.Minute))
	podNewer.UID = "uid-new"
	podWebhook := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         esoNamespace,
			Name:              "external-secrets-webhook-1",
			UID:               "uid-wh",
			CreationTimestamp: metav1.NewTime(now.Add(-5 * time.Hour)),
			OwnerReferences:   []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "wh-rs", Controller: ptr.To(true)}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			Conditions: []corev1.PodCondition{{
				Type:   corev1.PodReady,
				Status: corev1.ConditionTrue,
			}},
		},
	}

	// Dry-run suppresses bounce, still emits gauges.
	heal.ConfigureDryRun(false, map[string]bool{"externalsecret-nudge": true})
	t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })

	cs := fake.NewSimpleClientset(podOldest, podNewer, podWebhook)
	testhelp.EmulateEviction(cs)
	var deletedPods atomic.Int32
	cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		if ca, ok := a.(ktesting.CreateAction); ok && ca.GetSubresource() == "eviction" {
			deletedPods.Add(1)
		}
		return false, nil, nil
	})
	cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		t.Fatal("maybeHealESOControllerPod must use EvictPod, not raw DeletePod")
		return false, nil, nil
	})
	dyn := testutil.NewDynamicClient(storeA, storeB, storeHealthy, esDelRisk, esStale, esSafe)

	n := &externalSecretNudge{
		cs:         cs,
		dyn:        dyn,
		queue:      "externalsecret-nudge",
		now:        func() time.Time { return now },
		storeReady: map[string]bool{},
	}

	if err := n.run(heal.WithModule(t.Context(), "externalsecret-nudge")); err != nil {
		t.Fatal(err)
	}
	if deletedPods.Load() != 0 {
		t.Fatalf("dry-run must NOT delete controller pod, got %d", deletedPods.Load())
	}

	// Verify ESOStoreDeletionPolicyRisk and stale refresh gauges.
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_eso_store_deletion_policy_risk",
		map[string]string{"namespace": "apps", "name": "es-del", "store_kind": "ClusterSecretStore", "store": "aws-a"}); !ok || v != 1 {
		t.Fatalf("expected ESOStoreDeletionPolicyRisk=1, got (%v, %v)", v, ok)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_eso_store_deletion_policy_risk",
		map[string]string{"namespace": "apps", "name": "es-safe", "store_kind": "ClusterSecretStore", "store": "ok-store"}); ok {
		t.Fatal("healthy store with deletionPolicy=Delete must NOT trigger risk gauge")
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_externalsecret_stale_refresh",
		map[string]string{"namespace": "apps", "name": "es-stale"}); !ok || v != 1 {
		t.Fatalf("expected stale refresh gauge=1 for apps/es-stale, got (%v, %v)", v, ok)
	}

	// Disable dry-run -> bounces single oldest controller pod (not webhook, not newer).
	heal.ConfigureDryRun(false, nil)
	if err := n.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if deletedPods.Load() != 1 {
		t.Fatalf("expected single-pod bounce (1 delete), got %d", deletedPods.Load())
	}
	if _, err := cs.CoreV1().Pods(esoNamespace).Get(t.Context(), "external-secrets-ctrl-old", metav1.GetOptions{}); err == nil {
		t.Fatal("expected oldest controller pod to be deleted")
	}
	if _, err := cs.CoreV1().Pods(esoNamespace).Get(t.Context(), "external-secrets-ctrl-new", metav1.GetOptions{}); err != nil {
		t.Fatal("newer controller pod must NOT be deleted on single-pod bounce")
	}
	if _, err := cs.CoreV1().Pods(esoNamespace).Get(t.Context(), "external-secrets-webhook-1", metav1.GetOptions{}); err != nil {
		t.Fatal("webhook pod must NEVER be deleted")
	}

	// Inside 30m cooldown -> no second bounce.
	now = now.Add(10 * time.Minute)
	if err := n.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if deletedPods.Load() != 1 {
		t.Fatalf("30m cooldown must block second bounce, got %d", deletedPods.Load())
	}

	// Past 30m cooldown, under maintenance hold -> blocked by heal.Gate.
	now = now.Add(25 * time.Minute)
	cordoned := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w1"},
		Spec: corev1.NodeSpec{
			Unschedulable: true,
			Taints: []corev1.Taint{{
				Key:       kube.UnschedulableTaintKey,
				Effect:    corev1.TaintEffectNoSchedule,
				TimeAdded: new(metav1.NewTime(now.Add(-5 * time.Minute))),
			}},
		},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	_, _ = cs.CoreV1().Nodes().Create(t.Context(), cordoned, metav1.CreateOptions{})
	if err := n.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if deletedPods.Load() != 1 {
		t.Fatalf("heal.Gate maintenance hold must block controller bounce, got %d", deletedPods.Load())
	}

	// Single-store ExpiredTokenException (recover storeB) + clear hold -> must NOT bounce (<2 stores).
	_ = cs.CoreV1().Nodes().Delete(t.Context(), "w1", metav1.DeleteOptions{})
	_ = appsv1.Deployment{}
	storeBCopy := storeB.DeepCopy()
	_ = unstructured.SetNestedSlice(storeBCopy.Object, []any{map[string]any{"type": "Ready", "status": "True", "message": "Ready"}}, "status", "conditions")
	_, _ = dyn.Resource(clusterSecretStoreGVRs[0]).Update(t.Context(), storeBCopy, metav1.UpdateOptions{})
	if err := n.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if deletedPods.Load() != 1 {
		t.Fatalf("single-store ExpiredTokenException must NOT trigger controller bounce, got %d", deletedPods.Load())
	}
}

func TestESOHardeningReadySiblingsAndPDBRefusal(t *testing.T) {
	now := time.Date(2026, 12, 2, 15, 0, 0, 0, time.UTC)
	storeA := makeStoreObj("ClusterSecretStore", "", "aws-a", "False", "ExpiredTokenException: token expired")
	storeB := makeStoreObj("ClusterSecretStore", "", "aws-b", "False", "ExpiredTokenException: token expired")

	t.Run("skips bounce when ReadySiblings < 1 (sole controller pod)", func(t *testing.T) {
		solePod := makeESOCtrlPod("external-secrets-ctrl-0", now.Add(-time.Hour))
		solePod.UID = "uid-sole"
		cs := fake.NewSimpleClientset(solePod)
		testhelp.EmulateEviction(cs)
		var evictions atomic.Int32
		cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			if ca, ok := a.(ktesting.CreateAction); ok && ca.GetSubresource() == "eviction" {
				evictions.Add(1)
			}
			return false, nil, nil
		})
		n := &externalSecretNudge{
			cs:         cs,
			dyn:        testutil.NewDynamicClient(storeA, storeB),
			queue:      "externalsecret-nudge",
			now:        func() time.Time { return now },
			storeReady: map[string]bool{},
		}
		if err := n.run(t.Context()); err != nil {
			t.Fatal(err)
		}
		if evictions.Load() != 0 {
			t.Fatalf("expected 0 evictions with ReadySiblings < 1, got %d", evictions.Load())
		}
	})

	t.Run("PDB 429 refusal refunds grant and target without stamping cooldown", func(t *testing.T) {
		pod1 := makeESOCtrlPod("external-secrets-ctrl-0", now.Add(-2*time.Hour))
		pod1.UID = "uid-1"
		pod2 := makeESOCtrlPod("external-secrets-ctrl-1", now.Add(-1*time.Hour))
		pod2.UID = "uid-2"
		cs := fake.NewSimpleClientset(pod1, pod2)
		cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			if ca, ok := a.(ktesting.CreateAction); ok && ca.GetSubresource() == "eviction" {
				return true, nil, apierrors.NewTooManyRequests("pdb active", 0)
			}
			return false, nil, nil
		})
		pol := heal.NewPolicy()
		pol.ConfigureBudget(1, time.Hour)
		ctx := heal.WithPolicy(t.Context(), pol)
		n := &externalSecretNudge{
			cs:         cs,
			dyn:        testutil.NewDynamicClient(storeA, storeB),
			queue:      "externalsecret-nudge",
			now:        func() time.Time { return now },
			storeReady: map[string]bool{},
		}
		if err := n.run(ctx); err != nil {
			t.Fatal(err)
		}
		if n.controllerHeals.CooledDown(esoControllerHealKey, esoControllerHealCooldown, now) {
			t.Fatal("PDB 429 refusal must NOT stamp controllerHeals cooldown")
		}
		// Grant and target breaker slot were refunded so budget=1 is still available.
		if ok, _ := heal.Allowed(t.Context(), logr.Discard(), heal.GateOpts{
			Policy: pol, CS: cs, Dyn: n.dyn, Key: "other-grant-check", Now: now,
		}); !ok {
			t.Fatal("expected fleet budget grant refunded on PDB 429 eviction refusal")
		}
		if ok, why := pol.TryAcquireTarget("externalsecret-nudge", esoControllerHealKey, now); !ok {
			t.Fatalf("expected target breaker slot refunded on PDB 429 eviction refusal, got reason=%q", why)
		}
	})
}
