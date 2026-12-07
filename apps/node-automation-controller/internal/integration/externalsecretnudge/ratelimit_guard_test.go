// ratelimit_guard_test.go — unit tests for ExternalSecrets thundering-herd 429
// anti-storm guard and ultra-short refreshInterval audit.
package externalsecretnudge

import (
	"fmt"
	"testing"
	"time"

	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	kfake "k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func esWithMsgAt(ns, name, ready, msg string, now time.Time, failingFor time.Duration) *unstructured.Unstructured {
	return testutil.Unstructured(
		k8smeta.GVRExternalSecretV1.GroupVersion().WithKind("ExternalSecret"),
		ns, name, map[string]any{"status": map[string]any{
			"conditions": []any{map[string]any{
				"type":               "Ready",
				"status":             ready,
				"reason":             "SecretSyncedError",
				"message":            msg,
				"lastTransitionTime": now.Add(-failingFor).UTC().Format(time.RFC3339),
			}},
		}})
}

func cssObjAt(name, ready string, now time.Time) *unstructured.Unstructured {
	return testutil.Unstructured(
		k8smeta.GVRClusterSecretStoreV1.GroupVersion().WithKind("ClusterSecretStore"),
		"", name, map[string]any{"status": map[string]any{
			"conditions": []any{map[string]any{
				"type":               "Ready",
				"status":             ready,
				"lastTransitionTime": now.Add(-time.Hour).UTC().Format(time.RFC3339),
			}},
		}})
}

func TestESORateLimitGuardSuppressesNudgeAndPrunes(t *testing.T) {
	t.Cleanup(func() {
		metrics.ESOStoreRateLimited.Reset()
		metrics.ESOShortRefreshInterval.Reset()
	})

	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	// Store 1 (ClusterSecretStore "vault") has 5 ESs reporting 429/ThrottlingException.
	// Store 2 (ClusterSecretStore "other") has 6 healthy ESs + 1 stuck non-429 ES
	// (so totalES=12, failingES=6 -> global storm 6*2>=12? Add 1 more healthy ES so failingES < 50%!).
	cssVault := cssObjAt("vault", "True", now)
	cssOther := cssObjAt("other", "True", now)

	var objs []runtime.Object
	objs = append(objs, cssVault, cssOther)

	msgs := []string{
		"429 Too Many Requests from vault",
		"API rate limit exceeded",
		"ThrottlingException: Rate exceeded",
		"provider returned status 429",
		"toomanyrequests: slow down",
	}
	for i, msg := range msgs {
		es := esWithMsgAt("apps", fmt.Sprintf("vault-es-%d", i), "False", msg, now, 30*time.Minute)
		esStoreRef(es, "ClusterSecretStore", "vault")
		objs = append(objs, es)
	}

	// Stuck ES on healthy "other" store -> SHOULD still be nudged.
	otherStuck := esWithMsgAt("apps", "other-stuck", "False", "transient network timeout", now, 30*time.Minute)
	esStoreRef(otherStuck, "ClusterSecretStore", "other")
	objs = append(objs, otherStuck)

	// 7 healthy ESs on "other" so global storm (failing >= 50%) is NOT active.
	for i := range 7 {
		okES := esWithMsgAt("apps", fmt.Sprintf("other-ok-%d", i), "True", "synced", now, 2*time.Hour)
		esStoreRef(okES, "ClusterSecretStore", "other")
		objs = append(objs, okES)
	}

	dyn := newDynFake(objs...)
	cs := kfake.NewSimpleClientset()
	n := &externalSecretNudge{
		queue:      "externalsecret-nudge",
		cs:         cs,
		dyn:        dyn,
		now:        func() time.Time { return now },
		storeReady: map[string]bool{},
	}

	if err := n.run(ctx); err != nil {
		t.Fatalf("run 1: %v", err)
	}

	// Vault store must be flagged rate-limited; none of its 5 ESs may be nudged.
	if v := ptestutil.ToFloat64(metrics.ESOStoreRateLimited.WithLabelValues("ClusterSecretStore", "vault")); v != 1 {
		t.Fatalf("expected eso_store_ratelimited=1 for vault, got %v", v)
	}
	for i := range msgs {
		name := fmt.Sprintf("vault-es-%d", i)
		if got := esAnnotation(t, dyn, k8smeta.GVRExternalSecretV1, "apps", name, esForceSyncAnno); got != "" {
			t.Fatalf("%s must NOT be nudged while store is rate-limited, got force-sync=%q", name, got)
		}
	}

	// Unrelated healthy store ES must still be nudged.
	if got := esAnnotation(t, dyn, k8smeta.GVRExternalSecretV1, "apps", "other-stuck", esForceSyncAnno); got == "" {
		t.Fatal("other-stuck on non-rate-limited store should have been nudged")
	}

	evs, _ := cs.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if len(evs.Items) != 1 || evs.Items[0].Reason != "ExternalSecretStoreRateLimited" {
		t.Fatalf("unexpected default events: %+v", evs.Items)
	}

	// Second run within 1h rate-limits Warning Event.
	now = now.Add(10 * time.Minute)
	if err := n.run(ctx); err != nil {
		t.Fatalf("run 2: %v", err)
	}
	evs, _ = cs.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if len(evs.Items) != 1 {
		t.Fatalf("expected ExternalSecretStoreRateLimited rate-limited to 1, got %d", len(evs.Items))
	}

	// Recover vault ESs -> gauge prunes cleanly.
	for i := range msgs {
		name := fmt.Sprintf("vault-es-%d", i)
		u, err := dyn.Resource(k8smeta.GVRExternalSecretV1).Namespace("apps").Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		_ = unstructured.SetNestedSlice(u.Object, []any{map[string]any{
			"type":   "Ready",
			"status": "True",
		}}, "status", "conditions")
		if _, err := dyn.Resource(k8smeta.GVRExternalSecretV1).Namespace("apps").Update(ctx, u, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(10 * time.Minute)
	if err := n.run(ctx); err != nil {
		t.Fatalf("run 3: %v", err)
	}
	if cnt := ptestutil.CollectAndCount(metrics.ESOStoreRateLimited); cnt != 0 {
		t.Fatalf("expected 0 eso_store_ratelimited series after recovery, got %d", cnt)
	}
}

func TestESORateLimitOnStoreStatusAndShortRefreshInterval(t *testing.T) {
	t.Cleanup(func() {
		metrics.ESOStoreRateLimited.Reset()
		metrics.ESOShortRefreshInterval.Reset()
	})

	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	// Namespaced SecretStore reporting 429 on its own Ready=False condition.
	ss := testutil.Unstructured(
		k8smeta.GVRSecretStoreV1.GroupVersion().WithKind("SecretStore"),
		"apps", "aws-sm", map[string]any{"status": map[string]any{
			"conditions": []any{map[string]any{
				"type":    "Ready",
				"status":  "False",
				"reason":  "InvalidProviderConfig",
				"message": "ThrottlingException: Rate exceeded",
			}},
		}})

	esShort := esObj("apps", "too-fast", "True", time.Hour)
	_ = unstructured.SetNestedField(esShort.Object, "30s", "spec", "refreshInterval")
	esStoreRef(esShort, "SecretStore", "aws-sm")

	esSyncOnce := esObj("apps", "sync-once", "True", time.Hour)
	_ = unstructured.SetNestedField(esSyncOnce.Object, "0", "spec", "refreshInterval")
	esStoreRef(esSyncOnce, "SecretStore", "aws-sm")

	esNormal := esObj("apps", "normal-ri", "True", time.Hour)
	_ = unstructured.SetNestedField(esNormal.Object, "5m", "spec", "refreshInterval")
	esStoreRef(esNormal, "SecretStore", "aws-sm")

	// Also include a ClusterSecretStore so run() reaches list SecretStores.
	css := cssObj("global-css", "True")

	dyn := newDynFake(css, ss, esShort, esSyncOnce, esNormal)
	cs := kfake.NewSimpleClientset()
	n := &externalSecretNudge{
		queue:      "externalsecret-nudge",
		cs:         cs,
		dyn:        dyn,
		now:        func() time.Time { return now },
		storeReady: map[string]bool{},
	}

	if err := n.run(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}

	if v := ptestutil.ToFloat64(metrics.ESOStoreRateLimited.WithLabelValues("SecretStore", "apps/aws-sm")); v != 1 {
		t.Fatalf("expected eso_store_ratelimited=1 for SecretStore apps/aws-sm, got %v", v)
	}
	if v := ptestutil.ToFloat64(metrics.ESOShortRefreshInterval.WithLabelValues("apps", "too-fast")); v != 1 {
		t.Fatalf("expected short_refresh_interval=1 for apps/too-fast, got %v", v)
	}
	if cnt := ptestutil.CollectAndCount(metrics.ESOShortRefreshInterval); cnt != 1 {
		t.Fatalf("expected only 1 short_refresh_interval series, got %d", cnt)
	}

	evs, _ := cs.EventsV1().Events("apps").List(ctx, metav1.ListOptions{})
	if len(evs.Items) != 2 {
		t.Fatalf("expected 2 Warning events in apps (SecretStore rate limit + short refreshInterval), got %d", len(evs.Items))
	}

	// Fix refreshInterval -> short_refresh_interval series prunes cleanly.
	u, _ := dyn.Resource(k8smeta.GVRExternalSecretV1).Namespace("apps").Get(ctx, "too-fast", metav1.GetOptions{})
	_ = unstructured.SetNestedField(u.Object, "2m", "spec", "refreshInterval")
	_, _ = dyn.Resource(k8smeta.GVRExternalSecretV1).Namespace("apps").Update(ctx, u, metav1.UpdateOptions{})
	now = now.Add(10 * time.Minute)
	if err := n.run(ctx); err != nil {
		t.Fatalf("run 2: %v", err)
	}
	if cnt := ptestutil.CollectAndCount(metrics.ESOShortRefreshInterval); cnt != 0 {
		t.Fatalf("expected 0 short_refresh_interval series after fix, got %d", cnt)
	}
}

func TestH17ExternalSecretNudgeScopesOnePasswordAndSuppresses429Bounce(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	connectPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "onepassword", Name: "onepassword-connect-0",
			Labels: map[string]string{"app.kubernetes.io/name": "onepassword-connect"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	// Non-1Password down ClusterSecretStore must NOT bounce 1Password Connect.
	vaultCSS := testutil.Unstructured(k8smeta.GVRClusterSecretStoreV1.GroupVersion().WithKind("ClusterSecretStore"), "", "vault-store", map[string]any{
		"spec": map[string]any{"provider": map[string]any{"vault": map[string]any{}}},
		"status": map[string]any{"conditions": []any{map[string]any{
			"type": "Ready", "status": "False", "reason": "StoreError",
			"lastTransitionTime": now.Add(-15 * time.Minute).UTC().Format(time.RFC3339),
		}}},
	})
	cs1 := kfake.NewSimpleClientset(connectPod)
	n1 := &externalSecretNudge{queue: "externalsecret-nudge", cs: cs1, dyn: newDynFake(vaultCSS), now: func() time.Time { return now }, storeReady: map[string]bool{}}
	if err := n1.run(ctx); err != nil {
		t.Fatal(err)
	}
	for _, act := range cs1.Actions() {
		if (act.GetVerb() == "delete" && act.GetResource().Resource == "pods") ||
			(act.GetVerb() == "create" && act.GetSubresource() == "eviction") {
			t.Fatal("non-1Password ClusterSecretStore down must not bounce onepassword-connect")
		}
	}

	// Rate-limited (HTTP 429) 1Password ClusterSecretStore must suppress Connect bounce.
	opCSS := testutil.Unstructured(k8smeta.GVRClusterSecretStoreV1.GroupVersion().WithKind("ClusterSecretStore"), "", "op-store", map[string]any{
		"spec": map[string]any{"provider": map[string]any{"onepassword": map[string]any{"connectHost": "http://connect"}}},
		"status": map[string]any{"conditions": []any{map[string]any{
			"type": "Ready", "status": "False", "reason": "RateLimited",
			"message":            "429 Too Many Requests from 1Password Connect",
			"lastTransitionTime": now.Add(-20 * time.Minute).UTC().Format(time.RFC3339),
		}}},
	})
	cs2 := kfake.NewSimpleClientset(connectPod)
	n2 := &externalSecretNudge{queue: "externalsecret-nudge", cs: cs2, dyn: newDynFake(opCSS), now: func() time.Time { return now }, storeReady: map[string]bool{}}
	if err := n2.run(ctx); err != nil {
		t.Fatal(err)
	}
	for _, act := range cs2.Actions() {
		if (act.GetVerb() == "delete" && act.GetResource().Resource == "pods") ||
			(act.GetVerb() == "create" && act.GetSubresource() == "eviction") {
			t.Fatal("429 rate-limited 1Password store must suppress onepassword-connect bounce")
		}
	}
}
