package security

import (
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func vaultSyncListKinds() map[schema.GroupVersionResource]string {
	kinds := maps.Clone(testutil.DynListKinds())
	kinds[vaultSyncGVRVaultAuth] = "VaultAuthList"
	kinds[vaultSyncGVRVaultStaticSecret] = "VaultStaticSecretList"
	kinds[vaultSyncGVRVaultDynamicSecret] = "VaultDynamicSecretList"
	return kinds
}

func vaultSyncMakeCR(kind, ns, name, condType, condStatus string, since time.Time) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "secrets.hashicorp.com/v1beta1",
		"kind":       kind,
		"metadata": map[string]any{
			"namespace": ns,
			"name":      name,
			"uid":       kind + "-" + ns + "-" + name,
		},
		"status": map[string]any{
			"conditions": []any{map[string]any{
				"type":               condType,
				"status":             condStatus,
				"message":            "sync failed",
				"lastTransitionTime": since.Format(time.RFC3339),
			}},
		},
	}}
}

func TestVaultSecretsSyncGuardStrictPresenceGate(t *testing.T) {
	vaultSyncDegradedGauge.Reset()
	t.Cleanup(vaultSyncDegradedGauge.Reset)

	var promCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		promCalls.Add(1)
		_, _ = io.WriteString(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
	}))
	defer srv.Close()

	cs := fake.NewSimpleClientset(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "web-0"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	})
	dyn := testutil.NewFakeDyn(vaultSyncListKinds())
	for _, sp := range vaultSyncSpecs {
		resName := sp.gvr.Resource
		grp := sp.gvr.Group
		dyn.PrependReactor("list", resName, func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: grp, Resource: resName}, "")
		})
	}

	p := probetest.NewDeps(cs, dyn)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	chk := NewVaultSecretsSyncGuardCheck(p).(*vaultSyncGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass when Vault absent, got %+v", res)
	}
	if promCalls.Load() != 0 {
		t.Fatalf("expected ZERO PromQL calls when Vault absent, got %d", promCalls.Load())
	}
}

func TestVaultSecretsSyncGuardDetectionAndInitStuck(t *testing.T) {
	vaultSyncDegradedGauge.Reset()
	t.Cleanup(vaultSyncDegradedGauge.Reset)
	now := time.Date(2026, 12, 1, 16, 0, 0, 0, time.UTC)

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "vault_core_unsealed") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "vault", "pod": "vault-0"},
				Value:  0,
			}}
		}
		return nil
	})

	vaBad := vaultSyncMakeCR("VaultAuth", "apps", "va-bad", "Valid", "False", now.Add(-20*time.Minute))
	vssBad := vaultSyncMakeCR("VaultStaticSecret", "apps", "vss-bad", "SecretSynced", "False", now.Add(-16*time.Minute))
	vdsBad := vaultSyncMakeCR("VaultDynamicSecret", "apps", "vds-bad", "Synced", "False", now.Add(-16*time.Minute))
	vssYoung := vaultSyncMakeCR("VaultStaticSecret", "apps", "vss-young", "SecretSynced", "False", now.Add(-5*time.Minute))

	vaultPodSealed := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "vault",
			Name:      "vault-0",
			UID:       "v-0",
			Labels:    map[string]string{"app.kubernetes.io/name": "vault", "vault-sealed": "true"},
		},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}},
		},
	}
	initStuckPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "apps",
			Name:              "app-init-stuck",
			UID:               "p-init",
			CreationTimestamp: metav1.NewTime(now.Add(-15 * time.Minute)),
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			InitContainerStatuses: []corev1.ContainerStatus{{
				Name:  "vault-agent-init",
				Ready: false,
				State: corev1.ContainerState{
					Running: &corev1.ContainerStateRunning{StartedAt: metav1.NewTime(now.Add(-12 * time.Minute))},
				},
			}},
		},
	}

	cs := fake.NewSimpleClientset(vaultPodSealed, initStuckPod)
	dyn := testutil.NewFakeDyn(vaultSyncListKinds(), vaBad, vssBad, vdsBad, vssYoung)
	p := probetest.NewDeps(cs, dyn)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	probetest.FreezeNow(p, now)
	chk := NewVaultSecretsSyncGuardCheck(p).(*vaultSyncGuardCheck)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL, got %+v", res)
	}
	if strings.Contains(res.Why, "vss-young") {
		t.Fatalf("young VaultStaticSecret should not trigger before 15m: %s", res.Why)
	}

	for _, want := range []struct{ kind, ns, name, reason string }{
		{"Vault", "vault", "vault-0", vaultSyncReasonSealed},
		{"VaultAuth", "apps", "va-bad", vaultSyncReasonAuthInvalid},
		{"VaultStaticSecret", "apps", "vss-bad", vaultSyncReasonSyncFailed},
		{"VaultDynamicSecret", "apps", "vds-bad", vaultSyncReasonSyncFailed},
		{"Pod", "apps", "app-init-stuck", vaultSyncReasonInitStuck},
	} {
		if g := probetest.FindMetric(t, "node_automation_vault_secrets_degraded", map[string]string{
			"kind": want.kind, "namespace": want.ns, "name": want.name, "reason": want.reason,
		}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("expected gauge=1 for %+v, got %v", want, g)
		}
	}

	evs, err := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 4 {
		t.Fatalf("expected 4 VaultSecretsDegraded Warning Events in apps, got %d (err=%v)", len(evs.Items), err)
	}
}

func TestVaultSecretsSyncGuardNudgeAndSealedExclusion(t *testing.T) {
	now := time.Date(2026, 12, 1, 17, 0, 0, 0, time.UTC)

	t.Run("never nudges when Vault is sealed", func(t *testing.T) {
		vaultSyncDegradedGauge.Reset()
		t.Cleanup(vaultSyncDegradedGauge.Reset)
		t.Setenv(vaultSyncNudgeEnv, "true")

		vaultSealedPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "vault",
				Name:      "vault-0",
				UID:       "v-0",
				Labels:    map[string]string{"app.kubernetes.io/name": "vault", "vault-sealed": "true"},
			},
			Status: corev1.PodStatus{
				Phase:      corev1.PodRunning,
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionFalse}},
			},
		}
		vssBad := vaultSyncMakeCR("VaultStaticSecret", "apps", "vss-bad", "SecretSynced", "False", now.Add(-20*time.Minute))
		cs := fake.NewSimpleClientset(vaultSealedPod)
		dyn := testutil.NewFakeDyn(vaultSyncListKinds(), vssBad)
		var patches atomic.Int32
		dyn.PrependReactor("patch", "vaultstaticsecrets", func(ktesting.Action) (bool, runtime.Object, error) {
			patches.Add(1)
			return false, nil, nil
		})

		p := probetest.NewDeps(cs, dyn)
		chkPVaultSyncGuardCheck := NewVaultSecretsSyncGuardCheck(p).(*vaultSyncGuardCheck)
		probetest.FreezeNow(p, now)
		chk := chkPVaultSyncGuardCheck
		if !chk.nudgeEnabled {
			t.Fatalf("expected %s default true", vaultSyncNudgeEnv)
		}
		_ = probetest.Drive(t, t.Context(), p, chk)

		if patches.Load() != 0 {
			t.Fatalf("expected ZERO nudge patches when Vault is sealed, got %d", patches.Load())
		}
	})

	t.Run("nudges wedged VaultStaticSecret and VaultAuth when Vault is unsealed (default-on)", func(t *testing.T) {
		vaultSyncDegradedGauge.Reset()
		t.Cleanup(vaultSyncDegradedGauge.Reset)

		vaultReadyPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "vault",
				Name:      "vault-0",
				UID:       types.UID("v-ready"),
				Labels:    map[string]string{"app.kubernetes.io/name": "vault"},
			},
			Status: corev1.PodStatus{
				Phase:      corev1.PodRunning,
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			},
		}
		vssBad := vaultSyncMakeCR("VaultStaticSecret", "apps", "vss-bad", "SecretSynced", "False", now.Add(-20*time.Minute))
		vaBad := vaultSyncMakeCR("VaultAuth", "apps", "va-bad", "Valid", "False", now.Add(-20*time.Minute))
		cs := fake.NewSimpleClientset(vaultReadyPod)
		dyn := testutil.NewFakeDyn(vaultSyncListKinds(), vssBad, vaBad)
		var patches atomic.Int32
		dyn.PrependReactor("patch", "*", func(ktesting.Action) (bool, runtime.Object, error) {
			patches.Add(1)
			return false, nil, nil
		})

		p := probetest.NewDeps(cs, dyn)
		chkPVaultSyncGuardCheck := NewVaultSecretsSyncGuardCheck(p).(*vaultSyncGuardCheck)
		probetest.FreezeNow(p, now)
		chk := chkPVaultSyncGuardCheck
		if !chk.nudgeEnabled {
			t.Fatalf("expected %s default true", vaultSyncNudgeEnv)
		}
		_ = probetest.Drive(t, t.Context(), p, chk)

		if patches.Load() != 2 {
			t.Fatalf("expected 2 nudge patches when Vault unsealed, got %d", patches.Load())
		}
		gotVSS, err := dyn.Resource(vaultSyncGVRVaultStaticSecret).Namespace("apps").Get(t.Context(), "vss-bad", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if gotVSS.GetAnnotations()[vaultSyncNudgeAnno] == "" {
			t.Fatalf("expected %s annotation stamped on VaultStaticSecret", vaultSyncNudgeAnno)
		}

		// Dry-run suppresses patches cleanly.
		heal.ConfigureDryRun(false, map[string]bool{CheckNameVaultSecretsSyncGuard: true})
		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })
		patches.Store(0)
		probetest.FreezeNow(p, now.Add(time.Hour))
		_ = probetest.Drive(t, t.Context(), p, chk)
		if patches.Load() != 0 {
			t.Fatalf("expected 0 patches under dry-run, got %d", patches.Load())
		}
	})

	t.Run("does not nudge when opted out via false", func(t *testing.T) {
		vaultSyncDegradedGauge.Reset()
		t.Cleanup(vaultSyncDegradedGauge.Reset)
		t.Setenv(vaultSyncNudgeEnv, "false")

		vaultReadyPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "vault",
				Name:      "vault-0",
				UID:       types.UID("v-ready"),
				Labels:    map[string]string{"app.kubernetes.io/name": "vault"},
			},
			Status: corev1.PodStatus{
				Phase:      corev1.PodRunning,
				Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
			},
		}
		vssBad := vaultSyncMakeCR("VaultStaticSecret", "apps", "vss-bad", "SecretSynced", "False", now.Add(-20*time.Minute))
		cs := fake.NewSimpleClientset(vaultReadyPod)
		dyn := testutil.NewFakeDyn(vaultSyncListKinds(), vssBad)
		var patches atomic.Int32
		dyn.PrependReactor("patch", "vaultstaticsecrets", func(ktesting.Action) (bool, runtime.Object, error) {
			patches.Add(1)
			return false, nil, nil
		})

		p := probetest.NewDeps(cs, dyn)
		chkPVaultSyncGuardCheck := NewVaultSecretsSyncGuardCheck(p).(*vaultSyncGuardCheck)
		probetest.FreezeNow(p, now)
		chk := chkPVaultSyncGuardCheck
		if chk.nudgeEnabled {
			t.Fatalf("expected nudgeEnabled=false when %s=false", vaultSyncNudgeEnv)
		}
		_ = probetest.Drive(t, t.Context(), p, chk)

		if patches.Load() != 0 {
			t.Fatalf("expected ZERO nudge patches when opted out via false, got %d", patches.Load())
		}
	})
}

func TestVaultSecretsSyncGuardExcludesTerminalAndJobPodsFromServerPods(t *testing.T) {
	vaultSyncDegradedGauge.Reset()
	t.Cleanup(vaultSyncDegradedGauge.Reset)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	readyServer := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "vault",
			Name:      "vault-0",
			UID:       types.UID("vault-0"),
			Labels:    map[string]string{"app.kubernetes.io/name": "vault"},
		},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		},
	}
	succeededJob := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "vault",
			Name:      "vault-init-abc",
			UID:       types.UID("vault-init"),
			Labels:    map[string]string{"app.kubernetes.io/name": "vault", "batch.kubernetes.io/job-name": "vault-init"},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "batch/v1", Kind: "Job", Name: "vault-init", Controller: ptr.To(true),
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodSucceeded},
	}
	failedStandalone := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "vault",
			Name:      "vault-snapshot-old",
			UID:       types.UID("vault-snap"),
			Labels:    map[string]string{"app.kubernetes.io/name": "vault"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodFailed},
	}
	runningJob := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "vault",
			Name:      "vault-backup-run",
			UID:       types.UID("vault-backup"),
			Labels:    map[string]string{"app.kubernetes.io/name": "vault", "job-name": "vault-backup"},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "batch/v1", Kind: "Job", Name: "vault-backup", Controller: ptr.To(true),
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	cs := fake.NewSimpleClientset(readyServer, succeededJob, failedStandalone, runningJob)
	p := probetest.NewDeps(cs, testutil.NewFakeDyn(vaultSyncListKinds()))
	probetest.FreezeNow(p, now)
	res := probetest.Drive(t, t.Context(), p, NewVaultSecretsSyncGuardCheck(p))
	if !res.Pass {
		t.Fatalf("terminal and Job-owned Vault pods must not trigger vault_sealed, got %+v", res)
	}
	for _, excluded := range []string{"vault-init-abc", "vault-snapshot-old", "vault-backup-run"} {
		if m := probetest.FindMetric(t, "node_automation_vault_secrets_sync_degraded", map[string]string{
			"kind": "Vault", "namespace": "vault", "name": excluded, "reason": vaultSyncReasonSealed,
		}); m != nil {
			t.Fatalf("terminal/Job pod %s unexpectedly flagged as sealed Vault server: %v", excluded, m)
		}
	}
}
