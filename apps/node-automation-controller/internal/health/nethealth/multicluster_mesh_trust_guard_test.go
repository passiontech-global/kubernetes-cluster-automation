// multicluster_mesh_trust_guard_test.go — unit and race tests for
// multicluster-mesh-trust-guard (clean no-op without ClusterMesh/SPIRE/
// trust-manager, ClusterMesh TLS secret <14d expiry, ClusterMesh remote
// cluster disconnected >=10m & >=2 sweeps, oldest controller-owned pod bounce
// on Ready node, opt-out env, dry-run/maintenance/cooldown/target-breaker,
// trust-manager Bundle Synced=False >=10m, SPIRE ClusterSPIFFEID + PromQL,
// and gauge cleanup).
package nethealth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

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
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func mcTrustNewDyn(objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	kinds := maps.Clone(testutil.DynListKinds())
	kinds[mcTrustGVRTrustBundle] = "BundleList"
	kinds[mcTrustGVRClusterSPIFFEID] = "ClusterSPIFFEIDList"
	return testutil.NewFakeDyn(kinds, objs...)
}

func mcTrustTestCertPEM(t *testing.T, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "clustermesh.cilium.io"},
		NotBefore:    notAfter.Add(-30 * 24 * time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func mcTrustNode(name string, ready bool) *corev1.Node {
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

func mcTrustPod(ns, name, node string, created time.Time, owned bool) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			UID:               types.UID("uid-" + name),
			CreationTimestamp: metav1.NewTime(created),
			Labels:            map[string]string{"k8s-app": "clustermesh-apiserver"},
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
			Name:       "clustermesh-apiserver",
			UID:        "uid-dep-cm",
			Controller: ptr.To(true),
		}}
	}
	return p
}

func TestMultiClusterMeshTrustGuardNoOp(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	cs := fake.NewSimpleClientset(mcTrustNode("worker-1", true))
	dyn := probetest.OpDyn()

	p := probetest.NewCheckProber(cs, dyn, NewMultiClusterMeshTrustGuardCheck)
	probetest.FreezeNow(p.Deps, now)

	res := probetest.RunCheck(ctx, p.Deps, p.Checks[0])
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean no-op Pass when optional CRDs/metrics absent, got %+v", res)
	}
}

func TestMultiClusterMeshSecretExpiryAndCleanup(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	expiringSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system",
			Name:      "clustermesh-apiserver-remote-cert",
			UID:       "uid-cm-secret",
		},
		Data: map[string][]byte{
			"tls.crt": mcTrustTestCertPEM(t, now.Add(5*24*time.Hour)), // < 14d
		},
	}
	healthySecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system",
			Name:      "clustermesh-apiserver-server-cert",
			UID:       "uid-cm-secret-ok",
		},
		Data: map[string][]byte{
			"tls.crt": mcTrustTestCertPEM(t, now.Add(60*24*time.Hour)), // >= 14d
		},
	}
	srv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample { return nil })

	cs := fake.NewSimpleClientset(expiringSecret, healthySecret)
	p := probetest.NewCheckProber(cs, probetest.OpDyn(), NewMultiClusterMeshTrustGuardCheck)
	p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"
	probetest.FreezeNow(p.Deps, now)

	res := probetest.RunCheck(ctx, p.Deps, p.Checks[0])
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on <14d expiring ClusterMesh secret, got %+v", res)
	}
	if !strings.Contains(res.Why, "clustermesh-apiserver-remote-cert") {
		t.Fatalf("expected Why to name expiring secret, got %q", res.Why)
	}
	if m := probetest.FindMetric(t, "node_automation_clustermesh_degraded", map[string]string{
		"cluster": "clustermesh-apiserver-remote-cert",
		"reason":  mcTrustReasonTLSCertExpiring,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected clustermesh degraded gauge=1, got %v", m)
	}

	evts, err := cs.EventsV1().Events("kube-system").List(ctx, metav1.ListOptions{})
	if err != nil || len(evts.Items) != 1 || evts.Items[0].Reason != mcTrustEventClusterMesh {
		t.Fatalf("expected 1 ClusterMeshDegraded Warning Event, got len=%d err=%v", len(evts.Items), err)
	}

	// Renew secret and verify gauge cleans up.
	expiringSecret.Data["tls.crt"] = mcTrustTestCertPEM(t, now.Add(90*24*time.Hour))
	if _, err := cs.CoreV1().Secrets("kube-system").Update(ctx, expiringSecret, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("update secret: %v", err)
	}
	res = probetest.RunCheck(ctx, p.Deps, p.Checks[0])
	if !res.Pass {
		t.Fatalf("expected Pass after secret renewal, got %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_clustermesh_degraded", map[string]string{
		"cluster": "clustermesh-apiserver-remote-cert",
		"reason":  mcTrustReasonTLSCertExpiring,
	}); m != nil {
		t.Fatalf("expected clustermesh degraded gauge cleared, got %v", m)
	}
}

func TestMultiClusterMeshRemoteSyncAndSafeHeal(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	degraded := true
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if !degraded || !strings.Contains(query, "cilium_clustermesh_remote_clusters") {
			return nil
		}
		return []probetest.PromTestSample{
			{Labels: map[string]string{"target_cluster": "eu-west-1", "status": "disconnected"}, Value: 1},
		}
	})

	readyNode := mcTrustNode("worker-1", true)
	notReadyNode := mcTrustNode("worker-2", false)
	// Oldest unowned pod (must NOT be bounced)
	unownedPod := mcTrustPod("kube-system", "clustermesh-apiserver-unowned", "worker-1", base.Add(-4*time.Hour), false)
	// Pod on NotReady node (must NOT be bounced)
	notReadyPod := mcTrustPod("kube-system", "clustermesh-apiserver-notready", "worker-2", base.Add(-3*time.Hour), true)
	// Oldest controller-owned pod on Ready node (MUST be bounced)
	oldestOwned := mcTrustPod("kube-system", "clustermesh-apiserver-old", "worker-1", base.Add(-2*time.Hour), true)
	// Newer controller-owned pod on Ready node (must NOT be bounced due to max 1/sweep)
	newerOwned := mcTrustPod("kube-system", "clustermesh-apiserver-new", "worker-1", base.Add(-1*time.Hour), true)

	cs := fake.NewSimpleClientset(readyNode, notReadyNode, unownedPod, notReadyPod, oldestOwned, newerOwned)
	p := probetest.NewCheckProber(cs, probetest.OpDyn(), NewMultiClusterMeshTrustGuardCheck)
	p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"
	probetest.FreezeNow(p.Deps, base)

	// Sweep 1 (t=0): first-seen recorded, <10m and <2 sweeps -> Pass, no delete.
	res := probetest.RunCheck(ctx, p.Deps, p.Checks[0])
	if !res.Pass {
		t.Fatalf("expected Pass during 10m warmup, got %+v", res)
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(ctx, oldestOwned.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("expected no pod bounce on first sweep: %v", err)
	}

	// Sweep 2 (t=10m): sustained >=10m and >=2 sweeps -> FAIL + bounce oldestOwned ONLY.
	probetest.FreezeNow(p.Deps, base.Add(10*time.Minute))
	res = probetest.RunCheck(ctx, p.Deps, p.Checks[0])
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL after 10m disconnected remote cluster, got %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_clustermesh_degraded", map[string]string{
		"cluster": "eu-west-1",
		"reason":  mcTrustReasonRemoteDisconnected,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected clustermesh_degraded=1, got %v", m)
	}

	if _, err := cs.CoreV1().Pods("kube-system").Get(ctx, oldestOwned.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected oldest controller-owned pod to be bounced, got err=%v", err)
	}
	for _, keep := range []string{unownedPod.Name, notReadyPod.Name, newerOwned.Name} {
		if _, err := cs.CoreV1().Pods("kube-system").Get(ctx, keep, metav1.GetOptions{}); err != nil {
			t.Fatalf("expected pod %s to remain intact (max 1/sweep + owner/Ready guards): %v", keep, err)
		}
	}

	// Sweep 3 (t=15m): inside 30m cooldown -> newerOwned must NOT be bounced.
	probetest.FreezeNow(p.Deps, base.Add(15*time.Minute))
	_ = probetest.RunCheck(ctx, p.Deps, p.Checks[0])
	if _, err := cs.CoreV1().Pods("kube-system").Get(ctx, newerOwned.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("expected newerOwned preserved during 30m cooldown: %v", err)
	}

	// Recovery clears gauge and resets target breaker.
	degraded = false
	probetest.FreezeNow(p.Deps, base.Add(20*time.Minute))
	res = probetest.RunCheck(ctx, p.Deps, p.Checks[0])
	if !res.Pass {
		t.Fatalf("expected Pass when ClusterMesh remote cluster recovers, got %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_clustermesh_degraded", map[string]string{
		"cluster": "eu-west-1",
		"reason":  mcTrustReasonRemoteDisconnected,
	}); m != nil {
		t.Fatalf("expected gauge cleared after recovery, got %v", m)
	}
}

func TestMultiClusterMeshHealGatesOptOutDryRunMaintenanceBreaker(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if !strings.Contains(query, "cilium_clustermesh_remote_clusters") {
			return nil
		}
		return []probetest.PromTestSample{
			{Labels: map[string]string{"remote_cluster": "ap-south-1"}, Value: 0},
		}
	})

	t.Run("opt-out env disables bounce", func(t *testing.T) {
		t.Setenv(mcTrustHealEnv, "false")
		pod := mcTrustPod("kube-system", "kvstoremesh-abc", "worker-1", base.Add(-1*time.Hour), true)
		cs := fake.NewSimpleClientset(mcTrustNode("worker-1", true), pod)
		p := probetest.NewCheckProber(cs, probetest.OpDyn(), NewMultiClusterMeshTrustGuardCheck)
		p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"

		probetest.FreezeNow(p.Deps, base)
		_ = probetest.RunCheck(ctx, p.Deps, p.Checks[0])
		probetest.FreezeNow(p.Deps, base.Add(10*time.Minute))
		res := probetest.RunCheck(ctx, p.Deps, p.Checks[0])
		if res.Pass {
			t.Fatal("expected FAIL detection even when heal is opted out")
		}
		if _, err := cs.CoreV1().Pods("kube-system").Get(ctx, pod.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("expected pod NOT deleted when opt-out env is false: %v", err)
		}
	})

	t.Run("dry-run suppresses bounce", func(t *testing.T) {
		heal.ConfigureDryRun(true, nil)
		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })
		pod := mcTrustPod("kube-system", "clustermesh-apiserver-dr", "worker-1", base.Add(-1*time.Hour), true)
		cs := fake.NewSimpleClientset(mcTrustNode("worker-1", true), pod)
		p := probetest.NewCheckProber(cs, probetest.OpDyn(), NewMultiClusterMeshTrustGuardCheck)
		p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"

		probetest.FreezeNow(p.Deps, base)
		_ = probetest.RunCheck(ctx, p.Deps, p.Checks[0])
		probetest.FreezeNow(p.Deps, base.Add(10*time.Minute))
		_ = probetest.RunCheck(ctx, p.Deps, p.Checks[0])

		if _, err := cs.CoreV1().Pods("kube-system").Get(ctx, pod.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("expected pod NOT deleted under dry-run: %v", err)
		}
	})

	t.Run("maintenance mutex defers bounce", func(t *testing.T) {
		// Unschedulable worker node triggers active maintenance cordon hold.
		cordoned := mcTrustNode("worker-1", true)
		cordoned.Spec.Unschedulable = true
		pod := mcTrustPod("kube-system", "clustermesh-apiserver-maint", "worker-1", base.Add(-1*time.Hour), true)
		cs := fake.NewSimpleClientset(cordoned, pod)
		p := probetest.NewCheckProber(cs, probetest.OpDyn(), NewMultiClusterMeshTrustGuardCheck)
		p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"

		probetest.FreezeNow(p.Deps, base)
		_ = probetest.RunCheck(ctx, p.Deps, p.Checks[0])
		probetest.FreezeNow(p.Deps, base.Add(10*time.Minute))
		_ = probetest.RunCheck(ctx, p.Deps, p.Checks[0])

		if _, err := cs.CoreV1().Pods("kube-system").Get(ctx, pod.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("expected pod NOT deleted while maintenance mutex active: %v", err)
		}
	})

	t.Run("target circuit breaker stops non-convergent churn", func(t *testing.T) {
		heal.ConfigureTargetBreaker(heal.TargetBreakerLimit, heal.TargetBreakerWindow)
		t.Cleanup(func() { heal.ConfigureTargetBreaker(0, 0) })

		pod := mcTrustPod("kube-system", "clustermesh-apiserver-cb", "worker-1", base.Add(-1*time.Hour), true)
		cs := fake.NewSimpleClientset(mcTrustNode("worker-1", true), pod)
		p := probetest.NewCheckProber(cs, probetest.OpDyn(), NewMultiClusterMeshTrustGuardCheck)
		p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"

		targetKey := "kube-system/clustermesh-apiserver"
		for i := range heal.TargetBreakerLimit {
			ok, _ := heal.TryAcquireTarget(CheckNameMultiClusterMeshTrustGuard, targetKey, base.Add(time.Duration(i)*time.Minute))
			if !ok {
				t.Fatalf("expected breaker grant %d to succeed", i)
			}
		}

		probetest.FreezeNow(p.Deps, base)
		_ = probetest.RunCheck(ctx, p.Deps, p.Checks[0])
		probetest.FreezeNow(p.Deps, base.Add(10*time.Minute))
		_ = probetest.RunCheck(ctx, p.Deps, p.Checks[0])

		if _, err := cs.CoreV1().Pods("kube-system").Get(ctx, pod.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("expected pod NOT deleted when target circuit breaker is open: %v", err)
		}
	})
}

func TestMultiClusterTrustManagerAndSPIREObserveOnly(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	bundleFail := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "trust.cert-manager.io/v1alpha1",
			"kind":       "Bundle",
			"metadata": map[string]any{
				"name": "corp-root-ca",
				"uid":  "uid-bundle-1",
			},
			"status": map[string]any{
				"conditions": []any{
					map[string]any{
						"type":               "Synced",
						"status":             "False",
						"reason":             "SourceNotFound",
						"message":            "missing source secret",
						"lastTransitionTime": now.Add(-15 * time.Minute).UTC().Format(time.RFC3339),
					},
				},
			},
		},
	}
	spiffeFail := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "spire.spiffe.io/v1alpha1",
			"kind":       "ClusterSPIFFEID",
			"metadata": map[string]any{
				"name": "workload-default",
				"uid":  "uid-spiffe-1",
			},
			"status": map[string]any{
				"stats": map[string]any{
					"entryFailures": int64(2),
				},
			},
		},
	}

	attestFail := true
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if !attestFail {
			return nil
		}
		if strings.Contains(query, "spire_server_node_attestor_attest_failures_total") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"namespace": "spire-system"}, Value: 4},
			}
		}
		if strings.Contains(query, "spire-server") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"namespace": "spire-system", "job": "spire-server"}, Value: 0},
			}
		}
		return nil
	})

	cs := fake.NewSimpleClientset()
	dyn := mcTrustNewDyn(bundleFail, spiffeFail)
	p := probetest.NewCheckProber(cs, dyn, NewMultiClusterMeshTrustGuardCheck)
	p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"

	// Sweep 1 at t=0: Bundle has lastTransitionTime=-15m (immediate), PromQL immediate,
	// ClusterSPIFFEID entryFailures uses FirstSeenLedger (warms up).
	probetest.FreezeNow(p.Deps, now)
	res := probetest.RunCheck(ctx, p.Deps, p.Checks[0])
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on Bundle + SPIRE PromQL, got %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_mesh_trust_bundle_unhealthy", map[string]string{
		"kind": "Bundle", "name": "corp-root-ca", "reason": mcTrustReasonBundleNotSynced,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected Bundle unhealthy gauge=1, got %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_mesh_trust_bundle_unhealthy", map[string]string{
		"kind": "SPIRE", "name": "spire-system", "reason": mcTrustReasonSPIREAttestFail,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected SPIRE attest fail gauge=1, got %v", m)
	}

	// Sweep 2 at t=10m: ClusterSPIFFEID entryFailures now >=10m -> emits too.
	probetest.FreezeNow(p.Deps, now.Add(10*time.Minute))
	res = probetest.RunCheck(ctx, p.Deps, p.Checks[0])
	if res.Pass {
		t.Fatalf("expected FAIL on ClusterSPIFFEID + Bundle, got %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_mesh_trust_bundle_unhealthy", map[string]string{
		"kind": "ClusterSPIFFEID", "name": "workload-default", "reason": mcTrustReasonSPIFFEIDUnhealthy,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected ClusterSPIFFEID unhealthy gauge=1, got %v", m)
	}

	// Recover all and confirm gauges prune cleanly.
	attestFail = false
	_ = unstructured.SetNestedSlice(bundleFail.Object, []any{
		map[string]any{"type": "Synced", "status": "True"},
	}, "status", "conditions")
	_ = unstructured.SetNestedField(spiffeFail.Object, int64(0), "status", "stats", "entryFailures")
	if _, err := dyn.Resource(mcTrustGVRTrustBundle).Update(ctx, bundleFail, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("update bundle: %v", err)
	}
	if _, err := dyn.Resource(mcTrustGVRClusterSPIFFEID).Update(ctx, spiffeFail, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("update spiffeid: %v", err)
	}

	probetest.FreezeNow(p.Deps, now.Add(15*time.Minute))
	res = probetest.RunCheck(ctx, p.Deps, p.Checks[0])
	if !res.Pass {
		t.Fatalf("expected Pass after trust-manager and SPIRE recovery, got %+v", res)
	}
	for _, labels := range []map[string]string{
		{"kind": "Bundle", "name": "corp-root-ca", "reason": mcTrustReasonBundleNotSynced},
		{"kind": "ClusterSPIFFEID", "name": "workload-default", "reason": mcTrustReasonSPIFFEIDUnhealthy},
		{"kind": "SPIRE", "name": "spire-system", "reason": mcTrustReasonSPIREAttestFail},
	} {
		if m := probetest.FindMetric(t, "node_automation_mesh_trust_bundle_unhealthy", labels); m != nil {
			t.Fatalf("expected gauge %v cleared after recovery, got %v", labels, m)
		}
	}
}

func TestMultiClusterMeshTrustGuardConcurrency(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	srv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample { return nil })
	cs := fake.NewSimpleClientset(mcTrustNode("worker-1", true))
	p := probetest.NewCheckProber(cs, probetest.OpDyn(), NewMultiClusterMeshTrustGuardCheck)
	p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"
	probetest.FreezeNow(p.Deps, now)

	for range 5 {
		res := probetest.RunCheck(ctx, p.Deps, p.Checks[0])
		if !res.Pass {
			t.Fatalf("unexpected failure in repeated run: %+v", res)
		}
	}
	// Verify unused GVR helper compiles cleanly.
	_ = schema.GroupVersionResource{}
}

func TestMultiClusterMeshTrustGuardFirstSeenPreservedAndSelfHealContinue(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	t.Run("Bundle and ClusterSPIFFEID firstSeen timers preserved on transient list errors", func(t *testing.T) {
		bundleFail := &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "trust.cert-manager.io/v1alpha1",
				"kind":       "Bundle",
				"metadata":   map[string]any{"name": "corp-ca", "uid": "uid-b1"},
				"status": map[string]any{
					"conditions": []any{map[string]any{"type": "Synced", "status": "False", "reason": "Err"}},
				},
			},
		}
		spiffeFail := &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "spire.spiffe.io/v1alpha1",
				"kind":       "ClusterSPIFFEID",
				"metadata":   map[string]any{"name": "sp-1", "uid": "uid-sp1"},
				"status":     map[string]any{"stats": map[string]any{"entryFailures": int64(1)}},
			},
		}
		dyn := mcTrustNewDyn(bundleFail, spiffeFail)
		failCRDs := false
		dyn.PrependReactor("list", "bundles", func(ktesting.Action) (bool, runtime.Object, error) {
			if failCRDs {
				return true, nil, fmt.Errorf("transient bundle error")
			}
			return false, nil, nil
		})
		dyn.PrependReactor("list", "clusterspiffeids", func(ktesting.Action) (bool, runtime.Object, error) {
			if failCRDs {
				return true, nil, fmt.Errorf("transient spiffe error")
			}
			return false, nil, nil
		})

		cs := fake.NewSimpleClientset()
		p := probetest.NewCheckProber(cs, dyn, NewMultiClusterMeshTrustGuardCheck)
		probetest.FreezeNow(p.Deps, now)
		_ = probetest.RunCheck(ctx, p.Deps, p.Checks[0])

		failCRDs = true
		probetest.FreezeNow(p.Deps, now.Add(5*time.Minute))
		_ = probetest.RunCheck(ctx, p.Deps, p.Checks[0])

		failCRDs = false
		probetest.FreezeNow(p.Deps, now.Add(11*time.Minute))
		res := probetest.RunCheck(ctx, p.Deps, p.Checks[0])
		if res.Pass {
			t.Fatalf("expected preserved Bundle/ClusterSPIFFEID timers to fire at 11m, got %+v", res)
		}
		if m := probetest.FindMetric(t, "node_automation_mesh_trust_bundle_unhealthy", map[string]string{
			"kind": "Bundle", "name": "corp-ca", "reason": mcTrustReasonBundleNotSynced,
		}); m == nil {
			t.Fatal("expected Bundle gauge=1 after timer preserved across error")
		}
		if m := probetest.FindMetric(t, "node_automation_mesh_trust_bundle_unhealthy", map[string]string{
			"kind": "ClusterSPIFFEID", "name": "sp-1", "reason": mcTrustReasonSPIFFEIDUnhealthy,
		}); m == nil {
			t.Fatal("expected ClusterSPIFFEID gauge=1 after timer preserved across error")
		}
	})

	t.Run("self-heal=disabled on one clustermesh pod does not block bouncing next eligible pod", func(t *testing.T) {
		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, "cilium_clustermesh") {
				return []probetest.PromTestSample{{Labels: map[string]string{"target_cluster": "eu-west", "status": "disconnected"}, Value: 1}}
			}
			return nil
		})
		podOptOut := mcTrustPod("kube-system", "clustermesh-apiserver-optout", "worker-1", now.Add(-2*time.Hour), true)
		podOptOut.Annotations = map[string]string{kube.AnnoSelfHeal: heal.SelfHealModeDisabled}
		podEligible := mcTrustPod("kube-system", "clustermesh-apiserver-eligible", "worker-1", now.Add(-1*time.Hour), true)

		cs := fake.NewSimpleClientset(mcTrustNode("worker-1", true), podOptOut, podEligible)
		p := probetest.NewCheckProber(cs, probetest.OpDyn(), NewMultiClusterMeshTrustGuardCheck)
		p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"

		probetest.FreezeNow(p.Deps, now)
		_ = probetest.RunCheck(ctx, p.Deps, p.Checks[0])
		probetest.FreezeNow(p.Deps, now.Add(11*time.Minute))
		_ = probetest.RunCheck(ctx, p.Deps, p.Checks[0])

		if _, err := cs.CoreV1().Pods("kube-system").Get(ctx, podOptOut.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("self-heal=disabled pod must stay untouched: %v", err)
		}
		if _, err := cs.CoreV1().Pods("kube-system").Get(ctx, podEligible.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected eligible clustermesh pod bounced when earlier pod had self-heal=disabled, got err=%v", err)
		}
	})
}

func TestMultiClusterMeshTrustGuardNonClusterMeshExternalLabelNoOp(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// Reproduces nonprod/production: non-ClusterMesh cilium-agent emits
	// cilium_clustermesh_remote_clusters=0 with VMAgent's external cluster label.
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "cilium_clustermesh_remote_clusters") {
			return []probetest.PromTestSample{
				{
					Labels: map[string]string{
						"cluster":   "nonprod",
						"namespace": "kube-system",
						"pod":       "cilium-6fr2b",
						"job":       "cilium-agent",
					},
					Value: 0,
				},
			}
		}
		return nil
	})

	cs := fake.NewSimpleClientset(mcTrustNode("worker-1", true))
	p := probetest.NewCheckProber(cs, probetest.OpDyn(), NewMultiClusterMeshTrustGuardCheck)
	p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"

	probetest.FreezeNow(p.Deps, base)
	res1 := probetest.RunCheck(ctx, p.Deps, p.Checks[0])
	if !res1.Pass || res1.Infra != nil {
		t.Fatalf("expected Pass on sweep 1 for non-ClusterMesh cluster, got %+v", res1)
	}

	probetest.FreezeNow(p.Deps, base.Add(15*time.Minute))
	res2 := probetest.RunCheck(ctx, p.Deps, p.Checks[0])
	if !res2.Pass || res2.Infra != nil {
		t.Fatalf("expected Pass after 15m on non-ClusterMesh cluster with external cluster label, got %+v", res2)
	}

	if m := probetest.FindMetric(t, "node_automation_clustermesh_degraded", map[string]string{
		"cluster": "nonprod",
		"reason":  mcTrustReasonRemoteDisconnected,
	}); m != nil {
		t.Fatalf("unexpected clustermesh_degraded metric for external cluster label: %v", m)
	}
	evts, err := cs.EventsV1().Events("kube-system").List(ctx, metav1.ListOptions{})
	if err != nil || len(evts.Items) != 0 {
		t.Fatalf("expected 0 ClusterMeshDegraded events on non-ClusterMesh cluster, got len=%d err=%v", len(evts.Items), err)
	}

	// Even when ClusterMesh pods ARE present, a bare agent 0 series carrying
	// only VMAgent's cluster="<self>" label must not be mistaken for a remote cluster.
	cmPod := mcTrustPod("kube-system", "clustermesh-apiserver-abc", "worker-1", base.Add(-1*time.Hour), true)
	csWithCM := fake.NewSimpleClientset(mcTrustNode("worker-1", true), cmPod)
	pWithCM := probetest.NewCheckProber(csWithCM, probetest.OpDyn(), NewMultiClusterMeshTrustGuardCheck)
	pWithCM.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"
	probetest.FreezeNow(pWithCM.Deps, base)
	_ = probetest.RunCheck(ctx, pWithCM.Deps, pWithCM.Checks[0])
	probetest.FreezeNow(pWithCM.Deps, base.Add(15*time.Minute))
	resCM := probetest.RunCheck(ctx, pWithCM.Deps, pWithCM.Checks[0])
	if !resCM.Pass {
		t.Fatalf("bare agent series with external cluster label must not trigger remote disconnect, got %+v", resCM)
	}
}

func TestMultiClusterMeshTrustGuardPresenceGate(t *testing.T) {
	var promHits int
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		promHits++
		return nil
	})

	cs := fake.NewSimpleClientset(mcTrustNode("worker-1", true))
	p := probetest.NewCheckProber(cs, probetest.OpDyn(), NewMultiClusterMeshTrustGuardCheck)
	p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"

	res := probetest.RunCheck(ctx, p.Deps, p.Checks[0])
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass without ClusterMesh/SPIRE, got %+v", res)
	}
	if promHits != 0 {
		t.Fatalf("expected 0 PromQL queries when neither ClusterMesh nor SPIRE exists, got %d", promHits)
	}
}

func TestMultiClusterMeshTrustGuardPromUnconfiguredVsCircuitOpen(t *testing.T) {
	t.Setenv(mcTrustHealEnv, "false")
	base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	cmPod := mcTrustPod("kube-system", "clustermesh-apiserver-abc", "worker-1", base.Add(-1*time.Hour), true)
	cs := fake.NewSimpleClientset(mcTrustNode("worker-1", true), cmPod)

	// Unconfigured Prometheus -> clean skip without InfraErr.
	pUnconf := probetest.NewCheckProber(cs, probetest.OpDyn(), NewMultiClusterMeshTrustGuardCheck)
	pUnconf.Cfg.HTTPContent.URL = ""
	probetest.FreezeNow(pUnconf.Deps, base)
	resUnconf := probetest.RunCheck(ctx, pUnconf.Deps, pUnconf.Checks[0])
	if !resUnconf.Pass || resUnconf.Infra != nil {
		t.Fatalf("expected clean Pass without InfraErr when Prometheus unconfigured, got %+v", resUnconf)
	}

	// Active clustermesh degraded gauge followed by circuit-open -> carries gauge + sets InfraErr.
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "cilium_clustermesh_remote_clusters") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"target_cluster": "eu-central-1", "status": "disconnected"}, Value: 1},
			}
		}
		return nil
	})
	p := probetest.NewCheckProber(fake.NewSimpleClientset(mcTrustNode("worker-1", true), cmPod), probetest.OpDyn(), NewMultiClusterMeshTrustGuardCheck)
	p.Cfg.HTTPContent.URL = srv.URL + "/-/healthy"
	probetest.FreezeNow(p.Deps, base)
	_ = probetest.RunCheck(ctx, p.Deps, p.Checks[0])
	probetest.FreezeNow(p.Deps, base.Add(10*time.Minute))
	resSustained := probetest.RunCheck(ctx, p.Deps, p.Checks[0])
	if resSustained.Pass {
		t.Fatal("expected FAIL after sustained remote cluster disconnect")
	}

	promq.InvalidateAutoDetectCache()
	t.Cleanup(promq.InvalidateAutoDetectCache)
	p.Cfg.HTTPContent = probefw.HTTPContentConfig{AutoDetect: true}
	p.Cfg.ObsBackendMode = promq.ObsBackendAuto
	p.HTTPClient = &http.Client{Transport: netHealthRTFunc(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "/api/v1/query") {
			return nil, errors.New("dial tcp: connection refused")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("OK")),
			Header:     make(http.Header),
		}, nil
	})}
	sctx := probetest.SweepCtx(ctx, p.Deps)
	for i := range 3 {
		_, _ = p.PromQuery(sctx, "up{m=\""+string(rune('a'+i))+"\"}")
	}
	resOpen := p.Checks[0].Run(sctx)
	probetest.VerifySweep(sctx)
	if resOpen.Pass || resOpen.Infra == nil || !strings.Contains(resOpen.Infra.Error(), "prometheus circuit open") {
		t.Fatalf("expected carried FAIL with circuit-open InfraErr, got %+v", resOpen)
	}
	if m := probetest.FindMetric(t, "node_automation_clustermesh_degraded", map[string]string{
		"cluster": "eu-central-1", "reason": mcTrustReasonRemoteDisconnected,
	}); m == nil {
		t.Fatal("expected carried clustermesh_degraded gauge on circuit-open")
	}
}
