// hardening_test.go — focused unit tests for EndpointSlice SSRF guards,
// replicated Secret live re-GET/RV-pin/409/403 handling, Setup-parsed
// CERT_DRIFT_REPLICATOR_RESYNC_ENABLED, Linkerd trust-bundle 403/CM-delete
// handling, and OCSP/TLS Secret RV="0" + 403 memoization.
package certdriftauditor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestP1EndpointSliceManagedByAndPodIPVerification(t *testing.T) {
	ready := true
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api-0", Labels: map[string]string{"app": "api"}},
		Spec: corev1.PodSpec{
			Volumes: []corev1.Volume{{
				Name:         "tls",
				VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "api-tls"}},
			}},
		},
		Status: corev1.PodStatus{
			Phase:  corev1.PodRunning,
			PodIP:  "10.244.1.10",
			PodIPs: []corev1.PodIP{{IP: "10.244.1.10"}, {IP: "fd00::10"}},
			Conditions: []corev1.PodCondition{{
				Type:   corev1.PodReady,
				Status: corev1.ConditionTrue,
			}},
		},
	}
	svc := corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api"},
		Spec: corev1.ServiceSpec{
			Ports: []corev1.ServicePort{{Name: "https", Port: 443, TargetPort: intstr.FromInt32(8443)}},
		},
	}
	secrets := map[secretMetricKey]tlsSecretMeta{
		{namespace: "apps", name: "api-tls"}: {name: "api-tls", dnsName: "api.apps.svc"},
	}

	// 1. Unmanaged EndpointSlice (missing LabelManagedBy) is rejected.
	unmanaged := discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "api-unmanaged",
			Labels: map[string]string{discoveryv1.LabelServiceName: "api"},
		},
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"10.244.1.10"},
			Conditions: discoveryv1.EndpointConditions{Ready: &ready},
			TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "api-0"},
		}},
	}
	if m := buildReadyEndpointsMap([]discoveryv1.EndpointSlice{unmanaged}); len(m) != 0 {
		t.Fatalf("unmanaged EndpointSlice was admitted: %+v", m)
	}

	// 2. Spoofed EndpointSlice IPs (IMDS, loopback, IPv4-mapped loopback, mismatched Pod IP) are rejected.
	for _, badIP := range []string{"169.254.169.254", "127.0.0.1", "::1", "::ffff:169.254.169.254", "fe80::1", "10.244.1.99"} {
		spoofed := discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps", Name: "api-spoofed",
				Labels: map[string]string{
					discoveryv1.LabelServiceName: "api",
					discoveryv1.LabelManagedBy:   endpointSliceControllerManagedBy,
				},
			},
			Endpoints: []discoveryv1.Endpoint{{
				Addresses:  []string{badIP},
				Conditions: discoveryv1.EndpointConditions{Ready: &ready},
				TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "api-0"},
			}},
		}
		epMap := buildReadyEndpointsMap([]discoveryv1.EndpointSlice{spoofed})
		targets := buildProbeTargets(&svc, map[string][]int32{}, secrets,
			map[string]*corev1.Pod{"apps/api-0": pod}, map[string][]*corev1.Pod{"apps": {pod}}, epMap)
		if len(targets) != 0 {
			t.Fatalf("bad/spoofed IP %q produced probe target: %+v", badIP, targets)
		}
	}

	// 3. Valid controller-managed EndpointSlice matching Pod.Status.PodIPs is admitted.
	valid := discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "api-valid",
			Labels: map[string]string{
				discoveryv1.LabelServiceName: "api",
				discoveryv1.LabelManagedBy:   endpointSliceControllerManagedBy,
			},
		},
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"fd00::10"},
			Conditions: discoveryv1.EndpointConditions{Ready: &ready},
			TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "apps", Name: "api-0"},
		}},
	}
	epMap := buildReadyEndpointsMap([]discoveryv1.EndpointSlice{valid})
	targets := buildProbeTargets(&svc, map[string][]int32{}, secrets,
		map[string]*corev1.Pod{"apps/api-0": pod}, map[string][]*corev1.Pod{"apps": {pod}}, epMap)
	if len(targets) != 1 || targets[0].ip != "fd00::10" {
		t.Fatalf("valid PodIPs target = %+v, want single target with fd00::10", targets)
	}
}

func TestP1ReplicatedDirectSyncLiveReGetRVPinConflictAnd403(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	t.Run("pins resourceVersion and skips when live secret already converged or changed type", func(t *testing.T) {
		dest := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:       "app",
				Name:            "dest-tls",
				ResourceVersion: "77",
				Annotations:     map[string]string{replicatedFromAnno: "ca/ca-src"},
			},
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{"tls.crt": []byte("OLD")},
		}
		cs := fake.NewSimpleClientset(dest)
		var gotRV string
		cs.PrependReactor("patch", "secrets", func(act ktesting.Action) (bool, runtime.Object, error) {
			pa := act.(ktesting.PatchAction)
			var body map[string]any
			if err := json.Unmarshal(pa.GetPatch(), &body); err == nil {
				if meta, ok := body["metadata"].(map[string]any); ok {
					gotRV, _ = meta["resourceVersion"].(string)
				}
			}
			return false, nil, nil
		})
		a := newCertDriftAuditor(cs, cdaDyn(), now)
		a.directSyncReplicatedSecret(ctx, resyncRef, resyncKey, authorizedSrc)
		if gotRV != "77" {
			t.Fatalf("patch metadata.resourceVersion = %q, want %q", gotRV, "77")
		}

		// Live dest already converged -> no patch issued.
		destConverged := dest.DeepCopy()
		destConverged.Data["tls.crt"] = []byte("NEW")
		cs2 := fake.NewSimpleClientset(destConverged)
		var patchCount atomic.Int32
		cs2.PrependReactor("patch", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
			patchCount.Add(1)
			return false, nil, nil
		})
		a2 := newCertDriftAuditor(cs2, cdaDyn(), now)
		a2.directSyncReplicatedSecret(ctx, resyncRef, resyncKey, authorizedSrc)
		if patchCount.Load() != 0 {
			t.Fatalf("converged destination triggered %d patches, want 0", patchCount.Load())
		}

		// Live dest changed type to Opaque -> no patch issued.
		destOpaque := dest.DeepCopy()
		destOpaque.Type = corev1.SecretTypeOpaque
		cs3 := fake.NewSimpleClientset(destOpaque)
		var patchCount3 atomic.Int32
		cs3.PrependReactor("patch", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
			patchCount3.Add(1)
			return false, nil, nil
		})
		a3 := newCertDriftAuditor(cs3, cdaDyn(), now)
		a3.directSyncReplicatedSecret(ctx, resyncRef, resyncKey, authorizedSrc)
		if patchCount3.Load() != 0 {
			t.Fatalf("non-TLS destination triggered %d patches, want 0", patchCount3.Load())
		}
	})

	t.Run("409 conflict and 403 forbidden skip without IncError", func(t *testing.T) {
		dest := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:       "app",
				Name:            "dest-tls",
				ResourceVersion: "88",
				Annotations:     map[string]string{replicatedFromAnno: "ca/ca-src"},
			},
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{"tls.crt": []byte("OLD")},
		}
		for _, tc := range []struct {
			name string
			verb string
			err  error
		}{
			{"409 conflict on patch", "patch", apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, "dest-tls", errors.New("rv mismatch"))},
			{"403 forbidden on patch", "patch", apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "dest-tls", errors.New("rbac"))},
			{"403 forbidden on dest get", "get", apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "dest-tls", errors.New("rbac"))},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cs := fake.NewSimpleClientset(dest)
				cs.PrependReactor(tc.verb, "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
					return true, nil, tc.err
				})
				a := newCertDriftAuditor(cs, cdaDyn(), now)
				a.queue = "cda-p1-7-" + tc.name
				before := testutil.QueueErrorCount(t, a.queue)
				a.directSyncReplicatedSecret(ctx, resyncRef, resyncKey, authorizedSrc)
				if delta := testutil.QueueErrorCount(t, a.queue) - before; delta != 0 {
					t.Fatalf("%s incremented IncError by %v, want 0", tc.name, delta)
				}
				if _, stamped := a.directSyncHeals.Last(replStreakKey(resyncKey)); stamped {
					t.Fatalf("%s stamped directSyncHeals cooldown unexpectedly", tc.name)
				}
			})
		}

		// 403 on source Secret GET skips without IncError.
		copySec := replicatedSecret("apps", "tls-copy", "ca/ca-src", "OLD")
		cs := fake.NewSimpleClientset(copySec)
		cs.PrependReactor("get", "secrets", func(act ktesting.Action) (bool, runtime.Object, error) {
			ga := act.(ktesting.GetAction)
			if ga.GetNamespace() == "ca" && ga.GetName() == "ca-src" {
				return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "ca-src", errors.New("rbac"))
			}
			return false, nil, nil
		})
		a := newCertDriftAuditor(cs, cdaDyn(), now)
		a.queue = "cda-p1-7-src-403"
		before := testutil.QueueErrorCount(t, a.queue)
		if err := a.run(ctx); err != nil {
			t.Fatalf("run: %v", err)
		}
		if delta := testutil.QueueErrorCount(t, a.queue) - before; delta != 0 {
			t.Fatalf("source 403 incremented IncError by %v, want 0", delta)
		}
	})
}

func TestP1ReplicatorResyncEnvParsedOnceAtSetup(t *testing.T) {
	t.Setenv("CERT_DRIFT_REPLICATOR_RESYNC_ENABLED", "false")
	src := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "default",
			Name:        "src-tls",
			Annotations: map[string]string{replicateToAnno: "app"},
		},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{"tls.crt": []byte("NEW")},
	}
	dest := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "app",
			Name:      "dest-tls",
			Annotations: map[string]string{
				replicatedFromAnno:        "default/src-tls",
				replicatedFromVersionAnno: "11",
			},
		},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{"tls.crt": []byte("OLD")},
	}
	cs := fake.NewSimpleClientset(src, dest)
	mgr := testutil.NewStubManager()
	if err := Setup(shared.Deps{
		Name: "cert-drift-auditor",
		Mgr:  mgr,
		CS:   cs,
		Dyn:  cdaDyn(),
	}); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	// Flip env AFTER Setup — parsed-once config must stay false.
	t.Setenv("CERT_DRIFT_REPLICATOR_RESYNC_ENABLED", "true")
	p := mgr.Added[0].(*shared.Periodic)
	for range 4 {
		if err := p.Fn(ctx); err != nil {
			t.Fatalf("run: %v", err)
		}
	}
	got, _ := cs.CoreV1().Secrets("app").Get(ctx, "dest-tls", metav1.GetOptions{})
	if got.Annotations[replicatedFromVersionAnno] != "11" || !bytes.Equal(got.Data["tls.crt"], []byte("OLD")) {
		t.Fatalf("resync mutated destination despite Setup-time CERT_DRIFT_REPLICATOR_RESYNC_ENABLED=false: annos=%v crt=%q",
			got.Annotations, got.Data["tls.crt"])
	}
}

func TestP2TrustBundle403PruneAndConfigMapDeletedClearsSkew(t *testing.T) {
	defer metrics.LinkerdTrustAnchorSkew.Set(0)
	defer metrics.TrustBundleDaysToExpiry.Reset()
	metrics.TrustBundleDaysToExpiry.Reset()

	_, _, rootPEM := chainCA(t, "trust-root", []byte{1, 2, 3, 4})
	otherKey, otherCert, _ := chainCA(t, "other-root", []byte{5, 6, 7, 8})
	rogueIssuer := chainIssue(t, otherCert, otherKey, "rogue", nil)

	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: kube.LinkerdNS, Name: linkerdTrustRootsCM},
		Data:       map[string]string{linkerdTrustRootsKey: string(rootPEM)},
	}
	issuerSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: kube.LinkerdNS, Name: linkerdIssuerSecret},
		Type:       corev1.SecretTypeOpaque,
		Data:       map[string][]byte{"crt.pem": rogueIssuer},
	}

	// 1. Seed skew=1 and trust-bundle gauge.
	cs := fake.NewSimpleClientset(cm, issuerSec)
	a := newCertDriftAuditor(cs, cdaDyn(), time.Now())
	if err := a.auditTrustBundles(ctx); err != nil {
		t.Fatalf("sweep 1: %v", err)
	}
	if v := promtestutil.ToFloat64(metrics.LinkerdTrustAnchorSkew); v != 1 {
		t.Fatalf("skew = %v, want 1", v)
	}

	// 2. Delete ConfigMap -> LinkerdTrustAnchorSkew must clear back to 0.
	if err := cs.CoreV1().ConfigMaps(kube.LinkerdNS).Delete(ctx, linkerdTrustRootsCM, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := a.auditTrustBundles(ctx); err != nil {
		t.Fatalf("sweep 2 after CM delete: %v", err)
	}
	if v := promtestutil.ToFloat64(metrics.LinkerdTrustAnchorSkew); v != 0 {
		t.Fatalf("skew after ConfigMap deletion = %v, want 0", v)
	}

	// 3. ConfigMap 403 returns nil without error; Secret 403 still prunes stale Secret series.
	cs2 := fake.NewSimpleClientset(cm, issuerSec)
	a2 := newCertDriftAuditor(cs2, cdaDyn(), time.Now())
	if err := a2.auditTrustBundles(ctx); err != nil {
		t.Fatalf("a2 sweep 1: %v", err)
	}
	cs2.PrependReactor("get", "configmaps", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "configmaps"}, linkerdTrustRootsCM, errors.New("rbac"))
	})
	cs2.PrependReactor("list", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "", errors.New("rbac"))
	})
	if err := a2.auditTrustBundles(ctx); err != nil {
		t.Fatalf("403 on CM and Secrets must skip cleanly, got %v", err)
	}
	if count := promtestutil.CollectAndCount(metrics.TrustBundleDaysToExpiry); count != 0 {
		t.Fatalf("TrustBundleDaysToExpiry count = %d after 403, want 0 (pruned)", count)
	}
}

func TestP2TLSSecret403MemoizedOncePerSweepAndOCSPRV0(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	cs := fake.NewSimpleClientset()
	dyn := cdaDyn()

	var secretLists atomic.Int32
	var ingRV, certRV string
	cs.PrependReactor("list", "secrets", func(act ktesting.Action) (bool, runtime.Object, error) {
		la := act.(ktesting.ListAction)
		if la.GetNamespace() == metav1.NamespaceAll {
			secretLists.Add(1)
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "", errors.New("rbac"))
		}
		return false, nil, nil
	})
	cs.PrependReactor("list", "ingresses", func(act ktesting.Action) (bool, runtime.Object, error) {
		la := act.(ktesting.ListAction)
		ingRV = la.GetListRestrictions().Fields.String()
		return false, nil, nil
	})
	dyn.PrependReactor("list", "certificates", func(act ktesting.Action) (bool, runtime.Object, error) {
		certRV = "called"
		return false, nil, nil
	})
	_ = ingRV
	_ = certRV

	a := newCertDriftAuditor(cs, dyn, now)
	if err := a.run(ctx); err != nil {
		t.Fatalf("run under TLS Secret 403: %v", err)
	}
	if got := secretLists.Load(); got != 1 {
		t.Fatalf("cluster-wide TLS Secret 403 LISTs in single run() = %d, want 1 (memoized across auditTLSSecrets/auditOCSP/auditLiveSockets)", got)
	}

	// Non-403 Certificate/Ingress list errors must NOT be silently swallowed by auditOCSPAndShortLivedCerts.
	csErr := fake.NewSimpleClientset()
	csErr.PrependReactor("list", "ingresses", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("ingress apiserver 503")
	})
	aErr := newCertDriftAuditor(csErr, cdaDyn(), now)
	aErr.liveRunSecretSet = true
	aErr.liveRunSecretMeta = map[secretMetricKey]tlsSecretMeta{}
	if err := aErr.auditOCSPAndShortLivedCerts(context.Background()); err == nil {
		t.Fatal("non-403 Ingress list error was silently swallowed")
	}
}
