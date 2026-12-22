package postgres

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func testSelfSignedCertPEM(t *testing.T, notBefore, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "barman-cloud.cnpg-system.svc"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func makeCNPGClusterWithBarman(ns, name, objectStoreName string, instances, ready int64, syncSpec map[string]any) *unstructured.Unstructured {
	pgSpec := map[string]any{
		"parameters": map[string]any{
			"max_slot_wal_keep_size": "10GB",
		},
	}
	if syncSpec != nil {
		pgSpec["synchronous"] = syncSpec
	}
	spec := map[string]any{
		"instances":  instances,
		"postgresql": pgSpec,
	}
	if objectStoreName != "" {
		spec["plugins"] = []any{
			map[string]any{
				"name":          cnpgBarmanPluginName,
				"isWALArchiver": true,
				"parameters": map[string]any{
					"barmanObjectName": objectStoreName,
				},
			},
		}
	}
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "postgresql.cnpg.io/v1",
			"kind":       "Cluster",
			"metadata": map[string]any{
				"name":      name,
				"namespace": ns,
			},
			"spec": spec,
			"status": map[string]any{
				"instances":      instances,
				"readyInstances": ready,
				"currentPrimary": name + "-1",
				"targetPrimary":  name + "-1",
				"phase":          "Cluster in healthy state",
			},
		},
	}
}

func makeBarmanObjectStore(ns, name, secretName, accessKey, secretKey string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "barmancloud.cnpg.io/v1",
			"kind":       "ObjectStore",
			"metadata": map[string]any{
				"name":      name,
				"namespace": ns,
			},
			"spec": map[string]any{
				"configuration": map[string]any{
					"destinationPath": "s3://pg-wal-backups/",
					"s3Credentials": map[string]any{
						"accessKeyId":     map[string]any{"name": secretName, "key": accessKey},
						"secretAccessKey": map[string]any{"name": secretName, "key": secretKey},
					},
				},
			},
		},
	}
}

func makeBarmanPluginDep(ns, name string, desired, ready int32) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: ns,
			Labels:    map[string]string{"app.kubernetes.io/name": "plugin-barman-cloud"},
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &desired,
		},
		Status: appsv1.DeploymentStatus{
			ReadyReplicas: ready,
		},
	}
}

func makeBarmanEndpointSlice(ns, svcName string, ready bool) *discoveryv1.EndpointSlice {
	return &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Name:      svcName + "-abc",
			Namespace: ns,
			Labels:    map[string]string{discoveryv1.LabelServiceName: svcName},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints: []discoveryv1.Endpoint{
			{
				Addresses:  []string{"10.244.1.10"},
				Conditions: discoveryv1.EndpointConditions{Ready: &ready},
			},
		},
	}
}

func barmanIssueGaugeVal(t *testing.T, ns, cluster, reason string) (float64, bool) {
	t.Helper()
	m := probetest.FindMetric(t, "node_automation_cnpg_barman_plugin_issue", map[string]string{
		"namespace": ns,
		"cluster":   cluster,
		"reason":    reason,
	})
	if m == nil {
		return 0, false
	}
	return m.GetGauge().GetValue(), true
}

func TestCNPGBarmanPluginGuardHealthy(t *testing.T) {
	metrics.CNPGBarmanPluginIssue.Reset()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	validCert := testSelfSignedCertPEM(t, now.Add(-24*time.Hour), now.Add(60*24*time.Hour))
	cs := fake.NewSimpleClientset(
		makeBarmanPluginDep("cnpg-system", "plugin-barman-cloud", 1, 1),
		makeBarmanEndpointSlice("cnpg-system", "barman-cloud", true),
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "r2-creds", Namespace: "db"},
			Data: map[string][]byte{
				"ACCESS_KEY_ID":     []byte("SUPER_SECRET_AK"),
				"SECRET_ACCESS_KEY": []byte("SUPER_SECRET_SK"),
			},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "barman-cloud-server-tls", Namespace: "cnpg-system"},
			Data:       map[string][]byte{"tls.crt": validCert},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "barman-cloud-client-tls", Namespace: "cnpg-system"},
			Data:       map[string][]byte{"tls.crt": validCert},
		},
	)
	dyn := testutil.NewDynamicClient(
		makeCNPGClusterWithBarman("db", "pg-main", "r2-store", 3, 3, map[string]any{
			"method":         "any",
			"number":         int64(1),
			"dataDurability": "required",
		}),
		makeBarmanObjectStore("db", "r2-store", "r2-creds", "ACCESS_KEY_ID", "SECRET_ACCESS_KEY"),
	)
	d := probetest.NewDeps(cs, dyn)
	d.Now = func() time.Time { return now }
	chk := NewPostgresWALArchiveGuardCheck(d)

	res := chk.Run(t.Context())
	if !res.Pass {
		t.Fatalf("healthy CNPG barman cluster failed: %+v", res)
	}
	if _, ok := barmanIssueGaugeVal(t, "db", "pg-main", cnpgBarmanReasonSyncStandbyQuorumStall); ok {
		t.Fatal("unexpected sync_standby_quorum_stall gauge on healthy cluster")
	}
}

func TestCNPGBarmanPluginGuardObjectStoreAndSecretsAndNoSecretLeak(t *testing.T) {
	metrics.CNPGBarmanPluginIssue.Reset()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	const secretVal = "DO_NOT_LEAK_R2_CREDENTIAL_VALUE_99999"
	cs := fake.NewSimpleClientset(
		makeBarmanPluginDep("cnpg-system", "plugin-barman-cloud", 1, 1),
		makeBarmanEndpointSlice("cnpg-system", "barman-cloud", true),
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "partial-creds", Namespace: "db"},
			Data: map[string][]byte{
				"ACCESS_KEY_ID": []byte(secretVal),
				// SECRET_ACCESS_KEY intentionally missing.
			},
		},
	)
	dyn := testutil.NewDynamicClient(
		makeCNPGClusterWithBarman("db", "pg-missing-store", "does-not-exist", 2, 2, nil),
		makeCNPGClusterWithBarman("db", "pg-missing-secret", "store-no-secret", 2, 2, nil),
		makeCNPGClusterWithBarman("db", "pg-missing-key", "store-bad-key", 2, 2, nil),
		makeBarmanObjectStore("db", "store-no-secret", "absent-secret", "ACCESS_KEY_ID", "SECRET_ACCESS_KEY"),
		makeBarmanObjectStore("db", "store-bad-key", "partial-creds", "ACCESS_KEY_ID", "SECRET_ACCESS_KEY"),
	)
	d := probetest.NewDeps(cs, dyn)
	d.Now = func() time.Time { return now }
	chk := NewPostgresWALArchiveGuardCheck(d)

	res := chk.Run(t.Context())
	if res.Pass {
		t.Fatal("expected check FAIL for missing ObjectStore / Secret / key")
	}
	if strings.Contains(res.Why, secretVal) {
		t.Fatalf("secret value leaked in check Why: %s", res.Why)
	}
	for _, tc := range []struct{ cluster, reason string }{
		{"pg-missing-store", cnpgBarmanReasonObjectStoreMissing},
		{"pg-missing-secret", cnpgBarmanReasonSecretMissing},
		{"pg-missing-key", cnpgBarmanReasonSecretKeyMissing},
	} {
		v, ok := barmanIssueGaugeVal(t, "db", tc.cluster, tc.reason)
		if !ok || v != 1 {
			t.Errorf("gauge {db,%s,%s} = (%v,%v), want (1,true)", tc.cluster, tc.reason, v, ok)
		}
	}
	evs, err := cs.EventsV1().Events("db").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(evs.Items) == 0 {
		t.Fatal("expected Warning Events for CNPG Barman issues")
	}
	for _, ev := range evs.Items {
		if strings.Contains(ev.Note, secretVal) {
			t.Fatalf("secret value leaked in Warning Event: %s", ev.Note)
		}
	}
}

func TestCNPGBarmanPluginGuardRuntimeCertsAndSyncStandbyReset(t *testing.T) {
	metrics.CNPGBarmanPluginIssue.Reset()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	expiringCert := testSelfSignedCertPEM(t, now.Add(-30*24*time.Hour), now.Add(5*24*time.Hour))
	expiredCert := testSelfSignedCertPEM(t, now.Add(-60*24*time.Hour), now.Add(-2*time.Hour))

	cs := fake.NewSimpleClientset(
		makeBarmanPluginDep("cnpg-system", "plugin-barman-cloud", 1, 0),
		makeBarmanEndpointSlice("cnpg-system", "barman-cloud", false),
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "r2-creds", Namespace: "db"},
			Data: map[string][]byte{
				"ACCESS_KEY_ID":     []byte("a"),
				"SECRET_ACCESS_KEY": []byte("b"),
			},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "barman-cloud-server-tls", Namespace: "cnpg-system"},
			Data:       map[string][]byte{"tls.crt": expiringCert},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "barman-cloud-client-tls", Namespace: "cnpg-system"},
			Data:       map[string][]byte{"tls.crt": expiredCert},
		},
	)
	cl := makeCNPGClusterWithBarman("db", "pg-sync", "r2-store", 3, 1, map[string]any{
		"method":         "any",
		"number":         int64(1),
		"dataDurability": "required",
	})
	dyn := testutil.NewDynamicClient(
		cl,
		makeBarmanObjectStore("db", "r2-store", "r2-creds", "ACCESS_KEY_ID", "SECRET_ACCESS_KEY"),
	)
	d := probetest.NewDeps(cs, dyn)
	d.Now = func() time.Time { return now }
	chk := NewPostgresWALArchiveGuardCheck(d)

	res := chk.Run(t.Context())
	if res.Pass {
		t.Fatal("expected check FAIL for unready plugin, expiring/expired mTLS certs, and sync standby stall")
	}
	for _, tc := range []struct{ ns, cluster, reason string }{
		{"cnpg-system", "plugin-barman-cloud", cnpgBarmanReasonPluginNotReady},
		{"cnpg-system", "plugin-barman-cloud", cnpgBarmanReasonPluginEndpointsNotReady},
		{"cnpg-system", "barman-cloud-server-tls", cnpgBarmanReasonTLSCertExpiring},
		{"cnpg-system", "barman-cloud-client-tls", cnpgBarmanReasonTLSCertExpired},
		{"db", "pg-sync", cnpgBarmanReasonSyncStandbyQuorumStall},
	} {
		v, ok := barmanIssueGaugeVal(t, tc.ns, tc.cluster, tc.reason)
		if !ok || v != 1 {
			t.Errorf("gauge {%s,%s,%s} = (%v,%v), want (1,true)", tc.ns, tc.cluster, tc.reason, v, ok)
		}
	}

	// Recover everything on sweep #2 and verify stale series are cleanly pruned.
	validCert := testSelfSignedCertPEM(t, now.Add(-24*time.Hour), now.Add(60*24*time.Hour))
	d.CS = fake.NewSimpleClientset(
		makeBarmanPluginDep("cnpg-system", "plugin-barman-cloud", 1, 1),
		makeBarmanEndpointSlice("cnpg-system", "barman-cloud", true),
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "r2-creds", Namespace: "db"},
			Data:       map[string][]byte{"ACCESS_KEY_ID": []byte("a"), "SECRET_ACCESS_KEY": []byte("b")},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "barman-cloud-server-tls", Namespace: "cnpg-system"},
			Data:       map[string][]byte{"tls.crt": validCert},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "barman-cloud-client-tls", Namespace: "cnpg-system"},
			Data:       map[string][]byte{"tls.crt": validCert},
		},
	)
	d.Dyn = testutil.NewDynamicClient(
		makeCNPGClusterWithBarman("db", "pg-sync", "r2-store", 3, 3, map[string]any{
			"method":         "any",
			"number":         int64(1),
			"dataDurability": "required",
		}),
		makeBarmanObjectStore("db", "r2-store", "r2-creds", "ACCESS_KEY_ID", "SECRET_ACCESS_KEY"),
	)
	res2 := chk.Run(t.Context())
	if !res2.Pass {
		t.Fatalf("recovered sweep failed: %+v", res2)
	}
	for _, tc := range []struct{ ns, cluster, reason string }{
		{"cnpg-system", "plugin-barman-cloud", cnpgBarmanReasonPluginNotReady},
		{"cnpg-system", "plugin-barman-cloud", cnpgBarmanReasonPluginEndpointsNotReady},
		{"cnpg-system", "barman-cloud-server-tls", cnpgBarmanReasonTLSCertExpiring},
		{"cnpg-system", "barman-cloud-client-tls", cnpgBarmanReasonTLSCertExpired},
		{"db", "pg-sync", cnpgBarmanReasonSyncStandbyQuorumStall},
	} {
		if _, ok := barmanIssueGaugeVal(t, tc.ns, tc.cluster, tc.reason); ok {
			t.Errorf("stale gauge {%s,%s,%s} was not pruned after recovery", tc.ns, tc.cluster, tc.reason)
		}
	}
}

func TestCNPGBarmanPluginGuardRBAC403AndCRDAbsentGraceful(t *testing.T) {
	metrics.CNPGBarmanPluginIssue.Reset()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	t.Run("403 forbidden on ObjectStore and Secrets", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			makeBarmanPluginDep("cnpg-system", "plugin-barman-cloud", 1, 1),
			makeBarmanEndpointSlice("cnpg-system", "barman-cloud", true),
		)
		cs.PrependReactor("get", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "r2-creds", nil)
		})
		dyn := testutil.NewDynamicClient(
			makeCNPGClusterWithBarman("db", "pg-403", "r2-store", 2, 2, nil),
		)
		dyn.PrependReactor("list", "objectstores", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(k8smeta.GVRBarmanObjectStore.GroupResource(), "", nil)
		})
		d := probetest.NewDeps(cs, dyn)
		d.Now = func() time.Time { return now }
		chk := NewPostgresWALArchiveGuardCheck(d)
		res := chk.Run(t.Context())
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected 403-graceful pass, got %+v", res)
		}
	})

	t.Run("ObjectStore CRD absent", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			makeBarmanPluginDep("cnpg-system", "plugin-barman-cloud", 1, 1),
			makeBarmanEndpointSlice("cnpg-system", "barman-cloud", true),
		)
		scheme := runtime.NewScheme()
		dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme,
			map[schema.GroupVersionResource]string{
				k8smeta.GVRPerconaPGCluster:       "PerconaPGClusterList",
				k8smeta.GVRCNPGCluster:            "ClusterList",
				k8smeta.GVREverestDatabaseCluster: "DatabaseClusterList",
			},
			makeCNPGClusterWithBarman("db", "pg-nocrd", "r2-store", 2, 2, nil),
		)
		d := probetest.NewDeps(cs, dyn)
		d.Now = func() time.Time { return now }
		chk := NewPostgresWALArchiveGuardCheck(d)
		res := chk.Run(t.Context())
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected CRD-absent graceful pass, got %+v", res)
		}
	})
}

func TestCNPGBarmanPluginGuardDurabilityScaledZeroAndTransientCarry(t *testing.T) {
	metrics.CNPGBarmanPluginIssue.Reset()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	t.Run("preferred durability and required number=0 do not stall, empty durability with number>0 does", func(t *testing.T) {
		metrics.CNPGBarmanPluginIssue.Reset()
		cs := fake.NewSimpleClientset()
		dyn := testutil.NewDynamicClient(
			makeCNPGClusterWithBarman("db", "pg-preferred", "", 3, 1, map[string]any{
				"method":         "any",
				"number":         int64(1),
				"dataDurability": "preferred",
			}),
			makeCNPGClusterWithBarman("db", "pg-req-zero", "", 3, 1, map[string]any{
				"method":         "any",
				"number":         int64(0),
				"dataDurability": "required",
			}),
			makeCNPGClusterWithBarman("db", "pg-default-dur", "", 3, 1, map[string]any{
				"method": "any",
				"number": int64(1),
			}),
		)
		d := probetest.NewDeps(cs, dyn)
		d.Now = func() time.Time { return now }
		chk := NewPostgresWALArchiveGuardCheck(d)

		res := chk.Run(t.Context())
		if res.Pass {
			t.Fatal("expected FAIL for pg-default-dur with empty durability and number=1")
		}
		if _, ok := barmanIssueGaugeVal(t, "db", "pg-preferred", cnpgBarmanReasonSyncStandbyQuorumStall); ok {
			t.Fatal("preferred durability must not emit sync_standby_quorum_stall")
		}
		if _, ok := barmanIssueGaugeVal(t, "db", "pg-req-zero", cnpgBarmanReasonSyncStandbyQuorumStall); ok {
			t.Fatal("number=0 must not emit sync_standby_quorum_stall")
		}
		if v, ok := barmanIssueGaugeVal(t, "db", "pg-default-dur", cnpgBarmanReasonSyncStandbyQuorumStall); !ok || v != 1 {
			t.Fatalf("empty durability with number=1 gauge=(%v,%v), want (1,true)", v, ok)
		}
	})

	t.Run("scaled-to-zero plugin deployment skips plugin_endpoints_not_ready", func(t *testing.T) {
		metrics.CNPGBarmanPluginIssue.Reset()
		cs := fake.NewSimpleClientset(
			makeBarmanPluginDep("cnpg-system", "plugin-barman-cloud", 0, 0),
			makeBarmanEndpointSlice("cnpg-system", "barman-cloud", false),
		)
		dyn := testutil.NewDynamicClient()
		d := probetest.NewDeps(cs, dyn)
		d.Now = func() time.Time { return now }
		chk := NewPostgresWALArchiveGuardCheck(d)

		res := chk.Run(t.Context())
		if !res.Pass {
			t.Fatalf("scaled-to-zero plugin deployment must not fail: %+v", res)
		}
		if _, ok := barmanIssueGaugeVal(t, "cnpg-system", "plugin-barman-cloud", cnpgBarmanReasonPluginEndpointsNotReady); ok {
			t.Fatal("desired=0 plugin deployment must skip plugin_endpoints_not_ready")
		}
		if _, ok := barmanIssueGaugeVal(t, "cnpg-system", "plugin-barman-cloud", cnpgBarmanReasonPluginNotReady); ok {
			t.Fatal("desired=0 plugin deployment must skip plugin_deployment_not_ready")
		}
	})

	t.Run("transient non-404 ObjectStore list error carries emitted ObjectStore gauges", func(t *testing.T) {
		metrics.CNPGBarmanPluginIssue.Reset()
		cs := fake.NewSimpleClientset(
			makeBarmanPluginDep("cnpg-system", "plugin-barman-cloud", 1, 1),
			makeBarmanEndpointSlice("cnpg-system", "barman-cloud", true),
		)
		cl := makeCNPGClusterWithBarman("db", "pg-carry", "missing-store", 2, 2, nil)
		dyn := testutil.NewDynamicClient(cl)
		d := probetest.NewDeps(cs, dyn)
		d.Now = func() time.Time { return now }
		chk := NewPostgresWALArchiveGuardCheck(d)

		// Sweep 1: emit objectstore_missing.
		if res := chk.Run(t.Context()); res.Pass {
			t.Fatal("expected initial FAIL for missing ObjectStore")
		}
		if v, ok := barmanIssueGaugeVal(t, "db", "pg-carry", cnpgBarmanReasonObjectStoreMissing); !ok || v != 1 {
			t.Fatalf("expected objectstore_missing=1 on sweep 1, got (%v,%v)", v, ok)
		}

		// Sweep 2: transient 500 on ObjectStore list -> must carry gauge without flapping.
		dynErr := testutil.NewDynamicClient(cl)
		dynErr.PrependReactor("list", "objectstores", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewInternalError(apierrors.NewServiceUnavailable("transient etcd blip"))
		})
		d.Dyn = dynErr
		res2 := chk.Run(t.Context())
		if res2.Pass {
			t.Fatalf("transient ObjectStore list error must carry prior finding and stay FAIL, got %+v", res2)
		}
		if v, ok := barmanIssueGaugeVal(t, "db", "pg-carry", cnpgBarmanReasonObjectStoreMissing); !ok || v != 1 {
			t.Fatalf("expected carried objectstore_missing=1 on transient list error, got (%v,%v)", v, ok)
		}
	})
}

func TestCNPGBarmanPluginGuardExternalStandbysAndCandidateCap(t *testing.T) {
	metrics.CNPGBarmanPluginIssue.Reset()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	dyn := testutil.NewDynamicClient(
		// External standby in standbyNamesPre with maxStandbyNamesFromCluster=0 and 1 ready local primary.
		makeCNPGClusterWithBarman("db", "pg-ext-pre", "", 1, 1, map[string]any{
			"method":                     "any",
			"number":                     int64(1),
			"dataDurability":             "required",
			"maxStandbyNamesFromCluster": int64(0),
			"standbyNamesPre":            []any{"ext-standby-a"},
		}),
		// External standby in standbyNamesPost.
		makeCNPGClusterWithBarman("db", "pg-ext-post", "", 1, 1, map[string]any{
			"method":                     "any",
			"number":                     int64(1),
			"dataDurability":             "required",
			"maxStandbyNamesFromCluster": int64(0),
			"standbyNamesPost":           []any{"ext-standby-b"},
		}),
		// Local-only with candidate cap below number (3 ready -> 2 standbys, capped at 1 < 2).
		makeCNPGClusterWithBarman("db", "pg-capped-bad", "", 3, 3, map[string]any{
			"method":                     "any",
			"number":                     int64(2),
			"dataDurability":             "required",
			"maxStandbyNamesFromCluster": int64(1),
		}),
		// Local-only with candidate cap meeting number (3 ready -> 2 standbys, capped at 2 >= 2).
		makeCNPGClusterWithBarman("db", "pg-capped-ok", "", 3, 3, map[string]any{
			"method":                     "any",
			"number":                     int64(2),
			"dataDurability":             "required",
			"maxStandbyNamesFromCluster": int64(2),
		}),
	)
	d := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
	d.Now = func() time.Time { return now }
	chk := NewPostgresWALArchiveGuardCheck(d)

	res := chk.Run(t.Context())
	if res.Pass {
		t.Fatal("expected FAIL for pg-capped-bad where maxStandbyNamesFromCluster=1 < number=2")
	}
	for _, healthy := range []string{"pg-ext-pre", "pg-ext-post", "pg-capped-ok"} {
		if _, ok := barmanIssueGaugeVal(t, "db", healthy, cnpgBarmanReasonSyncStandbyQuorumStall); ok {
			t.Errorf("%s must not emit sync_standby_quorum_stall", healthy)
		}
	}
	if v, ok := barmanIssueGaugeVal(t, "db", "pg-capped-bad", cnpgBarmanReasonSyncStandbyQuorumStall); !ok || v != 1 {
		t.Fatalf("pg-capped-bad gauge=(%v,%v), want (1,true)", v, ok)
	}
	if !strings.Contains(res.Why, "maxStandbyNamesFromCluster=1") {
		t.Fatalf("expected detail to mention maxStandbyNamesFromCluster=1, got %s", res.Why)
	}
}

func TestCNPGBarmanPluginGuardDependentReadFailureCarries(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	validCert := testSelfSignedCertPEM(t, now.Add(-24*time.Hour), now.Add(60*24*time.Hour))
	expiringCert := testSelfSignedCertPEM(t, now.Add(-30*24*time.Hour), now.Add(5*24*time.Hour))
	credBad := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "r2-creds", Namespace: "db"},
		Data:       map[string][]byte{"ACCESS_KEY_ID": []byte("a")},
	}
	credOK := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "r2-creds", Namespace: "db"},
		Data:       map[string][]byte{"ACCESS_KEY_ID": []byte("a"), "SECRET_ACCESS_KEY": []byte("b")},
	}
	tlsExpiring := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "barman-cloud-server-tls", Namespace: "cnpg-system"},
		Data:       map[string][]byte{"tls.crt": expiringCert},
	}
	tlsOK := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "barman-cloud-server-tls", Namespace: "cnpg-system"},
		Data:       map[string][]byte{"tls.crt": validCert},
	}
	clientTLSOK := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "barman-cloud-client-tls", Namespace: "cnpg-system"},
		Data:       map[string][]byte{"tls.crt": validCert},
	}

	t.Run("credential secret read error carries missing key until recovery", func(t *testing.T) {
		metrics.CNPGBarmanPluginIssue.Reset()
		cs := fake.NewSimpleClientset(
			makeBarmanPluginDep("cnpg-system", "plugin-barman-cloud", 1, 1),
			makeBarmanEndpointSlice("cnpg-system", "barman-cloud", true),
			credBad, tlsOK, clientTLSOK,
		)
		dyn := testutil.NewDynamicClient(
			makeCNPGClusterWithBarman("db", "pg-sec", "r2-store", 2, 2, nil),
			makeBarmanObjectStore("db", "r2-store", "r2-creds", "ACCESS_KEY_ID", "SECRET_ACCESS_KEY"),
		)
		d := probetest.NewDeps(cs, dyn)
		d.Now = func() time.Time { return now }
		chk := NewPostgresWALArchiveGuardCheck(d)

		if res := chk.Run(t.Context()); res.Pass {
			t.Fatal("sweep 1 must fail on missing secret key")
		}
		// Sweep 2: 500 on credential secret GET -> carry.
		csErr := fake.NewSimpleClientset(
			makeBarmanPluginDep("cnpg-system", "plugin-barman-cloud", 1, 1),
			makeBarmanEndpointSlice("cnpg-system", "barman-cloud", true),
			tlsOK, clientTLSOK,
		)
		csErr.PrependReactor("get", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
			if a.(ktesting.GetAction).GetName() == "r2-creds" {
				return true, nil, apierrors.NewInternalError(apierrors.NewServiceUnavailable("boom"))
			}
			return false, nil, nil
		})
		d.CS = csErr
		if res := chk.Run(t.Context()); res.Pass {
			t.Fatalf("sweep 2 must carry missing-key finding on 500, got %+v", res)
		}
		if v, ok := barmanIssueGaugeVal(t, "db", "pg-sec", cnpgBarmanReasonSecretKeyMissing); !ok || v != 1 {
			t.Fatalf("carried secret key gauge=(%v,%v), want (1,true)", v, ok)
		}
		// Sweep 3: recovered secret clears finding.
		d.CS = fake.NewSimpleClientset(
			makeBarmanPluginDep("cnpg-system", "plugin-barman-cloud", 1, 1),
			makeBarmanEndpointSlice("cnpg-system", "barman-cloud", true),
			credOK, tlsOK, clientTLSOK,
		)
		if res := chk.Run(t.Context()); !res.Pass {
			t.Fatalf("sweep 3 must pass after recovery, got %+v", res)
		}
		if _, ok := barmanIssueGaugeVal(t, "db", "pg-sec", cnpgBarmanReasonSecretKeyMissing); ok {
			t.Fatal("stale secret key gauge was not cleared after recovery")
		}
	})

	t.Run("endpointslice and service list failures carry plugin_endpoints_not_ready until recovery", func(t *testing.T) {
		metrics.CNPGBarmanPluginIssue.Reset()
		cs := fake.NewSimpleClientset(
			makeBarmanPluginDep("cnpg-system", "plugin-barman-cloud", 1, 1),
			makeBarmanEndpointSlice("cnpg-system", "barman-cloud", false),
			credOK, tlsOK, clientTLSOK,
		)
		dyn := testutil.NewDynamicClient(
			makeCNPGClusterWithBarman("db", "pg-ep", "r2-store", 2, 2, nil),
			makeBarmanObjectStore("db", "r2-store", "r2-creds", "ACCESS_KEY_ID", "SECRET_ACCESS_KEY"),
		)
		d := probetest.NewDeps(cs, dyn)
		d.Now = func() time.Time { return now }
		chk := NewPostgresWALArchiveGuardCheck(d)

		if res := chk.Run(t.Context()); res.Pass {
			t.Fatal("sweep 1 must fail on unready EndpointSlice")
		}
		// Sweep 2: EndpointSlice LIST 500 -> carry.
		csSliceErr := fake.NewSimpleClientset(
			makeBarmanPluginDep("cnpg-system", "plugin-barman-cloud", 1, 1),
			credOK, tlsOK, clientTLSOK,
		)
		csSliceErr.PrependReactor("list", "endpointslices", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "endpointslices"}, "", nil)
		})
		d.CS = csSliceErr
		if res := chk.Run(t.Context()); res.Pass {
			t.Fatalf("sweep 2 must carry endpoints finding on EndpointSlice 403, got %+v", res)
		}
		if v, ok := barmanIssueGaugeVal(t, "cnpg-system", "plugin-barman-cloud", cnpgBarmanReasonPluginEndpointsNotReady); !ok || v != 1 {
			t.Fatalf("carried endpoints gauge=(%v,%v), want (1,true)", v, ok)
		}
		// Sweep 3: Service LIST 500 while EndpointSlice list has no unready slice -> carry.
		csSvcErr := fake.NewSimpleClientset(
			makeBarmanPluginDep("cnpg-system", "plugin-barman-cloud", 1, 1),
			credOK, tlsOK, clientTLSOK,
		)
		csSvcErr.PrependReactor("list", "services", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewInternalError(apierrors.NewServiceUnavailable("svc err"))
		})
		d.CS = csSvcErr
		if res := chk.Run(t.Context()); res.Pass {
			t.Fatalf("sweep 3 must carry endpoints finding on Service LIST error, got %+v", res)
		}
		// Sweep 4: both reads succeed and EndpointSlice is ready -> pass & prune.
		d.CS = fake.NewSimpleClientset(
			makeBarmanPluginDep("cnpg-system", "plugin-barman-cloud", 1, 1),
			makeBarmanEndpointSlice("cnpg-system", "barman-cloud", true),
			credOK, tlsOK, clientTLSOK,
		)
		if res := chk.Run(t.Context()); !res.Pass {
			t.Fatalf("sweep 4 must pass after recovery, got %+v", res)
		}
		if _, ok := barmanIssueGaugeVal(t, "cnpg-system", "plugin-barman-cloud", cnpgBarmanReasonPluginEndpointsNotReady); ok {
			t.Fatal("stale endpoints gauge was not cleared after recovery")
		}
	})

	t.Run("tls secret read error carries expiring finding until recovery", func(t *testing.T) {
		metrics.CNPGBarmanPluginIssue.Reset()
		cs := fake.NewSimpleClientset(
			makeBarmanPluginDep("cnpg-system", "plugin-barman-cloud", 1, 1),
			makeBarmanEndpointSlice("cnpg-system", "barman-cloud", true),
			credOK, tlsExpiring, clientTLSOK,
		)
		dyn := testutil.NewDynamicClient(
			makeCNPGClusterWithBarman("db", "pg-tls", "r2-store", 2, 2, nil),
			makeBarmanObjectStore("db", "r2-store", "r2-creds", "ACCESS_KEY_ID", "SECRET_ACCESS_KEY"),
		)
		d := probetest.NewDeps(cs, dyn)
		d.Now = func() time.Time { return now }
		chk := NewPostgresWALArchiveGuardCheck(d)

		if res := chk.Run(t.Context()); res.Pass {
			t.Fatal("sweep 1 must fail on expiring TLS cert")
		}
		csTLSErr := fake.NewSimpleClientset(
			makeBarmanPluginDep("cnpg-system", "plugin-barman-cloud", 1, 1),
			makeBarmanEndpointSlice("cnpg-system", "barman-cloud", true),
			credOK, clientTLSOK,
		)
		csTLSErr.PrependReactor("get", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
			if a.(ktesting.GetAction).GetName() == "barman-cloud-server-tls" {
				return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "barman-cloud-server-tls", nil)
			}
			return false, nil, nil
		})
		d.CS = csTLSErr
		if res := chk.Run(t.Context()); res.Pass {
			t.Fatalf("sweep 2 must carry TLS finding on 403, got %+v", res)
		}
		if v, ok := barmanIssueGaugeVal(t, "cnpg-system", "barman-cloud-server-tls", cnpgBarmanReasonTLSCertExpiring); !ok || v != 1 {
			t.Fatalf("carried TLS gauge=(%v,%v), want (1,true)", v, ok)
		}
		d.CS = fake.NewSimpleClientset(
			makeBarmanPluginDep("cnpg-system", "plugin-barman-cloud", 1, 1),
			makeBarmanEndpointSlice("cnpg-system", "barman-cloud", true),
			credOK, tlsOK, clientTLSOK,
		)
		if res := chk.Run(t.Context()); !res.Pass {
			t.Fatalf("sweep 3 must pass after TLS renewal, got %+v", res)
		}
		if _, ok := barmanIssueGaugeVal(t, "cnpg-system", "barman-cloud-server-tls", cnpgBarmanReasonTLSCertExpiring); ok {
			t.Fatal("stale TLS gauge was not cleared after renewal")
		}
	})
}

func TestCNPGBarmanPluginGuardDeploymentListFailureDoesNotEmitMissing(t *testing.T) {
	metrics.CNPGBarmanPluginIssue.Reset()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

	cl := makeCNPGClusterWithBarman("db", "pg-dep", "r2-store", 2, 2, nil)
	store := makeBarmanObjectStore("db", "r2-store", "r2-creds", "ACCESS_KEY_ID", "SECRET_ACCESS_KEY")
	cred := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "r2-creds", Namespace: "db"},
		Data:       map[string][]byte{"ACCESS_KEY_ID": []byte("a"), "SECRET_ACCESS_KEY": []byte("b")},
	}

	// Deployment LIST 403 on first sweep: must NOT emit plugin_deployment_missing.
	csErr := fake.NewSimpleClientset(cred)
	csErr.PrependReactor("list", "deployments", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "deployments"}, "", nil)
	})
	d := probetest.NewDeps(csErr, testutil.NewDynamicClient(cl, store))
	d.Now = func() time.Time { return now }
	chk := NewPostgresWALArchiveGuardCheck(d)
	if res := chk.Run(t.Context()); !res.Pass {
		t.Fatalf("Deployment LIST 403 must not emit plugin_deployment_missing, got %+v", res)
	}
	if _, ok := barmanIssueGaugeVal(t, "db", "pg-dep", cnpgBarmanReasonPluginDeploymentMissing); ok {
		t.Fatal("plugin_deployment_missing emitted on Deployment LIST error")
	}

	// Emit plugin_deployment_not_ready, then fail Deployment LIST -> carry without missing.
	d.CS = fake.NewSimpleClientset(makeBarmanPluginDep("cnpg-system", "plugin-barman-cloud", 1, 0), cred)
	if res := chk.Run(t.Context()); res.Pass {
		t.Fatal("expected FAIL for unready plugin deployment")
	}
	csErr2 := fake.NewSimpleClientset(cred)
	csErr2.PrependReactor("list", "deployments", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewInternalError(apierrors.NewServiceUnavailable("apiserver error"))
	})
	d.CS = csErr2
	if res := chk.Run(t.Context()); res.Pass {
		t.Fatalf("Deployment LIST 500 must carry prior plugin_deployment_not_ready, got %+v", res)
	}
	if v, ok := barmanIssueGaugeVal(t, "cnpg-system", "plugin-barman-cloud", cnpgBarmanReasonPluginNotReady); !ok || v != 1 {
		t.Fatalf("carried plugin_deployment_not_ready=(%v,%v), want (1,true)", v, ok)
	}
	if _, ok := barmanIssueGaugeVal(t, "db", "pg-dep", cnpgBarmanReasonPluginDeploymentMissing); ok {
		t.Fatal("plugin_deployment_missing emitted on Deployment LIST 500")
	}

	// Successful empty Deployment LIST DOES emit plugin_deployment_missing.
	d.CS = fake.NewSimpleClientset(cred)
	resEmpty := chk.Run(t.Context())
	if resEmpty.Pass {
		t.Fatalf("successful empty Deployment LIST must fail with plugin_deployment_missing, got %+v", resEmpty)
	}
	if v, ok := barmanIssueGaugeVal(t, "db", "pg-dep", cnpgBarmanReasonPluginDeploymentMissing); !ok || v != 1 {
		t.Fatalf("plugin_deployment_missing=(%v,%v), want (1,true)", v, ok)
	}
}
