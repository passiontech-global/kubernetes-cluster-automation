package lifecycle

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func newTestRedfishGuardCheck(d *probefw.Deps, caFile string) probefw.Check {
	g := &fenceReadinessGuard{
		redfishAllowLoopbackTest: true,
	}
	if caFile != "" {
		g.allowedCADirs = []string{filepath.Dir(caFile)}
	}
	return newFenceReadinessGuardCheckWithFactory(d, g)
}

func newTestRedfishTLSServer(t *testing.T, notBefore, notAfter time.Time, handler http.Handler) (*httptest.Server, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("load keypair: %v", err)
	}

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	caPath := filepath.Join(t.TempDir(), "bmc-ca.pem")
	if err := os.WriteFile(caPath, certPEM, 0o600); err != nil {
		t.Fatalf("write ca file: %v", err)
	}
	return srv, caPath
}

func makeRedfishFARTemplate(ns, name, agent, secretName string, shared, nodeParams, selector map[string]any) *unstructured.Unstructured {
	tmplSpec := map[string]any{
		"agent":            agent,
		"sharedparameters": shared,
		"nodeparameters":   nodeParams,
	}
	if secretName != "" {
		tmplSpec["secretName"] = secretName
	}
	if selector != nil {
		tmplSpec["nodeSelector"] = selector
	}
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "fence-agents-remediation.medik8s.io/v1alpha1",
			"kind":       "FenceAgentsRemediationTemplate",
			"metadata": map[string]any{
				"namespace": ns,
				"name":      name,
				"uid":       "tmpl-uid-" + name,
			},
			"spec": map[string]any{
				"template": map[string]any{
					"spec": tmplSpec,
				},
			},
		},
	}
}

func newRedfishBMCHandler(t *testing.T, systemID, powerState string, sessionDeleted *atomic.Bool, listCalls *atomic.Int32) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/redfish/v1/SessionService/Sessions":
			w.Header().Set("X-Auth-Token", "rf-tok-1")
			w.Header().Set("Location", "/redfish/v1/SessionService/Sessions/s1")
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"@odata.id":"/redfish/v1/SessionService/Sessions/s1"}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/redfish/v1/SessionService/Sessions/s1":
			if got := r.Header.Get("X-Auth-Token"); got != "rf-tok-1" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			sessionDeleted.Store(true)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/Systems":
			if listCalls != nil {
				listCalls.Add(1)
			}
			w.Header().Set("Content-Type", "application/json")
			if systemID == "" {
				_, _ = w.Write([]byte(`{"Members":[]}`))
				return
			}
			_, _ = w.Write([]byte(`{"Members":[{"@odata.id":"/redfish/v1/Systems/` + systemID + `"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/Systems/"+systemID:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Id":"` + systemID + `","PowerState":"` + powerState + `"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func TestFenceReadinessGuardRedfishHealthy(t *testing.T) {
	fenceReadinessUnhealthyGauge.Reset()
	t.Cleanup(fenceReadinessUnhealthyGauge.Reset)

	var (
		sessionDeleted atomic.Bool
		listCalls      atomic.Int32
	)
	now := time.Now().UTC().Truncate(time.Second)
	srv, caFile := newTestRedfishTLSServer(t, now.Add(-time.Hour), now.Add(365*24*time.Hour),
		newRedfishBMCHandler(t, "1", "On", &sessionDeleted, &listCalls))

	cs := fake.NewSimpleClientset(
		makeWorkerWithReady("worker-1", true, map[string]string{"bmc": "redfish"}),
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "medik8s", Name: "redfish-creds"},
			Data: map[string][]byte{
				"username": []byte("admin"),
				"password": []byte("secret"),
			},
		},
	)
	tmpl := makeRedfishFARTemplate("medik8s", "redfish-tmpl", "fence_redfish", "redfish-creds",
		map[string]any{
			"--api-url": srv.URL,
			"--ca-file": caFile,
		},
		map[string]any{
			"--plug": map[string]any{"worker-1": "1"},
		},
		map[string]any{"bmc": "redfish"},
	)
	d := probetest.NewDeps(cs, probetest.OpDyn(tmpl))
	probetest.FreezeNow(d, now)
	chk := newTestRedfishGuardCheck(d, caFile)

	res := probetest.Drive(t, context.Background(), d, chk)
	if !res.Pass {
		t.Fatalf("expected PASS on healthy Redfish BMC, got %+v", res)
	}
	if !sessionDeleted.Load() {
		t.Fatal("expected deferred Close() to DELETE the Redfish session")
	}
	if got := listCalls.Load(); got != 1 {
		t.Fatalf("expected 1 Systems list call, got %d", got)
	}
}

func TestFenceReadinessGuardRedfishHealthyAliases(t *testing.T) {
	fenceReadinessUnhealthyGauge.Reset()
	t.Cleanup(fenceReadinessUnhealthyGauge.Reset)

	var sessionDeleted atomic.Bool
	now := time.Now().UTC().Truncate(time.Second)
	srv, caFile := newTestRedfishTLSServer(t, now.Add(-time.Hour), now.Add(180*24*time.Hour),
		newRedfishBMCHandler(t, "System.Embedded.1", "On", &sessionDeleted, nil))

	cs := fake.NewSimpleClientset(
		makeWorkerWithReady("worker-1", true, nil),
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "medik8s", Name: "redfish-alias-creds"},
			Data: map[string][]byte{
				"login":    []byte("bmcadmin"),
				"password": []byte("bmcpass"),
			},
		},
	)
	tmpl := makeRedfishFARTemplate("medik8s", "redfish-alias", "/usr/sbin/fence_redfish", "redfish-alias-creds",
		map[string]any{
			"api_url":  srv.URL,
			"ca_file":  caFile,
			"insecure": "false",
		},
		map[string]any{
			"port": map[string]any{"worker-1": "System.Embedded.1"},
		},
		nil,
	)
	d := probetest.NewDeps(cs, probetest.OpDyn(tmpl))
	probetest.FreezeNow(d, now)
	chk := newTestRedfishGuardCheck(d, caFile)

	res := probetest.Drive(t, context.Background(), d, chk)
	if !res.Pass {
		t.Fatalf("expected PASS on healthy Redfish BMC with aliased params, got %+v", res)
	}
	if !sessionDeleted.Load() {
		t.Fatal("expected deferred Close() to DELETE the Redfish session")
	}
}

func TestFenceReadinessGuardRedfishSessionFull503(t *testing.T) {
	fenceReadinessUnhealthyGauge.Reset()
	t.Cleanup(fenceReadinessUnhealthyGauge.Reset)

	var attempts atomic.Int32
	now := time.Now().UTC().Truncate(time.Second)
	srv, caFile := newTestRedfishTLSServer(t, now.Add(-time.Hour), now.Add(180*24*time.Hour),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/redfish/v1/SessionService/Sessions" {
				attempts.Add(1)
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":{"message":"session table full"}}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))

	cs := fake.NewSimpleClientset(
		makeWorkerWithReady("worker-1", true, nil),
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "medik8s", Name: "redfish-creds"},
			Data: map[string][]byte{
				"username": []byte("admin"),
				"password": []byte("secret"),
			},
		},
	)
	tmpl := makeRedfishFARTemplate("medik8s", "redfish-full", "fence_redfish", "redfish-creds",
		map[string]any{
			"api-url": srv.URL,
			"ca-file": caFile,
		},
		map[string]any{
			"api-url": map[string]any{"worker-1": srv.URL},
		},
		nil,
	)
	d := probetest.NewDeps(cs, probetest.OpDyn(tmpl))
	probetest.FreezeNow(d, now)
	chk := newTestRedfishGuardCheck(d, caFile)

	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected FAIL when Redfish BMC returns 503 session-full")
	}
	if attempts.Load() == 0 {
		t.Fatal("expected at least 1 login attempt against BMC")
	}
	if got := testutil.ToFloat64(fenceReadinessUnhealthyGauge.WithLabelValues("medik8s/redfish-full", "worker-1", fenceProviderRedfish, fenceReasonSessionFull)); got != 1 {
		t.Fatalf("session_full gauge = %v, want 1", got)
	}
	if m := probetest.FindMetric(t, "node_automation_fence_readiness_unhealthy", map[string]string{
		"template": "medik8s/redfish-full",
		"provider": fenceProviderRedfish,
		"reason":   fenceReasonProviderUnreachable,
	}); m != nil {
		t.Fatalf("must not double-emit provider_unreachable on session_full 503, got %v", m)
	}
	evs, err := cs.EventsV1().Events("medik8s").List(context.Background(), metav1.ListOptions{})
	if err != nil || len(evs.Items) == 0 || evs.Items[0].Reason != fenceEventReason {
		t.Fatalf("expected FenceReadinessDegraded Warning Event, got %+v (err=%v)", evs.Items, err)
	}
}

func TestFenceReadinessGuardRedfishCertExpiring(t *testing.T) {
	fenceReadinessUnhealthyGauge.Reset()
	t.Cleanup(fenceReadinessUnhealthyGauge.Reset)

	var sessionDeleted atomic.Bool
	now := time.Now().UTC().Truncate(time.Second)
	srv, caFile := newTestRedfishTLSServer(t, now.Add(-time.Hour), now.Add(15*24*time.Hour),
		newRedfishBMCHandler(t, "1", "On", &sessionDeleted, nil))

	cs := fake.NewSimpleClientset(
		makeWorkerWithReady("worker-1", true, nil),
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "medik8s", Name: "redfish-creds"},
			Data: map[string][]byte{
				"username": []byte("admin"),
				"password": []byte("secret"),
			},
		},
	)
	tmpl := makeRedfishFARTemplate("medik8s", "redfish-exp", "fence_redfish", "redfish-creds",
		map[string]any{
			"api-url": srv.URL,
			"ca-file": caFile,
		},
		map[string]any{},
		nil,
	)
	d := probetest.NewDeps(cs, probetest.OpDyn(tmpl))
	probetest.FreezeNow(d, now)
	chk := newTestRedfishGuardCheck(d, caFile)

	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected FAIL when Redfish BMC TLS certificate expires within 30 days")
	}
	if !sessionDeleted.Load() {
		t.Fatal("expected deferred Close() to DELETE the Redfish session")
	}
	if got := testutil.ToFloat64(fenceReadinessUnhealthyGauge.WithLabelValues("medik8s/redfish-exp", "", fenceProviderRedfish, fenceReasonCertExpiring)); got != 1 {
		t.Fatalf("cert_expiring gauge = %v, want 1", got)
	}
	if !strings.Contains(res.Why, "expires in") {
		t.Fatalf("expected Why to mention expiry duration, got %q", res.Why)
	}
	evs, err := cs.EventsV1().Events("medik8s").List(context.Background(), metav1.ListOptions{})
	if err != nil || len(evs.Items) == 0 || evs.Items[0].Reason != fenceEventReason {
		t.Fatalf("expected FenceReadinessDegraded Warning Event, got %+v (err=%v)", evs.Items, err)
	}
}

func TestFenceReadinessGuardRedfishAuthFailed(t *testing.T) {
	fenceReadinessUnhealthyGauge.Reset()
	t.Cleanup(fenceReadinessUnhealthyGauge.Reset)

	now := time.Now().UTC().Truncate(time.Second)
	srv, caFile := newTestRedfishTLSServer(t, now.Add(-time.Hour), now.Add(180*24*time.Hour),
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"invalid credentials"}}`))
		}))

	cs := fake.NewSimpleClientset(
		makeWorkerWithReady("worker-1", true, nil),
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "medik8s", Name: "redfish-creds"},
			Data: map[string][]byte{
				"username": []byte("admin"),
				"password": []byte("wrong"),
			},
		},
	)
	tmpl := makeRedfishFARTemplate("medik8s", "redfish-auth", "fence_redfish", "redfish-creds",
		map[string]any{
			"api-url": srv.URL,
			"ca-file": caFile,
		},
		map[string]any{},
		nil,
	)
	d := probetest.NewDeps(cs, probetest.OpDyn(tmpl))
	probetest.FreezeNow(d, now)
	chk := newTestRedfishGuardCheck(d, caFile)

	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected FAIL on Redfish HTTP 401 auth failure")
	}
	if got := testutil.ToFloat64(fenceReadinessUnhealthyGauge.WithLabelValues("medik8s/redfish-auth", "", fenceProviderRedfish, fenceReasonAuthFailed)); got != 1 {
		t.Fatalf("auth_failed gauge = %v, want 1", got)
	}
	evs, err := cs.EventsV1().Events("medik8s").List(context.Background(), metav1.ListOptions{})
	if err != nil || len(evs.Items) == 0 || evs.Items[0].Reason != fenceEventReason {
		t.Fatalf("expected FenceReadinessDegraded Warning Event, got %+v (err=%v)", evs.Items, err)
	}
}

func TestFenceReadinessGuardRedfishEmptySystemsAndMissingSecret(t *testing.T) {
	fenceReadinessUnhealthyGauge.Reset()
	t.Cleanup(fenceReadinessUnhealthyGauge.Reset)

	var sessionDeleted atomic.Bool
	now := time.Now().UTC().Truncate(time.Second)
	srv, caFile := newTestRedfishTLSServer(t, now.Add(-time.Hour), now.Add(180*24*time.Hour),
		newRedfishBMCHandler(t, "", "On", &sessionDeleted, nil))

	cs := fake.NewSimpleClientset(
		makeWorkerWithReady("worker-1", true, nil),
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "medik8s", Name: "redfish-creds"},
			Data: map[string][]byte{
				"username": []byte("admin"),
				"password": []byte("secret"),
			},
		},
	)
	tEmpty := makeRedfishFARTemplate("medik8s", "redfish-empty", "fence_redfish", "redfish-creds",
		map[string]any{"api-url": srv.URL, "ca-file": caFile}, map[string]any{}, nil)
	tMissing := makeRedfishFARTemplate("medik8s", "redfish-missing", "fence_redfish", "no-such-secret",
		map[string]any{"api-url": srv.URL}, map[string]any{}, nil)

	d := probetest.NewDeps(cs, probetest.OpDyn(tEmpty, tMissing))
	probetest.FreezeNow(d, now)
	chk := newTestRedfishGuardCheck(d, caFile)

	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected FAIL on empty systems and missing secret")
	}
	if !sessionDeleted.Load() {
		t.Fatal("expected deferred Close() to DELETE the Redfish session")
	}
	if got := testutil.ToFloat64(fenceReadinessUnhealthyGauge.WithLabelValues("medik8s/redfish-empty", "", fenceProviderRedfish, fenceReasonInstanceNotFound)); got != 1 {
		t.Fatalf("empty systems instance_not_found gauge = %v, want 1", got)
	}
	if got := testutil.ToFloat64(fenceReadinessUnhealthyGauge.WithLabelValues("medik8s/redfish-missing", "", fenceProviderRedfish, fenceReasonMissingSecret)); got != 1 {
		t.Fatalf("missing secret gauge = %v, want 1", got)
	}
}

func TestFenceReadinessGuardRedfishInsecureDefaultRejectsUntrustedCert(t *testing.T) {
	fenceReadinessUnhealthyGauge.Reset()
	t.Cleanup(fenceReadinessUnhealthyGauge.Reset)

	var sessionDeleted atomic.Bool
	now := time.Now().UTC().Truncate(time.Second)
	srv, _ := newTestRedfishTLSServer(t, now.Add(-time.Hour), now.Add(180*24*time.Hour),
		newRedfishBMCHandler(t, "1", "On", &sessionDeleted, nil))

	cs := fake.NewSimpleClientset(
		makeWorkerWithReady("worker-1", true, nil),
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "medik8s", Name: "redfish-creds"},
			Data: map[string][]byte{
				"username": []byte("admin"),
				"password": []byte("secret"),
			},
		},
	)
	// Neither ca-file nor insecure provided -> insecure defaults to "false".
	tmpl := makeRedfishFARTemplate("medik8s", "redfish-tls-strict", "fence_redfish", "redfish-creds",
		map[string]any{"api-url": srv.URL}, map[string]any{}, nil)

	d := probetest.NewDeps(cs, probetest.OpDyn(tmpl))
	probetest.FreezeNow(d, now)
	chk := newTestRedfishGuardCheck(d, "")

	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected TLS verification failure when ca-file and insecure are omitted")
	}
	if got := testutil.ToFloat64(fenceReadinessUnhealthyGauge.WithLabelValues("medik8s/redfish-tls-strict", "", fenceProviderRedfish, fenceReasonProviderUnreachable)); got != 1 {
		t.Fatalf("provider_unreachable gauge = %v, want 1", got)
	}
}

func TestFenceReadinessGuardRedfishAliasesAndSharedBMCFanout(t *testing.T) {
	fenceReadinessUnhealthyGauge.Reset()
	t.Cleanup(fenceReadinessUnhealthyGauge.Reset)

	var probeCalls atomic.Int32
	now := time.Now().UTC().Truncate(time.Second)
	srv, caFile := newTestRedfishTLSServer(t, now.Add(-time.Hour), now.Add(180*24*time.Hour),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/redfish/v1/SessionService/Sessions" {
				probeCalls.Add(1)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))

	// Two nodes sharing the same BMC (-a alias) with passwd/l aliases ->
	// probed ONCE via probeKey dedup, yet findings MUST fan out to BOTH worker-1 and worker-2!
	cs := fake.NewSimpleClientset(
		makeWorkerWithReady("worker-1", true, nil),
		makeWorkerWithReady("worker-2", true, nil),
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "medik8s", Name: "redfish-short-creds"},
			Data: map[string][]byte{
				"l":      []byte("admin"),
				"passwd": []byte("wrongpass"),
			},
		},
	)
	tmpl := makeRedfishFARTemplate("medik8s", "redfish-shared", "fence_redfish", "redfish-short-creds",
		map[string]any{"ca-file": caFile},
		map[string]any{
			"-a": map[string]any{
				"worker-1": srv.URL,
				"worker-2": srv.URL,
			},
		},
		nil,
	)

	d := probetest.NewDeps(cs, probetest.OpDyn(tmpl))
	probetest.FreezeNow(d, now)
	chk := newTestRedfishGuardCheck(d, caFile)

	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected FAIL on 401 Redfish auth failure")
	}
	if got := probeCalls.Load(); got != 1 {
		t.Fatalf("expected 1 deduped probe for shared BMC+creds, got %d", got)
	}
	for _, nodeName := range []string{"worker-1", "worker-2"} {
		if got := testutil.ToFloat64(fenceReadinessUnhealthyGauge.WithLabelValues("medik8s/redfish-shared", nodeName, fenceProviderRedfish, fenceReasonAuthFailed)); got != 1 {
			t.Fatalf("expected auth_failed finding fanned out to %s, got %v", nodeName, got)
		}
	}
}
