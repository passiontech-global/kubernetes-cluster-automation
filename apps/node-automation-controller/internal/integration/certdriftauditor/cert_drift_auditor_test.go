package certdriftauditor

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/go-logr/logr"
	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// ---------------------------------------------------------------------------
// Builders
// ---------------------------------------------------------------------------

// cdaCertificate builds an unstructured cert-manager Certificate; an
// empty secretName leaves spec.secretName absent (name-convention
// fallback path).
func cdaCertificate(ns, name, secretName string) *unstructured.Unstructured {
	o := testutil.Unstructured(
		certificateGVR.GroupVersion().WithKind("Certificate"), ns, name, nil)
	if secretName != "" {
		_ = unstructured.SetNestedField(o.Object, secretName, "spec", "secretName")
	}
	return o
}

// makeCertPEM returns a self-signed certificate PEM expiring at
// notAfter — real x509 material so ParseCertificate accepts it.
func makeCertPEM(t *testing.T, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "cert-drift-auditor-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func tlsSecret(t *testing.T, ns, name string, notAfter time.Time) *corev1.Secret {
	t.Helper()
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{"tls.crt": makeCertPEM(t, notAfter)},
	}
}

// caSecret builds the cainjector-source Secret — key selects ca.crt
// vs tls.crt as the carrier.
func caSecret(ns, name, key string, ca []byte) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Data:       map[string][]byte{key: ca},
	}
}

func mutHook(name string, ca []byte) admissionv1.MutatingWebhook {
	return admissionv1.MutatingWebhook{
		Name:         name,
		ClientConfig: admissionv1.WebhookClientConfig{CABundle: ca},
	}
}

func valHook(name string, ca []byte) admissionv1.ValidatingWebhook {
	return admissionv1.ValidatingWebhook{
		Name:         name,
		ClientConfig: admissionv1.WebhookClientConfig{CABundle: ca},
	}
}

func mutatingCfg(name string, annos map[string]string,
	hooks ...admissionv1.MutatingWebhook) *admissionv1.MutatingWebhookConfiguration {
	return &admissionv1.MutatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: name, Annotations: annos},
		Webhooks:   hooks,
	}
}

func validatingCfg(name string, annos map[string]string,
	hooks ...admissionv1.ValidatingWebhook) *admissionv1.ValidatingWebhookConfiguration {
	return &admissionv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: name, Annotations: annos},
		Webhooks:   hooks,
	}
}

func newCertDriftAuditor(cs kubernetes.Interface, dyn dynamic.Interface,
	now time.Time) *certDriftAuditor {
	return &certDriftAuditor{
		cs:  cs,
		dyn: dyn,
		now: func() time.Time { return now },
	}
}

// caMismatch reads the drift gauge for one (kind, config, webhook)
// series.
func caMismatch(kind, cfg, hook string) float64 {
	return promtestutil.ToFloat64(
		metrics.WebhookCABundleMismatch.WithLabelValues(kind, cfg, hook))
}

// ---------------------------------------------------------------------------
// Webhook CA bundle drift
// ---------------------------------------------------------------------------

var (
	caBundleA = []byte("CA-BUNDLE-AAAA")
	caBundleB = []byte("CA-BUNDLE-BBBB")
)

// inject-ca-from-secret: every webhook entry in the annotated config is
// compared — matching bundles gauge 0, drifted bundles gauge 1.
func TestCertDriftAuditorWebhookInjectSecret(t *testing.T) {
	cs := fake.NewSimpleClientset(
		caSecret("cert-ns", "ca-secret", "ca.crt", caBundleA),
		mutatingCfg("mwc", map[string]string{
			injectCAFromSecretAnno: "cert-ns/ca-secret",
		},
			mutHook("hook-ok.example.com", caBundleA),
			mutHook("hook-stale.example.com", caBundleB),
		))
	a := newCertDriftAuditor(cs, cdaDyn(), time.Now())

	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := caMismatch("MutatingWebhookConfiguration", "mwc", "hook-ok.example.com"); got != 0 {
		t.Fatalf("matching bundle mismatch=%v, want 0", got)
	}
	if got := caMismatch("MutatingWebhookConfiguration", "mwc", "hook-stale.example.com"); got != 1 {
		t.Fatalf("drifted bundle mismatch=%v, want 1", got)
	}
}

// inject-ca-from resolves the Certificate's spec.secretName through the
// dynamic client — ValidatingWebhookConfiguration coverage too.
func TestCertDriftAuditorWebhookInjectFromCertificate(t *testing.T) {
	cs := fake.NewSimpleClientset(
		caSecret("cert-ns", "real-secret", "ca.crt", caBundleA),
		validatingCfg("vwc", map[string]string{
			injectCAFromAnno: "cert-ns/my-cert",
		}, valHook("hook.example.com", caBundleB)))
	dyn := cdaDyn(cdaCertificate("cert-ns", "my-cert", "real-secret"))
	a := newCertDriftAuditor(cs, dyn, time.Now())

	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := caMismatch("ValidatingWebhookConfiguration", "vwc", "hook.example.com"); got != 1 {
		t.Fatalf("mismatch=%v, want 1 (caBundleB != source caBundleA)", got)
	}
}

// No Certificate object (cert-manager CRDs absent / cert deleted) →
// the secret falls back to the Certificate's own name.
func TestCertDriftAuditorInjectFromSecretNameFallback(t *testing.T) {
	cs := fake.NewSimpleClientset(
		caSecret("cert-ns", "my-cert", "ca.crt", caBundleA),
		validatingCfg("vwc", map[string]string{
			injectCAFromAnno: "cert-ns/my-cert",
		}, valHook("hook.example.com", caBundleA)))
	a := newCertDriftAuditor(cs, cdaDyn(), time.Now())

	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := caMismatch("ValidatingWebhookConfiguration", "vwc", "hook.example.com"); got != 0 {
		t.Fatalf("mismatch=%v, want 0 via cert-name fallback", got)
	}
}

// A config with NO inject annotation is outside cainjector's coverage —
// nothing is compared and no series is emitted (DeleteLabelValues
// returning false proves the series never existed).
func TestCertDriftAuditorUnannotatedConfigSkipped(t *testing.T) {
	cs := fake.NewSimpleClientset(
		mutatingCfg("plain-mwc", nil, mutHook("hook.example.com", caBundleA)))
	a := newCertDriftAuditor(cs, cdaDyn(), time.Now())
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if metrics.WebhookCABundleMismatch.DeleteLabelValues(
		"MutatingWebhookConfiguration", "plain-mwc", "hook.example.com") {
		t.Fatal("series emitted for a config with no inject annotation")
	}
}

// An unresolved source (annotation points at a missing Secret) must not
// flap an active drift alert: the previously-emitted series survives
// the sweep with its value intact.
func TestCertDriftAuditorUnresolvedSourceKeepsSeries(t *testing.T) {
	cs := fake.NewSimpleClientset(
		caSecret("cert-ns", "ca-secret", "ca.crt", caBundleA),
		mutatingCfg("mwc", map[string]string{
			injectCAFromSecretAnno: "cert-ns/ca-secret",
		}, mutHook("hook.example.com", caBundleB)))
	a := newCertDriftAuditor(cs, cdaDyn(), time.Now())
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := caMismatch("MutatingWebhookConfiguration", "mwc", "hook.example.com"); got != 1 {
		t.Fatalf("mismatch=%v, want 1 before the source vanished", got)
	}

	// Source Secret deleted — the audit can no longer tell whether the
	// bundle drifted, but the alert must not silently clear.
	if err := cs.CoreV1().Secrets("cert-ns").
		Delete(ctx, "ca-secret", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := caMismatch("MutatingWebhookConfiguration", "mwc", "hook.example.com"); got != 1 {
		t.Fatalf("drift series flapped off when the source vanished: %v", got)
	}
}

// A transient Certificate Get failure must NOT fall back to the
// name convention: a same-named Secret holding a DIFFERENT CA would
// fabricate a drift verdict (or mask a real one). "Can't resolve"
// carries the emitted series forward like any other unresolvable
// source.
func TestCertDriftAuditorCertGetErrorCarriesSeries(t *testing.T) {
	cs := fake.NewSimpleClientset(
		caSecret("cert-ns", "real-secret", "ca.crt", caBundleA),
		// The trap: a Secret named after the Certificate whose bundle
		// matches the webhook — a name-convention fallback would read
		// it and clear a REAL drift alert.
		caSecret("cert-ns", "my-cert", "ca.crt", caBundleB),
		mutatingCfg("mwc", map[string]string{
			injectCAFromAnno: "cert-ns/my-cert",
		}, mutHook("hook.example.com", caBundleB)))
	dyn := cdaDyn(cdaCertificate("cert-ns", "my-cert", "real-secret"))
	a := newCertDriftAuditor(cs, dyn, time.Now())

	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := caMismatch("MutatingWebhookConfiguration", "mwc", "hook.example.com"); got != 1 {
		t.Fatalf("mismatch=%v, want 1 before the API failure", got)
	}

	// Certificates unreachable (RBAC, transient API) — NOT NotFound.
	dyn.PrependReactor("get", "certificates",
		func(clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := caMismatch("MutatingWebhookConfiguration", "mwc", "hook.example.com"); got != 1 {
		t.Fatalf("drift series flapped on a transient certificate get failure: %v", got)
	}
}

// Dropping the inject annotation makes the entry uncovered — its
// series is pruned on the next sweep.
func TestCertDriftAuditorPrunesDroppedAnnotation(t *testing.T) {
	cfg := mutatingCfg("mwc", map[string]string{
		injectCAFromSecretAnno: "cert-ns/ca-secret",
	}, mutHook("hook.example.com", caBundleB))
	cs := fake.NewSimpleClientset(
		caSecret("cert-ns", "ca-secret", "ca.crt", caBundleA), cfg)
	a := newCertDriftAuditor(cs, cdaDyn(), time.Now())
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := caMismatch("MutatingWebhookConfiguration", "mwc", "hook.example.com"); got != 1 {
		t.Fatalf("mismatch=%v, want 1", got)
	}

	// cainjector wiring removed — the series must prune, not pin 1.
	cfg.Annotations = nil
	if _, err := cs.AdmissionregistrationV1().MutatingWebhookConfigurations().
		Update(ctx, cfg, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if metrics.WebhookCABundleMismatch.DeleteLabelValues(
		"MutatingWebhookConfiguration", "mwc", "hook.example.com") {
		t.Fatal("stale series kept after the inject annotation was dropped")
	}
}

// A webhook-config list failure propagates as the run's error (the
// periodic wrapper owns IncError — shared's
// TestPeriodicErrorIncrementsErrorMetric proves that path) — but it
// must NOT blind the independent TLS-expiry audit, which still runs.
func TestCertDriftAuditorWebhookListError(t *testing.T) {
	fixedNow := time.Now().Truncate(time.Second) // x509 serializes cert times at second precision
	cs := fake.NewSimpleClientset(
		tlsSecret(t, "app", "tls-a", fixedNow.Add(10*24*time.Hour)))
	cs.PrependReactor("list", "mutatingwebhookconfigurations",
		func(clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
	a := newCertDriftAuditor(cs, cdaDyn(), fixedNow)

	if err := a.run(ctx); err == nil {
		t.Fatal("expected error when the webhook config list fails")
	}
	if got := promtestutil.ToFloat64(
		metrics.TLSSecretDaysToExpiry.WithLabelValues("app", "tls-a")); got != 10 {
		t.Fatalf("TLS audit skipped after webhook failure — days=%v, want 10", got)
	}
}

// ---------------------------------------------------------------------------
// TLS secret expiry
// ---------------------------------------------------------------------------

// tls.crt expiry lands on the gauge in whole days; an already-expired
// cert goes negative. The field selector is server-side, so non-TLS
// secrets in the fake feed the in-code type check too.
func TestCertDriftAuditorTLSExpiry(t *testing.T) {
	fixedNow := time.Now().Truncate(time.Second) // x509 serializes cert times at second precision
	cs := fake.NewSimpleClientset(
		tlsSecret(t, "app", "tls-good", fixedNow.Add(30*24*time.Hour)),
		tlsSecret(t, "app", "tls-dead", fixedNow.Add(-48*time.Hour)),
		&corev1.Secret{ // non-TLS — must be ignored even though the fake ignores the field selector
			ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "opaque"},
			Type:       corev1.SecretTypeOpaque,
		})
	a := newCertDriftAuditor(cs, cdaDyn(), fixedNow)

	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := promtestutil.ToFloat64(
		metrics.TLSSecretDaysToExpiry.WithLabelValues("app", "tls-good")); got != 30 {
		t.Fatalf("tls-good days=%v, want 30", got)
	}
	if got := promtestutil.ToFloat64(
		metrics.TLSSecretDaysToExpiry.WithLabelValues("app", "tls-dead")); got != -2 {
		t.Fatalf("tls-dead days=%v, want -2 (expired)", got)
	}
	if metrics.TLSSecretDaysToExpiry.DeleteLabelValues("app", "opaque") {
		t.Fatal("non-TLS secret produced an expiry series")
	}
}

// A tls.crt that is not PEM (or not a cert) is skipped — no series, no
// crash; the rest of the sweep still lands.
func TestCertDriftAuditorTLSUnparseableSkipped(t *testing.T) {
	fixedNow := time.Now().Truncate(time.Second) // x509 serializes cert times at second precision
	cs := fake.NewSimpleClientset(
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "app", Name: "tls-broken"},
			Type:       corev1.SecretTypeTLS,
			Data:       map[string][]byte{"tls.crt": []byte("not-a-pem")},
		},
		tlsSecret(t, "app", "tls-ok", fixedNow.Add(5*24*time.Hour)))
	a := newCertDriftAuditor(cs, cdaDyn(), fixedNow)

	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if metrics.TLSSecretDaysToExpiry.DeleteLabelValues("app", "tls-broken") {
		t.Fatal("unparseable tls.crt produced an expiry series")
	}
	if got := promtestutil.ToFloat64(
		metrics.TLSSecretDaysToExpiry.WithLabelValues("app", "tls-ok")); got != 5 {
		t.Fatalf("tls-ok days=%v, want 5", got)
	}
}

// A secret deleted between sweeps gets its series pruned — /metrics
// must not keep reporting expiry for a dead object.
func TestCertDriftAuditorTLSPrunesDeletedSecret(t *testing.T) {
	fixedNow := time.Now().Truncate(time.Second) // x509 serializes cert times at second precision
	s := tlsSecret(t, "app", "tls-temp", fixedNow.Add(10*24*time.Hour))
	cs := fake.NewSimpleClientset(s)
	a := newCertDriftAuditor(cs, cdaDyn(), fixedNow)

	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := promtestutil.ToFloat64(
		metrics.TLSSecretDaysToExpiry.WithLabelValues("app", "tls-temp")); got != 10 {
		t.Fatalf("days=%v, want 10", got)
	}
	if err := cs.CoreV1().Secrets("app").
		Delete(ctx, "tls-temp", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if metrics.TLSSecretDaysToExpiry.DeleteLabelValues("app", "tls-temp") {
		t.Fatal("expiry series kept after the secret was deleted")
	}
}

// Cardinality gate: only Secrets inside the 30d emit window open a
// series. A far-future cert is invisible; one that rotates into the
// window opens its series on the next sweep; one rotated back out
// (same name, new long-lived cert) gets its stale series pruned —
// while the boundary (exactly 30d) and expired (negative) certs keep
// emitting exactly as the <30d alert budget expects.
func TestCertDriftAuditorTLSCardinalityGate(t *testing.T) {
	fixedNow := time.Now().Truncate(time.Second) // x509 serializes cert times at second precision
	cs := fake.NewSimpleClientset(
		tlsSecret(t, "app", "tls-far", fixedNow.Add(90*24*time.Hour)),
		tlsSecret(t, "app", "tls-boundary", fixedNow.Add(30*24*time.Hour)),
		tlsSecret(t, "app", "tls-expired", fixedNow.Add(-48*time.Hour)))
	a := newCertDriftAuditor(cs, cdaDyn(), fixedNow)

	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if metrics.TLSSecretDaysToExpiry.DeleteLabelValues("app", "tls-far") {
		t.Fatal("far-future cert opened a series — cardinality gate failed")
	}
	if got := promtestutil.ToFloat64(
		metrics.TLSSecretDaysToExpiry.WithLabelValues("app", "tls-boundary")); got != 30 {
		t.Fatalf("boundary cert days=%v, want 30", got)
	}
	if got := promtestutil.ToFloat64(
		metrics.TLSSecretDaysToExpiry.WithLabelValues("app", "tls-expired")); got != -2 {
		t.Fatalf("expired cert days=%v, want -2 (expired certs stay visible)", got)
	}

	// Rotating tls-far into the window opens its series on the next sweep.
	fresh := tlsSecret(t, "app", "tls-far", fixedNow.Add(10*24*time.Hour))
	if _, err := cs.CoreV1().Secrets("app").Update(ctx, fresh, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := promtestutil.ToFloat64(
		metrics.TLSSecretDaysToExpiry.WithLabelValues("app", "tls-far")); got != 10 {
		t.Fatalf("rotated-into-window cert days=%v, want 10", got)
	}

	// A re-rotation back past the window must not leave the stale
	// pre-rotation value behind — the ledger prunes what it no longer
	// re-asserts.
	out := tlsSecret(t, "app", "tls-far", fixedNow.Add(90*24*time.Hour))
	if _, err := cs.CoreV1().Secrets("app").Update(ctx, out, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if metrics.TLSSecretDaysToExpiry.DeleteLabelValues("app", "tls-far") {
		t.Fatal("series kept after the cert rotated back past the window")
	}
}

// A TLS-secret list failure propagates as the run's error — the
// periodic wrapper owns the IncError for it.
func TestCertDriftAuditorTLSListError(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "secrets",
		func(clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
	a := newCertDriftAuditor(cs, cdaDyn(), time.Now())

	if err := a.run(ctx); err == nil {
		t.Fatal("expected error when the tls secret list fails")
	}
}

// splitNSName: exactly "ns/name" parses; every other shape is refused.
func TestSplitNSName(t *testing.T) {
	for _, tc := range []struct {
		ref  string
		ns   string
		name string
		ok   bool
	}{
		{"cert-ns/my-cert", "cert-ns", "my-cert", true},
		{"no-slash", "", "", false},
		{"/name", "", "", false},
		{"ns/", "", "", false},
		{"a/b/c", "", "", false},
		{"", "", "", false},
	} {
		t.Run(tc.ref, func(t *testing.T) {
			ns, name, ok := splitNSName(tc.ref)
			if ok != tc.ok || ns != tc.ns || name != tc.name {
				t.Fatalf("splitNSName(%q) = %q,%q,%v want %q,%q,%v",
					tc.ref, ns, name, ok, tc.ns, tc.name, tc.ok)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// 2.4 — full certificate surface: webhook caBundle expiry + trust bundles
// ---------------------------------------------------------------------------

func caExpiryGauge(kind, cfg, hook string) float64 {
	return promtestutil.ToFloat64(
		metrics.WebhookCABundleDaysToExpiry.WithLabelValues(kind, cfg, hook))
}

func trustBundleGauge(ns, name string) float64 {
	return promtestutil.ToFloat64(
		metrics.TrustBundleDaysToExpiry.WithLabelValues(ns, name))
}

// mutHookSvc builds a MutatingWebhook entry targeting a Service — the
// shape where a caBundle is strictly required.
func mutHookSvc(name string, ca []byte, fp *admissionv1.FailurePolicyType) admissionv1.MutatingWebhook {
	return admissionv1.MutatingWebhook{
		Name: name,
		ClientConfig: admissionv1.WebhookClientConfig{
			CABundle: ca,
			Service:  &admissionv1.ServiceReference{Name: "svc", Namespace: "app", Port: ptr443()},
		},
		FailurePolicy: fp,
	}
}

func ptr443() *int32 { p := int32(443); return &p }

// Every entry's caBundle feeds the expiry gauge even without a
// cainjector annotation — the earliest cert in the bundle wins.
func TestCertDriftAuditorWebhookBundleExpiry(t *testing.T) {
	fixedNow := time.Now().Truncate(time.Second)
	bundle := makeCertPEM(t, fixedNow.Add(20*24*time.Hour))
	oldest := append(append([]byte{}, makeCertPEM(t, fixedNow.Add(5*24*time.Hour))...), bundle...)
	cs := fake.NewSimpleClientset(
		mutatingCfg("unannotated-mwc", nil, mutHook("hook-a.example.com", oldest)),
		validatingCfg("unannotated-vwc", nil, valHook("hook-b.example.com", bundle)))
	a := newCertDriftAuditor(cs, cdaDyn(), fixedNow)

	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := caExpiryGauge("MutatingWebhookConfiguration", "unannotated-mwc", "hook-a.example.com"); got != 5 {
		t.Fatalf("mwc days=%v, want 5 (earliest cert in bundle)", got)
	}
	if got := caExpiryGauge("ValidatingWebhookConfiguration", "unannotated-vwc", "hook-b.example.com"); got != 20 {
		t.Fatalf("vwc days=%v, want 20", got)
	}
}

// An EMPTY caBundle on a service-targeted entry with
// failurePolicy=Fail (explicit or API-default nil) is an outage
// signature → mismatch=1. failurePolicy=Ignore and url-targeted
// entries stay quiet.
func TestCertDriftAuditorWebhookEmptyBundleFailClosed(t *testing.T) {
	ignore := admissionv1.Ignore
	fail := admissionv1.Fail
	cs := fake.NewSimpleClientset(
		mutatingCfg("mwc", nil,
			mutHookSvc("fail.example.com", nil, &fail),
			mutHookSvc("default-fail.example.com", nil, nil), // nil = API-default Fail
			mutHookSvc("ignore.example.com", nil, &ignore),
			mutHook("url.example.com", nil), // url clientConfig — no service
		))
	a := newCertDriftAuditor(cs, cdaDyn(), time.Now())

	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := caMismatch("MutatingWebhookConfiguration", "mwc", "fail.example.com"); got != 1 {
		t.Fatalf("empty-bundle Fail entry mismatch=%v, want 1", got)
	}
	if got := caMismatch("MutatingWebhookConfiguration", "mwc", "default-fail.example.com"); got != 1 {
		t.Fatalf("empty-bundle default-Fail entry mismatch=%v, want 1", got)
	}
	for _, hook := range []string{"ignore.example.com", "url.example.com"} {
		if metrics.WebhookCABundleMismatch.DeleteLabelValues(
			"MutatingWebhookConfiguration", "mwc", hook) {
			t.Fatalf("hook %s produced a mismatch series — only service+Fail may flag", hook)
		}
	}
}

// The linkerd trust surface: trust-roots ConfigMap + Opaque
// linkerd-identity-issuer Secret both land on the gauge with the
// earliest cert expiry; an unrelated secret without bundle keys does
// not.
func TestCertDriftAuditorTrustBundles(t *testing.T) {
	fixedNow := time.Now().Truncate(time.Second)
	cs := fake.NewSimpleClientset(
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: "linkerd", Name: "linkerd-identity-trust-roots"},
			Data: map[string]string{
				"ca-bundle.crt": string(makeCertPEM(t, fixedNow.Add(40*24*time.Hour))),
			},
		},
		&corev1.Secret{ // Opaque issuer — invisible to the TLS-secret audit
			ObjectMeta: metav1.ObjectMeta{Namespace: "linkerd", Name: "linkerd-identity-issuer"},
			Type:       corev1.SecretTypeOpaque,
			Data: map[string][]byte{
				"crt.pem": makeCertPEM(t, fixedNow.Add(7*24*time.Hour)),
			},
		},
		&corev1.Secret{ // no bundle keys — skipped
			ObjectMeta: metav1.ObjectMeta{Namespace: "linkerd", Name: "unrelated"},
			Data:       map[string][]byte{"other": []byte("x")},
		},
		&corev1.Secret{ // bundle keys but outside linkerd — skipped
			ObjectMeta: metav1.ObjectMeta{Namespace: "other-ns", Name: "s"},
			Data:       map[string][]byte{"ca.crt": makeCertPEM(t, fixedNow.Add(9*24*time.Hour))},
		})
	a := newCertDriftAuditor(cs, cdaDyn(), fixedNow)

	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := trustBundleGauge("linkerd", "linkerd-identity-trust-roots"); got != 40 {
		t.Fatalf("trust-roots days=%v, want 40", got)
	}
	if got := trustBundleGauge("linkerd", "linkerd-identity-issuer"); got != 7 {
		t.Fatalf("issuer days=%v, want 7", got)
	}
	for _, key := range [][2]string{
		{"linkerd", "unrelated"}, {"other-ns", "s"},
	} {
		if metrics.TrustBundleDaysToExpiry.DeleteLabelValues(key[0], key[1]) {
			t.Fatalf("non-bundle object %s/%s produced an expiry series", key[0], key[1])
		}
	}
}

// ---------------------------------------------------------------------------
// replicator-cert-drift — kubernetes-replicator tls.crt drift
// ---------------------------------------------------------------------------

// replicatedSecret builds a TLS-type secret carrying the
// replicated-from annotation and an arbitrary tls.crt payload —
// drift is a byte comparison, the bytes need not parse as PEM (the
// expiry audit just skips them).
func replicatedSecret(ns, name, sourceRef, crt string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns, Name: name,
			Annotations: map[string]string{replicatedFromAnno: sourceRef}},
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{"tls.crt": []byte(crt)},
	}
}

func driftGauge(ns, name, src string) float64 {
	return promtestutil.ToFloat64(
		metrics.ReplicatedSecretDrift.WithLabelValues(ns, name, src))
}

// The drift latch: a single-scan mismatch is the replicator mid-sync
// — only the SECOND consecutive mismatch sets the gauge.
func TestReplicatedDriftLatchesAfterTwoScans(t *testing.T) {
	testutil.CleanupMetric(t, metrics.ReplicatedSecretDrift, "apps", "tls-copy", "sec/tls-src")
	src := replicatedSecret("sec", "tls-src", "", "CRT-v2")
	src.Annotations[replicateToAnno] = "apps"
	cs := fake.NewSimpleClientset(
		src,
		replicatedSecret("apps", "tls-copy", "sec/tls-src", "CRT-v1"))
	a := newCertDriftAuditor(cs, cdaDyn(), time.Now())

	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := driftGauge("apps", "tls-copy", "sec/tls-src"); got != 0 {
		t.Fatalf("drift gauge = %v after one scan, want 0 (mid-sync)", got)
	}
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := driftGauge("apps", "tls-copy", "sec/tls-src"); got != 1 {
		t.Fatalf("drift gauge = %v after two scans, want 1", got)
	}
}

// A matching copy resets the streak AND prunes the held series —
// recovered drift must not park a 1 in /metrics.
func TestReplicatedDriftClearsOnResync(t *testing.T) {
	testutil.CleanupMetric(t, metrics.ReplicatedSecretDrift, "apps", "tls-copy", "sec/tls-src")
	src := replicatedSecret("sec", "tls-src", "", "CRT-v1")
	src.Annotations[replicateToAnno] = "apps"
	cs := fake.NewSimpleClientset(
		src,
		replicatedSecret("apps", "tls-copy", "sec/tls-src", "CRT-old"))
	a := newCertDriftAuditor(cs, cdaDyn(), time.Now())
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := driftGauge("apps", "tls-copy", "sec/tls-src"); got != 1 {
		t.Fatalf("precondition: gauge = %v, want 1", got)
	}
	// The replicator catches up — dest now matches the source.
	if err := cs.Tracker().Update(
		corev1.SchemeGroupVersion.WithResource("secrets"),
		replicatedSecret("apps", "tls-copy", "sec/tls-src", "CRT-v1"), "apps"); err != nil {
		t.Fatal(err)
	}
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := driftGauge("apps", "tls-copy", "sec/tls-src"); got != 0 {
		t.Fatalf("drift series still held after re-sync: %v", got)
	}
	if a.replicationMismatch.Count(replStreakKey(replicationMetricKey{
		namespace: "apps", name: "tls-copy", source: "sec/tls-src"})) != 0 {
		t.Fatal("mismatch streak not reset")
	}
}

// A source that is NOT kubernetes.io/tls must be rejected fail-closed
// even if it carries replicate-to annotations (no cross-namespace oracle
// or drift series).
func TestReplicatedDriftOpaqueSourceFallback(t *testing.T) {
	testutil.CleanupMetric(t, metrics.ReplicatedSecretDrift, "apps", "tls-copy", "sec/tls-src")
	src := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "sec",
			Name:        "tls-src",
			Annotations: map[string]string{replicateToAnno: "apps"},
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{"tls.crt": []byte("CRT-v2")},
	}
	cs := fake.NewSimpleClientset(src,
		replicatedSecret("apps", "tls-copy", "sec/tls-src", "CRT-v1"))
	a := newCertDriftAuditor(cs, cdaDyn(), time.Now())
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := driftGauge("apps", "tls-copy", "sec/tls-src"); got != 0 {
		t.Fatalf("opaque-source drift emitted gauge=%v, want 0 (fail-closed)", got)
	}
}

// The resync cooldown ledger gets the same leak bound as the drift
// streaks, pruned at the same complete-sweep point: a stamp past the
// 1h window can never suppress a future strip, so it is evicted —
// including one for a destination that has since been decommissioned
// — while a live stamp keeps cooling down.
func TestReplicatedResyncCooldownsPruneExpired(t *testing.T) {
	cs := fake.NewSimpleClientset()
	fixedNow := time.Now()
	a := newCertDriftAuditor(cs, cdaDyn(), fixedNow)
	a.resyncHeals.Stamp("apps/live/sec/tls-src", fixedNow.Add(-time.Minute))
	a.resyncHeals.Stamp("apps/dead/sec/tls-src", fixedNow.Add(-2*time.Hour))

	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.resyncHeals.Last("apps/dead/sec/tls-src"); ok {
		t.Fatal("expired resync stamp survived the complete-sweep prune")
	}
	if _, ok := a.resyncHeals.Last("apps/live/sec/tls-src"); !ok {
		t.Fatal("live resync stamp was evicted")
	}
	// A zero-value ledger must survive the prune on sweeps that never
	// saw a strip at all.
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
}

// A missing source is "can't compare", not drift — no streak, no
// gauge.
func TestReplicatedDriftMissingSourceQuiet(t *testing.T) {
	cs := fake.NewSimpleClientset(
		replicatedSecret("apps", "tls-copy", "sec/tls-src", "CRT-v1"))
	a := newCertDriftAuditor(cs, cdaDyn(), time.Now())
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if a.replicationMismatch.Count(replStreakKey(replicationMetricKey{
		namespace: "apps", name: "tls-copy", source: "sec/tls-src"})) != 0 {
		t.Fatal("missing source counted as drift")
	}
}

// ---------------------------------------------------------------------------
// CRD conversion webhook caBundles
// ---------------------------------------------------------------------------

// cdaCRD builds a CustomResourceDefinition whose spec.conversion is a
// Webhook strategy — the caBundle is base64-encoded exactly the way
// the apiserver serializes []byte. svcNS/svcName=="" yields a URL
// backend; annos==nil leaves the object unannotated.
func cdaCRD(name string, annos map[string]string, caBundle []byte,
	svcNS, svcName string) *unstructured.Unstructured {
	crd := testutil.Unstructured(
		k8smeta.GVRCustomResourceDefinition.GroupVersion().WithKind("CustomResourceDefinition"),
		"", name, nil)
	crd.SetAnnotations(annos)
	_ = unstructured.SetNestedField(crd.Object, "Webhook",
		"spec", "conversion", "strategy")
	cc := map[string]any{}
	if svcNS != "" {
		cc["service"] = map[string]any{"namespace": svcNS, "name": svcName}
	} else {
		cc["url"] = "https://convert.example.com/convert"
	}
	if len(caBundle) > 0 {
		cc["caBundle"] = base64.StdEncoding.EncodeToString(caBundle)
	}
	_ = unstructured.SetNestedMap(crd.Object, cc,
		"spec", "conversion", "webhook", "clientConfig")
	return crd
}

// A CRD conversion webhook whose caBundle drifted from the
// inject-ca-from Secret gauges mismatch=1 — the series lands under
// kind=CustomResourceDefinition with the fixed "conversion" webhook
// label.
func TestCertDriftAuditorCRDConversionDrift(t *testing.T) {
	cs := fake.NewSimpleClientset(
		caSecret("cert-ns", "ca-secret", "ca.crt", caBundleA))
	dyn := cdaDyn(cdaCRD("widgets.example.com",
		map[string]string{injectCAFromSecretAnno: "cert-ns/ca-secret"},
		caBundleB, "conv-ns", "conv-svc"))
	a := newCertDriftAuditor(cs, dyn, time.Now())

	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := caMismatch("CustomResourceDefinition", "widgets.example.com", "conversion"); got != 1 {
		t.Fatalf("drifted CRD conversion bundle mismatch=%v, want 1", got)
	}
}

// A conversion bundle matching the injection source gauges 0 — drift
// is a byte comparison, not a presence check.
func TestCertDriftAuditorCRDConversionMatch(t *testing.T) {
	cs := fake.NewSimpleClientset(
		caSecret("cert-ns", "ca-secret", "ca.crt", caBundleA))
	dyn := cdaDyn(cdaCRD("widgets.example.com",
		map[string]string{injectCAFromSecretAnno: "cert-ns/ca-secret"},
		caBundleA, "conv-ns", "conv-svc"))
	a := newCertDriftAuditor(cs, dyn, time.Now())

	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := caMismatch("CustomResourceDefinition", "widgets.example.com", "conversion"); got != 0 {
		t.Fatalf("matching conversion bundle mismatch=%v, want 0", got)
	}
}

// inject-ca-from resolves through a Certificate object on CRDs too —
// cainjector's wiring is identical for the conversion surface.
func TestCertDriftAuditorCRDConversionInjectFromCertificate(t *testing.T) {
	cs := fake.NewSimpleClientset(
		caSecret("cert-ns", "real-secret", "ca.crt", caBundleA))
	dyn := cdaDyn(
		cdaCertificate("cert-ns", "my-cert", "real-secret"),
		cdaCRD("widgets.example.com",
			map[string]string{injectCAFromAnno: "cert-ns/my-cert"},
			caBundleB, "conv-ns", "conv-svc"))
	a := newCertDriftAuditor(cs, dyn, time.Now())

	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := caMismatch("CustomResourceDefinition", "widgets.example.com", "conversion"); got != 1 {
		t.Fatalf("mismatch=%v, want 1 (caBundleB != source caBundleA)", got)
	}
}

// Every conversion bundle feeds the expiry gauge — the CRD needs no
// annotation for that check, and a URL backend counts the same.
func TestCertDriftAuditorCRDConversionBundleExpiry(t *testing.T) {
	fixedNow := time.Now().Truncate(time.Second)
	svcBundle := makeCertPEM(t, fixedNow.Add(11*24*time.Hour))
	urlBundle := makeCertPEM(t, fixedNow.Add(40*24*time.Hour))
	cs := fake.NewSimpleClientset()
	dyn := cdaDyn(
		cdaCRD("widgets.example.com", nil, svcBundle, "conv-ns", "conv-svc"),
		cdaCRD("remote.example.com", nil, urlBundle, "", ""))
	a := newCertDriftAuditor(cs, dyn, fixedNow)

	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := caExpiryGauge("CustomResourceDefinition", "widgets.example.com", "conversion"); got != 11 {
		t.Fatalf("service-backed crd days=%v, want 11", got)
	}
	if got := caExpiryGauge("CustomResourceDefinition", "remote.example.com", "conversion"); got != 40 {
		t.Fatalf("url-backed crd days=%v, want 40", got)
	}
}

// An EMPTY caBundle on a service-targeted conversion webhook is the
// outage signature — conversion has no failurePolicy to soften the
// call, so the check fires unconditionally. A non-Webhook CRD and a
// URL-targeted conversion stay silent.
func TestCertDriftAuditorCRDConversionEmptyBundle(t *testing.T) {
	plain := testutil.Unstructured(
		k8smeta.GVRCustomResourceDefinition.GroupVersion().WithKind("CustomResourceDefinition"),
		"", "no-conversion.example.com", nil)
	cs := fake.NewSimpleClientset()
	dyn := cdaDyn(
		cdaCRD("widgets.example.com", nil, nil, "conv-ns", "conv-svc"),
		cdaCRD("remote.example.com", nil, nil, "", ""), // url backend — legitimately bundle-less
		plain)
	a := newCertDriftAuditor(cs, dyn, time.Now())

	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := caMismatch("CustomResourceDefinition", "widgets.example.com", "conversion"); got != 1 {
		t.Fatalf("empty conversion bundle mismatch=%v, want 1", got)
	}
	for _, name := range []string{"remote.example.com", "no-conversion.example.com"} {
		if metrics.WebhookCABundleMismatch.DeleteLabelValues(
			"CustomResourceDefinition", name, "conversion") {
			t.Fatalf("CRD %s produced a mismatch series — only service-targeted conversions flag", name)
		}
	}
}

// A CRD deleted between sweeps gets its series pruned — /metrics must
// not keep reporting drift for a dead object.
func TestCertDriftAuditorCRDConversionPrunesDeletedCRD(t *testing.T) {
	cs := fake.NewSimpleClientset(
		caSecret("cert-ns", "ca-secret", "ca.crt", caBundleA))
	dyn := cdaDyn(cdaCRD("widgets.example.com",
		map[string]string{injectCAFromSecretAnno: "cert-ns/ca-secret"},
		caBundleB, "conv-ns", "conv-svc"))
	a := newCertDriftAuditor(cs, dyn, time.Now())

	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := caMismatch("CustomResourceDefinition", "widgets.example.com", "conversion"); got != 1 {
		t.Fatalf("precondition: mismatch=%v, want 1", got)
	}
	if err := dyn.Resource(k8smeta.GVRCustomResourceDefinition).
		Delete(ctx, "widgets.example.com", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete crd: %v", err)
	}
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if metrics.WebhookCABundleMismatch.DeleteLabelValues(
		"CustomResourceDefinition", "widgets.example.com", "conversion") {
		t.Fatal("drift series kept after the CRD was deleted")
	}
}

// A CRD list failure propagates as the run's error — and the
// admission-config audits still landed their series first (the TLS
// sweep stays independent too).
func TestCertDriftAuditorCRDListError(t *testing.T) {
	cs := fake.NewSimpleClientset(
		mutatingCfg("mwc", map[string]string{
			injectCAFromSecretAnno: "cert-ns/ca-secret",
		}, mutHook("hook.example.com", caBundleB)),
		caSecret("cert-ns", "ca-secret", "ca.crt", caBundleA))
	dyn := cdaDyn()
	dyn.PrependReactor("list", "customresourcedefinitions",
		func(clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
	a := newCertDriftAuditor(cs, dyn, time.Now())

	if err := a.run(ctx); err == nil {
		t.Fatal("expected error when the CRD list fails")
	}
	if got := caMismatch("MutatingWebhookConfiguration", "mwc", "hook.example.com"); got != 1 {
		t.Fatalf("webhook audit skipped after CRD failure — mismatch=%v, want 1", got)
	}
}

// ---------------------------------------------------------------------------
// Linkerd issuer rollout — maintenance-mutex gate + persisted cooldown
// ---------------------------------------------------------------------------

// issuerSecret builds the linkerd-identity-issuer Secret with a fresh
// cert (a fresh serial) per call — two calls simulate a cert-manager
// rotation across sweeps.
func issuerSecret(t *testing.T) *corev1.Secret {
	t.Helper()
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: kube.LinkerdNS, Name: linkerdIssuerSecret},
		Data: map[string][]byte{"crt.pem": makeCertPEM(t, time.Now().Add(24*time.Hour))},
	}
}

// linkerdIdentityDeploy builds the (empty-pod-template) Deployment the
// rollout stamp lands on; annos go on the top-level metadata where the
// persisted cooldown stamp lives.
func linkerdIdentityDeploy(annos map[string]string) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: kube.LinkerdNS, Name: kube.LinkerdIdentityName, Annotations: annos},
	}
}

// rolloutAnno reads the restartedAt stamp off the live Deployment —
// empty means no restart was stamped.
func rolloutAnno(t *testing.T, cs kubernetes.Interface) string {
	t.Helper()
	d, err := cs.AppsV1().Deployments(kube.LinkerdNS).
		Get(ctx, kube.LinkerdIdentityName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return d.Spec.Template.Annotations[kube.RestartedAtAnno]
}

// cordonedNode builds a node with a timestamp-less unschedulable taint
// — the fail-closed shape: the cordon age is unverifiable, so the
// maintenance mutex MUST read as held.
func cordonedNode(name string) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: corev1.NodeSpec{
			Unschedulable: true,
			Taints: []corev1.Taint{{
				Key: kube.UnschedulableTaintKey,
			}},
		},
	}
}

// rotateIssuer updates the issuer Secret in the fake with a new
// cert/serial — the fingerprint change that triggers the re-roll.
func rotateIssuer(t *testing.T, cs kubernetes.Interface) {
	t.Helper()
	if _, err := cs.CoreV1().Secrets(kube.LinkerdNS).
		Update(ctx, issuerSecret(t), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
}

// The rollout restart is a LIVE-workload mutation: with the
// maintenance mutex reading HELD (a fail-closed cordon), the serial
// change must defer — no restartedAt patch, no persisted stamp, and
// the fingerprint stays unlatched so the next sweep retries.
func TestLinkerdIssuerRolloutDeferredByMaintenanceMutex(t *testing.T) {
	fixedNow := time.Now()
	cs := fake.NewSimpleClientset(
		issuerSecret(t),
		linkerdIdentityDeploy(nil),
		cordonedNode("worker-0"))
	a := newCertDriftAuditor(cs, cdaDyn(), fixedNow)

	if err := a.run(ctx); err != nil { // first sweep seeds the fingerprint
		t.Fatal(err)
	}
	seeded := a.linkerdIssuerSerial
	rotateIssuer(t, cs)
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := rolloutAnno(t, cs); got != "" {
		t.Fatalf("restart stamped despite held maintenance mutex: %q", got)
	}
	if a.linkerdIssuerSerial != seeded {
		t.Fatal("fingerprint latched on a deferred rollout — " +
			"a transient defer would drop the re-roll forever")
	}
	if seeded == "" {
		t.Fatal("seed fingerprint missing")
	}
}

// A FRESH auditor instance (simulating an operator restart — the
// in-RAM ledger is empty) must still honor the persisted
// passiontech.dev/last-linkerd-issuer-rollout annotation: inside the
// 30m window the re-roll is skipped, past it the re-roll lands and
// re-stamps the annotation.
func TestLinkerdIssuerRolloutHonorsPersistedCooldown(t *testing.T) {
	fixedNow := time.Now()

	t.Run("inside window skips", func(t *testing.T) {
		deploy := linkerdIdentityDeploy(map[string]string{
			kube.AnnoLastLinkerdIssuerRollout: fixedNow.Add(-10 * time.Minute).
				UTC().Format(time.RFC3339)})
		cs := fake.NewSimpleClientset(issuerSecret(t), deploy)
		a := newCertDriftAuditor(cs, cdaDyn(), fixedNow)
		if err := a.run(ctx); err != nil {
			t.Fatal(err)
		}
		rotateIssuer(t, cs)
		if err := a.run(ctx); err != nil {
			t.Fatal(err)
		}
		if got := rolloutAnno(t, cs); got != "" {
			t.Fatalf("restart re-rolled inside the persisted cooldown: %q", got)
		}
	})

	t.Run("expired window re-rolls and re-stamps", func(t *testing.T) {
		deploy := linkerdIdentityDeploy(map[string]string{
			kube.AnnoLastLinkerdIssuerRollout: fixedNow.Add(-31 * time.Minute).
				UTC().Format(time.RFC3339)})
		cs := fake.NewSimpleClientset(issuerSecret(t), deploy)
		a := newCertDriftAuditor(cs, cdaDyn(), fixedNow)
		if err := a.run(ctx); err != nil {
			t.Fatal(err)
		}
		rotateIssuer(t, cs)
		if err := a.run(ctx); err != nil {
			t.Fatal(err)
		}
		if got := rolloutAnno(t, cs); got == "" {
			t.Fatal("expired persisted cooldown did not re-roll")
		}
		d, err := cs.AppsV1().Deployments(kube.LinkerdNS).
			Get(ctx, kube.LinkerdIdentityName, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		stamp, ok := kube.AnnoTime(d, kube.AnnoLastLinkerdIssuerRollout)
		if !ok {
			t.Fatal("persisted cooldown annotation not re-stamped")
		}
		if fixedNow.Sub(stamp) > time.Minute {
			t.Fatalf("persisted stamp stale: %v", stamp)
		}
	})
}

// A cluster without linkerd-identity (not installed, or a reinstall
// gap) has no rollout target: a rotated issuer is tolerated with no
// queue error and the new fingerprint stays unlatched for the next
// sweep (wave3.2/issuer-404).
func TestLinkerdIssuerRolloutAbsentDeploymentTolerated(t *testing.T) {
	fixedNow := time.Now()
	cs := fake.NewSimpleClientset(issuerSecret(t))
	a := newCertDriftAuditor(cs, cdaDyn(), fixedNow)
	a.queue = "cert-drift-issuer-404-test"
	if err := a.run(ctx); err != nil { // seed the fingerprint
		t.Fatal(err)
	}
	seeded := a.linkerdIssuerSerial
	rotateIssuer(t, cs)
	before := testutil.QueueErrorCount(t, a.queue)
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := testutil.QueueErrorCount(t, a.queue) - before; got != 0 {
		t.Fatalf("queue errors on absent linkerd-identity = %v, want 0", got)
	}
	if a.linkerdIssuerSerial != seeded {
		t.Fatal("fingerprint latched with no Deployment to roll")
	}
}

// A 404 on the rollout Patch (Deployment deleted between Get and
// Patch) is a clean race: no mutation landed, so the heal grant from
// heal.Gate must be refunded and the fingerprint left unlatched
// (wave3.2/issuer-404-refund).
func TestLinkerdIssuerRolloutPatchNotFoundRefundsGrant(t *testing.T) {
	heal.ConfigureBudget(1, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

	fixedNow := time.Now()
	cs := fake.NewSimpleClientset(issuerSecret(t), linkerdIdentityDeploy(nil))
	a := newCertDriftAuditor(cs, cdaDyn(), fixedNow)
	a.queue = "cert-drift-issuer-refund-test"
	if err := a.run(ctx); err != nil { // seed the fingerprint
		t.Fatal(err)
	}
	seeded := a.linkerdIssuerSerial
	rotateIssuer(t, cs)
	cs.PrependReactor("patch", "deployments",
		func(clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewNotFound(
				schema.GroupResource{Group: "apps", Resource: "deployments"},
				kube.LinkerdIdentityName)
		})
	before := testutil.QueueErrorCount(t, a.queue)
	if err := a.run(ctx); err != nil {
		t.Fatal(err)
	}
	if got := testutil.QueueErrorCount(t, a.queue) - before; got != 0 {
		t.Fatalf("queue errors on raced 404 Patch = %v, want 0", got)
	}
	if a.linkerdIssuerSerial != seeded {
		t.Fatal("fingerprint latched on a 404 Patch — the next sweep would skip the rollout")
	}
	if got := rolloutAnno(t, cs); got != "" {
		t.Fatalf("restart stamped on a 404 Patch: %q", got)
	}
	proceed, unverifiable := heal.Gate(ctx, logr.Discard(), nil, cs, cdaDyn(),
		"after-issuer-404", fixedNow)
	if !proceed || unverifiable {
		t.Fatalf("Gate after raced 404 Patch = (%v,%v), want (true,false) — grant not refunded",
			proceed, unverifiable)
	}
}

func TestLinkerdIssuerRolloutFluxGateAndReservation(t *testing.T) {
	wKey := kube.LinkerdNS + "/Deployment/" + kube.LinkerdIdentityName
	fluxDeploy := func(mgr string) *appsv1.Deployment {
		d := linkerdIdentityDeploy(nil)
		if mgr != "" {
			d.ManagedFields = []metav1.ManagedFieldsEntry{{
				Manager:   mgr,
				Operation: metav1.ManagedFieldsOperationApply,
			}}
		}
		return d
	}

	cases := []struct {
		name string
		run  func(t *testing.T)
	}{
		{
			name: "FluxPatchGate_denies",
			run: func(t *testing.T) {
				heal.ConfigureBudget(1, time.Hour)
				heal.ConfigureFluxConflictLoop(2, 30*time.Minute)
				t.Cleanup(func() {
					heal.ConfigureBudget(0, 0)
					heal.ConfigureFluxConflictLoop(0, 0)
				})

				fixedNow := time.Now()
				dep := fluxDeploy("helm-controller")
				cs := fake.NewSimpleClientset(issuerSecret(t), dep)
				a := newCertDriftAuditor(cs, cdaDyn(), fixedNow)
				a.queue = "cert-drift-flux-deny-test"
				sctx := kube.WithSweepOverlay(ctx)
				if err := a.run(sctx); err != nil {
					t.Fatal(err)
				}
				seeded := a.linkerdIssuerSerial
				rotateIssuer(t, cs)

				// Pre-warm 1 sighting so auditLinkerdIssuer hits the LOOP_MAX=2 denial.
				if !heal.FluxPatchGate("deployment", dep, "tls-secret-audit:"+wKey, fixedNow) {
					t.Fatal("pre-warm sighting unexpectedly denied")
				}
				before := testutil.QueueErrorCount(t, a.queue)
				if err := a.run(sctx); err != nil {
					t.Fatal(err)
				}
				if got := testutil.QueueErrorCount(t, a.queue) - before; got != 0 {
					t.Fatalf("queue error delta = %v, want 0", got)
				}
				if got := rolloutAnno(t, cs); got != "" {
					t.Fatalf("rolloutAnno = %q, want empty on FluxPatchGate denial", got)
				}
				if a.linkerdIssuerSerial != seeded {
					t.Fatal("serial latched despite FluxPatchGate denial")
				}
				if !kube.TryReserveWorkloadKey(sctx, wKey) {
					t.Fatal("ownerDisrupt key leaked on FluxPatchGate denial")
				}
				if proceed, unverifiable := heal.Gate(ctx, logr.Discard(), nil, cs, cdaDyn(), "after-flux-deny", fixedNow); !proceed || unverifiable {
					t.Fatalf("Gate after FluxPatchGate denial = (%v,%v), want (true,false)", proceed, unverifiable)
				}
			},
		},
		{
			name: "Duty_key_isolation",
			run: func(t *testing.T) {
				heal.ConfigureBudget(1, time.Hour)
				heal.ConfigureFluxConflictLoop(2, 30*time.Minute)
				t.Cleanup(func() {
					heal.ConfigureBudget(0, 0)
					heal.ConfigureFluxConflictLoop(0, 0)
				})

				fixedNow := time.Now()
				dep := fluxDeploy("helm-controller")
				cs := fake.NewSimpleClientset(issuerSecret(t), dep)
				a := newCertDriftAuditor(cs, cdaDyn(), fixedNow)
				a.queue = "cert-drift-duty-iso-test"
				sctx := kube.WithSweepOverlay(ctx)
				if err := a.run(sctx); err != nil {
					t.Fatal(err)
				}
				rotateIssuer(t, cs)

				// Exhaust sibling duty key and legacy bare key.
				heal.FluxPatchGate("deployment", dep, "live-socket-audit:"+wKey, fixedNow)
				heal.FluxPatchGate("deployment", dep, "live-socket-audit:"+wKey, fixedNow)
				heal.FluxPatchGate("deployment", dep, kube.LinkerdNS+"/"+kube.LinkerdIdentityName, fixedNow)
				heal.FluxPatchGate("deployment", dep, kube.LinkerdNS+"/"+kube.LinkerdIdentityName, fixedNow)

				if err := a.run(sctx); err != nil {
					t.Fatal(err)
				}
				if got := rolloutAnno(t, cs); got == "" {
					t.Fatal("rolloutAnno empty — duty key collided with sibling/bare key")
				}
				if kube.TryReserveWorkloadKey(sctx, wKey) {
					t.Fatal("wKey must stay reserved after successful rollout")
				}
			},
		},
		{
			name: "Patch_API_error_releases_key_keeps_grant_spent",
			run: func(t *testing.T) {
				heal.ConfigureBudget(1, time.Hour)
				t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

				fixedNow := time.Now()
				cs := fake.NewSimpleClientset(issuerSecret(t), fluxDeploy(""))
				a := newCertDriftAuditor(cs, cdaDyn(), fixedNow)
				a.queue = "cert-drift-patch-500-test"
				sctx := kube.WithSweepOverlay(ctx)
				if err := a.run(sctx); err != nil {
					t.Fatal(err)
				}
				seeded := a.linkerdIssuerSerial
				rotateIssuer(t, cs)

				cs.PrependReactor("patch", "deployments", func(clienttesting.Action) (bool, runtime.Object, error) {
					return true, nil, apierrors.NewInternalError(errors.New("boom"))
				})
				before := testutil.QueueErrorCount(t, a.queue)
				if err := a.run(sctx); err != nil {
					t.Fatal(err)
				}
				if got := testutil.QueueErrorCount(t, a.queue) - before; got != 1 {
					t.Fatalf("queue error delta = %v, want 1", got)
				}
				if got := rolloutAnno(t, cs); got != "" {
					t.Fatalf("rolloutAnno = %q, want empty on 500 Patch", got)
				}
				if a.linkerdIssuerSerial != seeded {
					t.Fatal("serial latched despite 500 Patch failure")
				}
				if !kube.TryReserveWorkloadKey(sctx, wKey) {
					t.Fatal("ownerDisrupt key leaked on 500 Patch failure")
				}
				if proceed, unverifiable := heal.Gate(ctx, logr.Discard(), nil, cs, cdaDyn(), "after-500", fixedNow); proceed || unverifiable {
					t.Fatalf("Gate after 500 Patch = (%v,%v), want (false,false) — grant must stay spent", proceed, unverifiable)
				}
			},
		},
		{
			name: "Patch_404_releases_key_and_refunds_grant",
			run: func(t *testing.T) {
				heal.ConfigureBudget(1, time.Hour)
				t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

				fixedNow := time.Now()
				cs := fake.NewSimpleClientset(issuerSecret(t), fluxDeploy(""))
				a := newCertDriftAuditor(cs, cdaDyn(), fixedNow)
				a.queue = "cert-drift-patch-404-test"
				sctx := kube.WithSweepOverlay(ctx)
				if err := a.run(sctx); err != nil {
					t.Fatal(err)
				}
				seeded := a.linkerdIssuerSerial
				rotateIssuer(t, cs)

				cs.PrependReactor("patch", "deployments", func(clienttesting.Action) (bool, runtime.Object, error) {
					return true, nil, apierrors.NewNotFound(
						schema.GroupResource{Group: "apps", Resource: "deployments"},
						kube.LinkerdIdentityName)
				})
				before := testutil.QueueErrorCount(t, a.queue)
				if err := a.run(sctx); err != nil {
					t.Fatal(err)
				}
				if got := testutil.QueueErrorCount(t, a.queue) - before; got != 0 {
					t.Fatalf("queue error delta = %v, want 0", got)
				}
				if got := rolloutAnno(t, cs); got != "" {
					t.Fatalf("rolloutAnno = %q, want empty on 404 Patch", got)
				}
				if a.linkerdIssuerSerial != seeded {
					t.Fatal("serial latched despite 404 Patch failure")
				}
				if !kube.TryReserveWorkloadKey(sctx, wKey) {
					t.Fatal("ownerDisrupt key leaked on 404 Patch failure")
				}
				if proceed, unverifiable := heal.Gate(ctx, logr.Discard(), nil, cs, cdaDyn(), "after-404", fixedNow); !proceed || unverifiable {
					t.Fatalf("Gate after 404 Patch = (%v,%v), want (true,false) — grant not refunded", proceed, unverifiable)
				}
			},
		},
		{
			name: "Pre_reserved_workload_defers_and_refunds_grant",
			run: func(t *testing.T) {
				heal.ConfigureBudget(1, time.Hour)
				t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

				fixedNow := time.Now()
				cs := fake.NewSimpleClientset(issuerSecret(t), fluxDeploy(""))
				a := newCertDriftAuditor(cs, cdaDyn(), fixedNow)
				a.queue = "cert-drift-prereserved-test"
				sctx := kube.WithSweepOverlay(ctx)
				if err := a.run(sctx); err != nil {
					t.Fatal(err)
				}
				seeded := a.linkerdIssuerSerial
				rotateIssuer(t, cs)

				if !kube.TryReserveWorkloadKey(sctx, wKey) {
					t.Fatal("pre-reserve failed")
				}
				before := testutil.QueueErrorCount(t, a.queue)
				if err := a.run(sctx); err != nil {
					t.Fatal(err)
				}
				if got := testutil.QueueErrorCount(t, a.queue) - before; got != 0 {
					t.Fatalf("queue error delta = %v, want 0", got)
				}
				if got := rolloutAnno(t, cs); got != "" {
					t.Fatalf("rolloutAnno = %q, want empty when workload pre-reserved", got)
				}
				if a.linkerdIssuerSerial != seeded {
					t.Fatal("serial latched despite pre-reserved deferral")
				}
				if proceed, unverifiable := heal.Gate(ctx, logr.Discard(), nil, cs, cdaDyn(), "after-prereserve", fixedNow); !proceed || unverifiable {
					t.Fatalf("Gate after pre-reserve deferral = (%v,%v), want (true,false)", proceed, unverifiable)
				}
			},
		},
		{
			name: "Gate_precedes_FluxPatchGate_no_phantom_sightings",
			run: func(t *testing.T) {
				heal.ConfigureFluxConflictLoop(2, 30*time.Minute)
				var hookCalls int
				heal.SetFluxConflictHook(func(heal.FluxConflictSignal) { hookCalls++ })
				t.Cleanup(func() {
					heal.ConfigureFluxConflictLoop(0, 0)
					heal.SetFluxConflictHook(nil)
				})

				fixedNow := time.Now()
				cs := fake.NewSimpleClientset(
					issuerSecret(t),
					fluxDeploy("kustomize-controller"),
					cordonedNode("worker-0"),
				)
				a := newCertDriftAuditor(cs, cdaDyn(), fixedNow)
				a.queue = "cert-drift-maint-order-test"
				if err := a.run(kube.WithSweepOverlay(ctx)); err != nil {
					t.Fatal(err)
				}
				rotateIssuer(t, cs)

				// Run 2 sweeps under maintenance hold: Gate defers so FluxPatchGate
				// must record 0 sightings.
				for i := range 2 {
					if err := a.run(kube.WithSweepOverlay(ctx)); err != nil {
						t.Fatalf("held sweep %d: %v", i+1, err)
					}
					if got := rolloutAnno(t, cs); got != "" {
						t.Fatalf("held sweep %d stamped rolloutAnno=%q", i+1, got)
					}
				}
				if hookCalls != 0 {
					t.Fatalf("FluxConflictHook fired %d times while maintenance held, want 0", hookCalls)
				}

				if err := cs.CoreV1().Nodes().Delete(ctx, "worker-0", metav1.DeleteOptions{}); err != nil {
					t.Fatal(err)
				}
				if err := a.run(kube.WithSweepOverlay(ctx)); err != nil {
					t.Fatal(err)
				}
				if got := rolloutAnno(t, cs); got == "" {
					t.Fatal("post-maintenance sweep failed — phantom sightings recorded during hold")
				}
			},
		},
		{
			name: "StampPersisted_error_keeps_wKey_reserved",
			run: func(t *testing.T) {
				fixedNow := time.Now()
				cs := fake.NewSimpleClientset(issuerSecret(t), fluxDeploy(""))
				a := newCertDriftAuditor(cs, cdaDyn(), fixedNow)
				a.queue = "cert-drift-stamp-err-test"
				sctx := kube.WithSweepOverlay(ctx)
				if err := a.run(sctx); err != nil {
					t.Fatal(err)
				}
				rotateIssuer(t, cs)

				patchCalls := 0
				cs.PrependReactor("patch", "deployments", func(clienttesting.Action) (bool, runtime.Object, error) {
					patchCalls++
					if patchCalls == 2 { // 1st is rollout RestartTemplatePatch, 2nd is StampPersisted
						return true, nil, apierrors.NewInternalError(errors.New("stamp failed"))
					}
					return false, nil, nil
				})
				before := testutil.QueueErrorCount(t, a.queue)
				if err := a.run(sctx); err != nil {
					t.Fatal(err)
				}
				if got := testutil.QueueErrorCount(t, a.queue) - before; got != 1 {
					t.Fatalf("queue error delta = %v, want 1", got)
				}
				if got := rolloutAnno(t, cs); got == "" {
					t.Fatal("rolloutAnno must be stamped when 1st patch succeeded")
				}
				if kube.TryReserveWorkloadKey(sctx, wKey) {
					t.Fatal("wKey must NOT be released when rollout Patch succeeded and only StampPersisted failed")
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, tc.run)
	}
}
