package certdriftauditor

import (
	"sync/atomic"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func caInjectorPod(name string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: caInjectorNS,
			Name:      name,
			UID:       types.UID("uid-" + name),
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
}

func countPodEvictions(cs *fake.Clientset, evicted *atomic.Int32) {
	cs.PrependReactor("create", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
		if act.GetSubresource() == "eviction" {
			evicted.Add(1)
			return true, nil, nil
		}
		return false, nil, nil
	})
}

func TestCAInjectorBounceOnSustainedDrift(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	cs := fake.NewSimpleClientset(
		caSecret("cert-ns", "s1", "ca.crt", caBundleA),
		caSecret("cert-ns", "s2", "ca.crt", caBundleA),
		mutatingCfg("mwc-1", map[string]string{injectCAFromAnno: "cert-ns/c1"}, mutHook("h1.example.com", caBundleB)),
		validatingCfg("vwc-1", map[string]string{injectCAFromAnno: "cert-ns/c2"}, valHook("h2.example.com", caBundleB)),
		caInjectorPod("cert-manager-cainjector-abc"),
	)
	var evicted atomic.Int32
	countPodEvictions(cs, &evicted)

	dyn := cdaDyn(
		cdaCertificate("cert-ns", "c1", "s1"),
		cdaCertificate("cert-ns", "c2", "s2"),
	)
	a := newCertDriftAuditor(cs, dyn, now)
	a.queue = "cert-drift-auditor"
	before := promtestutil.ToFloat64(metrics.CertDriftCAInjectorBouncesTotal)
	defer heal.RecordTargetHealthy("cert-drift-auditor", caInjectorTargetKey)

	// Sweep 1: streak=1 (< 2 sweeps) -> no bounce.
	if err := a.auditWebhookCABundles(ctx); err != nil {
		t.Fatal(err)
	}
	if evicted.Load() != 0 {
		t.Fatalf("evictions after 1 sweep = %d, want 0", evicted.Load())
	}

	// Sweep 2: >=2 inject-ca-from targets drifted for >=2 sweeps -> evict 1 pod.
	if err := a.auditWebhookCABundles(ctx); err != nil {
		t.Fatal(err)
	}
	if evicted.Load() != 1 {
		t.Fatalf("evictions after 2 sweeps = %d, want 1", evicted.Load())
	}
	if got := promtestutil.ToFloat64(metrics.CertDriftCAInjectorBouncesTotal) - before; got != 1 {
		t.Fatalf("metrics.CertDriftCAInjectorBouncesTotal delta = %v, want 1", got)
	}

	// Sweep 3 inside 1h cooldown -> no additional eviction.
	now = now.Add(30 * time.Minute)
	a.now = func() time.Time { return now }
	if err := a.auditWebhookCABundles(ctx); err != nil {
		t.Fatal(err)
	}
	if evicted.Load() != 1 {
		t.Fatalf("evictions during 1h cooldown = %d, want 1", evicted.Load())
	}

	// Sweep 4 after >1h cooldown -> second eviction allowed.
	now = now.Add(31 * time.Minute)
	a.now = func() time.Time { return now }
	if err := a.auditWebhookCABundles(ctx); err != nil {
		t.Fatal(err)
	}
	if evicted.Load() != 2 {
		t.Fatalf("evictions after cooldown = %d, want 2", evicted.Load())
	}
}

func TestCAInjectorBounceThresholdExcludesInjectSecretAndSingleTarget(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	cs := fake.NewSimpleClientset(
		caSecret("cert-ns", "s1", "ca.crt", caBundleA),
		caSecret("cert-ns", "s-direct", "ca.crt", caBundleA),
		mutatingCfg("mwc-cert", map[string]string{injectCAFromAnno: "cert-ns/c1"}, mutHook("h1.example.com", caBundleB)),
		validatingCfg("vwc-secret", map[string]string{injectCAFromSecretAnno: "cert-ns/s-direct"}, valHook("h2.example.com", caBundleB)),
		caInjectorPod("cert-manager-cainjector-abc"),
	)
	var evicted atomic.Int32
	countPodEvictions(cs, &evicted)

	dyn := cdaDyn(cdaCertificate("cert-ns", "c1", "s1"))
	a := newCertDriftAuditor(cs, dyn, now)
	for i := 0; i < 3; i++ {
		if err := a.auditWebhookCABundles(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if evicted.Load() != 0 {
		t.Fatalf("expected 0 evictions with only 1 inject-ca-from target (+ 1 inject-ca-from-secret), got %d", evicted.Load())
	}
}

func TestCAInjectorBounceHeldByMaintenanceAndGate(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	cs := fake.NewSimpleClientset(
		caSecret("cert-ns", "s1", "ca.crt", caBundleA),
		caSecret("cert-ns", "s2", "ca.crt", caBundleA),
		mutatingCfg("mwc-1", map[string]string{injectCAFromAnno: "cert-ns/c1"}, mutHook("h1.example.com", caBundleB)),
		validatingCfg("vwc-1", map[string]string{injectCAFromAnno: "cert-ns/c2"}, valHook("h2.example.com", caBundleB)),
		caInjectorPod("cert-manager-cainjector-abc"),
		cordonedNode("worker-0"),
	)
	var evicted atomic.Int32
	countPodEvictions(cs, &evicted)

	dyn := cdaDyn(
		cdaCertificate("cert-ns", "c1", "s1"),
		cdaCertificate("cert-ns", "c2", "s2"),
	)
	a := newCertDriftAuditor(cs, dyn, now)
	for i := 0; i < 2; i++ {
		if err := a.auditWebhookCABundles(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if evicted.Load() != 0 {
		t.Fatalf("evictions despite held maintenance mutex = %d, want 0", evicted.Load())
	}

	// Verify CERT_DRIFT_CAINJECTOR_BOUNCE_ENABLED=false via Setup.
	t.Setenv("CERT_DRIFT_CAINJECTOR_BOUNCE_ENABLED", "false")
	mgr := testutil.NewStubManager()
	csGate := fake.NewSimpleClientset(
		caSecret("cert-ns", "s1", "ca.crt", caBundleA),
		caSecret("cert-ns", "s2", "ca.crt", caBundleA),
		mutatingCfg("mwc-1", map[string]string{injectCAFromAnno: "cert-ns/c1"}, mutHook("h1.example.com", caBundleB)),
		validatingCfg("vwc-1", map[string]string{injectCAFromAnno: "cert-ns/c2"}, valHook("h2.example.com", caBundleB)),
		caInjectorPod("cert-manager-cainjector-abc"),
	)
	var evictedGate atomic.Int32
	countPodEvictions(csGate, &evictedGate)
	if err := Setup(shared.Deps{
		Name: "cert-drift-auditor",
		Mgr:  mgr,
		CS:   csGate,
		Dyn:  dyn,
	}); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	p := mgr.Added[0].(*shared.Periodic)
	for i := 0; i < 2; i++ {
		_ = p.Fn(ctx)
	}
	if evictedGate.Load() != 0 {
		t.Fatalf("evictions despite CERT_DRIFT_CAINJECTOR_BOUNCE_ENABLED=false = %d, want 0", evictedGate.Load())
	}
}
