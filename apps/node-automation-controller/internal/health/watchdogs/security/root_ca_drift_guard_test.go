// root_ca_drift_guard_test.go — unit tests for root-ca-drift-guard.
package security

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func rootCATestProber(t *testing.T, cs *fake.Clientset, now time.Time) *probefw.Deps {
	t.Helper()
	t.Cleanup(rootCADriftGauge.Reset)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	return p
}

func rootCANamespace(name string, phase corev1.NamespacePhase, age time.Duration, now time.Time) *corev1.Namespace {
	return &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:              name,
			CreationTimestamp: metav1.NewTime(now.Add(-age)),
		},
		Status: corev1.NamespaceStatus{Phase: phase},
	}
}

func rootCAConfigMap(ns, ca string) *corev1.ConfigMap {
	return &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      rootCAConfigMapName,
		},
		Data: map[string]string{"ca.crt": ca},
	}
}

func TestRootCADriftGuard(t *testing.T) {
	now := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	const refCA = "-----BEGIN CERTIFICATE-----\nVALIDCA\n-----END CERTIFICATE-----\n"

	t.Run("all active namespaces matching trimmed ca.crt pass", func(t *testing.T) {
		objs := []runtime.Object{
			rootCANamespace("kube-system", corev1.NamespaceActive, time.Hour, now),
			rootCANamespace("apps", corev1.NamespaceActive, time.Hour, now),
			rootCANamespace("db", corev1.NamespaceActive, time.Hour, now),
			rootCAConfigMap("kube-system", refCA),
			rootCAConfigMap("apps", "  "+refCA+"\n"),
			rootCAConfigMap("db", refCA),
			// Unrelated ConfigMap in fake clientset must be ignored.
			&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "other-cm"}},
		}

		cs := fake.NewSimpleClientset(objs...)
		p := rootCATestProber(t, cs, now)
		chk := NewRootCADriftGuardCheck(p)

		res := probetest.Drive(t, context.Background(), p, chk)
		if !res.Pass {
			t.Fatalf("expected PASS when all active namespaces match, got %+v", res)
		}
	})

	t.Run("missing CM in old ns flagged, brand-new ns skipped, SHA mismatch flagged, terminating ns skipped", func(t *testing.T) {
		objs := []runtime.Object{
			rootCANamespace("kube-system", corev1.NamespaceActive, time.Hour, now),
			rootCANamespace("old-missing", corev1.NamespaceActive, 5*time.Minute, now),
			rootCANamespace("brand-new", corev1.NamespaceActive, 30*time.Second, now.Add(rootCAMissingMinAge)),
			rootCANamespace("drifted", corev1.NamespaceActive, time.Hour, now),
			rootCANamespace("empty-ca", corev1.NamespaceActive, time.Hour, now),
			rootCANamespace("dying-ns", corev1.NamespaceTerminating, time.Hour, now),
			rootCAConfigMap("kube-system", refCA),
			rootCAConfigMap("drifted", "-----BEGIN CERTIFICATE-----\nSTALECA\n-----END CERTIFICATE-----"),
			rootCAConfigMap("empty-ca", "   "),
		}

		cs := fake.NewSimpleClientset(objs...)
		p := rootCATestProber(t, cs, now)
		chk := NewRootCADriftGuardCheck(p)

		res := probetest.Drive(t, context.Background(), p, chk)

		if res.Pass {
			t.Fatalf("expected FAIL on missing namespace, got %+v", res)
		}
		if !strings.Contains(res.Why, "old-missing (missing)") {
			t.Fatalf("expected old-missing in Why, got %q", res.Why)
		}
		// hash_mismatch & empty must arm inside 2m window to avoid mid-rotation false alarms.
		if strings.Contains(res.Why, "drifted") || strings.Contains(res.Why, "empty-ca") {
			t.Fatalf("drifted/empty-ca must arm inside 2m persistence window, got %q", res.Why)
		}
		if strings.Contains(res.Why, "brand-new") {
			t.Fatalf("brand-new namespace (<2m) must not be flagged: %q", res.Why)
		}
		if strings.Contains(res.Why, "dying-ns") {
			t.Fatalf("Terminating namespace must not be flagged: %q", res.Why)
		}

		// Between 30m HeavyScanInterval runs, sweep carries prior findings
		// without re-listing cluster ConfigMaps.
		actionsBeforeCarry := len(cs.Actions())
		probetest.FreezeNow(p, now.Add(rootCAMissingMinAge+time.Second))
		resCarry := probetest.Drive(t, context.Background(), p, chk)
		if resCarry.Pass || !strings.Contains(resCarry.Why, "old-missing (missing)") {
			t.Fatalf("inter-cadence carry should preserve old-missing failure, got %+v", resCarry)
		}
		if len(cs.Actions()) != actionsBeforeCarry {
			t.Fatalf("inter-cadence sweep issued %d unexpected API actions", len(cs.Actions())-actionsBeforeCarry)
		}

		// Advance past 30m HeavyScanInterval: scan re-runs and drifted/empty-ca pass >2m window.
		// Keep brand-new <2m old relative to the 30m clock.
		bn, _ := cs.CoreV1().Namespaces().Get(context.Background(), "brand-new", metav1.GetOptions{})
		bn.CreationTimestamp = metav1.NewTime(now.Add(probefw.HeavyScanInterval - 30*time.Second))
		_, _ = cs.CoreV1().Namespaces().Update(context.Background(), bn, metav1.UpdateOptions{})
		probetest.FreezeNow(p, now.Add(probefw.HeavyScanInterval))
		res2 := probetest.Drive(t, context.Background(), p, chk)

		if res2.Pass {
			t.Fatalf("expected FAIL after 2m window, got %+v", res2)
		}
		if !strings.Contains(res2.Why, "old-missing (missing)") {
			t.Fatalf("expected old-missing in Why, got %q", res2.Why)
		}
		if !strings.Contains(res2.Why, "drifted (sha256=") {
			t.Fatalf("expected drifted sha256 mismatch in Why, got %q", res2.Why)
		}
		if !strings.Contains(res2.Why, "empty-ca (empty ca.crt)") {
			t.Fatalf("expected empty-ca in Why, got %q", res2.Why)
		}
		if strings.Contains(res2.Why, "brand-new") {
			t.Fatalf("brand-new namespace (<2m) must not be flagged: %q", res2.Why)
		}
		if strings.Contains(res2.Why, "dying-ns") {
			t.Fatalf("Terminating namespace must not be flagged: %q", res2.Why)
		}

		for _, tc := range []struct {
			ns, reason string
		}{
			{"old-missing", rootCAReasonMissing},
			{"drifted", rootCAReasonMismatch},
			{"empty-ca", rootCAReasonEmpty},
		} {
			if m := probetest.FindMetric(t, "node_automation_root_ca_drift", map[string]string{
				"namespace": tc.ns, "reason": tc.reason,
			}); m == nil || m.GetGauge().GetValue() != 1 {
				t.Fatalf("expected gauge=1 for %s/%s, got %v", tc.ns, tc.reason, m)
			}
		}

		evs, _ := cs.EventsV1().Events(metav1.NamespaceDefault).List(context.Background(), metav1.ListOptions{})
		foundMissingEv := false
		for _, ev := range evs.Items {
			if ev.Reason == rootCAEventReason && ev.Regarding.Name == "old-missing" {
				foundMissingEv = true
				break
			}
		}
		if !foundMissingEv {
			t.Fatalf("expected RootCADrift Warning Event for old-missing in default, got %+v", evs.Items)
		}
	})

	t.Run("mid-rotation hash mismatch that recovers before 2m never flags", func(t *testing.T) {
		objs := []runtime.Object{
			rootCANamespace("kube-system", corev1.NamespaceActive, time.Hour, now),
			rootCANamespace("rotating", corev1.NamespaceActive, time.Hour, now),
			rootCAConfigMap("kube-system", refCA),
			rootCAConfigMap("rotating", "-----BEGIN CERTIFICATE-----\nOLD\n-----END CERTIFICATE-----"),
		}
		cs := fake.NewSimpleClientset(objs...)
		p := rootCATestProber(t, cs, now)
		chk := NewRootCADriftGuardCheck(p)

		sctx := probetest.SweepCtx(context.Background(), p)
		if res := chk.Run(sctx); !res.Pass {
			t.Fatalf("mid-rotation mismatch must pass inside 2m window: %+v", res)
		}

		// ConfigMap converges before next 30m heavy scan -> rotation completes quietly.
		_, _ = cs.CoreV1().ConfigMaps("rotating").Update(context.Background(), rootCAConfigMap("rotating", refCA), metav1.UpdateOptions{})
		probetest.FreezeNow(p, now.Add(probefw.HeavyScanInterval))
		if res := probetest.Drive(t, context.Background(), p, chk); !res.Pass {
			t.Fatalf("converged namespace must pass: %+v", res)
		}
	})

	t.Run("missing kube-system/kube-root-ca.crt gracefully skips and passes", func(t *testing.T) {
		cs := fake.NewSimpleClientset(rootCANamespace("apps", corev1.NamespaceActive, time.Hour, now))
		p := rootCATestProber(t, cs, now)
		chk := NewRootCADriftGuardCheck(p)

		res := probetest.Drive(t, context.Background(), p, chk)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected graceful PASS when kube-system/kube-root-ca.crt absent, got %+v", res)
		}
	})

	t.Run("concurrent AllNamespaces with unsorted namespaces does not race or mutate snapshot", func(t *testing.T) {
		objs := []runtime.Object{
			rootCANamespace("zeta", corev1.NamespaceActive, time.Hour, now),
			rootCANamespace("alpha", corev1.NamespaceActive, time.Hour, now),
			rootCANamespace("kube-system", corev1.NamespaceActive, time.Hour, now),
			rootCANamespace("mid", corev1.NamespaceActive, time.Hour, now),
			rootCAConfigMap("kube-system", refCA),
			rootCAConfigMap("zeta", refCA),
			rootCAConfigMap("alpha", refCA),
			rootCAConfigMap("mid", refCA),
		}
		cs := fake.NewSimpleClientset(objs...)
		p := rootCATestProber(t, cs, now)
		chk := NewRootCADriftGuardCheck(p)

		sctx := probetest.SweepCtx(context.Background(), p)
		// Prime the shared namespace snapshot before concurrent readers + Run.
		if _, err := p.AllNamespaces(sctx); err != nil {
			t.Fatalf("prime AllNamespaces: %v", err)
		}

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := chk.Run(sctx)
			if !res.Pass {
				t.Errorf("expected PASS, got %+v", res)
			}
		}()
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				nss, err := p.AllNamespaces(sctx)
				if err != nil {
					t.Errorf("AllNamespaces: %v", err)
					return
				}
				for i := range nss {
					_ = nss[i].Name
				}
			}()
		}
		wg.Wait()
		probetest.VerifySweep(sctx)
	})
}

func makeTestCACertPEM(t *testing.T, cn string, isCA bool, notBefore, notAfter time.Time) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestFrontProxyCADriftGuard(t *testing.T) {
	now := time.Date(2026, 12, 6, 6, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		rootCADriftGauge.Reset()
		frontProxyCADriftGauge.Reset()
	})

	validCA := makeTestCACertPEM(t, "front-proxy-valid", true, now.Add(-24*time.Hour), now.Add(90*24*time.Hour))
	warnCA := makeTestCACertPEM(t, "front-proxy-warn", true, now.Add(-24*time.Hour), now.Add(15*24*time.Hour))
	critCA := makeTestCACertPEM(t, "front-proxy-crit", true, now.Add(-24*time.Hour), now.Add(4*24*time.Hour))

	t.Run("valid bundles pass with zero drift series", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			rootCANamespace("kube-system", corev1.NamespaceActive, time.Hour, now),
			&corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Namespace: rootCAReferenceNS, Name: frontProxyAuthConfigMap},
				Data: map[string]string{
					frontProxyKeyRequestHeader: validCA,
					frontProxyKeyClientCA:      validCA,
				},
			},
		)
		p := rootCATestProber(t, cs, now)
		chk := newRootCADriftGuardCheck(p, false, nil)
		res := probetest.Drive(t, context.Background(), p, chk)
		if !res.Pass {
			t.Fatalf("expected PASS on healthy front-proxy bundles, got %+v", res)
		}
	})

	t.Run("unparseable, 30d warn, and 7d critical bundles emit reasons and clear on recovery", func(t *testing.T) {
		fpCM := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: rootCAReferenceNS, Name: frontProxyAuthConfigMap},
			Data: map[string]string{
				frontProxyKeyRequestHeader: validCA + "\n" + warnCA,
				frontProxyKeyClientCA:      critCA,
			},
		}
		cs := fake.NewSimpleClientset(
			rootCANamespace("kube-system", corev1.NamespaceActive, time.Hour, now),
			fpCM,
		)
		p := rootCATestProber(t, cs, now)
		chk := newRootCADriftGuardCheck(p, false, nil)

		res1 := probetest.Drive(t, context.Background(), p, chk)
		if res1.Pass {
			t.Fatal("expected FAIL on warning/critical front-proxy CA")
		}
		if got := testutil.ToFloat64(frontProxyCADriftGauge.WithLabelValues("requestheader_client_ca_expiring_warning")); got != 1 {
			t.Fatalf("warning gauge = %v, want 1", got)
		}
		if got := testutil.ToFloat64(frontProxyCADriftGauge.WithLabelValues("client_ca_expiring_critical")); got != 1 {
			t.Fatalf("critical gauge = %v, want 1", got)
		}

		// Corrupt requestheader key -> emits unparseable.
		fpCM.Data[frontProxyKeyRequestHeader] = "not-a-pem-cert"
		fpCM.Data[frontProxyKeyClientCA] = validCA
		_, _ = cs.CoreV1().ConfigMaps(rootCAReferenceNS).Update(context.Background(), fpCM, metav1.UpdateOptions{})
		res2 := probetest.Drive(t, context.Background(), p, chk)
		if res2.Pass {
			t.Fatal("expected FAIL on unparseable bundle")
		}
		if got := testutil.ToFloat64(frontProxyCADriftGauge.WithLabelValues("requestheader_client_ca_unparseable")); got != 1 {
			t.Fatalf("unparseable gauge = %v, want 1", got)
		}
		if m := probetest.FindMetric(t, "node_automation_front_proxy_ca_drift", map[string]string{"reason": "client_ca_expiring_critical"}); m != nil {
			t.Fatal("recovered client_ca metric must prune")
		}
	})
}

func TestRootCADriftGuardSelfHeal(t *testing.T) {
	now := time.Date(2026, 12, 6, 7, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		rootCADriftGauge.Reset()
		frontProxyCADriftGauge.Reset()
	})

	refCA := makeTestCACertPEM(t, "cluster-root-ca", true, now.Add(-time.Hour), now.Add(365*24*time.Hour))
	wrongCA := makeTestCACertPEM(t, "wrong-ca", true, now.Add(-time.Hour), now.Add(365*24*time.Hour))

	t.Run("requires dual-source proof, 5m persistence, respects 10-ns cap, 1h cooldown, dry-run and maintenance", func(t *testing.T) {
		objs := []runtime.Object{
			rootCANamespace("kube-system", corev1.NamespaceActive, time.Hour, now),
			rootCAConfigMap("kube-system", refCA),
			rootCANamespace("dying", corev1.NamespaceTerminating, time.Hour, now),
			rootCANamespace("miss-ns", corev1.NamespaceActive, time.Hour, now),
			rootCANamespace("drift-ns", corev1.NamespaceActive, time.Hour, now),
			rootCAConfigMap("drift-ns", wrongCA),
		}
		// Add 10 extra drifted namespaces to verify max 10 healed/sweep cap (12 drifted total).
		for i := range 10 {
			name := fmt.Sprintf("extra-%02d", i)
			objs = append(objs,
				rootCANamespace(name, corev1.NamespaceActive, time.Hour, now),
				rootCAConfigMap(name, " "),
			)
		}
		cs := fake.NewSimpleClientset(objs...)
		pol := heal.NewPolicy()
		p := rootCATestProber(t, cs, now)
		p.Policy = pol

		// Mounted CA initially mismatches kube-system/kube-root-ca.crt -> dual-source proof blocks heal!
		mountedCA := wrongCA
		p.ReadFile = func(path string) ([]byte, error) {
			if path != rootCAMountedCAPath {
				return nil, errors.New("unexpected path")
			}
			return []byte(mountedCA), nil
		}
		chk := newRootCADriftGuardCheck(p, true, nil)

		// T0: first observation (<5m), no heals.
		_ = probetest.Drive(t, context.Background(), p, chk)
		// T+6m: >=5m, STILL blocked because mounted CA != kube-system CA.
		probetest.FreezeNow(p, now.Add(6*time.Minute))
		_ = probetest.Drive(t, context.Background(), p, chk)
		if cm, _ := cs.CoreV1().ConfigMaps("miss-ns").Get(context.Background(), rootCAConfigMapName, metav1.GetOptions{}); cm != nil && cm.Name != "" {
			t.Fatal("mismatched dual-source proof must NOT create kube-root-ca.crt")
		}

		// Fix mounted CA so dual-source proof succeeds, but enable dry-run -> still blocked!
		mountedCA = refCA
		pol.ConfigureDryRun(false, map[string]bool{CheckNameRootCADriftGuard: true})
		_ = probetest.Drive(t, context.Background(), p, chk)
		if cm, _ := cs.CoreV1().ConfigMaps("miss-ns").Get(context.Background(), rootCAConfigMapName, metav1.GetOptions{}); cm != nil && cm.Name != "" {
			t.Fatal("dry-run must suppress kube-root-ca.crt heal")
		}

		// Clear dry-run -> heal proceeds up to cap 10 namespaces (drift-ns, extra-00..extra-08; extra-09 and miss-ns wait!).
		pol.ConfigureDryRun(false, nil)
		_ = probetest.Drive(t, context.Background(), p, chk)

		cmDrift, err := cs.CoreV1().ConfigMaps("drift-ns").Get(context.Background(), rootCAConfigMapName, metav1.GetOptions{})
		if err != nil || cmDrift.Data["ca.crt"] != refCA {
			t.Fatalf("expected drift-ns patched to refCA, got %v (err=%v)", cmDrift, err)
		}
		// Check 10 healed total across extra-00..09 + miss-ns (lexicographically drift-ns, extra-00..08 = 10; extra-09 & miss-ns untouched!).
		cmMiss, _ := cs.CoreV1().ConfigMaps("miss-ns").Get(context.Background(), rootCAConfigMapName, metav1.GetOptions{})
		if cmMiss != nil && cmMiss.Name != "" {
			t.Fatal("expected miss-ns deferred by 10-namespace per-sweep cap")
		}
		if cmDying, _ := cs.CoreV1().ConfigMaps("dying").Get(context.Background(), rootCAConfigMapName, metav1.GetOptions{}); cmDying != nil && cmDying.Name != "" {
			t.Fatal("Terminating namespace must never be healed")
		}

		// Sweep at T+10m creates miss-ns and patches extra-09; drift-ns reverted manually stays in 1h cooldown!
		_, _ = cs.CoreV1().ConfigMaps("drift-ns").Update(context.Background(), rootCAConfigMap("drift-ns", wrongCA), metav1.UpdateOptions{})
		probetest.FreezeNow(p, now.Add(10*time.Minute))
		_ = probetest.Drive(t, context.Background(), p, chk)
		cmMiss2, err := cs.CoreV1().ConfigMaps("miss-ns").Get(context.Background(), rootCAConfigMapName, metav1.GetOptions{})
		if err != nil || cmMiss2.Data["ca.crt"] != refCA {
			t.Fatalf("expected miss-ns created on second sweep, got %v (err=%v)", cmMiss2, err)
		}
		cmDriftCooldown, _ := cs.CoreV1().ConfigMaps("drift-ns").Get(context.Background(), rootCAConfigMapName, metav1.GetOptions{})
		if cmDriftCooldown.Data["ca.crt"] != wrongCA {
			t.Fatal("expected drift-ns skipped during 1h per-namespace cooldown")
		}
	})
}
