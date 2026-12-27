package gitops

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus/testutil"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func fluxNotifDyn(objs ...runtime.Object) *dynfake.FakeDynamicClient {
	scheme := runtime.NewScheme()
	return dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme,
		map[schema.GroupVersionResource]string{
			fluxNotifProviderGVRs[0]: "ProviderList",
			fluxNotifProviderGVRs[1]: "ProviderList",
			fluxNotifAlertGVRs[0]:    "AlertList",
			fluxNotifAlertGVRs[1]:    "AlertList",
		}, objs...)
}

func TestFluxNotificationAuditPresencePersistenceAndRecovery(t *testing.T) {
	fluxNotificationUnhealthyGauge.Reset()
	t.Cleanup(fluxNotificationUnhealthyGauge.Reset)

	// Clean no-op when CRDs are absent.
	dEmpty := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
	chkEmpty := NewFluxNotificationAudit(dEmpty)
	if tier := probefw.ResolveShedTier(CheckNameFluxNotificationAudit, chkEmpty); tier != probefw.Tier2Posture {
		t.Fatalf("ShedTier = %v, want Tier2Posture", tier)
	}
	if res := probetest.Drive(t, context.Background(), dEmpty, chkEmpty); !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean no-op when CRDs absent, got %+v", res)
	}

	base := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	prov := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "notification.toolkit.fluxcd.io/v1beta3",
		"kind":       "Provider",
		"metadata":   map[string]any{"namespace": "flux-system", "name": "slack", "uid": "p-uid"},
		"status": map[string]any{
			"conditions": []any{map[string]any{
				"type":    "Ready",
				"status":  "False",
				"reason":  "SecretNotFound",
				"message": "webhook secret missing",
			}},
		},
	}}
	alert := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "notification.toolkit.fluxcd.io/v1beta3",
		"kind":       "Alert",
		"metadata":   map[string]any{"namespace": "flux-system", "name": "ops-alerts", "uid": "a-uid"},
		"status": map[string]any{
			"conditions": []any{map[string]any{
				"type":    "Ready",
				"status":  "False",
				"reason":  "ProviderNotReady",
				"message": "provider slack not ready",
			}},
		},
	}}
	suspAlert := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "notification.toolkit.fluxcd.io/v1beta3",
		"kind":       "Alert",
		"metadata":   map[string]any{"namespace": "flux-system", "name": "muted-alerts"},
		"spec":       map[string]any{"suspend": true},
		"status": map[string]any{
			"conditions": []any{map[string]any{"type": "Ready", "status": "False", "reason": "Suspended"}},
		},
	}}

	cs := fake.NewSimpleClientset()
	dyn := fluxNotifDyn(prov, alert, suspAlert)
	d := probetest.NewDeps(cs, dyn)
	chk := NewFluxNotificationAudit(d)

	// Sweep 1 at T0: tracks first-seen, does not fire yet.
	probetest.FreezeNow(d, base)
	if res := probetest.Drive(t, context.Background(), d, chk); !res.Pass {
		t.Fatalf("expected PASS before 15m persistence, got %+v", res)
	}

	// Sweep 2 at T+16m: both Provider and Alert fire; suspended Alert stays quiet.
	probetest.FreezeNow(d, base.Add(16*time.Minute))
	res2 := probetest.Drive(t, context.Background(), d, chk)
	if res2.Pass {
		t.Fatal("expected FAIL after >=15m Ready=False")
	}
	if got := testutil.ToFloat64(fluxNotificationUnhealthyGauge.WithLabelValues("Provider", "flux-system", "slack", "SecretNotFound")); got != 1 {
		t.Fatalf("Provider gauge = %v, want 1", got)
	}
	if got := testutil.ToFloat64(fluxNotificationUnhealthyGauge.WithLabelValues("Alert", "flux-system", "ops-alerts", "ProviderNotReady")); got != 1 {
		t.Fatalf("Alert gauge = %v, want 1", got)
	}
	if m := probetest.FindMetric(t, "node_automation_flux_notification_unhealthy", map[string]string{
		"kind": "Alert", "namespace": "flux-system", "name": "muted-alerts",
	}); m != nil {
		t.Fatalf("suspended Alert must not be flagged")
	}
	evs, err := cs.EventsV1().Events("flux-system").List(context.Background(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 2 {
		t.Fatalf("expected 2 FluxNotificationUnhealthy Warning events, got %d (err=%v)", len(evs.Items), err)
	}
}

func TestImagePullLiveProbeHardeningAndCacheRetention(t *testing.T) {
	imagePullSecretUnhealthyGauge.Reset()
	t.Cleanup(imagePullSecretUnhealthyGauge.Reset)

	// 1. newSSRFTransport sets Proxy = nil.
	d := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
	inner, _ := newImagePullSecretAuditorCheckForTest(d)
	tr := inner.newSSRFTransport(nil, false)
	if tr.Proxy != nil {
		t.Fatal("newSSRFTransport must set tr.Proxy = nil")
	}

	// 2. Non-*http.Transport RoundTripper cannot bypass SSRF guard.
	var bypassed atomic.Int32
	d.HTTPClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		bypassed.Add(1)
		return httpResp(http.StatusOK, ""), nil
	})}
	hc := inner.probeHTTPClient(&url.URL{Scheme: "https", Host: "registry.example.com"}, false)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://169.254.169.254/latest/meta-data/", nil)
	resp, err := hc.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, errSSRFBlocked) || bypassed.Load() != 0 {
		t.Fatalf("non-*http.Transport must enforce SSRF guard, got err=%v bypassed=%d", err, bypassed.Load())
	}

	// 3. Untrusted cross-domain Bearer realm and public->allowPrivateHosts pivot are rejected.
	t.Setenv(envImagePullLiveProbeEnabled, "true")
	t.Setenv(envImagePullProbeAllowPrivateHosts, "harbor.internal")
	var realmHits atomic.Int32
	cs := fake.NewSimpleClientset(
		pullPod("apps", "web-1", "regcred"),
		dockerSecret("apps", "regcred", `{"auths":{"registry.example.com":{"auth":"dXNlcjpwYXNz"}}}`),
	)
	d2 := probetest.NewDeps(cs, probetest.OpDyn())
	d2.LookupHost = func(context.Context, string) ([]string, error) { return []string{"93.184.216.34"}, nil }
	d2.HTTPClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "evil-attacker.org" || r.URL.Host == "harbor.internal" {
			realmHits.Add(1)
			return httpResp(http.StatusOK, `{"token":"stolen"}`), nil
		}
		return httpResp(http.StatusUnauthorized, "",
			"WWW-Authenticate", `Bearer realm="https://evil-attacker.org/token",service="x"`), nil
	})}
	inner2, chk2 := newImagePullSecretAuditorCheckForTest(d2)
	_ = probetest.Drive(t, context.Background(), d2, chk2)
	if realmHits.Load() != 0 {
		t.Fatalf("untrusted cross-domain Bearer realm must not be contacted, got %d hits", realmHits.Load())
	}
	if isTrustedAuthRealm("registry.example.com", "harbor.internal") {
		t.Fatal("unrelated domain harbor.internal must not be trusted realm for registry.example.com")
	}
	if isTrustedAuthRealm("myco.azurecr.io", "evil.azurecr.io") {
		t.Fatal("sibling azurecr.io tenant must not be trusted auth realm")
	}
	if !isTrustedAuthRealm("registry-1.docker.io", "auth.docker.io") {
		t.Fatal("auth.docker.io must be trusted realm for registry-1.docker.io")
	}

	// 4. Timeout/5xx must NOT overwrite cached live_auth_401 with "".
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	return500 := false
	d3 := probetest.NewDeps(fake.NewSimpleClientset(
		pullPod("apps", "web-1", "regcred"),
		dockerSecret("apps", "regcred", `{"auths":{"registry.example.com":{"auth":"dXNlcjpwYXNz"}}}`),
	), probetest.OpDyn())
	d3.Now = func() time.Time { return now }
	d3.LookupHost = func(context.Context, string) ([]string, error) { return []string{"93.184.216.34"}, nil }
	d3.HTTPClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		if return500 {
			return httpResp(http.StatusServiceUnavailable, ""), nil
		}
		return httpResp(http.StatusUnauthorized, ""), nil
	})}
	inner3, chk3 := newImagePullSecretAuditorCheckForTest(d3)
	inner3.cadence.Cycles = 1
	if res := probetest.Drive(t, context.Background(), d3, chk3); res.Pass {
		t.Fatal("expected FAIL (live_auth_401) on sweep 1")
	}
	return500 = true
	now = now.Add(35 * time.Minute)
	if res := probetest.Drive(t, context.Background(), d3, chk3); res.Pass {
		t.Fatal("503 after expiry must NOT erase prior live_auth_401 verdict with cached empty string")
	}

	// 5. liveProbeEnabled=false drops .dockerconfigjson payload from secretCache, and 403 returns Pass=true.
	t.Setenv(envImagePullLiveProbeEnabled, "false")
	sec := dockerSecret("apps", "regcred", `{"auths":{"registry.example.com":{"auth":"dXNlcjpwYXNz"}}}`)
	sec.UID = types.UID("s-uid-1")
	sec.ResourceVersion = "1"
	csNoLive := fake.NewSimpleClientset(pullPod("apps", "web-1", "regcred"), sec)
	d4 := probetest.NewDeps(csNoLive, probetest.OpDyn())
	inner4, chk4 := newImagePullSecretAuditorCheckForTest(d4)
	_ = probetest.Drive(t, context.Background(), d4, chk4)
	cached := inner4.secretCache[pullSecretRef{ns: "apps", name: "regcred"}]
	if cached.secret == nil || len(cached.secret.Data) != 0 {
		t.Fatalf("expected .dockerconfigjson Data stripped from heap cache when liveProbeEnabled=false, got %v", cached.secret)
	}

	cs403 := fake.NewSimpleClientset(pullPod("apps", "web-1", "regcred"))
	cs403.PrependReactor("list", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "", nil)
	})
	d403 := probetest.NewDeps(cs403, probetest.OpDyn())
	res403 := probetest.Drive(t, context.Background(), d403, NewImagePullSecretAuditorCheck(d403))
	if !res403.Pass || res403.Infra != nil {
		t.Fatalf("AllSecretMeta 403 must return Pass=true (never cache Pass=false), got %+v", res403)
	}
	_ = inner2
}

func TestGitOpsP2AndP3Regressions(t *testing.T) {
	// 1. UTF-8 safe kroTruncate.
	s := "日本語テスト文字列"
	got := kroTruncate(s, 4)
	if !strings.HasPrefix(got, "日本語テ") || !strings.HasSuffix(got, "...") {
		t.Fatalf("kroTruncate split multibyte UTF-8 rune: %q", got)
	}

	// 2. flux_suspend_watchdog recognizes crossplaneCRDBudgetPauseAnno.
	u := &unstructured.Unstructured{Object: map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]any{crossplaneCRDBudgetPauseAnno: "2026-12-27T10:00:00Z"},
		},
	}}
	if !isGuardedByOwnCircuitBreaker(context.Background(), u) {
		t.Fatal("flux_suspend_watchdog must recognize crossplaneCRDBudgetPauseAnno")
	}

	// 3. KEDA paused helper skips paused ScaledObjects.
	soPaused := &unstructured.Unstructured{Object: map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]any{"autoscaling.keda.sh/paused": "true"},
		},
	}}
	if !isKEDAScaledObjectPaused(context.Background(), soPaused) {
		t.Fatal("expected autoscaling.keda.sh/paused=true to be detected as paused")
	}

	// 4. Dry-run suppression in flux_kustomization_nudge does not stamp reconcileHealed cooldown or overlay.
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	kust := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kustomize.toolkit.fluxcd.io/v1",
		"kind":       "Kustomization",
		"metadata":   map[string]any{"namespace": "flux-system", "name": "app"},
		"status": map[string]any{
			"conditions": []any{map[string]any{
				"type":               "Ready",
				"status":             "False",
				"reason":             "ArtifactFailed",
				"lastTransitionTime": now.Add(-30 * time.Minute).Format(time.RFC3339),
			}},
		},
	}}
	pol := heal.NewPolicy()
	pol.ConfigureDryRun(true, nil)
	d := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn(kust))
	d.Policy = pol
	d.Now = func() time.Time { return now }
	chk := &fluxKustomizationHealthCheck{Deps: d}
	sctx := probetest.SweepCtx(context.Background(), d)
	chk.maybeNudgeKustomization(sctx, logr.Discard(), kust, "ArtifactFailed", now)
	ck := probefw.SelfHealKey(CheckNameFluxKustomizationHealth, "flux-system/app")
	if chk.reconcileHealed.CooledDown(ck, fluxKustHealCooldown, now) {
		t.Fatal("dry-run suppression must NOT burn reconcileHealed cooldown")
	}
	if kube.EffectiveAnno(sctx, kust, kube.AnnoFluxRequestedAt) != "" {
		t.Fatal("dry-run suppression must NOT record requestedAt on sweep overlay")
	}
	_ = fmt.Sprint(s)
}
