package lifecycle

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/fencecfg"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fenceprobe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

func TestFenceReadinessGuardRejectsCrossNamespaceSecretsUnlessAllowed(t *testing.T) {
	fenceReadinessUnhealthyGauge.Reset()
	t.Cleanup(fenceReadinessUnhealthyGauge.Reset)

	var secretReads atomic.Int32
	cs := fake.NewSimpleClientset(
		makeWorkerWithReady("worker-1", true, nil),
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "stolen-secret"},
			Data: map[string][]byte{
				"api-key":  []byte("k"),
				"username": []byte("admin"),
				"password": []byte("secret"),
			},
		},
	)
	cs.PrependReactor("get", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
		if a.GetNamespace() == "kube-system" {
			secretReads.Add(1)
		}
		return false, nil, nil
	})

	// 1. Cross-namespace via annotation passiontech.dev/fence-secret
	tAnno := makeFARTemplate("medik8s", "dh-cross-anno", "fence_datahub", "",
		map[string]any{}, map[string]any{"worker-1": "10.0.0.1"}, nil)
	tAnno.SetAnnotations(map[string]string{"passiontech.dev/fence-secret": "kube-system/stolen-secret"})

	// 2. Cross-namespace via secret:<ns>/<name>
	tParam := makeFARTemplate("medik8s", "dh-cross-param", "fence_datahub", "",
		map[string]any{"--api-key": "secret:kube-system/stolen-secret"}, map[string]any{"worker-1": "10.0.0.1"}, nil)

	// 3. Cross-namespace via secretRef.namespace on Redfish template
	tRedfish := makeRedfishFARTemplate("medik8s", "rf-cross-ref", "fence_redfish", "",
		map[string]any{"api-url": "https://10.10.0.5"}, map[string]any{"plug": map[string]any{"worker-1": "1"}}, nil)
	spec := tRedfish.Object["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	spec["secretRef"] = map[string]any{"namespace": "kube-system", "name": "stolen-secret"}

	d := probetest.NewDeps(cs, probetest.OpDyn(tAnno, tParam, tRedfish))
	now := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	probetest.FreezeNow(d, now)

	res := probetest.Drive(t, t.Context(), d, NewFenceReadinessGuardCheck(d))
	if res.Pass {
		t.Fatal("expected FAIL rejecting cross-namespace Secret refs by default")
	}
	if secretReads.Load() != 0 {
		t.Fatalf("cross-namespace Secret in kube-system must NEVER be read, got %d reads", secretReads.Load())
	}
	for _, tmplKey := range []string{"medik8s/dh-cross-anno", "medik8s/dh-cross-param"} {
		if got := ptestutil.ToFloat64(fenceReadinessUnhealthyGauge.WithLabelValues(tmplKey, "", "datahub", fenceReasonMissingSecret)); got != 1 {
			t.Fatalf("expected missing_secret=1 for %s, got %v", tmplKey, got)
		}
	}
	if got := ptestutil.ToFloat64(fenceReadinessUnhealthyGauge.WithLabelValues("medik8s/rf-cross-ref", "", fenceProviderRedfish, fenceReasonMissingSecret)); got != 1 {
		t.Fatalf("expected missing_secret=1 for redfish cross-ns secretRef, got %v", got)
	}

	// Explicit opt-in admin allowlist permits kube-system Secret refs.
	t.Setenv(EnvFenceAllowedSecretNamespaces, "kube-system")
	d2 := probetest.NewDeps(cs, probetest.OpDyn(tAnno))
	probetest.FreezeNow(d2, now)
	chkAllowed := newFenceReadinessGuardCheckWithFactory(d2, &fenceReadinessGuard{
		allowedSecretNS: parseFenceCSVSet("kube-system"),
		newLister: func(string, map[string]string) (fenceprobe.StatusLister, error) {
			return &stubFenceLister{instances: []fenceprobe.Instance{{ID: "1", IPs: []string{"10.0.0.1"}}}}, nil
		},
	})
	if res2 := probetest.Drive(t, t.Context(), d2, chkAllowed); !res2.Pass {
		t.Fatalf("expected PASS when cross-ns namespace is in admin allowlist, got %+v", res2)
	}
}

func TestFenceReadinessGuardRestrictsCAFilePathAndBlocksLoopbackSSRF(t *testing.T) {
	fenceReadinessUnhealthyGauge.Reset()
	t.Cleanup(fenceReadinessUnhealthyGauge.Reset)

	allowedDir := t.TempDir()
	outsideDir := t.TempDir()
	goodFile := filepath.Join(allowedDir, "ca.pem")
	outsideFile := filepath.Join(outsideDir, "secret.pem")
	_ = os.WriteFile(goodFile, []byte("dummy"), 0o600)
	_ = os.WriteFile(outsideFile, []byte("dummy"), 0o600)
	escapeLink := filepath.Join(allowedDir, "escape.pem")
	_ = os.Symlink(outsideFile, escapeLink)

	if _, err := validateFenceCAFilePath(goodFile, []string{allowedDir}); err != nil {
		t.Fatalf("valid file inside allowed dir must pass: %v", err)
	}
	for _, bad := range []string{
		"/etc/passwd",
		filepath.Join(allowedDir, "..", "outside.pem"),
		"relative/ca.pem",
		outsideFile,
		escapeLink,
	} {
		if _, err := validateFenceCAFilePath(bad, []string{allowedDir}); err == nil {
			t.Fatalf("ca-file %q must be rejected", bad)
		}
	}

	// Verify production BlockLoopbackLinkLocal: true rejects loopback 127.0.0.1 on Redfish & Contabo.
	var sessionDeleted atomic.Bool
	now := time.Now().UTC().Truncate(time.Second)
	srv, caFile := newTestRedfishTLSServer(t, now.Add(-time.Hour), now.Add(180*24*time.Hour),
		newRedfishBMCHandler(t, "1", "On", &sessionDeleted, nil))
	t.Setenv(EnvFenceAllowedCADirs, filepath.Dir(caFile))

	cs := fake.NewSimpleClientset(
		makeWorkerWithReady("worker-1", true, nil),
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "medik8s", Name: "rf-creds"},
			Data:       map[string][]byte{"username": []byte("admin"), "password": []byte("secret")},
		},
	)
	tmpl := makeRedfishFARTemplate("medik8s", "rf-ssrf", "fence_redfish", "rf-creds",
		map[string]any{"api-url": srv.URL, "ca-file": caFile}, map[string]any{}, nil)
	d := probetest.NewDeps(cs, probetest.OpDyn(tmpl))
	probetest.FreezeNow(d, now)

	res := probetest.Drive(t, t.Context(), d, NewFenceReadinessGuardCheck(d))
	if res.Pass {
		t.Fatal("production NewFenceReadinessGuardCheck must reject loopback 127.0.0.1 Redfish BMC URL")
	}
	if !strings.Contains(strings.ToLower(res.Why), "ssrf") && !strings.Contains(strings.ToLower(res.Why), "127.0.0.1") {
		t.Fatalf("expected SSRF rejection in Why, got %q", res.Why)
	}
}

func TestFenceReadinessGuardRedfishSessionTableNearFull(t *testing.T) {
	fenceReadinessUnhealthyGauge.Reset()
	redfishSessionTableNearFullGauge.Reset()
	t.Cleanup(func() {
		fenceReadinessUnhealthyGauge.Reset()
		redfishSessionTableNearFullGauge.Reset()
	})

	var activeSessions atomic.Int32
	activeSessions.Store(13) // 13/16 = 81% > 75%
	now := time.Now().UTC().Truncate(time.Second)
	srv, caFile := newTestRedfishTLSServer(t, now.Add(-time.Hour), now.Add(180*24*time.Hour),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost && r.URL.Path == "/redfish/v1/SessionService/Sessions":
				w.Header().Set("X-Auth-Token", "rf-tok")
				w.Header().Set("Location", "/redfish/v1/SessionService/Sessions/s1")
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"@odata.id":"/redfish/v1/SessionService/Sessions/s1"}`))
			case r.Method == http.MethodDelete && r.URL.Path == "/redfish/v1/SessionService/Sessions/s1":
				w.WriteHeader(http.StatusNoContent)
			case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/Systems":
				_, _ = w.Write([]byte(`{"Members":[{"@odata.id":"/redfish/v1/Systems/1"}]}`))
			case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/Systems/1":
				_, _ = w.Write([]byte(`{"Id":"1","PowerState":"On"}`))
			case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/SessionService/Sessions":
				cnt := activeSessions.Load()
				if cnt == 13 {
					_, _ = w.Write([]byte(`{"Members@odata.count":13,"Members":[]}`))
				} else {
					_, _ = w.Write([]byte(`{"Members@odata.count":12,"Members":[]}`))
				}
			case r.Method == http.MethodGet && r.URL.Path == "/redfish/v1/SessionService":
				_, _ = w.Write([]byte(`{"MaxSessions":16}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))

	cs := fake.NewSimpleClientset(
		makeWorkerWithReady("worker-1", true, nil),
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "medik8s", Name: "rf-creds"},
			Data:       map[string][]byte{"username": []byte("admin"), "password": []byte("secret")},
		},
	)
	tmpl := makeRedfishFARTemplate("medik8s", "rf-nearfull", "fence_redfish", "rf-creds",
		map[string]any{"api-url": srv.URL, "ca-file": caFile},
		map[string]any{"plug": map[string]any{"worker-1": "1"}}, nil)
	d := probetest.NewDeps(cs, probetest.OpDyn(tmpl))
	probetest.FreezeNow(d, now)
	chk := newTestRedfishGuardCheck(d, caFile)

	res := probetest.Drive(t, t.Context(), d, chk)
	if res.Pass {
		t.Fatal("expected warning/FAIL when Redfish session table is 13/16 (81% > 75%)")
	}
	if got := ptestutil.ToFloat64(redfishSessionTableNearFullGauge.WithLabelValues("medik8s/rf-nearfull", "worker-1")); got != 1 {
		t.Fatalf("redfish_bmc_session_table_near_full = %v, want 1", got)
	}
	if got := ptestutil.ToFloat64(fenceReadinessUnhealthyGauge.WithLabelValues("medik8s/rf-nearfull", "worker-1", fenceProviderRedfish, fenceReasonSessionTableNearFull)); got != 1 {
		t.Fatalf("fence_readiness_unhealthy session_table_near_full = %v, want 1", got)
	}
	evs, err := cs.EventsV1().Events("medik8s").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) == 0 || evs.Items[0].Reason != redfishEventSessionTableNearFull {
		t.Fatalf("expected RedfishBMCSessionTableNearFull Warning Event, got %+v (err=%v)", evs.Items, err)
	}

	// Drops to 12/16 (75%, not >75%) -> PASS and near-full gauge pruned.
	activeSessions.Store(12)
	probetest.FreezeNow(d, now.Add(35*time.Minute))
	res2 := probetest.Drive(t, t.Context(), d, chk)
	if !res2.Pass {
		t.Fatalf("expected PASS at 12/16 (75%%), got %+v", res2)
	}
	if m := probetest.FindMetric(t, "node_automation_redfish_bmc_session_table_near_full", map[string]string{
		"template": "medik8s/rf-nearfull", "node": "worker-1",
	}); m != nil {
		t.Fatalf("expected near-full gauge pruned on recovery, got %v", m)
	}
}

func TestNHCPartitionBreakerDoesNotMutateSharedSnapshotSliceRace(t *testing.T) {
	resetNHCMetrics(t)
	t.Setenv(EnvNHCCircuitBreakerEnabled, "true")

	base := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	cs := fake.NewSimpleClientset(
		makeWorkerWithReadyAt("w1", false, base.Add(-1*time.Minute)),
		makeWorkerWithReadyAt("w2", false, base.Add(-1*time.Minute)),
		makeWorkerWithReadyAt("w3", true, base.Add(-time.Hour)),
		makeWorkerWithReadyAt("w4", true, base.Add(-time.Hour)),
	)
	// Deliberately unsorted order in snapshot!
	nhcZ := makeNHCCR("z-nhc", "60%", nil, nil, nil)
	nhcA := makeNHCCR("a-nhc", "60%", nil, nil, nil)
	nhcM := makeNHCCR("m-nhc", "60%", nil, nil, nil)
	dyn := probetest.OpDyn(nhcZ, nhcA, nhcM)
	// Return 403 on update so snapshot isn't invalidated mid-test and we also test 403 suppression.
	dyn.PrependReactor("update", "nodehealthchecks", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "remediation.medik8s.io", Resource: "nodehealthchecks"}, "nhc", nil)
	})

	d := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(d, base)
	chk := NewFenceReadinessGuardCheck(d)

	sweepCtx := probefw.WithSweepSnapshot(t.Context(), d)
	orig, err := d.SafeAllUnstructured(sweepCtx, k8smeta.GVRNodeHealthCheck)
	if err != nil || len(orig) != 3 {
		t.Fatalf("preload NHC snapshot failed: len=%d err=%v", len(orig), err)
	}
	wantOrder := []string{orig[0].GetName(), orig[1].GetName(), orig[2].GetName()}

	// Concurrent reader + check execution under -race proves snapshot slice is never mutated in place.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 50 {
			items, _ := d.SafeAllUnstructured(sweepCtx, k8smeta.GVRNodeHealthCheck)
			for i := range items {
				_ = items[i].GetName()
			}
		}
	}()
	res := chk.Run(sweepCtx)
	wg.Wait()

	if res.Infra != nil {
		t.Fatalf("expected 403 on NHC update to suppress InfraErr, got %v", res.Infra)
	}
	after, _ := d.SafeAllUnstructured(sweepCtx, k8smeta.GVRNodeHealthCheck)
	for i := range wantOrder {
		if after[i].GetName() != wantOrder[i] {
			t.Fatalf("shared SweepSnapshot slice mutated in place: got[%d]=%q want %q", i, after[i].GetName(), wantOrder[i])
		}
	}
}

func TestLifecycle403WriteSuppression(t *testing.T) {
	clusterHygieneIssueGauge.Reset()
	t.Cleanup(clusterHygieneIssueGauge.Reset)

	base := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	oldDebugPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "default",
			Name:              "node-debugger-w1-abc",
			UID:               "dbg-uid",
			CreationTimestamp: metav1.NewTime(base.Add(-48 * time.Hour)),
		},
		Status: corev1.PodStatus{Phase: corev1.PodSucceeded},
	}
	cs := fake.NewSimpleClientset(oldDebugPod)
	cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "node-debugger-w1-abc", nil)
	})
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Name = "test-lifecycle-403"
	probetest.FreezeNow(d, base)
	before := testutil.QueueErrorCount(t, d.Name)

	_ = probetest.Drive(t, t.Context(), d, NewClusterHygieneGuardCheck(d))
	after := testutil.QueueErrorCount(t, d.Name)
	if after != before {
		t.Fatalf("expected 0 IncError on 403 debug pod GC delete, got delta=%v", after-before)
	}
}

func TestFenceReadinessGuardRound2Auditor403AndCloudProviderRFC1918Block(t *testing.T) {
	fenceReadinessUnhealthyGauge.Reset()
	t.Cleanup(fenceReadinessUnhealthyGauge.Reset)

	// 1. validateFenceSecretRefs wraps ErrCrossNamespaceSecret (not ErrSecretForbidden).
	xErr := validateFenceSecretRefs("medik8s", "medik8s/dh", "datahub",
		[]fencecfg.SecretRef{{Namespace: "kube-system", Name: "stolen"}}, nil)
	if !errors.Is(xErr, fencecfg.ErrCrossNamespaceSecret) || errors.Is(xErr, fencecfg.ErrSecretForbidden) {
		t.Fatalf("validateFenceSecretRefs err = %v, want ErrCrossNamespaceSecret only", xErr)
	}

	// 2. Under -mode=auditor (403 on same-namespace Secret GET), skip cleanly without missing_secret!
	cs := fake.NewSimpleClientset(makeWorkerWithReady("worker-1", true, nil))
	cs.PrependReactor("get", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "fence-creds", nil)
	})
	tmpl := makeFARTemplate("medik8s", "dh-auditor", "fence_datahub", "fence-creds",
		map[string]any{}, map[string]any{"worker-1": "10.0.0.1"}, nil)
	d := probetest.NewDeps(cs, probetest.OpDyn(tmpl))
	probetest.FreezeNow(d, time.Date(2026, 12, 27, 16, 0, 0, 0, time.UTC))
	res := probetest.Drive(t, t.Context(), d, NewFenceReadinessGuardCheck(d))
	if !res.Pass || res.Infra != nil {
		t.Fatalf("same-namespace Secret 403 in -mode=auditor must skip cleanly, got %+v", res)
	}
	if got := ptestutil.ToFloat64(fenceReadinessUnhealthyGauge.WithLabelValues("medik8s/dh-auditor", "", "datahub", fenceReasonMissingSecret)); got != 0 {
		t.Fatalf("expected 0 missing_secret gauge on 403 Secret GET, got %v", got)
	}

	// 3. Public cloud providers (contabo/datahub) block RFC1918 private IPs via httpx.NewSSRFSafeDialContext.
	dhClient, err := newHardenedFenceClient(fenceProviderDatahub, map[string]string{
		"api-url": "https://10.96.0.1/api",
		"api-key": "test-key",
	})
	if err != nil {
		t.Fatalf("newHardenedFenceClient(datahub): %v", err)
	}
	if _, listErr := dhClient.ListInstances(t.Context()); !errors.Is(listErr, httpx.ErrSSRFBlocked) {
		t.Fatalf("datahub RFC1918 dial err = %v, want httpx.ErrSSRFBlocked", listErr)
	}
	ctClient, err := newHardenedFenceClient(fenceProviderContabo, map[string]string{
		"api-url":       "https://192.168.1.1/v1",
		"auth-url":      "https://192.168.1.1/token",
		"client-id":     "cid",
		"client-secret": "csec",
		"username":      "u",
		"password":      "p",
	})
	if err != nil {
		t.Fatalf("newHardenedFenceClient(contabo): %v", err)
	}
	if _, listErr := ctClient.ListInstances(t.Context()); !errors.Is(listErr, httpx.ErrSSRFBlocked) {
		t.Fatalf("contabo RFC1918 dial err = %v, want httpx.ErrSSRFBlocked", listErr)
	}
}
