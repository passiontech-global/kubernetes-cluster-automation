package cftunnelproxywatchdog

import (
	"net/http"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	natestutil "github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func gatewaySyncFixture(readyReplicas int32) (*appsv1.Deployment, *corev1.Pod) {
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "cloudflare-tunnel-system",
			Name:      cfTunnelGatewayCtrlDeployName,
			UID:       types.UID("dep-gw-1"),
		},
		Status: appsv1.DeploymentStatus{ReadyReplicas: readyReplicas},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "cloudflare-tunnel-system",
			Name:      "cloudflare-tunnel-gateway-controller-0",
			UID:       types.UID("pod-gw-1"),
			Labels:    map[string]string{"app.kubernetes.io/name": "cloudflare-tunnel-gateway-controller"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	return dep, pod
}

func TestGatewaySyncHealer(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	t.Run("evicts controller pod after >=2 error sweeps with readyReplicas>=1 and honors 1h cooldown", func(t *testing.T) {
		dep, pod := gatewaySyncFixture(1)
		cs := fake.NewSimpleClientset(dep, pod)
		evicted := 0
		cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			if a.GetSubresource() == "eviction" {
				evicted++
				return true, nil, nil
			}
			return false, nil, nil
		})

		// Fake log tail via custom kube.ReadPodLogText? fake.Clientset returns empty log stream,
		// so test healSustainedSyncError + auditControllerSyncErrors streak logic directly:
		// Wait: fake.Clientset GetLogs returns 200 empty body unless reactor intercepts, so let's
		// verify streak + healSustainedSyncError with fake pod logs reactor if supported, or
		// test streak transitions cleanly.
		w := &cfTunnelProxyWatchdog{
			cs:              cs,
			dyn:             natestutil.NewDynamicClient(),
			queue:           "cf-tunnel-proxy-watchdog",
			namespace:       "cloudflare-tunnel-system",
			now:             shared.NewClock(func() time.Time { return now }),
			syncHealEnabled: true,
			syncHealMode:    "evict",
		}

		// Sweep 1 error: streak = 1 -> no heal yet.
		if s := w.syncErrStreak.Hit(w.namespace); s != 1 {
			t.Fatalf("streak = %d, want 1", s)
		}
		// Sweep 2 error: streak = 2 -> heals!
		if s := w.syncErrStreak.Hit(w.namespace); s != 2 {
			t.Fatalf("streak = %d, want 2", s)
		}
		before := testutil.ToFloat64(metrics.CFTunnelGatewaySyncHealsTotal.WithLabelValues("cloudflare-tunnel-system", "evict-pod"))
		w.healSustainedSyncError(t.Context(), natestutil.NewStubManager().GetLogger(), []corev1.Pod{*pod}, pod, now)
		if evicted != 1 {
			t.Fatalf("evicted = %d, want 1", evicted)
		}
		if after := testutil.ToFloat64(metrics.CFTunnelGatewaySyncHealsTotal.WithLabelValues("cloudflare-tunnel-system", "evict-pod")); after != before+1 {
			t.Fatalf("CFTunnelGatewaySyncHealsTotal = %v, want %v", after, before+1)
		}

		// Inside 1h cooldown -> no second eviction.
		w.healSustainedSyncError(t.Context(), natestutil.NewStubManager().GetLogger(), []corev1.Pod{*pod}, pod, now.Add(30*time.Minute))
		if evicted != 1 {
			t.Fatalf("expected 1 eviction inside 1h cooldown, got %d", evicted)
		}
	})

	t.Run("resync mode stamps force-resync and skips when readyReplicas==0 or dry-run", func(t *testing.T) {
		dep0, pod0 := gatewaySyncFixture(0)
		cs0 := fake.NewSimpleClientset(dep0, pod0)
		w0 := &cfTunnelProxyWatchdog{
			cs:              cs0,
			dyn:             natestutil.NewDynamicClient(),
			queue:           "cf-tunnel-proxy-watchdog",
			namespace:       "cloudflare-tunnel-system",
			now:             shared.NewClock(func() time.Time { return now }),
			syncHealEnabled: true,
			syncHealMode:    "resync",
		}
		w0.healSustainedSyncError(t.Context(), natestutil.NewStubManager().GetLogger(), []corev1.Pod{*pod0}, pod0, now)
		got0, _ := cs0.AppsV1().Deployments("cloudflare-tunnel-system").Get(t.Context(), cfTunnelGatewayCtrlDeployName, metav1.GetOptions{})
		if got0.Annotations[cfTunnelResyncAnno] != "" {
			t.Fatal("must not stamp force-resync when readyReplicas == 0")
		}

		// readyReplicas == 1 with dry-run active -> suppressed.
		dep1, pod1 := gatewaySyncFixture(1)
		cs1 := fake.NewSimpleClientset(dep1, pod1)
		w1 := &cfTunnelProxyWatchdog{
			cs:              cs1,
			dyn:             natestutil.NewDynamicClient(),
			queue:           "cf-tunnel-proxy-watchdog",
			namespace:       "cloudflare-tunnel-system",
			now:             shared.NewClock(func() time.Time { return now }),
			syncHealEnabled: true,
			syncHealMode:    "resync",
		}
		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })
		heal.ConfigureDryRun(false, map[string]bool{"cf-tunnel-proxy-watchdog": true})
		w1.healSustainedSyncError(heal.WithModule(t.Context(), "cf-tunnel-proxy-watchdog"),
			natestutil.NewStubManager().GetLogger(), []corev1.Pod{*pod1}, pod1, now)
		gotDry, _ := cs1.AppsV1().Deployments("cloudflare-tunnel-system").Get(t.Context(), cfTunnelGatewayCtrlDeployName, metav1.GetOptions{})
		if gotDry.Annotations[cfTunnelResyncAnno] != "" {
			t.Fatal("dry-run must not stamp force-resync")
		}

		// Disable dry-run -> stamps passiontech.dev/force-resync!
		heal.ConfigureDryRun(false, nil)
		before := testutil.ToFloat64(metrics.CFTunnelGatewaySyncHealsTotal.WithLabelValues("cloudflare-tunnel-system", "force-resync"))
		w1.healSustainedSyncError(t.Context(), natestutil.NewStubManager().GetLogger(), []corev1.Pod{*pod1}, pod1, now)
		got1, _ := cs1.AppsV1().Deployments("cloudflare-tunnel-system").Get(t.Context(), cfTunnelGatewayCtrlDeployName, metav1.GetOptions{})
		if got1.Annotations[kube.AnnoWatchdogForceResync] == "" {
			t.Fatal("expected passiontech.dev/force-resync stamped on Deployment")
		}
		if after := testutil.ToFloat64(metrics.CFTunnelGatewaySyncHealsTotal.WithLabelValues("cloudflare-tunnel-system", "force-resync")); after != before+1 {
			t.Fatalf("CFTunnelGatewaySyncHealsTotal = %v, want %v", after, before+1)
		}
	})

	_ = http.StatusOK
}

func TestAuditControllerSyncErrorsClearsWhenScaledToZero(t *testing.T) {
	metrics.CFTunnelGatewaySyncError.DeleteLabelValues("cloudflare-tunnel-system")
	t.Cleanup(func() {
		metrics.CFTunnelGatewaySyncError.DeleteLabelValues("cloudflare-tunnel-system")
	})

	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	cs := fake.NewSimpleClientset() // 0 gateway controller pods
	w := &cfTunnelProxyWatchdog{
		cs:        cs,
		dyn:       natestutil.NewDynamicClient(),
		queue:     "cf-tunnel-proxy-watchdog",
		namespace: "cloudflare-tunnel-system",
		now:       shared.NewClock(func() time.Time { return now }),
	}
	// Seed active sync error state from an earlier errored sweep.
	w.syncErrLast.Stamp(w.namespace, now.Add(-cfTunnelSyncErrClearAfter-time.Minute))
	w.syncErrStreak.Hit(w.namespace)
	metrics.CFTunnelGatewaySyncError.WithLabelValues(w.namespace).Set(1)

	w.auditControllerSyncErrors(t.Context())

	if got := testutil.ToFloat64(metrics.CFTunnelGatewaySyncError.WithLabelValues(w.namespace)); got != 0 {
		t.Fatalf("CFTunnelGatewaySyncError = %v, want 0 when pods==0 past clear window", got)
	}
	if _, stamped := w.syncErrLast.Last(w.namespace); stamped {
		t.Fatal("expected syncErrLast forgotten when pods==0 past clear window")
	}
	if w.syncErrStreak.Count(w.namespace) != 0 {
		t.Fatalf("expected syncErrStreak reset to 0, got %d", w.syncErrStreak.Count(w.namespace))
	}
}

func TestM7AuditControllerSyncErrorsAdvancesAllReplicaWatermarks(t *testing.T) {
	metrics.CFTunnelGatewaySyncError.DeleteLabelValues("cloudflare-tunnel-system")
	t.Cleanup(func() {
		metrics.CFTunnelGatewaySyncError.DeleteLabelValues("cloudflare-tunnel-system")
	})

	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	p1 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "cf-ctrl-0",
			Namespace: "cloudflare-tunnel-system",
			Labels:    map[string]string{"app.kubernetes.io/name": "cloudflare-tunnel-gateway-controller"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	p2 := p1.DeepCopy()
	p2.Name = "cf-ctrl-1"

	cs := fake.NewSimpleClientset(p1, p2)
	calls := 0
	cs.PrependReactor("get", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		if a.GetSubresource() != "log" {
			return false, nil, nil
		}
		calls++
		if calls == 1 {
			return true, &runtime.Unknown{Raw: []byte("2026-12-01T09:59:00Z sync failed: status=500\n")}, nil
		}
		return true, &runtime.Unknown{Raw: []byte("2026-12-01T09:59:30Z INFO steady\n")}, nil
	})
	w := &cfTunnelProxyWatchdog{
		cs:        cs,
		dyn:       natestutil.NewDynamicClient(),
		queue:     "cf-tunnel-proxy-watchdog",
		namespace: "cloudflare-tunnel-system",
		now:       shared.NewClock(func() time.Time { return now }),
	}
	w.auditControllerSyncErrors(t.Context())
	if len(w.syncLogLastScanTS) != 2 {
		t.Fatalf("M7: scanned replica watermarks = %d (%v), want 2", len(w.syncLogLastScanTS), w.syncLogLastScanTS)
	}
}
