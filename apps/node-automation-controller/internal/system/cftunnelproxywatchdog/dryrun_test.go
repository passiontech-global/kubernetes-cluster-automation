// dryrun_test.go — regression coverage for dry-run / self-heal enforcement on
// cftunnelproxywatchdog EndpointSlice resync and Deployment status stall clear.
package cftunnelproxywatchdog

import (
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
)

func TestCFTunnelProxyWatchdogDryRun(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	heal.ConfigureDryRun(false, map[string]bool{"cf-tunnel-proxy-watchdog": true})
	t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })

	pod := proxyPod("proxy-0", false)
	slice := proxySlice("proxy-slice-0")
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:  cfWatchdogTestNS,
			Name:       cfTunnelProxyDeployName,
			Generation: 1,
		},
		Spec: appsv1.DeploymentSpec{Replicas: ptr.To(int32(1))},
		Status: appsv1.DeploymentStatus{
			ObservedGeneration: 1,
			Replicas:           1,
			UpdatedReplicas:    1,
			ReadyReplicas:      1,
			AvailableReplicas:  1,
			Conditions: []appsv1.DeploymentCondition{{
				Type:   appsv1.DeploymentProgressing,
				Status: corev1.ConditionFalse,
				Reason: "ProgressDeadlineExceeded",
			}},
		},
	}

	cs := fake.NewSimpleClientset(pod, slice, dep)
	var patches atomic.Int32
	cs.PrependReactor("patch", "*", func(ktesting.Action) (bool, runtime.Object, error) {
		patches.Add(1)
		return false, nil, nil
	})

	w := &cfTunnelProxyWatchdog{
		cs:        cs,
		namespace: cfWatchdogTestNS,
		queue:     "cf-tunnel-proxy-watchdog",
		now:       shared.NewClock(func() time.Time { return now }),
	}
	ctx := heal.WithModule(t.Context(), "cf-tunnel-proxy-watchdog")
	n, err := w.resyncUnreadyProxies(ctx)
	if err != nil || n != 0 {
		t.Fatalf("resyncUnreadyProxies = (%d, %v), want (0, nil)", n, err)
	}
	cleared, err := w.clearStaleStall(ctx)
	if err != nil || cleared {
		t.Fatalf("clearStaleStall = (%v, %v), want (false, nil)", cleared, err)
	}
	if patches.Load() != 0 {
		t.Fatalf("expected 0 patches under dry-run, got %d", patches.Load())
	}
	if w.lastResync.CooledDown(cfTunnelProxySliceService, cfTunnelResyncCooldown, now) {
		t.Fatal("dry-run must not stamp lastResync cooldown")
	}
	_ = kube.AnnoSelfHeal
}
