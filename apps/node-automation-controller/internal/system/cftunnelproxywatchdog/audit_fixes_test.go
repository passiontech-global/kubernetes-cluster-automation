package cftunnelproxywatchdog

import (
	"fmt"
	"testing"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestH33ClearStaleStallRequiresFullRolloutConvergence(t *testing.T) {
	dep := proxyDeploy([]appsv1.DeploymentCondition{{
		Type:   appsv1.DeploymentProgressing,
		Status: corev1.ConditionFalse,
		Reason: "ProgressDeadlineExceeded",
	}})
	// Surge rollout stalled: old pod keeps ReadyReplicas == desired(1), while
	// Replicas == 2 (broken surge pod) or UpdatedReplicas == 0!
	dep.Spec.Replicas = ptr.To(int32(1))
	dep.Status.Replicas = 2
	dep.Status.UpdatedReplicas = 0
	dep.Status.ReadyReplicas = 1
	dep.Status.AvailableReplicas = 1

	cs := fake.NewSimpleClientset(dep)
	w := &cfTunnelProxyWatchdog{cs: cs, namespace: cfWatchdogTestNS}
	cleared, err := w.clearStaleStall(t.Context())
	if err != nil {
		t.Fatalf("clearStaleStall: %v", err)
	}
	if cleared {
		t.Fatal("clearStaleStall stripped ProgressDeadlineExceeded during stalled surge rollout (Replicas=2, UpdatedReplicas=0)")
	}
}

func TestH33SyncErrWatermarkAndCleanSweepStreakReset(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	testutil.CleanupMetric(t, metrics.CFTunnelGatewaySyncError, cfWatchdogTestNS)

	pod := gatewayCtrlPod("cf-gw-ctrl-0")
	logText := fmt.Sprintf("%s failed to update tunnel configuration\n%s healthy tick\n",
		now.Add(-2*time.Minute).Format(time.RFC3339),
		now.Format(time.RFC3339))
	cs := fake.NewSimpleClientset(pod)
	cs.PrependReactor("get", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		if a.GetSubresource() != "log" {
			return false, nil, nil
		}
		return true, &runtime.Unknown{Raw: []byte(logText)}, nil
	})
	curNow := now
	w := &cfTunnelProxyWatchdog{
		cs:        cs,
		queue:     "cf-tunnel-proxy-watchdog",
		namespace: cfWatchdogTestNS,
		now:       shared.NewClock(func() time.Time { return curNow }),
	}

	// Sweep 1 hits streak=1.
	w.auditControllerSyncErrors(t.Context())
	if got := w.syncErrStreak.Count(cfWatchdogTestNS); got != 1 {
		t.Fatalf("sweep 1 streak = %d, want 1", got)
	}

	// Sweep 2 at T0+4m (inside 5m clear cooldown) still sees only the old line
	// inside the 300s tail: watermark must ignore old line AND clean sweep must
	// reset syncErrStreak even inside the 5m gauge-clear window!
	curNow = now.Add(4 * time.Minute)
	w.auditControllerSyncErrors(t.Context())
	if got := w.syncErrStreak.Count(cfWatchdogTestNS); got != 0 {
		t.Fatalf("clean sweep inside 5m clear window left syncErrStreak = %d, want 0", got)
	}
}

func TestH34GatewaySyncEvictHonorsParentDeploymentSelfHeal(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	dep, pod := gatewaySyncFixture(1)
	dep.Annotations = map[string]string{kube.AnnoSelfHeal: "audit"}
	cs := fake.NewSimpleClientset(dep, pod)
	testutil.EmulateEviction(cs)
	w := &cfTunnelProxyWatchdog{
		cs:              cs,
		dyn:             testutil.NewDynamicClient(),
		queue:           "cf-tunnel-proxy-watchdog",
		namespace:       dep.Namespace,
		now:             shared.NewClock(func() time.Time { return now }),
		syncHealEnabled: true,
		syncHealMode:    "evict",
	}
	w.healSustainedSyncError(t.Context(), logr.Discard(), []corev1.Pod{*pod}, pod, now)
	if !testutil.PodExists(t, cs, pod.Namespace, pod.Name) {
		t.Fatal("parent gateway controller Deployment self-heal=audit must suppress child pod eviction")
	}
}

func TestL15TerminatingProxyPodDoesNotTriggerResync(t *testing.T) {
	now := metav1.Now()
	p := proxyPod("proxy-terminating", false)
	p.DeletionTimestamp = &now
	slice := proxySlice("proxy-headless-abc")
	cs := fake.NewSimpleClientset(p, slice)
	w := &cfTunnelProxyWatchdog{cs: cs, namespace: cfWatchdogTestNS}
	n, err := w.resyncUnreadyProxies(t.Context())
	if err != nil {
		t.Fatalf("resyncUnreadyProxies: %v", err)
	}
	if n != 0 {
		t.Fatalf("resynced %d slices for Terminating proxy pod, want 0", n)
	}
}
