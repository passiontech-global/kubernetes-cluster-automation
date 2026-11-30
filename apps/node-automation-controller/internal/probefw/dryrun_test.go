package probefw

import (
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
)

func TestDryRunEnforcementInProbefw(t *testing.T) {
	t.Cleanup(func() {
		heal.ConfigureDryRun(false, nil)
	})
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	t.Run("DeletePodHeal honors NODE_AUTOMATION_DRY_RUN_MODULES and emits metric+event", func(t *testing.T) {
		heal.ConfigureDryRun(false, map[string]bool{"dryrun-test-check": true})
		pod := ownedPod("apps", "app-1", "u1", true, false)
		sibling := ownedPod("apps", "app-2", "u2", true, false)
		cs := fake.NewSimpleClientset(&pod, &sibling)
		d := NewDeps("cluster-health-probes", cs, testhelp.NewDynamicClient(), nil, Config{})

		before := testutil.ToFloat64(metrics.DryRunActionsTotal.WithLabelValues("dryrun-test-check", "delete-pod"))
		d.SafePodDelete(t.Context(), logr.Discard(), "dryrun-test-check", &pod,
			ReadyByOwner([]corev1.Pod{pod, sibling}), 1, time.Hour, now)

		if _, err := cs.CoreV1().Pods("apps").Get(t.Context(), "app-1", metav1.GetOptions{}); err != nil {
			t.Fatalf("pod deleted under dry-run: %v", err)
		}
		after := testutil.ToFloat64(metrics.DryRunActionsTotal.WithLabelValues("dryrun-test-check", "delete-pod"))
		if after != before+1 {
			t.Fatalf("DryRunActionsTotal = %v, want %v", after, before+1)
		}
		evs, err := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
		if err != nil || len(evs.Items) != 1 {
			t.Fatalf("events = %d (err=%v), want 1", len(evs.Items), err)
		}
	})

	t.Run("BounceOperatorPod honors passiontech.dev/self-heal=audit on pod", func(t *testing.T) {
		heal.ConfigureDryRun(false, nil)
		pod := ownedPod("ops", "op-1", "u3", true, false)
		pod.Annotations = map[string]string{kube.AnnoSelfHeal: "audit"}
		cs := fake.NewSimpleClientset(&pod)
		d := NewDeps("cluster-health-probes", cs, testhelp.NewDynamicClient(), nil, Config{})
		var ledger state.CooldownSet

		before := testutil.ToFloat64(metrics.DryRunActionsTotal.WithLabelValues("op-bounce-audit", "delete-pod"))
		deleted := d.BounceOperatorPod(t.Context(), logr.Discard(), "op-bounce-audit", "ops",
			nil, &ledger, "op", time.Hour, now)
		if deleted != 0 {
			t.Fatalf("BounceOperatorPod deleted = %d, want 0 under self-heal=audit", deleted)
		}
		if _, err := cs.CoreV1().Pods("ops").Get(t.Context(), "op-1", metav1.GetOptions{}); err != nil {
			t.Fatalf("pod deleted under self-heal=audit: %v", err)
		}
		after := testutil.ToFloat64(metrics.DryRunActionsTotal.WithLabelValues("op-bounce-audit", "delete-pod"))
		if after != before+1 {
			t.Fatalf("DryRunActionsTotal = %v, want %v", after, before+1)
		}
	})
}
