// autoscaler_karpenter_drift_throttle_test.go — unit tests for Wave 19 #14:
//  1. HeavyCadence karpenter.sh/v1 NodePool spec.disruption.budgets posture
//     audit (missing or >25% without passiontech.dev/karpenter-budget-exempt).
//  2. Concurrent active Drift wave storm (> max(2, 20% of Ready workers))
//     with strictly observe-only posture (ZERO NodePool patches).
//  3. Cross-component Cloud API throttling detector (Karpenter PromQL,
//     AWS CCM PromQL, and CSI FailedAttachVolume / CCM SyncLoadBalancerFailed
//     throttling Events -> node_automation_cloud_api_throttled).
package autoscaler

import (
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestAutoscalerKarpenterDisruptionBudgetsDriftWaveAndCloudThrottling(t *testing.T) {
	nodeClaimDisruptionBudgetRiskGauge.Reset()
	nodeClaimDriftWaveStormGauge.Reset()
	nodeClaimCloudAPIThrottledGauge.Reset()
	t.Cleanup(func() {
		nodeClaimDisruptionBudgetRiskGauge.Reset()
		nodeClaimDriftWaveStormGauge.Reset()
		nodeClaimCloudAPIThrottledGauge.Reset()
	})

	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	// 1. NodePools: missing budgets, unbounded 50% budget, exempt, and safe 10% budget.
	npMissing := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "karpenter.sh/v1",
		"kind":       "NodePool",
		"metadata":   map[string]any{"name": "np-missing", "uid": "np-1"},
		"spec":       map[string]any{},
	}}
	npWide := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "karpenter.sh/v1",
		"kind":       "NodePool",
		"metadata":   map[string]any{"name": "np-wide", "uid": "np-2"},
		"spec": map[string]any{
			"disruption": map[string]any{
				"budgets": []any{map[string]any{"nodes": "50%"}},
			},
		},
	}}
	npExempt := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "karpenter.sh/v1",
		"kind":       "NodePool",
		"metadata": map[string]any{
			"name":        "np-exempt",
			"annotations": map[string]any{nodeClaimAnnoBudgetExempt: "true"},
		},
		"spec": map[string]any{},
	}}
	npSafe := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "karpenter.sh/v1",
		"kind":       "NodePool",
		"metadata":   map[string]any{"name": "np-safe"},
		"spec": map[string]any{
			"disruption": map[string]any{
				"budgets": []any{map[string]any{"nodes": "10%"}},
			},
		},
	}}

	// 2. 10 Ready workers -> 20% = 2, max(2, 2) = 2. Create 3 actively drifting NodeClaims -> storm!
	var k8sObjs []runtime.Object
	for i := range 10 {
		k8sObjs = append(k8sObjs, &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("w-%d", i)},
			Spec:       corev1.NodeSpec{ProviderID: fmt.Sprintf("aws:///us-east-1a/i-%06d", i)},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
			},
		})
	}
	makeDriftingClaim := func(name string, deleting bool) *unstructured.Unstructured {
		conds := []any{
			map[string]any{"type": "Ready", "status": "True"},
			map[string]any{"type": "Drifted", "status": "True", "lastTransitionTime": base.Add(-2 * time.Minute).Format(time.RFC3339)},
		}
		meta := map[string]any{"name": name, "uid": "uid-" + name}
		if deleting {
			meta["deletionTimestamp"] = base.Add(-1 * time.Minute).Format(time.RFC3339)
		} else {
			conds = append(conds, map[string]any{"type": "Disrupting", "status": "True"})
		}
		return &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "karpenter.sh/v1",
			"kind":       "NodeClaim",
			"metadata":   meta,
			"status":     map[string]any{"conditions": conds},
		}}
	}
	nc1 := makeDriftingClaim("nc-drift-1", true)
	nc2 := makeDriftingClaim("nc-drift-2", false)
	nc3 := makeDriftingClaim("nc-drift-3", false)

	// 3. CSI & CCM throttling Events within 15m.
	k8sObjs = append(k8sObjs,
		&corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: "db", Name: "ev-csi-throttle"},
			Type:           corev1.EventTypeWarning,
			Reason:         "FailedAttachVolume",
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "db", Name: "pg-0"},
			Message:        "AttachVolume.Attach failed: RequestLimitExceeded: Request limit exceeded",
			LastTimestamp:  metav1.NewTime(base.Add(-3 * time.Minute)),
		},
		&corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: "apps", Name: "ev-ccm-throttle"},
			Type:           corev1.EventTypeWarning,
			Reason:         "SyncLoadBalancerFailed",
			InvolvedObject: corev1.ObjectReference{Kind: "Service", Namespace: "apps", Name: "api-lb"},
			Message:        "Error syncing load balancer: Throttling: Rate exceeded (status code: 429)",
			LastTimestamp:  metav1.NewTime(base.Add(-2 * time.Minute)),
		},
	)

	// 4. PromQL Karpenter & AWS CCM throttling samples.
	srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		switch {
		case strings.Contains(q, "karpenter_cloudprovider_errors_total"):
			return []probetest.PromTestSample{{Labels: map[string]string{"error": "RequestLimitExceeded"}, Value: 12}}
		case strings.Contains(q, "cloudprovider_aws_api_request_errors"):
			return []probetest.PromTestSample{{Labels: map[string]string{"operation": "DescribeInstances"}, Value: 7}}
		default:
			return nil
		}
	})

	kinds := testutil.DynListKinds()
	kinds[nodeClaimGVRNodePool] = "NodePoolList"
	kinds[k8smeta.GVRKarpenterNodeClaim] = "NodeClaimList"
	dyn := testutil.NewFakeDyn(kinds, npMissing, npWide, npExempt, npSafe, nc1, nc2, nc3)
	cs := fake.NewSimpleClientset(k8sObjs...)

	p := probetest.NewDeps(cs, dyn)
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	probetest.FreezeNow(p, base)

	res := probetest.Drive(t, t.Context(), p, NewAutoscalerNodeClaimGuard(p))
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL on drift wave storm & cloud API throttling, got %+v", res)
	}

	// Verify NodePool disruption budget posture gauges.
	for _, want := range []struct{ np, reason string }{
		{"np-missing", nodeClaimReasonMissingBudgets},
		{"np-wide", nodeClaimReasonUnboundedBudget},
	} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_karpenter_disruption_budget_risk", map[string]string{
			"nodepool": want.np, "reason": want.reason,
		}); !ok || v != 1 {
			t.Fatalf("expected disruption budget risk=1 for %+v, got (%v, %v)", want, v, ok)
		}
	}
	for _, cleanNP := range []string{"np-exempt", "np-safe"} {
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_karpenter_disruption_budget_risk", map[string]string{
			"nodepool": cleanNP,
		}); ok {
			t.Fatalf("expected no disruption budget risk for %s", cleanNP)
		}
	}

	// Verify Drift wave storm gauge.
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_karpenter_drift_wave_storm", map[string]string{
		"reason": nodeClaimReasonDriftWaveStorm,
	}); !ok || v != 1 {
		t.Fatalf("expected karpenter_drift_wave_storm=1, got (%v, %v)", v, ok)
	}

	// Verify all 4 cross-component Cloud API throttling series.
	for _, want := range []struct{ component, reason string }{
		{"karpenter", "cloudprovider_throttled"},
		{"aws-ccm", "api_request_errors"},
		{"csi", "failed_attach_volume_throttled"},
		{"ccm", "sync_loadbalancer_failed_throttled"},
	} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_cloud_api_throttled", map[string]string{
			"component": want.component, "reason": want.reason,
		}); !ok || v != 1 {
			t.Fatalf("expected cloud_api_throttled=1 for %+v, got (%v, %v)", want, v, ok)
		}
	}

	// Strictly observe-only: NEVER patch NodePools!
	for _, act := range dyn.Actions() {
		if act.GetVerb() == "patch" || act.GetVerb() == "update" || act.GetVerb() == "delete" {
			t.Fatalf("MUST stay strictly observe-only (no NodePool patches), got %s on %s", act.GetVerb(), act.GetResource().Resource)
		}
	}
}
