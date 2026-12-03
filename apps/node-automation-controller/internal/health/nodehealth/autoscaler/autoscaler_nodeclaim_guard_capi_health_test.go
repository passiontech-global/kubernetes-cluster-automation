package autoscaler

import (
	"errors"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestAutoscalerNodeClaimGuard_CAPIControlHealth(t *testing.T) {
	t.Cleanup(func() { capiControlDegradedGauge.Reset() })
	base := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	t.Run("detects MHC RemediationAllowed=False >=15m and KCP unready/rollout >=30m (detect-only)", func(t *testing.T) {
		capiControlDegradedGauge.Reset()

		mhcBlocked := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "cluster.x-k8s.io/v1beta1",
			"kind":       "MachineHealthCheck",
			"metadata":   map[string]any{"namespace": "capi", "name": "workers-mhc", "uid": "mhc-u1"},
			"status": map[string]any{
				"conditions": []any{map[string]any{
					"type":               "RemediationAllowed",
					"status":             "False",
					"reason":             "TooManyUnhealthy",
					"message":            "Remediation is blocked because unhealthy machines exceed maxUnhealthy",
					"lastTransitionTime": base.Add(-20 * time.Minute).UTC().Format(time.RFC3339),
				}},
			},
		}}
		mhcFresh := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "cluster.x-k8s.io/v1beta1",
			"kind":       "MachineHealthCheck",
			"metadata":   map[string]any{"namespace": "capi", "name": "workers-mhc-fresh", "uid": "mhc-u2"},
			"status": map[string]any{
				"conditions": []any{map[string]any{
					"type":               "RemediationAllowed",
					"status":             "False",
					"lastTransitionTime": base.Add(-5 * time.Minute).UTC().Format(time.RFC3339),
				}},
			},
		}}
		kcpUnready := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "controlplane.cluster.x-k8s.io/v1beta1",
			"kind":       "KubeadmControlPlane",
			"metadata":   map[string]any{"namespace": "capi", "name": "cp-unready", "uid": "kcp-u1"},
			"spec":       map[string]any{"replicas": int64(3)},
			"status": map[string]any{
				"readyReplicas":   int64(2),
				"updatedReplicas": int64(3),
				"conditions": []any{map[string]any{
					"type":               "Ready",
					"status":             "False",
					"lastTransitionTime": base.Add(-35 * time.Minute).UTC().Format(time.RFC3339),
				}},
			},
		}}
		kcpRollout := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "controlplane.cluster.x-k8s.io/v1beta1",
			"kind":       "KubeadmControlPlane",
			"metadata":   map[string]any{"namespace": "capi", "name": "cp-rollout", "uid": "kcp-u2"},
			"spec":       map[string]any{"replicas": int64(3)},
			"status": map[string]any{
				"readyReplicas":   int64(3),
				"updatedReplicas": int64(1),
				"conditions": []any{map[string]any{
					"type":               "Ready",
					"status":             "False",
					"lastTransitionTime": base.Add(-40 * time.Minute).UTC().Format(time.RFC3339),
				}},
			},
		}}
		kcpHealthy := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "controlplane.cluster.x-k8s.io/v1beta1",
			"kind":       "KubeadmControlPlane",
			"metadata":   map[string]any{"namespace": "capi", "name": "cp-healthy", "uid": "kcp-u3"},
			"spec":       map[string]any{"replicas": int64(3)},
			"status": map[string]any{
				"readyReplicas":   int64(3),
				"updatedReplicas": int64(3),
			},
		}}

		kinds := testutil.DynListKinds()
		kinds[k8smeta.GVRCAPIMachineHealthCheck] = "MachineHealthCheckList"
		kinds[k8smeta.GVRKubeadmControlPlane] = "KubeadmControlPlaneList"
		dyn := testutil.NewFakeDyn(kinds, mhcBlocked, mhcFresh, kcpUnready, kcpRollout, kcpHealthy)
		cs := fake.NewSimpleClientset()

		p := probetest.NewDeps(cs, dyn)
		chkPNodeClaimGuardCheck := NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPNodeClaimGuardCheck
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatalf("expected FAIL for blocked MHC and degraded KCPs, got %+v", res)
		}
		if g := probetest.FindMetric(t, "node_automation_capi_control_degraded",
			map[string]string{"kind": "MachineHealthCheck", "namespace": "capi", "name": "workers-mhc", "reason": capiReasonMHCBlocked}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("expected MHC blocked gauge=1, got %v", g)
		}
		if g := probetest.FindMetric(t, "node_automation_capi_control_degraded",
			map[string]string{"kind": "MachineHealthCheck", "namespace": "capi", "name": "workers-mhc-fresh", "reason": capiReasonMHCBlocked}); g != nil {
			t.Fatalf("fresh <15m MHC should not be flagged, got %v", g)
		}
		if g := probetest.FindMetric(t, "node_automation_capi_control_degraded",
			map[string]string{"kind": "KubeadmControlPlane", "namespace": "capi", "name": "cp-unready", "reason": capiReasonKCPUnready}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("expected KCP unready gauge=1, got %v", g)
		}
		if g := probetest.FindMetric(t, "node_automation_capi_control_degraded",
			map[string]string{"kind": "KubeadmControlPlane", "namespace": "capi", "name": "cp-rollout", "reason": capiReasonKCPNotUpdated}); g == nil || g.GetGauge().GetValue() != 1 {
			t.Fatalf("expected KCP rollout gauge=1, got %v", g)
		}
		if len(dyn.Actions()) == 0 {
			t.Fatal("expected read actions")
		}
		for _, a := range dyn.Actions() {
			if a.GetVerb() != "list" && a.GetVerb() != "get" {
				t.Fatalf("detect-only CAPI control guard performed mutating verb %s on %s", a.GetVerb(), a.GetResource().Resource)
			}
		}
	})

	t.Run("CarryPred isolates resolved MHC from KCP 403", func(t *testing.T) {
		capiControlDegradedGauge.Reset()

		mhcBlocked := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "cluster.x-k8s.io/v1beta1",
			"kind":       "MachineHealthCheck",
			"metadata":   map[string]any{"namespace": "capi", "name": "workers-mhc", "uid": "mhc-iso"},
			"status": map[string]any{
				"conditions": []any{map[string]any{
					"type":               "RemediationAllowed",
					"status":             "False",
					"reason":             "TooManyUnhealthy",
					"lastTransitionTime": base.Add(-20 * time.Minute).UTC().Format(time.RFC3339),
				}},
			},
		}}
		kcpHealthy := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "controlplane.cluster.x-k8s.io/v1beta1",
			"kind":       "KubeadmControlPlane",
			"metadata":   map[string]any{"namespace": "capi", "name": "cp-ok", "uid": "kcp-ok"},
			"spec":       map[string]any{"replicas": int64(3)},
			"status":     map[string]any{"readyReplicas": int64(3), "updatedReplicas": int64(3)},
		}}
		dyn := testutil.NewFakeDyn(testutil.DynListKinds(), mhcBlocked, kcpHealthy)
		var denyKCP bool
		dyn.PrependReactor("list", "kubeadmcontrolplanes", func(ktesting.Action) (bool, runtime.Object, error) {
			if denyKCP {
				return true, nil, apierrors.NewForbidden(k8smeta.GVRKubeadmControlPlane.GroupResource(), "", errors.New("forbidden"))
			}
			return false, nil, nil
		})

		p := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
		chkPNodeClaimGuardCheck := NewAutoscalerNodeClaimGuard(p).(*nodeClaimGuardCheck)
		probetest.FreezeNow(p, base)
		chk := chkPNodeClaimGuardCheck
		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatal("sweep 1 expected FAIL for blocked MHC")
		}
		if got := promtestutil.ToFloat64(capiControlDegradedGauge.WithLabelValues("MachineHealthCheck", "capi", "workers-mhc", capiReasonMHCBlocked)); got != 1 {
			t.Fatalf("sweep 1 expected MHC gauge=1, got %v", got)
		}

		// Sweep 2: MHC recovers while KCP returns 403 -> resolved MHC tuple must clear.
		if err := dyn.Tracker().Delete(k8smeta.GVRCAPIMachineHealthCheck, "capi", "workers-mhc"); err != nil {
			t.Fatalf("delete mhc: %v", err)
		}
		denyKCP = true
		res2 := probetest.Drive(t, t.Context(), p, chk)
		if !res2.Pass {
			t.Fatalf("sweep 2 expected PASS when MHC resolved and KCP 403s, got %+v", res2)
		}
		if got := promtestutil.ToFloat64(capiControlDegradedGauge.WithLabelValues("MachineHealthCheck", "capi", "workers-mhc", capiReasonMHCBlocked)); got != 0 {
			t.Fatalf("expected resolved MHC gauge cleared (0), got %v", got)
		}
	})
}
