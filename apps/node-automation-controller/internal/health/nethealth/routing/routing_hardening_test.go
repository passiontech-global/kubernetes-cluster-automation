package routing

import (
	"errors"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestNetpolEgressLockoutCilium403DoesNotAbortK8sNetworkPolicyAudit(t *testing.T) {
	netpolLockoutGauge.Reset()
	t.Cleanup(netpolLockoutGauge.Reset)

	base := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web-1", UID: "pod-1", Labels: map[string]string{"app": "web"}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	denyNP := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "deny-egress"},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "web"}},
			PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeEgress},
		},
	}
	cs := fake.NewSimpleClientset(pod, denyNP)
	dyn := probetest.OpDyn()
	dyn.PrependReactor("list", "ciliumnetworkpolicies", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "cilium.io", Resource: "ciliumnetworkpolicies"}, "", nil)
	})
	dyn.PrependReactor("list", "ciliumclusterwidenetworkpolicies", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "cilium.io", Resource: "ciliumclusterwidenetworkpolicies"}, "", nil)
	})
	d := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(d, base)

	res := probetest.Drive(t, t.Context(), d, NewNetpolEgressLockoutGuardCheck(d))
	if res.Pass || res.Infra != nil {
		t.Fatalf("Cilium CRD 403 must NOT abort K8s NetworkPolicy audit, got %+v", res)
	}
	if !strings.Contains(res.Why, "NetworkPolicy/deny-egress") {
		t.Fatalf("expected NetworkPolicy/deny-egress finding, got %q", res.Why)
	}
}

func TestCloudCNINATGuardClearsStalePromGaugesWhenNodesScaleToZeroAndNoRefundOnDeleteError(t *testing.T) {
	cloudCNINATDegradedGauge.Reset()
	t.Cleanup(cloudCNINATDegradedGauge.Reset)

	base := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	awsNode := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "eks-w1"},
		Spec:       corev1.NodeSpec{ProviderID: "aws:///us-east-1a/i-1234"},
		Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	promSrv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, "aws_natgateway_error_port_allocation_sum") {
			return []probetest.PromTestSample{{Labels: map[string]string{"nat_gateway_id": "nat-1"}, Value: 5}}
		}
		return nil
	})
	cs := fake.NewSimpleClientset(awsNode)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = promSrv.URL
	d.Prom.HTTP = promSrv.Client()
	probetest.FreezeNow(d, base)
	chk := NewCloudCNINATGuardCheck(d)

	// Sweep 1 emits Cloud NAT degraded gauge.
	if res := probetest.Drive(t, t.Context(), d, chk); res.Pass {
		t.Fatal("expected FAIL for Cloud NAT port allocation error")
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_cloud_cni_nat_degraded", map[string]string{
		"component": cloudCNIComponentCloudNAT, "target": "nat-1", "reason": cloudCNIReasonNATPortAllocError,
	}); !ok || v != 1 {
		t.Fatalf("expected cloud_nat gauge=1, got (%v, %v)", v, ok)
	}

	// Scale Cloud CNI nodes to 0 -> stale PromQL gauge MUST clear instead of carrying forever!
	_ = cs.CoreV1().Nodes().Delete(t.Context(), "eks-w1", metav1.DeleteOptions{})
	probetest.FreezeNow(d, base.Add(5*time.Minute))
	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
		t.Fatalf("expected PASS and cleared stale PromQL gauges when Cloud CNI nodes scale to 0, got %+v", res)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_cloud_cni_nat_degraded", map[string]string{
		"component": cloudCNIComponentCloudNAT, "target": "nat-1", "reason": cloudCNIReasonNATPortAllocError,
	}); ok {
		t.Fatal("stale Cloud NAT gauge must be cleared when Cloud CNI nodes scale to 0")
	}

	// Verify DeleteError does NOT refund TargetBreaker on aws-node bounce.
	t.Setenv(cloudCNIBounceEnv, "true")
	awsPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: metav1.NamespaceSystem, Name: "aws-node-abc", UID: "aws-pod-uid",
			OwnerReferences: []metav1.OwnerReference{{Kind: "DaemonSet", Name: "aws-node", UID: "ds-1", Controller: ptr.To(true)}},
		},
		Spec:   corev1.PodSpec{NodeName: "eks-w1"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	cs2 := fake.NewSimpleClientset(awsNode, awsPod)
	cs2.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("apiserver 500 internal error")
	})
	d2 := probetest.NewDeps(cs2, probetest.OpDyn())
	d2.Policy = heal.NewPolicy()
	d2.Policy.ConfigureTargetBreaker(1, time.Hour)
	probetest.FreezeNow(d2, base)
	chk2 := NewCloudCNINATGuardCheck(d2)
	_ = probetest.Drive(t, t.Context(), d2, chk2)
	probetest.FreezeNow(d2, base.Add(6*time.Minute))
	_ = probetest.Drive(t, t.Context(), d2, chk2)
	targetKey := "kube-system/aws-node/eks-w1"
	if allowed, _ := d2.TryAcquireTarget(t.Context(), CheckNameCloudCNINATGuard, targetKey, base.Add(7*time.Minute)); allowed {
		t.Fatal("DeleteError must NOT refund TargetBreaker — circuit should be open")
	}
}

func TestBGPSelectorPolicyAuditSkipsScaledToZeroStatefulSets(t *testing.T) {
	policySelectorOrphanGauge.Reset()
	t.Cleanup(policySelectorOrphanGauge.Reset)

	base := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "db"}}
	stsZero := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "pg"},
		Spec: appsv1.StatefulSetSpec{
			Replicas: ptr.To(int32(0)),
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "pg"}}},
		},
	}
	np := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "db", Name: "pg-netpol"},
		Spec:       networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "pg"}}},
	}
	cs := fake.NewSimpleClientset(ns, stsZero, np)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(d, base)
	chk := NewBGPSelectorPostureGuard(d)

	_ = probetest.Drive(t, t.Context(), d, chk)
	probetest.FreezeNow(d, base.Add(40*time.Minute))
	res := probetest.Drive(t, t.Context(), d, chk)
	if !res.Pass {
		t.Fatalf("NetworkPolicy selecting scaled-to-zero StatefulSet must not be flagged as orphan, got %+v", res)
	}
}

func TestKubeProxyNFTAudit131765AndSyncDuration10sWarn(t *testing.T) {
	kubeProxyLBExternalIPLocalRiskGauge.Reset()
	kubeProxySyncDurationWarnGauge.Reset()
	kubeProxyNFTCommentRiskGauge.Reset()
	kubeProxySyncDegradedGauge.Reset()
	t.Cleanup(func() {
		kubeProxyLBExternalIPLocalRiskGauge.Reset()
		kubeProxySyncDurationWarnGauge.Reset()
		kubeProxyNFTCommentRiskGauge.Reset()
		kubeProxySyncDegradedGauge.Reset()
	})

	base := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	kpPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kube-proxy-abc", Labels: map[string]string{"k8s-app": "kube-proxy"}},
		Spec:       corev1.PodSpec{NodeName: "w1"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}
	svc131765 := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod", Name: "edge-lb", UID: "svc-lb"},
		Spec: corev1.ServiceSpec{
			Type:                  corev1.ServiceTypeLoadBalancer,
			ExternalTrafficPolicy: corev1.ServiceExternalTrafficPolicyLocal,
			ExternalIPs:           []string{"203.0.113.10"},
		},
	}
	promSrv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if q == kubeProxySyncDurationWarnQuery {
			return []probetest.PromTestSample{{Labels: map[string]string{"node": "w1"}, Value: 14.5}}
		}
		return nil
	})
	cs := fake.NewSimpleClientset(kpPod, svc131765)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Cfg.HTTPContent.URL = promSrv.URL
	d.Prom.HTTP = promSrv.Client()
	probetest.FreezeNow(d, base)

	res := probetest.Drive(t, t.Context(), d, NewKubeProxySyncGuardCheck(d))
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL for #131765 posture + >10s duration warn, got %+v", res)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_kube_proxy_lb_externalip_local_risk", map[string]string{
		"namespace": "prod", "service": "edge-lb",
	}); !ok || v != 1 {
		t.Fatalf("expected lb_externalip_local_risk=1, got (%v, %v)", v, ok)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_kube_proxy_sync_duration_warn", map[string]string{
		"node": "w1",
	}); !ok || v != 1 {
		t.Fatalf("expected sync_duration_warn=1, got (%v, %v)", v, ok)
	}
}
