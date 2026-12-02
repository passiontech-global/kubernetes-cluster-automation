package nethealth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func makeAWSNodePod(name, nodeName string, ready bool) *corev1.Pod {
	condStatus := corev1.ConditionFalse
	if ready {
		condStatus = corev1.ConditionTrue
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: metav1.NamespaceSystem,
			Name:      name,
			UID:       types.UID("uid-" + name),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: appsv1.SchemeGroupVersion.String(),
				Kind:       "DaemonSet",
				Name:       cloudCNIComponentAWSNode,
				Controller: ptr.To(true),
			}},
		},
		Spec: corev1.PodSpec{NodeName: nodeName},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			Conditions: []corev1.PodCondition{{
				Type:   corev1.PodReady,
				Status: condStatus,
			}},
		},
	}
}

func cloudCNIPromServer(t *testing.T, fn func(query string) []map[string]any) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res := fn(r.FormValue("query"))
		if res == nil {
			res = []map[string]any{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data": map[string]any{
				"resultType": "vector",
				"result":     res,
			},
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCloudCNINATGuardCleanNoOp(t *testing.T) {
	cs := fake.NewSimpleClientset(
		testutil.Node("w1", corev1.ConditionTrue, nil),
		makeAWSNodePod("aws-node-w1", "w1", true),
	)
	p := probetest.NewCheckProber(cs, probetest.OpDyn(), NewCloudCNINATGuardCheck)
	p.Deps.Cfg.HTTPContent.URL = ""
	res := probetest.MustCheck[*cloudCNINATGuardCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps))
	if !res.Pass {
		t.Fatalf("healthy aws-node pod must pass: %+v", res)
	}
}

func TestCloudCNINATGuardBouncesWedgedAWSNodePod(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	node := testutil.Node("w1", corev1.ConditionTrue, nil)
	pod := makeAWSNodePod("aws-node-w1", "w1", false)
	cs := fake.NewSimpleClientset(node, pod)

	p := probetest.NewCheckProber(cs, probetest.OpDyn(), NewCloudCNINATGuardCheck)
	p.Deps.Cfg.HTTPContent.URL = ""
	p.Deps.Now = func() time.Time { return now }
	chk := probetest.MustCheck[*cloudCNINATGuardCheck](t, p)

	// Sweep 1: arms persistence, must pass.
	if res := chk.Run(probetest.SweepCtx(ctx, p.Deps)); !res.Pass {
		t.Fatalf("first unready sweep must pass: %+v", res)
	}

	// Sweep 2 (+6m) dry-run: fails check, does not delete.
	now = now.Add(6 * time.Minute)
	dryCtx := heal.WithForceDryRun(probetest.SweepCtx(ctx, p.Deps))
	if res := chk.Run(dryCtx); res.Pass {
		t.Fatal("sustained unready aws-node must fail check")
	}
	if _, err := cs.CoreV1().Pods(metav1.NamespaceSystem).Get(ctx, pod.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("dry-run deleted pod unexpectedly: %v", err)
	}

	// Sweep 3 live: deletes pod and emits gauge.
	if res := chk.Run(probetest.SweepCtx(ctx, p.Deps)); res.Pass {
		t.Fatal("expected fail on sustained unready aws-node")
	}
	if _, err := cs.CoreV1().Pods(metav1.NamespaceSystem).Get(ctx, pod.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected aws-node pod delete, err=%v", err)
	}
	if got := promtestutil.ToFloat64(cloudCNINATDegradedGauge.WithLabelValues(cloudCNIComponentAWSNode, "w1", cloudCNIReasonPodUnready)); got != 1 {
		t.Fatalf("gauge = %v, want 1", got)
	}
}

func TestCloudCNINATGuardSubnetEventReapsTerminalPodsAndTaintsByDefault(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	worker := testutil.Node("w1", corev1.ConditionTrue, nil)
	cp := testutil.Node("cp1", corev1.ConditionTrue, nil)
	cp.Labels = map[string]string{"node-role.kubernetes.io/control-plane": ""}

	termPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "done-job", UID: "uid-done"},
		Spec:       corev1.PodSpec{NodeName: "w1"},
		Status:     corev1.PodStatus{Phase: corev1.PodSucceeded},
	}
	ev := &corev1.Event{
		ObjectMeta:     metav1.ObjectMeta{Namespace: "default", Name: "ipam-ev"},
		Reason:         "FailedCreatePodSandBox",
		Message:        "rpc error: code = Unknown desc = failed to set up sandbox: InsufficientFreeAddressesInSubnet",
		LastTimestamp:  metav1.NewTime(now.Add(-2 * time.Minute)),
		Source:         corev1.EventSource{Host: "w1"},
		InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "default", Name: "pending-app"},
	}

	cs := fake.NewSimpleClientset(worker, cp, termPod, ev)
	p := probetest.NewCheckProber(cs, probetest.OpDyn(), NewCloudCNINATGuardCheck)
	p.Deps.Cfg.HTTPContent.URL = ""
	p.Deps.Now = func() time.Time { return now }
	chk := probetest.MustCheck[*cloudCNINATGuardCheck](t, p)
	if !chk.taintEnabled {
		t.Fatalf("expected %s default true", cloudCNITaintEnv)
	}

	res := chk.Run(probetest.SweepCtx(ctx, p.Deps))
	if res.Pass {
		t.Fatal("subnet exhaustion event must fail check")
	}
	if _, err := cs.CoreV1().Pods("default").Get(ctx, termPod.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected terminal pod reaped, err=%v", err)
	}
	gotW1, _ := cs.CoreV1().Nodes().Get(ctx, "w1", metav1.GetOptions{})
	var hasPrefer bool
	for _, tt := range gotW1.Spec.Taints {
		if tt.Key == cloudCNITaintKey && tt.Effect == corev1.TaintEffectPreferNoSchedule {
			hasPrefer = true
		}
	}
	if !hasPrefer {
		t.Fatalf("expected PreferNoSchedule taint %q on w1, got %+v", cloudCNITaintKey, gotW1.Spec.Taints)
	}

	// Once event clears (even if taintEnabled flipped false), taint must be removed.
	_ = cs.CoreV1().Events("default").Delete(ctx, ev.Name, metav1.DeleteOptions{})
	chk.taintEnabled = false
	res2 := chk.Run(probetest.SweepCtx(ctx, p.Deps))
	if !res2.Pass {
		t.Fatalf("recovered cluster must pass: %+v", res2)
	}
	gotW1After, _ := cs.CoreV1().Nodes().Get(ctx, "w1", metav1.GetOptions{})
	for _, tt := range gotW1After.Spec.Taints {
		if tt.Key == cloudCNITaintKey {
			t.Fatalf("expected taint %q removed after recovery", cloudCNITaintKey)
		}
	}

	// Explicit opt-out via "false" skips tainting during subnet IP exhaustion.
	t.Setenv(cloudCNITaintEnv, "false")
	csOptOut := fake.NewSimpleClientset(worker, cp, ev)
	pOptOut := probetest.NewCheckProber(csOptOut, probetest.OpDyn(), NewCloudCNINATGuardCheck)
	pOptOut.Deps.Cfg.HTTPContent.URL = ""
	pOptOut.Deps.Now = func() time.Time { return now }
	chkOptOut := probetest.MustCheck[*cloudCNINATGuardCheck](t, pOptOut)
	if chkOptOut.taintEnabled {
		t.Fatalf("expected taintEnabled=false when %s=false", cloudCNITaintEnv)
	}
	resOptOut := chkOptOut.Run(probetest.SweepCtx(ctx, pOptOut.Deps))
	if resOptOut.Pass {
		t.Fatal("subnet exhaustion event must fail check even when taint opted out")
	}
	gotW1OptOut, _ := csOptOut.CoreV1().Nodes().Get(ctx, "w1", metav1.GetOptions{})
	for _, tt := range gotW1OptOut.Spec.Taints {
		if tt.Key == cloudCNITaintKey {
			t.Fatalf("unexpected taint %q when %s=false", cloudCNITaintKey, cloudCNITaintEnv)
		}
	}
}

func TestCloudCNINATGuardPromQLIPAMAndNAT(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	srv := cloudCNIPromServer(t, func(q string) []map[string]any {
		switch q {
		case cloudCNIAssignedIPsPromQL:
			return []map[string]any{{"metric": map[string]any{"node": "w1"}, "value": []any{float64(now.Unix()), "29"}}}
		case cloudCNITotalIPsPromQL:
			return []map[string]any{{"metric": map[string]any{"node": "w1"}, "value": []any{float64(now.Unix()), "30"}}}
		case cloudCNIAWSNATPromQL:
			return []map[string]any{{"metric": map[string]any{"nat_gateway_id": "nat-123"}, "value": []any{float64(now.Unix()), "4"}}}
		case cloudCNIGCPNATPromQL:
			return []map[string]any{{"metric": map[string]any{"gateway_name": "gcp-nat-1"}, "value": []any{float64(now.Unix()), "2"}}}
		default:
			return nil
		}
	})

	cs := fake.NewSimpleClientset(
		testutil.Node("w1", corev1.ConditionTrue, nil),
		makeAWSNodePod("aws-node-w1", "w1", true),
	)
	p := probetest.NewCheckProber(cs, probetest.OpDyn(), NewCloudCNINATGuardCheck)
	p.Deps.Now = func() time.Time { return now }
	p.Deps.Cfg.HTTPContent.URL = srv.URL

	res := probetest.MustCheck[*cloudCNINATGuardCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps))
	if res.Pass {
		t.Fatal("high IPAM utilization + Cloud NAT errors must fail check")
	}
	if got := promtestutil.ToFloat64(cloudCNINATDegradedGauge.WithLabelValues(cloudCNIComponentAWSNode, "w1", cloudCNIReasonIPAMHighUtil)); got != 1 {
		t.Fatalf("ipam util gauge = %v, want 1", got)
	}
	if got := promtestutil.ToFloat64(cloudCNINATDegradedGauge.WithLabelValues(cloudCNIComponentCloudNAT, "nat-123", cloudCNIReasonNATPortAllocError)); got != 1 {
		t.Fatalf("aws nat gauge = %v, want 1", got)
	}
	if got := promtestutil.ToFloat64(cloudCNINATDegradedGauge.WithLabelValues(cloudCNIComponentCloudNAT, "gcp-nat-1", cloudCNIReasonNATDroppedPackets)); got != 1 {
		t.Fatalf("gcp nat gauge = %v, want 1", got)
	}
}
