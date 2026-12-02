package security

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
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func makeCloudWIProxyPod(ns, name, dsName, nodeName string, ready bool) *corev1.Pod {
	condStatus := corev1.ConditionFalse
	if ready {
		condStatus = corev1.ConditionTrue
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID("uid-" + name),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: appsv1.SchemeGroupVersion.String(),
				Kind:       "DaemonSet",
				Name:       dsName,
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

func cloudWIPromServer(t *testing.T, samples []map[string]any) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if samples == nil {
			samples = []map[string]any{}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "success",
			"data": map[string]any{
				"resultType": "vector",
				"result":     samples,
			},
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCloudWorkloadIdentityGuardCleanNoOp(t *testing.T) {
	cs := fake.NewSimpleClientset(
		testutil.Node("w1", corev1.ConditionTrue, nil),
		makeCloudWIProxyPod("kube-system", "eks-pod-identity-agent-abc", cloudWIComponentEKS, "w1", true),
	)
	p := probetest.NewCheckProber(cs, probetest.OpDyn(), NewCloudWorkloadIdentityGuardCheck)
	p.Deps.Cfg.HTTPContent.URL = ""
	res := probetest.MustCheck[*cloudWorkloadIdentityGuardCheck](t, p).Run(probetest.SweepCtx(ctx, p.Deps))
	if !res.Pass {
		t.Fatalf("healthy proxy pod must pass: %+v", res)
	}
}

func TestCloudWorkloadIdentityNodeConditionBouncesProxyPod(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	node := testutil.Node("w1", corev1.ConditionTrue, nil)
	node.Status.Conditions = append(node.Status.Conditions, corev1.NodeCondition{
		Type:               corev1.NodeConditionType(nodecond.WorkloadIdentityProxyDegraded),
		Status:             corev1.ConditionTrue,
		LastTransitionTime: metav1.NewTime(now.Add(-6 * time.Minute)),
		LastHeartbeatTime:  metav1.NewTime(now.Add(-30 * time.Second)),
		Message:            "IMDS proxy probe failed 3x",
	})
	pod := makeCloudWIProxyPod("kube-system", "eks-pod-identity-agent-w1", cloudWIComponentEKS, "w1", true)
	cs := fake.NewSimpleClientset(node, pod)

	p := probetest.NewCheckProber(cs, probetest.OpDyn(), NewCloudWorkloadIdentityGuardCheck)
	p.Deps.Cfg.HTTPContent.URL = ""
	p.Deps.Now = func() time.Time { return now }
	chk := probetest.MustCheck[*cloudWorkloadIdentityGuardCheck](t, p)

	res := chk.Run(probetest.SweepCtx(ctx, p.Deps))
	if res.Pass {
		t.Fatal("degraded WorkloadIdentityProxyDegraded condition must fail check")
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(ctx, pod.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected wedged proxy pod to be deleted, err=%v", err)
	}
	if got := promtestutil.ToFloat64(cloudWIDegradedGauge.WithLabelValues(cloudWIComponentEKS, "w1", cloudWIReasonCondDegraded)); got != 1 {
		t.Fatalf("degraded gauge = %v, want 1", got)
	}

	// Clearing condition clears gauge on next sweep.
	node.Status.Conditions = node.Status.Conditions[:len(node.Status.Conditions)-1]
	_, _ = cs.CoreV1().Nodes().UpdateStatus(ctx, node, metav1.UpdateOptions{})
	res2 := chk.Run(probetest.SweepCtx(ctx, p.Deps))
	if !res2.Pass {
		t.Fatalf("cleared condition must pass: %+v", res2)
	}
	if got := promtestutil.ToFloat64(cloudWIDegradedGauge.WithLabelValues(cloudWIComponentEKS, "w1", cloudWIReasonCondDegraded)); got != 0 {
		t.Fatalf("degraded gauge after recovery = %v, want 0", got)
	}
}

func TestCloudWorkloadIdentityPodUnreadyRespectsDryRunAndPersistence(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	node := testutil.Node("w1", corev1.ConditionTrue, nil)
	pod := makeCloudWIProxyPod("kube-system", "gke-metadata-server-w1", cloudWIComponentGKE, "w1", false)
	cs := fake.NewSimpleClientset(node, pod)

	p := probetest.NewCheckProber(cs, probetest.OpDyn(), NewCloudWorkloadIdentityGuardCheck)
	p.Deps.Cfg.HTTPContent.URL = ""
	p.Deps.Now = func() time.Time { return now }
	chk := probetest.MustCheck[*cloudWorkloadIdentityGuardCheck](t, p)

	// Sweep 1 (t=0): arms firstSeen, must pass and not delete yet.
	if res := chk.Run(probetest.SweepCtx(ctx, p.Deps)); !res.Pass {
		t.Fatalf("first unready sweep must pass before 5m persistence: %+v", res)
	}

	// Sweep 2 (t=+6m) in dry-run: fails check, emits metric, does NOT delete pod.
	now = now.Add(6 * time.Minute)
	dryCtx := heal.WithForceDryRun(probetest.SweepCtx(ctx, p.Deps))
	if res := chk.Run(dryCtx); res.Pass {
		t.Fatal("sustained unready proxy pod must fail check")
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(ctx, pod.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("dry-run deleted pod unexpectedly: %v", err)
	}

	// Sweep 3 (live, heal disabled): still does NOT delete pod.
	chk.healEnabled = false
	if res := chk.Run(probetest.SweepCtx(ctx, p.Deps)); res.Pass {
		t.Fatal("expected check fail with heal disabled")
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(ctx, pod.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("heal-disabled deleted pod unexpectedly: %v", err)
	}

	// Sweep 4 (live, heal enabled): deletes pod.
	chk.healEnabled = true
	if res := chk.Run(probetest.SweepCtx(ctx, p.Deps)); res.Pass {
		t.Fatal("expected check fail when bouncing pod")
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(ctx, pod.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected gke-metadata-server pod delete, err=%v", err)
	}
}

func TestCloudWorkloadIdentitySTSThrottlingViaPromQL(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	srv := cloudWIPromServer(t, []map[string]any{{
		"metric": map[string]any{"node": "w-sts"},
		"value":  []any{float64(now.Unix()), "3.5"},
	}})
	cs := fake.NewSimpleClientset(testutil.Node("w-sts", corev1.ConditionTrue, nil))
	p := probetest.NewCheckProber(cs, probetest.OpDyn(), NewCloudWorkloadIdentityGuardCheck)
	p.Deps.Now = func() time.Time { return now }
	p.Deps.Cfg.HTTPContent.URL = srv.URL
	chk := probetest.MustCheck[*cloudWorkloadIdentityGuardCheck](t, p)

	if res := chk.Run(probetest.SweepCtx(ctx, p.Deps)); !res.Pass {
		t.Fatalf("first STS throttle sighting must wait 5m persistence: %+v", res)
	}
	now = now.Add(6 * time.Minute)
	if res := chk.Run(probetest.SweepCtx(ctx, p.Deps)); res.Pass {
		t.Fatal("sustained STS throttling must fail check")
	}
	if got := promtestutil.ToFloat64(cloudWIDegradedGauge.WithLabelValues(cloudWIComponentSTS, "w-sts", cloudWIReasonSTSThrottling)); got != 1 {
		t.Fatalf("sts_throttling gauge = %v, want 1", got)
	}
}
