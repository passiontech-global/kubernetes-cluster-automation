package k0smotron

import (
	"context"
	"crypto/tls"
	json "encoding/json/v2"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	tu "github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func readyWorkerNode(name, zone string, taints ...corev1.Taint) corev1.Node {
	n := corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: map[string]string{},
		},
		Spec: corev1.NodeSpec{Taints: taints},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
			},
		},
	}
	if zone != "" {
		n.Labels["topology.kubernetes.io/zone"] = zone
	}
	return n
}

func makeKMCStatefulSet(ns, name string, replicas, ready int32, curRev, updRev string) *appsv1.StatefulSet {
	return &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:       name,
			Namespace:  ns,
			Generation: 2,
		},
		Spec: appsv1.StatefulSetSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"component": "kmc"}},
		},
		Status: appsv1.StatefulSetStatus{
			ObservedGeneration: 2,
			Replicas:           replicas,
			ReadyReplicas:      ready,
			CurrentRevision:    curRev,
			UpdateRevision:     updRev,
		},
	}
}

func makeMatureHCPPod(ns, name, clusterName, stsName, ip string, ready bool, age time.Duration, now time.Time) *corev1.Pod {
	p := makeHCPPod(ns, name, clusterName, ip, 6443, ready)
	p.UID = types.UID(ns + "-" + name + "-uid")
	p.CreationTimestamp = metav1.NewTime(now.Add(-age))
	p.Labels["component"] = "kmc"
	p.OwnerReferences = []metav1.OwnerReference{{
		APIVersion: "apps/v1",
		Kind:       "StatefulSet",
		Name:       stsName,
		Controller: new(true),
	}}
	return p
}

func konnCounterVal(t *testing.T, clusterKey, pod, outcome string) float64 {
	t.Helper()
	return testutil.ToFloat64(hcpKonnHealsTotal.WithLabelValues(clusterKey, pod, outcome))
}

func konnPoisonedGaugeVal(t *testing.T, clusterKey, pod, sampleNode string) (float64, bool) {
	t.Helper()
	return tu.GaugeSeriesValue(t, "node_automation_hcp_konnectivity_pod_poisoned", map[string]string{
		"cluster": clusterKey, "pod": pod, "sample_node": sampleNode,
	})
}

func TestSelectKonnectivitySampleNodes(t *testing.T) {
	notReady := corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w-notready", Labels: map[string]string{"topology.kubernetes.io/zone": "z1"}},
		Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse}}},
	}
	cpNode := readyWorkerNode("cp-0", "z1")
	cpNode.Labels["node-role.kubernetes.io/control-plane"] = ""

	nodes := []corev1.Node{
		notReady,
		readyWorkerNode("w-unreachable", "z1", corev1.Taint{Key: kube.TaintApiserverUnreachable, Effect: corev1.TaintEffectNoSchedule}),
		readyWorkerNode("w-netpart", "z1", corev1.Taint{Key: kube.TaintNetworkPartitioned, Effect: corev1.TaintEffectNoSchedule}),
		cpNode,
		readyWorkerNode("w-z1-c", "z1"),
		readyWorkerNode("w-z1-a", "z1"),
		readyWorkerNode("w-z1-b", "z1"),
		readyWorkerNode("w-z2-a", "z2"),
		{ObjectMeta: metav1.ObjectMeta{Name: "w-site", Labels: map[string]string{"passiontech.dev/site": "onprem"}},
			Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}}},
	}
	got := selectKonnectivitySampleNodes(nodes)
	want := []string{"w-site", "w-z1-a", "w-z1-b", "w-z2-a"}
	if !slices.Equal(got, want) {
		t.Fatalf("selectKonnectivitySampleNodes = %v, want %v", got, want)
	}
}

func TestMatchHCPLogLineKonnectivity(t *testing.T) {
	for _, tc := range []struct {
		line string
		want string
	}{
		{
			line: `E1207 09:00:00.123456 1 backend_manager.go:180] Removed connection that is not the first connection (backend="w1")`,
			want: reasonKonnDupBackend,
		},
		{
			line: `E1207 09:00:30.000001 1 dial.go:92] Dial cancelled (DIAL_CLS) by frontend dialDuration="30.0012s"`,
			want: reasonKonnDialCancelled,
		},
		{
			line: `I1207 09:00:31.000001 1 dial.go:92] Dial cancelled (DIAL_CLS) by frontend dialDuration="0.12s"`,
			want: "",
		},
	} {
		if got := matchHCPLogLine(tc.line); got != tc.want {
			t.Fatalf("matchHCPLogLine(%q) = %q, want %q", tc.line, got, tc.want)
		}
	}
}

func TestHCPKonnectivityDirectHTTPSProbeRealTLS(t *testing.T) {
	now := time.Now()
	// Cert has ONLY kubernetes.default.svc SAN (not k8s-child.example.com in kubeconfig server:)
	// so loadClusterKubeconfig + direct Pod-IP probing via httpClientForCluster must succeed!
	certPEM, keyPEM := makeTestCertPEM(t, []string{"kubernetes.default.svc"}, []net.IP{net.ParseIP("127.0.0.1")}, now.Add(time.Hour))
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}

	var healthyReq, unhealthyReq, serverNameSeen string
	srvOK := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			serverNameSeen = r.TLS.ServerName
		}
		switch r.URL.Path {
		case "/api/v1/nodes":
			b, _ := json.Marshal(corev1.NodeList{Items: []corev1.Node{readyWorkerNode("w-1", "z1")}})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(b)
		case "/api/v1/nodes/w-1/proxy/healthz":
			healthyReq = r.Method + " " + r.URL.Path
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	srvOK.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srvOK.StartTLS()
	defer srvOK.Close()

	srvFail := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		unhealthyReq = r.Method + " " + r.URL.Path
		w.WriteHeader(http.StatusBadGateway)
	}))
	srvFail.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srvFail.StartTLS()
	defer srvFail.Close()

	_, portOK, _ := net.SplitHostPort(strings.TrimPrefix(srvOK.URL, "https://"))
	_, portFail, _ := net.SplitHostPort(strings.TrimPrefix(srvFail.URL, "https://"))

	sec := buildTestKubeconfigSecret("kmc-child", "child", certPEM, "test-token")
	chk := &HCPGuardianCheck{
		Deps:          newHCPMgmtDeps(fake.NewSimpleClientset(sec), nil),
		clusterClient: map[string]cachedClusterClient{},
	}
	cfg, err := chk.loadClusterKubeconfig(t.Context(), "kmc-child", "child", "child-cp")
	if err != nil {
		t.Fatalf("loadClusterKubeconfig: %v", err)
	}
	if cfg.TLSClientConfig.ServerName != hcpTLSServerName {
		t.Fatalf("ServerName = %q, want %q", cfg.TLSClientConfig.ServerName, hcpTLSServerName)
	}

	podOK := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "kmc-child", Name: "kmc-1"}, Status: corev1.PodStatus{PodIP: "127.0.0.1"}}
	podFail := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "kmc-child", Name: "kmc-0"}, Status: corev1.PodStatus{PodIP: "127.0.0.1"}}

	// podFail returns 502 on /api/v1/nodes; fetchWorkloadNodes must fall back to podOK!
	podFailWithPort := podFail.DeepCopy()
	podFailWithPort.Spec.Containers = []corev1.Container{{Ports: []corev1.ContainerPort{{Name: "https", ContainerPort: mustAtoi32(t, portFail)}}}}
	podOKWithPort := podOK.DeepCopy()
	podOKWithPort.Spec.Containers = []corev1.Container{{Ports: []corev1.ContainerPort{{Name: "https", ContainerPort: mustAtoi32(t, portOK)}}}}

	nodes, err := chk.fetchWorkloadNodes(t.Context(), "kmc-child/child", []*corev1.Pod{podFailWithPort, podOKWithPort}, "6443", cfg)
	if err != nil || len(nodes) != 1 || nodes[0].Name != "w-1" {
		t.Fatalf("fetchWorkloadNodes = (%v, %v)", nodes, err)
	}
	if serverNameSeen != hcpTLSServerName {
		t.Fatalf("TLS ServerName seen = %q, want %q", serverNameSeen, hcpTLSServerName)
	}
	if len(chk.clusterClient) != 1 {
		t.Fatalf("expected cached clusterClient reused, len=%d", len(chk.clusterClient))
	}

	if err := chk.probePodKonnectivityNode(t.Context(), "kmc-child/child", podOK, portOK, "w-1", cfg); err != nil {
		t.Fatalf("healthy pod probe failed: %v", err)
	}
	if err := chk.probePodKonnectivityNode(t.Context(), "kmc-child/child", podFail, portFail, "w-1", cfg); err == nil {
		t.Fatal("expected HTTP 502 pod probe to fail")
	}
	if healthyReq != "GET /api/v1/nodes/w-1/proxy/healthz" {
		t.Fatalf("healthy request = %q, want GET /api/v1/nodes/w-1/proxy/healthz", healthyReq)
	}
	if unhealthyReq != "GET /api/v1/nodes/w-1/proxy/healthz" {
		t.Fatalf("unhealthy request = %q, want GET /api/v1/nodes/w-1/proxy/healthz", unhealthyReq)
	}
}

func mustAtoi32(t *testing.T, s string) int32 {
	t.Helper()
	var n int32
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			t.Fatalf("invalid port %q", s)
		}
		n = n*10 + int32(ch-'0')
	}
	return n
}

func setupKonnGuardianFixture(t *testing.T, ns, cluster string, now time.Time, objs ...runtime.Object) (*fake.Clientset, *probefw.Deps, *hcpGuardianTestHarness, *unstructured.Unstructured) {
	t.Helper()
	t.Setenv("HCP_KONNECTIVITY_DRY_RUN_CLUSTERS", "")
	kcp := makeKCP(ns, cluster, cluster, true, "")
	kcp.SetUID(types.UID(ns + "-" + cluster + "-kcp-uid"))
	certPEM, _ := makeTestCertPEM(t, []string{"kubernetes.default.svc"}, nil, now.Add(time.Hour))
	sec := buildTestKubeconfigSecret(ns, cluster, certPEM, "tok")
	sts := makeKMCStatefulSet(ns, "kmc-"+cluster, 2, 2, "rev1", "rev1")
	p0 := makeMatureHCPPod(ns, "kmc-"+cluster+"-0", cluster, sts.Name, "10.0.0.10", true, 30*time.Minute, now)
	p1 := makeMatureHCPPod(ns, "kmc-"+cluster+"-1", cluster, sts.Name, "10.0.0.11", true, 30*time.Minute, now)

	csObjs := append([]runtime.Object{sec, sts, p0, p1}, objs...)
	cs := fake.NewSimpleClientset(csObjs...)
	dyn := tu.NewDynWithCRDs(kcp)
	p := newHCPMgmtDeps(cs, dyn)
	probetest.FreezeNow(p, now)
	chk := newHCPGuardianTestHarness(p)
	chk.podProbeFn = func(context.Context, *corev1.Pod, string, *rest.Config) podRVProbeResult {
		return podRVProbeResult{liveRV: 100, cacheRV: 100}
	}
	chk.workloadNodesFn = func(context.Context, string, *rest.Config) ([]corev1.Node, error) {
		return []corev1.Node{readyWorkerNode("w-node-1", "z1")}, nil
	}
	return cs, p, chk, kcp
}

func TestHCPKonnectivityDifferentialConfirmTwoSweeps(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ns, cluster := "kmc-clusters", "konn-diff"
	clusterKey := ns + "/" + cluster
	pod0 := "kmc-" + cluster + "-0"
	t.Cleanup(func() {
		hcpKonnPodPoisonedGauge.DeleteLabelValues(clusterKey, pod0, "w-node-1")
	})

	cs, p, chk, _ := setupKonnGuardianFixture(t, ns, cluster, now)
	beforeHealed := konnCounterVal(t, clusterKey, pod0, konnOutcomeHealed)
	chk.konnProbeFn = func(_ context.Context, pod *corev1.Pod, _, _ string, _ *rest.Config) error {
		if pod.Name == pod0 {
			return errors.New("HTTP 502")
		}
		return nil
	}

	// Sweep 1: 1 differential fail without log corroboration -> unconfirmed yet,
	// so hcpKonnPodPoisonedGauge must NOT emit and pod must NOT be deleted.
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass {
		t.Fatal("expected poisoned pod sweep 1 to fail check")
	}
	if v, ok := konnPoisonedGaugeVal(t, clusterKey, pod0, "w-node-1"); ok {
		t.Fatalf("pod_poisoned emitted before confirmation (streak=1): (%v, %v)", v, ok)
	}
	if _, err := cs.CoreV1().Pods(ns).Get(t.Context(), pod0, metav1.GetOptions{}); err != nil {
		t.Fatalf("sweep 1 must not delete pod before confirmation: %v", err)
	}
	if got := konnCounterVal(t, clusterKey, pod0, konnOutcomeHealed) - beforeHealed; got != 0 {
		t.Fatalf("heals_total delta after 1 sweep = %v, want 0", got)
	}

	// Sweep 2: 2nd consecutive differential fail on warmed-up pod -> gauge emitted + UID-deleted + KCP stamped.
	now = now.Add(time.Minute)
	probetest.FreezeNow(p, now)
	_ = probetest.Drive(t, t.Context(), p, chk)
	if v, ok := konnPoisonedGaugeVal(t, clusterKey, pod0, "w-node-1"); !ok || v != 1 {
		t.Fatalf("pod_poisoned after confirmation = (%v, %v), want (1, true)", v, ok)
	}
	if _, err := cs.CoreV1().Pods(ns).Get(t.Context(), pod0, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected pod0 deleted on sweep 2, got err=%v", err)
	}
	if got := konnCounterVal(t, clusterKey, pod0, konnOutcomeHealed) - beforeHealed; got != 1 {
		t.Fatalf("heals_total healed delta = %v, want 1", got)
	}
	gotKCP, err := p.Dyn.Resource(k8smeta.GVRK0smotronControlPlane).Namespace(ns).Get(t.Context(), cluster, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get KCP: %v", err)
	}
	if gotKCP.GetAnnotations()[kube.AnnoLastHCPKonnHeal] == "" {
		t.Fatal("expected AnnoLastHCPKonnHeal stamped on KCP after heal")
	}

	// Sweep 3: pod recreated and passing -> poisoned gauge cleared.
	now = now.Add(time.Minute)
	probetest.FreezeNow(p, now)
	recreated := makeMatureHCPPod(ns, pod0, cluster, "kmc-"+cluster, "10.0.0.12", true, 30*time.Second, now)
	recreated.UID = "new-uid-0"
	_, _ = cs.CoreV1().Pods(ns).Create(t.Context(), recreated, metav1.CreateOptions{})
	chk.konnProbeFn = func(context.Context, *corev1.Pod, string, string, *rest.Config) error { return nil }
	res3 := probetest.Drive(t, t.Context(), p, chk)
	if !res3.Pass {
		t.Fatalf("expected sweep 3 pass after recovery, got %s", res3.Why)
	}
	if _, ok := konnPoisonedGaugeVal(t, clusterKey, pod0, "w-node-1"); ok {
		t.Fatal("expected pod_poisoned gauge pruned after recovery")
	}
}

func TestHCPKonnectivityLogCorroboratedSingleSweep(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	t.Run("recent 10m log corroborates single-sweep delete", func(t *testing.T) {
		ns, cluster := "kmc-clusters", "konn-log-ok"
		clusterKey := ns + "/" + cluster
		pod0 := "kmc-" + cluster + "-0"
		cs, p, chk, _ := setupKonnGuardianFixture(t, ns, cluster, now)
		before := konnCounterVal(t, clusterKey, pod0, konnOutcomeHealed)
		chk.konnProbeFn = func(_ context.Context, pod *corev1.Pod, _, _ string, _ *rest.Config) error {
			if pod.Name == pod0 {
				return errors.New("dial timeout")
			}
			return nil
		}
		chk.podLogFn = func(_ context.Context, pod *corev1.Pod, _ kube.PodLogOpts, match func(string) bool) (bool, time.Time, time.Time, error) {
			if pod.Name == pod0 {
				ts := now.Add(-2 * time.Minute)
				ok := match(ts.UTC().Format(time.RFC3339Nano) + ` E1 backend_manager.go:180] Removed connection that is not the first connection`)
				return ok, ts, now, nil
			}
			return false, time.Time{}, now, nil
		}

		_ = probetest.Drive(t, t.Context(), p, chk)
		if _, err := cs.CoreV1().Pods(ns).Get(t.Context(), pod0, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected 1-sweep log-corroborated delete, err=%v", err)
		}
		if got := konnCounterVal(t, clusterKey, pod0, konnOutcomeHealed) - before; got != 1 {
			t.Fatalf("heals_total delta = %v, want 1", got)
		}
	})

	t.Run("stale >10m log does not trigger 1-sweep delete", func(t *testing.T) {
		ns, cluster := "kmc-clusters", "konn-log-stale"
		pod0 := "kmc-" + cluster + "-0"
		cs, p, chk, _ := setupKonnGuardianFixture(t, ns, cluster, now)
		chk.konnProbeFn = func(_ context.Context, pod *corev1.Pod, _, _ string, _ *rest.Config) error {
			if pod.Name == pod0 {
				return errors.New("dial timeout")
			}
			return nil
		}
		chk.podLogFn = func(_ context.Context, pod *corev1.Pod, _ kube.PodLogOpts, match func(string) bool) (bool, time.Time, time.Time, error) {
			if pod.Name == pod0 {
				ts := now.Add(-15 * time.Minute)
				ok := match(ts.UTC().Format(time.RFC3339Nano) + ` E1 backend_manager.go:180] Removed connection that is not the first connection`)
				return ok, ts, now, nil
			}
			return false, time.Time{}, now, nil
		}

		_ = probetest.Drive(t, t.Context(), p, chk)
		if _, err := cs.CoreV1().Pods(ns).Get(t.Context(), pod0, metav1.GetOptions{}); err != nil {
			t.Fatalf("stale >10m log must not trigger 1-sweep delete: %v", err)
		}
	})
}

func TestHCPKonnectivitySiteOutageBothFailNeverDeletes(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ns, cluster := "kmc-clusters", "konn-outage"
	clusterKey := ns + "/" + cluster
	pod0 := "kmc-" + cluster + "-0"
	pod1 := "kmc-" + cluster + "-1"

	cs, p, chk, _ := setupKonnGuardianFixture(t, ns, cluster, now)
	chk.konnProbeFn = func(context.Context, *corev1.Pod, string, string, *rest.Config) error {
		return errors.New("HTTP 502 node unreachable")
	}
	chk.podLogFn = func(_ context.Context, _ *corev1.Pod, _ kube.PodLogOpts, match func(string) bool) (bool, time.Time, time.Time, error) {
		ts := now.Add(-time.Minute)
		return match(ts.UTC().Format(time.RFC3339Nano) + ` E1 backend_manager.go:180] Removed connection that is not the first connection`), ts, now, nil
	}

	for sweep := range 3 {
		probetest.FreezeNow(p, now.Add(time.Duration(sweep)*time.Minute))
		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatalf("sweep %d: site outage should report unhealthy alert", sweep)
		}
	}
	for _, podName := range []string{pod0, pod1} {
		if _, err := cs.CoreV1().Pods(ns).Get(t.Context(), podName, metav1.GetOptions{}); err != nil {
			t.Fatalf("site outage must NEVER delete pod %s: %v", podName, err)
		}
	}
	if _, ok := konnPoisonedGaugeVal(t, clusterKey, pod0, "w-node-1"); ok {
		t.Fatal("site outage must not set pod_poisoned gauge")
	}
	evs, _ := cs.EventsV1().Events(ns).List(t.Context(), metav1.ListOptions{})
	foundOutageEv := false
	for _, ev := range evs.Items {
		if ev.Reason == eventReasonKonnOutage {
			foundOutageEv = true
		}
	}
	if !foundOutageEv {
		t.Fatal("expected K0smotronHCPKonnectivityOutage Warning Event")
	}
}

func TestHCPKonnectivityDryRunClustersAndModuleDryRun(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	t.Run("HCP_KONNECTIVITY_DRY_RUN_CLUSTERS matches production", func(t *testing.T) {
		ns, cluster := "kmc-clusters", "production"
		clusterKey := ns + "/" + cluster
		pod0 := "kmc-" + cluster + "-0"
		cs, p, _, _ := setupKonnGuardianFixture(t, ns, cluster, now)
		t.Setenv("HCP_KONNECTIVITY_DRY_RUN_CLUSTERS", "staging,production")
		chk := newHCPGuardianTestHarness(p)
		chk.podProbeFn = func(context.Context, *corev1.Pod, string, *rest.Config) podRVProbeResult {
			return podRVProbeResult{liveRV: 100, cacheRV: 100}
		}
		chk.workloadNodesFn = func(context.Context, string, *rest.Config) ([]corev1.Node, error) {
			return []corev1.Node{readyWorkerNode("w-node-1", "z1")}, nil
		}
		chk.konnProbeFn = func(_ context.Context, pod *corev1.Pod, _, _ string, _ *rest.Config) error {
			if pod.Name == pod0 {
				return errors.New("HTTP 502")
			}
			return nil
		}
		chk.podLogFn = func(_ context.Context, pod *corev1.Pod, _ kube.PodLogOpts, match func(string) bool) (bool, time.Time, time.Time, error) {
			if pod.Name != pod0 {
				return false, time.Time{}, now, nil
			}
			ts := now.Add(-time.Minute)
			return match(ts.UTC().Format(time.RFC3339Nano) + ` E1 backend_manager.go:180] Removed connection that is not the first connection`), ts, now, nil
		}

		before := konnCounterVal(t, clusterKey, pod0, konnOutcomeDryRun)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if _, err := cs.CoreV1().Pods(ns).Get(t.Context(), pod0, metav1.GetOptions{}); err != nil {
			t.Fatalf("dry-run cluster must NOT delete pod: %v", err)
		}
		if got := konnCounterVal(t, clusterKey, pod0, konnOutcomeDryRun) - before; got != 1 {
			t.Fatalf("heals_total dry_run delta = %v, want 1", got)
		}
		gotKCP, _ := p.Dyn.Resource(k8smeta.GVRK0smotronControlPlane).Namespace(ns).Get(t.Context(), cluster, metav1.GetOptions{})
		if gotKCP.GetAnnotations()[kube.AnnoLastHCPKonnHeal] != "" {
			t.Fatal("dry-run must NOT stamp AnnoLastHCPKonnHeal")
		}
	})

	t.Run("HCP_KONNECTIVITY_DRY_RUN_CLUSTERS=production matches real kmc-production KCP", func(t *testing.T) {
		ns, kcpName, cluster := "kmc-production", "passiontech-k0s-production-cp", "passiontech-k0s-production"
		clusterKey := ns + "/" + cluster
		pod0 := "kmc-" + kcpName + "-0"
		pod1 := "kmc-" + kcpName + "-1"

		t.Setenv("HCP_KONNECTIVITY_DRY_RUN_CLUSTERS", "production")
		kcp := makeKCP(ns, kcpName, cluster, true, "")
		kcp.SetUID(types.UID(ns + "-" + kcpName + "-kcp-uid"))
		certPEM, _ := makeTestCertPEM(t, []string{"kubernetes.default.svc"}, nil, now.Add(time.Hour))
		sec := buildTestKubeconfigSecret(ns, cluster, certPEM, "tok")
		sts := makeKMCStatefulSet(ns, "kmc-"+kcpName, 2, 2, "rev1", "rev1")
		p0 := makeMatureHCPPod(ns, pod0, cluster, sts.Name, "10.0.0.10", true, 30*time.Minute, now)
		p1 := makeMatureHCPPod(ns, pod1, cluster, sts.Name, "10.0.0.11", true, 30*time.Minute, now)

		cs := fake.NewSimpleClientset(sec, sts, p0, p1)
		dyn := tu.NewDynWithCRDs(kcp)
		p := newHCPMgmtDeps(cs, dyn)
		probetest.FreezeNow(p, now)
		chk := newHCPGuardianTestHarness(p)
		chk.podProbeFn = func(context.Context, *corev1.Pod, string, *rest.Config) podRVProbeResult {
			return podRVProbeResult{liveRV: 100, cacheRV: 100}
		}
		chk.workloadNodesFn = func(context.Context, string, *rest.Config) ([]corev1.Node, error) {
			return []corev1.Node{readyWorkerNode("w-node-1", "z1")}, nil
		}
		chk.konnProbeFn = func(_ context.Context, pod *corev1.Pod, _, _ string, _ *rest.Config) error {
			if pod.Name == pod0 {
				return errors.New("HTTP 502")
			}
			return nil
		}
		chk.podLogFn = func(_ context.Context, pod *corev1.Pod, _ kube.PodLogOpts, match func(string) bool) (bool, time.Time, time.Time, error) {
			if pod.Name != pod0 {
				return false, time.Time{}, now, nil
			}
			ts := now.Add(-time.Minute)
			return match(ts.UTC().Format(time.RFC3339Nano) + ` E1 backend_manager.go:180] Removed connection that is not the first connection`), ts, now, nil
		}

		before := konnCounterVal(t, clusterKey, pod0, konnOutcomeDryRun)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if _, err := cs.CoreV1().Pods(ns).Get(t.Context(), pod0, metav1.GetOptions{}); err != nil {
			t.Fatalf("dry-run cluster must NOT delete kmc-production pod: %v", err)
		}
		if got := konnCounterVal(t, clusterKey, pod0, konnOutcomeDryRun) - before; got != 1 {
			t.Fatalf("heals_total dry_run delta = %v, want 1", got)
		}
	})

	t.Run("NODE_AUTOMATION_DRY_RUN_MODULES suppresses delete and calls CheckDryRunAt", func(t *testing.T) {
		ns, cluster := "kmc-clusters", "nonprod-mod-dry"
		clusterKey := ns + "/" + cluster
		pod0 := "kmc-" + cluster + "-0"
		cs, p, chk, _ := setupKonnGuardianFixture(t, ns, cluster, now)
		pol := heal.NewPolicy()
		pol.ConfigureDryRun(false, map[string]bool{CheckNameHCPGuardian: true})
		dryHookCalled := 0
		pol.SetDryRunHook(func(sig heal.DryRunSignal) {
			if sig.Module == CheckNameHCPGuardian && sig.Action == "delete-pod" {
				dryHookCalled++
			}
		})
		p.Policy = pol
		chk.konnProbeFn = func(_ context.Context, pod *corev1.Pod, _, _ string, _ *rest.Config) error {
			if pod.Name == pod0 {
				return errors.New("HTTP 502")
			}
			return nil
		}
		chk.podLogFn = func(_ context.Context, pod *corev1.Pod, _ kube.PodLogOpts, match func(string) bool) (bool, time.Time, time.Time, error) {
			if pod.Name != pod0 {
				return false, time.Time{}, now, nil
			}
			ts := now.Add(-time.Minute)
			return match(ts.UTC().Format(time.RFC3339Nano) + ` E1 backend_manager.go:180] Removed connection that is not the first connection`), ts, now, nil
		}

		before := konnCounterVal(t, clusterKey, pod0, konnOutcomeDryRun)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if _, err := cs.CoreV1().Pods(ns).Get(t.Context(), pod0, metav1.GetOptions{}); err != nil {
			t.Fatalf("module dry-run must NOT delete pod: %v", err)
		}
		if got := konnCounterVal(t, clusterKey, pod0, konnOutcomeDryRun) - before; got != 1 {
			t.Fatalf("heals_total dry_run delta = %v, want 1", got)
		}
		if dryHookCalled != 1 {
			t.Fatalf("CheckDryRunAt hook calls = %d, want 1", dryHookCalled)
		}
	})
}

func TestHCPKonnectivityHardFences(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	setupConfirmed := func(t *testing.T, cluster string, extraObjs ...runtime.Object) (*fake.Clientset, *probefw.Deps, *hcpGuardianTestHarness, *unstructured.Unstructured, string) {
		t.Helper()
		ns := "kmc-clusters"
		pod0 := "kmc-" + cluster + "-0"
		cs, p, chk, kcp := setupKonnGuardianFixture(t, ns, cluster, now, extraObjs...)
		chk.konnProbeFn = func(_ context.Context, pod *corev1.Pod, _, _ string, _ *rest.Config) error {
			if pod.Name == pod0 {
				return errors.New("HTTP 502")
			}
			return nil
		}
		chk.podLogFn = func(_ context.Context, pod *corev1.Pod, _ kube.PodLogOpts, match func(string) bool) (bool, time.Time, time.Time, error) {
			if pod.Name != pod0 {
				return false, time.Time{}, now, nil
			}
			ts := now.Add(-time.Minute)
			return match(ts.UTC().Format(time.RFC3339Nano) + ` E1 backend_manager.go:180] Removed connection that is not the first connection`), ts, now, nil
		}
		return cs, p, chk, kcp, ns + "/" + cluster
	}

	t.Run("blocked_quorum via PDB disruptionsAllowed=0", func(t *testing.T) {
		pdb := &policyv1.PodDisruptionBudget{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kmc-clusters", Name: "kmc-pdb"},
			Spec:       policyv1.PodDisruptionBudgetSpec{Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"component": "kmc"}}},
			Status:     policyv1.PodDisruptionBudgetStatus{DisruptionsAllowed: 0},
		}
		cs, p, chk, _, ckey := setupConfirmed(t, "fence-pdb", pdb)
		pod0 := "kmc-fence-pdb-0"
		before := konnCounterVal(t, ckey, pod0, konnOutcomeBlockedQuorum)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if _, err := cs.CoreV1().Pods("kmc-clusters").Get(t.Context(), pod0, metav1.GetOptions{}); err != nil {
			t.Fatalf("PDB blocked must not delete pod: %v", err)
		}
		if got := konnCounterVal(t, ckey, pod0, konnOutcomeBlockedQuorum) - before; got != 1 {
			t.Fatalf("blocked_quorum delta = %v, want 1", got)
		}
	})

	t.Run("blocked_age when pod < 10m", func(t *testing.T) {
		cs, p, chk, _, ckey := setupConfirmed(t, "fence-age")
		pod0 := "kmc-fence-age-0"
		pod, _ := cs.CoreV1().Pods("kmc-clusters").Get(t.Context(), pod0, metav1.GetOptions{})
		pod.CreationTimestamp = metav1.NewTime(now.Add(-5 * time.Minute))
		_, _ = cs.CoreV1().Pods("kmc-clusters").Update(t.Context(), pod, metav1.UpdateOptions{})

		before := konnCounterVal(t, ckey, pod0, konnOutcomeBlockedAge)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if _, err := cs.CoreV1().Pods("kmc-clusters").Get(t.Context(), pod0, metav1.GetOptions{}); err != nil {
			t.Fatalf("age < 10m must not delete pod: %v", err)
		}
		if got := konnCounterVal(t, ckey, pod0, konnOutcomeBlockedAge) - before; got != 1 {
			t.Fatalf("blocked_age delta = %v, want 1", got)
		}
	})

	t.Run("blocked_rollout when StatefulSet rolling", func(t *testing.T) {
		cs, p, chk, _, ckey := setupConfirmed(t, "fence-rollout")
		sts, _ := cs.AppsV1().StatefulSets("kmc-clusters").Get(t.Context(), "kmc-fence-rollout", metav1.GetOptions{})
		sts.Status.UpdateRevision = "rev2"
		_, _ = cs.AppsV1().StatefulSets("kmc-clusters").UpdateStatus(t.Context(), sts, metav1.UpdateOptions{})

		pod0 := "kmc-fence-rollout-0"
		before := konnCounterVal(t, ckey, pod0, konnOutcomeBlockedRollout)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if _, err := cs.CoreV1().Pods("kmc-clusters").Get(t.Context(), pod0, metav1.GetOptions{}); err != nil {
			t.Fatalf("active StatefulSet rollout must not delete pod: %v", err)
		}
		if got := konnCounterVal(t, ckey, pod0, konnOutcomeBlockedRollout) - before; got != 1 {
			t.Fatalf("blocked_rollout delta = %v, want 1", got)
		}
	})

	t.Run("blocked_maintenance when self-heal disabled or CAPI paused", func(t *testing.T) {
		cs, p, chk, _, ckey := setupConfirmed(t, "fence-maint")
		pod0 := "kmc-fence-maint-0"
		pod, _ := cs.CoreV1().Pods("kmc-clusters").Get(t.Context(), pod0, metav1.GetOptions{})
		pod.Annotations = map[string]string{kube.AnnoSelfHeal: "disabled"}
		_, _ = cs.CoreV1().Pods("kmc-clusters").Update(t.Context(), pod, metav1.UpdateOptions{})

		before := konnCounterVal(t, ckey, pod0, konnOutcomeBlockedMaint)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if _, err := cs.CoreV1().Pods("kmc-clusters").Get(t.Context(), pod0, metav1.GetOptions{}); err != nil {
			t.Fatalf("self-heal=disabled must not delete pod: %v", err)
		}
		if got := konnCounterVal(t, ckey, pod0, konnOutcomeBlockedMaint) - before; got != 1 {
			t.Fatalf("blocked_maintenance delta = %v, want 1", got)
		}
	})

	t.Run("blocked_breaker on 30m CP cooldown and max 2 per 3h TargetBreaker", func(t *testing.T) {
		cluster := "fence-breaker"
		ns := "kmc-clusters"
		ckey := ns + "/" + cluster
		pod0 := "kmc-" + cluster + "-0"
		cs, p, chk, kcp, _ := setupConfirmed(t, cluster)
		pol := heal.NewPolicy()
		pol.ConfigureTargetBreaker(2, 3*time.Hour)
		p.Policy = pol

		// 1st heal succeeds.
		beforeHealed := konnCounterVal(t, ckey, pod0, konnOutcomeHealed)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if got := konnCounterVal(t, ckey, pod0, konnOutcomeHealed) - beforeHealed; got != 1 {
			t.Fatalf("1st heal delta = %v, want 1", got)
		}

		// Recreate pod within 10m (after advancing pod age) -> blocked_breaker by 30m CP cooldown.
		now = now.Add(15 * time.Minute)
		probetest.FreezeNow(p, now)
		recreated := makeMatureHCPPod(ns, pod0, cluster, "kmc-"+cluster, "10.0.0.10", true, 15*time.Minute, now)
		recreated.UID = "uid-2"
		_, _ = cs.CoreV1().Pods(ns).Create(t.Context(), recreated, metav1.CreateOptions{})

		beforeBlocked := konnCounterVal(t, ckey, pod0, konnOutcomeBlockedBreaker)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if _, err := cs.CoreV1().Pods(ns).Get(t.Context(), pod0, metav1.GetOptions{}); err != nil {
			t.Fatalf("30m CP cooldown must block 2nd heal at +15m: %v", err)
		}
		if got := konnCounterVal(t, ckey, pod0, konnOutcomeBlockedBreaker) - beforeBlocked; got != 1 {
			t.Fatalf("CP cooldown blocked_breaker delta = %v, want 1", got)
		}

		// Advance past 30m CP cooldown -> 2nd heal succeeds.
		now = now.Add(35 * time.Minute)
		probetest.FreezeNow(p, now)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if got := konnCounterVal(t, ckey, pod0, konnOutcomeHealed) - beforeHealed; got != 2 {
			t.Fatalf("2nd heal after CP cooldown = %v, want 2", got)
		}

		// Advance another 40m (still within 3h TargetBreaker window!) & recreate pod0 -> 3rd heal blocked by TargetBreaker!
		now = now.Add(40 * time.Minute)
		probetest.FreezeNow(p, now)
		// Ensure KCP object is clean/updated in dyn too.
		_ = kcp
		recreated3 := makeMatureHCPPod(ns, pod0, cluster, "kmc-"+cluster, "10.0.0.10", true, 15*time.Minute, now)
		recreated3.UID = "uid-3"
		_, _ = cs.CoreV1().Pods(ns).Create(t.Context(), recreated3, metav1.CreateOptions{})

		beforeBreaker3 := konnCounterVal(t, ckey, pod0, konnOutcomeBlockedBreaker)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if _, err := cs.CoreV1().Pods(ns).Get(t.Context(), pod0, metav1.GetOptions{}); err != nil {
			t.Fatalf("TargetBreaker 2/3h must block 3rd heal: %v", err)
		}
		if got := konnCounterVal(t, ckey, pod0, konnOutcomeBlockedBreaker) - beforeBreaker3; got != 1 {
			t.Fatalf("TargetBreaker blocked_breaker delta = %v, want 1", got)
		}
	})

	t.Run("split-brain failure blocks deletion of both pods with blocked_quorum", func(t *testing.T) {
		cluster := "fence-split"
		ns := "kmc-clusters"
		ckey := ns + "/" + cluster
		pod0 := "kmc-" + cluster + "-0"
		pod1 := "kmc-" + cluster + "-1"
		cs, p, chk, _ := setupKonnGuardianFixture(t, ns, cluster, now)
		chk.workloadNodesFn = func(context.Context, string, *rest.Config) ([]corev1.Node, error) {
			return []corev1.Node{
				readyWorkerNode("w-node-x", "z1"),
				readyWorkerNode("w-node-y", "z2"),
			}, nil
		}
		// kmc-0 fails X / passes Y; kmc-1 passes X / fails Y -> deleting either orphans a node!
		chk.konnProbeFn = func(_ context.Context, pod *corev1.Pod, _, sampleNode string, _ *rest.Config) error {
			if pod.Name == pod0 && sampleNode == "w-node-x" {
				return errors.New("HTTP 502")
			}
			if pod.Name == pod1 && sampleNode == "w-node-y" {
				return errors.New("HTTP 502")
			}
			return nil
		}
		chk.podLogFn = func(_ context.Context, _ *corev1.Pod, _ kube.PodLogOpts, match func(string) bool) (bool, time.Time, time.Time, error) {
			ts := now.Add(-time.Minute)
			return match(ts.UTC().Format(time.RFC3339Nano) + ` E1 backend_manager.go:180] Removed connection that is not the first connection`), ts, now, nil
		}

		before0 := konnCounterVal(t, ckey, pod0, konnOutcomeBlockedQuorum)
		before1 := konnCounterVal(t, ckey, pod1, konnOutcomeBlockedQuorum)
		_ = probetest.Drive(t, t.Context(), p, chk)
		for _, podName := range []string{pod0, pod1} {
			if _, err := cs.CoreV1().Pods(ns).Get(t.Context(), podName, metav1.GetOptions{}); err != nil {
				t.Fatalf("split-brain must NEVER delete pod %s: %v", podName, err)
			}
		}
		if got := konnCounterVal(t, ckey, pod0, konnOutcomeBlockedQuorum) - before0; got != 1 {
			t.Fatalf("pod0 blocked_quorum delta = %v, want 1", got)
		}
		if got := konnCounterVal(t, ckey, pod1, konnOutcomeBlockedQuorum) - before1; got != 1 {
			t.Fatalf("pod1 blocked_quorum delta = %v, want 1", got)
		}
	})

	t.Run("missing owning StatefulSet fails closed with blocked_rollout", func(t *testing.T) {
		cs, p, chk, _, ckey := setupConfirmed(t, "fence-missing-sts")
		_ = cs.AppsV1().StatefulSets("kmc-clusters").Delete(t.Context(), "kmc-fence-missing-sts", metav1.DeleteOptions{})
		pod0 := "kmc-fence-missing-sts-0"
		before := konnCounterVal(t, ckey, pod0, konnOutcomeBlockedRollout)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if _, err := cs.CoreV1().Pods("kmc-clusters").Get(t.Context(), pod0, metav1.GetOptions{}); err != nil {
			t.Fatalf("missing StatefulSet must fail closed: %v", err)
		}
		if got := konnCounterVal(t, ckey, pod0, konnOutcomeBlockedRollout) - before; got != 1 {
			t.Fatalf("blocked_rollout delta = %v, want 1", got)
		}
	})

	t.Run("non-delete UID Conflict refunds fleet heal budget and avoids dry_run label", func(t *testing.T) {
		cs, p, chk, _, ckey := setupConfirmed(t, "fence-conflict")
		pod0 := "kmc-fence-conflict-0"
		pol := heal.NewPolicy()
		pol.ConfigureBudget(1, 10*time.Minute)
		p.Policy = pol
		cs.PrependReactor("delete", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "pods"}, pod0, errors.New("uid mismatch"))
		})
		beforeDry := konnCounterVal(t, ckey, pod0, konnOutcomeDryRun)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if got := konnCounterVal(t, ckey, pod0, konnOutcomeDryRun) - beforeDry; got != 0 {
			t.Fatalf("non-dry-run Conflict must NOT emit dry_run outcome, got %v", got)
		}
		if proceed, unver := p.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{
			Scope: heal.ScopeClusterWideOnly,
			Key:   "konn-budget-refunded",
			Now:   now,
		}); !proceed || unver {
			t.Fatalf("Conflict deferral must refund fleet heal budget: proceed=%v unver=%v", proceed, unver)
		}
	})

	t.Run("M17 403 Forbidden delete skips IncError and refunds Policy budget and TargetBreaker", func(t *testing.T) {
		cs, p, chk, _, _ := setupConfirmed(t, "fence-403")
		pod0 := "kmc-fence-403-0"
		pol := heal.NewPolicy()
		pol.ConfigureBudget(1, 10*time.Minute)
		pol.ConfigureTargetBreaker(1, 3*time.Hour)
		p.Policy = pol
		cs.PrependReactor("delete", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, pod0, errors.New("rbac denied"))
		})
		errBefore := probetest.CounterSnapshot(t, p.Name)
		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.AssertCounterDelta(t, p.Name, errBefore, 0)

		if proceed, unver := p.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{
			Scope: heal.ScopeClusterWideOnly,
			Key:   "konn-403-budget",
			Now:   now,
		}); !proceed || unver {
			t.Fatalf("403 delete must refund fleet heal budget: proceed=%v unver=%v", proceed, unver)
		}
		if allowed, reason := p.TryAcquireTarget(t.Context(), CheckNameHCPGuardian, "hcp-konn/kmc-clusters/"+pod0, now); !allowed {
			t.Fatalf("403 delete must refund Policy TargetBreaker, got reason=%q", reason)
		}
	})

	t.Run("M17 500 InternalError delete calls IncError and does NOT refund budget or TargetBreaker", func(t *testing.T) {
		cs, p, chk, _, _ := setupConfirmed(t, "fence-500")
		pod0 := "kmc-fence-500-0"
		pol := heal.NewPolicy()
		pol.ConfigureBudget(1, 10*time.Minute)
		pol.ConfigureTargetBreaker(1, 3*time.Hour)
		p.Policy = pol
		cs.PrependReactor("delete", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewInternalError(errors.New("apiserver 500"))
		})
		errBefore := probetest.CounterSnapshot(t, p.Name)
		_ = probetest.Drive(t, t.Context(), p, chk)
		probetest.AssertCounterDelta(t, p.Name, errBefore, 1)

		if proceed, unver := p.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{
			Scope: heal.ScopeClusterWideOnly,
			Key:   "konn-500-budget",
			Now:   now,
		}); proceed || unver {
			t.Fatalf("500 delete must NOT refund fleet heal budget: proceed=%v unver=%v", proceed, unver)
		}
		if allowed, _ := p.TryAcquireTarget(t.Context(), CheckNameHCPGuardian, "hcp-konn/kmc-clusters/"+pod0, now); allowed {
			t.Fatal("500 delete must NOT refund Policy TargetBreaker")
		}
	})

	t.Run("M17 Fence 5 unverifiable calls IncError without touching Policy TargetBreaker", func(t *testing.T) {
		cs, p, chk, _, ckey := setupConfirmed(t, "fence-unver")
		pod0 := "kmc-fence-unver-0"
		pol := heal.NewPolicy()
		pol.ConfigureTargetBreaker(1, 3*time.Hour)
		p.Policy = pol
		cs.PrependReactor("list", "daemonsets", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiserver down")
		})
		beforeMaint := konnCounterVal(t, ckey, pod0, konnOutcomeBlockedMaint)
		errBefore := probetest.CounterSnapshot(t, p.Name)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if got := konnCounterVal(t, ckey, pod0, konnOutcomeBlockedMaint) - beforeMaint; got != 1 {
			t.Fatalf("Fence 5 blocked_maint delta = %v, want 1", got)
		}
		probetest.AssertCounterDelta(t, p.Name, errBefore, 1)

		if allowed, reason := p.TryAcquireTarget(t.Context(), CheckNameHCPGuardian, "hcp-konn/kmc-clusters/"+pod0, now); !allowed {
			t.Fatalf("Fence 5 unverifiable must not trip Policy TargetBreaker, got reason=%q", reason)
		}
	})

	t.Run("M17 Fence 7 budget exhausted refunds Policy TargetBreaker", func(t *testing.T) {
		_, p, chk, _, ckey := setupConfirmed(t, "fence-budget")
		pod0 := "kmc-fence-budget-0"
		pol := heal.NewPolicy()
		pol.ConfigureBudget(1, 10*time.Minute)
		pol.ConfigureTargetBreaker(1, 3*time.Hour)
		p.Policy = pol
		// Pre-consume the sole fleet heal grant so Fence 5 passes (SkipBudget: true),
		// TryAcquireTarget acquires a strike, and Fence 7 fails budget -> RefundTarget.
		if proceed, _ := p.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Scope: heal.ScopeClusterWideOnly, Key: "pre-consume", Now: now}); !proceed {
			t.Fatal("pre-consume Allowed failed")
		}
		beforeBreaker := konnCounterVal(t, ckey, pod0, konnOutcomeBlockedBreaker)
		errBefore := probetest.CounterSnapshot(t, p.Name)
		_ = probetest.Drive(t, t.Context(), p, chk)
		if got := konnCounterVal(t, ckey, pod0, konnOutcomeBlockedBreaker) - beforeBreaker; got != 1 {
			t.Fatalf("Fence 7 blocked_breaker delta = %v, want 1", got)
		}
		probetest.AssertCounterDelta(t, p.Name, errBefore, 0)

		if allowed, reason := p.TryAcquireTarget(t.Context(), CheckNameHCPGuardian, "hcp-konn/kmc-clusters/"+pod0, now); !allowed {
			t.Fatalf("Fence 7 budget denial must refund Policy TargetBreaker, got reason=%q", reason)
		}
	})

	t.Run("M17 RecordTargetHealthy clears TargetBreaker when pod recovers", func(t *testing.T) {
		_, p, chk, _, _ := setupConfirmed(t, "fence-recover")
		pod0 := "kmc-fence-recover-0"
		pol := heal.NewPolicy()
		pol.ConfigureTargetBreaker(1, 3*time.Hour)
		p.Policy = pol

		// Trip TargetBreaker for pod0.
		if allowed, _ := pol.TryAcquireTarget(CheckNameHCPGuardian, "hcp-konn/kmc-clusters/"+pod0, now); !allowed {
			t.Fatal("initial TryAcquireTarget should succeed")
		}
		if allowed, _ := pol.TryAcquireTarget(CheckNameHCPGuardian, "hcp-konn/kmc-clusters/"+pod0, now); allowed {
			t.Fatal("TargetBreaker should be open after 1/1 strike")
		}

		// Pod now passes all Konnectivity probes (no differential failure, no site outage).
		chk.konnProbeFn = func(context.Context, *corev1.Pod, string, string, *rest.Config) error {
			return nil
		}
		probetest.FreezeNow(p, now.Add(time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)

		if allowed, reason := pol.TryAcquireTarget(CheckNameHCPGuardian, "hcp-konn/kmc-clusters/"+pod0, now.Add(time.Minute)); !allowed {
			t.Fatalf("recovered pod must clear TargetBreaker via RecordTargetHealthy, got reason=%q", reason)
		}
	})
}

func TestSelectKonnectivitySampleNodesExcludesAndDeprioritizesDegraded(t *testing.T) {
	withCond := func(n corev1.Node, condType corev1.NodeConditionType) corev1.Node {
		n.Status.Conditions = append(n.Status.Conditions, corev1.NodeCondition{
			Type:   condType,
			Status: corev1.ConditionTrue,
		})
		return n
	}

	t.Run("prefers clean nodes over degraded nodes in same zone", func(t *testing.T) {
		nodes := []corev1.Node{
			withCond(readyWorkerNode("w-z1-a-netdrop", "z1"), nodecond.NetstackDropPressure),
			withCond(readyWorkerNode("w-z1-b-cnp", "z1"), nodecond.ClusterNetworkProblem),
			withCond(readyWorkerNode("w-z1-c-overload", "z1"), nodecond.NodeOverloaded),
			withCond(readyWorkerNode("w-z1-d-netunavail", "z1"), corev1.NodeNetworkUnavailable),
			readyWorkerNode("w-z1-e-tainted", "z1", corev1.Taint{Key: "passiontech.dev/net-drop", Effect: corev1.TaintEffectNoSchedule}),
			readyWorkerNode("w-z1-z-clean", "z1"),
		}
		got := selectKonnectivitySampleNodes(nodes)
		want := []string{"w-z1-z-clean"}
		if !slices.Equal(got, want) {
			t.Fatalf("selectKonnectivitySampleNodes = %v, want %v (must pick only clean node even when < cap)", got, want)
		}
	})

	t.Run("zone with only degraded nodes skips differential poisoning", func(t *testing.T) {
		now := time.Now().UTC().Truncate(time.Second)
		ns, cluster := "kmc-clusters", "konn-only-degraded"
		clusterKey := ns + "/" + cluster
		pod0 := "kmc-" + cluster + "-0"
		degradedNode := withCond(readyWorkerNode("w-degraded-only", "z1"), nodecond.NetstackDropPressure)
		if got := selectKonnectivitySampleNodes([]corev1.Node{degradedNode}); !slices.Equal(got, []string{"w-degraded-only"}) {
			t.Fatalf("expected fallback selection for all-degraded zone, got %v", got)
		}

		cs, p, chk, _ := setupKonnGuardianFixture(t, ns, cluster, now)
		t.Cleanup(func() {
			hcpKonnPodPoisonedGauge.DeleteLabelValues(clusterKey, pod0, "w-degraded-only")
		})
		chk.workloadNodesFn = func(context.Context, string, *rest.Config) ([]corev1.Node, error) {
			return []corev1.Node{degradedNode}, nil
		}
		chk.konnProbeFn = func(_ context.Context, pod *corev1.Pod, _, _ string, _ *rest.Config) error {
			if pod.Name == pod0 {
				return errors.New("HTTP 502")
			}
			return nil
		}

		// Run 2 sweeps (which would otherwise confirm differential poisoning on streak=2):
		// degraded-only zone must skip differential poisoning completely.
		for sweep := range 2 {
			res := probetest.Drive(t, t.Context(), p, chk)
			if !res.Pass {
				t.Fatalf("sweep %d: degraded sample node must skip differential poisoning, got res=%+v", sweep+1, res)
			}
		}
		if _, ok := konnPoisonedGaugeVal(t, clusterKey, pod0, "w-degraded-only"); ok {
			t.Fatal("hcpKonnPodPoisonedGauge emitted for degraded-only sample node")
		}
		if _, err := cs.CoreV1().Pods(ns).Get(t.Context(), pod0, metav1.GetOptions{}); err != nil {
			t.Fatalf("pod deleted on degraded-only sample node: %v", err)
		}
	})
}

func TestHCPKonnectivityRetryTimeoutAndAuthReachability(t *testing.T) {
	if konnProbeTimeout != 8*time.Second {
		t.Fatalf("konnProbeTimeout = %v, want 8s", konnProbeTimeout)
	}
	if konnProbeRetryBackoff != 500*time.Millisecond {
		t.Fatalf("konnProbeRetryBackoff = %v, want 500ms", konnProbeRetryBackoff)
	}

	now := time.Now()
	certPEM, keyPEM := makeTestCertPEM(t, []string{"kubernetes.default.svc"}, []net.IP{net.ParseIP("127.0.0.1")}, now.Add(time.Hour))
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}

	var mode atomic.Int32
	var hits atomic.Int32
	const (
		modeRetryThenOK    int32 = 1
		modeRetryAlways502 int32 = 2
		mode401            int32 = 3
		mode403            int32 = 4
		mode500KubeletAuth int32 = 5
		mode500ReachErr    int32 = 6
		mode500DialCancel  int32 = 7
	)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempt := hits.Add(1)
		switch mode.Load() {
		case modeRetryThenOK:
			if attempt == 1 {
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte("transient 502"))
				return
			}
			w.WriteHeader(http.StatusOK)
		case modeRetryAlways502:
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("Error trying to reach service: dial_cls"))
		case mode401:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("Unauthorized"))
		case mode403:
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("forbidden: User system:anonymous cannot get path /healthz"))
		case mode500KubeletAuth:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`Authorization error making kubelet request: Post "https://api:6443/apis/authorization.k8s.io/v1/subjectaccessreviews": EOF`))
		case mode500ReachErr:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("Error trying to reach service: dial tcp 10.0.0.9:10250: i/o timeout"))
		case mode500DialCancel:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("Unauthorized hint + Dial cancelled by frontend"))
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	_, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	sec := buildTestKubeconfigSecret("kmc-child", "child", certPEM, "test-token")
	chk := &HCPGuardianCheck{
		Deps:             newHCPMgmtDeps(fake.NewSimpleClientset(sec), nil),
		clusterClient:    map[string]cachedClusterClient{},
		konnRetryBackoff: time.Millisecond,
	}
	cfg, err := chk.loadClusterKubeconfig(t.Context(), "kmc-child", "child", "child-cp")
	if err != nil {
		t.Fatalf("loadClusterKubeconfig: %v", err)
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "kmc-child", Name: "kmc-0"}, Status: corev1.PodStatus{PodIP: "127.0.0.1"}}

	t.Run("transient 502 recovers on retry", func(t *testing.T) {
		mode.Store(modeRetryThenOK)
		hits.Store(0)
		if err := chk.probePodKonnectivityNode(t.Context(), "kmc-child/child", pod, port, "w-1", cfg); err != nil {
			t.Fatalf("expected retry recovery, got err=%v", err)
		}
		if got := hits.Load(); got != 2 {
			t.Fatalf("attempts = %d, want 2", got)
		}
	})

	t.Run("persistent 502 fails after retry with bounded body", func(t *testing.T) {
		mode.Store(modeRetryAlways502)
		hits.Store(0)
		err := chk.probePodKonnectivityNode(t.Context(), "kmc-child/child", pod, port, "w-1", cfg)
		if err == nil || !strings.Contains(err.Error(), "Error trying to reach service") {
			t.Fatalf("expected body-preserving error, got %v", err)
		}
		if got := hits.Load(); got != 2 {
			t.Fatalf("attempts = %d, want 2", got)
		}
	})

	for _, tc := range []struct {
		name string
		m    int32
	}{
		{"401 Unauthorized", mode401},
		{"403 Forbidden", mode403},
		{"500 kubelet Authorization error", mode500KubeletAuth},
	} {
		t.Run(tc.name+" treated as reachable", func(t *testing.T) {
			mode.Store(tc.m)
			hits.Store(0)
			if err := chk.probePodKonnectivityNode(t.Context(), "kmc-child/child", pod, port, "w-1", cfg); err != nil {
				t.Fatalf("%s must return nil (Konnectivity reached kubelet), got %v", tc.name, err)
			}
			if got := hits.Load(); got != 1 {
				t.Fatalf("attempts = %d, want 1", got)
			}
		})
	}

	for _, tc := range []struct {
		name string
		m    int32
	}{
		{"500 Error trying to reach service", mode500ReachErr},
		{"500 Dial cancelled", mode500DialCancel},
	} {
		t.Run(tc.name+" remains failure", func(t *testing.T) {
			mode.Store(tc.m)
			hits.Store(0)
			if err := chk.probePodKonnectivityNode(t.Context(), "kmc-child/child", pod, port, "w-1", cfg); err == nil {
				t.Fatalf("%s must fail", tc.name)
			}
			if got := hits.Load(); got != 2 {
				t.Fatalf("attempts = %d, want 2", got)
			}
		})
	}
}

func TestHCPKonnectivityPodPoisonedGaugeRequiresConfirmedAndWarmup3m(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ns, cluster := "kmc-clusters", "konn-warmup"
	clusterKey := ns + "/" + cluster
	pod0 := "kmc-" + cluster + "-0"
	t.Cleanup(func() {
		hcpKonnPodPoisonedGauge.DeleteLabelValues(clusterKey, pod0, "w-node-1")
	})

	cs, p, chk, _ := setupKonnGuardianFixture(t, ns, cluster, now)
	pod, _ := cs.CoreV1().Pods(ns).Get(t.Context(), pod0, metav1.GetOptions{})
	pod.CreationTimestamp = metav1.NewTime(now.Add(-2 * time.Minute)) // < 3m warmup
	_, _ = cs.CoreV1().Pods(ns).Update(t.Context(), pod, metav1.UpdateOptions{})

	chk.konnProbeFn = func(_ context.Context, pod *corev1.Pod, _, _ string, _ *rest.Config) error {
		if pod.Name == pod0 {
			return errors.New("dial timeout")
		}
		return nil
	}
	chk.podLogFn = func(_ context.Context, pod *corev1.Pod, _ kube.PodLogOpts, match func(string) bool) (bool, time.Time, time.Time, error) {
		if pod.Name == pod0 {
			ts := now.Add(-time.Minute)
			return match(ts.UTC().Format(time.RFC3339Nano) + ` E1 backend_manager.go:180] Removed connection that is not the first connection`), ts, now, nil
		}
		return false, time.Time{}, now, nil
	}

	// Confirmed (logCorrob=true) while pod age is 2m (< 3m): gauge must stay suppressed.
	_ = probetest.Drive(t, t.Context(), p, chk)
	if v, ok := konnPoisonedGaugeVal(t, clusterKey, pod0, "w-node-1"); ok {
		t.Fatalf("pod_poisoned emitted for <3m pod: (%v, %v)", v, ok)
	}

	// Advance +2m (pod age = 4m >= 3m) with confirmed streak=2 -> gauge must emit!
	now = now.Add(2 * time.Minute)
	probetest.FreezeNow(p, now)
	_ = probetest.Drive(t, t.Context(), p, chk)
	if v, ok := konnPoisonedGaugeVal(t, clusterKey, pod0, "w-node-1"); !ok || v != 1 {
		t.Fatalf("pod_poisoned after >=3m warmup = (%v, %v), want (1, true)", v, ok)
	}
}

func TestHCPKonnectivityProbeWorkerPanicRecovered(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ns, cluster := "kmc-clusters", "konn-panic"
	clusterKey := ns + "/" + cluster
	pod0 := "kmc-" + cluster + "-0"
	t.Cleanup(func() {
		hcpKonnPodPoisonedGauge.DeleteLabelValues(clusterKey, pod0, "w-node-1")
	})

	_, p, chk, _ := setupKonnGuardianFixture(t, ns, cluster, now)
	chk.konnProbeFn = func(_ context.Context, pod *corev1.Pod, _, _ string, _ *rest.Config) error {
		if pod.Name == pod0 {
			panic("simulated konnectivity probe nil deref")
		}
		return nil
	}

	// Must NOT crash the process: poolx.ForEachBounded recovers the panic into
	// a probe failure for pod0 while healthy sibling probes still complete.
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("expected check FAIL after recovered worker panic on %s, got Pass=true", pod0)
	}
	if chk.konnDiffStreak[types.UID(ns+"-"+pod0+"-uid")] != 1 {
		t.Fatalf("konnDiffStreak[%s] = %d, want 1", pod0, chk.konnDiffStreak[types.UID(ns+"-"+pod0+"-uid")])
	}
}
