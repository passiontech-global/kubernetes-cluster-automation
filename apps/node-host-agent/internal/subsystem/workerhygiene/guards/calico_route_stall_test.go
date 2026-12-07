// calico_route_stall_test.go — unit coverage for Calico Felix silent
// datastore watch-stall detection (/32 cali* main-table route missing)
// and guarded calico-node pod recycle.
package guards_test

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/guards"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func setupCalicoRouteTest(t *testing.T, felixAge time.Duration, pods ...runtime.Object) (*env, *corev1.Pod, *guards.CalicoCheck) {
	t.Helper()
	felix := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system",
			Name:      "calico-node-abc12",
			UID:       types.UID("calico-uid-route"),
		},
		Spec: corev1.PodSpec{NodeName: "w1", HostNetwork: true},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
		},
	}
	peerFelix := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system",
			Name:      "calico-node-peer2",
			UID:       types.UID("calico-uid-peer2"),
		},
		Spec: corev1.PodSpec{NodeName: "w2", HostNetwork: true},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			Conditions: []corev1.PodCondition{{
				Type:   corev1.PodReady,
				Status: corev1.ConditionTrue,
			}},
		},
	}
	objs := make([]runtime.Object, 0, len(pods)+2)
	objs = append(objs, felix, peerFelix)
	objs = append(objs, pods...)
	e := fixture(t, objs...)
	now := e.H.Deps.Cfg.Seams.Host.Clock.Now()
	felix.Status.StartTime = &metav1.Time{Time: now.Add(-felixAge)}
	e.H.Deps.Cfg.NodeName = "w1"
	e.H.Deps.Cfg.ConsecNeeded = 2
	e.H.Deps.Cfg.MinRestartInterval = 30 * time.Minute
	e.H.Deps.Cfg.Calico.FelixReadyURL = "http://127.0.0.1:9099/readiness"
	e.Status["http://127.0.0.1:9099/readiness"] = http.StatusOK
	if err := os.MkdirAll(filepath.Join(e.SysNet, "cali1234"), 0o755); err != nil {
		t.Fatal(err)
	}
	chk := wdepstest.Check[*guards.CalicoCheck](e.H, wdeps.CheckCalico)
	return e, felix, chk
}

func makeAppPod(ns, name, ip string, age time.Duration, now time.Time) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			UID:               types.UID("uid-" + name),
			CreationTimestamp: metav1.NewTime(now.Add(-age)),
		},
		Spec: corev1.PodSpec{NodeName: "w1"},
		Status: corev1.PodStatus{
			Phase:     corev1.PodRunning,
			PodIP:     ip,
			StartTime: &metav1.Time{Time: now.Add(-age)},
			Conditions: []corev1.PodCondition{{
				Type:               corev1.PodReadyToStartContainers,
				Status:             corev1.ConditionTrue,
				LastTransitionTime: metav1.NewTime(now.Add(-age)),
			}},
		},
	}
}

func TestCalicoRouteStallNoOpOnCilium(t *testing.T) {
	e, felix, chk := setupCalicoRouteTest(t, 30*time.Minute)
	now := e.H.Deps.Cfg.Seams.Host.Clock.Now()
	app := makeAppPod("apps", "api-1", "10.244.1.10", 10*time.Minute, now)
	wdepstest.WriteFile(t, filepath.Join(e.SysNet, "cilium_host"), "")
	routesCalled := false
	e.H.Deps.Cfg.Seams.Host.CalicoHostRoutesFn = func(int) (map[string]string, error) {
		routesCalled = true
		return map[string]string{}, nil
	}

	env := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*felix, *app}}
	chk.Run(context.Background(), env)
	chk.Run(context.Background(), env)

	if routesCalled {
		t.Fatal("CalicoHostRoutesFn must not be called on Cilium nodes")
	}
	if _, err := e.CS.CoreV1().Pods("kube-system").Get(context.Background(), felix.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("calico-node pod touched on Cilium node: %v", err)
	}
}

func TestCalicoRouteStallIgnoresFreshAndHostNetworkPods(t *testing.T) {
	e, felix, chk := setupCalicoRouteTest(t, 30*time.Minute)
	now := e.H.Deps.Cfg.Seams.Host.Clock.Now()
	fresh := makeAppPod("apps", "fresh-1", "10.244.1.11", 60*time.Second, now)
	hostNet := makeAppPod("kube-system", "kube-proxy-1", "169.58.175.45", 10*time.Minute, now)
	hostNet.Spec.HostNetwork = true
	noIP := makeAppPod("apps", "noip-1", "", 10*time.Minute, now)
	healthy := makeAppPod("apps", "healthy-1", "10.244.1.12", 10*time.Minute, now)

	e.H.Deps.Cfg.Seams.Host.CalicoHostRoutesFn = func(int) (map[string]string, error) {
		return map[string]string{"10.244.1.12": "cali9999"}, nil
	}

	env := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*felix, *fresh, *hostNet, *noIP, *healthy}}
	chk.Run(context.Background(), env)
	chk.Run(context.Background(), env)

	if got := testutil.ToFloat64(e.H.CalicoRouteStalledPods); got != 0 {
		t.Fatalf("CalicoRouteStalledPods = %v, want 0", got)
	}
	if _, err := e.CS.CoreV1().Pods("kube-system").Get(context.Background(), felix.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("calico-node must not be deleted for fresh/hostNetwork/noIP/routed pods: %v", err)
	}
}

func TestCalicoRouteStallDebounceAndHealWithGuards(t *testing.T) {
	e, felix, chk := setupCalicoRouteTest(t, 30*time.Minute)
	now := e.H.Deps.Cfg.Seams.Host.Clock.Now()
	stalled := makeAppPod("concourse", "worker-0", "10.244.1.50", 5*time.Minute, now)
	e.H.Deps.Cfg.Seams.Host.CalicoHostRoutesFn = func(int) (map[string]string, error) {
		// /32 dev cali* route missing (only blackhole /24 exists in kernel).
		return map[string]string{}, nil
	}
	env := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*felix, *stalled}}

	// Cycle 1: debounced — pod stays present, gauge=1.
	chk.Run(context.Background(), env)
	if got := testutil.ToFloat64(e.H.CalicoRouteStalledPods); got != 1 {
		t.Fatalf("CalicoRouteStalledPods = %v, want 1", got)
	}
	if _, err := e.CS.CoreV1().Pods("kube-system").Get(context.Background(), felix.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("calico-node deleted prematurely on 1st failing cycle: %v", err)
	}

	// Cycle 2: 2nd consecutive failing sweep -> deletes local calico-node and emits local_host active gauge!
	chk.Run(context.Background(), env)
	if got := testutil.ToFloat64(e.H.CalicoRouteStallActive.WithLabelValues("w1", "local_host")); got != 1 {
		t.Fatalf("CalicoRouteStallActive{local_host} = %v, want 1", got)
	}
	if _, err := e.CS.CoreV1().Pods("kube-system").Get(context.Background(), felix.Name, metav1.GetOptions{}); err == nil {
		t.Fatal("calico-node pod was not deleted after 2 consecutive route-stall sweeps")
	}
	if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckCalico, "route_stall_pod_delete")); got != 1 {
		t.Fatalf("route_stall_pod_delete actions = %v, want 1", got)
	}
	if log := e.LogLines(t); !strings.Contains(log, "ACTION: calico-hygiene deleted pod kube-system/calico-node-abc12 - missing /32 cali* host routes") {
		t.Fatalf("missing ACTION log line, got:\n%s", log)
	}

	// Simulate DaemonSet replacement calico-node pod (<5m young) -> skipped until >=5m AND cooldown elapsed.
	now2 := e.H.Deps.Cfg.Seams.Host.Clock.Now().Add(2 * time.Minute)
	e.Now = now2
	felixYoung := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "calico-node-new01", UID: types.UID("calico-uid-new")},
		Spec:       corev1.PodSpec{NodeName: "w1", HostNetwork: true},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, StartTime: &metav1.Time{Time: now2.Add(-time.Minute)}},
	}
	if _, err := e.CS.CoreV1().Pods("kube-system").Create(context.Background(), felixYoung, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	env2 := &wdeps.CycleEnv{WorkerActive: true, APIOK: true, Pods: []corev1.Pod{*felixYoung, *stalled}}
	chk.Run(context.Background(), env2)
	chk.Run(context.Background(), env2)
	if _, err := e.CS.CoreV1().Pods("kube-system").Get(context.Background(), felixYoung.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("young calico-node (<5m) must NOT be deleted: %v", err)
	}

	// Age past 5m (10m total) -> still blocked by 30m cooldown!
	now3 := now2.Add(8 * time.Minute)
	e.Now = now3
	chk.Run(context.Background(), env2)
	chk.Run(context.Background(), env2)
	if _, err := e.CS.CoreV1().Pods("kube-system").Get(context.Background(), felixYoung.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("calico-node within 30m cooldown must NOT be deleted: %v", err)
	}
}

func TestCalicoRouteStallMaintenanceHoldSkipsRestart(t *testing.T) {
	e, felix, chk := setupCalicoRouteTest(t, 30*time.Minute)
	now := e.H.Deps.Cfg.Seams.Host.Clock.Now()
	stalled := makeAppPod("concourse", "worker-0", "10.244.1.50", 5*time.Minute, now)
	e.H.Deps.Cfg.Seams.Host.CalicoHostRoutesFn = func(int) (map[string]string, error) {
		return map[string]string{}, nil
	}
	e.H.Cfg.Coord = &nodecoord.Coord{
		Now: func() time.Time { return now },
		GetAnnos: func(context.Context) (map[string]string, error) {
			return map[string]string{
				nodecond.AnnoClusterMaintenanceUntil: now.Add(time.Hour).UTC().Format(time.RFC3339),
			}, nil
		},
	}
	env := &wdeps.CycleEnv{
		WorkerActive: true,
		APIOK:        true,
		Pods:         []corev1.Pod{*felix, *stalled},
	}
	chk.Run(context.Background(), env)
	chk.Run(context.Background(), env)
	if _, err := e.CS.CoreV1().Pods("kube-system").Get(context.Background(), felix.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("calico-node must NOT be deleted during maintenance hold: %v", err)
	}
}
