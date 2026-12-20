package resources

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	json "encoding/json/v2"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/version"
	"k8s.io/client-go/discovery"
	fakediscovery "k8s.io/client-go/discovery/fake"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
)

type fakeServerVersionDiscovery struct {
	*fakediscovery.FakeDiscovery
	fn func() (*version.Info, error)
}

func (f fakeServerVersionDiscovery) ServerVersion() (*version.Info, error) {
	return f.fn()
}

type fakeServerVersionCS struct {
	kubernetes.Interface
	disc discovery.DiscoveryInterfaces
}

func (f fakeServerVersionCS) Discovery() discovery.DiscoveryInterfaces {
	return f.disc
}

func withServerVersionCS(cs *fake.Clientset, fn func() (*version.Info, error)) kubernetes.Interface {
	return fakeServerVersionCS{
		Interface: cs,
		disc: fakeServerVersionDiscovery{
			FakeDiscovery: cs.Discovery().(*fakediscovery.FakeDiscovery),
			fn:            fn,
		},
	}
}

func makeSkewNode(name, kubelet, runtime, kernel string) *corev1.Node {
	n := probetest.ReadyWorkerNode(name, "", 0, false)
	n.Status.NodeInfo = corev1.NodeSystemInfo{
		KubeletVersion:          kubelet,
		ContainerRuntimeVersion: runtime,
		KernelVersion:           kernel,
	}
	return n
}

func makeHelmReleaseSecret(ns, release string, rev int, status, manifest string) *corev1.Secret {
	relJSON, _ := json.Marshal(map[string]any{
		"name":      release,
		"namespace": ns,
		"version":   rev,
		"manifest":  manifest,
	})
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write(relJSON)
	_ = gz.Close()
	encoded := base64.StdEncoding.EncodeToString(gzBuf.Bytes())

	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      "sh.helm.release.v1." + release + ".v" + string(rune('0'+rev)),
			Labels: map[string]string{
				"owner":  "helm",
				"status": status,
				"name":   release,
			},
		},
		Type: helmReleaseSecretTypeName,
		Data: map[string][]byte{
			"release": []byte(encoded),
		},
	}
}

func TestK8sVersionSkewAPIGuardNodeSkewAndFleetDrift(t *testing.T) {
	k8sVersionSkewGauge.Reset()
	helmRemovedAPIGauge.Reset()
	t.Cleanup(func() {
		k8sVersionSkewGauge.Reset()
		helmRemovedAPIGauge.Reset()
	})

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	n1 := makeSkewNode("node-ok-1", "v1.33.1", "containerd://1.7.20", "6.8.0-45-generic")
	n2 := makeSkewNode("node-ok-2", "v1.31.4", "containerd://1.7.20", "6.8.0-45-generic")
	nNewer := makeSkewNode("node-newer", "v1.34.0", "containerd://1.7.20", "6.8.0-45-generic")
	nOld := makeSkewNode("node-old", "v1.30.9", "containerd://1.7.18", "6.6.0-10-generic")

	cs := fake.NewSimpleClientset(n1, n2, nNewer, nOld)
	cs.Discovery().(*fakediscovery.FakeDiscovery).FakedServerVersion = &version.Info{
		Major: "1", Minor: "33", GitVersion: "v1.33.2",
	}
	d := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(d, base)

	chk := NewK8sVersionSkewAPIGuardCheck(d)

	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected failure on version skew and runtime/kernel drift")
	}

	want := [][2]string{
		{"node-newer", skewReasonKubeletNewer},
		{"node-old", skewReasonKubeletTooOld},
		{"node-old", skewReasonRuntimeDrift},
		{"node-old", skewReasonKernelDrift},
	}
	for _, w := range want {
		if got := testutil.ToFloat64(k8sVersionSkewGauge.WithLabelValues(w[0], w[1])); got != 1 {
			t.Fatalf("expected skew gauge=1 for %v, got %v", w, got)
		}
	}
	if m := probetest.FindMetric(t, "node_automation_k8s_version_skew", map[string]string{
		"node": "node-ok-2", "reason": skewReasonKubeletTooOld,
	}); m != nil {
		t.Fatal("kubelet 1.31 with apiserver 1.33 (lag=2) must be allowed")
	}

	evs, err := cs.EventsV1().Events(metav1.NamespaceDefault).List(context.Background(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 4 {
		t.Fatalf("expected 4 K8sVersionSkewDetected events, got %d err=%v", len(evs.Items), err)
	}
}

func TestK8sVersionSkewAPIGuardHelmScanHeavyCadenceAndZipBomb(t *testing.T) {
	k8sVersionSkewGauge.Reset()
	helmRemovedAPIGauge.Reset()
	t.Cleanup(func() {
		k8sVersionSkewGauge.Reset()
		helmRemovedAPIGauge.Reset()
	})

	t.Setenv("NODE_AUTOMATION_TARGET_K8S_MINOR", "1.35")

	base := time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC)

	// Rev 1 (superseded) uses v1beta1 PDB; Rev 2 (deployed) uses flowcontrol/v1beta3 + networking/v1alpha1 IPAddress.
	secOld := makeHelmReleaseSecret("apps", "my-chart", 1, "superseded", "apiVersion: policy/v1beta1\nkind: PodDisruptionBudget\n")
	secDeployed := makeHelmReleaseSecret("apps", "my-chart", 2, "deployed",
		"apiVersion: flowcontrol.apiserver.k8s.io/v1beta3\nkind: FlowSchema\n---\napiVersion: networking.k8s.io/v1alpha1\nkind: IPAddress\n---\napiVersion: apps/v1\nkind: Deployment\n")

	// Zip-bomb style >8MiB decompressed payload must fail safely without panic or OOM.
	var bombBuf bytes.Buffer
	gzBomb := gzip.NewWriter(&bombBuf)
	_, _ = gzBomb.Write([]byte(`{"manifest":"` + strings.Repeat("A", helmReleaseMaxDecompressed+4096) + `"}`))
	_ = gzBomb.Close()
	secBomb := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "sh.helm.release.v1.bomb.v1",
			Labels:    map[string]string{"owner": "helm", "status": "deployed", "name": "bomb"},
		},
		Type: helmReleaseSecretTypeName,
		Data: map[string][]byte{"release": []byte(base64.StdEncoding.EncodeToString(bombBuf.Bytes()))},
	}

	cs := fake.NewSimpleClientset(secOld, secDeployed, secBomb)
	cs.Discovery().(*fakediscovery.FakeDiscovery).FakedServerVersion = &version.Info{
		Major: "1", Minor: "33", GitVersion: "v1.33.0",
	}
	d := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewK8sVersionSkewAPIGuardCheck(d)

	// Sweep 1: HeavyCadence due -> detects removed APIs in deployed chart (ignores superseded).
	probetest.FreezeNow(d, base)
	res1 := probetest.Drive(t, context.Background(), d, chk)
	if res1.Pass || res1.Infra != nil {
		t.Fatalf("expected helm removed API failure without Infra error, got %+v", res1)
	}
	if got := testutil.ToFloat64(helmRemovedAPIGauge.WithLabelValues("apps", "my-chart", "flowcontrol.apiserver.k8s.io/v1beta3/FlowSchema")); got != 1 {
		t.Fatalf("expected FlowSchema removed API gauge=1, got %v", got)
	}
	if got := testutil.ToFloat64(helmRemovedAPIGauge.WithLabelValues("apps", "my-chart", "networking.k8s.io/v1alpha1/IPAddress")); got != 1 {
		t.Fatalf("expected IPAddress removed API gauge=1, got %v", got)
	}
	if m := probetest.FindMetric(t, "node_automation_helm_removed_api", map[string]string{
		"namespace": "apps", "release": "my-chart", "gvk": "policy/v1beta1/PodDisruptionBudget",
	}); m != nil {
		t.Fatal("superseded Helm revision must not be flagged")
	}

	// Update secret to clean manifest, run within 30m HeavyCadence -> cached findings still reported without re-list.
	cleanSec := makeHelmReleaseSecret("apps", "my-chart", 3, "deployed", "apiVersion: apps/v1\nkind: Deployment\n")
	_, _ = cs.CoreV1().Secrets("apps").Create(context.Background(), cleanSec, metav1.CreateOptions{})
	_ = cs.CoreV1().Secrets("apps").Delete(context.Background(), secDeployed.Name, metav1.DeleteOptions{})
	_ = cs.CoreV1().Secrets("apps").Delete(context.Background(), secBomb.Name, metav1.DeleteOptions{})

	probetest.FreezeNow(d, base.Add(10*time.Minute))
	resCached := probetest.Drive(t, context.Background(), d, chk)
	if resCached.Pass {
		t.Fatal("expected cached helm findings between 30m heavy scans")
	}

	// Advance past 30m HeavyCadence -> re-scans and clears gauges.
	probetest.FreezeNow(d, base.Add(31*time.Minute))
	resClear := probetest.Drive(t, context.Background(), d, chk)
	if !resClear.Pass {
		t.Fatalf("expected pass after clean Helm release on next heavy scan, got %+v", resClear)
	}
	if m := probetest.FindMetric(t, "node_automation_helm_removed_api", map[string]string{
		"namespace": "apps", "release": "my-chart", "gvk": "flowcontrol.apiserver.k8s.io/v1beta3/FlowSchema",
	}); m != nil {
		t.Fatal("expected helm removed API gauge pruned after upgrade")
	}
}

func TestK8sVersionSkewAPIGuardServerVersionErrSkipsHelmScan(t *testing.T) {
	helmRemovedAPIGauge.Reset()
	k8sVersionSkewGauge.Reset()
	t.Cleanup(func() {
		helmRemovedAPIGauge.Reset()
		k8sVersionSkewGauge.Reset()
	})

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	// Chart uses FlowSchema v1beta3 (removed in 1.32, valid on 1.31 when target=1.32? No, wait:
	// use policy/v1beta1/PodDisruptionBudget vs networking.k8s.io/v1alpha1/IPAddress:
	// IPAddress v1alpha1 is removed in 1.35, NOT in 1.32! So on a 1.31 cluster (target 1.32) it's clean!)
	sec := makeHelmReleaseSecret("apps", "my-chart", 1, "deployed",
		"apiVersion: networking.k8s.io/v1alpha1\nkind: IPAddress\n")
	cs := fake.NewSimpleClientset(sec)
	failVer := true
	d := probetest.NewDeps(withServerVersionCS(cs, func() (*version.Info, error) {
		if failVer {
			return nil, errors.New("apiserver unreachable")
		}
		return &version.Info{Major: "1", Minor: "31", GitVersion: "v1.31.0"}, nil
	}), probetest.OpDyn())
	chk := NewK8sVersionSkewAPIGuardCheck(d)

	// Sweep 1: srvErr != nil and no targetMinorOverride -> skips scanHelmDue (must NOT fall back to 1.35 and cache 30m false positive).
	probetest.FreezeNow(d, base)
	res1 := probetest.Drive(t, context.Background(), d, chk)
	if res1.Infra == nil {
		t.Fatalf("expected Infra error when serverVersion fails, got %+v", res1)
	}
	if m := probetest.FindMetric(t, "node_automation_helm_removed_api", map[string]string{
		"namespace": "apps", "release": "my-chart", "gvk": "networking.k8s.io/v1alpha1/IPAddress",
	}); m != nil {
		t.Fatalf("must NOT emit 1.35 fallback removed API gauge on serverVersion error, got %v", m)
	}

	// Sweep 2 at +1m: serverVersion recovers as 1.31 (target=1.32) -> Helm scan runs immediately and passes!
	failVer = false
	probetest.FreezeNow(d, base.Add(time.Minute))
	res2 := probetest.Drive(t, context.Background(), d, chk)
	if !res2.Pass || res2.Infra != nil {
		t.Fatalf("expected clean Pass when serverVersion recovers to 1.31, got %+v", res2)
	}
}

func TestK8sVersionSkewAPIGuardCachesServerVersionPerCadence(t *testing.T) {
	k8sVersionSkewGauge.Reset()
	helmRemovedAPIGauge.Reset()
	t.Cleanup(func() {
		k8sVersionSkewGauge.Reset()
		helmRemovedAPIGauge.Reset()
	})

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	node := makeSkewNode("n1", "v1.33.1", "containerd://1.7.20", "6.8.0-45-generic")
	cs := fake.NewSimpleClientset(node)
	var calls int
	d := probetest.NewDeps(withServerVersionCS(cs, func() (*version.Info, error) {
		calls++
		return &version.Info{Major: "1", Minor: "33", GitVersion: "v1.33.2"}, nil
	}), probetest.OpDyn())
	chk := NewK8sVersionSkewAPIGuardCheck(d)

	probetest.FreezeNow(d, base)
	_ = probetest.Drive(t, context.Background(), d, chk)
	probetest.FreezeNow(d, base.Add(10*time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)
	if calls != 1 {
		t.Fatalf("ServerVersion calls within 30m cadence = %d, want 1", calls)
	}

	probetest.FreezeNow(d, base.Add(31*time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)
	if calls != 2 {
		t.Fatalf("ServerVersion calls after 30m cadence = %d, want 2", calls)
	}
}

func TestMajorityValueNoFalsePositiveOnTiesAndSmallClusters(t *testing.T) {
	cases := []struct {
		name   string
		counts map[string]int
		want   string
	}{
		{"single value", map[string]int{"6.8.0": 3}, ""},
		{"2-node 1v1 split", map[string]int{"6.8.0": 1, "6.6.0": 1}, ""},
		{"4-node 50/50 rolling upgrade", map[string]int{"6.8.0": 2, "6.6.0": 2}, ""},
		{"3-node 1/1/1 split", map[string]int{"a": 1, "b": 1, "c": 1}, ""},
		{"4-node 2/1/1 plurality without strict majority", map[string]int{"a": 2, "b": 1, "c": 1}, ""},
		{"3-node 2/1 strict majority", map[string]int{"6.8.0": 2, "6.6.0": 1}, "6.8.0"},
		{"4-node 3/1 strict majority", map[string]int{"containerd://1.7": 3, "containerd://1.6": 1}, "containerd://1.7"},
	}
	for _, tc := range cases {
		if got := majorityValue(tc.counts); got != tc.want {
			t.Errorf("%s: majorityValue(%v) = %q, want %q", tc.name, tc.counts, got, tc.want)
		}
	}

	// End-to-end 2-node split and 4-node 50/50 upgrade must Pass with 0 skew findings.
	k8sVersionSkewGauge.Reset()
	t.Cleanup(k8sVersionSkewGauge.Reset)
	for _, nodes := range [][]*corev1.Node{
		{
			makeSkewNode("n1", "v1.33.1", "containerd://1.7.20", "6.8.0"),
			makeSkewNode("n2", "v1.33.1", "containerd://1.7.21", "6.9.0"),
		},
		{
			makeSkewNode("n1", "v1.33.1", "containerd://1.7.20", "6.8.0"),
			makeSkewNode("n2", "v1.33.1", "containerd://1.7.20", "6.8.0"),
			makeSkewNode("n3", "v1.33.1", "containerd://1.7.21", "6.9.0"),
			makeSkewNode("n4", "v1.33.1", "containerd://1.7.21", "6.9.0"),
		},
	} {
		objs := make([]any, 0, len(nodes))
		_ = objs
		cs := fake.NewSimpleClientset(nodes[0], nodes[1])
		if len(nodes) == 4 {
			cs = fake.NewSimpleClientset(nodes[0], nodes[1], nodes[2], nodes[3])
		}
		cs.Discovery().(*fakediscovery.FakeDiscovery).FakedServerVersion = &version.Info{
			Major: "1", Minor: "33", GitVersion: "v1.33.1",
		}
		d := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewK8sVersionSkewAPIGuardCheck(d)
		res := probetest.Drive(t, context.Background(), d, chk)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected Pass on %d-node tie/50-50 cluster, got %+v", len(nodes), res)
		}
	}
}
