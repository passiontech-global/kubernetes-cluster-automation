package k0smotron

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	discoveryfake "k8s.io/client-go/discovery/fake"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

type hcpGuardianTestHarness struct {
	*HCPGuardianCheck
	mc *probefw.ManagedCheck
}

func (h *hcpGuardianTestHarness) Run(ctx context.Context) probefw.Result {
	return h.mc.Run(ctx)
}

func newHCPGuardianTestHarness(d *probefw.Deps) *hcpGuardianTestHarness {
	nsCSV := envx.Getenv("NODE_AUTOMATION_K0SMOTRON_HCP_NAMESPACES", "")
	nsSet := envx.ParseCommaSet(nsCSV)
	logEnabled := envx.Gate("NODE_AUTOMATION_K0SMOTRON_HCP_LOG_TAIL_ENABLED", true)
	wedgeCycles := envx.GetenvIntMin("NODE_AUTOMATION_K0SMOTRON_HCP_WEDGE_CYCLES", defaultWedgeCycles, 1)
	healCooldown := envx.GetenvDuration("NODE_AUTOMATION_K0SMOTRON_HCP_HEAL_COOLDOWN", defaultHealCooldown)
	pkiDays := envx.GetenvIntMin("NODE_AUTOMATION_K0SMOTRON_HCP_PKI_WARN_DAYS", defaultPKIWarnDays, 1)
	stallMinAge := envx.GetenvDuration("NODE_AUTOMATION_K0SMOTRON_HCP_STALL_MIN_AGE", defaultStallMinAge)

	c := &HCPGuardianCheck{
		Deps:             d,
		targetNamespaces: nsSet,
		logTailEnabled:   logEnabled,
		wedgeCycles:      wedgeCycles,
		healCooldown:     healCooldown,
		pkiWarnWindow:    time.Duration(pkiDays) * 24 * time.Hour,
		stallMinAge:      stallMinAge,
		probeStates:      map[string]*hcpPodProbeState{},
		logCursor:        map[types.UID]time.Time{},
		clusterClient:    map[string]cachedClusterClient{},
	}
	mc := probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameHCPGuardian,
		Gauge:         hcpUnhealthyGauge,
		WhyPrefix:     CheckNameHCPGuardian + ": ",
		JoinSep:       "; ",
		EventCooldown: hcpEventCooldown,
		EventMaxSweep: hcpMaxEventsSweep,
		Run:           c.run,
	})
	return &hcpGuardianTestHarness{HCPGuardianCheck: c, mc: mc}
}

func newHCPMgmtDeps(cs *fake.Clientset, dyn dynamic.Interface) *probefw.Deps {
	fd := cs.Discovery().(*discoveryfake.FakeDiscovery)
	fd.Resources = append(fd.Resources, &metav1.APIResourceList{
		GroupVersion: "controlplane.cluster.x-k8s.io/v1beta2",
		APIResources: []metav1.APIResource{{Name: "k0smotroncontrolplanes", Kind: "K0smotronControlPlane"}},
	})
	return probetest.NewDeps(cs, dyn)
}

func makeKCP(ns, name, clusterName string, ready bool, certSecret string) *unstructured.Unstructured {
	obj := map[string]any{
		"apiVersion": "controlplane.cluster.x-k8s.io/v1beta2",
		"kind":       "K0smotronControlPlane",
		"metadata": map[string]any{
			"name":      name,
			"namespace": ns,
			"labels":    map[string]any{"cluster.x-k8s.io/cluster-name": clusterName},
			"uid":       string(types.UID("kcp-" + ns + "-" + name)),
		},
		"spec": map[string]any{
			"version": "v1.34.1+k0s.0",
		},
		"status": map[string]any{
			"ready": ready,
		},
	}
	if certSecret != "" {
		spec := obj["spec"].(map[string]any)
		spec["certificateRefs"] = []any{
			map[string]any{"name": certSecret, "type": "ca"},
		}
	}
	return &unstructured.Unstructured{Object: obj}
}

func makeRemoteMachine(ns, name, clusterName string, ready bool) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "infrastructure.cluster.x-k8s.io/v1beta1",
		"kind":       "RemoteMachine",
		"metadata": map[string]any{
			"name":      name,
			"namespace": ns,
			"labels":    map[string]any{"cluster.x-k8s.io/cluster-name": clusterName},
			"uid":       string(types.UID("rm-" + ns + "-" + name)),
		},
		"status": map[string]any{
			"ready": ready,
		},
	}}
}

func makeHCPPod(ns, name, clusterName, ip string, port int32, ready bool) *corev1.Pod {
	condStatus := corev1.ConditionTrue
	if !ready {
		condStatus = corev1.ConditionFalse
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: ns,
			UID:       types.UID("uid-" + name),
			Labels: map[string]string{
				"app":     "k0smotron",
				"cluster": clusterName,
			},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "StatefulSet",
				Name:       "kmc-" + clusterName,
				UID:        types.UID("sts-" + clusterName),
				Controller: ptr.To(true),
			}},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name:  "controller",
				Image: "k0sproject/k0s:test",
				Ports: []corev1.ContainerPort{{
					Name:          "api",
					ContainerPort: port,
				}},
			}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			PodIP: ip,
			Conditions: []corev1.PodCondition{{
				Type:   corev1.PodReady,
				Status: condStatus,
			}},
		},
	}
}

func makeTestCertPEM(t *testing.T, dnsNames []string, ips []net.IP, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "k0smotron-test"},
		NotBefore:             notAfter.Add(-365 * 24 * time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM
}

func buildTestKubeconfigSecret(ns, cluster string, caPEM []byte, token string) *corev1.Secret {
	caB64 := base64.StdEncoding.EncodeToString(caPEM)
	kc := fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: child
  cluster:
    certificate-authority-data: %s
    server: https://k8s-child.example.com:6443
contexts:
- name: default
  context:
    cluster: child
    user: admin
current-context: default
users:
- name: admin
  user:
    token: %s
`, caB64, token)
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:            cluster + "-kubeconfig",
			Namespace:       ns,
			ResourceVersion: "1",
		},
		Data: map[string][]byte{
			"value": []byte(kc),
		},
	}
}

func TestHCPGuardianAbsentCRDAndEmptyClusterPass(t *testing.T) {
	d := newHCPMgmtDeps(fake.NewSimpleClientset(), testutil.NewDynamicClient())
	chk := newHCPGuardianTestHarness(d)
	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("absent CRD must pass cleanly, got %+v", res)
	}

	d2 := newHCPMgmtDeps(fake.NewSimpleClientset(), testutil.NewDynamicClientWithCRDs())
	chk2 := newHCPGuardianTestHarness(d2)
	if res := probetest.Drive(t, t.Context(), d2, chk2); !res.Pass || res.Infra != nil {
		t.Fatalf("empty CRD list must pass cleanly, got %+v", res)
	}
}

func TestHCPGuardianWatchCacheWedgeAndHardFence(t *testing.T) {
	const ns = "kmc-nonprod"
	const cluster = "nonprod"
	clusterKey := ns + "/" + cluster
	testutil.CleanupMetric(t, hcpUnhealthyGauge, clusterKey, "kmc-nonprod-0", reasonWatchCacheWedged)
	testutil.CleanupMetric(t, hcpUnhealthyGauge, clusterKey, "kmc-nonprod-1", reasonWatchCacheWedged)
	testutil.CleanupMetric(t, hcpRVGapGauge, clusterKey, "kmc-nonprod-0")
	testutil.CleanupMetric(t, hcpRVGapGauge, clusterKey, "kmc-nonprod-1")

	t.Run("deletes wedged pod after 3 cycles when healthy sibling exists", func(t *testing.T) {
		kcp := makeKCP(ns, cluster, cluster, true, "")
		pod0 := makeHCPPod(ns, "kmc-nonprod-0", cluster, "10.244.1.10", 6443, true)
		pod1 := makeHCPPod(ns, "kmc-nonprod-1", cluster, "10.244.2.10", 6443, true)
		kc := buildTestKubeconfigSecret(ns, cluster, []byte("unused"), "tok")
		cs := fake.NewSimpleClientset(pod0, pod1, kc)
		dyn := testutil.NewDynWithCRDs(kcp)
		d := newHCPMgmtDeps(cs, dyn)
		base := time.Date(2026, 12, 4, 1, 0, 0, 0, time.UTC)
		probetest.FreezeNow(d, base)

		chk := newHCPGuardianTestHarness(d)
		chk.logTailEnabled = false
		var cycle int64
		chk.podProbeFn = func(_ context.Context, pod *corev1.Pod, _ string, _ *rest.Config) podRVProbeResult {
			c := atomic.LoadInt64(&cycle)
			if pod.Name == "kmc-nonprod-0" {
				// Frozen cache_rv while live_rv climbs each cycle.
				return podRVProbeResult{liveRV: 1000 + c*50, cacheRV: 1000}
			}
			// Healthy sibling advances both.
			return podRVProbeResult{liveRV: 1000 + c*50, cacheRV: 1000 + c*50}
		}

		// Cycles 0..2 establish baseline + 2 frozen deltas (no heal yet).
		for i := 0; i < 3; i++ {
			atomic.StoreInt64(&cycle, int64(i))
			probetest.FreezeNow(d, base.Add(time.Duration(i)*5*time.Minute))
			res := probetest.Drive(t, t.Context(), d, chk)
			if !res.Pass {
				t.Fatalf("cycle %d should still pass before reaching 3 frozen deltas: %+v", i, res)
			}
		}
		if _, err := cs.CoreV1().Pods(ns).Get(t.Context(), "kmc-nonprod-0", metav1.GetOptions{}); err != nil {
			t.Fatalf("pod-0 deleted too early: %v", err)
		}

		// Cycle 3 hits frozenStreak == 3 -> emits unhealthy and UID-deletes pod-0.
		atomic.StoreInt64(&cycle, 3)
		probetest.FreezeNow(d, base.Add(15*time.Minute))
		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass || !strings.Contains(res.Why, "watch-cache wedged") {
			t.Fatalf("cycle 3 expected watch-cache wedged failure, got %+v", res)
		}
		if _, err := cs.CoreV1().Pods(ns).Get(t.Context(), "kmc-nonprod-0", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected wedged kmc-nonprod-0 UID-deleted, got err=%v", err)
		}
		if _, err := cs.CoreV1().Pods(ns).Get(t.Context(), "kmc-nonprod-1", metav1.GetOptions{}); err != nil {
			t.Fatalf("healthy sibling kmc-nonprod-1 should not be touched: %v", err)
		}
		if v := ptestutil.ToFloat64(hcpUnhealthyGauge.WithLabelValues(clusterKey, "kmc-nonprod-0", reasonWatchCacheWedged)); v != 1 {
			t.Fatalf("unhealthy gauge = %v, want 1", v)
		}
	})

	t.Run("hard fence forbids deleting last or sole healthy pod", func(t *testing.T) {
		kcp := makeKCP(ns, cluster, cluster, true, "")
		pod0 := makeHCPPod(ns, "kmc-nonprod-0", cluster, "10.244.1.10", 6443, true)
		pod1 := makeHCPPod(ns, "kmc-nonprod-1", cluster, "10.244.2.10", 6443, false) // sibling not Ready!
		kc := buildTestKubeconfigSecret(ns, cluster, []byte("unused"), "tok")
		cs := fake.NewSimpleClientset(pod0, pod1, kc)
		dyn := testutil.NewDynWithCRDs(kcp)
		d := newHCPMgmtDeps(cs, dyn)
		base := time.Date(2026, 12, 4, 2, 0, 0, 0, time.UTC)

		chk := newHCPGuardianTestHarness(d)
		chk.logTailEnabled = false
		var cycle int64
		chk.podProbeFn = func(_ context.Context, pod *corev1.Pod, _ string, _ *rest.Config) podRVProbeResult {
			c := atomic.LoadInt64(&cycle)
			if pod.Name == "kmc-nonprod-1" {
				// Sibling probe itself advances cleanly, so ONLY the Ready guard blocks deletion.
				return podRVProbeResult{liveRV: 2000 + c*100, cacheRV: 2000 + c*100}
			}
			return podRVProbeResult{liveRV: 2000 + c*100, cacheRV: 2000}
		}

		for i := 0; i < 3; i++ {
			atomic.StoreInt64(&cycle, int64(i))
			probetest.FreezeNow(d, base.Add(time.Duration(i)*5*time.Minute))
			_ = probetest.Drive(t, t.Context(), d, chk)
		}
		atomic.StoreInt64(&cycle, 3)
		probetest.FreezeNow(d, base.Add(15*time.Minute))
		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass || !strings.Contains(res.Why, "watch-cache wedged") {
			t.Fatalf("expected watch-cache wedged verdict even when fence blocks delete, got %+v", res)
		}
		// Both pod-0 and pod-1 must still exist because pod-1 is NotReady -> 0 healthy siblings!
		if _, err := cs.CoreV1().Pods(ns).Get(t.Context(), "kmc-nonprod-0", metav1.GetOptions{}); err != nil {
			t.Fatalf("hard fence violated: sole healthy pod-0 deleted: %v", err)
		}
	})

	t.Run("hard fence forbids deletion when only Ready sibling has unverified probe", func(t *testing.T) {
		kcp := makeKCP(ns, cluster, cluster, true, "")
		pod0 := makeHCPPod(ns, "kmc-nonprod-0", cluster, "10.244.1.10", 6443, true)
		pod1 := makeHCPPod(ns, "kmc-nonprod-1", cluster, "", 6443, true) // Ready but no PodIP -> skipped!
		kc := buildTestKubeconfigSecret(ns, cluster, []byte("unused"), "tok")
		cs := fake.NewSimpleClientset(pod0, pod1, kc)
		dyn := testutil.NewDynWithCRDs(kcp)
		d := newHCPMgmtDeps(cs, dyn)
		base := time.Date(2026, 12, 4, 2, 30, 0, 0, time.UTC)

		chk := newHCPGuardianTestHarness(d)
		chk.logTailEnabled = false
		var cycle int64
		chk.podProbeFn = func(_ context.Context, _ *corev1.Pod, _ string, _ *rest.Config) podRVProbeResult {
			c := atomic.LoadInt64(&cycle)
			return podRVProbeResult{liveRV: 3000 + c*100, cacheRV: 3000}
		}

		for i := 0; i < 4; i++ {
			atomic.StoreInt64(&cycle, int64(i))
			probetest.FreezeNow(d, base.Add(time.Duration(i)*5*time.Minute))
			res := probetest.Drive(t, t.Context(), d, chk)
			if i == 3 && (res.Pass || !strings.Contains(res.Why, "watch-cache wedged")) {
				t.Fatalf("expected watch-cache wedged verdict when sibling probe skipped, got %+v", res)
			}
		}
		if _, err := cs.CoreV1().Pods(ns).Get(t.Context(), "kmc-nonprod-0", metav1.GetOptions{}); err != nil {
			t.Fatalf("hard fence violated: wedged pod-0 deleted with unverified Ready sibling: %v", err)
		}
	})
}

func TestHCPGuardianLiveTLSHTTPKubeconfigProbe(t *testing.T) {
	const ns = "kmc-production"
	const cluster = "prod"
	testutil.CleanupMetric(t, hcpRVGapGauge, ns+"/"+cluster, "kmc-prod-0")
	base := time.Now().UTC()
	caPEM, keyPEM := makeTestCertPEM(t, []string{"kubernetes.default.svc", "k8s-child.example.com"}, []net.IP{net.ParseIP("127.0.0.1")}, base.Add(90*24*time.Hour))
	cert, err := tls.X509KeyPair(caPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}

	var gotToken atomic.Value
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotToken.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("resourceVersion") == "0" {
			_, _ = fmt.Fprint(w, `{"metadata":{"resourceVersion":"4200"}}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"metadata":{"resourceVersion":"4250"}}`)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	_, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	portNum, _ := strconv.Atoi(portStr)

	kcp := makeKCP(ns, cluster, cluster, true, "")
	pod := makeHCPPod(ns, "kmc-prod-0", cluster, "127.0.0.1", int32(portNum), true)
	kc := buildTestKubeconfigSecret(ns, cluster, caPEM, "secret-token-xyz")
	cs := fake.NewSimpleClientset(pod, kc)
	d := newHCPMgmtDeps(cs, testutil.NewDynWithCRDs(kcp))
	probetest.FreezeNow(d, base)

	chk := newHCPGuardianTestHarness(d)
	chk.logTailEnabled = false
	res := probetest.Drive(t, t.Context(), d, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("live TLS probe failed: %+v", res)
	}
	if got, _ := gotToken.Load().(string); got != "Bearer secret-token-xyz" {
		t.Fatalf("bearer token = %q, want Bearer secret-token-xyz", got)
	}
	if gap := ptestutil.ToFloat64(hcpRVGapGauge.WithLabelValues(ns+"/"+cluster, "kmc-prod-0")); gap != 50 {
		t.Fatalf("rv gap gauge = %v, want 50", gap)
	}
}

func TestHCPGuardianOOMAndLogTailSignatures(t *testing.T) {
	const ns = "kmc-cicd"
	const cluster = "cicd"
	clusterKey := ns + "/" + cluster
	testutil.CleanupMetric(t, hcpUnhealthyGauge, clusterKey, "kmc-cicd-0", reasonOOMKilled)
	testutil.CleanupMetric(t, hcpUnhealthyGauge, clusterKey, "kmc-cicd-0", reasonCCMLeaseLoss)

	base := time.Date(2026, 12, 4, 3, 0, 0, 0, time.UTC)
	kcp := makeKCP(ns, cluster, cluster, true, "")
	pod := makeHCPPod(ns, "kmc-cicd-0", cluster, "10.244.3.10", 6443, true)
	pod.Status.ContainerStatuses = []corev1.ContainerStatus{{
		Name:         "k0s",
		RestartCount: 4,
		LastTerminationState: corev1.ContainerState{
			Terminated: &corev1.ContainerStateTerminated{
				Reason:     "OOMKilled",
				FinishedAt: metav1.NewTime(base.Add(-5 * time.Minute)),
			},
		},
	}}
	cs := fake.NewSimpleClientset(pod, buildTestKubeconfigSecret(ns, cluster, []byte("unused"), "tok"))
	d := newHCPMgmtDeps(cs, testutil.NewDynWithCRDs(kcp))
	probetest.FreezeNow(d, base)

	chk := newHCPGuardianTestHarness(d)
	chk.podProbeFn = func(_ context.Context, _ *corev1.Pod, _ string, _ *rest.Config) podRVProbeResult {
		return podRVProbeResult{liveRV: 100, cacheRV: 100}
	}
	logTS := base.Add(-2 * time.Minute)
	chk.podLogFn = func(_ context.Context, _ *corev1.Pod, _ kube.PodLogOpts, match func(string) bool) (bool, time.Time, time.Time, error) {
		line := logTS.Format(time.RFC3339Nano) + " ERROR ccm-lease-loss failed to renew cloud-controller-manager lease"
		return match(line), logTS, logTS, nil
	}

	res := probetest.Drive(t, t.Context(), d, chk)
	if res.Pass || !strings.Contains(res.Why, reasonOOMKilled) || !strings.Contains(res.Why, reasonCCMLeaseLoss) {
		t.Fatalf("expected OOMKilled + ccm_lease_loss failure, got %+v", res)
	}

	// Next sweep with the SAME old log timestamp and resolved OOM window: log freshness gate skips old line!
	pod.Status.ContainerStatuses = nil
	_, _ = cs.CoreV1().Pods(ns).Update(t.Context(), pod, metav1.UpdateOptions{})
	probetest.FreezeNow(d, base.Add(5*time.Minute))
	res2 := probetest.Drive(t, t.Context(), d, chk)
	if !res2.Pass {
		t.Fatalf("stale log line and resolved OOM must pass on next sweep: %+v", res2)
	}
}

func TestHCPGuardianPKICertExpiryAndStallAudit(t *testing.T) {
	const ns = "kmc-nonprod"
	const cluster = "nonprod"
	clusterKey := ns + "/" + cluster
	testutil.CleanupMetric(t, hcpUnhealthyGauge, clusterKey, "nonprod-ca", reasonPKICertExpiring)
	testutil.CleanupMetric(t, hcpUnhealthyGauge, clusterKey, cluster, reasonKCPNotReady)
	testutil.CleanupMetric(t, hcpUnhealthyGauge, clusterKey, "rm-1", reasonRemoteMachineStall)
	testutil.CleanupMetric(t, hcpPKICertExpirySecondsGauge, clusterKey, ns+"/nonprod-ca")

	base := time.Date(2026, 12, 4, 4, 0, 0, 0, time.UTC)
	caPEM, _ := makeTestCertPEM(t, []string{"ca"}, nil, base.Add(15*24*time.Hour)) // 15d < 30d threshold
	caSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "nonprod-ca", Namespace: ns, UID: "ca-uid"},
		Data:       map[string][]byte{"tls.crt": caPEM},
	}
	kcp := makeKCP(ns, cluster, cluster, false, "nonprod-ca")
	rm := makeRemoteMachine(ns, "rm-1", cluster, false)

	cs := fake.NewSimpleClientset(caSec)
	dyn := testutil.NewDynWithCRDs(kcp, rm)
	d := newHCPMgmtDeps(cs, dyn)
	probetest.FreezeNow(d, base)

	chk := newHCPGuardianTestHarness(d)
	// First sweep: PKI expiry triggers immediately, stalls start observing.
	res1 := probetest.Drive(t, t.Context(), d, chk)
	if res1.Pass || !strings.Contains(res1.Why, "expires at") {
		t.Fatalf("expected pki_cert_expiring on first sweep, got %+v", res1)
	}
	if got := ptestutil.ToFloat64(hcpUnhealthyGauge.WithLabelValues(clusterKey, "nonprod-ca", reasonPKICertExpiring)); got != 1 {
		t.Fatalf("pki_cert_expiring gauge = %v, want 1", got)
	}
	if strings.Contains(res1.Why, "K0smotronControlPlane") || strings.Contains(res1.Why, "RemoteMachine") {
		t.Fatalf("stalls must wait for stallMinAge window: %+v", res1)
	}

	// Second sweep past stallMinAge (15m): both KCP and RemoteMachine report stuck.
	probetest.FreezeNow(d, base.Add(20*time.Minute))
	res2 := probetest.Drive(t, t.Context(), d, chk)
	if res2.Pass || !strings.Contains(res2.Why, "K0smotronControlPlane") || !strings.Contains(res2.Why, "RemoteMachine") {
		t.Fatalf("expected KCP + RemoteMachine stall findings after stallMinAge, got %+v", res2)
	}
	if got := ptestutil.ToFloat64(hcpUnhealthyGauge.WithLabelValues(clusterKey, cluster, reasonKCPNotReady)); got != 1 {
		t.Fatalf("kcp_not_ready gauge = %v, want 1", got)
	}
	if got := ptestutil.ToFloat64(hcpUnhealthyGauge.WithLabelValues(clusterKey, "rm-1", reasonRemoteMachineStall)); got != 1 {
		t.Fatalf("remote_machine_not_ready gauge = %v, want 1", got)
	}
}

func TestHCPGuardianV1Beta2AvailableAndKubeconfigAndPKIInfraAndLogPairing(t *testing.T) {
	const ns = "kmc-nonprod"

	t.Run("recognizes v1beta2 Available=True and flags Available=False", func(t *testing.T) {
		const cluster = "v1b2"
		clusterKey := ns + "/" + cluster
		testutil.CleanupMetric(t, hcpUnhealthyGauge, clusterKey, cluster, reasonKCPNotReady)

		kcpAvail := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "controlplane.cluster.x-k8s.io/v1beta2",
			"kind":       "K0smotronControlPlane",
			"metadata": map[string]any{
				"name":      cluster,
				"namespace": ns,
				"labels":    map[string]any{"cluster.x-k8s.io/cluster-name": cluster},
				"uid":       "kcp-v1b2-ok",
			},
			"status": map[string]any{
				"conditions": []any{
					map[string]any{"type": "Available", "status": "True"},
				},
			},
		}}
		d := newHCPMgmtDeps(fake.NewSimpleClientset(), testutil.NewDynWithCRDs(kcpAvail))
		base := time.Date(2026, 12, 4, 5, 0, 0, 0, time.UTC)
		probetest.FreezeNow(d, base)
		chk := newHCPGuardianTestHarness(d)
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("v1beta2 Available=True must pass, got %+v", res)
		}
		probetest.FreezeNow(d, base.Add(20*time.Minute))
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("v1beta2 Available=True must remain healthy past stallMinAge, got %+v", res)
		}

		// Available=False must stay unhealthy even if legacy status.ready=true is set.
		kcpUnavail := kcpAvail.DeepCopy()
		kcpUnavail.Object["status"] = map[string]any{
			"ready": true,
			"conditions": []any{
				map[string]any{"type": "Available", "status": "False"},
			},
		}
		d2 := newHCPMgmtDeps(fake.NewSimpleClientset(), testutil.NewDynWithCRDs(kcpUnavail))
		probetest.FreezeNow(d2, base)
		chk2 := newHCPGuardianTestHarness(d2)
		_ = probetest.Drive(t, t.Context(), d2, chk2)
		probetest.FreezeNow(d2, base.Add(20*time.Minute))
		res2 := probetest.Drive(t, t.Context(), d2, chk2)
		if res2.Pass || !strings.Contains(res2.Why, "K0smotronControlPlane") {
			t.Fatalf("Available=False must flag kcp_not_ready, got %+v", res2)
		}
	})

	t.Run("records unavailable kubeconfig as InfraErr and carries RV/wedge series", func(t *testing.T) {
		const cluster = "kcfail"
		clusterKey := ns + "/" + cluster
		testutil.CleanupMetric(t, hcpUnhealthyGauge, clusterKey, "kmc-kcfail-0", reasonWatchCacheWedged)
		testutil.CleanupMetric(t, hcpUnhealthyGauge, clusterKey, "kmc-kcfail-0", reasonOOMKilled)
		testutil.CleanupMetric(t, hcpRVGapGauge, clusterKey, "kmc-kcfail-0")

		kcp := makeKCP(ns, cluster, cluster, true, "")
		pod0 := makeHCPPod(ns, "kmc-kcfail-0", cluster, "10.244.1.20", 6443, true)
		kc := buildTestKubeconfigSecret(ns, cluster, []byte("unused"), "tok")
		cs := fake.NewSimpleClientset(pod0, kc)
		d := newHCPMgmtDeps(cs, testutil.NewDynWithCRDs(kcp))
		base := time.Date(2026, 12, 4, 6, 0, 0, 0, time.UTC)

		chk := newHCPGuardianTestHarness(d)
		chk.logTailEnabled = false
		var cycle int64
		chk.podProbeFn = func(_ context.Context, _ *corev1.Pod, _ string, _ *rest.Config) podRVProbeResult {
			c := atomic.LoadInt64(&cycle)
			return podRVProbeResult{liveRV: 500 + c*10, cacheRV: 500}
		}
		for i := 0; i <= defaultWedgeCycles; i++ {
			atomic.StoreInt64(&cycle, int64(i))
			probetest.FreezeNow(d, base.Add(time.Duration(i)*time.Minute))
			_ = probetest.Drive(t, t.Context(), d, chk)
		}
		// Now delete kubeconfig and add an OOMKilled status on pod0.
		_ = cs.CoreV1().Secrets(ns).Delete(t.Context(), kc.Name, metav1.DeleteOptions{})
		pod0.Status.ContainerStatuses = []corev1.ContainerStatus{{
			Name:  "k0s",
			State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled"}},
		}}
		_, _ = cs.CoreV1().Pods(ns).Update(t.Context(), pod0, metav1.UpdateOptions{})
		probetest.FreezeNow(d, base.Add(10*time.Minute))
		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass || res.Infra == nil || !strings.Contains(res.Infra.Error(), "kubeconfig") {
			t.Fatalf("expected kubeconfig InfraErr, got %+v", res)
		}
		if !strings.Contains(res.Why, reasonOOMKilled) {
			t.Fatalf("expected independent OOM check to continue running, got %+v", res)
		}
		if v := ptestutil.ToFloat64(hcpUnhealthyGauge.WithLabelValues(clusterKey, "kmc-kcfail-0", reasonWatchCacheWedged)); v != 1 {
			t.Fatalf("wedged series dropped during kubeconfig failure: got %v, want 1", v)
		}
		if v := ptestutil.ToFloat64(hcpRVGapGauge.WithLabelValues(clusterKey, "kmc-kcfail-0")); v != 30 {
			t.Fatalf("rv gap series dropped during kubeconfig failure: got %v, want 30", v)
		}
	})

	t.Run("selectHCPPods rejects conflicting cluster labels before prefix fallback", func(t *testing.T) {
		kcpProd := makeKCP(ns, "prod", "prod", true, "")
		prodPod := makeHCPPod(ns, "kmc-prod-0", "prod", "10.0.0.1", 6443, true)
		prodBluePod := makeHCPPod(ns, "kmc-prod-blue-0", "prod-blue", "10.0.0.2", 6443, true)
		prodBlueCAPI := makeHCPPod(ns, "kmc-prod-blue-1", "", "10.0.0.3", 6443, true)
		delete(prodBlueCAPI.Labels, "cluster")
		prodBlueCAPI.Labels["cluster.x-k8s.io/cluster-name"] = "prod-blue"
		fallbackPod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "kmc-prod-2", Namespace: ns}}

		got := selectHCPPods(kcpProd, "prod", []*corev1.Pod{prodPod, prodBluePod, prodBlueCAPI, fallbackPod})
		if len(got) != 2 || got[0].Name != "kmc-prod-0" || got[1].Name != "kmc-prod-2" {
			names := make([]string, len(got))
			for i, p := range got {
				names[i] = p.Name
			}
			t.Fatalf("selectHCPPods = %v, want [kmc-prod-0 kmc-prod-2]", names)
		}
	})

	t.Run("PKI Secret non-NotFound error reports InfraErr and carries prior expiry series", func(t *testing.T) {
		const cluster = "pkifail"
		clusterKey := ns + "/" + cluster
		secLabel := ns + "/pkifail-ca"
		testutil.CleanupMetric(t, hcpUnhealthyGauge, clusterKey, "pkifail-ca", reasonPKICertExpiring)
		testutil.CleanupMetric(t, hcpPKICertExpirySecondsGauge, clusterKey, secLabel)

		base := time.Date(2026, 12, 4, 7, 0, 0, 0, time.UTC)
		caPEM, _ := makeTestCertPEM(t, []string{"ca"}, nil, base.Add(15*24*time.Hour))
		caSec := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "pkifail-ca", Namespace: ns, UID: "pkifail-uid"},
			Data:       map[string][]byte{"tls.crt": caPEM},
		}
		kcp := makeKCP(ns, cluster, cluster, true, "pkifail-ca")
		cs := fake.NewSimpleClientset(caSec)
		d := newHCPMgmtDeps(cs, testutil.NewDynWithCRDs(kcp))
		probetest.FreezeNow(d, base)
		chk := newHCPGuardianTestHarness(d)

		res1 := probetest.Drive(t, t.Context(), d, chk)
		if res1.Pass || !strings.Contains(res1.Why, "expires at") {
			t.Fatalf("expected pki_cert_expiring on sweep 1, got %+v", res1)
		}

		// Inject Forbidden on Secrets GET.
		cs.PrependReactor("get", "secrets", func(action ktesting.Action) (bool, runtime.Object, error) {
			ga := action.(ktesting.GetAction)
			if ga.GetName() == "pkifail-ca" {
				return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, ga.GetName(), errors.New("forbidden"))
			}
			return false, nil, nil
		})
		probetest.FreezeNow(d, base.Add(5*time.Minute))
		res2 := probetest.Drive(t, t.Context(), d, chk)
		if res2.Pass || res2.Infra == nil || !strings.Contains(res2.Infra.Error(), "forbidden") {
			t.Fatalf("expected PKI Secret Forbidden InfraErr, got %+v", res2)
		}
		if got := ptestutil.ToFloat64(hcpPKICertExpirySecondsGauge.WithLabelValues(clusterKey, secLabel)); got <= 0 {
			t.Fatalf("prior PKI expiry gauge was cleared instead of carried: %v", got)
		}
		if got := ptestutil.ToFloat64(hcpUnhealthyGauge.WithLabelValues(clusterKey, "pkifail-ca", reasonPKICertExpiring)); got != 1 {
			t.Fatalf("prior pki_cert_expiring gauge cleared instead of carried: %v", got)
		}
	})

	t.Run("pairs each log signature with its own timestamp", func(t *testing.T) {
		const cluster = "logpair"
		clusterKey := ns + "/" + cluster
		testutil.CleanupMetric(t, hcpUnhealthyGauge, clusterKey, "kmc-logpair-0", reasonCCMLeaseLoss)
		testutil.CleanupMetric(t, hcpUnhealthyGauge, clusterKey, "kmc-logpair-0", reasonKineTTL)

		base := time.Date(2026, 12, 4, 10, 10, 0, 0, time.UTC)
		kcp := makeKCP(ns, cluster, cluster, true, "")
		pod := makeHCPPod(ns, "kmc-logpair-0", cluster, "10.244.4.10", 6443, true)
		kc := buildTestKubeconfigSecret(ns, cluster, []byte("unused"), "tok")
		cs := fake.NewSimpleClientset(pod, kc)
		d := newHCPMgmtDeps(cs, testutil.NewDynWithCRDs(kcp))
		probetest.FreezeNow(d, base)

		chk := newHCPGuardianTestHarness(d)
		chk.podProbeFn = func(_ context.Context, _ *corev1.Pod, _ string, _ *rest.Config) podRVProbeResult {
			return podRVProbeResult{liveRV: 100, cacheRV: 100}
		}
		tCursor := time.Date(2026, 12, 4, 10, 5, 0, 0, time.UTC)
		tStale := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
		tFresh := time.Date(2026, 12, 4, 10, 8, 0, 0, time.UTC)

		var sweep atomic.Int32
		chk.podLogFn = func(_ context.Context, _ *corev1.Pod, _ kube.PodLogOpts, match func(string) bool) (bool, time.Time, time.Time, error) {
			if sweep.Load() == 0 {
				return false, time.Time{}, tCursor, nil
			}
			l1 := tStale.Format(time.RFC3339Nano) + " ERROR ccm-lease-loss stale"
			l2 := tFresh.Format(time.RFC3339Nano) + " ERROR kine TTL required revision has been compacted"
			m1 := match(l1)
			m2 := match(l2)
			return m1 || m2, tFresh, tFresh, nil
		}

		if res1 := probetest.Drive(t, t.Context(), d, chk); !res1.Pass {
			t.Fatalf("sweep 1 expected pass to seed cursor at 10:05, got %+v", res1)
		}
		sweep.Store(1)
		res2 := probetest.Drive(t, t.Context(), d, chk)
		if res2.Pass {
			t.Fatalf("sweep 2 expected fresh kine_ttl finding, got %+v", res2)
		}
		if strings.Contains(res2.Why, reasonCCMLeaseLoss) {
			t.Fatalf("stale ccm_lease_loss leaked via kine_ttl timestamp: %+v", res2)
		}
		if !strings.Contains(res2.Why, reasonKineTTL) {
			t.Fatalf("fresh kine_ttl dropped: %+v", res2)
		}
	})
}

func makeCAPICluster(apiVersion, ns, name string, specPaused bool, pausedAnno string) *unstructured.Unstructured {
	obj := map[string]any{
		"apiVersion": apiVersion,
		"kind":       "Cluster",
		"metadata": map[string]any{
			"name":      name,
			"namespace": ns,
			"uid":       string(types.UID("cl-" + ns + "-" + name)),
		},
	}
	if pausedAnno != "" {
		obj["metadata"].(map[string]any)["annotations"] = map[string]any{
			kube.CAPIPausedAnno: pausedAnno,
		}
	}
	if specPaused {
		obj["spec"] = map[string]any{"paused": true}
	}
	return &unstructured.Unstructured{Object: obj}
}

func TestHCPGuardianSkipsPausedCAPIObjects(t *testing.T) {
	const ns = "kmc-nonprod"

	t.Run("skips paused RemoteMachine without conditions while unpaused unready RemoteMachine still alerts", func(t *testing.T) {
		const cluster = "nonprod"
		clusterKey := ns + "/" + cluster
		testutil.CleanupMetric(t, hcpUnhealthyGauge, clusterKey, "rm-paused", reasonRemoteMachineStall)
		testutil.CleanupMetric(t, hcpUnhealthyGauge, clusterKey, "rm-unpaused", reasonRemoteMachineStall)

		base := time.Date(2026, 12, 5, 1, 0, 0, 0, time.UTC)
		kcp := makeKCP(ns, cluster, cluster, true, "")
		rmPaused := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "infrastructure.cluster.x-k8s.io/v1beta1",
			"kind":       "RemoteMachine",
			"metadata": map[string]any{
				"name":        "rm-paused",
				"namespace":   ns,
				"labels":      map[string]any{"cluster.x-k8s.io/cluster-name": cluster},
				"annotations": map[string]any{kube.CAPIPausedAnno: " True "},
				"uid":         "rm-paused-uid",
			},
		}}
		rmUnpaused := makeRemoteMachine(ns, "rm-unpaused", cluster, false)
		rmUnpaused.SetAnnotations(map[string]string{kube.CAPIPausedAnno: "false"})

		d := newHCPMgmtDeps(fake.NewSimpleClientset(), testutil.NewDynWithCRDs(kcp, rmPaused))
		probetest.FreezeNow(d, base)
		chk := newHCPGuardianTestHarness(d)

		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("paused RemoteMachine sweep 1 must pass, got %+v", res)
		}
		probetest.FreezeNow(d, base.Add(20*time.Minute))
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("paused RemoteMachine past stallMinAge must still pass, got %+v", res)
		}
		if m := probetest.FindMetric(t, "node_automation_k0smotron_hcp_unhealthy", map[string]string{
			"cluster": clusterKey, "pod": "rm-paused", "reason": reasonRemoteMachineStall,
		}); m != nil {
			t.Fatalf("unexpected unhealthy metric for paused RemoteMachine: %v", m)
		}

		// Adding an unpaused unready RemoteMachine in the same cluster still alerts past stallMinAge.
		d2 := newHCPMgmtDeps(fake.NewSimpleClientset(), testutil.NewDynWithCRDs(kcp, rmPaused, rmUnpaused))
		probetest.FreezeNow(d2, base)
		chk2 := newHCPGuardianTestHarness(d2)
		if res := probetest.Drive(t, t.Context(), d2, chk2); !res.Pass {
			t.Fatalf("sweep 1 must wait for stallMinAge, got %+v", res)
		}
		probetest.FreezeNow(d2, base.Add(20*time.Minute))
		res2 := probetest.Drive(t, t.Context(), d2, chk2)
		if res2.Pass || !strings.Contains(res2.Why, "rm-unpaused") || strings.Contains(res2.Why, "rm-paused") {
			t.Fatalf("expected only rm-unpaused to alert, got %+v", res2)
		}
	})

	t.Run("skips paused K0smotronControlPlane and objects whose parent Cluster is paused", func(t *testing.T) {
		const pausedByAnnoCluster = "adopted-a"
		const pausedBySpecCluster = "adopted-b"
		const activeCluster = "active-c"
		testutil.CleanupMetric(t, hcpUnhealthyGauge, ns+"/"+activeCluster, "rm-active", reasonRemoteMachineStall)

		base := time.Date(2026, 12, 5, 2, 0, 0, 0, time.UTC)
		// KCP directly paused via annotation (not Ready and missing cert Secret).
		kcpDirectPaused := makeKCP(ns, pausedByAnnoCluster, pausedByAnnoCluster, false, "missing-ca")
		kcpDirectPaused.SetAnnotations(map[string]string{kube.CAPIPausedAnno: "true"})

		// Parent Cluster paused via spec.paused=true -> unannotated KCP and RemoteMachine are skipped.
		clSpecPaused := makeCAPICluster("cluster.x-k8s.io/v1beta2", ns, pausedBySpecCluster, true, "")
		kcpChildPaused := makeKCP(ns, pausedBySpecCluster, pausedBySpecCluster, false, "")
		rmChildPaused := makeRemoteMachine(ns, "rm-child-paused", pausedBySpecCluster, false)

		// Parent Cluster paused via annotation -> unannotated RemoteMachine is skipped.
		clAnnoPaused := makeCAPICluster("cluster.x-k8s.io/v1beta2", ns, pausedByAnnoCluster, false, "TRUE")
		rmAnnoClusterPaused := makeRemoteMachine(ns, "rm-anno-cl-paused", pausedByAnnoCluster, false)

		// Active unpaused Cluster -> unready RemoteMachine still alerts.
		clActive := makeCAPICluster("cluster.x-k8s.io/v1beta2", ns, activeCluster, false, "")
		kcpActive := makeKCP(ns, activeCluster, activeCluster, true, "")
		rmActive := makeRemoteMachine(ns, "rm-active", activeCluster, false)

		d := newHCPMgmtDeps(
			fake.NewSimpleClientset(),
			testutil.NewDynWithCRDs(
				clSpecPaused, clAnnoPaused, clActive,
				kcpDirectPaused, kcpChildPaused, kcpActive,
				rmChildPaused, rmAnnoClusterPaused, rmActive,
			),
		)
		probetest.FreezeNow(d, base)
		chk := newHCPGuardianTestHarness(d)
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("sweep 1 must pass, got %+v", res)
		}

		probetest.FreezeNow(d, base.Add(20*time.Minute))
		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass || !strings.Contains(res.Why, "rm-active") {
			t.Fatalf("expected active unready rm-active to alert, got %+v", res)
		}
		for _, skipped := range []string{pausedByAnnoCluster, pausedBySpecCluster, "rm-child-paused", "rm-anno-cl-paused", "missing-ca"} {
			if strings.Contains(res.Why, skipped) {
				t.Fatalf("paused CAPI object %q leaked into failure message: %+v", skipped, res)
			}
		}
	})

	t.Run("pausing an alerting RemoteMachine clears its series and resets stall timer on unpause", func(t *testing.T) {
		const cluster = "toggle"
		clusterKey := ns + "/" + cluster
		testutil.CleanupMetric(t, hcpUnhealthyGauge, clusterKey, "rm-toggle", reasonRemoteMachineStall)

		base := time.Date(2026, 12, 5, 3, 0, 0, 0, time.UTC)
		kcp := makeKCP(ns, cluster, cluster, true, "")
		rm := makeRemoteMachine(ns, "rm-toggle", cluster, false)
		dyn := testutil.NewDynWithCRDs(kcp, rm)
		d := newHCPMgmtDeps(fake.NewSimpleClientset(), dyn)
		chk := newHCPGuardianTestHarness(d)

		probetest.FreezeNow(d, base)
		_ = probetest.Drive(t, t.Context(), d, chk)
		probetest.FreezeNow(d, base.Add(20*time.Minute))
		if res := probetest.Drive(t, t.Context(), d, chk); res.Pass {
			t.Fatalf("expected unpaused unready RemoteMachine to fail past stallMinAge, got %+v", res)
		}

		// Pause RemoteMachine -> clears unhealthy gauge and prunes firstSeen.
		rm.SetAnnotations(map[string]string{kube.CAPIPausedAnno: "true"})
		if _, err := dyn.Resource(k8smeta.GVRRemoteMachine).Namespace(ns).Update(t.Context(), rm, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		probetest.FreezeNow(d, base.Add(25*time.Minute))
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("expected paused RemoteMachine to pass, got %+v", res)
		}
		if m := probetest.FindMetric(t, "node_automation_k0smotron_hcp_unhealthy", map[string]string{
			"cluster": clusterKey, "pod": "rm-toggle", "reason": reasonRemoteMachineStall,
		}); m != nil {
			t.Fatalf("expected unhealthy metric deleted after pause, got %v", m)
		}

		// Unpause RemoteMachine -> starts a fresh stallMinAge window instead of firing immediately.
		rm.SetAnnotations(nil)
		if _, err := dyn.Resource(k8smeta.GVRRemoteMachine).Namespace(ns).Update(t.Context(), rm, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		probetest.FreezeNow(d, base.Add(30*time.Minute))
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("newly unpaused RemoteMachine must get a fresh stallMinAge window, got %+v", res)
		}
	})
}

type idleCloseTrackTransport struct {
	closed atomic.Int32
}

func (*idleCloseTrackTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("unused")
}

func (t *idleCloseTrackTransport) CloseIdleConnections() {
	t.closed.Add(1)
}

func TestBug16HCPProbeClosesIdleConnectionsOnSecretRotationAndPrune(t *testing.T) {
	const key = "ns-a/cl-a"
	oldTR := &idleCloseTrackTransport{}
	oldClient := &http.Client{Transport: oldTR}
	c := &HCPGuardianCheck{
		Deps: newHCPMgmtDeps(fake.NewSimpleClientset(), testutil.NewDynWithCRDs()),
		clusterClient: map[string]cachedClusterClient{
			key: {secretRV: "100", client: oldClient},
		},
	}

	// Same secretRV -> reuses existing client without closing idle connections.
	gotSame, err := c.httpClientForCluster(key, &rest.Config{Host: "https://127.0.0.1:6443", UserAgent: "100"})
	if err != nil {
		t.Fatalf("httpClientForCluster same RV: %v", err)
	}
	if gotSame != oldClient || oldTR.closed.Load() != 0 {
		t.Fatalf("same RV unexpectedly rotated/closed idle connections: closed=%d", oldTR.closed.Load())
	}

	// Rotated secretRV -> creates new client and calls CloseIdleConnections on previous client.
	gotNew, err := c.httpClientForCluster(key, &rest.Config{Host: "https://127.0.0.1:6443", UserAgent: "101"})
	if err != nil {
		t.Fatalf("httpClientForCluster rotated RV: %v", err)
	}
	if gotNew == oldClient || oldTR.closed.Load() != 1 {
		t.Fatalf("rotated RV did not replace client and close idle connections: same=%v closed=%d",
			gotNew == oldClient, oldTR.closed.Load())
	}

	// Pruning deleted cluster also closes idle connections on removed cached clients.
	trPrune := &idleCloseTrackTransport{}
	c.clusterClient["ns-b/cl-deleted"] = cachedClusterClient{
		secretRV: "200",
		client:   &http.Client{Transport: trPrune},
	}
	c.pruneClients(map[string]bool{key: true})
	if _, stillCached := c.clusterClient["ns-b/cl-deleted"]; stillCached {
		t.Fatal("deleted cluster remained in clusterClient cache")
	}
	if trPrune.closed.Load() != 1 {
		t.Fatalf("pruneClients CloseIdleConnections count = %d, want 1", trPrune.closed.Load())
	}
}

func TestHCPGuardianRemoteMachineForbiddenContinuesKCPAudit(t *testing.T) {
	const ns = "kmc-rm403"
	const cluster = "cl-rm403"
	clusterKey := ns + "/" + cluster
	testutil.CleanupMetric(t, hcpUnhealthyGauge, clusterKey, "rm-1", reasonRemoteMachineStall)
	testutil.CleanupMetric(t, hcpUnhealthyGauge, clusterKey, cluster, reasonKCPNotReady)
	testutil.CleanupMetric(t, hcpUnhealthyGauge, clusterKey, "kmc-"+cluster+"-0", reasonOOMKilled)

	base := time.Date(2026, 12, 5, 6, 0, 0, 0, time.UTC)
	kcp := makeKCP(ns, cluster, cluster, false, "")
	rm := makeRemoteMachine(ns, "rm-1", cluster, false)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      "kmc-" + cluster + "-0",
			Labels:    map[string]string{"cluster.x-k8s.io/cluster-name": cluster},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			Conditions: []corev1.PodCondition{{
				Type:   corev1.PodReady,
				Status: corev1.ConditionTrue,
			}},
		},
	}

	dyn := testutil.NewDynWithCRDs(kcp, rm)
	var denyRM atomic.Bool
	dyn.PrependReactor("list", "remotemachines", func(ktesting.Action) (bool, runtime.Object, error) {
		if denyRM.Load() {
			return true, nil, apierrors.NewForbidden(
				schema.GroupResource{Group: "infrastructure.cluster.x-k8s.io", Resource: "remotemachines"},
				"", errors.New("forbidden"))
		}
		return false, nil, nil
	})
	cs := fake.NewSimpleClientset(pod, buildTestKubeconfigSecret(ns, cluster, []byte("unused"), "tok"))
	d := newHCPMgmtDeps(cs, dyn)
	chk := newHCPGuardianTestHarness(d)
	chk.logTailEnabled = false
	chk.podProbeFn = func(context.Context, *corev1.Pod, string, *rest.Config) podRVProbeResult {
		return podRVProbeResult{liveRV: 100, cacheRV: 100}
	}

	// Sweep 1 + 2: KCP and RemoteMachine stall past stallMinAge and emit their respective gauges.
	probetest.FreezeNow(d, base)
	_ = probetest.Drive(t, t.Context(), d, chk)
	probetest.FreezeNow(d, base.Add(20*time.Minute))
	res := probetest.Drive(t, t.Context(), d, chk)
	if res.Pass {
		t.Fatalf("expected initial failure on stalled KCP + stalled RM, got %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_k0smotron_hcp_unhealthy", map[string]string{
		"cluster": clusterKey, "pod": "rm-1", "reason": reasonRemoteMachineStall,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected RemoteMachine stalled gauge=1 before 403, got %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_k0smotron_hcp_unhealthy", map[string]string{
		"cluster": clusterKey, "pod": cluster, "reason": reasonKCPNotReady,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected KCP kcp_not_ready gauge=1 before 403, got %v", m)
	}

	// Sweep 3: RemoteMachine returns 403 while KCP recovers -> RM gauge is carried ONLY
	// for reasonRemoteMachineStall, while KCP audit still ran and pruned kcp_not_ready!
	denyRM.Store(true)
	kcpReadyObj := makeKCP(ns, cluster, cluster, true, "")
	if _, err := dyn.Resource(k8smeta.GVRK0smotronControlPlane).Namespace(ns).Update(t.Context(), kcpReadyObj, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	probetest.FreezeNow(d, base.Add(25*time.Minute))
	res = probetest.Drive(t, t.Context(), d, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("carried RemoteMachine stall should stay failing without Infra error, got %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_k0smotron_hcp_unhealthy", map[string]string{
		"cluster": clusterKey, "pod": "rm-1", "reason": reasonRemoteMachineStall,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected RemoteMachine stalled gauge carried during 403, got %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_k0smotron_hcp_unhealthy", map[string]string{
		"cluster": clusterKey, "pod": cluster, "reason": reasonKCPNotReady,
	}); m != nil {
		t.Fatalf("recovered KCP kcp_not_ready gauge must be pruned even when RemoteMachine returns 403, got %v", m)
	}

	// Sweep 4: KCP pod suffers OOMKilled while RemoteMachine still returns 403 -> pod/OOM audit STILL detects it!
	podOOM := pod.DeepCopy()
	podOOM.Status.Conditions[0].Status = corev1.ConditionFalse
	podOOM.Status.ContainerStatuses = []corev1.ContainerStatus{{
		Name:  "apiserver",
		Ready: false,
		LastTerminationState: corev1.ContainerState{
			Terminated: &corev1.ContainerStateTerminated{
				Reason:     "OOMKilled",
				FinishedAt: metav1.NewTime(base.Add(28 * time.Minute)),
			},
		},
	}}
	if _, err := cs.CoreV1().Pods(ns).UpdateStatus(t.Context(), podOOM, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	probetest.FreezeNow(d, base.Add(30*time.Minute))
	res = probetest.Drive(t, t.Context(), d, chk)
	if res.Pass {
		t.Fatal("expected KCP pod OOM failure")
	}
	if m := probetest.FindMetric(t, "node_automation_k0smotron_hcp_unhealthy", map[string]string{
		"cluster": clusterKey, "pod": "kmc-" + cluster + "-0", "reason": reasonOOMKilled,
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected KCP pod oom_killed=1 emitted even when RemoteMachine returns 403, got %v", m)
	}
}

func TestHCPGuardianNoOpOnNonManagementCluster(t *testing.T) {
	var dynCalls atomic.Int32
	dyn := testutil.NewDynWithCRDs(makeKCP("kmc-child", "child", "child", false, ""))
	dyn.PrependReactor("list", "*", func(ktesting.Action) (bool, runtime.Object, error) {
		dynCalls.Add(1)
		return false, nil, nil
	})
	cs := fake.NewSimpleClientset(&corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "cp-1",
			Labels: map[string]string{"node-role.kubernetes.io/control-plane": ""},
		},
	})
	d := probetest.NewDeps(cs, dyn)
	chk := newHCPGuardianTestHarness(d)
	res := probetest.Drive(t, t.Context(), d, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("non-management cluster must no-op cleanly, got %+v", res)
	}
	if got := dynCalls.Load(); got != 0 {
		t.Fatalf("expected 0 dynamic list calls on non-management cluster, got %d", got)
	}
}

func TestHCPGuardianEscalateCriticalPathsAndCooldown(t *testing.T) {
	const ns = "kmc-esc"
	const cluster = "cl-esc"
	clusterKey := ns + "/" + cluster
	hcpUnhealthyGauge.Reset()
	t.Cleanup(hcpUnhealthyGauge.Reset)

	base := time.Date(2026, 12, 6, 8, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	curNow := base
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return curNow
	}

	var escMu sync.Mutex
	var escEvts []heal.EscalationEvent
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if json.NewDecoder(r.Body).Decode(&ev) == nil {
			escMu.Lock()
			escEvts = append(escEvts, ev)
			escMu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer escSrv.Close()

	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL, Now: clock}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}

	expiredPEM, _ := makeTestCertPEM(t, []string{"kubernetes.default.svc"}, nil, base.Add(-2*time.Hour))
	certSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "apiserver-cert", UID: "sec-uid"},
		Data:       map[string][]byte{"tls.crt": expiredPEM},
	}

	// Single HCP pod wedged -> hard fence forbids delete -> escalates watch_cache_wedged.
	// Same pod also has OOMKilled LastTerminationState -> escalates oom_killed.
	podWedgedOOM := makeHCPPod(ns, "kmc-"+cluster+"-0", cluster, "10.0.0.1", 6443, true)
	podWedgedOOM.Status.ContainerStatuses = []corev1.ContainerStatus{{
		Name:  "kube-apiserver",
		Ready: true,
		LastTerminationState: corev1.ContainerState{
			Terminated: &corev1.ContainerStateTerminated{
				Reason:     "OOMKilled",
				FinishedAt: metav1.NewTime(base.Add(-5 * time.Minute)),
			},
		},
	}}

	kcp := makeKCP(ns, cluster, cluster, false, "apiserver-cert")
	dyn := testutil.NewDynWithCRDs(kcp)
	cs := fake.NewSimpleClientset(podWedgedOOM, certSec, buildTestKubeconfigSecret(ns, cluster, []byte("ca"), "tok"))
	d := newHCPMgmtDeps(cs, dyn)
	d.Policy = pol
	chk := newHCPGuardianTestHarness(d)
	chk.logTailEnabled = false
	var rvStep atomic.Int64
	chk.podProbeFn = func(context.Context, *corev1.Pod, string, *rest.Config) podRVProbeResult {
		return podRVProbeResult{liveRV: 100 + rvStep.Add(1)*50, cacheRV: 100}
	}

	// Drive 4 sweeps to trigger watch_cache_wedged (baseline + 3 frozen cycles) and >15m for kcp_not_ready.
	steps := []time.Duration{0, 5 * time.Minute, 10 * time.Minute, 20 * time.Minute}
	for _, off := range steps {
		nowMu.Lock()
		curNow = base.Add(off)
		nowMu.Unlock()
		probetest.FreezeNow(d, curNow)
		_ = probetest.Drive(t, t.Context(), d, chk)
	}
	// Sweep 5 inside 1h cooldown -> must not duplicate escalations.
	nowMu.Lock()
	curNow = base.Add(25 * time.Minute)
	nowMu.Unlock()
	probetest.FreezeNow(d, curNow)
	_ = probetest.Drive(t, t.Context(), d, chk)

	pol.ShutdownEscalation(context.Background())

	escMu.Lock()
	gotReasons := make(map[string]int)
	for _, ev := range escEvts {
		if ev.TargetNamespace == ns || strings.Contains(ev.TargetName, cluster) || ev.TargetName == "apiserver-cert" {
			gotReasons[ev.GuardrailReason]++
		}
	}
	escMu.Unlock()

	for _, want := range []string{reasonWatchCacheWedged, reasonOOMKilled, reasonPKICertExpired, reasonKCPNotReady} {
		if gotReasons[want] != 1 {
			t.Fatalf("expected 1 escalation for %q within cooldown window, got counts=%v (events=%+v)", want, gotReasons, escEvts)
		}
	}
	_ = clusterKey
}

func TestHCPGuardianKMCMemoryPressurePromCarryAndNonManagement(t *testing.T) {
	const ns = "kmc-mem"
	const cluster = "cl-mem"
	clusterKey := ns + "/" + cluster
	hcpUnhealthyGauge.Reset()
	hcpPodMemoryRatioGauge.Reset()
	t.Cleanup(func() {
		hcpUnhealthyGauge.Reset()
		hcpPodMemoryRatioGauge.Reset()
	})

	base := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	var escMu sync.Mutex
	var escEvts []heal.EscalationEvent
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if json.NewDecoder(r.Body).Decode(&ev) == nil {
			escMu.Lock()
			escEvts = append(escEvts, ev)
			escMu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer escSrv.Close()

	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: escSrv.URL, Now: func() time.Time { return base }}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}

	kcp := makeKCP(ns, cluster, cluster, true, "")
	podHigh := makeHCPPod(ns, "kmc-"+cluster+"-apiserver-0", cluster, "10.0.0.10", 6443, true)
	podHigh.Spec.Containers[0].Resources.Limits = corev1.ResourceList{
		corev1.ResourceMemory: resource.MustParse("1Gi"),
	}
	podLow := makeHCPPod(ns, "kmc-"+cluster+"-kine-0", cluster, "10.0.0.11", 6443, true)
	podLow.Spec.Containers[0].Resources.Limits = corev1.ResourceList{
		corev1.ResourceMemory: resource.MustParse("512Mi"),
	}

	promSrv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "container_memory_working_set_bytes") {
			return []probetest.PromTestSample{
				{
					Labels: map[string]string{"namespace": ns, "pod": podHigh.Name, "container": "controller"},
					Value:  float64(900 << 20), // 900Mi / 1Gi = 87.89% >= 80%
				},
				{
					Labels: map[string]string{"namespace": ns, "pod": podLow.Name, "container": "controller"},
					Value:  float64(256 << 20), // 256Mi / 512Mi = 50% < 80%
				},
			}
		}
		return nil
	})

	cs := fake.NewSimpleClientset(podHigh, podLow, buildTestKubeconfigSecret(ns, cluster, []byte("ca"), "tok"))
	d := newHCPMgmtDeps(cs, testutil.NewDynWithCRDs(kcp))
	d.Policy = pol
	d.Cfg.HTTPContent.URL = promSrv.URL
	d.HTTPClient = promSrv.Client()
	probetest.FreezeNow(d, base)

	chk := newHCPGuardianTestHarness(d)
	chk.logTailEnabled = false
	chk.podProbeFn = func(context.Context, *corev1.Pod, string, *rest.Config) podRVProbeResult {
		return podRVProbeResult{liveRV: 100, cacheRV: 100}
	}

	res := probetest.Drive(t, t.Context(), d, chk)
	if res.Pass {
		t.Fatal("expected FAIL when kmc pod memory ratio >= 80%")
	}
	if !strings.Contains(res.Why, podHigh.Name) {
		t.Fatalf("expected failure Why to mention %q, got %q", podHigh.Name, res.Why)
	}
	if got := ptestutil.ToFloat64(hcpUnhealthyGauge.WithLabelValues(clusterKey, podHigh.Name, reasonMemoryPressure)); got != 1 {
		t.Fatalf("memory_pressure gauge for %s = %v, want 1", podHigh.Name, got)
	}
	if m := probetest.FindMetric(t, "node_automation_k0smotron_hcp_unhealthy", map[string]string{
		"cluster": clusterKey, "pod": podLow.Name, "reason": reasonMemoryPressure,
	}); m != nil {
		t.Fatalf("podLow (<80%%) must not emit memory_pressure gauge, got %v", m)
	}
	if got := ptestutil.ToFloat64(hcpPodMemoryRatioGauge.WithLabelValues(clusterKey, podHigh.Name)); got < 0.87 || got > 0.89 {
		t.Fatalf("podHigh memory ratio = %v, want ~0.879", got)
	}
	if got := ptestutil.ToFloat64(hcpPodMemoryRatioGauge.WithLabelValues(clusterKey, podLow.Name)); got < 0.49 || got > 0.51 {
		t.Fatalf("podLow memory ratio = %v, want ~0.50", got)
	}

	// Prometheus outage must carry held memory_pressure gauges cleanly without Infra error.
	d.Cfg.HTTPContent.URL = "http://127.0.0.1:1/"
	d.HTTPClient = &http.Client{Timeout: time.Second}
	probetest.FreezeNow(d, base.Add(5*time.Minute))
	resPromErr := probetest.Drive(t, t.Context(), d, chk)
	if resPromErr.Pass || resPromErr.Infra != nil {
		t.Fatalf("Prom outage should carry held memory_pressure without Infra error, got %+v", resPromErr)
	}
	if got := ptestutil.ToFloat64(hcpUnhealthyGauge.WithLabelValues(clusterKey, podHigh.Name, reasonMemoryPressure)); got != 1 {
		t.Fatalf("expected memory_pressure gauge carried during Prom outage, got %v", got)
	}

	pol.ShutdownEscalation(context.Background())
	escMu.Lock()
	memEsc := 0
	for _, ev := range escEvts {
		if ev.GuardrailReason == reasonMemoryPressure && ev.TargetName == podHigh.Name {
			memEsc++
		}
	}
	escMu.Unlock()
	if memEsc != 1 {
		t.Fatalf("expected 1 memory_pressure escalation, got %d (%+v)", memEsc, escEvts)
	}

	// Non-management cluster -> 0 Prom queries, clean Pass no-op.
	var nonMgmtProm atomic.Int32
	promCountSrv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample {
		nonMgmtProm.Add(1)
		return nil
	})
	dNon := probetest.NewDeps(fake.NewSimpleClientset(), testutil.NewDynWithCRDs(kcp))
	dNon.Cfg.HTTPContent.URL = promCountSrv.URL
	dNon.HTTPClient = promCountSrv.Client()
	chkNon := NewHCPGuardianCheck(dNon)
	if resNon := probetest.Drive(t, t.Context(), dNon, chkNon); !resNon.Pass || resNon.Infra != nil {
		t.Fatalf("non-management cluster must cleanly no-op, got %+v", resNon)
	}
	if nonMgmtProm.Load() != 0 {
		t.Fatalf("non-management cluster made %d Prom queries, want 0", nonMgmtProm.Load())
	}
}

func TestHCPGuardianKMCMemoryPressureExcludesPausedCNPGAndNaNInf(t *testing.T) {
	const ns = "kmc-filter"
	hcpUnhealthyGauge.Reset()
	hcpPodMemoryRatioGauge.Reset()
	t.Cleanup(func() {
		hcpUnhealthyGauge.Reset()
		hcpPodMemoryRatioGauge.Reset()
	})

	base := time.Date(2026, 12, 6, 9, 30, 0, 0, time.UTC)

	// Active cluster + healthy HCP pod + CNPG Kine DB pod + non-HCP debug pod.
	clActive := makeCAPICluster("cluster.x-k8s.io/v1beta2", ns, "cl-active", false, "")
	kcpActive := makeKCP(ns, "cl-active", "cl-active", true, "")
	podHCP := makeHCPPod(ns, "kmc-cl-active-apiserver-0", "cl-active", "10.0.0.10", 6443, true)
	podHCP.Spec.Containers[0].Resources.Limits = corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("1Gi")}

	podCNPG := makeHCPPod(ns, "kine-db-1", "cl-active", "10.0.0.11", 5432, true)
	podCNPG.Labels["cnpg.io/cluster"] = "kine-db"
	podCNPG.Spec.Containers[0].Resources.Limits = corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("1Gi")}

	podDebug := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "debug-shell", UID: "uid-debug"},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{
			Name: "debug",
			Resources: corev1.ResourceRequirements{
				Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("1Gi")},
			},
		}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	// Paused CAPI cluster + paused cluster HCP pod.
	clPaused := makeCAPICluster("cluster.x-k8s.io/v1beta2", ns, "cl-paused", true, "")
	kcpPaused := makeKCP(ns, "cl-paused", "cl-paused", true, "")
	podPaused := makeHCPPod(ns, "kmc-cl-paused-apiserver-0", "cl-paused", "10.0.0.12", 6443, true)
	podPaused.Labels["cluster.x-k8s.io/cluster-name"] = "cl-paused"
	podPaused.Spec.Containers[0].Resources.Limits = corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("1Gi")}

	// Raw HTTP PromQL server so we can emit NaN / +Inf alongside high ratios for paused/CNPG/non-HCP pods.
	promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.FormValue("query")
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(q, "container_memory_working_set_bytes") {
			_, _ = fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[`+
				`{"metric":{"namespace":%q,"pod":%q,"container":"controller"},"value":[1700000000,"%d"]},`+
				`{"metric":{"namespace":%q,"pod":%q,"container":"controller"},"value":[1700000000,"%d"]},`+
				`{"metric":{"namespace":%q,"pod":%q,"container":"debug"},"value":[1700000000,"%d"]},`+
				`{"metric":{"namespace":%q,"pod":%q,"container":"controller"},"value":[1700000000,"NaN"]},`+
				`{"metric":{"namespace":%q,"pod":%q,"container":"controller"},"value":[1700000000,"+Inf"]}]}}`,
				ns, podPaused.Name, 950<<20,
				ns, podCNPG.Name, 950<<20,
				ns, podDebug.Name, 950<<20,
				ns, podHCP.Name,
				ns, podHCP.Name,
			)
			return
		}
		_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
	}))
	t.Cleanup(promSrv.Close)

	cs := fake.NewSimpleClientset(
		podHCP, podCNPG, podDebug, podPaused,
		buildTestKubeconfigSecret(ns, "cl-active", []byte("ca"), "tok"),
	)
	d := newHCPMgmtDeps(cs, testutil.NewDynWithCRDs(clActive, kcpActive, clPaused, kcpPaused))
	d.Cfg.HTTPContent.URL = promSrv.URL
	d.HTTPClient = promSrv.Client()
	probetest.FreezeNow(d, base)

	chk := newHCPGuardianTestHarness(d)
	chk.logTailEnabled = false
	chk.podProbeFn = func(context.Context, *corev1.Pod, string, *rest.Config) podRVProbeResult {
		return podRVProbeResult{liveRV: 100, cacheRV: 100}
	}

	res := probetest.Drive(t, t.Context(), d, chk)
	if !res.Pass {
		t.Fatalf("paused cluster, CNPG pod, non-HCP pod, and NaN/Inf samples must NOT fail check: %+v", res)
	}
	for _, tc := range []struct{ cluster, pod string }{
		{ns + "/cl-paused", podPaused.Name},
		{ns + "/cl-active", podCNPG.Name},
		{ns + "/cl-active", podDebug.Name},
		{ns + "/cl-active", podHCP.Name},
	} {
		if m := probetest.FindMetric(t, "node_automation_k0smotron_hcp_unhealthy", map[string]string{
			"cluster": tc.cluster, "pod": tc.pod, "reason": reasonMemoryPressure,
		}); m != nil {
			t.Fatalf("unexpected memory_pressure alert for %s/%s: %v", tc.cluster, tc.pod, m)
		}
		if m := probetest.FindMetric(t, "node_automation_k0smotron_hcp_memory_ratio", map[string]string{
			"cluster": tc.cluster, "pod": tc.pod,
		}); m != nil {
			t.Fatalf("unexpected hcp_memory_ratio metric for %s/%s: %v", tc.cluster, tc.pod, m)
		}
	}
}
