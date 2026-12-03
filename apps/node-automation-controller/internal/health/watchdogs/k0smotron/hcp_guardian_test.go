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
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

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
	d := probetest.NewDeps(fake.NewSimpleClientset(), testutil.NewDynamicClient())
	chk := NewHCPGuardianCheck(d).(*HCPGuardianCheck)
	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("absent CRD must pass cleanly, got %+v", res)
	}

	d2 := probetest.NewDeps(fake.NewSimpleClientset(), testutil.NewDynamicClientWithCRDs())
	chk2 := NewHCPGuardianCheck(d2).(*HCPGuardianCheck)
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
		d := probetest.NewDeps(cs, dyn)
		base := time.Date(2026, 12, 4, 1, 0, 0, 0, time.UTC)
		probetest.FreezeNow(d, base)

		chk := NewHCPGuardianCheck(d).(*HCPGuardianCheck)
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
		d := probetest.NewDeps(cs, dyn)
		base := time.Date(2026, 12, 4, 2, 0, 0, 0, time.UTC)

		chk := NewHCPGuardianCheck(d).(*HCPGuardianCheck)
		chk.logTailEnabled = false
		var cycle int64
		chk.podProbeFn = func(_ context.Context, _ *corev1.Pod, _ string, _ *rest.Config) podRVProbeResult {
			c := atomic.LoadInt64(&cycle)
			return podRVProbeResult{liveRV: 2000 + c*100, cacheRV: 2000}
		}

		for i := 0; i < 4; i++ {
			atomic.StoreInt64(&cycle, int64(i))
			probetest.FreezeNow(d, base.Add(time.Duration(i)*5*time.Minute))
			_ = probetest.Drive(t, t.Context(), d, chk)
		}
		// Both pod-0 and pod-1 must still exist because pod-1 is NotReady -> 0 healthy siblings!
		if _, err := cs.CoreV1().Pods(ns).Get(t.Context(), "kmc-nonprod-0", metav1.GetOptions{}); err != nil {
			t.Fatalf("hard fence violated: sole healthy pod-0 deleted: %v", err)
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
	d := probetest.NewDeps(cs, testutil.NewDynWithCRDs(kcp))
	probetest.FreezeNow(d, base)

	chk := NewHCPGuardianCheck(d).(*HCPGuardianCheck)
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
	cs := fake.NewSimpleClientset(pod)
	d := probetest.NewDeps(cs, testutil.NewDynWithCRDs(kcp))
	probetest.FreezeNow(d, base)

	chk := NewHCPGuardianCheck(d).(*HCPGuardianCheck)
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
	d := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(d, base)

	chk := NewHCPGuardianCheck(d).(*HCPGuardianCheck)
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
