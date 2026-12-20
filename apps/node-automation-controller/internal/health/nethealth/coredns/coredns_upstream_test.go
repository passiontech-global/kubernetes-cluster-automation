// coredns_upstream_test.go — coverage for the coredns-upstream
// check (coredns-upstream): isolated-failure pod delete, fleet-wide
// detection-only, readiness fallback.
package coredns

import (
	"context"
	json "encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func TestCoreDNSUpstreamDeletesIsolatedFailingPod(t *testing.T) {
	srv := coreDNSUpstreamPromServer(t)
	// Both pods must share one controller — the healthy-sibling
	// check keys on PodControllerKey, and two standalone pods share
	// no controller.
	owner := []metav1.OwnerReference{{
		APIVersion: "apps/v1", Kind: "ReplicaSet",
		Name: "coredns-7c65d6f9b4", Controller: ptr.To(true),
	}}
	bad := probetest.PodWithPhase("kube-system", "coredns-bad", corev1.PodRunning, false, time.Hour)
	bad.OwnerReferences = owner
	good := probetest.PodWithPhase("kube-system", "coredns-good", corev1.PodRunning, true, time.Hour)
	good.OwnerReferences = owner
	cs := fake.NewSimpleClientset(bad, good)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	check := NewCoreDNSUpstreamCheck(p)
	base := time.Now()
	// First sight tracks the signature inside the 10m persistence
	// window — detection fails but no delete yet.
	probetest.FreezeNow(p, base)
	if res := probetest.Drive(t, t.Context(), p, check); res.Pass {
		t.Fatalf("isolated upstream failure must fail: %+v", res)
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), "coredns-bad", metav1.GetOptions{}); err != nil {
		t.Fatalf("first sweep must not delete before persistence: %v", err)
	}

	// Past the window the persisted signature heals the isolated pod.
	probetest.FreezeNow(p, base.Add(11*time.Minute))
	res := probetest.Drive(t, t.Context(), p, check)
	if res.Pass {
		t.Fatalf("isolated upstream failure must fail: %+v", res)
	}
	if !strings.Contains(res.Why, "coredns-bad") {
		t.Fatalf("why missing pod: %q", res.Why)
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), "coredns-bad", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("isolated failing pod should be deleted, err=%v", err)
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), "coredns-good", metav1.GetOptions{}); err != nil {
		t.Fatalf("healthy sibling must survive: %v", err)
	}
}

// Every flagged pod advances its persistence window even when the
// one-delete-per-cycle cap suppresses its heal. The old `&&` order
// short-circuited Persisted for the 2nd pod, so its 10m timer never
// started while the first pod was being healed.
func TestCoreDNSUpstreamTracksAllFlaggedPodsPastHealCap(t *testing.T) {
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "healthcheck_failures_total") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"pod": "coredns-bad", "namespace": "kube-system"}, Value: 1},
				{Labels: map[string]string{"pod": "coredns-bad2", "namespace": "kube-system"}, Value: 1},
			}
		}
		return nil
	})
	owner := []metav1.OwnerReference{{
		APIVersion: "apps/v1", Kind: "ReplicaSet",
		Name: "coredns-7c65d6f9b4", Controller: ptr.To(true),
	}}
	bad := probetest.PodWithPhase("kube-system", "coredns-bad", corev1.PodRunning, false, time.Hour)
	bad.OwnerReferences = owner
	bad2 := probetest.PodWithPhase("kube-system", "coredns-bad2", corev1.PodRunning, false, time.Hour)
	bad2.OwnerReferences = owner
	good := probetest.PodWithPhase("kube-system", "coredns-good", corev1.PodRunning, true, time.Hour)
	good.OwnerReferences = owner
	cs := fake.NewSimpleClientset(bad, bad2, good)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	base := time.Now()
	probetest.FreezeNow(p, base)

	st := &coreDNSUpstreamCheck{Deps: p}
	check := probefw.NewManagedCheck(p, probefw.CheckSpec{
		Name:      CheckNameCoreDNSUpstream,
		Gauge:     coreDNSUpstreamFailingGauge,
		WhyPrefix: "coredns/node-local-dns upstream failures: ",
		Run:       st.run,
	})
	if res := probetest.Drive(t, t.Context(), p, check); res.Pass {
		t.Fatalf("upstream failures must fail: %+v", res)
	}
	// Past the window the first pod heals; the second is held back
	// by the one-per-cycle cap but MUST still have advanced its
	// first-seen stamp on BOTH sweeps.
	probetest.FreezeNow(p, base.Add(11*time.Minute))
	if res := probetest.Drive(t, t.Context(), p, check); res.Pass {
		t.Fatalf("upstream failures must fail past the window: %+v", res)
	}
	keys := map[string]bool{}
	for _, k := range probetest.LedgerKeys(&st.seen) {
		keys[k] = true
	}
	for _, want := range []string{"kube-system/coredns-bad", "kube-system/coredns-bad2"} {
		if !keys[want] {
			t.Fatalf("flagged pod %s never advanced its first-seen window: %v", want, keys)
		}
	}
	// Still only one pod deleted this cycle.
	deleted := 0
	for _, name := range []string{"coredns-bad", "coredns-bad2"} {
		if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), name, metav1.GetOptions{}); err != nil {
			deleted++
		}
	}
	if deleted != 1 {
		t.Fatalf("one-delete-per-cycle cap broken: %d pods deleted", deleted)
	}
}

func TestCoreDNSUpstreamFleetWideDoesNotDelete(t *testing.T) {
	// Both dns pods flagged -> no healthy sibling -> detection only.
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "healthcheck_failures_total") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"pod": "coredns-a", "namespace": "kube-system"}, Value: 1},
				{Labels: map[string]string{"pod": "coredns-b", "namespace": "kube-system"}, Value: 1},
			}
		}
		return nil
	})
	a := probetest.PodWithPhase("kube-system", "coredns-a", corev1.PodRunning, true, time.Hour)
	b := probetest.PodWithPhase("kube-system", "coredns-b", corev1.PodRunning, true, time.Hour)
	cs := fake.NewSimpleClientset(a, b)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	res := probetest.Drive(t, t.Context(), p, NewCoreDNSUpstreamCheck(p))
	if res.Pass {
		t.Fatalf("fleet-wide failure must fail: %+v", res)
	}
	for _, name := range []string{"coredns-a", "coredns-b"} {
		if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), name, metav1.GetOptions{}); err != nil {
			t.Fatalf("fleet-wide failure must not delete %s: %v", name, err)
		}
	}
}

func TestCoreDNSFallbackUnreadyPod(t *testing.T) {
	// Prometheus dead -> readiness fallback: unready >10m + sibling.
	bad := probetest.PodWithPhase("kube-system", "node-local-dns-x1", corev1.PodPending, false, 15*time.Minute)
	good := probetest.PodWithPhase("kube-system", "node-local-dns-x2", corev1.PodRunning, true, time.Hour)
	// A real DaemonSet pod is always scheduled; the check deliberately
	// skips unscheduled pods (no failure domain to key a cooldown on).
	bad.Spec.NodeName = "node-1"
	good.Spec.NodeName = "node-2"
	cs := fake.NewSimpleClientset(bad, good)
	p := probetest.NewDeps(cs, probetest.OpDyn()) // dead httpURL -> both prom queries fail

	res := probetest.Drive(t, t.Context(), p, NewCoreDNSUpstreamCheck(p))
	if res.Pass {
		t.Fatalf("fallback must detect the unready dns pod: %+v", res)
	}
	if !strings.Contains(res.Why, "node-local-dns-x1") {
		t.Fatalf("why missing pod: %q", res.Why)
	}
}

// An unready but UNSCHEDULED DaemonSet pod has no node to key the
// per-node cooldown on — it must not produce a "/" target or a finding.
func TestCoreDNSFallbackSkipsUnscheduledPod(t *testing.T) {
	bad := probetest.PodWithPhase("kube-system", "node-local-dns-pending", corev1.PodPending, false, 15*time.Minute)
	good := probetest.PodWithPhase("kube-system", "node-local-dns-x2", corev1.PodRunning, true, time.Hour)
	good.Spec.NodeName = "node-2"
	cs := fake.NewSimpleClientset(bad, good)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewCoreDNSUpstreamCheck(p))
	if !res.Pass {
		t.Fatalf("unscheduled DNS pod must be ignored: %+v", res)
	}
}

// node-local-dns is a DaemonSet: the readiness fallback must scope its
// heal cooldown by NODE, not just the shared controller key, or one
// agent's bounce parks every other node's agent for 30m.
func TestCoreDNSFallbackDaemonSetCooldownPerNode(t *testing.T) {
	ctrl := true
	dsOwner := []metav1.OwnerReference{{
		APIVersion: "apps/v1", Kind: "DaemonSet",
		Name: "node-local-dns", UID: "ds-localdns", Controller: &ctrl,
	}}
	pod := func(name, node string, ready bool, age time.Duration) *corev1.Pod {
		p := probetest.PodWithPhase("kube-system", name, corev1.PodRunning, ready, age)
		p.OwnerReferences = dsOwner
		p.Spec.NodeName = node
		return p
	}
	base := time.Now()
	bad1 := pod("node-local-dns-w1", "w1", false, 15*time.Minute)
	bad2 := pod("node-local-dns-w2", "w2", false, 15*time.Minute)
	good := pod("node-local-dns-w3", "w3", true, time.Hour)
	cs := fake.NewSimpleClientset(bad1, bad2, good,
		probetest.ReadyWorkerNode("w1", "", 0, false),
		probetest.ReadyWorkerNode("w2", "", 0, false),
		probetest.ReadyWorkerNode("w3", "", 0, false))
	p := probetest.NewDeps(cs, probetest.OpDyn()) // dead prom URL -> readiness fallback
	chk := NewCoreDNSUpstreamCheck(p)
	probetest.FreezeNow(p, base)
	probetest.Drive(t, t.Context(), p, chk)

	get := func(name string) bool {
		_, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), name, metav1.GetOptions{})
		return err == nil
	}
	if !get(bad2.Name) || !get(good.Name) {
		t.Fatal("one-delete-per-sweep cap broken on the first fallback sweep")
	}
	if get(bad1.Name) {
		t.Fatal("first unready node-local-dns agent was not bounced")
	}
	// Next sweep: w2 is a different failure domain. A controller-only
	// cooldown key would suppress it; the node-scoped key permits it.
	probetest.FreezeNow(p, base.Add(time.Minute))
	probetest.Drive(t, t.Context(), p, chk)
	if get(bad2.Name) {
		t.Fatal("second node's agent suppressed by the first node's cooldown")
	}
}

// coreDNSUpstreamPromServer answers the two coredns queries: the healthcheck
// query reports pod "bad" failing; the SERVFAIL query reports none.
func coreDNSUpstreamPromServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "healthcheck_failures_total") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"pod": "coredns-bad", "namespace": "kube-system"},
				Value:  1.4,
			}}
		}
		return nil
	})
	return srv
}

// Two dns pods sharing a bare name across namespaces must each be
// attributed to their own namespace — a bare-name census key would
// collapse them and silently drop one namespace's flag.
func TestCoreDNSUpstreamDuplicateNamesAcrossNamespaces(t *testing.T) {
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "healthcheck_failures_total") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"pod": "coredns-dup", "namespace": "kube-system"}, Value: 1},
				{Labels: map[string]string{"pod": "coredns-dup", "namespace": "dns-secondary"}, Value: 1},
			}
		}
		return nil
	})
	kube1 := probetest.PodWithPhase("kube-system", "coredns-dup", corev1.PodRunning, true, time.Hour)
	kube2 := probetest.PodWithPhase("dns-secondary", "coredns-dup", corev1.PodRunning, true, time.Hour)
	cs := fake.NewSimpleClientset(kube1, kube2)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	res := probetest.Drive(t, t.Context(), p, NewCoreDNSUpstreamCheck(p))
	if res.Pass {
		t.Fatalf("both flagged pods must fail the check: %+v", res)
	}
	for _, key := range []string{"kube-system/coredns-dup", "dns-secondary/coredns-dup"} {
		if !strings.Contains(res.Why, key) {
			t.Fatalf("why missing %s (cross-ns name collision misattributed): %q", key, res.Why)
		}
	}
}

// isDNSPod is the census predicate deciding which pods the
// upstream-failure and readiness-fallback paths consider — by name
// prefix first, then the label spellings the upstream charts stamp.
// A pod matching none of them is invisible to the check.
func TestIsDNSPod(t *testing.T) {
	pod := func(name string, labels map[string]string) *corev1.Pod {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Name: name, Labels: labels}}
	}
	cases := []struct {
		name string
		pod  *corev1.Pod
		want bool
	}{
		{"coredns name prefix", pod("coredns-abc12", nil), true},
		{"node-local-dns name prefix", pod("node-local-dns-x1", nil), true},
		{"k8s-app kube-dns", pod("dns-1", map[string]string{"k8s-app": "kube-dns"}), true},
		{"k8s-app node-local-dns", pod("dns-2", map[string]string{"k8s-app": "node-local-dns"}), true},
		{"app name coredns", pod("dns-3", map[string]string{"app.kubernetes.io/name": "coredns"}), true},
		{"app name node-local-dns", pod("dns-4", map[string]string{"app.kubernetes.io/name": "node-local-dns"}), true},
		{"bare coredns name is not a prefix match", pod("coredns", nil), false},
		{"unrelated pod", pod("web-1", map[string]string{"app": "web"}), false},
		{"nil labels", pod("web-2", nil), false},
	}
	for _, tc := range cases {
		if got := kube.IsDNSPod(tc.pod); got != tc.want {
			t.Errorf("%s: isDNSPod=%v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCoreDNSUpstreamDualMetricQueryAndLegacySupport(t *testing.T) {
	var mu sync.Mutex
	var seenQueries []string
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		mu.Lock()
		seenQueries = append(seenQueries, query)
		mu.Unlock()
		if strings.Contains(query, `coredns_proxy_healthcheck_failures_total{proxy_name="forward"}`) &&
			strings.Contains(query, "coredns_forward_healthcheck_failures_total") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"pod": "coredns-bad", "namespace": "kube-system"},
				Value:  1.2,
			}}
		}
		return nil
	})
	bad := probetest.PodWithPhase("kube-system", "coredns-bad", corev1.PodRunning, true, time.Hour)
	good := probetest.PodWithPhase("kube-system", "coredns-good", corev1.PodRunning, true, time.Hour)
	cs := fake.NewSimpleClientset(bad, good)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	res := probetest.Drive(t, t.Context(), p, NewCoreDNSUpstreamCheck(p))
	if res.Pass {
		t.Fatalf("expected dual-metric query to flag failing pod: %+v", res)
	}
	foundHealthQuery := false
	for _, q := range seenQueries {
		if strings.Contains(q, "ForwardHealthcheckFailureCount") {
			t.Fatalf("issued obsolete non-existent CoreDNS metric query: %q", q)
		}
		if strings.Contains(q, `coredns_proxy_healthcheck_failures_total{proxy_name="forward"}`) &&
			strings.Contains(q, "coredns_forward_healthcheck_failures_total") {
			foundHealthQuery = true
		}
	}
	if !foundHealthQuery {
		t.Fatalf("missing modern+legacy CoreDNS healthcheck failure query in %v", seenQueries)
	}
}

func TestCoreDNSFallbackUsesSinglePodList(t *testing.T) {
	owner := []metav1.OwnerReference{{
		APIVersion: "apps/v1", Kind: "ReplicaSet",
		Name: "coredns-7c65d6f9b4", Controller: ptr.To(true),
	}}
	bad1 := probetest.PodWithPhase("kube-system", "coredns-bad-1", corev1.PodRunning, false, 15*time.Minute)
	bad1.OwnerReferences = owner
	bad1.Spec.NodeName = "node-1"
	bad2 := probetest.PodWithPhase("kube-system", "coredns-bad-2", corev1.PodRunning, false, 15*time.Minute)
	bad2.OwnerReferences = owner
	bad2.Spec.NodeName = "node-2"
	good := probetest.PodWithPhase("kube-system", "coredns-good", corev1.PodRunning, true, time.Hour)
	good.OwnerReferences = owner
	good.Spec.NodeName = "node-3"

	cs := fake.NewSimpleClientset(bad1, bad2, good)
	podLists := 0
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		podLists++
		return false, nil, nil
	})
	p := probetest.NewDeps(cs, probetest.OpDyn()) // dead prom URL -> readiness fallback
	chk := NewCoreDNSUpstreamCheck(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("readiness fallback must flag unready dns pods: %+v", res)
	}
	if podLists != 1 {
		t.Fatalf("list pods count = %d, want 1 (p.Pod must reuse AllPods memo)", podLists)
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), "coredns-bad-1", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected deterministic heal of coredns-bad-1, err=%v", err)
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), "coredns-bad-2", metav1.GetOptions{}); err != nil {
		t.Fatalf("second unready pod coredns-bad-2 must wait for next cycle: %v", err)
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), "coredns-good", metav1.GetOptions{}); err != nil {
		t.Fatalf("healthy sibling coredns-good must survive: %v", err)
	}
}

func TestCoreDNSUpstreamPresenceGateSkipsPromQL(t *testing.T) {
	var promHits atomic.Int32
	srv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample {
		promHits.Add(1)
		return nil
	})
	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	res := probetest.Drive(t, t.Context(), p, NewCoreDNSUpstreamCheck(p))
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass when 0 CoreDNS pods exist, got %+v", res)
	}
	if promHits.Load() != 0 {
		t.Fatalf("expected 0 PromQL queries when 0 CoreDNS pods exist, got %d", promHits.Load())
	}
}

func TestCoreDNSUpstreamCircuitOpenPreservesInfraErr(t *testing.T) {
	t.Cleanup(coreDNSUpstreamFailingGauge.Reset)
	srv, _ := probetest.PromTestServer(t, func(q string) []probetest.PromTestSample {
		if strings.Contains(q, "healthcheck_failures_total") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "kube-system", "pod": "coredns-1"},
				Value:  2,
			}}
		}
		return nil
	})
	bad := probetest.PodWithPhase("kube-system", "coredns-1", corev1.PodRunning, true, 20*time.Minute)
	bad.Spec.NodeName = "node-1"
	good := probetest.PodWithPhase("kube-system", "coredns-2", corev1.PodRunning, true, time.Hour)
	good.Spec.NodeName = "node-2"

	cs := fake.NewSimpleClientset(bad, good)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	chk := NewCoreDNSUpstreamCheck(p)

	// Sweep 1: PromQL flags coredns-1 and emits gauge=1.
	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatalf("expected PromQL sweep to fail on coredns-1: %+v", res)
	}
	if v := ptestutil.ToFloat64(coreDNSUpstreamFailingGauge.WithLabelValues("kube-system", "coredns-1")); v != 1 {
		t.Fatalf("gauge = %v, want 1", v)
	}

	// Close PromQL server and trip the sweep's Prometheus circuit (3 transport failures);
	// then AutoDetect observes the tripped circuit, so M15 preserves sw.Err on res.Infra.
	srv.Close()
	sctx := probefw.WithSweepSnapshot(t.Context(), p)
	for _, q := range []string{"q_trip_1", "q_trip_2", "q_trip_3"} {
		_, _ = p.PromQuery(sctx, q)
	}
	p.Cfg.HTTPContent.AutoDetect = true
	res := chk.Run(sctx)
	if res.Infra == nil {
		t.Fatal("expected Prometheus circuit-open error to be preserved on res.Infra")
	}
}

func TestCoreDNSUpstreamG9HeadlessServiceFanoutObserveOnly(t *testing.T) {
	t.Cleanup(func() {
		coreDNSUpstreamFailingGauge.Reset()
		coreDNSHeadlessFanoutGauge.Reset()
	})

	base := time.Date(2026, 12, 6, 21, 0, 0, 0, time.UTC)
	var escMu sync.Mutex
	var escEvts []heal.EscalationEvent
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if json.UnmarshalRead(r.Body, &ev) == nil {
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

	makeSliceWithN := func(ns, name, svcName string, n int) *discoveryv1.EndpointSlice {
		eps := make([]discoveryv1.Endpoint, n)
		for i := range n {
			eps[i] = discoveryv1.Endpoint{
				Addresses:  []string{fmt.Sprintf("10.2.%d.%d", i/250, i%250+1)},
				Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
			}
		}
		return &discoveryv1.EndpointSlice{
			ObjectMeta:  metav1.ObjectMeta{Namespace: ns, Name: name, Labels: map[string]string{discoveryv1.LabelServiceName: svcName}},
			AddressType: discoveryv1.AddressTypeIPv4,
			Endpoints:   eps,
		}
	}

	svcBigHeadless := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "mesh", Name: "big-headless"},
		Spec:       corev1.ServiceSpec{ClusterIP: corev1.ClusterIPNone},
	}
	esBig := makeSliceWithN("mesh", "big-headless-1", "big-headless", 500)

	// 499 Ready headless service -> below 500 threshold, clean.
	svc499Headless := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "mesh", Name: "under-500"},
		Spec:       corev1.ServiceSpec{ClusterIP: corev1.ClusterIPNone},
	}
	es499 := makeSliceWithN("mesh", "under-500-1", "under-500", 499)

	// Normal ClusterIP service with 500 endpoints -> NOT headless, clean.
	svcClusterIP := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "mesh", Name: "cluster-500"},
		Spec:       corev1.ServiceSpec{ClusterIP: "10.96.0.55"},
	}
	esCluster := makeSliceWithN("mesh", "cluster-500-1", "cluster-500", 500)

	cs := fake.NewSimpleClientset(svcBigHeadless, esBig, svc499Headless, es499, svcClusterIP, esCluster)
	var mutations atomic.Int32
	for _, verb := range []string{"create", "update", "patch", "delete"} {
		for _, res := range []string{"services", "endpointslices", "pods"} {
			cs.PrependReactor(verb, res, func(ktesting.Action) (bool, runtime.Object, error) {
				mutations.Add(1)
				return false, nil, nil
			})
		}
	}

	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Policy = pol
	probetest.FreezeNow(d, base)

	res := probetest.Drive(t, t.Context(), d, NewCoreDNSUpstreamCheck(d))
	if res.Pass || !strings.Contains(res.Why, "mesh/big-headless") {
		t.Fatalf("expected FAIL mentioning mesh/big-headless, got %+v", res)
	}
	if mutations.Load() != 0 {
		t.Fatalf("headless fan-out audit must be strict observe-only (0 mutations), got %d", mutations.Load())
	}
	if got := ptestutil.ToFloat64(coreDNSHeadlessFanoutGauge.WithLabelValues("mesh", "big-headless")); got != 500 {
		t.Fatalf("headless fan-out gauge = %v, want 500", got)
	}
	if m := probetest.FindMetric(t, "node_automation_headless_service_endpoint_fanout_risk", map[string]string{"namespace": "mesh", "service": "under-500"}); m != nil {
		t.Fatalf("499-endpoint headless service must not trigger, got %v", m)
	}
	if m := probetest.FindMetric(t, "node_automation_headless_service_endpoint_fanout_risk", map[string]string{"namespace": "mesh", "service": "cluster-500"}); m != nil {
		t.Fatalf("non-headless ClusterIP service must not trigger, got %v", m)
	}

	pol.ShutdownEscalation(context.Background())
	escMu.Lock()
	if len(escEvts) != 1 || escEvts[0].TargetName != "big-headless" {
		escMu.Unlock()
		t.Fatalf("expected 1 headless escalation for big-headless, got %+v", escEvts)
	}
	escMu.Unlock()

	// Next sweep with 403 Forbidden on services list: CarryLedgerTo preserves Pass=false, Infra=nil, and gauge=500!
	cs403 := fake.NewSimpleClientset()
	cs403.PrependReactor("list", "services", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(corev1.Resource("services"), "", fmt.Errorf("rbac denied"))
	})
	chk := NewCoreDNSUpstreamCheck(d)
	// First drive chk cleanly so chk.headlessEmitted holds the 500-endpoint tuple.
	probetest.FreezeNow(d, base.Add(time.Minute))
	_ = probetest.Drive(t, t.Context(), d, chk)
	d.CS = cs403
	probetest.FreezeNow(d, base.Add(2*time.Minute))
	res403 := probetest.Drive(t, t.Context(), d, chk)
	if res403.Pass || res403.Infra != nil {
		t.Fatalf("403 with held headless fan-out tuple must return Pass=false Infra=nil, got %+v", res403)
	}
	if got := ptestutil.ToFloat64(coreDNSHeadlessFanoutGauge.WithLabelValues("mesh", "big-headless")); got != 500 {
		t.Fatalf("403 carry headless fan-out gauge = %v, want 500", got)
	}
}
