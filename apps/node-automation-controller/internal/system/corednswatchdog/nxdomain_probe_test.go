package corednswatchdog

import (
	"context"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func clusterIPServiceWithSlice(ns, name, clusterIP string, ready bool) (*corev1.Service, *discoveryv1.EndpointSlice) {
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			CreationTimestamp: metav1.NewTime(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)),
		},
		Spec: corev1.ServiceSpec{ClusterIP: clusterIP},
	}
	var addrs []string
	if ready {
		addrs = []string{"10.244.1.10"}
	}
	var endpoints []discoveryv1.Endpoint
	if len(addrs) > 0 || !ready {
		r := ready
		epAddrs := []string{"10.244.1.10"}
		endpoints = []discoveryv1.Endpoint{{
			Addresses:  epAddrs,
			Conditions: discoveryv1.EndpointConditions{Ready: &r},
		}}
	}
	es := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name + "-slice",
			Labels:    map[string]string{discoveryv1.LabelServiceName: name},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Endpoints:   endpoints,
	}
	return svc, es
}

func cdnsPodWithUID(name, ip string, uid types.UID) *corev1.Pod {
	p := cdnsPod(name, ip)
	p.UID = uid
	p.Spec.NodeName = "worker-1"
	return p
}

func TestCoreDNSNXDOMAINProbeStaggeredOnePodBounce(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	svc, es := clusterIPServiceWithSlice("apps", "api", "10.96.10.1", true)
	cs := fake.NewSimpleClientset(
		cdnsPodWithUID("cdns-0", "10.0.0.1", "uid-0"),
		cdnsPodWithUID("cdns-1", "10.0.0.2", "uid-1"),
		cdnsPodWithUID("cdns-2", "10.0.0.3", "uid-2"),
		cdnsDeployment(3, 3, nil),
		svc, es,
	)

	w := newCDNSWatchdog(cs)
	var evictedUIDs []types.UID
	cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		ca := a.(ktesting.CreateAction)
		if ev, ok := ca.GetObject().(*policyv1.Eviction); ok {
			if ev.DeleteOptions != nil && ev.DeleteOptions.Preconditions != nil && ev.DeleteOptions.Preconditions.UID != nil {
				evictedUIDs = append(evictedUIDs, *ev.DeleteOptions.Preconditions.UID)
			}
		}
		return false, nil, nil
	})
	w.queue = "coredns-stale-watchdog"
	w.now = shared.NewClock(func() time.Time { return now })
	// Both cdns-0 and cdns-1 return NXDOMAIN; cdns-2 returns NOERROR.
	w.dnsNXDOMAINFn = func(_ context.Context, podIP, fqdn string) (bool, error) {
		if fqdn != "api.apps.svc.cluster.local" {
			t.Fatalf("unexpected probe fqdn %q", fqdn)
		}
		return podIP == "10.0.0.1" || podIP == "10.0.0.2", nil
	}

	// Sweep 1: staggered bounce evicts ONLY 1 pod (cdns-0) with UID precondition.
	if err := w.run(ctx); err != nil {
		t.Fatal(err)
	}
	if testutil.PodExists(t, cs, corednsNS, "cdns-0") {
		t.Fatal("expected cdns-0 bounced on NXDOMAIN")
	}
	if !testutil.PodExists(t, cs, corednsNS, "cdns-1") || !testutil.PodExists(t, cs, corednsNS, "cdns-2") {
		t.Fatal("staggered bounce must evict at most 1 pod per sweep")
	}
	if len(evictedUIDs) != 1 || evictedUIDs[0] != "uid-0" {
		t.Fatalf("expected Eviction with UIDDeleteOptions uid-0, got %v", evictedUIDs)
	}

	// Sweep 2 (1m later, inside 5m stagger cooldown): blocked by stagger cooldown.
	now = now.Add(time.Minute)
	if err := w.run(ctx); err != nil {
		t.Fatal(err)
	}
	if !testutil.PodExists(t, cs, corednsNS, "cdns-1") {
		t.Fatal("expected cdns-1 spared during stagger cooldown")
	}

	// Sweep 3 (+6m, past stagger cooldown, still 2 Ready pods cdns-1 & cdns-2): bounces cdns-1.
	now = now.Add(6 * time.Minute)
	if err := w.run(ctx); err != nil {
		t.Fatal(err)
	}
	if testutil.PodExists(t, cs, corednsNS, "cdns-1") {
		t.Fatal("expected cdns-1 bounced after stagger cooldown elapsed")
	}
	if !testutil.PodExists(t, cs, corednsNS, "cdns-2") {
		t.Fatal("expected healthy cdns-2 preserved")
	}
}

func TestCoreDNSNXDOMAINProbeBlockedWhenFewerThanTwoReadyPods(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	svc, es := clusterIPServiceWithSlice("apps", "api", "10.96.10.1", true)

	t.Run("only 1 ready CoreDNS pod", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			cdnsPodWithUID("cdns-0", "10.0.0.1", "uid-0"),
			cdnsDeployment(1, 1, nil),
			svc, es,
		)
		w := newCDNSWatchdog(cs)
		w.queue = "coredns-stale-watchdog"
		w.now = shared.NewClock(func() time.Time { return now })
		w.dnsNXDOMAINFn = func(context.Context, string, string) (bool, error) { return true, nil }

		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !testutil.PodExists(t, cs, corednsNS, "cdns-0") {
			t.Fatal("single Ready CoreDNS pod must never be bounced")
		}
	})

	t.Run("deploy ReadyReplicas < 2 blocks bounce", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			cdnsPodWithUID("cdns-0", "10.0.0.1", "uid-0"),
			cdnsPodWithUID("cdns-1", "10.0.0.2", "uid-1"),
			cdnsDeployment(2, 1, nil),
			svc, es,
		)
		w := newCDNSWatchdog(cs)
		w.queue = "coredns-stale-watchdog"
		w.now = shared.NewClock(func() time.Time { return now })
		w.dnsNXDOMAINFn = func(context.Context, string, string) (bool, error) { return true, nil }

		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !testutil.PodExists(t, cs, corednsNS, "cdns-0") || !testutil.PodExists(t, cs, corednsNS, "cdns-1") {
			t.Fatal("ReadyReplicas < 2 must block NXDOMAIN bounce")
		}
	})
}

func TestCoreDNSNXDOMAINProbeNoopOnZeroReadyEndpointsNOERRORAndTOCTOUDelete(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	t.Run("0 ready endpoints is a clean no-op", func(t *testing.T) {
		svc, es := clusterIPServiceWithSlice("apps", "api", "10.96.10.1", false)
		cs := fake.NewSimpleClientset(
			cdnsPodWithUID("cdns-0", "10.0.0.1", "uid-0"),
			cdnsPodWithUID("cdns-1", "10.0.0.2", "uid-1"),
			cdnsDeployment(2, 2, nil),
			svc, es,
		)
		w := newCDNSWatchdog(cs)
		w.now = shared.NewClock(func() time.Time { return now })
		var probed atomic.Int32
		w.dnsNXDOMAINFn = func(context.Context, string, string) (bool, error) {
			probed.Add(1)
			return true, nil
		}
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if probed.Load() != 0 {
			t.Fatalf("expected 0 NXDOMAIN probes when 0 Ready endpoints exist, got %d", probed.Load())
		}
	})

	t.Run("NOERROR leaves all pods untouched", func(t *testing.T) {
		svc, es := clusterIPServiceWithSlice("apps", "api", "10.96.10.1", true)
		cs := fake.NewSimpleClientset(
			cdnsPodWithUID("cdns-0", "10.0.0.1", "uid-0"),
			cdnsPodWithUID("cdns-1", "10.0.0.2", "uid-1"),
			cdnsDeployment(2, 2, nil),
			svc, es,
		)
		w := newCDNSWatchdog(cs)
		w.now = shared.NewClock(func() time.Time { return now })
		w.dnsNXDOMAINFn = func(context.Context, string, string) (bool, error) { return false, nil }
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !testutil.PodExists(t, cs, corednsNS, "cdns-0") || !testutil.PodExists(t, cs, corednsNS, "cdns-1") {
			t.Fatal("NOERROR must never bounce any CoreDNS pod")
		}
	})

	t.Run("Service deleted right before double-check prevents false NXDOMAIN bounce", func(t *testing.T) {
		svc, es := clusterIPServiceWithSlice("apps", "vanishing", "10.96.10.2", true)
		cs := fake.NewSimpleClientset(
			cdnsPodWithUID("cdns-0", "10.0.0.1", "uid-0"),
			cdnsPodWithUID("cdns-1", "10.0.0.2", "uid-1"),
			cdnsDeployment(2, 2, nil),
			svc, es,
		)
		w := newCDNSWatchdog(cs)
		w.now = shared.NewClock(func() time.Time { return now })
		w.dnsNXDOMAINFn = func(probeCtx context.Context, _, _ string) (bool, error) {
			// Delete Service mid-probe to simulate a freshly removed Service.
			_ = cs.CoreV1().Services("apps").Delete(probeCtx, "vanishing", metav1.DeleteOptions{})
			return true, nil
		}
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !testutil.PodExists(t, cs, corednsNS, "cdns-0") || !testutil.PodExists(t, cs, corednsNS, "cdns-1") {
			t.Fatal("recently deleted Service must not trigger NXDOMAIN pod bounce")
		}
	})
}

func TestCoreDNSNXDOMAINProbeRespectsMaintenanceDryRunTargetBreakerAndDisable(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	t.Run("active maintenance defers NXDOMAIN bounce", func(t *testing.T) {
		svc, es := clusterIPServiceWithSlice("apps", "api", "10.96.10.1", true)
		fresh := metav1.NewTime(now.Add(-2 * time.Minute))
		maintNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "worker-1"},
			Spec: corev1.NodeSpec{
				Unschedulable: true,
				Taints:        []corev1.Taint{{Key: kube.UnschedulableTaintKey, Effect: corev1.TaintEffectNoSchedule, TimeAdded: &fresh}},
			},
		}
		cs := fake.NewSimpleClientset(
			maintNode,
			cdnsPodWithUID("cdns-0", "10.0.0.1", "uid-0"),
			cdnsPodWithUID("cdns-1", "10.0.0.2", "uid-1"),
			cdnsDeployment(2, 2, nil),
			svc, es,
		)
		w := newCDNSWatchdog(cs)
		w.verdict = &maintenance.Verdict{}
		w.now = shared.NewClock(func() time.Time { return now })
		w.dnsNXDOMAINFn = func(context.Context, string, string) (bool, error) { return true, nil }

		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !testutil.PodExists(t, cs, corednsNS, "cdns-0") {
			t.Fatal("active d.Maintenance must defer NXDOMAIN bounce")
		}
	})

	t.Run("dry-run suppresses NXDOMAIN bounce", func(t *testing.T) {
		svc, es := clusterIPServiceWithSlice("apps", "api", "10.96.10.1", true)
		cs := fake.NewSimpleClientset(
			cdnsPodWithUID("cdns-0", "10.0.0.1", "uid-0"),
			cdnsPodWithUID("cdns-1", "10.0.0.2", "uid-1"),
			cdnsDeployment(2, 2, nil),
			svc, es,
		)
		pol := heal.NewPolicy()
		pol.ConfigureDryRun(false, map[string]bool{"coredns-stale-watchdog": true})
		dryCtx := heal.WithPolicy(heal.WithModule(ctx, "coredns-stale-watchdog"), pol)

		w := newCDNSWatchdog(cs)
		w.queue = "coredns-stale-watchdog"
		w.now = shared.NewClock(func() time.Time { return now })
		w.dnsNXDOMAINFn = func(context.Context, string, string) (bool, error) { return true, nil }

		if err := w.run(dryCtx); err != nil {
			t.Fatal(err)
		}
		if !testutil.PodExists(t, cs, corednsNS, "cdns-0") {
			t.Fatal("dry-run must suppress NXDOMAIN pod bounce")
		}
	})

	t.Run("TargetBreaker blocks repeated bounces after trip", func(t *testing.T) {
		svc, es := clusterIPServiceWithSlice("apps", "api", "10.96.10.1", true)
		cs := fake.NewSimpleClientset(
			cdnsPodWithUID("cdns-0", "10.0.0.1", "uid-0"),
			cdnsPodWithUID("cdns-1", "10.0.0.2", "uid-1"),
			cdnsDeployment(2, 2, nil),
			svc, es,
		)
		pol := heal.NewPolicy()
		pol.ConfigureTargetBreaker(1, 30*time.Minute)
		if allowed, _ := pol.TryAcquireTarget("coredns-stale-watchdog", "nxdomain/kube-system/coredns", now); !allowed {
			t.Fatal("initial pre-fill grant expected")
		}
		breakerCtx := heal.WithPolicy(ctx, pol)

		w := newCDNSWatchdog(cs)
		w.queue = "coredns-stale-watchdog"
		w.now = shared.NewClock(func() time.Time { return now })
		w.dnsNXDOMAINFn = func(context.Context, string, string) (bool, error) { return true, nil }

		if err := w.run(breakerCtx); err != nil {
			t.Fatal(err)
		}
		if !testutil.PodExists(t, cs, corednsNS, "cdns-0") {
			t.Fatal("TargetBreaker open must stop further NXDOMAIN pod bounces")
		}
	})

	t.Run("disabled probe skips cleanly", func(t *testing.T) {
		t.Setenv("COREDNS_NXDOMAIN_PROBE_ENABLED", "false")
		mgr := testutil.NewStubManager()
		if err := Setup(shared.Deps{
			Name: "coredns-stale-watchdog",
			CS:   fake.NewSimpleClientset(),
			Mgr:  mgr,
		}); err != nil {
			t.Fatal(err)
		}
		p := mgr.Added[0].(*shared.Periodic)
		_ = p

		svc, es := clusterIPServiceWithSlice("apps", "api", "10.96.10.1", true)
		cs := fake.NewSimpleClientset(
			cdnsPodWithUID("cdns-0", "10.0.0.1", "uid-0"),
			cdnsPodWithUID("cdns-1", "10.0.0.2", "uid-1"),
			cdnsDeployment(2, 2, nil),
			svc, es,
		)
		w := newCDNSWatchdog(cs)
		w.nxdomainProbeDisabled = true
		w.now = shared.NewClock(func() time.Time { return now })
		w.dnsNXDOMAINFn = func(context.Context, string, string) (bool, error) { return true, nil }

		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !testutil.PodExists(t, cs, corednsNS, "cdns-0") {
			t.Fatal("disabled NXDOMAIN probe must not bounce pods")
		}
	})
}

func TestDNSWireCheckNXDOMAINOnLoopback(t *testing.T) {
	runMockDNS := func(t *testing.T, rcode byte) string {
		t.Helper()
		pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pc.Close() })
		go func() {
			buf := make([]byte, 512)
			for {
				n, addr, err := pc.ReadFrom(buf)
				if err != nil || n < 12 {
					return
				}
				resp := make([]byte, n)
				copy(resp, buf[:n])
				resp[2] = 0x81 // QR=1, RD=1
				resp[3] = 0x80 | (rcode & 0x0F)
				binary.BigEndian.PutUint16(resp[6:8], 0)
				_, _ = pc.WriteTo(resp, addr)
			}
		}()
		return pc.LocalAddr().String()
	}

	nxAddr := runMockDNS(t, 3) // RCODE=3 NXDOMAIN
	isNX, err := dnsWireCheckNXDOMAINOnAddr(context.Background(), nxAddr, "api.apps.svc.cluster.local")
	if err != nil || !isNX {
		t.Fatalf("expected (true, nil) for RCODE=3, got (%v, %v)", isNX, err)
	}

	okAddr := runMockDNS(t, 0) // RCODE=0 NOERROR
	isNX, err = dnsWireCheckNXDOMAINOnAddr(context.Background(), okAddr, "api.apps.svc.cluster.local")
	if err != nil || isNX {
		t.Fatalf("expected (false, nil) for RCODE=0, got (%v, %v)", isNX, err)
	}
	_ = ptr.To(true)
}

func TestCoreDNSNXDOMAINProbeSafetyGatesAndServiceFilters(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	t.Run("reloadFailed inhibits NXDOMAIN bounce", func(t *testing.T) {
		svc, es := clusterIPServiceWithSlice("apps", "api", "10.96.10.1", true)
		cs := fake.NewSimpleClientset(
			cdnsPodWithUID("cdns-0", "10.0.0.1", "uid-0"),
			cdnsPodWithUID("cdns-1", "10.0.0.2", "uid-1"),
			cdnsDeployment(2, 2, nil),
			svc, es,
		)
		w := newCDNSWatchdog(cs)
		w.now = shared.NewClock(func() time.Time { return now })
		w.metricsFn = func(_ context.Context, podIP string) (podMetrics, bool) {
			if podIP == "10.0.0.1" {
				return podMetrics{reloadFailed: 1}, true
			}
			return podMetrics{}, true
		}
		w.dnsNXDOMAINFn = func(context.Context, string, string) (bool, error) { return true, nil }
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !testutil.PodExists(t, cs, corednsNS, "cdns-0") {
			t.Fatal("reloadFailed active must inhibit NXDOMAIN bounce")
		}
	})

	t.Run("ApiserverWatchCacheWedged and NotReady storm gate inhibit NXDOMAIN bounce", func(t *testing.T) {
		svc, es := clusterIPServiceWithSlice("apps", "api", "10.96.10.1", true)
		wedgedNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "w1"},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{
					{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
					{
						Type:               corev1.NodeConditionType(nodecond.ApiserverWatchCacheWedged),
						Status:             corev1.ConditionTrue,
						LastHeartbeatTime:  metav1.NewTime(now.Add(-time.Minute)),
						LastTransitionTime: metav1.NewTime(now.Add(-time.Minute)),
					},
				},
			},
		}
		cs := fake.NewSimpleClientset(
			wedgedNode,
			cdnsPodWithUID("cdns-0", "10.0.0.1", "uid-0"),
			cdnsPodWithUID("cdns-1", "10.0.0.2", "uid-1"),
			cdnsDeployment(2, 2, nil),
			svc, es,
		)
		w := newCDNSWatchdog(cs)
		w.now = shared.NewClock(func() time.Time { return now })
		w.dnsNXDOMAINFn = func(context.Context, string, string) (bool, error) { return true, nil }
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !testutil.PodExists(t, cs, corednsNS, "cdns-0") {
			t.Fatal("ApiserverWatchCacheWedged must inhibit NXDOMAIN bounce")
		}

		notReadyNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "w2"},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionFalse}},
			},
		}
		cs2 := fake.NewSimpleClientset(
			notReadyNode,
			cdnsPodWithUID("cdns-0", "10.0.0.1", "uid-0"),
			cdnsPodWithUID("cdns-1", "10.0.0.2", "uid-1"),
			cdnsDeployment(2, 2, nil),
			svc, es,
		)
		w2 := newCDNSWatchdog(cs2)
		w2.now = shared.NewClock(func() time.Time { return now })
		w2.dnsNXDOMAINFn = func(context.Context, string, string) (bool, error) { return true, nil }
		if err := w2.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !testutil.PodExists(t, cs2, corednsNS, "cdns-0") {
			t.Fatal("NotReady storm gate must inhibit NXDOMAIN bounce")
		}
	})

	t.Run("rollout in progress inhibits NXDOMAIN bounce", func(t *testing.T) {
		svc, es := clusterIPServiceWithSlice("apps", "api", "10.96.10.1", true)
		dep := cdnsDeployment(3, 2, nil)
		dep.Status.UpdatedReplicas = 2
		cs := fake.NewSimpleClientset(
			cdnsPodWithUID("cdns-0", "10.0.0.1", "uid-0"),
			cdnsPodWithUID("cdns-1", "10.0.0.2", "uid-1"),
			dep, svc, es,
		)
		w := newCDNSWatchdog(cs)
		w.now = shared.NewClock(func() time.Time { return now })
		w.dnsNXDOMAINFn = func(context.Context, string, string) (bool, error) { return true, nil }
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !testutil.PodExists(t, cs, corednsNS, "cdns-0") {
			t.Fatal("rollout in progress must inhibit NXDOMAIN bounce")
		}
	})

	t.Run("skips brand-new <30s service, ExternalName service, and uses single EndpointSlice list", func(t *testing.T) {
		brandNewSvc, brandNewES := clusterIPServiceWithSlice("apps", "too-fresh", "10.96.10.9", true)
		brandNewSvc.CreationTimestamp = metav1.NewTime(now.Add(-10 * time.Second))

		extSvc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "apps",
				Name:              "ext-svc",
				CreationTimestamp: metav1.NewTime(now.Add(-time.Hour)),
			},
			Spec: corev1.ServiceSpec{
				Type:         corev1.ServiceTypeExternalName,
				ExternalName: "upstream.example.com",
				ClusterIP:    "10.96.10.8", // even if synthetic fixture carries IP, Type=ExternalName skips
			},
		}
		_, extES := clusterIPServiceWithSlice("apps", "ext-svc", "10.96.10.8", true)

		var sliceListCalls atomic.Int32
		cs := fake.NewSimpleClientset(
			cdnsPodWithUID("cdns-0", "10.0.0.1", "uid-0"),
			cdnsPodWithUID("cdns-1", "10.0.0.2", "uid-1"),
			cdnsDeployment(2, 2, nil),
			brandNewSvc, brandNewES, extSvc, extES,
		)
		cs.PrependReactor("list", "endpointslices", func(ktesting.Action) (bool, runtime.Object, error) {
			sliceListCalls.Add(1)
			return false, nil, nil
		})
		w := newCDNSWatchdog(cs)
		w.now = shared.NewClock(func() time.Time { return now })
		var probed atomic.Int32
		w.dnsNXDOMAINFn = func(context.Context, string, string) (bool, error) {
			probed.Add(1)
			return true, nil
		}
		if err := w.run(ctx); err != nil {
			t.Fatal(err)
		}
		if probed.Load() != 0 {
			t.Fatalf("brand-new and ExternalName services must not be probed, got %d probes", probed.Load())
		}

		// With 2 mature services (first without ready endpoints, second with ready endpoints) + NOERROR,
		// EndpointSlices is listed ONCE in pickLiveReadyClusterIPTarget (instead of per-Service).
		sliceListCalls.Store(0)
		unreadySvc, unreadyES := clusterIPServiceWithSlice("apps", "empty-svc", "10.96.10.3", false)
		readySvc, readyES := clusterIPServiceWithSlice("apps", "live-svc", "10.96.10.4", true)
		readySvc.CreationTimestamp = metav1.NewTime(now.Add(-2 * time.Minute))
		cs2 := fake.NewSimpleClientset(
			cdnsPodWithUID("cdns-0", "10.0.0.1", "uid-0"),
			cdnsPodWithUID("cdns-1", "10.0.0.2", "uid-1"),
			cdnsDeployment(2, 2, nil),
			unreadySvc, unreadyES, readySvc, readyES,
		)
		var cs2SliceLists atomic.Int32
		cs2.PrependReactor("list", "endpointslices", func(ktesting.Action) (bool, runtime.Object, error) {
			cs2SliceLists.Add(1)
			return false, nil, nil
		})
		w2 := newCDNSWatchdog(cs2)
		w2.now = shared.NewClock(func() time.Time { return now })
		w2.dnsNXDOMAINFn = func(_ context.Context, _, fqdn string) (bool, error) {
			if fqdn != "live-svc.apps.svc.cluster.local" {
				t.Fatalf("unexpected fqdn %q", fqdn)
			}
			return false, nil
		}
		_, ok := w2.pickLiveReadyClusterIPTarget(ctx)
		if !ok {
			t.Fatal("expected ready live-svc picked")
		}
		if cs2SliceLists.Load() != 1 {
			t.Fatalf("expected exactly 1 EndpointSlice list across all candidates, got %d", cs2SliceLists.Load())
		}
	})
}
