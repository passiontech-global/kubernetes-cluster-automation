package nethealth

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"
	typedcorev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func conntrackDNATRow(origSrc, origDst, replySrc, replyDst string) string {
	return fmt.Sprintf("ipv4     2 udp      17 115 src=%s dst=%s sport=45678 dport=53 src=%s dst=%s sport=53 dport=45678 [ASSURED] mark=0 zone=0 use=2\n",
		origSrc, origDst, replySrc, replyDst)
}

func TestDeadPodUDPConntrackDNATFlush(t *testing.T) {
	t.Run("disabled when opted out", func(t *testing.T) {
		t.Setenv(envnames.EnvConntrackDeadPodUDPFlush, "false")
		envCfg := ConfigFromEnv(EnvDeps{})
		if envCfg.ConntrackDeadPodUDPFlush {
			t.Fatal("ConntrackDeadPodUDPFlush = true when opted out with \"false\"")
		}
		e := fixture(t, nil)
		e.n.cfg.ConntrackDeadPodUDPFlush = envCfg.ConntrackDeadPodUDPFlush
		cs := testutil.FakeKube(
			&corev1.Node{
				ObjectMeta: metav1.ObjectMeta{Name: "node-a"},
				Spec:       corev1.NodeSpec{PodCIDR: "10.244.0.0/16"},
			},
			&corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "dead", Namespace: "default"},
				Status:     corev1.PodStatus{Phase: corev1.PodFailed, PodIP: "10.244.1.99"},
			},
		)
		e.n.cfg.Client = cs
		e.n.cfg.ConntrackTableFile = filepath.Join(t.TempDir(), "nf_conntrack")
		testutil.WriteFile(t, e.n.cfg.ConntrackTableFile,
			conntrackDNATRow("10.244.1.5", "10.96.0.10", "10.244.1.99", "10.244.1.5"))
		e.n.Cycle(context.Background())
		e.n.Cycle(context.Background())
		if e.host.Ran("--reply-src") {
			t.Fatalf("dead-pod flush ran when opted out: %v", e.host.Cmds())
		}
	})

	t.Run("confirms >= 2 cycles, targets only confirmed dead pod DNAT, spares live/endpoint/node/external IPs", func(t *testing.T) {
		e := fixture(t, nil)
		e.n.cfg.ConntrackDeadPodUDPFlush = true
		e.n.cfg.ConntrackTableFile = filepath.Join(t.TempDir(), "nf_conntrack")
		cs := testutil.FakeKube(
			&corev1.Node{
				ObjectMeta: metav1.ObjectMeta{Name: "node-a"},
				Spec:       corev1.NodeSpec{PodCIDR: "10.244.0.0/16"},
				Status: corev1.NodeStatus{
					Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.244.9.9"}},
				},
			},
			&corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "live-pod", Namespace: "default"},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.244.1.10"},
			},
			&corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "failed-pod", Namespace: "default"},
				Status:     corev1.PodStatus{Phase: corev1.PodFailed, PodIP: "10.244.1.20"},
			},
			&discoveryv1.EndpointSlice{
				ObjectMeta: metav1.ObjectMeta{Name: "svc-abc", Namespace: "default"},
				Endpoints:  []discoveryv1.Endpoint{{Addresses: []string{"10.244.1.30"}}},
			},
		)
		e.n.cfg.Client = cs

		table := conntrackDNATRow("10.244.1.5", "10.96.0.10", "10.244.1.10", "10.244.1.5") + // live pod
			conntrackDNATRow("10.244.1.5", "10.96.0.10", "10.244.1.20", "10.244.1.5") + // terminal PodFailed
			conntrackDNATRow("10.244.1.5", "10.96.0.10", "10.244.1.30", "10.244.1.5") + // still in EndpointSlice
			conntrackDNATRow("10.244.1.5", "10.96.0.10", "10.244.1.40", "10.244.1.5") + // deleted pod in PodCIDR
			conntrackDNATRow("10.244.1.5", "10.96.0.10", "10.244.9.9", "10.244.1.5") + // node IP
			conntrackDNATRow("10.244.1.5", "10.96.0.10", "8.8.8.8", "10.244.1.5") + // external IP
			conntrackDNATRow("10.244.1.5", "10.244.1.99", "10.244.1.99", "10.244.1.5") // non-DNAT (replySrc == origDst)
		testutil.WriteFile(t, e.n.cfg.ConntrackTableFile, table)

		// Cycle 1: consecutive streak = 1, must NOT flush yet.
		e.n.Cycle(context.Background())
		if e.host.Ran("--reply-src") {
			t.Fatalf("flushed on cycle 1 before >=2 confirmation: %v", e.host.Cmds())
		}

		// Cycle 2: consecutive streak = 2 -> flushes ONLY 10.244.1.20 and 10.244.1.40.
		e.n.Cycle(context.Background())
		if !e.host.Ran("conntrack -D -p udp --reply-src 10.244.1.20") ||
			!e.host.Ran("conntrack -D -p udp --reply-src 10.244.1.40") {
			t.Fatalf("expected targeted dead-pod flushes, cmds=%v", e.host.Cmds())
		}
		for _, protected := range []string{"10.244.1.10", "10.244.1.30", "10.244.9.9", "8.8.8.8", "10.244.1.99"} {
			if e.host.Ran("--reply-src " + protected) {
				t.Fatalf("protected/non-DNAT IP %s was flushed: %v", protected, e.host.Cmds())
			}
		}
		if ranExactCmd(e, "conntrack -D -p udp") {
			t.Fatal("whole-table UDP conntrack flush must NEVER run here")
		}

		// Cycle 3 inside 15m cooldown: must NOT re-flush same dead IPs.
		e.host.ClearLog()
		e.n.Cycle(context.Background())
		if e.host.Ran("--reply-src") {
			t.Fatalf("re-flushed inside per-IP cooldown: %v", e.host.Cmds())
		}
	})

	t.Run("cap, holdEmergencyHeal, knownPodIPs deletion, and conntrack -L fallback", func(t *testing.T) {
		e := fixture(t, nil)
		e.n.cfg.ConntrackDeadPodUDPFlush = true
		e.n.cfg.ConntrackTableFile = filepath.Join(t.TempDir(), "absent_nf_conntrack")
		held := true
		e.n.cfg.Coord = &nodecoord.Coord{
			Now: func() time.Time { return e.now },
			GetAnnos: func(context.Context) (map[string]string, error) {
				if held {
					return map[string]string{nodecond.KuredLockAnno: `{"nodeID":"node-a"}`}, nil
				}
				return map[string]string{}, nil
			},
		}

		// No Node.Spec.PodCIDR; Pod p1 is seen live in Cycle 1, then deleted.
		cs := testutil.FakeKube(
			&corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "p1", Namespace: "default"},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.244.5.1"},
			},
		)
		e.n.cfg.Client = cs

		// Mock `conntrack -L -p udp` output containing 12 dead pod IPs (10.244.5.2..13) + p1 later.
		var sb strings.Builder
		for i := 1; i <= 13; i++ {
			ip := fmt.Sprintf("10.244.5.%d", i)
			sb.WriteString(fmt.Sprintf("udp      17 115 src=10.244.1.5 dst=10.96.0.10 sport=45678 dport=53 src=%s dst=10.244.1.5 sport=53 dport=45678\n", ip))
		}
		e.host.On("conntrack -L -p udp", sb.String())
		e.n.cfg.ConntrackPodCIDRs = []string{"10.244.5.0/24"}

		// Cycle 1: p1 is live (seen into knownPodIPs), 5.2..5.13 are streak=1.
		e.n.Cycle(context.Background())
		// Delete p1 so it becomes a dead pod IP via knownPodIPs even if CIDR weren't set.
		if err := cs.CoreV1().Pods("default").Delete(context.Background(), "p1", metav1.DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
		// Cycle 2 with maintenance hold active: must NOT flush and must NOT burn cooldown.
		e.n.Cycle(context.Background())
		if e.host.Ran("--reply-src") {
			t.Fatalf("flushed under holdEmergencyHeal: %v", e.host.Cmds())
		}

		// Clear hold -> Cycle 3 flushes up to cap (10) without burning cooldown earlier.
		held = false
		e.now = e.now.Add(nodecoord.CacheTTL + time.Second)
		e.n.Cycle(context.Background())
		flushed := countCmds(e, "conntrack -D -p udp --reply-src")
		if flushed != deadPodConntrackMaxPerCycle {
			t.Fatalf("flushed=%d, want per-cycle cap %d", flushed, deadPodConntrackMaxPerCycle)
		}
	})

	t.Run("fails closed on apiserver error", func(t *testing.T) {
		e := fixture(t, nil)
		e.n.cfg.ConntrackDeadPodUDPFlush = true
		e.n.cfg.ConntrackTableFile = filepath.Join(t.TempDir(), "nf_conntrack")
		testutil.WriteFile(t, e.n.cfg.ConntrackTableFile,
			conntrackDNATRow("10.244.1.5", "10.96.0.10", "10.244.1.99", "10.244.1.5"))
		cs := testutil.FakeKube()
		cs.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("apiserver down")
		})
		e.n.cfg.Client = cs
		e.n.Cycle(context.Background())
		e.n.Cycle(context.Background())
		if e.host.Ran("--reply-src") {
			t.Fatalf("flushed despite apiserver list error: %v", e.host.Cmds())
		}
	})

	t.Run("ConfigFromEnv knobs", func(t *testing.T) {
		def := ConfigFromEnv(EnvDeps{})
		if !def.ConntrackDeadPodUDPFlush {
			t.Fatal("ConntrackDeadPodUDPFlush default = false, want true")
		}
		t.Setenv(envnames.EnvConntrackDeadPodUDPFlush, "false")
		t.Setenv(envnames.EnvConntrackPodCIDRs, "10.244.0.0/16, 10.245.0.0/16")
		cfg := ConfigFromEnv(EnvDeps{})
		if cfg.ConntrackDeadPodUDPFlush {
			t.Fatal("ConntrackDeadPodUDPFlush = true, want false when opted out")
		}
		if len(cfg.ConntrackPodCIDRs) != 2 || cfg.ConntrackPodCIDRs[0] != "10.244.0.0/16" {
			t.Fatalf("ConntrackPodCIDRs = %v", cfg.ConntrackPodCIDRs)
		}
	})

	t.Run("IPv6 canonicalization spares live pods, passes -f ipv6 on flush, and uses ResourceVersion=0 + Limit on Pods list", func(t *testing.T) {
		e := fixture(t, nil)
		e.n.cfg.ConntrackDeadPodUDPFlush = true
		e.n.cfg.ConntrackTableFile = filepath.Join(t.TempDir(), "nf_conntrack")
		cs := testutil.FakeKube(
			&corev1.Node{
				ObjectMeta: metav1.ObjectMeta{Name: "node-a"},
				Spec:       corev1.NodeSpec{PodCIDRs: []string{"fd00:10:244::/48"}},
			},
			&corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "live-v6", Namespace: "default"},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "fd00:10:244::10"},
			},
			&corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Name: "dead-v6", Namespace: "default"},
				Status:     corev1.PodStatus{Phase: corev1.PodFailed, PodIP: "fd00:10:244::20"},
			},
		)
		var podListOpts []metav1.ListOptions
		e.n.cfg.Client = &podListOptsClient{
			Interface: cs,
			onListPods: func(opts metav1.ListOptions) {
				podListOpts = append(podListOpts, opts)
			},
		}

		// nf_conntrack formats IPv6 addresses uncollapsed.
		v6Row := func(origSrc, origDst, replySrc, replyDst string) string {
			return fmt.Sprintf("ipv6     10 udp      17 115 src=%s dst=%s sport=45678 dport=53 src=%s dst=%s sport=53 dport=45678 [ASSURED] mark=0 zone=0 use=2\n",
				origSrc, origDst, replySrc, replyDst)
		}
		table := v6Row("fd00:0010:0244:0000:0000:0000:0000:0005", "fd00:0096:0000:0000:0000:0000:0000:000a", "fd00:0010:0244:0000:0000:0000:0000:0010", "fd00:0010:0244:0000:0000:0000:0000:0005") + // live pod
			v6Row("fd00:0010:0244:0000:0000:0000:0000:0005", "fd00:0096:0000:0000:0000:0000:0000:000a", "fd00:0010:0244:0000:0000:0000:0000:0020", "fd00:0010:0244:0000:0000:0000:0000:0005") + // dead pod
			v6Row("fd00:0010:0244:0000:0000:0000:0000:0005", "fd00:0010:0244:0000:0000:0000:0000:0099", "fd00:10:244::99", "fd00:0010:0244:0000:0000:0000:0000:0005") // non-DNAT (same addr diff form)
		testutil.WriteFile(t, e.n.cfg.ConntrackTableFile, table)

		e.n.Cycle(context.Background())
		e.n.Cycle(context.Background())

		if !e.host.Ran("conntrack -D -f ipv6 -p udp --reply-src fd00:10:244::20") {
			t.Fatalf("expected IPv6 -f ipv6 canonical flush for fd00:10:244::20, cmds=%v", e.host.Cmds())
		}
		if e.host.Ran("fd00:10:244::10") || e.host.Ran("fd00:0010:0244:0000:0000:0000:0000:0010") {
			t.Fatalf("live IPv6 pod was flushed despite canonical match: %v", e.host.Cmds())
		}
		if e.host.Ran("fd00:10:244::99") {
			t.Fatalf("non-DNAT IPv6 entry with mixed notation was flushed: %v", e.host.Cmds())
		}
		if len(podListOpts) != 2 {
			t.Fatalf("expected 2 Pods().List calls, got %d", len(podListOpts))
		}
		for i, opts := range podListOpts {
			if opts.ResourceVersion != "0" || opts.Limit != deadPodListPageLimit {
				t.Fatalf("Pods().List call %d opts = %+v, want ResourceVersion=\"0\" Limit=%d",
					i, opts, deadPodListPageLimit)
			}
		}
	})

	t.Run("paginates Pods list across Continue tokens with ResourceVersion=0 and Limit", func(t *testing.T) {
		e := fixture(t, nil)
		e.n.cfg.ConntrackDeadPodUDPFlush = true
		e.n.cfg.ConntrackTableFile = filepath.Join(t.TempDir(), "nf_conntrack")
		cs := testutil.FakeKube(
			&corev1.Node{
				ObjectMeta: metav1.ObjectMeta{Name: "node-a"},
				Spec:       corev1.NodeSpec{PodCIDR: "10.244.0.0/16"},
			},
		)
		var podListOpts []metav1.ListOptions
		e.n.cfg.Client = &paginatedPodsClient{
			Interface: cs,
			pages: func(opts metav1.ListOptions) (*corev1.PodList, error) {
				podListOpts = append(podListOpts, opts)
				if opts.Continue == "" {
					return &corev1.PodList{
						ListMeta: metav1.ListMeta{Continue: "page-2"},
						Items: []corev1.Pod{{
							ObjectMeta: metav1.ObjectMeta{Name: "dead-p1", Namespace: "default"},
							Status:     corev1.PodStatus{Phase: corev1.PodFailed, PodIP: "10.244.1.20"},
						}},
					}, nil
				}
				return &corev1.PodList{
					Items: []corev1.Pod{{
						ObjectMeta: metav1.ObjectMeta{Name: "live-p2", Namespace: "default"},
						Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.244.1.10"},
					}},
				}, nil
			},
		}
		table := conntrackDNATRow("10.244.1.5", "10.96.0.10", "10.244.1.10", "10.244.1.5") +
			conntrackDNATRow("10.244.1.5", "10.96.0.10", "10.244.1.20", "10.244.1.5")
		testutil.WriteFile(t, e.n.cfg.ConntrackTableFile, table)

		e.n.Cycle(context.Background())
		e.n.Cycle(context.Background())

		if !e.host.Ran("conntrack -D -p udp --reply-src 10.244.1.20") {
			t.Fatalf("expected dead pod on page 1 to be flushed, cmds=%v", e.host.Cmds())
		}
		if e.host.Ran("--reply-src 10.244.1.10") {
			t.Fatalf("live pod on page 2 was flushed: %v", e.host.Cmds())
		}
		if len(podListOpts) != 4 {
			t.Fatalf("expected 4 paginated Pods().List calls across 2 cycles, got %d", len(podListOpts))
		}
		for i := 0; i < len(podListOpts); i += 2 {
			p1, p2 := podListOpts[i], podListOpts[i+1]
			if p1.ResourceVersion != "0" || p1.Limit != deadPodListPageLimit || p1.Continue != "" {
				t.Fatalf("page 1 opts = %+v, want ResourceVersion=\"0\" Limit=%d Continue=\"\"",
					p1, deadPodListPageLimit)
			}
			if p2.ResourceVersion != "" || p2.Limit != deadPodListPageLimit || p2.Continue != "page-2" {
				t.Fatalf("page 2 opts = %+v, want ResourceVersion=\"\" Limit=%d Continue=\"page-2\"",
					p2, deadPodListPageLimit)
			}
		}
	})
}

type paginatedPodsClient struct {
	kubernetes.Interface
	pages func(metav1.ListOptions) (*corev1.PodList, error)
}

func (c *paginatedPodsClient) CoreV1() typedcorev1.CoreV1Interface {
	return &paginatedPodsCoreV1{
		CoreV1Interface: c.Interface.CoreV1(),
		pages:           c.pages,
	}
}

type paginatedPodsCoreV1 struct {
	typedcorev1.CoreV1Interface
	pages func(metav1.ListOptions) (*corev1.PodList, error)
}

func (c *paginatedPodsCoreV1) Pods(ns string) typedcorev1.PodInterface {
	return &paginatedPods{
		PodInterface: c.CoreV1Interface.Pods(ns),
		pages:        c.pages,
	}
}

type paginatedPods struct {
	typedcorev1.PodInterface
	pages func(metav1.ListOptions) (*corev1.PodList, error)
}

func (p *paginatedPods) List(_ context.Context, opts metav1.ListOptions) (*corev1.PodList, error) {
	return p.pages(opts)
}

type podListOptsClient struct {
	kubernetes.Interface
	onListPods func(metav1.ListOptions)
}

func (c *podListOptsClient) CoreV1() typedcorev1.CoreV1Interface {
	return &podListOptsCoreV1{
		CoreV1Interface: c.Interface.CoreV1(),
		onListPods:      c.onListPods,
	}
}

type podListOptsCoreV1 struct {
	typedcorev1.CoreV1Interface
	onListPods func(metav1.ListOptions)
}

func (c *podListOptsCoreV1) Pods(ns string) typedcorev1.PodInterface {
	return &podListOptsPods{
		PodInterface: c.CoreV1Interface.Pods(ns),
		onListPods:   c.onListPods,
	}
}

type podListOptsPods struct {
	typedcorev1.PodInterface
	onListPods func(metav1.ListOptions)
}

func (p *podListOptsPods) List(ctx context.Context, opts metav1.ListOptions) (*corev1.PodList, error) {
	if p.onListPods != nil {
		p.onListPods(opts)
	}
	return p.PodInterface.List(ctx, opts)
}

func TestConntrackDeadPodPrunesExpiredPerIPBudgets(t *testing.T) {
	e := fixture(t, nil)
	e.n.cfg.ConntrackDeadPodUDPFlush = true
	e.n.cfg.ConntrackTableFile = filepath.Join(t.TempDir(), "nf_conntrack")
	testutil.WriteFile(t, e.n.cfg.ConntrackTableFile,
		"ipv4 2 udp 17 115 src=10.244.1.5 dst=10.96.0.10 sport=45678 dport=53 src=10.244.99.99 dst=10.244.1.5 sport=53 dport=45678\n")
	e.n.cfg.Client = testutil.FakeKube(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "live", Namespace: "default"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.244.99.99"},
	})

	// Seed an aged dead-pod budget (> 2*conntrackFlushCooldown) and a fresh one.
	stale := "last-conntrack-dead-pod-10.244.1.1"
	fresh := "last-conntrack-dead-pod-10.244.1.2"
	e.n.state.RateSpend(stale)
	e.now = e.now.Add(2*conntrackFlushCooldown + time.Minute)
	e.n.state.RateSpend(fresh)

	// Force disk mtime/epoch of stale to the earlier time too.
	testutil.WriteFile(t, filepath.Join(e.n.state.Dir, stale),
		fmt.Sprintf("%d\n", e.now.Add(-(2*conntrackFlushCooldown+time.Minute)).Unix()))

	e.n.Cycle(context.Background())

	if _, err := os.Stat(filepath.Join(e.n.state.Dir, stale)); !os.IsNotExist(err) {
		t.Fatalf("stale dead-pod budget file %s was not pruned: err=%v", stale, err)
	}
	if _, err := os.Stat(filepath.Join(e.n.state.Dir, fresh)); err != nil {
		t.Fatalf("fresh dead-pod budget file %s was unexpectedly pruned: err=%v", fresh, err)
	}
}

func TestConntrackDeadPod403ForbiddenBackoffAndPagination(t *testing.T) {
	e := fixture(t, nil)
	e.n.cfg.ConntrackDeadPodUDPFlush = true
	e.n.cfg.ConntrackTableFile = filepath.Join(t.TempDir(), "nf_conntrack")
	testutil.WriteFile(t, e.n.cfg.ConntrackTableFile,
		conntrackDNATRow("10.244.1.5", "10.96.0.10", "10.244.1.99", "10.244.1.5"))

	cs := testutil.FakeKube(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "p1", Namespace: "default"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.244.1.10"},
	})
	listCalls := 0
	forbidSlices := true
	cs.PrependReactor("list", "endpointslices", func(k8stesting.Action) (bool, runtime.Object, error) {
		listCalls++
		if forbidSlices {
			return true, nil, apierrors.NewForbidden(
				schema.GroupResource{Group: "discovery.k8s.io", Resource: "endpointslices"},
				"", errors.New("rbac denied"))
		}
		return false, nil, nil
	})
	e.n.cfg.Client = cs

	// Cycle 1 hits 403 on EndpointSlices -> fails closed and arms 15m backoff.
	e.n.Cycle(context.Background())
	if listCalls != 1 {
		t.Fatalf("listCalls=%d want 1", listCalls)
	}
	// Cycles within 15m backoff must NOT re-query EndpointSlices.
	e.now = e.now.Add(5 * time.Minute)
	e.n.Cycle(context.Background())
	if listCalls != 1 {
		t.Fatalf("listCalls=%d want 1 during 403 backoff", listCalls)
	}
	if e.host.Ran("--reply-src") {
		t.Fatalf("flushed despite 403 backoff: %v", e.host.Cmds())
	}

	// Past 15m backoff: retries and sees Limit=deadPodListPageLimit on Nodes & EndpointSlices.
	forbidSlices = false
	e.now = e.now.Add(11 * time.Minute)
	e.n.Cycle(context.Background())
	if listCalls != 2 {
		t.Fatalf("listCalls=%d want 2 after 15m backoff", listCalls)
	}
}

func TestConntrackDeadPodUsesClusterCensusWithZeroLists(t *testing.T) {
	cs := testutil.FakeKube(
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "node-a"},
			Spec:       corev1.NodeSpec{PodCIDR: "10.244.0.0/16"},
			Status: corev1.NodeStatus{
				Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "10.244.9.9"}},
			},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "live-pod", Namespace: "default"},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.244.1.10"},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "failed-pod", Namespace: "default"},
			Status:     corev1.PodStatus{Phase: corev1.PodFailed, PodIP: "10.244.1.20"},
		},
		&discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{Name: "svc-abc", Namespace: "default"},
			Endpoints:  []discoveryv1.Endpoint{{Addresses: []string{"10.244.1.30"}}},
		},
	)
	census := kubeutil.NewClusterCensus(cs, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	census.Start(ctx)
	// Wait for initial reflector sync before counting any further LISTs.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := census.Pods(ctx); ok {
			if _, ok := census.Nodes(ctx); ok {
				if _, ok := census.EndpointSlices(ctx); ok {
					break
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}

	var postSyncLists int
	cs.PrependReactor("list", "*", func(k8stesting.Action) (bool, runtime.Object, error) {
		postSyncLists++
		return true, nil, errors.New("unexpected LIST after census sync")
	})

	e := fixture(t, nil)
	e.n.cfg.ConntrackDeadPodUDPFlush = true
	e.n.cfg.Census = census
	e.n.cfg.Client = nil // prove Client is unnecessary when Census is wired
	e.n.cfg.ConntrackTableFile = filepath.Join(t.TempDir(), "nf_conntrack")
	table := conntrackDNATRow("10.244.1.5", "10.96.0.10", "10.244.1.10", "10.244.1.5") +
		conntrackDNATRow("10.244.1.5", "10.96.0.10", "10.244.1.20", "10.244.1.5") +
		conntrackDNATRow("10.244.1.5", "10.96.0.10", "10.244.1.30", "10.244.1.5") +
		conntrackDNATRow("10.244.1.5", "10.96.0.10", "10.244.1.40", "10.244.1.5") +
		conntrackDNATRow("10.244.1.5", "10.96.0.10", "10.244.9.9", "10.244.1.5")
	testutil.WriteFile(t, e.n.cfg.ConntrackTableFile, table)

	e.n.Cycle(ctx)
	e.n.Cycle(ctx)
	if postSyncLists != 0 {
		t.Fatalf("postSyncLists = %d, want 0", postSyncLists)
	}
	if !e.host.Ran("conntrack -D -p udp --reply-src 10.244.1.20") ||
		!e.host.Ran("conntrack -D -p udp --reply-src 10.244.1.40") {
		t.Fatalf("expected census-driven dead-pod flushes, cmds=%v", e.host.Cmds())
	}
	for _, protected := range []string{"10.244.1.10", "10.244.1.30", "10.244.9.9"} {
		if e.host.Ran("--reply-src " + protected) {
			t.Fatalf("protected IP %s was flushed: %v", protected, e.host.Cmds())
		}
	}
}
