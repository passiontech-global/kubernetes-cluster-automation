package nethealth

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func conntrackDNATRow(origSrc, origDst, replySrc, replyDst string) string {
	return fmt.Sprintf("ipv4     2 udp      17 115 src=%s dst=%s sport=45678 dport=53 src=%s dst=%s sport=53 dport=45678 [ASSURED] mark=0 zone=0 use=2\n",
		origSrc, origDst, replySrc, replyDst)
}

func TestDeadPodUDPConntrackDNATFlush(t *testing.T) {
	t.Run("disabled by default (opt-in gate)", func(t *testing.T) {
		e := fixture(t, nil)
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
			t.Fatalf("dead-pod flush ran when opt-in disabled: %v", e.host.Cmds())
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
		if def.ConntrackDeadPodUDPFlush {
			t.Fatal("ConntrackDeadPodUDPFlush default = true, want false (opt-in)")
		}
		t.Setenv(envnames.EnvConntrackDeadPodUDPFlush, "true")
		t.Setenv(envnames.EnvConntrackPodCIDRs, "10.244.0.0/16, 10.245.0.0/16")
		cfg := ConfigFromEnv(EnvDeps{})
		if !cfg.ConntrackDeadPodUDPFlush {
			t.Fatal("ConntrackDeadPodUDPFlush = false, want true")
		}
		if len(cfg.ConntrackPodCIDRs) != 2 || cfg.ConntrackPodCIDRs[0] != "10.244.0.0/16" {
			t.Fatalf("ConntrackPodCIDRs = %v", cfg.ConntrackPodCIDRs)
		}
	})
}
