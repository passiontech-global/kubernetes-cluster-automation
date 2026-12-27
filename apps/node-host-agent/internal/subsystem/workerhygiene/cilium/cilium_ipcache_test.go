// cilium_ipcache_test.go — realistic-fixture unit tests for the W17-P1-5
// L1 Cilium BPF ipcache eviction detector: ClusterCensus.HasSynced() fail-closed
// gating, real `cilium-dbg bpf ipcache list` parsing, 2-cycle persistence,
// observe+escalate default, and opt-in single-node bounce behind 15% fleet cap
// + sole-VIP veto.
package cilium_test

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/cilium"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdepstest"
)

const realIPCacheOutputWithMissingPod = `IP PREFIX/LEN           IDENTITY
10.244.1.10/32          identity=14521 encryptkey=0 tunnelendpoint=172.29.0.10
10.244.2.20/32          identity=14522 encryptkey=0 tunnelendpoint=172.29.0.11
10.0.0.0/8              identity=2 encryptkey=0 tunnelendpoint=0.0.0.0
0.0.0.0/0               identity=2 encryptkey=0 tunnelendpoint=0.0.0.0
fd00:10:244:1::10/128   identity=14521 encryptkey=0 tunnelendpoint=::
`

const realIPCacheOutputAllPresent = `IP PREFIX/LEN           IDENTITY
10.244.1.10/32          identity=14521 encryptkey=0 tunnelendpoint=172.29.0.10
10.244.1.11/32          identity=14523 encryptkey=0 tunnelendpoint=172.29.0.10
10.244.2.20/32          identity=14522 encryptkey=0 tunnelendpoint=172.29.0.11
0.0.0.0/0               identity=2 encryptkey=0 tunnelendpoint=0.0.0.0
fd00:10:244:1::10/128   identity=14521 encryptkey=0 tunnelendpoint=::
`

func TestParseCiliumIPCacheList(t *testing.T) {
	entries, ok := cilium.ParseCiliumIPCacheList(realIPCacheOutputWithMissingPod)
	if !ok {
		t.Fatal("expected ok=true for valid cilium-dbg bpf ipcache list output")
	}
	if len(entries) != 3 {
		t.Fatalf("parsed %d host entries, want 3 (/32 and /128 only): %+v", len(entries), entries)
	}
	if got := entries[netip.MustParseAddr("10.244.1.10")]; got != 14521 {
		t.Fatalf("10.244.1.10 identity = %d, want 14521", got)
	}
	if got := entries[netip.MustParseAddr("fd00:10:244:1::10")]; got != 14521 {
		t.Fatalf("fd00:10:244:1::10 identity = %d, want 14521", got)
	}

	if _, ok := cilium.ParseCiliumIPCacheList("garbage output\n"); ok {
		t.Fatal("expected ok=false on unparseable output")
	}
}

func makeSyncedCensus(t *testing.T, cs *fake.Clientset) *kubeutil.ClusterCensus {
	t.Helper()
	census := kubeutil.NewClusterCensus(cs, nil)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	census.Start(ctx)
	// Poll HasSynced() directly without calling Pods() first — HasSynced()
	// must lazily start the Pods reflector and transition to true.
	deadline := time.Now().Add(3 * time.Second)
	for !census.HasSynced() {
		if time.Now().After(deadline) {
			t.Fatal("expected ClusterCensus.HasSynced() == true without prior Pods() call")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return census
}

func makeLocalReadyPod(ns, name, node, ip string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec:       corev1.PodSpec{NodeName: node},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			PodIP: ip,
			Conditions: []corev1.PodCondition{{
				Type:   corev1.PodReady,
				Status: corev1.ConditionTrue,
			}},
		},
	}
}

func makeCiliumAgentPods(count int) []runtime.Object {
	objs := make([]runtime.Object, 0, count)
	for i := range count {
		nodeName := fmt.Sprintf("w%d", i+1)
		if i == 0 {
			nodeName = "test-node"
		}
		objs = append(objs, &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "kube-system",
				Name:      fmt.Sprintf("cilium-%02d", i+1),
				Labels:    map[string]string{"k8s-app": "cilium"},
			},
			Spec: corev1.PodSpec{NodeName: nodeName},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				Conditions: []corev1.PodCondition{{
					Type:   corev1.PodReady,
					Status: corev1.ConditionTrue,
				}},
				ContainerStatuses: []corev1.ContainerStatus{{
					Name:        "cilium-agent",
					ContainerID: "containerd://cilium-ctr-1",
					State:       corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
				}},
			},
		})
	}
	return objs
}

func TestCiliumIPCacheUnsyncedCensusFailsClosed(t *testing.T) {
	e := fixture(t)
	e.MkCiliumTask(t, 9701)

	execCalled := false
	e.H.Cfg.Seams.Ctr.ExecOut = func(context.Context, ...string) (string, error) {
		execCalled = true
		return "", nil
	}

	chk := wdepstest.Check[*cilium.CiliumIPCacheCheck](e.H, wdeps.CheckCiliumIPCache)

	// Nil Census -> fail closed without executing cilium-dbg.
	e.H.Cfg.Census = nil
	chk.Run(t.Context(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
	if execCalled {
		t.Fatal("nil Census must fail closed before calling cilium-dbg")
	}

	// Unstarted/unsynced Census -> fail closed without executing cilium-dbg.
	e.H.Cfg.Census = kubeutil.NewClusterCensus(e.CS, nil)
	if e.H.Cfg.Census.HasSynced() {
		t.Fatal("unstarted ClusterCensus.HasSynced() must be false")
	}
	chk.Run(t.Context(), &wdeps.CycleEnv{WorkerActive: true, APIOK: true})
	if execCalled {
		t.Fatal("unsynced Census must fail closed before calling cilium-dbg")
	}
}

func TestCiliumIPCacheObserveByDefaultAndOptInBounceWithVetoes(t *testing.T) {
	objs := append(makeCiliumAgentPods(7),
		makeLocalReadyPod("apps", "web-ok", "test-node", "10.244.1.10"),
		makeLocalReadyPod("apps", "web-evicted", "test-node", "10.244.1.11"),
	)

	t.Run("default observe-only emits event and never bounces agent", func(t *testing.T) {
		e := fixture(t, objs...)
		e.H.Cfg.NodeName = "test-node"
		e.H.Cfg.Census = makeSyncedCensus(t, e.CS)
		e.H.Cfg.Cilium.IPCacheRecoverEnabled = false
		e.MkCiliumTask(t, 9702)
		e.H.Cfg.Seams.Ctr.ExecOut = func(_ context.Context, argv ...string) (string, error) {
			if strings.Contains(strings.Join(argv, " "), "bpf ipcache list") {
				return realIPCacheOutputWithMissingPod, nil
			}
			return "", nil
		}

		chk := wdepstest.Check[*cilium.CiliumIPCacheCheck](e.H, wdeps.CheckCiliumIPCache)
		cycle := &wdeps.CycleEnv{WorkerActive: true, APIOK: true}

		// Cycle 1: inside 2-cycle persistence window -> no event, no kill.
		chk.Run(t.Context(), cycle)
		if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckCiliumIPCache, "detect")); got != 0 {
			t.Fatalf("cycle 1 detect = %v, want 0", got)
		}

		// Cycle 2: confirmed -> detect + Warning Event, zero kills.
		chk.Run(t.Context(), cycle)
		if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckCiliumIPCache, "detect")); got != 1 {
			t.Fatalf("cycle 2 detect = %v, want 1", got)
		}
		if len(e.Kills) != 0 {
			t.Fatalf("default observe-only mode must not kill cilium-agent, kills=%v", e.Kills)
		}
		evs, err := e.CS.EventsV1().Events(e.H.Cfg.Host.EventNamespace).List(t.Context(), metav1.ListOptions{})
		if err != nil || len(evs.Items) != 1 || evs.Items[0].Reason != "CiliumIPCacheEviction" {
			t.Fatalf("expected 1 CiliumIPCacheEviction event, got %+v (err=%v)", evs.Items, err)
		}

		// Recovery when ipcache repopulates.
		e.H.Cfg.Seams.Ctr.ExecOut = func(context.Context, ...string) (string, error) {
			return realIPCacheOutputAllPresent, nil
		}
		chk.Run(t.Context(), cycle)
		if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckCiliumIPCache, "detect")); got != 1 {
			t.Fatalf("detect after recovery = %v, want unchanged 1", got)
		}
	})

	t.Run("opt-in bounce allows <=6-node healthy cluster via max(1,...) and vetoes degraded or sole-VIP", func(t *testing.T) {
		// 6 healthy Cilium nodes -> max(1, 6*15/100) = 1 allows bouncing 1 node.
		smallObjs := append(makeCiliumAgentPods(6),
			makeLocalReadyPod("apps", "web-evicted", "test-node", "10.244.1.11"),
		)
		e := fixture(t, smallObjs...)
		e.H.Cfg.NodeName = "test-node"
		e.H.Cfg.Census = makeSyncedCensus(t, e.CS)
		e.H.Cfg.Cilium.IPCacheRecoverEnabled = true
		e.MkCiliumTask(t, 9703)
		e.H.Cfg.Seams.Ctr.ExecOut = func(context.Context, ...string) (string, error) {
			return realIPCacheOutputWithMissingPod, nil
		}

		chk := wdepstest.Check[*cilium.CiliumIPCacheCheck](e.H, wdeps.CheckCiliumIPCache)
		cycle := &wdeps.CycleEnv{WorkerActive: true, APIOK: true}
		chk.Run(t.Context(), cycle)
		chk.Run(t.Context(), cycle)
		if len(e.Kills) == 0 {
			t.Fatal("6-node healthy cluster must allow single-node bounce via max(1, 15% cap)")
		}

		// 6 nodes with 1 other NotReady cilium pod -> 2 > max(1, 0) -> VETOED.
		smallDegraded := append(makeCiliumAgentPods(6),
			makeLocalReadyPod("apps", "web-evicted", "test-node", "10.244.1.11"),
		)
		smallDegraded[2].(*corev1.Pod).Status.Conditions[0].Status = corev1.ConditionFalse
		eSmallDeg := fixture(t, smallDegraded...)
		eSmallDeg.H.Cfg.NodeName = "test-node"
		eSmallDeg.H.Cfg.Census = makeSyncedCensus(t, eSmallDeg.CS)
		eSmallDeg.H.Cfg.Cilium.IPCacheRecoverEnabled = true
		eSmallDeg.MkCiliumTask(t, 9707)
		eSmallDeg.H.Cfg.Seams.Ctr.ExecOut = func(context.Context, ...string) (string, error) {
			return realIPCacheOutputWithMissingPod, nil
		}
		chkSmallDeg := wdepstest.Check[*cilium.CiliumIPCacheCheck](eSmallDeg.H, wdeps.CheckCiliumIPCache)
		chkSmallDeg.Run(t.Context(), cycle)
		chkSmallDeg.Run(t.Context(), cycle)
		if len(eSmallDeg.Kills) != 0 {
			t.Fatalf("6-node cluster with 1 unhealthy peer must veto bounce, kills=%v", eSmallDeg.Kills)
		}
		if got := testutil.ToFloat64(eSmallDeg.H.Actions.WithLabelValues(wdeps.CheckCiliumIPCache, "veto")); got != 1 {
			t.Fatalf("veto count = %v, want 1", got)
		}

		// 7 nodes + sole L2 VIP lease held by test-node -> VETOED.
		holder := "test-node"
		lease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "cilium-l2announce-vip"},
			Spec: coordinationv1.LeaseSpec{
				HolderIdentity:       &holder,
				LeaseDurationSeconds: ptr.To[int32](60),
				RenewTime:            ptr.To(metav1.NewMicroTime(e.Now)),
			},
		}
		vipObjs := append(makeCiliumAgentPods(7),
			makeLocalReadyPod("apps", "web-evicted", "test-node", "10.244.1.11"),
			lease,
		)
		eVIP := fixture(t, vipObjs...)
		eVIP.H.Cfg.NodeName = "test-node"
		eVIP.H.Cfg.Census = makeSyncedCensus(t, eVIP.CS)
		eVIP.H.Cfg.Cilium.IPCacheRecoverEnabled = true
		eVIP.MkCiliumTask(t, 9704)
		eVIP.H.Cfg.Seams.Ctr.ExecOut = func(context.Context, ...string) (string, error) {
			return realIPCacheOutputWithMissingPod, nil
		}
		chkVIP := wdepstest.Check[*cilium.CiliumIPCacheCheck](eVIP.H, wdeps.CheckCiliumIPCache)
		chkVIP.Run(t.Context(), cycle)
		chkVIP.Run(t.Context(), cycle)
		if len(eVIP.Kills) != 0 {
			t.Fatalf("sole L2 VIP holder must veto bounce, kills=%v", eVIP.Kills)
		}

		// 10 nodes with 1 other NotReady cilium pod -> (1+1)/10 = 20% >= 15% -> VETOED.
		tenObjs := append(makeCiliumAgentPods(10),
			makeLocalReadyPod("apps", "web-evicted", "test-node", "10.244.1.11"),
		)
		tenObjs[5].(*corev1.Pod).Status.Conditions[0].Status = corev1.ConditionFalse
		eDegraded := fixture(t, tenObjs...)
		eDegraded.H.Cfg.NodeName = "test-node"
		eDegraded.H.Cfg.Census = makeSyncedCensus(t, eDegraded.CS)
		eDegraded.H.Cfg.Cilium.IPCacheRecoverEnabled = true
		eDegraded.MkCiliumTask(t, 9706)
		eDegraded.H.Cfg.Seams.Ctr.ExecOut = func(context.Context, ...string) (string, error) {
			return realIPCacheOutputWithMissingPod, nil
		}
		chkDegraded := wdepstest.Check[*cilium.CiliumIPCacheCheck](eDegraded.H, wdeps.CheckCiliumIPCache)
		chkDegraded.Run(t.Context(), cycle)
		chkDegraded.Run(t.Context(), cycle)
		if len(eDegraded.Kills) != 0 {
			t.Fatalf("10-node cluster with 1 other NotReady cilium pod (20%% >= 15%%) must veto bounce, kills=%v", eDegraded.Kills)
		}
		if got := testutil.ToFloat64(eDegraded.H.Actions.WithLabelValues(wdeps.CheckCiliumIPCache, "veto")); got != 1 {
			t.Fatalf("veto count = %v, want 1", got)
		}
	})

	t.Run("opt-in bounce succeeds on >=7 node cluster without sole-VIP or maintenance hold", func(t *testing.T) {
		e := fixture(t, objs...)
		e.H.Cfg.NodeName = "test-node"
		e.H.Cfg.Census = makeSyncedCensus(t, e.CS)
		e.H.Cfg.Cilium.IPCacheRecoverEnabled = true
		e.MkCiliumTask(t, 9705)
		e.H.Cfg.Seams.Ctr.ExecOut = func(context.Context, ...string) (string, error) {
			return realIPCacheOutputWithMissingPod, nil
		}
		chk := wdepstest.Check[*cilium.CiliumIPCacheCheck](e.H, wdeps.CheckCiliumIPCache)
		cycle := &wdeps.CycleEnv{WorkerActive: true, APIOK: true}
		chk.Run(t.Context(), cycle)
		chk.Run(t.Context(), cycle)
		if len(e.Kills) == 0 {
			t.Fatal("expected opt-in single-node cilium-agent SIGKILL on 7-node cluster")
		}
		if got := testutil.ToFloat64(e.H.Actions.WithLabelValues(wdeps.CheckCiliumIPCache, "agent_kill")); got != 1 {
			t.Fatalf("agent_kill count = %v, want 1", got)
		}
	})
}
