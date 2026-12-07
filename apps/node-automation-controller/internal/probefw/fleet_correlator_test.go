package probefw

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func makeCorrelatorWorker(name, zone string, ready bool, conds ...corev1.NodeCondition) corev1.Node {
	readyStatus := corev1.ConditionFalse
	if ready {
		readyStatus = corev1.ConditionTrue
	}
	labels := map[string]string{}
	if zone != "" {
		labels[corev1.LabelTopologyZone] = zone
	}
	allConds := append([]corev1.NodeCondition{{Type: corev1.NodeReady, Status: readyStatus}}, conds...)
	return corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels},
		Status:     corev1.NodeStatus{Conditions: allConds},
	}
}

func TestCorrelateFleetFaultsAllDomainsAndSweepMemoization(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	freshCond := func(ct, msg string) corev1.NodeCondition {
		return corev1.NodeCondition{
			Type:               corev1.NodeConditionType(ct),
			Status:             corev1.ConditionTrue,
			Message:            msg,
			LastHeartbeatTime:  metav1.NewTime(now.Add(-time.Minute)),
			LastTransitionTime: metav1.NewTime(now.Add(-5 * time.Minute)),
		}
	}

	// 1. SharedStorageFault: >=2 workers with KernelHungTasks(remote_storage)/NetworkMountHung/StorageFabricDegraded/FilesystemReadOnly.
	nodesStorage := []corev1.Node{
		makeCorrelatorWorker("w1", "az-a", true, freshCond(nodecond.KernelHungTasks, "wchan_class=remote_storage rpc_wait")),
		makeCorrelatorWorker("w2", "az-b", true, freshCond(nodecond.CondNetworkMountHung, "nfs hung")),
		makeCorrelatorWorker("w3", "az-c", true),
	}
	rep := CorrelateFleetFaults(nodesStorage, now)
	if !rep.SharedStorageFault || !rep.StorageRemoteWchan || len(rep.StorageWorkers) != 2 {
		t.Fatalf("expected SharedStorageFault with remote_storage evidence, got %+v", rep)
	}
	if rep.UpstreamNTPFault || rep.SharedNetworkFault || len(rep.ZoneFaults) != 0 {
		t.Fatalf("unexpected unrelated faults: %+v", rep)
	}

	// Stale (>10m) heartbeat must NOT trigger SharedStorageFault.
	staleCond := corev1.NodeCondition{
		Type:              corev1.NodeConditionType(nodecond.CondNetworkMountHung),
		Status:            corev1.ConditionTrue,
		LastHeartbeatTime: metav1.NewTime(now.Add(-12 * time.Minute)),
	}
	repStale := CorrelateFleetFaults([]corev1.Node{
		makeCorrelatorWorker("w1", "az-a", true, freshCond(nodecond.CondNetworkMountHung, "")),
		makeCorrelatorWorker("w2", "az-b", true, staleCond),
	}, now)
	if repStale.SharedStorageFault {
		t.Fatalf("stale >10m condition must not trigger SharedStorageFault: %+v", repStale)
	}

	// 2. UpstreamNTPFault: >=2 workers AND >=40% ClockUnsynchronized.
	repNTPBelowRatio := CorrelateFleetFaults([]corev1.Node{
		makeCorrelatorWorker("w1", "", true, freshCond(nodecond.ClockUnsynchronized, "")),
		makeCorrelatorWorker("w2", "", true, freshCond(nodecond.ClockUnsynchronized, "")),
		makeCorrelatorWorker("w3", "", true),
		makeCorrelatorWorker("w4", "", true),
		makeCorrelatorWorker("w5", "", true),
		makeCorrelatorWorker("w6", "", true),
	}, now)
	if repNTPBelowRatio.UpstreamNTPFault {
		t.Fatalf("2/6 (33.3%% < 40%%) must not trigger UpstreamNTPFault: %+v", repNTPBelowRatio)
	}
	repNTP := CorrelateFleetFaults([]corev1.Node{
		makeCorrelatorWorker("w1", "", true, freshCond(nodecond.ClockUnsynchronized, "")),
		makeCorrelatorWorker("w2", "", true, freshCond(nodecond.ClockUnsynchronized, "")),
		makeCorrelatorWorker("w3", "", true),
		makeCorrelatorWorker("w4", "", true),
		makeCorrelatorWorker("w5", "", true),
	}, now)
	if !repNTP.UpstreamNTPFault || len(repNTP.NTPWorkers) != 2 {
		t.Fatalf("2/5 (40%%) must trigger UpstreamNTPFault: %+v", repNTP)
	}

	// 3. SharedNetworkFault: >=2 workers HostNetworkProblems / NebulaIsolated / BGPPeerDown.
	repNet := CorrelateFleetFaults([]corev1.Node{
		makeCorrelatorWorker("w1", "", true, freshCond(nodecond.HostNetworkProblems, "")),
		makeCorrelatorWorker("w2", "", true, freshCond(CondBGPPeerDown, "")),
		makeCorrelatorWorker("w3", "", true),
	}, now)
	if !repNet.SharedNetworkFault || len(repNet.NetworkWorkers) != 2 {
		t.Fatalf("expected SharedNetworkFault, got %+v", repNet)
	}

	// 4. ZoneFault(zone): >=50% (>=2) degraded in one zone while sibling zones healthy.
	repZone := CorrelateFleetFaults([]corev1.Node{
		makeCorrelatorWorker("za-1", "az-a", false),
		makeCorrelatorWorker("za-2", "az-a", false),
		makeCorrelatorWorker("za-3", "az-a", true),
		makeCorrelatorWorker("zb-1", "az-b", true),
		makeCorrelatorWorker("zb-2", "az-b", true),
	}, now)
	if !repZone.HasZoneFault("az-a") || repZone.HasZoneFault("az-b") {
		t.Fatalf("expected ZoneFault(az-a) only, got %+v", repZone)
	}

	// Control-plane nodes must not count as workers in correlation.
	cpNode := makeCorrelatorWorker("cp-0", "az-b", false, freshCond(nodecond.ClockUnsynchronized, ""))
	cpNode.Labels["node-role.kubernetes.io/control-plane"] = ""
	repCP := CorrelateFleetFaults([]corev1.Node{
		cpNode,
		makeCorrelatorWorker("w1", "az-a", true, freshCond(nodecond.ClockUnsynchronized, "")),
		makeCorrelatorWorker("w2", "az-b", true),
	}, now)
	if repCP.UpstreamNTPFault || repCP.TotalWorkers != 2 {
		t.Fatalf("CP node must be excluded from worker correlation, got %+v", repCP)
	}

	// 5. Memoized per-sweep FleetFaultCorrelator(ctx) issues only 1 node LIST per sweep.
	cs := fake.NewSimpleClientset(&nodesStorage[0], &nodesStorage[1], &nodesStorage[2])
	var listCalls atomic.Int32
	cs.PrependReactor("list", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
		listCalls.Add(1)
		return false, nil, nil
	})
	d := NewDeps("test", cs, nil, nil, Config{})
	d.Now = func() time.Time { return now }
	sctx := WithSweepSnapshot(context.Background(), d)
	r1, err1 := d.FleetFaultCorrelator(sctx)
	r2, err2 := d.FleetFaultCorrelator(sctx)
	if err1 != nil || err2 != nil || !r1.SharedStorageFault || !r2.SharedStorageFault {
		t.Fatalf("FleetFaultCorrelator = (%+v,%v) / (%+v,%v)", r1, err1, r2, err2)
	}
	if listCalls.Load() != 1 {
		t.Fatalf("expected 1 memoized node list per sweep, got %d", listCalls.Load())
	}
}

func TestCorrelateFleetFaultsNodeReporterFormatAndCiliumBGP(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	// Cross-format regression: nodereporter's KernelHungTasks condition message
	// persists wchan_class=remote_storage alongside the epoch timestamp.
	rep := CorrelateFleetFaults([]corev1.Node{
		makeCorrelatorWorker("w1", "az-a", true, corev1.NodeCondition{
			Type:               corev1.NodeConditionType(nodecond.KernelHungTasks),
			Status:             corev1.ConditionTrue,
			Reason:             "KernelHungTasksDetected",
			Message:            "watchdog state d-state-storm active since 1700000000 wchan_class=remote_storage",
			LastHeartbeatTime:  metav1.NewTime(now.Add(-30 * time.Second)),
			LastTransitionTime: metav1.NewTime(now.Add(-2 * time.Minute)),
		}),
		makeCorrelatorWorker("w2", "az-b", true, corev1.NodeCondition{
			Type:               corev1.NodeConditionType(nodecond.KernelHungTasks),
			Status:             corev1.ConditionTrue,
			Reason:             "KernelHungTasksDetected",
			Message:            "watchdog state d-state-storm active since 1700000000 wchan_class=local_disk",
			LastHeartbeatTime:  metav1.NewTime(now.Add(-30 * time.Second)),
			LastTransitionTime: metav1.NewTime(now.Add(-2 * time.Minute)),
		}),
	}, now)
	if !rep.SharedStorageFault || !rep.StorageRemoteWchan {
		t.Fatalf("expected SharedStorageFault and StorageRemoteWchan for nodereporter format, got %+v", rep)
	}

	// CiliumBGPNodeConfig peer-down state wired through Deps.FleetFaultCorrelator(ctx).
	workers := []corev1.Node{
		makeCorrelatorWorker("w1", "az-a", true),
		makeCorrelatorWorker("w2", "az-a", true),
		makeCorrelatorWorker("w3", "az-b", true),
		makeCorrelatorWorker("w4", "az-b", true),
	}
	cs := fake.NewSimpleClientset(&workers[0], &workers[1], &workers[2], &workers[3])
	scheme := runtime.NewScheme()
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		k8smeta.GVRCiliumBGPNodeConfigV2:       "CiliumBGPNodeConfigList",
		k8smeta.GVRCiliumBGPNodeConfigV2Alpha1: "CiliumBGPNodeConfigList",
	},
		&unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "cilium.io/v2",
				"kind":       "CiliumBGPNodeConfig",
				"metadata":   map[string]any{"name": "w1"},
				"status": map[string]any{
					"bgpInstances": []any{
						map[string]any{
							"localASN": int64(65001),
							"peers": []any{
								map[string]any{"peerAddress": "10.0.0.1", "sessionState": "active"},
							},
						},
					},
				},
			},
		},
		&unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "cilium.io/v2",
				"kind":       "CiliumBGPNodeConfig",
				"metadata":   map[string]any{"name": "w2"},
				"status": map[string]any{
					"bgpInstances": []any{
						map[string]any{
							"localASN": int64(65001),
							"peers": []any{
								map[string]any{"peerAddress": "10.0.0.2", "sessionState": "connect"},
							},
						},
					},
				},
			},
		},
		&unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "cilium.io/v2",
				"kind":       "CiliumBGPNodeConfig",
				"metadata":   map[string]any{"name": "w3"},
				"status": map[string]any{
					"bgpInstances": []any{
						map[string]any{
							"localASN": int64(65001),
							"peers": []any{
								map[string]any{"peerAddress": "10.0.0.3", "sessionState": "established"},
							},
						},
					},
				},
			},
		},
	)
	d := NewDeps("test", cs, dyn, nil, Config{})
	d.Now = func() time.Time { return now }
	sctx := WithSweepSnapshot(t.Context(), d)
	bgpRep, err := d.FleetFaultCorrelator(sctx)
	if err != nil {
		t.Fatalf("FleetFaultCorrelator: %v", err)
	}
	if !bgpRep.SharedNetworkFault || len(bgpRep.NetworkWorkers) != 2 {
		t.Fatalf("expected SharedNetworkFault across w1,w2 from CiliumBGPNodeConfig, got %+v", bgpRep)
	}
	if !bgpRep.HasZoneFault("az-a") || bgpRep.HasZoneFault("az-b") {
		t.Fatalf("expected ZoneFault(az-a) from CiliumBGPNodeConfig, got %+v", bgpRep)
	}

	// Unregistered dynamic client (absent CRD) must be quietly ignored without error.
	emptyDyn := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	dNoCRD := NewDeps("test", cs, emptyDyn, nil, Config{})
	dNoCRD.Now = func() time.Time { return now }
	noCRDRep, err := dNoCRD.FleetFaultCorrelator(WithSweepSnapshot(t.Context(), dNoCRD))
	if err != nil || noCRDRep.SharedNetworkFault {
		t.Fatalf("absent CiliumBGPNodeConfig CRD should be ignored cleanly, got (%+v, %v)", noCRDRep, err)
	}
}
