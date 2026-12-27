package rebootorchestrator

import (
	"context"
	json "encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func workerNode(name, bootID string, condType string, condAge time.Duration, now time.Time) *corev1.Node {
	n := testutil.Node(name, corev1.ConditionTrue, nil)
	n.Status.NodeInfo.BootID = bootID
	if condType != "" {
		n.Status.Conditions = append(n.Status.Conditions, corev1.NodeCondition{
			Type:               corev1.NodeConditionType(condType),
			Status:             corev1.ConditionTrue,
			LastTransitionTime: metav1.NewTime(now.Add(-condAge)),
			LastHeartbeatTime:  metav1.NewTime(now.Add(-30 * time.Second)),
		})
	}
	return n
}

func cpNode(name, bootID string, ready bool, etcdDegraded bool, condType string, now time.Time) *corev1.Node {
	status := corev1.ConditionTrue
	if !ready {
		status = corev1.ConditionFalse
	}
	n := testutil.Node(name, status, map[string]string{
		"node-role.kubernetes.io/control-plane": "",
	})
	n.Status.NodeInfo.BootID = bootID
	if etcdDegraded {
		n.Status.Conditions = append(n.Status.Conditions, corev1.NodeCondition{
			Type:               corev1.NodeConditionType(nodecond.EtcdQuorumDegraded),
			Status:             corev1.ConditionTrue,
			LastTransitionTime: metav1.NewTime(now.Add(-5 * time.Minute)),
			LastHeartbeatTime:  metav1.NewTime(now.Add(-30 * time.Second)),
		})
	}
	if condType != "" {
		n.Status.Conditions = append(n.Status.Conditions, corev1.NodeCondition{
			Type:               corev1.NodeConditionType(condType),
			Status:             corev1.ConditionTrue,
			LastTransitionTime: metav1.NewTime(now.Add(-5 * time.Minute)),
			LastHeartbeatTime:  metav1.NewTime(now.Add(-30 * time.Second)),
		})
	}
	return n
}

func podOnNode(ns, name, nodeName string, daemonSet bool) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID("uid-" + ns + "-" + name),
		},
		Spec: corev1.PodSpec{
			NodeName: nodeName,
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
		},
	}
	if daemonSet {
		p.OwnerReferences = []metav1.OwnerReference{{Kind: "DaemonSet", Name: "ds-" + name, Controller: ptr.To(true)}}
	} else {
		p.OwnerReferences = []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "rs-" + name, Controller: ptr.To(true)}}
	}
	return p
}

func dynFake(objs ...runtime.Object) dynamic.Interface {
	return testutil.NewDynamicClient(objs...)
}

func newTestOrchestrator(cs *fake.Clientset, dyn dynamic.Interface, clk *fakeClock, hooks Hooks) *Orchestrator {
	hooks.Now = shared.NewClock(clk.Now)
	if hooks.Policy == nil {
		hooks.Policy = heal.NewPolicy()
	}
	o := newOrchestrator(shared.Deps{
		Name: "node-reboot-orchestrator",
		CS:   cs,
		Dyn:  dyn,
	}, configFromEnv(), hooks)
	o.nonceFn = func() string { return "test-nonce-1234" }
	return o
}

func TestRebootOrchestratorFullStateMachine(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	clk := &fakeClock{t: now}

	w1 := workerNode("w1", "boot-1", nodecond.NodeRebootRequired, 5*time.Minute, now)
	w2 := workerNode("w2", "boot-2", "", 0, now)
	appPod := podOnNode("apps", "web-0", "w1", false)
	dsPod := podOnNode("kube-system", "cilium-w1", "w1", true)

	cs := fake.NewSimpleClientset(w1, w2, appPod, dsPod)
	testhelp.EmulateEviction(cs)
	o := newTestOrchestrator(cs, dynFake(), clk, Hooks{})

	// Pass 1: ELIGIBLE -> LOCKED_AND_CORDONED -> DRAINING (evicts appPod, keeps dsPod).
	if err := o.run(ctx); err != nil {
		t.Fatalf("run 1: %v", err)
	}
	lease, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected Lease created: %v", err)
	}
	if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != "w1" {
		t.Fatalf("Lease HolderIdentity = %v, want w1", lease.Spec.HolderIdentity)
	}
	if lease.Annotations[leaseAnnoState] != StateDraining {
		t.Fatalf("Lease state = %q, want %q", lease.Annotations[leaseAnnoState], StateDraining)
	}
	n1 := testutil.GetNode(t, cs, "w1")
	if !n1.Spec.Unschedulable {
		t.Fatal("w1 was not cordoned")
	}
	if n1.Annotations[kube.AnnoRebootOrchestratorLock] == "" {
		t.Fatal("w1 missing reboot-orchestrator-lock annotation")
	}
	if _, err := cs.CoreV1().Pods("apps").Get(ctx, "web-0", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected non-DaemonSet pod evicted, got err=%v", err)
	}
	if _, err := cs.CoreV1().Pods("kube-system").Get(ctx, "cilium-w1", metav1.GetOptions{}); err != nil {
		t.Fatalf("expected DaemonSet pod preserved, got err=%v", err)
	}

	// Pass 2: Drain complete -> REBOOTING (stamps nonce & bootID).
	clk.Advance(time.Minute)
	if err := o.run(ctx); err != nil {
		t.Fatalf("run 2: %v", err)
	}
	lease, _ = cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{})
	if lease.Annotations[leaseAnnoState] != StateRebooting {
		t.Fatalf("Lease state = %q, want %q", lease.Annotations[leaseAnnoState], StateRebooting)
	}
	n1 = testutil.GetNode(t, cs, "w1")
	if n1.Annotations[kube.AnnoRebootRequestNonce] != "test-nonce-1234" {
		t.Fatalf("nonce = %q, want test-nonce-1234", n1.Annotations[kube.AnnoRebootRequestNonce])
	}
	if n1.Annotations[kube.AnnoRebootRequestBootID] != "boot-1" {
		t.Fatalf("bootID = %q, want boot-1", n1.Annotations[kube.AnnoRebootRequestBootID])
	}

	// Pass 3: Before BootID changes, stays in REBOOTING.
	clk.Advance(time.Minute)
	if err := o.run(ctx); err != nil {
		t.Fatalf("run 3: %v", err)
	}
	lease, _ = cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{})
	if lease.Annotations[leaseAnnoState] != StateRebooting {
		t.Fatalf("expected still REBOOTING before BootID change, got %q", lease.Annotations[leaseAnnoState])
	}

	// Simulate node reboot completing: BootID changes, Ready=True, trigger condition cleared.
	n1 = testutil.GetNode(t, cs, "w1")
	n1.Status.NodeInfo.BootID = "boot-1-new"
	n1.Status.Conditions = []corev1.NodeCondition{{
		Type:               corev1.NodeReady,
		Status:             corev1.ConditionTrue,
		LastHeartbeatTime:  metav1.NewTime(clk.Now()),
		LastTransitionTime: metav1.NewTime(clk.Now()),
	}}
	if _, err := cs.CoreV1().Nodes().UpdateStatus(ctx, n1, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}

	// Pass 4: BootID changed + Ready=True -> SOAKING (clears request nonce, stays cordoned).
	clk.Advance(time.Minute)
	if err := o.run(ctx); err != nil {
		t.Fatalf("run 4: %v", err)
	}
	lease, _ = cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{})
	if lease.Annotations[leaseAnnoState] != StateSoaking {
		t.Fatalf("Lease state = %q, want %q", lease.Annotations[leaseAnnoState], StateSoaking)
	}
	n1 = testutil.GetNode(t, cs, "w1")
	if _, ok := n1.Annotations[kube.AnnoRebootRequestNonce]; ok {
		t.Fatal("expected reboot-request-nonce cleared on entering SOAKING")
	}
	if !n1.Spec.Unschedulable {
		t.Fatal("expected w1 to remain cordoned during 5m soak")
	}

	// Pass 5 (at +3m soak): still soaking, still cordoned.
	clk.Advance(3 * time.Minute)
	if err := o.run(ctx); err != nil {
		t.Fatalf("run 5: %v", err)
	}
	n1 = testutil.GetNode(t, cs, "w1")
	if !n1.Spec.Unschedulable {
		t.Fatal("expected w1 to remain cordoned at 3m < 5m soak")
	}

	// Pass 6 (at +5m soak): COMPLETE -> uncordoned, annotations cleared, cooldown stamped, Lease deleted.
	clk.Advance(2 * time.Minute)
	if err := o.run(ctx); err != nil {
		t.Fatalf("run 6: %v", err)
	}
	n1 = testutil.GetNode(t, cs, "w1")
	if n1.Spec.Unschedulable {
		t.Fatal("expected w1 uncordoned after 5m clean soak")
	}
	if _, ok := n1.Annotations[kube.AnnoRebootOrchestratorLock]; ok {
		t.Fatal("expected reboot-orchestrator-lock cleared after COMPLETE")
	}
	if n1.Annotations[kube.AnnoLastRebootOrchestrated] == "" {
		t.Fatal("expected AnnoLastRebootOrchestrated stamped on COMPLETE")
	}
	if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected Lease released on COMPLETE, got err=%v", err)
	}

	// Pass 7 (inside 24h cooldown): even if a trigger reappears, w1 must NOT reboot again.
	clk.Advance(12 * time.Hour)
	n1 = testutil.GetNode(t, cs, "w1")
	n1.Status.Conditions = append(n1.Status.Conditions, corev1.NodeCondition{
		Type:               corev1.NodeConditionType(nodecond.KernelSlabLeak),
		Status:             corev1.ConditionTrue,
		LastTransitionTime: metav1.NewTime(clk.Now().Add(-5 * time.Minute)),
		LastHeartbeatTime:  metav1.NewTime(clk.Now().Add(-10 * time.Second)),
	})
	_, _ = cs.CoreV1().Nodes().UpdateStatus(ctx, n1, metav1.UpdateOptions{})
	if err := o.run(ctx); err != nil {
		t.Fatalf("run 7: %v", err)
	}
	if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatal("24h cooldown violated: w1 re-acquired Lease within 12h")
	}

	// Pass 8 (after 24h cooldown): w1 becomes eligible again.
	clk.Advance(13 * time.Hour)
	n1 = testutil.GetNode(t, cs, "w1")
	n1.Status.Conditions[len(n1.Status.Conditions)-1].LastHeartbeatTime = metav1.NewTime(clk.Now().Add(-10 * time.Second))
	_, _ = cs.CoreV1().Nodes().UpdateStatus(ctx, n1, metav1.UpdateOptions{})
	if err := o.run(ctx); err != nil {
		t.Fatalf("run 8: %v", err)
	}
	if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); err != nil {
		t.Fatalf("expected w1 eligible after 24h cooldown, got err=%v", err)
	}
}

func TestRebootOrchestratorSingleNodeLeaseContention(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	clk := &fakeClock{t: now}

	w1 := workerNode("w1", "boot-1", nodecond.GPURowRemapPending, 5*time.Minute, now)
	w2 := workerNode("w2", "boot-2", nodecond.FilesystemReadOnly, 5*time.Minute, now)
	cs := fake.NewSimpleClientset(w1, w2)
	o := newTestOrchestrator(cs, dynFake(), clk, Hooks{})

	if err := o.run(ctx); err != nil {
		t.Fatal(err)
	}
	n1 := testutil.GetNode(t, cs, "w1")
	n2 := testutil.GetNode(t, cs, "w2")
	if !n1.Spec.Unschedulable {
		t.Fatal("expected w1 cordoned first")
	}
	if n2.Spec.Unschedulable {
		t.Fatal("strictly 1 node at a time: w2 must NOT be cordoned while w1 holds Lease")
	}
}

func TestRebootOrchestratorControlPlaneRefusalAndOptIn(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	clk := &fakeClock{t: now}

	t.Run("control-plane excluded by default", func(t *testing.T) {
		t.Setenv("NODE_REBOOT_ORCHESTRATOR_ALLOW_CP", "false")
		cs := fake.NewSimpleClientset(
			cpNode("cp1", "b1", true, false, nodecond.NodeRebootRequired, now),
			cpNode("cp2", "b2", true, false, "", now),
			cpNode("cp3", "b3", true, false, "", now),
		)
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{})
		if err := o.run(ctx); err != nil {
			t.Fatal(err)
		}
		if testutil.GetNode(t, cs, "cp1").Spec.Unschedulable {
			t.Fatal("control-plane node must not reboot when ALLOW_CP=false")
		}
	})

	t.Run("ALLOW_CP refused when N < 3 or etcd degraded", func(t *testing.T) {
		t.Setenv("NODE_REBOOT_ORCHESTRATOR_ALLOW_CP", "true")
		csSmall := fake.NewSimpleClientset(
			cpNode("cp1", "b1", true, false, nodecond.NodeRebootRequired, now),
			cpNode("cp2", "b2", true, false, "", now),
		)
		oSmall := newTestOrchestrator(csSmall, dynFake(), clk, Hooks{})
		if err := oSmall.run(ctx); err != nil {
			t.Fatal(err)
		}
		if testutil.GetNode(t, csSmall, "cp1").Spec.Unschedulable {
			t.Fatal("control-plane must not reboot when N < 3")
		}

		csDegraded := fake.NewSimpleClientset(
			cpNode("cp1", "b1", true, false, nodecond.NodeRebootRequired, now),
			cpNode("cp2", "b2", true, true, "", now),
			cpNode("cp3", "b3", true, false, "", now),
		)
		oDeg := newTestOrchestrator(csDegraded, dynFake(), clk, Hooks{})
		if err := oDeg.run(ctx); err != nil {
			t.Fatal(err)
		}
		if testutil.GetNode(t, csDegraded, "cp1").Spec.Unschedulable {
			t.Fatal("control-plane must not reboot when healthy_etcd < N")
		}
	})

	t.Run("ALLOW_CP succeeds when healthy_etcd == N and N >= 3", func(t *testing.T) {
		t.Setenv("NODE_REBOOT_ORCHESTRATOR_ALLOW_CP", "true")
		csOK := fake.NewSimpleClientset(
			cpNode("cp1", "b1", true, false, nodecond.NodeRebootRequired, now),
			cpNode("cp2", "b2", true, false, "", now),
			cpNode("cp3", "b3", true, false, "", now),
		)
		oOK := newTestOrchestrator(csOK, dynFake(), clk, Hooks{})
		if err := oOK.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !testutil.GetNode(t, csOK, "cp1").Spec.Unschedulable {
			t.Fatal("expected cp1 eligible when ALLOW_CP=true and healthy_etcd==3")
		}
	})
}

func TestRebootOrchestratorPDBDrainTimeoutAbortEscalatesAndReleasesLease(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	clk := &fakeClock{t: now}

	var (
		mu   sync.Mutex
		evts []heal.EscalationEvent
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if json.UnmarshalRead(r.Body, &ev) == nil {
			mu.Lock()
			evts = append(evts, ev)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: srv.URL}); err != nil {
		t.Fatal(err)
	}

	w1 := workerNode("w1", "boot-1", nodecond.DiskPreFail, 5*time.Minute, now)
	w2 := workerNode("w2", "boot-2", "", 0, now)
	stuckPod := podOnNode("db", "pg-0", "w1", false)
	cs := fake.NewSimpleClientset(w1, w2, stuckPod)
	cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		if ca, ok := a.(ktesting.CreateAction); ok && ca.GetSubresource() == "eviction" {
			return true, nil, apierrors.NewTooManyRequests("pdb deadlock", 0)
		}
		return false, nil, nil
	})
	o := newTestOrchestrator(cs, dynFake(), clk, Hooks{Policy: pol})

	// Pass 1: starts DRAINING, eviction refused by PDB.
	if err := o.run(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); err != nil {
		t.Fatalf("expected Lease held during drain: %v", err)
	}

	// Pass 2: advance past 15m drain timeout -> abort, RebootDrainBlocked event, release Lease, escalate.
	clk.Advance(16 * time.Minute)
	if err := o.run(ctx); err != nil {
		t.Fatal(err)
	}
	pol.ShutdownEscalation(ctx)

	if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected Lease released on drain timeout abort, got err=%v", err)
	}
	n1 := testutil.GetNode(t, cs, "w1")
	if _, ok := n1.Annotations[kube.AnnoRebootOrchestratorLock]; ok {
		t.Fatal("expected lock annotation cleared on drain timeout abort")
	}
	if n1.Spec.Unschedulable {
		t.Fatal("expected w1 uncordoned on pre-reboot drain timeout abort")
	}

	events, err := cs.EventsV1().Events("default").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	foundEvent := false
	for _, ev := range events.Items {
		if ev.Reason == "RebootDrainBlocked" {
			foundEvent = true
		}
	}
	if !foundEvent {
		t.Fatal("expected Warning Event RebootDrainBlocked on drain timeout")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(evts) != 1 || evts[0].GuardrailReason != "reboot_drain_blocked" || evts[0].TargetName != "w1" {
		t.Fatalf("expected reboot_drain_blocked escalation, got %+v", evts)
	}
}

func TestRebootOrchestratorSafetyVetoes(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	clk := &fakeClock{t: now}

	t.Run("PartitionGuard veto", func(t *testing.T) {
		pol := heal.NewPolicy()
		pol.ConfigurePartitionGuard(heal.PartitionGuardConfig{
			Enabled:    true,
			TripRatio:  0.30,
			ClearRatio: 0.15,
			Window:     5 * time.Minute,
			MinNodes:   2,
			Now:        clk.Now,
		})
		pol.ObserveClusterNodes([]corev1.Node{
			*workerNode("w1", "b1", "", 0, now),
			*workerNode("w2", "b2", "", 0, now),
		}, now)
		pol.ObserveClusterNodes([]corev1.Node{
			*workerNode("w1", "b1", nodecond.NebulaIsolated, 5*time.Minute, now.Add(time.Minute)),
			*workerNode("w2", "b2", nodecond.NebulaIsolated, 5*time.Minute, now.Add(time.Minute)),
		}, now.Add(time.Minute))

		cs := fake.NewSimpleClientset(workerNode("w1", "b1", nodecond.NodeRebootRequired, 5*time.Minute, now))
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{Policy: pol})
		if err := o.run(ctx); err != nil {
			t.Fatal(err)
		}
		if testutil.GetNode(t, cs, "w1").Spec.Unschedulable {
			t.Fatal("PartitionGuard freeze must block reboot orchestration")
		}
	})

	t.Run("StatefulDrainSafe veto", func(t *testing.T) {
		cs := fake.NewSimpleClientset(workerNode("w1", "b1", nodecond.NodeRebootRequired, 5*time.Minute, now))
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{
			StatefulDrainSafe: func() bool { return false },
		})
		if err := o.run(ctx); err != nil {
			t.Fatal(err)
		}
		if testutil.GetNode(t, cs, "w1").Spec.Unschedulable {
			t.Fatal("StatefulDrainSafe=false must block reboot orchestration")
		}
	})

	t.Run("kured lock veto", func(t *testing.T) {
		kuredDS := &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   kuredDaemonSetNS,
				Name:        kuredDaemonSetName,
				Annotations: map[string]string{nodecond.KuredLockAnno: `{"nodeID":"w2"}`},
			},
		}
		cs := fake.NewSimpleClientset(
			workerNode("w1", "b1", nodecond.NodeRebootRequired, 5*time.Minute, now),
			kuredDS,
		)
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{})
		if err := o.run(ctx); err != nil {
			t.Fatal(err)
		}
		if testutil.GetNode(t, cs, "w1").Spec.Unschedulable {
			t.Fatal("active kured lock must block reboot orchestration")
		}
	})

	t.Run("autopilot Plan veto", func(t *testing.T) {
		plan := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "autopilot.k0sproject.io/v1beta2",
			"kind":       "Plan",
			"metadata":   map[string]any{"name": "autopilot"},
			"status":     map[string]any{"state": "ApplyingUpdate"},
		}}
		cs := fake.NewSimpleClientset(workerNode("w1", "b1", nodecond.NodeRebootRequired, 5*time.Minute, now))
		o := newTestOrchestrator(cs, dynFake(plan), clk, Hooks{})
		if err := o.run(ctx); err != nil {
			t.Fatal(err)
		}
		if testutil.GetNode(t, cs, "w1").Spec.Unschedulable {
			t.Fatal("active autopilot Plan must block reboot orchestration")
		}
	})
}

func TestRebootOrchestratorDryRunAnd403LeaseGraceful(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	clk := &fakeClock{t: now}

	t.Run("dry-run simulation", func(t *testing.T) {
		pol := heal.NewPolicy()
		pol.ConfigureDryRun(true, nil)
		cs := fake.NewSimpleClientset(workerNode("w1", "boot-1", nodecond.CgroupDyingLeak, 5*time.Minute, now))
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{Policy: pol})
		if err := o.run(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatal("dry-run must not create Lease")
		}
		if testutil.GetNode(t, cs, "w1").Spec.Unschedulable {
			t.Fatal("dry-run must not cordon node")
		}
	})

	t.Run("graceful 403 Lease GET and CREATE", func(t *testing.T) {
		csGet403 := fake.NewSimpleClientset(workerNode("w1", "boot-1", nodecond.NodeRebootRequired, 5*time.Minute, now))
		csGet403.PrependReactor("get", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(coordinationv1.Resource("leases"), defaultLeaseName, context.DeadlineExceeded)
		})
		oGet := newTestOrchestrator(csGet403, dynFake(), clk, Hooks{})
		if err := oGet.run(ctx); err != nil {
			t.Fatalf("403 Lease GET must degrade gracefully without error, got: %v", err)
		}

		csCreate403 := fake.NewSimpleClientset(workerNode("w1", "boot-1", nodecond.NodeRebootRequired, 5*time.Minute, now))
		csCreate403.PrependReactor("create", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(coordinationv1.Resource("leases"), defaultLeaseName, context.DeadlineExceeded)
		})
		oCreate := newTestOrchestrator(csCreate403, dynFake(), clk, Hooks{})
		if err := oCreate.run(ctx); err != nil {
			t.Fatalf("403 Lease CREATE must degrade gracefully without error, got: %v", err)
		}
		if testutil.GetNode(t, csCreate403, "w1").Spec.Unschedulable {
			t.Fatal("403 Lease CREATE must not cordon node")
		}
	})

	t.Run("Setup Disabled skips runnable registration and SetStatefulDrainSafeHook", func(t *testing.T) {
		SetStatefulDrainSafeHook(func() bool { return false })
		defer SetStatefulDrainSafeHook(nil)

		o := newTestOrchestrator(fake.NewSimpleClientset(), dynFake(), clk, Hooks{})
		if o.isStatefulDrainSafe() {
			t.Fatal("expected package hook to control isStatefulDrainSafe when instance hook nil")
		}

		testutil.PeriodicContract(t, Setup, shared.Deps{
			Name: "node-reboot-orchestrator",
			CS:   fake.NewSimpleClientset(),
			Dyn:  testutil.StubDyn(),
		}, "node-reboot-orchestrator", defaultPollInterval)
	})
}

func TestRebootOrchestratorExistingLeaseHolderResumesAndClearsStale(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	clk := &fakeClock{t: now}

	// Lease held by vanished node "w-gone" -> released cleanly so w1 can proceed next.
	staleLease := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Namespace: defaultLeaseNamespace, Name: defaultLeaseName},
		Spec:       coordinationv1.LeaseSpec{HolderIdentity: ptr.To("w-gone")},
	}
	cs := fake.NewSimpleClientset(staleLease, workerNode("w1", "boot-1", nodecond.NodeRebootRequired, 5*time.Minute, now))
	o := newTestOrchestrator(cs, dynFake(), clk, Hooks{})
	if err := o.run(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected vanished holder Lease released, got err=%v", err)
	}
}

func TestRebootOrchestratorPreRebootAbortsUncordonAndSoakAbortStaysCordoned(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	t.Run("mid-drain safety gate abort uncordons node", func(t *testing.T) {
		clk := &fakeClock{t: now}
		safe := true
		w1 := workerNode("w1", "boot-1", nodecond.NodeRebootRequired, 5*time.Minute, now)
		w2 := workerNode("w2", "boot-2", "", 0, now)
		appPod := podOnNode("apps", "web-0", "w1", false)
		cs := fake.NewSimpleClientset(w1, w2, appPod)
		cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			if ca, ok := a.(ktesting.CreateAction); ok && ca.GetSubresource() == "eviction" {
				return true, nil, apierrors.NewTooManyRequests("pdb", 0)
			}
			return false, nil, nil
		})
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{
			StatefulDrainSafe: func() bool { return safe },
		})
		if err := o.run(ctx); err != nil {
			t.Fatal(err)
		}
		if !testutil.GetNode(t, cs, "w1").Spec.Unschedulable {
			t.Fatal("expected w1 cordoned in DRAINING")
		}

		safe = false
		clk.Advance(time.Minute)
		if err := o.run(ctx); err != nil {
			t.Fatal(err)
		}
		got := testutil.GetNode(t, cs, "w1")
		if got.Spec.Unschedulable {
			t.Fatal("expected w1 uncordoned after mid-drain safety gate abort")
		}
		if _, ok := got.Annotations[kube.AnnoRebootOrchestratorLock]; ok {
			t.Fatal("expected lock annotation cleared on mid-drain safety gate abort")
		}
		if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected Lease released, got err=%v", err)
		}
	})

	t.Run("mid-drain CP quorum abort keeps node cordoned and releases Lease", func(t *testing.T) {
		t.Setenv("NODE_REBOOT_ORCHESTRATOR_ALLOW_CP", "true")
		clk := &fakeClock{t: now}
		cs := fake.NewSimpleClientset(
			cpNode("cp1", "b1", true, false, nodecond.NodeRebootRequired, now),
			cpNode("cp2", "b2", true, false, "", now),
			cpNode("cp3", "b3", true, false, "", now),
			podOnNode("apps", "web-0", "cp1", false),
		)
		cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			if ca, ok := a.(ktesting.CreateAction); ok && ca.GetSubresource() == "eviction" {
				return true, nil, apierrors.NewTooManyRequests("pdb", 0)
			}
			return false, nil, nil
		})
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{})
		if err := o.run(ctx); err != nil {
			t.Fatal(err)
		}
		cp2 := testutil.GetNode(t, cs, "cp2")
		cp2.Status.Conditions[0].Status = corev1.ConditionFalse
		if _, err := cs.CoreV1().Nodes().UpdateStatus(ctx, cp2, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		clk.Advance(time.Minute)
		if err := o.run(ctx); err != nil {
			t.Fatal(err)
		}
		got := testutil.GetNode(t, cs, "cp1")
		if !got.Spec.Unschedulable {
			t.Fatal("expected cp1 to stay cordoned on CP quorum loss hold")
		}
		if _, ok := got.Annotations[kube.AnnoRebootOrchestratorLock]; ok {
			t.Fatal("expected lock annotation cleared on CP quorum abort")
		}
		if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected Lease released on CP quorum abort, got err=%v", err)
		}
	})

	t.Run("post-reboot StateSoaking abort keeps node cordoned", func(t *testing.T) {
		clk := &fakeClock{t: now}
		w1 := workerNode("w1", "boot-new", nodecond.NodeRebootRequired, 10*time.Minute, now)
		w1.Spec.Unschedulable = true
		w1.Annotations = map[string]string{kube.AnnoRebootOrchestratorLock: `{"state":"SOAKING"}`}
		lease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: defaultLeaseNamespace,
				Name:      defaultLeaseName,
				UID:       "lease-uid-soak",
				Annotations: map[string]string{
					leaseAnnoState:      StateSoaking,
					leaseAnnoStateSince: now.Add(-20 * time.Minute).UTC().Format(time.RFC3339),
					leaseAnnoBootID:     "boot-new",
				},
			},
			Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To("w1")},
		}
		cs := fake.NewSimpleClientset(w1, lease)
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{})
		if err := o.run(ctx); err != nil {
			t.Fatal(err)
		}
		got := testutil.GetNode(t, cs, "w1")
		if !got.Spec.Unschedulable {
			t.Fatal("expected post-reboot StateSoaking abort to keep node cordoned")
		}
		if _, ok := got.Annotations[kube.AnnoRebootOrchestratorLock]; ok {
			t.Fatal("expected lock annotation cleared on soak abort")
		}
	})
}

func TestRebootOrchestratorLeaseRenewalUIDDeleteAnd403StateSync(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	t.Run("renews Lease in REBOOTING and SOAKING after 5m", func(t *testing.T) {
		clk := &fakeClock{t: now}
		w1 := workerNode("w1", "boot-1", "", 0, now)
		w1.Spec.Unschedulable = true
		mtOld := metav1.NewMicroTime(now.Add(-6 * time.Minute))
		lease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: defaultLeaseNamespace,
				Name:      defaultLeaseName,
				UID:       "lease-uid-1",
				Annotations: map[string]string{
					leaseAnnoState:      StateRebooting,
					leaseAnnoStateSince: now.Add(-6 * time.Minute).UTC().Format(time.RFC3339),
					leaseAnnoBootID:     "boot-1",
				},
			},
			Spec: coordinationv1.LeaseSpec{
				HolderIdentity: ptr.To("w1"),
				RenewTime:      &mtOld,
			},
		}
		cs := fake.NewSimpleClientset(w1, lease)
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{})
		if err := o.run(ctx); err != nil {
			t.Fatal(err)
		}
		gotLease, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if gotLease.Spec.RenewTime == nil || !gotLease.Spec.RenewTime.Time.Equal(now) {
			t.Fatalf("expected REBOOTING Lease RenewTime updated to %v, got %v", now, gotLease.Spec.RenewTime)
		}

		// Also renew in SOAKING when >= 5m elapsed.
		gotLease.Annotations[leaseAnnoState] = StateSoaking
		gotLease.Annotations[leaseAnnoSoakStarted] = now.Add(-1 * time.Minute).UTC().Format(time.RFC3339)
		_, _ = cs.CoordinationV1().Leases(defaultLeaseNamespace).Update(ctx, gotLease, metav1.UpdateOptions{})
		o.cfg.SoakDuration = 10 * time.Minute
		clk.Advance(6 * time.Minute)
		if err := o.run(ctx); err != nil {
			t.Fatal(err)
		}
		gotLease, _ = cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{})
		if gotLease.Spec.RenewTime == nil || !gotLease.Spec.RenewTime.Time.Equal(clk.Now()) {
			t.Fatalf("expected SOAKING Lease RenewTime updated to %v, got %v", clk.Now(), gotLease.Spec.RenewTime)
		}
	})

	t.Run("releaseLeaseBestEffort uses UIDDeleteOptions and respects node self-heal audit", func(t *testing.T) {
		clk := &fakeClock{t: now}
		w1 := workerNode("w1", "boot-1", "", 0, now)
		w1.Annotations = map[string]string{kube.AnnoSelfHeal: "audit"}
		lease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: defaultLeaseNamespace,
				Name:      defaultLeaseName,
				UID:       types.UID("lease-uid-abc"),
			},
			Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To("w1")},
		}
		cs := fake.NewSimpleClientset(w1, lease)
		var seenUID types.UID
		cs.PrependReactor("delete", "leases", func(a ktesting.Action) (bool, runtime.Object, error) {
			if da, ok := a.(ktesting.DeleteAction); ok {
				if p := da.GetDeleteOptions().Preconditions; p != nil && p.UID != nil {
					seenUID = *p.UID
				}
			}
			return false, nil, nil
		})
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{})
		// With node carrying self-heal=audit, delete is dry-run suppressed.
		o.releaseLeaseBestEffort(ctx, logr.Discard(), lease, w1, now)
		if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); err != nil {
			t.Fatalf("expected Lease preserved under node self-heal=audit, got err=%v", err)
		}
		// Without audit annotation, delete executes with UID precondition.
		delete(w1.Annotations, kube.AnnoSelfHeal)
		o.releaseLeaseBestEffort(ctx, logr.Discard(), lease, w1, now)
		if seenUID != types.UID("lease-uid-abc") {
			t.Fatalf("expected UIDDeleteOptions UID=lease-uid-abc, got %q", seenUID)
		}
		if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected Lease deleted, got err=%v", err)
		}
	})

	t.Run("403 on updateLeaseState skips stamping reboot nonce on Node", func(t *testing.T) {
		clk := &fakeClock{t: now}
		w1 := workerNode("w1", "boot-1", nodecond.NodeRebootRequired, 5*time.Minute, now)
		w1.Spec.Unschedulable = true
		lease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: defaultLeaseNamespace,
				Name:      defaultLeaseName,
				UID:       "lease-uid-403",
				Annotations: map[string]string{
					leaseAnnoState:  StateDraining,
					leaseAnnoBootID: "boot-1",
				},
			},
			Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To("w1")},
		}
		cs := fake.NewSimpleClientset(w1, lease)
		cs.PrependReactor("update", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(coordinationv1.Resource("leases"), defaultLeaseName, context.DeadlineExceeded)
		})
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{})
		if err := o.run(ctx); err != nil {
			t.Fatalf("expected graceful nil error on 403 lease update, got %v", err)
		}
		got := testutil.GetNode(t, cs, "w1")
		if got.Annotations[kube.AnnoRebootRequestNonce] != "" || got.Annotations[kube.AnnoRebootRequestBootID] != "" {
			t.Fatalf("403 lease update must NOT stamp reboot nonce onto Node, got annos=%v", got.Annotations)
		}
	})
}

func TestRebootOrchestratorEligibilityAndEmptyBootIDGuard(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	t.Run("nodeEligible rejects NotReady, Unschedulable, empty BootID, and active coord annos", func(t *testing.T) {
		clk := &fakeClock{t: now}
		notReady := workerNode("n-notready", "b1", nodecond.NodeRebootRequired, 5*time.Minute, now)
		notReady.Status.Conditions[0].Status = corev1.ConditionFalse

		cordoned := workerNode("n-cordoned", "b2", nodecond.NodeRebootRequired, 5*time.Minute, now)
		cordoned.Spec.Unschedulable = true

		emptyBoot := workerNode("n-emptyboot", "  ", nodecond.NodeRebootRequired, 5*time.Minute, now)

		maint := workerNode("n-maint", "b4", nodecond.NodeRebootRequired, 5*time.Minute, now)
		maint.Annotations = map[string]string{nodecond.AnnoClusterMaintenanceUntil: now.Add(10 * time.Minute).UTC().Format(time.RFC3339)}

		localRem := workerNode("n-localrem", "b5", nodecond.NodeRebootRequired, 5*time.Minute, now)
		localRem.Annotations = map[string]string{nodecond.AnnoLocalRemediationUntil: now.Add(10 * time.Minute).UTC().Format(time.RFC3339)}

		cs := fake.NewSimpleClientset(notReady, cordoned, emptyBoot, maint, localRem)
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{})
		if err := o.run(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatal("expected none of the ineligible nodes to acquire Lease")
		}
	})

	t.Run("runRebootingPass does not transition to SOAKING when recordedBootID is empty", func(t *testing.T) {
		clk := &fakeClock{t: now}
		w1 := workerNode("w1", "boot-populated-later", "", 0, now)
		w1.Spec.Unschedulable = true
		lease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: defaultLeaseNamespace,
				Name:      defaultLeaseName,
				UID:       "lease-uid-empty-boot",
				Annotations: map[string]string{
					leaseAnnoState:      StateRebooting,
					leaseAnnoStateSince: now.Add(-time.Minute).UTC().Format(time.RFC3339),
					leaseAnnoBootID:     "",
				},
			},
			Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To("w1")},
		}
		cs := fake.NewSimpleClientset(w1, lease)
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{})
		if err := o.run(ctx); err != nil {
			t.Fatal(err)
		}
		gotLease, _ := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{})
		if gotLease.Annotations[leaseAnnoState] != StateRebooting {
			t.Fatalf("expected Lease to stay in REBOOTING when recordedBootID is empty, got %q", gotLease.Annotations[leaseAnnoState])
		}
	})

	t.Run("transient Node PATCH failure in enterRebootingState recovers on next runRebootingPass sweep", func(t *testing.T) {
		clk := &fakeClock{t: now}
		w1 := workerNode("w1", "boot-1", nodecond.NodeRebootRequired, 5*time.Minute, now)
		w1.Spec.Unschedulable = true
		w1.Annotations = map[string]string{kube.AnnoRebootOrchestratorLock: `{"state":"DRAINING"}`}
		lease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: defaultLeaseNamespace,
				Name:      defaultLeaseName,
				UID:       "lease-uid-recover",
				Annotations: map[string]string{
					leaseAnnoState:  StateDraining,
					leaseAnnoBootID: "boot-1",
				},
			},
			Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To("w1")},
		}
		cs := fake.NewSimpleClientset(w1, lease)
		var failNextNodePatch bool
		failNextNodePatch = true
		cs.PrependReactor("patch", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
			if failNextNodePatch {
				failNextNodePatch = false
				return true, nil, apierrors.NewInternalError(context.DeadlineExceeded)
			}
			return false, nil, nil
		})
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{})

		// Sweep 1: enterRebootingState updates Lease to REBOOTING, then transient Node PATCH fails.
		err := o.run(ctx)
		if err == nil {
			t.Fatal("expected error from transient Node PATCH failure in enterRebootingState")
		}
		gotLease, _ := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{})
		if gotLease.Annotations[leaseAnnoState] != StateRebooting {
			t.Fatalf("Lease state = %q, want %q", gotLease.Annotations[leaseAnnoState], StateRebooting)
		}
		if gotLease.Annotations[leaseAnnoNonce] != "test-nonce-1234" {
			t.Fatalf("Lease nonce = %q, want test-nonce-1234", gotLease.Annotations[leaseAnnoNonce])
		}
		gotNode := testutil.GetNode(t, cs, "w1")
		if gotNode.Annotations[kube.AnnoRebootRequestNonce] != "" || gotNode.Annotations[kube.AnnoRebootRequestBootID] != "" {
			t.Fatalf("expected missing request annotations after failed PATCH, got %v", gotNode.Annotations)
		}

		// Sweep 2: runRebootingPass idempotently re-stamps both annotations from the Lease.
		clk.Advance(30 * time.Second)
		if err := o.run(ctx); err != nil {
			t.Fatalf("run 2 recovery sweep failed: %v", err)
		}
		gotNode = testutil.GetNode(t, cs, "w1")
		if gotNode.Annotations[kube.AnnoRebootRequestNonce] != "test-nonce-1234" {
			t.Fatalf("recovered nonce = %q, want test-nonce-1234", gotNode.Annotations[kube.AnnoRebootRequestNonce])
		}
		if gotNode.Annotations[kube.AnnoRebootRequestBootID] != "boot-1" {
			t.Fatalf("recovered bootID = %q, want boot-1", gotNode.Annotations[kube.AnnoRebootRequestBootID])
		}
	})
}

func TestRebootOrchestratorWave1SafetyFixes(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	t.Run("emergency freeze ConfigMap blocks selection and aborts mid-drain", func(t *testing.T) {
		clk := &fakeClock{t: now}
		freezeCM := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: defaultLeaseNamespace,
				Name:      maintenance.FreezeConfigMapName,
			},
			Data: map[string]string{
				"freeze": "true",
				"reason": "incident-freeze",
			},
		}
		w1 := workerNode("w1", "boot-1", nodecond.NodeRebootRequired, 5*time.Minute, now)
		cs := fake.NewSimpleClientset(w1, freezeCM)
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{
			Maintenance: &maintenance.Verdict{FreezeNamespace: defaultLeaseNamespace},
		})
		if err := o.run(ctx); err != nil {
			t.Fatalf("run under emergency freeze: %v", err)
		}
		if testutil.GetNode(t, cs, "w1").Spec.Unschedulable {
			t.Fatal("emergency freeze ConfigMap must block cordoning eligible node")
		}
		if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("emergency freeze ConfigMap must block Lease acquisition, got err=%v", err)
		}
	})

	t.Run("medik8s remediation and fresh operator cordon block selection via d.Maintenance", func(t *testing.T) {
		clk := &fakeClock{t: now}
		w1 := workerNode("w1", "boot-1", nodecond.NodeRebootRequired, 5*time.Minute, now)
		snr := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "self-node-remediation.medik8s.io/v1alpha1",
			"kind":       "SelfNodeRemediation",
			"metadata": map[string]any{
				"namespace":         "medik8s",
				"name":              "w2",
				"creationTimestamp": now.Add(-5 * time.Minute).UTC().Format(time.RFC3339),
			},
		}}
		cs := fake.NewSimpleClientset(w1, workerNode("w2", "boot-2", "", 0, now))
		o := newTestOrchestrator(cs, dynFake(snr), clk, Hooks{
			Maintenance: &maintenance.Verdict{FreezeNamespace: defaultLeaseNamespace},
		})
		if err := o.run(ctx); err != nil {
			t.Fatalf("run under active medik8s SNR: %v", err)
		}
		if testutil.GetNode(t, cs, "w1").Spec.Unschedulable {
			t.Fatal("active medik8s remediation must block reboot orchestration")
		}
	})

	t.Run("RBAC 403 on kured DaemonSet and AutopilotPlan fails closed", func(t *testing.T) {
		clk := &fakeClock{t: now}
		w1 := workerNode("w1", "boot-1", nodecond.NodeRebootRequired, 5*time.Minute, now)
		w2 := workerNode("w2", "boot-2", "", 0, now)
		cs := fake.NewSimpleClientset(w1, w2)
		cs.PrependReactor("get", "daemonsets", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(appsv1.Resource("daemonsets"), kuredDaemonSetName, context.DeadlineExceeded)
		})
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{})
		if err := o.run(ctx); err == nil {
			t.Fatal("expected fail-closed error on 403 kured DaemonSet GET")
		}
		if testutil.GetNode(t, cs, "w1").Spec.Unschedulable {
			t.Fatal("403 kured GET must not cordon node")
		}
		if _, err := o.kuredLockHolder(ctx); err == nil {
			t.Fatal("kuredLockHolder must return error on 403 Forbidden")
		}

		// Direct 403 on AutopilotPlan list fails closed.
		dyn403 := testutil.NewDynamicClient()
		dyn403.PrependReactor("list", "plans", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(coordinationv1.Resource("plans"), "autopilot", context.DeadlineExceeded)
		})
		oPlan := newTestOrchestrator(fake.NewSimpleClientset(w1.DeepCopy(), w2.DeepCopy()), dyn403, clk, Hooks{})
		if err := oPlan.run(ctx); err == nil {
			t.Fatal("expected fail-closed error on 403 AutopilotPlan LIST")
		}
		if _, err := oPlan.activeAutopilotPlan(ctx); err == nil {
			t.Fatal("activeAutopilotPlan must return error on 403 Forbidden")
		}
	})

	t.Run("StateSoaking NotReady times out after 3*SoakDuration and releases Lease", func(t *testing.T) {
		clk := &fakeClock{t: now}
		w1 := workerNode("w1", "boot-new", "", 0, now)
		w1.Status.Conditions[0].Status = corev1.ConditionFalse // NotReady during soak
		w1.Spec.Unschedulable = true
		w1.Annotations = map[string]string{
			kube.AnnoRebootOrchestratorLock: `{"state":"SOAKING"}`,
			kube.AnnoRebootRequestNonce:     "stale-nonce",
		}
		lease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: defaultLeaseNamespace,
				Name:      defaultLeaseName,
				UID:       "lease-uid-soak-notready",
				Annotations: map[string]string{
					leaseAnnoState:      StateSoaking,
					leaseAnnoStateSince: now.Add(-16 * time.Minute).UTC().Format(time.RFC3339),
					leaseAnnoBootID:     "boot-new",
				},
			},
			Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To("w1")},
		}
		cs := fake.NewSimpleClientset(w1, lease)
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{})
		if err := o.run(ctx); err != nil {
			t.Fatalf("soak NotReady timeout run: %v", err)
		}
		if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected singleton Lease released after NotReady soak timeout, got err=%v", err)
		}
		got := testutil.GetNode(t, cs, "w1")
		if !got.Spec.Unschedulable {
			t.Fatal("expected NotReady node to stay cordoned after soak timeout abort")
		}
		if _, ok := got.Annotations[kube.AnnoRebootOrchestratorLock]; ok {
			t.Fatal("expected reboot-orchestrator-lock cleared on NotReady soak timeout")
		}
		if got.Annotations[kube.AnnoLastRebootOrchestrated] == "" {
			t.Fatal("expected cooldown annotation stamped on NotReady soak timeout")
		}
	})

	t.Run("node cleanup patch failure retains Lease so node is not stranded cordoned", func(t *testing.T) {
		clk := &fakeClock{t: now}
		w1 := workerNode("w1", "boot-1", nodecond.NodeRebootRequired, 5*time.Minute, now)
		w1.Spec.Unschedulable = true
		w1.Annotations = map[string]string{kube.AnnoRebootOrchestratorLock: `{"state":"DRAINING"}`}
		lease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: defaultLeaseNamespace,
				Name:      defaultLeaseName,
				UID:       "lease-uid-abort-fail",
				Annotations: map[string]string{
					leaseAnnoState:  StateDraining,
					leaseAnnoBootID: "boot-1",
				},
			},
			Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To("w1")},
		}
		cs := fake.NewSimpleClientset(w1, lease)
		failPatch := true
		cs.PrependReactor("patch", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
			if failPatch {
				return true, nil, apierrors.NewInternalError(context.DeadlineExceeded)
			}
			return false, nil, nil
		})
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{
			StatefulDrainSafe: func() bool { return false }, // triggers mid-drain abort
		})

		// Pass 1: node uncordon/unlock fails -> returns error and keeps Lease alive.
		if err := o.run(ctx); err == nil {
			t.Fatal("expected error when node uncordon/unlock patch fails on abort")
		}
		if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); err != nil {
			t.Fatalf("Lease must NOT be deleted when node cleanup failed, got err=%v", err)
		}

		// Pass 2: node patch recovers -> uncordons node and releases Lease cleanly.
		failPatch = false
		if err := o.run(ctx); err != nil {
			t.Fatalf("recovery abort pass failed: %v", err)
		}
		if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected Lease released after cleanup succeeded, got err=%v", err)
		}
		if testutil.GetNode(t, cs, "w1").Spec.Unschedulable {
			t.Fatal("expected node uncordoned on retry")
		}
	})

	t.Run("cordonAndLockNode returns (false, nil) on dry-run suppression", func(t *testing.T) {
		clk := &fakeClock{t: now}
		pol := heal.NewPolicy()
		pol.ConfigureDryRun(true, nil)
		w1 := workerNode("w1", "boot-1", nodecond.NodeRebootRequired, 5*time.Minute, now)
		cs := fake.NewSimpleClientset(w1)
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{Policy: pol})
		executed, err := o.cordonAndLockNode(ctx, w1, StateLocked, nodecond.NodeRebootRequired, now)
		if err != nil || executed {
			t.Fatalf("cordonAndLockNode dry-run = (%v, %v), want (false, nil)", executed, err)
		}
	})

	t.Run("mid-drain medik8s remediation aborts even when targetNode cordon shadows Verdict signal", func(t *testing.T) {
		clk := &fakeClock{t: now}
		w1 := workerNode("w1", "boot-1", nodecond.NodeRebootRequired, 5*time.Minute, now)
		w1.Spec.Unschedulable = true
		w1.Spec.Taints = []corev1.Taint{{
			Key:       corev1.TaintNodeUnschedulable,
			Effect:    corev1.TaintEffectNoSchedule,
			TimeAdded: &metav1.Time{Time: now.Add(-2 * time.Minute)},
		}}
		w1.Annotations = map[string]string{kube.AnnoRebootOrchestratorLock: `{"state":"DRAINING"}`}
		lease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: defaultLeaseNamespace,
				Name:      defaultLeaseName,
				UID:       "lease-uid-mid-medik8s",
				Annotations: map[string]string{
					leaseAnnoState:  StateDraining,
					leaseAnnoBootID: "boot-1",
				},
			},
			Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To("w1")},
		}
		snr := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "self-node-remediation.medik8s.io/v1alpha1",
			"kind":       "SelfNodeRemediation",
			"metadata": map[string]any{
				"namespace":         "medik8s",
				"name":              "w1-snr",
				"creationTimestamp": now.Add(-1 * time.Minute).UTC().Format(time.RFC3339),
				"annotations": map[string]any{
					"remediation.medik8s.io/node-name": "w1",
				},
			},
		}}
		cs := fake.NewSimpleClientset(w1, lease, podOnNode("apps", "web-0", "w1", false))
		dyn := dynFake(snr)
		o := newOrchestrator(shared.Deps{
			Name:        "node-reboot-orchestrator",
			CS:          cs,
			Dyn:         dyn,
			Maintenance: &maintenance.Verdict{},
		}, configFromEnv(), Hooks{
			Now:    shared.NewClock(clk.Now),
			Policy: heal.NewPolicy(),
		})
		if err := o.run(ctx); err != nil {
			t.Fatalf("run mid-drain with medik8s SNR: %v", err)
		}
		if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected Lease released on mid-drain medik8s SNR, got err=%v", err)
		}
		if _, err := cs.CoreV1().Pods("apps").Get(ctx, "web-0", metav1.GetOptions{}); err != nil {
			t.Fatalf("expected pod NOT evicted when medik8s remediation aborted drain, got err=%v", err)
		}
	})

	t.Run("mid-drain kured lock on targetNode aborts drain cleanly", func(t *testing.T) {
		clk := &fakeClock{t: now}
		w1 := workerNode("w1", "boot-1", nodecond.NodeRebootRequired, 5*time.Minute, now)
		w1.Spec.Unschedulable = true
		w1.Annotations = map[string]string{kube.AnnoRebootOrchestratorLock: `{"state":"DRAINING"}`}
		lease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: defaultLeaseNamespace,
				Name:      defaultLeaseName,
				UID:       "lease-uid-mid-kured",
				Annotations: map[string]string{
					leaseAnnoState:  StateDraining,
					leaseAnnoBootID: "boot-1",
				},
			},
			Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To("w1")},
		}
		kuredDS := &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   kuredDaemonSetNS,
				Name:        kuredDaemonSetName,
				Annotations: map[string]string{nodecond.KuredLockAnno: `{"nodeID":"w1"}`},
			},
		}
		cs := fake.NewSimpleClientset(w1, lease, kuredDS, podOnNode("apps", "web-0", "w1", false))
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{})
		if err := o.run(ctx); err != nil {
			t.Fatalf("run mid-drain with kured lock on targetNode: %v", err)
		}
		if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected Lease released on mid-drain same-node kured lock, got err=%v", err)
		}
	})

	t.Run("suppressed cordonAndLockNode after acquireLease releases Lease instead of leaking", func(t *testing.T) {
		clk := &fakeClock{t: now}
		w1 := workerNode("w1", "boot-1", nodecond.NodeRebootRequired, 5*time.Minute, now)
		w2 := workerNode("w2", "boot-2", "", 0, now)
		cs := fake.NewSimpleClientset(w1, w2)
		pol := heal.NewPolicy()
		// Enable dry-run right after Lease creation succeeds so cordonAndLockNode
		// is suppressed and returns (false, nil), then clear dry-run via the hook
		// so releaseLeaseBestEffort deletes the Lease cleanly.
		cs.PrependReactor("create", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
			pol.ConfigureDryRun(true, nil)
			return false, nil, nil
		})
		deleteCalled := false
		cs.PrependReactor("delete", "leases", func(ktesting.Action) (bool, runtime.Object, error) {
			deleteCalled = true
			return false, nil, nil
		})
		pol.SetDryRunHook(func(sig heal.DryRunSignal) {
			if sig.Action == "reboot-orchestrator-cordon-lock" {
				pol.ConfigureDryRun(false, nil)
			}
		})
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{Policy: pol})
		if err := o.run(ctx); err != nil {
			t.Fatalf("run: %v", err)
		}
		if !deleteCalled {
			t.Fatal("expected releaseLeaseBestEffort to delete Lease when cordonAndLockNode returned (false, nil)")
		}
		if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected Lease released after suppressed cordon, got err=%v", err)
		}
		if testutil.GetNode(t, cs, "w1").Spec.Unschedulable {
			t.Fatal("expected w1 to remain uncordoned")
		}
	})
}

func TestRebootOrchestratorP1Hardening(t *testing.T) {
	ctx := t.Context()
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	t.Run("StateLocked crash recovery cordons and locks before transitioning to StateDraining", func(t *testing.T) {
		clk := &fakeClock{t: now}
		// Simulate leader crash after acquiring Lease in StateLocked but BEFORE cordonAndLockNode ran.
		w1 := workerNode("w1", "boot-1", nodecond.NodeRebootRequired, 5*time.Minute, now)
		w2 := workerNode("w2", "boot-2", "", 0, now)
		appPod := podOnNode("apps", "web-0", "w1", false)
		lease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: defaultLeaseNamespace,
				Name:      defaultLeaseName,
				UID:       "lease-uid-locked",
				Annotations: map[string]string{
					leaseAnnoState:      StateLocked,
					leaseAnnoStateSince: now.Add(-time.Minute).UTC().Format(time.RFC3339),
					leaseAnnoBootID:     "boot-1",
					leaseAnnoNonce:      "nonce-locked",
					leaseAnnoTrigger:    nodecond.NodeRebootRequired,
				},
			},
			Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To("w1")},
		}
		cs := fake.NewSimpleClientset(w1, w2, appPod, lease)
		testhelp.EmulateEviction(cs)
		var cordonBeforeEvict bool
		var sawCordon bool
		cs.PrependReactor("patch", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
			sawCordon = true
			return false, nil, nil
		})
		cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			if ca, ok := a.(ktesting.CreateAction); ok && ca.GetSubresource() == "eviction" {
				cordonBeforeEvict = sawCordon
			}
			return false, nil, nil
		})

		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{})
		if err := o.run(ctx); err != nil {
			t.Fatalf("StateLocked resume run: %v", err)
		}
		if !cordonBeforeEvict {
			t.Fatal("expected StateLocked resume to cordon+lock Node BEFORE evicting pods")
		}
		got := testutil.GetNode(t, cs, "w1")
		if !got.Spec.Unschedulable || got.Annotations[kube.AnnoRebootOrchestratorLock] == "" {
			t.Fatalf("expected w1 cordoned and locked, got unschedulable=%v annos=%v", got.Spec.Unschedulable, got.Annotations)
		}
		gotLease, _ := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{})
		if gotLease.Annotations[leaseAnnoState] != StateDraining {
			t.Fatalf("Lease state = %q, want %q", gotLease.Annotations[leaseAnnoState], StateDraining)
		}
	})

	t.Run("standalone controller-less pod is refused and blocks drain/reboot", func(t *testing.T) {
		clk := &fakeClock{t: now}
		w1 := workerNode("w1", "boot-1", nodecond.NodeRebootRequired, 5*time.Minute, now)
		w2 := workerNode("w2", "boot-2", "", 0, now)
		standalone := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps",
				Name:      "standalone-job",
				UID:       types.UID("uid-standalone"),
			},
			Spec:   corev1.PodSpec{NodeName: "w1"},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		cs := fake.NewSimpleClientset(w1, w2, standalone)
		testhelp.EmulateEviction(cs)
		evictCalls := 0
		cs.PrependReactor("create", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			if ca, ok := a.(ktesting.CreateAction); ok && ca.GetSubresource() == "eviction" {
				evictCalls++
			}
			return false, nil, nil
		})

		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{})
		if err := o.run(ctx); err != nil {
			t.Fatalf("run: %v", err)
		}
		if evictCalls != 0 {
			t.Fatalf("expected 0 evictions for standalone pod, got %d", evictCalls)
		}
		if _, err := cs.CoreV1().Pods("apps").Get(ctx, "standalone-job", metav1.GetOptions{}); err != nil {
			t.Fatalf("standalone pod must remain alive, got err=%v", err)
		}
		gotLease, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("expected Lease still held in DRAINING, got err=%v", err)
		}
		if gotLease.Annotations[leaseAnnoState] != StateDraining {
			t.Fatalf("standalone pod must prevent entering REBOOTING, got state=%q", gotLease.Annotations[leaseAnnoState])
		}
	})

	t.Run("requires readySchedulable >= 2 for worker candidates", func(t *testing.T) {
		clk := &fakeClock{t: now}
		w1 := workerNode("w1", "boot-1", nodecond.NodeRebootRequired, 5*time.Minute, now)
		w2Cordoned := workerNode("w2", "boot-2", "", 0, now)
		w2Cordoned.Spec.Unschedulable = true
		cs := fake.NewSimpleClientset(w1, w2Cordoned)
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{})
		if err := o.run(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatal("must refuse worker reboot when readySchedulable < 2")
		}
	})

	t.Run("fast-path skips uncached safety-gate reads when 0 eligible nodes exist", func(t *testing.T) {
		clk := &fakeClock{t: now}
		w1 := workerNode("w1", "boot-1", "", 0, now)
		w2 := workerNode("w2", "boot-2", "", 0, now)
		cs := fake.NewSimpleClientset(w1, w2)
		dyn := testutil.NewDynamicClient()
		dsGets, dynLists := 0, 0
		cs.PrependReactor("get", "daemonsets", func(ktesting.Action) (bool, runtime.Object, error) {
			dsGets++
			return false, nil, nil
		})
		dyn.PrependReactor("list", "*", func(ktesting.Action) (bool, runtime.Object, error) {
			dynLists++
			return false, nil, nil
		})
		o := newTestOrchestrator(cs, dyn, clk, Hooks{})
		if err := o.run(ctx); err != nil {
			t.Fatal(err)
		}
		if dsGets != 0 || dynLists != 0 {
			t.Fatalf("expected 0 uncached safety-gate API reads with 0 eligible nodes, got dsGets=%d dynLists=%d", dsGets, dynLists)
		}
	})

	t.Run("abort uncordon guards hold cordon on medik8s/kured/partition/notready/missing-lock/taint", func(t *testing.T) {
		readyLocked := workerNode("w1", "b1", "", 0, now)
		readyLocked.Spec.Unschedulable = true
		readyLocked.Annotations = map[string]string{kube.AnnoRebootOrchestratorLock: `{"state":"DRAINING"}`}

		// Safe non-hold abort with lock + Ready + clean taints -> uncordons.
		if got := shouldUncordonOnAbort(readyLocked, "stateful_drain_unsafe"); got == nil || *got != false {
			t.Fatalf("expected uncordon on stateful_drain_unsafe with lock+Ready, got %v", got)
		}
		// Hold reasons must NEVER uncordon.
		for _, reason := range []string{
			"medik8s_remediation_active: w1",
			"kured_lock_active: w1",
			"maintenance_target_node: hold",
			"partition_guard_frozen: ratio",
			"cp_quorum_lost",
		} {
			if got := shouldUncordonOnAbort(readyLocked, reason); got != nil {
				t.Fatalf("reason %q must NOT uncordon, got %v", reason, *got)
			}
		}
		// Missing lock -> do NOT uncordon.
		noLock := readyLocked.DeepCopy()
		delete(noLock.Annotations, kube.AnnoRebootOrchestratorLock)
		if got := shouldUncordonOnAbort(noLock, "stateful_drain_unsafe"); got != nil {
			t.Fatalf("missing lock must NOT uncordon, got %v", *got)
		}
		// NotReady -> do NOT uncordon.
		notReady := readyLocked.DeepCopy()
		notReady.Status.Conditions[0].Status = corev1.ConditionFalse
		if got := shouldUncordonOnAbort(notReady, "stateful_drain_unsafe"); got != nil {
			t.Fatalf("NotReady node must NOT uncordon, got %v", *got)
		}
		// medik8s / out-of-service taint -> do NOT uncordon.
		medTaint := readyLocked.DeepCopy()
		medTaint.Spec.Taints = []corev1.Taint{{Key: "remediation.medik8s.io/self-node-remediation", Effect: corev1.TaintEffectNoExecute}}
		if got := shouldUncordonOnAbort(medTaint, "stateful_drain_unsafe"); got != nil {
			t.Fatalf("medik8s taint must NOT uncordon, got %v", *got)
		}
		oosTaint := readyLocked.DeepCopy()
		oosTaint.Spec.Taints = []corev1.Taint{{Key: kube.TaintNodeOutOfService, Effect: corev1.TaintEffectNoExecute}}
		if got := shouldUncordonOnAbort(oosTaint, "stateful_drain_unsafe"); got != nil {
			t.Fatalf("out-of-service taint must NOT uncordon, got %v", *got)
		}
	})

	t.Run("CaptureNodeForensics skipped when escalation is disabled", func(t *testing.T) {
		clk := &fakeClock{t: now}
		w1 := workerNode("w1", "boot-1", "", 0, now)
		w1.Spec.Unschedulable = true
		w1.Annotations = map[string]string{kube.AnnoRebootOrchestratorLock: `{"state":"REBOOTING"}`}
		lease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: defaultLeaseNamespace,
				Name:      defaultLeaseName,
				UID:       "lease-uid-no-forensics",
				Annotations: map[string]string{
					leaseAnnoState:      StateRebooting,
					leaseAnnoStateSince: now.Add(-40 * time.Minute).UTC().Format(time.RFC3339),
					leaseAnnoBootID:     "boot-1",
				},
			},
			Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To("w1")},
		}
		cs := fake.NewSimpleClientset(w1, lease)
		podLists := 0
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			podLists++
			return false, nil, nil
		})
		pol := heal.NewPolicy() // escalation disabled
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{Policy: pol})
		if err := o.run(ctx); err != nil {
			t.Fatal(err)
		}
		if podLists != 0 {
			t.Fatalf("expected 0 forensics pod LIST calls when escalation disabled, got %d", podLists)
		}
	})

	t.Run("emergency freeze halts checkPreRebootAbort without patching Node or deleting Lease and hold reasons include cluster-wide/autopilot", func(t *testing.T) {
		for _, r := range []string{
			"maintenance_cluster_wide: emergency-freeze:manual",
			"autopilot_plan_active: upgrade-k0s",
		} {
			if !isHoldAbortReason(r) {
				t.Fatalf("isHoldAbortReason(%q) = false, want true", r)
			}
		}

		clk := &fakeClock{t: now}
		w1 := workerNode("w1", "boot-1", "", 0, now)
		w1.Spec.Unschedulable = true
		w1.Annotations = map[string]string{kube.AnnoRebootOrchestratorLock: `{"state":"DRAINING"}`}
		lease := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: defaultLeaseNamespace,
				Name:      defaultLeaseName,
				UID:       "lease-uid-freeze",
				Annotations: map[string]string{
					leaseAnnoState:      StateDraining,
					leaseAnnoStateSince: now.Add(-2 * time.Minute).UTC().Format(time.RFC3339),
					leaseAnnoBootID:     "boot-1",
				},
			},
			Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To("w1")},
		}
		freezeCM := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: defaultLeaseNamespace, Name: "node-automation-freeze"},
			Data:       map[string]string{"freeze": "true", "reason": "incident"},
		}
		cs := fake.NewSimpleClientset(w1, lease, freezeCM)
		verdict := &maintenance.Verdict{FreezeNamespace: defaultLeaseNamespace}
		o := newTestOrchestrator(cs, dynFake(), clk, Hooks{Maintenance: verdict})

		if err := o.run(ctx); err != nil {
			t.Fatalf("run during emergency freeze: %v", err)
		}
		gotNode, err := cs.CoreV1().Nodes().Get(ctx, "w1", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !gotNode.Spec.Unschedulable {
			t.Fatal("emergency freeze must NOT uncordon node")
		}
		if gotNode.Annotations[kube.AnnoRebootOrchestratorLock] == "" {
			t.Fatal("emergency freeze must NOT clear lock annotation")
		}
		if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); err != nil {
			t.Fatalf("emergency freeze must NOT delete reboot Lease: %v", err)
		}
	})

	t.Run("emergency freeze halts StateRebooting (no nonce re-stamp or timeout release) and StateSoaking (no uncordon or Lease delete)", func(t *testing.T) {
		freezeCM := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: defaultLeaseNamespace, Name: "node-automation-freeze"},
			Data:       map[string]string{"freeze": "true", "reason": "incident"},
		}

		// Case 1: StateRebooting with missing nonce on Node (would normally re-stamp nonce) AND timed out (would normally clear lock + delete Lease).
		for _, tc := range []struct {
			name        string
			stateSince  time.Duration
			wantNoNonce bool
		}{
			{name: "rebooting-restamp-blocked", stateSince: -2 * time.Minute, wantNoNonce: true},
			{name: "rebooting-timeout-blocked", stateSince: -45 * time.Minute, wantNoNonce: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				clk := &fakeClock{t: now}
				w1 := workerNode("w1", "boot-1", "", 0, now)
				w1.Spec.Unschedulable = true
				w1.Annotations = map[string]string{kube.AnnoRebootOrchestratorLock: `{"state":"REBOOTING"}`}
				lease := &coordinationv1.Lease{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: defaultLeaseNamespace,
						Name:      defaultLeaseName,
						UID:       "lease-uid-freeze-reboot",
						Annotations: map[string]string{
							leaseAnnoState:      StateRebooting,
							leaseAnnoStateSince: now.Add(tc.stateSince).UTC().Format(time.RFC3339),
							leaseAnnoBootID:     "boot-1",
							leaseAnnoNonce:      "nonce-abc",
						},
					},
					Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To("w1")},
				}
				cs := fake.NewSimpleClientset(w1, lease, freezeCM.DeepCopy())
				o := newTestOrchestrator(cs, dynFake(), clk, Hooks{
					Maintenance: &maintenance.Verdict{FreezeNamespace: defaultLeaseNamespace},
				})
				if err := o.run(ctx); err != nil {
					t.Fatalf("run during emergency freeze (%s): %v", tc.name, err)
				}
				gotNode, err := cs.CoreV1().Nodes().Get(ctx, "w1", metav1.GetOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if gotNode.Annotations[kube.AnnoRebootRequestNonce] != "" || gotNode.Annotations[kube.AnnoRebootRequestBootID] != "" {
					t.Fatalf("%s: emergency freeze must NOT stamp reboot request annotations, got %v", tc.name, gotNode.Annotations)
				}
				if gotNode.Annotations[kube.AnnoRebootOrchestratorLock] == "" {
					t.Fatalf("%s: emergency freeze must NOT clear lock annotation", tc.name)
				}
				if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); err != nil {
					t.Fatalf("%s: emergency freeze must NOT delete Lease: %v", tc.name, err)
				}
			})
		}

		// Case 2: StateSoaking past SoakDuration (would normally uncordon Node and delete Lease).
		t.Run("soaking-complete-uncordon-blocked", func(t *testing.T) {
			clk := &fakeClock{t: now}
			w1 := workerNode("w1", "boot-2", "", 0, now)
			w1.Spec.Unschedulable = true
			w1.Annotations = map[string]string{kube.AnnoRebootOrchestratorLock: `{"state":"SOAKING"}`}
			lease := &coordinationv1.Lease{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: defaultLeaseNamespace,
					Name:      defaultLeaseName,
					UID:       "lease-uid-freeze-soak",
					Annotations: map[string]string{
						leaseAnnoState:       StateSoaking,
						leaseAnnoStateSince:  now.Add(-20 * time.Minute).UTC().Format(time.RFC3339),
						leaseAnnoSoakStarted: now.Add(-15 * time.Minute).UTC().Format(time.RFC3339),
						leaseAnnoBootID:      "boot-2",
					},
				},
				Spec: coordinationv1.LeaseSpec{HolderIdentity: ptr.To("w1")},
			}
			cs := fake.NewSimpleClientset(w1, lease, freezeCM.DeepCopy())
			o := newTestOrchestrator(cs, dynFake(), clk, Hooks{
				Maintenance: &maintenance.Verdict{FreezeNamespace: defaultLeaseNamespace},
			})
			if err := o.run(ctx); err != nil {
				t.Fatalf("run during emergency freeze (soaking): %v", err)
			}
			gotNode, err := cs.CoreV1().Nodes().Get(ctx, "w1", metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if !gotNode.Spec.Unschedulable {
				t.Fatal("emergency freeze in StateSoaking must NOT uncordon node")
			}
			if gotNode.Annotations[kube.AnnoRebootOrchestratorLock] == "" {
				t.Fatal("emergency freeze in StateSoaking must NOT clear lock annotation")
			}
			if _, err := cs.CoordinationV1().Leases(defaultLeaseNamespace).Get(ctx, defaultLeaseName, metav1.GetOptions{}); err != nil {
				t.Fatalf("emergency freeze in StateSoaking must NOT delete Lease: %v", err)
			}
		})
	})
}
