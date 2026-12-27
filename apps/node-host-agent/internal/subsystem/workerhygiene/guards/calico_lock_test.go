// calico_lock_test.go — tests for cluster-wide concurrency=1 Lease CAS,
// peer calico-node readiness abort, local 30m cooldown, 2-restarts/3h breaker,
// and UIDDeleteOptions preconditions.
package guards

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/kubeutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/nodecoord"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/workerhygiene/wdeps"
)

func makeCalicoPod(ns, name, node, uid string, ready bool) *corev1.Pod {
	condStatus := corev1.ConditionFalse
	if ready {
		condStatus = corev1.ConditionTrue
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID(uid),
			Labels:    map[string]string{"k8s-app": "calico-node"},
		},
		Spec: corev1.PodSpec{NodeName: node},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
			Conditions: []corev1.PodCondition{{
				Type:   corev1.PodReady,
				Status: condStatus,
			}},
		},
	}
}

func TestCalicoLockPeerReadinessAndLease(t *testing.T) {
	ctx := context.Background()

	t.Run("0 healthy peers aborts without taking lease or deleting", func(t *testing.T) {
		d, f := gDeps(t)
		d.Cfg.NodeName = "node-a"
		localFelix := makeCalicoPod("kube-system", "calico-node-aaaaa", "node-a", "uid-local", true)
		unreadyPeer := makeCalicoPod("kube-system", "calico-node-bbbbb", "node-b", "uid-peer", false)
		for _, p := range []*corev1.Pod{localFelix, unreadyPeer} {
			if _, err := f.CS.CoreV1().Pods("kube-system").Create(ctx, p, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
		}

		c := &CalicoCheck{d: d}
		if c.tryRestartCalicoPod(ctx, nil, localFelix, calicoRestartOpts{
			kindLabel:          "route-stall",
			actionCounterLabel: "route_stall_pod_delete",
			actionReason:       "test",
		}) {
			t.Fatal("expected abort when 0 peer calico-node pods are Ready")
		}
		if _, err := f.CS.CoreV1().Pods("kube-system").Get(ctx, localFelix.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("local calico-node pod must survive 0-healthy-peer abort: %v", err)
		}
		if _, err := f.CS.CoordinationV1().Leases(calicoRestartLeaseNamespace).Get(ctx, calicoRestartLeaseName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("lease must not be created on 0-healthy-peer abort, err=%v", err)
		}
	})

	t.Run("unexpired peer lease defers cleanly and increments metric without burning cooldown", func(t *testing.T) {
		d, f := gDeps(t)
		d.Cfg.NodeName = "node-a"
		localFelix := makeCalicoPod("kube-system", "calico-node-aaaaa", "node-a", "uid-local", true)
		readyPeer := makeCalicoPod("kube-system", "calico-node-bbbbb", "node-b", "uid-peer", true)
		for _, p := range []*corev1.Pod{localFelix, readyPeer} {
			if _, err := f.CS.CoreV1().Pods("kube-system").Create(ctx, p, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
		}
		holder := "node-b"
		ttl := calicoRestartLeaseDurationSec
		mt := metav1.MicroTime{Time: f.Now.Add(-60 * time.Second)}
		if _, err := f.CS.CoordinationV1().Leases(calicoRestartLeaseNamespace).Create(ctx, &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{Namespace: calicoRestartLeaseNamespace, Name: calicoRestartLeaseName},
			Spec: coordinationv1.LeaseSpec{
				HolderIdentity:       &holder,
				LeaseDurationSeconds: &ttl,
				AcquireTime:          &mt,
				RenewTime:            &mt,
			},
		}, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}

		c := &CalicoCheck{d: d}
		if c.tryRestartCalicoPod(ctx, nil, localFelix, calicoRestartOpts{
			kindLabel:          "wireguard-zombie-peer",
			actionCounterLabel: "pod_delete",
			actionReason:       "test",
		}) {
			t.Fatal("expected deferral while peer holds unexpired lease")
		}
		if got := testutil.ToFloat64(d.CalicoRestartLockDeferred.WithLabelValues("node-a")); got != 1 {
			t.Fatalf("deferred counter = %v, want 1", got)
		}
		if !d.State.RateOK("last-calico-restart", d.Cfg.MinRestartInterval) {
			t.Fatal("deferral must NOT spend local cooldown")
		}

		// Advance past 180s expiry -> immediately acquires and deletes with UID precondition!
		f.Now = f.Now.Add(125 * time.Second)
		gotUID := deleteUIDPrecondition(f)
		if !c.tryRestartCalicoPod(ctx, nil, localFelix, calicoRestartOpts{
			kindLabel:          "wireguard-zombie-peer",
			actionCounterLabel: "pod_delete",
			actionReason:       "test",
		}) {
			t.Fatal("expected acquisition after peer lease expired")
		}
		if gotUID == nil || *gotUID != types.UID("uid-local") {
			t.Fatalf("delete UID precondition = %v, want uid-local", gotUID)
		}
		lease, err := f.CS.CoordinationV1().Leases(calicoRestartLeaseNamespace).Get(ctx, calicoRestartLeaseName, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != "node-a" {
			t.Fatalf("lease holder = %v, want node-a", lease.Spec.HolderIdentity)
		}
		if lease.Spec.LeaseTransitions == nil || *lease.Spec.LeaseTransitions != 1 {
			t.Fatalf("lease transitions = %v, want 1", lease.Spec.LeaseTransitions)
		}
	})

	t.Run("CAS resourceVersion conflict on concurrent Update defers cleanly", func(t *testing.T) {
		d, f := gDeps(t)
		d.Cfg.NodeName = "node-a"
		localFelix := makeCalicoPod("calico-system", "calico-node-aaaaa", "node-a", "uid-local", true)
		readyPeer := makeCalicoPod("calico-system", "calico-node-bbbbb", "node-b", "uid-peer", true)
		for _, p := range []*corev1.Pod{localFelix, readyPeer} {
			if _, err := f.CS.CoreV1().Pods("calico-system").Create(ctx, p, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
		}
		holder := "node-c"
		ttl := calicoRestartLeaseDurationSec
		expired := metav1.MicroTime{Time: f.Now.Add(-10 * time.Minute)}
		if _, err := f.CS.CoordinationV1().Leases(calicoRestartLeaseNamespace).Create(ctx, &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:       calicoRestartLeaseNamespace,
				Name:            calicoRestartLeaseName,
				ResourceVersion: "41",
			},
			Spec: coordinationv1.LeaseSpec{
				HolderIdentity:       &holder,
				LeaseDurationSeconds: &ttl,
				RenewTime:            &expired,
			},
		}, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}

		// Simulate another peer winning the Update race right between Get and Update.
		f.CS.PrependReactor("update", "leases", func(action k8stesting.Action) (bool, runtime.Object, error) {
			ua := action.(k8stesting.UpdateAction)
			l := ua.GetObject().(*coordinationv1.Lease)
			if l.ResourceVersion != "999" {
				return true, nil, apierrors.NewConflict(
					schema.GroupResource{Group: "coordination.k8s.io", Resource: "leases"},
					calicoRestartLeaseName,
					nil,
				)
			}
			return false, nil, nil
		})

		c := &CalicoCheck{d: d}
		if c.tryRestartCalicoPod(ctx, nil, localFelix, calicoRestartOpts{
			kindLabel:          "cross-node-route",
			actionCounterLabel: "pod_delete",
			actionReason:       "test",
		}) {
			t.Fatal("expected CAS conflict to defer restart")
		}
		if got := testutil.ToFloat64(d.CalicoRestartLockDeferred.WithLabelValues("node-a")); got != 1 {
			t.Fatalf("deferred counter = %v, want 1", got)
		}
		if _, err := f.CS.CoreV1().Pods("calico-system").Get(ctx, localFelix.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("local calico-node pod must NOT be deleted on Lease CAS conflict: %v", err)
		}
	})

	t.Run("2-node concurrent CAS race allows exactly 1 winner", func(t *testing.T) {
		dA, f := gDeps(t)
		dA.Cfg.NodeName = "node-a"
		dB, _ := gDeps(t)
		dB.Cfg.Client = f.CS
		dB.Cfg.NodeName = "node-b"

		podA := makeCalicoPod("kube-system", "calico-node-aaaaa", "node-a", "uid-a", true)
		podB := makeCalicoPod("kube-system", "calico-node-bbbbb", "node-b", "uid-b", true)
		for _, p := range []*corev1.Pod{podA, podB} {
			if _, err := f.CS.CoreV1().Pods("kube-system").Create(ctx, p, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
		}

		// Serialize reactor check cleanly so concurrent Create cannot overwrite.
		var mu sync.Mutex
		created := false
		f.CS.PrependReactor("create", "leases", func(action k8stesting.Action) (bool, runtime.Object, error) {
			mu.Lock()
			defer mu.Unlock()
			if created {
				return true, nil, apierrors.NewAlreadyExists(
					schema.GroupResource{Group: "coordination.k8s.io", Resource: "leases"},
					calicoRestartLeaseName,
				)
			}
			created = true
			return false, nil, nil
		})

		cA := &CalicoCheck{d: dA}
		cB := &CalicoCheck{d: dB}
		var wg sync.WaitGroup
		wg.Add(2)
		var winA, winB bool
		go func() {
			defer wg.Done()
			winA = cA.tryRestartCalicoPod(ctx, nil, podA, calicoRestartOpts{kindLabel: "race", actionCounterLabel: "pod_delete", actionReason: "race"})
		}()
		go func() {
			defer wg.Done()
			winB = cB.tryRestartCalicoPod(ctx, nil, podB, calicoRestartOpts{kindLabel: "race", actionCounterLabel: "pod_delete", actionReason: "race"})
		}()
		wg.Wait()

		if winA == winB {
			t.Fatalf("expected exactly one winner in 2-node CAS race: winA=%v winB=%v", winA, winB)
		}
	})

	t.Run("local 30m cooldown and max 2 restarts per 3h breaker", func(t *testing.T) {
		d, f := gDeps(t)
		d.Cfg.NodeName = "node-a"
		readyPeer := makeCalicoPod("kube-system", "calico-node-bbbbb", "node-b", "uid-peer", true)
		if _, err := f.CS.CoreV1().Pods("kube-system").Create(ctx, readyPeer, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		c := &CalicoCheck{d: d}
		reseedLocal := func(name, uid string) *corev1.Pod {
			p := makeCalicoPod("kube-system", name, "node-a", uid, true)
			if _, err := f.CS.CoreV1().Pods("kube-system").Create(ctx, p, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
			return p
		}

		// Restart #1 at t=0 -> allowed.
		p1 := reseedLocal("calico-node-11111", "uid-1")
		if !c.tryRestartCalicoPod(ctx, nil, p1, calicoRestartOpts{kindLabel: "route-stall", actionCounterLabel: wdeps.CheckCalico, actionReason: "1"}) {
			t.Fatal("restart #1 should succeed")
		}

		// Within 30m -> blocked by cooldown.
		f.Now = f.Now.Add(15 * time.Minute)
		p2 := reseedLocal("calico-node-22222", "uid-2")
		if c.tryRestartCalicoPod(ctx, nil, p2, calicoRestartOpts{kindLabel: "route-stall", actionCounterLabel: wdeps.CheckCalico, actionReason: "2"}) {
			t.Fatal("restart inside 30m cooldown should be skipped")
		}

		// After 31m -> restart #2 allowed (now 2 restarts inside 3h window).
		f.Now = f.Now.Add(20 * time.Minute)
		if !c.tryRestartCalicoPod(ctx, nil, p2, calicoRestartOpts{kindLabel: "route-stall", actionCounterLabel: wdeps.CheckCalico, actionReason: "2"}) {
			t.Fatal("restart #2 after 30m cooldown should succeed")
		}

		// After another 45m (~80m elapsed from #1, < 3h) -> cooldown cleared, 2/3h breaker trips!
		f.Now = f.Now.Add(45 * time.Minute)
		p3 := reseedLocal("calico-node-33333", "uid-3")
		if c.tryRestartCalicoPod(ctx, nil, p3, calicoRestartOpts{kindLabel: "route-stall", actionCounterLabel: wdeps.CheckCalico, actionReason: "3"}) {
			t.Fatal("3rd restart inside 3h window must be blocked by 2/3h breaker")
		}

		// Advance past 3h from restart #1 -> breaker window drops #1, allowing #3!
		f.Now = f.Now.Add(2*time.Hour + 5*time.Minute)
		if !c.tryRestartCalicoPod(ctx, nil, p3, calicoRestartOpts{kindLabel: "route-stall", actionCounterLabel: wdeps.CheckCalico, actionReason: "3"}) {
			t.Fatal("restart after 3h window expiry should succeed")
		}
	})

	t.Run("pod delete Conflict/error does NOT spend cooldown or breaker", func(t *testing.T) {
		d, f := gDeps(t)
		d.Cfg.NodeName = "node-a"
		readyPeer := makeCalicoPod("kube-system", "calico-node-bbbbb", "node-b", "uid-peer", true)
		localFelix := makeCalicoPod("kube-system", "calico-node-local1", "node-a", "uid-local", true)
		for _, p := range []*corev1.Pod{readyPeer, localFelix} {
			if _, err := f.CS.CoreV1().Pods("kube-system").Create(ctx, p, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
		}

		failNextDelete := true
		f.CS.PrependReactor("delete", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
			if failNextDelete {
				failNextDelete = false
				return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "pods"}, localFelix.Name, nil)
			}
			return false, nil, nil
		})

		c := &CalicoCheck{d: d}
		if c.tryRestartCalicoPod(ctx, nil, localFelix, calicoRestartOpts{kindLabel: "route-stall", actionCounterLabel: "pod_delete", actionReason: "1"}) {
			t.Fatal("expected delete Conflict to return false")
		}
		if len(c.loadBreakerEpochs(f.Now)) != 0 {
			t.Fatalf("breaker epochs = %v, want empty on failed delete", c.loadBreakerEpochs(f.Now))
		}
		if !c.d.State.RateOK("last-calico-restart", c.d.Cfg.MinRestartInterval) {
			t.Fatal("cooldown must NOT be spent on failed delete")
		}
		// Next call immediately succeeds without hitting cooldown!
		if !c.tryRestartCalicoPod(ctx, nil, localFelix, calicoRestartOpts{kindLabel: "route-stall", actionCounterLabel: "pod_delete", actionReason: "2"}) {
			t.Fatal("subsequent restart after failed delete must succeed immediately")
		}
	})

	t.Run("stamps_pod_healed_before_pod_delete", func(t *testing.T) {
		d, f := gDeps(t)
		d.Cfg.NodeName = "node-a"
		d.Cfg.Coord = nodecoord.NewKube(d.Cfg.NodeName, f.CS)
		readyPeer := makeCalicoPod("kube-system", "calico-node-bbbbb", "node-b", "uid-peer", true)
		localFelix := makeCalicoPod("kube-system", "calico-node-aaaaa", "node-a", "uid-local", true)
		for _, p := range []*corev1.Pod{readyPeer, localFelix} {
			if _, err := f.CS.CoreV1().Pods("kube-system").Create(ctx, p, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
		}

		var stampedNode bool
		f.CS.PrependReactor("patch", "nodes", func(k8stesting.Action) (bool, runtime.Object, error) {
			stampedNode = true
			return false, nil, nil
		})
		var patchSeenBeforeDelete bool
		f.CS.PrependReactor("delete", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
			patchSeenBeforeDelete = stampedNode
			return false, nil, nil
		})

		c := &CalicoCheck{d: d}
		if !c.tryRestartCalicoPod(ctx, nil, localFelix, calicoRestartOpts{
			kindLabel:          "route-stall",
			actionCounterLabel: "pod_delete",
			actionReason:       "order-check",
		}) {
			t.Fatal("expected tryRestartCalicoPod to succeed")
		}
		if !patchSeenBeforeDelete {
			t.Fatal("StampPodHealed node patch must be issued BEFORE Pods().Delete")
		}
	})

	t.Run("unsynced census falls back to direct pod List", func(t *testing.T) {
		d, f := gDeps(t)
		d.Cfg.NodeName = "node-a"
		// Unstarted ClusterCensus has HasSynced() == false -> Pods() returns ok=false.
		d.Cfg.Census = kubeutil.NewClusterCensus(f.CS, nil)
		localFelix := makeCalicoPod("kube-system", "calico-node-aaaaa", "node-a", "uid-local", true)
		readyPeer := makeCalicoPod("kube-system", "calico-node-bbbbb", "node-b", "uid-peer", true)
		for _, p := range []*corev1.Pod{localFelix, readyPeer} {
			if _, err := f.CS.CoreV1().Pods("kube-system").Create(ctx, p, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
		}

		c := &CalicoCheck{d: d}
		if !c.tryRestartCalicoPod(ctx, nil, localFelix, calicoRestartOpts{
			kindLabel:          "route-stall",
			actionCounterLabel: "pod_delete",
			actionReason:       "census-fallback",
		}) {
			t.Fatal("expected direct pod List fallback to succeed when ClusterCensus is unsynced and Ready peer exists")
		}
		if _, err := f.CS.CoreV1().Pods("kube-system").Get(ctx, localFelix.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected local calico-node pod deleted via fallback, err=%v", err)
		}
	})

	t.Run("unsynced census fallback still aborts when 0 peers are Ready", func(t *testing.T) {
		d, f := gDeps(t)
		d.Cfg.NodeName = "node-a"
		d.Cfg.Census = kubeutil.NewClusterCensus(f.CS, nil)
		localFelix := makeCalicoPod("kube-system", "calico-node-aaaaa", "node-a", "uid-local", true)
		unreadyPeer := makeCalicoPod("kube-system", "calico-node-bbbbb", "node-b", "uid-peer", false)
		for _, p := range []*corev1.Pod{localFelix, unreadyPeer} {
			if _, err := f.CS.CoreV1().Pods("kube-system").Create(ctx, p, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
		}

		c := &CalicoCheck{d: d}
		if c.tryRestartCalicoPod(ctx, nil, localFelix, calicoRestartOpts{
			kindLabel:          "route-stall",
			actionCounterLabel: "pod_delete",
			actionReason:       "census-fallback-0peer",
		}) {
			t.Fatal("expected abort when fallback pod List finds 0 Ready peers")
		}
		if _, err := f.CS.CoreV1().Pods("kube-system").Get(ctx, localFelix.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("local calico-node pod must survive 0-peer abort: %v", err)
		}
	})

	t.Run("pod delete failure releases acquired cluster restart lease", func(t *testing.T) {
		d, f := gDeps(t)
		d.Cfg.NodeName = "node-a"
		localFelix := makeCalicoPod("kube-system", "calico-node-aaaaa", "node-a", "uid-local", true)
		readyPeer := makeCalicoPod("kube-system", "calico-node-bbbbb", "node-b", "uid-peer", true)
		for _, p := range []*corev1.Pod{localFelix, readyPeer} {
			if _, err := f.CS.CoreV1().Pods("kube-system").Create(ctx, p, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
		}
		f.CS.PrependReactor("delete", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "pods"}, localFelix.Name, nil)
		})

		c := &CalicoCheck{d: d}
		if c.tryRestartCalicoPod(ctx, nil, localFelix, calicoRestartOpts{
			kindLabel:          "route-stall",
			actionCounterLabel: "pod_delete",
			actionReason:       "delete-fail-releases-lease",
		}) {
			t.Fatal("expected tryRestartCalicoPod to return false on Delete error")
		}
		lease, err := f.CS.CoordinationV1().Leases(calicoRestartLeaseNamespace).Get(ctx, calicoRestartLeaseName, metav1.GetOptions{})
		if err != nil {
			t.Fatalf("expected lease object to exist: %v", err)
		}
		if lease.Spec.HolderIdentity != nil && *lease.Spec.HolderIdentity != "" {
			t.Fatalf("expected HolderIdentity cleared after Delete failure, got %q", *lease.Spec.HolderIdentity)
		}
	})
}
