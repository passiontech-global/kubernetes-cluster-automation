package rollout

import (
	json "encoding/json/v2"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func zoneWorkerNode(name, zone string, ready, unschedulable bool) *corev1.Node {
	status := corev1.ConditionFalse
	if ready {
		status = corev1.ConditionTrue
	}
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: map[string]string{corev1.LabelTopologyZone: zone},
		},
		Spec: corev1.NodeSpec{Unschedulable: unschedulable},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: status}},
		},
	}
}

func TestTopologySpreadZoneDeadlockRelaxAndAutoRestore(t *testing.T) {
	topologyZoneDeadlockGauge.Reset()
	now := time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)
	isCtrl := true

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					TopologySpreadConstraints: []corev1.TopologySpreadConstraint{{
						TopologyKey:       corev1.LabelTopologyZone,
						WhenUnsatisfiable: corev1.DoNotSchedule,
						MaxSkew:           1,
					}},
				},
			},
		},
	}
	dbDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "db-proxy"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"cnpg.io/cluster": "pg-main"}},
				Spec: corev1.PodSpec{
					TopologySpreadConstraints: []corev1.TopologySpreadConstraint{{
						TopologyKey:       corev1.LabelTopologyZone,
						WhenUnsatisfiable: corev1.DoNotSchedule,
						MaxSkew:           1,
					}},
				},
			},
		},
	}
	rsAPI := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "api-rs",
			OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "api", Controller: &isCtrl}},
		},
	}
	rsDB := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "db-rs",
			OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "db-proxy", Controller: &isCtrl}},
		},
	}
	pendingPod := func(name, rsName string) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps", Name: name,
				OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: rsName, Controller: &isCtrl}},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodPending,
				Conditions: []corev1.PodCondition{{
					Type:               corev1.PodScheduled,
					Status:             corev1.ConditionFalse,
					Message:            "0/4 nodes are available: 4 node(s) didn't match pod topology spread constraints.",
					LastTransitionTime: metav1.NewTime(now.Add(-15 * time.Minute)),
				}},
			},
		}
	}

	nA := zoneWorkerNode("worker-a", "az-a", true, false)
	nB := zoneWorkerNode("worker-b", "az-b", false, false) // dead zone (NotReady)!

	cs := fake.NewSimpleClientset(nA, nB, dep, dbDep, rsAPI, rsDB,
		pendingPod("api-pod", "api-rs"), pendingPod("db-pod", "db-rs"))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Now = func() time.Time { return now }
	chk := NewTopologySpreadZoneDeadlockCheck(p).(*topologySpreadZoneDeadlockCheck)

	// Sweep 1 (T=0): zone dead window starts, NOT relaxed yet (<10m).
	res1 := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if !res1.Pass {
		t.Fatalf("expected Pass before 10m dead-zone window, got %+v", res1)
	}

	// Sweep 2 (T+10m): dead zone >=10m -> metric=1, stateless Deployment api relaxed, DB quorum db-proxy untouched!
	now = now.Add(10 * time.Minute)
	res2 := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if res2.Pass {
		t.Fatalf("expected failure once dead zone + pending pods >=10m")
	}
	if v := ptestutil.ToFloat64(topologyZoneDeadlockGauge.WithLabelValues("apps", "api", "az-b")); v != 1 {
		t.Fatalf("expected topology deadlock gauge=1, got %v", v)
	}
	gotAPI, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), "api", metav1.GetOptions{})
	if gotAPI.Spec.Template.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable != corev1.ScheduleAnyway {
		t.Fatalf("expected api constraint relaxed to ScheduleAnyway, got %s", gotAPI.Spec.Template.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable)
	}
	if gotAPI.Annotations[kube.AnnoTopologyRelaxedBy] == "" {
		t.Fatalf("expected AnnoTopologyRelaxedBy stamped on Deployment api")
	}
	gotDB, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), "db-proxy", metav1.GetOptions{})
	if gotDB.Spec.Template.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable != corev1.DoNotSchedule {
		t.Fatalf("DB quorum Deployment db-proxy must remain DoNotSchedule")
	}

	// Zone az-b recovers -> wait 10m -> DoNotSchedule restored and annotation removed!
	nB.Spec.Unschedulable = false
	nB.Status.Conditions[0].Status = corev1.ConditionTrue
	_, _ = cs.CoreV1().Nodes().Update(t.Context(), nB, metav1.UpdateOptions{})
	p.InvalidateNodes(t.Context())
	p.InvalidateDeployments(t.Context())
	now = now.Add(5 * time.Minute)
	_ = probetest.Drive(t, t.Context(), chk.Deps, chk) // first healthy sweep starts 10m restore timer

	// Still ScheduleAnyway before 10m healthy window elapses.
	gotAPI, _ = cs.AppsV1().Deployments("apps").Get(t.Context(), "api", metav1.GetOptions{})
	if gotAPI.Spec.Template.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable != corev1.ScheduleAnyway {
		t.Fatalf("expected ScheduleAnyway until 10m healthy window completes")
	}

	now = now.Add(30 * time.Minute) // clear 30m patch cooldown + >=10m healthy zone window
	p.InvalidateDeployments(t.Context())
	resRestore := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if !resRestore.Pass {
		t.Fatalf("expected Pass after zone recovery, got %+v", resRestore)
	}
	gotAPI, _ = cs.AppsV1().Deployments("apps").Get(t.Context(), "api", metav1.GetOptions{})
	if gotAPI.Spec.Template.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable != corev1.DoNotSchedule {
		t.Fatalf("expected api restored to DoNotSchedule, got %s", gotAPI.Spec.Template.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable)
	}
	if _, ok := gotAPI.Annotations[kube.AnnoTopologyRelaxedBy]; ok {
		t.Fatalf("expected AnnoTopologyRelaxedBy deleted after restore")
	}
}

func TestTopologySpreadRelaxRecordsAnnoPatchInOverlay(t *testing.T) {
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api-ov", UID: "dep-ov-uid"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					TopologySpreadConstraints: []corev1.TopologySpreadConstraint{{
						MaxSkew:           1,
						TopologyKey:       topologyZoneKey,
						WhenUnsatisfiable: corev1.DoNotSchedule,
					}},
				},
			},
		},
	}
	cs := fake.NewSimpleClientset(dep)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	chk := &topologySpreadZoneDeadlockCheck{Deps: d}
	sctx := probetest.SweepCtx(t.Context(), d)
	var rep probefw.SweepReport

	chk.relaxDeployment(sctx, logr.Discard(), &rep, dep, []string{"az-b"}, time.Now())
	if got := kube.EffectiveAnno(sctx, dep, kube.AnnoTopologyRelaxedBy); got == "" {
		t.Fatal("relaxDeployment must record AnnoTopologyRelaxedBy in sweep overlay")
	}
}

func TestTopologySpreadRetainsRecordedDeadZoneWhenScaledToZeroAndTruncatesEvent(t *testing.T) {
	topologyZoneDeadlockGauge.Reset()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	isCtrl := true

	longName := "very-long-deployment-name-" + "abcdefghijabcdefghijabcdefghijabcdefghijabcdefghij" +
		"abcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghij" +
		"abcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghij"

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: longName},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					TopologySpreadConstraints: []corev1.TopologySpreadConstraint{{
						TopologyKey:       corev1.LabelTopologyZone,
						WhenUnsatisfiable: corev1.DoNotSchedule,
						MaxSkew:           1,
					}},
				},
			},
		},
	}
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: longName + "-rs",
			OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: longName, Controller: &isCtrl}},
		},
	}
	pend := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "pend-0",
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: rs.Name, Controller: &isCtrl}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			Conditions: []corev1.PodCondition{{
				Type:               corev1.PodScheduled,
				Status:             corev1.ConditionFalse,
				Message:            "0/2 nodes are available: 2 node(s) didn't match pod topology spread constraints.",
				LastTransitionTime: metav1.NewTime(now.Add(-15 * time.Minute)),
			}},
		},
	}

	nA := zoneWorkerNode("worker-a", "az-a", true, false)
	nB := zoneWorkerNode("worker-b", "az-b", false, false) // dead zone

	cs := fake.NewSimpleClientset(nA, nB, dep, rs, pend)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Now = func() time.Time { return now }
	chk := NewTopologySpreadZoneDeadlockCheck(p).(*topologySpreadZoneDeadlockCheck)

	// Sweep 1 + Sweep 2 (+10m): dead zone az-b confirmed -> Deployment relaxed & Event emitted.
	_ = probetest.Drive(t, t.Context(), chk.Deps, chk)
	now = now.Add(10 * time.Minute)
	res2 := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if res2.Pass {
		t.Fatal("expected dead zone failure after 10m")
	}
	gotDep, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), longName, metav1.GetOptions{})
	if gotDep.Spec.Template.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable != corev1.ScheduleAnyway {
		t.Fatalf("expected ScheduleAnyway after relax, got %s", gotDep.Spec.Template.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable)
	}
	evs, _ := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if len(evs.Items) != 1 || len(evs.Items[0].Name) > 253 {
		t.Fatalf("expected 1 truncated <=253 char event, got count=%d", len(evs.Items))
	}

	// Delete worker-b completely (scale down dead zone to 0 nodes): az-b must
	// remain in knownZones via recordedZones so DoNotSchedule is NOT restored!
	_ = cs.CoreV1().Nodes().Delete(t.Context(), "worker-b", metav1.DeleteOptions{})
	p.InvalidateNodes(t.Context())
	p.InvalidateDeployments(t.Context())
	for range 3 {
		now = now.Add(15 * time.Minute)
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)
	}
	gotDep, _ = cs.AppsV1().Deployments("apps").Get(t.Context(), longName, metav1.GetOptions{})
	if gotDep.Spec.Template.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable != corev1.ScheduleAnyway {
		t.Fatalf("prematurely restored DoNotSchedule while dead zone az-b had 0 nodes")
	}

	// Add a Ready uncordoned worker back in az-b -> after 10m healthy window, restore!
	_, _ = cs.CoreV1().Nodes().Create(t.Context(), zoneWorkerNode("worker-b2", "az-b", true, false), metav1.CreateOptions{})
	p.InvalidateNodes(t.Context())
	now = now.Add(5 * time.Minute)
	_ = probetest.Drive(t, t.Context(), chk.Deps, chk)
	now = now.Add(30 * time.Minute)
	p.InvalidateDeployments(t.Context())
	resRestore := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if !resRestore.Pass {
		t.Fatalf("expected Pass once az-b recovered, got %+v", resRestore)
	}
	gotDep, _ = cs.AppsV1().Deployments("apps").Get(t.Context(), longName, metav1.GetOptions{})
	if gotDep.Spec.Template.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable != corev1.DoNotSchedule {
		t.Fatalf("expected DoNotSchedule restored once az-b recovered, got %s", gotDep.Spec.Template.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable)
	}
}

func TestTopologySpreadPersistsKnownZoneWhenKarpenterDeletesDeadAZBefore10m(t *testing.T) {
	topologyZoneDeadlockGauge.Reset()
	t.Cleanup(topologyZoneDeadlockGauge.Reset)
	t.Setenv("NODE_AUTOMATION_TOPOLOGY_ZONE_RELAX_ENABLED", "true")

	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	nA := zoneWorkerNode("worker-a", "az-a", true, false)
	nB := zoneWorkerNode("worker-b", "az-b", false, false) // az-b is dead at T=0

	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api", UID: "dep-uid"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					TopologySpreadConstraints: []corev1.TopologySpreadConstraint{{
						MaxSkew:           1,
						TopologyKey:       corev1.LabelTopologyZone,
						WhenUnsatisfiable: corev1.DoNotSchedule,
					}},
				},
			},
		},
	}
	rs := &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "api-rs", UID: "rs-uid",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "Deployment", Name: "api", UID: "dep-uid", Controller: ptr.To(true),
			}},
		},
	}
	pend := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "api-rs-pend", UID: "pod-uid",
			CreationTimestamp: metav1.NewTime(now.Add(-15 * time.Minute)),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "api-rs", UID: "rs-uid", Controller: ptr.To(true),
			}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			Conditions: []corev1.PodCondition{{
				Type:               corev1.PodScheduled,
				Status:             corev1.ConditionFalse,
				Message:            "0/1 nodes are available: 1 node(s) didn't match pod topology spread constraints.",
				LastTransitionTime: metav1.NewTime(now.Add(-15 * time.Minute)),
			}},
		},
	}

	cs := fake.NewSimpleClientset(nA, nB, dep, rs, pend)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Now = func() time.Time { return now }
	chk := NewTopologySpreadZoneDeadlockCheck(p).(*topologySpreadZoneDeadlockCheck)

	// Sweep 1 at T=0: observes az-b as known & dead.
	_ = probetest.Drive(t, t.Context(), chk.Deps, chk)

	// Karpenter deletes all nodes in az-b at T=3m (BEFORE the 10m deadlock window!).
	_ = cs.CoreV1().Nodes().Delete(t.Context(), "worker-b", metav1.DeleteOptions{})
	p.InvalidateNodes(t.Context())

	// Sweep 2 at T=11m: az-b must still be remembered in knownZones so deadlock is detected & relaxed!
	now = now.Add(11 * time.Minute)
	res := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if res.Pass || !strings.Contains(res.Why, "az-b") {
		t.Fatalf("expected az-b deadlock detected despite node deletion before 10m, got %+v", res)
	}
	gotDep, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), "api", metav1.GetOptions{})
	if gotDep.Spec.Template.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable != corev1.ScheduleAnyway {
		t.Fatalf("expected Deployment relaxed to ScheduleAnyway, got %s",
			gotDep.Spec.Template.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable)
	}
}

// Even if NODE_AUTOMATION_TOPOLOGY_ZONE_RELAX_ENABLED is flipped to false after
// a workload was already relaxed, restoreRelaxedWorkloads still restores
// DoNotSchedule once all zones are persistently healthy.
func TestTopologySpreadRestoresEvenWhenRelaxDisabled(t *testing.T) {
	topologyZoneDeadlockGauge.Reset()
	t.Cleanup(topologyZoneDeadlockGauge.Reset)
	t.Setenv("NODE_AUTOMATION_TOPOLOGY_ZONE_RELAX_ENABLED", "false")

	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	nA := zoneWorkerNode("worker-a", "az-a", true, false)
	nB := zoneWorkerNode("worker-b", "az-b", true, false)

	_, rec, ok := relaxZoneConstraintsPatch([]corev1.TopologySpreadConstraint{{
		MaxSkew:           1,
		TopologyKey:       corev1.LabelTopologyZone,
		WhenUnsatisfiable: corev1.DoNotSchedule,
		MinDomains:        ptr.To(int32(2)),
	}}, []string{"az-b"})
	if !ok {
		t.Fatal("failed to build relax record")
	}
	recBytes, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "apps",
			Name:        "api",
			UID:         "dep-uid",
			Annotations: map[string]string{kube.AnnoTopologyRelaxedBy: string(recBytes)},
		},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					TopologySpreadConstraints: []corev1.TopologySpreadConstraint{{
						MaxSkew:           1,
						TopologyKey:       corev1.LabelTopologyZone,
						WhenUnsatisfiable: corev1.ScheduleAnyway,
					}},
				},
			},
		},
	}

	cs := fake.NewSimpleClientset(nA, nB, dep)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Now = func() time.Time { return now }
	chk := NewTopologySpreadZoneDeadlockCheck(p).(*topologySpreadZoneDeadlockCheck)

	// Sweep 1 starts the 10m healthy restore timer; sweep 2 past 10m restores.
	_ = probetest.Drive(t, t.Context(), chk.Deps, chk)
	now = now.Add(11 * time.Minute)
	res := probetest.Drive(t, t.Context(), chk.Deps, chk)
	if !res.Pass {
		t.Fatalf("expected Pass after restore, got %+v", res)
	}
	gotDep, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), "api", metav1.GetOptions{})
	if gotDep.Spec.Template.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable != corev1.DoNotSchedule {
		t.Fatalf("expected DoNotSchedule restored even with relaxEnabled=false, got %s",
			gotDep.Spec.Template.Spec.TopologySpreadConstraints[0].WhenUnsatisfiable)
	}
	if _, ok := gotDep.Annotations[kube.AnnoTopologyRelaxedBy]; ok {
		t.Fatal("expected AnnoTopologyRelaxedBy removed after restore")
	}
}
