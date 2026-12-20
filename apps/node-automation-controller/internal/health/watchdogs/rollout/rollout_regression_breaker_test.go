package rollout

import (
	json "encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

func rrDeployment(ns, name, uid string, gen int64, image string, lbls, annos map[string]string) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   ns,
			Name:        name,
			UID:         types.UID(uid),
			Generation:  gen,
			Labels:      lbls,
			Annotations: annos,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(3)),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: lbls},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "app", Image: image}},
				},
			},
		},
	}
}

func rrReplicaSet(ns, name, uid string, dep *appsv1.Deployment, rev string, replicas, ready int32, created time.Time) *appsv1.ReplicaSet {
	return &appsv1.ReplicaSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			UID:               types.UID(uid),
			CreationTimestamp: metav1.NewTime(created),
			Annotations:       map[string]string{"deployment.kubernetes.io/revision": rev},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "Deployment",
				Name:       dep.Name,
				UID:        dep.UID,
				Controller: ptr.To(true),
			}},
		},
		Spec: appsv1.ReplicaSetSpec{Replicas: ptr.To(replicas)},
		Status: appsv1.ReplicaSetStatus{
			Replicas:      replicas,
			ReadyReplicas: ready,
		},
	}
}

func rrPod(ns, name, uid string, rs *appsv1.ReplicaSet, cs corev1.ContainerStatus) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID(uid),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       rs.Name,
				UID:        rs.UID,
				Controller: ptr.To(true),
			}},
		},
		Status: corev1.PodStatus{
			Phase:             corev1.PodRunning,
			ContainerStatuses: []corev1.ContainerStatus{cs},
		},
	}
}

func TestRolloutRegressionBreakerObserveAndThresholds(t *testing.T) {
	t.Setenv(envRolloutRegressionPauseEnabled, "false")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	// Case 1: CrashLoopBackOff restarts>=2 on 2 pods -> detected, observe-only (not paused, pods not deleted).
	depCrash := rrDeployment("apps", "web-crash", "dep-crash", 2, "repo/web:v2", nil, nil)
	rsOld := rrReplicaSet("apps", "web-crash-v1", "rs-old", depCrash, "1", 2, 2, base.Add(-2*time.Hour))
	rsNew := rrReplicaSet("apps", "web-crash-v2", "rs-new", depCrash, "2", 2, 0, base.Add(-5*time.Minute))
	p1 := rrPod("apps", "web-crash-v2-a", "p1", rsNew, corev1.ContainerStatus{
		Name: "app", RestartCount: 2,
		State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
	})
	p2 := rrPod("apps", "web-crash-v2-b", "p2", rsNew, corev1.ContainerStatus{
		Name: "app", RestartCount: 3,
		State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
	})

	// Case 2: Single-replica OOMKilled (100% of 1 replica) -> detected.
	depSingle := rrDeployment("apps", "worker-oom", "dep-oom", 1, "repo/w:v2", nil, nil)
	depSingle.Spec.Replicas = ptr.To(int32(1))
	rsSingleOld := rrReplicaSet("apps", "worker-oom-v1", "rs-s1", depSingle, "1", 1, 1, base.Add(-time.Hour))
	rsSingleNew := rrReplicaSet("apps", "worker-oom-v2", "rs-s2", depSingle, "2", 1, 0, base.Add(-3*time.Minute))
	pOOM := rrPod("apps", "worker-oom-v2-a", "p-oom", rsSingleNew, corev1.ContainerStatus{
		Name: "app",
		LastTerminationState: corev1.ContainerState{
			Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled"},
		},
	})

	// Case 3: CreateContainerConfigError + manifest unknown -> detected.
	depCfg := rrDeployment("apps", "cfg-err", "dep-cfg", 1, "repo/c:v2", nil, nil)
	rsCfgOld := rrReplicaSet("apps", "cfg-err-v1", "rs-c1", depCfg, "1", 1, 1, base.Add(-time.Hour))
	rsCfgNew := rrReplicaSet("apps", "cfg-err-v2", "rs-c2", depCfg, "2", 2, 0, base.Add(-2*time.Minute))
	pCfg1 := rrPod("apps", "cfg-err-v2-a", "pc1", rsCfgNew, corev1.ContainerStatus{
		Name: "app", State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CreateContainerConfigError"}},
	})
	pCfg2 := rrPod("apps", "cfg-err-v2-b", "pc2", rsCfgNew, corev1.ContainerStatus{
		Name: "app", State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ImagePullBackOff", Message: "rpc error: manifest unknown"}},
	})

	// Negative Case A: RS age > 15m -> ignored.
	depOldRS := rrDeployment("apps", "stale-roll", "dep-stale", 1, "repo/s:v2", nil, nil)
	rsStaleOld := rrReplicaSet("apps", "stale-v1", "rs-st1", depOldRS, "1", 1, 1, base.Add(-2*time.Hour))
	rsStaleNew := rrReplicaSet("apps", "stale-v2", "rs-st2", depOldRS, "2", 2, 0, base.Add(-20*time.Minute))
	pSt1 := rrPod("apps", "stale-v2-a", "pst1", rsStaleNew, corev1.ContainerStatus{
		Name: "app", RestartCount: 4, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
	})
	pSt2 := rrPod("apps", "stale-v2-b", "pst2", rsStaleNew, corev1.ContainerStatus{
		Name: "app", RestartCount: 4, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
	})

	// Negative Case B: CrashLoop restarts < 2 -> ignored.
	depLowR := rrDeployment("apps", "low-restart", "dep-low", 1, "repo/l:v2", nil, nil)
	rsLowOld := rrReplicaSet("apps", "low-v1", "rs-l1", depLowR, "1", 1, 1, base.Add(-time.Hour))
	rsLowNew := rrReplicaSet("apps", "low-v2", "rs-l2", depLowR, "2", 2, 0, base.Add(-2*time.Minute))
	pLow1 := rrPod("apps", "low-v2-a", "pl1", rsLowNew, corev1.ContainerStatus{
		Name: "app", RestartCount: 1, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
	})
	pLow2 := rrPod("apps", "low-v2-b", "pl2", rsLowNew, corev1.ContainerStatus{
		Name: "app", RestartCount: 1, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
	})

	// Negative Case C: Older RS has 0 readyReplicas -> ignored.
	depNoOldReady := rrDeployment("apps", "no-old-ready", "dep-nor", 1, "repo/n:v2", nil, nil)
	rsNorOld := rrReplicaSet("apps", "nor-v1", "rs-n1", depNoOldReady, "1", 1, 0, base.Add(-time.Hour))
	rsNorNew := rrReplicaSet("apps", "nor-v2", "rs-n2", depNoOldReady, "2", 2, 0, base.Add(-2*time.Minute))
	pNor1 := rrPod("apps", "nor-v2-a", "pn1", rsNorNew, corev1.ContainerStatus{
		Name: "app", RestartCount: 3, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
	})
	pNor2 := rrPod("apps", "nor-v2-b", "pn2", rsNorNew, corev1.ContainerStatus{
		Name: "app", RestartCount: 3, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
	})

	cs := fake.NewSimpleClientset(
		depCrash, rsOld, rsNew, p1, p2,
		depSingle, rsSingleOld, rsSingleNew, pOOM,
		depCfg, rsCfgOld, rsCfgNew, pCfg1, pCfg2,
		depOldRS, rsStaleOld, rsStaleNew, pSt1, pSt2,
		depLowR, rsLowOld, rsLowNew, pLow1, pLow2,
		depNoOldReady, rsNorOld, rsNorNew, pNor1, pNor2,
	)

	var mu sync.Mutex
	var escalations []heal.EscalationEvent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if err := json.UnmarshalRead(r.Body, &ev); err == nil {
			mu.Lock()
			escalations = append(escalations, ev)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	pol := heal.NewPolicy()
	if err := pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: srv.URL, Now: func() time.Time { return base }}); err != nil {
		t.Fatalf("configure escalation: %v", err)
	}
	defer pol.ShutdownEscalation(t.Context())

	deletedPods := 0
	cs.PrependReactor("delete", "pods", func(action ktesting.Action) (bool, runtime.Object, error) {
		deletedPods++
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Policy = pol
	probetest.FreezeNow(p, base)
	chk := NewRolloutRegressionBreaker(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected failure verdict without infra error, got %+v", res)
	}
	for _, want := range []string{"apps/web-crash", "apps/worker-oom", "apps/cfg-err"} {
		if !strings.Contains(res.Why, want) {
			t.Fatalf("expected %q in Why=%q", want, res.Why)
		}
	}
	for _, unwanted := range []string{"stale-roll", "low-restart", "no-old-ready"} {
		if strings.Contains(res.Why, unwanted) {
			t.Fatalf("unexpected %q in Why=%q", unwanted, res.Why)
		}
	}
	if deletedPods != 0 {
		t.Fatalf("must NEVER delete CrashLoop pods, got %d deletes", deletedPods)
	}
	gotDep, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), "web-crash", metav1.GetOptions{})
	if gotDep.Spec.Paused {
		t.Fatal("observe-only mode must NOT pause Deployment")
	}
	if m := probetest.FindMetric(t, "node_automation_rollout_regression_breaker", map[string]string{
		"namespace": "apps", "name": "web-crash", "reason": "crash_loop",
	}); m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("expected gauge=1 for apps/web-crash, got %v", m)
	}
	pol.ShutdownEscalation(t.Context())
	mu.Lock()
	escCount := len(escalations)
	mu.Unlock()
	if escCount < 3 {
		t.Fatalf("expected >=3 escalations, got %d", escCount)
	}
}

func TestRolloutRegressionBreakerPauseGuardrailsAndAutoUnpause(t *testing.T) {
	t.Setenv(envRolloutRegressionPauseEnabled, "true")
	base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	// Eligible workload.
	dep := rrDeployment("apps", "api", "dep-api", 2, "repo/api:v2", nil, nil)
	rs1 := rrReplicaSet("apps", "api-v1", "rs-1", dep, "1", 2, 2, base.Add(-time.Hour))
	rs2 := rrReplicaSet("apps", "api-v2", "rs-2", dep, "2", 2, 0, base.Add(-3*time.Minute))
	pa := rrPod("apps", "api-v2-a", "pa", rs2, corev1.ContainerStatus{
		Name: "app", RestartCount: 3, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
	})
	pb := rrPod("apps", "api-v2-b", "pb", rs2, corev1.ContainerStatus{
		Name: "app", RestartCount: 2, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
	})

	// Protected workloads: kube-system, node-ops, CNI, DBQuorumLabels.
	depKube := rrDeployment("kube-system", "dns", "dep-ks", 1, "repo/dns:v2", nil, map[string]string{kube.AnnoAutoPauseBadRollout: "true"})
	rsKube1 := rrReplicaSet("kube-system", "dns-v1", "rs-k1", depKube, "1", 1, 1, base.Add(-time.Hour))
	rsKube2 := rrReplicaSet("kube-system", "dns-v2", "rs-k2", depKube, "2", 1, 0, base.Add(-2*time.Minute))
	pk := rrPod("kube-system", "dns-v2-a", "pk", rsKube2, corev1.ContainerStatus{
		Name: "app", RestartCount: 3, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
	})

	depNodeOps := rrDeployment("node-ops", "ctrl", "dep-no", 1, "repo/ctrl:v2", nil, nil)
	rsNO1 := rrReplicaSet("node-ops", "ctrl-v1", "rs-no1", depNodeOps, "1", 1, 1, base.Add(-time.Hour))
	rsNO2 := rrReplicaSet("node-ops", "ctrl-v2", "rs-no2", depNodeOps, "2", 1, 0, base.Add(-2*time.Minute))
	pno := rrPod("node-ops", "ctrl-v2-a", "pno", rsNO2, corev1.ContainerStatus{
		Name: "app", RestartCount: 3, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
	})

	depCNI := rrDeployment("custom-ns", "cni-agent", "dep-cni", 1, "repo/cni:v2", map[string]string{"k8s-app": "cilium"}, nil)
	rsCni1 := rrReplicaSet("custom-ns", "cni-v1", "rs-cn1", depCNI, "1", 1, 1, base.Add(-time.Hour))
	rsCni2 := rrReplicaSet("custom-ns", "cni-v2", "rs-cn2", depCNI, "2", 1, 0, base.Add(-2*time.Minute))
	pcni := rrPod("custom-ns", "cni-v2-a", "pcni", rsCni2, corev1.ContainerStatus{
		Name: "app", RestartCount: 3, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
	})

	depDB := rrDeployment("apps", "pg-db", "dep-db", 1, "repo/pg:v2", map[string]string{kube.DBQuorumLabels[0]: "pg-main"}, nil)
	rsDB1 := rrReplicaSet("apps", "pg-v1", "rs-db1", depDB, "1", 1, 1, base.Add(-time.Hour))
	rsDB2 := rrReplicaSet("apps", "pg-v2", "rs-db2", depDB, "2", 1, 0, base.Add(-2*time.Minute))
	pdb := rrPod("apps", "pg-v2-a", "pdb", rsDB2, corev1.ContainerStatus{
		Name: "app", RestartCount: 3, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
	})

	// Explicit opt-out workload.
	depOptOut := rrDeployment("apps", "optout", "dep-oo", 1, "repo/oo:v2", nil, map[string]string{kube.AnnoAutoPauseBadRollout: "false"})
	rsOO1 := rrReplicaSet("apps", "oo-v1", "rs-oo1", depOptOut, "1", 1, 1, base.Add(-time.Hour))
	rsOO2 := rrReplicaSet("apps", "oo-v2", "rs-oo2", depOptOut, "2", 1, 0, base.Add(-2*time.Minute))
	poo := rrPod("apps", "oo-v2-a", "poo", rsOO2, corev1.ContainerStatus{
		Name: "app", RestartCount: 3, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
	})

	cs := fake.NewSimpleClientset(
		dep, rs1, rs2, pa, pb,
		depKube, rsKube1, rsKube2, pk,
		depNodeOps, rsNO1, rsNO2, pno,
		depCNI, rsCni1, rsCni2, pcni,
		depDB, rsDB1, rsDB2, pdb,
		depOptOut, rsOO1, rsOO2, poo,
	)

	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Policy = heal.NewPolicy()
	probetest.FreezeNow(p, base)
	chk := NewRolloutRegressionBreaker(p)

	_ = probetest.Drive(t, t.Context(), p, chk)

	gotAPI, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), "api", metav1.GetOptions{})
	if !gotAPI.Spec.Paused {
		t.Fatal("expected apps/api to be paused")
	}
	if gotAPI.Annotations[kube.AnnoRolloutRegressionPausedRev] != "2" {
		t.Fatalf("expected paused-rev=2, got %q", gotAPI.Annotations[kube.AnnoRolloutRegressionPausedRev])
	}

	for _, check := range []struct{ ns, name string }{
		{"kube-system", "dns"}, {"node-ops", "ctrl"}, {"custom-ns", "cni-agent"}, {"apps", "pg-db"}, {"apps", "optout"},
	} {
		d, _ := cs.AppsV1().Deployments(check.ns).Get(t.Context(), check.name, metav1.GetOptions{})
		if d.Spec.Paused {
			t.Fatalf("protected/opted-out deployment %s/%s must NEVER be paused", check.ns, check.name)
		}
	}

	// Simulate Kubernetes incrementing Generation to 3 due to spec.paused=true patch (same template).
	gotAPI.Generation = 3
	if _, err := cs.AppsV1().Deployments("apps").Update(t.Context(), gotAPI, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	probetest.FreezeNow(p, base.Add(time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	gotAPI, _ = cs.AppsV1().Deployments("apps").Get(t.Context(), "api", metav1.GetOptions{})
	if !gotAPI.Spec.Paused {
		t.Fatal("must NOT auto-unpause when generation bumped without pod template change")
	}

	// Now simulate updated pod template without generation bump -> must NOT unpause.
	gotAPI.Spec.Template.Spec.Containers[0].Image = "repo/api:v3"
	if _, err := cs.AppsV1().Deployments("apps").Update(t.Context(), gotAPI, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	probetest.FreezeNow(p, base.Add(2*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	gotAPI, _ = cs.AppsV1().Deployments("apps").Get(t.Context(), "api", metav1.GetOptions{})
	if !gotAPI.Spec.Paused {
		t.Fatal("must NOT auto-unpause when pod template changed without generation bump")
	}

	// Now bump generation -> MUST auto-unpause and clear stamps.
	gotAPI.Generation = 4
	if _, err := cs.AppsV1().Deployments("apps").Update(t.Context(), gotAPI, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	probetest.FreezeNow(p, base.Add(3*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	gotAPI, _ = cs.AppsV1().Deployments("apps").Get(t.Context(), "api", metav1.GetOptions{})
	if gotAPI.Spec.Paused {
		t.Fatal("expected auto-unpause when generation > pausedGen AND template changed")
	}
	if gotAPI.Annotations[kube.AnnoRolloutRegressionPausedRev] != "" {
		t.Fatalf("expected paused annotations cleared, got %v", gotAPI.Annotations)
	}
}

func TestRolloutRegressionBreakerAnnotationOptInDryRunAndMaintHold(t *testing.T) {
	t.Setenv(envRolloutRegressionPauseEnabled, "false")
	base := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)

	dep := rrDeployment("apps", "opted", "dep-opted", 1, "repo/o:v2", nil, map[string]string{
		kube.AnnoAutoPauseBadRollout: "true",
	})
	rs1 := rrReplicaSet("apps", "opted-v1", "rs-1", dep, "1", 2, 2, base.Add(-time.Hour))
	rs2 := rrReplicaSet("apps", "opted-v2", "rs-2", dep, "2", 2, 0, base.Add(-4*time.Minute))
	pa := rrPod("apps", "opted-v2-a", "pa", rs2, corev1.ContainerStatus{
		Name: "app", RestartCount: 2, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
	})
	pb := rrPod("apps", "opted-v2-b", "pb", rs2, corev1.ContainerStatus{
		Name: "app", RestartCount: 2, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
	})

	// Dry-run suppresses patch.
	csDry := fake.NewSimpleClientset(dep, rs1, rs2, pa, pb)
	pDry := probetest.NewDeps(csDry, probetest.OpDyn())
	pDry.Policy = heal.NewPolicy()
	pDry.Policy.ConfigureDryRun(true, nil)
	probetest.FreezeNow(pDry, base)
	chkDry := NewRolloutRegressionBreaker(pDry)
	_ = probetest.Drive(t, t.Context(), pDry, chkDry)
	gotDry, _ := csDry.AppsV1().Deployments("apps").Get(t.Context(), "opted", metav1.GetOptions{})
	if gotDry.Spec.Paused {
		t.Fatal("dry-run must NOT pause Deployment")
	}

	// Active maintenance hold suppresses patch; clearing hold allows annotation opt-in pause.
	cordoned := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w1"},
		Spec: corev1.NodeSpec{
			Unschedulable: true,
			Taints: []corev1.Taint{{
				Key:       kube.UnschedulableTaintKey,
				Effect:    corev1.TaintEffectNoSchedule,
				TimeAdded: new(metav1.NewTime(base.Add(-5 * time.Minute))),
			}},
		},
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
	csLive := fake.NewSimpleClientset(dep.DeepCopy(), rs1.DeepCopy(), rs2.DeepCopy(), pa.DeepCopy(), pb.DeepCopy(), cordoned)
	pLive := probetest.NewDeps(csLive, probetest.OpDyn())
	pLive.Policy = heal.NewPolicy()
	probetest.FreezeNow(pLive, base)
	chkLive := NewRolloutRegressionBreaker(pLive)

	_ = probetest.Drive(t, t.Context(), pLive, chkLive)
	gotHeld, _ := csLive.AppsV1().Deployments("apps").Get(t.Context(), "opted", metav1.GetOptions{})
	if gotHeld.Spec.Paused {
		t.Fatal("maintenance hold must defer pause")
	}

	cordoned.Spec.Unschedulable = false
	cordoned.Spec.Taints = nil
	if _, err := csLive.CoreV1().Nodes().Update(t.Context(), cordoned, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	probetest.FreezeNow(pLive, base.Add(2*time.Minute))
	_ = probetest.Drive(t, t.Context(), pLive, chkLive)
	gotLive, _ := csLive.AppsV1().Deployments("apps").Get(t.Context(), "opted", metav1.GetOptions{})
	if !gotLive.Spec.Paused {
		t.Fatal("expected annotation opt-in to pause Deployment once maintenance hold cleared")
	}
}

func TestRolloutRegressionBreakerDeterministicTemplateHashWithMaps(t *testing.T) {
	t.Setenv(envRolloutRegressionPauseEnabled, "true")
	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	dep := rrDeployment("apps", "multi-map", "dep-mm", 2, "repo/mm:v2", nil, nil)
	dep.Spec.Template.Labels = map[string]string{
		"app":     "multi-map",
		"tier":    "backend",
		"version": "v2",
		"env":     "prod",
	}
	dep.Spec.Template.Annotations = map[string]string{
		"prometheus.io/scrape": "true",
		"prometheus.io/port":   "9090",
		"config-hash":          "abc123",
	}
	dep.Spec.Template.Spec.NodeSelector = map[string]string{
		"kubernetes.io/os":   "linux",
		"kubernetes.io/arch": "amd64",
		"node-pool":          "general",
	}
	dep.Spec.Template.Spec.Containers[0].Resources = corev1.ResourceRequirements{
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:              resource.MustParse("100m"),
			corev1.ResourceMemory:           resource.MustParse("128Mi"),
			corev1.ResourceEphemeralStorage: resource.MustParse("256Mi"),
		},
		Limits: corev1.ResourceList{
			corev1.ResourceCPU:              resource.MustParse("500m"),
			corev1.ResourceMemory:           resource.MustParse("512Mi"),
			corev1.ResourceEphemeralStorage: resource.MustParse("1Gi"),
		},
	}

	firstHash := rolloutTemplateHash(&dep.Spec.Template)
	if firstHash == "" {
		t.Fatal("rolloutTemplateHash returned empty hash")
	}
	for i := range 25 {
		if got := rolloutTemplateHash(&dep.Spec.Template); got != firstHash {
			t.Fatalf("iteration %d: rolloutTemplateHash non-deterministic: got %q, want %q", i, got, firstHash)
		}
	}

	rs1 := rrReplicaSet("apps", "mm-v1", "rs-1", dep, "1", 2, 2, base.Add(-time.Hour))
	rs2 := rrReplicaSet("apps", "mm-v2", "rs-2", dep, "2", 2, 0, base.Add(-3*time.Minute))
	pa := rrPod("apps", "mm-v2-a", "pa", rs2, corev1.ContainerStatus{
		Name: "app", RestartCount: 3, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
	})
	pb := rrPod("apps", "mm-v2-b", "pb", rs2, corev1.ContainerStatus{
		Name: "app", RestartCount: 3, State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
	})

	cs := fake.NewSimpleClientset(dep, rs1, rs2, pa, pb)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Policy = heal.NewPolicy()
	probetest.FreezeNow(p, base)
	chk := NewRolloutRegressionBreaker(p)

	_ = probetest.Drive(t, t.Context(), p, chk)
	gotDep, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), "multi-map", metav1.GetOptions{})
	if !gotDep.Spec.Paused {
		t.Fatal("expected multi-map Deployment to be paused")
	}

	// Simulate apiserver generation bump on spec.paused=true without template change.
	gotDep.Generation = 3
	if _, err := cs.AppsV1().Deployments("apps").Update(t.Context(), gotDep, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		probetest.FreezeNow(p, base.Add(time.Duration(i+1)*time.Minute))
		_ = probetest.Drive(t, t.Context(), p, chk)
		after, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), "multi-map", metav1.GetOptions{})
		if !after.Spec.Paused {
			t.Fatalf("sweep %d: Deployment spuriously auto-unpaused due to non-deterministic template hash", i+1)
		}
	}
}
