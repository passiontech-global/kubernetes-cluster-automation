package rollout

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func initHealPod(ns, name, ownerKind, ownerName string, since time.Time, ready bool, waitReason string) *corev1.Pod {
	condStatus := corev1.ConditionFalse
	phase := corev1.PodPending
	if ready {
		condStatus = corev1.ConditionTrue
		phase = corev1.PodRunning
	}
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			UID:               types.UID("uid-" + ns + "-" + name),
			CreationTimestamp: metav1.NewTime(since),
		},
		Spec: corev1.PodSpec{
			NodeName:       "w1",
			InitContainers: []corev1.Container{{Name: "init-db"}},
			Containers:     []corev1.Container{{Name: "app"}},
		},
		Status: corev1.PodStatus{
			Phase: phase,
			Conditions: []corev1.PodCondition{
				{Type: corev1.PodInitialized, Status: condStatus, LastTransitionTime: metav1.NewTime(since)},
				{Type: corev1.PodReady, Status: condStatus, LastTransitionTime: metav1.NewTime(since)},
			},
		},
	}
	if ownerKind != "" {
		ctrl := true
		p.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: "apps/v1",
			Kind:       ownerKind,
			Name:       ownerName,
			UID:        types.UID("owner-" + ownerName),
			Controller: &ctrl,
		}}
	}
	if waitReason != "" {
		p.Status.InitContainerStatuses = []corev1.ContainerStatus{{
			Name:  "init-db",
			State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: waitReason}},
		}}
	}
	return p
}

func rolloutEvictedPods(cs *fake.Clientset) []string {
	var out []string
	for _, a := range cs.Actions() {
		if a.GetVerb() == "create" && a.GetResource().Resource == "pods" && a.GetSubresource() == "eviction" {
			ev := a.(ktesting.CreateAction).GetObject().(*policyv1.Eviction)
			out = append(out, ev.Namespace+"/"+ev.Name)
		}
	}
	return out
}

func TestInitContainerWedgeAutoHealAndExclusions(t *testing.T) {
	now := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)

	t.Run("<15m is observe-only and >15m Init:CrashLoopBackOff evicts 1 pod with ReadySiblings>=1", func(t *testing.T) {
		initWedgeWedgedGauge.Reset()
		tooFresh := initHealPod("apps", "web-fresh", "ReplicaSet", "web-rs", now.Add(-14*time.Minute), false, "CrashLoopBackOff")
		sibFresh := initHealPod("apps", "web-sib-fresh", "ReplicaSet", "web-rs", now.Add(-time.Hour), true, "")
		csFresh := fake.NewSimpleClientset(tooFresh, sibFresh)
		chkFresh := NewInitContainerWedgeGuardCheck(probetest.NewDeps(csFresh, probetest.OpDyn())).(*initWedgeGuardCheck)
		if !chkFresh.evictEnabled {
			t.Fatal("init wedge auto-heal must default ON")
		}
		probetest.FreezeNow(chkFresh.Deps, now)
		_ = probetest.Drive(t, t.Context(), chkFresh.Deps, chkFresh)
		if evs := rolloutEvictedPods(csFresh); len(evs) != 0 {
			t.Fatalf("<15m must stay observe-only, evicted=%v", evs)
		}

		// >15m with ReadySiblings>=1 -> evicts 1 pod.
		wedged1 := initHealPod("apps", "web-wedged-0", "ReplicaSet", "web-rs", now.Add(-20*time.Minute), false, "CrashLoopBackOff")
		wedged2 := initHealPod("apps", "web-wedged-1", "ReplicaSet", "web-rs", now.Add(-18*time.Minute), false, "Init:Error")
		readySib := initHealPod("apps", "web-ready", "ReplicaSet", "web-rs", now.Add(-time.Hour), true, "")
		cs := fake.NewSimpleClientset(wedged1, wedged2, readySib)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		pol := heal.NewPolicy()
		pol.ConfigureBudget(5, time.Hour)
		pol.ConfigureTargetBreaker(3, time.Hour)
		d.Policy = pol
		chk := NewInitContainerWedgeGuardCheck(d).(*initWedgeGuardCheck)
		probetest.FreezeNow(chk.Deps, now)
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)
		if evs := rolloutEvictedPods(cs); len(evs) != 1 || evs[0] != "apps/web-wedged-0" {
			t.Fatalf("expected single eviction of oldest wedged pod apps/web-wedged-0, got %v", evs)
		}
	})

	t.Run("ReadySiblings == 0 blocked and ImagePull/ConfigError/unowned/system/kmc-* excluded", func(t *testing.T) {
		initWedgeWedgedGauge.Reset()
		sole := initHealPod("apps", "sole-wedged", "ReplicaSet", "sole-rs", now.Add(-25*time.Minute), false, "CrashLoopBackOff")

		imgPull := initHealPod("apps", "img-pull", "ReplicaSet", "rs-img", now.Add(-25*time.Minute), false, "ImagePullBackOff")
		imgSib := initHealPod("apps", "img-sib", "ReplicaSet", "rs-img", now.Add(-time.Hour), true, "")

		cfgErr := initHealPod("apps", "cfg-err", "ReplicaSet", "rs-cfg", now.Add(-25*time.Minute), false, "CreateContainerConfigError")
		cfgSib := initHealPod("apps", "cfg-sib", "ReplicaSet", "rs-cfg", now.Add(-time.Hour), true, "")

		unowned := initHealPod("apps", "bare-pod", "", "", now.Add(-25*time.Minute), false, "CrashLoopBackOff")

		var sysPods []runtime.Object
		for _, ns := range []string{"kube-system", "k0smotron", "capi-system", "kmc-foo"} {
			sysPods = append(sysPods,
				initHealPod(ns, "sys-wedged", "ReplicaSet", "rs-"+ns, now.Add(-25*time.Minute), false, "CrashLoopBackOff"),
				initHealPod(ns, "sys-ready", "ReplicaSet", "rs-"+ns, now.Add(-time.Hour), true, ""),
			)
		}

		objs := append([]runtime.Object{sole, imgPull, imgSib, cfgErr, cfgSib, unowned}, sysPods...)
		cs := fake.NewSimpleClientset(objs...)
		chk := NewInitContainerWedgeGuardCheck(probetest.NewDeps(cs, probetest.OpDyn())).(*initWedgeGuardCheck)
		probetest.FreezeNow(chk.Deps, now)

		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)
		if evs := rolloutEvictedPods(cs); len(evs) != 0 {
			t.Fatalf("expected 0 evictions for excluded/0-sibling pods, got %v", evs)
		}
	})

	t.Run("TargetBreaker trips and escalates, and d.Maintenance defers", func(t *testing.T) {
		initWedgeWedgedGauge.Reset()
		var mu sync.Mutex
		var escalations []heal.EscalationEvent
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer r.Body.Close()
			var ev heal.EscalationEvent
			if err := json.NewDecoder(r.Body).Decode(&ev); err == nil {
				mu.Lock()
				escalations = append(escalations, ev)
				mu.Unlock()
			}
			w.WriteHeader(http.StatusAccepted)
		}))
		defer srv.Close()

		wedged := initHealPod("apps", "web-wedged", "ReplicaSet", "web-rs", now.Add(-25*time.Minute), false, "CrashLoopBackOff")
		ready := initHealPod("apps", "web-ready", "ReplicaSet", "web-rs", now.Add(-time.Hour), true, "")

		// 1. Maintenance hold blocks eviction.
		kuredDS := &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "kube-system", Name: "kured",
				Annotations: map[string]string{nodecond.KuredLockAnno: `{"nodeID":""}`},
			},
		}
		csMaint := fake.NewSimpleClientset(wedged, ready, kuredDS)
		chkMaint := NewInitContainerWedgeGuardCheck(probetest.NewDeps(csMaint, probetest.OpDyn())).(*initWedgeGuardCheck)
		probetest.FreezeNow(chkMaint.Deps, now)
		_ = probetest.Drive(t, t.Context(), chkMaint.Deps, chkMaint)
		if evs := rolloutEvictedPods(csMaint); len(evs) != 0 {
			t.Fatalf("maintenance hold must block eviction, got %v", evs)
		}

		// 2. Open TargetBreaker trips and escalates to holmesgpt-bridge.
		csBrk := fake.NewSimpleClientset(wedged, ready)
		dBrk := probetest.NewDeps(csBrk, probetest.OpDyn())
		polBrk := heal.NewPolicy()
		polBrk.ConfigureBudget(10, time.Hour)
		polBrk.ConfigureTargetBreaker(1, time.Hour)
		polBrk.ConfigureEscalation(heal.EscalationConfig{WebhookURL: srv.URL, Cooldown: time.Millisecond})
		_, _ = polBrk.TryAcquireTarget(CheckNameInitContainerWedgeGuard, "apps/web-rs", now)
		dBrk.Policy = polBrk
		chkBrk := NewInitContainerWedgeGuardCheck(dBrk).(*initWedgeGuardCheck)
		probetest.FreezeNow(chkBrk.Deps, now)

		_ = probetest.Drive(t, t.Context(), chkBrk.Deps, chkBrk)
		if evs := rolloutEvictedPods(csBrk); len(evs) != 0 {
			t.Fatalf("open TargetBreaker must block eviction, got %v", evs)
		}

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			nEsc := len(escalations)
			mu.Unlock()
			if nEsc >= 1 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(escalations) == 0 || escalations[0].GuardrailReason != "init_container_wedge_breaker_open" {
			t.Fatalf("expected holmesgpt escalation on TargetBreaker open, got %+v", escalations)
		}

		// 3. Open TargetBreaker on controller #1 must NOT starve controller #2's wedged pod.
		wedged2 := initHealPod("apps", "other-wedged", "ReplicaSet", "other-rs", now.Add(-25*time.Minute), false, "CrashLoopBackOff")
		ready2 := initHealPod("apps", "other-ready", "ReplicaSet", "other-rs", now.Add(-time.Hour), true, "")
		csCont := fake.NewSimpleClientset(wedged, ready, wedged2, ready2)
		dCont := probetest.NewDeps(csCont, probetest.OpDyn())
		polCont := heal.NewPolicy()
		polCont.ConfigureBudget(10, time.Hour)
		polCont.ConfigureTargetBreaker(1, time.Hour)
		_, _ = polCont.TryAcquireTarget(CheckNameInitContainerWedgeGuard, "apps/web-rs", now)
		dCont.Policy = polCont
		chkCont := NewInitContainerWedgeGuardCheck(dCont).(*initWedgeGuardCheck)
		probetest.FreezeNow(chkCont.Deps, now)
		_ = probetest.Drive(t, t.Context(), chkCont.Deps, chkCont)
		if evs := rolloutEvictedPods(csCont); len(evs) != 1 || evs[0] != "apps/other-wedged" {
			t.Fatalf("open TargetBreaker on web-rs must not starve other-rs, got %v", evs)
		}
	})

	t.Run("slow prior init and recently-scheduled pod stay un-evicted", func(t *testing.T) {
		initWedgeWedgedGauge.Reset()

		// 1) Pod created 20m ago, scheduled only 2m ago (was Pending/Unscheduled 18m).
		recentSched := initHealPod("apps", "sched-late", "ReplicaSet", "rs-sched", now.Add(-20*time.Minute), false, "CrashLoopBackOff")
		recentSched.Status.Conditions = append(recentSched.Status.Conditions, corev1.PodCondition{
			Type: corev1.PodScheduled, Status: corev1.ConditionTrue, LastTransitionTime: metav1.NewTime(now.Add(-2 * time.Minute)),
		})
		schedSib := initHealPod("apps", "sched-sib", "ReplicaSet", "rs-sched", now.Add(-time.Hour), true, "")

		// 2) Pod created 20m ago, init-1 succeeded 2m ago, init-2 failed 2m ago.
		priorInit := initHealPod("apps", "prior-init", "ReplicaSet", "rs-prior", now.Add(-20*time.Minute), false, "")
		priorInit.Spec.InitContainers = []corev1.Container{{Name: "init-1"}, {Name: "init-2"}}
		priorInit.Status.InitContainerStatuses = []corev1.ContainerStatus{
			{
				Name: "init-1",
				State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{
					ExitCode:   0,
					FinishedAt: metav1.NewTime(now.Add(-2 * time.Minute)),
				}},
			},
			{
				Name:  "init-2",
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff"}},
			},
		}
		priorSib := initHealPod("apps", "prior-sib", "ReplicaSet", "rs-prior", now.Add(-time.Hour), true, "")

		cs := fake.NewSimpleClientset(recentSched, schedSib, priorInit, priorSib)
		chk := NewInitContainerWedgeGuardCheck(probetest.NewDeps(cs, probetest.OpDyn())).(*initWedgeGuardCheck)
		probetest.FreezeNow(chk.Deps, now)
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)
		if evs := rolloutEvictedPods(cs); len(evs) != 0 {
			t.Fatalf("recently-scheduled and slow-prior-init pods must not be evicted, got %v", evs)
		}
	})
}
