package lifecycle

import (
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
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
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func makeGhostEphemeralPod(ns, name, nodeName, ephLimit string, withEmptyDir bool, owner *metav1.OwnerReference, annos, labels map[string]string) *corev1.Pod {
	var owners []metav1.OwnerReference
	if owner != nil {
		owners = []metav1.OwnerReference{*owner}
	}
	res := corev1.ResourceRequirements{}
	if ephLimit != "" {
		res.Limits = corev1.ResourceList{
			corev1.ResourceEphemeralStorage: resource.MustParse(ephLimit),
		}
	}
	var vols []corev1.Volume
	if withEmptyDir {
		vols = []corev1.Volume{{
			Name:         "tmp",
			VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
		}}
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       ns,
			Name:            name,
			UID:             types.UID("uid-" + ns + "-" + name),
			OwnerReferences: owners,
			Annotations:     annos,
			Labels:          labels,
		},
		Spec: corev1.PodSpec{
			NodeName:   nodeName,
			Containers: []corev1.Container{{Name: "app", Image: "nginx:1.25.4", Resources: res}},
			Volumes:    vols,
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
}

func makeEphemeralBloatNode(name string, condTrue bool, heartbeat time.Time) *corev1.Node {
	status := corev1.ConditionFalse
	if condTrue {
		status = corev1.ConditionTrue
	}
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{{
				Type:              corev1.NodeConditionType(nodecond.ContainerEphemeralBloat),
				Status:            status,
				LastHeartbeatTime: metav1.NewTime(heartbeat),
			}},
		},
	}
}

func captureGhostEphemeralEvictions(cs *fake.Clientset, react func(ev *policyv1.Eviction) (bool, error)) *[]string {
	var evicted []string
	cs.PrependReactor("create", "pods", func(action ktesting.Action) (bool, runtime.Object, error) {
		if action.GetSubresource() != "eviction" {
			return false, nil, nil
		}
		ev := action.(ktesting.CreateAction).GetObject().(*policyv1.Eviction)
		if react != nil {
			if handled, err := react(ev); handled {
				return true, nil, err
			}
		}
		evicted = append(evicted, ev.Namespace+"/"+ev.Name)
		return true, ev, nil
	})
	return &evicted
}

func TestImageResilienceAuditor_GhostEphemeralDetectionAndPresenceGate(t *testing.T) {
	t.Cleanup(func() { ghostEphemeralStorageGauge.Reset() })

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	rsOwner := &metav1.OwnerReference{Kind: "ReplicaSet", Name: "web-rs", UID: "rs-1", Controller: ptr.To(true)}

	t.Run("presence gate skips node listing when no offenders or eviction disabled", func(t *testing.T) {
		ghostEphemeralStorageGauge.Reset()
		t.Setenv("NODE_AUTOMATION_EPHEMERAL_BLOAT_EVICT_ENABLED", "true")

		safeWithEmptyDir := makeGhostEphemeralPod("apps", "has-emptydir", "w1", "2Gi", true, rsOwner, nil, nil)
		safeSmallLimit := makeGhostEphemeralPod("apps", "small-limit", "w1", "512Mi", false, rsOwner, nil, nil)
		cs := fake.NewSimpleClientset(safeWithEmptyDir, safeSmallLimit)
		nodeListed := false
		cs.PrependReactor("list", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
			nodeListed = true
			return false, nil, nil
		})

		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewImageResilienceAuditorCheck(p).(*imageResilienceAuditorCheck)
		p.Now = func() time.Time { return now }
		ch := chk
		res := probetest.Drive(t, t.Context(), p, ch)
		if !res.Pass {
			t.Fatalf("expected PASS, got %+v", res)
		}
		if nodeListed {
			t.Fatal("expected zero node LISTs when no ghost ephemeral storage offenders exist")
		}
	})

	t.Run("detects >=1Gi without emptyDir, emits gauge + deduped event, prunes on fix", func(t *testing.T) {
		ghostEphemeralStorageGauge.Reset()
		t.Setenv("NODE_AUTOMATION_EPHEMERAL_BLOAT_EVICT_ENABLED", "false")

		offender := makeGhostEphemeralPod("apps", "ghost-app-0", "worker-1", "2Gi", false, rsOwner, nil, nil)
		systemPod := makeGhostEphemeralPod("kube-system", "sys-pod", "worker-1", "4Gi", false, rsOwner, nil, nil)
		withEmptyDir := makeGhostEphemeralPod("apps", "ok-app-0", "worker-1", "2Gi", true, rsOwner, nil, nil)
		smallLimit := makeGhostEphemeralPod("apps", "small-app-0", "worker-1", "500Mi", false, rsOwner, nil, nil)

		cs := fake.NewSimpleClientset(offender, systemPod, withEmptyDir, smallLimit)
		nodeListed := false
		cs.PrependReactor("list", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
			nodeListed = true
			return false, nil, nil
		})
		evicted := captureGhostEphemeralEvictions(cs, nil)

		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewImageResilienceAuditorCheck(p).(*imageResilienceAuditorCheck)
		p.Now = func() time.Time { return now }
		ch := chk
		res := probetest.Drive(t, t.Context(), p, ch)
		if !res.Pass {
			t.Fatalf("default mode must return PASS, got %+v", res)
		}
		if nodeListed {
			t.Fatal("expected zero node LISTs when eviction is disabled and no pod opted in")
		}
		if len(*evicted) != 0 {
			t.Fatalf("expected 0 evictions when disabled, got %v", *evicted)
		}

		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_ghost_ephemeral_storage_risk",
			map[string]string{"namespace": "apps", "pod": "ghost-app-0", "node": "worker-1"}); !ok || v != 1 {
			t.Fatalf("expected ghost ephemeral gauge=1, got (%v, %v)", v, ok)
		}
		for _, excluded := range []struct{ ns, pod string }{
			{"kube-system", "sys-pod"},
			{"apps", "ok-app-0"},
			{"apps", "small-app-0"},
		} {
			if _, ok := testutil.GaugeSeriesValue(t, "node_automation_ghost_ephemeral_storage_risk",
				map[string]string{"namespace": excluded.ns, "pod": excluded.pod, "node": "worker-1"}); ok {
				t.Fatalf("unexpected ghost ephemeral gauge for %s/%s", excluded.ns, excluded.pod)
			}
		}

		evs, err := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
		if err != nil || len(evs.Items) != 1 || evs.Items[0].Reason != ghostEphemeralEventReason {
			t.Fatalf("expected 1 %s Warning event, got %+v (err=%v)", ghostEphemeralEventReason, evs, err)
		}

		// Second sweep inside 1h dedupes event; deleting pod prunes gauge.
		now = now.Add(15 * time.Minute)
		_ = probetest.Drive(t, t.Context(), p, ch)
		evs2, _ := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
		if len(evs2.Items) != 1 {
			t.Fatalf("expected Warning event deduped at 1, got %d", len(evs2.Items))
		}

		if err := cs.CoreV1().Pods("apps").Delete(t.Context(), "ghost-app-0", metav1.DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
		_ = probetest.Drive(t, t.Context(), p, ch)
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_ghost_ephemeral_storage_risk",
			map[string]string{"namespace": "apps", "pod": "ghost-app-0", "node": "worker-1"}); ok {
			t.Fatal("expected stale ghost ephemeral gauge pruned after pod removal")
		}
	})
}

func TestImageResilienceAuditor_GhostEphemeralEvictionGuardrails(t *testing.T) {
	base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	rsOwner := &metav1.OwnerReference{Kind: "ReplicaSet", Name: "web-rs", UID: "rs-1", Controller: ptr.To(true)}
	jobOwner := &metav1.OwnerReference{Kind: "Job", Name: "etl-job", UID: "job-1", Controller: ptr.To(true)}

	t.Run("env opt-in evicts on ContainerEphemeralBloat node and respects opt-out/quorum/job/standalone", func(t *testing.T) {
		ghostEphemeralStorageGauge.Reset()
		t.Setenv("NODE_AUTOMATION_EPHEMERAL_BLOAT_EVICT_ENABLED", "true")

		bloatedNode := makeEphemeralBloatNode("w-bloat", true, base)
		cleanNode := makeEphemeralBloatNode("w-clean", false, base)
		staleNode := makeEphemeralBloatNode("w-stale", true, base.Add(-20*time.Minute))

		standalone := makeGhostEphemeralPod("apps", "aaa-standalone", "w-bloat", "2Gi", false, nil, nil, nil)
		jobPod := makeGhostEphemeralPod("apps", "aab-job", "w-bloat", "2Gi", false, jobOwner, nil, nil)
		dbQuorum := makeGhostEphemeralPod("apps", "aac-pg", "w-bloat", "2Gi", false, rsOwner, nil, map[string]string{"cnpg.io/cluster": "pg"})
		optedOut := makeGhostEphemeralPod("apps", "aad-optout", "w-bloat", "2Gi", false, rsOwner, map[string]string{ghostEphemeralEvictAnno: "false"}, nil)
		eligible := makeGhostEphemeralPod("apps", "web-0", "w-bloat", "2Gi", false, rsOwner, nil, nil)
		onClean := makeGhostEphemeralPod("apps", "clean-0", "w-clean", "2Gi", false, rsOwner, nil, nil)
		onStale := makeGhostEphemeralPod("apps", "stale-0", "w-stale", "2Gi", false, rsOwner, nil, nil)

		cs := fake.NewSimpleClientset(bloatedNode, cleanNode, staleNode, standalone, jobPod, dbQuorum, optedOut, eligible, onClean, onStale)
		var gotUID types.UID
		evicted := captureGhostEphemeralEvictions(cs, func(ev *policyv1.Eviction) (bool, error) {
			if ev.DeleteOptions != nil && ev.DeleteOptions.Preconditions != nil && ev.DeleteOptions.Preconditions.UID != nil {
				gotUID = *ev.DeleteOptions.Preconditions.UID
			}
			return false, nil
		})

		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewImageResilienceAuditorCheck(p).(*imageResilienceAuditorCheck)
		probetest.FreezeNow(p, base)
		ch := chk
		_ = probetest.Drive(t, t.Context(), ch.Deps, ch)

		if len(*evicted) != 1 || (*evicted)[0] != "apps/web-0" {
			t.Fatalf("evicted = %v, want [apps/web-0]", *evicted)
		}
		if gotUID != eligible.UID {
			t.Fatalf("eviction UID precondition = %q, want %q", gotUID, eligible.UID)
		}
	})

	t.Run("pod annotation opt-in evicts when env is false", func(t *testing.T) {
		ghostEphemeralStorageGauge.Reset()
		t.Setenv("NODE_AUTOMATION_EPHEMERAL_BLOAT_EVICT_ENABLED", "false")

		bloatedNode := makeEphemeralBloatNode("w-bloat", true, base)
		plainPod := makeGhostEphemeralPod("apps", "plain-0", "w-bloat", "2Gi", false, rsOwner, nil, nil)
		optInPod := makeGhostEphemeralPod("apps", "optin-0", "w-bloat", "2Gi", false, rsOwner, map[string]string{ghostEphemeralEvictAnno: "true"}, nil)

		cs := fake.NewSimpleClientset(bloatedNode, plainPod, optInPod)
		evicted := captureGhostEphemeralEvictions(cs, nil)

		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewImageResilienceAuditorCheck(p).(*imageResilienceAuditorCheck)
		probetest.FreezeNow(p, base)
		ch := chk
		_ = probetest.Drive(t, t.Context(), ch.Deps, ch)

		if len(*evicted) != 1 || (*evicted)[0] != "apps/optin-0" {
			t.Fatalf("evicted = %v, want [apps/optin-0]", *evicted)
		}
	})

	t.Run("dry-run, self-heal=audit, maintenance hold, cooldown, and TargetBreaker/budget refunds", func(t *testing.T) {
		ghostEphemeralStorageGauge.Reset()
		t.Setenv("NODE_AUTOMATION_EPHEMERAL_BLOAT_EVICT_ENABLED", "true")

		bloatedNode := makeEphemeralBloatNode("w-bloat", true, base)
		pod := makeGhostEphemeralPod("apps", "web-0", "w-bloat", "2Gi", false, rsOwner, nil, nil)

		// 1. Module dry-run suppresses eviction.
		heal.ConfigureDryRun(false, map[string]bool{CheckNameImageResilienceAuditor: true})
		csDry := fake.NewSimpleClientset(bloatedNode.DeepCopy(), pod.DeepCopy())
		evDry := captureGhostEphemeralEvictions(csDry, nil)
		pDry := probetest.NewDeps(csDry, probetest.OpDyn())
		probetest.FreezeNow(pDry, base)
		chDry := NewImageResilienceAuditorCheck(pDry).(*imageResilienceAuditorCheck)
		_ = probetest.Drive(t, t.Context(), chDry.Deps, chDry)
		heal.ConfigureDryRun(false, nil)
		if len(*evDry) != 0 {
			t.Fatalf("dry-run must suppress eviction, got %v", *evDry)
		}

		// 2. Per-pod self-heal=audit annotation suppresses eviction.
		auditPod := pod.DeepCopy()
		auditPod.Annotations = map[string]string{kube.AnnoSelfHeal: "audit"}
		csAudit := fake.NewSimpleClientset(bloatedNode.DeepCopy(), auditPod)
		evAudit := captureGhostEphemeralEvictions(csAudit, nil)
		pAudit := probetest.NewDeps(csAudit, probetest.OpDyn())
		probetest.FreezeNow(pAudit, base)
		chAudit := NewImageResilienceAuditorCheck(pAudit).(*imageResilienceAuditorCheck)
		_ = probetest.Drive(t, t.Context(), chAudit.Deps, chAudit)
		if len(*evAudit) != 0 {
			t.Fatalf("self-heal=audit must suppress eviction, got %v", *evAudit)
		}

		// 3. Maintenance lock suppresses eviction.
		csMaint := fake.NewSimpleClientset(bloatedNode.DeepCopy(), pod.DeepCopy(), &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   "kube-system",
				Name:        "kured",
				Annotations: map[string]string{"weave.works/kured-node-lock": "locked"},
			},
		})
		evMaint := captureGhostEphemeralEvictions(csMaint, nil)
		pMaint := probetest.NewDeps(csMaint, probetest.OpDyn())
		probetest.FreezeNow(pMaint, base)
		chMaint := NewImageResilienceAuditorCheck(pMaint).(*imageResilienceAuditorCheck)
		_ = probetest.Drive(t, t.Context(), chMaint.Deps, chMaint)
		if len(*evMaint) != 0 {
			t.Fatalf("maintenance lock must suppress eviction, got %v", *evMaint)
		}

		// 4. 429 PDB refusal refunds budget & TargetBreaker; successful evict arms 30m cooldown.
		heal.ConfigureBudget(1, time.Hour)
		heal.ConfigureTargetBreaker(1, time.Hour)
		t.Cleanup(func() {
			heal.ConfigureBudget(0, 0)
			heal.ConfigureTargetBreaker(0, 0)
		})
		refuseFirst := true
		csRec := fake.NewSimpleClientset(bloatedNode.DeepCopy(), pod.DeepCopy())
		evRec := captureGhostEphemeralEvictions(csRec, func(ev *policyv1.Eviction) (bool, error) {
			if refuseFirst {
				refuseFirst = false
				return true, apierrors.NewTooManyRequests("pdb", 0)
			}
			return false, nil
		})
		pRec := probetest.NewDeps(csRec, probetest.OpDyn())
		probetest.FreezeNow(pRec, base)
		chRec := NewImageResilienceAuditorCheck(pRec).(*imageResilienceAuditorCheck)

		// Sweep 1: 429 -> refunded budget & breaker.
		_ = probetest.Drive(t, t.Context(), chRec.Deps, chRec)
		if len(*evRec) != 0 {
			t.Fatalf("expected 0 evictions on 429, got %v", *evRec)
		}
		// Sweep 2 (+5m): refunded grants allow eviction!
		probetest.FreezeNow(pRec, base.Add(5*time.Minute))
		_ = probetest.Drive(t, t.Context(), chRec.Deps, chRec)
		if len(*evRec) != 1 {
			t.Fatalf("expected 1 eviction after 429 refund, got %v", *evRec)
		}
		// Sweep 3 (+15m): 30m cooldown suppresses repeat eviction.
		probetest.FreezeNow(pRec, base.Add(15*time.Minute))
		_ = probetest.Drive(t, t.Context(), chRec.Deps, chRec)
		if len(*evRec) != 1 {
			t.Fatalf("expected cooldown to suppress repeat eviction, got %v", *evRec)
		}
	})
}

func TestImageResilienceAuditor_R5cEventCap(t *testing.T) {
	t.Cleanup(func() { ghostEphemeralStorageGauge.Reset() })
	t.Setenv("NODE_AUTOMATION_EPHEMERAL_BLOAT_EVICT_ENABLED", "false")
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	rsOwner := &metav1.OwnerReference{Kind: "ReplicaSet", Name: "web-rs", UID: "rs-1", Controller: ptr.To(true)}

	var objs []runtime.Object
	for i := range 25 {
		name := "ghost-" + string(rune('a'+i/26)) + string(rune('a'+i%26))
		objs = append(objs, makeGhostEphemeralPod("apps", name, "w1", "2Gi", false, rsOwner, nil, nil))
	}
	cs := fake.NewSimpleClientset(objs...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, now)
	chk := NewImageResilienceAuditorCheck(p).(*imageResilienceAuditorCheck)

	_ = probetest.Drive(t, t.Context(), p, chk)
	evs, err := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != imageResilienceMaxEventsSweep {
		t.Fatalf("R5c: expected GhostEphemeralStorageLimit events capped at %d, got %d", imageResilienceMaxEventsSweep, len(evs.Items))
	}
}
