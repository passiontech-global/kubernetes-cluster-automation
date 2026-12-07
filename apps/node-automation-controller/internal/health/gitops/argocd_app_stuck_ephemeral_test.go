package gitops

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func gitRepoWithLock(ns, name, msg string, transAt time.Time) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "source.toolkit.fluxcd.io/v1",
		"kind":       "GitRepository",
		"metadata":   map[string]any{"namespace": ns, "name": name, "uid": "uid-gr-" + name},
		"status": map[string]any{
			"conditions": []any{map[string]any{
				"type":               "Ready",
				"status":             "False",
				"reason":             "GitOperationFailed",
				"message":            msg,
				"lastTransitionTime": transAt.UTC().Format(time.RFC3339),
			}},
		},
	}}
}

func sourceControllerPod(name string, ready, withPVC bool) *corev1.Pod {
	ctrl := true
	condStatus := corev1.ConditionFalse
	if ready {
		condStatus = corev1.ConditionTrue
	}
	vols := []corev1.Volume{{
		Name:         "data",
		VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
	}}
	if withPVC {
		vols = []corev1.Volume{{
			Name: "data",
			VolumeSource: corev1.VolumeSource{
				PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "source-controller-data"},
			},
		}}
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "flux-system",
			Name:      name,
			UID:       types.UID("uid-" + name),
			Labels:    map[string]string{"app": "source-controller"},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       "source-controller-rs",
				UID:        "owner-source-ctrl",
				Controller: &ctrl,
			}},
		},
		Spec: corev1.PodSpec{
			NodeName: "w1",
			Volumes:  vols,
			Containers: []corev1.Container{{
				Name:         "manager",
				VolumeMounts: []corev1.VolumeMount{{Name: "data", MountPath: "/data"}},
			}},
		},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: condStatus}},
		},
	}
}

func countPodEvictions(cs *fake.Clientset) []string {
	var out []string
	for _, a := range cs.Actions() {
		if a.GetVerb() == "create" && a.GetResource().Resource == "pods" && a.GetSubresource() == "eviction" {
			ev := a.(ktesting.CreateAction).GetObject().(*policyv1.Eviction)
			out = append(out, ev.Namespace+"/"+ev.Name)
		}
	}
	return out
}

func TestFluxGitRepositoryIndexLockHandling(t *testing.T) {
	fluxSourceLockStaleGauge.Reset()
	t.Cleanup(fluxSourceLockStaleGauge.Reset)
	now := time.Date(2026, 12, 6, 13, 0, 0, 0, time.UTC)

	t.Run("<10m index.lock is no-op", func(t *testing.T) {
		fluxSourceLockStaleGauge.Reset()
		gr := gitRepoWithLock("flux-system", "infra", "failed to acquire .git/index.lock", now.Add(-5*time.Minute))
		p1 := sourceControllerPod("source-controller-0", true, false)
		p2 := sourceControllerPod("source-controller-1", true, false)
		cs := fake.NewSimpleClientset(p1, p2)
		dyn := probetest.OpDyn(gr)
		chk := NewFluxKustomizationHealthCheck(probetest.NewDeps(cs, dyn))
		probetest.FreezeNow(chk.(*probefw.ManagedCheck).Deps(), now)

		res := probetest.Drive(t, t.Context(), chk.(*probefw.ManagedCheck).Deps(), chk)
		if !res.Pass {
			t.Fatalf("expected PASS when index.lock <10m, got %+v", res)
		}
		if evs := countPodEvictions(cs); len(evs) != 0 {
			t.Fatalf("expected 0 evictions for <10m index.lock, got %v", evs)
		}
	})

	t.Run(">=10m emptyDir bounces 1 pod when ReadySiblings>=1, blocked when 0 siblings", func(t *testing.T) {
		fluxSourceLockStaleGauge.Reset()
		gr := gitRepoWithLock("flux-system", "infra", "cannot lock '.git/index.lock': File exists", now.Add(-12*time.Minute))
		p1 := sourceControllerPod("source-controller-0", true, false)
		p2 := sourceControllerPod("source-controller-1", true, false)
		cs := fake.NewSimpleClientset(p1, p2)
		dyn := probetest.OpDyn(gr)
		d := probetest.NewDeps(cs, dyn)
		pol := heal.NewPolicy()
		pol.ConfigureBudget(5, time.Hour)
		d.Policy = pol
		chk := NewFluxKustomizationHealthCheck(d)
		probetest.FreezeNow(chk.(*probefw.ManagedCheck).Deps(), now)

		res := probetest.Drive(t, t.Context(), chk.(*probefw.ManagedCheck).Deps(), chk)
		if res.Pass {
			t.Fatalf("expected FAIL verdict for stale index.lock, got %+v", res)
		}
		if m := probetest.FindMetric(t, "node_automation_flux_source_git_lock_stale", map[string]string{
			"namespace": "flux-system", "name": "infra", "backing": "emptydir",
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected stale git lock gauge=1 (emptydir), got %v", m)
		}
		if evs := countPodEvictions(cs); len(evs) != 1 || evs[0] != "flux-system/source-controller-0" {
			t.Fatalf("expected exactly 1 source-controller eviction, got %v", evs)
		}

		// 0 Ready siblings -> blocked.
		fluxSourceLockStaleGauge.Reset()
		sole := sourceControllerPod("source-controller-0", true, false)
		csSole := fake.NewSimpleClientset(sole)
		dynSole := probetest.OpDyn(gr)
		chkSole := NewFluxKustomizationHealthCheck(probetest.NewDeps(csSole, dynSole))
		probetest.FreezeNow(chkSole.(*probefw.ManagedCheck).Deps(), now)
		_ = probetest.Drive(t, t.Context(), chkSole.(*probefw.ManagedCheck).Deps(), chkSole)
		if evs := countPodEvictions(csSole); len(evs) != 0 {
			t.Fatalf("0 Ready siblings must block bounce, got %v", evs)
		}
	})

	t.Run(">=10m PVC-backed skips bounce and escalates PVC path to holmesgpt-bridge", func(t *testing.T) {
		fluxSourceLockStaleGauge.Reset()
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

		gr := gitRepoWithLock("flux-system", "infra", "stale .git/index.lock", now.Add(-15*time.Minute))
		p1 := sourceControllerPod("source-controller-0", true, true)
		p2 := sourceControllerPod("source-controller-1", true, true)
		cs := fake.NewSimpleClientset(p1, p2)
		dyn := probetest.OpDyn(gr)
		d := probetest.NewDeps(cs, dyn)
		pol := heal.NewPolicy()
		pol.ConfigureEscalation(heal.EscalationConfig{WebhookURL: srv.URL, Cooldown: time.Millisecond})
		d.Policy = pol
		chk := NewFluxKustomizationHealthCheck(d)
		probetest.FreezeNow(chk.(*probefw.ManagedCheck).Deps(), now)

		res := probetest.Drive(t, t.Context(), chk.(*probefw.ManagedCheck).Deps(), chk)
		if res.Pass {
			t.Fatalf("expected FAIL verdict, got %+v", res)
		}
		if evs := countPodEvictions(cs); len(evs) != 0 {
			t.Fatalf("PVC-backed source-controller must NOT bounce blindly, got %v", evs)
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
		if len(escalations) == 0 || !strings.Contains(escalations[0].EvidenceSummary, "pvc=source-controller-data") || !strings.Contains(escalations[0].EvidenceSummary, "path=/data") {
			t.Fatalf("expected escalation with exact PVC and mount path, got %+v", escalations)
		}
	})
}

func testArgoStuckApp(ns, name string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "argoproj.io/v1alpha1",
		"kind":       "Application",
		"metadata":   map[string]any{"namespace": ns, "name": name},
		"status": map[string]any{
			"conditions": []any{map[string]any{
				"type":    "ComparisonError",
				"message": "rpc error: ephemeral-storage /tmp full",
			}},
		},
	}}
}

func testArgoRepoPod(name string, phase corev1.PodPhase, ready bool, reason, msg string, age time.Duration, now time.Time) *corev1.Pod {
	ctrl := true
	condStatus := corev1.ConditionFalse
	if ready {
		condStatus = corev1.ConditionTrue
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "argocd",
			Name:              name,
			UID:               types.UID("uid-" + name),
			CreationTimestamp: metav1.NewTime(now.Add(-age)),
			Labels:            map[string]string{"app.kubernetes.io/name": "argocd-repo-server"},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       "argocd-repo-server-rs",
				UID:        "owner-argo-repo",
				Controller: &ctrl,
			}},
		},
		Spec: corev1.PodSpec{NodeName: "w1"},
		Status: corev1.PodStatus{
			Phase:      phase,
			Reason:     reason,
			Message:    msg,
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: condStatus}},
		},
	}
}

func TestArgoCDRepoServerEphemeralEvictionBounceAndGuards(t *testing.T) {
	argoCDRepoServerEphemeralGauge.Reset()
	t.Cleanup(argoCDRepoServerEphemeralGauge.Reset)
	now := time.Date(2026, 12, 6, 13, 0, 0, 0, time.UTC)

	t.Run("ReadySiblings >=1 bounces 1 live pod and deletes evicted tombstone", func(t *testing.T) {
		argoCDRepoServerEphemeralGauge.Reset()
		app := testArgoStuckApp("argocd", "web")
		evictedPod := testArgoRepoPod("argocd-repo-server-evicted", corev1.PodFailed, false, "Evicted",
			"Pod ephemeral local storage usage exceeds the total limit of containers 1Gi", 10*time.Minute, now)
		liveOld := testArgoRepoPod("argocd-repo-server-0", corev1.PodRunning, true, "", "", time.Hour, now)
		liveNew := testArgoRepoPod("argocd-repo-server-1", corev1.PodRunning, true, "", "", 30*time.Minute, now)

		cs := fake.NewSimpleClientset(evictedPod, liveOld, liveNew)
		dyn := probetest.OpDyn(app)
		d := probetest.NewDeps(cs, dyn)
		pol := heal.NewPolicy()
		pol.ConfigureBudget(5, time.Hour)
		pol.ConfigureTargetBreaker(3, time.Hour)
		d.Policy = pol
		chk := NewArgoCDAppStuckCheck(d)
		probetest.FreezeNow(chk.(*probefw.ManagedCheck).Deps(), now)

		res := probetest.Drive(t, t.Context(), chk.(*probefw.ManagedCheck).Deps(), chk)
		if res.Pass {
			t.Fatalf("expected FAIL verdict, got %+v", res)
		}
		if evs := countPodEvictions(cs); len(evs) != 1 || evs[0] != "argocd/argocd-repo-server-0" {
			t.Fatalf("expected rolling bounce of oldest live repo-server pod, got %v", evs)
		}
		if _, err := cs.CoreV1().Pods("argocd").Get(t.Context(), "argocd-repo-server-evicted", metav1.GetOptions{}); err == nil {
			t.Fatal("expected evicted repo-server tombstone pod to be cleaned up")
		}
	})

	t.Run("0 Ready siblings blocks bounce", func(t *testing.T) {
		argoCDRepoServerEphemeralGauge.Reset()
		app := testArgoStuckApp("argocd", "web")
		evictedPod := testArgoRepoPod("argocd-repo-server-evicted", corev1.PodFailed, false, "Evicted", "ephemeral-storage exceeded", 10*time.Minute, now)
		soleLive := testArgoRepoPod("argocd-repo-server-0", corev1.PodRunning, true, "", "", time.Hour, now)

		cs := fake.NewSimpleClientset(evictedPod, soleLive)
		dyn := probetest.OpDyn(app)
		chk := NewArgoCDAppStuckCheck(probetest.NewDeps(cs, dyn))
		probetest.FreezeNow(chk.(*probefw.ManagedCheck).Deps(), now)

		_ = probetest.Drive(t, t.Context(), chk.(*probefw.ManagedCheck).Deps(), chk)
		if evs := countPodEvictions(cs); len(evs) != 0 {
			t.Fatalf("0 Ready siblings must block bounce, got %v", evs)
		}
	})

	t.Run("respects TargetBreaker and d.Maintenance hold", func(t *testing.T) {
		argoCDRepoServerEphemeralGauge.Reset()
		app := testArgoStuckApp("argocd", "web")
		evictedPod := testArgoRepoPod("argocd-repo-server-evicted", corev1.PodFailed, false, "Evicted", "ephemeral-storage exceeded", 10*time.Minute, now)
		live0 := testArgoRepoPod("argocd-repo-server-0", corev1.PodRunning, true, "", "", time.Hour, now)
		live1 := testArgoRepoPod("argocd-repo-server-1", corev1.PodRunning, true, "", "", 30*time.Minute, now)

		// Maintenance hold via kured lock.
		kuredDS := &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:   "kube-system",
				Name:        "kured",
				Annotations: map[string]string{nodecond.KuredLockAnno: `{"nodeID":""}`},
			},
		}
		csMaint := fake.NewSimpleClientset(evictedPod, live0, live1, kuredDS)
		chkMaint := NewArgoCDAppStuckCheck(probetest.NewDeps(csMaint, probetest.OpDyn(app)))
		probetest.FreezeNow(chkMaint.(*probefw.ManagedCheck).Deps(), now)
		_ = probetest.Drive(t, t.Context(), chkMaint.(*probefw.ManagedCheck).Deps(), chkMaint)
		if evs := countPodEvictions(csMaint); len(evs) != 0 {
			t.Fatalf("maintenance lock must block bounce, got %v", evs)
		}

		// TargetBreaker tripped blocks bounce.
		csBrk := fake.NewSimpleClientset(evictedPod, live0, live1)
		dBrk := probetest.NewDeps(csBrk, probetest.OpDyn(app))
		polBrk := heal.NewPolicy()
		polBrk.ConfigureBudget(10, time.Hour)
		polBrk.ConfigureTargetBreaker(1, time.Hour)
		_, _ = polBrk.TryAcquireTarget(CheckNameArgoCDAppStuck, "argocd/argocd-repo-server-rs", now)
		dBrk.Policy = polBrk
		chkBrk := NewArgoCDAppStuckCheck(dBrk)
		probetest.FreezeNow(chkBrk.(*probefw.ManagedCheck).Deps(), now)
		_ = probetest.Drive(t, t.Context(), chkBrk.(*probefw.ManagedCheck).Deps(), chkBrk)
		if evs := countPodEvictions(csBrk); len(evs) != 0 {
			t.Fatalf("open TargetBreaker must block bounce, got %v", evs)
		}
	})

	t.Run("ignores empty-message Evicted and permanent ComparisonError, cleans multiple tombstones, suspended GitRepo skipped, no scPods=unknown", func(t *testing.T) {
		argoCDRepoServerEphemeralGauge.Reset()
		fluxSourceLockStaleGauge.Reset()

		// 1. Empty-message Evicted pod (e.g. preemption/OOM without ephemeral-storage signal) + permanent ComparisonError -> ignored.
		permApp := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "argoproj.io/v1alpha1",
			"kind":       "Application",
			"metadata":   map[string]any{"namespace": "argocd", "name": "perm-err"},
			"status": map[string]any{
				"conditions": []any{map[string]any{
					"type":    "ComparisonError",
					"message": "rpc error: code = Unknown desc = app path does not exist",
				}},
			},
		}}
		emptyEvicted := testArgoRepoPod("argocd-repo-server-preempt", corev1.PodFailed, false, "Evicted", "", 10*time.Minute, now)
		live0 := testArgoRepoPod("argocd-repo-server-0", corev1.PodRunning, true, "", "", time.Hour, now)
		live1 := testArgoRepoPod("argocd-repo-server-1", corev1.PodRunning, true, "", "", 30*time.Minute, now)
		csEmpty := fake.NewSimpleClientset(emptyEvicted, live0, live1)
		chkEmpty := NewArgoCDAppStuckCheck(probetest.NewDeps(csEmpty, probetest.OpDyn(permApp)))
		probetest.FreezeNow(chkEmpty.(*probefw.ManagedCheck).Deps(), now)
		_ = probetest.Drive(t, t.Context(), chkEmpty.(*probefw.ManagedCheck).Deps(), chkEmpty)
		if evs := countPodEvictions(csEmpty); len(evs) != 0 {
			t.Fatalf("empty-message Evicted + permanent ComparisonError must not bounce live pods, got %v", evs)
		}

		// 2. Multiple evicted tombstones cleaned up once rolling bounce succeeds.
		app := testArgoStuckApp("argocd", "web")
		tomb1 := testArgoRepoPod("argocd-repo-server-ev1", corev1.PodFailed, false, "Evicted", "ephemeral-storage exceeded", 10*time.Minute, now)
		tomb2 := testArgoRepoPod("argocd-repo-server-ev2", corev1.PodFailed, false, "Evicted", "ephemeral-storage exceeded", 9*time.Minute, now)
		csMulti := fake.NewSimpleClientset(tomb1, tomb2, live0, live1)
		dMulti := probetest.NewDeps(csMulti, probetest.OpDyn(app))
		polMulti := heal.NewPolicy()
		polMulti.ConfigureBudget(10, time.Hour)
		dMulti.Policy = polMulti
		chkMulti := NewArgoCDAppStuckCheck(dMulti)
		probetest.FreezeNow(chkMulti.(*probefw.ManagedCheck).Deps(), now)
		_ = probetest.Drive(t, t.Context(), chkMulti.(*probefw.ManagedCheck).Deps(), chkMulti)
		for _, tName := range []string{"argocd-repo-server-ev1", "argocd-repo-server-ev2"} {
			if _, err := csMulti.CoreV1().Pods("argocd").Get(t.Context(), tName, metav1.GetOptions{}); err == nil {
				t.Fatalf("expected evicted tombstone %s to be deleted", tName)
			}
		}

		// 3. Suspended Flux GitRepository skipped; non-suspended with 0 source-controller pods uses backing="unknown".
		grSusp := gitRepoWithLock("flux-system", "suspended-repo", "stale .git/index.lock", now.Add(-15*time.Minute))
		_ = unstructured.SetNestedField(grSusp.Object, true, "spec", "suspend")
		grActiveNoPod := gitRepoWithLock("flux-system", "active-repo", "stale .git/index.lock", now.Add(-15*time.Minute))
		csFlux := fake.NewSimpleClientset()
		chkFlux := NewFluxKustomizationHealthCheck(probetest.NewDeps(csFlux, probetest.OpDyn(grSusp, grActiveNoPod)))
		probetest.FreezeNow(chkFlux.(*probefw.ManagedCheck).Deps(), now)
		_ = probetest.Drive(t, t.Context(), chkFlux.(*probefw.ManagedCheck).Deps(), chkFlux)
		if m := probetest.FindMetric(t, "node_automation_flux_source_git_lock_stale", map[string]string{
			"namespace": "flux-system", "name": "suspended-repo", "backing": "unknown",
		}); m != nil {
			t.Fatalf("suspended GitRepository must be skipped: %v", m)
		}
		if m := probetest.FindMetric(t, "node_automation_flux_source_git_lock_stale", map[string]string{
			"namespace": "flux-system", "name": "active-repo", "backing": "unknown",
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected backing=unknown metric when 0 source-controller pods present, got %v", m)
		}
	})
}

func TestArgoCDTombstoneGCZeroBudgetAndMaintenanceExempt(t *testing.T) {
	argoCDRepoServerEphemeralGauge.Reset()
	t.Cleanup(argoCDRepoServerEphemeralGauge.Reset)
	now := time.Date(2026, 12, 6, 13, 30, 0, 0, time.UTC)

	t.Run("tombstone GC consumes zero fleet budget (only 1 grant for live bounce)", func(t *testing.T) {
		argoCDRepoServerEphemeralGauge.Reset()
		app := testArgoStuckApp("argocd", "web")
		t1 := testArgoRepoPod("argocd-repo-server-ev1", corev1.PodFailed, false, "Evicted", "ephemeral-storage exceeded", 10*time.Minute, now)
		t2 := testArgoRepoPod("argocd-repo-server-ev2", corev1.PodFailed, false, "Evicted", "ephemeral-storage exceeded", 9*time.Minute, now)
		t3 := testArgoRepoPod("argocd-repo-server-ev3", corev1.PodFailed, false, "Evicted", "ephemeral-storage exceeded", 8*time.Minute, now)
		live0 := testArgoRepoPod("argocd-repo-server-0", corev1.PodRunning, true, "", "", time.Hour, now)
		live1 := testArgoRepoPod("argocd-repo-server-1", corev1.PodRunning, true, "", "", 30*time.Minute, now)

		cs := fake.NewSimpleClientset(t1, t2, t3, live0, live1)
		d := probetest.NewDeps(cs, probetest.OpDyn(app))
		pol := heal.NewPolicy()
		pol.ConfigureBudget(2, time.Hour)
		exhausted := 0
		pol.SetBudgetExhaustedHook(func() { exhausted++ })
		d.Policy = pol

		chk := NewArgoCDAppStuckCheck(d)
		probetest.FreezeNow(chk.(*probefw.ManagedCheck).Deps(), now)
		_ = probetest.Drive(t, t.Context(), chk.(*probefw.ManagedCheck).Deps(), chk)

		if evs := countPodEvictions(cs); len(evs) != 1 {
			t.Fatalf("expected 1 live pod bounce, got %v", evs)
		}
		for _, tName := range []string{"argocd-repo-server-ev1", "argocd-repo-server-ev2", "argocd-repo-server-ev3"} {
			if _, err := cs.CoreV1().Pods("argocd").Get(t.Context(), tName, metav1.GetOptions{}); err == nil {
				t.Fatalf("expected tombstone %s deleted without consuming fleet budget", tName)
			}
		}
		if exhausted != 0 {
			t.Fatalf("budget exhausted %d times during sweep, want 0", exhausted)
		}
		// Exactly 1 grant (of 2) remains for unrelated heal.
		if ok, unv := heal.Allowed(t.Context(), logr.Discard(), heal.GateOpts{Policy: pol, CS: cs, Dyn: d.Dyn, Now: now}); !ok || unv {
			t.Fatalf("expected 2nd budget grant still available (tombstone GC must consume 0 grants), got ok=%v unv=%v", ok, unv)
		}
		if ok, unv := heal.Allowed(t.Context(), logr.Discard(), heal.GateOpts{Policy: pol, CS: cs, Dyn: d.Dyn, Now: now}); ok || unv {
			t.Fatalf("expected 3rd grant to fail (confirming live bounce consumed exactly 1 grant), got ok=%v unv=%v", ok, unv)
		}
	})

	t.Run("tombstone GC proceeds when maintenance mutex active and skips protected/kmc namespaces", func(t *testing.T) {
		argoCDRepoServerEphemeralGauge.Reset()
		app := testArgoStuckApp("argocd", "web")
		tApp := testArgoRepoPod("argocd-repo-server-ev1", corev1.PodFailed, false, "Evicted", "ephemeral-storage exceeded", 10*time.Minute, now)
		tSys := testArgoRepoPod("argocd-repo-server-ev-sys", corev1.PodFailed, false, "Evicted", "ephemeral-storage exceeded", 10*time.Minute, now)
		tSys.Namespace = "kube-system"
		tKmc := testArgoRepoPod("argocd-repo-server-ev-kmc", corev1.PodFailed, false, "Evicted", "ephemeral-storage exceeded", 10*time.Minute, now)
		tKmc.Namespace = "kmc-tenant1"
		kuredDS := &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "kube-system", Name: "kured",
				Annotations: map[string]string{nodecond.KuredLockAnno: `{"nodeID":""}`},
			},
		}
		cs := fake.NewSimpleClientset(tApp, tSys, tKmc, kuredDS)
		d := probetest.NewDeps(cs, probetest.OpDyn(app))
		pol := heal.NewPolicy()
		d.Policy = pol
		chk := NewArgoCDAppStuckCheck(d)
		probetest.FreezeNow(chk.(*probefw.ManagedCheck).Deps(), now)
		_ = probetest.Drive(t, t.Context(), chk.(*probefw.ManagedCheck).Deps(), chk)

		if _, err := cs.CoreV1().Pods("argocd").Get(t.Context(), "argocd-repo-server-ev1", metav1.GetOptions{}); err == nil {
			t.Fatal("expected tombstone in argocd deleted despite maintenance mutex")
		}
		if _, err := cs.CoreV1().Pods("kube-system").Get(t.Context(), "argocd-repo-server-ev-sys", metav1.GetOptions{}); err != nil {
			t.Fatalf("kube-system tombstone must be skipped: %v", err)
		}
		if _, err := cs.CoreV1().Pods("kmc-tenant1").Get(t.Context(), "argocd-repo-server-ev-kmc", metav1.GetOptions{}); err != nil {
			t.Fatalf("kmc-* tombstone must be skipped: %v", err)
		}
	})
}

func TestCarriedActiveGaugesReturnPassFalse(t *testing.T) {
	now := time.Date(2026, 12, 6, 14, 0, 0, 0, time.UTC)

	t.Run("argocd-app-stuck-ephemeral keeps Pass=false when pod list returns 403/error", func(t *testing.T) {
		argoCDRepoServerEphemeralGauge.Reset()
		t.Cleanup(argoCDRepoServerEphemeralGauge.Reset)

		app := testArgoStuckApp("argocd", "web")
		evictedPod := testArgoRepoPod("argocd-repo-server-ev1", corev1.PodFailed, false, "Evicted", "ephemeral-storage exceeded", 10*time.Minute, now)
		// Keep a live pod without siblings so tombstone isn't deleted on sweep 1.
		soleLive := testArgoRepoPod("argocd-repo-server-0", corev1.PodRunning, true, "", "", time.Hour, now)
		cs := fake.NewSimpleClientset(evictedPod, soleLive)
		dyn := probetest.OpDyn(app)
		chk := NewArgoCDAppStuckCheck(probetest.NewDeps(cs, dyn))
		probetest.FreezeNow(chk.(*probefw.ManagedCheck).Deps(), now)

		res1 := probetest.Drive(t, t.Context(), chk.(*probefw.ManagedCheck).Deps(), chk)
		if res1.Pass {
			t.Fatalf("sweep 1 expected FAIL, got %+v", res1)
		}

		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", errors.New("403"))
		})
		res2 := probetest.Drive(t, t.Context(), chk.(*probefw.ManagedCheck).Deps(), chk)
		if res2.Pass {
			t.Fatalf("sweep 2 with carried active ephemeral gauge MUST remain Pass=false, got %+v", res2)
		}
		if m := probetest.FindMetric(t, "node_automation_argocd_repo_server_ephemeral_oom", map[string]string{
			"namespace": "argocd", "pod": "argocd-repo-server-ev1", "reason": "evicted_ephemeral_storage",
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected carried ephemeral gauge=1, got %v", m)
		}
	})

	t.Run("flux-kustomization-gitlock keeps Pass=false when GitRepository or Pod list returns 403", func(t *testing.T) {
		fluxSourceLockStaleGauge.Reset()
		t.Cleanup(fluxSourceLockStaleGauge.Reset)

		gr := gitRepoWithLock("flux-system", "infra", "stale .git/index.lock", now.Add(-15*time.Minute))
		p := sourceControllerPod("source-controller-0", true, true)
		cs := fake.NewSimpleClientset(p)
		dyn := probetest.OpDyn(gr)
		chk := NewFluxKustomizationHealthCheck(probetest.NewDeps(cs, dyn))
		probetest.FreezeNow(chk.(*probefw.ManagedCheck).Deps(), now)

		res1 := probetest.Drive(t, t.Context(), chk.(*probefw.ManagedCheck).Deps(), chk)
		if res1.Pass {
			t.Fatalf("sweep 1 expected FAIL, got %+v", res1)
		}

		// Sweep 2a: Pod list 403 -> carried gauge keeps Pass=false.
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", errors.New("403"))
		})
		res2 := probetest.Drive(t, t.Context(), chk.(*probefw.ManagedCheck).Deps(), chk)
		if res2.Pass {
			t.Fatalf("sweep 2a (pod 403) with carried gitlock gauge MUST remain Pass=false, got %+v", res2)
		}

		// Sweep 2b: GitRepository list 403 -> carried gauge keeps Pass=false.
		dyn.PrependReactor("list", "gitrepositories", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "source.toolkit.fluxcd.io", Resource: "gitrepositories"}, "", errors.New("403"))
		})
		res3 := probetest.Drive(t, t.Context(), chk.(*probefw.ManagedCheck).Deps(), chk)
		if res3.Pass {
			t.Fatalf("sweep 2b (gitrepository 403) with carried gitlock gauge MUST remain Pass=false, got %+v", res3)
		}
		if m := probetest.FindMetric(t, "node_automation_flux_source_git_lock_stale", map[string]string{
			"namespace": "flux-system", "name": "infra", "backing": "pvc",
		}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected carried gitlock gauge=1, got %v", m)
		}
	})
}
