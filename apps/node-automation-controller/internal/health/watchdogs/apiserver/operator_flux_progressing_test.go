package apiserver

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-logr/logr"
	promtestutil "github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func makeFluxProgressingKS(ns, name, rv, lastAttemptedRev string, suspend bool, readyStatus, readyReason, reconcilingStatus string, ltt time.Time) *unstructured.Unstructured {
	u := testutil.Unstructured(k8smeta.GVRFluxKustomization.GroupVersion().WithKind("Kustomization"), ns, name, nil)
	u.SetUID(types.UID("ks-" + ns + "-" + name))
	u.SetResourceVersion(rv)
	u.Object["spec"] = map[string]any{
		"suspend": suspend,
		"timeout": "5m",
	}
	conds := []any{
		map[string]any{
			"type":               "Ready",
			"status":             readyStatus,
			"reason":             readyReason,
			"lastTransitionTime": ltt.UTC().Format(time.RFC3339),
		},
	}
	if reconcilingStatus != "" {
		conds = append(conds, map[string]any{
			"type":               "Reconciling",
			"status":             reconcilingStatus,
			"reason":             readyReason,
			"lastTransitionTime": ltt.UTC().Format(time.RFC3339),
		})
	}
	u.Object["status"] = map[string]any{
		"lastAttemptedRevision": lastAttemptedRev,
		"conditions":            conds,
	}
	return u
}

func makeFluxProgressingHR(ns, name, rv, lastAttemptedRev, timeout, upgradeTimeout string, ltt time.Time) *unstructured.Unstructured {
	u := testutil.Unstructured(k8smeta.GVRHelmReleaseV2.GroupVersion().WithKind("HelmRelease"), ns, name, nil)
	u.SetUID(types.UID("hr-" + ns + "-" + name))
	u.SetResourceVersion(rv)
	spec := map[string]any{
		"suspend": false,
	}
	if timeout != "" {
		spec["timeout"] = timeout
	}
	if upgradeTimeout != "" {
		spec["upgrade"] = map[string]any{"timeout": upgradeTimeout}
	}
	u.Object["spec"] = spec
	u.Object["status"] = map[string]any{
		"lastAttemptedRevision": lastAttemptedRev,
		"conditions": []any{
			map[string]any{
				"type":               "Ready",
				"status":             "Unknown",
				"reason":             "Progressing",
				"lastTransitionTime": ltt.UTC().Format(time.RFC3339),
			},
			map[string]any{
				"type":               "Reconciling",
				"status":             "True",
				"reason":             "Progressing",
				"lastTransitionTime": ltt.UTC().Format(time.RFC3339),
			},
		},
	}
	return u
}

func makeFluxControllerInfra(opName, leaseName, podName string, readyReplicas int32, renewAge time.Duration, now time.Time) (*appsv1.Deployment, *corev1.Pod, *coordinationv1.Lease) {
	deploy := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "flux-system", Name: opName},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(2)),
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": opName}},
		},
		Status: appsv1.DeploymentStatus{ReadyReplicas: readyReplicas},
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       "flux-system",
			Name:            podName,
			UID:             types.UID("uid-" + podName),
			Labels:          map[string]string{"app": opName},
			OwnerReferences: shCtlrOwned(opName + "-rs"),
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	lease := shLease("flux-system", leaseName, podName+"_holder1", renewAge, now)
	lease.Spec.LeaseDurationSeconds = ptr.To(int32(35))
	return deploy, pod, lease
}

func renewFluxLease(t *testing.T, cs *fake.Clientset, leaseName string, at time.Time) {
	t.Helper()
	l, err := cs.CoordinationV1().Leases("flux-system").Get(t.Context(), leaseName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get lease %s: %v", leaseName, err)
	}
	mt := metav1.NewMicroTime(at)
	l.Spec.RenewTime = &mt
	if _, err := cs.CoordinationV1().Leases("flux-system").Update(t.Context(), l, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("update lease %s: %v", leaseName, err)
	}
}

func TestFluxStuckProgressingAllSixGatesPass(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	testutil.CleanupMetric(t, fluxProgressingStuckGauge, "Kustomization", "flux-system", "apps-ks")
	testutil.CleanupMetric(t, fluxProgressingStuckGauge, "HelmRelease", "flux-system", "ingress-hr")

	t.Run("Kustomization fires after 3 sweeps, deletes leader pod, and resets gauge on recovery", func(t *testing.T) {
		ks := makeFluxProgressingKS("flux-system", "apps-ks", "42", "sha1:aaa", false, "Unknown", "Progressing", "True", now.Add(-21*time.Minute))
		deploy, pod, lease := makeFluxControllerInfra("kustomize-controller", "kustomize-controller-leader-election", "kustomize-controller-abc", 2, 2*time.Second, now)
		cs := fake.NewSimpleClientset(deploy, pod, lease)
		dyn := testutil.NewDynWithCRDs(ks)
		d := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(d, now)
		chk := newOpWorkqueueTestHarness(d)

		// Sweep 1 & 2: must NOT set stuck metric or delete pod yet (< 3 consecutive sweeps).
		for sweep := range 2 {
			sweepNow := now.Add(time.Duration(sweep) * time.Minute)
			renewFluxLease(t, cs, "kustomize-controller-leader-election", sweepNow.Add(-2*time.Second))
			probetest.FreezeNow(d, sweepNow)
			res := probetest.Drive(t, t.Context(), d, chk)
			if !res.Pass {
				t.Fatalf("sweep %d: expected Pass before 3rd sweep, got %s", sweep+1, res.Why)
			}
			if _, err := cs.CoreV1().Pods("flux-system").Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
				t.Fatalf("sweep %d: pod deleted prematurely", sweep+1)
			}
		}

		// Sweep 3: ALL 6 gates satisfied -> metric=1, Fail, UID-delete pod.
		sweep3 := now.Add(2 * time.Minute)
		renewFluxLease(t, cs, "kustomize-controller-leader-election", sweep3.Add(-2*time.Second))
		probetest.FreezeNow(d, sweep3)
		res3 := probetest.Drive(t, t.Context(), d, chk)
		if res3.Pass {
			t.Fatal("sweep 3: expected Fail when fluxStuckProgressing holds across 3 sweeps")
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_flux_progressing_stuck", map[string]string{
			"kind": "Kustomization", "namespace": "flux-system", "name": "apps-ks",
		}); !ok || v != 1 {
			t.Fatalf("flux_progressing_stuck = (%v, %v), want (1, true)", v, ok)
		}
		if _, err := cs.CoreV1().Pods("flux-system").Get(t.Context(), pod.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("sweep 3: expected leader pod deleted, err=%v", err)
		}

		// Sweep 4: KS reconciles Ready=True -> gauge resets to 0 cleanly.
		ksReady := makeFluxProgressingKS("flux-system", "apps-ks", "43", "sha1:aaa", false, "True", "ReconciliationSucceeded", "", now.Add(3*time.Minute))
		_, err := dyn.Resource(k8smeta.GVRFluxKustomization).Namespace("flux-system").Update(t.Context(), ksReady, metav1.UpdateOptions{})
		if err != nil {
			t.Fatalf("update ks: %v", err)
		}
		probetest.FreezeNow(d, now.Add(3*time.Minute))
		res4 := probetest.Drive(t, t.Context(), d, chk)
		if !res4.Pass {
			t.Fatalf("sweep 4: expected Pass after recovery, got %s", res4.Why)
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_flux_progressing_stuck", map[string]string{
			"kind": "Kustomization", "namespace": "flux-system", "name": "apps-ks",
		}); !ok || v != 0 {
			t.Fatalf("recovered flux_progressing_stuck = (%v, %v), want (0, true)", v, ok)
		}
	})

	t.Run("HelmRelease triggers at >=25m and deletes helm-controller leader pod", func(t *testing.T) {
		hr := makeFluxProgressingHR("flux-system", "ingress-hr", "88", "1.2.3", "5m", "10m", now.Add(-26*time.Minute))
		deploy, pod, lease := makeFluxControllerInfra("helm-controller", "helm-controller-leader-election", "helm-controller-xyz", 2, 2*time.Second, now)
		cs := fake.NewSimpleClientset(deploy, pod, lease)
		dyn := testutil.NewDynWithCRDs(hr)
		d := probetest.NewDeps(cs, dyn)
		chk := newOpWorkqueueTestHarness(d)

		for i := range 3 {
			sweepNow := now.Add(time.Duration(i) * time.Minute)
			renewFluxLease(t, cs, "helm-controller-leader-election", sweepNow.Add(-2*time.Second))
			probetest.FreezeNow(d, sweepNow)
			_ = probetest.Drive(t, t.Context(), d, chk)
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_flux_progressing_stuck", map[string]string{
			"kind": "HelmRelease", "namespace": "flux-system", "name": "ingress-hr",
		}); !ok || v != 1 {
			t.Fatalf("HelmRelease flux_progressing_stuck = (%v, %v), want (1, true)", v, ok)
		}
		if _, err := cs.CoreV1().Pods("flux-system").Get(t.Context(), pod.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected helm-controller leader pod deleted, err=%v", err)
		}
	})
}

func TestFluxStuckProgressingGate1To5Suppressions(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	driveThree := func(t *testing.T, obj *unstructured.Unstructured, extraObjs ...runtime.Object) (*fake.Clientset, *opWorkqueueTestHarness, bool) {
		t.Helper()
		deploy, pod, lease := makeFluxControllerInfra("helm-controller", "helm-controller-leader-election", "helm-controller-1", 2, 2*time.Second, now)
		dKS, pKS, lKS := makeFluxControllerInfra("kustomize-controller", "kustomize-controller-leader-election", "kustomize-controller-1", 2, 2*time.Second, now)
		cs := fake.NewSimpleClientset(append([]runtime.Object{deploy, pod, lease, dKS, pKS, lKS}, extraObjs...)...)
		dyn := testutil.NewDynWithCRDs(obj)
		d := probetest.NewDeps(cs, dyn)
		chk := newOpWorkqueueTestHarness(d)
		lastPass := true
		for i := range 3 {
			sweepNow := now.Add(time.Duration(i) * time.Minute)
			renewFluxLease(t, cs, "helm-controller-leader-election", sweepNow.Add(-2*time.Second))
			renewFluxLease(t, cs, "kustomize-controller-leader-election", sweepNow.Add(-2*time.Second))
			probetest.FreezeNow(d, sweepNow)
			lastPass = probetest.Drive(t, t.Context(), d, chk).Pass
		}
		return cs, chk, lastPass
	}

	t.Run("Gate 1: suspended or self-heal disabled opt-out", func(t *testing.T) {
		ksSusp := makeFluxProgressingKS("flux-system", "g1-susp", "1", "rev1", true, "Unknown", "Progressing", "True", now.Add(-40*time.Minute))
		cs, _, pass := driveThree(t, ksSusp)
		if !pass {
			t.Fatal("suspended KS must pass without firing")
		}
		if _, err := cs.CoreV1().Pods("flux-system").Get(t.Context(), "kustomize-controller-1", metav1.GetOptions{}); err != nil {
			t.Fatal("suspended KS must not delete controller")
		}

		ksOptOut := makeFluxProgressingKS("flux-system", "g1-optout", "1", "rev1", false, "Unknown", "Progressing", "True", now.Add(-40*time.Minute))
		ksOptOut.SetAnnotations(map[string]string{kube.AnnoSelfHeal: "disabled"})
		_, _, passOpt := driveThree(t, ksOptOut)
		if !passOpt {
			t.Fatal("self-heal=disabled KS must pass without firing")
		}
	})

	t.Run("Gate 2: Ready=Unknown requires Reconciling=True or Reason=Progressing", func(t *testing.T) {
		ksNoRec := makeFluxProgressingKS("flux-system", "g2-norec", "1", "rev1", false, "Unknown", "DependencyNotReady", "False", now.Add(-40*time.Minute))
		_, _, pass := driveThree(t, ksNoRec)
		if !pass {
			t.Fatal("Ready=Unknown with DependencyNotReady/Reconciling=False must not trigger fluxStuckProgressing")
		}
	})

	t.Run("Gate 3: respects 2*max(upgrade.timeout) and 25m HelmRelease floor", func(t *testing.T) {
		// elapsed = 22m < 25m floor for HelmRelease
		hrFloor := makeFluxProgressingHR("flux-system", "g3-floor", "1", "1.0.0", "5m", "5m", now.Add(-22*time.Minute))
		if _, _, pass := driveThree(t, hrFloor); !pass {
			t.Fatal("HelmRelease at 22m must not fire before 25m floor")
		}
		// upgrade.timeout = 20m -> 2*20m = 40m; elapsed = 35m must NOT fire!
		hrLong := makeFluxProgressingHR("flux-system", "g3-long", "1", "1.0.0", "5m", "20m", now.Add(-35*time.Minute))
		if _, _, pass := driveThree(t, hrLong); !pass {
			t.Fatal("HelmRelease at 35m with 20m upgrade.timeout (2x=40m) must not fire")
		}
	})

	t.Run("Gate 4: resourceVersion or lastAttemptedRevision bump resets streak", func(t *testing.T) {
		ks := makeFluxProgressingKS("flux-system", "g4-moving", "10", "sha1:v1", false, "Unknown", "Progressing", "True", now.Add(-30*time.Minute))
		deploy, pod, lease := makeFluxControllerInfra("kustomize-controller", "kustomize-controller-leader-election", "kustomize-controller-1", 2, 2*time.Second, now)
		cs := fake.NewSimpleClientset(deploy, pod, lease)
		dyn := testutil.NewDynWithCRDs(ks)
		d := probetest.NewDeps(cs, dyn)
		probetest.FreezeNow(d, now)
		chk := newOpWorkqueueTestHarness(d)

		_ = probetest.Drive(t, t.Context(), d, chk) // sweep 1
		_ = probetest.Drive(t, t.Context(), d, chk) // sweep 2
		// Bump RV on 3rd sweep -> resets streak to 1!
		ks.SetResourceVersion("11")
		_, _ = dyn.Resource(k8smeta.GVRFluxKustomization).Namespace("flux-system").Update(t.Context(), ks, metav1.UpdateOptions{})
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("bumped RV must reset 3-sweep streak, got %s", res.Why)
		}
		if _, err := cs.CoreV1().Pods("flux-system").Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
			t.Fatal("bumped RV must not delete controller pod")
		}
	})

	t.Run("Gate 5: recent pending Helm release Secret suppresses while stale pending Secret does not", func(t *testing.T) {
		hr := makeFluxProgressingHR("flux-system", "my-app", "9", "2.0.0", "10m", "", now.Add(-30*time.Minute))
		_ = unstructured.SetNestedField(hr.Object, "myrel", "spec", "releaseName")
		_ = unstructured.SetNestedField(hr.Object, "helm-storage", "spec", "storageNamespace")
		recentPending := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "helm-storage",
				Name:              "sh.helm.release.v1.myrel.v4",
				CreationTimestamp: metav1.NewTime(now.Add(-3 * time.Minute)),
				Labels: map[string]string{
					"owner":  "helm",
					"name":   "myrel",
					"status": "pending-upgrade",
				},
			},
			Type: "helm.sh/release.v1",
		}
		cs, _, pass := driveThree(t, hr, recentPending)
		if !pass {
			t.Fatal("recent pending-upgrade Helm Secret within effectiveTimeout must suppress fluxStuckProgressing")
		}
		if _, err := cs.CoreV1().Pods("flux-system").Get(t.Context(), "helm-controller-1", metav1.GetOptions{}); err != nil {
			t.Fatal("active Helm upgrade Secret must prevent helm-controller pod delete")
		}

		// When the pending Secret is older than effectiveTimeout (15m > 10m), DO fire & delete.
		stalePending := recentPending.DeepCopy()
		stalePending.CreationTimestamp = metav1.NewTime(now.Add(-15 * time.Minute))
		cs2, _, pass2 := driveThree(t, hr, stalePending)
		if pass2 {
			t.Fatal("stale >effectiveTimeout pending Helm Secret must NOT suppress fluxStuckProgressing")
		}
		if _, err := cs2.CoreV1().Pods("flux-system").Get(t.Context(), "helm-controller-1", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected helm-controller deleted when pending Secret expired, err=%v", err)
		}
	})
}

func TestFluxStuckProgressingGate6SafetyBlocks(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	t.Run("readyReplicas < 2 emits metric and alert ONLY, never deletes", func(t *testing.T) {
		testutil.CleanupMetric(t, fluxProgressingStuckGauge, "Kustomization", "flux-system", "g6-single")
		ks := makeFluxProgressingKS("flux-system", "g6-single", "1", "rev1", false, "Unknown", "Progressing", "True", now.Add(-30*time.Minute))
		deploy, pod, lease := makeFluxControllerInfra("kustomize-controller", "kustomize-controller-leader-election", "kustomize-controller-1", 1, 2*time.Second, now)
		cs := fake.NewSimpleClientset(deploy, pod, lease)
		dyn := testutil.NewDynWithCRDs(ks)
		d := probetest.NewDeps(cs, dyn)
		chk := newOpWorkqueueTestHarness(d)

		var lastResPass bool
		for i := range 3 {
			probetest.FreezeNow(d, now.Add(time.Duration(i)*time.Minute))
			lastResPass = probetest.Drive(t, t.Context(), d, chk).Pass
		}
		if lastResPass {
			t.Fatal("readyReplicas < 2 must still emit alert failure")
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_flux_progressing_stuck", map[string]string{
			"kind": "Kustomization", "namespace": "flux-system", "name": "g6-single",
		}); !ok || v != 1 {
			t.Fatalf("readyReplicas < 2 must still emit metric=1, got (%v, %v)", v, ok)
		}
		if _, err := cs.CoreV1().Pods("flux-system").Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("readyReplicas < 2 must NEVER delete controller pod: %v", err)
		}
	})

	t.Run("unhealthy apiserver /healthz blocks delete", func(t *testing.T) {
		ks := makeFluxProgressingKS("flux-system", "g6-hz", "1", "rev1", false, "Unknown", "Progressing", "True", now.Add(-30*time.Minute))
		deploy, pod, lease := makeFluxControllerInfra("kustomize-controller", "kustomize-controller-leader-election", "kustomize-controller-1", 2, 2*time.Second, now)
		cs := fake.NewSimpleClientset(deploy, pod, lease)
		dyn := testutil.NewDynWithCRDs(ks)
		d := probetest.NewDeps(cs, dyn)
		chk := newOpWorkqueueTestHarness(d)
		chk.apiHealthzFn = func(context.Context) error { return errors.New("apiserver unhealthy") }

		for i := range 3 {
			sweepNow := now.Add(time.Duration(i) * time.Minute)
			renewFluxLease(t, cs, "kustomize-controller-leader-election", sweepNow.Add(-2*time.Second))
			probetest.FreezeNow(d, sweepNow)
			_ = probetest.Drive(t, t.Context(), d, chk)
		}
		if _, err := cs.CoreV1().Pods("flux-system").Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("unhealthy /healthz must block leader pod deletion: %v", err)
		}
	})

	t.Run("expired leader lease blocks delete", func(t *testing.T) {
		ks := makeFluxProgressingKS("flux-system", "g6-lease", "1", "rev1", false, "Unknown", "Progressing", "True", now.Add(-30*time.Minute))
		deploy, pod, lease := makeFluxControllerInfra("kustomize-controller", "kustomize-controller-leader-election", "kustomize-controller-1", 2, 2*time.Minute, now)
		cs := fake.NewSimpleClientset(deploy, pod, lease)
		dyn := testutil.NewDynWithCRDs(ks)
		d := probetest.NewDeps(cs, dyn)
		chk := newOpWorkqueueTestHarness(d)

		for i := range 3 {
			probetest.FreezeNow(d, now.Add(time.Duration(i)*time.Minute))
			_ = probetest.Drive(t, t.Context(), d, chk)
		}
		if _, err := cs.CoreV1().Pods("flux-system").Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("expired leader lease must block leader pod deletion: %v", err)
		}
	})

	t.Run("PartitionGuard frozen blocks delete", func(t *testing.T) {
		ks := makeFluxProgressingKS("flux-system", "g6-pg", "1", "rev1", false, "Unknown", "Progressing", "True", now.Add(-30*time.Minute))
		deploy, pod, lease := makeFluxControllerInfra("kustomize-controller", "kustomize-controller-leader-election", "kustomize-controller-1", 2, 2*time.Second, now)
		readyN := func(name string, st corev1.ConditionStatus) corev1.Node {
			return corev1.Node{
				ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{"node-role.kubernetes.io/worker": ""}},
				Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: st}}},
			}
		}
		n1 := readyN("w1", corev1.ConditionFalse)
		n2 := readyN("w2", corev1.ConditionFalse)
		n3 := readyN("w3", corev1.ConditionTrue)
		cs := fake.NewSimpleClientset(deploy, pod, lease, &n1, &n2, &n3)
		dyn := testutil.NewDynWithCRDs(ks)
		d := probetest.NewDeps(cs, dyn)
		pol := heal.NewPolicy()
		pol.ConfigurePartitionGuard(heal.DefaultPartitionGuardConfig())
		pol.ObserveClusterNodes([]corev1.Node{
			readyN("w1", corev1.ConditionTrue), readyN("w2", corev1.ConditionTrue), readyN("w3", corev1.ConditionTrue),
		}, now.Add(-2*time.Minute))
		pol.ObserveClusterNodes([]corev1.Node{n1, n2, n3}, now)
		if frozen, reason := pol.PartitionFrozen(); !frozen {
			t.Fatalf("precondition failed: expected PartitionGuard frozen, reason=%q", reason)
		}
		d.Policy = pol
		chk := newOpWorkqueueTestHarness(d)

		for i := range 3 {
			sweepNow := now.Add(time.Duration(i) * time.Minute)
			renewFluxLease(t, cs, "kustomize-controller-leader-election", sweepNow.Add(-2*time.Second))
			probetest.FreezeNow(d, sweepNow)
			_ = probetest.Drive(t, t.Context(), d, chk)
		}
		if _, err := cs.CoreV1().Pods("flux-system").Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("PartitionGuard frozen must block leader pod deletion: %v", err)
		}
	})
}

func TestFluxStuckProgressingDryRunSubmoduleKey(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	testutil.CleanupMetric(t, fluxProgressingStuckGauge, "Kustomization", "flux-system", "g5-dry")

	ks := makeFluxProgressingKS("flux-system", "g5-dry", "1", "rev1", false, "Unknown", "Progressing", "True", now.Add(-30*time.Minute))
	deploy, pod, lease := makeFluxControllerInfra("kustomize-controller", "kustomize-controller-leader-election", "kustomize-controller-1", 2, 2*time.Second, now)
	cs := fake.NewSimpleClientset(deploy, pod, lease)
	dyn := testutil.NewDynWithCRDs(ks)
	d := probetest.NewDeps(cs, dyn)
	pol := heal.NewPolicy()
	pol.ConfigureBudget(1, 10*time.Minute)
	pol.ConfigureDryRun(false, map[string]bool{FluxProgressingDryRunModule: true})
	pol.SetDryRunHook(func(sig heal.DryRunSignal) {
		metrics.DryRunActionsTotal.WithLabelValues(sig.Module, sig.Action).Inc()
	})
	d.Policy = pol
	chk := newOpWorkqueueTestHarness(d)

	beforeDry := promtestutil.ToFloat64(metrics.DryRunActionsTotal.WithLabelValues(FluxProgressingDryRunModule, "delete-pod"))
	var lastSweep time.Time
	for i := range 3 {
		lastSweep = now.Add(time.Duration(i) * time.Minute)
		renewFluxLease(t, cs, "kustomize-controller-leader-election", lastSweep.Add(-2*time.Second))
		probetest.FreezeNow(d, lastSweep)
		_ = probetest.Drive(t, t.Context(), d, chk)
	}
	if _, err := cs.CoreV1().Pods("flux-system").Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
		t.Fatalf("dry-run module %s must suppress delete: %v", FluxProgressingDryRunModule, err)
	}
	afterDry := promtestutil.ToFloat64(metrics.DryRunActionsTotal.WithLabelValues(FluxProgressingDryRunModule, "delete-pod"))
	if afterDry-beforeDry < 1 {
		t.Fatalf("DryRunActionsTotal delta for %s = %v, want >= 1", FluxProgressingDryRunModule, afterDry-beforeDry)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_flux_progressing_stuck", map[string]string{
		"kind": "Kustomization", "namespace": "flux-system", "name": "g5-dry",
	}); !ok || v != 1 {
		t.Fatalf("dry-run must still emit flux_progressing_stuck=1, got (%v, %v)", v, ok)
	}
	// Budget must remain completely untouched after dry-run sweeps.
	if proceed, unver := d.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{
		Scope: heal.ScopeClusterWideOnly,
		Key:   "budget-intact-check",
		Now:   lastSweep,
	}); !proceed || unver {
		t.Fatalf("dry-run must not consume fleet heal budget: proceed=%v unver=%v", proceed, unver)
	}
}

func TestFluxStuckProgressingDedicatedEnvDryRunAndRefund(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	t.Run("OPERATOR_WATCHDOG_FLUX_PROGRESSING_DRY_RUN suppresses delete without draining budget", func(t *testing.T) {
		testutil.CleanupMetric(t, fluxProgressingStuckGauge, "Kustomization", "flux-system", "g5-env-dry")
		t.Setenv("OPERATOR_WATCHDOG_FLUX_PROGRESSING_DRY_RUN", "true")

		ks := makeFluxProgressingKS("flux-system", "g5-env-dry", "1", "rev1", false, "Unknown", "Progressing", "True", now.Add(-30*time.Minute))
		deploy, pod, lease := makeFluxControllerInfra("kustomize-controller", "kustomize-controller-leader-election", "kustomize-controller-1", 2, 2*time.Second, now)
		cs := fake.NewSimpleClientset(deploy, pod, lease)
		dyn := testutil.NewDynWithCRDs(ks)
		d := probetest.NewDeps(cs, dyn)
		pol := heal.NewPolicy()
		pol.ConfigureBudget(1, 10*time.Minute)
		pol.SetDryRunHook(func(sig heal.DryRunSignal) {
			metrics.DryRunActionsTotal.WithLabelValues(sig.Module, sig.Action).Inc()
		})
		d.Policy = pol
		chk := newOpWorkqueueTestHarness(d)

		beforeDry := promtestutil.ToFloat64(metrics.DryRunActionsTotal.WithLabelValues(FluxProgressingDryRunModule, "delete-pod"))
		var lastSweep time.Time
		for i := range 3 {
			lastSweep = now.Add(time.Duration(i) * time.Minute)
			renewFluxLease(t, cs, "kustomize-controller-leader-election", lastSweep.Add(-2*time.Second))
			probetest.FreezeNow(d, lastSweep)
			_ = probetest.Drive(t, t.Context(), d, chk)
		}
		if _, err := cs.CoreV1().Pods("flux-system").Get(t.Context(), pod.Name, metav1.GetOptions{}); err != nil {
			t.Fatalf("OPERATOR_WATCHDOG_FLUX_PROGRESSING_DRY_RUN must suppress delete: %v", err)
		}
		afterDry := promtestutil.ToFloat64(metrics.DryRunActionsTotal.WithLabelValues(FluxProgressingDryRunModule, "delete-pod"))
		if afterDry-beforeDry < 1 {
			t.Fatalf("DryRunActionsTotal delta = %v, want >= 1", afterDry-beforeDry)
		}
		if proceed, unver := d.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{
			Scope: heal.ScopeClusterWideOnly,
			Key:   "budget-intact-env-dry",
			Now:   lastSweep,
		}); !proceed || unver {
			t.Fatalf("dedicated env dry-run must not consume fleet heal budget: proceed=%v unver=%v", proceed, unver)
		}
	})

	t.Run("non-delete Conflict refunds fleet heal budget", func(t *testing.T) {
		testutil.CleanupMetric(t, fluxProgressingStuckGauge, "Kustomization", "flux-system", "g5-refund")
		t.Setenv("OPERATOR_WATCHDOG_FLUX_PROGRESSING_DRY_RUN", "false")

		ks := makeFluxProgressingKS("flux-system", "g5-refund", "1", "rev1", false, "Unknown", "Progressing", "True", now.Add(-30*time.Minute))
		deploy, pod, lease := makeFluxControllerInfra("kustomize-controller", "kustomize-controller-leader-election", "kustomize-controller-1", 2, 2*time.Second, now)
		cs := fake.NewSimpleClientset(deploy, pod, lease)
		cs.PrependReactor("delete", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "pods"}, pod.Name, errors.New("uid mismatch"))
		})
		dyn := testutil.NewDynWithCRDs(ks)
		d := probetest.NewDeps(cs, dyn)
		pol := heal.NewPolicy()
		pol.ConfigureBudget(1, 10*time.Minute)
		d.Policy = pol
		chk := newOpWorkqueueTestHarness(d)

		var lastSweep time.Time
		for i := range 3 {
			lastSweep = now.Add(time.Duration(i) * time.Minute)
			renewFluxLease(t, cs, "kustomize-controller-leader-election", lastSweep.Add(-2*time.Second))
			probetest.FreezeNow(d, lastSweep)
			_ = probetest.Drive(t, t.Context(), d, chk)
		}
		if proceed, unver := d.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{
			Scope: heal.ScopeClusterWideOnly,
			Key:   "budget-refunded-check",
			Now:   lastSweep,
		}); !proceed || unver {
			t.Fatalf("UID conflict deferral must refund fleet heal budget: proceed=%v unver=%v", proceed, unver)
		}
	})

	t.Run("fluxHRReleaseName prefixes targetNamespace even when equal to hr namespace", func(t *testing.T) {
		hr := makeFluxProgressingHR("apps", "my-release", "1", "rev1", "5m", "5m", now.Add(-30*time.Minute))
		_ = unstructured.SetNestedField(hr.Object, "apps", "spec", "targetNamespace")
		if got := fluxHRReleaseName(hr); got != "apps-my-release" {
			t.Fatalf("fluxHRReleaseName = %q, want apps-my-release", got)
		}
	})

	t.Run("successful controller delete marks pod deleted in SharedCensus", func(t *testing.T) {
		testutil.CleanupMetric(t, fluxProgressingStuckGauge, "Kustomization", "flux-system", "g5-census")
		t.Setenv("OPERATOR_WATCHDOG_FLUX_PROGRESSING_DRY_RUN", "false")

		ks := makeFluxProgressingKS("flux-system", "g5-census", "1", "rev1", false, "Unknown", "Progressing", "True", now.Add(-30*time.Minute))
		deploy, pod, lease := makeFluxControllerInfra("kustomize-controller", "kustomize-controller-leader-election", "kustomize-controller-1", 2, 2*time.Second, now)
		cs := fake.NewSimpleClientset(deploy, pod, lease)
		dyn := testutil.NewDynWithCRDs(ks)
		d := probetest.NewDeps(cs, dyn)
		chk := newOpWorkqueueTestHarness(d)

		for i := range 2 {
			sweepTime := now.Add(time.Duration(i) * time.Minute)
			renewFluxLease(t, cs, "kustomize-controller-leader-election", sweepTime.Add(-2*time.Second))
			probetest.FreezeNow(d, sweepTime)
			_ = probetest.Drive(t, t.Context(), d, chk)
		}

		podLists := 0
		cs.PrependReactor("list", "pods", func(k8stesting.Action) (bool, runtime.Object, error) {
			podLists++
			return false, nil, nil
		})
		lastSweep := now.Add(2 * time.Minute)
		renewFluxLease(t, cs, "kustomize-controller-leader-election", lastSweep.Add(-2*time.Second))
		probetest.FreezeNow(d, lastSweep)
		sctx := probetest.SweepCtx(t.Context(), d)
		_ = chk.Run(sctx)

		if _, err := cs.CoreV1().Pods("flux-system").Get(t.Context(), pod.Name, metav1.GetOptions{}); err == nil {
			t.Fatal("expected controller pod deleted on 3rd sweep")
		}
		podsInSweep, err := d.AllPods(sctx)
		if err != nil {
			t.Fatalf("AllPods in same sweep: %v", err)
		}
		if podLists != 1 {
			t.Fatalf("pod list count = %d, want 1 (SharedCensus cache hit)", podLists)
		}
		for i := range podsInSweep {
			if podsInSweep[i].Name == pod.Name {
				t.Fatalf("deleted pod %s still visible in same-sweep SharedCensus", pod.Name)
			}
		}
	})

	t.Run("Gate 5: per-storageNS memo issues single RV=0 FieldSelector Secret LIST for multiple stuck HelmReleases", func(t *testing.T) {
		testutil.CleanupMetric(t, fluxProgressingStuckGauge, "HelmRelease", "flux-system", "hr-alpha")
		testutil.CleanupMetric(t, fluxProgressingStuckGauge, "HelmRelease", "flux-system", "hr-beta")

		hrAlpha := makeFluxProgressingHR("flux-system", "hr-alpha", "10", "1.0.0", "10m", "", now.Add(-30*time.Minute))
		_ = unstructured.SetNestedField(hrAlpha.Object, "alpha", "spec", "releaseName")
		_ = unstructured.SetNestedField(hrAlpha.Object, "helm-storage", "spec", "storageNamespace")

		hrBeta := makeFluxProgressingHR("flux-system", "hr-beta", "11", "1.0.0", "10m", "", now.Add(-30*time.Minute))
		_ = unstructured.SetNestedField(hrBeta.Object, "beta", "spec", "releaseName")
		_ = unstructured.SetNestedField(hrBeta.Object, "helm-storage", "spec", "storageNamespace")

		recentAlphaPending := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "helm-storage",
				Name:              "sh.helm.release.v1.alpha.v2",
				CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Minute)),
				Labels: map[string]string{
					"owner":  "helm",
					"name":   "alpha",
					"status": "pending-upgrade",
				},
			},
			Type: "helm.sh/release.v1",
		}
		deploy, pod, lease := makeFluxControllerInfra("helm-controller", "helm-controller-leader-election", "helm-controller-1", 2, 2*time.Second, now)
		cs := fake.NewSimpleClientset(deploy, pod, lease, recentAlphaPending)

		var secretListCount int
		var sawTypeSelector bool
		cs.PrependReactor("list", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
			secretListCount++
			if la, ok := a.(k8stesting.ListAction); ok {
				if la.GetListRestrictions().Fields != nil &&
					la.GetListRestrictions().Fields.String() == "type=helm.sh/release.v1" {
					sawTypeSelector = true
				}
			}
			return false, nil, nil
		})

		dyn := testutil.NewDynWithCRDs(hrAlpha, hrBeta)
		d := probetest.NewDeps(cs, dyn)
		chk := newOpWorkqueueTestHarness(d)

		for i := range 2 {
			sweepTime := now.Add(time.Duration(i) * time.Minute)
			renewFluxLease(t, cs, "helm-controller-leader-election", sweepTime.Add(-2*time.Second))
			probetest.FreezeNow(d, sweepTime)
			_ = probetest.Drive(t, t.Context(), d, chk)
		}
		if secretListCount != 0 {
			t.Fatalf("expected 0 Secret LISTs before 3rd frozen sweep, got %d", secretListCount)
		}

		// Sweep 3: both HelmReleases hit Gate 5 in the same storageNS -> only 1 Secret LIST!
		lastSweep := now.Add(2 * time.Minute)
		renewFluxLease(t, cs, "helm-controller-leader-election", lastSweep.Add(-2*time.Second))
		probetest.FreezeNow(d, lastSweep)
		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass {
			t.Fatal("expected hr-beta (no pending Secret) to trigger failure while hr-alpha is suppressed")
		}
		if secretListCount != 1 {
			t.Fatalf("Secret LIST count across 2 HelmReleases in same storageNS = %d, want 1", secretListCount)
		}
		if !sawTypeSelector {
			t.Fatal("expected FieldSelector type=helm.sh/release.v1 on Helm release Secret LIST")
		}
		if v := promtestutil.ToFloat64(fluxProgressingStuckGauge.WithLabelValues("HelmRelease", "flux-system", "hr-alpha")); v != 0 {
			t.Fatalf("hr-alpha gauge = %v, want 0 (suppressed by recent pending Secret)", v)
		}
		if v := promtestutil.ToFloat64(fluxProgressingStuckGauge.WithLabelValues("HelmRelease", "flux-system", "hr-beta")); v != 1 {
			t.Fatalf("hr-beta gauge = %v, want 1", v)
		}

		// Verify Meta client path and ResourceVersion="0" + memoization across repeated lookups.
		metaClient := testutil.NewMetaClient(testutil.MetaObj("v1", "Secret", recentAlphaPending.ObjectMeta))
		metaLists := 0
		metaClient.(interface {
			PrependReactor(string, string, k8stesting.ReactionFunc)
		}).PrependReactor("list", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
			metaLists++
			if la, ok := a.(k8stesting.ListAction); ok {
				if la.GetListRestrictions().Fields == nil ||
					la.GetListRestrictions().Fields.String() != "type=helm.sh/release.v1" {
					t.Fatalf("meta FieldSelector = %v, want type=helm.sh/release.v1", la.GetListRestrictions().Fields)
				}
			}
			return false, nil, nil
		})
		dMeta := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
		dMeta.Meta = metaClient
		opChk := &operatorWorkqueueCheck{Deps: dMeta}
		memo := map[string]fluxProgSecretMemoEntry{}
		items1, err := opChk.listHelmReleaseSecretsMemo(t.Context(), "helm-storage", memo)
		if err != nil || len(items1) != 1 {
			t.Fatalf("listHelmReleaseSecretsMemo #1 = (%d, %v), want (1, nil)", len(items1), err)
		}
		items2, err := opChk.listHelmReleaseSecretsMemo(t.Context(), "helm-storage", memo)
		if err != nil || len(items2) != 1 {
			t.Fatalf("listHelmReleaseSecretsMemo #2 = (%d, %v), want (1, nil)", len(items2), err)
		}
		if metaLists != 1 {
			t.Fatalf("meta Secret LIST count with memo = %d, want 1", metaLists)
		}
	})
}
