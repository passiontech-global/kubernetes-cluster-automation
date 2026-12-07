// env_secret_config_drift_test.go — coverage for env-secret-config-drift:
// envFrom & env[].valueFrom content hashing, 30m heavy cadence + 15m settle
// window, pod.CreationTimestamp self-resolution before Flag/Find, Secret 403
// graceful skip, deduped Warning Event, opt-in RestartTemplatePatch (env gate +
// annotation), system/DB-quorum/FluxPatchGate/maintenance/cap guards.
package resources

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

func makeEnvDriftDep(ns, name, cmEnvFrom, secKeyRef, secKey string, annos map[string]string, labels map[string]string) *appsv1.Deployment {
	if labels == nil {
		labels = map[string]string{"app": name}
	}
	var envFrom []corev1.EnvFromSource
	if cmEnvFrom != "" {
		envFrom = append(envFrom, corev1.EnvFromSource{
			ConfigMapRef: &corev1.ConfigMapEnvSource{
				LocalObjectReference: corev1.LocalObjectReference{Name: cmEnvFrom},
			},
		})
	}
	var env []corev1.EnvVar
	if secKeyRef != "" {
		env = append(env, corev1.EnvVar{
			Name: "API_TOKEN",
			ValueFrom: &corev1.EnvVarSource{
				SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: secKeyRef},
					Key:                  secKey,
				},
			},
		})
	}
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   ns,
			Name:        name,
			Annotations: annos,
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(1)),
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{
						Name:    "app",
						EnvFrom: envFrom,
						Env:     env,
					}},
				},
			},
		},
	}
}

func makeEnvDriftPod(ns, name string, labels map[string]string, createdAt time.Time) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         ns,
			Name:              name,
			Labels:            labels,
			CreationTimestamp: metav1.NewTime(createdAt),
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
}

func TestEnvDriftContentHash(t *testing.T) {
	refs := collectEnvDriftRefs(&corev1.PodSpec{
		InitContainers: []corev1.Container{{
			Name: "init",
			EnvFrom: []corev1.EnvFromSource{{
				SecretRef: &corev1.SecretEnvSource{
					LocalObjectReference: corev1.LocalObjectReference{Name: "init-sec"},
				},
			}},
		}},
		Containers: []corev1.Container{{
			Name: "app",
			EnvFrom: []corev1.EnvFromSource{{
				ConfigMapRef: &corev1.ConfigMapEnvSource{
					LocalObjectReference: corev1.LocalObjectReference{Name: "app-cm"},
				},
			}},
			Env: []corev1.EnvVar{{
				Name: "DB_PASS",
				ValueFrom: &corev1.EnvVarSource{
					SecretKeyRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: "db-sec"},
						Key:                  "password",
					},
				},
			}, {
				Name: "FEATURE_FLAG",
				ValueFrom: &corev1.EnvVarSource{
					ConfigMapKeyRef: &corev1.ConfigMapKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: "flag-cm"},
						Key:                  "flag",
					},
				},
			}},
		}},
	})

	cmData := map[string]map[string]string{
		"apps/app-cm":  {"k1": "v1"},
		"apps/flag-cm": {"flag": "off", "unrelated": "x"},
	}
	secData := map[string]map[string][]byte{
		"apps/init-sec": {"token": []byte("t1")},
		"apps/db-sec":   {"password": []byte("p1"), "other": []byte("o1")},
	}

	h1 := envDriftContentHash("apps", refs, cmData, secData)
	if h1 == "" {
		t.Fatal("expected non-empty hash")
	}
	if h2 := envDriftContentHash("apps", refs, cmData, secData); h2 != h1 {
		t.Fatal("hash not deterministic")
	}

	// Unrelated key in valueFrom-only secret/cm must NOT change hash.
	secData["apps/db-sec"]["other"] = []byte("o2")
	cmData["apps/flag-cm"]["unrelated"] = "y"
	if h3 := envDriftContentHash("apps", refs, cmData, secData); h3 != h1 {
		t.Fatal("unrelated key changed valueFrom hash")
	}

	// Referenced envFrom CM key change -> changes hash.
	cmData["apps/app-cm"]["k1"] = "v2"
	if h4 := envDriftContentHash("apps", refs, cmData, secData); h4 == h1 {
		t.Fatal("envFrom ConfigMap drift not detected")
	}
	cmData["apps/app-cm"]["k1"] = "v1"

	// Referenced valueFrom Secret key change -> changes hash.
	secData["apps/db-sec"]["password"] = []byte("p2")
	if h5 := envDriftContentHash("apps", refs, cmData, secData); h5 == h1 {
		t.Fatal("valueFrom SecretKeyRef drift not detected")
	}
	secData["apps/db-sec"]["password"] = []byte("p1")

	// Referenced initContainer envFrom Secret addition -> changes hash.
	secData["apps/init-sec"]["extra"] = []byte("e1")
	if h6 := envDriftContentHash("apps", refs, cmData, secData); h6 == h1 {
		t.Fatal("initContainer envFrom Secret drift not detected")
	}
}

func TestEnvDriftDetectObserveAndFreshPodSelfResolve(t *testing.T) {
	envSecretConfigDriftGauge.Reset()
	base := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)

	dep := makeEnvDriftDep("apps", "api", "api-cfg", "api-sec", "token", nil, nil)
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api-cfg"},
		Data:       map[string]string{"MODE": "prod"},
	}
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api-sec"},
		Data:       map[string][]byte{"token": []byte("v1")},
	}
	oldPod := makeEnvDriftPod("apps", "api-old", map[string]string{"app": "api"}, base.Add(-time.Hour))

	cs := fake.NewSimpleClientset(dep, cm, sec, oldPod)
	var patchCount int
	cs.PrependReactor("patch", "deployments", func(ktesting.Action) (bool, runtime.Object, error) {
		patchCount++
		return false, nil, nil
	})

	d := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(d, base)
	chk := NewEnvSecretConfigDrift(d)

	// Sweep 1: seeds baseline.
	res1 := probetest.Drive(t, t.Context(), d, chk)
	if !res1.Pass {
		t.Fatalf("seed sweep must pass: %+v", res1)
	}

	// Drift secret value.
	sec2 := sec.DeepCopy()
	sec2.Data["token"] = []byte("v2")
	_, _ = cs.CoreV1().Secrets("apps").Update(t.Context(), sec2, metav1.UpdateOptions{})

	// Sweep 2 at +31m (heavy cadence triggers): detects drift, arms 15m window, still Pass.
	probetest.FreezeNow(d, base.Add(31*time.Minute))
	res2 := probetest.Drive(t, t.Context(), d, chk)
	if !res2.Pass {
		t.Fatalf("first drift detection sweep inside 15m window must pass: %+v", res2)
	}

	// Sweep 3 at +40m (<30m since last scan): skips heavy scan, still Pass.
	probetest.FreezeNow(d, base.Add(40*time.Minute))
	res3 := probetest.Drive(t, t.Context(), d, chk)
	if !res3.Pass {
		t.Fatalf("inter-cadence sweep must pass when nothing emitted: %+v", res3)
	}

	// Sweep 4 at +62m (>=30m scan cadence, >=15m drift age): flags FAIL + gauge=1 + 1 Warning Event, NO patch (opt-in off).
	probetest.FreezeNow(d, base.Add(62*time.Minute))
	res4 := probetest.Drive(t, t.Context(), d, chk)
	if res4.Pass {
		t.Fatal("expected FAIL once drift persisted >= 15m")
	}
	if got := testutil.ToFloat64(envSecretConfigDriftGauge.WithLabelValues("apps", "api", "Deployment")); got != 1 {
		t.Fatalf("gauge = %v, want 1", got)
	}
	if patchCount != 0 {
		t.Fatalf("opt-out/default reload patched deployment (%d)", patchCount)
	}
	evs, _ := cs.EventsV1().Events(metav1.NamespaceDefault).List(t.Context(), metav1.ListOptions{})
	if len(evs.Items) != 1 || evs.Items[0].Reason != envDriftEventReason {
		t.Fatalf("expected 1 Warning Event %s, got %+v", envDriftEventReason, evs.Items)
	}

	// Sweep 5 at +70m (inter-cadence): carries FAIL + gauge=1 forward.
	probetest.FreezeNow(d, base.Add(70*time.Minute))
	res5 := probetest.Drive(t, t.Context(), d, chk)
	if res5.Pass {
		t.Fatal("inter-cadence sweep must carry FAIL")
	}

	// Replace old pod with a fresh pod created AFTER driftStart (base+31m).
	_ = cs.CoreV1().Pods("apps").Delete(t.Context(), "api-old", metav1.DeleteOptions{})
	freshPod := makeEnvDriftPod("apps", "api-new", map[string]string{"app": "api"}, base.Add(75*time.Minute))
	_, _ = cs.CoreV1().Pods("apps").Create(t.Context(), freshPod, metav1.CreateOptions{})

	// Sweep 6 at +93m: fresh pod check runs BEFORE Flag/Find -> clean Pass & gauge pruned!
	probetest.FreezeNow(d, base.Add(93*time.Minute))
	res6 := probetest.Drive(t, t.Context(), d, chk)
	if !res6.Pass {
		t.Fatalf("fresh-pod self-resolve must pass immediately before Flag/Find: %+v", res6)
	}
	if got := testutil.ToFloat64(envSecretConfigDriftGauge.WithLabelValues("apps", "api", "Deployment")); got != 0 {
		t.Fatalf("gauge = %v, want 0 after self-resolve", got)
	}
}

func TestEnvDriftSecret403SkipsWorkloadCleanly(t *testing.T) {
	envSecretConfigDriftGauge.Reset()
	base := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)

	depPriv := makeEnvDriftDep("apps", "restricted", "", "forbidden-sec", "key", nil, nil)
	depPub := makeEnvDriftDep("apps", "public", "pub-cm", "", "", nil, nil)
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "pub-cm"},
		Data:       map[string]string{"A": "1"},
	}

	cs := fake.NewSimpleClientset(depPriv, depPub, cm)
	cs.PrependReactor("get", "secrets", func(action ktesting.Action) (bool, runtime.Object, error) {
		ga := action.(ktesting.GetAction)
		if ga.GetName() == "forbidden-sec" {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, ga.GetName(), fmt.Errorf("rbac denied"))
		}
		return false, nil, nil
	})

	d := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(d, base)
	chk := NewEnvSecretConfigDrift(d)

	res := probetest.Drive(t, t.Context(), d, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("403 on individual secret must skip workload cleanly without Infra error: %+v", res)
	}
}

func TestEnvDriftOptInHealAndSafetyGates(t *testing.T) {
	envSecretConfigDriftGauge.Reset()
	base := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)

	t.Run("annotation opt-in reloads non-system non-DB workload and blocks system/DB", func(t *testing.T) {
		depOK := makeEnvDriftDep("apps", "worker", "shared-cm", "", "",
			map[string]string{annoAutoReloadOnSecretDrift: "true"}, map[string]string{"app": "worker"})
		depSys := makeEnvDriftDep("kube-system", "sys-app", "sys-cm", "", "",
			map[string]string{annoAutoReloadOnSecretDrift: "true"}, map[string]string{"app": "sys"})
		depDB := makeEnvDriftDep("apps", "pg-db", "shared-cm", "", "",
			map[string]string{annoAutoReloadOnSecretDrift: "true"}, map[string]string{"cnpg.io/cluster": "pg"})

		cmApps := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "shared-cm"}, Data: map[string]string{"K": "v1"}}
		cmSys := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "sys-cm"}, Data: map[string]string{"K": "v1"}}
		podOK := makeEnvDriftPod("apps", "worker-1", map[string]string{"app": "worker"}, base.Add(-time.Hour))
		podSys := makeEnvDriftPod("kube-system", "sys-1", map[string]string{"app": "sys"}, base.Add(-time.Hour))
		podDB := makeEnvDriftPod("apps", "pg-1", map[string]string{"cnpg.io/cluster": "pg"}, base.Add(-time.Hour))

		cs := fake.NewSimpleClientset(depOK, depSys, depDB, cmApps, cmSys, podOK, podSys, podDB)
		patched := map[string]int{}
		cs.PrependReactor("patch", "deployments", func(action ktesting.Action) (bool, runtime.Object, error) {
			pa := action.(ktesting.PatchAction)
			if strings.Contains(string(pa.GetPatch()), kube.RestartedAtAnno) {
				patched[pa.GetNamespace()+"/"+pa.GetName()]++
			}
			return false, nil, nil
		})

		d := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(d, base)
		chk := NewEnvSecretConfigDrift(d)

		probetest.Drive(t, t.Context(), d, chk)

		// Drift both ConfigMaps.
		cmApps2 := cmApps.DeepCopy()
		cmApps2.Data["K"] = "v2"
		_, _ = cs.CoreV1().ConfigMaps("apps").Update(t.Context(), cmApps2, metav1.UpdateOptions{})
		cmSys2 := cmSys.DeepCopy()
		cmSys2.Data["K"] = "v2"
		_, _ = cs.CoreV1().ConfigMaps("kube-system").Update(t.Context(), cmSys2, metav1.UpdateOptions{})

		probetest.FreezeNow(d, base.Add(31*time.Minute))
		probetest.Drive(t, t.Context(), d, chk)

		probetest.FreezeNow(d, base.Add(62*time.Minute))
		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass {
			t.Fatal("expected FAIL")
		}
		if patched["apps/worker"] != 1 {
			t.Fatalf("expected apps/worker restart patch=1, got %d", patched["apps/worker"])
		}
		if patched["kube-system/sys-app"] != 0 {
			t.Fatalf("protected system namespace must not be patched, got %d", patched["kube-system/sys-app"])
		}
		if patched["apps/pg-db"] != 0 {
			t.Fatalf("DB quorum workload must not be patched, got %d", patched["apps/pg-db"])
		}
	})

	t.Run("env gate reloads capped at 8 per scan and respects FluxPatchGate & maintenance hold", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_ENV_CONFIG_DRIFT_RELOAD_ENABLED", "true")
		heal.ConfigureFluxConflictLoop(2, 30*time.Minute)
		t.Cleanup(func() { heal.ConfigureFluxConflictLoop(0, 0) })

		var objs []runtime.Object
		cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "bulk-cm"}, Data: map[string]string{"K": "v1"}}
		objs = append(objs, cm)
		for i := 0; i < 10; i++ {
			name := fmt.Sprintf("app-%02d", i)
			dep := makeEnvDriftDep("apps", name, "bulk-cm", "", "", nil, map[string]string{"app": name})
			if i == 0 {
				// Simulate Flux-managed object already at loop threshold.
				dep.ManagedFields = []metav1.ManagedFieldsEntry{{Manager: "helm-controller"}}
			}
			objs = append(objs, dep, makeEnvDriftPod("apps", name+"-p", map[string]string{"app": name}, base.Add(-time.Hour)))
		}
		cs := fake.NewSimpleClientset(objs...)
		restartPatches := 0
		cs.PrependReactor("patch", "deployments", func(action ktesting.Action) (bool, runtime.Object, error) {
			pa := action.(ktesting.PatchAction)
			if strings.Contains(string(pa.GetPatch()), kube.RestartedAtAnno) {
				restartPatches++
			}
			return false, nil, nil
		})

		d := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(d, base)
		chk := NewEnvSecretConfigDrift(d)

		// Pre-consume FluxPatchGate slot for Deployment/apps/app-00.
		if !heal.FluxPatchGate("deployment", objs[1].(*appsv1.Deployment), CheckNameEnvSecretConfigDrift+":Deployment/apps/app-00", base.Add(50*time.Minute)) {
			t.Fatal("pre-seed FluxPatchGate failed")
		}

		probetest.Drive(t, t.Context(), d, chk)
		cm2 := cm.DeepCopy()
		cm2.Data["K"] = "v2"
		_, _ = cs.CoreV1().ConfigMaps("apps").Update(t.Context(), cm2, metav1.UpdateOptions{})

		probetest.FreezeNow(d, base.Add(31*time.Minute))
		probetest.Drive(t, t.Context(), d, chk)

		// Verify maintenance hold blocks patches first.
		planGVR := schema.GroupVersionResource{Group: "autopilot.k0sproject.io", Version: "v1beta2", Resource: "plans"}
		plan := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "autopilot.k0sproject.io/v1beta2",
			"kind":       "Plan",
			"metadata":   map[string]any{"name": "autopilot"},
			"status":     map[string]any{"state": "Executing"},
		}}
		if _, err := d.Dyn.Resource(planGVR).Create(t.Context(), plan, metav1.CreateOptions{}); err != nil {
			t.Fatalf("create autopilot plan: %v", err)
		}
		probetest.FreezeNow(d, base.Add(62*time.Minute))
		probetest.Drive(t, t.Context(), d, chk)
		if restartPatches != 0 {
			t.Fatalf("maintenance hold allowed %d patches", restartPatches)
		}

		// Clear maintenance, advance past 30m scan cadence, verify cap 8/scan & FluxPatchGate skip on app-00.
		if err := d.Dyn.Resource(planGVR).Delete(t.Context(), "autopilot", metav1.DeleteOptions{}); err != nil {
			t.Fatalf("delete autopilot plan: %v", err)
		}
		probetest.FreezeNow(d, base.Add(93*time.Minute))
		probetest.Drive(t, t.Context(), d, chk)
		if restartPatches != 8 {
			t.Fatalf("restartPatches = %d, want 8 (cap per scan)", restartPatches)
		}
	})
}

func TestEnvDriftBetweenScansAndForbiddenPatchRefund(t *testing.T) {
	t.Run("pod restarted between 30m scans after Secret/CM ManagedFields or CreationTimestamp change is not falsely flagged", func(t *testing.T) {
		envSecretConfigDriftGauge.Reset()
		base := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)

		depMF := makeEnvDriftDep("apps", "mf-app", "mf-cm", "", "", nil, map[string]string{"app": "mf-app"})
		cmMF := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "apps", Name: "mf-cm",
				CreationTimestamp: metav1.NewTime(base.Add(-2 * time.Hour)),
				ManagedFields:     []metav1.ManagedFieldsEntry{{Time: ptr.To(metav1.NewTime(base.Add(-time.Hour)))}},
			},
			Data: map[string]string{"K": "v1"},
		}
		podMF := makeEnvDriftPod("apps", "mf-old", map[string]string{"app": "mf-app"}, base.Add(-time.Hour))

		depCT := makeEnvDriftDep("apps", "ct-app", "", "ct-sec", "token", nil, map[string]string{"app": "ct-app"})
		secCT := &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "apps",
				Name:              "ct-sec",
				CreationTimestamp: metav1.NewTime(base.Add(-time.Hour)),
			},
			Data: map[string][]byte{"token": []byte("t1")},
		}
		podCT := makeEnvDriftPod("apps", "ct-old", map[string]string{"app": "ct-app"}, base.Add(-time.Hour))

		cs := fake.NewSimpleClientset(depMF, cmMF, podMF, depCT, secCT, podCT)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(d, base)
		chk := NewEnvSecretConfigDrift(d)

		// Scan 1 at T=0: baseline.
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("seed sweep failed: %+v", res)
		}

		// At T+10m, CM (ManagedFields) and Secret (recreated CreationTimestamp) change.
		editAt := metav1.NewTime(base.Add(10 * time.Minute))
		cmMF2 := cmMF.DeepCopy()
		cmMF2.ManagedFields = []metav1.ManagedFieldsEntry{{Time: &editAt}}
		cmMF2.Data["K"] = "v2"
		_, _ = cs.CoreV1().ConfigMaps("apps").Update(t.Context(), cmMF2, metav1.UpdateOptions{})

		secCT2 := secCT.DeepCopy()
		secCT2.CreationTimestamp = editAt
		secCT2.Data["token"] = []byte("t2")
		_, _ = cs.CoreV1().Secrets("apps").Update(t.Context(), secCT2, metav1.UpdateOptions{})

		// At T+15m (BEFORE next 30m scan at T+31m), pods already restarted!
		_ = cs.CoreV1().Pods("apps").Delete(t.Context(), "mf-old", metav1.DeleteOptions{})
		_ = cs.CoreV1().Pods("apps").Delete(t.Context(), "ct-old", metav1.DeleteOptions{})
		_, _ = cs.CoreV1().Pods("apps").Create(t.Context(), makeEnvDriftPod("apps", "mf-new", map[string]string{"app": "mf-app"}, base.Add(15*time.Minute)), metav1.CreateOptions{})
		_, _ = cs.CoreV1().Pods("apps").Create(t.Context(), makeEnvDriftPod("apps", "ct-new", map[string]string{"app": "ct-app"}, base.Add(15*time.Minute)), metav1.CreateOptions{})

		// Scan 2 at T+31m: must self-resolve cleanly without false FAIL.
		probetest.FreezeNow(d, base.Add(31*time.Minute))
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("pods restarted post-edit between 30m scans must not false-FAIL: %+v", res)
		}
		// Scan 3 at T+62m: must still Pass cleanly.
		probetest.FreezeNow(d, base.Add(62*time.Minute))
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("subsequent scan must remain Pass: %+v", res)
		}

		// Subsequent edit at T+70m (newer than pod CreationTimestamp at T+15m) MUST flag once settled.
		edit2At := metav1.NewTime(base.Add(70 * time.Minute))
		cmMF3 := cmMF2.DeepCopy()
		cmMF3.ManagedFields = []metav1.ManagedFieldsEntry{{Time: &edit2At}}
		cmMF3.Data["K"] = "v3"
		_, _ = cs.CoreV1().ConfigMaps("apps").Update(t.Context(), cmMF3, metav1.UpdateOptions{})

		probetest.FreezeNow(d, base.Add(93*time.Minute))
		res := probetest.Drive(t, t.Context(), d, chk)
		if res.Pass || !strings.Contains(res.Why, "Deployment/apps/mf-app") {
			t.Fatalf("expected mf-app FAIL after newer edit at T+70m, got %+v", res)
		}
	})

	t.Run("403 Forbidden on Deployment Patch skips metrics.IncError and refunds grant", func(t *testing.T) {
		envSecretConfigDriftGauge.Reset()
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		base := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
		dep := makeEnvDriftDep("apps", "rbac-app", "rbac-cm", "", "",
			map[string]string{annoAutoReloadOnSecretDrift: "true"}, map[string]string{"app": "rbac-app"})
		cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "rbac-cm"}, Data: map[string]string{"K": "v1"}}
		pod := makeEnvDriftPod("apps", "rbac-p", map[string]string{"app": "rbac-app"}, base.Add(-time.Hour))

		cs := fake.NewSimpleClientset(dep, cm, pod)
		cs.PrependReactor("patch", "deployments", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "apps", Resource: "deployments"}, "rbac-app", fmt.Errorf("rbac"))
		})

		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Name = "test-env-drift-403-refund"
		probetest.FreezeNow(d, base)
		chk := NewEnvSecretConfigDrift(d)

		_ = probetest.Drive(t, t.Context(), d, chk)
		cm2 := cm.DeepCopy()
		cm2.Data["K"] = "v2"
		_, _ = cs.CoreV1().ConfigMaps("apps").Update(t.Context(), cm2, metav1.UpdateOptions{})
		probetest.FreezeNow(d, base.Add(31*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)

		at := base.Add(62 * time.Minute)
		probetest.FreezeNow(d, at)
		_ = probetest.Drive(t, t.Context(), d, chk)

		if m := probetest.FindMetric(t, "node_automation_reconcile_errors_total", map[string]string{"controller": d.Name}); m != nil && m.GetCounter().GetValue() != 0 {
			t.Fatalf("403 Patch must not call metrics.IncError, got %v", m.GetCounter().GetValue())
		}
		if proceed, unverifiable := d.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "after", Now: at}); unverifiable || !proceed {
			t.Fatalf("403 Patch must refund fleet budget grant (proceed=%v unverifiable=%v)", proceed, unverifiable)
		}
	})

	t.Run("explicit false annotation opts out even when reloadEnabled is true", func(t *testing.T) {
		chk := &envSecretConfigDriftCheck{reloadEnabled: true}
		w := envDriftWorkload{
			kind: "Deployment", ns: "apps", name: "opt-out",
			obj: &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{
				Namespace:   "apps",
				Name:        "opt-out",
				Annotations: map[string]string{annoAutoReloadOnSecretDrift: "false"},
			}},
		}
		if chk.envDriftHealEligible(t.Context(), w) {
			t.Fatal("expected envDriftHealEligible false when anno=false overrides reloadEnabled=true")
		}
	})
}
