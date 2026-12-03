package resources

import (
	"context"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

func makeSecretMountPodSpec(secretName, subPath string) corev1.PodSpec {
	return corev1.PodSpec{
		Volumes: []corev1.Volume{{
			Name: "creds",
			VolumeSource: corev1.VolumeSource{
				Secret: &corev1.SecretVolumeSource{SecretName: secretName},
			},
		}},
		Containers: []corev1.Container{{
			Name:  "app",
			Image: "nginx:1.27",
			VolumeMounts: []corev1.VolumeMount{{
				Name:      "creds",
				MountPath: "/etc/creds",
				SubPath:   subPath,
			}},
		}},
	}
}

func TestMountedSecretReloadGuardBaselineChangeRolloutAndGates(t *testing.T) {
	mountedSecretDriftGauge.Reset()
	t.Cleanup(mountedSecretDriftGauge.Reset)

	heal.ConfigureBudget(10, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api-secret"},
		Data:       map[string][]byte{"token": []byte("v1")},
	}
	sysSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "sys-secret"},
		Data:       map[string][]byte{"token": []byte("v1")},
	}

	// Opted-in Deployment (non-subPath) -> MUST reload on change.
	depOptIn := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "apps",
			Name:        "api",
			Annotations: map[string]string{annoReloadOnSecretChange: "true"},
		},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "api"}},
				Spec:       makeSecretMountPodSpec("api-secret", ""),
			},
		},
	}
	// Opted-in StatefulSet -> MUST reload on change.
	stsOptIn := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "apps",
			Name:        "worker-sts",
			Annotations: map[string]string{annoReloadOnSecretChange: "true"},
		},
		Spec: appsv1.StatefulSetSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "worker-sts"}},
				Spec:       makeSecretMountPodSpec("api-secret", ""),
			},
		},
	}
	// Opted-in DaemonSet -> MUST reload on change.
	dsOptIn := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "apps",
			Name:        "agent-ds",
			Annotations: map[string]string{annoReloadOnSecretChange: "true"},
		},
		Spec: appsv1.DaemonSetSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "agent-ds"}},
				Spec:       makeSecretMountPodSpec("api-secret", ""),
			},
		},
	}
	// Not opted in -> ignored.
	depNoOptIn := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "plain"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "plain"}},
				Spec:       makeSecretMountPodSpec("api-secret", ""),
			},
		},
	}
	// Opted-in but subPath mount -> ignored by this check (owned by subpath-config-drift).
	depSubPath := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "apps",
			Name:        "subpath-only",
			Annotations: map[string]string{annoReloadOnSecretChange: "true"},
		},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "subpath-only"}},
				Spec:       makeSecretMountPodSpec("api-secret", "token"),
			},
		},
	}
	// Protected system namespace -> skipped even if annotated.
	depSystem := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "kube-system",
			Name:        "sys-app",
			Annotations: map[string]string{annoReloadOnSecretChange: "true"},
		},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "sys-app"}},
				Spec:       makeSecretMountPodSpec("sys-secret", ""),
			},
		},
	}

	cs := fake.NewSimpleClientset(sec, sysSec, depOptIn, stsOptIn, dsOptIn, depNoOptIn, depSubPath, depSystem)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewMountedSecretReloadGuardCheck(d)

	// Sweep 1: establishes baseline -> Pass, zero restarts.
	probetest.FreezeNow(d, base)
	res1 := probetest.Drive(t, context.Background(), d, chk)
	if !res1.Pass || res1.Infra != nil {
		t.Fatalf("sweep 1 baseline expected pass, got %+v", res1)
	}

	// Mutate Secret data.
	sec.Data["token"] = []byte("v2")
	_, _ = cs.CoreV1().Secrets("apps").Update(context.Background(), sec, metav1.UpdateOptions{})
	sysSec.Data["token"] = []byte("v2")
	_, _ = cs.CoreV1().Secrets("kube-system").Update(context.Background(), sysSec, metav1.UpdateOptions{})

	// Sweep 2 before 30m HeavyCadence -> cached Pass.
	probetest.FreezeNow(d, base.Add(10*time.Minute))
	resCached := probetest.Drive(t, context.Background(), d, chk)
	if !resCached.Pass {
		t.Fatalf("expected cached pass before 30m heavy scan, got %+v", resCached)
	}

	// Sweep 3 at T+31m -> detects drift, rolls Deployment/StatefulSet/DaemonSet cleanly,
	// clears drift gauge, and caches Pass: true for HeavyCadence.
	t3 := base.Add(31 * time.Minute)
	probetest.FreezeNow(d, t3)
	res3 := probetest.Drive(t, context.Background(), d, chk)
	if !res3.Pass || res3.Infra != nil {
		t.Fatalf("expected Pass=true after clean secret reload rollout, got %+v", res3)
	}

	gotDep, _ := cs.AppsV1().Deployments("apps").Get(context.Background(), "api", metav1.GetOptions{})
	if gotDep.Spec.Template.Annotations[kube.RestartedAtAnno] != t3.UTC().Format(time.RFC3339) {
		t.Fatalf("Deployment restartedAt = %q, want %q", gotDep.Spec.Template.Annotations[kube.RestartedAtAnno], t3.UTC().Format(time.RFC3339))
	}
	if gotDep.Annotations[annoMountedSecretHash] == "" {
		t.Fatal("expected passiontech.dev/mounted-secret-hash stamped on Deployment")
	}

	gotSTS, _ := cs.AppsV1().StatefulSets("apps").Get(context.Background(), "worker-sts", metav1.GetOptions{})
	if gotSTS.Spec.Template.Annotations[kube.RestartedAtAnno] == "" {
		t.Fatal("expected StatefulSet rolled")
	}
	gotDS, _ := cs.AppsV1().DaemonSets("apps").Get(context.Background(), "agent-ds", metav1.GetOptions{})
	if gotDS.Spec.Template.Annotations[kube.RestartedAtAnno] == "" {
		t.Fatal("expected DaemonSet rolled")
	}

	for _, untouched := range []struct{ ns, name string }{{"apps", "plain"}, {"apps", "subpath-only"}, {"kube-system", "sys-app"}} {
		gd, _ := cs.AppsV1().Deployments(untouched.ns).Get(context.Background(), untouched.name, metav1.GetOptions{})
		if gd.Spec.Template.Annotations[kube.RestartedAtAnno] != "" {
			t.Fatalf("untouched deployment %s/%s unexpectedly restarted", untouched.ns, untouched.name)
		}
	}

	if m := probetest.FindMetric(t, "node_automation_mounted_secret_drift", map[string]string{
		"namespace": "apps", "kind": "Deployment", "workload": "api",
	}); m != nil {
		t.Fatalf("expected drift gauge absent after clean reload, got %v", m)
	}

	// Sweep 3b within 30m HeavyCadence (T+45m) -> must stay cached Pass: true!
	probetest.FreezeNow(d, base.Add(45*time.Minute))
	res3Cached := probetest.Drive(t, context.Background(), d, chk)
	if !res3Cached.Pass {
		t.Fatalf("expected cached Pass: true within 30m HeavyCadence after clean reload, got %+v", res3Cached)
	}

	evs, err := cs.EventsV1().Events("apps").List(context.Background(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 3 {
		t.Fatalf("expected 3 Normal reload events in apps, got %d err=%v", len(evs.Items), err)
	}
	if evs.Items[0].Type != corev1.EventTypeNormal || evs.Items[0].Reason != mountedSecretNormalReason {
		t.Fatalf("unexpected event: %+v", evs.Items[0])
	}

	// Sweep 4 at T+62m with no further secret change -> pass and gauges pruned.
	probetest.FreezeNow(d, base.Add(62*time.Minute))
	res4 := probetest.Drive(t, context.Background(), d, chk)
	if !res4.Pass {
		t.Fatalf("expected pass on clean sweep 4, got %+v", res4)
	}
	if m := probetest.FindMetric(t, "node_automation_mounted_secret_drift", map[string]string{
		"namespace": "apps", "kind": "Deployment", "workload": "api",
	}); m != nil {
		t.Fatal("expected drift gauge pruned once settled")
	}
}

func TestMountedSecretReloadGuardStoredHashDryRunAnd403(t *testing.T) {
	mountedSecretDriftGauge.Reset()
	t.Cleanup(mountedSecretDriftGauge.Reset)

	heal.ConfigureBudget(10, time.Hour)
	t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

	base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "cfg-sec"},
		Data:       map[string][]byte{"k": []byte("new-value")},
	}
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "pre-stamped",
			Annotations: map[string]string{
				annoReloadOnSecretChange: "true",
				annoMountedSecretHash:    "stale-hash-from-previous-pod",
			},
		},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "pre-stamped"}},
				Spec:       makeSecretMountPodSpec("cfg-sec", ""),
			},
		},
	}
	depForbidden := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "apps",
			Name:        "forbidden-app",
			Annotations: map[string]string{annoReloadOnSecretChange: "true"},
		},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "forbidden-app"}},
				Spec:       makeSecretMountPodSpec("forbidden-sec", ""),
			},
		},
	}

	cs := fake.NewSimpleClientset(sec, dep, depForbidden)
	cs.PrependReactor("get", "secrets", func(action ktesting.Action) (bool, runtime.Object, error) {
		ga := action.(ktesting.GetAction)
		if ga.GetName() == "forbidden-sec" {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "forbidden-sec", nil)
		}
		return false, nil, nil
	})

	d := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewMountedSecretReloadGuardCheck(d)

	// Dry-run suppresses patch, emits Warning event, and leaves restartedAt empty.
	probetest.FreezeNow(d, base)
	dryCtx := heal.WithForceDryRun(context.Background())
	resDry := probetest.Drive(t, dryCtx, d, chk)
	if resDry.Pass || resDry.Infra != nil {
		t.Fatalf("expected drift failure without Infra error on dry-run (and 403 skipped cleanly), got %+v", resDry)
	}
	gotDep, _ := cs.AppsV1().Deployments("apps").Get(context.Background(), "pre-stamped", metav1.GetOptions{})
	if gotDep.Spec.Template.Annotations[kube.RestartedAtAnno] != "" {
		t.Fatal("dry-run must not patch deployment")
	}
	if got := testutil.ToFloat64(mountedSecretDriftGauge.WithLabelValues("apps", "Deployment", "pre-stamped")); got != 1 {
		t.Fatalf("expected drift gauge=1 when reload suppressed by dry-run, got %v", got)
	}

	// Next heavy scan without dry-run performs the rollout immediately because storedHash != current digest,
	// clears the drift gauge, and returns Pass: true.
	probetest.FreezeNow(d, base.Add(31*time.Minute))
	resLive := probetest.Drive(t, context.Background(), d, chk)
	if !resLive.Pass || resLive.Infra != nil {
		t.Fatalf("expected Pass=true after clean live reload rollout, got %+v", resLive)
	}
	gotDep, _ = cs.AppsV1().Deployments("apps").Get(context.Background(), "pre-stamped", metav1.GetOptions{})
	if gotDep.Spec.Template.Annotations[kube.RestartedAtAnno] == "" {
		t.Fatal("expected live run to trigger rollout when stored hash differs")
	}
	if gotDep.Annotations[annoMountedSecretHash] == "stale-hash-from-previous-pod" {
		t.Fatal("expected stored hash updated after rollout")
	}
}

func TestMountedSecretReloadGuardSkipsZeroReplicasWorkloads(t *testing.T) {
	mountedSecretDriftGauge.Reset()
	t.Cleanup(mountedSecretDriftGauge.Reset)

	base := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "api-secret"},
		Data:       map[string][]byte{"token": []byte("v2")},
	}
	zero := int32(0)
	depZero := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps",
			Name:      "scaled-down",
			Annotations: map[string]string{
				annoReloadOnSecretChange: "true",
				annoMountedSecretHash:    "stale-hash-from-previous-pod",
			},
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: &zero,
			Template: corev1.PodTemplateSpec{
				Spec: makeSecretMountPodSpec("api-secret", ""),
			},
		},
	}

	cs := fake.NewSimpleClientset(sec, depZero)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewMountedSecretReloadGuardCheck(d)
	probetest.FreezeNow(d, base)

	res := probetest.Drive(t, t.Context(), d, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected replicas=0 workload skipped cleanly, got %+v", res)
	}
	if got := testutil.ToFloat64(mountedSecretDriftGauge.WithLabelValues("apps", "Deployment", "scaled-down")); got != 0 {
		t.Fatalf("expected drift gauge=0 for replicas=0 workload, got %v", got)
	}
	gotDep, _ := cs.AppsV1().Deployments("apps").Get(t.Context(), "scaled-down", metav1.GetOptions{})
	if gotDep.Spec.Template.Annotations[kube.RestartedAtAnno] != "" {
		t.Fatal("replicas=0 workload must not be patched")
	}
}
