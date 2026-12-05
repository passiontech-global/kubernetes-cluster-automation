package resources

import (
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func TestCollectDriftWorkloadsSharedAcrossChecks(t *testing.T) {
	dep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "web",
			Namespace: "apps",
			Annotations: map[string]string{
				annoReloadOnSecretChange: "true",
			},
		},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Volumes: []corev1.Volume{
						{
							Name:         "subcfg",
							VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: "cfg"}}},
						},
						{
							Name:         "secvol",
							VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "sec"}},
						},
					},
					Containers: []corev1.Container{
						{
							Name: "app",
							EnvFrom: []corev1.EnvFromSource{
								{ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "cfg"}}},
							},
							VolumeMounts: []corev1.VolumeMount{
								{Name: "subcfg", MountPath: "/etc/cfg/k", SubPath: "k"},
								{Name: "secvol", MountPath: "/etc/sec"},
							},
						},
					},
				},
			},
		},
	}
	cs := fake.NewSimpleClientset(dep)
	d := probetest.NewDeps(cs, probetest.OpDyn())
	ctx := probefw.WithSweepSnapshot(t.Context(), d)

	var indexBuilds atomic.Int32
	fn := func() { indexBuilds.Add(1) }
	driftRefIndexHook.Store(&fn)
	t.Cleanup(func() { driftRefIndexHook.Store(nil) })

	if _, _, err := collectDriftWorkloads(ctx, d, true); err != nil {
		t.Fatalf("first collectDriftWorkloads: %v", err)
	}
	if _, _, err := collectDriftWorkloads(ctx, d, true); err != nil {
		t.Fatalf("second collectDriftWorkloads: %v", err)
	}
	if _, _, err := collectDriftWorkloads(ctx, d, true); err != nil {
		t.Fatalf("third collectDriftWorkloads: %v", err)
	}
	if got := indexBuilds.Load(); got != 1 {
		t.Fatalf("expected buildDriftWorkloads to run once per sweep across drift checks, got %d", got)
	}

	ws, _, err := collectDriftWorkloads(ctx, d, true)
	if err != nil || len(ws) != 1 {
		t.Fatalf("expected 1 workload, got %d (err=%v)", len(ws), err)
	}
	refs := ws[0].refs
	if len(refs.env.wholeCMs) != 1 || refs.env.wholeCMs[0] != "cfg" {
		t.Fatalf("unexpected env refs: %+v", refs.env)
	}
	if len(refs.nonSubPathSecs) != 1 || refs.nonSubPathSecs[0] != "sec" {
		t.Fatalf("unexpected nonSubPathSecs: %+v", refs.nonSubPathSecs)
	}
	if len(refs.subPathCMs) != 1 || refs.subPathCMs[0] != "cfg" || len(refs.subPathTuples) != 1 {
		t.Fatalf("unexpected subPath refs: cms=%v tuples=%+v", refs.subPathCMs, refs.subPathTuples)
	}
}

func TestFetchDriftRefsM4RecoversPanic(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("get", "configmaps", func(ktesting.Action) (bool, runtime.Object, error) {
		panic("boom-cm-get")
	})
	cs.PrependReactor("get", "secrets", func(ktesting.Action) (bool, runtime.Object, error) {
		panic("boom-sec-get")
	})
	d := probetest.NewDeps(cs, probetest.OpDyn())
	ctx := probefw.WithSweepSnapshot(t.Context(), d)

	if _, err := fetchDriftRefs(ctx, d, logr.Discard(), driftFetchOpts{CheckTag: "test-cm"},
		map[driftObjRef]bool{{ns: "apps", name: "c1"}: true}, nil); err == nil || !strings.Contains(err.Error(), "panic fetching configmap apps/c1") {
		t.Fatalf("expected recovered configmap panic error, got %v", err)
	}

	if _, err := fetchDriftRefs(ctx, d, logr.Discard(), driftFetchOpts{CheckTag: "test-sec"},
		nil, map[driftObjRef]bool{{ns: "apps", name: "s1"}: true}); err == nil || !strings.Contains(err.Error(), "panic fetching secret apps/s1") {
		t.Fatalf("expected recovered secret panic error, got %v", err)
	}
}
