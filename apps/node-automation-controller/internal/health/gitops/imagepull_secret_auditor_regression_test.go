package gitops

import (
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
)

func TestPullSecretPublicPrefixExemptions(t *testing.T) {
	t.Run("default passiontech-public Harbor prefix passes without imagePullSecrets", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "flux-system", Name: "gitops-drift-sentinel-metrics-abc", UID: "pod-public"},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{
					Name:  "exporter",
					Image: "registry.passiontech.xyz/passiontech-public/gitops-drift-sentinel:v0.3.0",
				}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		dep := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Namespace: "flux-system", Name: "gitops-drift-sentinel-metrics", UID: "dep-public"},
			Spec: appsv1.DeploymentSpec{
				Replicas: ptr.To(int32(1)),
				Template: corev1.PodTemplateSpec{
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{{
							Name:  "exporter",
							Image: "registry.passiontech.xyz/passiontech-public/gitops-drift-sentinel:v0.3.0",
						}},
					},
				},
			},
		}
		cs := fake.NewSimpleClientset(pod, dep)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		res := probetest.Drive(t, t.Context(), p, NewImagePullSecretAuditorCheck(p))
		if !res.Pass {
			t.Fatalf("expected public Harbor project image to pass without imagePullSecrets, got %+v", res)
		}
	})

	t.Run("private Harbor project and spoofed public prefix still fail", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			image string
		}{
			{
				name:  "private project",
				image: "registry.passiontech.xyz/passiontech/order-service:v1.2.3",
			},
			{
				name:  "spoofed prefix missing path segment boundary",
				image: "registry.passiontech.xyz/passiontech-public-evil/app:v1",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Cleanup(func() {
					imagePullMissingSecretGauge.DeleteLabelValues("apps", "Pod", "priv-pod", "registry.passiontech.xyz")
				})
				pod := &corev1.Pod{
					ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "priv-pod", UID: "pod-priv"},
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{{Name: "app", Image: tc.image}},
					},
					Status: corev1.PodStatus{Phase: corev1.PodRunning},
				}
				cs := fake.NewSimpleClientset(pod)
				p := probetest.NewDeps(cs, probetest.OpDyn())
				res := probetest.Drive(t, t.Context(), p, NewImagePullSecretAuditorCheck(p))
				if res.Pass || !strings.Contains(res.Why, "missing_pull_secret:registry.passiontech.xyz") {
					t.Fatalf("expected missing_pull_secret:registry.passiontech.xyz failure for %q, got %+v", tc.image, res)
				}
			})
		}
	})

	t.Run("NODE_AUTOMATION_IMAGEPULL_PUBLIC_PREFIXES overrides and extends exemptions", func(t *testing.T) {
		t.Run("custom prefix list", func(t *testing.T) {
			t.Setenv("NODE_AUTOMATION_IMAGEPULL_PUBLIC_PREFIXES", "registry.passiontech.xyz/passiontech-public/, harbor.internal/public-lib/")
			t.Cleanup(func() {
				imagePullMissingSecretGauge.DeleteLabelValues("apps", "Pod", "priv-pod", "harbor.internal")
			})
			pubPod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "pub-pod", UID: "u-pub"},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "app", Image: "harbor.internal/public-lib/tool:v1"}},
				},
				Status: corev1.PodStatus{Phase: corev1.PodRunning},
			}
			privPod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "priv-pod", UID: "u-priv"},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "app", Image: "harbor.internal/private-team/app:v1"}},
				},
				Status: corev1.PodStatus{Phase: corev1.PodRunning},
			}
			cs := fake.NewSimpleClientset(pubPod, privPod)
			p := probetest.NewDeps(cs, probetest.OpDyn())
			res := probetest.Drive(t, t.Context(), p, NewImagePullSecretAuditorCheck(p))
			if res.Pass {
				t.Fatalf("expected priv-pod failure, got Pass")
			}
			if strings.Contains(res.Why, "pub-pod") {
				t.Fatalf("public custom prefix pod must be exempted, got Why=%s", res.Why)
			}
			if !strings.Contains(res.Why, "apps/Pod/priv-pod(missing_pull_secret:harbor.internal)") {
				t.Fatalf("expected priv-pod flagged, got Why=%s", res.Why)
			}
		})

		t.Run("explicit empty env disables default exemption", func(t *testing.T) {
			t.Setenv("NODE_AUTOMATION_IMAGEPULL_PUBLIC_PREFIXES", "")
			t.Cleanup(func() {
				imagePullMissingSecretGauge.DeleteLabelValues("flux-system", "Pod", "sentinel", "registry.passiontech.xyz")
			})
			pod := &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{Namespace: "flux-system", Name: "sentinel", UID: "u-sen"},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{
						Name:  "exporter",
						Image: "registry.passiontech.xyz/passiontech-public/gitops-drift-sentinel:v0.3.0",
					}},
				},
				Status: corev1.PodStatus{Phase: corev1.PodRunning},
			}
			cs := fake.NewSimpleClientset(pod)
			p := probetest.NewDeps(cs, probetest.OpDyn())
			res := probetest.Drive(t, t.Context(), p, NewImagePullSecretAuditorCheck(p))
			if res.Pass || !strings.Contains(res.Why, "missing_pull_secret:registry.passiontech.xyz") {
				t.Fatalf("expected default exemption disabled when env explicitly empty, got %+v", res)
			}
		})
	})
}

func TestPullSecretSkipsInactiveZeroReplicaSetsAndTerminalPods(t *testing.T) {
	delAt := metav1.NewTime(time.Now().Add(-5 * time.Minute))

	t.Run("ignores 0-replica historical ReplicaSets and terminal Pods referencing deleted secret", func(t *testing.T) {
		historicalRS := &appsv1.ReplicaSet{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "flux-system",
				Name:      "gitops-drift-sentinel-old-rs",
				UID:       "rs-old",
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "apps/v1", Kind: "Deployment",
					Name: "gitops-drift-sentinel", UID: "dep-1", Controller: ptr.To(true),
				}},
			},
			Spec: appsv1.ReplicaSetSpec{
				Replicas: ptr.To(int32(0)),
				Template: corev1.PodTemplateSpec{
					Spec: corev1.PodSpec{
						ImagePullSecrets: []corev1.LocalObjectReference{{Name: "registry-secret"}},
						Containers: []corev1.Container{{
							Name:  "app",
							Image: "registry.passiontech.xyz/private/should-ignore:v1",
						}},
					},
				},
			},
			Status: appsv1.ReplicaSetStatus{Replicas: 0},
		}
		completedJobPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "flux-system", Name: "drift-cron-123", UID: "pod-done"},
			Spec: corev1.PodSpec{
				ImagePullSecrets: []corev1.LocalObjectReference{{Name: "registry-secret"}},
				Containers:       []corev1.Container{{Name: "c", Image: "registry.passiontech.xyz/passiontech-public/gitops-drift-sentinel:v0.3.0"}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodSucceeded},
		}
		deletingPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "flux-system", Name: "drift-term", UID: "pod-term",
				DeletionTimestamp: &delAt,
			},
			Spec: corev1.PodSpec{
				ImagePullSecrets: []corev1.LocalObjectReference{{Name: "registry-secret"}},
				Containers:       []corev1.Container{{Name: "c", Image: "registry.passiontech.xyz/passiontech-public/gitops-drift-sentinel:v0.3.0"}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		cs := fake.NewSimpleClientset(historicalRS, completedJobPod, deletingPod)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		res := probetest.Drive(t, t.Context(), p, NewImagePullSecretAuditorCheck(p))
		if !res.Pass {
			t.Fatalf("expected inactive 0-replica RS and terminal pods to be skipped, got %+v", res)
		}
	})

	t.Run("active ReplicaSet referencing missing secret still fails", func(t *testing.T) {
		t.Cleanup(func() {
			imagePullSecretUnhealthyGauge.DeleteLabelValues("flux-system", "registry-secret", "missing")
		})
		activeRS := &appsv1.ReplicaSet{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "flux-system",
				Name:      "standalone-rs",
				UID:       "rs-active",
			},
			Spec: appsv1.ReplicaSetSpec{
				Replicas: ptr.To(int32(1)),
				Template: corev1.PodTemplateSpec{
					Spec: corev1.PodSpec{
						ImagePullSecrets: []corev1.LocalObjectReference{{Name: "registry-secret"}},
						Containers:       []corev1.Container{{Name: "app", Image: "registry.k8s.io/pause:3.10"}},
					},
				},
			},
			Status: appsv1.ReplicaSetStatus{Replicas: 1},
		}
		cs := fake.NewSimpleClientset(activeRS)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		res := probetest.Drive(t, t.Context(), p, NewImagePullSecretAuditorCheck(p))
		if res.Pass || !strings.Contains(res.Why, "flux-system/registry-secret(missing)") {
			t.Fatalf("expected active RS with missing secret to fail, got %+v", res)
		}
	})
}
