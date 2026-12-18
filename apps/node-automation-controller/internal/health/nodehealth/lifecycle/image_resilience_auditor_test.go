// image_resilience_auditor_test.go — coverage for Wave 4C #14 critical
// workload mutable-image resilience auditor: default/custom namespace filter,
// Deployment/StatefulSet/DaemonSet/standalone Pod auditing, owned/terminal/
// mirror/terminating/exempt skips, InitContainers + Containers, registry
// host:port & @sha256: tag parsing, default PASS vs FAIL_ON_RISK=true, and
// GaugeLedger cleanup on resolution.
package lifecycle

import (
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestHasMutableImageTag(t *testing.T) {
	cases := []struct {
		image string
		want  bool
	}{
		{"nginx:1.25.4", false},
		{"localhost:5000/foo:v1.2.3", false},
		{"registry.example.com:8443/team/app:release-42", false},
		{"nginx:latest@sha256:deadbeef", false},
		{"localhost:5000/foo@sha256:deadbeef", false},
		{"nginx", true},
		{"localhost:5000/foo", true},
		{"nginx:latest", true},
		{"ghcr.io/org/app:main", true},
		{"ghcr.io/org/app:master", true},
		{"ghcr.io/org/app:", true},
		{"", false},
	}
	for _, tc := range cases {
		if got := hasMutableImageTag(tc.image); got != tc.want {
			t.Errorf("hasMutableImageTag(%q) = %v, want %v", tc.image, got, tc.want)
		}
	}
}

func TestImageResilienceAuditor_PassiveDefaultAndFailOnRisk(t *testing.T) {
	now := metav1.Now()
	depRisk := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "coredns"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					InitContainers: []corev1.Container{{
						Name:            "init-cfg",
						Image:           "ghcr.io/org/init:main",
						ImagePullPolicy: corev1.PullIfNotPresent,
					}},
					Containers: []corev1.Container{{
						Name:            "coredns",
						Image:           "registry.k8s.io/coredns:v1.11.1",
						ImagePullPolicy: corev1.PullAlways,
					}},
				},
			},
		},
	}
	stsExempt := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "flux-system",
			Name:        "source-controller",
			Annotations: map[string]string{kube.AnnoMutableImageExempt: "true"},
		},
		Spec: appsv1.StatefulSetSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{
						Name:            "ctrl",
						Image:           "ghcr.io/fluxcd/source-controller:latest",
						ImagePullPolicy: corev1.PullAlways,
					}},
				},
			},
		},
	}
	dsTerminating := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "cilium",
			Name:              "cilium-old",
			DeletionTimestamp: &now,
		},
		Spec: appsv1.DaemonSetSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{
						Name:            "agent",
						Image:           "cilium:latest",
						ImagePullPolicy: corev1.PullAlways,
					}},
				},
			},
		},
	}
	nonCriticalDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "user-app", Name: "web"},
		Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{
						Name:            "web",
						Image:           "nginx:latest",
						ImagePullPolicy: corev1.PullAlways,
					}},
				},
			},
		},
	}
	standalonePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "node-ops", Name: "diag-pod"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name:            "diag",
				Image:           "busybox",
				ImagePullPolicy: corev1.PullIfNotPresent,
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	ownedPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       "kube-system",
			Name:            "coredns-abc",
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "coredns-rs", Controller: ptr.To(true)}},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name:            "coredns",
				Image:           "nginx:latest",
				ImagePullPolicy: corev1.PullAlways,
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	mirrorPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:   "kube-system",
			Name:        "kube-apiserver-cp1",
			Annotations: map[string]string{"kubernetes.io/config.mirror": "abc"},
		},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name:            "apiserver",
				Image:           "kube-apiserver:latest",
				ImagePullPolicy: corev1.PullAlways,
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	terminalPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "done-pod"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{
				Name:            "job",
				Image:           "alpine:latest",
				ImagePullPolicy: corev1.PullAlways,
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodSucceeded},
	}

	t.Run("default pass emits gauge and prunes on recovery", func(t *testing.T) {
		base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
		cs := fake.NewSimpleClientset(
			depRisk.DeepCopy(), stsExempt.DeepCopy(), dsTerminating.DeepCopy(),
			nonCriticalDep.DeepCopy(), standalonePod.DeepCopy(), ownedPod.DeepCopy(),
			mirrorPod.DeepCopy(), terminalPod.DeepCopy(),
		)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewImageResilienceAuditorCheck(p)
		probetest.FreezeNow(p, base)
		ch := chk
		res := probetest.Drive(t, t.Context(), p, ch)
		if !res.Pass {
			t.Fatalf("default mode must return PASS even with risks, got %+v", res)
		}

		for _, tc := range []struct {
			ns, workload, reason string
			want                 bool
		}{
			{"kube-system", "Deployment/coredns", imageRiskMutableTag, true},
			{"kube-system", "Deployment/coredns", imageRiskPullPolicyAlways, true},
			{"node-ops", "Pod/diag-pod", imageRiskMutableTag, true},
			{"flux-system", "StatefulSet/source-controller", imageRiskMutableTag, false},
			{"cilium", "DaemonSet/cilium-old", imageRiskMutableTag, false},
			{"user-app", "Deployment/web", imageRiskMutableTag, false},
			{"kube-system", "Pod/coredns-abc", imageRiskMutableTag, false},
			{"kube-system", "Pod/kube-apiserver-cp1", imageRiskMutableTag, false},
			{"kube-system", "Pod/done-pod", imageRiskMutableTag, false},
		} {
			v, ok := testutil.GaugeSeriesValue(t, "node_automation_workload_image_resilience_risk",
				map[string]string{"namespace": tc.ns, "workload": tc.workload, "reason": tc.reason})
			if ok != tc.want || (tc.want && v != 1) {
				t.Errorf("gauge(%s, %s, %s) = (%v, %v), want present=%v", tc.ns, tc.workload, tc.reason, v, ok, tc.want)
			}
		}

		// Fix Deployment coredns and advance past HeavyScanInterval so GaugeLedger deletes stale series.
		fixed := depRisk.DeepCopy()
		fixed.Spec.Template.Spec.InitContainers[0].Image = "ghcr.io/org/init:v1.0.0"
		fixed.Spec.Template.Spec.Containers[0].ImagePullPolicy = corev1.PullIfNotPresent
		if _, err := cs.AppsV1().Deployments("kube-system").Update(t.Context(), fixed, metav1.UpdateOptions{}); err != nil {
			t.Fatalf("update coredns: %v", err)
		}
		probetest.FreezeNow(p, base.Add(probefw.HeavyScanInterval+time.Minute))
		probetest.Drive(t, t.Context(), p, ch)
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_workload_image_resilience_risk",
			map[string]string{"namespace": "kube-system", "workload": "Deployment/coredns", "reason": imageRiskMutableTag}); ok {
			t.Fatal("stale mutable_tag series not pruned after fix")
		}
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_workload_image_resilience_risk",
			map[string]string{"namespace": "kube-system", "workload": "Deployment/coredns", "reason": imageRiskPullPolicyAlways}); ok {
			t.Fatal("stale pull_policy_always series not pruned after fix")
		}
	})

	t.Run("custom namespaces and FAIL_ON_RISK=true", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_IMAGE_AUDIT_NAMESPACES", "user-app")
		t.Setenv("NODE_AUTOMATION_IMAGE_RESILIENCE_FAIL_ON_RISK", "true")

		dsPinned := &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{Namespace: "user-app", Name: "node-agent"},
			Spec: appsv1.DaemonSetSpec{
				Template: corev1.PodTemplateSpec{
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{{
							Name:            "agent",
							Image:           "localhost:5000/agent:v1",
							ImagePullPolicy: corev1.PullIfNotPresent,
						}},
					},
				},
			},
		}
		cs := fake.NewSimpleClientset(depRisk.DeepCopy(), nonCriticalDep.DeepCopy(), dsPinned)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewImageResilienceAuditorCheck(p)
		ch := chk
		res := probetest.Drive(t, t.Context(), p, ch)
		if res.Pass {
			t.Fatalf("expected FAIL when FAIL_ON_RISK=true, got PASS")
		}
		if !strings.Contains(res.Why, "user-app/Deployment/web (mutable_tag)") ||
			!strings.Contains(res.Why, "user-app/Deployment/web (pull_policy_always)") {
			t.Fatalf("unexpected Why: %q", res.Why)
		}
		if strings.Contains(res.Why, "kube-system") || strings.Contains(res.Why, "node-agent") {
			t.Fatalf("unexpected non-matching workload in Why: %q", res.Why)
		}
	})

	t.Run("non-controller OwnerReference Pod is flagged as standalone Pod", func(t *testing.T) {
		nonCtrlFalsePod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "kube-system",
				Name:      "cm-owned-false",
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "v1",
					Kind:       "ConfigMap",
					Name:       "some-cm",
					Controller: ptr.To(false),
				}},
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{
					Name:            "tool",
					Image:           "nginx:latest",
					ImagePullPolicy: corev1.PullAlways,
				}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		nonCtrlNilPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "kube-system",
				Name:      "cm-owned-nil",
				OwnerReferences: []metav1.OwnerReference{{
					APIVersion: "v1",
					Kind:       "ConfigMap",
					Name:       "other-cm",
				}},
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{
					Name:            "tool",
					Image:           "busybox",
					ImagePullPolicy: corev1.PullIfNotPresent,
				}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}

		cs := fake.NewSimpleClientset(nonCtrlFalsePod, nonCtrlNilPod, ownedPod.DeepCopy())
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewImageResilienceAuditorCheck(p)
		ch := chk
		res := probetest.Drive(t, t.Context(), p, ch)
		if !res.Pass {
			t.Fatalf("default mode must return PASS, got %+v", res)
		}

		for _, tc := range []struct {
			workload, reason string
			want             bool
		}{
			{"Pod/cm-owned-false", imageRiskMutableTag, true},
			{"Pod/cm-owned-false", imageRiskPullPolicyAlways, true},
			{"Pod/cm-owned-nil", imageRiskMutableTag, true},
			{"Pod/coredns-abc", imageRiskMutableTag, false},
			{"Pod/coredns-abc", imageRiskPullPolicyAlways, false},
		} {
			v, ok := testutil.GaugeSeriesValue(t, "node_automation_workload_image_resilience_risk",
				map[string]string{"namespace": "kube-system", "workload": tc.workload, "reason": tc.reason})
			if ok != tc.want || (tc.want && v != 1) {
				t.Errorf("gauge(kube-system, %s, %s) = (%v, %v), want present=%v", tc.workload, tc.reason, v, ok, tc.want)
			}
		}
	})

	t.Run("victoria-metrics is audited in default namespaces", func(t *testing.T) {
		vmDep := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Namespace: "victoria-metrics", Name: "vm-agent"},
			Spec: appsv1.DeploymentSpec{
				Template: corev1.PodTemplateSpec{
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{{
							Name:            "vmagent",
							Image:           "victoriametrics/vmagent:latest",
							ImagePullPolicy: corev1.PullAlways,
						}},
					},
				},
			},
		}
		cs := fake.NewSimpleClientset(vmDep)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewImageResilienceAuditorCheck(p)
		ch := chk
		res := probetest.Drive(t, t.Context(), p, ch)
		if !res.Pass {
			t.Fatalf("default mode must return PASS, got %+v", res)
		}
		v, ok := testutil.GaugeSeriesValue(t, "node_automation_workload_image_resilience_risk",
			map[string]string{"namespace": "victoria-metrics", "workload": "Deployment/vm-agent", "reason": imageRiskMutableTag})
		if !ok || v != 1 {
			t.Fatalf("expected victoria-metrics mutable_tag risk gauge=1, got (%v, %v)", v, ok)
		}
	})
}

func TestImageResilienceAuditor_UnboundedEmptyDir(t *testing.T) {
	t.Cleanup(func() { unboundedEmptyDirGauge.Reset() })

	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	memDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "user-app", Name: "cache-oom", UID: "uid-mem"},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(1)),
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "app", Image: "nginx:1.25.4"}},
					Volumes: []corev1.Volume{{
						Name:         "shm",
						VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{Medium: corev1.StorageMediumMemory}},
					}},
				},
			},
		},
	}
	diskSTS := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "user-app", Name: "scratch-disk", UID: "uid-disk"},
		Spec: appsv1.StatefulSetSpec{
			Replicas: ptr.To(int32(1)),
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "app", Image: "nginx:1.25.4"}},
					Volumes: []corev1.Volume{{
						Name:         "tmp",
						VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
					}},
				},
			},
		},
	}
	boundedDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "user-app", Name: "bounded"},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(1)),
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "app", Image: "nginx:1.25.4"}},
					Volumes: []corev1.Volume{{
						Name: "tmp",
						VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{
							Medium:    corev1.StorageMediumMemory,
							SizeLimit: ptr.To(resource.MustParse("256Mi")),
						}},
					}},
				},
			},
		},
	}
	scaledZeroDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "user-app", Name: "scaled-zero"},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(0)),
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "app", Image: "nginx:1.25.4"}},
					Volumes: []corev1.Volume{{
						Name:         "tmp",
						VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
					}},
				},
			},
		},
	}

	cs := fake.NewSimpleClientset(memDep, diskSTS, boundedDep, scaledZeroDep)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Now = func() time.Time { return now }
	ch := NewImageResilienceAuditorCheck(p)

	res := probetest.Drive(t, t.Context(), p, ch)
	if !res.Pass {
		t.Fatalf("default mode must return PASS, got %+v", res)
	}

	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_unbounded_emptydir",
		map[string]string{"namespace": "user-app", "workload": "Deployment/cache-oom", "medium": "memory"}); !ok || v != 1 {
		t.Fatalf("expected memory unbounded_emptydir=1, got (%v, %v)", v, ok)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_unbounded_emptydir",
		map[string]string{"namespace": "user-app", "workload": "StatefulSet/scratch-disk", "medium": "disk"}); !ok || v != 1 {
		t.Fatalf("expected disk unbounded_emptydir=1, got (%v, %v)", v, ok)
	}
	for _, excluded := range []string{"Deployment/bounded", "Deployment/scaled-zero"} {
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_unbounded_emptydir",
			map[string]string{"namespace": "user-app", "workload": excluded, "medium": "memory"}); ok {
			t.Fatalf("workload %s must not be flagged", excluded)
		}
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_unbounded_emptydir",
			map[string]string{"namespace": "user-app", "workload": excluded, "medium": "disk"}); ok {
			t.Fatalf("workload %s must not be flagged", excluded)
		}
	}

	evs, err := cs.EventsV1().Events("user-app").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 2 {
		t.Fatalf("expected 2 UnboundedEmptyDirRisk Warning events, got %d", len(evs.Items))
	}
	for _, ev := range evs.Items {
		if ev.Reason != "UnboundedEmptyDirRisk" {
			t.Fatalf("unexpected event reason %q", ev.Reason)
		}
	}

	// Second sweep within 1h rate-limits events; fixing sizeLimit and advancing past HeavyScanInterval prunes gauge.
	now = now.Add(probefw.HeavyScanInterval + time.Minute)
	memDep.Spec.Template.Spec.Volumes[0].EmptyDir.SizeLimit = ptr.To(resource.MustParse("128Mi"))
	if _, err := cs.AppsV1().Deployments("user-app").Update(t.Context(), memDep, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	probetest.Drive(t, t.Context(), p, ch)
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_unbounded_emptydir",
		map[string]string{"namespace": "user-app", "workload": "Deployment/cache-oom", "medium": "memory"}); ok {
		t.Fatal("stale memory unbounded_emptydir series not pruned after setting sizeLimit")
	}
	evsAfter, _ := cs.EventsV1().Events("user-app").List(t.Context(), metav1.ListOptions{})
	if len(evsAfter.Items) != 2 {
		t.Fatalf("expected UnboundedEmptyDirRisk rate-limited at 2 events, got %d", len(evsAfter.Items))
	}
}

func TestImageResilienceAuditor_SkipsProtectedNSEmptyDirAndHeavyCadence(t *testing.T) {
	t.Cleanup(func() {
		unboundedEmptyDirGauge.Reset()
		workloadImageResilienceRiskGauge.Reset()
	})

	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	sysDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "coredns", UID: "uid-sys"},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(1)),
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "coredns", Image: "registry.k8s.io/coredns:v1.11.1"}},
					Volumes: []corev1.Volume{{
						Name:         "config-tmp",
						VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
					}},
				},
			},
		},
	}
	userDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: "user-app", Name: "scratch", UID: "uid-user"},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(1)),
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "app", Image: "nginx:1.25.4"}},
					Volumes: []corev1.Volume{{
						Name:         "tmp",
						VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
					}},
				},
			},
		},
	}

	cs := fake.NewSimpleClientset(sysDep, userDep)
	var depListCalls int
	cs.PrependReactor("list", "deployments", func(ktesting.Action) (bool, runtime.Object, error) {
		depListCalls++
		return false, nil, nil
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	ch := NewImageResilienceAuditorCheck(p)

	// Sweep 1 (no WithSweepStagger): executes immediately on sweep #1, skips kube-system emptyDir.
	res1 := probetest.Drive(t, t.Context(), p, ch)
	if !res1.Pass || depListCalls != 1 {
		t.Fatalf("sweep 1: pass=%v depListCalls=%d, want pass=true depListCalls=1", res1.Pass, depListCalls)
	}
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_unbounded_emptydir",
		map[string]string{"namespace": "kube-system", "workload": "Deployment/coredns", "medium": "disk"}); ok {
		t.Fatal("auditEmptyDirs must skip protected system namespace kube-system")
	}
	sysEvs, _ := cs.EventsV1().Events("kube-system").List(t.Context(), metav1.ListOptions{})
	if len(sysEvs.Items) != 0 {
		t.Fatalf("expected 0 UnboundedEmptyDirRisk events in kube-system, got %d", len(sysEvs.Items))
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_unbounded_emptydir",
		map[string]string{"namespace": "user-app", "workload": "Deployment/scratch", "medium": "disk"}); !ok || v != 1 {
		t.Fatalf("expected user-app unbounded_emptydir=1, got (%v, %v)", v, ok)
	}

	// Sweep 2 at +10m (within HeavyScanInterval): 0 deployment list calls, carries gauge forward.
	probetest.FreezeNow(p, base.Add(10*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, ch)
	if depListCalls != 1 {
		t.Fatalf("within HeavyScanInterval expected 0 extra deployment list calls, got %d", depListCalls)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_unbounded_emptydir",
		map[string]string{"namespace": "user-app", "workload": "Deployment/scratch", "medium": "disk"}); !ok || v != 1 {
		t.Fatalf("expected carried user-app unbounded_emptydir=1 within HeavyScanInterval, got (%v, %v)", v, ok)
	}

	// Sweep 3 past HeavyScanInterval: re-scans.
	probetest.FreezeNow(p, base.Add(probefw.HeavyScanInterval+time.Minute))
	_ = probetest.Drive(t, t.Context(), p, ch)
	if depListCalls != 2 {
		t.Fatalf("past HeavyScanInterval expected re-scan (depListCalls=2), got %d", depListCalls)
	}
}

func TestImageResilienceAuditor_StandalonePodEmptyDirEventAPIVersion(t *testing.T) {
	t.Cleanup(func() { unboundedEmptyDirGauge.Reset() })

	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	standalonePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "user-app", Name: "scratch-pod", UID: "pod-uid-1"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app", Image: "nginx:1.25.4"}},
			Volumes: []corev1.Volume{{
				Name:         "tmp",
				VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
			}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	cs := fake.NewSimpleClientset(standalonePod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Now = func() time.Time { return now }
	ch := NewImageResilienceAuditorCheck(p)

	res := probetest.Drive(t, t.Context(), p, ch)
	if !res.Pass {
		t.Fatalf("default mode must return PASS, got %+v", res)
	}
	evs, err := cs.EventsV1().Events("user-app").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 {
		t.Fatalf("expected 1 UnboundedEmptyDirRisk event for standalone Pod, got %d", len(evs.Items))
	}
	if evs.Items[0].Regarding.Kind != "Pod" || evs.Items[0].Regarding.APIVersion != "v1" {
		t.Fatalf("standalone Pod event Regarding = %+v, want Kind=Pod APIVersion=v1", evs.Items[0].Regarding)
	}
}

func TestImageResilienceAuditor_VMOperatorConfigReloaderEmptyDirExemptions(t *testing.T) {
	t.Cleanup(func() { unboundedEmptyDirGauge.Reset() })

	now := time.Date(2026, 12, 18, 6, 0, 0, 0, time.UTC)

	// 1. VM operator Deployment (vmauth-*) with operator-injected config-out (Memory) -> EXEMPT.
	vmAuthDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "victoria-metrics",
			Name:      "vmauth-victoria-metrics-k8s-stack",
			UID:       "uid-vmauth",
			Labels:    map[string]string{"app.kubernetes.io/managed-by": "victoria-metrics-operator"},
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(1)),
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "vmauth", Image: "victoriametrics/vmauth:v1.110.0"}},
					Volumes: []corev1.Volume{{
						Name:         "config-out",
						VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{Medium: corev1.StorageMediumMemory}},
					}},
				},
			},
		},
	}

	// 2. VM operator Deployment (vmalert-*) with both config-out + rules-out -> EXEMPT.
	vmAlertDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "victoria-metrics",
			Name:      "vmalert-victoria-metrics-k8s-stack",
			UID:       "uid-vmalert",
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(1)),
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "vmalert", Image: "victoriametrics/vmalert:v1.110.0"}},
					Volumes: []corev1.Volume{
						{Name: "config-out", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{Medium: corev1.StorageMediumMemory}}},
						{Name: "rules-out", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
					},
				},
			},
		},
	}

	// 3. VM operator StatefulSet (vmagent-*) with config-out AND an unrelated unbounded volume -> ONLY extra volume flagged.
	vmAgentExtraSTS := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "victoria-metrics",
			Name:      "vmagent-victoria-metrics-k8s-stack",
			UID:       "uid-vmagent",
			Labels:    map[string]string{"app.kubernetes.io/managed-by": "victoria-metrics-operator"},
		},
		Spec: appsv1.StatefulSetSpec{
			Replicas: ptr.To(int32(1)),
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "vmagent", Image: "victoriametrics/vmagent:v1.110.0"}},
					Volumes: []corev1.Volume{
						{Name: "config-out", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{Medium: corev1.StorageMediumMemory}}},
						{Name: "scratch-disk", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
					},
				},
			},
		},
	}

	// 4. VM operator Deployment (vmsingle-*) with config-out -> EXEMPT.
	vmSingleDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "victoria-metrics",
			Name:      "vmsingle-victoria-metrics-k8s-stack",
			UID:       "uid-vmsingle",
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(1)),
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "vmsingle", Image: "victoriametrics/victoria-metrics:v1.110.0"}},
					Volumes: []corev1.Volume{{
						Name:         "config-out",
						VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{Medium: corev1.StorageMediumMemory}},
					}},
				},
			},
		},
	}

	// 5. Non-VM namespace spoofing vmauth-* + config-out -> MUST STILL BE FLAGGED.
	spoofDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "user-app",
			Name:      "vmauth-spoof",
			UID:       "uid-spoof",
			Labels:    map[string]string{"app.kubernetes.io/managed-by": "victoria-metrics-operator"},
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(1)),
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "app", Image: "nginx:1.27.0"}},
					Volumes: []corev1.Volume{{
						Name:         "config-out",
						VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{Medium: corev1.StorageMediumMemory}},
					}},
				},
			},
		},
	}

	// 6. Unrelated Deployment in victoria-metrics namespace without VM operator label/prefix -> MUST STILL BE FLAGGED.
	unrelatedVMNSDep := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "victoria-metrics",
			Name:      "custom-exporter",
			UID:       "uid-custom",
		},
		Spec: appsv1.DeploymentSpec{
			Replicas: ptr.To(int32(1)),
			Template: corev1.PodTemplateSpec{
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "exp", Image: "busybox:1.36"}},
					Volumes: []corev1.Volume{{
						Name:         "config-out",
						VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{Medium: corev1.StorageMediumMemory}},
					}},
				},
			},
		},
	}

	cs := fake.NewSimpleClientset(vmAuthDep, vmAlertDep, vmAgentExtraSTS, vmSingleDep, spoofDep, unrelatedVMNSDep)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Now = func() time.Time { return now }
	ch := NewImageResilienceAuditorCheck(p)

	res := probetest.Drive(t, t.Context(), p, ch)
	if !res.Pass {
		t.Fatalf("default mode must return PASS, got %+v", res)
	}

	// Exempt VM operator config-out/rules-out workloads must NOT emit memory or disk unbounded_emptydir gauges.
	for _, tc := range []struct{ workload, medium string }{
		{"Deployment/vmauth-victoria-metrics-k8s-stack", "memory"},
		{"Deployment/vmalert-victoria-metrics-k8s-stack", "memory"},
		{"Deployment/vmalert-victoria-metrics-k8s-stack", "disk"},
		{"Deployment/vmsingle-victoria-metrics-k8s-stack", "memory"},
		{"StatefulSet/vmagent-victoria-metrics-k8s-stack", "memory"}, // config-out exempt!
	} {
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_unbounded_emptydir",
			map[string]string{"namespace": "victoria-metrics", "workload": tc.workload, "medium": tc.medium}); ok {
			t.Errorf("exempt VM operator volume unexpectedly flagged: victoria-metrics/%s medium=%s", tc.workload, tc.medium)
		}
	}

	// Non-exempt cases MUST still be flagged.
	for _, tc := range []struct{ ns, workload, medium string }{
		{"victoria-metrics", "StatefulSet/vmagent-victoria-metrics-k8s-stack", "disk"},
		{"victoria-metrics", "Deployment/custom-exporter", "memory"},
		{"user-app", "Deployment/vmauth-spoof", "memory"},
	} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_unbounded_emptydir",
			map[string]string{"namespace": tc.ns, "workload": tc.workload, "medium": tc.medium}); !ok || v != 1 {
			t.Errorf("expected %s/%s (%s) unbounded_emptydir=1, got (%v, %v)", tc.ns, tc.workload, tc.medium, v, ok)
		}
	}
}
