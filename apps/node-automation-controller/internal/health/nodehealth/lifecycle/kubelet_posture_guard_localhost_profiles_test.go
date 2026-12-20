package lifecycle

import (
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func TestKubeletPostureGuardLocalhostSecurityProfiles(t *testing.T) {
	metrics.LocalhostProfileMissing.Reset()
	t.Cleanup(metrics.LocalhostProfileMissing.Reset)

	base := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	healthyNode := postureTestNode("worker-1", true, "8Gi", "7680Mi", "10.244.1.0/24", nil, "110", nil)
	healthyNode2 := postureTestNode("worker-2", true, "8Gi", "7680Mi", "10.244.2.0/24", nil, "110", nil)

	// 1. Pod-level Localhost seccomp profile missing in CreateContainerError.
	seccompPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "seccomp-fail", UID: types.UID("p-seccomp")},
		Spec: corev1.PodSpec{
			NodeName: "worker-1",
			SecurityContext: &corev1.PodSecurityContext{
				SeccompProfile: &corev1.SeccompProfile{
					Type:             corev1.SeccompProfileTypeLocalhost,
					LocalhostProfile: ptr.To("profiles/audit.json"),
				},
			},
			Containers: []corev1.Container{{Name: "api"}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "api",
				State: corev1.ContainerState{
					Waiting: &corev1.ContainerStateWaiting{
						Reason:  "CreateContainerError",
						Message: "failed to generate spec: open /var/lib/kubelet/seccomp/profiles/audit.json: no such file or directory",
					},
				},
			}},
		},
	}

	// 2. Container-level Localhost AppArmor profile missing in RunContainerError.
	appArmorPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "apparmor-fail", UID: types.UID("p-aa")},
		Spec: corev1.PodSpec{
			NodeName: "worker-2",
			Containers: []corev1.Container{{
				Name: "worker",
				SecurityContext: &corev1.SecurityContext{
					AppArmorProfile: &corev1.AppArmorProfile{
						Type:             corev1.AppArmorProfileTypeLocalhost,
						LocalhostProfile: ptr.To("custom-apparmor-v1"),
					},
				},
			}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "worker",
				State: corev1.ContainerState{
					Waiting: &corev1.ContainerStateWaiting{
						Reason:  "RunContainerError",
						Message: `failed to start container: apparmor profile "custom-apparmor-v1" not found`,
					},
				},
			}},
		},
	}

	// 3. Unrelated CreateContainerError (RuntimeDefault, not Localhost) -> ignored.
	unrelatedPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "unrelated-err", UID: types.UID("p-unrel")},
		Spec: corev1.PodSpec{
			NodeName: "worker-1",
			SecurityContext: &corev1.PodSecurityContext{
				SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			},
			Containers: []corev1.Container{{Name: "web"}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "web",
				State: corev1.ContainerState{
					Waiting: &corev1.ContainerStateWaiting{
						Reason:  "CreateContainerError",
						Message: "open /missing/config: no such file or directory",
					},
				},
			}},
		},
	}

	// 4. Localhost seccomp pod with unrelated error message -> ignored.
	otherErrPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "other-err", UID: types.UID("p-other")},
		Spec: corev1.PodSpec{
			NodeName: "worker-1",
			SecurityContext: &corev1.PodSecurityContext{
				SeccompProfile: &corev1.SeccompProfile{
					Type:             corev1.SeccompProfileTypeLocalhost,
					LocalhostProfile: ptr.To("profiles/other.json"),
				},
			},
			Containers: []corev1.Container{{Name: "web"}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "web",
				State: corev1.ContainerState{
					Waiting: &corev1.ContainerStateWaiting{
						Reason:  "CreateContainerError",
						Message: "context deadline exceeded",
					},
				},
			}},
		},
	}

	cs := fake.NewSimpleClientset(healthyNode, healthyNode2, seccompPod, appArmorPod, unrelatedPod, otherErrPod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	chk := NewKubeletPostureGuardCheck(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected FAIL without Infra error, got %+v", res)
	}

	if got := testutil.ToFloat64(metrics.LocalhostProfileMissing.WithLabelValues("worker-1", localhostProfileKindSeccomp, "profiles/audit.json")); got != 1 {
		t.Fatalf("seccomp gauge = %v, want 1", got)
	}
	if got := testutil.ToFloat64(metrics.LocalhostProfileMissing.WithLabelValues("worker-2", localhostProfileKindAppArmor, "custom-apparmor-v1")); got != 1 {
		t.Fatalf("apparmor gauge = %v, want 1", got)
	}
	if got := testutil.ToFloat64(metrics.LocalhostProfileMissing.WithLabelValues("worker-1", localhostProfileKindSeccomp, "profiles/other.json")); got != 0 {
		t.Fatalf("unrelated error message should not flag, got %v", got)
	}

	evs, err := cs.EventsV1().Events("apps").List(t.Context(), metav1.ListOptions{})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(evs.Items) != 2 {
		t.Fatalf("expected 2 LocalhostProfileMissing events, got %d", len(evs.Items))
	}
	for _, ev := range evs.Items {
		if ev.Reason != localhostProfileEventReason {
			t.Fatalf("unexpected event reason %q", ev.Reason)
		}
	}

	// Recovery after HeavyCadence clears gauges cleanly.
	seccompPod.Status = corev1.PodStatus{Phase: corev1.PodRunning}
	appArmorPod.Status = corev1.PodStatus{Phase: corev1.PodRunning}
	_, _ = cs.CoreV1().Pods("apps").Update(t.Context(), seccompPod, metav1.UpdateOptions{})
	_, _ = cs.CoreV1().Pods("apps").Update(t.Context(), appArmorPod, metav1.UpdateOptions{})
	probetest.FreezeNow(p, base.Add(probefw.HeavyScanInterval+time.Minute))

	res2 := probetest.Drive(t, t.Context(), p, chk)
	if !res2.Pass {
		t.Fatalf("expected PASS after recovery, got %+v", res2)
	}
	if got := testutil.ToFloat64(metrics.LocalhostProfileMissing.WithLabelValues("worker-1", localhostProfileKindSeccomp, "profiles/audit.json")); got != 0 {
		t.Fatalf("expected seccomp gauge pruned (0), got %v", got)
	}
	if got := testutil.ToFloat64(metrics.LocalhostProfileMissing.WithLabelValues("worker-2", localhostProfileKindAppArmor, "custom-apparmor-v1")); got != 0 {
		t.Fatalf("expected apparmor gauge pruned (0), got %v", got)
	}
}

func TestKubeletPostureGuardLocalhostProfileIgnoresMissingEntrypointBinary(t *testing.T) {
	metrics.LocalhostProfileMissing.Reset()
	t.Cleanup(metrics.LocalhostProfileMissing.Reset)

	base := time.Date(2026, 12, 20, 15, 30, 0, 0, time.UTC)
	healthyNode := postureTestNode("worker-1", true, "8Gi", "7680Mi", "10.244.1.0/24", nil, "110", nil)

	// Pod has valid Localhost seccomp and AppArmor profiles, but fails because
	// the container entrypoint binary itself is missing ("no such file or directory").
	missingBinPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "bad-entrypoint", UID: types.UID("p-bad-bin")},
		Spec: corev1.PodSpec{
			NodeName: "worker-1",
			SecurityContext: &corev1.PodSecurityContext{
				SeccompProfile: &corev1.SeccompProfile{
					Type:             corev1.SeccompProfileTypeLocalhost,
					LocalhostProfile: ptr.To("profiles/valid-seccomp.json"),
				},
				AppArmorProfile: &corev1.AppArmorProfile{
					Type:             corev1.AppArmorProfileTypeLocalhost,
					LocalhostProfile: ptr.To("valid-apparmor-v1"),
				},
			},
			Containers: []corev1.Container{{Name: "app"}},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodPending,
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "app",
				State: corev1.ContainerState{
					Waiting: &corev1.ContainerStateWaiting{
						Reason:  "CreateContainerError",
						Message: `failed to create containerd task: exec: "/bad": no such file or directory`,
					},
				},
			}},
		},
	}

	cs := fake.NewSimpleClientset(healthyNode, missingBinPod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)
	chk := NewKubeletPostureGuardCheck(p)

	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected PASS for missing entrypoint binary on pod with valid Localhost profiles, got %+v", res)
	}
	if got := testutil.ToFloat64(metrics.LocalhostProfileMissing.WithLabelValues("worker-1", localhostProfileKindSeccomp, "profiles/valid-seccomp.json")); got != 0 {
		t.Fatalf("missing entrypoint must NOT fire seccomp LocalhostProfileMissing, got %v", got)
	}
	if got := testutil.ToFloat64(metrics.LocalhostProfileMissing.WithLabelValues("worker-1", localhostProfileKindAppArmor, "valid-apparmor-v1")); got != 0 {
		t.Fatalf("missing entrypoint must NOT fire apparmor LocalhostProfileMissing, got %v", got)
	}
}
