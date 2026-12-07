// registry_freeze_test.go — unit tests for Policy RegistryAuthFreeze.
package heal

import (
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestPolicyRegistryAuthFreezeLifecycleAndPodBlocking(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	pol := NewPolicy()
	if !pol.RegistryAuthFreezeEnabled() {
		t.Fatal("RegistryAuthFreeze must be enabled by default on NewPolicy")
	}

	pol.SetRegistryAuthDegraded([]string{"registry.example.com", "https://index.docker.io/v1/"}, now)
	if !pol.IsRegistryAuthDegraded("registry.example.com", now) {
		t.Fatal("expected registry.example.com degraded")
	}
	if !pol.IsRegistryAuthDegraded("docker.io", now) {
		t.Fatal("expected index.docker.io normalized to docker.io")
	}
	if pol.IsRegistryAuthDegraded("ghcr.io", now) {
		t.Fatal("unexpected ghcr.io degraded")
	}
	gotRegs := pol.DegradedRegistries(now)
	if !slices.Equal(gotRegs, []string{"docker.io", "registry.example.com"}) {
		t.Fatalf("DegradedRegistries = %v, want [docker.io registry.example.com]", gotRegs)
	}

	podBlocked := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "cached-web"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "web", Image: "registry.example.com/team/web:v1"}},
		},
	}
	podInitBlocked := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "init-docker"},
		Spec: corev1.PodSpec{
			InitContainers: []corev1.Container{{Name: "init", Image: "busybox:1.36"}},
			Containers:     []corev1.Container{{Name: "app", Image: "ghcr.io/org/app:v1"}},
		},
	}
	podAllowed := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "ghcr-app"},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app", Image: "ghcr.io/org/app:v1"}},
		},
	}

	if !pol.RegistryFreezeBlocksPod(podBlocked, now) {
		t.Fatal("expected pod using degraded registry.example.com to be blocked")
	}
	if !pol.RegistryFreezeBlocksPod(podInitBlocked, now) {
		t.Fatal("expected pod with unqualified docker.io initContainer to be blocked")
	}
	if pol.RegistryFreezeBlocksPod(podAllowed, now) {
		t.Fatal("expected pod using healthy ghcr.io not to be blocked")
	}

	// TTL expires at DefaultRegistryAuthFreezeTTL.
	expiredAt := now.Add(DefaultRegistryAuthFreezeTTL)
	if pol.IsRegistryAuthDegraded("registry.example.com", expiredAt) {
		t.Fatal("expected degraded state to expire at TTL boundary")
	}
	if pol.RegistryFreezeBlocksPod(podBlocked, expiredAt) {
		t.Fatal("expected pod unblock after TTL expiry")
	}

	// Calm sweep clears immediately even before TTL.
	pol.SetRegistryAuthDegraded([]string{"ghcr.io"}, now)
	if !pol.RegistryFreezeBlocksPod(podAllowed, now.Add(time.Minute)) {
		t.Fatal("expected ghcr.io blocked before calm clear")
	}
	pol.SetRegistryAuthDegraded(nil, now.Add(2*time.Minute))
	if pol.RegistryFreezeBlocksPod(podAllowed, now.Add(2*time.Minute)) {
		t.Fatal("expected calm sweep to clear degraded registries immediately")
	}
	if got := pol.DegradedRegistries(now.Add(2 * time.Minute)); len(got) != 0 {
		t.Fatalf("expected empty DegradedRegistries after calm sweep, got %v", got)
	}

	// Disabled configuration suppresses freeze and blocks nothing.
	pol.SetRegistryAuthDegraded([]string{"ghcr.io"}, now)
	pol.ConfigureRegistryAuthFreeze(false)
	if pol.RegistryAuthFreezeEnabled() {
		t.Fatal("expected RegistryAuthFreezeEnabled=false after ConfigureRegistryAuthFreeze(false)")
	}
	if pol.RegistryFreezeBlocksPod(podAllowed, now) {
		t.Fatal("disabled policy must not block any pod")
	}
	pol.SetRegistryAuthDegraded([]string{"ghcr.io"}, now)
	if pol.IsRegistryAuthDegraded("ghcr.io", now) {
		t.Fatal("disabled policy must ignore SetRegistryAuthDegraded")
	}
}
