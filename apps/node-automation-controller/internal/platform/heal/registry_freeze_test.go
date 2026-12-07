// registry_freeze_test.go — unit tests for Policy RegistryAuthFreeze.
package heal

import (
	"slices"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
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

func TestRegistryFreezeGatesNonEmergencyAndExemptsEmergencyHeals(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	pol := NewPolicy()
	pol.SetRegistryAuthDegraded([]string{"registry.example.com"}, now)
	ctx := WithPolicy(t.Context(), pol)

	blockedPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "blocked-web", UID: "uid-blocked"},
		Spec: corev1.PodSpec{
			NodeName:   "w1",
			Containers: []corev1.Container{{Name: "web", Image: "registry.example.com/team/web:v1"}},
		},
	}
	healthyRegPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "healthy-web", UID: "uid-healthy"},
		Spec: corev1.PodSpec{
			NodeName:   "w1",
			Containers: []corev1.Container{{Name: "web", Image: "ghcr.io/team/web:v1"}},
		},
	}
	cs := fake.NewSimpleClientset(blockedPod, healthyRegPod)
	dyn := testhelp.NewDynamicClient()

	// 1. Non-emergency Allowed / DeletePod / EvictPod / EvictPodV block degraded registry pod.
	if proceed, unverifiable := Allowed(ctx, logr.Discard(), GateOpts{
		CS: cs, Dyn: dyn, Pod: blockedPod, Key: "k-blocked", Now: now, Policy: pol,
	}); proceed || unverifiable {
		t.Fatalf("Allowed on degraded registry pod = (%v,%v), want (false,false)", proceed, unverifiable)
	}
	if deleted, err := DeletePod(ctx, cs, nil, "k-blocked", blockedPod, now); err != nil || deleted {
		t.Fatalf("DeletePod on degraded registry pod = (%v,%v), want (false,nil)", deleted, err)
	}
	if evicted, refused, err := EvictPod(ctx, cs, nil, "k-blocked", blockedPod, now); err != nil || evicted || !refused {
		t.Fatalf("EvictPod on degraded registry pod = (%v,%v,%v), want (false,true,nil)", evicted, refused, err)
	}
	if proceed, _, evicted, _, err := EvictPodV(ctx, logr.Discard(), nil, cs, dyn, nil, "k-blocked", 0, blockedPod, now); err != nil || proceed || evicted {
		t.Fatalf("EvictPodV on degraded registry pod = (proceed=%v, evicted=%v, err=%v), want all false/nil", proceed, evicted, err)
	}

	// 2. Unrelated registry pod proceeds normally.
	if proceed, unverifiable := Allowed(ctx, logr.Discard(), GateOpts{
		CS: cs, Dyn: dyn, Pod: healthyRegPod, Key: "k-healthy", Now: now, Policy: pol,
	}); !proceed || unverifiable {
		t.Fatalf("Allowed on unrelated registry pod = (%v,%v), want (true,false)", proceed, unverifiable)
	}
	if evicted, refused, err := EvictPod(ctx, cs, nil, "k-healthy", healthyRegPod, now); err != nil || !evicted || refused {
		t.Fatalf("EvictPod on unrelated registry pod = (%v,%v,%v), want (true,false,nil)", evicted, refused, err)
	}

	// 3. Emergency heals on degraded registry pod bypass the freeze:
	//    a) SkipPartitionGuard in Allowed
	if proceed, unverifiable := Allowed(ctx, logr.Discard(), GateOpts{
		CS: cs, Dyn: dyn, Pod: blockedPod, Key: "k-emg-gate", SkipPartitionGuard: true, Now: now, Policy: pol,
	}); !proceed || unverifiable {
		t.Fatalf("Allowed with SkipPartitionGuard = (%v,%v), want (true,false)", proceed, unverifiable)
	}
	//    b) WithSkipRegistryAuthFreeze (webhook circuit-breakers / node fencing)
	emgCtx := WithSkipRegistryAuthFreeze(ctx)
	if proceed, _, evicted, refused, err := EvictPodV(emgCtx, logr.Discard(), nil, cs, dyn, nil, "k-emg-evict", 0, blockedPod, now); err != nil || !proceed || !evicted || refused {
		t.Fatalf("EvictPodV with SkipRegistryAuthFreeze = (proceed=%v,evicted=%v,refused=%v,err=%v)", proceed, evicted, refused, err)
	}
	//    c) ForceDeletePod on a second degraded-registry pod
	forcePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "terminating-web", UID: "uid-force"},
		Spec: corev1.PodSpec{
			NodeName:   "w1",
			Containers: []corev1.Container{{Name: "web", Image: "registry.example.com/team/web:v1"}},
		},
	}
	csForce := fake.NewSimpleClientset(forcePod)
	if deleted, err := ForceDeletePod(ctx, csForce, nil, "k-force", forcePod, now); err != nil || !deleted {
		t.Fatalf("ForceDeletePod on degraded registry pod = (%v,%v), want (true,nil)", deleted, err)
	}
}
