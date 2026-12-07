package probefw

import (
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

func registryFreezeTestPod(ns, name, image string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID("uid-" + name),
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1",
				Kind:       "ReplicaSet",
				Name:       name + "-rs",
				Controller: ptr.To(true),
			}},
		},
		Spec: corev1.PodSpec{
			NodeName:   "worker-1",
			Containers: []corev1.Container{{Name: "app", Image: image}},
		},
	}
}

func TestRegistryFreezeBlocksEvictPodHealAndDeletePodHeal(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	pol := heal.NewPolicy()
	pol.ConfigureBudget(10, 5*time.Minute)
	pol.SetRegistryAuthDegraded([]string{"registry.example.com"}, now)

	blockedEvictPod := registryFreezeTestPod("apps", "blocked-evict", "registry.example.com/team/api:v1")
	blockedDelPod := registryFreezeTestPod("apps", "blocked-del", "registry.example.com/team/worker:v1")
	healthyEvictPod := registryFreezeTestPod("apps", "healthy-evict", "ghcr.io/team/api:v1")
	healthyDelPod := registryFreezeTestPod("apps", "healthy-del", "ghcr.io/team/worker:v1")
	emgPod := registryFreezeTestPod("kube-system", "webhook-backend", "registry.example.com/team/webhook:v1")

	cs := fake.NewSimpleClientset(blockedEvictPod, blockedDelPod, healthyEvictPod, healthyDelPod, emgPod)
	d := &Deps{
		CS:     cs,
		Dyn:    testhelp.NewDynamicClient(),
		Policy: pol,
		Now:    timex.NewClock(func() time.Time { return now }),
		Census: kube.NewSharedCensus(time.Minute),
	}

	// Non-emergency EvictPodHeal & DeletePodHeal are blocked for degraded registry pods.
	if out := d.EvictPodHeal(t.Context(), logr.Discard(), PodEvictOpts{
		Check: "test-check", Pod: blockedEvictPod, Cooldown: time.Hour, Now: now,
	}); out != EvictSkipped {
		t.Fatalf("EvictPodHeal on degraded registry pod = %v, want EvictSkipped", out)
	}
	if deleted := d.DeletePodHeal(t.Context(), logr.Discard(), PodHealOpts{
		Check: "test-check", TargetKey: "apps/blocked-del", Pod: blockedDelPod, Cooldown: time.Hour, Now: now,
	}); deleted {
		t.Fatal("DeletePodHeal on degraded registry pod = true, want false")
	}

	// Unrelated healthy registry pods still evict & delete cleanly.
	if out := d.EvictPodHeal(t.Context(), logr.Discard(), PodEvictOpts{
		Check: "test-check", Pod: healthyEvictPod, Cooldown: time.Hour, Now: now,
	}); out != EvictApplied {
		t.Fatalf("EvictPodHeal on unrelated registry pod = %v, want EvictApplied", out)
	}
	if deleted := d.DeletePodHeal(t.Context(), logr.Discard(), PodHealOpts{
		Check: "test-check", TargetKey: "apps/healthy-del", Pod: healthyDelPod, Cooldown: time.Hour, Now: now,
	}); !deleted {
		t.Fatal("DeletePodHeal on unrelated registry pod = false, want true")
	}

	// Emergency safety heal (SkipPartitionGuard / SkipRegistryAuthFreeze) bypasses the freeze.
	if deleted := d.DeletePodHeal(t.Context(), logr.Discard(), PodHealOpts{
		Check:                  "apiserver-node-reachability",
		TargetKey:              "kube-system/webhook-backend",
		Pod:                    emgPod,
		Cooldown:               time.Hour,
		Now:                    now,
		SkipRegistryAuthFreeze: true,
	}); !deleted {
		t.Fatal("emergency DeletePodHeal with SkipRegistryAuthFreeze = false, want true")
	}
}
