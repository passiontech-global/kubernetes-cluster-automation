// container_terminations_test.go — unit tests for RecentContainerTerminations.
package probefw

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestRecentContainerTerminationsSlidingWindow(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	opts := TerminationWindowOpts{
		Window: 15 * time.Minute,
		Reason: "OOMKilled",
	}
	baselines := map[string]*ContainerTerminationBaseline{}

	// Young pod with 2 prior OOM restarts inside window counts both immediately.
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "apps",
			Name:              "api-0",
			UID:               "uid-1",
			CreationTimestamp: metav1.NewTime(now.Add(-5 * time.Minute)),
		},
	}
	cs := corev1.ContainerStatus{
		Name:         "app",
		RestartCount: 2,
		LastTerminationState: corev1.ContainerState{
			Terminated: &corev1.ContainerStateTerminated{
				Reason:     "OOMKilled",
				FinishedAt: metav1.NewTime(now.Add(-2 * time.Minute)),
			},
		},
	}
	key := "apps/api-0/uid-1/app"
	if got := RecentContainerTerminations(baselines, pod, cs, key, now, opts); got != 2 {
		t.Fatalf("initial young pod count = %d, want 2", got)
	}

	// Third OOM restart arrives 3 minutes later -> count becomes 3.
	t2 := now.Add(3 * time.Minute)
	cs.RestartCount = 3
	cs.LastTerminationState.Terminated.FinishedAt = metav1.NewTime(t2.Add(-10 * time.Second))
	if got := RecentContainerTerminations(baselines, pod, cs, key, t2, opts); got != 3 {
		t.Fatalf("after 3rd OOM count = %d, want 3", got)
	}

	// Non-OOM termination returns 0 even while prior OOM hits are still in window.
	csNonOOM := cs
	csNonOOM.LastTerminationState.Terminated = &corev1.ContainerStateTerminated{
		Reason:     "Error",
		FinishedAt: metav1.NewTime(t2),
	}
	if got := RecentContainerTerminations(baselines, pod, csNonOOM, key, t2, opts); got != 0 {
		t.Fatalf("non-OOM termination count = %d, want 0", got)
	}

	// Once first two hits age past 15m, only the 3rd hit remains.
	t3 := now.Add(14 * time.Minute) // first hit at now-2m is now 16m old (>=15m)
	if got := RecentContainerTerminations(baselines, pod, cs, key, t3, opts); got != 1 {
		t.Fatalf("after window expiry count = %d, want 1", got)
	}

	// RestartCount regression resets hits cleanly.
	cs.RestartCount = 1
	if got := RecentContainerTerminations(baselines, pod, cs, key, t3.Add(time.Minute), opts); got != 0 {
		t.Fatalf("after restart count reset = %d, want 0", got)
	}
}

func TestRecentContainerTerminationsOldPodCountsSingleInitialHit(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	baselines := map[string]*ContainerTerminationBaseline{}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace:         "apps",
			Name:              "old-0",
			CreationTimestamp: metav1.NewTime(now.Add(-2 * time.Hour)),
		},
	}
	cs := corev1.ContainerStatus{
		Name:         "app",
		RestartCount: 10,
		LastTerminationState: corev1.ContainerState{
			Terminated: &corev1.ContainerStateTerminated{
				Reason:     "OOMKilled",
				FinishedAt: metav1.NewTime(now.Add(-1 * time.Minute)),
			},
		},
	}
	if got := RecentContainerTerminations(baselines, pod, cs, "old", now, TerminationWindowOpts{
		Window: 15 * time.Minute,
		Reason: "OOMKilled",
	}); got != 1 {
		t.Fatalf("old pod initial count = %d, want 1", got)
	}
}
