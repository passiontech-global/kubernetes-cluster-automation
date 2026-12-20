package lifecycle

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

func TestImageResilienceAuditorOCIImageVolumes(t *testing.T) {
	now := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)

	t.Run("presence gate skips AllEvents when no stuck ImageVolume pods exist", func(t *testing.T) {
		metrics.ImageVolumeIssue.Reset()
		t.Cleanup(metrics.ImageVolumeIssue.Reset)

		pinnedPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "ml",
				Name:              "pinned-ok",
				UID:               types.UID("p-pinned"),
				CreationTimestamp: metav1.NewTime(now.Add(-30 * time.Minute)),
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "app", Image: "ghcr.io/org/app@sha256:0123456789abcdef"}},
				Volumes: []corev1.Volume{{
					Name: "weights",
					VolumeSource: corev1.VolumeSource{
						Image: &corev1.ImageVolumeSource{
							Reference: "ghcr.io/org/weights@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
						},
					},
				}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}

		var evLists atomic.Int32
		cs := fake.NewSimpleClientset(pinnedPod)
		cs.PrependReactor("list", "events", func(ktesting.Action) (bool, runtime.Object, error) {
			evLists.Add(1)
			return false, nil, nil
		})

		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, now)
		res := probetest.Drive(t, t.Context(), p, NewImageResilienceAuditorCheck(p))
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected PASS for pinned running ImageVolume pod, got %+v", res)
		}
		if evLists.Load() != 0 {
			t.Fatalf("expected 0 event LISTs when no stuck ImageVolume pods exist, got %d", evLists.Load())
		}
	})

	t.Run("flags unpinned tags and correlates >10m Pending/ContainerCreating events without mutating pods", func(t *testing.T) {
		metrics.ImageVolumeIssue.Reset()
		t.Cleanup(metrics.ImageVolumeIssue.Reset)

		unpinnedPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "ml",
				Name:              "mutable-vol",
				UID:               types.UID("p-mut"),
				CreationTimestamp: metav1.NewTime(now.Add(-5 * time.Minute)),
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "app", Image: "ghcr.io/org/app:v1"}},
				Volumes: []corev1.Volume{
					{
						Name: "latest-vol",
						VolumeSource: corev1.VolumeSource{
							Image: &corev1.ImageVolumeSource{Reference: "ghcr.io/org/weights:latest"},
						},
					},
					{
						Name: "semver-unpinned",
						VolumeSource: corev1.VolumeSource{
							Image: &corev1.ImageVolumeSource{Reference: "ghcr.io/org/data:v1.2"},
						},
					},
				},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}

		exemptPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "ml",
				Name:              "exempt-vol",
				UID:               types.UID("p-exempt"),
				Annotations:       map[string]string{kube.AnnoMutableImageExempt: "true"},
				CreationTimestamp: metav1.NewTime(now.Add(-5 * time.Minute)),
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "app", Image: "ghcr.io/org/app:v1"}},
				Volumes: []corev1.Volume{{
					Name: "latest-vol",
					VolumeSource: corev1.VolumeSource{
						Image: &corev1.ImageVolumeSource{Reference: "ghcr.io/org/weights:latest"},
					},
				}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}

		stuckPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "ml",
				Name:              "stuck-imgvol",
				UID:               types.UID("p-stuck"),
				CreationTimestamp: metav1.NewTime(now.Add(-15 * time.Minute)),
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "app", Image: "ghcr.io/org/app:v1"}},
				Volumes: []corev1.Volume{{
					Name: "model-vol",
					VolumeSource: corev1.VolumeSource{
						Image: &corev1.ImageVolumeSource{
							Reference: "registry.private.local/ml/model@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
						},
					},
				}},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodPending,
				ContainerStatuses: []corev1.ContainerStatus{{
					Name:  "app",
					State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{Reason: "ContainerCreating"}},
				}},
			},
		}

		// Young Pending pod (<10m) must NOT correlate as stuck yet.
		youngPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "ml",
				Name:              "young-imgvol",
				UID:               types.UID("p-young"),
				CreationTimestamp: metav1.NewTime(now.Add(-3 * time.Minute)),
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "app", Image: "ghcr.io/org/app:v1"}},
				Volumes: []corev1.Volume{{
					Name: "model-vol",
					VolumeSource: corev1.VolumeSource{
						Image: &corev1.ImageVolumeSource{
							Reference: "ghcr.io/org/model@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
						},
					},
				}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodPending},
		}

		evMount := &corev1.Event{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ml", Name: "ev-mount"},
			InvolvedObject: corev1.ObjectReference{
				Kind:      "Pod",
				Namespace: "ml",
				Name:      "stuck-imgvol",
				UID:       types.UID("p-stuck"),
			},
			Reason:  "FailedMount",
			Message: "MountVolume.SetUp failed for volume \"model-vol\" : failed to pull image",
		}
		evYoung := &corev1.Event{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ml", Name: "ev-young"},
			InvolvedObject: corev1.ObjectReference{
				Kind:      "Pod",
				Namespace: "ml",
				Name:      "young-imgvol",
				UID:       types.UID("p-young"),
			},
			Reason:  "ErrImagePull",
			Message: "failed to pull image",
		}

		cs := fake.NewSimpleClientset(unpinnedPod, exemptPod, stuckPod, youngPod, evMount, evYoung)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, now)
		chk := NewImageResilienceAuditorCheck(p)

		res := probetest.Drive(t, t.Context(), p, chk)
		if res.Pass {
			t.Fatal("expected FAIL for >10m stuck ImageVolume pod with FailedMount event")
		}

		if got := testutil.ToFloat64(metrics.ImageVolumeIssue.WithLabelValues("ml", "mutable-vol", "latest-vol", imageVolumeReasonUnpinnedTag)); got != 1 {
			t.Fatalf("latest-vol unpinned_tag = %v, want 1", got)
		}
		if got := testutil.ToFloat64(metrics.ImageVolumeIssue.WithLabelValues("ml", "mutable-vol", "semver-unpinned", imageVolumeReasonUnpinnedTag)); got != 1 {
			t.Fatalf("semver-unpinned unpinned_tag = %v, want 1", got)
		}
		if got := testutil.ToFloat64(metrics.ImageVolumeIssue.WithLabelValues("ml", "exempt-vol", "latest-vol", imageVolumeReasonUnpinnedTag)); got != 0 {
			t.Fatalf("exempt-vol unpinned_tag = %v, want 0", got)
		}
		if got := testutil.ToFloat64(metrics.ImageVolumeIssue.WithLabelValues("ml", "stuck-imgvol", "model-vol", imageVolumeReasonFailedMount)); got != 1 {
			t.Fatalf("stuck-imgvol failed_mount = %v, want 1", got)
		}
		if got := testutil.ToFloat64(metrics.ImageVolumeIssue.WithLabelValues("ml", "young-imgvol", "model-vol", imageVolumeReasonErrImagePull)); got != 0 {
			t.Fatalf("young-imgvol (<10m) should not flag yet, got %v", got)
		}

		// Strictly observe-only: zero pod deletes.
		for _, act := range cs.Actions() {
			if act.GetVerb() == "delete" {
				t.Fatalf("observe-only ImageVolume audit must never delete objects: %+v", act)
			}
		}

		// Warning events created in ml namespace.
		evs, err := cs.EventsV1().Events("ml").List(t.Context(), metav1.ListOptions{})
		if err != nil {
			t.Fatalf("list events: %v", err)
		}
		if len(evs.Items) < 3 {
			t.Fatalf("expected >=3 ImageVolumeIssue Warning events, got %d", len(evs.Items))
		}
	})
}
