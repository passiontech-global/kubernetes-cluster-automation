package lifecycle

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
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

	t.Run("does not blame OCI ImageVolume on unrelated PVC FailedMount or app-container ErrImagePull", func(t *testing.T) {
		metrics.ImageVolumeIssue.Reset()
		t.Cleanup(metrics.ImageVolumeIssue.Reset)

		const pinnedRef = "registry.private.local/ml/model@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

		pvcPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "ml",
				Name:              "pvc-stuck-pod",
				UID:               types.UID("p-pvc"),
				CreationTimestamp: metav1.NewTime(now.Add(-20 * time.Minute)),
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "app", Image: "ghcr.io/org/app@sha256:0123456789abcdef"}},
				Volumes: []corev1.Volume{
					{
						Name: "model-vol",
						VolumeSource: corev1.VolumeSource{
							Image: &corev1.ImageVolumeSource{Reference: pinnedRef},
						},
					},
					{
						Name: "data-pvc",
						VolumeSource: corev1.VolumeSource{
							PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-claim"},
						},
					},
				},
			},
			Status: corev1.PodStatus{Phase: corev1.PodPending},
		}

		appPullPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "ml",
				Name:              "app-pull-stuck-pod",
				UID:               types.UID("p-apppull"),
				CreationTimestamp: metav1.NewTime(now.Add(-20 * time.Minute)),
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "app", Image: "ghcr.io/org/app@sha256:0123456789abcdef"}},
				Volumes: []corev1.Volume{{
					Name: "model-vol",
					VolumeSource: corev1.VolumeSource{
						Image: &corev1.ImageVolumeSource{Reference: pinnedRef},
					},
				}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodPending},
		}

		overlapPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "ml",
				Name:              "overlap-vol-pod",
				UID:               types.UID("p-overlap"),
				CreationTimestamp: metav1.NewTime(now.Add(-20 * time.Minute)),
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "app", Image: "ghcr.io/org/app@sha256:0123456789abcdef"}},
				Volumes: []corev1.Volume{
					{
						Name: "data",
						VolumeSource: corev1.VolumeSource{
							Image: &corev1.ImageVolumeSource{Reference: pinnedRef},
						},
					},
					{
						Name: "data-pvc",
						VolumeSource: corev1.VolumeSource{
							PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data-claim"},
						},
					},
				},
			},
			Status: corev1.PodStatus{Phase: corev1.PodPending},
		}

		evPVC := &corev1.Event{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ml", Name: "ev-pvc"},
			InvolvedObject: corev1.ObjectReference{
				Kind:      "Pod",
				Namespace: "ml",
				Name:      "pvc-stuck-pod",
				UID:       types.UID("p-pvc"),
			},
			Reason:  "FailedMount",
			Message: `MountVolume.SetUp failed for volume "data-pvc" : rpc error: code = NotFound`,
		}
		evOverlap := &corev1.Event{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ml", Name: "ev-overlap"},
			InvolvedObject: corev1.ObjectReference{
				Kind:      "Pod",
				Namespace: "ml",
				Name:      "overlap-vol-pod",
				UID:       types.UID("p-overlap"),
			},
			Reason:  "FailedMount",
			Message: `MountVolume.SetUp failed for volume "data-pvc" : rpc error: code = NotFound`,
		}
		evOverlapBracket := &corev1.Event{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ml", Name: "ev-overlap-bracket"},
			InvolvedObject: corev1.ObjectReference{
				Kind:      "Pod",
				Namespace: "ml",
				Name:      "overlap-vol-pod",
				UID:       types.UID("p-overlap"),
			},
			Reason:  "ImageInspectError",
			Message: `Unable to attach or mount volumes: unmounted volumes=[data-pvc], unattached volumes=[]`,
		}
		evPVCInspect := &corev1.Event{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ml", Name: "ev-pvc-inspect"},
			InvolvedObject: corev1.ObjectReference{
				Kind:      "Pod",
				Namespace: "ml",
				Name:      "pvc-stuck-pod",
				UID:       types.UID("p-pvc"),
			},
			Reason:  "ImageInspectError",
			Message: `MountVolume.SetUp failed for volume "data-pvc" : ImageInspectError`,
		}
		evAppPull := &corev1.Event{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ml", Name: "ev-app-pull"},
			InvolvedObject: corev1.ObjectReference{
				Kind:      "Pod",
				Namespace: "ml",
				Name:      "app-pull-stuck-pod",
				UID:       types.UID("p-apppull"),
			},
			Reason:  "ErrImagePull",
			Message: `Failed to pull image "ghcr.io/org/app@sha256:0123456789abcdef": manifest unknown`,
		}

		cs := fake.NewSimpleClientset(pvcPod, overlapPod, appPullPod, evPVC, evOverlap, evOverlapBracket, evPVCInspect, evAppPull)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, now)
		res := probetest.Drive(t, t.Context(), p, NewImageResilienceAuditorCheck(p))
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected PASS for unrelated PVC FailedMount and app-container ErrImagePull, got %+v", res)
		}
		if got := testutil.ToFloat64(metrics.ImageVolumeIssue.WithLabelValues("ml", "overlap-vol-pod", "data", imageVolumeReasonFailedMount)); got != 0 {
			t.Fatalf("PVC data-pvc FailedMount must not blame ImageVolume data, got %v", got)
		}
		if got := testutil.ToFloat64(metrics.ImageVolumeIssue.WithLabelValues("ml", "overlap-vol-pod", "data", imageVolumeReasonImageInspect)); got != 0 {
			t.Fatalf("unmounted volumes=[data-pvc] ImageInspectError must not blame ImageVolume data, got %v", got)
		}
		if got := testutil.ToFloat64(metrics.ImageVolumeIssue.WithLabelValues("ml", "pvc-stuck-pod", "model-vol", imageVolumeReasonFailedMount)); got != 0 {
			t.Fatalf("unrelated PVC FailedMount must not flag ImageVolume, got %v", got)
		}
		if got := testutil.ToFloat64(metrics.ImageVolumeIssue.WithLabelValues("ml", "pvc-stuck-pod", "model-vol", imageVolumeReasonImageInspect)); got != 0 {
			t.Fatalf("ImageInspectError citing other volume must not flag ImageVolume, got %v", got)
		}
		if got := testutil.ToFloat64(metrics.ImageVolumeIssue.WithLabelValues("ml", "app-pull-stuck-pod", "model-vol", imageVolumeReasonErrImagePull)); got != 0 {
			t.Fatalf("unrelated app-container ErrImagePull must not flag ImageVolume, got %v", got)
		}
	})

	t.Run("matches OCI ImageVolume by image reference or explicit image volume wording", func(t *testing.T) {
		metrics.ImageVolumeIssue.Reset()
		t.Cleanup(metrics.ImageVolumeIssue.Reset)

		const refA = "registry.private.local/ml/model-a@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		const refB = "registry.private.local/ml/model-b@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

		refPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "ml",
				Name:              "ref-match-pod",
				UID:               types.UID("p-ref"),
				CreationTimestamp: metav1.NewTime(now.Add(-20 * time.Minute)),
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "app", Image: "ghcr.io/org/app@sha256:0123456789abcdef"}},
				Volumes: []corev1.Volume{
					{Name: "vol-a", VolumeSource: corev1.VolumeSource{Image: &corev1.ImageVolumeSource{Reference: refA}}},
					{Name: "vol-b", VolumeSource: corev1.VolumeSource{Image: &corev1.ImageVolumeSource{Reference: refB}}},
				},
			},
			Status: corev1.PodStatus{Phase: corev1.PodPending},
		}

		imgVolWordingPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "ml",
				Name:              "wording-match-pod",
				UID:               types.UID("p-wording"),
				CreationTimestamp: metav1.NewTime(now.Add(-20 * time.Minute)),
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "app", Image: "ghcr.io/org/app@sha256:0123456789abcdef"}},
				Volumes: []corev1.Volume{
					{Name: "weights", VolumeSource: corev1.VolumeSource{Image: &corev1.ImageVolumeSource{Reference: refA}}},
				},
			},
			Status: corev1.PodStatus{Phase: corev1.PodPending},
		}

		evRef := &corev1.Event{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ml", Name: "ev-ref"},
			InvolvedObject: corev1.ObjectReference{
				Kind: "Pod", Namespace: "ml", Name: "ref-match-pod", UID: types.UID("p-ref"),
			},
			Reason:  "ErrImagePull",
			Message: "Failed to pull image \"" + refB + "\": unauthorized",
		}
		evWording := &corev1.Event{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ml", Name: "ev-wording"},
			InvolvedObject: corev1.ObjectReference{
				Kind: "Pod", Namespace: "ml", Name: "wording-match-pod", UID: types.UID("p-wording"),
			},
			Reason:  "FailedMount",
			Message: "unable to mount image volume: kubelet feature gate disabled",
		}

		cs := fake.NewSimpleClientset(refPod, imgVolWordingPod, evRef, evWording)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, now)
		res := probetest.Drive(t, t.Context(), p, NewImageResilienceAuditorCheck(p))
		if res.Pass {
			t.Fatal("expected FAIL when ImageVolume reference or image volume wording matches")
		}
		if got := testutil.ToFloat64(metrics.ImageVolumeIssue.WithLabelValues("ml", "ref-match-pod", "vol-a", imageVolumeReasonErrImagePull)); got != 0 {
			t.Fatalf("vol-a should not match refB event, got %v", got)
		}
		if got := testutil.ToFloat64(metrics.ImageVolumeIssue.WithLabelValues("ml", "ref-match-pod", "vol-b", imageVolumeReasonErrImagePull)); got != 1 {
			t.Fatalf("vol-b should match refB event, got %v", got)
		}
		if got := testutil.ToFloat64(metrics.ImageVolumeIssue.WithLabelValues("ml", "wording-match-pod", "weights", imageVolumeReasonFailedMount)); got != 1 {
			t.Fatalf("weights should match explicit image volume wording, got %v", got)
		}
	})

	t.Run("carries unresolved correlated event finding into parent report on Event LIST 403 and clears on empty success", func(t *testing.T) {
		metrics.ImageVolumeIssue.Reset()
		t.Cleanup(metrics.ImageVolumeIssue.Reset)

		const pinnedRef = "registry.private.local/ml/model@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		stuckPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         "ml",
				Name:              "carry-imgvol",
				UID:               types.UID("p-carry-imgvol"),
				CreationTimestamp: metav1.NewTime(now.Add(-20 * time.Minute)),
			},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "app", Image: "ghcr.io/org/app@sha256:0123456789abcdef"}},
				Volumes: []corev1.Volume{{
					Name:         "model-vol",
					VolumeSource: corev1.VolumeSource{Image: &corev1.ImageVolumeSource{Reference: pinnedRef}},
				}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodPending},
		}
		evMount := &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: "ml", Name: "ev-carry-mount"},
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "ml", Name: "carry-imgvol", UID: types.UID("p-carry-imgvol")},
			Reason:         "FailedMount",
			Message:        `MountVolume.SetUp failed for volume "model-vol" : failed to pull image`,
		}

		cs := fake.NewSimpleClientset(stuckPod, evMount)
		var denyEvents atomic.Bool
		cs.PrependReactor("list", "events", func(ktesting.Action) (bool, runtime.Object, error) {
			if denyEvents.Load() {
				return true, nil, apierrors.NewForbidden(corev1.Resource("events"), "", errors.New("forbidden"))
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, now)
		chk := NewImageResilienceAuditorCheck(p)

		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatalf("sweep 1 expected FAIL for correlated FailedMount, got %+v", res)
		}

		denyEvents.Store(true)
		probetest.FreezeNow(p, now.Add(5*time.Minute))
		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass || res.Infra != nil {
			t.Fatalf("sweep 2 expected FAIL without Infra on Event LIST 403 carry, got %+v", res)
		}
		if got := testutil.ToFloat64(metrics.ImageVolumeIssue.WithLabelValues("ml", "carry-imgvol", "model-vol", imageVolumeReasonFailedMount)); got != 1 {
			t.Fatalf("sweep 2 failed_mount = %v, want 1", got)
		}

		denyEvents.Store(false)
		_ = cs.CoreV1().Events("ml").Delete(t.Context(), "ev-carry-mount", metav1.DeleteOptions{})
		probetest.FreezeNow(p, now.Add(10*time.Minute))
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass || res.Infra != nil {
			t.Fatalf("sweep 3 expected PASS after empty Event LIST success, got %+v", res)
		}
		if got := testutil.ToFloat64(metrics.ImageVolumeIssue.WithLabelValues("ml", "carry-imgvol", "model-vol", imageVolumeReasonFailedMount)); got != 0 {
			t.Fatalf("sweep 3 failed_mount = %v, want 0", got)
		}
	})

	t.Run("drops recovered candidate finding on Event LIST 403 and parses UTF-8 messages safely", func(t *testing.T) {
		metrics.ImageVolumeIssue.Reset()
		t.Cleanup(metrics.ImageVolumeIssue.Reset)

		const pinnedRef = "registry.private.local/ml/model@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		mkPod := func(name string, phase corev1.PodPhase) *corev1.Pod {
			return &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Namespace:         "ml",
					Name:              name,
					UID:               types.UID("uid-" + name),
					CreationTimestamp: metav1.NewTime(now.Add(-20 * time.Minute)),
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{Name: "app", Image: "ghcr.io/org/app@sha256:0123456789abcdef"}},
					Volumes: []corev1.Volume{{
						Name:         "model-vol",
						VolumeSource: corev1.VolumeSource{Image: &corev1.ImageVolumeSource{Reference: pinnedRef}},
					}},
				},
				Status: corev1.PodStatus{Phase: phase},
			}
		}

		// Turkish dotted I (İ, 2 bytes) lowers to i + combining dot (3 bytes),
		// which previously shifted byte offsets between restLower and rest.
		evUTF8 := &corev1.Event{
			ObjectMeta:     metav1.ObjectMeta{Namespace: "ml", Name: "ev-utf8-a"},
			InvolvedObject: corev1.ObjectReference{Kind: "Pod", Namespace: "ml", Name: "pod-a", UID: types.UID("uid-pod-a")},
			Reason:         "FailedMount",
			Message:        `İnitial mount failed for volume "model-vol" : image pull error`,
		}
		podA := mkPod("pod-a", corev1.PodPending)
		podB := mkPod("pod-b", corev1.PodPending)

		cs := fake.NewSimpleClientset(podA, podB, evUTF8)
		var denyEvents atomic.Bool
		cs.PrependReactor("list", "events", func(ktesting.Action) (bool, runtime.Object, error) {
			if denyEvents.Load() {
				return true, nil, apierrors.NewForbidden(corev1.Resource("events"), "", errors.New("forbidden"))
			}
			return false, nil, nil
		})
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, now)
		chk := NewImageResilienceAuditorCheck(p)

		// Sweep 1 detects pod-a via UTF-8 message parsing.
		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatalf("sweep 1 expected FAIL for pod-a UTF-8 FailedMount, got %+v", res)
		}
		if got := testutil.ToFloat64(metrics.ImageVolumeIssue.WithLabelValues("ml", "pod-a", "model-vol", imageVolumeReasonFailedMount)); got != 1 {
			t.Fatalf("sweep 1 pod-a failed_mount = %v, want 1", got)
		}

		// Sweep 2: pod-a recovered (Running) while pod-b stays Pending and Event LIST returns 403.
		// Stale pod-a finding must NOT be carried into sc.Report.
		podARunning := mkPod("pod-a", corev1.PodRunning)
		_, _ = cs.CoreV1().Pods("ml").Update(t.Context(), podARunning, metav1.UpdateOptions{})
		denyEvents.Store(true)
		probetest.FreezeNow(p, now.Add(5*time.Minute))
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass || res.Infra != nil {
			t.Fatalf("sweep 2 expected PASS after pod-a recovered despite pod-b remaining pending and 403, got %+v", res)
		}
		if got := testutil.ToFloat64(metrics.ImageVolumeIssue.WithLabelValues("ml", "pod-a", "model-vol", imageVolumeReasonFailedMount)); got != 0 {
			t.Fatalf("sweep 2 recovered pod-a failed_mount = %v, want 0", got)
		}
	})
}
