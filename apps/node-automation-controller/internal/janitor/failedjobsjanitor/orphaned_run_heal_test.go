package failedjobsjanitor

import (
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/shared"
	natestutil "github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func activeRun(gvr schema.GroupVersionResource, kind, ns, name string, startedAt time.Time) *unstructured.Unstructured {
	return natestutil.Unstructured(gvr.GroupVersion().WithKind(kind), ns, name, map[string]any{
		"spec": map[string]any{},
		"status": map[string]any{
			"startTime": startedAt.UTC().Format(time.RFC3339),
			"conditions": []any{
				map[string]any{"type": "Succeeded", "status": "Unknown"},
			},
		},
	})
}

func TestHealOrphanedRuns(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	t.Run("cancels active PipelineRun, TaskRun, and BuildRun with 0 active backing pods >=20m", func(t *testing.T) {
		pr := activeRun(kube.GVRTektonPipelineRun, "PipelineRun", "ci", "pr-missing-pod", now.Add(-25*time.Minute))
		tr := activeRun(kube.GVRTektonTaskRun, "TaskRun", "ci", "tr-terminal-pod", now.Add(-30*time.Minute))
		br := activeRun(kube.GVRShipwrightBuildRun, "BuildRun", "ci", "br-dead-node", now.Add(-40*time.Minute))

		// Young run (<20m) and run with active pod on healthy node must stay untouched.
		prYoung := activeRun(kube.GVRTektonPipelineRun, "PipelineRun", "ci", "pr-young", now.Add(-10*time.Minute))
		trHealthy := activeRun(kube.GVRTektonTaskRun, "TaskRun", "ci", "tr-healthy", now.Add(-35*time.Minute))

		trTermPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "ci", Name: "tr-terminal-pod-pod", UID: "p-term",
				Labels: map[string]string{"tekton.dev/taskRun": "tr-terminal-pod"},
			},
			Status: corev1.PodStatus{Phase: corev1.PodFailed},
		}
		brDeadPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "ci", Name: "br-dead-node-pod", UID: "p-dead",
				CreationTimestamp: metav1.NewTime(now.Add(-35 * time.Minute)),
				Labels:            map[string]string{"buildrun.shipwright.io/name": "br-dead-node"},
			},
			Spec:   corev1.PodSpec{NodeName: "gone-node"},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		healthyPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "ci", Name: "tr-healthy-pod", UID: "p-ok",
				CreationTimestamp: metav1.NewTime(now.Add(-35 * time.Minute)),
				Labels:            map[string]string{"tekton.dev/taskRun": "tr-healthy"},
			},
			Spec:   corev1.PodSpec{NodeName: "live-worker"},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		liveNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "live-worker"},
			Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
		}

		cs := fake.NewSimpleClientset(trTermPod, brDeadPod, healthyPod, liveNode)
		dyn := natestutil.NewDynamicClient(pr, tr, br, prYoung, trHealthy)
		j := &failedJobsJanitor{
			cs:    cs,
			dyn:   dyn,
			queue: "failed-jobs-janitor",
			now:   shared.NewClock(func() time.Time { return now }),
		}

		bPR := testutil.ToFloat64(orphanedRunsCancelledTotal.WithLabelValues("pipelinerun", "ci"))
		bTR := testutil.ToFloat64(orphanedRunsCancelledTotal.WithLabelValues("taskrun", "ci"))
		bBR := testutil.ToFloat64(orphanedRunsCancelledTotal.WithLabelValues("buildrun", "ci"))

		if err := j.healOrphanedRuns(ctx); err != nil {
			t.Fatalf("healOrphanedRuns: %v", err)
		}

		gotPR, _ := dyn.Resource(kube.GVRTektonPipelineRun).Namespace("ci").Get(ctx, "pr-missing-pod", metav1.GetOptions{})
		if s, _ := kube.NestedString(gotPR.Object, "spec", "status"); s != "Cancelled" {
			t.Fatalf("pr-missing-pod spec.status = %q, want Cancelled", s)
		}
		gotTR, _ := dyn.Resource(kube.GVRTektonTaskRun).Namespace("ci").Get(ctx, "tr-terminal-pod", metav1.GetOptions{})
		if s, _ := kube.NestedString(gotTR.Object, "spec", "status"); s != "Cancelled" {
			t.Fatalf("tr-terminal-pod spec.status = %q, want Cancelled", s)
		}
		gotBR, _ := dyn.Resource(kube.GVRShipwrightBuildRun).Namespace("ci").Get(ctx, "br-dead-node", metav1.GetOptions{})
		if s, _ := kube.NestedString(gotBR.Object, "spec", "state"); s != "Cancelled" {
			t.Fatalf("br-dead-node spec.state = %q, want Cancelled", s)
		}

		gotYoung, _ := dyn.Resource(kube.GVRTektonPipelineRun).Namespace("ci").Get(ctx, "pr-young", metav1.GetOptions{})
		if s, _ := kube.NestedString(gotYoung.Object, "spec", "status"); s != "" {
			t.Fatalf("pr-young must NOT be cancelled, got %q", s)
		}
		gotHealthy, _ := dyn.Resource(kube.GVRTektonTaskRun).Namespace("ci").Get(ctx, "tr-healthy", metav1.GetOptions{})
		if s, _ := kube.NestedString(gotHealthy.Object, "spec", "status"); s != "" {
			t.Fatalf("tr-healthy must NOT be cancelled, got %q", s)
		}

		if testutil.ToFloat64(orphanedRunsCancelledTotal.WithLabelValues("pipelinerun", "ci")) != bPR+1 ||
			testutil.ToFloat64(orphanedRunsCancelledTotal.WithLabelValues("taskrun", "ci")) != bTR+1 ||
			testutil.ToFloat64(orphanedRunsCancelledTotal.WithLabelValues("buildrun", "ci")) != bBR+1 {
			t.Fatal("expected orphanedRunsCancelledTotal incremented for pipelinerun, taskrun, buildrun")
		}
	})

	t.Run("cancels TaskRun with Pending pod bound to PVC on out_of_service node >=20m and respects dry-run", func(t *testing.T) {
		tr := activeRun(kube.GVRTektonTaskRun, "TaskRun", "ci", "tr-pvc-oos", now.Add(-30*time.Minute))
		pendingPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "ci", Name: "tr-pvc-oos-pod", UID: types.UID("p-oos"),
				CreationTimestamp: metav1.NewTime(now.Add(-25 * time.Minute)),
				Labels:            map[string]string{"tekton.dev/taskRun": "tr-pvc-oos"},
			},
			Spec: corev1.PodSpec{
				Volumes: []corev1.Volume{{
					Name: "ws",
					VolumeSource: corev1.VolumeSource{
						PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "ws-pvc"},
					},
				}},
			},
			Status: corev1.PodStatus{Phase: corev1.PodPending},
		}
		pvc := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{Namespace: "ci", Name: "ws-pvc"},
			Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: "ws-pv"},
			Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
		}
		pv := &corev1.PersistentVolume{
			ObjectMeta: metav1.ObjectMeta{Name: "ws-pv"},
			Spec: corev1.PersistentVolumeSpec{
				NodeAffinity: &corev1.VolumeNodeAffinity{
					Required: &corev1.NodeSelector{
						NodeSelectorTerms: []corev1.NodeSelectorTerm{{
							MatchExpressions: []corev1.NodeSelectorRequirement{{
								Key: corev1.LabelHostname, Operator: corev1.NodeSelectorOpIn, Values: []string{"oos-node"},
							}},
						}},
					},
				},
			},
		}
		oosNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "oos-node"},
			Spec: corev1.NodeSpec{
				Taints: []corev1.Taint{{Key: corev1.TaintNodeOutOfService, Effect: corev1.TaintEffectNoExecute}},
			},
		}

		// Dry-run suppresses cancellation first.
		cs := fake.NewSimpleClientset(pendingPod, pvc, pv, oosNode)
		dyn := natestutil.NewDynamicClient(tr)
		j := &failedJobsJanitor{cs: cs, dyn: dyn, queue: "failed-jobs-janitor", now: shared.NewClock(func() time.Time { return now })}

		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })
		heal.ConfigureDryRun(false, map[string]bool{"failed-jobs-janitor": true})
		if err := j.healOrphanedRuns(heal.WithModule(ctx, "failed-jobs-janitor")); err != nil {
			t.Fatalf("dry-run healOrphanedRuns: %v", err)
		}
		gotDry, _ := dyn.Resource(kube.GVRTektonTaskRun).Namespace("ci").Get(ctx, "tr-pvc-oos", metav1.GetOptions{})
		if s, _ := kube.NestedString(gotDry.Object, "spec", "status"); s != "" {
			t.Fatalf("dry-run must not cancel run, got %q", s)
		}

		// Disable dry-run -> cancels cleanly.
		heal.ConfigureDryRun(false, nil)
		if err := j.healOrphanedRuns(ctx); err != nil {
			t.Fatalf("healOrphanedRuns: %v", err)
		}
		got, _ := dyn.Resource(kube.GVRTektonTaskRun).Namespace("ci").Get(ctx, "tr-pvc-oos", metav1.GetOptions{})
		if s, _ := kube.NestedString(got.Object, "spec", "status"); s != "Cancelled" {
			t.Fatalf("tr-pvc-oos spec.status = %q, want Cancelled", s)
		}
	})
}
