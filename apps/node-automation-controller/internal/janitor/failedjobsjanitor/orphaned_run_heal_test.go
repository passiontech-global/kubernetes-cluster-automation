package failedjobsjanitor

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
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
		pr := activeRun(k8smeta.GVRTektonPipelineRun, "PipelineRun", "ci", "pr-missing-pod", now.Add(-25*time.Minute))
		tr := activeRun(k8smeta.GVRTektonTaskRun, "TaskRun", "ci", "tr-terminal-pod", now.Add(-30*time.Minute))
		br := activeRun(k8smeta.GVRShipwrightBuildRun, "BuildRun", "ci", "br-dead-node", now.Add(-40*time.Minute))

		// Young run (<20m) and run with active pod on healthy node must stay untouched.
		prYoung := activeRun(k8smeta.GVRTektonPipelineRun, "PipelineRun", "ci", "pr-young", now.Add(-10*time.Minute))
		trHealthy := activeRun(k8smeta.GVRTektonTaskRun, "TaskRun", "ci", "tr-healthy", now.Add(-35*time.Minute))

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

		cur := now
		cs := fake.NewSimpleClientset(trTermPod, brDeadPod, healthyPod, liveNode)
		dyn := natestutil.NewDynamicClient(pr, tr, br, prYoung, trHealthy)
		j := &failedJobsJanitor{
			cs:    cs,
			dyn:   dyn,
			queue: "failed-jobs-janitor",
			now:   shared.NewClock(func() time.Time { return cur }),
		}

		bPR := testutil.ToFloat64(metrics.OrphanedRunsCancelledTotal.WithLabelValues("pipelinerun", "ci"))
		bTR := testutil.ToFloat64(metrics.OrphanedRunsCancelledTotal.WithLabelValues("taskrun", "ci"))
		bBR := testutil.ToFloat64(metrics.OrphanedRunsCancelledTotal.WithLabelValues("buildrun", "ci"))

		// First sighting records into FirstSeenLedger; must NOT cancel immediately (<20m window).
		if err := j.healOrphanedRuns(ctx); err != nil {
			t.Fatalf("first healOrphanedRuns: %v", err)
		}
		if gotPR, _ := dyn.Resource(k8smeta.GVRTektonPipelineRun).Namespace("ci").Get(ctx, "pr-missing-pod", metav1.GetOptions{}); func() string { s, _ := k8smeta.NestedString(gotPR.Object, "spec", "status"); return s }() != "" {
			t.Fatal("pr-missing-pod must not be cancelled on initial orphan sighting")
		}

		// After >=20m continuous orphan sighting, cancels cleanly.
		cur = now.Add(20 * time.Minute)
		if err := j.healOrphanedRuns(ctx); err != nil {
			t.Fatalf("second healOrphanedRuns: %v", err)
		}

		gotPR, _ := dyn.Resource(k8smeta.GVRTektonPipelineRun).Namespace("ci").Get(ctx, "pr-missing-pod", metav1.GetOptions{})
		if s, _ := k8smeta.NestedString(gotPR.Object, "spec", "status"); s != "Cancelled" {
			t.Fatalf("pr-missing-pod spec.status = %q, want Cancelled", s)
		}
		gotTR, _ := dyn.Resource(k8smeta.GVRTektonTaskRun).Namespace("ci").Get(ctx, "tr-terminal-pod", metav1.GetOptions{})
		if s, _ := k8smeta.NestedString(gotTR.Object, "spec", "status"); s != "Cancelled" {
			t.Fatalf("tr-terminal-pod spec.status = %q, want Cancelled", s)
		}
		gotBR, _ := dyn.Resource(k8smeta.GVRShipwrightBuildRun).Namespace("ci").Get(ctx, "br-dead-node", metav1.GetOptions{})
		if s, _ := k8smeta.NestedString(gotBR.Object, "spec", "state"); s != "Cancelled" {
			t.Fatalf("br-dead-node spec.state = %q, want Cancelled", s)
		}

		gotYoung, _ := dyn.Resource(k8smeta.GVRTektonPipelineRun).Namespace("ci").Get(ctx, "pr-young", metav1.GetOptions{})
		if s, _ := k8smeta.NestedString(gotYoung.Object, "spec", "status"); s != "" {
			t.Fatalf("pr-young must NOT be cancelled, got %q", s)
		}
		gotHealthy, _ := dyn.Resource(k8smeta.GVRTektonTaskRun).Namespace("ci").Get(ctx, "tr-healthy", metav1.GetOptions{})
		if s, _ := k8smeta.NestedString(gotHealthy.Object, "spec", "status"); s != "" {
			t.Fatalf("tr-healthy must NOT be cancelled, got %q", s)
		}

		if testutil.ToFloat64(metrics.OrphanedRunsCancelledTotal.WithLabelValues("pipelinerun", "ci")) != bPR+1 ||
			testutil.ToFloat64(metrics.OrphanedRunsCancelledTotal.WithLabelValues("taskrun", "ci")) != bTR+1 ||
			testutil.ToFloat64(metrics.OrphanedRunsCancelledTotal.WithLabelValues("buildrun", "ci")) != bBR+1 {
			t.Fatal("expected metrics.OrphanedRunsCancelledTotal incremented for pipelinerun, taskrun, buildrun")
		}
	})

	t.Run("cancels TaskRun with Pending pod bound to PVC on out_of_service node >=20m and respects dry-run", func(t *testing.T) {
		tr := activeRun(k8smeta.GVRTektonTaskRun, "TaskRun", "ci", "tr-pvc-oos", now.Add(-30*time.Minute))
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

		// Dry-run suppresses cancellation first (seed >=20m persistence across dry-run + live check).
		cur := now
		cs := fake.NewSimpleClientset(pendingPod, pvc, pv, oosNode)
		dyn := natestutil.NewDynamicClient(tr)
		j := &failedJobsJanitor{cs: cs, dyn: dyn, queue: "failed-jobs-janitor", now: shared.NewClock(func() time.Time { return cur })}

		if err := j.healOrphanedRuns(ctx); err != nil {
			t.Fatalf("seed healOrphanedRuns: %v", err)
		}
		cur = now.Add(20 * time.Minute)

		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })
		heal.ConfigureDryRun(false, map[string]bool{"failed-jobs-janitor": true})
		if err := j.healOrphanedRuns(heal.WithModule(ctx, "failed-jobs-janitor")); err != nil {
			t.Fatalf("dry-run healOrphanedRuns: %v", err)
		}
		gotDry, _ := dyn.Resource(k8smeta.GVRTektonTaskRun).Namespace("ci").Get(ctx, "tr-pvc-oos", metav1.GetOptions{})
		if s, _ := k8smeta.NestedString(gotDry.Object, "spec", "status"); s != "" {
			t.Fatalf("dry-run must not cancel run, got %q", s)
		}

		// Disable dry-run -> cancels cleanly.
		heal.ConfigureDryRun(false, nil)
		if err := j.healOrphanedRuns(ctx); err != nil {
			t.Fatalf("healOrphanedRuns: %v", err)
		}
		got, _ := dyn.Resource(k8smeta.GVRTektonTaskRun).Namespace("ci").Get(ctx, "tr-pvc-oos", metav1.GetOptions{})
		if s, _ := k8smeta.NestedString(got.Object, "spec", "status"); s != "Cancelled" {
			t.Fatalf("tr-pvc-oos spec.status = %q, want Cancelled", s)
		}
	})

	t.Run("skips PipelineRun between sequential tasks, recent FinishedAt, or active CustomRun", func(t *testing.T) {
		cur := now
		prSeq := activeRun(k8smeta.GVRTektonPipelineRun, "PipelineRun", "ci", "pr-seq", now.Add(-30*time.Minute))
		prRecentTerm := activeRun(k8smeta.GVRTektonPipelineRun, "PipelineRun", "ci", "pr-recent-term", now.Add(-30*time.Minute))
		prCustomRun := natestutil.Unstructured(k8smeta.GVRTektonPipelineRun.GroupVersion().WithKind("PipelineRun"), "ci", "pr-customrun", map[string]any{
			"spec": map[string]any{},
			"status": map[string]any{
				"startTime":  now.Add(-45 * time.Minute).UTC().Format(time.RFC3339),
				"conditions": []any{map[string]any{"type": "Succeeded", "status": "Unknown"}},
				"childReferences": []any{map[string]any{
					"apiVersion": "tekton.dev/v1beta1",
					"kind":       "CustomRun",
					"name":       "approval-gate",
				}},
			},
		})
		gvrCR := schema.GroupVersionResource{Group: "tekton.dev", Version: "v1beta1", Resource: "customruns"}
		activeCR := activeRun(gvrCR, "CustomRun", "ci", "approval-gate", now.Add(-40*time.Minute))

		recentTermPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "ci", Name: "pr-recent-term-pod", UID: "p-rec",
				Labels: map[string]string{"tekton.dev/pipelineRun": "pr-recent-term"},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodSucceeded,
				ContainerStatuses: []corev1.ContainerStatus{{
					Name: "step",
					State: corev1.ContainerState{
						Terminated: &corev1.ContainerStateTerminated{FinishedAt: metav1.NewTime(now.Add(-5 * time.Minute))},
					},
				}},
			},
		}
		liveNode := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w1"}}
		cs := fake.NewSimpleClientset(recentTermPod, liveNode)
		dyn := natestutil.NewDynamicClient(prSeq, prRecentTerm, prCustomRun, activeCR)
		j := &failedJobsJanitor{cs: cs, dyn: dyn, queue: "failed-jobs-janitor", now: shared.NewClock(func() time.Time { return cur })}

		// Initial sighting: none cancelled.
		if err := j.healOrphanedRuns(ctx); err != nil {
			t.Fatalf("sweep 1: %v", err)
		}
		// At +10m a new Task pod spawns for pr-seq, resetting its FirstSeenLedger window.
		cur = now.Add(10 * time.Minute)
		seqPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "ci", Name: "pr-seq-task2", UID: "p-seq2",
				CreationTimestamp: metav1.NewTime(cur),
				Labels:            map[string]string{"tekton.dev/pipelineRun": "pr-seq"},
			},
			Spec:   corev1.PodSpec{NodeName: "w1"},
			Status: corev1.PodStatus{Phase: corev1.PodRunning},
		}
		if _, err := cs.CoreV1().Pods("ci").Create(ctx, seqPod, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := j.healOrphanedRuns(ctx); err != nil {
			t.Fatalf("sweep 2: %v", err)
		}
		// Remove seqPod and advance to +25m; since window reset at +10m, only 15m elapsed (<20m) and prRecentTerm's pod finished 30m ago?
		// Wait: at +25m, recentTermPod FinishedAt is 30m old -> FirstSeen starts at +25m -> still needs +20m!
		if err := cs.CoreV1().Pods("ci").Delete(ctx, "pr-seq-task2", metav1.DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
		cur = now.Add(25 * time.Minute)
		if err := j.healOrphanedRuns(ctx); err != nil {
			t.Fatalf("sweep 3: %v", err)
		}
		for _, name := range []string{"pr-seq", "pr-recent-term", "pr-customrun"} {
			got, _ := dyn.Resource(k8smeta.GVRTektonPipelineRun).Namespace("ci").Get(ctx, name, metav1.GetOptions{})
			if s, _ := k8smeta.NestedString(got.Object, "spec", "status"); s != "" {
				t.Fatalf("%s must NOT be cancelled at +25m, got %q", name, s)
			}
		}

		// After +20m from sweep 3 (t=+45m), pr-seq & pr-recent-term cancel, but pr-customrun still stays active!
		cur = now.Add(45 * time.Minute)
		if err := j.healOrphanedRuns(ctx); err != nil {
			t.Fatalf("sweep 4: %v", err)
		}
		gotCRRun, _ := dyn.Resource(k8smeta.GVRTektonPipelineRun).Namespace("ci").Get(ctx, "pr-customrun", metav1.GetOptions{})
		if s, _ := k8smeta.NestedString(gotCRRun.Object, "spec", "status"); s != "" {
			t.Fatalf("pr-customrun with active CustomRun must NOT be cancelled, got %q", s)
		}
		gotSeq, _ := dyn.Resource(k8smeta.GVRTektonPipelineRun).Namespace("ci").Get(ctx, "pr-seq", metav1.GetOptions{})
		if s, _ := k8smeta.NestedString(gotSeq.Object, "spec", "status"); s != "Cancelled" {
			t.Fatalf("pr-seq after uninterrupted 20m orphan window = %q, want Cancelled", s)
		}
	})

	t.Run("ensureStorage fails closed on PVC list error and requires ALL NodeAffinity pinned nodes dead", func(t *testing.T) {
		cur := now
		trOneDead := activeRun(k8smeta.GVRTektonTaskRun, "TaskRun", "ci", "tr-one-dead", now.Add(-40*time.Minute))
		trAllDead := activeRun(k8smeta.GVRTektonTaskRun, "TaskRun", "ci", "tr-all-dead", now.Add(-40*time.Minute))
		mkPending := func(trName, pvcName string) *corev1.Pod {
			return &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: "ci", Name: trName + "-pod", UID: types.UID("p-" + trName),
					CreationTimestamp: metav1.NewTime(now.Add(-35 * time.Minute)),
					Labels:            map[string]string{"tekton.dev/taskRun": trName},
				},
				Spec: corev1.PodSpec{
					Volumes: []corev1.Volume{{
						Name: "ws",
						VolumeSource: corev1.VolumeSource{
							PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: pvcName},
						},
					}},
				},
				Status: corev1.PodStatus{Phase: corev1.PodPending},
			}
		}
		mkPVC := func(name, pvName string) *corev1.PersistentVolumeClaim {
			return &corev1.PersistentVolumeClaim{
				ObjectMeta: metav1.ObjectMeta{Namespace: "ci", Name: name},
				Spec:       corev1.PersistentVolumeClaimSpec{VolumeName: pvName},
				Status:     corev1.PersistentVolumeClaimStatus{Phase: corev1.ClaimBound},
			}
		}
		mkPV := func(name string, hosts []string) *corev1.PersistentVolume {
			return &corev1.PersistentVolume{
				ObjectMeta: metav1.ObjectMeta{Name: name},
				Spec: corev1.PersistentVolumeSpec{
					NodeAffinity: &corev1.VolumeNodeAffinity{
						Required: &corev1.NodeSelector{
							NodeSelectorTerms: []corev1.NodeSelectorTerm{{
								MatchExpressions: []corev1.NodeSelectorRequirement{{
									Key: corev1.LabelHostname, Operator: corev1.NodeSelectorOpIn, Values: hosts,
								}},
							}},
						},
					},
				},
			}
		}
		liveNode := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "live-node"}}
		oosNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "oos-node"},
			Spec:       corev1.NodeSpec{Taints: []corev1.Taint{{Key: corev1.TaintNodeOutOfService, Effect: corev1.TaintEffectNoExecute}}},
		}

		cs := fake.NewSimpleClientset(
			mkPending("tr-one-dead", "pvc-one"),
			mkPending("tr-all-dead", "pvc-all"),
			mkPVC("pvc-one", "pv-one"),
			mkPVC("pvc-all", "pv-all"),
			mkPV("pv-one", []string{"oos-node", "live-node"}),
			mkPV("pv-all", []string{"oos-node", "missing-node"}),
			liveNode, oosNode,
		)
		failPVCs := true
		var pvcListNS []string
		cs.PrependReactor("list", "persistentvolumeclaims", func(a k8stesting.Action) (bool, runtime.Object, error) {
			pvcListNS = append(pvcListNS, a.GetNamespace())
			if failPVCs {
				return true, nil, errors.New("injected pvc list failure")
			}
			return false, nil, nil
		})
		dyn := natestutil.NewDynamicClient(trOneDead, trAllDead)
		j := &failedJobsJanitor{cs: cs, dyn: dyn, queue: "failed-jobs-janitor", now: shared.NewClock(func() time.Time { return cur })}

		// While PVC list fails, ensureStorage must fail closed for EVERY candidate (never cache storageLoaded=true).
		if err := j.healOrphanedRuns(ctx); err == nil {
			t.Fatal("expected PVC list error from healOrphanedRuns")
		}

		// Once PVC list recovers, first sweep observes tr-all-dead only (tr-one-dead still has live-node).
		failPVCs = false
		pvcListNS = nil
		if err := j.healOrphanedRuns(ctx); err != nil {
			t.Fatalf("recovery sweep 1: %v", err)
		}
		if len(pvcListNS) != 1 || pvcListNS[0] != "ci" {
			t.Fatalf("PVC list namespaces = %v, want [ci] (never NamespaceAll)", pvcListNS)
		}
		cur = now.Add(20 * time.Minute)
		if err := j.healOrphanedRuns(ctx); err != nil {
			t.Fatalf("recovery sweep 2: %v", err)
		}
		gotOne, _ := dyn.Resource(k8smeta.GVRTektonTaskRun).Namespace("ci").Get(ctx, "tr-one-dead", metav1.GetOptions{})
		if s, _ := k8smeta.NestedString(gotOne.Object, "spec", "status"); s != "" {
			t.Fatalf("tr-one-dead with live-node affinity must NOT be cancelled, got %q", s)
		}
		gotAll, _ := dyn.Resource(k8smeta.GVRTektonTaskRun).Namespace("ci").Get(ctx, "tr-all-dead", metav1.GetOptions{})
		if s, _ := k8smeta.NestedString(gotAll.Object, "spec", "status"); s != "Cancelled" {
			t.Fatalf("tr-all-dead with all pinned nodes dead = %q, want Cancelled", s)
		}
	})
}

func TestOrphanedRunHardeningH25H26R8a(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	t.Run("deleted CustomRun child allows PipelineRun cancel while NoMatchError fails closed (H25)", func(t *testing.T) {
		prDeleted := activeRun(k8smeta.GVRTektonPipelineRun, "PipelineRun", "ci", "pr-cr-deleted", now.Add(-45*time.Minute))
		_ = unstructured.SetNestedSlice(prDeleted.Object, []any{
			map[string]any{"apiVersion": "tekton.dev/v1beta1", "kind": "CustomRun", "name": "cr-gone"},
		}, "status", "childReferences")

		prNoCRD := activeRun(k8smeta.GVRTektonPipelineRun, "PipelineRun", "ci", "pr-cr-nocrd", now.Add(-45*time.Minute))
		_ = unstructured.SetNestedSlice(prNoCRD.Object, []any{
			map[string]any{"apiVersion": "tekton.dev/v1beta1", "kind": "CustomRun", "name": "cr-nomatch"},
		}, "status", "childReferences")

		dyn := natestutil.NewDynamicClient(prDeleted, prNoCRD)
		dyn.PrependReactor("get", "customruns", func(a k8stesting.Action) (bool, runtime.Object, error) {
			ga := a.(k8stesting.GetAction)
			if ga.GetName() == "cr-nomatch" {
				return true, nil, &meta.NoResourceMatchError{
					PartialResource: schema.GroupVersionResource{Group: "tekton.dev", Version: "v1beta1", Resource: "customruns"},
				}
			}
			return true, nil, apierrors.NewNotFound(schema.GroupResource{Group: "tekton.dev", Resource: "customruns"}, ga.GetName())
		})
		cur := now
		cs := fake.NewSimpleClientset(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w1"}})
		j := &failedJobsJanitor{cs: cs, dyn: dyn, queue: "failed-jobs-janitor", now: shared.NewClock(func() time.Time { return cur })}
		if err := j.healOrphanedRuns(ctx); err != nil {
			t.Fatal(err)
		}
		cur = now.Add(20 * time.Minute)
		if err := j.healOrphanedRuns(ctx); err != nil {
			t.Fatal(err)
		}
		gotDeleted, _ := dyn.Resource(k8smeta.GVRTektonPipelineRun).Namespace("ci").Get(ctx, "pr-cr-deleted", metav1.GetOptions{})
		if s, _ := k8smeta.NestedString(gotDeleted.Object, "spec", "status"); s != "Cancelled" {
			t.Fatalf("pr-cr-deleted status = %q, want Cancelled", s)
		}
		gotNoCRD, _ := dyn.Resource(k8smeta.GVRTektonPipelineRun).Namespace("ci").Get(ctx, "pr-cr-nocrd", metav1.GetOptions{})
		if s, _ := k8smeta.NestedString(gotNoCRD.Object, "spec", "status"); s != "" {
			t.Fatalf("pr-cr-nocrd status = %q, want empty (fail closed on NoResourceMatchError)", s)
		}
	})

	t.Run("empty node list aborts, PodReady=True returns 0, live Node.Get rejects stale OOS taint (H26)", func(t *testing.T) {
		tr := activeRun(k8smeta.GVRTektonTaskRun, "TaskRun", "ci", "tr-node-check", now.Add(-45*time.Minute))
		// Healthy Ready pod (PodReady=True) created 45m ago must NOT be blamed by creation fallback.
		readyPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "ci", Name: "ready-pod", CreationTimestamp: metav1.NewTime(now.Add(-45 * time.Minute)),
				Labels: map[string]string{"tekton.dev/taskRun": "tr-node-check"},
			},
			Spec: corev1.PodSpec{NodeName: "oos-node"},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				Conditions: []corev1.PodCondition{{
					Type: corev1.PodReady, Status: corev1.ConditionTrue,
				}},
			},
		}
		oosNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "oos-node"},
			Spec:       corev1.NodeSpec{Taints: []corev1.Taint{{Key: corev1.TaintNodeOutOfService, Effect: corev1.TaintEffectNoExecute}}},
		}
		if d := podOnDeadNodeFor(readyPod, oosNode, now); d != 0 {
			t.Fatalf("podOnDeadNodeFor(PodReady=True) = %v, want 0", d)
		}

		// Empty node list aborts fail closed.
		cur := now
		jEmpty := &failedJobsJanitor{
			cs: fake.NewSimpleClientset(), dyn: natestutil.NewDynamicClient(tr),
			queue: "failed-jobs-janitor", now: shared.NewClock(func() time.Time { return cur }),
		}
		if err := jEmpty.healOrphanedRuns(ctx); err == nil || !strings.Contains(err.Error(), "empty node list") {
			t.Fatalf("expected empty node list abort error, got %v", err)
		}

		// Cached node has stale OutOfService taint, live Node.Get has recovered clean node -> must NOT cancel.
		unreadyPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "ci", Name: "unready-pod", CreationTimestamp: metav1.NewTime(now.Add(-45 * time.Minute)),
				Labels: map[string]string{"tekton.dev/taskRun": "tr-node-check"},
			},
			Spec: corev1.PodSpec{NodeName: "recovering-node"},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				Conditions: []corev1.PodCondition{{
					Type: corev1.PodReady, Status: corev1.ConditionFalse,
					LastTransitionTime: metav1.NewTime(now.Add(-45 * time.Minute)),
				}},
			},
		}
		staleCachedNode := corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "recovering-node"},
			Spec: corev1.NodeSpec{Taints: []corev1.Taint{{
				Key: corev1.TaintNodeOutOfService, Effect: corev1.TaintEffectNoExecute,
				TimeAdded: &metav1.Time{Time: now.Add(-30 * time.Minute)},
			}}},
		}
		cleanLiveNode := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "recovering-node"}}
		cs := fake.NewSimpleClientset(unreadyPod, cleanLiveNode)
		dyn := natestutil.NewDynamicClient(tr)
		nr := &fakeCachedNodeReader{nodes: []corev1.Node{staleCachedNode}}
		j := &failedJobsJanitor{
			cs: cs, dyn: dyn, nodeReader: nr, queue: "failed-jobs-janitor",
			now: shared.NewClock(func() time.Time { return cur }),
		}
		if err := j.healOrphanedRuns(ctx); err != nil {
			t.Fatal(err)
		}
		cur = now.Add(20 * time.Minute)
		if err := j.healOrphanedRuns(ctx); err != nil {
			t.Fatal(err)
		}
		got, _ := dyn.Resource(k8smeta.GVRTektonTaskRun).Namespace("ci").Get(ctx, "tr-node-check", metav1.GetOptions{})
		if s, _ := k8smeta.NestedString(got.Object, "spec", "status"); s != "" {
			t.Fatalf("recovered node confirmed via live Get should veto cancel, got status %q", s)
		}
	})

	t.Run("run() shares runTTLKinds LIST across completed TTL and orphan heal (R8a)", func(t *testing.T) {
		var trLists int
		dyn := natestutil.NewDynamicClient()
		dyn.PrependReactor("list", "taskruns", func(k8stesting.Action) (bool, runtime.Object, error) {
			trLists++
			return false, nil, nil
		})
		j := &failedJobsJanitor{
			cs:  fake.NewSimpleClientset(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "w1"}}),
			dyn: dyn, queue: "failed-jobs-janitor",
			now: shared.NewClock(func() time.Time { return now }),
		}
		if err := j.run(ctx); err != nil {
			t.Fatal(err)
		}
		if trLists != 1 {
			t.Fatalf("taskruns list calls in j.run = %d, want 1", trLists)
		}
	})
}
