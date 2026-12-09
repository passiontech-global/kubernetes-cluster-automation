// resize_test.go — unit tests for shared ResizeContainerInPlace helpers.
package probefw

import (
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/testhelp"
)

func TestResizeContainerInPlaceCPUAndDryRun(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web-0", UID: "pod-1"},
		Spec: corev1.PodSpec{
			NodeName: "w1",
			Containers: []corev1.Container{{
				Name: "app",
				Resources: corev1.ResourceRequirements{
					Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("200m")},
					Limits:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("200m")},
				},
			}},
		},
	}
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w1"},
		Status: corev1.NodeStatus{
			Allocatable: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("2000m")},
		},
	}

	var patches int
	cs := fake.NewSimpleClientset(pod, node)
	cs.PrependReactor("patch", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
		patches++
		return false, nil, nil
	})
	d := NewDeps("test", cs, testhelp.NewDynamicClient(), nil, Config{})

	var heals state.CooldownSet
	origLimits := map[string]resource.Quantity{}
	nodeUsed := NodeAllocatedResource([]corev1.Pod{*pod}, corev1.ResourceCPU)
	opts := ResizeContainerOpts{
		CheckName:     "test-resize",
		Pod:           pod,
		Container:     "app",
		Resource:      corev1.ResourceCPU,
		Now:           now,
		MinBump:       50,
		RoundStep:     25,
		MaxMultiplier: 2,
		NodeByName:    map[string]*corev1.Node{"w1": node},
		NodeUsed:      nodeUsed,
		Heals:         &heals,
		HealKey:       "apps/web-0/app",
		Cooldown:      30 * time.Minute,
		OrigLimits:    origLimits,
		BaselineKey:   "apps/web-0/pod-1/app",
		OrigAnno:      "passiontech.dev/orig-cpu",
		RecordAct:     "record-orig",
		ResizeAct:     "inplace-resize",
	}

	// Dry-run suppresses all writes.
	out, _, _, _, err := d.ResizeContainerInPlace(heal.WithForceDryRun(t.Context()), logr.Discard(), opts)
	if err != nil || out != ResizeDryRun || patches != 0 {
		t.Fatalf("dry-run = (%v, %v, patches=%d), want (ResizeDryRun, nil, 0)", out, err, patches)
	}

	// Normal mode patches /resize + baseline annotation.
	ctx := WithSweepSnapshot(t.Context(), d)
	out, fromQ, toQ, origQ, err := d.ResizeContainerInPlace(ctx, logr.Discard(), opts)
	if err != nil || out != ResizeApplied {
		t.Fatalf("normal = (%v, %v), want ResizeApplied", out, err)
	}
	if fromQ.String() != "200m" || toQ.String() != "250m" || origQ.String() != "200m" {
		t.Fatalf("quantities = from=%s to=%s orig=%s", fromQ.String(), toQ.String(), origQ.String())
	}
	if patches != 2 {
		t.Fatalf("expected 2 patches (/resize + orig anno), got %d", patches)
	}
	if nodeUsed["w1"] != 250 {
		t.Fatalf("nodeUsed[w1] = %d, want 250", nodeUsed["w1"])
	}
}

func TestCanResizeContainerInPlaceAndNodeResizeContext(t *testing.T) {
	node := corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w1"},
		Status: corev1.NodeStatus{
			Allocatable: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("512Mi")},
		},
	}
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "web-0", UID: "pod-1"},
		Spec: corev1.PodSpec{
			NodeName: "w1",
			Containers: []corev1.Container{{
				Name: "app",
				Resources: corev1.ResourceRequirements{
					Requests: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("256Mi")},
					Limits:   corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("256Mi")},
				},
			}},
		},
	}

	nodeByName, nodeUsed := NewNodeResizeContext([]corev1.Node{node}, []corev1.Pod{pod}, corev1.ResourceMemory)
	opts := ResizeContainerOpts{
		Pod:           &pod,
		Container:     "app",
		Resource:      corev1.ResourceMemory,
		MinBump:       64 * 1024 * 1024,
		RoundStep:     1024 * 1024,
		MaxMultiplier: 2,
		NodeByName:    nodeByName,
		NodeUsed:      nodeUsed,
	}
	plan := CanResizeContainerInPlace(t.Context(), opts)
	if !plan.Eligible || plan.To.Cmp(resource.MustParse("320Mi")) != 0 {
		t.Fatalf("plan = %+v, want Eligible=true To=320Mi", plan)
	}

	// Mirror pod is ineligible.
	mirror := pod
	mirror.Annotations = map[string]string{"kubernetes.io/config.mirror": "node"}
	opts.Pod = &mirror
	if got := CanResizeContainerInPlace(t.Context(), opts); got.Eligible || got.Outcome != ResizeSkipped {
		t.Fatalf("mirror plan = %+v, want Eligible=false ResizeSkipped", got)
	}

	// Tight node headroom reports ResizeNoHeadroom.
	opts.Pod = &pod
	nodeUsed["w1"] = 500 * 1024 * 1024
	if got := CanResizeContainerInPlace(t.Context(), opts); got.Eligible || got.Outcome != ResizeNoHeadroom {
		t.Fatalf("no-headroom plan = %+v, want ResizeNoHeadroom", got)
	}
}

func TestResizeContainerInPlaceNormalizesZeroNow(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "apps", Name: "web-0", UID: "pod-zero-now",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-rs", UID: "ctrl-1",
			}},
		},
		Spec: corev1.PodSpec{
			NodeName: "w1",
			Containers: []corev1.Container{{
				Name: "app",
				Resources: corev1.ResourceRequirements{
					Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("200m")},
					Limits:   corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("200m")},
				},
			}},
		},
	}
	node := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "w1"},
		Status: corev1.NodeStatus{
			Allocatable: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("2000m")},
		},
	}
	cs := fake.NewSimpleClientset(pod, node)
	pol := heal.NewPolicy()
	pol.ConfigureBudget(1, time.Hour)
	pol.ConfigureTargetBreaker(1, time.Hour)
	d := NewDeps("test", cs, testhelp.NewDynamicClient(), nil, Config{})
	d.Now = func() time.Time { return now }
	d.Policy = pol

	var heals state.CooldownSet
	opts := ResizeContainerOpts{
		CheckName:     "test-resize",
		Pod:           pod,
		Container:     "app",
		Resource:      corev1.ResourceCPU,
		Now:           time.Time{}, // deliberately zero (L2)
		MinBump:       50,
		RoundStep:     25,
		MaxMultiplier: 2,
		NodeByName:    map[string]*corev1.Node{"w1": node},
		NodeUsed:      NodeAllocatedResource([]corev1.Pod{*pod}, corev1.ResourceCPU),
		Heals:         &heals,
		HealKey:       "apps/web-0/app",
		Cooldown:      30 * time.Minute,
		OrigLimits:    map[string]resource.Quantity{},
		BaselineKey:   "apps/web-0/pod-zero-now/app",
		OrigAnno:      "passiontech.dev/orig-cpu",
		RecordAct:     "record-orig",
		ResizeAct:     "inplace-resize",
	}
	out, _, _, _, err := d.ResizeContainerInPlace(WithSweepSnapshot(t.Context(), d), logr.Discard(), opts)
	if err != nil || out != ResizeApplied {
		t.Fatalf("ResizeContainerInPlace(zero Now) = (%v, %v), want (ResizeApplied, nil)", out, err)
	}
	stamped, ok := heals.Last(opts.HealKey)
	if !ok || !stamped.Equal(now) {
		t.Fatalf("CooldownSet stamped at (%v, %v), want %v", stamped, ok, now)
	}
}
