package deschedulerstormgate

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/maintenance"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// ---------------------------------------------------------------------------
// image-pull-storm-gate — image-pull storm (storm signal (e))
// ---------------------------------------------------------------------------

// stalledPod builds a pod whose app container is currently waiting
// in `reason` (ImagePullBackOff / ErrImagePull / "" for healthy).
func stalledPod(ns, name, reason string) *corev1.Pod {
	p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}}
	if reason != "" {
		p.Status.ContainerStatuses = []corev1.ContainerStatus{{
			Name: "app",
			State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{
				Reason:  reason,
				Message: "back-off pulling image"}},
		}}
	}
	return p
}

// Signal (e): stormImagePullMinPods stuck pods gate the descheduler
// exactly like a node storm — rescheduling pods whose images cannot
// land just spreads unrunnable pods across more nodes — and the
// decision annotation records the image-pull-stall reason.
func TestStormGateImagePullStormGates(t *testing.T) {
	objs := []runtime.Object{
		testutil.Node("n1", corev1.ConditionTrue, nil),
		deschedulerDeploy(1, nil),
		stalledPod("apps", "a", "ImagePullBackOff"),
		stalledPod("apps", "b", "ImagePullBackOff"),
		stalledPod("apps", "c", "ErrImagePull"),
	}
	cs := fake.NewSimpleClientset(objs...)
	r := &deschedulerStormGate{cs: cs, dyn: stormGateDynFake()}
	if _, err := r.Reconcile(ctx, reconcile.Request{}); err != nil {
		t.Fatal(err)
	}
	if got := getDeschedulerReplicas(t, cs); got != 0 {
		t.Fatalf("image-pull storm must gate the descheduler, replicas=%d", got)
	}
	decision := getDescheduler(t, cs).Annotations[stormGateDecisionAnno]
	if !strings.Contains(decision, "image-pull-stall") ||
		!strings.Contains(decision, "verdict=storm") ||
		!strings.Contains(decision, "imagepull=[") {
		t.Fatalf("decision missing the image-pull-stall signal: %q", decision)
	}
}

// Under the thresholds — 2 stuck pods in ONE namespace — is an
// ordinary broken Deployment, not a storm: the descheduler keeps
// running.
func TestStormGateImagePullUnderThresholdIsClear(t *testing.T) {
	cs := fake.NewSimpleClientset(
		testutil.Node("n1", corev1.ConditionTrue, nil),
		deschedulerDeploy(1, nil),
		stalledPod("apps", "a", "ImagePullBackOff"),
		stalledPod("apps", "b", "ErrImagePull"),
	)
	r := &deschedulerStormGate{cs: cs, dyn: stormGateDynFake()}
	if _, err := r.Reconcile(ctx, reconcile.Request{}); err != nil {
		t.Fatal(err)
	}
	if got := getDeschedulerReplicas(t, cs); got != 1 {
		t.Fatalf("under-threshold pull stalls must not gate, replicas=%d", got)
	}
	if decision := getDescheduler(t, cs).Annotations[stormGateDecisionAnno]; strings.Contains(decision, "image-pull-stall") {
		t.Fatalf("under-threshold verdict recorded a storm signal: %q", decision)
	}
}

// The namespace half of the threshold: stuck pods in TWO namespaces
// gate even below stormImagePullMinPods — two unrelated workloads
// failing to pull points at the cluster (registry/network), not one
// bad Deployment.
func TestStormGateImagePullTwoNamespacesGate(t *testing.T) {
	cs := fake.NewSimpleClientset(
		testutil.Node("n1", corev1.ConditionTrue, nil),
		deschedulerDeploy(1, nil),
		stalledPod("apps", "a", "ImagePullBackOff"),
		stalledPod("db", "b", "ErrImagePull"),
	)
	r := &deschedulerStormGate{cs: cs, dyn: stormGateDynFake()}
	if _, err := r.Reconcile(ctx, reconcile.Request{}); err != nil {
		t.Fatal(err)
	}
	if got := getDeschedulerReplicas(t, cs); got != 0 {
		t.Fatalf("pull stalls in 2 namespaces must gate, replicas=%d", got)
	}
}

// A pod-list failure aborts the reconcile — never a "clear" verdict
// on blind data (same posture as the node/events list failures).
func TestStormGateImagePullListError(t *testing.T) {
	cs := fake.NewSimpleClientset(
		testutil.Node("n1", corev1.ConditionTrue, nil),
		deschedulerDeploy(1, nil))
	cs.PrependReactor("list", "pods",
		func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("api down")
		})
	r := &deschedulerStormGate{cs: cs, dyn: stormGateDynFake()}
	if _, err := r.Reconcile(ctx, reconcile.Request{}); err == nil {
		t.Fatal("expected error when the pod census list fails")
	}
	if got := getDeschedulerReplicas(t, cs); got != 1 {
		t.Fatalf("replicas changed on blind data: %d", got)
	}
}

func stalledRegistryPod(ns, name, image, reason, msg string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: corev1.PodSpec{
			Containers: []corev1.Container{{Name: "app", Image: image}},
		},
		Status: corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:  "app",
				Image: image,
				State: corev1.ContainerState{Waiting: &corev1.ContainerStateWaiting{
					Reason:  reason,
					Message: msg,
				}},
			}},
		},
	}
}

// Registry 429 rate-limit across >= 3 pods and >= 2 namespaces against the
// same normalized registry trips the gate and records the registry-outage signal.
func TestStormGateRegistry429AcrossTwoNamespacesTripsGate(t *testing.T) {
	cs := fake.NewSimpleClientset(
		testutil.Node("n1", corev1.ConditionTrue, nil),
		deschedulerDeploy(1, nil),
		stalledRegistryPod("apps", "a", "nginx:1.25", "ImagePullBackOff", "toomanyrequests: rate limit"),
		stalledRegistryPod("apps", "b", "library/alpine:3.19", "ErrImagePull", "429 Too Many Requests"),
		stalledRegistryPod("jobs", "c", "docker.io/bitnami/kubectl:1.29", "ImagePullBackOff", "HTTP 429 rate limit"),
	)
	r := &deschedulerStormGate{cs: cs, dyn: stormGateDynFake()}
	if _, err := r.Reconcile(ctx, reconcile.Request{}); err != nil {
		t.Fatal(err)
	}
	if got := getDeschedulerReplicas(t, cs); got != 0 {
		t.Fatalf("registry 429 across 2 namespaces must trip gate, replicas=%d", got)
	}
	decision := getDescheduler(t, cs).Annotations[stormGateDecisionAnno]
	if !strings.Contains(decision, "registry-outage: docker.io (3 pods in 2 namespaces)") {
		t.Fatalf("decision missing registry-outage signal: %q", decision)
	}
}

// Registry 503 / dial tcp across >= 5 pods in a single namespace against the
// same registry trips the gate with registry-outage evidence.
func TestStormGateRegistry503DialTCPFivePodsTripsGate(t *testing.T) {
	cs := fake.NewSimpleClientset(
		testutil.Node("n1", corev1.ConditionTrue, nil),
		deschedulerDeploy(1, nil),
		stalledRegistryPod("apps", "a", "ghcr.io/org/svc:v1", "ImagePullBackOff", "503 Service Unavailable"),
		stalledRegistryPod("apps", "b", "ghcr.io/org/svc:v2", "ErrImagePull", "dial tcp 1.2.3.4:443: i/o timeout"),
		stalledRegistryPod("apps", "c", "ghcr.io/org/svc:v3", "ImagePullBackOff", "502 Bad Gateway"),
		stalledRegistryPod("apps", "d", "ghcr.io/org/svc:v4", "ErrImagePull", "TLS handshake timeout"),
		stalledRegistryPod("apps", "e", "ghcr.io/org/svc:v5", "ImagePullBackOff", "unexpected EOF"),
	)
	r := &deschedulerStormGate{cs: cs, dyn: stormGateDynFake()}
	if _, err := r.Reconcile(ctx, reconcile.Request{}); err != nil {
		t.Fatal(err)
	}
	if got := getDeschedulerReplicas(t, cs); got != 0 {
		t.Fatalf("registry 503/dial tcp across 5 pods must trip gate, replicas=%d", got)
	}
	decision := getDescheduler(t, cs).Annotations[stormGateDecisionAnno]
	if !strings.Contains(decision, "registry-outage: ghcr.io (5 pods in 1 namespaces)") {
		t.Fatalf("decision missing ghcr.io registry-outage signal: %q", decision)
	}
}

// A single pod with manifest unknown or a single pod with 429 must NOT trip the gate.
func TestStormGateSinglePodManifestUnknownOr429DoesNotTrip(t *testing.T) {
	cases := []struct {
		name string
		pod  *corev1.Pod
	}{
		{
			name: "single pod manifest unknown",
			pod:  stalledRegistryPod("apps", "bad-tag", "ghcr.io/org/app:missing", "ErrImagePull", "manifest unknown"),
		},
		{
			name: "single pod 429",
			pod:  stalledRegistryPod("apps", "one-429", "docker.io/library/nginx:latest", "ImagePullBackOff", "429 Too Many Requests"),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cs := fake.NewSimpleClientset(
				testutil.Node("n1", corev1.ConditionTrue, nil),
				deschedulerDeploy(1, nil),
				tc.pod,
			)
			r := &deschedulerStormGate{cs: cs, dyn: stormGateDynFake()}
			if _, err := r.Reconcile(ctx, reconcile.Request{}); err != nil {
				t.Fatal(err)
			}
			if got := getDeschedulerReplicas(t, cs); got != 1 {
				t.Fatalf("%s unexpectedly tripped gate, replicas=%d", tc.name, got)
			}
		})
	}
}

func TestStormGateUncordonRecoveryAndR3b(t *testing.T) {
	t.Run("watch-triggered uncordon recovers immediately despite 1m maintVerdict memo (L14)", func(t *testing.T) {
		now := time.Now()
		n1 := testutil.Node("n1", corev1.ConditionTrue, nil)
		n1.Spec.Unschedulable = true
		n1.Spec.Taints = []corev1.Taint{{
			Key:       kube.UnschedulableTaintKey,
			Effect:    corev1.TaintEffectNoSchedule,
			TimeAdded: &metav1.Time{Time: now.Add(-5 * time.Minute)},
		}}
		cs := fake.NewSimpleClientset(n1, deschedulerDeploy(1, nil))
		r := &deschedulerStormGate{
			cs:           cs,
			dyn:          stormGateDynFake(),
			maintVerdict: &maintenance.Verdict{},
			now:          func() time.Time { return now },
		}
		if _, err := r.Reconcile(ctx, reconcile.Request{}); err != nil {
			t.Fatal(err)
		}
		if got := getDeschedulerReplicas(t, cs); got != 0 {
			t.Fatalf("expected descheduler scaled to 0 while cordoned, got %d", got)
		}

		// Operator uncordons n1 10s later (inside maintVerdict's 1m TTL).
		now = now.Add(10 * time.Second)
		gotNode := testutil.GetNode(t, cs, "n1")
		gotNode.Spec.Unschedulable = false
		gotNode.Spec.Taints = nil
		if _, err := cs.CoreV1().Nodes().Update(ctx, gotNode, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		if _, err := r.Reconcile(ctx, reconcile.Request{}); err != nil {
			t.Fatal(err)
		}
		if got := getDeschedulerReplicas(t, cs); got != 1 {
			t.Fatalf("expected immediate recovery to replicas=1 on uncordon, got %d", got)
		}
	})

	t.Run("already held at 0 by node storm skips cluster-wide Pod/Event lists (R3b)", func(t *testing.T) {
		n1 := testutil.Node("n1", corev1.ConditionFalse, nil)
		deploy := deschedulerDeploy(0, map[string]string{stormGateDecisionAnno: "prev"})
		cs := fake.NewSimpleClientset(n1, deploy)
		var podLists, eventLists atomic.Int32
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			podLists.Add(1)
			return false, nil, nil
		})
		cs.PrependReactor("list", "events", func(ktesting.Action) (bool, runtime.Object, error) {
			eventLists.Add(1)
			return false, nil, nil
		})
		r := &deschedulerStormGate{cs: cs, dyn: stormGateDynFake(), maintVerdict: &maintenance.Verdict{}}
		if _, err := r.Reconcile(ctx, reconcile.Request{}); err != nil {
			t.Fatal(err)
		}
		if podLists.Load() != 0 || eventLists.Load() != 0 {
			t.Fatalf("expected 0 cluster-wide lists when already held at 0, got pods=%d events=%d",
				podLists.Load(), eventLists.Load())
		}
	})

	t.Run("scanImagePullCensus uses warm SharedCensus via ListPodsOrCensus (R3b)", func(t *testing.T) {
		cs := fake.NewSimpleClientset(
			testutil.Node("n1", corev1.ConditionTrue, nil),
			deschedulerDeploy(1, nil),
			stalledPod("apps", "a", "ImagePullBackOff"),
			stalledPod("apps", "b", "ImagePullBackOff"),
			stalledPod("apps", "c", "ErrImagePull"),
		)
		census := kube.NewSharedCensus(time.Minute)
		if _, err := census.Pods(ctx, cs); err != nil {
			t.Fatal(err)
		}
		var podLists atomic.Int32
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			podLists.Add(1)
			return false, nil, nil
		})
		r := &deschedulerStormGate{cs: cs, census: census, dyn: stormGateDynFake(), maintVerdict: &maintenance.Verdict{}}
		if _, err := r.Reconcile(ctx, reconcile.Request{}); err != nil {
			t.Fatal(err)
		}
		if podLists.Load() != 0 {
			t.Fatalf("expected 0 Pod LIST calls when SharedCensus is warm, got %d", podLists.Load())
		}
		if got := getDeschedulerReplicas(t, cs); got != 0 {
			t.Fatalf("expected descheduler scaled to 0 from warm census, got %d", got)
		}
	})
}
