// crd_conversion_sweep_test.go — the conversion-backend existence
// check must read the snapshot's targeted Service census (no per-CRD
// GET fan-out), memoize both verdicts per sweep, and fail closed when
// the census itself was unreadable.
package circuitbreaker

import (
	"context"
	"errors"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	kfake "k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func crdSweepFixture(snap *guardstate.Snapshot) (*crdConversionSweep, *int) {
	cs := kfake.NewSimpleClientset()
	gets := new(int)
	cs.PrependReactor("get", "services",
		func(ktesting.Action) (bool, runtime.Object, error) {
			*gets = *gets + 1
			return true, nil, errors.New("svcExists must not GET per CRD")
		})
	return &crdConversionSweep{
		g:           &guardstate.Guard{CS: cs},
		snap:        snap,
		svcVerdicts: map[string]bool{},
		svcMissing:  map[string]bool{},
	}, gets
}

func TestCRDSweepSvcExistsFromSnapshot(t *testing.T) {
	snap := &guardstate.Snapshot{Services: []corev1.Service{
		{ObjectMeta: metav1.ObjectMeta{Namespace: "backend", Name: "conv"}},
	}}
	s, gets := crdSweepFixture(snap)

	missing, exists, err := s.svcExists("backend/conv", "backend", "conv")
	if err != nil || missing || !exists {
		t.Fatalf("present service = (%v,%v,%v), want (false,true,nil)", missing, exists, err)
	}
	// Memoized present: mutating the census afterwards must not
	// change this sweep's verdict for the same key.
	snap.Services = nil
	if missing, exists, err := s.svcExists("backend/conv", "backend", "conv"); err != nil || missing || !exists {
		t.Fatalf("memoized present = (%v,%v,%v)", missing, exists, err)
	}

	// Absent service reads as missing — the normal orphansweep case.
	missing, exists, err = s.svcExists("backend/gone", "backend", "gone")
	if err != nil || !missing || exists {
		t.Fatalf("absent service = (%v,%v,%v), want (true,false,nil)", missing, exists, err)
	}
	snap.Services = []corev1.Service{
		{ObjectMeta: metav1.ObjectMeta{Namespace: "backend", Name: "gone"}},
	}
	if missing, exists, err := s.svcExists("backend/gone", "backend", "gone"); err != nil || !missing || exists {
		t.Fatalf("memoized missing = (%v,%v,%v)", missing, exists, err)
	}

	if *gets != 0 {
		t.Fatalf("svcExists issued %d Service GETs, want 0 (snapshot only)", *gets)
	}
}

func TestCRDSweepSvcExistsCensusFailureIsUnverifiable(t *testing.T) {
	snap := &guardstate.Snapshot{
		Services:    []corev1.Service{{ObjectMeta: metav1.ObjectMeta{Namespace: "backend", Name: "conv"}}},
		ServicesErr: errors.New("census flap"),
	}
	s, gets := crdSweepFixture(snap)

	missing, exists, err := s.svcExists("backend/conv", "backend", "conv")
	if err == nil || missing || exists {
		t.Fatalf("unreadable census = (%v,%v,%v), want error and no verdict", missing, exists, err)
	}
	if *gets != 0 {
		t.Fatalf("svcExists issued %d Service GETs, want 0", *gets)
	}
}

func TestCRDSweepBounceHungSkipsPodGetsDuringCooldown(t *testing.T) {
	now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
	cs := kfake.NewSimpleClientset()
	podGets := 0
	cs.PrependReactor("get", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		podGets++
		return true, nil, errors.New("should not GET backing pods during cooldown")
	})
	b := &Breaker{}
	b.bounceAt.Stamp("apps/conv", now.Add(-time.Minute))

	s := &crdConversionSweep{
		b: b,
		g: &guardstate.Guard{CS: cs},
		snap: &guardstate.Snapshot{
			G: &guardstate.Guard{CS: cs},
		},
		now: now,
		ready: guardstate.EndpointCensus{
			BackingPods: map[string][]guardstate.PodRef{
				"apps/conv": {{Namespace: "apps", Name: "conv-0"}, {Namespace: "apps", Name: "conv-1"}},
			},
		},
		hung: []string{"apps/conv"},
	}
	s.bounceHung(context.Background())
	if podGets != 0 {
		t.Fatalf("bounceHung issued %d Pod GETs while inside cooldown, want 0", podGets)
	}
}

func TestCRDSweepEvalCRDsCountsSharedServicesErrOnce(t *testing.T) {
	makeCRD := func(name string) unstructured.Unstructured {
		return *testutil.Unstructured(k8smeta.GVRCustomResourceDefinition.GroupVersion().WithKind("CustomResourceDefinition"),
			"", name, map[string]any{
				"spec": map[string]any{
					"conversion": map[string]any{
						"strategy": "Webhook",
						"webhook": map[string]any{
							"clientConfig": map[string]any{
								"service": map[string]any{"namespace": "apps", "name": "conv"},
							},
						},
					},
				},
			})
	}
	queue := "crd-sweep-shared-svc-err-test"
	s, _ := crdSweepFixture(&guardstate.Snapshot{
		CRDs:        []unstructured.Unstructured{makeCRD("a.example.com"), makeCRD("b.example.com"), makeCRD("c.example.com")},
		ServicesErr: errors.New("services census failed"),
	})
	s.b = &Breaker{}
	s.g.Queue = queue
	s.ready = guardstate.EndpointCensus{
		Effective:  map[string]int{"apps/conv": 1},
		Probed:     map[string]bool{"apps/conv": true},
		Responsive: map[string]bool{"apps/conv": true},
	}

	before := testutil.QueueErrorCount(t, queue)
	s.evalCRDs(context.Background())
	if delta := testutil.QueueErrorCount(t, queue) - before; delta != 1 {
		t.Fatalf("ServicesErr incremented queue error %v times across 3 CRDs, want 1", delta)
	}
}

func TestM18PartialServiceGetErrDoesNotBlindSiblingCRDs(t *testing.T) {
	snap := &guardstate.Snapshot{
		Services:    []corev1.Service{{ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "good"}}},
		ServicesErr: errors.New("bad service error"),
		ServiceGetErrs: map[string]error{
			"apps/bad": errors.New("bad service error"),
		},
	}
	s, gets := crdSweepFixture(snap)

	if missing, exists, err := s.svcExists("apps/good", "apps", "good"); err != nil || missing || !exists {
		t.Fatalf("good service = (%v,%v,%v), want (false,true,nil)", missing, exists, err)
	}
	if missing, exists, err := s.svcExists("apps/missing", "apps", "missing"); err != nil || !missing || exists {
		t.Fatalf("404 missing service = (%v,%v,%v), want (true,false,nil)", missing, exists, err)
	}
	if missing, exists, err := s.svcExists("apps/bad", "apps", "bad"); err == nil || missing || exists {
		t.Fatalf("errored service = (%v,%v,%v), want error", missing, exists, err)
	}
	if *gets != 0 {
		t.Fatalf("svcExists issued %d Service GETs, want 0", *gets)
	}
}
