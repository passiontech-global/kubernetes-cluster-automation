// p1_regressions_test.go — regression coverage for Linkerd template FluxPatchGate integration.
package linkerd

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func TestPatchTemplatePortsHonorsFluxPatchGate(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	heal.ConfigureFluxConflictLoop(3, 30*time.Minute)
	t.Cleanup(func() { heal.ConfigureFluxConflictLoop(0, 0) })

	dep := emptyDeployment("apps", "web", nil, nil)
	dep.ManagedFields = []metav1.ManagedFieldsEntry{{Manager: "kustomize-controller"}}
	cs := fake.NewSimpleClientset(dep)
	var patches atomic.Int32
	cs.PrependReactor("patch", "deployments", func(ktesting.Action) (bool, runtime.Object, error) {
		patches.Add(1)
		return false, nil, nil
	})
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewLinkerdProtocolDetectionStallCheck(p).(*linkerdProtocolDetectionStallCheck)

	key := "linkerd-opaque/deployment/apps/web"
	// Trip FluxPatchGate for this Flux-owned Deployment (threshold hits on repeated reverts).
	for range 5 {
		heal.FluxPatchGate("deployment", dep, key, now)
	}
	if heal.FluxPatchGate("deployment", dep, key, now) {
		t.Fatal("expected FluxPatchGate to open after repeated attempts on Flux-owned object")
	}

	target := &linkerdTemplateTarget{obj: dep, kind: "deployment", ns: "apps", name: "web", existing: map[string]string{}}
	covered, patched, drift, attempted := chk.patchTemplatePorts(
		t.Context(), logr.Discard(), target, []int{5432}, now, &probefw.SweepReport{}, map[string][]string{})
	if covered || patched || !drift || attempted {
		t.Fatalf("patchTemplatePorts when FluxPatchGate blocked = (%v,%v,%v,%v), want (false,false,true,false)",
			covered, patched, drift, attempted)
	}
	if patches.Load() != 0 {
		t.Fatalf("expected 0 Deployment patches when FluxPatchGate blocked, got %d", patches.Load())
	}
}
