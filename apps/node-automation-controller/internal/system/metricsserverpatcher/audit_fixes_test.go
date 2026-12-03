package metricsserverpatcher

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

func TestM36MetricsServerNilProbesOmitted(t *testing.T) {
	d := metricsServerDeployBare()
	d.Spec.Template.Spec.Containers[0].LivenessProbe = nil
	d.Spec.Template.Spec.Containers[0].ReadinessProbe = nil

	cs := fake.NewSimpleClientset(d)
	var patchStr string
	cs.PrependReactor("patch", "deployments", func(a ktesting.Action) (bool, runtime.Object, error) {
		patchStr = string(a.(ktesting.PatchAction).GetPatch())
		return false, nil, nil
	})
	r := &metricsServerPatcher{cs: cs}
	if _, err := r.Reconcile(t.Context(), reconcile.Request{}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if patchStr == "" {
		t.Fatal("expected metrics-server patch for drifted args/resources/spread/tolerations")
	}
	if strings.Contains(patchStr, "livenessProbe") || strings.Contains(patchStr, "readinessProbe") {
		t.Fatalf("metrics-server patch must omit nil probes to avoid 422 Invalid: %s", patchStr)
	}
}
