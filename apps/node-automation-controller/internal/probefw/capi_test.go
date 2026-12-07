package probefw

import (
	"testing"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

func TestLoadPausedCAPIClustersSweepDerived(t *testing.T) {
	scheme := runtime.NewScheme()
	gvrList := map[schema.GroupVersionResource]string{
		k8smeta.GVRCAPICluster:        "ClusterList",
		k8smeta.GVRCAPIClusterV1Beta1: "ClusterList",
	}
	clSpec := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cluster.x-k8s.io/v1beta2",
		"kind":       "Cluster",
		"metadata":   map[string]any{"namespace": "kmc", "name": "paused-spec"},
		"spec":       map[string]any{"paused": true},
	}}
	clAnno := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cluster.x-k8s.io/v1beta2",
		"kind":       "Cluster",
		"metadata": map[string]any{
			"namespace":   "kmc",
			"name":        "paused-anno",
			"annotations": map[string]any{kube.CAPIPausedAnno: "true"},
		},
	}}
	clActive := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cluster.x-k8s.io/v1beta2",
		"kind":       "Cluster",
		"metadata":   map[string]any{"namespace": "kmc", "name": "active"},
	}}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrList, clSpec, clAnno, clActive)
	d := &Deps{Dyn: dyn}
	sctx := WithSweepSnapshot(t.Context())

	paused, err := d.LoadPausedCAPIClusters(sctx, logr.Discard())
	if err != nil {
		t.Fatalf("LoadPausedCAPIClusters error: %v", err)
	}
	if !paused["kmc/paused-spec"] || !paused["kmc/paused-anno"] || paused["kmc/active"] {
		t.Fatalf("unexpected paused map: %v", paused)
	}

	// Second call inside same sweep returns cached map without extra dynamic lists.
	before := len(dyn.Actions())
	paused2, err := d.LoadPausedCAPIClusters(sctx, logr.Discard())
	if err != nil {
		t.Fatalf("second LoadPausedCAPIClusters error: %v", err)
	}
	if len(dyn.Actions()) != before || len(paused2) != 2 {
		t.Fatalf("expected SweepDerived cache hit (actions %d->%d), got %v", before, len(dyn.Actions()), paused2)
	}
}
