package apiserver

import (
	json "encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
)

func TestCRDStoredVersionsGuardStreamsPreScanBoundedAndGetsLiveBeforePatch(t *testing.T) {
	t.Cleanup(crdStoredVerDriftGauge.Reset)
	t.Setenv("NODE_AUTOMATION_CRD_STORED_VERSIONS_MIGRATE_ENABLED", "true")

	var listRVs []string
	var patchedNames []string
	var gotStatusPatch bool
	gets := map[string]bool{}

	const totalCRs = 55
	crsJSON := make([]map[string]any, 0, totalCRs)
	crByName := map[string]map[string]any{}
	for i := totalCRs; i >= 1; i-- {
		name := fmt.Sprintf("foo-%03d", i)
		obj := map[string]any{
			"apiVersion": "example.com/v1",
			"kind":       "Foo",
			"metadata": map[string]any{
				"name":      name,
				"namespace": "ns1",
			},
		}
		crsJSON = append(crsJSON, obj)
		crByName[name] = obj
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/apis/apiextensions.k8s.io/v1/customresourcedefinitions":
			b, _ := json.Marshal(map[string]any{
				"apiVersion": "apiextensions.k8s.io/v1",
				"kind":       "CustomResourceDefinitionList",
				"items": []any{map[string]any{
					"apiVersion": "apiextensions.k8s.io/v1",
					"kind":       "CustomResourceDefinition",
					"metadata":   map[string]any{"name": "foos.example.com"},
					"spec": map[string]any{
						"group": "example.com",
						"names": map[string]any{"plural": "foos", "kind": "Foo"},
						"versions": []any{
							map[string]any{"name": "v1alpha1", "served": true, "storage": false},
							map[string]any{"name": "v1", "served": true, "storage": true},
						},
					},
					"status": map[string]any{"storedVersions": []string{"v1alpha1", "v1"}},
				}},
			})
			_, _ = w.Write(b)
		case r.Method == http.MethodGet && r.URL.Path == "/apis/example.com/v1/foos":
			listRVs = append(listRVs, r.URL.Query().Get("resourceVersion"))
			b, _ := json.Marshal(map[string]any{
				"apiVersion": "example.com/v1",
				"kind":       "FooList",
				"items":      crsJSON,
			})
			_, _ = w.Write(b)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/apis/example.com/v1/namespaces/ns1/foos/"):
			name := strings.TrimPrefix(r.URL.Path, "/apis/example.com/v1/namespaces/ns1/foos/")
			gets[name] = true
			b, _ := json.Marshal(crByName[name])
			_, _ = w.Write(b)
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/apis/example.com/v1/namespaces/ns1/foos/"):
			name := strings.TrimPrefix(r.URL.Path, "/apis/example.com/v1/namespaces/ns1/foos/")
			patchedNames = append(patchedNames, name)
			b, _ := json.Marshal(crByName[name])
			_, _ = w.Write(b)
		case r.Method == http.MethodPatch && r.URL.Path == "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/foos.example.com/status":
			gotStatusPatch = true
			_, _ = w.Write([]byte(`{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"foos.example.com"},"status":{"storedVersions":["v1"]}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dyn, err := dynamic.NewForConfig(&rest.Config{Host: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	p := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
	chk := NewCRDStoredVersionsGuardCheck(p).(*crdStoredVerCheck)
	_ = probetest.Drive(t, t.Context(), chk.Deps, chk)

	if len(listRVs) != 1 || listRVs[0] != "0" {
		t.Fatalf("expected single RV=\"0\" pre-scan CR list when capped at 50, got %v", listRVs)
	}
	if len(patchedNames) != crdStoredVerMaxCRsPerSweep {
		t.Fatalf("expected %d patched CRs, got %d", crdStoredVerMaxCRsPerSweep, len(patchedNames))
	}
	if patchedNames[0] != "foo-001" || patchedNames[crdStoredVerMaxCRsPerSweep-1] != "foo-050" {
		t.Fatalf("expected lexicographically sorted top-50 candidates foo-001..foo-050, got first=%s last=%s",
			patchedNames[0], patchedNames[crdStoredVerMaxCRsPerSweep-1])
	}
	if len(gets) != crdStoredVerMaxCRsPerSweep {
		t.Fatalf("expected live Get before Patch for all %d candidates, got %d", crdStoredVerMaxCRsPerSweep, len(gets))
	}
	if gotStatusPatch {
		t.Fatal("expected no CRD /status prune when unmigrated CRs exceed per-sweep cap")
	}
}
