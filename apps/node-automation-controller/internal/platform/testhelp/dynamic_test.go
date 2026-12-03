package testhelp

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	resourcev1 "k8s.io/api/resource/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
)

func testDynObj(apiVersion, kind, ns, name string) *unstructured.Unstructured {
	o := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": apiVersion,
		"kind":       kind,
	}}
	o.SetNamespace(ns)
	o.SetName(name)
	return o
}

func TestNewDynamicClientWave5GVRs(t *testing.T) {
	tests := []struct {
		name       string
		apiVersion string
		kind       string
		gvr        schema.GroupVersionResource
		ns         string
		objName    string
	}{
		{
			name:       "velero Restore v1",
			apiVersion: "velero.io/v1",
			kind:       "Restore",
			gvr:        k8smeta.GVVeleroRestore,
			ns:         "apps",
			objName:    "restore-1",
		},
		{
			name:       "gateway TLSRoute v1",
			apiVersion: "gateway.networking.k8s.io/v1",
			kind:       "TLSRoute",
			gvr:        k8smeta.GVRTLSRouteV1,
			ns:         "apps",
			objName:    "tls-v1",
		},
		{
			name:       "gateway TLSRoute v1alpha3",
			apiVersion: "gateway.networking.k8s.io/v1alpha3",
			kind:       "TLSRoute",
			gvr:        k8smeta.GVRTLSRouteV1Alpha3,
			ns:         "apps",
			objName:    "tls-v1alpha3",
		},
		{
			name:       "gateway TLSRoute v1alpha2",
			apiVersion: "gateway.networking.k8s.io/v1alpha2",
			kind:       "TLSRoute",
			gvr:        k8smeta.GVRTLSRouteV1Alpha2,
			ns:         "apps",
			objName:    "tls-v1alpha2",
		},
		{
			name:       "gateway ReferenceGrant v1",
			apiVersion: "gateway.networking.k8s.io/v1",
			kind:       "ReferenceGrant",
			gvr:        k8smeta.GVRReferenceGrantV1,
			ns:         "apps",
			objName:    "rg-v1",
		},
		{
			name:       "gateway ReferenceGrant v1beta1",
			apiVersion: "gateway.networking.k8s.io/v1beta1",
			kind:       "ReferenceGrant",
			gvr:        k8smeta.GVRReferenceGrantV1Beta1,
			ns:         "apps",
			objName:    "rg-v1beta1",
		},
		{
			name:       "gateway ReferenceGrant v1alpha2",
			apiVersion: "gateway.networking.k8s.io/v1alpha2",
			kind:       "ReferenceGrant",
			gvr:        k8smeta.GVRReferenceGrantV1Alpha2,
			ns:         "apps",
			objName:    "rg-v1alpha2",
		},
		{
			name:       "snapshot VolumeSnapshot v1",
			apiVersion: "snapshot.storage.k8s.io/v1",
			kind:       "VolumeSnapshot",
			gvr:        k8smeta.GVRVolumeSnapshot,
			ns:         "apps",
			objName:    "snap-1",
		},
		{
			name:       "snapshot VolumeSnapshotContent v1",
			apiVersion: "snapshot.storage.k8s.io/v1",
			kind:       "VolumeSnapshotContent",
			gvr:        k8smeta.GVRVolumeSnapshotContent,
			objName:    "snapcontent-1",
		},
		{
			name:       "DRA ResourceClaim v1 unstructured",
			apiVersion: "resource.k8s.io/v1",
			kind:       "ResourceClaim",
			gvr:        k8smeta.GVRResourceClaim,
			ns:         "apps",
			objName:    "claim-unstructured",
		},
	}

	ctx := t.Context()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			seed := testDynObj(tc.apiVersion, tc.kind, tc.ns, tc.objName)
			dyn := NewDynamicClient(seed)
			var res dynamic.ResourceInterface = dyn.Resource(tc.gvr)
			if tc.ns != "" {
				res = dyn.Resource(tc.gvr).Namespace(tc.ns)
			}

			list, err := res.List(ctx, metav1.ListOptions{})
			if err != nil {
				t.Fatalf("List(%v): %v", tc.gvr, err)
			}
			if len(list.Items) != 1 || list.Items[0].GetName() != tc.objName {
				t.Fatalf("List(%v) = %v, want [%s]", tc.gvr, list.Items, tc.objName)
			}

			created := testDynObj(tc.apiVersion, tc.kind, tc.ns, tc.objName+"-new")
			if _, err := res.Create(ctx, created, metav1.CreateOptions{}); err != nil {
				t.Fatalf("Create(%v): %v", tc.gvr, err)
			}
			got, err := res.Get(ctx, tc.objName+"-new", metav1.GetOptions{})
			if err != nil {
				t.Fatalf("Get(%v): %v", tc.gvr, err)
			}
			if got.GetName() != tc.objName+"-new" {
				t.Fatalf("Get(%v) name = %q, want %q", tc.gvr, got.GetName(), tc.objName+"-new")
			}
		})
	}

	t.Run("DRA ResourceClaim v1 typed seed", func(t *testing.T) {
		claim := &resourcev1.ResourceClaim{
			ObjectMeta: metav1.ObjectMeta{Namespace: "apps", Name: "claim-typed"},
		}
		dyn := NewDynamicClient(claim)
		list, err := dyn.Resource(k8smeta.GVRResourceClaim).Namespace("apps").List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatalf("List(%v) with typed seed: %v", k8smeta.GVRResourceClaim, err)
		}
		if len(list.Items) != 1 || list.Items[0].GetName() != "claim-typed" {
			t.Fatalf("List(%v) = %v, want [claim-typed]", k8smeta.GVRResourceClaim, list.Items)
		}
	})
}

func TestDynListKindsWave5(t *testing.T) {
	kinds := DynListKinds()
	want := map[schema.GroupVersionResource]string{
		k8smeta.GVVeleroRestore:           "RestoreList",
		k8smeta.GVRTLSRouteV1:             "TLSRouteList",
		k8smeta.GVRTLSRouteV1Alpha3:       "TLSRouteList",
		k8smeta.GVRTLSRouteV1Alpha2:       "TLSRouteList",
		k8smeta.GVRReferenceGrantV1:       "ReferenceGrantList",
		k8smeta.GVRReferenceGrantV1Beta1:  "ReferenceGrantList",
		k8smeta.GVRReferenceGrantV1Alpha2: "ReferenceGrantList",
		k8smeta.GVRVolumeSnapshot:         "VolumeSnapshotList",
		k8smeta.GVRVolumeSnapshotContent:  "VolumeSnapshotContentList",
		k8smeta.GVRResourceClaim:          "ResourceClaimList",
	}
	for gvr, wantKind := range want {
		if got := kinds[gvr]; got != wantKind {
			t.Fatalf("DynListKinds[%v] = %q, want %q", gvr, got, wantKind)
		}
	}

	// Verify NewFakeDyn(DynListKinds()) can list every Wave 5 GVR including ResourceClaim.
	dyn := NewFakeDyn(kinds)
	ctx := t.Context()
	for gvr := range want {
		if _, err := dyn.Resource(gvr).List(ctx, metav1.ListOptions{}); err != nil {
			t.Fatalf("NewFakeDyn.Resource(%v).List: %v", gvr, err)
		}
	}
}

// TestCRDSpecsCompleteness parses internal/platform/k8smeta/gvr.go via AST and
// verifies every declared GroupVersionResource in gvr.go is present in
// k8smeta.CRDSpecs, every CRDSpec is well-formed and unique, and testhelp's
// DynListKinds/DynScheme/NewDynamicClientWithCRDs cover the full catalog.
func TestCRDSpecsCompleteness(t *testing.T) {
	fset := token.NewFileSet()
	gvrPath := filepath.Join("..", "k8smeta", "gvr.go")
	f, err := parser.ParseFile(fset, gvrPath, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", gvrPath, err)
	}

	declaredGVRs := map[string]schema.GroupVersionResource{}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, ident := range vs.Names {
				if !ident.IsExported() || i >= len(vs.Values) {
					continue
				}
				cl, ok := vs.Values[i].(*ast.CompositeLit)
				if !ok {
					continue
				}
				sel, ok := cl.Type.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "GroupVersionResource" {
					continue
				}
				gvr := parseGVRLiteral(t, ident.Name, cl)
				declaredGVRs[ident.Name] = gvr
			}
		}
	}
	if len(declaredGVRs) == 0 {
		t.Fatalf("found 0 GroupVersionResource declarations in %s", gvrPath)
	}

	byGVR := make(map[schema.GroupVersionResource]k8smeta.CRDSpec, len(k8smeta.CRDSpecs))
	for i, spec := range k8smeta.CRDSpecs {
		if spec.GVR.Group == "" || spec.GVR.Version == "" || spec.GVR.Resource == "" {
			t.Fatalf("CRDSpecs[%d] has incomplete GVR: %+v", i, spec)
		}
		if spec.Kind == "" || spec.ListKind == "" {
			t.Fatalf("CRDSpecs[%d] missing Kind/ListKind: %+v", i, spec)
		}
		if !strings.HasSuffix(spec.ListKind, "List") {
			t.Fatalf("CRDSpecs[%d] ListKind %q does not end with List", i, spec.ListKind)
		}
		if prev, dup := byGVR[spec.GVR]; dup {
			t.Fatalf("duplicate CRDSpec for GVR %v: %+v and %+v", spec.GVR, prev, spec)
		}
		byGVR[spec.GVR] = spec
	}

	for varName, gvr := range declaredGVRs {
		if _, ok := byGVR[gvr]; !ok {
			t.Errorf("%s (%v) in internal/platform/k8smeta/gvr.go is missing from k8smeta.CRDSpecs", varName, gvr)
		}
	}

	kinds := DynListKinds()
	if _, hasCRD := kinds[CRDGVR]; hasCRD {
		t.Fatal("DynListKinds() must omit CustomResourceDefinition so NewDynamicClient keeps its panic guard")
	}
	scheme := DynScheme()
	dynWithCRDs := NewDynamicClientWithCRDs()
	ctx := t.Context()
	for _, spec := range k8smeta.CRDSpecs {
		if spec.GVR != CRDGVR {
			if got := kinds[spec.GVR]; got != spec.ListKind {
				t.Errorf("DynListKinds[%v] = %q, want %q", spec.GVR, got, spec.ListKind)
			}
			gvk := spec.GVR.GroupVersion().WithKind(spec.Kind)
			if !scheme.Recognizes(gvk) {
				t.Errorf("DynScheme() does not recognize %v", gvk)
			}
			listGVK := spec.GVR.GroupVersion().WithKind(spec.ListKind)
			if !scheme.Recognizes(listGVK) {
				t.Errorf("DynScheme() does not recognize %v", listGVK)
			}
		}
		if _, err := dynWithCRDs.Resource(spec.GVR).List(ctx, metav1.ListOptions{}); err != nil {
			t.Errorf("NewDynamicClientWithCRDs().Resource(%v).List: %v", spec.GVR, err)
		}
	}
}

func parseGVRLiteral(t *testing.T, varName string, cl *ast.CompositeLit) schema.GroupVersionResource {
	t.Helper()
	var gvr schema.GroupVersionResource
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			t.Fatalf("%s: expected keyed GroupVersionResource literal", varName)
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok {
			t.Fatalf("%s: unexpected key expr %T", varName, kv.Key)
		}
		bl, ok := kv.Value.(*ast.BasicLit)
		if !ok || bl.Kind != token.STRING {
			t.Fatalf("%s.%s: expected string literal, got %T", varName, key.Name, kv.Value)
		}
		val, err := strconv.Unquote(bl.Value)
		if err != nil {
			t.Fatalf("%s.%s: unquote: %v", varName, key.Name, err)
		}
		switch key.Name {
		case "Group":
			gvr.Group = val
		case "Version":
			gvr.Version = val
		case "Resource":
			gvr.Resource = val
		}
	}
	return gvr
}
