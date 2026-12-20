// crdspec_test.go — unit tests pinning structural invariants of the canonical
// CRD/dynamic-client GVR catalog in crdspec.go.
package crdspec

import (
	"strings"
	"testing"
	"unicode"

	"k8s.io/apimachinery/pkg/runtime/schema"
)

func TestSpecsCatalogInvariants(t *testing.T) {
	t.Parallel()

	if len(Specs) == 0 {
		t.Fatal("Specs catalog must not be empty")
	}

	seenGVRs := make(map[schema.GroupVersionResource]int, len(Specs))
	sawCRD := false

	for i, spec := range Specs {
		if spec.GVR.Group == "" {
			t.Errorf("Specs[%d]: empty Group (%+v)", i, spec)
		}
		if spec.GVR.Version == "" {
			t.Errorf("Specs[%d]: empty Version (%+v)", i, spec)
		}
		if spec.GVR.Resource == "" {
			t.Errorf("Specs[%d]: empty Resource (%+v)", i, spec)
		}
		if spec.GVR.Resource != strings.ToLower(spec.GVR.Resource) {
			t.Errorf("Specs[%d]: Resource %q must be lowercase", i, spec.GVR.Resource)
		}
		if spec.Kind == "" {
			t.Errorf("Specs[%d]: empty Kind (%+v)", i, spec)
		} else if !unicode.IsUpper(rune(spec.Kind[0])) {
			t.Errorf("Specs[%d]: Kind %q must start with an uppercase letter", i, spec.Kind)
		}
		if want := spec.Kind + "List"; spec.ListKind != want {
			t.Errorf("Specs[%d] (%s): ListKind = %q, want %q", i, spec.GVR, spec.ListKind, want)
		}
		if prev, dup := seenGVRs[spec.GVR]; dup {
			t.Errorf("Specs[%d]: duplicate GVR %s (first seen at index %d)", i, spec.GVR, prev)
		}
		seenGVRs[spec.GVR] = i
		if spec.GVR == CustomResourceDefinitionGVR {
			sawCRD = true
			if spec.Kind != "CustomResourceDefinition" || spec.ListKind != "CustomResourceDefinitionList" {
				t.Errorf("CustomResourceDefinitionGVR entry has unexpected Kind/ListKind: %+v", spec)
			}
		}
	}

	if !sawCRD {
		t.Fatalf("Specs catalog is missing CustomResourceDefinitionGVR (%s)", CustomResourceDefinitionGVR)
	}
}

func TestCustomResourceDefinitionGVR(t *testing.T) {
	t.Parallel()

	want := schema.GroupVersionResource{
		Group:    "apiextensions.k8s.io",
		Version:  "v1",
		Resource: "customresourcedefinitions",
	}
	if CustomResourceDefinitionGVR != want {
		t.Fatalf("CustomResourceDefinitionGVR = %+v, want %+v", CustomResourceDefinitionGVR, want)
	}
}
