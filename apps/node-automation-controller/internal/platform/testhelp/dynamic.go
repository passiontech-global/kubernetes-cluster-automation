// dynamic.go — the dynamic-client fake with a REAL scheme. NewFakeDyn
// hands dynamicfake an empty runtime.Scheme plus a hand-built
// GVR->ListKind map, so a test that needs to List a CRD the module
// reads must spell out the list-kind mapping itself. NewDynamicClient
// bakes the whole kube.CRDSpecs catalog in once: every GVK the module
// code reaches through dyn.Resource(gvr) is registered, object kind
// AND ListKind, so the fake's GVR->list-kind mapping covers all of
// them and seeding unstructured objects just works. Living at the
// platform leaf means platform's own tests (kube maintenance,
// heal) reach the same table domain tests get via testutil.
package testhelp

import (
	"fmt"
	"strings"
	"sync"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/crdspec"
)

// buildDynScheme assembles the scheme NewDynamicClient and DynScheme
// share: the client-go built-ins plus every CRD kind in crdspec.Specs
// (with CustomResourceDefinition optionally included for
// NewDynamicClientWithCRDs; omitted from the default fake so tests
// asserting CRD-absence still trigger the unregistered-List panic).
func buildDynScheme(includeCRDs bool) *runtime.Scheme {
	s := runtime.NewScheme()
	// client-go built-ins: typed seed objects (a *coordinationv1.Lease,
	// say) convert to unstructured through ObjectKinds, and built-in
	// List GVKs (PodList, EndpointSliceList, APIServiceList, ...) give
	// the fake's GVR->list-kind map entries for free.
	if err := clientgoscheme.AddToScheme(s); err != nil {
		panic(err)
	}
	for _, spec := range crdspec.Specs {
		if !includeCRDs && spec.GVR == crdspec.CustomResourceDefinitionGVR {
			continue
		}
		// Both the object kind and its ListKind counterpart are
		// registered: the fake's tracker builds list results via
		// scheme.New(ListKind), and its GVR->list-kind map resolves
		// directly from crdspec.Specs. Guard with !Recognizes so any
		// GVK already registered by clientgoscheme (e.g.
		// resource.k8s.io/v1 ResourceClaim) cannot trigger a
		// double-registration panic.
		gvk := spec.GVR.GroupVersion().WithKind(spec.Kind)
		if !s.Recognizes(gvk) {
			s.AddKnownTypeWithName(gvk, &unstructured.Unstructured{})
		}
		listGVK := spec.GVR.GroupVersion().WithKind(spec.ListKind)
		if !s.Recognizes(listGVK) {
			s.AddKnownTypeWithName(listGVK, &unstructured.UnstructuredList{})
		}
	}
	return s
}

// dynSchemeOnce caches the shared scheme: NewSimpleDynamicClient only
// READS the scheme it is handed (it copies every known GVK into its
// own unstructured scheme and converts seed objects through it), so
// one instance is safe for every NewDynamicClient call.
var dynSchemeOnce = sync.OnceValue(func() *runtime.Scheme {
	return buildDynScheme(false)
})

// dynSchemeWithCRDsOnce caches the CRD-inclusive scheme — the same
// table plus the apiextensions kinds, for fakes whose checks
// genuinely List CRDs every sweep (api-object-sprawl-report-gc's
// kine large-object census reads them via AllUnstructured).
var dynSchemeWithCRDsOnce = sync.OnceValue(func() *runtime.Scheme {
	return buildDynScheme(true)
})

// DynScheme returns a FRESH scheme carrying the client-go built-ins
// plus every CRD GVK in kube.CRDSpecs (excluding
// CustomResourceDefinition; object and ListKind kinds, all as
// unstructured). Use it when a test needs the same type coverage
// outside the dynamic fake — e.g. a controller-runtime fake client
// built with fake.NewClientBuilder().WithScheme(testutil.DynScheme()).
// Fresh-per-call because callers may register additional types.
func DynScheme() *runtime.Scheme {
	return buildDynScheme(false)
}

func dynListKindsMap(includeCRDs bool) map[schema.GroupVersionResource]string {
	m := make(map[schema.GroupVersionResource]string, len(crdspec.Specs))
	for _, spec := range crdspec.Specs {
		if !includeCRDs && spec.GVR == crdspec.CustomResourceDefinitionGVR {
			continue
		}
		m[spec.GVR] = spec.ListKind
	}
	return m
}

// NewDynamicClient returns a dynamic fake that can List every CRD
// GVK the modules read — derived from kube.CRDSpecs. Seed it with
// *unstructured.Unstructured objects carrying apiVersion/kind (the
// shape every module test builder produces); typed objects work too —
// the client-go scheme converts them. For GVRs outside kube.CRDSpecs
// (runtime-discovered resources), keep using NewFakeDyn, optionally
// merged with DynListKinds().
func NewDynamicClient(objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	return newDynamicClient(dynSchemeOnce(), false, objs...)
}

// NewDynamicClientWithCRDs is NewDynamicClient plus the apiextensions
// CustomResourceDefinition kinds — the fake the full health sweep
// needs now that api-object-sprawl-report-gc's kine large-object
// census Lists CRDs every cycle. Tests asserting CRD-absence keep
// using NewDynamicClient/NewFakeDyn: the unregistered-List panic
// stays their guard.
func NewDynamicClientWithCRDs(objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	return newDynamicClient(dynSchemeWithCRDsOnce(), true, objs...)
}

func newDynamicClient(scheme *runtime.Scheme, includeCRDs bool,
	objs ...runtime.Object) *dynamicfake.FakeDynamicClient {

	// The body mirrors dynamicfake.NewSimpleDynamicClient — the
	// all-unstructured scheme copy and the typed-seed conversion —
	// because custom ListKinds need NewSimpleDynamicClientWithCustomListKinds
	// and that entry point performs NEITHER step itself.
	unstructuredScheme := runtime.NewScheme()
	for gvk := range scheme.AllKnownTypes() {
		if strings.HasSuffix(gvk.Kind, "List") {
			unstructuredScheme.AddKnownTypeWithName(gvk, &unstructured.UnstructuredList{})
			continue
		}
		unstructuredScheme.AddKnownTypeWithName(gvk, &unstructured.Unstructured{})
	}

	converted := make([]runtime.Object, 0, len(objs))
	for _, obj := range objs {
		converted = append(converted, dynSeedToUnstructured(scheme, obj))
	}
	for _, obj := range converted {
		gvk := obj.GetObjectKind().GroupVersionKind()
		if !unstructuredScheme.Recognizes(gvk) {
			unstructuredScheme.AddKnownTypeWithName(gvk, &unstructured.Unstructured{})
		}
		gvk.Kind += "List"
		if !unstructuredScheme.Recognizes(gvk) {
			unstructuredScheme.AddKnownTypeWithName(gvk, &unstructured.UnstructuredList{})
		}
	}

	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		unstructuredScheme, dynListKindsMap(includeCRDs), converted...)
}

// dynSeedToUnstructured is client-go's convertToUnstructured: a typed
// seed converts through the scheme (resolving the GVK when TypeMeta
// is empty, the shape k8s test fixtures usually carry); an
// *unstructured.Unstructured seed round-trips unchanged. Panics like
// NewSimpleDynamicClient do — a seed the scheme cannot place is a
// test-authoring bug, not a runtime condition.
func dynSeedToUnstructured(scheme *runtime.Scheme, obj runtime.Object) *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	var err error
	u.Object, err = runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		panic(fmt.Errorf("failed to convert to unstructured: %w", err))
	}
	if gvk := u.GroupVersionKind(); gvk.Group == "" || gvk.Kind == "" {
		gvks, _, err := scheme.ObjectKinds(obj)
		if err != nil {
			panic(fmt.Errorf("failed to convert to unstructured - unable to get GVK %w", err))
		}
		apiv, k := gvks[0].ToAPIVersionAndKind()
		u.SetAPIVersion(apiv)
		u.SetKind(k)
	}
	return u
}

// NewFakeDyn builds a dynamic fake client with explicit GVR->ListKind
// mappings (required for List on unregistered CRDs).
func NewFakeDyn(kinds map[schema.GroupVersionResource]string,
	objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	return dynamicfake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(), kinds, objs...)
}

// DynListKinds returns the GVR->ListKind map covering every CRD
// NewDynamicClient knows, built directly from kube.CRDSpecs. Merge
// it into a custom map for NewFakeDyn when a test needs BOTH the
// known CRDs and ad-hoc GVRs:
//
//	kinds := maps.Clone(testutil.DynListKinds())
//	kinds[myGVR] = "FooList"
//	dyn := testutil.NewFakeDyn(kinds, objs...)
func DynListKinds() map[schema.GroupVersionResource]string {
	return dynListKindsMap(false)
}

// CRDGVR is the apiextensions CustomResourceDefinition GVR — kept
// excluded from NewDynamicClient and DynListKinds so tests asserting
// CRD-absence keep their unregistered-List panic guard. Tests that
// genuinely List CRDs opt in via NewDynamicClientWithCRDs instead.
var CRDGVR = crdspec.CustomResourceDefinitionGVR

// NewDynWithCRDs is an alias-style forwarder to NewDynamicClientWithCRDs
// kept for existing callers.
func NewDynWithCRDs(objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	return NewDynamicClientWithCRDs(objs...)
}
