// snapshot_crds.go — the dynamic-client census readers of the
// per-sweep snapshot: the per-GVR AllUnstructured family (split out
// of snapshot.go — see its header for the memoizer contract).
package probefw

import (
	"context"
	"fmt"
	"strings"

	"github.com/go-logr/logr"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
)

// AllUnstructured is the per-GVR twin for CR instances: one paged
// dynamic LIST per (sweep, GVR), memoized in a per-GVR map under one
// family mutex. The raw apiserver error is memoized verbatim — the
// checks keep their own IsNotFound/IsNoMatchError interpretation
// ("CRD absent on this cluster") exactly as before the snapshot;
// sharing the memo means they also share one failed read instead of
// each retrying a broken GVR within the cycle. A nil Dyn is a wiring
// bug surfaced as an error.
//
// Callers that only need a SLICE of each object (the kine
// large-object audit measuring serialized size) must not route the
// CRD GVR through here: the memo pins every CRD's OpenAPI schema —
// 80–150 MiB of unstructured content — on the heap for the rest of
// the sweep. Those callers stream kube.ListEach pages instead and
// let each page's objects die with the page.
func (d *Deps) AllUnstructured(ctx context.Context,
	gvr schema.GroupVersionResource) ([]unstructured.Unstructured, error) {
	if d.Dyn == nil {
		return nil, fmt.Errorf("no dynamic client — %s census unverifiable",
			gvr.Resource)
	}
	s := sweepSnap(ctx)
	// The map mutex guards only the lookup — each GVR's memo
	// serializes its own load, so two workers reading DIFFERENT
	// GVRs never queue behind one another (the old single
	// muUnstructs made every CRD census in the sweep serialize).
	s.muUnstructs.Lock()
	if s.unstructReads == nil {
		s.unstructReads = map[schema.GroupVersionResource]*memo[[]unstructured.Unstructured]{}
	}
	m, ok := s.unstructReads[gvr]
	if !ok {
		m = &memo[[]unstructured.Unstructured]{now: s.nowFn, wg: &s.flightWG}
		s.unstructReads[gvr] = m
	}
	s.muUnstructs.Unlock()
	return m.get(ctx, func(bool) ([]unstructured.Unstructured, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		return kube.ListAll(lctx,
			snapshotListOpts(),
			kube.DynamicPage(d.Dyn.Resource(gvr)))
	})
}

// AllUnstructuredFirst is AllUnstructured's first-serving-GVR
// variant for CRDs that ship multiple served versions (HelmRelease
// v2+v2beta2): candidates are tried in order through the same
// per-sweep memoizer — each GVR's LIST is still paid at most once
// per cycle — and the first success wins. The error contract is
// kube.ListFirstGVR's verbatim: NotFound/NoMatch marks "not served",
// a real failure is preferred over benign misses when nothing
// lists, so the caller can tell "CRD absent" (IsNotFound /
// IsNoMatchError on the result → Pass) from "API broken" (Infra).
func (d *Deps) AllUnstructuredFirst(ctx context.Context,
	gvrs []schema.GroupVersionResource) ([]unstructured.Unstructured,
	schema.GroupVersionResource, error) {

	return kube.ListFirstGVR(ctx, gvrs, d.AllUnstructured)
}

// Unstructured resolves one object by (namespace, name) out of the
// per-GVR census AllUnstructured memoizes — the sweep-scoped
// replacement for a live Dynamic.Resource(gvr).Namespace(ns).Get:
// the GVR's LIST is paid once per cycle and every later lookup
// filters the shared slice client-side. Absent → (nil, nil), the
// same NotFound convention the typed index lookups use; list errors
// propagate. The returned object aliases snapshot state — read-only
// (mid-sweep annotation writes ride the overlay, not this object).
func (d *Deps) Unstructured(ctx context.Context,
	gvr schema.GroupVersionResource, ns, name string) (*unstructured.Unstructured, error) {

	items, err := d.AllUnstructured(ctx, gvr)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].GetNamespace() == ns && items[i].GetName() == name {
			return &items[i], nil
		}
	}
	return nil, nil
}

// SafeAllUnstructured wraps d.AllUnstructured so fake dynamic clients
// that panic on unregistered GVRs map cleanly to NotFound
// (kube.IsCRDAbsent) instead of crashing the check. Non-GVR panics
// are re-panicked unchanged.
func (d *Deps) SafeAllUnstructured(ctx context.Context,
	gvr schema.GroupVersionResource) (items []unstructured.Unstructured, err error) {
	defer func() {
		if r := recover(); r != nil {
			msg := fmt.Sprint(r)
			if strings.Contains(msg, "register") || strings.Contains(msg, "not found") {
				items = nil
				err = apierrors.NewNotFound(schema.GroupResource{
					Group:    gvr.Group,
					Resource: gvr.Resource,
				}, "")
				return
			}
			panic(r)
		}
	}()
	return d.AllUnstructured(ctx, gvr)
}

// AllCRDs returns all CustomResourceDefinitions memoized once per sweep.
// Prefers d.NodeReader when kube.CRDInformerEnabled() is true, falling back
// to paged dynamic LISTs of kube.GVRCustomResourceDefinition on informer error
// or when the CRD informer is disabled.
func (d *Deps) AllCRDs(ctx context.Context) ([]apiextensionsv1.CustomResourceDefinition, error) {
	s := sweepSnap(ctx)
	return s.crds.get(ctx, func(bool) ([]apiextensionsv1.CustomResourceDefinition, error) {
		lctx, cancel := s.listCtx(ctx)
		defer cancel()
		if d.NodeReader != nil && kube.CRDInformerEnabled() {
			var list apiextensionsv1.CustomResourceDefinitionList
			if err := d.NodeReader.List(lctx, &list); err == nil {
				return list.Items, nil
			}
		}
		if d.Dyn == nil {
			return nil, fmt.Errorf("no dynamic client — %s census unverifiable",
				k8smeta.GVRCustomResourceDefinition.Resource)
		}
		var out []apiextensionsv1.CustomResourceDefinition
		if err := safeListEachCRD(lctx, d, func(page []unstructured.Unstructured) error {
			for i := range page {
				var crd apiextensionsv1.CustomResourceDefinition
				if convErr := runtime.DefaultUnstructuredConverter.FromUnstructured(page[i].Object, &crd); convErr != nil {
					return fmt.Errorf("decode crd %s: %w", page[i].GetName(), convErr)
				}
				// Drop OpenAPI schemas immediately after decode so fallback
				// CRD lists never retain 80-150 MiB of validation JSON in heap.
				for vIdx := range crd.Spec.Versions {
					crd.Spec.Versions[vIdx].Schema = nil
				}
				out = append(out, crd)
			}
			return nil
		}); err != nil {
			return nil, err
		}
		return out, nil
	})
}

func safeListEachCRD(ctx context.Context, d *Deps, visit func([]unstructured.Unstructured) error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			msg := fmt.Sprint(r)
			if strings.Contains(msg, "register") || strings.Contains(msg, "not found") {
				err = apierrors.NewNotFound(schema.GroupResource{
					Group:    k8smeta.GVRCustomResourceDefinition.Group,
					Resource: k8smeta.GVRCustomResourceDefinition.Resource,
				}, "")
				return
			}
			panic(r)
		}
	}()
	// Paginate dynamic CRD fallback in small chunks (crdAuditPageSize=25) so
	// huge OpenAPI-laden CRD payloads are streamed and stripped per page.
	return kube.ListEach(ctx, metav1.ListOptions{Limit: 25},
		kube.DynamicPage(d.Dyn.Resource(k8smeta.GVRCustomResourceDefinition)), visit)
}

// OptionalCRDOpts configures Deps.ListOptionalCRD.
type OptionalCRDOpts struct {
	Kind       string
	Rep        *SweepReport
	SummaryRep *SweepReport // defaults to Rep when nil
	Ledger     *state.GaugeLedger[string]
	CarryPred  func(key string, lv []string) bool
}

// ListOptionalCRD lists an optional CRD via SafeAllUnstructured, uniformly
// handling CRD-absent (clean skip), 403 Forbidden (log + carry ledger without
// InfraErr), and transient API errors (CarryLedger + InfraErr).
// Returns (items, available, blocked).
func (d *Deps) ListOptionalCRD(ctx context.Context, log logr.Logger,
	gvr schema.GroupVersionResource, opts OptionalCRDOpts) (items []unstructured.Unstructured, available, blocked bool) {
	if d.Dyn == nil {
		return nil, false, false
	}
	kind := opts.Kind
	if kind == "" {
		kind = gvr.Resource
	}
	summaryRep := opts.SummaryRep
	if summaryRep == nil {
		summaryRep = opts.Rep
	}
	raw, err := d.SafeAllUnstructured(ctx, gvr)
	if err == nil {
		return raw, true, false
	}
	if kube.IsCRDAbsent(err) {
		return nil, false, false
	}
	if apierrors.IsForbidden(err) {
		log.V(1).Info(kind+" list skipped (403)", "error", err)
		if opts.Rep != nil && opts.Ledger != nil {
			opts.Rep.CarryLedgerTo(opts.Ledger, kind+" list forbidden (403)", summaryRep, opts.CarryPred)
		}
		return nil, false, true
	}
	if opts.Rep != nil && opts.Ledger != nil {
		opts.Rep.CarryLedgerTo(opts.Ledger, kind+" list error", summaryRep, opts.CarryPred)
	}
	if summaryRep != nil {
		summaryRep.InfraErr(fmt.Errorf("list %s: %w", gvr.Resource, err))
	}
	return nil, false, true
}
