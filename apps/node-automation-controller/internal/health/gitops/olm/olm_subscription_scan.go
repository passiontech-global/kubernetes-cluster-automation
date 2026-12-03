// olm_subscription_scan.go — the audit collectors of the
// olm-subscription-health check (olm-subscription-health): the CSV/Subscription
// signature scan, the persisted unhealthy-window evaluation + gauge
// emit, and the resolved-signature stamp clear. Split out of
// olm_subscription_health.go — see that file for the check, its
// knobs and the olm-operator heal.
package olm

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

// olmScan is one sweep's collected OLM audit state:
//   - live: signatures keyed "kind/ns/name/reason" — the value is
//     the exact gauge label tuple so emission never re-splits the key;
//   - objByKey: maps each live key to the object carrying its
//     first-seen stamp;
//   - audited: records every object evaluated this sweep (to its
//     GVR) so stamps whose signature resolved get cleared — the CSV
//     and Subscription lists are disjoint, so one object is never
//     audited under two GVRs.
type olmScan struct {
	live     map[string][]string
	objByKey map[string]*unstructured.Unstructured
	audited  map[*unstructured.Unstructured]schema.GroupVersionResource
}

// collectOLMSignatures lists and classifies the two audited OLM
// surfaces — ClusterServiceVersions and Subscriptions — into the
// sweep's live signatures. A missing CRD set (OLM not installed on
// this cluster) means nothing to audit; any other list failure is a
// run-level infra error, already wrapped for the Infra verdict.
func (p *olmHealthCheck) collectOLMSignatures(ctx context.Context,
	now time.Time) (*olmScan, error) {

	scan := &olmScan{
		live:     map[string][]string{},
		objByKey: map[string]*unstructured.Unstructured{},
		audited:  map[*unstructured.Unstructured]schema.GroupVersionResource{},
	}
	addLive := func(kind, ns, name, reason string,
		obj *unstructured.Unstructured) {
		k := kind + "/" + ns + "/" + name + "/" + reason
		scan.live[k] = []string{kind, ns, name, reason}
		scan.objByKey[k] = obj
	}
	csvs, err := p.AllUnstructured(ctx, olmCSVGVR)
	switch {
	case kube.IsCRDAbsent(err):
		// OLM not installed on this cluster — nothing to audit.
	case err != nil:
		return nil, fmt.Errorf("list clusterserviceversions: %w", err)
	default:
		for i := range csvs {
			csv := &csvs[i]
			scan.audited[csv] = olmCSVGVR
			phase, _ := k8smeta.NestedString(csv.Object, "status", "phase")
			if phase != "Succeeded" {
				addLive(olmKindCSV, csv.GetNamespace(), csv.GetName(),
					olmReasonCSVStuck, csv)
			}
			if t, ok := k8smeta.NestedTime(
				csv.Object, "status", "certsRotateAt"); ok && now.After(t) {
				addLive(olmKindCSV, csv.GetNamespace(), csv.GetName(),
					olmReasonCertOverdue, csv)
			}
		}
	}
	subs, err := p.AllUnstructured(ctx, olmSubGVR)
	switch {
	case kube.IsCRDAbsent(err):
	case err != nil:
		return nil, fmt.Errorf("list subscriptions: %w", err)
	default:
		for i := range subs {
			sub := &subs[i]
			scan.audited[sub] = olmSubGVR
			for _, c := range k8smeta.Conditions(sub.Object, "status", "conditions") {
				if c.Status != "True" {
					continue
				}
				switch c.Type {
				case "CatalogSourcesUnhealthy":
					addLive(olmKindSubscription, sub.GetNamespace(),
						sub.GetName(), olmReasonCatalogUnhealthy, sub)
				case "ResolutionFailed":
					addLive(olmKindSubscription, sub.GetNamespace(),
						sub.GetName(), olmReasonResolutionFailed, sub)
				}
			}
		}
	}
	return scan, nil
}

// errOLMPatchSuppressed signals that heal.PatchObject suppressed a write
// (dry-run or passiontech.dev/self-heal), so FirstSeenPersisted /
// ClearPersistedFirstSeen do not record unwritten annotations onto the overlay.
var errOLMPatchSuppressed = errors.New("olm patch suppressed (dry-run or self-heal disabled)")

// olmCRPatch builds the durable merge-patch callback used by heal's persisted
// first-seen helpers (which mirror landed patches onto the sweep overlay).
func (p *olmHealthCheck) olmCRPatch(gvr schema.GroupVersionResource,
	o *unstructured.Unstructured) func(context.Context, []byte) error {

	return func(ctx context.Context, data []byte) error {
		ctx = heal.WithModuleIfUnset(ctx, CheckNameOLMHealth)
		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     p.CS,
			Obj:    o,
			Action: "stamp-olm-unhealthy",
			Now:    p.Now(),
			Policy: p.Policy,
		}, func(pctx context.Context) error {
			_, perr := p.Dyn.Resource(gvr).Namespace(o.GetNamespace()).Patch(pctx,
				o.GetName(), types.MergePatchType, data, metav1.PatchOptions{})
			return perr
		})
		if err != nil {
			return err
		}
		if !executed {
			return errOLMPatchSuppressed
		}
		return nil
	}
}

// evaluateOLMUnhealthy persists each live signature's unhealthy
// window and emits the gauge for the keys that crossed
// olmUnhealthyMinAge, returning the CSV-scoped reasons past the heal
// window. The ledger prune runs first — keys still live survive it.
func (p *olmHealthCheck) evaluateOLMUnhealthy(ctx context.Context, log logr.Logger,
	scan *olmScan, now time.Time, rep *probefw.SweepReport) map[string]bool {

	healReasons := map[string]bool{} // reasons past the heal window (CSV only)
	p.olmFirstSeen.Prune(func(k string) bool {
		_, ok := scan.live[k]
		return ok
	})
	for k, lv := range scan.live {
		obj := scan.objByKey[k]
		gvr := olmCSVGVR
		if lv[0] == olmKindSubscription {
			gvr = olmSubGVR
		}
		// The unhealthy window gates the olm-operator pod delete (and
		// the gauge), so it runs the persisted (annotation-backed)
		// variant — the per-reason stamp map on the CR survives an
		// operator restart that would otherwise re-arm the full
		// 15m/20m windows.
		if !heal.FirstSeenPersisted(ctx, log, &p.olmFirstSeen, obj,
			kube.AnnoFirstSeenOLMUnhealthy, k, olmUnhealthyMinAge, now,
			p.olmCRPatch(gvr, obj)) {
			continue
		}
		rep.Emit(olmUnhealthyResourcesGauge, k, lv, k)
		// The heal is CSV-scoped: a subscription failure is the
		// catalog's problem, not olm-operator's queue. Seen reads
		// the same streak — never re-stamps — and reports the WIDER
		// window once FirstSeenPersisted Seeds a resumed persisted
		// stamp back into the ledger.
		if lv[0] == olmKindCSV {
			if age, _ := p.olmFirstSeen.Seen(k, now); age >= olmHealMinAge {
				healReasons[lv[3]] = true
			}
		}
	}
	return healReasons
}

// clearOLMResolvedStamps drops every anno'd key that left this
// sweep's live set from each audited object so a recurrence re-arms
// the full window — a stale stamp would fast-trip the gauge and the
// heal. Tolerated sub-failure: the ledger Forget already landed, the
// annotation retry is Warn-only.
func (p *olmHealthCheck) clearOLMResolvedStamps(ctx context.Context,
	log logr.Logger, scan *olmScan) {

	for obj, gvr := range scan.audited {
		stamped := map[string]string{}
		if raw := kube.EffectiveAnno(ctx, obj, kube.AnnoFirstSeenOLMUnhealthy); raw != "" {
			if err := json.Unmarshal([]byte(raw), &stamped); err != nil {
				continue // unparseable = absent — same posture as the helper
			}
		}
		for k := range stamped {
			if _, ok := scan.live[k]; ok {
				continue
			}
			if err := heal.ClearPersistedFirstSeen(ctx, log,
				&p.olmFirstSeen, obj, kube.AnnoFirstSeenOLMUnhealthy, k,
				p.olmCRPatch(gvr, obj)); err != nil && !errors.Is(err, errOLMPatchSuppressed) {
				log.Info("WARN: olm first-seen clear failed — "+
					"a stale stamp could fast-trip a recurrence",
					"key", k, "error", err)
			}
		}
	}
}
