// apiserver_write_storm.go — the apiserver-write-storm-breaker
// check (P0.1): the API write-amplification storm signature —
// PUT/PATCH/CREATE request rate AND write-path p99 latency both
// blown past their bounds for >=10m. A storm like this is usually
// self-inflicted: a Flux Kustomization/HelmRelease reconcile loop
// (or a misconfigured controller) hammering the apiserver with
// writes until etcd/raft latency collapses and EVERY client stalls.
//
// Past the persistence window the check:
//   - emits node_automation_apiserver_write_storm (per top
//     write-offender user/resource pair) + one deduped cluster
//     Event naming the offender,
//   - suspends every Flux Kustomization/HelmRelease that is still
//     Ready (actively writing) — EXCLUDING the flux-system and
//     node-ops namespaces and any object carrying
//     kube.AnnoWriteStormExempt — stamping each suspended object
//     with kube.AnnoWriteStormSuspendedBy so the restore pass can
//     never resurrect a hand-suspended object,
//   - on recovery restores ONLY the objects carrying its own stamp.
//
// The suspend/restore passes run through the shared maintenance
// mutex + heal budget like every destructive-adjacent act, and the
// whole breaker is env-gated by its registry GateEnv row
// (NODE_AUTOMATION_WRITE_STORM_BREAKER_ENABLED).
package apiserver

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

// apiserverWriteStormCheck is the write-amplification detector +
// Flux relief valve.
type apiserverWriteStormCheck struct {
	*probefw.Deps

	// reliefDue gates the suspend/restore pass — without it every
	// non-storm sweep would census every Flux object cluster-wide
	// just to discover nothing is stamped. Starts true so a
	// controller restart still finds objects a previous process
	// suspended, staggered across HeavyCadence on production sweeps.
	reliefDue     bool
	reliefCadence probefw.HeavyCadence
	// suspended flips on the first delivered suspend patch and
	// re-arms the restore pass on recovery.
	suspended bool
	// healEnabled is the NODE_AUTOMATION_WRITE_STORM_HEAL_ENABLED
	// sub-gate — detection, the gauge and the Event keep running
	// with heals off; only the suspend/restore passes stand down.
	healEnabled bool
}

// NewAPIServerWriteStormCheck builds the apiserver-write-storm-breaker check.
func NewAPIServerWriteStormCheck(d *probefw.Deps) probefw.Check {
	c := &apiserverWriteStormCheck{
		Deps:      d,
		reliefDue: true,
		reliefCadence: probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameAPIServerWriteStorm,
		},
		healEnabled: envx.Gate("NODE_AUTOMATION_WRITE_STORM_HEAL_ENABLED", true),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:            CheckNameAPIServerWriteStorm,
		Gauge:           apiserverWriteStormGauge,
		WhyPrefix:       "apiserver write storm: ",
		JoinSep:         ", ",
		EventCooldown:   writeStormEventCooldown,
		EventMaxSweep:   20,
		FirstSeenMinAge: writeStormMinAge,
		Run:             c.run,
	})
}

const (
	CheckNameAPIServerWriteStorm = "apiserver-write-storm-breaker"

	// The storm signature needs BOTH halves: mutating request rate
	// above writeStormRate AND their p99 latency above
	// writeStormP99Seconds — rate alone is a busy cluster, latency
	// alone is a slow etcd; together they are the amplification
	// loop.
	writeStormRate       = 20.0 // mutating req/sec over 5m
	writeStormP99Seconds = 1.0  // write p99 latency in seconds
	// The signature must hold this long before relief fires — a
	// deploy wave or a single reconcile burst must not suspend
	// Flux objects.
	writeStormMinAge = 10 * time.Minute
	// One cluster Event per window — the storm can last hours.
	writeStormEventCooldown = 30 * time.Minute
	// The Flux suspend/restore census re-checks at most this often
	// (idempotent patches — the cooldown exists to keep the sweep
	// cheap, not to gate correctness).
	writeStormReliefCooldown = 15 * time.Minute
	// writeStormMaxSuspends caps the per-pass suspend blast radius —
	// a storm on a big cluster can see hundreds of Ready Flux
	// objects; suspending them all in one sweep is itself a write
	// storm. The remainder waits for the next relief window.
	writeStormMaxSuspends = 10
)

var (
	// apiserver-write-storm-breaker — 1 per top write-offender
	// (client, resource) pair while the storm signature persists.
	apiserverWriteStormGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_apiserver_write_storm",
		Help: "1 while an apiserver write storm is active, per top write-offender client/resource pair — apiserver-write-storm-breaker.",
	}, []string{"client", "resource"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(apiserverWriteStormGauge)
}

// writeStormQueries are the PromQL reads the signature is built
// from: mutating-request rate, write-path p99 latency, and the top
// write talkers that name the offender.
const (
	writeStormRateQuery = `sum(rate(apiserver_request_total{verb=~"PUT|PATCH|POST"}[5m]))`
	writeStormP99Query  = `histogram_quantile(0.99, sum by (le) ` +
		`(rate(apiserver_request_duration_seconds_bucket{verb=~"PUT|PATCH|POST"}[5m])))`
	// Stock kube-apiserver (1.14+) omits the "client" label on
	// apiserver_request_total; Prometheus sum by (client, resource)
	// still preserves "resource" and Go maps empty client to "-".
	writeStormTopQuery = `topk(5, sum by (client, resource) ` +
		`(rate(apiserver_request_total{verb=~"PUT|PATCH|POST"}[5m])))`
)

// run evaluates the write-storm signature: mutating rate above
// writeStormRate AND write p99 above writeStormP99Seconds,
// persisted writeStormMinAge. Past the window it emits the
// offender gauge, fires one deduped Event, and runs the Flux
// suspend pass; on recovery it restores only the objects it
// suspended itself.
func (p *apiserverWriteStormCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	return runAPIServerStormBreaker(ctx, sc, stormBreakerSpec{
		checkName:     CheckNameAPIServerWriteStorm,
		sigQuery1Name: "rate",
		sigQuery1:     writeStormRateQuery,
		sigThreshold1: writeStormRate,
		sigQuery2Name: "p99",
		sigQuery2:     writeStormP99Query,
		sigThreshold2: writeStormP99Seconds,
		topQuery:      writeStormTopQuery,
		topErrLabel:   "write storm top-talker query",
		topLogMsg:     "WARN: write storm top-talker query failed — offenders unnamed",
		eventCooldown: writeStormEventCooldown,
		eventNamePref: "apiserver-write-storm-",
		eventReason:   "APIServerWriteStorm",
		eventFallback: "apiserver write storm: PUT/PATCH/POST rate + write p99 sustained",
		eventOffender: "apiserver write storm: top write offender %s/%s",
		onRecover: func(ctx context.Context, log logr.Logger, now time.Time) {
			if p.suspended || (p.reliefDue && p.reliefScanDue(ctx, now)) {
				if p.restoreSuspendedFlux(ctx, log, now) {
					p.reliefDue = false
					p.suspended = false
					p.reliefCadence.Record(now, probefw.Result{Pass: true})
				}
			}
		},
		onStorm: func(ctx context.Context, log logr.Logger, now time.Time) {
			p.suspendStormFlux(ctx, log, now)
		},
	})
}

func (p *apiserverWriteStormCheck) reliefScanDue(ctx context.Context, now time.Time) bool {
	if p.reliefCadence.Interval == 0 && p.reliefCadence.Cycles == 0 {
		p.reliefCadence.Interval = probefw.HeavyScanInterval
	}
	if p.reliefCadence.StaggerKey == "" {
		p.reliefCadence.StaggerKey = CheckNameAPIServerWriteStorm
	}
	due, _ := p.reliefCadence.DueIn(ctx, now)
	return due
}

// fluxWriteStormExemptNS are the namespaces whose Flux objects the
// breaker never suspends — suspending flux-system would freeze the
// very machinery that could be fixing the storm, node-ops owns the
// self-heal stack itself, and the kube-* core namespaces carry the
// control plane's own GitOps objects (a suspended core Kustomization
// deepens the outage it is meant to relieve).
var fluxWriteStormExemptNS = map[string]bool{
	"flux-system":     true,
	"node-ops":        true,
	"kube-system":     true,
	"kube-public":     true,
	"kube-node-lease": true,
}

// fluxWriteStormObject is one suspendable Flux object.
type fluxWriteStormObject struct {
	gvr  schema.GroupVersionResource
	ns   string
	name string
	obj  *unstructured.Unstructured
}

// suspendStormFlux flips spec.suspend=true on every eligible Flux
// Kustomization/HelmRelease — once per relief cooldown window,
// gated on the shared maintenance mutex (fail closed). Eligible =
// Ready=True (still writing), not already suspended, not stamped
// by a previous run, not in an exempt namespace, and not carrying
// kube.AnnoWriteStormExempt.
func (p *apiserverWriteStormCheck) suspendStormFlux(ctx context.Context,
	log logr.Logger, now time.Time) {

	ck := probefw.SelfHealKey(CheckNameAPIServerWriteStorm, "flux-relief")
	if !p.healEnabled {
		return // detect-only: gauge + event already fired upstream
	}
	if p.Heals.CooledDown(ck, writeStormReliefCooldown, now) {
		return
	}
	targets := p.stormFluxTargets(ctx, log, false)
	if len(targets) == 0 {
		// Nothing eligible — do NOT stamp the relief cooldown: a
		// stamped empty pass would suppress the next storm's real
		// suspend for the whole window.
		return
	}
	proceed, unverifiable := p.HealAllowed(ctx, log, heal.GateOpts{Heals: &p.Heals, Key: ck, Cooldown: writeStormReliefCooldown, Now: now})
	switch {
	case unverifiable:
		p.IncError(ctx)
		return
	case !proceed:
		return
	}
	ksByKey := make(map[string]*fluxWriteStormObject)
	for _, t := range targets {
		if t.gvr.Resource == "kustomizations" {
			ksByKey[t.ns+"/"+t.name] = t
		}
	}
	ancestryDepth := func(t *fluxWriteStormObject) int {
		depth := 0
		seen := map[*fluxWriteStormObject]bool{t: true}
		cur := t
		for {
			parentKS := cur.obj.GetLabels()["kustomize.toolkit.fluxcd.io/name"]
			if parentKS == "" {
				break
			}
			parentNS := cmp.Or(cur.obj.GetLabels()["kustomize.toolkit.fluxcd.io/namespace"], cur.ns)
			parent := ksByKey[parentNS+"/"+parentKS]
			if parent == nil || seen[parent] {
				break
			}
			seen[parent] = true
			depth++
			cur = parent
		}
		return depth
	}
	slices.SortFunc(targets, func(a, b *fluxWriteStormObject) int {
		aIsKS := a.gvr.Resource == "kustomizations"
		bIsKS := b.gvr.Resource == "kustomizations"
		if aIsKS != bIsKS {
			if aIsKS {
				return -1
			}
			return 1
		}
		if d := cmp.Compare(ancestryDepth(a), ancestryDepth(b)); d != 0 {
			return d
		}
		return cmp.Or(
			strings.Compare(a.ns, b.ns),
			strings.Compare(a.gvr.Resource, b.gvr.Resource),
			strings.Compare(a.name, b.name),
		)
	})
	ctx = heal.WithModuleIfUnset(ctx, CheckNameAPIServerWriteStorm)
	suspendedKS := make(map[string]bool)
	patched := 0
	mutatedGVRs := map[schema.GroupVersionResource]struct{}{}
	for _, t := range targets {
		if patched >= writeStormMaxSuspends {
			log.Info("write storm suspend capped for this pass",
				"cap", writeStormMaxSuspends, "remaining", len(targets)-patched)
			break
		}
		if parentKS := t.obj.GetLabels()["kustomize.toolkit.fluxcd.io/name"]; parentKS != "" {
			parentNS := cmp.Or(t.obj.GetLabels()["kustomize.toolkit.fluxcd.io/namespace"], t.ns)
			if suspendedKS[parentNS+"/"+parentKS] {
				log.V(1).Info("write storm suspend: skipping child Flux CR in favor of suspended parent Kustomization",
					"kind", t.gvr.Resource, "object", t.ns+"/"+t.name, "parent", parentNS+"/"+parentKS)
				continue
			}
		}
		fluxKind := strings.TrimSuffix(t.gvr.Resource, "s")
		patch := []byte(fmt.Sprintf(
			`{"spec":{"suspend":true},"metadata":{"annotations":{%q:%q}}}`,
			kube.AnnoWriteStormSuspendedBy,
			now.Format(time.RFC3339)))
		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:       p.CS,
			Obj:      t.obj,
			Action:   "write-storm-suspend",
			Now:      now,
			Policy:   p.Policy,
			FluxKind: fluxKind,
			FluxKey:  CheckNameAPIServerWriteStorm + ":" + fluxKind + "/" + t.ns + "/" + t.name,
		}, func(pctx context.Context) error {
			_, perr := p.Dyn.Resource(t.gvr).Namespace(t.ns).Patch(pctx,
				t.name, types.MergePatchType, patch, metav1.PatchOptions{})
			return perr
		})
		if err != nil {
			if apierrors.IsForbidden(err) {
				log.V(1).Info("write storm flux suspend skipped (403) — stopping suspend loop",
					"kind", t.gvr.Resource, "object", t.ns+"/"+t.name, "error", err)
				break
			}
			p.IncError(ctx)
			log.Error(err, "write storm flux suspend failed",
				"kind", t.gvr.Resource, "object", t.ns+"/"+t.name)
			continue
		}
		if !executed {
			continue
		}
		if t.gvr.Resource == "kustomizations" {
			suspendedKS[t.ns+"/"+t.name] = true
		}
		log.Info("ACTION: suspended flux object for write-storm relief",
			"kind", t.gvr.Resource, "object", t.ns+"/"+t.name)
		kube.RecordAnnoPatch(ctx, t.obj, patch)
		mutatedGVRs[t.gvr] = struct{}{}
		patched++
	}
	if patched > 0 {
		p.Heals.Stamp(ck, now)
		p.suspended = true
		for gvr := range mutatedGVRs {
			p.InvalidateUnstructuredGVR(ctx, gvr)
		}
	} else {
		p.RefundGrant(ctx, now)
	}
}

// restoreSuspendedFlux unsuspends every Flux object carrying the
// check's own AnnoWriteStormSuspendedBy stamp — the storm cleared,
// so the relief window ends. Objects suspended by anyone else (no
// stamp) are left alone by construction. Returns true only when
// the pass completed cleanly — a failed list or patch keeps the
// caller's reliefDue/suspended flags armed so the next sweep
// retries instead of stranding stamped objects suspended forever.
func (p *apiserverWriteStormCheck) restoreSuspendedFlux(ctx context.Context,
	log logr.Logger, now time.Time) bool {

	if !p.healEnabled {
		return true
	}
	targets, allOK := p.stormFluxTargetsChecked(ctx, log, true)
	if len(targets) == 0 {
		return allOK
	}
	proceed, unverifiable := p.HealAllowed(ctx, log, heal.GateOpts{Key: probefw.SelfHealKey(CheckNameAPIServerWriteStorm, "flux-restore"), Now: now, SkipPartitionGuard: true})
	switch {
	case unverifiable:
		p.IncError(ctx)
		return false
	case !proceed:
		return false
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameAPIServerWriteStorm)
	ok := allOK
	restored := 0
	mutatedGVRs := map[schema.GroupVersionResource]struct{}{}
	for _, t := range targets {
		patch := []byte(fmt.Sprintf(
			`{"spec":{"suspend":false},"metadata":{"annotations":{%q:null}}}`,
			kube.AnnoWriteStormSuspendedBy))
		executed, err := heal.PatchObject(ctx, heal.MutationOpts{
			CS:     p.CS,
			Obj:    t.obj,
			Action: "write-storm-restore",
			Now:    now,
			Policy: p.Policy,
		}, func(pctx context.Context) error {
			_, perr := p.Dyn.Resource(t.gvr).Namespace(t.ns).Patch(pctx,
				t.name, types.MergePatchType, patch, metav1.PatchOptions{})
			return perr
		})
		if err != nil {
			if apierrors.IsForbidden(err) {
				log.V(1).Info("write storm flux restore skipped (403) — stopping restore loop",
					"kind", t.gvr.Resource, "object", t.ns+"/"+t.name, "error", err)
				break
			}
			p.IncError(ctx)
			log.Error(err, "write storm flux restore failed",
				"kind", t.gvr.Resource, "object", t.ns+"/"+t.name)
			ok = false
			continue
		}
		if !executed {
			ok = false
			continue
		}
		log.Info("ACTION: restored flux object after write-storm relief",
			"kind", t.gvr.Resource, "object", t.ns+"/"+t.name)
		kube.RecordAnnoPatch(ctx, t.obj, patch)
		mutatedGVRs[t.gvr] = struct{}{}
		restored++
	}
	if restored == 0 {
		p.RefundGrant(ctx, now)
	}
	for gvr := range mutatedGVRs {
		p.InvalidateUnstructuredGVR(ctx, gvr)
	}
	return ok
}

// stormFluxTargets collects the Flux objects the breaker may act on.
func (p *apiserverWriteStormCheck) stormFluxTargets(ctx context.Context,
	log logr.Logger, stampedOnly bool) []*fluxWriteStormObject {
	out, allOK := p.stormFluxTargetsChecked(ctx, log, stampedOnly)
	if stampedOnly && !allOK && len(out) == 0 {
		return nil
	}
	return out
}

func (p *apiserverWriteStormCheck) stormFluxTargetsChecked(ctx context.Context,
	log logr.Logger, stampedOnly bool) ([]*fluxWriteStormObject, bool) {

	out := make([]*fluxWriteStormObject, 0)
	var gvrs []schema.GroupVersionResource
	gvrs = append(gvrs, k8smeta.GVRFluxKustomization)
	if _, hrGVR, err := p.AllUnstructuredFirst(ctx, k8smeta.HelmReleaseGVRs); err == nil {
		gvrs = append(gvrs, hrGVR)
	} else if !kube.IsCRDAbsent(err) {
		gvrs = append(gvrs, k8smeta.GVRHelmReleaseV2)
	}
	allOK := true
	for _, gvr := range gvrs {
		objs, err := p.AllUnstructured(ctx, gvr)
		if kube.IsCRDAbsent(err) {
			continue // this Flux kind not installed — nothing to do
		}
		if err != nil {
			if apierrors.IsForbidden(err) {
				log.V(1).Info("write storm flux census skipped (403)",
					"kind", gvr.Resource, "error", err)
				continue
			}
			p.IncError(ctx)
			log.Info("WARN: write storm flux census failed",
				"kind", gvr.Resource, "error", err)
			allOK = false
			continue
		}
		for i := range objs {
			o := &objs[i]
			if fluxWriteStormExemptNS[o.GetNamespace()] {
				continue
			}
			stamp := kube.EffectiveAnno(ctx, o, kube.AnnoWriteStormSuspendedBy)
			if stampedOnly {
				if stamp != "" {
					out = append(out, &fluxWriteStormObject{
						gvr: gvr, ns: o.GetNamespace(), name: o.GetName(), obj: o})
				}
				continue
			}
			if stamp != "" {
				continue // already suspended by a previous storm
			}
			if suspended, _ := k8smeta.NestedBool(o.Object, "spec", "suspend"); suspended {
				continue
			}
			// Truthiness, not presence: an explicit "false" opts the
			// object back IN (the same spelling apiserver_relist_storm
			// uses). Treating any value as exempt lets a single
			// stray annotation silently disable storm relief.
			if strings.EqualFold(
				strings.TrimSpace(kube.EffectiveAnno(ctx, o, kube.AnnoWriteStormExempt)),
				"true") {
				continue
			}
			// Only suspend objects still Ready — a Ready=False
			// object is not writing; suspending it buys nothing
			// and deepens the outage it is already reporting.
			cond, ok := k8smeta.ConditionOf(o.Object, "Ready")
			if !ok || cond.Status != "True" {
				continue
			}
			out = append(out, &fluxWriteStormObject{
				gvr: gvr, ns: o.GetNamespace(), name: o.GetName(), obj: o})
		}
	}
	return out, allOK
}
