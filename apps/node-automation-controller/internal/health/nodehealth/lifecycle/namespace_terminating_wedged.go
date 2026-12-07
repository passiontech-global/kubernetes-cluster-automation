// namespace_terminating_wedged.go — the
// namespace-terminating-wedged check (namespace-terminating-wedged): Namespaces stuck
// Terminating past the threshold with their content/finalizers
// conditions, plus a throttled dead-owner finalizer sweep on CRs
// whose controller workload no longer exists.
package lifecycle

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

// namespaceTerminatingWedgedCheck is the namespace-terminating-wedged
// watchdog with the finalizer sweep.
type namespaceTerminatingWedgedCheck struct {
	*probefw.Deps

	// emitted is the emitted-gauge ledger — a tuple that stops
	// being reported gets DeleteLabelValues'd rather than leaking a
	// stale 1 (zero value usable; the serial sweep needs no lock).
	emitted           state.GaugeLedger[string]
	emptyScanCooldown state.CooldownSet
}

// newNamespaceTerminatingWedgedCheck builds the namespace-terminating-wedged check — its
// only state is the emitted-gauge ledger; sweep cooldowns ride the
// shared Deps.Heals set.
func NewNamespaceTerminatingWedgedCheck(d *probefw.Deps) probefw.Check {
	return &namespaceTerminatingWedgedCheck{Deps: d}
}

const (
	CheckNameNamespaceWedged = "namespace-terminating-wedged"

	// namespace-terminating-wedged — namespace-terminating-wedged knobs.
	nsTerminatingMinAge          = 20 * time.Minute
	nsFinalizerSweepCooldown     = 30 * time.Minute
	nsFinalizerEmptyScanCooldown = 15 * time.Minute
	nsFinalizerMaxStrips         = 20
)

var (
	// namespace-terminating-wedged — namespace stuck Terminating.
	namespaceTerminatingWedgedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_namespace_terminating_wedged",
		Help: "1 while the Namespace has been Terminating past the wedge threshold — namespace-terminating-wedged.",
	}, []string{"namespace"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		namespaceTerminatingWedgedGauge)
}

// checkNamespaceTerminatingWedged flags Namespaces stuck in
// Terminating >20m and reports their drain-blocking conditions
// (NamespaceContentRemaining / NamespaceFinalizersRemaining) plus
// spec.finalizers — the diagnostic payload for "what is holding
// this namespace". Once per namespace per 30m it also runs the
// conservative dead-owner finalizer sweep: CRs in the namespace
// whose controller ownerRef resolves to a workload that no longer
// exists get their non-protected finalizers stripped.
func (p *namespaceTerminatingWedgedCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := p.Now()
	p.emptyScanCooldown.PruneExpired(now, nsFinalizerEmptyScanCooldown)
	if p.Policy != nil {
		ctx = heal.WithPolicy(ctx, p.Policy)
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameNamespaceWedged)
	nss, err := p.AllNamespaces(ctx)
	if err != nil {
		return probefw.Result{Infra: fmt.Errorf("list namespaces: %w", err)}
	}
	var rep probefw.SweepReport
	var discCache nsDiscoveryCache
	for i := range nss {
		ns := &nss[i]
		if ns.DeletionTimestamp == nil ||
			now.Sub(ns.DeletionTimestamp.Time) < nsTerminatingMinAge {
			continue
		}
		stuckDomains := p.nsFinalizerSweep(ctx, log, ns, now, &discCache)
		diag := nsStuckDiagnostic(ns, now)
		if orphaned := p.attributeOrphanedOperators(ctx, log, ns, stuckDomains); len(orphaned) > 0 {
			diag += " orphaned_operator=" + strings.Join(orphaned, ",")
		}
		rep.Emit(namespaceTerminatingWedgedGauge, ns.Name,
			[]string{ns.Name}, diag)
	}
	return rep.Result(&p.emitted, namespaceTerminatingWedgedGauge.DeleteLabelValues,
		"namespaces wedged Terminating >"+nsTerminatingMinAge.String()+": ", " | ")
}

// nsStuckDiagnostic renders one wedged namespace's blocking state
// for the check's why string.
func nsStuckDiagnostic(ns *corev1.Namespace, now time.Time) string {
	var conds []string
	for _, c := range ns.Status.Conditions {
		conds = append(conds, fmt.Sprintf("%s=%s", c.Type, c.Status))
	}
	var fins []string
	for _, f := range ns.Spec.Finalizers {
		fins = append(fins, string(f))
	}
	return fmt.Sprintf("%s(terminatingFor=%s,conditions=[%s],finalizers=[%s])",
		ns.Name, now.Sub(ns.DeletionTimestamp.Time).Truncate(time.Minute),
		strings.Join(conds, ","), strings.Join(fins, ","))
}

// protectedFinalizer lists finalizer values the dead-owner
// sweep must NEVER strip: the foreground-deletion propagation
// marker, every in-tree kubernetes.io/* finalizer (pvc-protection,
// pv-protection, service-protection, ... — each has its own
// controller contract), the CSI external-attacher finalizer
// family the volumeattachment-cleaner owns, and the known
// third-party finalizer families (snapshot controller, fluxcd
// tooling, argo controllers, velero) whose writers are usually
// still alive even when THIS object's workload controller is
// gone — stripping one silently orphans its external cleanup,
// and a wedged namespace is recoverable while orphaned cleanup
// is not.
func protectedFinalizer(f string) bool {
	if f == "foregroundDeletion" {
		return true
	}
	for _, fam := range []string{
		"kubernetes.io/",
		"external-attacher/",
		"snapshot.storage.kubernetes.io/",
		"velero.io/",
	} {
		if strings.HasPrefix(f, fam) {
			return true
		}
	}
	// Subdomain families — *.fluxcd.io/* and *.argoproj.io/* cover
	// every kustomize/helm/source/notification toolkit and argo
	// controller finalizer; match the domain suffix instead of
	// enumerating subdomains.
	if d, ok := finalizerDomain(f); ok {
		return strings.HasSuffix(d, ".fluxcd.io") || d == "fluxcd.io" ||
			strings.HasSuffix(d, ".argoproj.io") || d == "argoproj.io"
	}
	return false
}

// finalizerDomain splits the domain half off a finalizer value —
// "kustomize.toolkit.fluxcd.io" of
// "kustomize.toolkit.fluxcd.io/finalizer". A value with no "/"
// has no domain half.
func finalizerDomain(f string) (string, bool) {
	i := strings.Index(f, "/")
	if i <= 0 {
		return "", false
	}
	return f[:i], true
}

// finalizerAttributedToOwner reports whether a non-protected
// finalizer value can be positively pinned on the object's controller
// owner — the conventional "<controller-name>.<domain>/cleanup"
// shape, where the domain's leading label is the controller's name
// ("node-maintenance-operator.medik8s.io/finalizer" written by the
// node-maintenance-operator Deployment). A finalizer that cannot be
// pinned that way stays: only the dead owner's own cleanup marker is
// provably safe to strip, everything else may belong to a different,
// still-alive controller.
func finalizerAttributedToOwner(f string, obj metav1.Object) bool {

	ref := metav1.GetControllerOf(obj)
	if ref == nil || ref.Name == "" {
		return false
	}
	d, ok := finalizerDomain(f)
	if !ok {
		return false
	}
	name := strings.ToLower(ref.Name)
	return d == name || strings.HasPrefix(d, name+".")
}

type nsDiscoveryCache struct {
	loaded bool
	lists  []*metav1.APIResourceList
	err    error
}

// nsFinalizerSweep enumerates namespaced resources in a wedged
// namespace via discovery and strips strippable finalizers from
// terminating CRs whose controller owner no longer exists. Throttled
// per namespace; a discovery failure skips the sweep (detection
// already FAILed the check).
func (p *namespaceTerminatingWedgedCheck) nsFinalizerSweep(ctx context.Context,
	log logr.Logger, ns *corev1.Namespace, now time.Time, discCache *nsDiscoveryCache) []string {

	if p.Dyn == nil || ns == nil {
		return nil
	}
	nsName := ns.Name
	ck := probefw.SelfHealKey(CheckNameNamespaceWedged, "finalsweep/"+nsName)
	if p.Heals.CooledDown(ck, nsFinalizerSweepCooldown, now) ||
		p.emptyScanCooldown.CooledDown(nsName, nsFinalizerEmptyScanCooldown, now) {
		return nil
	}
	// Finalizer stripping is a live-object mutation — it rides the
	// same maintenance mutex + heal budget every destructive sweep
	// does (fail closed: unverifiable counts as held).
	proceed, unverifiable := p.HealAllowed(ctx, log, heal.GateOpts{Heals: &p.Heals, Key: ck, Cooldown: nsFinalizerSweepCooldown, Now: now})
	if unverifiable {
		p.IncError(ctx)
		return nil
	}
	if !proceed {
		return nil
	}
	ctx = heal.WithModuleIfUnset(ctx, CheckNameNamespaceWedged)
	if discCache == nil {
		discCache = &nsDiscoveryCache{}
	}
	firstLoad := !discCache.loaded
	if firstLoad {
		discCache.lists, discCache.err = p.CS.Discovery().ServerPreferredResources()
		discCache.loaded = true
	}
	lists, err := discCache.lists, discCache.err
	if err != nil {
		// ServerPreferredResources returns the resolved group lists
		// AND *discovery.ErrGroupDiscoveryFailed when even one
		// aggregated APIService is down — commonly the APIService
		// living in THIS terminating namespace, i.e. exactly when
		// the sweep is needed. Proceeding with the returned lists
		// loses only the broken group; aborting paralyzes the whole
		// sweep behind an unrelated backend's outage.
		var groupErr *discovery.ErrGroupDiscoveryFailed
		if !errors.As(err, &groupErr) || len(lists) == 0 {
			ctx = heal.WithModuleIfUnset(ctx, CheckNameNamespaceWedged)
			p.RefundGrant(ctx, now)
			log.Info("WARN: namespace finalizer sweep — discovery failed, skipping",
				"namespace", nsName, "error", err)
			return nil
		}
		if firstLoad {
			p.IncError(ctx)
		}
		log.Info("WARN: partial discovery failure — sweeping the resolved groups",
			"namespace", nsName, "error", err)
	}
	lists = filterListsByNamespaceConditions(ns, lists)
	stripped := 0
	// attempted tracks whether a patch was actually SENT, not whether
	// it landed. heal.RefundGrant's contract (see platform/heal/budget)
	// is refund only when the pass delivered nothing AND attempted
	// nothing — an attempted write that 409/404'd or failed is still
	// a spent token, not a free retry.
	attempted := false
	hadListErr := false
	stuckDomainSet := map[string]bool{}
	for _, rl := range lists {
		if rl == nil {
			continue
		}
		gv, err := schema.ParseGroupVersion(rl.GroupVersion)
		if err != nil {
			continue
		}
		for _, r := range rl.APIResources {
			if !r.Namespaced || strings.Contains(r.Name, "/") {
				continue // cluster-scoped or subresource
			}
			// The sweep lists objects and merge-patches their
			// finalizers — a resource that cannot do BOTH (e.g.
			// watch-only aggregated APIs) can only error per item.
			if !slices.Contains(r.Verbs, "list") ||
				!slices.Contains(r.Verbs, "patch") {
				continue
			}
			gvr := schema.GroupVersionResource{
				Group: gv.Group, Version: gv.Version, Resource: r.Name}
			// Namespace-scoped METADATA LIST, not a full-object list:
			// this sweep only reads ObjectMeta (deletion timestamp,
			// finalizers, ownerRefs, RV) — the full spec/status of
			// ~100-200 GVRs across every namespace was the heap spike
			// behind the 256Mi OOM incident. ListPartialOrFallback
			// prefers the metadata client and paginates to completion;
			// nil-client / 406 / unregistered-scheme fall back to the
			// typed or dynamic client, never on a real API failure.
			items, lerr := k8smeta.ListPartialOrFallback(ctx,
				p.Meta, p.CS, p.Dyn, gvr, nsName,
				metav1.ListOptions{
					Limit:           kube.DefaultListPageSize,
					ResourceVersion: "0",
				})
			if lerr != nil {
				// Forbidden (RBAC pending), NotFound/NoMatch
				// (resource gone mid-sweep) are expected skips —
				// everything else is a real list failure the sweep
				// must not swallow into a silent "nothing to strip".
				if apierrors.IsForbidden(lerr) ||
					apierrors.IsNotFound(lerr) ||
					meta.IsNoMatchError(lerr) {
					continue
				}
				hadListErr = true
				p.IncError(ctx)
				log.Info("WARN: namespace finalizer sweep — resource list failed",
					"namespace", nsName, "gvr", gvr.String(), "error", lerr)
				continue
			}
			for i := range items {
				obj := &items[i]
				if obj.GetDeletionTimestamp() == nil ||
					len(obj.GetFinalizers()) == 0 {
					continue
				}
				didStrip, didAttempt := p.maybeStripFinalizers(ctx, log, gvr, obj)
				if didAttempt {
					attempted = true
				}
				if !didStrip {
					for _, fin := range obj.GetFinalizers() {
						if d, ok := finalizerDomain(fin); ok && !isCoreFinalizerDomain(d) {
							stuckDomainSet[d] = true
						}
					}
					if gv.Group != "" {
						stuckDomainSet[gv.Group] = true
					}
					continue
				}
				stripped++
				if stripped >= nsFinalizerMaxStrips {
					p.Heals.Stamp(ck, now)
					log.Info("namespace finalizer sweep — strip cap reached",
						"namespace", nsName, "stripped", stripped)
					return slices.Sorted(maps.Keys(stuckDomainSet))
				}
			}
		}
	}
	// Cooldown stamps ONLY on delivered strips: a sweep that found
	// nothing strippable must re-run next cycle — newly-wedged CRs
	// appearing inside a blind 30m window would otherwise wait out
	// the whole cooldown before the sweep looks again. The grant
	// follows the same split, with the attempted bit distinguishing
	// "nothing to do" from "tried and failed": only the former gets
	// a refund; a 409/404 race or a real patch failure spent it.
	if stripped > 0 {
		p.Heals.Stamp(ck, now)
		log.Info("namespace finalizer sweep done",
			"namespace", nsName, "stripped", stripped)
	} else if !attempted {
		p.RefundGrant(ctx, now)
		if !hadListErr {
			p.emptyScanCooldown.Stamp(nsName, now)
		}
	}
	return slices.Sorted(maps.Keys(stuckDomainSet))
}

type nsConditionHint struct {
	group    string
	resource string
	hasGroup bool
}

// filterListsByNamespaceConditions narrows ServerPreferredResources discovery
// lists using NamespaceContentRemaining / NamespaceFinalizersRemaining condition
// messages when present so empty/unrelated GVRs (100-250/ns) are skipped.
// Fails open to the full list whenever conditions are missing, indicate
// discovery/content failure, or parse/match nothing.
func filterListsByNamespaceConditions(ns *corev1.Namespace, lists []*metav1.APIResourceList) []*metav1.APIResourceList {
	if ns == nil || len(lists) == 0 {
		return lists
	}
	var hints []nsConditionHint
	for _, c := range ns.Status.Conditions {
		if c.Status != corev1.ConditionTrue {
			continue
		}
		switch c.Type {
		case corev1.NamespaceDeletionContentFailure,
			corev1.NamespaceDeletionDiscoveryFailure,
			corev1.NamespaceDeletionGVParsingFailure:
			return lists
		case corev1.NamespaceContentRemaining:
			hints = append(hints, parseNamespaceContentRemainingHints(c.Message)...)
		case corev1.NamespaceFinalizersRemaining:
			hints = append(hints, parseNamespaceFinalizersRemainingHints(c.Message)...)
		}
	}
	if len(hints) == 0 {
		return lists
	}
	var filtered []*metav1.APIResourceList
	for _, rl := range lists {
		if rl == nil {
			continue
		}
		gv, err := schema.ParseGroupVersion(rl.GroupVersion)
		if err != nil {
			continue
		}
		var matched []metav1.APIResource
		for _, r := range rl.APIResources {
			if hintsMatchAPIResource(hints, gv.Group, r.Name) {
				matched = append(matched, r)
			}
		}
		if len(matched) > 0 {
			cp := *rl
			cp.APIResources = matched
			filtered = append(filtered, &cp)
		}
	}
	if len(filtered) == 0 {
		return lists
	}
	return filtered
}

func parseNamespaceContentRemainingHints(msg string) []nsConditionHint {
	idx := strings.Index(msg, ":")
	if idx < 0 {
		return nil
	}
	body := msg[idx+1:]
	var hints []nsConditionHint
	for _, part := range strings.Split(body, ",") {
		part = strings.TrimSpace(part)
		if before, ok := strings.CutSuffix(part, " resource instances"); ok {
			part = strings.TrimSpace(before)
		} else if before, ok := strings.CutSuffix(part, " resource instance"); ok {
			part = strings.TrimSpace(before)
		}
		if hasIdx := strings.Index(part, " has "); hasIdx > 0 {
			token := strings.TrimSpace(part[:hasIdx])
			if h, ok := parseGroupResourceToken(token); ok {
				hints = append(hints, h)
			}
		}
	}
	return hints
}

func parseNamespaceFinalizersRemainingHints(msg string) []nsConditionHint {
	idx := strings.Index(msg, ":")
	if idx < 0 {
		return nil
	}
	// NamespaceFinalizersRemaining lists finalizer tokens like
	// "<domain>/finalizer in 2 resource instances" without resource plurals,
	// unless structured resource.group tokens are present. Return any exact
	// "has <N>" tokens if present; finalizer-only messages yield nil so we fail open.
	return parseNamespaceContentRemainingHints(msg)
}

func parseGroupResourceToken(token string) (nsConditionHint, bool) {
	token = strings.TrimSpace(token)
	if token == "" || strings.ContainsAny(token, " /") {
		return nsConditionHint{}, false
	}
	res, grp, hasDot := strings.Cut(token, ".")
	if res == "" {
		return nsConditionHint{}, false
	}
	if !hasDot {
		return nsConditionHint{resource: res}, true
	}
	return nsConditionHint{resource: res, group: grp, hasGroup: true}, true
}

func hintsMatchAPIResource(hints []nsConditionHint, group, resource string) bool {
	for _, h := range hints {
		if h.resource != resource {
			continue
		}
		if !h.hasGroup || h.group == group {
			return true
		}
	}
	return false
}

// maybeStripFinalizers removes strippable finalizers from one
// terminating object — only when its controller ownerRef resolves to
// a workload that provably no longer exists, and only finalizers
// positively attributable to that dead owner: protected families and
// finalizers whose writer cannot be pinned on the dead owner are
// kept (their writers are usually different, still-alive controllers
// whose external cleanup must not be orphaned).
//
// Returns (stripped, attempted): attempted becomes true as soon as a
// patch is sent, so the sweep can refund its gate grant only when
// nothing was even tried. obj is the metadata-only projection from
// the sweep's LIST — every field read here lives in ObjectMeta.
func (p *namespaceTerminatingWedgedCheck) maybeStripFinalizers(ctx context.Context,
	log logr.Logger, gvr schema.GroupVersionResource,
	obj metav1.Object) (stripped, attempted bool) {

	var keep []string
	var strip []string
	for _, f := range obj.GetFinalizers() {
		switch {
		case protectedFinalizer(f):
			keep = append(keep, f)
		case finalizerAttributedToOwner(f, obj):
			strip = append(strip, f)
		default:
			// Neither protected nor positively attributable to the
			// proven-dead owner — keep. When in doubt, do NOT strip.
			keep = append(keep, f)
		}
	}
	if len(strip) == 0 || !p.ownerGone(ctx, obj) {
		return false, false
	}
	var fin any
	if len(keep) > 0 {
		fin = keep
	}
	payload, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"resourceVersion": obj.GetResourceVersion(),
			"finalizers":      fin,
		},
	})
	if err != nil {
		return false, false
	}
	var rawErr error
	ctx = heal.WithModuleIfUnset(ctx, CheckNameNamespaceWedged)
	executed, perr := heal.PatchObject(ctx, heal.MutationOpts{
		CS:     p.CS,
		Obj:    obj,
		Action: "strip-dead-owner-finalizer",
		Now:    p.Now(),
		Policy: p.Policy,
	}, func(pctx context.Context) error {
		// Past this point a mutation IS attempted — the heal budget's
		// token is spent whether or not the apiserver accepts the patch.
		attempted = true
		_, rawErr = p.Dyn.Resource(gvr).Namespace(obj.GetNamespace()).Patch(pctx,
			obj.GetName(), types.MergePatchType, payload, metav1.PatchOptions{})
		return rawErr
	})
	if !executed {
		switch {
		case apierrors.IsNotFound(rawErr):
			// The object finished deleting between LIST and PATCH:
			// the wedged finalizer is already gone, nothing to do.
			log.Info("finalizer strip skipped — object already deleted",
				"gvr", gvr.String(), "object", obj.GetNamespace()+"/"+obj.GetName())
		case apierrors.IsConflict(rawErr):
			// Another controller wrote the object between LIST and
			// PATCH. Expected race; the next sweep re-reads its RV.
			log.Info("finalizer strip skipped — object changed mid-sweep",
				"gvr", gvr.String(), "object", obj.GetNamespace()+"/"+obj.GetName())
		case apierrors.IsForbidden(rawErr):
			// Expected until the RBAC rollout grants patch on the CR —
			// not an apiserver failure or an actionable mutation; report
			// attempted=false so if every strip fails with 403 the sweep
			// refunds its fleet heal grant.
			log.Info("WARN: finalizer strip forbidden (RBAC pending)",
				"gvr", gvr.String(), "object", obj.GetNamespace()+"/"+obj.GetName())
			return false, false
		case perr != nil:
			p.IncError(ctx)
			log.Error(perr, "finalizer strip failed",
				"gvr", gvr.String(), "object", obj.GetNamespace()+"/"+obj.GetName())
		}
		return false, attempted
	}
	log.Info("PATCH-FINALIZERS: dead-owner CR in terminating namespace — stripped finalizers",
		"gvr", gvr.String(), "object", obj.GetNamespace()+"/"+obj.GetName(),
		"stripped", strip, "kept", keep)
	return true, attempted
}

// ownerGone reports whether the object's controller ownerRef
// points at a workload that no longer exists — the "dead operator"
// proof required before stripping. Unknown kinds and lookup errors
// fail closed (owner presumed alive): OwnerGone's `resolved` bit
// tells "exists" apart from "unresolvable" so the
// ReplicaSet→Deployment chain can still run.
func (p *namespaceTerminatingWedgedCheck) ownerGone(ctx context.Context,
	obj metav1.Object) bool {

	ref := metav1.GetControllerOf(obj)
	gone, resolved := p.OwnerGone(ctx, obj.GetNamespace(), ref,
		"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob")
	// A nil ref resolves (gone=false): "no owner" is not a dead
	// owner — and the RS chain needs ref non-nil below.
	if gone || !resolved || ref == nil || ref.Kind != "ReplicaSet" {
		return gone
	}
	// Owner ReplicaSet exists — except a ReplicaSet whose own
	// Deployment is gone: the RS is GC-pending garbage, so its
	// finalizers are just as dead.
	ns := obj.GetNamespace()
	var rs metav1.Object
	if hit, lerr := p.ReplicaSet(ctx, ns, ref.Name); lerr == nil && hit != nil {
		rs = hit
	}
	if rs == nil {
		fetched, err := p.CS.AppsV1().ReplicaSets(ns).Get(ctx, ref.Name, metav1.GetOptions{})
		if err != nil {
			return false
		}
		rs = fetched
	}
	if dref := metav1.GetControllerOf(rs); dref != nil {
		switch dref.Kind {
		case "Deployment":
			gone, _ := p.OwnerGone(ctx, ns, dref, "Deployment")
			return gone
		case "Rollout":
			// argo-rollout-gates — a Rollout-owned ReplicaSet whose argoproj.io
			// Rollout is gone is the same GC-pending garbage shape;
			// the typed clientset has no argoproj.io access, so the
			// existence check rides the dynamic client (any error
			// other than NotFound fails closed: owner presumed alive).
			// A same-name Rollout with a different UID is a different
			// incarnation — the referenced one IS gone (the
			// OwnerGone UID-match contract, applied to the dynamic
			// read the typed whitelist cannot reach).
			o, err := p.Unstructured(ctx, k8smeta.GVRArgoRollout, ns, dref.Name)
			switch {
			case err != nil:
				return false
			case o == nil:
				// Absent from the per-sweep GVR census — the same
				// NotFound answer the direct GET used to give.
				return true
			}
			if dref.UID != "" && o.GetUID() != "" && o.GetUID() != dref.UID {
				return true
			}
			return false
		}
	}
	return false
}
