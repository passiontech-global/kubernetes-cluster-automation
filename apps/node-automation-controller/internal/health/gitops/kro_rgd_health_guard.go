// kro_rgd_health_guard.go — W20-2 presence-gated, strictly observe-only health
// guard for KRO (kro.run) ResourceGraphDefinitions and their dynamically
// generated custom resource instances.
//
// Detects:
//   - ResourceGraphDefinition (kro.run/v1 with v1alpha1 fallback) whose
//     status.state != "Active" or Ready=False sustained >=10m (including CEL
//     expression / DAG cycle errors).
//   - On HeavyCadence: dynamically discovers each active RGD's generated GVR
//     from spec.schema.{group,apiVersion,kind} (resolved via AllCRDs with
//     bounded RGDs/instances per sweep, 403-graceful) and flags generated
//     instances stuck Ready=False >=15m.
//   - Optional PromQL on KRO controller_runtime_reconcile_errors_total and
//     workqueue_depth (degrades gracefully if Prometheus is unavailable).
//
// Strictly observe-only: emits node_automation_kro_rgd_unhealthy{kind,
// namespace,name,reason}, Kubernetes Warning Events, and non-blocking
// heal.Escalate alerts. Completely dormant when KRO CRDs are absent.
package gitops

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// CheckNameKRORGDHealthGuard is the registry check name for
	// kro-rgd-health-guard.
	CheckNameKRORGDHealthGuard = "kro-rgd-health-guard"

	kroRGDUnhealthyMinAge      = 10 * time.Minute
	kroInstanceUnhealthyMinAge = 15 * time.Minute
	kroEventCooldown           = 30 * time.Minute
	kroMaxEventsPerSweep       = 20
	kroMaxRGDsPerSweep         = 50
	kroMaxInstancesPerRGD      = 200

	kroReasonRGDInactive     = "rgd_inactive"
	kroReasonRGDNotReady     = "rgd_not_ready"
	kroReasonCELOrDAGError   = "cel_or_dag_error"
	kroReasonInstNotReady    = "instance_not_ready"
	kroReasonInstCELError    = "instance_cel_error"
	kroReasonReconcileErrors = "reconcile_errors"
	kroReasonWorkqueueDepth  = "workqueue_backlog"

	kroPromReconcileErrQuery = `sum by (controller) (increase(controller_runtime_reconcile_errors_total{pod=~"kro(-.*)?$"}[15m])) > 5`
	kroPromWorkqueueQuery    = `max by (name) (workqueue_depth{pod=~"kro(-.*)?$"}) > 50`
)

type kroInstanceFinding struct {
	gvr        schema.GroupVersionResource
	kind       string
	namespace  string
	name       string
	reason     string
	detail     string
	apiVersion string
	uid        string
}

type kroRGDHealthGuardCheck struct {
	*probefw.Deps

	firstSeen         state.FirstSeenLedger
	instanceFirstSeen state.FirstSeenLedger
	heavyCadence      probefw.HeavyCadence
	lastInstances     []kroInstanceFinding
	rgdCursor         int
	instCursors       map[schema.GroupVersionResource]int
	lastResolvedGVRs  map[string]schema.GroupVersionResource
}

// NewKRORGDHealthGuardCheck builds the presence-gated, strictly observe-only
// kro-rgd-health-guard check.
func NewKRORGDHealthGuardCheck(d *probefw.Deps) probefw.Check {
	c := &kroRGDHealthGuardCheck{
		Deps: d,
		heavyCadence: probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameKRORGDHealthGuard,
		},
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameKRORGDHealthGuard,
		Gauge:         metrics.KRORGDUnhealthy,
		WhyPrefix:     "kro rgd unhealthy: ",
		JoinSep:       ", ",
		EventCooldown: kroEventCooldown,
		EventMaxSweep: kroMaxEventsPerSweep,
		Run:           c.run,
	})
}

func (c *kroRGDHealthGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	if r := c.RequireDyn("kro rgd health guard"); r != nil {
		return *r
	}
	log, now := sc.Log, sc.Now

	rgds, activeGVR, err := c.listKRORGDs(ctx)
	switch {
	case kube.IsCRDAbsent(err):
		c.firstSeen.Prune(func(string) bool { return false })
		c.instanceFirstSeen.Prune(func(string) bool { return false })
		c.heavyCadence.Reset()
		c.lastInstances = nil
		c.rgdCursor = 0
		c.instCursors = nil
		c.lastResolvedGVRs = nil
		return sc.Finish()
	case apierrors.IsForbidden(err):
		log.V(1).Info("kro resourcegraphdefinitions list skipped (403)", "error", err)
		sc.Report.CarryLedger(sc.Check.Emitted(), "rgd list forbidden (403)")
		return sc.Finish()
	case err != nil:
		sc.Report.CarryLedger(sc.Check.Emitted(), "rgd list error")
		return probefw.Result{Infra: fmt.Errorf("list kro resourcegraphdefinitions: %w", err)}
	}

	sortedRGDs := make([]*unstructured.Unstructured, 0, len(rgds))
	for i := range rgds {
		sortedRGDs = append(sortedRGDs, &rgds[i])
	}
	slices.SortFunc(sortedRGDs, func(a, b *unstructured.Unstructured) int {
		return cmp.Compare(a.GetName(), b.GetName())
	})

	liveFirstSeen := map[string]bool{}
	var activeRGDs []*unstructured.Unstructured
	for _, rgd := range sortedRGDs {
		if rgd.GetDeletionTimestamp() != nil {
			continue
		}
		rgdState, _ := k8smeta.NestedString(rgd.Object, "status", "state")
		readyCond, hasReady := k8smeta.ConditionOf(rgd.Object, "Ready")
		unhealthy := !strings.EqualFold(rgdState, "Active") || (hasReady && readyCond.Status == "False")
		if !unhealthy {
			activeRGDs = append(activeRGDs, rgd)
			continue
		}

		reason := kroClassifyRGDReason(rgdState, readyCond, hasReady)
		ns := rgd.GetNamespace()
		if ns == "" {
			ns = "-"
		}
		fsKey := "rgd/" + rgd.GetName() + "/" + reason
		var since time.Time
		if hasReady && readyCond.Status == "False" {
			since = readyCond.LastTransitionTime
		}
		if probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, kroRGDUnhealthyMinAge, liveFirstSeen, log) {
			detail := fmt.Sprintf("ResourceGraphDefinition/%s %s (state=%q ready=%q msg=%q)",
				rgd.GetName(), reason, rgdState, readyCond.Status, kroTruncate(readyCond.Message, 140))
			key := "ResourceGraphDefinition/" + ns + "/" + rgd.GetName() + "/" + reason
			sc.Emit(key, []string{"ResourceGraphDefinition", ns, rgd.GetName(), reason}, detail)
			c.emitWarningAndEscalate(ctx, sc, corev1.ObjectReference{
				APIVersion: activeGVR.GroupVersion().String(),
				Kind:       "ResourceGraphDefinition",
				Namespace:  rgd.GetNamespace(),
				Name:       rgd.GetName(),
				UID:        rgd.GetUID(),
			}, "KRORGDUnhealthy", "warning", key, detail,
				"Inspect ResourceGraphDefinition status conditions and CEL expressions/resource DAG for validation or deadlock errors.")
		}
	}
	c.firstSeen.Prune(func(k string) bool { return liveFirstSeen[k] })

	// HeavyCadence: dynamically discover generated GVRs for active RGDs and
	// audit generated instances stuck Ready=False >=15m. Incomplete scans
	// keep prior findings/first-seen state for failed GVRs and retry on the
	// next sweep without advancing heavyCadence.
	if len(activeRGDs) == 0 {
		c.instanceFirstSeen.Prune(func(string) bool { return false })
		c.lastInstances = nil
		c.rgdCursor = 0
		c.instCursors = nil
		c.lastResolvedGVRs = nil
	} else if due, _ := c.heavyCadence.DueIn(ctx, now); due {
		findings, complete := c.scanActiveRGDInstances(ctx, sc, activeRGDs)
		c.lastInstances = findings
		if complete {
			c.heavyCadence.Record(now, probefw.Result{Pass: true})
		}
	}
	for _, f := range c.lastInstances {
		ns := f.namespace
		if ns == "" {
			ns = "-"
		}
		key := f.kind + "/" + ns + "/" + f.name + "/" + f.reason
		sc.Emit(key, []string{f.kind, ns, f.name, f.reason}, f.detail)
		c.emitWarningAndEscalate(ctx, sc, corev1.ObjectReference{
			APIVersion: f.apiVersion,
			Kind:       f.kind,
			Namespace:  f.namespace,
			Name:       f.name,
			UID:        types.UID(f.uid),
		}, "KROInstanceUnhealthy", "warning", key, f.detail,
			"Inspect the generated KRO instance status conditions and kro controller logs for reconcile or CEL evaluation deadlocks.")
	}

	// Optional PromQL audit on KRO controller reconcile errors and workqueue depth
	// (presence-gated on at least one RGD existing).
	if len(sortedRGDs) > 0 {
		c.scanKROPromSignals(ctx, sc)
	}

	return sc.Finish()
}

func (c *kroRGDHealthGuardCheck) listKRORGDs(ctx context.Context) ([]unstructured.Unstructured, schema.GroupVersionResource, error) {
	var lastErr error
	for _, gvr := range k8smeta.KRORGDGVRs {
		items, err := c.SafeAllUnstructured(ctx, gvr)
		if err == nil {
			return items, gvr, nil
		}
		if kube.IsCRDAbsent(err) {
			if lastErr == nil {
				lastErr = err
			}
			continue
		}
		// Prefer real errors (including 403 Forbidden) over CRD-absent.
		return nil, gvr, err
	}
	return nil, k8smeta.GVRKRORGD, lastErr
}

func kroInstMapKey(gvr schema.GroupVersionResource, ns, name string) string {
	return gvr.Group + "|" + gvr.Version + "|" + gvr.Resource + "|" + ns + "|" + name
}

func kroInstFSKey(gvr schema.GroupVersionResource, ns, name, reason string) string {
	return "inst|" + gvr.Group + "|" + gvr.Version + "|" + gvr.Resource + "|" + ns + "|" + name + "|" + reason
}

func parseKROInstFSKey(k string) (schema.GroupVersionResource, string, string, bool) {
	parts := strings.Split(k, "|")
	if len(parts) != 7 || parts[0] != "inst" {
		return schema.GroupVersionResource{}, "", "", false
	}
	return schema.GroupVersionResource{Group: parts[1], Version: parts[2], Resource: parts[3]}, parts[4], parts[5], true
}

func (c *kroRGDHealthGuardCheck) scanActiveRGDInstances(
	ctx context.Context,
	sc *probefw.SweepContext,
	activeRGDs []*unstructured.Unstructured,
) ([]kroInstanceFinding, bool) {
	log, now := sc.Log, sc.Now
	crdPluralByGK, haveCRDs := c.indexCRDPlurals(ctx)
	if haveCRDs && c.lastResolvedGVRs == nil {
		c.lastResolvedGVRs = map[string]schema.GroupVersionResource{}
	}
	complete := true
	if !haveCRDs {
		complete = false
	}

	resolveGVR := func(group, version, kind string) (schema.GroupVersionResource, bool) {
		gvkKey := group + "/" + version + "/" + kind
		if haveCRDs {
			plural, resolved := kroResolvePlural(group, version, kind, crdPluralByGK, true)
			if !resolved {
				delete(c.lastResolvedGVRs, gvkKey)
				return schema.GroupVersionResource{}, false
			}
			gvr := schema.GroupVersionResource{Group: group, Version: version, Resource: plural}
			c.lastResolvedGVRs[gvkKey] = gvr
			return gvr, true
		}
		if prev, ok := c.lastResolvedGVRs[gvkKey]; ok {
			return prev, true
		}
		plural, resolved := kroResolvePlural(group, version, kind, nil, false)
		if !resolved {
			return schema.GroupVersionResource{}, false
		}
		return schema.GroupVersionResource{Group: group, Version: version, Resource: plural}, true
	}

	// Track all active RGDs' resolved GVRs so findings/first-seen state for
	// RGDs outside the current rotating window are preserved intact.
	allActiveGVRs := make(map[schema.GroupVersionResource]bool, len(activeRGDs))
	liveGVKs := make(map[string]bool, len(activeRGDs))
	for _, rgd := range activeRGDs {
		group, version, kind, ok := kroSchemaGVK(rgd.Object)
		if !ok {
			continue
		}
		liveGVKs[group+"/"+version+"/"+kind] = true
		gvr, resolved := resolveGVR(group, version, kind)
		if !resolved {
			continue
		}
		allActiveGVRs[gvr] = true
	}
	if haveCRDs {
		for k := range c.lastResolvedGVRs {
			if !liveGVKs[k] {
				delete(c.lastResolvedGVRs, k)
			}
		}
	}

	nextFindings := make(map[string]kroInstanceFinding, len(c.lastInstances))
	for _, f := range c.lastInstances {
		nextFindings[kroInstMapKey(f.gvr, f.namespace, f.name)] = f
	}

	startRGD := c.rgdCursor % len(activeRGDs)
	limitRGDs := min(len(activeRGDs), kroMaxRGDsPerSweep)
	c.rgdCursor = (startRGD + limitRGDs) % len(activeRGDs)

	seenGVRs := map[schema.GroupVersionResource]bool{}
	scannedGVRs := map[schema.GroupVersionResource]bool{}
	failedGVRs := map[schema.GroupVersionResource]bool{}
	existingInGVR := map[schema.GroupVersionResource]map[string]bool{}
	observedInGVR := map[schema.GroupVersionResource]map[string]bool{}
	liveInstSeen := map[string]bool{}

	for i := range limitRGDs {
		rgd := activeRGDs[(startRGD+i)%len(activeRGDs)]
		group, version, kind, ok := kroSchemaGVK(rgd.Object)
		if !ok {
			continue
		}
		gvr, resolved := resolveGVR(group, version, kind)
		if !resolved {
			continue
		}
		if seenGVRs[gvr] {
			continue
		}
		seenGVRs[gvr] = true

		items, err := c.SafeAllUnstructured(ctx, gvr)
		switch {
		case kube.IsCRDAbsent(err):
			delete(allActiveGVRs, gvr)
			delete(c.instCursors, gvr)
			continue
		case apierrors.IsForbidden(err):
			log.V(1).Info("kro generated instance list skipped (403)", "gvr", gvr.String(), "error", err)
			failedGVRs[gvr] = true
			complete = false
			continue
		case err != nil:
			log.V(1).Info("kro generated instance list failed — skipping", "gvr", gvr.String(), "error", err)
			failedGVRs[gvr] = true
			complete = false
			continue
		}
		scannedGVRs[gvr] = true

		sorted := make([]*unstructured.Unstructured, 0, len(items))
		existing := make(map[string]bool, len(items))
		for j := range items {
			inst := &items[j]
			sorted = append(sorted, inst)
			existing[inst.GetNamespace()+"/"+inst.GetName()] = true
		}
		slices.SortFunc(sorted, func(a, b *unstructured.Unstructured) int {
			if a.GetNamespace() != b.GetNamespace() {
				return cmp.Compare(a.GetNamespace(), b.GetNamespace())
			}
			return cmp.Compare(a.GetName(), b.GetName())
		})

		observed := make(map[string]bool, min(len(sorted), kroMaxInstancesPerRGD))
		if len(sorted) == 0 {
			delete(c.instCursors, gvr)
		} else {
			if c.instCursors == nil {
				c.instCursors = map[schema.GroupVersionResource]int{}
			}
			startInst := c.instCursors[gvr] % len(sorted)
			limitInst := min(len(sorted), kroMaxInstancesPerRGD)
			c.instCursors[gvr] = (startInst + limitInst) % len(sorted)

			for j := range limitInst {
				inst := sorted[(startInst+j)%len(sorted)]
				ns, name := inst.GetNamespace(), inst.GetName()
				observed[ns+"/"+name] = true
				instID := kroInstMapKey(gvr, ns, name)
				delete(nextFindings, instID)

				if inst.GetDeletionTimestamp() != nil {
					continue
				}
				cond, hasReady := k8smeta.ConditionOf(inst.Object, "Ready")
				if !hasReady || cond.Status != "False" {
					continue
				}
				reason := kroReasonInstNotReady
				if kroLooksLikeCELOrDAG(cond.Reason, cond.Message) {
					reason = kroReasonInstCELError
				}
				fsKey := kroInstFSKey(gvr, ns, name, reason)
				if probefw.ConditionAgeOrPersisted(&c.instanceFirstSeen, fsKey, cond.LastTransitionTime, now, kroInstanceUnhealthyMinAge, liveInstSeen, log) {
					detail := fmt.Sprintf("%s/%s/%s %s (reason=%q msg=%q)",
						kind, ns, name, reason, cond.Reason, kroTruncate(cond.Message, 140))
					nextFindings[instID] = kroInstanceFinding{
						gvr:        gvr,
						kind:       kind,
						namespace:  ns,
						name:       name,
						reason:     reason,
						detail:     detail,
						apiVersion: gvr.GroupVersion().String(),
						uid:        string(inst.GetUID()),
					}
				}
			}
		}
		existingInGVR[gvr] = existing
		observedInGVR[gvr] = observed
	}

	findings := make([]kroInstanceFinding, 0, len(nextFindings))
	for _, f := range nextFindings {
		if !allActiveGVRs[f.gvr] {
			continue
		}
		nn := f.namespace + "/" + f.name
		if failedGVRs[f.gvr] || !scannedGVRs[f.gvr] || observedInGVR[f.gvr][nn] || existingInGVR[f.gvr][nn] {
			findings = append(findings, f)
		}
	}
	slices.SortFunc(findings, func(a, b kroInstanceFinding) int {
		if c := cmp.Compare(a.kind, b.kind); c != 0 {
			return c
		}
		if c := cmp.Compare(a.namespace, b.namespace); c != 0 {
			return c
		}
		if c := cmp.Compare(a.name, b.name); c != 0 {
			return c
		}
		return cmp.Compare(a.reason, b.reason)
	})

	c.instanceFirstSeen.Prune(func(k string) bool {
		if liveInstSeen[k] {
			return true
		}
		gvr, ns, name, ok := parseKROInstFSKey(k)
		if !ok || !allActiveGVRs[gvr] {
			return false
		}
		if failedGVRs[gvr] || !scannedGVRs[gvr] {
			return true
		}
		nn := ns + "/" + name
		return existingInGVR[gvr][nn] && !observedInGVR[gvr][nn]
	})
	for gvr := range c.instCursors {
		if !allActiveGVRs[gvr] {
			delete(c.instCursors, gvr)
		}
	}
	return findings, complete
}

func (c *kroRGDHealthGuardCheck) scanKROPromSignals(ctx context.Context, sc *probefw.SweepContext) {
	sw := probefw.PromSweep(ctx, c.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{
			{Name: "kro_reconcile_errors", Query: kroPromReconcileErrQuery, Optional: true},
			{Name: "kro_workqueue_depth", Query: kroPromWorkqueueQuery, Optional: true},
		},
	})
	if sw.Skipped() || sw.Err != nil {
		reason := "carried — prometheus unavailable"
		if sw.Unconfigured {
			reason = "carried — prometheus unconfigured"
		}
		sc.Report.CarryLedgerWhere(sc.Check.Emitted(), reason,
			func(_ string, lv []string) bool { return len(lv) > 0 && lv[0] == "KROController" })
		return
	}

	if res := sw.At(0); res.Err == nil {
		for _, sample := range res.Samples {
			ctrl := sample.Label("controller", "name")
			if ctrl == "" {
				ctrl = "kro"
			}
			ns := sample.Label("namespace")
			if ns == "" {
				ns = "kro-system"
			}
			key := "KROController/" + ns + "/" + ctrl + "/" + kroReasonReconcileErrors
			detail := fmt.Sprintf("KROController/%s reconcile errors spike (%.0f in 15m)", ctrl, sample.Value)
			sc.Emit(key, []string{"KROController", ns, ctrl, kroReasonReconcileErrors}, detail)
			c.emitWarningAndEscalate(ctx, sc, corev1.ObjectReference{
				Kind:      "Deployment",
				Namespace: ns,
				Name:      "kro",
			}, "KROReconcileErrors", "warning", key, detail,
				"Check kro controller logs for repeated reconcile failures or CEL evaluation errors.")
		}
	} else {
		sc.Report.CarryLedgerWhere(sc.Check.Emitted(), "carried — reconcile errors query failed",
			func(_ string, lv []string) bool {
				return len(lv) >= 4 && lv[0] == "KROController" && lv[3] == kroReasonReconcileErrors
			})
	}

	if res := sw.At(1); res.Err == nil {
		for _, sample := range res.Samples {
			queue := sample.Label("name", "controller")
			if queue == "" {
				queue = "kro"
			}
			ns := sample.Label("namespace")
			if ns == "" {
				ns = "kro-system"
			}
			key := "KROController/" + ns + "/" + queue + "/" + kroReasonWorkqueueDepth
			detail := fmt.Sprintf("KROController/%s workqueue depth elevated (%.0f)", queue, sample.Value)
			sc.Emit(key, []string{"KROController", ns, queue, kroReasonWorkqueueDepth}, detail)
			c.emitWarningAndEscalate(ctx, sc, corev1.ObjectReference{
				Kind:      "Deployment",
				Namespace: ns,
				Name:      "kro",
			}, "KROWorkqueueBacklog", "warning", key, detail,
				"Check kro controller workqueue saturation and slow downstream reconciles.")
		}
	} else {
		sc.Report.CarryLedgerWhere(sc.Check.Emitted(), "carried — workqueue depth query failed",
			func(_ string, lv []string) bool {
				return len(lv) >= 4 && lv[0] == "KROController" && lv[3] == kroReasonWorkqueueDepth
			})
	}
}

func (c *kroRGDHealthGuardCheck) emitWarningAndEscalate(
	ctx context.Context,
	sc *probefw.SweepContext,
	ref corev1.ObjectReference,
	eventReason, severity, key, detail, hint string,
) {
	if sc.Events != nil && !sc.Events.Capped() && ref.Name != "" {
		evNS := ref.Namespace
		if evNS == "" {
			evNS = "default"
		}
		sc.Events.Emit(ctx,
			probefw.SelfHealKey(CheckNameKRORGDHealthGuard, key),
			k8sevents.WarningEvent{
				Name:      k8sevents.TruncatedEventName("kro-rgd-"+ref.Name, key, sc.Now),
				Namespace: evNS,
				Reason:    eventReason,
				Note:      detail,
				Regarding: ref,
			})
	}
	heal.ResolvePolicy(ctx, c.Policy).Escalate(ctx, heal.EscalationEvent{
		SourceModule:      CheckNameKRORGDHealthGuard,
		Severity:          severity,
		GuardrailReason:   "kro_" + strings.ToLower(eventReason),
		TargetKind:        ref.Kind,
		TargetNamespace:   ref.Namespace,
		TargetName:        ref.Name,
		EvidenceSummary:   detail,
		ManualRunbookHint: hint,
	})
}

type kroCRDEntry struct {
	plural   string
	versions map[string]bool
}

func (c *kroRGDHealthGuardCheck) indexCRDPlurals(ctx context.Context) (map[string]kroCRDEntry, bool) {
	crds, err := c.AllCRDs(ctx)
	if err != nil || len(crds) == 0 {
		return nil, false
	}
	return buildKROCRDIndex(crds), true
}

func buildKROCRDIndex(crds []apiextensionsv1.CustomResourceDefinition) map[string]kroCRDEntry {
	out := make(map[string]kroCRDEntry, len(crds))
	for i := range crds {
		crd := &crds[i]
		if crd.Spec.Group == "" || crd.Spec.Names.Kind == "" || crd.Spec.Names.Plural == "" {
			continue
		}
		vers := make(map[string]bool, len(crd.Spec.Versions))
		for _, v := range crd.Spec.Versions {
			if v.Served {
				vers[v.Name] = true
			}
		}
		out[crd.Spec.Group+"/"+crd.Spec.Names.Kind] = kroCRDEntry{
			plural:   crd.Spec.Names.Plural,
			versions: vers,
		}
	}
	return out
}

func kroSchemaGVK(obj map[string]any) (group, version, kind string, ok bool) {
	schemaMap, found := k8smeta.NestedMap(obj, "spec", "schema")
	if !found {
		return "", "", "", false
	}
	group, _ = k8smeta.NestedString(schemaMap, "group")
	apiVersion, _ := k8smeta.NestedString(schemaMap, "apiVersion")
	kind, _ = k8smeta.NestedString(schemaMap, "kind")
	group = strings.TrimSpace(group)
	apiVersion = strings.TrimSpace(apiVersion)
	kind = strings.TrimSpace(kind)

	if strings.Contains(apiVersion, "/") {
		parts := strings.SplitN(apiVersion, "/", 2)
		if group == "" {
			group = parts[0]
		}
		version = parts[1]
	} else {
		version = apiVersion
	}
	if group == "" {
		group = "kro.run"
	}
	if version == "" || kind == "" {
		return "", "", "", false
	}
	return group, version, kind, true
}

func kroResolvePlural(group, version, kind string, idx map[string]kroCRDEntry, haveCRDs bool) (string, bool) {
	if haveCRDs {
		entry, ok := idx[group+"/"+kind]
		if !ok {
			return "", false
		}
		if len(entry.versions) > 0 && !entry.versions[version] {
			return "", false
		}
		return entry.plural, true
	}
	return kroPluralizeKind(kind), true
}

func kroPluralizeKind(kind string) string {
	lower := strings.ToLower(strings.TrimSpace(kind))
	if lower == "" {
		return ""
	}
	switch {
	case strings.HasSuffix(lower, "s"),
		strings.HasSuffix(lower, "x"),
		strings.HasSuffix(lower, "z"),
		strings.HasSuffix(lower, "ch"),
		strings.HasSuffix(lower, "sh"):
		return lower + "es"
	case strings.HasSuffix(lower, "y") && len(lower) > 1:
		prev := lower[len(lower)-2]
		if prev != 'a' && prev != 'e' && prev != 'i' && prev != 'o' && prev != 'u' {
			return lower[:len(lower)-1] + "ies"
		}
	}
	return lower + "s"
}

func kroClassifyRGDReason(state string, cond k8smeta.Condition, hasReady bool) string {
	if hasReady && cond.Status == "False" && kroLooksLikeCELOrDAG(cond.Reason, cond.Message) {
		return kroReasonCELOrDAGError
	}
	if !strings.EqualFold(state, "Active") {
		return kroReasonRGDInactive
	}
	return kroReasonRGDNotReady
}

func kroLooksLikeCELOrDAG(reason, msg string) bool {
	combined := strings.ToLower(reason + " " + msg)
	for _, needle := range []string{"cel", "expression", "cycle", "dag", "deadlock", "dependency loop"} {
		if strings.Contains(combined, needle) {
			return true
		}
	}
	return false
}

func kroTruncate(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if maxLen <= 0 || utf8.RuneCountInString(s) <= maxLen {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxLen]) + "..."
}
