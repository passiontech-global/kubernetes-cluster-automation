// fence_readiness_guard.go — HeavyCadence (30m) out-of-band fencing canary
// "fence-readiness-guard" (P0-1).
//
// Presence-gated on fence-agents-remediation.medik8s.io/v1alpha1
// FenceAgentsRemediationTemplate CRs (clean PASS no-op when absent). When
// present, verifies:
//  1. Every Ready worker matching the template selector has a nodeparameters
//     mapping entry (missing_node_mapping).
//  2. Referenced credential Secrets exist, are non-empty, and supply required
//     provider credentials (missing_secret).
//  3. Read-only libs/hostkit/fenceprobe StatusLister.ListInstances succeeds
//     within 10s (max 1 provider list call per template per sweep) and every
//     mapped Ready worker's plug resolves to an instance (auth_failed,
//     provider_unreachable, instance_not_found).
//
// Emits node_automation_fence_readiness_unhealthy{template,node,provider,reason},
// cooldown-deduped FenceReadinessDegraded Warning Events, and non-blocking
// heal.Escalate alerts when unhealthy persists > 1h. Strictly read-only:
// fenceprobe compiles without any power-mutation methods.
package lifecycle

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/fencecfg"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// CheckNameFenceReadinessGuard is the registry check name for fence-readiness-guard.
	CheckNameFenceReadinessGuard = "fence-readiness-guard"

	fenceReasonMissingNodeMapping  = fencecfg.ReasonMissingNodeMapping
	fenceReasonMissingSecret       = fencecfg.ReasonMissingSecret
	fenceReasonAuthFailed          = fencecfg.ReasonAuthFailed
	fenceReasonProviderUnreachable = fencecfg.ReasonProviderUnreachable
	fenceReasonInstanceNotFound    = fencecfg.ReasonInstanceNotFound

	fenceProviderContabo    = fencecfg.ProviderContabo
	fenceProviderDatahub    = fencecfg.ProviderDatahub
	fenceProviderVirtualizr = fencecfg.ProviderVirtualizor

	fenceEventReason         = "FenceReadinessDegraded"
	fenceEventCooldown       = time.Hour
	fenceMaxEventsSweep      = 20
	fenceEscalationMinAge    = time.Hour
	fenceProviderCallTimeout = fencecfg.DefaultCallTimeout
)

var fenceReadinessUnhealthyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_fence_readiness_unhealthy",
	Help: "1 while a FenceAgentsRemediationTemplate has missing node mappings, missing Secrets, auth failure, unreachable provider, or unresolvable node instance.",
}, []string{"template", "node", "provider", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(fenceReadinessUnhealthyGauge)
}

type fenceReadinessGuard struct {
	newLister fencecfg.ClientFactory
}

// NewFenceReadinessGuardCheck constructs the HeavyCadence (30m)
// fence-readiness-guard check.
func NewFenceReadinessGuardCheck(d *probefw.Deps) probefw.Check {
	g := &fenceReadinessGuard{newLister: fencecfg.NewClient}
	return newFenceReadinessGuardCheckWithFactory(d, g)
}

func newFenceReadinessGuardCheckWithFactory(d *probefw.Deps, g *fenceReadinessGuard) probefw.Check {
	if g.newLister == nil {
		g.newLister = fencecfg.NewClient
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameFenceReadinessGuard,
		Gauge:         fenceReadinessUnhealthyGauge,
		WhyPrefix:     "fence readiness unhealthy: ",
		EventCooldown: fenceEventCooldown,
		EventMaxSweep: fenceMaxEventsSweep,
		HeavyCadence: &probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameFenceReadinessGuard,
		},
		FirstSeenMinAge: fenceEscalationMinAge,
		Run:             g.run,
	})
}

type fenceFinding struct {
	tmplObj  *unstructured.Unstructured
	template string
	node     string
	provider string
	reason   string
	detail   string
}

func (g *fenceReadinessGuard) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	templates, avail, blocked := sc.Deps.ListOptionalCRD(ctx, sc.Log, k8smeta.GVRFenceAgentsRemediationTemplate, probefw.OptionalCRDOpts{
		Kind:   "FenceAgentsRemediationTemplate",
		Rep:    &sc.Report,
		Ledger: sc.Check.Emitted(),
	})
	if blocked {
		return sc.Report.Result(sc.Check.Emitted(), fenceReadinessUnhealthyGauge.DeleteLabelValues,
			"fence readiness unhealthy: ", ", ")
	}
	if !avail || len(templates) == 0 {
		return sc.Finish()
	}

	nodes, err := sc.Deps.AllNodes(ctx)
	if err != nil {
		return sc.CarryInfraFinish("list nodes error", fmt.Errorf("list nodes: %w", err))
	}

	var readyWorkers []corev1.Node
	for i := range nodes {
		n := &nodes[i]
		if !kube.IsWorkerNode(n) || !kube.NodeReady(n) {
			continue
		}
		readyWorkers = append(readyWorkers, *n)
	}
	slices.SortFunc(readyWorkers, func(a, b corev1.Node) int {
		return cmp.Compare(a.Name, b.Name)
	})

	parsedTemplates := fencecfg.ParseTemplates(templates)
	secretCache := make(map[fencecfg.SecretRef]*corev1.Secret)
	var getSecret fencecfg.SecretGetter
	if sc.Deps.CS != nil {
		getSecret = sc.Deps.GetSecret
	}

	var findings []fenceFinding
	for i := range parsedTemplates {
		tmpl := &parsedTemplates[i]
		matchingWorkers := fencecfg.FilterNodesBySelector(readyWorkers, tmpl.Selector)
		if len(matchingWorkers) == 0 {
			continue
		}

		var mappedWorkers []corev1.Node
		for j := range matchingWorkers {
			w := matchingWorkers[j]
			if _, ok := tmpl.PlugForNode(w.Name); !ok {
				findings = append(findings, fenceFinding{
					tmplObj:  tmpl.Obj,
					template: tmpl.Key,
					node:     w.Name,
					provider: tmpl.Provider,
					reason:   fenceReasonMissingNodeMapping,
					detail:   fmt.Sprintf("template %s (%s) missing nodeparameters mapping for Ready worker %s", tmpl.Key, tmpl.Provider, w.Name),
				})
				continue
			}
			mappedWorkers = append(mappedWorkers, w)
		}

		params, err := fencecfg.ResolveCredentials(ctx, getSecret, tmpl, secretCache)
		if err != nil {
			if fencecfg.IsSecretConfigError(err) {
				findings = append(findings, fenceFinding{
					tmplObj:  tmpl.Obj,
					template: tmpl.Key,
					node:     "",
					provider: tmpl.Provider,
					reason:   fenceReasonMissingSecret,
					detail:   err.Error(),
				})
				continue
			}
			return sc.CarryInfraFinish("secret read error", err)
		}

		lister, err := g.newLister(tmpl.Provider, params)
		if err != nil {
			findings = append(findings, fenceFinding{
				tmplObj:  tmpl.Obj,
				template: tmpl.Key,
				node:     "",
				provider: tmpl.Provider,
				reason:   classifyFenceError(err),
				detail:   fmt.Sprintf("template %s (%s) client setup failed: %v", tmpl.Key, tmpl.Provider, err),
			})
			continue
		}

		instances, callErr := fencecfg.ListInstances(ctx, lister, fenceProviderCallTimeout)
		if callErr != nil {
			findings = append(findings, fenceFinding{
				tmplObj:  tmpl.Obj,
				template: tmpl.Key,
				node:     "",
				provider: tmpl.Provider,
				reason:   classifyFenceError(callErr),
				detail:   fmt.Sprintf("template %s (%s) read-only ListInstances failed: %v", tmpl.Key, tmpl.Provider, callErr),
			})
			continue
		}

		for j := range mappedWorkers {
			w := mappedWorkers[j]
			plug, _ := tmpl.PlugForNode(w.Name)
			if !fencecfg.HasMatchingInstance(instances, plug) {
				findings = append(findings, fenceFinding{
					tmplObj:  tmpl.Obj,
					template: tmpl.Key,
					node:     w.Name,
					provider: tmpl.Provider,
					reason:   fenceReasonInstanceNotFound,
					detail:   fmt.Sprintf("template %s (%s) plug %q for worker %s not found among %d provider instances", tmpl.Key, tmpl.Provider, plug, w.Name, len(instances)),
				})
			}
		}
	}

	g.recordFindings(ctx, sc, findings)
	return sc.Finish()
}

func (g *fenceReadinessGuard) recordFindings(ctx context.Context, sc *probefw.SweepContext, findings []fenceFinding) {
	seen := make(map[string]bool, len(findings))
	for _, f := range findings {
		tupleKey := f.template + "\x00" + f.node + "\x00" + f.provider + "\x00" + f.reason
		if seen[tupleKey] {
			continue
		}
		seen[tupleKey] = true
		sc.Emit(tupleKey, []string{f.template, f.node, f.provider, f.reason}, f.detail)

		if sc.Events != nil && !sc.Events.Capped() && f.tmplObj != nil {
			sc.Events.Emit(ctx, "fence."+tupleKey, k8sevents.WarningEvent{
				Namespace: f.tmplObj.GetNamespace(),
				Regarding: corev1.ObjectReference{
					APIVersion: k8smeta.GVRFenceAgentsRemediationTemplate.Group + "/" + k8smeta.GVRFenceAgentsRemediationTemplate.Version,
					Kind:       "FenceAgentsRemediationTemplate",
					Namespace:  f.tmplObj.GetNamespace(),
					Name:       f.tmplObj.GetName(),
					UID:        f.tmplObj.GetUID(),
				},
				Reason: fenceEventReason,
				Note:   f.detail,
			})
		}

		if sc.Persisted("escalate/"+tupleKey, fenceEscalationMinAge) {
			targetKind := "FenceAgentsRemediationTemplate"
			targetNS := ""
			targetName := f.template
			if f.tmplObj != nil {
				targetNS = f.tmplObj.GetNamespace()
				targetName = f.tmplObj.GetName()
			}
			severity := "error"
			if f.reason == fenceReasonMissingSecret || f.reason == fenceReasonAuthFailed {
				severity = "critical"
			}
			heal.ResolvePolicy(ctx, sc.Deps.Policy).Escalate(ctx, heal.EscalationEvent{
				SourceModule:      CheckNameFenceReadinessGuard,
				Severity:          severity,
				GuardrailReason:   f.reason,
				TargetKind:        targetKind,
				TargetNamespace:   targetNS,
				TargetName:        targetName,
				EvidenceSummary:   f.detail,
				ManualRunbookHint: fmt.Sprintf("Inspect FenceAgentsRemediationTemplate %s (%s) credentials, nodeparameters, and provider API reachability before dead-node fencing relies on it", f.template, f.provider),
			})
		}
	}
}

func classifyFenceError(err error) string {
	return fencecfg.ClassifyError(err)
}
