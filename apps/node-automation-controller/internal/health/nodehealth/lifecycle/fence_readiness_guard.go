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
	"io"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fenceprobe"
)

const (
	// CheckNameFenceReadinessGuard is the registry check name for fence-readiness-guard.
	CheckNameFenceReadinessGuard = "fence-readiness-guard"

	fenceReasonMissingNodeMapping  = "missing_node_mapping"
	fenceReasonMissingSecret       = "missing_secret"
	fenceReasonAuthFailed          = "auth_failed"
	fenceReasonProviderUnreachable = "provider_unreachable"
	fenceReasonInstanceNotFound    = "instance_not_found"

	fenceProviderContabo    = "contabo"
	fenceProviderDatahub    = "datahub"
	fenceProviderVirtualizr = "virtualizor"

	fenceEventReason         = "FenceReadinessDegraded"
	fenceEventCooldown       = time.Hour
	fenceMaxEventsSweep      = 20
	fenceEscalationMinAge    = time.Hour
	fenceProviderCallTimeout = 10 * time.Second
)

var fenceReadinessUnhealthyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_fence_readiness_unhealthy",
	Help: "1 while a FenceAgentsRemediationTemplate has missing node mappings, missing Secrets, auth failure, unreachable provider, or unresolvable node instance.",
}, []string{"template", "node", "provider", "reason"})

func init() {
	ctrlmetrics.Registry.MustRegister(fenceReadinessUnhealthyGauge)
}

type fenceListerFactory func(provider string, params map[string]string) (fenceprobe.StatusLister, error)

type fenceReadinessGuard struct {
	newLister fenceListerFactory
}

// NewFenceReadinessGuardCheck constructs the HeavyCadence (30m)
// fence-readiness-guard check.
func NewFenceReadinessGuardCheck(d *probefw.Deps) probefw.Check {
	g := &fenceReadinessGuard{newLister: defaultFenceListerFactory}
	return newFenceReadinessGuardCheckWithFactory(d, g)
}

func newFenceReadinessGuardCheckWithFactory(d *probefw.Deps, g *fenceReadinessGuard) probefw.Check {
	if g.newLister == nil {
		g.newLister = defaultFenceListerFactory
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

func defaultFenceListerFactory(provider string, params map[string]string) (fenceprobe.StatusLister, error) {
	switch provider {
	case fenceProviderContabo:
		return fenceprobe.NewContaboClient(fenceprobe.ContaboConfig{
			APIURL:       params["api-url"],
			AuthURL:      params["auth-url"],
			ClientID:     params["client-id"],
			ClientSecret: params["client-secret"],
			Username:     params["username"],
			Password:     params["password"],
			Timeout:      fenceProviderCallTimeout,
		})
	case fenceProviderDatahub:
		return fenceprobe.NewDatahubClient(fenceprobe.DatahubConfig{
			APIURL:  params["api-url"],
			APIKey:  params["api-key"],
			Timeout: fenceProviderCallTimeout,
		})
	case fenceProviderVirtualizr:
		return fenceprobe.NewVirtualizorClient(fenceprobe.VirtualizorConfig{
			APIURL:   params["api-url"],
			APIKey:   params["api-key"],
			APIPass:  params["api-pass"],
			Insecure: params["insecure"],
			Timeout:  fenceProviderCallTimeout,
		})
	default:
		return nil, fmt.Errorf("unsupported fence provider %q", provider)
	}
}

type fenceSecretRef struct {
	namespace string
	name      string
}

type parsedFARTemplate struct {
	obj          *unstructured.Unstructured
	key          string
	provider     string
	selector     labels.Selector
	sharedParams map[string]string
	nodePlugMap  map[string]string // worker nodeName -> plug
	secretRefs   []fenceSecretRef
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

	sortedTemplates := slices.Clone(templates)
	slices.SortFunc(sortedTemplates, func(a, b unstructured.Unstructured) int {
		if d := cmp.Compare(a.GetNamespace(), b.GetNamespace()); d != 0 {
			return d
		}
		return cmp.Compare(a.GetName(), b.GetName())
	})

	secretCache := make(map[fenceSecretRef]*corev1.Secret)
	var findings []fenceFinding

	for i := range sortedTemplates {
		tmpl := parseFARTemplate(&sortedTemplates[i])
		if tmpl.provider == "" {
			continue
		}
		matchingWorkers := filterNodesBySelector(readyWorkers, tmpl.selector)
		if len(matchingWorkers) == 0 {
			continue
		}

		var mappedWorkers []corev1.Node
		for j := range matchingWorkers {
			w := matchingWorkers[j]
			if strings.TrimSpace(tmpl.nodePlugMap[w.Name]) == "" {
				findings = append(findings, fenceFinding{
					tmplObj:  tmpl.obj,
					template: tmpl.key,
					node:     w.Name,
					provider: tmpl.provider,
					reason:   fenceReasonMissingNodeMapping,
					detail:   fmt.Sprintf("template %s (%s) missing nodeparameters mapping for Ready worker %s", tmpl.key, tmpl.provider, w.Name),
				})
				continue
			}
			mappedWorkers = append(mappedWorkers, w)
		}

		params, secretErrDetail, infraErr := g.resolveCredentials(ctx, sc.Deps, &tmpl, secretCache)
		if infraErr != nil {
			return sc.CarryInfraFinish("secret read error", infraErr)
		}
		if secretErrDetail != "" {
			findings = append(findings, fenceFinding{
				tmplObj:  tmpl.obj,
				template: tmpl.key,
				node:     "",
				provider: tmpl.provider,
				reason:   fenceReasonMissingSecret,
				detail:   secretErrDetail,
			})
			continue
		}

		lister, err := g.newLister(tmpl.provider, params)
		if err != nil {
			reason := classifyFenceError(err)
			findings = append(findings, fenceFinding{
				tmplObj:  tmpl.obj,
				template: tmpl.key,
				node:     "",
				provider: tmpl.provider,
				reason:   reason,
				detail:   fmt.Sprintf("template %s (%s) client setup failed: %v", tmpl.key, tmpl.provider, err),
			})
			continue
		}

		instances, callErr := g.listProviderInstances(ctx, lister)
		if callErr != nil {
			reason := classifyFenceError(callErr)
			findings = append(findings, fenceFinding{
				tmplObj:  tmpl.obj,
				template: tmpl.key,
				node:     "",
				provider: tmpl.provider,
				reason:   reason,
				detail:   fmt.Sprintf("template %s (%s) read-only ListInstances failed: %v", tmpl.key, tmpl.provider, callErr),
			})
			continue
		}

		for j := range mappedWorkers {
			w := mappedWorkers[j]
			plug := tmpl.nodePlugMap[w.Name]
			if !hasMatchingInstance(instances, plug) {
				findings = append(findings, fenceFinding{
					tmplObj:  tmpl.obj,
					template: tmpl.key,
					node:     w.Name,
					provider: tmpl.provider,
					reason:   fenceReasonInstanceNotFound,
					detail:   fmt.Sprintf("template %s (%s) plug %q for worker %s not found among %d provider instances", tmpl.key, tmpl.provider, plug, w.Name, len(instances)),
				})
			}
		}
	}

	g.recordFindings(ctx, sc, findings)
	return sc.Finish()
}

func (g *fenceReadinessGuard) listProviderInstances(ctx context.Context, lister fenceprobe.StatusLister) ([]fenceprobe.Instance, error) {
	if c, ok := lister.(io.Closer); ok {
		defer func() { _ = c.Close() }()
	}
	callCtx, cancel := context.WithTimeout(ctx, fenceProviderCallTimeout)
	defer cancel()
	return lister.ListInstances(callCtx)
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

func (g *fenceReadinessGuard) resolveCredentials(
	ctx context.Context,
	d *probefw.Deps,
	tmpl *parsedFARTemplate,
	cache map[fenceSecretRef]*corev1.Secret,
) (params map[string]string, missingDetail string, infraErr error) {
	params = make(map[string]string, len(tmpl.sharedParams))
	for k, v := range tmpl.sharedParams {
		params[k] = v
	}

	if d.CS != nil {
		for _, ref := range tmpl.secretRefs {
			sec, ok := cache[ref]
			if !ok {
				fetched, err := d.CS.CoreV1().Secrets(ref.namespace).Get(ctx, ref.name, metav1.GetOptions{})
				if err != nil {
					if apierrors.IsNotFound(err) {
						return nil, fmt.Sprintf("template %s (%s) references missing Secret %s/%s", tmpl.key, tmpl.provider, ref.namespace, ref.name), nil
					}
					if apierrors.IsForbidden(err) {
						return nil, fmt.Sprintf("template %s (%s) cannot read Secret %s/%s (403 Forbidden)", tmpl.key, tmpl.provider, ref.namespace, ref.name), nil
					}
					return nil, "", fmt.Errorf("get secret %s/%s: %w", ref.namespace, ref.name, err)
				}
				sec = fetched
				cache[ref] = sec
			}
			if sec == nil || len(sec.Data) == 0 {
				return nil, fmt.Sprintf("template %s (%s) references empty Secret %s/%s", tmpl.key, tmpl.provider, ref.namespace, ref.name), nil
			}
			for rawK, rawV := range sec.Data {
				normK := normalizeFenceParamKey(rawK)
				val := strings.TrimSpace(string(rawV))
				if normK != "" && val != "" {
					params[normK] = val
				}
			}
		}
	} else if len(tmpl.secretRefs) > 0 {
		return nil, fmt.Sprintf("template %s (%s) references Secret %s/%s without clientset", tmpl.key, tmpl.provider, tmpl.secretRefs[0].namespace, tmpl.secretRefs[0].name), nil
	}

	missingKeys := missingRequiredCreds(tmpl.provider, params)
	if len(missingKeys) > 0 {
		return nil, fmt.Sprintf("template %s (%s) missing required credential parameters: %s", tmpl.key, tmpl.provider, strings.Join(missingKeys, ", ")), nil
	}
	return params, "", nil
}

func missingRequiredCreds(provider string, params map[string]string) []string {
	var req []string
	switch provider {
	case fenceProviderContabo:
		req = []string{"client-id", "client-secret", "username", "password"}
	case fenceProviderDatahub:
		req = []string{"api-key"}
	case fenceProviderVirtualizr:
		req = []string{"api-url", "api-key", "api-pass"}
	}
	var missing []string
	for _, k := range req {
		if strings.TrimSpace(params[k]) == "" {
			missing = append(missing, k)
		}
	}
	return missing
}

func parseFARTemplate(obj *unstructured.Unstructured) parsedFARTemplate {
	ns := obj.GetNamespace()
	key := obj.GetName()
	if ns != "" {
		key = ns + "/" + obj.GetName()
	}
	out := parsedFARTemplate{
		obj:          obj,
		key:          key,
		sharedParams: make(map[string]string),
		nodePlugMap:  make(map[string]string),
	}

	specMap, _ := obj.Object["spec"].(map[string]any)
	tmplSpecMap := specMap
	if t, ok := specMap["template"].(map[string]any); ok {
		if ts, ok := t["spec"].(map[string]any); ok {
			tmplSpecMap = ts
		}
	}

	agentRaw, _ := tmplSpecMap["agent"].(string)
	out.provider = normalizeFenceProvider(agentRaw)
	if out.provider == "" {
		return out
	}

	defaultNS := cmp.Or(ns, metav1.NamespaceDefault)
	seenSecret := map[fenceSecretRef]bool{}
	addSecret := func(secNS, secName string) {
		secName = strings.TrimSpace(secName)
		if secName == "" {
			return
		}
		if secNS == "" {
			secNS = defaultNS
		}
		ref := fenceSecretRef{namespace: secNS, name: secName}
		if !seenSecret[ref] {
			seenSecret[ref] = true
			out.secretRefs = append(out.secretRefs, ref)
		}
	}

	for _, holder := range []map[string]any{tmplSpecMap, specMap} {
		for _, field := range []string{"secretName", "credentialSecretName"} {
			if s, _ := holder[field].(string); s != "" {
				addSecret(defaultNS, s)
			}
		}
		for _, field := range []string{"secretRef", "credentialsSecretRef", "credentialsSecret"} {
			if m, ok := holder[field].(map[string]any); ok {
				sn, _ := m["name"].(string)
				sns, _ := m["namespace"].(string)
				addSecret(sns, sn)
			}
		}
	}
	annos := obj.GetAnnotations()
	for _, ak := range []string{"passiontech.dev/fence-secret", "fence-agents-remediation.medik8s.io/secret"} {
		if raw := strings.TrimSpace(annos[ak]); raw != "" {
			if sns, sn, ok := strings.Cut(raw, "/"); ok {
				addSecret(sns, sn)
			} else {
				addSecret(defaultNS, raw)
			}
		}
	}

	if sharedRaw, ok := tmplSpecMap["sharedparameters"].(map[string]any); ok {
		keys := make([]string, 0, len(sharedRaw))
		for k := range sharedRaw {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, rawK := range keys {
			rawV := strings.TrimSpace(fmt.Sprint(sharedRaw[rawK]))
			normK := normalizeFenceParamKey(rawK)
			if normK == "" {
				continue
			}
			if normK == "secret" || normK == "secret-name" {
				if sns, sn, ok := strings.Cut(rawV, "/"); ok {
					addSecret(sns, sn)
				} else {
					addSecret(defaultNS, rawV)
				}
				continue
			}
			if strings.HasPrefix(rawV, "secret:") {
				refSpec := strings.TrimPrefix(rawV, "secret:")
				if sns, sn, ok := strings.Cut(refSpec, "/"); ok {
					addSecret(sns, sn)
				} else {
					addSecret(defaultNS, refSpec)
				}
				continue
			}
			out.sharedParams[normK] = rawV
		}
	}

	if npRaw, ok := tmplSpecMap["nodeparameters"].(map[string]any); ok {
		plugParamOrder := []string{"--plug", "plug", "-n", "--ip", "ip"}
		seenParam := map[string]bool{}
		for _, pk := range plugParamOrder {
			seenParam[pk] = true
			if inner, ok := npRaw[pk].(map[string]any); ok {
				mergeNodePlugMap(out.nodePlugMap, inner)
			}
		}
		extraKeys := make([]string, 0, len(npRaw))
		for pk := range npRaw {
			if !seenParam[pk] {
				extraKeys = append(extraKeys, pk)
			}
		}
		slices.Sort(extraKeys)
		for _, pk := range extraKeys {
			if inner, ok := npRaw[pk].(map[string]any); ok {
				mergeNodePlugMap(out.nodePlugMap, inner)
			}
		}
	}

	out.selector = parseTemplateNodeSelector(tmplSpecMap, specMap)
	return out
}

func mergeNodePlugMap(dst map[string]string, inner map[string]any) {
	for nodeName, rawVal := range inner {
		if nodeName == "" || rawVal == nil {
			continue
		}
		val := strings.TrimSpace(fmt.Sprint(rawVal))
		if val == "" || dst[nodeName] != "" {
			continue
		}
		dst[nodeName] = val
	}
}

func parseTemplateNodeSelector(holders ...map[string]any) labels.Selector {
	for _, holder := range holders {
		for _, field := range []string{"nodeSelector", "selector"} {
			raw, ok := holder[field].(map[string]any)
			if !ok || len(raw) == 0 {
				continue
			}
			// Structured metav1.LabelSelector shape if matchLabels/matchExpressions present.
			_, hasML := raw["matchLabels"]
			_, hasME := raw["matchExpressions"]
			if hasML || hasME {
				ls := &metav1.LabelSelector{}
				if ml, ok := raw["matchLabels"].(map[string]any); ok {
					ls.MatchLabels = make(map[string]string, len(ml))
					for k, v := range ml {
						ls.MatchLabels[k] = fmt.Sprint(v)
					}
				}
				if me, ok := raw["matchExpressions"].([]any); ok {
					for _, item := range me {
						m, ok := item.(map[string]any)
						if !ok {
							continue
						}
						req := metav1.LabelSelectorRequirement{
							Key:      fmt.Sprint(m["key"]),
							Operator: metav1.LabelSelectorOperator(fmt.Sprint(m["operator"])),
						}
						if vals, ok := m["values"].([]any); ok {
							for _, v := range vals {
								req.Values = append(req.Values, fmt.Sprint(v))
							}
						}
						ls.MatchExpressions = append(ls.MatchExpressions, req)
					}
				}
				if sel, err := metav1.LabelSelectorAsSelector(ls); err == nil {
					return sel
				}
				return labels.Nothing()
			}
			// Flat map[string]string nodeSelector shape.
			set := labels.Set{}
			for k, v := range raw {
				set[k] = fmt.Sprint(v)
			}
			return labels.SelectorFromSet(set)
		}
	}
	return labels.Everything()
}

func filterNodesBySelector(nodes []corev1.Node, sel labels.Selector) []corev1.Node {
	if sel == nil || sel.Empty() {
		return nodes
	}
	var out []corev1.Node
	for i := range nodes {
		if sel.Matches(labels.Set(nodes[i].Labels)) {
			out = append(out, nodes[i])
		}
	}
	return out
}

func normalizeFenceProvider(raw string) string {
	base := strings.ToLower(strings.TrimSpace(path.Base(raw)))
	base = strings.TrimPrefix(base, "fence_")
	switch base {
	case fenceProviderContabo, fenceProviderDatahub, fenceProviderVirtualizr:
		return base
	default:
		return ""
	}
}

func normalizeFenceParamKey(raw string) string {
	k := strings.TrimSpace(raw)
	k = strings.TrimLeft(k, "-")
	k = strings.ToLower(strings.ReplaceAll(k, "_", "-"))
	return k
}

func classifyFenceError(err error) string {
	if err == nil {
		return ""
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{
		"http 401",
		"http 403",
		"unauthorized",
		"unauthenticated",
		"invalid_client",
		"invalid_grant",
		"invalid api",
		"invalid credentials",
		"authentication failed",
		"access denied",
		"wrong api key",
		"invalid apikey",
		"invalid apipass",
	} {
		if strings.Contains(msg, needle) {
			return fenceReasonAuthFailed
		}
	}
	if strings.Contains(msg, "virtualizor error") &&
		(strings.Contains(msg, "key") || strings.Contains(msg, "pass") ||
			strings.Contains(msg, "auth") || strings.Contains(msg, "denied")) {
		return fenceReasonAuthFailed
	}
	return fenceReasonProviderUnreachable
}

func hasMatchingInstance(instances []fenceprobe.Instance, plug string) bool {
	for i := range instances {
		if instances[i].MatchesPlug(plug) {
			return true
		}
	}
	return false
}
