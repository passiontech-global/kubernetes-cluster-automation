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
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/fencecfg"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fenceprobe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	// CheckNameFenceReadinessGuard is the registry check name for fence-readiness-guard.
	CheckNameFenceReadinessGuard = "fence-readiness-guard"

	// EnvFenceAllowedSecretNamespaces is an optional comma-separated allowlist
	// of Secret namespaces that FAR templates may reference cross-namespace.
	// Empty by default (same-namespace Secret references only).
	EnvFenceAllowedSecretNamespaces = "NODE_AUTOMATION_FENCE_ALLOWED_SECRET_NAMESPACES"

	// EnvFenceAllowedCADirs is a comma-separated allowlist of absolute mounted
	// CA directories permitted for fence provider ca-file parameters.
	EnvFenceAllowedCADirs = "NODE_AUTOMATION_FENCE_ALLOWED_CA_DIRS"

	// EnvRedfishSessionCapacity configures the fallback Redfish BMC session
	// table capacity used when the BMC does not advertise MaxSessions.
	EnvRedfishSessionCapacity = "NODE_AUTOMATION_REDFISH_SESSION_CAPACITY"

	defaultFenceAllowedCADirs = "/etc/ssl/certs,/var/run/secrets/kubernetes.io/serviceaccount"

	fenceReasonMissingNodeMapping  = fencecfg.ReasonMissingNodeMapping
	fenceReasonMissingSecret       = fencecfg.ReasonMissingSecret
	fenceReasonAuthFailed          = fencecfg.ReasonAuthFailed
	fenceReasonProviderUnreachable = fencecfg.ReasonProviderUnreachable
	fenceReasonInstanceNotFound    = fencecfg.ReasonInstanceNotFound
	fenceReasonInstanceAmbiguous   = "instance_ambiguous"
	fenceReasonTemplateAmbiguous   = "template_ambiguous"
	fenceReasonIPDrift             = "ip_drift"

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
	newLister                fencecfg.ClientFactory
	allowedSecretNS          map[string]bool
	allowedCADirs            []string
	redfishDefaultSessionCap int
	redfishAllowLoopbackTest bool
	escCooldown              state.CooldownSet
	nhcBreakerEnabled        bool
	heavyCadence             probefw.HeavyCadence
	lastFenceBlocked         bool
	lastFenceFindings        []fenceFinding
	lastFenceSecretForbidden map[string]bool
	redfishNearFullEmitted   state.GaugeLedger[string]
	nhcPostureEmitted        state.GaugeLedger[string]
	lastNHCBlocked           bool
	lastNHCPostureFindings   []nhcPostureFinding
	nhcBreakerPausedEmitted  state.GaugeLedger[string]
	prevWorkerReady          map[string]bool
	notReadyFlipAt           map[string]time.Time
	nhcCleanSince            time.Time
}

// NewFenceReadinessGuardCheck constructs the fence-readiness-guard check
// (HeavyCadence 30m FAR readiness + NHC posture audit, plus 5m opt-in
// NHC global partition pause breaker).
func NewFenceReadinessGuardCheck(d *probefw.Deps) probefw.Check {
	g := &fenceReadinessGuard{
		newLister:                newHardenedFenceClient,
		allowedSecretNS:          parseFenceCSVSet(envx.String(EnvFenceAllowedSecretNamespaces, "")),
		allowedCADirs:            parseFenceAllowedCADirs(envx.String(EnvFenceAllowedCADirs, defaultFenceAllowedCADirs)),
		redfishDefaultSessionCap: min(10000, max(1, envx.Int(EnvRedfishSessionCapacity, defaultRedfishSessionCapacity))),
		nhcBreakerEnabled:        envx.Gate(EnvNHCCircuitBreakerEnabled, false),
	}
	return newFenceReadinessGuardCheckWithFactory(d, g)
}

func newFenceReadinessGuardCheckWithFactory(d *probefw.Deps, g *fenceReadinessGuard) probefw.Check {
	if g.newLister == nil {
		g.newLister = newHardenedFenceClient
	}
	if len(g.allowedCADirs) == 0 {
		g.allowedCADirs = parseFenceAllowedCADirs(defaultFenceAllowedCADirs)
	}
	if g.redfishDefaultSessionCap <= 0 {
		g.redfishDefaultSessionCap = defaultRedfishSessionCapacity
	}
	if g.heavyCadence.Interval <= 0 && g.heavyCadence.Cycles <= 0 {
		g.heavyCadence.Interval = probefw.HeavyScanInterval
	}
	if g.heavyCadence.StaggerKey == "" {
		g.heavyCadence.StaggerKey = CheckNameFenceReadinessGuard
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:            CheckNameFenceReadinessGuard,
		Gauge:           fenceReadinessUnhealthyGauge,
		WhyPrefix:       "fence readiness unhealthy: ",
		EventCooldown:   fenceEventCooldown,
		EventMaxSweep:   fenceMaxEventsSweep,
		FirstSeenMinAge: fenceEscalationMinAge,
		Run:             g.run,
	})
}

func newPublicOnlyFenceHTTPClient() *http.Client {
	tr := httpx.PooledTransport(4, nil)
	tr.Proxy = nil
	tr.DialContext = httpx.NewSSRFSafeDialContext(nil, nil)
	return &http.Client{
		Timeout:   fenceProviderCallTimeout,
		Transport: tr,
	}
}

func newHardenedFenceClient(provider string, params map[string]string) (fenceprobe.StatusLister, error) {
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
			HTTPClient:   newPublicOnlyFenceHTTPClient(),
			AuthClient:   newPublicOnlyFenceHTTPClient(),
		})
	case fenceProviderDatahub:
		return fenceprobe.NewDatahubClient(fenceprobe.DatahubConfig{
			APIURL:     params["api-url"],
			APIKey:     params["api-key"],
			Timeout:    fenceProviderCallTimeout,
			HTTPClient: newPublicOnlyFenceHTTPClient(),
		})
	case fenceProviderVirtualizr:
		return fenceprobe.NewVirtualizorClient(fenceprobe.VirtualizorConfig{
			APIURL:                 params["api-url"],
			APIKey:                 params["api-key"],
			APIPass:                params["api-pass"],
			Insecure:               params["insecure"],
			CAFile:                 params["ca-file"],
			Timeout:                fenceProviderCallTimeout,
			BlockLoopbackLinkLocal: true,
		})
	default:
		return nil, fmt.Errorf("unsupported fence provider %q", provider)
	}
}

func parseFenceCSVSet(raw string) map[string]bool {
	var out map[string]bool
	for item := range strings.SplitSeq(raw, ",") {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		if out == nil {
			out = map[string]bool{}
		}
		out[s] = true
	}
	return out
}

func parseFenceAllowedCADirs(raw string) []string {
	var dirs []string
	for item := range strings.SplitSeq(raw, ",") {
		s := strings.TrimSpace(item)
		if s == "" || !filepath.IsAbs(s) || slices.Contains(strings.Split(s, "/"), "..") {
			continue
		}
		cleaned := filepath.Clean(s)
		if !slices.Contains(dirs, cleaned) {
			dirs = append(dirs, cleaned)
		}
	}
	return dirs
}

func validateFenceSecretRefs(tmplNS, tmplKey, provider string, refs []fencecfg.SecretRef, allowedNS map[string]bool) error {
	expectedNS := cmp.Or(strings.TrimSpace(tmplNS), metav1.NamespaceDefault)
	for _, ref := range refs {
		ns := cmp.Or(strings.TrimSpace(ref.Namespace), expectedNS)
		if ns != expectedNS && !allowedNS[ns] {
			return fmt.Errorf("%w: template %s (%s) cross-namespace Secret ref %s/%s rejected (must match template namespace %s)",
				fencecfg.ErrCrossNamespaceSecret, tmplKey, provider, ns, ref.Name, expectedNS)
		}
	}
	return nil
}

func validateFenceCAFilePath(raw string, allowedDirs []string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return "", errors.New("ca-file path contains NUL byte")
	}
	if slices.Contains(strings.Split(trimmed, "/"), "..") || strings.Contains(trimmed, "\\") {
		return "", fmt.Errorf("ca-file %q must not contain path traversal segments", trimmed)
	}
	return fencecfg.ValidateCAFilePath(trimmed, allowedDirs...)
}

type fenceFinding struct {
	tmplObj     *unstructured.Unstructured
	template    string
	node        string
	provider    string
	reason      string
	eventReason string
	detail      string
}

func (g *fenceReadinessGuard) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	var (
		allNodes     []corev1.Node
		workers      []corev1.Node
		readyWorkers []corev1.Node
		nodesLoaded  bool
	)
	loadNodes := func() ([]corev1.Node, []corev1.Node, []corev1.Node, error) {
		if nodesLoaded {
			return allNodes, workers, readyWorkers, nil
		}
		ns, err := sc.Deps.AllNodes(ctx)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("list nodes: %w", err)
		}
		allNodes = ns
		for i := range ns {
			n := &ns[i]
			if !kube.IsWorkerNode(n) {
				continue
			}
			workers = append(workers, *n)
			if kube.NodeReady(n) {
				readyWorkers = append(readyWorkers, *n)
			}
		}
		slices.SortFunc(workers, func(a, b corev1.Node) int {
			return cmp.Compare(a.Name, b.Name)
		})
		slices.SortFunc(readyWorkers, func(a, b corev1.Node) int {
			return cmp.Compare(a.Name, b.Name)
		})
		nodesLoaded = true
		return allNodes, workers, readyWorkers, nil
	}

	var (
		ranHeavyScan   bool
		fenceScanErr   error
		nhcPostureErr  error
		redfishNearRep probefw.SweepReport
		nhcPostureRep  probefw.SweepReport
		nhcBreakerRep  probefw.SweepReport
	)

	g.heavyCadence.RunIn(ctx, sc.Now, func() probefw.Result {
		ranHeavyScan = true
		_, wkrs, readyWkrs, nerr := loadNodes()

		// 1. FAR template readiness scan (when FenceAgentsRemediationTemplate exists).
		var fFindings []fenceFinding
		var fSecretForbidden map[string]bool
		var fBlocked bool
		fFindings, fSecretForbidden, fBlocked, fenceScanErr = g.scanFenceReadiness(ctx, sc, readyWkrs, nerr)
		if fenceScanErr == nil {
			g.lastFenceBlocked = fBlocked
			if !fBlocked {
				g.lastFenceFindings = fFindings
				g.lastFenceSecretForbidden = fSecretForbidden
			} else {
				g.lastFenceFindings = nil
				g.lastFenceSecretForbidden = nil
			}
		}

		// 2. Medik8s NodeHealthCheck static posture audit (Default-ON).
		if nerr != nil {
			nhcPostureErr = nerr
		} else {
			var nFindings []nhcPostureFinding
			var nBlocked bool
			nFindings, nBlocked, nhcPostureErr = g.scanNHCPosture(ctx, sc, &nhcPostureRep, wkrs)
			if nhcPostureErr == nil {
				g.lastNHCBlocked = nBlocked
				if !nBlocked {
					g.lastNHCPostureFindings = nFindings
				} else {
					g.lastNHCPostureFindings = nil
				}
			}
		}

		if err := cmp.Or(fenceScanErr, nhcPostureErr); err != nil {
			return probefw.Result{Infra: err}
		}
		return probefw.Result{Pass: true}
	})

	switch {
	case fenceScanErr != nil:
		sc.CarryAsInfra("fence readiness scan error", fenceScanErr)
		redfishNearRep.CarryLedgerTo(&g.redfishNearFullEmitted, "fence readiness scan error", nil, nil)
	case g.lastFenceBlocked:
		sc.CarryLedger("FenceAgentsRemediationTemplate list blocked")
		redfishNearRep.CarryLedgerTo(&g.redfishNearFullEmitted, "FenceAgentsRemediationTemplate list blocked", nil, nil)
	default:
		g.recordFindings(ctx, sc, &redfishNearRep, g.lastFenceFindings, ranHeavyScan)
	}
	redfishNearRep.Close(&g.redfishNearFullEmitted, redfishSessionTableNearFullGauge.DeleteLabelValues)

	switch {
	case nhcPostureErr != nil:
		nhcPostureRep.CarryLedgerTo(&g.nhcPostureEmitted, "NodeHealthCheck posture scan error", &sc.Report, nil)
		sc.Report.InfraErr(nhcPostureErr)
	case g.lastNHCBlocked:
		nhcPostureRep.CarryLedgerTo(&g.nhcPostureEmitted, "NodeHealthCheck list blocked", &sc.Report, nil)
	default:
		g.recordNHCPostureFindings(ctx, sc, &nhcPostureRep, g.lastNHCPostureFindings, ranHeavyScan)
	}
	nhcPostureRep.Close(&g.nhcPostureEmitted, metrics.NHCUnsafePosture.DeleteLabelValues)

	// 3. Opt-in Medik8s NHC global partition pause breaker (5m cadence).
	if g.nhcBreakerEnabled {
		ns, wkrs, _, nerr := loadNodes()
		if nerr != nil {
			nhcBreakerRep.CarryLedgerTo(&g.nhcBreakerPausedEmitted, "list nodes error", &sc.Report, nil)
			sc.Report.InfraErr(nerr)
		} else {
			g.reconcileNHCPartitionBreaker(ctx, sc, &nhcBreakerRep, ns, wkrs)
		}
	}
	nhcBreakerRep.Close(&g.nhcBreakerPausedEmitted, metrics.NHCCircuitBreakerPaused.DeleteLabelValues)

	if fenceScanErr != nil || g.lastFenceBlocked {
		return sc.Report.Result(sc.Check.Emitted(), fenceReadinessUnhealthyGauge.DeleteLabelValues,
			"fence readiness unhealthy: ", ", ")
	}
	return sc.Finish()
}

func (g *fenceReadinessGuard) scanFenceReadiness(
	ctx context.Context,
	sc *probefw.SweepContext,
	readyWorkers []corev1.Node,
	nodesErr error,
) (findings []fenceFinding, secretForbidden map[string]bool, blocked bool, infraErr error) {
	templates, avail, blocked := sc.Deps.ListOptionalCRD(ctx, sc.Log, k8smeta.GVRFenceAgentsRemediationTemplate, probefw.OptionalCRDOpts{
		Kind:   "FenceAgentsRemediationTemplate",
		Rep:    &sc.Report,
		Ledger: sc.Check.Emitted(),
	})
	if blocked {
		return nil, nil, true, nil
	}
	if !avail || len(templates) == 0 {
		return nil, nil, false, nil
	}
	if nodesErr != nil {
		return nil, nil, false, nodesErr
	}

	parsedTemplates := fencecfg.ParseTemplates(templates)
	var nhcObjs []unstructured.Unstructured
	if sc.Deps.Dyn != nil {
		if items, nerr := sc.Deps.SafeAllUnstructured(ctx, k8smeta.GVRNodeHealthCheck); nerr == nil {
			nhcObjs = items
		}
	}
	secretCache := make(map[fencecfg.SecretRef]*corev1.Secret)
	var getSecret fencecfg.SecretGetter
	if sc.Deps.CS != nil {
		getSecret = sc.Deps.GetSecret
	}

	for i := range readyWorkers {
		w := &readyWorkers[i]
		if _, matchErr := fencecfg.MatchNode(parsedTemplates, w); errors.Is(matchErr, fencecfg.ErrAmbiguousTemplate) {
			if finding, ok := buildAmbiguousTemplateFinding(parsedTemplates, w); ok {
				findings = append(findings, finding)
			}
		}
	}
	for i := range parsedTemplates {
		tmpl := &parsedTemplates[i]
		effSel := fencecfg.EffectiveSelectorForTemplate(tmpl, nhcObjs)
		matchingWorkers := fencecfg.FilterNodesBySelector(readyWorkers, effSel)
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

		tmplNS := ""
		if tmpl.Obj != nil {
			tmplNS = tmpl.Obj.GetNamespace()
		}
		if secErr := validateFenceSecretRefs(tmplNS, tmpl.Key, tmpl.Provider, tmpl.SecretRefs, g.allowedSecretNS); secErr != nil {
			findings = append(findings, fenceFinding{
				tmplObj:  tmpl.Obj,
				template: tmpl.Key,
				node:     "",
				provider: tmpl.Provider,
				reason:   fenceReasonMissingSecret,
				detail:   secErr.Error(),
			})
			continue
		}

		params, err := fencecfg.ResolveCredentialsWithAllowedNamespaces(ctx, getSecret, tmpl, secretCache, g.allowedSecretNS)
		if err != nil {
			if errors.Is(err, fencecfg.ErrSecretForbidden) {
				sc.Log.V(1).Info("SKIP: fence template credential secret read forbidden (403 RBAC)",
					"template", tmpl.Key, "provider", tmpl.Provider, "error", err)
				if secretForbidden == nil {
					secretForbidden = map[string]bool{}
				}
				secretForbidden[tmpl.Key] = true
				continue
			}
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
			return nil, nil, false, err
		}

		if caFile, caErr := validateFenceCAFilePath(params["ca-file"], g.allowedCADirs); caErr != nil {
			findings = append(findings, fenceFinding{
				tmplObj:  tmpl.Obj,
				template: tmpl.Key,
				node:     "",
				provider: tmpl.Provider,
				reason:   fenceReasonMissingSecret,
				detail:   fmt.Sprintf("template %s (%s) invalid ca-file: %v", tmpl.Key, tmpl.Provider, caErr),
			})
			continue
		} else if caFile != "" {
			params["ca-file"] = caFile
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
			inst, resolveErr := resolveTemplateInstance(tmpl.Provider, instances, plug)
			if resolveErr != nil {
				reason := fenceReasonInstanceNotFound
				detail := fmt.Sprintf("template %s (%s) plug %q for worker %s not found among %d provider instances", tmpl.Key, tmpl.Provider, plug, w.Name, len(instances))
				if errors.Is(resolveErr, fencecfg.ErrAmbiguousInstance) {
					reason = fenceReasonInstanceAmbiguous
					detail = fmt.Sprintf("template %s (%s) plug %q for worker %s matched multiple provider instances: %v", tmpl.Key, tmpl.Provider, plug, w.Name, resolveErr)
				}
				findings = append(findings, fenceFinding{
					tmplObj:  tmpl.Obj,
					template: tmpl.Key,
					node:     w.Name,
					provider: tmpl.Provider,
					reason:   reason,
					detail:   detail,
				})
				continue
			}

			if drifted, nodeIPs := hasProviderIPDrift(&w, inst.IPs); drifted {
				findings = append(findings, fenceFinding{
					tmplObj:  tmpl.Obj,
					template: tmpl.Key,
					node:     w.Name,
					provider: tmpl.Provider,
					reason:   fenceReasonIPDrift,
					detail:   fmt.Sprintf("template %s (%s) worker %s node IPs %v do not match provider instance %s IPs %v", tmpl.Key, tmpl.Provider, w.Name, nodeIPs, inst.ID, inst.IPs),
				})
			}
		}
	}

	redfishFindings, redfishForbidden, redfishErr := g.scanRedfishReadiness(ctx, sc, templates, readyWorkers, getSecret, secretCache)
	if redfishErr != nil {
		return nil, nil, false, redfishErr
	}
	findings = append(findings, redfishFindings...)
	for k := range redfishForbidden {
		if secretForbidden == nil {
			secretForbidden = map[string]bool{}
		}
		secretForbidden[k] = true
	}

	return findings, secretForbidden, false, nil
}

func (g *fenceReadinessGuard) recordFindings(ctx context.Context, sc *probefw.SweepContext, redfishNearRep *probefw.SweepReport, findings []fenceFinding, emitSideEffects bool) {
	seen := make(map[string]bool, len(findings))
	seenRedfishNear := map[string]bool{}
	for _, f := range findings {
		tupleKey := f.template + "\x00" + f.node + "\x00" + f.provider + "\x00" + f.reason
		if seen[tupleKey] {
			continue
		}
		seen[tupleKey] = true
		sc.Emit(tupleKey, []string{f.template, f.node, f.provider, f.reason}, f.detail)
		if f.reason == fenceReasonSessionTableNearFull && redfishNearRep != nil {
			rk := f.template + "\x00" + f.node
			seenRedfishNear[rk] = true
			redfishNearRep.Flag(redfishSessionTableNearFullGauge, rk, []string{f.template, f.node})
		}

		if !emitSideEffects {
			sc.TrackFirstSeen("escalate/" + tupleKey)
			continue
		}

		if sc.Events != nil && !sc.Events.Capped() && f.tmplObj != nil {
			evReason := cmp.Or(f.eventReason, fenceEventReason)
			sc.Events.Emit(ctx, "fence."+tupleKey, k8sevents.WarningEvent{
				Namespace: f.tmplObj.GetNamespace(),
				Regarding: corev1.ObjectReference{
					APIVersion: k8smeta.GVRFenceAgentsRemediationTemplate.Group + "/" + k8smeta.GVRFenceAgentsRemediationTemplate.Version,
					Kind:       "FenceAgentsRemediationTemplate",
					Namespace:  f.tmplObj.GetNamespace(),
					Name:       f.tmplObj.GetName(),
					UID:        f.tmplObj.GetUID(),
				},
				Reason: evReason,
				Note:   f.detail,
			})
		}

		shouldEscalate := sc.Persisted("escalate/"+tupleKey, fenceEscalationMinAge)
		immediateEsc := f.reason == fenceReasonInstanceAmbiguous || f.reason == fenceReasonTemplateAmbiguous
		if immediateEsc {
			shouldEscalate = !g.escCooldown.CooledDown(tupleKey, fenceEscalationMinAge, sc.Now)
		}
		if shouldEscalate {
			if immediateEsc {
				g.escCooldown.Stamp(tupleKey, sc.Now)
			}
			targetKind := "FenceAgentsRemediationTemplate"
			targetNS := ""
			targetName := f.template
			if f.tmplObj != nil {
				targetNS = f.tmplObj.GetNamespace()
				targetName = f.tmplObj.GetName()
			}
			severity := "error"
			switch f.reason {
			case fenceReasonMissingSecret, fenceReasonAuthFailed, fenceReasonInstanceAmbiguous, fenceReasonTemplateAmbiguous, fenceReasonSessionFull:
				severity = "critical"
			case fenceReasonIPDrift, fenceReasonCertExpiring, fenceReasonSessionTableNearFull:
				severity = "warning"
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
	if len(g.lastFenceSecretForbidden) > 0 {
		sc.CarryLedgerWhere("fence template secret read forbidden (403)", func(k string, lv []string) bool {
			return !seen[k] && len(lv) > 0 && g.lastFenceSecretForbidden[lv[0]]
		})
		if redfishNearRep != nil {
			redfishNearRep.CarryLedgerTo(&g.redfishNearFullEmitted, "fence template secret read forbidden (403)", nil, func(k string, lv []string) bool {
				return !seenRedfishNear[k] && len(lv) > 0 && g.lastFenceSecretForbidden[lv[0]]
			})
		}
	}
	if emitSideEffects {
		g.escCooldown.PruneExpired(sc.Now, fenceEscalationMinAge)
	}
}

func buildAmbiguousTemplateFinding(templates []fencecfg.Template, node *corev1.Node) (fenceFinding, bool) {
	var matched []fencecfg.Template
	var names []string
	for i := range templates {
		t := &templates[i]
		if !t.MatchesNode(node) {
			continue
		}
		if _, ok := t.PlugForNode(node.Name); ok {
			matched = append(matched, *t)
			names = append(names, t.Key)
		}
	}
	if len(matched) < 2 {
		matched = matched[:0]
		names = names[:0]
		for i := range templates {
			t := &templates[i]
			if t.MatchesNode(node) {
				matched = append(matched, *t)
				names = append(names, t.Key)
			}
		}
	}
	if len(matched) == 0 {
		return fenceFinding{}, false
	}
	first := matched[0]
	return fenceFinding{
		tmplObj:  first.Obj,
		template: first.Key,
		node:     node.Name,
		provider: first.Provider,
		reason:   fenceReasonTemplateAmbiguous,
		detail:   fmt.Sprintf("multiple FenceAgentsRemediationTemplates (%s) match Ready worker %s", strings.Join(names, ", "), node.Name),
	}, true
}

func resolveTemplateInstance(provider string, instances []fenceprobe.Instance, plug string) (fenceprobe.Instance, error) {
	cleanPlug := strings.TrimSpace(plug)
	if cleanPlug == "" {
		return fenceprobe.Instance{}, fencecfg.ErrInstanceNotFound
	}
	var matches []fenceprobe.Instance
	for _, inst := range instances {
		if inst.MatchesPlug(cleanPlug) {
			matches = append(matches, inst)
		}
	}
	if len(matches) == 0 {
		return fenceprobe.Instance{}, fencecfg.ErrInstanceNotFound
	}
	if provider == fenceProviderDatahub && len(matches) > 1 {
		if plugAddr, err := netip.ParseAddr(cleanPlug); err == nil {
			var ipMatches []fenceprobe.Instance
			for _, inst := range matches {
				if instanceHasNormalizedIP(inst.IPs, plugAddr.String()) {
					ipMatches = append(ipMatches, inst)
				}
			}
			if len(ipMatches) > 0 {
				matches = ipMatches
			}
		} else if fenceprobe.IsDigits(cleanPlug) {
			var idMatches []fenceprobe.Instance
			for _, inst := range matches {
				if strings.TrimSpace(inst.ID) == cleanPlug {
					idMatches = append(idMatches, inst)
				}
			}
			if len(idMatches) > 0 {
				matches = idMatches
			}
		}
	}
	if len(matches) > 1 {
		ids := make([]string, 0, len(matches))
		for _, m := range matches {
			if m.ID != "" {
				ids = append(ids, m.ID)
			} else if m.Alias != "" {
				ids = append(ids, m.Alias)
			}
		}
		return fenceprobe.Instance{}, fmt.Errorf("%w: %d matching instances [%s]", fencecfg.ErrAmbiguousInstance, len(matches), strings.Join(ids, ", "))
	}
	return matches[0], nil
}

func hasProviderIPDrift(node *corev1.Node, providerIPs []string) (bool, []string) {
	if node == nil || len(providerIPs) == 0 {
		return false, nil
	}
	nodeIPSet := make(map[string]struct{}, len(node.Status.Addresses))
	var nodeIPs []string
	for _, addr := range node.Status.Addresses {
		if addr.Type != corev1.NodeInternalIP && addr.Type != corev1.NodeExternalIP {
			continue
		}
		norm := normalizeIPString(addr.Address)
		if norm == "" {
			continue
		}
		if _, exists := nodeIPSet[norm]; !exists {
			nodeIPSet[norm] = struct{}{}
			nodeIPs = append(nodeIPs, norm)
		}
	}
	if len(nodeIPs) == 0 {
		return false, nil
	}
	hasProvIP := false
	for _, rawIP := range providerIPs {
		norm := normalizeIPString(rawIP)
		if norm == "" {
			continue
		}
		hasProvIP = true
		if _, ok := nodeIPSet[norm]; ok {
			return false, nodeIPs
		}
	}
	if !hasProvIP {
		return false, nodeIPs
	}
	return true, nodeIPs
}

func instanceHasNormalizedIP(ips []string, target string) bool {
	for _, rawIP := range ips {
		if normalizeIPString(rawIP) == target {
			return true
		}
	}
	return false
}

func normalizeIPString(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		return addr.Unmap().String()
	}
	if pfx, err := netip.ParsePrefix(trimmed); err == nil {
		return pfx.Addr().Unmap().String()
	}
	return ""
}

func classifyFenceError(err error) string {
	return fencecfg.ClassifyError(err)
}
