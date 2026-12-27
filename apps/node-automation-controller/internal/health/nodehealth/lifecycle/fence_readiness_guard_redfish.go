// fence_readiness_guard_redfish.go — strictly read-only fence_redfish BMC
// readiness extension for fence-readiness-guard.
//
// Parses FenceAgentsRemediationTemplate CRs referencing fence_redfish (without
// modifying fencecfg), calls libs/hostkit/fenceprobe.NewRedfishClient +
// defer Close() + ProbeReadiness(ctx), and emits findings through the existing
// node_automation_fence_readiness_unhealthy{template,node,provider,reason}
// metric and FenceReadinessDegraded Warning Events.
//
// Strictly read-only: zero power-mutation endpoints exist in fenceprobe.
package lifecycle

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"net/http"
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

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/fencecfg"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/fenceprobe"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/poolx"
)

const (
	fenceProviderRedfish = "redfish"

	fenceReasonSessionFull           = "session_full"
	fenceReasonSessionTableNearFull  = "session_table_near_full"
	fenceReasonCertExpiring          = "cert_expiring"
	redfishEventSessionTableNearFull = "RedfishBMCSessionTableNearFull"

	redfishCertExpiryWarnWindow    = 30 * 24 * time.Hour
	redfishProbeMaxConcurrency     = 4
	redfishSessionTableNearFullPct = 75
	defaultRedfishSessionCapacity  = 16
)

var redfishSessionTableNearFullGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "node_automation_redfish_bmc_session_table_near_full",
	Help: "1 while a Redfish BMC /redfish/v1/SessionService/Sessions table exceeds 75% of capacity.",
}, []string{"template", "node"})

func init() {
	ctrlmetrics.Registry.MustRegister(redfishSessionTableNearFullGauge)
}

type redfishTemplate struct {
	obj          *unstructured.Unstructured
	key          string
	selector     labels.Selector
	sharedParams map[string]string
	secretRefs   []fencecfg.SecretRef
	nodeParams   map[string]map[string]string // normalized param key -> nodeName -> value
}

func (t *redfishTemplate) paramForNode(nodeName string, keys ...string) (string, bool) {
	for _, k := range keys {
		if inner := t.nodeParams[k]; inner != nil {
			if v := strings.TrimSpace(inner[nodeName]); v != "" {
				return v, true
			}
		}
	}
	return "", false
}

func (t *redfishTemplate) hasNodeParam(keys ...string) bool {
	for _, k := range keys {
		if len(t.nodeParams[k]) > 0 {
			return true
		}
	}
	return false
}

func parseRedfishTemplates(objs []unstructured.Unstructured) []redfishTemplate {
	sorted := fencecfg.SortTemplates(objs)
	var out []redfishTemplate
	for i := range sorted {
		if tmpl, ok := parseRedfishTemplate(&sorted[i]); ok {
			out = append(out, tmpl)
		}
	}
	return out
}

func parseRedfishTemplate(obj *unstructured.Unstructured) (redfishTemplate, bool) {
	if obj == nil {
		return redfishTemplate{}, false
	}
	specMap, _ := obj.Object["spec"].(map[string]any)
	tmplSpecMap := specMap
	if t, ok := specMap["template"].(map[string]any); ok {
		if ts, ok := t["spec"].(map[string]any); ok {
			tmplSpecMap = ts
		}
	}
	agentRaw, _ := tmplSpecMap["agent"].(string)
	if !isRedfishAgent(agentRaw) {
		return redfishTemplate{}, false
	}

	ns := obj.GetNamespace()
	key := obj.GetName()
	if ns != "" {
		key = ns + "/" + obj.GetName()
	}
	out := redfishTemplate{
		obj:          obj,
		key:          key,
		selector:     parseRedfishNodeSelector(tmplSpecMap, specMap),
		sharedParams: make(map[string]string),
		nodeParams:   make(map[string]map[string]string),
	}

	defaultNS := cmp.Or(ns, metav1.NamespaceDefault)
	seenSecret := map[fencecfg.SecretRef]bool{}
	addSecret := func(secNS, secName string) {
		secName = strings.TrimSpace(secName)
		if secName == "" {
			return
		}
		if secNS == "" {
			secNS = defaultNS
		}
		ref := fencecfg.SecretRef{Namespace: secNS, Name: secName}
		if !seenSecret[ref] {
			seenSecret[ref] = true
			out.secretRefs = append(out.secretRefs, ref)
		}
	}

	for _, holder := range []map[string]any{tmplSpecMap, specMap} {
		for _, field := range []string{"secretName", "credentialSecretName", "sharedSecretName"} {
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
			normK := normalizeRedfishParamKey(rawK)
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
			if refSpec, ok := strings.CutPrefix(rawV, "secret:"); ok {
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
		for rawK, rawVal := range npRaw {
			inner, ok := rawVal.(map[string]any)
			if !ok {
				continue
			}
			normK := normalizeRedfishParamKey(rawK)
			if normK == "" {
				continue
			}
			dst := out.nodeParams[normK]
			if dst == nil {
				dst = make(map[string]string, len(inner))
				out.nodeParams[normK] = dst
			}
			for nodeName, nv := range inner {
				if nodeName == "" || nv == nil {
					continue
				}
				val := strings.TrimSpace(fmt.Sprint(nv))
				if val != "" && dst[nodeName] == "" {
					dst[nodeName] = val
				}
			}
		}
	}

	return out, true
}

func isRedfishAgent(raw string) bool {
	base := strings.ToLower(strings.TrimSpace(path.Base(raw)))
	base = strings.TrimPrefix(base, "fence_")
	return base == fenceProviderRedfish
}

func parseRedfishNodeSelector(holders ...map[string]any) labels.Selector {
	for _, holder := range holders {
		for _, field := range []string{"nodeSelector", "selector"} {
			raw, ok := holder[field].(map[string]any)
			if !ok || len(raw) == 0 {
				continue
			}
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
			set := labels.Set{}
			for k, v := range raw {
				set[k] = fmt.Sprint(v)
			}
			return labels.SelectorFromSet(set)
		}
	}
	return labels.Everything()
}

func resolveRedfishParams(
	ctx context.Context,
	getSecret fencecfg.SecretGetter,
	tmpl *redfishTemplate,
	cache map[fencecfg.SecretRef]*corev1.Secret,
) (map[string]string, error) {
	params := make(map[string]string, len(tmpl.sharedParams))
	maps.Copy(params, tmpl.sharedParams)

	if getSecret != nil {
		for _, ref := range tmpl.secretRefs {
			var sec *corev1.Secret
			var cached bool
			if cache != nil {
				sec, cached = cache[ref]
			}
			if !cached {
				fetched, err := getSecret(ctx, ref.Namespace, ref.Name)
				if err != nil {
					if apierrors.IsNotFound(err) {
						return nil, fmt.Errorf("%w: template %s (redfish) references missing Secret %s/%s", fencecfg.ErrSecretNotFound, tmpl.key, ref.Namespace, ref.Name)
					}
					if apierrors.IsForbidden(err) {
						return nil, fmt.Errorf("%w: template %s (redfish) cannot read Secret %s/%s (403 Forbidden)", fencecfg.ErrSecretForbidden, tmpl.key, ref.Namespace, ref.Name)
					}
					return nil, fmt.Errorf("get secret %s/%s: %w", ref.Namespace, ref.Name, err)
				}
				sec = fetched
				if cache != nil {
					cache[ref] = sec
				}
			}
			if sec == nil || len(sec.Data) == 0 {
				return nil, fmt.Errorf("%w: template %s (redfish) references empty Secret %s/%s", fencecfg.ErrSecretEmpty, tmpl.key, ref.Namespace, ref.Name)
			}
			secKeys := make([]string, 0, len(sec.Data))
			for rawK := range sec.Data {
				secKeys = append(secKeys, rawK)
			}
			slices.Sort(secKeys)
			for _, rawK := range secKeys {
				normK := normalizeRedfishParamKey(rawK)
				val := strings.TrimSpace(string(sec.Data[rawK]))
				if normK != "" && val != "" {
					params[normK] = val
				}
			}
		}
	} else if len(tmpl.secretRefs) > 0 {
		return nil, fmt.Errorf("%w: template %s (redfish) references Secret %s/%s without clientset", fencecfg.ErrNoClientset, tmpl.key, tmpl.secretRefs[0].Namespace, tmpl.secretRefs[0].Name)
	}

	if strings.TrimSpace(params["insecure"]) == "" {
		params["insecure"] = "false"
	}
	return params, nil
}

type redfishProbeTarget struct {
	node     string
	baseURL  string
	systemID string
	username string
	password string
	caFile   string
	insecure string
}

func (g *fenceReadinessGuard) scanRedfishReadiness(
	ctx context.Context,
	sc *probefw.SweepContext,
	templates []unstructured.Unstructured,
	readyWorkers []corev1.Node,
	getSecret fencecfg.SecretGetter,
	secretCache map[fencecfg.SecretRef]*corev1.Secret,
) ([]fenceFinding, map[string]bool, error) {
	redfishTemplates := parseRedfishTemplates(templates)
	if len(redfishTemplates) == 0 {
		return nil, nil, nil
	}

	var findings []fenceFinding
	var secretForbidden map[string]bool
	for i := range redfishTemplates {
		tmpl := &redfishTemplates[i]
		matchingWorkers := fencecfg.FilterNodesBySelector(readyWorkers, tmpl.selector)
		if len(matchingWorkers) == 0 {
			continue
		}

		tmplNS := ""
		if tmpl.obj != nil {
			tmplNS = tmpl.obj.GetNamespace()
		}
		if secErr := validateFenceSecretRefs(tmplNS, tmpl.key, fenceProviderRedfish, tmpl.secretRefs, g.allowedSecretNS); secErr != nil {
			findings = append(findings, fenceFinding{
				tmplObj:  tmpl.obj,
				template: tmpl.key,
				node:     "",
				provider: fenceProviderRedfish,
				reason:   fenceReasonMissingSecret,
				detail:   secErr.Error(),
			})
			continue
		}

		params, err := resolveRedfishParams(ctx, getSecret, tmpl, secretCache)
		if err != nil {
			if errors.Is(err, fencecfg.ErrSecretForbidden) {
				sc.Log.V(1).Info("SKIP: redfish fence template credential secret read forbidden (403 RBAC)",
					"template", tmpl.key, "error", err)
				if secretForbidden == nil {
					secretForbidden = map[string]bool{}
				}
				secretForbidden[tmpl.key] = true
				continue
			}
			if fencecfg.IsSecretConfigError(err) {
				findings = append(findings, fenceFinding{
					tmplObj:  tmpl.obj,
					template: tmpl.key,
					node:     "",
					provider: fenceProviderRedfish,
					reason:   fenceReasonMissingSecret,
					detail:   err.Error(),
				})
				continue
			}
			return nil, nil, err
		}

		sharedURL := cmp.Or(strings.TrimSpace(params["api-url"]), strings.TrimSpace(params["ipaddr"]), strings.TrimSpace(params["ip"]))
		sharedUser := cmp.Or(strings.TrimSpace(params["username"]), strings.TrimSpace(params["login"]))
		sharedPass := strings.TrimSpace(params["password"])
		sharedPlug := cmp.Or(strings.TrimSpace(params["plug"]), strings.TrimSpace(params["port"]))
		sharedCA := strings.TrimSpace(params["ca-file"])
		sharedInsecure := cmp.Or(strings.TrimSpace(params["insecure"]), "false")

		hasPerNodeURL := tmpl.hasNodeParam("api-url", "ipaddr", "ip")
		hasPerNodePlug := tmpl.hasNodeParam("plug", "port")

		if sharedUser == "" && !tmpl.hasNodeParam("username", "login") {
			findings = append(findings, fenceFinding{
				tmplObj:  tmpl.obj,
				template: tmpl.key,
				node:     "",
				provider: fenceProviderRedfish,
				reason:   fenceReasonMissingSecret,
				detail:   fmt.Sprintf("template %s (redfish) missing required credential parameter: username/login", tmpl.key),
			})
			continue
		}
		if sharedPass == "" && !tmpl.hasNodeParam("password") {
			findings = append(findings, fenceFinding{
				tmplObj:  tmpl.obj,
				template: tmpl.key,
				node:     "",
				provider: fenceProviderRedfish,
				reason:   fenceReasonMissingSecret,
				detail:   fmt.Sprintf("template %s (redfish) missing required credential parameter: password", tmpl.key),
			})
			continue
		}
		if sharedURL == "" && !hasPerNodeURL {
			findings = append(findings, fenceFinding{
				tmplObj:  tmpl.obj,
				template: tmpl.key,
				node:     "",
				provider: fenceProviderRedfish,
				reason:   fenceReasonMissingSecret,
				detail:   fmt.Sprintf("template %s (redfish) missing required parameter: api-url/ipaddr", tmpl.key),
			})
			continue
		}

		targets, mappingFindings := buildRedfishTargets(tmpl, matchingWorkers, sharedURL, sharedUser, sharedPass, sharedPlug, sharedCA, sharedInsecure, hasPerNodeURL, hasPerNodePlug)
		findings = append(findings, mappingFindings...)

		type probeKey struct {
			baseURL  string
			systemID string
			username string
			passHash [32]byte
			caFile   string
			insecure string
		}
		type probeGroup struct {
			representative redfishProbeTarget
			nodes          []string
		}
		groupIdx := make(map[probeKey]int, len(targets))
		groups := make([]probeGroup, 0, len(targets))
		for _, target := range targets {
			pk := probeKey{
				baseURL:  target.baseURL,
				systemID: target.systemID,
				username: target.username,
				passHash: sha256.Sum256([]byte(target.password)),
				caFile:   target.caFile,
				insecure: target.insecure,
			}
			if idx, exists := groupIdx[pk]; exists {
				if target.node != "" && !slices.Contains(groups[idx].nodes, target.node) {
					groups[idx].nodes = append(groups[idx].nodes, target.node)
				}
				continue
			}
			groupIdx[pk] = len(groups)
			groups = append(groups, probeGroup{
				representative: target,
				nodes:          []string{target.node},
			})
		}

		results := poolx.ForEachBounded(ctx, redfishProbeMaxConcurrency, groups, func(wctx context.Context, grp probeGroup) ([]fenceFinding, error) {
			return g.probeRedfishTarget(wctx, sc.Now, tmpl, grp.representative), nil
		})
		for idx, res := range results {
			if len(res.Value) == 0 {
				continue
			}
			for _, nodeName := range groups[idx].nodes {
				for _, f := range res.Value {
					f.node = nodeName
					findings = append(findings, f)
				}
			}
		}
	}

	return findings, secretForbidden, nil
}

func normalizeRedfishParamKey(raw string) string {
	normK := fencecfg.NormalizeParamKey(raw)
	switch normK {
	case "n":
		return "plug"
	case "a", "ip":
		return "ipaddr"
	case "l":
		return "login"
	case "p", "passwd":
		return "password"
	default:
		return normK
	}
}

func buildRedfishTargets(
	tmpl *redfishTemplate,
	matchingWorkers []corev1.Node,
	sharedURL, sharedUser, sharedPass, sharedPlug, sharedCA, sharedInsecure string,
	hasPerNodeURL, hasPerNodePlug bool,
) ([]redfishProbeTarget, []fenceFinding) {
	var targets []redfishProbeTarget
	var findings []fenceFinding
	for j := range matchingWorkers {
		nodeName := matchingWorkers[j].Name
		nodeURL, okURL := tmpl.paramForNode(nodeName, "api-url", "ipaddr", "ip")
		if !okURL {
			nodeURL = sharedURL
		}
		nodePlug, okPlug := tmpl.paramForNode(nodeName, "plug", "port")
		if !okPlug {
			nodePlug = sharedPlug
		}
		nodeUser, okUser := tmpl.paramForNode(nodeName, "username", "login")
		if !okUser {
			nodeUser = sharedUser
		}
		nodePass, okPass := tmpl.paramForNode(nodeName, "password")
		if !okPass {
			nodePass = sharedPass
		}
		nodeCA, okCA := tmpl.paramForNode(nodeName, "ca-file")
		if !okCA {
			nodeCA = sharedCA
		}
		nodeInsecure, okInsecure := tmpl.paramForNode(nodeName, "insecure")
		if !okInsecure {
			nodeInsecure = sharedInsecure
		}

		if nodeURL == "" || (hasPerNodePlug && nodePlug == "") {
			findings = append(findings, fenceFinding{
				tmplObj:  tmpl.obj,
				template: tmpl.key,
				node:     nodeName,
				provider: fenceProviderRedfish,
				reason:   fenceReasonMissingNodeMapping,
				detail:   fmt.Sprintf("template %s (redfish) missing nodeparameters mapping for Ready worker %s", tmpl.key, nodeName),
			})
			continue
		}
		if nodeUser == "" || nodePass == "" {
			findings = append(findings, fenceFinding{
				tmplObj:  tmpl.obj,
				template: tmpl.key,
				node:     nodeName,
				provider: fenceProviderRedfish,
				reason:   fenceReasonMissingSecret,
				detail:   fmt.Sprintf("template %s (redfish) missing username/password for Ready worker %s", tmpl.key, nodeName),
			})
			continue
		}

		reportNode := nodeName
		if !hasPerNodeURL && !hasPerNodePlug {
			reportNode = ""
		}
		targets = append(targets, redfishProbeTarget{
			node:     reportNode,
			baseURL:  nodeURL,
			systemID: nodePlug,
			username: nodeUser,
			password: nodePass,
			caFile:   nodeCA,
			insecure: cmp.Or(nodeInsecure, "false"),
		})
	}
	return targets, findings
}

func (g *fenceReadinessGuard) probeRedfishTarget(ctx context.Context, now time.Time, tmpl *redfishTemplate, target redfishProbeTarget) []fenceFinding {
	caFile, caErr := validateFenceCAFilePath(target.caFile, g.allowedCADirs)
	if caErr != nil {
		return []fenceFinding{{
			tmplObj:  tmpl.obj,
			template: tmpl.key,
			node:     target.node,
			provider: fenceProviderRedfish,
			reason:   fenceReasonMissingSecret,
			detail:   fmt.Sprintf("template %s (redfish) invalid ca-file: %v", tmpl.key, caErr),
		}}
	}

	client, err := fenceprobe.NewRedfishClient(fenceprobe.RedfishConfig{
		BaseURL:                target.baseURL,
		Username:               target.username,
		Password:               target.password,
		SystemID:               target.systemID,
		CAFile:                 caFile,
		Insecure:               target.insecure,
		Timeout:                fenceProviderCallTimeout,
		BlockLoopbackLinkLocal: !g.redfishAllowLoopbackTest,
	})
	if err != nil {
		return []fenceFinding{{
			tmplObj:  tmpl.obj,
			template: tmpl.key,
			node:     target.node,
			provider: fenceProviderRedfish,
			reason:   classifyFenceError(err),
			detail:   fmt.Sprintf("template %s (redfish) client setup failed: %v", tmpl.key, err),
		}}
	}
	defer func() { _ = client.Close() }()

	callCtx, cancel := context.WithTimeout(ctx, fenceProviderCallTimeout)
	defer cancel()

	readiness, probeErr := client.ProbeReadiness(callCtx)
	var findings []fenceFinding

	if !readiness.CertNotAfter.IsZero() {
		remaining := readiness.CertNotAfter.Sub(now)
		if remaining < redfishCertExpiryWarnWindow {
			var detail string
			if remaining <= 0 {
				detail = fmt.Sprintf("template %s (redfish) BMC TLS certificate expired at %s", tmpl.key, readiness.CertNotAfter.UTC().Format(time.RFC3339))
			} else if remaining < 24*time.Hour {
				detail = fmt.Sprintf("template %s (redfish) BMC TLS certificate expires in %s (%s)", tmpl.key, remaining.Round(time.Minute), readiness.CertNotAfter.UTC().Format(time.RFC3339))
			} else {
				detail = fmt.Sprintf("template %s (redfish) BMC TLS certificate expires in %d days (%s)", tmpl.key, int(remaining.Hours()/24), readiness.CertNotAfter.UTC().Format(time.RFC3339))
			}
			findings = append(findings, fenceFinding{
				tmplObj:  tmpl.obj,
				template: tmpl.key,
				node:     target.node,
				provider: fenceProviderRedfish,
				reason:   fenceReasonCertExpiring,
				detail:   detail,
			})
		}
	}

	if readiness.SessionFull {
		findings = append(findings, fenceFinding{
			tmplObj:  tmpl.obj,
			template: tmpl.key,
			node:     target.node,
			provider: fenceProviderRedfish,
			reason:   fenceReasonSessionFull,
			detail:   fmt.Sprintf("template %s (redfish) BMC session table full (HTTP 429/503): %v", tmpl.key, probeErr),
		})
	} else if probeErr != nil {
		findings = append(findings, fenceFinding{
			tmplObj:  tmpl.obj,
			template: tmpl.key,
			node:     target.node,
			provider: fenceProviderRedfish,
			reason:   classifyRedfishError(probeErr),
			detail:   fmt.Sprintf("template %s (redfish) read-only ProbeReadiness failed: %v", tmpl.key, probeErr),
		})
	} else if count, capacity, ok := auditRedfishSessionTable(callCtx, client, g.redfishDefaultSessionCap); ok &&
		capacity > 0 && count*100 > capacity*redfishSessionTableNearFullPct {
		pct := (count * 100) / capacity
		findings = append(findings, fenceFinding{
			tmplObj:     tmpl.obj,
			template:    tmpl.key,
			node:        target.node,
			provider:    fenceProviderRedfish,
			reason:      fenceReasonSessionTableNearFull,
			eventReason: redfishEventSessionTableNearFull,
			detail: fmt.Sprintf("template %s (redfish) BMC session table near full (%d/%d sessions, %d%% > %d%%)",
				tmpl.key, count, capacity, pct, redfishSessionTableNearFullPct),
		})
	}

	return findings
}

func auditRedfishSessionTable(ctx context.Context, client *fenceprobe.RedfishClient, defaultCapacity int) (count, capacity int, ok bool) {
	if client == nil || client.HTTPClient() == nil {
		return 0, 0, false
	}
	sessionsObj, err := redfishGetJSON(ctx, client, "/redfish/v1/SessionService/Sessions")
	if err != nil {
		return 0, 0, false
	}
	count = extractRedfishSessionCount(sessionsObj)
	capacity = extractRedfishSessionCapacity(sessionsObj)
	if capacity <= 0 {
		if svcObj, serr := redfishGetJSON(ctx, client, "/redfish/v1/SessionService"); serr == nil {
			capacity = extractRedfishSessionCapacity(svcObj)
		}
	}
	if capacity <= 0 {
		capacity = defaultCapacity
	}
	return count, capacity, true
}

func redfishGetJSON(ctx context.Context, client *fenceprobe.RedfishClient, uriPath string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, client.BaseURL()+uriPath, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if _, err := client.ApplyAuth(ctx, req); err != nil {
		return nil, err
	}
	_, obj, err := fenceprobe.DoJSONObject(client.HTTPClient(), req, fenceprobe.DefaultMaxBodyBytes, false)
	return obj, err
}

func extractRedfishSessionCount(obj map[string]any) int {
	if obj == nil {
		return 0
	}
	count := 0
	if members, ok := obj["Members"].([]any); ok && len(members) > count {
		count = len(members)
	}
	if rawCount, ok := obj["Members@odata.count"]; ok {
		if n, parsed := fenceprobe.ToIntAny(rawCount); parsed && n > count {
			count = n
		}
	}
	return count
}

func extractRedfishSessionCapacity(obj map[string]any) int {
	if obj == nil {
		return 0
	}
	for _, k := range []string{"MaxSessions", "MaxNumberOfSessions", "SessionLimit", "MaxSessionCount"} {
		if n, ok := fenceprobe.ToIntAny(obj[k]); ok && n > 0 {
			return n
		}
	}
	if oem, ok := obj["Oem"].(map[string]any); ok {
		for _, v := range oem {
			if sub, ok := v.(map[string]any); ok {
				if n := extractRedfishSessionCapacity(sub); n > 0 {
					return n
				}
			}
		}
	}
	return 0
}

func classifyRedfishError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, fencecfg.ErrInstanceNotFound) {
		return fenceReasonInstanceNotFound
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "no computer systems found"):
		return fenceReasonInstanceNotFound
	case strings.Contains(msg, "multiple systems found"):
		return fenceReasonInstanceAmbiguous
	case !strings.Contains(msg, "session login") && (strings.Contains(msg, "http 404") || strings.Contains(msg, "not found")):
		return fenceReasonInstanceNotFound
	default:
		return classifyFenceError(err)
	}
}
