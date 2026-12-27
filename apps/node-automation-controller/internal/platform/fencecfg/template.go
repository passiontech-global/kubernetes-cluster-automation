// template.go — read-only FenceAgentsRemediationTemplate CR loader, parser,
// and node matcher shared by fence-readiness-guard and dead-node-sweeper.
package fencecfg

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/dynamic"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

const (
	// ProviderContabo identifies Contabo fence templates.
	ProviderContabo = "contabo"
	// ProviderDatahub identifies Datahub/TMC fence templates.
	ProviderDatahub = "datahub"
	// ProviderVirtualizor identifies Virtualizor fence templates.
	ProviderVirtualizor = "virtualizor"

	// DefaultCallTimeout bounds outbound read-only provider API calls.
	DefaultCallTimeout = 10 * time.Second

	// ReasonMissingNodeMapping classifies a matched node without a nodeparameters plug.
	ReasonMissingNodeMapping = "missing_node_mapping"
	// ReasonMissingSecret classifies a missing, forbidden, empty, or incomplete credential Secret.
	ReasonMissingSecret = "missing_secret"
	// ReasonAuthFailed classifies provider authentication/authorization errors (401/403).
	ReasonAuthFailed = "auth_failed"
	// ReasonProviderUnreachable classifies network, timeout, or non-auth provider API errors.
	ReasonProviderUnreachable = "provider_unreachable"
	// ReasonInstanceNotFound classifies a mapped plug that does not resolve to any provider instance.
	ReasonInstanceNotFound = "instance_not_found"
)

var (
	// ErrForbidden indicates RBAC rejected reading a FenceAgentsRemediationTemplate CR.
	ErrForbidden = errors.New("fencecfg: forbidden")
	// ErrNoDynamicClient indicates ListTemplates was called without a dynamic client.
	ErrNoDynamicClient = errors.New("fencecfg: dynamic client required")
	// ErrTemplateNotFound indicates no FenceAgentsRemediationTemplate selector matched the node.
	ErrTemplateNotFound = errors.New("fencecfg: no matching template")
	// ErrAmbiguousTemplate indicates multiple templates mapped the same node.
	ErrAmbiguousTemplate = errors.New("fencecfg: ambiguous template match")
	// ErrMissingNodeMapping indicates a matching template lacks a nodeparameters plug for the node.
	ErrMissingNodeMapping = errors.New("fencecfg: missing node mapping")
)

// SecretRef identifies a namespaced Kubernetes Secret referenced by a FAR template.
type SecretRef struct {
	Namespace string
	Name      string
}

// Template is the parsed read-only representation of one FenceAgentsRemediationTemplate CR.
type Template struct {
	Obj          *unstructured.Unstructured
	Namespace    string
	Key          string
	Provider     string
	Selector     labels.Selector
	SharedParams map[string]string
	NodePlugMap  map[string]string
	SecretRefs   []SecretRef
}

// DefaultAllowedCADirs are the mounted CA directories accepted for ca-file
// parameters in FenceAgentsRemediationTemplate CRs.
var DefaultAllowedCADirs = []string{
	"/etc/ssl/certs",
	"/etc/pki",
	"/var/run/secrets/kubernetes.io/serviceaccount",
	"/etc/node-automation/ca",
}

// ValidateCAFilePath validates that raw is an absolute path located inside one
// of allowedDirs (defaulting to DefaultAllowedCADirs) with no path-traversal
// escape (including via symlinks when the target exists).
func ValidateCAFilePath(raw string, allowedDirs ...string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if !filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("fencecfg: ca-file %q must be an absolute path", trimmed)
	}
	cleaned := filepath.Clean(trimmed)
	dirs := allowedDirs
	if len(dirs) == 0 {
		dirs = DefaultAllowedCADirs
	}
	checkWithin := func(candidate string) bool {
		for _, d := range dirs {
			base := filepath.Clean(strings.TrimSpace(d))
			if base == "" || !filepath.IsAbs(base) {
				continue
			}
			rel, err := filepath.Rel(base, candidate)
			if err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return true
			}
		}
		return false
	}
	if !checkWithin(cleaned) {
		return "", fmt.Errorf("fencecfg: ca-file %q is outside allowed CA directories", trimmed)
	}
	// If the path exists on disk, also verify its symlink-resolved real path
	// stays inside the allowed CA directories (or their resolved targets).
	if realPath, err := filepath.EvalSymlinks(cleaned); err == nil {
		allowedReal := make([]string, 0, len(dirs)*2)
		for _, d := range dirs {
			base := filepath.Clean(strings.TrimSpace(d))
			if base == "" {
				continue
			}
			allowedReal = append(allowedReal, base)
			if rd, rerr := filepath.EvalSymlinks(base); rerr == nil && rd != base {
				allowedReal = append(allowedReal, rd)
			}
		}
		ok := false
		for _, base := range allowedReal {
			rel, rerr := filepath.Rel(base, realPath)
			if rerr == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				ok = true
				break
			}
		}
		if !ok {
			return "", fmt.Errorf("fencecfg: ca-file %q symlink resolves outside allowed CA directories", trimmed)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("fencecfg: resolve ca-file symlinks: %w", err)
	}
	return cleaned, nil
}

// NodeMatch captures the resolved FAR template, normalized provider, and plug
// value for one Kubernetes Node.
type NodeMatch struct {
	Template Template
	Provider string
	Plug     string
}

// MatchesNode reports whether t's selector matches node's labels.
func (t *Template) MatchesNode(node *corev1.Node) bool {
	if t == nil || node == nil {
		return false
	}
	if t.Selector == nil || t.Selector.Empty() {
		return true
	}
	return t.Selector.Matches(labels.Set(node.Labels))
}

// PlugForNode returns the trimmed nodeparameters plug mapped to nodeName.
func (t *Template) PlugForNode(nodeName string) (string, bool) {
	if t == nil || nodeName == "" {
		return "", false
	}
	plug := strings.TrimSpace(t.NodePlugMap[nodeName])
	return plug, plug != ""
}

// SortTemplates returns a deterministically sorted shallow copy of objs ordered
// by (namespace, name).
func SortTemplates(objs []unstructured.Unstructured) []unstructured.Unstructured {
	sorted := slices.Clone(objs)
	slices.SortFunc(sorted, func(a, b unstructured.Unstructured) int {
		if d := cmp.Compare(a.GetNamespace(), b.GetNamespace()); d != 0 {
			return d
		}
		return cmp.Compare(a.GetName(), b.GetName())
	})
	return sorted
}

// ParseTemplates sorts objs by (namespace, name) and returns all templates
// configured with a supported read-only provider.
func ParseTemplates(objs []unstructured.Unstructured) []Template {
	sorted := SortTemplates(objs)
	out := make([]Template, 0, len(sorted))
	for i := range sorted {
		tmpl := ParseTemplate(&sorted[i])
		if tmpl.Provider != "" {
			out = append(out, tmpl)
		}
	}
	return out
}

// ListTemplates lists and parses all FenceAgentsRemediationTemplate CRs using dyn.
// When the CRD is absent (404/NoMatch), it returns (nil, false, nil).
// On 403 Forbidden, it returns (nil, false, fmt.Errorf("%w: ...", ErrForbidden, err)).
func ListTemplates(ctx context.Context, dyn dynamic.Interface) ([]Template, bool, error) {
	if dyn == nil {
		return nil, false, ErrNoDynamicClient
	}
	list, err := kube.ListAllUnstructured(ctx,
		dyn.Resource(k8smeta.GVRFenceAgentsRemediationTemplate),
		metav1.ListOptions{Limit: kube.DefaultListPageSize})
	if err != nil {
		if kube.IsCRDAbsent(err) {
			return nil, false, nil
		}
		if apierrors.IsForbidden(err) {
			return nil, false, fmt.Errorf("%w: list %s: %w", ErrForbidden, k8smeta.GVRFenceAgentsRemediationTemplate.Resource, err)
		}
		return nil, false, fmt.Errorf("list %s: %w", k8smeta.GVRFenceAgentsRemediationTemplate.Resource, err)
	}
	if list == nil || len(list.Items) == 0 {
		return nil, true, nil
	}
	return ParseTemplates(list.Items), true, nil
}

// MatchNode resolves the single template and nodeparameters plug matching node.
// It distinguishes missing template (ErrTemplateNotFound), missing node mapping
// (ErrMissingNodeMapping), and multiple mapped templates (ErrAmbiguousTemplate).
func MatchNode(templates []Template, node *corev1.Node) (NodeMatch, error) {
	if node == nil {
		return NodeMatch{}, fmt.Errorf("%w: nil node", ErrTemplateNotFound)
	}
	var selectorMatches []Template
	var mapped []NodeMatch
	for i := range templates {
		tmpl := &templates[i]
		if tmpl.Provider == "" || !tmpl.MatchesNode(node) {
			continue
		}
		selectorMatches = append(selectorMatches, *tmpl)
		if plug, ok := tmpl.PlugForNode(node.Name); ok {
			mapped = append(mapped, NodeMatch{
				Template: *tmpl,
				Provider: tmpl.Provider,
				Plug:     plug,
			})
		}
	}
	if len(selectorMatches) == 0 {
		return NodeMatch{}, fmt.Errorf("%w: no template selector matched node %s", ErrTemplateNotFound, node.Name)
	}
	if len(mapped) == 0 {
		if len(selectorMatches) == 1 {
			t := selectorMatches[0]
			return NodeMatch{Template: t, Provider: t.Provider},
				fmt.Errorf("%w: template %s (%s) missing nodeparameters mapping for node %s", ErrMissingNodeMapping, t.Key, t.Provider, node.Name)
		}
		return NodeMatch{}, fmt.Errorf("%w: %d templates matched node %s selector without nodeparameters mapping", ErrMissingNodeMapping, len(selectorMatches), node.Name)
	}
	if len(mapped) > 1 {
		keys := make([]string, 0, len(mapped))
		for i := range mapped {
			keys = append(keys, mapped[i].Template.Key)
		}
		return NodeMatch{}, fmt.Errorf("%w: node %s mapped by %d templates [%s]", ErrAmbiguousTemplate, node.Name, len(mapped), strings.Join(keys, ", "))
	}
	return mapped[0], nil
}

// FilterNodesBySelector returns the subset of nodes matching sel.
func FilterNodesBySelector(nodes []corev1.Node, sel labels.Selector) []corev1.Node {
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

type unionSelector []labels.Selector

func (u unionSelector) Matches(l labels.Labels) bool {
	for _, s := range u {
		if s.Matches(l) {
			return true
		}
	}
	return false
}
func (u unionSelector) Empty() bool                               { return len(u) == 0 }
func (u unionSelector) String() string                            { return "unionSelector" }
func (u unionSelector) Add(...labels.Requirement) labels.Selector { return u }
func (u unionSelector) Requirements() (labels.Requirements, bool) { return nil, false }
func (u unionSelector) DeepCopySelector() labels.Selector {
	cp := make(unionSelector, len(u))
	for i, s := range u {
		cp[i] = s.DeepCopySelector()
	}
	return cp
}
func (u unionSelector) RequiresExactMatch(string) (string, bool) { return "", false }

// EffectiveSelectorForTemplate returns tmpl.Selector when it is already
// scoped (non-empty). Otherwise it inspects nhcs for NodeHealthCheck objects
// referencing tmpl via spec.remediationTemplate or
// spec.escalatingRemediations[*].remediationTemplate and returns the union of
// their spec.selector matchers. Falls back to tmpl.Selector (Everything) when
// no referencing NHC defines a selector.
func EffectiveSelectorForTemplate(tmpl *Template, nhcs []unstructured.Unstructured) labels.Selector {
	if tmpl == nil {
		return labels.Everything()
	}
	if tmpl.Selector != nil && !tmpl.Selector.Empty() {
		return tmpl.Selector
	}
	if tmpl.Obj == nil || len(nhcs) == 0 {
		return tmpl.Selector
	}
	tNS, tName := tmpl.Obj.GetNamespace(), tmpl.Obj.GetName()
	var sels []labels.Selector
	for i := range nhcs {
		nhc := &nhcs[i]
		if !nhcReferencesTemplate(nhc.Object, tNS, tName) {
			continue
		}
		specMap, _ := nhc.Object["spec"].(map[string]any)
		sel := parseTemplateNodeSelector(specMap)
		if sel == nil || sel.Empty() {
			return labels.Everything()
		}
		sels = append(sels, sel)
	}
	switch len(sels) {
	case 0:
		return tmpl.Selector
	case 1:
		return sels[0]
	default:
		return unionSelector(sels)
	}
}

func nhcReferencesTemplate(nhcObj map[string]any, tmplNS, tmplName string) bool {
	specMap, _ := nhcObj["spec"].(map[string]any)
	if specMap == nil {
		return false
	}
	matchRef := func(ref map[string]any) bool {
		if ref == nil {
			return false
		}
		kind, _ := ref["kind"].(string)
		name, _ := ref["name"].(string)
		ns, _ := ref["namespace"].(string)
		return strings.EqualFold(kind, "FenceAgentsRemediationTemplate") &&
			name == tmplName &&
			(tmplNS == "" || ns == "" || ns == tmplNS)
	}
	if rt, ok := specMap["remediationTemplate"].(map[string]any); ok && matchRef(rt) {
		return true
	}
	if esc, ok := specMap["escalatingRemediations"].([]any); ok {
		for _, item := range esc {
			im, _ := item.(map[string]any)
			if im == nil {
				continue
			}
			if rt, ok := im["remediationTemplate"].(map[string]any); ok && matchRef(rt) {
				return true
			}
		}
	}
	return false
}

// ParseTemplate parses one FenceAgentsRemediationTemplate unstructured object
// into a normalized Template. Unsupported or missing agents leave Provider empty.
func ParseTemplate(obj *unstructured.Unstructured) Template {
	if obj == nil {
		return Template{}
	}
	ns := obj.GetNamespace()
	key := obj.GetName()
	if ns != "" {
		key = ns + "/" + obj.GetName()
	}
	out := Template{
		Obj:          obj,
		Key:          key,
		SharedParams: make(map[string]string),
		NodePlugMap:  make(map[string]string),
	}

	specMap, _ := obj.Object["spec"].(map[string]any)
	tmplSpecMap := specMap
	if t, ok := specMap["template"].(map[string]any); ok {
		if ts, ok := t["spec"].(map[string]any); ok {
			tmplSpecMap = ts
		}
	}

	agentRaw, _ := tmplSpecMap["agent"].(string)
	out.Provider = NormalizeProvider(agentRaw)
	if out.Provider == "" {
		return out
	}

	defaultNS := cmp.Or(ns, metav1.NamespaceDefault)
	out.Namespace = defaultNS
	seenSecret := map[SecretRef]bool{}
	addSecret := func(secNS, secName string) {
		secName = strings.TrimSpace(secName)
		if secName == "" {
			return
		}
		if secNS == "" {
			secNS = defaultNS
		}
		ref := SecretRef{Namespace: secNS, Name: secName}
		if !seenSecret[ref] {
			seenSecret[ref] = true
			out.SecretRefs = append(out.SecretRefs, ref)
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
			normK := NormalizeParamKey(rawK)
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
			out.SharedParams[normK] = rawV
		}
	}

	if npRaw, ok := tmplSpecMap["nodeparameters"].(map[string]any); ok {
		// Explicit allowlist of node-identifying plug/address parameters so
		// non-plug per-node knobs (--delay, --action, --ipport, etc.) never
		// populate NodePlugMap and mask ErrMissingNodeMapping.
		plugParamOrder := []string{
			"--plug", "plug", "-n",
			"--port", "port",
			"--ipaddr", "ipaddr", "-a",
			"--ip", "ip",
			"--instance-id", "instance-id", "instance_id",
			"--vps-id", "vps-id", "vps_id",
		}
		for _, pk := range plugParamOrder {
			if inner, ok := npRaw[pk].(map[string]any); ok {
				mergeNodePlugMap(out.NodePlugMap, inner)
			}
		}
	}

	out.Selector = parseTemplateNodeSelector(tmplSpecMap, specMap)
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

// NormalizeProvider maps fence agent executable/name values (e.g.
// "/usr/sbin/fence_contabo" or "fence_datahub") to a supported provider key,
// returning "" when unsupported.
func NormalizeProvider(raw string) string {
	base := strings.ToLower(strings.TrimSpace(path.Base(raw)))
	base = strings.TrimPrefix(base, "fence_")
	switch base {
	case ProviderContabo, ProviderDatahub, ProviderVirtualizor:
		return base
	default:
		return ""
	}
}

// NormalizeParamKey strips leading dashes, lowercases, and converts underscores
// to hyphens so CLI flags and Secret keys resolve uniformly.
func NormalizeParamKey(raw string) string {
	k := strings.TrimSpace(raw)
	k = strings.TrimLeft(k, "-")
	k = strings.ToLower(strings.ReplaceAll(k, "_", "-"))
	return k
}
