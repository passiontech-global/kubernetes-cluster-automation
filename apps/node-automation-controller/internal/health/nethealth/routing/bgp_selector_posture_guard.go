// bgp_selector_posture_guard.go — P08 BGP nodeSelector Zero-Match & Policy
// Selector Blast-Radius Auditor (check ID: "bgp-selector-posture-guard",
// default-ON, strictly observe-only + Escalate).
//
// Presence-gated via AllCRDs so clusters without Calico/Cilium BGP CRDs run
// in O(1) with zero extra API calls.
//
// Audits:
//   - CiliumBGPClusterConfig (v2/v2alpha1), CiliumBGPPeeringPolicy (v2alpha1),
//     and Calico BGPPeer (crd.projectcalico.org/v1) spec.nodeSelector against
//     AllNodes:
//   - zero_match: active selector matches 0 Ready nodes (>=5m)
//   - deprecated_label: references node-role.kubernetes.io/master or
//     beta.kubernetes.io/* / *.beta.kubernetes.io/*
//   - sudden_match_drop: matched Ready node count drops >=50% between sweeps
//     -> immediate critical heal.Escalate + Warning Event
//   - HeavyCadence (30m) pass: NetworkPolicy / CiliumNetworkPolicy selecting 0
//     running pods >=24h (excluding intentionally scaled-to-zero Deployments)
//     or referencing vanished namespaces.
package routing

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/prometheus/client_golang/prometheus"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	// CheckNameBGPSelectorPostureGuard is the registry check ID for P08.
	CheckNameBGPSelectorPostureGuard = "bgp-selector-posture-guard"

	bgpZeroMatchMinAge    = 5 * time.Minute
	bgpNetpolZeroMinAge   = 24 * time.Hour
	bgpEventCooldown      = 30 * time.Minute
	bgpReasonZeroMatch    = "zero_match"
	bgpReasonDeprecated   = "deprecated_label"
	bgpReasonSuddenDrop   = "sudden_match_drop"
	netpolReasonZeroPods  = "zero_match_pods"
	netpolReasonVanishedN = "vanished_namespace"
)

var (
	gvrCiliumBGPClusterConfigV2 = schema.GroupVersionResource{
		Group: "cilium.io", Version: "v2", Resource: "ciliumbgpclusterconfigs",
	}
	gvrCiliumBGPClusterConfigV2Alpha1 = schema.GroupVersionResource{
		Group: "cilium.io", Version: "v2alpha1", Resource: "ciliumbgpclusterconfigs",
	}
	ciliumBGPClusterConfigGVRs = []schema.GroupVersionResource{
		gvrCiliumBGPClusterConfigV2, gvrCiliumBGPClusterConfigV2Alpha1,
	}
	gvrCiliumBGPPeeringPolicyV2Alpha1 = schema.GroupVersionResource{
		Group: "cilium.io", Version: "v2alpha1", Resource: "ciliumbgppeeringpolicies",
	}
	gvrCalicoBGPPeerV1 = schema.GroupVersionResource{
		Group: "crd.projectcalico.org", Version: "v1", Resource: "bgppeers",
	}
)

var (
	bgpSelectorIssueGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_bgp_selector_issue",
		Help: "1 while a BGP policy nodeSelector matches 0 Ready nodes (>=5m), uses deprecated master/beta labels, or dropped >=50% matched nodes.",
	}, []string{"kind", "name", "reason"})

	policySelectorOrphanGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_policy_selector_orphan",
		Help: "1 while a NetworkPolicy or CiliumNetworkPolicy selects 0 running pods (>=24h) or references a vanished namespace.",
	}, []string{"kind", "namespace", "name", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		bgpSelectorIssueGauge,
		policySelectorOrphanGauge,
	)
}

type bgpSelectorPostureState struct {
	prevMatches    map[string]int
	prevZeroKeys   map[string]bool
	heavyCadence   probefw.HeavyCadence
	netpolSeen     state.FirstSeenLedger
	netpolEmitted  state.GaugeLedger[string]
	lastNetpolHits []bgpNetpolFinding
}

type bgpNetpolFinding struct {
	kind   string
	ns     string
	name   string
	reason string
	detail string
	uid    types.UID
	apiVer string
}

// NewBGPSelectorPostureGuard constructs the P08 bgp-selector-posture-guard
// check backed by probefw.NewManagedCheck.
func NewBGPSelectorPostureGuard(d *probefw.Deps) probefw.Check {
	st := &bgpSelectorPostureState{
		prevMatches:  map[string]int{},
		prevZeroKeys: map[string]bool{},
		heavyCadence: probefw.HeavyCadence{
			Interval:   probefw.HeavyScanInterval,
			StaggerKey: CheckNameBGPSelectorPostureGuard,
		},
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameBGPSelectorPostureGuard,
		Gauge:         bgpSelectorIssueGauge,
		WhyPrefix:     "bgp/policy selector posture issues: ",
		JoinSep:       ", ",
		EventCooldown: bgpEventCooldown,
		EventMaxSweep: 10,
		Run: func(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
			return st.run(ctx, sc)
		},
	})
}

func (st *bgpSelectorPostureState) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	now := sc.Now
	ctx = heal.WithModuleIfUnset(ctx, sc.Check.SpecName())

	installedCRDs, crdKnown, crdErr := loadBGPAuditCRDs(ctx, sc.Deps)
	if crdErr != nil {
		return sc.CarryInfraFinish("crd list error", fmt.Errorf("list crds: %w", crdErr))
	}

	hasBGPCRD := !crdKnown ||
		installedCRDs["cilium.io/ciliumbgpclusterconfigs"] ||
		installedCRDs["cilium.io/ciliumbgppeeringpolicies"] ||
		installedCRDs["crd.projectcalico.org/bgppeers"]

	if hasBGPCRD && sc.Deps.Dyn != nil {
		if abortRes := st.auditBGPSelPosture(ctx, sc, installedCRDs, crdKnown, now); abortRes != nil {
			return *abortRes
		}
	} else {
		clear(st.prevMatches)
		clear(st.prevZeroKeys)
	}

	// HeavyCadence (30m) pass: audit NetworkPolicy / CiliumNetworkPolicy.
	st.auditPolicyBlastRadius(ctx, sc, installedCRDs, crdKnown, now)

	return sc.Finish()
}

func loadBGPAuditCRDs(ctx context.Context, d *probefw.Deps) (map[string]bool, bool, error) {
	if d.Dyn == nil && (d.NodeReader == nil || !kube.CRDInformerEnabled()) {
		return nil, false, nil
	}
	crds, err := d.AllCRDs(ctx)
	if err != nil {
		if kube.IsCRDAbsent(err) || apierrors.IsForbidden(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	out := make(map[string]bool, len(crds))
	for i := range crds {
		if crds[i].DeletionTimestamp == nil {
			out[crds[i].Spec.Group+"/"+crds[i].Spec.Names.Plural] = true
		}
	}
	return out, true, nil
}

type bgpPolicyTarget struct {
	kind   string
	apiVer string
	cr     *unstructured.Unstructured
}

func (st *bgpSelectorPostureState) auditBGPSelPosture(
	ctx context.Context,
	sc *probefw.SweepContext,
	installedCRDs map[string]bool,
	crdKnown bool,
	now time.Time,
) *probefw.Result {
	if st.prevZeroKeys == nil {
		st.prevZeroKeys = make(map[string]bool)
	}
	nodes, err := sc.Deps.AllNodes(ctx)
	if err != nil {
		res := sc.CarryInfraFinish("node list error", fmt.Errorf("list nodes: %w", err))
		return &res
	}

	var readyNodes []*corev1.Node
	for i := range nodes {
		n := &nodes[i]
		if kube.NodeReady(n) && !kube.IsVirtualNode(n) {
			readyNodes = append(readyNodes, n)
		}
	}

	var targets []bgpPolicyTarget
	failedKinds := make(map[string]bool)
	if !crdKnown || installedCRDs["cilium.io/ciliumbgpclusterconfigs"] {
		items, gvr, lerr := kube.ListFirstGVR(ctx, ciliumBGPClusterConfigGVRs, sc.Deps.SafeAllUnstructured)
		if lerr != nil && !kube.IsCRDAbsent(lerr) {
			failedKinds["CiliumBGPClusterConfig"] = true
			if apierrors.IsForbidden(lerr) {
				sc.CarryLedgerWhere("CiliumBGPClusterConfig list forbidden (403)", bgpKindPred("CiliumBGPClusterConfig"))
			} else {
				sc.CarryLedgerWhere("CiliumBGPClusterConfig list error", bgpKindPred("CiliumBGPClusterConfig"))
				sc.Report.InfraErr(fmt.Errorf("list ciliumbgpclusterconfigs: %w", lerr))
			}
		} else if lerr == nil {
			for i := range items {
				targets = append(targets, bgpPolicyTarget{
					kind:   "CiliumBGPClusterConfig",
					apiVer: gvr.GroupVersion().String(),
					cr:     &items[i],
				})
			}
		}
	}
	if !crdKnown || installedCRDs["cilium.io/ciliumbgppeeringpolicies"] {
		items, lerr := sc.Deps.SafeAllUnstructured(ctx, gvrCiliumBGPPeeringPolicyV2Alpha1)
		if lerr != nil && !kube.IsCRDAbsent(lerr) {
			failedKinds["CiliumBGPPeeringPolicy"] = true
			if apierrors.IsForbidden(lerr) {
				sc.CarryLedgerWhere("CiliumBGPPeeringPolicy list forbidden (403)", bgpKindPred("CiliumBGPPeeringPolicy"))
			} else {
				sc.CarryLedgerWhere("CiliumBGPPeeringPolicy list error", bgpKindPred("CiliumBGPPeeringPolicy"))
				sc.Report.InfraErr(fmt.Errorf("list ciliumbgppeeringpolicies: %w", lerr))
			}
		} else if lerr == nil {
			for i := range items {
				targets = append(targets, bgpPolicyTarget{
					kind:   "CiliumBGPPeeringPolicy",
					apiVer: gvrCiliumBGPPeeringPolicyV2Alpha1.GroupVersion().String(),
					cr:     &items[i],
				})
			}
		}
	}
	if !crdKnown || installedCRDs["crd.projectcalico.org/bgppeers"] {
		items, lerr := sc.Deps.SafeAllUnstructured(ctx, gvrCalicoBGPPeerV1)
		if lerr != nil && !kube.IsCRDAbsent(lerr) {
			failedKinds["BGPPeer"] = true
			if apierrors.IsForbidden(lerr) {
				sc.CarryLedgerWhere("BGPPeer list forbidden (403)", bgpKindPred("BGPPeer"))
			} else {
				sc.CarryLedgerWhere("BGPPeer list error", bgpKindPred("BGPPeer"))
				sc.Report.InfraErr(fmt.Errorf("list bgppeers: %w", lerr))
			}
		} else if lerr == nil {
			for i := range items {
				targets = append(targets, bgpPolicyTarget{
					kind:   "BGPPeer",
					apiVer: gvrCalicoBGPPeerV1.GroupVersion().String(),
					cr:     &items[i],
				})
			}
		}
	}

	livePolicies := make(map[string]bool, len(targets))
	for _, tgt := range targets {
		if tgt.cr.GetDeletionTimestamp() != nil {
			continue
		}
		name := tgt.cr.GetName()
		policyKey := tgt.kind + "/" + name
		livePolicies[policyKey] = true

		matchCount, refKeys, evalErr := evaluateBGPNodeSelector(tgt.kind, tgt.cr, readyNodes)
		if evalErr != nil {
			delete(st.prevZeroKeys, "bgp-zero/"+policyKey)
			detail := fmt.Sprintf("%s/%s invalid nodeSelector: %v", tgt.kind, name, evalErr)
			sc.Emit(policyKey+"/"+bgpReasonZeroMatch, []string{tgt.kind, name, bgpReasonZeroMatch}, detail)
			continue
		}

		// 1. Deprecated label audit (node-role.kubernetes.io/master, beta.kubernetes.io/*).
		if depKeys := findDeprecatedLabels(refKeys); len(depKeys) > 0 {
			detail := fmt.Sprintf("%s/%s uses deprecated label(s): %s", tgt.kind, name, strings.Join(depKeys, ","))
			sc.Emit(policyKey+"/"+bgpReasonDeprecated, []string{tgt.kind, name, bgpReasonDeprecated}, detail)
			emitBGPEventAndEscalate(ctx, sc, "warning", "BGPSelectorDeprecatedLabel", "bgp_selector_deprecated_label",
				tgt.kind, tgt.apiVer, name, tgt.cr.GetUID(), detail,
				fmt.Sprintf("Replace deprecated node labels (%s) in %s/%s spec.nodeSelector with GA topology/control-plane labels",
					strings.Join(depKeys, ","), tgt.kind, name), now)
		}

		// 2. Sudden match drop (>=50% drop in matched Ready nodes between sweeps).
		if prev, seen := st.prevMatches[policyKey]; seen && prev > 0 && matchCount*2 <= prev {
			detail := fmt.Sprintf("%s/%s matched Ready nodes dropped >=50%% (%d -> %d)", tgt.kind, name, prev, matchCount)
			sc.Emit(policyKey+"/"+bgpReasonSuddenDrop, []string{tgt.kind, name, bgpReasonSuddenDrop}, detail)
			emitBGPEventAndEscalate(ctx, sc, "critical", "BGPSelectorSuddenMatchDrop", "bgp_selector_sudden_match_drop",
				tgt.kind, tgt.apiVer, name, tgt.cr.GetUID(), detail,
				fmt.Sprintf("Inspect recent Node label changes or %s/%s spec.nodeSelector; matched Ready nodes dropped from %d to %d",
					tgt.kind, name, prev, matchCount), now)
		}
		st.prevMatches[policyKey] = matchCount

		// 3. Zero-match sustained >=5m.
		fsKey := "bgp-zero/" + policyKey
		if matchCount == 0 {
			st.prevZeroKeys[fsKey] = true
			if sc.Persisted(fsKey, bgpZeroMatchMinAge) {
				detail := fmt.Sprintf("%s/%s nodeSelector matches 0 Ready nodes (>=%s)", tgt.kind, name, bgpZeroMatchMinAge)
				sc.Emit(policyKey+"/"+bgpReasonZeroMatch, []string{tgt.kind, name, bgpReasonZeroMatch}, detail)
				emitBGPEventAndEscalate(ctx, sc, "critical", "BGPSelectorZeroMatch", "bgp_selector_zero_match",
					tgt.kind, tgt.apiVer, name, tgt.cr.GetUID(), detail,
					fmt.Sprintf("Fix %s/%s spec.nodeSelector or restore matching Ready node labels to prevent BGP peering collapse",
						tgt.kind, name), now)
			}
		} else {
			delete(st.prevZeroKeys, fsKey)
		}
	}

	for k := range st.prevMatches {
		if !livePolicies[k] {
			kind, _, _ := strings.Cut(k, "/")
			if failedKinds[kind] {
				continue
			}
			delete(st.prevMatches, k)
		}
	}
	for fsKey := range st.prevZeroKeys {
		rest := strings.TrimPrefix(fsKey, "bgp-zero/")
		if livePolicies[rest] {
			continue
		}
		kind, _, _ := strings.Cut(rest, "/")
		if failedKinds[kind] {
			sc.TrackFirstSeen(fsKey)
			continue
		}
		delete(st.prevZeroKeys, fsKey)
	}
	return nil
}

func bgpKindPred(kind string) func(key string, lv []string) bool {
	return func(_ string, lv []string) bool {
		return len(lv) > 0 && lv[0] == kind
	}
}

func emitBGPEventAndEscalate(
	ctx context.Context,
	sc *probefw.SweepContext,
	severity, evReason, guardrailReason, kind, apiVer, name string,
	uid types.UID,
	detail, hint string,
	now time.Time,
) {
	if sc.Events != nil && sc.Deps.CS != nil {
		sc.Events.Emit(ctx, guardrailReason+"/"+kind+"/"+name, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("bgp-sel-"+strings.ToLower(kind), name+"-"+guardrailReason, now),
			Namespace: metav1.NamespaceDefault,
			Reason:    evReason,
			Note:      detail,
			Regarding: corev1.ObjectReference{
				APIVersion: apiVer,
				Kind:       kind,
				Name:       name,
				UID:        uid,
			},
			ReportingInstance: sc.Check.SpecName(),
		})
	}
	heal.ResolvePolicy(ctx, sc.Deps.Policy).Escalate(ctx, heal.EscalationEvent{
		SourceModule:      sc.Check.SpecName(),
		Severity:          severity,
		GuardrailReason:   guardrailReason,
		TargetKind:        kind,
		TargetName:        name,
		EvidenceSummary:   detail,
		ManualRunbookHint: hint,
	})
}

func evaluateBGPNodeSelector(kind string, cr *unstructured.Unstructured, readyNodes []*corev1.Node) (int, []string, error) {
	if kind == "BGPPeer" {
		return evaluateCalicoBGPPeer(cr, readyNodes)
	}
	rawSel, found := k8smeta.NestedMap(cr.Object, "spec", "nodeSelector")
	if !found || len(rawSel) == 0 {
		return len(readyNodes), nil, nil
	}
	ls, refKeys := parseK8sLabelSelectorMap(rawSel)
	sel, err := metav1.LabelSelectorAsSelector(ls)
	if err != nil {
		return 0, refKeys, err
	}
	matched := 0
	for _, n := range readyNodes {
		if sel.Matches(labels.Set(n.Labels)) {
			matched++
		}
	}
	return matched, refKeys, nil
}

func evaluateCalicoBGPPeer(cr *unstructured.Unstructured, readyNodes []*corev1.Node) (int, []string, error) {
	nodePin, _ := k8smeta.NestedString(cr.Object, "spec", "node")
	rawVal, found, err := unstructured.NestedFieldNoCopy(cr.Object, "spec", "nodeSelector")
	if err != nil {
		return 0, nil, err
	}

	var matchNode func(*corev1.Node) bool
	var refKeys []string

	switch v := rawVal.(type) {
	case nil:
		matchNode = func(*corev1.Node) bool { return true }
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" || trimmed == "all()" || trimmed == "global()" {
			matchNode = func(*corev1.Node) bool { return true }
		} else {
			ast, keys, perr := parseCalicoSelector(trimmed)
			if perr != nil {
				return 0, keys, perr
			}
			refKeys = keys
			matchNode = func(n *corev1.Node) bool { return ast.eval(n.Labels) }
		}
	case map[string]any:
		if !found || len(v) == 0 {
			matchNode = func(*corev1.Node) bool { return true }
		} else {
			ls, keys := parseK8sLabelSelectorMap(v)
			refKeys = keys
			sel, serr := metav1.LabelSelectorAsSelector(ls)
			if serr != nil {
				return 0, refKeys, serr
			}
			matchNode = func(n *corev1.Node) bool { return sel.Matches(labels.Set(n.Labels)) }
		}
	default:
		return 0, nil, fmt.Errorf("unsupported BGPPeer spec.nodeSelector type %T", rawVal)
	}

	matched := 0
	for _, n := range readyNodes {
		if nodePin != "" && n.Name != nodePin {
			continue
		}
		if matchNode(n) {
			matched++
		}
	}
	return matched, refKeys, nil
}

func parseK8sLabelSelectorMap(raw map[string]any) (*metav1.LabelSelector, []string) {
	ls := &metav1.LabelSelector{}
	var refKeys []string
	if mlRaw, ok := raw["matchLabels"].(map[string]any); ok {
		ml := make(map[string]string, len(mlRaw))
		for k, v := range mlRaw {
			refKeys = append(refKeys, k)
			if s, ok := v.(string); ok {
				ml[k] = s
			}
		}
		if len(ml) > 0 {
			ls.MatchLabels = ml
		}
	}
	if meRaw, ok := raw["matchExpressions"].([]any); ok {
		for _, item := range meRaw {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			key, _ := m["key"].(string)
			op, _ := m["operator"].(string)
			if key != "" {
				refKeys = append(refKeys, key)
			}
			var vals []string
			switch vs := m["values"].(type) {
			case []any:
				for _, x := range vs {
					if s, ok := x.(string); ok {
						vals = append(vals, s)
					}
				}
			case []string:
				vals = append(vals, vs...)
			}
			ls.MatchExpressions = append(ls.MatchExpressions, metav1.LabelSelectorRequirement{
				Key:      key,
				Operator: metav1.LabelSelectorOperator(op),
				Values:   vals,
			})
		}
	}
	return ls, refKeys
}

func findDeprecatedLabels(keys []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, k := range keys {
		if isDeprecatedNodeLabel(k) && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

func isDeprecatedNodeLabel(k string) bool {
	return k == "node-role.kubernetes.io/master" ||
		strings.HasPrefix(k, "beta.kubernetes.io/") ||
		strings.Contains(k, ".beta.kubernetes.io/")
}

// ---------------------------------------------------------------------------
// Calico nodeSelector expression parser (supports all(), global(), has(k),
// k == 'v', k != 'v', k in {'a','b'}, k not in {'a','b'}, &&, ||, !, (...)).
// ---------------------------------------------------------------------------

type calicoExpr interface {
	eval(lbls map[string]string) bool
}

type calicoConstExpr bool

func (c calicoConstExpr) eval(map[string]string) bool { return bool(c) }

type calicoNotExpr struct{ inner calicoExpr }

func (n calicoNotExpr) eval(lbls map[string]string) bool { return !n.inner.eval(lbls) }

type calicoAndExpr struct{ left, right calicoExpr }

func (a calicoAndExpr) eval(lbls map[string]string) bool {
	return a.left.eval(lbls) && a.right.eval(lbls)
}

type calicoOrExpr struct{ left, right calicoExpr }

func (o calicoOrExpr) eval(lbls map[string]string) bool {
	return o.left.eval(lbls) || o.right.eval(lbls)
}

type calicoHasExpr struct{ key string }

func (h calicoHasExpr) eval(lbls map[string]string) bool {
	_, ok := lbls[h.key]
	return ok
}

type calicoCmpExpr struct {
	key string
	eq  bool
	val string
}

func (c calicoCmpExpr) eval(lbls map[string]string) bool {
	v, ok := lbls[c.key]
	if c.eq {
		return ok && v == c.val
	}
	return !ok || v != c.val
}

type calicoInExpr struct {
	key  string
	not  bool
	vals map[string]bool
}

func (in calicoInExpr) eval(lbls map[string]string) bool {
	v, ok := lbls[in.key]
	hit := ok && in.vals[v]
	if in.not {
		return !hit
	}
	return hit
}

type calicoParser struct {
	src  string
	pos  int
	keys []string
}

func parseCalicoSelector(src string) (calicoExpr, []string, error) {
	p := &calicoParser{src: src}
	expr, err := p.parseOr()
	if err != nil {
		return nil, p.keys, err
	}
	p.skipWS()
	if p.pos < len(p.src) {
		return nil, p.keys, fmt.Errorf("unexpected trailing token at %d: %q", p.pos, p.src[p.pos:])
	}
	return expr, p.keys, nil
}

func (p *calicoParser) skipWS() {
	for p.pos < len(p.src) && unicode.IsSpace(rune(p.src[p.pos])) {
		p.pos++
	}
}

func (p *calicoParser) parseOr() (calicoExpr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for {
		p.skipWS()
		if !strings.HasPrefix(p.src[p.pos:], "||") {
			return left, nil
		}
		p.pos += 2
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = calicoOrExpr{left: left, right: right}
	}
}

func (p *calicoParser) parseAnd() (calicoExpr, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for {
		p.skipWS()
		if !strings.HasPrefix(p.src[p.pos:], "&&") {
			return left, nil
		}
		p.pos += 2
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = calicoAndExpr{left: left, right: right}
	}
}

func (p *calicoParser) parseUnary() (calicoExpr, error) {
	p.skipWS()
	if p.pos < len(p.src) && p.src[p.pos] == '!' {
		p.pos++
		inner, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return calicoNotExpr{inner: inner}, nil
	}
	return p.parsePrimary()
}

func (p *calicoParser) parsePrimary() (calicoExpr, error) {
	p.skipWS()
	if p.pos >= len(p.src) {
		return nil, errors.New("unexpected end of selector")
	}
	if p.src[p.pos] == '(' {
		p.pos++
		expr, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != ')' {
			return nil, errors.New("missing ')'")
		}
		p.pos++
		return expr, nil
	}

	ident := p.readIdent()
	if ident == "" {
		return nil, fmt.Errorf("expected identifier at %d", p.pos)
	}
	p.skipWS()
	if p.pos < len(p.src) && p.src[p.pos] == '(' {
		p.pos++
		switch ident {
		case "all", "global":
			p.skipWS()
			if p.pos >= len(p.src) || p.src[p.pos] != ')' {
				return nil, fmt.Errorf("expected ')' after %s(", ident)
			}
			p.pos++
			return calicoConstExpr(true), nil
		case "has":
			p.skipWS()
			key := p.readIdent()
			if key == "" {
				return nil, errors.New("expected label key in has()")
			}
			p.keys = append(p.keys, key)
			p.skipWS()
			if p.pos >= len(p.src) || p.src[p.pos] != ')' {
				return nil, fmt.Errorf("expected ')' after has(%s", key)
			}
			p.pos++
			return calicoHasExpr{key: key}, nil
		default:
			return nil, fmt.Errorf("unknown selector function %q", ident)
		}
	}

	p.keys = append(p.keys, ident)
	p.skipWS()
	switch {
	case strings.HasPrefix(p.src[p.pos:], "=="):
		p.pos += 2
		val, err := p.readLiteral()
		if err != nil {
			return nil, err
		}
		return calicoCmpExpr{key: ident, eq: true, val: val}, nil
	case strings.HasPrefix(p.src[p.pos:], "!="):
		p.pos += 2
		val, err := p.readLiteral()
		if err != nil {
			return nil, err
		}
		return calicoCmpExpr{key: ident, eq: false, val: val}, nil
	case p.matchWord("not"):
		p.skipWS()
		if !p.matchWord("in") {
			return nil, errors.New("expected 'in' after 'not'")
		}
		set, err := p.readStringSet()
		if err != nil {
			return nil, err
		}
		return calicoInExpr{key: ident, not: true, vals: set}, nil
	case p.matchWord("in"):
		set, err := p.readStringSet()
		if err != nil {
			return nil, err
		}
		return calicoInExpr{key: ident, not: false, vals: set}, nil
	default:
		return nil, fmt.Errorf("expected operator after %q", ident)
	}
}

func (p *calicoParser) readIdent() string {
	start := p.pos
	for p.pos < len(p.src) {
		ch := p.src[p.pos]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.' || ch == '/' {
			p.pos++
			continue
		}
		break
	}
	return p.src[start:p.pos]
}

func (p *calicoParser) matchWord(word string) bool {
	if !strings.HasPrefix(p.src[p.pos:], word) {
		return false
	}
	after := p.pos + len(word)
	if after < len(p.src) && (unicode.IsLetter(rune(p.src[after])) || unicode.IsDigit(rune(p.src[after])) || p.src[after] == '_') {
		return false
	}
	p.pos = after
	return true
}

func (p *calicoParser) readLiteral() (string, error) {
	p.skipWS()
	if p.pos >= len(p.src) {
		return "", errors.New("expected string literal")
	}
	quote := p.src[p.pos]
	if quote != '\'' && quote != '"' {
		return "", fmt.Errorf("expected quoted literal at %d", p.pos)
	}
	p.pos++
	start := p.pos
	for p.pos < len(p.src) && p.src[p.pos] != quote {
		p.pos++
	}
	if p.pos >= len(p.src) {
		return "", errors.New("unterminated string literal")
	}
	val := p.src[start:p.pos]
	p.pos++
	return val, nil
}

func (p *calicoParser) readStringSet() (map[string]bool, error) {
	p.skipWS()
	if p.pos >= len(p.src) || p.src[p.pos] != '{' {
		return nil, errors.New("expected '{'")
	}
	p.pos++
	out := map[string]bool{}
	for {
		p.skipWS()
		if p.pos < len(p.src) && p.src[p.pos] == '}' {
			p.pos++
			return out, nil
		}
		lit, err := p.readLiteral()
		if err != nil {
			return nil, err
		}
		out[lit] = true
		p.skipWS()
		if p.pos < len(p.src) && p.src[p.pos] == ',' {
			p.pos++
			continue
		}
		if p.pos < len(p.src) && p.src[p.pos] == '}' {
			p.pos++
			return out, nil
		}
		return nil, errors.New("expected ',' or '}' in set")
	}
}

// ---------------------------------------------------------------------------
// HeavyCadence (30m) NetworkPolicy / CiliumNetworkPolicy blast-radius audit
// ---------------------------------------------------------------------------

func (st *bgpSelectorPostureState) auditPolicyBlastRadius(
	ctx context.Context,
	sc *probefw.SweepContext,
	installedCRDs map[string]bool,
	crdKnown bool,
	now time.Time,
) {
	if st.heavyCadence.Interval <= 0 && st.heavyCadence.Cycles <= 0 {
		st.heavyCadence.Interval = probefw.HeavyScanInterval
	}
	if st.heavyCadence.StaggerKey == "" {
		st.heavyCadence.StaggerKey = CheckNameBGPSelectorPostureGuard
	}

	var netpolRep probefw.SweepReport
	res := st.heavyCadence.RunIn(ctx, now, func() probefw.Result {
		findings, scanErr := st.scanPoliciesHeavy(ctx, sc, installedCRDs, crdKnown, now)
		if scanErr != nil {
			return probefw.Result{Infra: scanErr}
		}
		st.lastNetpolHits = findings
		return probefw.Result{Pass: true}
	})
	if res.Infra != nil {
		netpolRep.CarryLedgerTo(&st.netpolEmitted, "policy audit error", &sc.Report, nil)
		netpolRep.Close(&st.netpolEmitted, policySelectorOrphanGauge.DeleteLabelValues)
		sc.Report.InfraErr(res.Infra)
		return
	}

	for _, f := range st.lastNetpolHits {
		key := f.kind + "/" + f.ns + "/" + f.name + "/" + f.reason
		netpolRep.Flag(policySelectorOrphanGauge, key, []string{f.kind, f.ns, f.name, f.reason})
		sc.Report.Find(f.detail)
	}
	netpolRep.Close(&st.netpolEmitted, policySelectorOrphanGauge.DeleteLabelValues)
}

func (st *bgpSelectorPostureState) scanPoliciesHeavy(
	ctx context.Context,
	sc *probefw.SweepContext,
	installedCRDs map[string]bool,
	crdKnown bool,
	now time.Time,
) ([]bgpNetpolFinding, error) {
	var nps []networkingv1.NetworkPolicy
	if sc.Deps.CS != nil {
		list, err := sc.Deps.AllNetworkPolicies(ctx)
		if err != nil && !apierrors.IsForbidden(err) && !kube.IsCRDAbsent(err) {
			return nil, fmt.Errorf("list networkpolicies: %w", err)
		}
		nps = list
	}

	var cnps []unstructured.Unstructured
	if sc.Deps.Dyn != nil && (!crdKnown || installedCRDs["cilium.io/ciliumnetworkpolicies"]) {
		list, err := sc.Deps.SafeAllUnstructured(ctx, k8smeta.GVRCiliumNetworkPolicy)
		if err != nil && !apierrors.IsForbidden(err) && !kube.IsCRDAbsent(err) {
			return nil, fmt.Errorf("list ciliumnetworkpolicies: %w", err)
		}
		cnps = list
	}

	if len(nps) == 0 && len(cnps) == 0 {
		st.netpolSeen.Prune(func(string) bool { return false })
		return nil, nil
	}

	nss, nsErr := sc.Deps.AllNamespaces(ctx)
	if nsErr != nil {
		return nil, fmt.Errorf("list namespaces: %w", nsErr)
	}
	liveNS := make(map[string]bool, len(nss))
	for i := range nss {
		liveNS[nss[i].Name] = true
	}

	pods, podErr := sc.Deps.AllPods(ctx)
	if podErr != nil {
		return nil, fmt.Errorf("list pods: %w", podErr)
	}
	runningPodsByNS := map[string][]*corev1.Pod{}
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil || p.Status.Phase != corev1.PodRunning {
			continue
		}
		runningPodsByNS[p.Namespace] = append(runningPodsByNS[p.Namespace], p)
	}

	deps, depErr := sc.Deps.AllDeployments(ctx)
	if depErr != nil {
		return nil, fmt.Errorf("list deployments: %w", depErr)
	}
	zeroDeploysByNS := map[string][]appsv1.Deployment{}
	for i := range deps {
		if deps[i].DeletionTimestamp == nil && deps[i].Spec.Replicas != nil && *deps[i].Spec.Replicas == 0 {
			zeroDeploysByNS[deps[i].Namespace] = append(zeroDeploysByNS[deps[i].Namespace], deps[i])
		}
	}

	liveFirstSeen := map[string]bool{}
	var findings []bgpNetpolFinding

	for i := range nps {
		np := &nps[i]
		if np.DeletionTimestamp != nil {
			continue
		}
		if vanished := vanishedNamespacesInK8sNetPol(np, liveNS); len(vanished) > 0 {
			detail := fmt.Sprintf("NetworkPolicy/%s/%s references vanished namespace(s): %s",
				np.Namespace, np.Name, strings.Join(vanished, ","))
			findings = append(findings, bgpNetpolFinding{
				kind: "NetworkPolicy", ns: np.Namespace, name: np.Name,
				reason: netpolReasonVanishedN, detail: detail,
				uid: np.UID, apiVer: networkingv1.SchemeGroupVersion.String(),
			})
		}

		sel, serr := metav1.LabelSelectorAsSelector(&np.Spec.PodSelector)
		if serr != nil {
			continue
		}
		if !anyPodMatches(runningPodsByNS[np.Namespace], sel) &&
			!anyZeroDeployMatches(zeroDeploysByNS[np.Namespace], sel) {
			fsKey := "netpol/NetworkPolicy/" + np.Namespace + "/" + np.Name
			liveFirstSeen[fsKey] = true
			if probefw.Persisted(&st.netpolSeen, fsKey, now, bgpNetpolZeroMinAge, sc.Log) {
				detail := fmt.Sprintf("NetworkPolicy/%s/%s selects 0 running pods (>=%s)",
					np.Namespace, np.Name, bgpNetpolZeroMinAge)
				findings = append(findings, bgpNetpolFinding{
					kind: "NetworkPolicy", ns: np.Namespace, name: np.Name,
					reason: netpolReasonZeroPods, detail: detail,
					uid: np.UID, apiVer: networkingv1.SchemeGroupVersion.String(),
				})
			}
		}
	}

	for i := range cnps {
		u := &cnps[i]
		if u.GetDeletionTimestamp() != nil {
			continue
		}
		ns, name := u.GetNamespace(), u.GetName()
		specs := kube.ExtractCiliumSpecs(u)
		if len(specs) == 0 {
			continue
		}

		if vanished := vanishedNamespacesInCiliumPolicy(specs, liveNS); len(vanished) > 0 {
			detail := fmt.Sprintf("CiliumNetworkPolicy/%s/%s references vanished namespace(s): %s",
				ns, name, strings.Join(vanished, ","))
			findings = append(findings, bgpNetpolFinding{
				kind: "CiliumNetworkPolicy", ns: ns, name: name,
				reason: netpolReasonVanishedN, detail: detail,
				uid: u.GetUID(), apiVer: k8smeta.GVRCiliumNetworkPolicy.GroupVersion().String(),
			})
		}

		if !ciliumSpecsTargetPods(specs) {
			continue
		}
		if !anyPodMatchesCiliumSpecs(specs, ns, runningPodsByNS[ns]) &&
			!anyZeroDeployMatchesCiliumSpecs(specs, ns, zeroDeploysByNS[ns]) {
			fsKey := "netpol/CiliumNetworkPolicy/" + ns + "/" + name
			liveFirstSeen[fsKey] = true
			if probefw.Persisted(&st.netpolSeen, fsKey, now, bgpNetpolZeroMinAge, sc.Log) {
				detail := fmt.Sprintf("CiliumNetworkPolicy/%s/%s selects 0 running pods (>=%s)",
					ns, name, bgpNetpolZeroMinAge)
				findings = append(findings, bgpNetpolFinding{
					kind: "CiliumNetworkPolicy", ns: ns, name: name,
					reason: netpolReasonZeroPods, detail: detail,
					uid: u.GetUID(), apiVer: k8smeta.GVRCiliumNetworkPolicy.GroupVersion().String(),
				})
			}
		}
	}

	st.netpolSeen.Prune(func(k string) bool { return liveFirstSeen[k] })

	slices.SortFunc(findings, func(a, b bgpNetpolFinding) int {
		if d := cmp.Compare(a.kind, b.kind); d != 0 {
			return d
		}
		if d := cmp.Compare(a.ns, b.ns); d != 0 {
			return d
		}
		if d := cmp.Compare(a.name, b.name); d != 0 {
			return d
		}
		return cmp.Compare(a.reason, b.reason)
	})
	return findings, nil
}

func anyPodMatches(pods []*corev1.Pod, sel labels.Selector) bool {
	for _, p := range pods {
		if sel.Matches(labels.Set(p.Labels)) {
			return true
		}
	}
	return false
}

func anyZeroDeployMatches(deps []appsv1.Deployment, sel labels.Selector) bool {
	for i := range deps {
		if sel.Matches(labels.Set(deps[i].Spec.Template.Labels)) {
			return true
		}
	}
	return false
}

func ciliumSpecsTargetPods(specs []map[string]any) bool {
	for _, sp := range specs {
		if epRaw, ok := sp["endpointSelector"].(map[string]any); ok {
			if hasReservedCiliumSelector(epRaw) {
				continue
			}
			return true
		}
		if sp["nodeSelector"] == nil {
			return true
		}
	}
	return false
}

func hasReservedCiliumSelector(epRaw map[string]any) bool {
	if ml, ok := epRaw["matchLabels"].(map[string]any); ok {
		for k := range ml {
			if strings.HasPrefix(strings.TrimPrefix(k, "k8s:"), "reserved:") {
				return true
			}
		}
	}
	if me, ok := epRaw["matchExpressions"].([]any); ok {
		for _, item := range me {
			if m, ok := item.(map[string]any); ok {
				k, _ := m["key"].(string)
				if strings.HasPrefix(strings.TrimPrefix(k, "k8s:"), "reserved:") {
					return true
				}
			}
		}
	}
	return false
}

func anyPodMatchesCiliumSpecs(specs []map[string]any, ns string, pods []*corev1.Pod) bool {
	for _, p := range pods {
		lbls := labels.Set(p.Labels)
		for _, sp := range specs {
			if kube.CiliumSpecMatchesPod(sp, ns, lbls, false) {
				return true
			}
		}
	}
	return false
}

func anyZeroDeployMatchesCiliumSpecs(specs []map[string]any, ns string, deps []appsv1.Deployment) bool {
	for i := range deps {
		lbls := labels.Set(deps[i].Spec.Template.Labels)
		for _, sp := range specs {
			if kube.CiliumSpecMatchesPod(sp, ns, lbls, false) {
				return true
			}
		}
	}
	return false
}

func vanishedNamespacesInK8sNetPol(np *networkingv1.NetworkPolicy, liveNS map[string]bool) []string {
	var vanished []string
	checkSel := func(sel *metav1.LabelSelector) {
		if sel == nil {
			return
		}
		if name, ok := sel.MatchLabels["kubernetes.io/metadata.name"]; ok && name != "" && !liveNS[name] {
			vanished = append(vanished, name)
		}
		for _, req := range sel.MatchExpressions {
			if req.Key == "kubernetes.io/metadata.name" && req.Operator == metav1.LabelSelectorOpIn && len(req.Values) > 0 {
				anyLive := false
				for _, v := range req.Values {
					if liveNS[v] {
						anyLive = true
						break
					}
				}
				if !anyLive {
					vanished = append(vanished, req.Values...)
				}
			}
		}
	}
	for i := range np.Spec.Ingress {
		for j := range np.Spec.Ingress[i].From {
			checkSel(np.Spec.Ingress[i].From[j].NamespaceSelector)
		}
	}
	for i := range np.Spec.Egress {
		for j := range np.Spec.Egress[i].To {
			checkSel(np.Spec.Egress[i].To[j].NamespaceSelector)
		}
	}
	return dedupeSortedStrings(vanished)
}

func vanishedNamespacesInCiliumPolicy(specs []map[string]any, liveNS map[string]bool) []string {
	var vanished []string
	checkEndpointSel := func(raw map[string]any) {
		if raw == nil {
			return
		}
		if ml, ok := raw["matchLabels"].(map[string]any); ok {
			for _, key := range []string{"k8s:io.kubernetes.pod.namespace", "io.kubernetes.pod.namespace"} {
				if v, ok := ml[key].(string); ok && v != "" && !liveNS[v] {
					vanished = append(vanished, v)
				}
			}
		}
		if me, ok := raw["matchExpressions"].([]any); ok {
			for _, item := range me {
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				k, _ := m["key"].(string)
				k = strings.TrimPrefix(k, "k8s:")
				op, _ := m["operator"].(string)
				if k != "io.kubernetes.pod.namespace" || op != "In" {
					continue
				}
				var vals []string
				if rawVals, ok := m["values"].([]any); ok {
					for _, x := range rawVals {
						if s, ok := x.(string); ok {
							vals = append(vals, s)
						}
					}
				}
				if len(vals) > 0 {
					anyLive := false
					for _, v := range vals {
						if liveNS[v] {
							anyLive = true
							break
						}
					}
					if !anyLive {
						vanished = append(vanished, vals...)
					}
				}
			}
		}
	}

	for _, sp := range specs {
		if ep, ok := sp["endpointSelector"].(map[string]any); ok {
			checkEndpointSel(ep)
		}
		for _, ruleField := range []string{"ingress", "ingressDeny"} {
			rules, _ := sp[ruleField].([]any)
			for _, r := range rules {
				rm, ok := r.(map[string]any)
				if !ok {
					continue
				}
				eps, _ := rm["fromEndpoints"].([]any)
				for _, ep := range eps {
					if em, ok := ep.(map[string]any); ok {
						checkEndpointSel(em)
					}
				}
			}
		}
		for _, ruleField := range []string{"egress", "egressDeny"} {
			rules, _ := sp[ruleField].([]any)
			for _, r := range rules {
				rm, ok := r.(map[string]any)
				if !ok {
					continue
				}
				eps, _ := rm["toEndpoints"].([]any)
				for _, ep := range eps {
					if em, ok := ep.(map[string]any); ok {
						checkEndpointSel(em)
					}
				}
			}
		}
	}
	return dedupeSortedStrings(vanished)
}

func dedupeSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}
