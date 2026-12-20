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
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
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
