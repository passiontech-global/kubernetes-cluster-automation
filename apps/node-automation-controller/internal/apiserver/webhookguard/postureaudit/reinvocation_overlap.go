// reinvocation_overlap.go — P1-2 MutatingWebhookConfiguration
// reinvocationPolicy: IfNeeded overlap auditor for webhookguard/postureaudit.
//
// Detects >=2 distinct MutatingWebhookConfiguration webhook entries with
// reinvocationPolicy: IfNeeded whose rules and namespaceSelector overlap on
// (apiGroup, resource, operation, namespaceSelector). Emits
// node_automation_webhook_posture_risk{reason="reinvocation_ifneeded_overlap"}
// and a 1h-deduped Warning Event (WebhookReinvocationOverlap). Strictly
// detect-only.
package postureaudit

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
)

const (
	reasonReinvocationIfNeededOverlap = "reinvocation_ifneeded_overlap"
	reinvocationOverlapEventReason    = "WebhookReinvocationOverlap"
)

type ifNeededWebhookEntry struct {
	cfgName    string
	cfgUID     types.UID
	hookName   string
	svcNS      string
	svcName    string
	nsSel      *metav1.LabelSelector
	objSel     *metav1.LabelSelector
	matchConds []admissionv1.MatchCondition
	rules      []admissionv1.RuleWithOperations
}

func (s *Sweeper) auditReinvocationIfNeededOverlaps(
	ctx context.Context,
	g *guardstate.Guard,
	snap *guardstate.Snapshot,
	now time.Time,
) {
	if snap.MWCErr != nil || snap.MWC == nil {
		return
	}
	var entries []ifNeededWebhookEntry
	for i := range snap.MWC.Items {
		cfg := &snap.MWC.Items[i]
		if cfg.DeletionTimestamp != nil {
			continue
		}
		for j := range cfg.Webhooks {
			w := &cfg.Webhooks[j]
			if w.ReinvocationPolicy == nil || *w.ReinvocationPolicy != admissionv1.IfNeededReinvocationPolicy {
				continue
			}
			if len(w.Rules) == 0 {
				continue
			}
			svcNS, svcName := "", ""
			if w.ClientConfig.Service != nil {
				svcNS = w.ClientConfig.Service.Namespace
				svcName = w.ClientConfig.Service.Name
			}
			entries = append(entries, ifNeededWebhookEntry{
				cfgName:    cfg.Name,
				cfgUID:     cfg.UID,
				hookName:   w.Name,
				svcNS:      svcNS,
				svcName:    svcName,
				nsSel:      w.NamespaceSelector,
				objSel:     w.ObjectSelector,
				matchConds: w.MatchConditions,
				rules:      w.Rules,
			})
		}
	}
	if len(entries) < 2 {
		return
	}

	peers := make([][]string, len(entries))
	sampleRule := make([]string, len(entries))
	for i := 0; i < len(entries); i++ {
		for j := i + 1; j < len(entries); j++ {
			if entries[i].cfgName == entries[j].cfgName && entries[i].hookName == entries[j].hookName {
				continue
			}
			if ruleDesc, ok := ifNeededEntriesOverlap(entries[i], entries[j]); ok {
				peers[i] = append(peers[i], entries[j].cfgName+"/"+entries[j].hookName)
				peers[j] = append(peers[j], entries[i].cfgName+"/"+entries[i].hookName)
				if sampleRule[i] == "" {
					sampleRule[i] = ruleDesc
				}
				if sampleRule[j] == "" {
					sampleRule[j] = ruleDesc
				}
			}
		}
	}

	log := logf.FromContext(ctx)
	for i, e := range entries {
		if len(peers[i]) == 0 {
			continue
		}
		slices.Sort(peers[i])
		peers[i] = slices.Compact(peers[i])

		workload := "MutatingWebhookConfiguration/" + e.cfgName
		pk := postureKey{
			webhook:   e.hookName,
			namespace: e.svcNS,
			workload:  workload,
			reason:    reasonReinvocationIfNeededOverlap,
		}
		s.emitted.Set(metrics.WebhookPostureRisk, 1, pk, e.hookName, e.svcNS, workload, reasonReinvocationIfNeededOverlap)

		cdKey := "reinvocation/" + e.cfgName + "/" + e.hookName
		if s.eventCooldown.CooledDown(cdKey, postureEventCooldown, now) {
			continue
		}
		eventNS := cmp.Or(e.svcNS, metav1.NamespaceDefault)
		note := fmt.Sprintf("MutatingWebhook %q (%s) has reinvocationPolicy=IfNeeded overlapping on (%s) with %s",
			e.hookName, e.cfgName, sampleRule[i], strings.Join(peers[i], ", "))
		if err := k8sevents.EmitWarningEvent(ctx, g.CS, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("webhook-reinvocation."+e.cfgName, cdKey, now),
			Namespace: eventNS,
			Regarding: corev1.ObjectReference{
				APIVersion: "admissionregistration.k8s.io/v1",
				Kind:       "MutatingWebhookConfiguration",
				Name:       e.cfgName,
				UID:        e.cfgUID,
			},
			Reason:            reinvocationOverlapEventReason,
			Note:              note,
			ReportingInstance: g.Queue,
			Now:               now,
		}); err != nil {
			log.V(1).Info("webhook reinvocation overlap Warning Event emit failed",
				"webhook", e.hookName, "mwc", e.cfgName, "error", err)
			continue
		}
		s.eventCooldown.Stamp(cdKey, now)
		log.Info("EVENT: WebhookReinvocationOverlap",
			"webhook", e.hookName, "mwc", e.cfgName, "peers", peers[i], "overlap", sampleRule[i])
	}
}

func ifNeededEntriesOverlap(a, b ifNeededWebhookEntry) (string, bool) {
	if !labelSelectorsOverlap(a.nsSel, b.nsSel) {
		return "", false
	}
	if !labelSelectorsOverlap(a.objSel, b.objSel) {
		return "", false
	}
	if matchConditionsDisjoint(a.matchConds, b.matchConds) {
		return "", false
	}
	for i := range a.rules {
		for j := range b.rules {
			if desc, ok := rulesOverlap(a.rules[i], b.rules[j]); ok {
				return desc, true
			}
		}
	}
	return "", false
}

func rulesOverlap(a, b admissionv1.RuleWithOperations) (string, bool) {
	if a.Scope != nil && b.Scope != nil && *a.Scope != admissionv1.AllScopes && *b.Scope != admissionv1.AllScopes && *a.Scope != *b.Scope {
		return "", false
	}
	opMatch := ""
	for _, opA := range a.Operations {
		for _, opB := range b.Operations {
			if opA == opB || opA == admissionv1.OperationAll || opB == admissionv1.OperationAll {
				opMatch = cmp.Or(string(nonWildcardOp(opA, opB)), "*")
				break
			}
		}
		if opMatch != "" {
			break
		}
	}
	if opMatch == "" {
		return "", false
	}

	groupMatch := ""
	groupMatched := false
	for _, gA := range a.APIGroups {
		for _, gB := range b.APIGroups {
			if gA == gB || gA == "*" || gB == "*" {
				groupMatched = true
				groupMatch = nonWildcardStr(gA, gB)
				break
			}
		}
		if groupMatched {
			break
		}
	}
	if !groupMatched {
		return "", false
	}

	resMatch := ""
	for _, rA := range a.Resources {
		for _, rB := range b.Resources {
			if resourcesOverlap(rA, rB) {
				resMatch = nonWildcardStr(rA, rB)
				if resMatch == "" {
					resMatch = "*"
				}
				break
			}
		}
		if resMatch != "" {
			break
		}
	}
	if resMatch == "" {
		return "", false
	}

	return fmt.Sprintf("apiGroup=%q, resource=%s, operation=%s", groupMatch, resMatch, opMatch), true
}

func nonWildcardOp(a, b admissionv1.OperationType) admissionv1.OperationType {
	if a != admissionv1.OperationAll {
		return a
	}
	return b
}

func nonWildcardStr(a, b string) string {
	if a != "*" {
		return a
	}
	return b
}

func resourcesOverlap(a, b string) bool {
	if a == b || a == "*" || b == "*" || a == "*/*" || b == "*/*" {
		return true
	}
	if prefix, ok := strings.CutSuffix(a, "/*"); ok {
		return b == prefix || strings.HasPrefix(b, prefix+"/")
	}
	if prefix, ok := strings.CutSuffix(b, "/*"); ok {
		return a == prefix || strings.HasPrefix(a, prefix+"/")
	}
	return false
}

type selectorKeyConstraint struct {
	mustExist    bool
	mustNotExist bool
	unsatisfied  bool
	hasAllowed   bool
	allowed      map[string]bool
	denied       map[string]bool
}

func labelSelectorsOverlap(a, b *metav1.LabelSelector) bool {
	constraints := map[string]*selectorKeyConstraint{}
	if !addSelectorConstraints(constraints, a) {
		return false
	}
	if !addSelectorConstraints(constraints, b) {
		return false
	}
	for _, c := range constraints {
		if c.unsatisfied || (c.mustExist && c.mustNotExist) {
			return false
		}
		if c.hasAllowed {
			feasible := false
			for v := range c.allowed {
				if !c.denied[v] {
					feasible = true
					break
				}
			}
			if !feasible {
				return false
			}
		}
	}
	return true
}

func addSelectorConstraints(constraints map[string]*selectorKeyConstraint, sel *metav1.LabelSelector) bool {
	if sel == nil {
		return true
	}
	get := func(k string) *selectorKeyConstraint {
		c := constraints[k]
		if c == nil {
			c = &selectorKeyConstraint{
				allowed: map[string]bool{},
				denied:  map[string]bool{},
			}
			constraints[k] = c
		}
		return c
	}
	for k, v := range sel.MatchLabels {
		c := get(k)
		c.mustExist = true
		if !c.hasAllowed {
			c.hasAllowed = true
			c.allowed[v] = true
		} else if !c.allowed[v] {
			c.unsatisfied = true
			return false
		} else {
			clear(c.allowed)
			c.allowed[v] = true
		}
	}
	for _, req := range sel.MatchExpressions {
		c := get(req.Key)
		switch req.Operator {
		case metav1.LabelSelectorOpIn:
			if len(req.Values) == 0 {
				c.unsatisfied = true
				return false
			}
			c.mustExist = true
			vals := map[string]bool{}
			for _, v := range req.Values {
				vals[v] = true
			}
			if !c.hasAllowed {
				c.hasAllowed = true
				c.allowed = vals
			} else {
				for v := range c.allowed {
					if !vals[v] {
						delete(c.allowed, v)
					}
				}
				if len(c.allowed) == 0 {
					c.unsatisfied = true
					return false
				}
			}
		case metav1.LabelSelectorOpNotIn:
			for _, v := range req.Values {
				c.denied[v] = true
			}
		case metav1.LabelSelectorOpExists:
			c.mustExist = true
		case metav1.LabelSelectorOpDoesNotExist:
			c.mustNotExist = true
		}
	}
	return true
}

// matchConditionsDisjoint returns true when at least one pair of CEL
// matchConditions across a and b is provably mutually exclusive (every
// condition in a and b is ANDed by the apiserver). Unrecognized or complex
// expressions conservatively return false.
func matchConditionsDisjoint(a, b []admissionv1.MatchCondition) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	for _, ca := range a {
		ea := strings.TrimSpace(ca.Expression)
		if ea == "" {
			continue
		}
		for _, cb := range b {
			eb := strings.TrimSpace(cb.Expression)
			if eb == "" {
				continue
			}
			if celExprsProvablyDisjoint(ea, eb) {
				return true
			}
		}
	}
	return false
}

func celExprsProvablyDisjoint(a, b string) bool {
	if isDirectNegation(a, b) || isDirectNegation(b, a) {
		return true
	}
	lhsA, valA, okA := parseSimpleCELEq(a)
	lhsB, valB, okB := parseSimpleCELEq(b)
	return okA && okB && lhsA == lhsB && valA != valB
}

func isDirectNegation(neg, pos string) bool {
	if !strings.HasPrefix(neg, "!") {
		return false
	}
	inner := strings.TrimSpace(strings.TrimPrefix(neg, "!"))
	if strings.HasPrefix(inner, "(") && strings.HasSuffix(inner, ")") {
		inner = strings.TrimSpace(inner[1 : len(inner)-1])
	}
	posTrim := strings.TrimSpace(pos)
	if strings.HasPrefix(posTrim, "(") && strings.HasSuffix(posTrim, ")") {
		posTrim = strings.TrimSpace(posTrim[1 : len(posTrim)-1])
	}
	return inner != "" && inner == posTrim
}

func parseSimpleCELEq(expr string) (lhs, lit string, ok bool) {
	if strings.Contains(expr, "&&") || strings.Contains(expr, "||") {
		return "", "", false
	}
	left, right, found := strings.Cut(expr, "==")
	if !found {
		return "", "", false
	}
	lhs = strings.TrimSpace(left)
	rhs := strings.TrimSpace(right)
	if !isSimpleCELFieldPath(lhs) {
		return "", "", false
	}
	if rhs == "true" || rhs == "false" {
		return lhs, rhs, true
	}
	if len(rhs) >= 2 && ((rhs[0] == '\'' && rhs[len(rhs)-1] == '\'') || (rhs[0] == '"' && rhs[len(rhs)-1] == '"')) {
		return lhs, rhs[1 : len(rhs)-1], true
	}
	return "", "", false
}

func isSimpleCELFieldPath(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '.' && c != '_' {
			return false
		}
	}
	return true
}
