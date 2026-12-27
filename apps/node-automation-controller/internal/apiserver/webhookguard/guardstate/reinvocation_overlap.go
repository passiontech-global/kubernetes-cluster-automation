// reinvocation_overlap.go — shared detection of overlapping
// MutatingWebhookConfiguration entries carrying reinvocationPolicy: IfNeeded.
// Used by both postureaudit (strictly detect-only Warning/metric auditing) and
// circuitbreaker (opt-in latency-correlated active circuit breaking).
package guardstate

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// IfNeededWebhookEntry summarizes one MutatingWebhook configured with
// reinvocationPolicy: IfNeeded and non-empty rules.
type IfNeededWebhookEntry struct {
	CfgName    string
	CfgUID     types.UID
	HookName   string
	SvcNS      string
	SvcName    string
	NSSel      *metav1.LabelSelector
	ObjSel     *metav1.LabelSelector
	MatchConds []admissionv1.MatchCondition
	Rules      []admissionv1.RuleWithOperations
}

// IfNeededOverlapMatch pairs one IfNeeded webhook entry with its sorted
// overlapping peer "<cfg>/<webhook>" identifiers and a sample overlapping rule.
type IfNeededOverlapMatch struct {
	Entry      IfNeededWebhookEntry
	Peers      []string
	SampleRule string
}

// FindReinvocationIfNeededOverlaps identifies MutatingWebhookConfiguration
// entries carrying reinvocationPolicy: IfNeeded that overlap on rule target,
// namespace/object selectors, and CEL matchConditions with >=1 other entry.
func FindReinvocationIfNeededOverlaps(mwc *admissionv1.MutatingWebhookConfigurationList) []IfNeededOverlapMatch {
	return FindEffectiveReinvocationOverlaps(mwc, nil)
}

// FindEffectiveReinvocationOverlaps generalizes FindReinvocationIfNeededOverlaps
// so the active reinvocation circuit breaker can include webhooks whose
// reinvocationPolicy is currently tripped to Never (via includeBroken) and keep
// holding them through a sustained p99 latency spike instead of sawtoothing.
func FindEffectiveReinvocationOverlaps(
	mwc *admissionv1.MutatingWebhookConfigurationList,
	includeBroken func(cfgName, hookName string, annos map[string]string) bool,
) []IfNeededOverlapMatch {
	if mwc == nil {
		return nil
	}
	var entries []IfNeededWebhookEntry
	for i := range mwc.Items {
		cfg := &mwc.Items[i]
		if cfg.DeletionTimestamp != nil {
			continue
		}
		for j := range cfg.Webhooks {
			w := &cfg.Webhooks[j]
			isIfNeeded := w.ReinvocationPolicy != nil && *w.ReinvocationPolicy == admissionv1.IfNeededReinvocationPolicy
			if !isIfNeeded && (includeBroken == nil || !includeBroken(cfg.Name, w.Name, cfg.Annotations)) {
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
			entries = append(entries, IfNeededWebhookEntry{
				CfgName:    cfg.Name,
				CfgUID:     cfg.UID,
				HookName:   w.Name,
				SvcNS:      svcNS,
				SvcName:    svcName,
				NSSel:      w.NamespaceSelector,
				ObjSel:     w.ObjectSelector,
				MatchConds: w.MatchConditions,
				Rules:      w.Rules,
			})
		}
	}
	if len(entries) < 2 {
		return nil
	}

	peers := make([][]string, len(entries))
	sampleRule := make([]string, len(entries))
	for i := 0; i < len(entries); i++ {
		for j := i + 1; j < len(entries); j++ {
			if entries[i].CfgName == entries[j].CfgName && entries[i].HookName == entries[j].HookName {
				continue
			}
			if ruleDesc, ok := ifNeededEntriesOverlap(entries[i], entries[j]); ok {
				peers[i] = append(peers[i], entries[j].CfgName+"/"+entries[j].HookName)
				peers[j] = append(peers[j], entries[i].CfgName+"/"+entries[i].HookName)
				if sampleRule[i] == "" {
					sampleRule[i] = ruleDesc
				}
				if sampleRule[j] == "" {
					sampleRule[j] = ruleDesc
				}
			}
		}
	}

	var out []IfNeededOverlapMatch
	for i, e := range entries {
		if len(peers[i]) == 0 {
			continue
		}
		slices.Sort(peers[i])
		peers[i] = slices.Compact(peers[i])
		out = append(out, IfNeededOverlapMatch{
			Entry:      e,
			Peers:      peers[i],
			SampleRule: sampleRule[i],
		})
	}
	return out
}

// IfNeededEntriesOverlap reports whether two IfNeeded admission entries (e.g.
// MutatingWebhookConfiguration hooks or MutatingAdmissionPolicies) overlap on
// namespaceSelector, objectSelector, CEL matchConditions, and resource rules.
func IfNeededEntriesOverlap(a, b IfNeededWebhookEntry) (string, bool) {
	return ifNeededEntriesOverlap(a, b)
}

func ifNeededEntriesOverlap(a, b IfNeededWebhookEntry) (string, bool) {
	if !labelSelectorsOverlap(a.NSSel, b.NSSel) {
		return "", false
	}
	if !labelSelectorsOverlap(a.ObjSel, b.ObjSel) {
		return "", false
	}
	if matchConditionsDisjoint(a.MatchConds, b.MatchConds) {
		return "", false
	}
	for i := range a.Rules {
		for j := range b.Rules {
			if desc, ok := rulesOverlap(a.Rules[i], b.Rules[j]); ok {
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
