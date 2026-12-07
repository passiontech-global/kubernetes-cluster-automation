// kyverno_verify_images_analysis.go — pure policy inspection and remote
// Rekor/TUF outage detection for Kyverno verifyImages policies.
// Split from kyverno_verify_images.go (analysis vs actuation).
package circuitbreaker

import (
	"cmp"
	"context"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

type kyvernoPolicyAnalysis struct {
	action               string
	hasVerifyImages      bool
	hasOtherRuleTypes    bool
	usesRemoteRekorOrTUF bool
	remoteURLs           []string
}

func hasKyvernoCRDInSnapshot(snap *guardstate.Snapshot) bool {
	if snap == nil {
		return false
	}
	if snap.CRDErr != nil {
		return true
	}
	for i := range snap.CRDs {
		name := snap.CRDs[i].GetName()
		if name == "clusterpolicies.kyverno.io" || name == "policies.kyverno.io" {
			return true
		}
	}
	return false
}

func listOptionalKyvernoPolicies(ctx context.Context, dyn dynamic.Interface, gvr schema.GroupVersionResource) ([]unstructured.Unstructured, error) {
	list, err := kube.ListAllUnstructured(ctx, dyn.Resource(gvr), metav1.ListOptions{
		ResourceVersion: "0",
		Limit:           kube.DefaultListPageSize,
	})
	if err != nil || list == nil {
		return nil, err
	}
	return list.Items, nil
}

func analyzeKyvernoPolicy(pol *unstructured.Unstructured) kyvernoPolicyAnalysis {
	out := kyvernoPolicyAnalysis{}
	if pol == nil {
		return out
	}
	out.action, _ = k8smeta.NestedString(pol.Object, "spec", "validationFailureAction")
	rules, ok := k8smeta.NestedSlice(pol.Object, "spec", "rules")
	if !ok {
		return out
	}
	urlSeen := map[string]bool{}
	addURL := func(u string) {
		u = strings.TrimSpace(u)
		if u == "" {
			return
		}
		if !urlSeen[u] {
			urlSeen[u] = true
			out.remoteURLs = append(out.remoteURLs, u)
		}
	}
	for _, rawRule := range rules {
		rule, ok := rawRule.(map[string]any)
		if !ok {
			continue
		}
		for _, otherKey := range []string{"validate", "mutate", "generate", "verifyMutate"} {
			if _, exists := rule[otherKey]; exists {
				out.hasOtherRuleTypes = true
			}
		}
		viList, hasVI := rule["verifyImages"].([]any)
		if !hasVI || len(viList) == 0 {
			continue
		}
		out.hasVerifyImages = true
		for _, rawVI := range viList {
			viMap, ok := rawVI.(map[string]any)
			if !ok {
				continue
			}
			attestors, _ := viMap["attestors"].([]any)
			for _, rawAtt := range attestors {
				att, ok := rawAtt.(map[string]any)
				if !ok {
					continue
				}
				entries, _ := att["entries"].([]any)
				for _, rawEnt := range entries {
					ent, ok := rawEnt.(map[string]any)
					if !ok {
						continue
					}
					inspectVerifyEntry(ent, &out.usesRemoteRekorOrTUF, addURL)
				}
			}
		}
	}
	return out
}

func inspectVerifyEntry(ent map[string]any, usesRemote *bool, addURL func(string)) {
	checkRekor := func(rekorRaw any) (hasExplicitURL bool, disabled bool) {
		rekor, ok := rekorRaw.(map[string]any)
		if !ok {
			return false, false
		}
		if ignore, _ := rekor["ignoreTlog"].(bool); ignore {
			disabled = true
		}
		if u, _ := rekor["url"].(string); strings.TrimSpace(u) != "" {
			if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
				addURL(u)
				return true, disabled
			}
		}
		return false, disabled
	}

	if keysMap, ok := ent["keys"].(map[string]any); ok {
		hasURL, disabled := checkRekor(keysMap["rekor"])
		if hasURL && !disabled {
			*usesRemote = true
		}
		if ctlog, ok := keysMap["ctlog"].(map[string]any); ok {
			ignoreSCT, _ := ctlog["ignoreSCT"].(bool)
			if u, _ := ctlog["url"].(string); strings.TrimSpace(u) != "" {
				addURL(u)
				if !ignoreSCT {
					*usesRemote = true
				}
			}
		}
	}
	if keylessMap, ok := ent["keyless"].(map[string]any); ok {
		_, rekorDisabled := checkRekor(keylessMap["rekor"])
		if rekorMap, ok := keylessMap["rekor"].(map[string]any); ok {
			if u, _ := rekorMap["url"].(string); strings.TrimSpace(u) != "" {
				addURL(u)
			}
		}
		if !rekorDisabled {
			*usesRemote = true
			hasExplicit := false
			if rekorMap, ok := keylessMap["rekor"].(map[string]any); ok {
				if u, _ := rekorMap["url"].(string); strings.TrimSpace(u) != "" {
					hasExplicit = true
				}
			}
			if root, _ := keylessMap["tufRoot"].(string); strings.TrimSpace(root) != "" {
				addURL(root)
				hasExplicit = true
			}
			if !hasExplicit {
				addURL("https://rekor.sigstore.dev")
			}
		}
	}
	if !*usesRemote {
		if root, _ := ent["tufRoot"].(string); strings.TrimSpace(root) != "" {
			addURL(root)
			*usesRemote = true
		}
	}
}

func listRecentWarningEvents(ctx context.Context, cs kubernetes.Interface, now time.Time) ([]corev1.Event, error) {
	if cs == nil {
		return nil, nil
	}
	items, err := kube.ListAll(ctx, metav1.ListOptions{
		FieldSelector:   "type=Warning",
		ResourceVersion: "0",
	}, kube.Events(cs, ""))
	if err != nil {
		if kube.IsCRDAbsent(err) || apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err) {
			return nil, nil
		}
		return nil, err
	}
	cutoff := now.Add(-kyvernoEventLookback)
	var out []corev1.Event
	for i := range items {
		ev := &items[i]
		ts := eventTimestamp(ev)
		if !ts.IsZero() && ts.Before(cutoff) {
			continue
		}
		out = append(out, *ev)
	}
	return out, nil
}

func eventTimestamp(ev *corev1.Event) time.Time {
	if !ev.LastTimestamp.IsZero() {
		return ev.LastTimestamp.Time
	}
	if !ev.EventTime.IsZero() {
		return ev.EventTime.Time
	}
	return ev.CreationTimestamp.Time
}

func detectKyvernoRekorOutage(
	ctx context.Context,
	g *guardstate.Guard,
	pol *unstructured.Unstructured,
	kind string,
	remoteURLs []string,
	events []corev1.Event,
) (bool, string) {
	if g != nil && g.RekorOutageProbe != nil && len(remoteURLs) > 0 {
		if g.RekorOutageProbe(ctx, remoteURLs) {
			return true, "remote Rekor/TUF verification probe failed"
		}
	}

	var condReason string
	k8smeta.ForEachCondition(pol.Object, func(c k8smeta.Condition) bool {
		if c.Status == "True" {
			return true
		}
		combined := c.Reason + " " + c.Message
		if hasRekorFailureMarker(combined) {
			condReason = "policy condition " + c.Type + ": " + strings.TrimSpace(c.Message)
			return false
		}
		return true
	}, "status", "conditions")
	if condReason != "" {
		return true, condReason
	}

	name := pol.GetName()
	ns := pol.GetNamespace()
	for i := range events {
		ev := &events[i]
		evNS := cmp.Or(ev.InvolvedObject.Namespace, ev.Namespace)
		if ns != "" && evNS != "" && evNS != ns {
			continue
		}
		if ns == "" && ev.InvolvedObject.Kind == kind && ev.InvolvedObject.Namespace != "" {
			continue
		}
		exactObj := ev.InvolvedObject.Name == name &&
			(ev.InvolvedObject.Kind == kind || ev.InvolvedObject.Kind == "")
		msgMatch := containsPolicyToken(ev.Message, name)
		if !exactObj && !msgMatch {
			continue
		}
		combined := ev.Reason + " " + ev.Message
		if hasRekorFailureMarker(combined) {
			return true, "event " + ev.Reason + ": " + strings.TrimSpace(ev.Message)
		}
	}
	return false, ""
}

func containsPolicyToken(msg, name string) bool {
	if msg == "" || name == "" {
		return false
	}
	isIdent := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
			(b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.'
	}
	for off := 0; off < len(msg); {
		idx := strings.Index(msg[off:], name)
		if idx < 0 {
			return false
		}
		start := off + idx
		end := start + len(name)
		leftOK := start == 0 || !isIdent(msg[start-1])
		rightOK := end == len(msg) || !isIdent(msg[end])
		if leftOK && rightOK {
			return true
		}
		off = end
	}
	return false
}

func hasRekorFailureMarker(text string) bool {
	lower := strings.ToLower(text)
	for _, rejectTok := range []string{
		"no matching signatures",
		"signature verification",
		"invalid signature",
		"policyviolation",
		"attestation verification failed",
	} {
		if strings.Contains(lower, rejectTok) {
			return false
		}
	}
	hasSupplyChainTarget := false
	for _, tgt := range []string{"rekor", "tuf", "sigstore", "fulcio", "verifyimages", "cosign", "transparency log"} {
		if strings.Contains(lower, tgt) {
			hasSupplyChainTarget = true
			break
		}
	}
	if !hasSupplyChainTarget {
		return false
	}
	for _, errTok := range []string{
		"timeout", "timed out", "i/o timeout", "context deadline exceeded",
		"connection refused", "no route to host", "dial tcp", "network is unreachable",
		"tls handshake", "egress", "unexpected eof", "connection reset",
		"no such host", "502", "503", "504", "service unavailable",
	} {
		if strings.Contains(lower, errTok) {
			return true
		}
	}
	return false
}
