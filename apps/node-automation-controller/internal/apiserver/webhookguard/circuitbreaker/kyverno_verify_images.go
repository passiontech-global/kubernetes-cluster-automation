// kyverno_verify_images.go — opt-in safeguard for Kyverno verifyImages policies
// suffering external Sigstore Rekor / TUF verification outages.
//
// Design invariants:
//   - Fail-graceful on HTTP 403/404/NoMatch reading kyverno.io/v1 ClusterPolicy/Policy.
//   - Only evaluates policies whose enforcement scope targets verifyImages rules
//     with remote Rekor/TUF dependencies; NEVER downgrades security-allowlisted
//     policies (AnnoWebhookNeverFailOpen, passiontech.dev/security-critical,
//     DefaultSecurityPolicyAllowlist, Guard.SecurityAllowlist).
//   - Only mutates spec.validationFailureAction: Enforce -> Audit with a restore
//     annotation (passiontech.dev/kyverno-circuit-broken), respecting
//     FluxPatchGate, dry-run, and the breaker kill-switch restore path.
//   - Escalates downgraded policies to holmesgpt-bridge with redacted context.
package circuitbreaker

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
)

const (
	// KyvernoBrokenAnno records the pre-downgrade validationFailureAction
	// ("Enforce") so recovered policies restore automatically.
	KyvernoBrokenAnno = "passiontech.dev/kyverno-circuit-broken"

	kyvernoEventLookback = 15 * time.Minute
)

var (
	gvrKyvernoClusterPolicy = schema.GroupVersionResource{
		Group: "kyverno.io", Version: "v1", Resource: "clusterpolicies",
	}
	gvrKyvernoPolicy = schema.GroupVersionResource{
		Group: "kyverno.io", Version: "v1", Resource: "policies",
	}

	// KyvernoVerifyImagesBroken reports 1 while a Kyverno policy is held in
	// Audit mode due to an external Rekor/TUF outage.
	KyvernoVerifyImagesBroken = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_kyverno_verify_images_broken",
		Help: "1 while a Kyverno verifyImages policy is temporarily downgraded Enforce->Audit due to remote Rekor/TUF outage.",
	}, []string{"kind", "namespace", "name"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(KyvernoVerifyImagesBroken)
}

type kyvernoKey struct {
	kind, namespace, name string
}

type kyvernoPolicyAnalysis struct {
	action               string
	hasVerifyImages      bool
	hasOtherRuleTypes    bool
	usesRemoteRekorOrTUF bool
	remoteURLs           []string
}

func (s *circuitSweep) sweepKyvernoVerifyImages(ctx context.Context) error {
	s.b.kyvernoBrokenEmitted.Begin()
	recoverSeen := map[string]bool{}
	defer s.b.kyvernoRecoverStreak.Prune(func(k string) bool { return recoverSeen[k] })

	g := s.g
	if g == nil || g.Dyn == nil {
		s.b.kyvernoBrokenEmitted.Prune(KyvernoVerifyImagesBroken.DeleteLabelValues)
		return nil
	}
	allowNewTrips := s.allowTrips && g.KyvernoVerifyImagesBreakerEnabled
	if !allowNewTrips && !s.b.kyvernoEverBroken && !hasKyvernoCRDInSnapshot(s.snap) {
		s.b.kyvernoBrokenEmitted.Prune(KyvernoVerifyImagesBroken.DeleteLabelValues)
		return nil
	}

	log := logf.FromContext(ctx)
	var allPolicies []struct {
		gvr schema.GroupVersionResource
		obj *unstructured.Unstructured
	}
	var errs []error
	for _, gvr := range []schema.GroupVersionResource{gvrKyvernoClusterPolicy, gvrKyvernoPolicy} {
		items, listErr := listOptionalKyvernoPolicies(ctx, g.Dyn, gvr)
		if listErr != nil {
			if kube.IsCRDAbsent(listErr) || apierrors.IsForbidden(listErr) || apierrors.IsUnauthorized(listErr) {
				log.V(1).Info("kyverno policy list skipped (403/404)", "resource", gvr.Resource, "error", listErr)
				continue
			}
			metrics.IncError(g.Queue)
			log.Error(listErr, "list kyverno policies failed", "resource", gvr.Resource)
			errs = append(errs, listErr)
			continue
		}
		for i := range items {
			allPolicies = append(allPolicies, struct {
				gvr schema.GroupVersionResource
				obj *unstructured.Unstructured
			}{gvr: gvr, obj: &items[i]})
		}
	}
	if len(allPolicies) == 0 {
		s.b.kyvernoBrokenEmitted.Prune(KyvernoVerifyImagesBroken.DeleteLabelValues)
		return errors.Join(errs...)
	}

	var recentWarnings []corev1.Event
	eventsLoaded := false
	loadEvents := func() []corev1.Event {
		if !eventsLoaded {
			eventsLoaded = true
			recentWarnings = listRecentWarningEvents(ctx, g.CS, s.now)
		}
		return recentWarnings
	}

	for _, entry := range allPolicies {
		pol := entry.obj
		if pol.GetDeletionTimestamp() != nil {
			continue
		}
		analysis := analyzeKyvernoPolicy(pol)
		annos := kube.EffectiveAnnos(ctx, pol)
		brokenPrior := strings.TrimSpace(annos[KyvernoBrokenAnno])

		if brokenPrior == "" && (!allowNewTrips || !analysis.hasVerifyImages || analysis.hasOtherRuleTypes || !analysis.usesRemoteRekorOrTUF) {
			continue
		}

		kind := pol.GetKind()
		if kind == "" {
			if entry.gvr.Resource == "clusterpolicies" {
				kind = "ClusterPolicy"
			} else {
				kind = "Policy"
			}
		}
		ns := pol.GetNamespace()
		name := pol.GetName()
		polKey := kind + "/" + ns + "/" + name
		if ns == "" {
			polKey = kind + "/" + name
		}

		if brokenPrior != "" {
			s.b.kyvernoEverBroken = true
			outage, outageReason := detectKyvernoRekorOutage(ctx, g, pol, kind, analysis.remoteURLs, loadEvents())
			if allowNewTrips && outage {
				s.b.kyvernoRecoverStreak.Reset(polKey)
				if strings.EqualFold(analysis.action, "Enforce") {
					if _, err := s.patchKyvernoAction(ctx, entry.gvr, pol, kind, polKey, "Audit", brokenPrior, "kyverno-verify-images-reassert"); err != nil {
						errs = append(errs, err)
					}
				}
				s.b.kyvernoBrokenEmitted.Set(KyvernoVerifyImagesBroken, 1,
					kyvernoKey{kind: kind, namespace: ns, name: name}, kind, ns, name)
				_ = outageReason
				continue
			}

			recoverSeen[polKey] = true
			streak := s.b.kyvernoRecoverStreak.Hit(polKey)
			if streak < RecoverConfirmSweeps {
				s.b.kyvernoBrokenEmitted.Set(KyvernoVerifyImagesBroken, 1,
					kyvernoKey{kind: kind, namespace: ns, name: name}, kind, ns, name)
				continue
			}
			// Outage cleared (or breaker lever turned off) for RecoverConfirmSweeps: restore Enforce.
			restoreAction := "Enforce"
			if strings.EqualFold(brokenPrior, "Audit") {
				restoreAction = brokenPrior
			}
			executed, err := s.patchKyvernoAction(ctx, entry.gvr, pol, kind, polKey, restoreAction, "", "kyverno-verify-images-restore")
			if err != nil {
				errs = append(errs, err)
				s.b.kyvernoBrokenEmitted.Set(KyvernoVerifyImagesBroken, 1,
					kyvernoKey{kind: kind, namespace: ns, name: name}, kind, ns, name)
				continue
			}
			if !executed {
				s.b.kyvernoBrokenEmitted.Set(KyvernoVerifyImagesBroken, 1,
					kyvernoKey{kind: kind, namespace: ns, name: name}, kind, ns, name)
				continue
			}
			s.b.kyvernoRecoverStreak.Reset(polKey)
			KyvernoVerifyImagesBroken.DeleteLabelValues(kind, ns, name)
			log.Info("RECOVER: restored Kyverno verifyImages policy validationFailureAction",
				"kind", kind, "namespace", ns, "name", name, "action", restoreAction)
			continue
		}

		// Candidate for fresh Enforce -> Audit downgrade.
		if !strings.EqualFold(analysis.action, "Enforce") {
			continue
		}
		if guardstate.IsSecurityAllowlistedObject(ctx, g.SecurityAllowlist, pol, name, kind+"/"+name, polKey) {
			continue
		}
		outage, outageReason := detectKyvernoRekorOutage(ctx, g, pol, kind, analysis.remoteURLs, loadEvents())
		if !outage {
			continue
		}

		executed, err := s.patchKyvernoAction(ctx, entry.gvr, pol, kind, polKey, "Audit", "Enforce", "kyverno-verify-images-downgrade")
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if executed {
			s.b.kyvernoEverBroken = true
			s.b.kyvernoBrokenEmitted.Set(KyvernoVerifyImagesBroken, 1,
				kyvernoKey{kind: kind, namespace: ns, name: name}, kind, ns, name)
			evidence := heal.RedactSensitiveText(fmt.Sprintf(
				"Kyverno %s %s verifyImages policy downgraded Enforce->Audit during external Rekor/TUF verification outage (%s)",
				kind, polKey, outageReason,
			))
			log.Info("CIRCUIT-TRIP: Kyverno verifyImages policy downgraded Enforce->Audit during external Rekor/TUF outage",
				"kind", kind, "namespace", ns, "name", name, "reason", outageReason)
			heal.Escalate(ctx, heal.EscalationEvent{
				SourceModule:      g.Queue,
				Severity:          "critical",
				GuardrailReason:   "kyverno_verify_images_rekor_outage",
				TargetKind:        kind,
				TargetNamespace:   ns,
				TargetName:        name,
				EvidenceSummary:   evidence,
				ManualRunbookHint: fmt.Sprintf("Check Kyverno egress/Rekor/TUF reachability (%s) for %s %s; policy auto-restores to Enforce once healthy", strings.Join(analysis.remoteURLs, ","), kind, name),
			})
		}
	}

	s.b.kyvernoBrokenEmitted.Prune(KyvernoVerifyImagesBroken.DeleteLabelValues)
	return errors.Join(errs...)
}

func hasKyvernoCRDInSnapshot(snap *guardstate.Snapshot) bool {
	if snap == nil {
		return false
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

func listRecentWarningEvents(ctx context.Context, cs kubernetes.Interface, now time.Time) []corev1.Event {
	if cs == nil {
		return nil
	}
	list, err := cs.CoreV1().Events("").List(ctx, metav1.ListOptions{
		FieldSelector:   "type=Warning",
		ResourceVersion: "0",
		Limit:           kube.DefaultListPageSize,
	})
	if err != nil || list == nil {
		return nil
	}
	cutoff := now.Add(-kyvernoEventLookback)
	var out []corev1.Event
	for i := range list.Items {
		ev := &list.Items[i]
		ts := eventTimestamp(ev)
		if !ts.IsZero() && ts.Before(cutoff) {
			continue
		}
		out = append(out, *ev)
	}
	return out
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
		matchedTarget := (ev.InvolvedObject.Name == name &&
			(ev.InvolvedObject.Kind == kind || ev.InvolvedObject.Kind == "") &&
			(ns == "" || ev.InvolvedObject.Namespace == ns)) ||
			strings.Contains(ev.Message, name)
		if !matchedTarget {
			continue
		}
		combined := ev.Reason + " " + ev.Message
		if hasRekorFailureMarker(combined) {
			return true, "event " + ev.Reason + ": " + strings.TrimSpace(ev.Message)
		}
	}
	return false, ""
}

func hasRekorFailureMarker(text string) bool {
	lower := strings.ToLower(text)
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
		"tls handshake", "egress", "eof", "502", "503", "504", "unavailable", "failed",
	} {
		if strings.Contains(lower, errTok) {
			return true
		}
	}
	return false
}

func (s *circuitSweep) patchKyvernoAction(
	ctx context.Context,
	gvr schema.GroupVersionResource,
	pol *unstructured.Unstructured,
	kind, polKey, action, annoVal, healAction string,
) (bool, error) {
	log := logf.FromContext(ctx)
	var annoWire any
	if annoVal != "" {
		annoWire = annoVal
	}
	payload, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]any{
				KyvernoBrokenAnno: annoWire,
			},
		},
		"spec": map[string]any{
			"validationFailureAction": action,
		},
	})
	if err != nil {
		metrics.IncError(s.g.Queue)
		return false, fmt.Errorf("marshal kyverno patch %s: %w", polKey, err)
	}

	var patched *unstructured.Unstructured
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:       s.g.CS,
		Obj:      pol,
		Action:   healAction,
		Now:      s.now,
		FluxKind: kind,
		FluxKey:  "kyverno_verify_images/" + polKey,
	}, func(ctx context.Context) error {
		ns := pol.GetNamespace()
		var res dynamic.ResourceInterface
		if ns == "" {
			res = s.g.Dyn.Resource(gvr)
		} else {
			res = s.g.Dyn.Resource(gvr).Namespace(ns)
		}
		var perr error
		patched, perr = res.Patch(ctx, pol.GetName(), types.MergePatchType, payload, metav1.PatchOptions{})
		return perr
	})
	if err != nil {
		if apierrors.IsForbidden(err) || kube.IsCRDAbsent(err) {
			log.V(1).Info("WARN: kyverno policy patch rejected (403/404) — skipping",
				"policy", polKey, "error", err)
			return false, nil
		}
		metrics.IncError(s.g.Queue)
		return false, fmt.Errorf("patch kyverno policy %s: %w", polKey, err)
	}
	if executed && patched != nil {
		pol.Object = patched.Object
	}
	return executed, nil
}
