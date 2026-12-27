// kyverno_verify_images.go — opt-in safeguard for Kyverno verifyImages policies
// suffering external Sigstore Rekor / TUF verification outages (sweep
// orchestration and Enforce<->Audit actuation).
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
//
// Companion file: kyverno_verify_images_analysis.go (policy & Rekor/TUF outage analysis).
package circuitbreaker

import (
	"cmp"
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
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/apiserver/webhookguard/guardstate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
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
		gvr  schema.GroupVersionResource
		kind string
		obj  *unstructured.Unstructured
	}
	var errs []error
	failedKinds := map[string]bool{}
	for _, spec := range []struct {
		gvr  schema.GroupVersionResource
		kind string
	}{
		{gvrKyvernoClusterPolicy, "ClusterPolicy"},
		{gvrKyvernoPolicy, "Policy"},
	} {
		items, listErr := listOptionalKyvernoPolicies(ctx, g.Dyn, spec.gvr)
		if listErr != nil {
			if kube.IsCRDAbsent(listErr) {
				log.V(1).Info("kyverno policy CRD absent (404/NoMatch)", "resource", spec.gvr.Resource)
				continue
			}
			// On 403/401 RBAC denial or transient API failure, carry existing live
			// gauges for this kind instead of falsely wiping active alerts.
			failedKinds[spec.kind] = true
			if apierrors.IsForbidden(listErr) || apierrors.IsUnauthorized(listErr) {
				log.V(1).Info("kyverno policy list skipped (403/401) — carrying existing gauges",
					"resource", spec.gvr.Resource, "error", listErr)
				continue
			}
			log.Error(listErr, "list kyverno policies failed", "resource", spec.gvr.Resource)
			errs = append(errs, listErr)
			continue
		}
		for i := range items {
			allPolicies = append(allPolicies, struct {
				gvr  schema.GroupVersionResource
				kind string
				obj  *unstructured.Unstructured
			}{gvr: spec.gvr, kind: spec.kind, obj: &items[i]})
		}
	}

	carryFailedKinds := func() {
		for k, lv := range s.b.kyvernoBrokenEmitted.Last() {
			if failedKinds[k.kind] {
				s.b.kyvernoBrokenEmitted.Emit(k, lv...)
				polKey := k.kind + "/" + k.namespace + "/" + k.name
				if k.namespace == "" {
					polKey = k.kind + "/" + k.name
				}
				recoverSeen[polKey] = true
			}
		}
	}

	if len(allPolicies) == 0 {
		carryFailedKinds()
		s.b.kyvernoBrokenEmitted.Prune(KyvernoVerifyImagesBroken.DeleteLabelValues)
		return errors.Join(errs...)
	}

	var recentWarnings []corev1.Event
	var eventsErr error
	eventsLoaded := false
	loadEvents := func() ([]corev1.Event, error) {
		if !eventsLoaded {
			eventsLoaded = true
			recentWarnings, eventsErr = listRecentWarningEvents(ctx, g.CS, s.now)
			if eventsErr != nil {
				log.V(1).Info("kyverno rekor outage event scan failed — holding active entries fail-closed",
					"error", eventsErr)
			}
		}
		return recentWarnings, eventsErr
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

		kind := cmp.Or(pol.GetKind(), entry.kind)
		ns := pol.GetNamespace()
		name := pol.GetName()
		polKey := kind + "/" + ns + "/" + name
		if ns == "" {
			polKey = kind + "/" + name
		}

		if brokenPrior != "" {
			s.b.kyvernoEverBroken = true
			isAllowlisted := guardstate.IsSecurityAllowlistedObject(ctx, g.SecurityAllowlist, pol, name, kind+"/"+name, polKey)
			evs, evErr := loadEvents()
			outage, outageReason := detectKyvernoRekorOutage(ctx, g, pol, kind, analysis.remoteURLs, evs)
			if allowNewTrips && !isAllowlisted && (outage || evErr != nil) {
				s.b.kyvernoRecoverStreak.Reset(polKey)
				if outage && strings.EqualFold(analysis.action, "Enforce") {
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
			// Outage cleared (or newly allowlisted / lever turned off) for RecoverConfirmSweeps: restore Enforce.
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
		evs, _ := loadEvents()
		outage, outageReason := detectKyvernoRekorOutage(ctx, g, pol, kind, analysis.remoteURLs, evs)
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

	carryFailedKinds()
	s.b.kyvernoBrokenEmitted.Prune(KyvernoVerifyImagesBroken.DeleteLabelValues)
	return errors.Join(errs...)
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
		return false, fmt.Errorf("marshal kyverno patch %s: %w", polKey, err)
	}

	var fluxKind, fluxKey string
	patchCtx := ctx
	// Exempt pure restore patches so a tripped FluxPatchGate on a sibling
	// duty or earlier revert never strands enforcement fail-open.
	if healAction != "kyverno-verify-images-restore" {
		fluxKind = kind
		fluxKey = "kyverno_verify_images/" + polKey
	} else {
		patchCtx = heal.WithTier0Emergency(ctx)
	}

	var patched *unstructured.Unstructured
	executed, err := heal.PatchObject(patchCtx, heal.MutationOpts{
		CS:       s.g.CS,
		Obj:      pol,
		Action:   healAction,
		Now:      s.now,
		FluxKind: fluxKind,
		FluxKey:  fluxKey,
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
		return false, fmt.Errorf("patch kyverno policy %s: %w", polKey, err)
	}
	if executed && patched != nil {
		pol.Object = patched.Object
	}
	return executed, nil
}
