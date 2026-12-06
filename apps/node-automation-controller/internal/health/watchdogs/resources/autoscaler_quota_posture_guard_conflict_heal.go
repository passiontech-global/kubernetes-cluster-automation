// autoscaler_quota_posture_guard_conflict_heal.go — G7 correlation of
// VPA+HPA conflicts with active workload scale flapping and opt-in VPA
// updateMode -> "Off" remediation.
//
// Detects HPA + VPA (updateMode: Auto / Recreate / InPlaceOrRecreate / unset)
// targeting the same workload and overlapping resource (CPU/memory) correlated
// with active scale flapping (>=6 flips in 1h, supporting compacted Count
// overlapping intervals).
// When NODE_AUTOMATION_VPA_CONFLICT_DISABLE_ENABLED is true (opt-in, default
// false): patches VPA spec.updatePolicy.updateMode to "Off" with restore
// annotations under FluxPatchGate, explicit Policy, TargetBreaker, dry-run,
// fail-graceful 403/404, and escalates to holmesgpt-bridge.
package resources

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	autoscalerVPAConflictDisableEnv = "NODE_AUTOMATION_VPA_CONFLICT_DISABLE_ENABLED"

	autoscalerVPAOffPrevModeAnno   = "passiontech.dev/vpa-conflict-prev-update-mode"
	autoscalerVPAOffDisabledAtAnno = "passiontech.dev/vpa-conflict-disabled-at"
	autoscalerVPAOffCooldown       = 30 * time.Minute
	autoscalerFlapWindow           = time.Hour
	autoscalerFlapMinFlips         = 6
	autoscalerFlapEventCap         = 10
)

var (
	autoscalerFlapRSRe = regexp.MustCompile(`(?i)replica set\s+([^\s]+)`)

	autoscalerPostureFlapConflictGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_vpa_hpa_flapping_conflict",
		Help: "1 while an active VPA+HPA overlapping resource conflict correlates with active workload scale flapping.",
	}, []string{"namespace", "vpa", "target", "resources"})

	autoscalerVPAConflictDisablesTotal = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "node_automation_vpa_conflict_update_mode_off_total",
		Help: "Cumulative VPAs patched to updateMode=Off due to active HPA/VPA scale flapping conflict.",
	}, []string{"resources"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(autoscalerPostureFlapConflictGauge, autoscalerVPAConflictDisablesTotal)
}

func (c *autoscalerPostureCheck) autoscalerPostureHealFlappingConflicts(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	flapConflictRep *probefw.SweepReport,
	summaryRep *probefw.SweepReport,
) {
	ctx = heal.WithModuleIfUnset(ctx, CheckNameAutoscalerQuotaPostureGuard)
	c.vpaDisableCooldown.PruneExpired(now, autoscalerVPAOffCooldown)
	if c.Dyn == nil {
		return
	}

	events, err := c.AllEvents(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("WARN: events list forbidden (VPA flapping conflict correlation)", "error", err)
			flapConflictRep.CarryLedgerTo(&c.flapConflictEmitted, "events list forbidden", summaryRep, nil)
		} else {
			summaryRep.InfraErr(fmt.Errorf("list events for VPA flapping correlation: %w", err))
			flapConflictRep.CarryLedgerTo(&c.flapConflictEmitted, "events list error", summaryRep, nil)
		}
		return
	}

	hpas, err := c.AllHPAs(ctx)
	if err != nil {
		if apierrors.IsForbidden(err) {
			log.V(1).Info("WARN: HPAs list forbidden (VPA flapping conflict correlation)", "error", err)
			flapConflictRep.CarryLedgerTo(&c.flapConflictEmitted, "hpa list forbidden", summaryRep, nil)
		} else {
			summaryRep.InfraErr(fmt.Errorf("list hpas for VPA flapping correlation: %w", err))
			flapConflictRep.CarryLedgerTo(&c.flapConflictEmitted, "hpa list error", summaryRep, nil)
		}
		return
	}

	hpaByName := make(map[string]*autoscalingv2.HorizontalPodAutoscaler, len(hpas))
	hpaByTarget := make(map[autoscalerPostureTargetKey][]*autoscalingv2.HorizontalPodAutoscaler, len(hpas))
	for i := range hpas {
		hpa := &hpas[i]
		hpaByName[hpa.Namespace+"/"+hpa.Name] = hpa
		key := autoscalerPostureTargetKey{
			namespace: hpa.Namespace,
			kind:      hpa.Spec.ScaleTargetRef.Kind,
			name:      hpa.Spec.ScaleTargetRef.Name,
		}
		hpaByTarget[key] = append(hpaByTarget[key], hpa)
	}

	flapping := detectActiveScalingFlips(events, hpaByName, now)
	if len(flapping) == 0 {
		return
	}

	vpas, avail, blocked := c.ListOptionalCRD(ctx, log, autoscalerPostureVPAGVR, probefw.OptionalCRDOpts{
		Kind:       "VerticalPodAutoscaler",
		Rep:        flapConflictRep,
		SummaryRep: summaryRep,
		Ledger:     &c.flapConflictEmitted,
	})
	if !avail || blocked || len(vpas) == 0 {
		return
	}

	em := k8sevents.NewEventEmitter(c.CS, log, &c.eventCooldown, autoscalerPostureEventCooldown,
		autoscalerFlapEventCap, cmp.Or(c.Name, CheckNameAutoscalerQuotaPostureGuard), now)

	// Clone before sorting so we never mutate the SweepSnapshot memoized slice in place.
	sortedVPAs := slices.Clone(vpas)
	sort.Slice(sortedVPAs, func(i, j int) bool {
		if sortedVPAs[i].GetNamespace() != sortedVPAs[j].GetNamespace() {
			return sortedVPAs[i].GetNamespace() < sortedVPAs[j].GetNamespace()
		}
		return sortedVPAs[i].GetName() < sortedVPAs[j].GetName()
	})

	for i := range sortedVPAs {
		vpa := &sortedVPAs[i]
		if vpa.GetDeletionTimestamp() != nil {
			continue
		}
		mode, _ := k8smeta.NestedString(vpa.Object, "spec", "updatePolicy", "updateMode")
		switch mode {
		case "", "Auto", "Recreate", "InPlaceOrRecreate":
		default:
			continue
		}
		targetKind, _ := k8smeta.NestedString(vpa.Object, "spec", "targetRef", "kind")
		targetName, _ := k8smeta.NestedString(vpa.Object, "spec", "targetRef", "name")
		if targetKind == "" || targetName == "" {
			continue
		}
		tk := autoscalerPostureTargetKey{namespace: vpa.GetNamespace(), kind: targetKind, name: targetName}
		flips := flapping[tk]
		if flips < autoscalerFlapMinFlips {
			continue
		}
		matchingHPAs := hpaByTarget[tk]
		if len(matchingHPAs) == 0 {
			continue
		}
		vpaMask := autoscalerPostureVPAControlledResources(vpa)
		var overlapSet []string
		overlapSeen := map[string]bool{}
		for _, hpa := range matchingHPAs {
			hpaMask := autoscalerPostureHPAMetricResources(hpa)
			for _, r := range vpaMask.overlaps(hpaMask) {
				if !overlapSeen[r] {
					overlapSeen[r] = true
					overlapSet = append(overlapSet, r)
				}
			}
		}
		if len(overlapSet) == 0 {
			continue
		}
		sort.Strings(overlapSet)
		resStr := strings.Join(overlapSet, "+")
		targetLabel := targetKind + "/" + targetName
		emitKey := vpa.GetNamespace() + "/" + vpa.GetName() + "/" + targetLabel + "/" + resStr
		detail := fmt.Sprintf("VPA %s/%s + HPA flapping conflict on %s (%s, %d flips)",
			vpa.GetNamespace(), vpa.GetName(), targetLabel, resStr, flips)

		flapConflictRep.Flag(autoscalerPostureFlapConflictGauge, emitKey,
			[]string{vpa.GetNamespace(), vpa.GetName(), targetLabel, resStr})
		summaryRep.Find(detail)
		_ = em.Emit(ctx, "vpa-flap/"+emitKey, k8sevents.WarningEvent{
			Name:      k8sevents.TruncatedEventName("vpa-flap-conflict", vpa.GetName(), now),
			Namespace: vpa.GetNamespace(),
			Regarding: corev1.ObjectReference{
				APIVersion: vpa.GetAPIVersion(),
				Kind:       vpa.GetKind(),
				Namespace:  vpa.GetNamespace(),
				Name:       vpa.GetName(),
				UID:        vpa.GetUID(),
			},
			Reason: "VPAConflictFlapping",
			Note:   detail,
		})

		if !c.vpaConflictDisableEnabled {
			continue
		}
		c.disableConflictingVPA(ctx, log, now, vpa, mode, targetLabel, resStr, flips, em)
	}
}

func (c *autoscalerPostureCheck) disableConflictingVPA(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	vpa *unstructured.Unstructured,
	prevMode, targetLabel, resStr string,
	flips int,
	em *k8sevents.EventEmitter,
) {
	ns, name := vpa.GetNamespace(), vpa.GetName()
	fluxKey := ns + "/" + name
	breakerKey := "vpa-conflict-off/" + fluxKey
	cooldownKey := probefw.SelfHealKey(CheckNameAutoscalerQuotaPostureGuard, breakerKey)

	proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{
		Scope:    heal.ScopeAny,
		Obj:      vpa,
		AnnoKey:  autoscalerVPAOffDisabledAtAnno,
		Heals:    &c.vpaDisableCooldown,
		Key:      cooldownKey,
		Cooldown: autoscalerVPAOffCooldown,
		Now:      now,
	})
	if unverifiable {
		c.IncError(ctx)
	}
	if unverifiable || !proceed {
		return
	}
	if allowed, reason := c.TryAcquireTarget(ctx, CheckNameAutoscalerQuotaPostureGuard, breakerKey, now); !allowed {
		c.RefundGrant(ctx, now)
		log.Info("DEFER: VPA conflict disable target breaker open", "vpa", fluxKey, "reason", reason)
		return
	}

	ts := now.UTC().Format(time.RFC3339)
	restoreMode := cmp.Or(prevMode, "Auto")
	executed, err := heal.PatchObject(ctx, heal.MutationOpts{
		CS:            c.CS,
		Obj:           vpa,
		Action:        "vpa-conflict-update-mode-off",
		Now:           now,
		BudgetGranted: true,
		FluxKind:      "verticalpodautoscaler",
		FluxKey:       fluxKey,
		TargetModule:  CheckNameAutoscalerQuotaPostureGuard,
		TargetKey:     breakerKey,
		Policy:        c.Policy,
	}, func(pctx context.Context) error {
		patch, mErr := json.Marshal(map[string]any{
			"metadata": map[string]any{
				"annotations": map[string]any{
					autoscalerVPAOffPrevModeAnno:   restoreMode,
					autoscalerVPAOffDisabledAtAnno: ts,
				},
			},
			"spec": map[string]any{
				"updatePolicy": map[string]any{
					"updateMode": "Off",
				},
			},
		})
		if mErr != nil {
			return mErr
		}
		_, pErr := c.Dyn.Resource(autoscalerPostureVPAGVR).Namespace(ns).Patch(pctx, name, types.MergePatchType, patch, metav1.PatchOptions{})
		return pErr
	})
	if err != nil {
		if apierrors.IsForbidden(err) || apierrors.IsNotFound(err) {
			log.V(1).Info("WARN: VPA updateMode=Off patch skipped (403/404)", "vpa", fluxKey, "error", err)
		} else {
			c.IncError(ctx)
			log.Error(err, "VPA updateMode=Off patch failed", "vpa", fluxKey)
		}
		return
	}
	if !executed {
		return
	}

	c.vpaDisableCooldown.Stamp(cooldownKey, now)
	autoscalerVPAConflictDisablesTotal.WithLabelValues(resStr).Inc()
	_ = em.Emit(ctx, "vpa-off/"+fluxKey, k8sevents.WarningEvent{
		Name:      k8sevents.TruncatedEventName("vpa-conflict-off", name, now),
		Namespace: ns,
		Regarding: corev1.ObjectReference{
			APIVersion: vpa.GetAPIVersion(),
			Kind:       vpa.GetKind(),
			Namespace:  ns,
			Name:       name,
			UID:        vpa.GetUID(),
		},
		Reason: "VPAConflictUpdateModeOff",
		Note: fmt.Sprintf("Patched conflicting VPA %s updateMode from %s to Off due to active HPA/VPA flapping on %s (%s, %d flips)",
			fluxKey, restoreMode, targetLabel, resStr, flips),
	})
	heal.ResolvePolicy(ctx, c.Policy).Escalate(ctx, heal.EscalationEvent{
		SourceModule:      CheckNameAutoscalerQuotaPostureGuard,
		Severity:          "warning",
		GuardrailReason:   "vpa_hpa_flapping_conflict_disabled",
		TargetKind:        "VerticalPodAutoscaler",
		TargetNamespace:   ns,
		TargetName:        name,
		EvidenceSummary:   fmt.Sprintf("VPA %s (prev updateMode=%s) conflicted with HPA on %s (%s) alongside %d scaling flips in 1h; patched updateMode=Off", fluxKey, restoreMode, targetLabel, resStr, flips),
		ManualRunbookHint: "Separate CPU/Memory scaling ownership between HPA and VPA (e.g. HPA on custom metric only or VPA Off/Initial) before restoring updateMode.",
	})
}

type autoscalerFlapEvent struct {
	first time.Time
	last  time.Time
	up    bool
	rs    string
	name  string
	count int
}

func detectActiveScalingFlips(
	events []corev1.Event,
	hpaByName map[string]*autoscalingv2.HorizontalPodAutoscaler,
	now time.Time,
) map[autoscalerPostureTargetKey]int {
	cutoff := now.Add(-autoscalerFlapWindow)
	grouped := map[autoscalerPostureTargetKey][]autoscalerFlapEvent{}

	for i := range events {
		ev := &events[i]
		ts := k8sevents.EventTime(ev)
		if ts.IsZero() || ts.Before(cutoff) {
			continue
		}

		dir := 0
		switch ev.Reason {
		case "RolloutScaledUp":
			dir = 1
		case "RolloutScaledDown":
			dir = -1
		case "ScalingReplicaSet", "SuccessfulRescale":
			low := strings.ToLower(ev.Message)
			if strings.Contains(low, "scaled up") || strings.Contains(low, "above target") {
				dir = 1
			} else if strings.Contains(low, "scaled down") || strings.Contains(low, "below target") {
				dir = -1
			}
		default:
			continue
		}
		if dir == 0 {
			continue
		}

		rs := ""
		if m := autoscalerFlapRSRe.FindStringSubmatch(ev.Message); len(m) > 1 {
			rs = m[1]
		}
		ns := cmp.Or(ev.InvolvedObject.Namespace, ev.Namespace)
		kind, name := kube.NormalizeOwnerWorkload(ev.InvolvedObject.Kind, ev.InvolvedObject.Name)
		if ev.InvolvedObject.Kind == "HorizontalPodAutoscaler" && hpaByName != nil {
			if hpa := hpaByName[ns+"/"+ev.InvolvedObject.Name]; hpa != nil {
				kind, name = kube.NormalizeOwnerWorkload(hpa.Spec.ScaleTargetRef.Kind, hpa.Spec.ScaleTargetRef.Name)
			}
		}
		if kind == "" || name == "" {
			continue
		}
		key := autoscalerPostureTargetKey{namespace: ns, kind: kind, name: name}
		grouped[key] = append(grouped[key], autoscalerFlapEvent{
			first: autoscalerScaleEventFirstTime(ev, ts),
			last:  ts,
			up:    dir > 0,
			rs:    rs,
			name:  ev.Name,
			count: autoscalerScaleEventInWindowCount(ev, ts, now),
		})
	}

	out := make(map[autoscalerPostureTargetKey]int, len(grouped))
	for key, evs := range grouped {
		slices.SortFunc(evs, func(a, b autoscalerFlapEvent) int {
			if d := a.last.Compare(b.last); d != 0 {
				return d
			}
			if d := cmp.Compare(a.rs, b.rs); d != 0 {
				return d
			}
			if d := cmp.Compare(a.name, b.name); d != 0 {
				return d
			}
			if a.up != b.up {
				if !a.up {
					return -1
				}
				return 1
			}
			return 0
		})
		flips := 0
		for i := 1; i < len(evs); i++ {
			if evs[i].up == evs[i-1].up {
				continue
			}
			if evs[i].rs != "" && evs[i-1].rs != "" && evs[i].rs != evs[i-1].rs {
				continue
			}
			flips++
		}
		if corr := autoscalerCorrelatedScaleFlips(evs); corr > flips {
			flips = corr
		}
		if flips > 0 {
			out[key] = flips
		}
	}
	return out
}

func autoscalerScaleEventInWindowCount(e *corev1.Event, last, now time.Time) int {
	count := max(int(e.Count), 1)
	if e.Series != nil && int(e.Series.Count) > count {
		count = int(e.Series.Count)
	}
	if count <= 1 {
		return 1
	}
	first := e.FirstTimestamp.Time
	if first.IsZero() && !e.EventTime.IsZero() {
		first = e.EventTime.Time
	}
	if first.IsZero() {
		first = e.CreationTimestamp.Time
	}
	if !first.IsZero() && now.Sub(first) > autoscalerFlapWindow && last.After(first) {
		cutoff := now.Add(-autoscalerFlapWindow)
		inWin := last.Sub(cutoff)
		if inWin <= 0 {
			return 1
		}
		scaled := int(float64(count) * float64(inWin) / float64(last.Sub(first)))
		return max(scaled, 1)
	}
	return count
}

func autoscalerScaleEventFirstTime(e *corev1.Event, last time.Time) time.Time {
	first := e.FirstTimestamp.Time
	if first.IsZero() && !e.EventTime.IsZero() {
		first = e.EventTime.Time
	}
	if first.IsZero() {
		first = e.CreationTimestamp.Time
	}
	if first.IsZero() || first.After(last) {
		return last
	}
	return first
}

func autoscalerCorrelatedScaleFlips(evs []autoscalerFlapEvent) int {
	byRS := map[string][]autoscalerFlapEvent{}
	for _, ev := range evs {
		byRS[ev.rs] = append(byRS[ev.rs], ev)
	}
	total := 0
	for _, grp := range byRS {
		if rsFlips := autoscalerCorrelatedRSFlips(grp); rsFlips >= 2 {
			total += rsFlips
		}
	}
	return total
}

func autoscalerCorrelatedRSFlips(group []autoscalerFlapEvent) int {
	if len(group) == 0 {
		return 0
	}
	sorted := slices.Clone(group)
	slices.SortFunc(sorted, func(a, b autoscalerFlapEvent) int {
		if d := a.first.Compare(b.first); d != 0 {
			return d
		}
		if d := a.last.Compare(b.last); d != 0 {
			return d
		}
		return cmp.Compare(a.name, b.name)
	})

	type intervalCluster struct {
		start, end time.Time
		up, down   int
	}
	overlaps := func(aStart, aEnd, bStart, bEnd time.Time) bool {
		if aStart.Before(bEnd) && bStart.Before(aEnd) {
			return true
		}
		return aStart.Equal(aEnd) && bStart.Equal(bEnd) && aStart.Equal(bStart)
	}

	var clusters []intervalCluster
	for _, ev := range sorted {
		c := max(ev.count, 1)
		n := len(clusters)
		if n > 0 && overlaps(clusters[n-1].start, clusters[n-1].end, ev.first, ev.last) {
			if ev.last.After(clusters[n-1].end) {
				clusters[n-1].end = ev.last
			}
			if ev.up {
				clusters[n-1].up += c
			} else {
				clusters[n-1].down += c
			}
			continue
		}
		cl := intervalCluster{start: ev.first, end: ev.last}
		if ev.up {
			cl.up = c
		} else {
			cl.down = c
		}
		clusters = append(clusters, cl)
	}

	flips := 0
	lastDir := 0
	for _, cl := range clusters {
		switch {
		case cl.up > 0 && cl.down == 0:
			if lastDir == -1 {
				flips++
			}
			lastDir = 1
		case cl.down > 0 && cl.up == 0:
			if lastDir == 1 {
				flips++
			}
			lastDir = -1
		case cl.up > 0 && cl.down > 0:
			m := min(cl.up, cl.down)
			if cl.up == cl.down {
				if lastDir != 0 {
					flips++
				}
				flips += 2*m - 1
			} else if cl.up > cl.down {
				if lastDir == -1 {
					flips++
				}
				flips += 2 * m
				lastDir = 1
			} else {
				if lastDir == 1 {
					flips++
				}
				flips += 2 * m
				lastDir = -1
			}
		}
	}
	return flips
}
