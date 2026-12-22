// k8s_upgrade_gang_guard_autopilot.go — W20-8 k0s Autopilot Plan stuck
// upgrade and fleet maintenance-lockout guard inside k8s-upgrade-gang-guard.
//
// Presence-gated and 403-graceful, reusing k8smeta.AutopilotPlanGVR
// (autopilot.k0sproject.io/v1beta2 plans):
//   - status.state in {ApplyFailed, IncompleteTargets, InconsistentTargets,
//     MissingSignalNode} sustained >=15m via FirstSeenLedger.
//   - status.state in {Schedulable, SchedulableWait, Applying} stuck >2h via
//     plan/command/transition timestamp or FirstSeenLedger.
//
// Emits node_automation_autopilot_plan_stuck{name,state}, cooldown-deduped
// AutopilotPlanStuck Warning Events, and Escalate notifications. Strictly
// observe-only (never deletes or cancels a Plan).
package resources

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/metrics"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

const (
	autopilotFailedMinAge     = 15 * time.Minute
	autopilotInProgressMaxAge = 2 * time.Hour
	autopilotEventReason      = "AutopilotPlanStuck"
)

type autopilotPlanFinding struct {
	apiVersion string
	name       string
	uid        types.UID
	state      string
	detail     string
}

func (c *k8sUpgradeGangGuardCheck) scanAutopilotPlans(
	ctx context.Context,
	sc *probefw.SweepContext,
	autopilotRep *probefw.SweepReport,
) (forbidden bool, err error) {
	items, listErr := sc.Deps.SafeAllUnstructured(ctx, k8smeta.AutopilotPlanGVR)
	if listErr != nil {
		if kube.IsCRDAbsent(listErr) {
			sc.Log.V(1).Info("k0s Autopilot Plan CRD absent, skipping", "error", listErr)
			return false, nil
		}
		if apierrors.IsForbidden(listErr) {
			sc.Log.V(1).Info("k0s Autopilot Plan list skipped (403)", "error", listErr)
			return true, nil
		}
		return false, fmt.Errorf("list autopilot plans: %w", listErr)
	}
	if len(items) == 0 {
		return false, nil
	}

	apiVersion := k8smeta.AutopilotPlanGVR.GroupVersion().String()
	var findings []autopilotPlanFinding

	for i := range items {
		u := &items[i]
		if u.GetDeletionTimestamp() != nil {
			continue
		}
		name := u.GetName()
		planState, _ := k8smeta.NestedString(u.Object, "status", "state")
		planState = strings.TrimSpace(planState)
		if planState == "" {
			continue
		}

		fsKey := "autopilot/" + name + "/" + string(u.GetUID()) + "/" + planState
		switch {
		case isAutopilotFailedState(planState):
			if !sc.Persisted(fsKey, autopilotFailedMinAge) {
				continue
			}
			findings = append(findings, autopilotPlanFinding{
				apiVersion: cmp.Or(u.GetAPIVersion(), apiVersion),
				name:       name,
				uid:        u.GetUID(),
				state:      planState,
				detail:     fmt.Sprintf("k0s Autopilot Plan %s stuck in %s >=%s (fleet maintenance-mutex lockout risk)", name, planState, autopilotFailedMinAge),
			})
		case isAutopilotInProgressState(planState):
			if !autopilotInProgressStuck(sc, u, fsKey) {
				continue
			}
			findings = append(findings, autopilotPlanFinding{
				apiVersion: cmp.Or(u.GetAPIVersion(), apiVersion),
				name:       name,
				uid:        u.GetUID(),
				state:      planState,
				detail:     fmt.Sprintf("k0s Autopilot Plan %s stalled in %s >%s (fleet maintenance-mutex lockout risk)", name, planState, autopilotInProgressMaxAge),
			})
		}
	}

	slices.SortFunc(findings, func(a, b autopilotPlanFinding) int {
		if x := cmp.Compare(a.name, b.name); x != 0 {
			return x
		}
		return cmp.Compare(a.state, b.state)
	})

	pol := heal.ResolvePolicy(ctx, sc.Deps.Policy)
	for _, f := range findings {
		key := f.name + "/" + f.state
		autopilotRep.Emit(metrics.AutopilotPlanStuck, key, []string{f.name, f.state}, f.detail)
		sc.Report.Find(f.detail)

		if sc.Events != nil && !sc.Events.Capped() {
			sc.Events.Emit(ctx, "autopilot."+f.name+"."+f.state, k8sevents.WarningEvent{
				Namespace: "default",
				Regarding: corev1.ObjectReference{
					APIVersion: f.apiVersion,
					Kind:       "Plan",
					Name:       f.name,
					UID:        f.uid,
				},
				Reason: autopilotEventReason,
				Note:   f.detail,
			})
		}

		pol.Escalate(ctx, heal.EscalationEvent{
			SourceModule:      sc.Check.SpecName(),
			Severity:          "warning",
			GuardrailReason:   "autopilot_plan_stuck",
			TargetKind:        "Plan",
			TargetName:        f.name,
			EvidenceSummary:   f.detail,
			ManualRunbookHint: fmt.Sprintf("Inspect k0s Autopilot Plan %s status (%s) and controller/worker signal nodes (observe-only: never auto-delete or cancel a Plan)", f.name, f.state),
		})
	}

	return false, nil
}

func isAutopilotFailedState(planState string) bool {
	switch planState {
	case "ApplyFailed", "IncompleteTargets", "InconsistentTargets", "MissingSignalNode":
		return true
	default:
		return false
	}
}

func isAutopilotInProgressState(planState string) bool {
	switch planState {
	case "Schedulable", "SchedulableWait", "Applying":
		return true
	default:
		return false
	}
}

func autopilotInProgressStuck(sc *probefw.SweepContext, u *unstructured.Unstructured, fsKey string) bool {
	if since := autopilotPlanTimestamp(u); !since.IsZero() {
		return sc.Now.Sub(since) > autopilotInProgressMaxAge
	}
	// No plan/command/transition timestamp available (e.g. reused cluster-singleton
	// Plan/autopilot with spec.timestamp="now"): fall back to FirstSeenLedger
	// strictly exceeding 2h (2h + 1ns via FirstSeenLedger minAge check) instead of
	// metadata.creationTimestamp, which is the singleton's initial creation date.
	return sc.Persisted(fsKey, autopilotInProgressMaxAge+time.Nanosecond)
}

func autopilotPlanTimestamp(u *unstructured.Unstructured) time.Time {
	var latest time.Time
	consider := func(raw string) {
		t, ok := parseAutopilotTimestamp(raw)
		if ok && (latest.IsZero() || t.After(latest)) {
			latest = t
		}
	}

	considerTargets := func(cmd map[string]any, section string, groups ...string) {
		sec, ok := k8smeta.NestedMap(cmd, section)
		if !ok {
			return
		}
		for _, group := range groups {
			targets, ok := k8smeta.NestedSlice(sec, group)
			if !ok {
				continue
			}
			for _, target := range targets {
				tm, ok := target.(map[string]any)
				if !ok {
					continue
				}
				if raw, ok := k8smeta.NestedString(tm, "lastUpdatedTimestamp"); ok {
					consider(raw)
				}
			}
		}
	}

	if raw, ok := k8smeta.NestedString(u.Object, "spec", "timestamp"); ok {
		consider(raw)
	}
	if cmds, ok := k8smeta.NestedSlice(u.Object, "status", "commands"); ok {
		for _, item := range cmds {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if raw, ok := k8smeta.NestedString(m, "timestamp"); ok {
				consider(raw)
			}
			considerTargets(m, "k0supdate", "controllers", "workers")
			considerTargets(m, "airgapupdate", "workers")
		}
	}
	for _, field := range []string{"timestamp", "lastTransitionTime"} {
		if raw, ok := k8smeta.NestedString(u.Object, "status", field); ok {
			consider(raw)
		}
	}
	return latest
}

func parseAutopilotTimestamp(raw string) (time.Time, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, trimmed); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, trimmed); err == nil {
		return t, true
	}
	return time.Time{}, false
}
