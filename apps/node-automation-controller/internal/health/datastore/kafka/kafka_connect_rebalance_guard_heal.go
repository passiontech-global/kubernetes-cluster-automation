// kafka_connect_rebalance_guard_heal.go — Warning Event emission, opt-in
// Strimzi restart annotation patching, and status/error helpers for
// kafka-connect-rebalance-guard.
package kafka

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

func (c *kafkaConnGuardCheck) emitWarning(ctx context.Context, log logr.Logger, now time.Time, f kafkaConnFinding) {
	cdKey := "kafkaconn." + f.ns + "." + f.name + "." + f.reason
	probefw.EmitWarningDeduped(ctx, c.CS, log, &c.eventCooldown, cdKey, kafkaConnEventCooldown, now, k8sevents.WarningEvent{
		Namespace: f.ns,
		Regarding: corev1.ObjectReference{
			APIVersion: f.apiVersion,
			Kind:       f.kind,
			Namespace:  f.ns,
			Name:       f.name,
			UID:        f.uid,
		},
		Reason:            kafkaConnEventReason,
		Note:              f.detail,
		ReportingInstance: cmp.Or(c.Name, CheckNameKafkaConnectRebalanceGuard),
		Now:               now,
	})
}

func (c *kafkaConnGuardCheck) applyRestartAnnotations(
	ctx context.Context,
	log logr.Logger,
	now time.Time,
	cands []kafkaConnRestartCand,
) {
	if c.Dyn == nil {
		return
	}
	slices.SortFunc(cands, func(a, b kafkaConnRestartCand) int {
		if x := cmp.Compare(a.conn.GetNamespace(), b.conn.GetNamespace()); x != 0 {
			return x
		}
		if x := cmp.Compare(a.conn.GetName(), b.conn.GetName()); x != 0 {
			return x
		}
		return cmp.Compare(a.taskID, b.taskID)
	})

	ctx = heal.WithModuleIfUnset(ctx, CheckNameKafkaConnectRebalanceGuard)
	for _, cand := range cands {
		cr := cand.conn
		ns, name := cr.GetNamespace(), cr.GetName()
		if probefw.IsProtectedSystemNamespace(ns) || probefw.IsCoreSystemNamespace(ns) {
			continue
		}
		targetKey := ns + "/" + name
		healKey := probefw.SelfHealKey(CheckNameKafkaConnectRebalanceGuard, targetKey)
		proceed, unverifiable := c.HealAllowed(ctx, log, heal.GateOpts{Heals: &c.Heals, Key: healKey, Cooldown: kafkaConnHealCooldown, Now: now})
		if unverifiable {
			c.IncError(ctx)
			return
		}
		if !proceed {
			continue
		}
		if allowed, reason := c.TryAcquireTarget(ctx, CheckNameKafkaConnectRebalanceGuard, targetKey, now); !allowed {
			c.RefundGrant(ctx, now)
			log.Info("DEFER: kafka connect restart target circuit open", "connector", targetKey, "reason", reason)
			continue
		}

		annoKey := kafkaConnAnnoRestartConnector
		annoVal := "true"
		if cand.taskID != "" {
			annoKey = kafkaConnAnnoRestartTask
			annoVal = cand.taskID
		}
		payload, err := json.Marshal(map[string]any{
			"metadata": map[string]any{
				"annotations": map[string]string{
					annoKey: annoVal,
				},
			},
		})
		if err != nil {
			c.RefundGrant(ctx, now)
			c.RefundTarget(ctx, CheckNameKafkaConnectRebalanceGuard, targetKey, now)
			continue
		}

		executed, patchErr := heal.PatchObject(ctx, heal.MutationOpts{
			CS:            c.CS,
			Obj:           cr,
			Action:        "strimzi-restart-connector",
			Now:           now,
			BudgetGranted: true,
			FluxKind:      "KafkaConnector",
			FluxKey:       targetKey,
			TargetModule:  CheckNameKafkaConnectRebalanceGuard,
			TargetKey:     targetKey,
			Policy:        c.Policy,
		}, func(pctx context.Context) error {
			_, perr := c.Dyn.Resource(k8smeta.GVRStrimziKafkaConnector).Namespace(ns).
				Patch(pctx, name, types.MergePatchType, payload, metav1.PatchOptions{})
			return perr
		})
		if patchErr != nil {
			if apierrors.IsForbidden(patchErr) {
				log.Info("SKIP: kafka connector restart patch forbidden (403)", "connector", targetKey, "error", patchErr)
				continue
			}
			c.IncError(ctx)
			log.Error(patchErr, "kafka connector restart patch failed", "connector", targetKey)
			continue
		}
		if !executed {
			if heal.ResolvePolicy(ctx, c.Policy).IsDryRunContext(ctx) {
				return
			}
			continue
		}
		c.Heals.Stamp(healKey, now)
		kube.RecordAnnoPatch(ctx, cr, payload)
		c.InvalidateUnstructuredGVR(ctx, k8smeta.GVRStrimziKafkaConnector)
		log.Info("PATCH: stamped Strimzi restart annotation on KafkaConnector",
			"connector", targetKey, "annotation", annoKey, "value", annoVal)
		return
	}
}

type kafkaConnTaskStatus struct {
	id    string
	state string
	trace string
}

func kafkaConnStatusFields(cr *unstructured.Unstructured) (connState, connTrace string, tasks []kafkaConnTaskStatus) {
	connMap, ok := k8smeta.NestedMap(cr.Object, "status", "connectorStatus", "connector")
	if ok {
		connState, _ = connMap["state"].(string)
		connTrace, _ = connMap["trace"].(string)
	}
	rawTasks, ok := k8smeta.NestedSlice(cr.Object, "status", "connectorStatus", "tasks")
	if ok {
		for _, item := range rawTasks {
			tm, ok := item.(map[string]any)
			if !ok {
				continue
			}
			var idStr string
			switch v := tm["id"].(type) {
			case int64:
				idStr = strconv.FormatInt(v, 10)
			case float64:
				idStr = strconv.FormatInt(int64(v), 10)
			case string:
				idStr = v
			}
			st, _ := tm["state"].(string)
			tr, _ := tm["trace"].(string)
			if idStr != "" || st != "" {
				tasks = append(tasks, kafkaConnTaskStatus{id: idStr, state: st, trace: tr})
			}
		}
	}
	slices.SortFunc(tasks, func(a, b kafkaConnTaskStatus) int { return cmp.Compare(a.id, b.id) })
	return connState, connTrace, tasks
}

func kafkaConnReadyFalseSince(cr *unstructured.Unstructured) time.Time {
	for _, cond := range k8smeta.Conditions(cr.Object, "status", "conditions") {
		if cond.Type == "Ready" && strings.EqualFold(cond.Status, "False") {
			return cond.LastTransitionTime
		}
	}
	return time.Time{}
}

func kafkaConnIsPaused(cr *unstructured.Unstructured) bool {
	if paused, ok := k8smeta.NestedBool(cr.Object, "spec", "pause"); ok && paused {
		return true
	}
	if st, ok := k8smeta.NestedString(cr.Object, "spec", "state"); ok {
		return strings.EqualFold(st, "paused") || strings.EqualFold(st, "stopped")
	}
	return false
}

func kafkaConnIsPermanentConfigAuthError(trace string) bool {
	if trace == "" {
		return false
	}
	for _, marker := range []string{
		"ConfigException",
		"AuthenticationException",
		"AuthorizationException",
		"SaslAuthenticationException",
		"InvalidConfiguration",
	} {
		if strings.Contains(trace, marker) {
			return true
		}
	}
	return false
}

func kafkaConnAnyPermanentForTask(connTrace string, tasks []kafkaConnTaskStatus, taskID string) bool {
	if kafkaConnIsPermanentConfigAuthError(connTrace) {
		return true
	}
	for _, t := range tasks {
		if t.id == taskID && kafkaConnIsPermanentConfigAuthError(t.trace) {
			return true
		}
	}
	return false
}

func kafkaConnTruncate(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

func kafkaConnDedupAndSort(findings []kafkaConnFinding) []kafkaConnFinding {
	seen := make(map[string]bool, len(findings))
	out := make([]kafkaConnFinding, 0, len(findings))
	for _, f := range findings {
		k := f.ns + "/" + f.name + "/" + f.reason
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b kafkaConnFinding) int {
		if x := cmp.Compare(a.ns, b.ns); x != 0 {
			return x
		}
		if x := cmp.Compare(a.name, b.name); x != 0 {
			return x
		}
		return cmp.Compare(a.reason, b.reason)
	})
	return out
}
