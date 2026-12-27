// kafka_connect_rebalance_guard.go — health check "kafka-connect-rebalance-guard"
// (Wave 14B.1): presence-gated guard for Strimzi KafkaConnector /
// KafkaRebalance resources and Kafka Connect workloads.
//
// Presence gate:
//   - Checks kafka.strimzi.io/v1beta2 KafkaConnector and KafkaRebalance CRs.
//   - Only if CRs exist OR Kafka Connect workloads exist in Pods does it query
//     Prometheus (kafka_connect_connector_task_status). When absent, returns
//     Pass=true with zero PromQL queries.
//
// Detection:
//   - Connector/task FAILED >=5m (excluding permanent config/auth trace errors
//     such as ConfigException, AuthenticationException, AuthorizationException).
//   - KafkaRebalance stuck in PendingProposal or Rebalancing >=30m.
//
// Emits node_automation_kafka_connect_degraded{namespace,name,reason} and
// cooldown-deduped Warning Events (KafkaConnectDegraded).
//
// Default-on remediation (NODE_AUTOMATION_KAFKA_CONNECT_RESTART_ENABLED, default
// true; opt-out with "false"): patches Strimzi restart annotation (strimzi.io/restart-task: "<id>"
// or strimzi.io/restart: "true") on KafkaConnector CR via heal.PatchObject — NO
// HTTP/mTLS calls to Connect pods — guarded by 30m cooldown, TargetBreaker,
// HealAllowed (maintenance/budget), FluxPatchGate, and dry-run.
//
// SYMBOL HYGIENE: every package-private symbol uses the kafkaConn* prefix.
package kafka

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const (
	// CheckNameKafkaConnectRebalanceGuard is the registry check name for Wave 14B.1.
	CheckNameKafkaConnectRebalanceGuard = "kafka-connect-rebalance-guard"

	kafkaConnRestartEnv = "NODE_AUTOMATION_KAFKA_CONNECT_RESTART_ENABLED"

	kafkaConnAnnoRestartTask      = "strimzi.io/restart-task"
	kafkaConnAnnoRestartConnector = "strimzi.io/restart"

	kafkaConnFailedMinAge    = 5 * time.Minute
	kafkaConnRebalanceMinAge = 30 * time.Minute
	kafkaConnEventCooldown   = 30 * time.Minute
	kafkaConnHealCooldown    = 30 * time.Minute
	kafkaConnEventReason     = "KafkaConnectDegraded"

	kafkaConnReasonConnectorFailed = "connector_failed"
	kafkaConnReasonTaskFailed      = "task_failed"
	kafkaConnReasonRebalanceStuck  = "rebalance_stuck"
	kafkaConnReasonPromTaskFailed  = "prom_task_failed"
)

var (
	kafkaConnPromQueries = []probefw.PromSweepQuery{
		{
			Name:     "connect_task_status",
			Query:    `kafka_connect_connector_task_status{state="failed"} > 0`,
			Optional: true,
		},
	}

	kafkaConnDegradedGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_kafka_connect_degraded",
		Help: "1 while a KafkaConnector, task, or KafkaRebalance is degraded (connector_failed, task_failed, rebalance_stuck, prom_task_failed).",
	}, []string{"namespace", "name", "reason"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(kafkaConnDegradedGauge)
}

type kafkaConnGuardCheck struct {
	restartEnabled bool
	firstSeen      state.FirstSeenLedger
}

// NewKafkaConnectRebalanceGuardCheck constructs the kafka-connect-rebalance-guard check.
func NewKafkaConnectRebalanceGuardCheck(d *probefw.Deps) probefw.Check {
	c := &kafkaConnGuardCheck{
		restartEnabled: envx.Gate(kafkaConnRestartEnv, true),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameKafkaConnectRebalanceGuard,
		Gauge:         kafkaConnDegradedGauge,
		WhyPrefix:     "kafka connect degraded: ",
		JoinSep:       ", ",
		EventCooldown: kafkaConnEventCooldown,
		Run:           c.run,
	})
}

func newKafkaConnectRebalanceGuardForTest(d *probefw.Deps) (probefw.Check, *kafkaConnGuardCheck) {
	c := &kafkaConnGuardCheck{
		restartEnabled: envx.Gate(kafkaConnRestartEnv, true),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNameKafkaConnectRebalanceGuard,
		Gauge:         kafkaConnDegradedGauge,
		WhyPrefix:     "kafka connect degraded: ",
		JoinSep:       ", ",
		EventCooldown: kafkaConnEventCooldown,
		Run:           c.run,
	}), c
}

type kafkaConnFinding struct {
	apiVersion string
	kind       string
	ns         string
	name       string
	uid        types.UID
	reason     string
	detail     string
}

type kafkaConnRestartCand struct {
	conn   *unstructured.Unstructured
	taskID string // non-empty => strimzi.io/restart-task; empty => strimzi.io/restart=true
}

func (c *kafkaConnGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	d, log, now := sc.Deps, sc.Log, sc.Now

	var connectors, rebalances []unstructured.Unstructured
	var connBlocked, rebBlocked bool
	if d.Dyn != nil {
		connectors, _, connBlocked = d.ListOptionalCRD(ctx, log, k8smeta.GVRStrimziKafkaConnector, probefw.OptionalCRDOpts{
			Kind:   "KafkaConnector",
			Rep:    &sc.Report,
			Ledger: sc.Check.Emitted(),
			CarryPred: func(_ string, lv []string) bool {
				return len(lv) >= 3 && (lv[2] == kafkaConnReasonConnectorFailed || lv[2] == kafkaConnReasonTaskFailed)
			},
		})
		rebalances, _, rebBlocked = d.ListOptionalCRD(ctx, log, k8smeta.GVRStrimziKafkaRebalance, probefw.OptionalCRDOpts{
			Kind:   "KafkaRebalance",
			Rep:    &sc.Report,
			Ledger: sc.Check.Emitted(),
			CarryPred: func(_ string, lv []string) bool {
				return len(lv) >= 3 && lv[2] == kafkaConnReasonRebalanceStuck
			},
		})
	}

	hasWorkloads := len(connectors) > 0 || len(rebalances) > 0
	var podsBlocked bool
	if !hasWorkloads {
		hasWorkloads, podsBlocked = c.hasConnectPods(ctx, sc)
	}
	if !hasWorkloads {
		if !connBlocked && !rebBlocked && !podsBlocked {
			c.firstSeen.Prune(func(string) bool { return false })
		} else if podsBlocked {
			sc.CarryLedgerWhere("pod list error", func(_ string, lv []string) bool {
				return len(lv) >= 3 && lv[2] == kafkaConnReasonPromTaskFailed
			})
		}
		return sc.Finish()
	}

	liveFirstSeen := map[string]bool{}
	var findings []kafkaConnFinding
	var restartCands []kafkaConnRestartCand

	connIndex := make(map[string]*unstructured.Unstructured, len(connectors))
	for i := range connectors {
		cr := &connectors[i]
		if cr.GetDeletionTimestamp() != nil {
			continue
		}
		connIndex[cr.GetNamespace()+"/"+cr.GetName()] = cr
		f, hc := c.evaluateConnector(ctx, d, log, now, cr, liveFirstSeen)
		findings = append(findings, f...)
		restartCands = append(restartCands, hc...)
	}

	for i := range rebalances {
		rb := &rebalances[i]
		if rb.GetDeletionTimestamp() != nil {
			continue
		}
		findings = append(findings, c.evaluateRebalance(log, now, rb, liveFirstSeen)...)
	}

	promFindings, promFailed := c.evaluateProm(ctx, sc, connIndex, liveFirstSeen)
	findings = append(findings, promFindings...)

	c.firstSeen.Prune(func(k string) bool {
		if liveFirstSeen[k] {
			return true
		}
		if connBlocked && (strings.HasPrefix(k, "conn/") || strings.HasPrefix(k, "task/")) {
			return true
		}
		if rebBlocked && strings.HasPrefix(k, "reb/") {
			return true
		}
		if promFailed && strings.HasPrefix(k, "prom/") {
			return true
		}
		return false
	})

	deduped := kafkaConnDedupAndSort(findings)
	for _, f := range deduped {
		tk := f.ns + "/" + f.name + "/" + f.reason
		sc.Emit(tk, []string{f.ns, f.name, f.reason}, f.detail)
		if sc.Events != nil {
			cdKey := "kafkaconn." + f.ns + "." + f.name + "." + f.reason
			sc.Events.Emit(ctx, cdKey, k8sevents.WarningEvent{
				Namespace: f.ns,
				Regarding: corev1.ObjectReference{
					APIVersion: f.apiVersion,
					Kind:       f.kind,
					Namespace:  f.ns,
					Name:       f.name,
					UID:        f.uid,
				},
				Reason: kafkaConnEventReason,
				Note:   f.detail,
			})
		}
	}

	if c.restartEnabled && len(restartCands) > 0 {
		c.applyRestartAnnotations(ctx, d, log, now, restartCands)
	}

	return sc.Finish()
}

func (c *kafkaConnGuardCheck) hasConnectPods(ctx context.Context, sc *probefw.SweepContext) (found, blocked bool) {
	if sc.Deps.CS == nil {
		return false, false
	}
	pods, err := sc.Deps.AllPods(ctx)
	if err != nil {
		if !apierrors.IsForbidden(err) {
			sc.Report.InfraErr(fmt.Errorf("list pods: %w", err))
			sc.Log.V(1).Info("Pod list failed in kafka-connect-rebalance-guard presence check", "error", err)
		}
		return false, true
	}
	for i := range pods {
		p := &pods[i]
		if p.DeletionTimestamp != nil {
			continue
		}
		if strings.EqualFold(p.Labels["strimzi.io/kind"], "KafkaConnect") ||
			strings.Contains(strings.ToLower(p.Labels["app.kubernetes.io/name"]), "kafka-connect") ||
			strings.Contains(strings.ToLower(p.Name), "kafka-connect") {
			return true, false
		}
	}
	return false, false
}

func (c *kafkaConnGuardCheck) evaluateConnector(
	ctx context.Context,
	d *probefw.Deps,
	log logr.Logger,
	now time.Time,
	cr *unstructured.Unstructured,
	liveFirstSeen map[string]bool,
) ([]kafkaConnFinding, []kafkaConnRestartCand) {
	if kafkaConnIsPaused(cr) {
		return nil, nil
	}
	ns, name := cr.GetNamespace(), cr.GetName()
	targetKey := ns + "/" + name
	apiVersion := cmp.Or(cr.GetAPIVersion(), k8smeta.GVRStrimziKafkaConnector.GroupVersion().String())

	condSince := kafkaConnReadyFalseSince(cr)
	connState, connTrace, tasks := kafkaConnStatusFields(cr)

	var findings []kafkaConnFinding
	var cands []kafkaConnRestartCand

	if strings.EqualFold(connState, "FAILED") {
		if !kafkaConnIsPermanentConfigAuthError(connTrace) {
			fsKey := "conn/" + targetKey
			if probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, condSince, now, kafkaConnFailedMinAge, liveFirstSeen, log) {
				findings = append(findings, kafkaConnFinding{
					apiVersion: apiVersion,
					kind:       "KafkaConnector",
					ns:         ns,
					name:       name,
					uid:        cr.GetUID(),
					reason:     kafkaConnReasonConnectorFailed,
					detail:     fmt.Sprintf("KafkaConnector %s connector state FAILED >=%s (%s)", targetKey, kafkaConnFailedMinAge, kafkaConnTruncate(connTrace, 140)),
				})
				cands = append(cands, kafkaConnRestartCand{conn: cr})
			}
		}
	}

	var failedTaskID string
	var failedTaskTrace string
	for _, t := range tasks {
		if !strings.EqualFold(t.state, "FAILED") {
			continue
		}
		if kafkaConnIsPermanentConfigAuthError(t.trace) {
			continue
		}
		fsKey := "task/" + targetKey + "/" + t.id
		if probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, condSince, now, kafkaConnFailedMinAge, liveFirstSeen, log) {
			if failedTaskID == "" {
				failedTaskID = t.id
				failedTaskTrace = t.trace
			}
		}
	}
	if failedTaskID != "" {
		findings = append(findings, kafkaConnFinding{
			apiVersion: apiVersion,
			kind:       "KafkaConnector",
			ns:         ns,
			name:       name,
			uid:        cr.GetUID(),
			reason:     kafkaConnReasonTaskFailed,
			detail:     fmt.Sprintf("KafkaConnector %s task %s FAILED >=%s (%s)", targetKey, failedTaskID, kafkaConnFailedMinAge, kafkaConnTruncate(failedTaskTrace, 140)),
		})
		cands = append(cands, kafkaConnRestartCand{conn: cr, taskID: failedTaskID})
	}

	if len(findings) == 0 {
		d.RecordTargetHealthy(ctx, CheckNameKafkaConnectRebalanceGuard, targetKey)
	}
	return findings, cands
}

func (c *kafkaConnGuardCheck) evaluateRebalance(
	log logr.Logger,
	now time.Time,
	rb *unstructured.Unstructured,
	liveFirstSeen map[string]bool,
) []kafkaConnFinding {
	ns, name := rb.GetNamespace(), rb.GetName()
	targetKey := ns + "/" + name
	apiVersion := cmp.Or(rb.GetAPIVersion(), k8smeta.GVRStrimziKafkaRebalance.GroupVersion().String())

	for _, cond := range k8smeta.Conditions(rb.Object, "status", "conditions") {
		stateMatched := false
		if strings.EqualFold(cond.Status, "True") && (cond.Type == "PendingProposal" || cond.Type == "Rebalancing") {
			stateMatched = true
		} else if cond.Type == "Ready" && strings.EqualFold(cond.Status, "False") &&
			(cond.Reason == "PendingProposal" || cond.Reason == "Rebalancing") {
			stateMatched = true
		}
		if !stateMatched {
			continue
		}
		since := cond.LastTransitionTime
		fsKey := "reb/" + targetKey + "/" + cmp.Or(cond.Reason, cond.Type)
		if !probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, now, kafkaConnRebalanceMinAge, liveFirstSeen, log) {
			continue
		}
		return []kafkaConnFinding{{
			apiVersion: apiVersion,
			kind:       "KafkaRebalance",
			ns:         ns,
			name:       name,
			uid:        rb.GetUID(),
			reason:     kafkaConnReasonRebalanceStuck,
			detail:     fmt.Sprintf("KafkaRebalance %s stuck in %s >=%s (%s)", targetKey, cmp.Or(cond.Reason, cond.Type), kafkaConnRebalanceMinAge, cond.Message),
		}}
	}
	return nil
}

func (c *kafkaConnGuardCheck) evaluateProm(
	ctx context.Context,
	sc *probefw.SweepContext,
	connIndex map[string]*unstructured.Unstructured,
	liveFirstSeen map[string]bool,
) ([]kafkaConnFinding, bool) {
	carryPred := func(_ string, lv []string) bool {
		return len(lv) >= 3 && lv[2] == kafkaConnReasonPromTaskFailed
	}
	promRes := sc.PromSweep(ctx, probefw.PromSweepOpts{Queries: kafkaConnPromQueries})
	if promRes.Skipped() {
		var err error
		if promRes.CircuitOpen {
			err = promRes.Err
		}
		sc.Report.CarryPromLedger(sc.Check.Emitted(), "prometheus unavailable", nil, carryPred, err)
		return nil, true
	}
	res, ok := promRes.ByName("connect_task_status")
	if !ok || res.Err != nil {
		sc.Log.V(1).Info("prometheus connect_task_status failed, carrying held gauges", "err", res.Err)
		sc.Report.CarryPromLedger(sc.Check.Emitted(), "prometheus connect_task_status failed", nil, carryPred, nil)
		return nil, true
	}
	if len(res.Samples) == 0 {
		return nil, false
	}

	var out []kafkaConnFinding
	for _, s := range res.Samples {
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
			continue
		}
		st := s.Label("state")
		if st != "" && (!strings.EqualFold(st, "failed") || s.Value <= 0) {
			continue
		}
		if st == "" && s.Value > 0 {
			continue
		}
		ns := cmp.Or(s.Label("namespace"), "kafka")
		connName := cmp.Or(s.Label("connector"), s.Label("name"), "unknown")
		taskID := cmp.Or(s.Label("task"), s.Label("task_id"), "0")

		cr := connIndex[ns+"/"+connName]
		var since time.Time
		if cr != nil {
			if kafkaConnIsPaused(cr) {
				continue
			}
			if _, trace, tasks := kafkaConnStatusFields(cr); kafkaConnAnyPermanentForTask(trace, tasks, taskID) {
				continue
			}
			since = kafkaConnReadyFalseSince(cr)
		}
		fsKey := "prom/" + ns + "/" + connName + "/" + taskID
		if !probefw.ConditionAgeOrPersisted(&c.firstSeen, fsKey, since, sc.Now, kafkaConnFailedMinAge, liveFirstSeen, sc.Log) {
			continue
		}
		f := kafkaConnFinding{
			apiVersion: k8smeta.GVRStrimziKafkaConnector.GroupVersion().String(),
			kind:       "KafkaConnector",
			ns:         ns,
			name:       connName,
			reason:     kafkaConnReasonPromTaskFailed,
			detail:     fmt.Sprintf("Kafka Connect connector %s/%s task %s reported state=failed via Prometheus >=%s", ns, connName, taskID, kafkaConnFailedMinAge),
		}
		if cr != nil {
			f.uid = cr.GetUID()
		}
		out = append(out, f)
	}
	return out, false
}
