// dragonfly_replica_sync_storm.go — the
// dragonfly-replica-sync-storm check (dragonfly-replica-sync-storm): sustained
// master-link-down + sync-full storm — restart ONLY the desynced
// replica pod, never the master. The check splits by phase: this
// file keeps the identity/registration plumbing and the Run
// orchestration; the Prometheus evidence collection, the per-series
// verdict loop and the quiet-stamp tail live in
// dragonfly_sync_storm_signals.go.
package dragonfly

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
)

// dragonflyReplicaSyncStormCheck is the dragonfly replica sync-storm
// watchdog.
type dragonflyReplicaSyncStormCheck struct {
	*probefw.Deps

	// seen tracks each link-down pod's first-seen sweep — the 5m
	// persistence window the storm signature requires; pruned when
	// the link recovers so a later drop re-arms.
	seen state.FirstSeenLedger
	// emitted is the emitted-gauge ledger — a tuple that stops
	// being reported gets DeleteLabelValues'd rather than leaking a
	// stale 1.
	emitted state.GaugeLedger[string]
}

// newDragonflyReplicaSyncStormCheck builds the dragonfly-replica-sync-storm check — its
// state is the seen/emitted ledgers (zero value usable); heal
// cooldowns ride the shared Deps.Heals set via deletePodHeal.
func NewDragonflyReplicaSyncStormCheck(d *probefw.Deps) probefw.Check {
	return &dragonflyReplicaSyncStormCheck{Deps: d}
}

const (
	CheckNameDragonflySyncStorm = "dragonfly-replica-sync-storm"

	// dragonfly-replica-sync-storm — dragonfly-replica-sync-storm knobs.
	dragonflyLinkMinAge   = 5 * time.Minute
	dragonflySyncHealCool = 30 * time.Minute
)

var (
	// dragonfly-replica-sync-storm — Dragonfly/Valkey replica sync storm.
	dragonflyReplicaSyncStormGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_dragonfly_replica_sync_storm",
		Help: "1 while the replica pod shows sustained master-link-down during a sync storm — dragonfly-replica-sync-storm.",
	}, []string{"namespace", "pod"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		dragonflyReplicaSyncStormGauge)
}

// isDragonflyPod reports whether the pod belongs to a
// Dragonfly/Valkey workload — standard app/part-of/component/created-by
// label keys (avoiding arbitrary unrelated label values).
func isDragonflyPod(pod *corev1.Pod) bool {
	if pod.Labels["app.kubernetes.io/created-by"] == "dragonfly-operator" {
		return true
	}
	for _, key := range []string{
		"app.kubernetes.io/name",
		"app",
		"app.kubernetes.io/part-of",
		"app.kubernetes.io/component",
	} {
		if strings.Contains(pod.Labels[key], "dragonfly") {
			return true
		}
	}
	return false
}

// checkDragonflyReplicaSyncStorm detects the replica full-sync
// storm: a replica's master link stays down (link_status==0 for the
// whole 5m window via first-seen persistence) while sync-full
// counters climb (>=3 per 15m) or connected-slaves oscillates.
// Only the DESYNCED REPLICA pod is restarted — never the master
// (podMasterRole on role/redis-role/app.kubernetes.io/role labels)
// — 30m cooldown.
func (p *dragonflyReplicaSyncStormCheck) Run(ctx context.Context) probefw.Result {
	log := logf.FromContext(ctx)
	now := p.Now()

	// infraClose is the ledger-hygiene tail for transient-evidence
	// early returns: a failed query/list is "can't tell", not
	// "clean" — the first-seen windows keep counting and last
	// sweep's firing gauge series carry forward instead of being
	// pruned/deleted by an empty reconcile.
	infraClose := func(err error) probefw.Result {
		var rep probefw.SweepReport
		for k, lv := range p.emitted.Last() {
			rep.Carry(k, lv)
		}
		// Record the infra error BEFORE folding the verdict: setting
		// Result.Infra afterwards left Pass=true (the report saw no
		// findings and no InfraErr), so a dead Prometheus read as a
		// healthy fleet downstream.
		rep.InfraErr(err)
		return rep.Result(&p.emitted,
			dragonflyReplicaSyncStormGauge.DeleteLabelValues, "", ", ")
	}

	// Presence-gate: inspect Dragonfly CRs + Pods BEFORE firing PromQL.
	crs, crErr := p.AllUnstructured(ctx, k8smeta.GVRDragonfly)
	downscaled, crWarnErr := kube.DownscaledClusterCRs(ctx, crs, crErr)
	if crWarnErr != nil {
		log.Info("WARN: list dragonflies failed — downscaler awareness off",
			"error", crWarnErr)
	}

	pods, err := p.AllPods(ctx)
	if err != nil {
		return infraClose(fmt.Errorf("list pods: %w", err))
	}
	hasDragonflyPod := false
	podByKey := make(map[string]*corev1.Pod, len(pods))
	for i := range pods {
		pod := &pods[i]
		podByKey[pod.Namespace+"/"+pod.Name] = pod
		if isDragonflyPod(pod) {
			hasDragonflyPod = true
		}
	}
	if !hasDragonflyPod && len(crs) == 0 && (crErr == nil || kube.IsCRDAbsent(crErr)) {
		p.seen.Prune(func(string) bool { return false })
		var rep probefw.SweepReport
		return rep.Result(&p.emitted, dragonflyReplicaSyncStormGauge.DeleteLabelValues, "", ", ")
	}

	// Evidence phase (dragonfly_sync_storm_signals.go): the primary
	// link-down query + the corroborating sync-storm query. A
	// primary-signal failure is Infra — a Pass here would read a
	// sustained Prometheus outage as a healthy fleet.
	ev, err := p.collectStormEvidence(ctx, log)
	if err != nil {
		return infraClose(fmt.Errorf("dragonfly master-link query: %w", err))
	}

	// Verdict phase: persisted-window sightings emit the gauge and
	// earn the gated replica restart.
	rep, seenKeep := p.evalLinkSeries(ctx, log, ev, podByKey, downscaled, now)
	p.clearQuietLinkStamps(ctx, log, podByKey, seenKeep)
	p.seen.Prune(func(k string) bool { return seenKeep[k] })
	stormNote := "storm=confirmed"
	if !ev.stormActive {
		stormNote = "storm=unconfirmed"
	}
	return rep.Result(&p.emitted, dragonflyReplicaSyncStormGauge.DeleteLabelValues,
		fmt.Sprintf("dragonfly/valkey replicas with master-link down >%s (%s): ",
			dragonflyLinkMinAge, stormNote), ", ")
}
