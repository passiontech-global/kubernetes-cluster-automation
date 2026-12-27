// postgres_wal_archive_guard.go — the postgres-wal-archive-guard
// check: the WAL runaway signature across the three Postgres
// operator families (Percona pgv2, CloudNativePG, Percona Everest) —
// a stalled archiver, an inactive replication slot retaining WAL, a
// data volume filling past the threshold, or pg_wal disk-full crash
// evidence in pod logs. cnpg-health folds the CloudNativePG cluster-liveness
// guard in on top of the same CR scan: a failover phase wedged past
// CNPGUnhealthyMinAge, a ready<instances shortfall, or disabled
// continuous archiving flags node_automation_cnpg_cluster_unhealthy.
// Note: WAL archive / replication-slot / volume checks are detection-only;
// checkCNPGClusterHealth additionally auto-unfences stale cnpg.io/fencedInstances
// via the gated heal preamble.
package postgres

import (
	"context"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	ctrlmetrics "sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/state"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/envx"
)

const cnpgUnhealthyDefaultMinAge = 15 * time.Minute

// postgresWALArchiveGuardCheck is the WAL-archive stall watchdog.
type postgresWALArchiveGuardCheck struct {
	*probefw.Deps

	cnpgUnhealthyMinAge      time.Duration
	cnpgStandbyReseedEnabled bool

	// emitted is the emitted-gauge ledger — a tuple that stops
	// being reported gets DeleteLabelValues'd rather than leaking a
	// stale 1 (zero value usable; the serial sweep needs no lock).
	// emittedSlot is the same ledger for the percona-degraded-quorum slot-bloat
	// gauge — a slot that drains or goes active loses its series.
	// emittedCNPG is the cnpg-health cnpg_cluster_unhealthy ledger —
	// a cluster that recovers its phase/quorum/archiving loses the
	// series via DeleteLabelValues.
	emittedSlot        state.GaugeLedger[string]
	emittedCNPG        state.GaugeLedger[string]
	emittedCNPGPosture state.GaugeLedger[string]
	emittedCNPGBarman  state.GaugeLedger[string]
	emittedXID         state.GaugeLedger[string]
	emittedIdleTx      state.GaugeLedger[string]
	promEmitted        map[string]bool // emitted keys backed by Prometheus on last sweep

	// cnpgSeen: "phase/ns/name" | "replicas/ns/name" | "primary/ns/name"
	// → first sweep the cnpg-health stuck-phase, under-replicated or
	// primary-mismatch signature held — each must persist
	// p.Cfg.Datastore.CNPGUnhealthyMinAge before it counts; pruned on
	// resolve so a flap re-arms.
	cnpgSeen state.FirstSeenLedger
	// cnpgFenceSeen: "fence/ns/name/instance" → first sweep the
	// cnpg.io/fencedInstances annotation carried that instance —
	// the auto-unfence heal only fires once the fence has persisted
	// CNPGUnhealthyMinAge (a fence the operator just stamped may be
	// mid-failover, not stale).
	cnpgFenceSeen state.FirstSeenLedger
}

// NewPostgresWALArchiveGuardCheck builds the WAL guard and resolves
// HEALTH_CNPG_UNHEALTHY_MIN_AGE.
func NewPostgresWALArchiveGuardCheck(d *probefw.Deps) probefw.Check {
	p := &postgresWALArchiveGuardCheck{
		Deps:                     d,
		cnpgUnhealthyMinAge:      envx.GetenvDuration("HEALTH_CNPG_UNHEALTHY_MIN_AGE", cnpgUnhealthyDefaultMinAge),
		cnpgStandbyReseedEnabled: envx.Gate("NODE_AUTOMATION_CNPG_STANDBY_RESEED_ENABLED", true),
	}
	return probefw.NewManagedCheck(d, probefw.CheckSpec{
		Name:          CheckNamePostgresWALArchiveGuard,
		Gauge:         postgresWALUnhealthyGauge,
		WhyPrefix:     "postgres wal/archive unhealthy: ",
		JoinSep:       ", ",
		EventCooldown: pgEventCooldown,
		Run:           p.run,
	})
}

const (
	CheckNamePostgresWALArchiveGuard = "postgres-wal-archive-guard"

	// postgres-wal-archive-guard knobs.
	pgArchiveCondMinAge = 30 * time.Minute
	pgWALSlotRetainMax  = int64(5 << 30) // 5GiB
	pgWALVolumeRatio    = 0.6

	// The per-pod log-fetch fan-out cap (Component 3 worker pool).
	postgresWALLogWorkers = 4

	// W10-10 — Postgres XID wraparound & idle-in-transaction thresholds.
	pgXIDWarningAge       = 1.2e9
	pgXIDCriticalAge      = 1.5e9
	pgIdleInTxMaxSec      = 3600.0
	pgEventCooldown       = 30 * time.Minute
	pgXIDEventReason      = "PostgresXIDWraparoundRisk"
	pgIdleInTxEventReason = "PostgresIdleInTransactionLong"
)

// postgresClusterLabels are the pod labels that bind a pod to its
// Postgres operator cluster — CNPG, Crunchy/Percona pgv2 and Everest
// each stamp a different one; the first non-empty wins.
var postgresClusterLabels = []string{
	"cnpg.io/cluster",
	"postgres-operator.crunchydata.com/cluster",
	"pgv2.percona.com/cluster",
	"everest.percona.com/cluster",
}

// postgresCRKinds is the cluster-CR census — each family's status
// conditions carry archive/backup health the operator already
// detected. pgWALConds is the family's real archive/backup condition
// types (exact-matched by pgWALConditionUnhealthy); pgCondBareFallback
// marks families whose condition types are NOT a closed documented
// enum, so unknown archiv/backup/wal-ish types still substring-match
// there (see pgWALConditionUnhealthy).
var postgresCRKinds = []struct {
	kind string
	gvr  schema.GroupVersionResource
	// pgWALConds: the condition types this family's operator
	// publishes for archive/backup health, False = the WAL-runaway
	// evidence this check exists to surface.
	pgWALConds []string
	// pgCondBareFallback: unknown archiv/backup/wal-ish condition
	// types still count on this family (see pgWALConditionUnhealthy).
	pgCondBareFallback bool
}{
	// Percona Operator for PostgreSQL — the documented
	// status.conditions[].type set. The old bare substring net only
	// ever caught the two types whose spelling contains "backup"
	// ("pgbackrest..." does NOT — "backrest" is not "backup"), so the
	// exact list is exactly that prior coverage: the
	// restore/replica/TLS/repo-host conditions stay out (False there
	// is a normal in-flight state, not WAL evidence).
	{"PerconaPGCluster", k8smeta.GVRPerconaPGCluster, []string{
		"ReadyForBackup",                   // False: repo host not ready / no replica-create backup
		"PGBackRestManualBackupSuccessful", // False: latest on-demand backup failed
	}, false},
	// CloudNativePG — ConditionContinuousArchiving /
	// ConditionBackup (= "LastBackupSucceeded") in the operator's
	// API (api/v1 cluster_types.go).
	{"CNPGCluster", k8smeta.GVRCNPGCluster, []string{
		"ContinuousArchiving", // False: WAL archiving failing
		"LastBackupSucceeded", // False: last backup failed
	}, false},
	// Everest — the databaseclusters CRD's condition set is not a
	// documented closed enum (the operator's own backup posture rides
	// versioned types that drift), so unknown archiv/backup/wal-ish
	// types keep the bare substring net here: the check is
	// detection-only and a missed stall is the expensive failure.
	{"EverestDatabaseCluster", k8smeta.GVREverestDatabaseCluster, nil, true},
}

var (
	// Postgres clusters showing a WAL/archive unhealthy signature.
	postgresWALUnhealthyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_postgres_wal_archive_unhealthy",
		Help: "1 while the Postgres cluster shows a WAL/archive runaway signature (archive condition, archiver failure, retained slot WAL, volume pressure, disk-full crash evidence).",
	}, []string{"namespace", "cluster", "reason"})

	// percona-degraded-quorum — inactive replication slots retaining WAL, carried
	// with the slot name and the retained size the
	// wal_archive_unhealthy{reason=inactive_slot} flag cannot show.
	postgresInactiveSlotWALGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_postgres_inactive_slot_wal_bloat",
		Help: "Retained WAL bytes behind an inactive replication slot (pg_replication_slots_active==0) past the 5GiB floor — the bloat that precedes the pg_wal disk-full crash.",
	}, []string{"namespace", "cluster", "slot"})

	// walPromReasons are the finding reasons Prometheus alone can
	// produce — the carry pass freezes exactly these series while a
	// query is degraded; CR-condition and pod-log reasons re-derive
	// from Kubernetes every sweep.
	walPromReasons = map[string]bool{
		"archiver_failing":    true,
		"inactive_slot":       true,
		"wal_volume_pressure": true,
	}

	// cnpg-health — a CloudNativePG Cluster.postgresql.cnpg.io whose
	// failover never lands (phase wedged Failing over / Waiting for
	// the instances to become active), whose ready instances stay
	// short of the declared count, or whose continuous archiving is
	// disabled. reason is stuck_phase | under_replicated |
	// archiving_disabled.
	cnpgClusterUnhealthyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_cnpg_cluster_unhealthy",
		Help: "1 while a CloudNativePG cluster is stuck mid-failover, under-replicated, or has continuous archiving disabled.",
	}, []string{"namespace", "name", "reason"})

	// G1 — CNPG Cluster missing/unbounded max_slot_wal_keep_size posture risk.
	cnpgMaxSlotWALKeepSizePostureGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_cnpg_max_slot_wal_keep_size_risk",
		Help: "1 while a CloudNativePG Cluster lacks spec.postgresql.parameters.max_slot_wal_keep_size or sets -1.",
	}, []string{"namespace", "name", "reason"})

	// W10-10 — Postgres XID wraparound pressure (warning >1.2e9, critical >1.5e9).
	postgresXIDPressureGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_postgres_xid_pressure",
		Help: "1 while a Postgres database XID age exceeds 1.2e9 (warning) or 1.5e9 (critical).",
	}, []string{"namespace", "cluster", "database", "severity"})

	// W10-10 — Postgres long idle-in-transaction session (>3600s).
	postgresIdleInTxLongGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "node_automation_postgres_idle_in_tx_long",
		Help: "1 while a Postgres database has an idle-in-transaction session exceeding 3600s.",
	}, []string{"namespace", "cluster", "database"})
)

func init() {
	ctrlmetrics.Registry.MustRegister(
		postgresWALUnhealthyGauge,
		postgresInactiveSlotWALGauge,
		cnpgClusterUnhealthyGauge,
		cnpgMaxSlotWALKeepSizePostureGauge,
		postgresXIDPressureGauge,
		postgresIdleInTxLongGauge)
}

// pgWALConditionUnhealthy reports whether a cluster CR condition is
// archive/backup evidence. The primary gate is an EXACT match
// (case-insensitive) against the family's real condition types —
// operators publish benign custom conditions whose type merely
// contains "backup"/"wal" ("BackupScheduleConfigured"), and the old
// bare substring match flagged them. conds carries the scanned
// family's pgWALConds set; bareFallback keeps the archiv/backup/wal
// substring list alive ONLY for families whose condition types are
// not a documented closed enum (Everest — see postgresCRKinds), so
// an undocumented type spelling still surfaces there. A matched
// condition flags when its status is False past pgArchiveCondMinAge.
func pgWALConditionUnhealthy(c k8smeta.Condition, conds []string,
	bareFallback bool, now time.Time) bool {
	if !walCondTypeMatch(c.Type, conds, bareFallback) {
		return false
	}
	if c.Status != "False" {
		return false
	}
	return !c.LastTransitionTime.IsZero() &&
		now.Sub(c.LastTransitionTime) >= pgArchiveCondMinAge
}

// walCondTypeMatch exact-matches the condition type against the
// family's known archive/backup types (lowercased — operators are
// consistent about their own enum spellings but tests read either),
// falling back to the archiv/backup/wal substring list only where
// the family opted into the bare net.
func walCondTypeMatch(typ string, conds []string, bareFallback bool) bool {
	t := strings.ToLower(typ)
	for _, cond := range conds {
		if t == strings.ToLower(cond) {
			return true
		}
	}
	if !bareFallback {
		return false
	}
	return strings.Contains(t, "archiv") ||
		strings.Contains(t, "backup") ||
		strings.Contains(t, "wal")
}

// pgWALLogReason matches the log-line signatures of a WAL runaway —
// archiver failures, retained replication-slot WAL and the disk-full
// crash Postgres panics with when pg_wal fills the volume.
func pgWALLogReason(line string) string {
	l := strings.ToLower(line)
	switch {
	case strings.Contains(l, "pg_wal") &&
		(strings.Contains(l, "no space left on device") ||
			strings.Contains(l, "could not write to file")):
		return "wal_disk_full"
	case strings.Contains(l, "archive command failed") ||
		strings.Contains(l, "archiver failed") ||
		(strings.Contains(l, "archive") && strings.Contains(l, "fail") &&
			strings.Contains(l, "wal")):
		return "archiver_failing"
	case strings.Contains(l, "replication slot") &&
		(strings.Contains(l, "inactive") || strings.Contains(l, "retain")):
		return "inactive_slot"
	}
	return ""
}

// pgWALLogSinceWindow bounds the log read: the disk-full/archiver
// signatures only matter while recent (an unbounded tail can span
// the pod's whole lifetime and re-flag a crash that predates every
// other signal in this sweep), so the fetch passes SinceSeconds
// alongside the tail bound — the apiserver ANDs the two.
const pgWALLogSinceWindow = 30 * time.Minute

// pgWALLogHit fetches the postgres container's log tail (bounded by
// TailLines AND SinceSeconds) and returns the first matching WAL
// signature — a fetch failure is inconclusive, not healthy. The
// matched reason rides out through the match closure, over the shared
// kube.ReadPodLogTail fetch path.
func (p *postgresWALArchiveGuardCheck) pgWALLogHit(ctx context.Context,
	pod *corev1.Pod) (string, error) {

	container := ""
	if kube.PodSpecHasContainer(&pod.Spec, "postgres") {
		container = "postgres"
	} else if len(pod.Spec.Containers) == 1 {
		container = pod.Spec.Containers[0].Name
	} else {
		return "", nil // no unambiguous postgres container — skip
	}
	var reason string
	_, err := kube.ReadPodLogTail(ctx, p.CS, pod, pgWALLogOpts(container),
		func(line string) bool {
			if r := pgWALLogReason(line); r != "" {
				reason = r
				return true
			}
			return false
		})
	if err != nil {
		return "", err
	}
	return reason, nil
}

// pgWALLogOpts builds the bounded pod-log read: the tail bound AND
// the SinceSeconds bound (separate for tests — the fake clientset
// reactor cannot surface the options).
func pgWALLogOpts(container string) kube.PodLogOpts {
	return kube.PodLogOpts{
		Container:    container,
		TailLines:    probefw.DefaultTailLines,
		SinceSeconds: int64(pgWALLogSinceWindow.Seconds()),
		MaxBytes:     probefw.LogMaxBytes,
		Timeout:      probefw.LogTimeout,
	}
}

// postgresClusterOf returns the operator cluster a postgres pod
// belongs to — "" when none of the known labels apply.
func postgresClusterOf(pod *corev1.Pod) string {
	for _, label := range postgresClusterLabels {
		if v := pod.Labels[label]; v != "" {
			return v
		}
	}
	return ""
}

// checkPostgresWALArchiveGuard gathers WAL-runaway evidence on four
// fronts — CR archive conditions (>=30m), postgres pod log
// signatures, Prometheus archiver-failure/inactive-slot counters and
// data-volume fill ratios — and reports each on
// node_automation_postgres_wal_archive_unhealthy. Nothing is healed:
// archive repair needs pgbackrest/slot surgery that must stay an
// operator decision; the check's job is making the stall visible
// before the volume actually fills. Evidence collection lives in
// postgres_wal_archive_guard_scan.go.
func (p *postgresWALArchiveGuardCheck) run(ctx context.Context, sc *probefw.SweepContext) probefw.Result {
	if r := sc.Deps.RequireDyn("postgres wal archive guard"); r != nil {
		return *r
	}

	s := newWALGuardSweep(p, sc)

	// (a) CR conditions — the operator's own archive/backup verdicts.
	cnpgClusters, err := s.scanCRConditions(ctx)
	if err != nil {
		return probefw.Result{Infra: err}
	}

	// (b) pod logs — crash/stall evidence the CR status cannot see.
	if err := s.scanPodLogs(ctx); err != nil {
		return probefw.Result{Infra: err}
	}

	// (c) Prometheus — archiver failure counters and retained slot
	// WAL; a dead Prometheus is inconclusive (http-content-check owns
	// liveness), never a false FAIL.
	s.scanPromSignals(ctx)

	// cnpg-health — CloudNativePG cluster liveness: a wedged failover
	// phase, a ready<count shortfall or disabled continuous archiving
	// ride their own gauge — the WAL signatures above say the
	// archiver is sick, these say the cluster underneath is.
	p.checkCNPGClusterHealth(ctx, sc, cnpgClusters, s.cnpgForbidden)

	for k, f := range s.findings {
		sc.Emit(k, []string{f.ns, f.cluster, f.reason}, k)
	}
	if s.podsForbidden {
		for k, lv := range sc.Last() {
			if _, fresh := s.findings[k]; fresh {
				continue
			}
			if p.promEmitted[k] || len(lv) < 3 {
				continue
			}
			switch lv[2] {
			case "wal_disk_full", "archiver_failing", "inactive_slot":
				sc.Report.Carry(k, lv)
				sc.Report.Find(k + " (carried — pod list forbidden)")
			}
		}
	}
	if s.crForbidden {
		for k, lv := range sc.Last() {
			if _, fresh := s.findings[k]; fresh {
				continue
			}
			if len(lv) >= 3 && lv[2] == "archive_condition" {
				sc.Report.Carry(k, lv)
				sc.Report.Find(k + " (carried — postgres CR list forbidden)")
			}
		}
	}
	nextPromEmitted := maps.Clone(s.promKeys)
	if s.promSlotDegraded || s.promVolumeDegraded {
		// A degraded Prometheus family cannot prove its signals
		// went quiet — freeze last sweep's Prom-sourced series for
		// THAT family (if the cluster still exists) rather than
		// letting Close read the outage as recovery. Log-detected
		// archiver_failing / inactive_slot never enter promEmitted
		// and are re-evaluated fresh from pod logs every sweep.
		reasonDegraded := func(reason string) bool {
			switch reason {
			case "archiver_failing", "inactive_slot":
				return s.promSlotDegraded
			case "wal_volume_pressure":
				return s.promVolumeDegraded
			}
			return false
		}
		for k, lv := range sc.Last() {
			reason := k[strings.LastIndex(k, "/")+1:]
			if !walPromReasons[reason] || !reasonDegraded(reason) || !p.promEmitted[k] {
				continue
			}
			if len(lv) >= 2 && !s.clusterLive(lv[0], lv[1]) {
				continue
			}
			if _, fresh := s.findings[k]; fresh {
				continue
			}
			sc.Report.Carry(k, lv)
			nextPromEmitted[k] = true
			sc.Report.Find(k + " (carried — prometheus unavailable)")
		}
		if s.promSlotDegraded {
			// The slot-bloat gauge is entirely slot-family
			// Prometheus-derived — carry held tuples for live clusters
			// while that channel is degraded.
			for k, lv := range p.emittedSlot.Last() {
				if len(lv) >= 2 && !s.clusterLive(lv[0], lv[1]) {
					continue
				}
				s.slotRep.Carry(k, lv)
			}
		}
	}
	livePred := func(_ string, lv []string) bool {
		return len(lv) < 2 || s.clusterLive(lv[0], lv[1])
	}
	if s.promXIDDegraded {
		s.xidRep.CarryLedgerTo(&p.emittedXID, "carried — prometheus unavailable", &sc.Report, livePred)
	}
	if s.promIdleTxDegraded {
		s.idleTxRep.CarryLedgerTo(&p.emittedIdleTx, "carried — prometheus unavailable", &sc.Report, livePred)
	}
	s.xidRep.Close(&p.emittedXID, postgresXIDPressureGauge.DeleteLabelValues)
	s.idleTxRep.Close(&p.emittedIdleTx, postgresIdleInTxLongGauge.DeleteLabelValues)
	s.slotRep.Close(&p.emittedSlot, postgresInactiveSlotWALGauge.DeleteLabelValues)
	p.promEmitted = nextPromEmitted
	return sc.Finish()
}

// emitSlotBloat flags one inactive-slot sample on the percona-degraded-quorum
// slot-bloat gauge and records the finding on the shared report.
// The value is the retained byte count where the exporter reports
// one (retained_bytes / lsn-diff families); the `and`-joined
// active-flag spelling returns value-0 samples, which flag 1 — a
// boolean "this slot is bloated" when no byte count exists.
func (p *postgresWALArchiveGuardCheck) emitSlotBloat(
	slotRep, rep *probefw.SweepReport, s promq.Sample, podCluster map[string]string) {

	ns := s.Label("namespace")
	cluster := resolvePromPostgresCluster(ns, s, podCluster)
	slot := s.Label("slot_name", "slot")
	if slot == "" {
		slot = "-"
	}
	val := s.Value
	if val <= 0 {
		val = 1
	}
	key := ns + "/" + cluster + "/" + slot
	slotRep.Set(postgresInactiveSlotWALGauge, val, key,
		[]string{ns, cluster, slot})
	rep.Find(fmt.Sprintf("%s/%s slot %s inactive retaining %.1fGiB WAL",
		ns, cluster, slot, s.Value/float64(1<<30)))
}
