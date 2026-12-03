// postgres_wal_archive_guard_scan.go — the evidence-collection half
// of the postgres-wal-archive-guard check: the three Postgres
// operator families' archive/backup CR conditions, the postgres pod
// log-tail signatures (bounded worker pool), and the Prometheus
// archiver/slot/volume signals, all folded into one findings map
// the Run emit phase reads. Split out of
// postgres_wal_archive_guard.go — see that file for the check.
package postgres

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8sevents"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

// walFinding is one (ns, cluster, reason) unhealthy tuple.
type walFinding struct {
	ns, cluster, reason string
}

// walGuardSweep carries one sweep's evidence state: the report the
// findings emit into, the slot-bloat report, the deduped findings
// map, and the PVC→cluster map the volume-pressure signal resolves
// through.
type walGuardSweep struct {
	p           *postgresWALArchiveGuardCheck
	log         logr.Logger
	now         time.Time
	rep         *probefw.SweepReport
	slotRep     probefw.SweepReport
	xidRep      probefw.SweepReport
	idleTxRep   probefw.SweepReport
	findings    map[string]walFinding
	pgPVCs      map[string]string // "ns/pvc" -> owning operator cluster
	podCluster  map[string]string // "ns/pod" -> owning operator cluster
	clusterRefs map[string]corev1.ObjectReference
	// promSlotDegraded/promVolumeDegraded/promXIDDegraded/promIdleTxDegraded mark
	// a failed Prometheus signal FAMILY — the findings that family alone can produce
	// are then unverifiable, so Run carries last sweep's emitted
	// series for THAT family instead of letting Close read the gap
	// as recovery. Split per family: a volume-query flap must not
	// freeze archiver/slot series the slot queries still prove
	// fresh, and vice versa.
	promSlotDegraded   bool
	promVolumeDegraded bool
	promXIDDegraded    bool
	promIdleTxDegraded bool
}

func newWALGuardSweep(p *postgresWALArchiveGuardCheck, log logr.Logger,
	now time.Time, rep *probefw.SweepReport) *walGuardSweep {
	return &walGuardSweep{
		p:           p,
		log:         log,
		now:         now,
		rep:         rep,
		findings:    map[string]walFinding{},
		pgPVCs:      map[string]string{},
		podCluster:  map[string]string{},
		clusterRefs: map[string]corev1.ObjectReference{},
	}
}

// emit records one unhealthy tuple, deduped on "ns/cluster/reason";
// an empty cluster reads "-" so the gauge label set stays stable.
func (s *walGuardSweep) emit(ns, cluster, reason string) {
	if cluster == "" {
		cluster = "-"
	}
	s.findings[ns+"/"+cluster+"/"+reason] = walFinding{ns, cluster, reason}
}

// scanCRConditions runs front (a): the operator's own
// archive/backup verdicts on the three cluster-CR families. An
// absent CRD kind is skipped; a real list error is Infra. CNPG
// clusters are collected for the dedicated cnpg-health pass.
func (s *walGuardSweep) scanCRConditions(ctx context.Context) (
	[]*unstructured.Unstructured, error) {
	var cnpgClusters []*unstructured.Unstructured
	for _, rk := range postgresCRKinds {
		items, err := s.p.AllUnstructured(ctx, rk.gvr)
		switch {
		case kube.IsCRDAbsent(err):
			continue
		case err != nil:
			return nil, fmt.Errorf("list %s: %w", rk.gvr.Resource, err)
		}
		for i := range items {
			cr := &items[i]
			s.clusterRefs[cr.GetNamespace()+"/"+cr.GetName()] = corev1.ObjectReference{
				APIVersion: rk.gvr.GroupVersion().String(),
				Kind:       cr.GetKind(),
				Namespace:  cr.GetNamespace(),
				Name:       cr.GetName(),
				UID:        cr.GetUID(),
			}
			// cnpg-health — CNPG clusters get the dedicated cluster-health
			// pass on top of the archive-condition scan.
			if rk.gvr == k8smeta.GVRCNPGCluster {
				cnpgClusters = append(cnpgClusters, cr)
			}
			for _, c := range k8smeta.Conditions(cr.Object, "status", "conditions") {
				if pgWALConditionUnhealthy(c, rk.pgWALConds,
					rk.pgCondBareFallback, s.now) {
					s.emit(cr.GetNamespace(), cr.GetName(), "archive_condition")
				}
			}
		}
	}
	return cnpgClusters, nil
}

// scanPodLogs runs front (b): the crash/stall evidence the CR
// status cannot see. The fetches run through a bounded worker pool
// (max postgresWALLogWorkers concurrent kubelet log streams) so a
// fleet of postgres pods cannot stampede the apiserver's log proxy;
// the results are applied serially below. The same pass builds the
// PVC→cluster map the volume-pressure signal resolves through.
func (s *walGuardSweep) scanPodLogs(ctx context.Context) error {
	pods, err := s.p.AllPods(ctx)
	if err != nil {
		return fmt.Errorf("list pods: %w", err)
	}
	var scanIdx []int
	for i := range pods {
		pod := &pods[i]
		cluster := postgresClusterOf(pod)
		if cluster == "" {
			continue
		}
		s.podCluster[pod.Namespace+"/"+pod.Name] = cluster
		for _, v := range pod.Spec.Volumes {
			if v.PersistentVolumeClaim != nil &&
				s.pgPVCs[pod.Namespace+"/"+v.PersistentVolumeClaim.ClaimName] == "" {
				s.pgPVCs[pod.Namespace+"/"+v.PersistentVolumeClaim.ClaimName] = cluster
			}
		}
		if pod.DeletionTimestamp != nil || pod.Status.Phase == corev1.PodSucceeded {
			continue
		}
		scanIdx = append(scanIdx, i)
	}
	scanPods := make([]*corev1.Pod, len(scanIdx))
	for j, i := range scanIdx {
		scanPods[j] = &pods[i]
	}
	scans := kube.ScanPodLogs(ctx, scanPods, postgresWALLogWorkers,
		func(ctx context.Context, pod *corev1.Pod) (string, error) {
			return s.p.pgWALLogHit(ctx, pod)
		})
	for j, i := range scanIdx {
		pod := &pods[i]
		key := pod.Namespace + "/" + pod.Name
		if scans[j].Err != nil {
			s.log.Info("WARN: postgres log fetch failed — WAL signature inconclusive",
				"pod", key, "error", scans[j].Err)
			continue
		}
		if scans[j].Value != "" {
			s.emit(pod.Namespace, postgresClusterOf(pod), scans[j].Value)
		}
	}
	return nil
}

// scanPromSignals runs front (c): the Prometheus archiver-failure
// counters and the retained/inactive replication-slot WAL families,
// plus the data-volume fill ratio. The slot/archiver signals run as
// TWO instant queries — one per exporter family (the
// postgres_exporter "pg_*" prefix and the CNPG exporter's "cnpg_pg_*"
// twin), each ORing that family's archiver branch with its two
// inactive-slot spellings — instead of one query per signal: four
// per-sweep round-trips collapsed to two, with the result set
// unchanged (each branch keeps its own series name and label set, so
// the top-level `or` is a pure set-union across disjoint metric
// names). Returned series are classified by slot identity:
// replication_slots-named or slot_name-labeled series →
// inactive_slot + the slot-bloat gauge, everything else (the
// increase() archiver branch — a range-function call that drops
// __name__) → archiver_failing. A dead Prometheus is
// inconclusive (http-content-check owns liveness), never a false
// FAIL — every query failure warns and skips its own signal.
func (s *walGuardSweep) scanPromSignals(ctx context.Context) {
	// The per-family query templates. The two spellings differ only
	// where the exporters differ: the CNPG active-flag join reads
	// cnpg_pg_replication_slots_retained_bytes (no
	// confirmed_flush_lsn variant that family publishes) while the
	// postgres_exporter join reads its lsn-diff pair.
	family := func(prefix, slotJoin string) string {
		return fmt.Sprintf(
			`(increase(%[1]sstat_archiver_failed_count[30m]) > 0) or `+
				// The two slot spellings group explicitly: the
				// `or on(slot identity)` dedup must bind the
				// retained_bytes series against the value-0
				// active-flag spelling for the SAME slot —
				// without parens the chain parses as
				// ((A or B) or on(...) C), leaving the dedup
				// scope implicit and the byte count losable to
				// whichever spelling lands last.
				`((%[1]sreplication_slots_retained_bytes{active="false"} > %[2]d) `+
				`or on(namespace, pod, slot_name) `+
				`(%[1]sreplication_slots_active == 0 and on(namespace, pod, slot_name) %[3]s))`,
			prefix, pgWALSlotRetainMax, slotJoin)
	}
	promFamilies := []struct {
		query string
	}{
		// postgres_exporter family: retained-bytes OR the active-flag
		// join (the active flag and the retained-bytes diff live on
		// separate series joined by the slot labels; `and` returns
		// the active==0 samples themselves, value 0).
		{query: family("pg_", fmt.Sprintf(
			`(pg_replication_slots_pg_wal_lsn_diff > %d or `+
				`pg_replication_slots_confirmed_flush_lsn_wal_lsn_diff > %d)`,
			pgWALSlotRetainMax, pgWALSlotRetainMax))},
		// CNPG exporter family: same shape — the cnpg exporter's own
		// spelling catches the inactive slot even while WAL archiving
		// still reports green (the retained_bytes{active="false"}
		// branch only sees slots the exporter already marks inactive).
		{query: family("cnpg_pg_", fmt.Sprintf(
			`(cnpg_pg_replication_slots_retained_bytes > %d or `+
				`cnpg_pg_replication_slots_pg_wal_lsn_diff > %d)`,
			pgWALSlotRetainMax, pgWALSlotRetainMax))},
	}
	for i, fam := range promFamilies {
		sw := probefw.PromSweep(ctx, s.p.Deps, probefw.PromSweepOpts{
			Queries: []probefw.PromSweepQuery{{
				Name:  fmt.Sprintf("pg_fam_%d", i),
				Query: fam.query,
			}},
		})
		if !sw.OK() {
			s.log.Info("WARN: archiver/slot query failed — evidence incomplete",
				"error", sw.Err)
			s.promSlotDegraded = true
			continue
		}
		for _, series := range sw.At(0).Samples {
			// Slot evidence carries the slot identity — the
			// active-flag join is `on(..., slot_name)` and the
			// retained_bytes series label the slot by exporter
			// contract — either as the slot_name/slot label or in a
			// kept __name__ (..._replication_slots_...). The archiver
			// branch can ONLY be recognized negatively: increase()
			// is a range-function call and DROPS __name__, so a
			// nameless, slot-less sample is the archiver signature.
			if strings.Contains(series.Metric["__name__"],
				"replication_slots") ||
				series.Label("slot_name", "slot") != "" {
				ns := series.Namespace()
				s.emit(ns,
					resolvePromPostgresCluster(ns, series, s.podCluster),
					"inactive_slot")
				// The `and`-joined active-flag spelling returns the
				// value-0 LHS samples (no byte count) — emitSlotBloat
				// flags 1 for them; the retained_bytes spelling
				// carries the retained count.
				s.p.emitSlotBloat(&s.slotRep, s.rep, series, s.podCluster)
				continue
			}
			ns := series.Namespace()
			s.emit(ns,
				resolvePromPostgresCluster(ns, series, s.podCluster),
				"archiver_failing")
		}
	}
	// Volume pressure: the data volume a postgres pod mounts above
	// 60% is the pg_wal runaway we CAN see without exec — the WAL dir
	// lives on that volume and no other signal reaches inside it.
	volSw := probefw.PromSweep(ctx, s.p.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{{
			Name: "pg_volume",
			Query: `kubelet_volume_stats_used_bytes / kubelet_volume_stats_capacity_bytes > ` +
				fmt.Sprintf("%.2f", pgWALVolumeRatio),
		}},
	})
	if !volSw.OK() {
		s.log.Info("WARN: volume stats query failed — volume evidence incomplete",
			"error", volSw.Err)
		s.promVolumeDegraded = true
	} else {
		for _, series := range volSw.At(0).Samples {
			ns := series.Namespace()
			pvc := series.Label("persistentvolumeclaim")
			// The finding's entity is the CLUSTER, not the PVC —
			// the gauge series are per operator cluster, and the
			// claim name is an implementation detail of the
			// operator's volume layout (heal-budget: emitting the PVC name
			// produced series that match no alert label set).
			if cluster := s.pgPVCs[ns+"/"+pvc]; cluster != "" {
				s.emit(ns, cluster, "wal_volume_pressure")
			}
		}
	}

	s.scanPromXIDWraparound(ctx)
	s.scanPromIdleInTransaction(ctx)
}

func resolvePromPostgresCluster(ns string, sample promq.Sample, podCluster map[string]string) string {
	if c := sample.Label("cnpg_cluster", "postgres_cluster"); c != "" {
		return c
	}
	if pod := sample.Label("pod"); pod != "" {
		if c := podCluster[ns+"/"+pod]; c != "" {
			return c
		}
	}
	if c := sample.Label("cluster"); c != "" {
		return c
	}
	if pod := sample.Label("pod"); pod != "" {
		return pod
	}
	return "-"
}

func (s *walGuardSweep) regardingForPostgres(ns, cluster string) corev1.ObjectReference {
	if ref, ok := s.clusterRefs[ns+"/"+cluster]; ok {
		return ref
	}
	eventNS := ns
	if eventNS == "" || eventNS == "-" {
		eventNS = "kube-system"
	}
	name := cluster
	if name == "" || name == "-" {
		name = eventNS
	}
	return corev1.ObjectReference{
		Kind:      "Cluster",
		Namespace: eventNS,
		Name:      name,
	}
}

type pgPromTuple struct {
	ns      string
	cluster string
	db      string
	val     float64
}

func (s *walGuardSweep) scanPromXIDWraparound(ctx context.Context) {
	const xidQuery = `(cnpg_pg_database_xid_age > 1.2e9) or (pg_database_age > 1.2e9)`
	sw := probefw.PromSweep(ctx, s.p.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{{Name: "xid_age", Query: xidQuery}},
	})
	if !sw.OK() {
		s.log.Info("WARN: postgres XID age query failed — evidence incomplete", "error", sw.Err)
		s.promXIDDegraded = true
		return
	}
	byTuple := make(map[string]pgPromTuple)
	for _, sample := range sw.At(0).Samples {
		if sample.Value <= pgXIDWarningAge {
			continue
		}
		ns := cmp.Or(sample.Namespace(), "-")
		cluster := resolvePromPostgresCluster(ns, sample, s.podCluster)
		db := cmp.Or(sample.Label("datname", "database", "db"), "-")
		k := ns + "/" + cluster + "/" + db
		if prev, ok := byTuple[k]; !ok || sample.Value > prev.val {
			byTuple[k] = pgPromTuple{ns: ns, cluster: cluster, db: db, val: sample.Value}
		}
	}
	keys := make([]string, 0, len(byTuple))
	for k := range byTuple {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		t := byTuple[k]
		severity := "warning"
		if t.val > pgXIDCriticalAge {
			severity = "critical"
		}
		seriesKey := k + "/" + severity
		s.xidRep.Flag(postgresXIDPressureGauge, seriesKey, []string{t.ns, t.cluster, t.db, severity})
		s.rep.Find(fmt.Sprintf("%s/%s db %s xid_age=%.0f (%s)", t.ns, t.cluster, t.db, t.val, severity))

		eventNS := t.ns
		if eventNS == "-" {
			eventNS = "kube-system"
		}
		cdKey := "pgxid." + t.ns + "." + t.cluster + "." + t.db + "." + severity
		probefw.EmitWarningDeduped(ctx, s.p.CS, s.log, &s.p.eventCooldown, cdKey, pgEventCooldown, s.now, k8sevents.WarningEvent{
			Namespace:         eventNS,
			Regarding:         s.regardingForPostgres(t.ns, t.cluster),
			Reason:            pgXIDEventReason,
			Note:              fmt.Sprintf("Postgres XID wraparound risk (%s): %s/%s database %s xid_age=%.0f", severity, t.ns, t.cluster, t.db, t.val),
			ReportingInstance: cmp.Or(s.p.Name, CheckNamePostgresWALArchiveGuard),
		})
	}
}

func (s *walGuardSweep) scanPromIdleInTransaction(ctx context.Context) {
	const idleTxQuery = `pg_stat_activity_max_tx_duration{state="idle in transaction"} > 3600`
	sw := probefw.PromSweep(ctx, s.p.Deps, probefw.PromSweepOpts{
		Queries: []probefw.PromSweepQuery{{Name: "idle_tx", Query: idleTxQuery}},
	})
	if !sw.OK() {
		s.log.Info("WARN: postgres idle-in-transaction query failed — evidence incomplete", "error", sw.Err)
		s.promIdleTxDegraded = true
		return
	}
	byTuple := make(map[string]pgPromTuple)
	for _, sample := range sw.At(0).Samples {
		if sample.Value <= pgIdleInTxMaxSec {
			continue
		}
		ns := cmp.Or(sample.Namespace(), "-")
		cluster := resolvePromPostgresCluster(ns, sample, s.podCluster)
		db := cmp.Or(sample.Label("datname", "database", "db"), "-")
		k := ns + "/" + cluster + "/" + db
		if prev, ok := byTuple[k]; !ok || sample.Value > prev.val {
			byTuple[k] = pgPromTuple{ns: ns, cluster: cluster, db: db, val: sample.Value}
		}
	}
	keys := make([]string, 0, len(byTuple))
	for k := range byTuple {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		t := byTuple[k]
		s.idleTxRep.Flag(postgresIdleInTxLongGauge, k, []string{t.ns, t.cluster, t.db})
		s.rep.Find(fmt.Sprintf("%s/%s db %s idle_in_tx=%.0fs (>%.0fs)", t.ns, t.cluster, t.db, t.val, pgIdleInTxMaxSec))

		eventNS := t.ns
		if eventNS == "-" {
			eventNS = "kube-system"
		}
		cdKey := "pgidletx." + t.ns + "." + t.cluster + "." + t.db
		probefw.EmitWarningDeduped(ctx, s.p.CS, s.log, &s.p.eventCooldown, cdKey, pgEventCooldown, s.now, k8sevents.WarningEvent{
			Namespace:         eventNS,
			Regarding:         s.regardingForPostgres(t.ns, t.cluster),
			Reason:            pgIdleInTxEventReason,
			Note:              fmt.Sprintf("Postgres idle-in-transaction >3600s: %s/%s database %s duration=%.0fs", t.ns, t.cluster, t.db, t.val),
			ReportingInstance: cmp.Or(s.p.Name, CheckNamePostgresWALArchiveGuard),
		})
	}
}
