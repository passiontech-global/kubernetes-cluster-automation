// postgres_wal_archive_guard_test.go — coverage for the
// postgres-wal-archive-guard check: CR archive conditions, pod-log
// disk-full evidence and Prometheus archiver/slot/volume evidence.
package postgres

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// cnpgCluster builds a CNPG Cluster CR carrying a
// ContinuousArchiving=False condition transitioned `age` ago.
func cnpgCluster(ns, name string, age time.Duration) *unstructured.Unstructured {
	obj := testutil.Unstructured(
		k8smeta.GVRCNPGCluster.GroupVersion().WithKind("Cluster"), ns, name,
		map[string]any{
			"spec": map[string]any{
				"postgresql": map[string]any{
					"parameters": map[string]any{
						"max_slot_wal_keep_size": "10GB",
					},
				},
			},
			"status": map[string]any{
				"conditions": []any{map[string]any{
					"type":   "ContinuousArchiving",
					"status": "False",
					"lastTransitionTime": time.Now().
						Add(-age).UTC().Format(time.RFC3339)}},
			},
		})
	obj.SetUID(types.UID("uid-" + ns + "-" + name))
	return obj
}

func pgPod(ns, name, cluster string) *corev1.Pod {
	pod := probetest.PodWithPhase(ns, name, corev1.PodRunning, true, time.Hour)
	pod.Labels = map[string]string{"cnpg.io/cluster": cluster}
	pod.Spec.Containers = []corev1.Container{{Name: "postgres"}}
	return pod
}

func TestPostgresWALArchiveConditionFails(t *testing.T) {
	cr := cnpgCluster("db", "pg-main", time.Hour)
	cs := fake.NewSimpleClientset()
	p := probetest.NewDeps(cs, probetest.OpDyn(cr))
	res := probetest.Drive(t, t.Context(), p, NewPostgresWALArchiveGuardCheck(p))
	if res.Pass {
		t.Fatalf("stale archiving condition must fail: %+v", res)
	}
	if !strings.Contains(res.Why, "archive_condition") {
		t.Fatalf("why missing archive_condition: %q", res.Why)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_wal_archive_unhealthy",
		map[string]string{"namespace": "db", "cluster": "pg-main", "reason": "archive_condition"}); !ok || v != 1 {
		t.Fatalf("gauge = %v,%v want 1,true", v, ok)
	}
}

func TestPostgresWALDiskFullLogEvidence(t *testing.T) {
	pod := pgPod("db", "pg-main-1", "pg-main")
	cs := fake.NewSimpleClientset(pod)
	cs.PrependReactor("get", "pods", testutil.ProbeLogReactor(
		`2026-01-01 FATAL: PANIC: could not write to file "pg_wal/xlogtemp.42": No space left on device`+"\n", nil))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewPostgresWALArchiveGuardCheck(p))
	if res.Pass {
		t.Fatalf("pg_wal disk-full evidence must fail: %+v", res)
	}
	if !strings.Contains(res.Why, "wal_disk_full") {
		t.Fatalf("why missing wal_disk_full: %q", res.Why)
	}
}

func TestPostgresHealthyClusterPasses(t *testing.T) {
	pod := pgPod("db", "pg-main-1", "pg-main")
	cs := fake.NewSimpleClientset(pod)
	cs.PrependReactor("get", "pods", testutil.ProbeLogReactor(
		"INFO archive-push succeeded\n", nil))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	res := probetest.Drive(t, t.Context(), p, NewPostgresWALArchiveGuardCheck(p))
	if !res.Pass {
		t.Fatalf("clean cluster must pass: %+v", res)
	}
}

// percona-degraded-quorum — an inactive replication slot retaining past 5GiB of WAL
// fires the dedicated bloat gauge carrying the slot name and the
// retained byte count, alongside the existing inactive_slot reason
// on the unhealthy gauge.
func TestPostgresInactiveSlotWALBloat(t *testing.T) {
	testutil.CleanupMetric(t, postgresInactiveSlotWALGauge, "db", "pg-main", "replica1")
	testutil.CleanupMetric(t, postgresWALUnhealthyGauge, "db", "pg-main", "inactive_slot")
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "pg_replication_slots_retained_bytes") &&
			!strings.Contains(query, "cnpg_pg_") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "db",
					"postgres_cluster": "pg-main", "slot_name": "replica1"},
				Value: float64(8 << 30), // 8GiB retained
			}}
		}
		return nil
	})
	pod := pgPod("db", "pg-main-1", "pg-main")
	cs := fake.NewSimpleClientset(pod)
	cs.PrependReactor("get", "pods", testutil.ProbeLogReactor(
		"INFO archive-push ok\n", nil))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	res := probetest.Drive(t, t.Context(), p, NewPostgresWALArchiveGuardCheck(p))
	if res.Pass {
		t.Fatal("inactive slot retaining >5GiB must fail")
	}
	if !strings.Contains(res.Why, "replica1") {
		t.Fatalf("why missing the slot name: %q", res.Why)
	}
	m := probetest.FindMetric(t, "node_automation_postgres_inactive_slot_wal_bloat",
		map[string]string{"namespace": "db", "cluster": "pg-main",
			"slot": "replica1"})
	if m == nil || m.GetGauge().GetValue() != float64(8<<30) {
		t.Fatalf("slot bloat gauge = %v, want 8GiB", m)
	}
	// The shared unhealthy gauge keeps its inactive_slot reason.
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_wal_archive_unhealthy",
		map[string]string{"namespace": "db", "cluster": "pg-main",
			"reason": "inactive_slot"}); !ok || v != 1 {
		t.Fatalf("unhealthy inactive_slot = %v,%v want 1,true", v, ok)
	}
}

// The postgres_exporter spelling — an active==0 series `and`-joined
// to a >5GiB lsn diff — flags 1 on the bloat gauge (that family
// returns value-0 samples, no byte count to carry).
func TestPostgresInactiveSlotActiveFlagSpelling(t *testing.T) {
	testutil.CleanupMetric(t, postgresInactiveSlotWALGauge, "db", "pg-main", "stale-slot")
	testutil.CleanupMetric(t, postgresWALUnhealthyGauge, "db", "pg-main", "inactive_slot")
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "pg_replication_slots_active") &&
			!strings.Contains(query, "cnpg_pg_") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "db",
					"pod": "pg-main", "slot_name": "stale-slot"},
				Value: 0, // `and` returns the left-side samples
			}}
		}
		return nil
	})
	pod := pgPod("db", "pg-main-1", "pg-main")
	cs := fake.NewSimpleClientset(pod)
	cs.PrependReactor("get", "pods", testutil.ProbeLogReactor("INFO archive-push ok\n", nil))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	res := probetest.Drive(t, t.Context(), p, NewPostgresWALArchiveGuardCheck(p))
	if res.Pass {
		t.Fatal("active-flag spelling of slot bloat must fail")
	}
	m := probetest.FindMetric(t, "node_automation_postgres_inactive_slot_wal_bloat",
		map[string]string{"namespace": "db", "cluster": "pg-main",
			"slot": "stale-slot"})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("slot bloat gauge = %v, want 1", m)
	}
}

// ---------------------------------------------------------------------------
// cnpg-health — CloudNativePG cluster health
// ---------------------------------------------------------------------------

// cnpgClusterHealth builds a CNPG Cluster CR carrying the cnpg-health
// status fields — phase, the declared/ready instance counts and an
// optional phaseTimestamp (age<0 omits it, forcing the first-seen
// ledger path).
func cnpgClusterHealth(ns, name, phase string, phaseAge time.Duration,
	instances, ready int64) *unstructured.Unstructured {
	status := map[string]any{
		"phase":          phase,
		"instances":      instances,
		"readyInstances": ready,
		// A real cluster with instances always has an elected
		// primary — cnpg-cluster-health primary_mismatch flags its absence, so
		// the healthy fixture must carry one (mismatch tests
		// override it).
		"currentPrimary": name + "-1",
	}
	if phaseAge >= 0 {
		status["phaseTimestamp"] = time.Now().
			Add(-phaseAge).UTC().Format(time.RFC3339)
	}
	return testutil.Unstructured(
		k8smeta.GVRCNPGCluster.GroupVersion().WithKind("Cluster"), ns, name,
		map[string]any{
			"spec": map[string]any{
				"postgresql": map[string]any{
					"parameters": map[string]any{
						"max_slot_wal_keep_size": "10GB",
					},
				},
			},
			"status": status,
		})
}

// cnpgSeries reads the cnpg_cluster_unhealthy gauge without
// instantiating the tuple.
func cnpgSeries(t *testing.T, ns, name, reason string) (float64, bool) {
	t.Helper()
	return testutil.GaugeSeriesValue(t, "node_automation_cnpg_cluster_unhealthy",
		map[string]string{"namespace": ns, "name": name, "reason": reason})
}

// A Failing-over phase whose status.phaseTimestamp is older than the
// 15m window flags stuck_phase on the first sweep — the operator's
// own transition stamp is the honest clock.
func TestCNPGStuckPhaseTimestampFlags(t *testing.T) {
	testutil.CleanupMetric(t, cnpgClusterUnhealthyGauge, "db", "pg-fo", "stuck_phase")
	cr := cnpgClusterHealth("db", "pg-fo", "Failing over",
		20*time.Minute, 3, 1)
	p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn(cr))
	res := probetest.Drive(t, t.Context(), p, NewPostgresWALArchiveGuardCheck(p))
	if res.Pass {
		t.Fatalf("stuck failover phase must fail: %+v", res)
	}
	if v, ok := cnpgSeries(t, "db", "pg-fo", "stuck_phase"); !ok || v != 1 {
		t.Fatalf("stuck_phase series = %v,%v want 1,true", v, ok)
	}
}

// Without phaseTimestamp the first-seen ledger measures the hold:
// first sight arms the clock, a second sweep past the window flags —
// and the CamelCase enum spelling matches the spaced CRD value.
func TestCNPGStuckPhaseLedgerPath(t *testing.T) {
	testutil.CleanupMetric(t, cnpgClusterUnhealthyGauge, "db", "pg-wait", "stuck_phase")
	now := time.Now()
	cr := cnpgClusterHealth("db", "pg-wait",
		"WaitingForInstancesToBecomeActive", -1, 3, 0)
	p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn(cr))
	chk := NewPostgresWALArchiveGuardCheck(p)

	probetest.FreezeNow(p, now)
	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		if v, ok := cnpgSeries(t, "db", "pg-wait", "stuck_phase"); ok {
			t.Fatalf("stuck_phase flagged on first sight: %v", v)
		}
	}
	probetest.FreezeNow(p, now.Add(16*time.Minute))
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("phase held past the window must fail")
	}
	if v, ok := cnpgSeries(t, "db", "pg-wait", "stuck_phase"); !ok || v != 1 {
		t.Fatalf("stuck_phase series = %v,%v want 1,true", v, ok)
	}
}

// readyInstances short of instances for two consecutive sweeps past
// the window flags under_replicated.
func TestCNPGUnderReplicatedFlags(t *testing.T) {
	testutil.CleanupMetric(t, cnpgClusterUnhealthyGauge, "db", "pg-short", "under_replicated")
	now := time.Now()
	cr := cnpgClusterHealth("db", "pg-short", "Healthy", -1, 3, 1)
	p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn(cr))
	chk := NewPostgresWALArchiveGuardCheck(p)

	probetest.FreezeNow(p, now)
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("first sight of the shortfall must arm, not fail: %+v", res)
	}
	probetest.FreezeNow(p, now.Add(16*time.Minute))
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("ready<instances held past the window must fail")
	}
	if v, ok := cnpgSeries(t, "db", "pg-short",
		"under_replicated"); !ok || v != 1 {
		t.Fatalf("under_replicated series = %v,%v want 1,true", v, ok)
	}
}

// ContinuousArchiving=False flags archiving_disabled on the CNPG
// gauge — and still rides the WAL archive_condition reason (the
// cnpgCluster fixture's transition is an hour old). Like the sibling
// branches the emit persists CNPGUnhealthyMinAge via the first-seen
// ledger: first sight arms, a second sweep past the window flags.
func TestCNPGArchivingDisabledFlags(t *testing.T) {
	testutil.CleanupMetric(t, cnpgClusterUnhealthyGauge, "db", "pg-main", "archiving_disabled")
	cr := cnpgCluster("db", "pg-main", time.Hour)
	p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn(cr))
	chk := NewPostgresWALArchiveGuardCheck(p)

	now := time.Now()
	probetest.FreezeNow(p, now)
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("ContinuousArchiving=False must fail: %+v", res)
	}
	if _, ok := cnpgSeries(t, "db", "pg-main",
		"archiving_disabled"); ok {
		t.Fatal("archiving_disabled flagged on first sight")
	}
	probetest.FreezeNow(p, now.Add(16*time.Minute))
	res = probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatalf("ContinuousArchiving=False held past the window must fail: %+v", res)
	}
	if v, ok := cnpgSeries(t, "db", "pg-main",
		"archiving_disabled"); !ok || v != 1 {
		t.Fatalf("archiving_disabled series = %v,%v want 1,true", v, ok)
	}
}

// A healthy CNPG cluster — Ready phase, full replica count, no
// disabling conditions — emits nothing.
func TestCNPGHealthyClusterPasses(t *testing.T) {
	cr := cnpgClusterHealth("db", "pg-ok", "Healthy",
		2*time.Hour, 3, 3)
	p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn(cr))
	res := probetest.Drive(t, t.Context(), p, NewPostgresWALArchiveGuardCheck(p))
	if !res.Pass {
		t.Fatalf("healthy cluster must pass: %+v", res)
	}
	for _, reason := range []string{
		"stuck_phase", "under_replicated", "archiving_disabled"} {
		if _, ok := cnpgSeries(t, "db", "pg-ok", reason); ok {
			t.Fatalf("healthy cluster produced a %s series", reason)
		}
	}
}

// Recovery prunes the series: a cluster that lands its phase and
// catches its replicas up loses the emitted tuple next sweep.
func TestCNPGRecoveryPrunesSeries(t *testing.T) {
	cnpgClusterUnhealthyGauge.DeleteLabelValues("db", "pg-heal", "stuck_phase")
	now := time.Now()
	cr := cnpgClusterHealth("db", "pg-heal", "Failing over",
		30*time.Minute, 3, 1)
	dyn := probetest.OpDyn(cr)
	p := probetest.NewDeps(fake.NewSimpleClientset(), dyn)
	chk := NewPostgresWALArchiveGuardCheck(p)

	probetest.FreezeNow(p, now)
	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatal("stuck phase must fail first")
	}
	if _, ok := cnpgSeries(t, "db", "pg-heal", "stuck_phase"); !ok {
		t.Fatal("stuck_phase series missing before the resolve")
	}

	u, err := dyn.Resource(k8smeta.GVRCNPGCluster).Namespace("db").
		Get(t.Context(), "pg-heal", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_ = unstructured.SetNestedField(u.Object, "Healthy", "status", "phase")
	_ = unstructured.SetNestedField(u.Object, int64(3),
		"status", "readyInstances")
	if _, err := dyn.Resource(k8smeta.GVRCNPGCluster).Namespace("db").
		Update(t.Context(), u, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}

	probetest.FreezeNow(p, now.Add(31*time.Minute))
	res := probetest.Drive(t, t.Context(), p, chk)
	if !res.Pass {
		// under_replicated resolves too — the replica count caught up.
		t.Fatalf("healed cluster must pass: %+v", res)
	}
	if cnpgClusterUnhealthyGauge.DeleteLabelValues("db", "pg-heal", "stuck_phase") {
		t.Fatal("stuck_phase series kept after the cluster healed")
	}
}

// ---------------------------------------------------------------------------
// heal-budget — bounded log read + cluster-scoped volume pressure.
// ---------------------------------------------------------------------------

// The pod-log read is bounded BOTH by TailLines and SinceSeconds —
// a whole-lifetime tail would re-flag a crash that predates every
// other signal in the sweep.
func TestPostgresWALLogOptionsBounded(t *testing.T) {
	opts := pgWALLogOpts("postgres")
	if opts.Container != "postgres" {
		t.Fatalf("container = %q, want postgres", opts.Container)
	}
	if opts.TailLines != probefw.DefaultTailLines {
		t.Fatal("log read missing the tail bound")
	}
	if opts.SinceSeconds != int64(pgWALLogSinceWindow.Seconds()) ||
		opts.SinceSeconds <= 0 {
		t.Fatalf("log read missing a positive SinceSeconds bound: %v", opts.SinceSeconds)
	}
	if opts.MaxBytes <= 0 || opts.Timeout <= 0 {
		t.Fatalf("log read missing the byte/time bounds: %v/%v",
			opts.MaxBytes, opts.Timeout)
	}
}

// Volume pressure emits under the OPERATOR CLUSTER name, never the
// PVC name — the gauge series are per-cluster and a PVC-named series
// would match no alert label set.
func TestPostgresWALVolumePressureEmitsClusterName(t *testing.T) {
	testutil.CleanupMetric(t, postgresWALUnhealthyGauge, "db", "pg-main", "wal_volume_pressure")
	t.Cleanup(func() {
		postgresWALUnhealthyGauge.DeleteLabelValues("db", "pg-main", "wal_volume_pressure")
	})
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "kubelet_volume_stats") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{
					"namespace":             "db",
					"persistentvolumeclaim": "pg-main-data-pg-main-0",
				},
				Value: 0.9,
			}}
		}
		return nil
	})
	pod := pgPod("db", "pg-main-0", "pg-main")
	pod.Spec.Volumes = []corev1.Volume{{
		Name: "data",
		VolumeSource: corev1.VolumeSource{
			PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
				ClaimName: "pg-main-data-pg-main-0"}}}}
	cs := fake.NewSimpleClientset(pod)
	cs.PrependReactor("get", "pods", testutil.ProbeLogReactor(
		"INFO archive-push ok\n", nil))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	res := probetest.Drive(t, t.Context(), p, NewPostgresWALArchiveGuardCheck(p))
	if res.Pass {
		t.Fatalf("data volume past 60%% must fail: %+v", res)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_wal_archive_unhealthy",
		map[string]string{"namespace": "db", "cluster": "pg-main",
			"reason": "wal_volume_pressure"}); !ok || v != 1 {
		t.Fatalf("wal_volume_pressure under cluster name = %v,%v want 1,true", v, ok)
	}
}

// Component 3 — the per-pod probe fan-out is bounded at 4 (the
// sibling log-scan checks pin the same bound in their own package's
// tests).
func TestPostgresWALWorkerPoolBound(t *testing.T) {
	if postgresWALLogWorkers != 4 {
		t.Fatalf("postgres log workers = %d, want 4", postgresWALLogWorkers)
	}
}

// ---------------------------------------------------------------------------
// pgWALConditionUnhealthy — the exact-match gate (benign custom
// conditions must NOT flag; the operators' real types must)
// ---------------------------------------------------------------------------

func TestPgWALConditionUnhealthyExactMatch(t *testing.T) {
	now := time.Now()
	cond := func(typ string, age time.Duration) k8smeta.Condition {
		return k8smeta.Condition{Type: typ, Status: "False",
			LastTransitionTime: now.Add(-age)}
	}
	cnpg := []string{"ContinuousArchiving", "LastBackupSucceeded"}
	percona := []string{"ReadyForBackup", "PGBackRestManualBackupSuccessful"}
	cases := []struct {
		name     string
		c        k8smeta.Condition
		conds    []string
		fallback bool
		want     bool
	}{
		{"cnpg archiving stale", cond("ContinuousArchiving", time.Hour), cnpg, false, true},
		{"cnpg last backup stale", cond("LastBackupSucceeded", time.Hour), cnpg, false, true},
		{"cnpg benign custom backup type", cond("BackupScheduleConfigured", time.Hour), cnpg, false, false},
		{"cnpg custom wal-ish type", cond("WALRolloutInProgress", time.Hour), cnpg, false, false},
		{"percona readyforbackup stale", cond("ReadyForBackup", time.Hour), percona, false, true},
		{"percona manual backup stale", cond("PGBackRestManualBackupSuccessful", time.Hour), percona, false, true},
		// Real Percona type, but NOT in the set the old substring net
		// ever matched ("pgbackrest..." does not contain "backup") —
		// pinned so the exact list stays prior-coverage-preserving.
		{"percona out-of-set real type", cond("PGBackRestRepoHostReady", time.Hour), percona, false, false},
		{"young condition", cond("ContinuousArchiving", time.Minute), cnpg, false, false},
		{"true condition", func() k8smeta.Condition {
			c := cond("ContinuousArchiving", time.Hour)
			c.Status = "True"
			return c
		}(), cnpg, false, false},
		{"absent transition", k8smeta.Condition{Type: "ContinuousArchiving",
			Status: "False"}, cnpg, false, false},
		// The bare substring net survives ONLY on the family that
		// opted in (Everest — condition types not a documented closed
		// enum): an undocumented wal type flags, AND so does a benign
		// custom backup type there — that is the documented
		// trade-off, detection-only check.
		{"everest fallback undocumented wal type", cond("WalArchiveDraining", time.Hour), nil, true, true},
		{"everest fallback custom backup type", cond("BackupScheduleConfigured", time.Hour), nil, true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := pgWALConditionUnhealthy(c.c, c.conds, c.fallback, now); got != c.want {
				t.Fatalf("pgWALConditionUnhealthy(%s) = %v, want %v",
					c.c.Type, got, c.want)
			}
		})
	}
}

// scanCRConditions level: the family wiring — a benign custom
// "backup" condition on a documented family (CNPG) emits nothing, the
// family's real types flag, and the Everest bare-net family still
// surfaces an undocumented wal type.
func TestPostgresWALScanCRConditionFamilies(t *testing.T) {
	base := time.Now()
	stale := base.Add(-time.Hour).UTC().Format(time.RFC3339)
	benign := cnpgCluster("db", "pg-benign", time.Hour)
	benign.Object["status"].(map[string]any)["conditions"] = []any{
		map[string]any{
			"type": "BackupScheduleConfigured", "status": "False",
			"lastTransitionTime": stale}}
	known := cnpgCluster("db", "pg-known", time.Hour) // ContinuousArchiving=False
	everest := testutil.Unstructured(
		k8smeta.GVREverestDatabaseCluster.GroupVersion().WithKind("DatabaseCluster"),
		"db", "ev1", map[string]any{"status": map[string]any{
			"conditions": []any{map[string]any{
				"type": "WalArchiveDraining", "status": "False",
				"lastTransitionTime": stale}}}})
	p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn(benign, known, everest))
	s := newWALGuardSweep(&postgresWALArchiveGuardCheck{Deps: p}, &probefw.SweepContext{Deps: p, Log: logr.Discard(), Now: base})
	if _, err := s.scanCRConditions(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, hit := s.findings["db/pg-benign/archive_condition"]; hit {
		t.Fatal("benign custom backup condition flagged")
	}
	if _, hit := s.findings["db/pg-known/archive_condition"]; !hit {
		t.Fatal("known ContinuousArchiving condition did not flag")
	}
	if _, hit := s.findings["db/ev1/archive_condition"]; !hit {
		t.Fatal("undocumented everest wal condition did not flag " +
			"(bare-net fallback family)")
	}
}

// ---------------------------------------------------------------------------
// scanPromSignals — the two per-family OR queries + the series
// classification
// ---------------------------------------------------------------------------

// The slot/archiver signals collapse to TWO instant queries — one per
// exporter family, each ORing that family's archiver branch with its
// two inactive-slot spellings — plus the volume query. The exact
// strings are pinned: threshold, the `on(...)` join labels and the
// per-family metric names are the semantics contract.
func TestPostgresWALPromQueryStrings(t *testing.T) {
	var (
		mu      sync.Mutex
		queries []string
	)
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		mu.Lock()
		queries = append(queries, query)
		mu.Unlock()
		return nil
	})
	pod := pgPod("db", "pg-main-1", "pg-main")
	cs := fake.NewSimpleClientset(pod)
	cs.PrependReactor("get", "pods", testutil.ProbeLogReactor(
		"INFO archive-push ok\n", nil))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	res := probetest.Drive(t, t.Context(), p, NewPostgresWALArchiveGuardCheck(p))
	if !res.Pass {
		t.Fatalf("no series — sweep must pass quietly: %+v", res)
	}
	const wantPG = `(increase(pg_stat_archiver_failed_count[30m]) > 0) or ` +
		`((pg_replication_slots_retained_bytes{active="false"} > 5368709120) ` +
		`or on(namespace, pod, slot_name) ` +
		`(pg_replication_slots_active == 0 and on(namespace, pod, slot_name) ` +
		`(pg_replication_slots_pg_wal_lsn_diff > 5368709120 or ` +
		`pg_replication_slots_confirmed_flush_lsn_wal_lsn_diff > 5368709120)))`
	const wantCNPG = `(increase(cnpg_pg_stat_archiver_failed_count[30m]) > 0) or ` +
		`((cnpg_pg_replication_slots_retained_bytes{active="false"} > 5368709120) ` +
		`or on(namespace, pod, slot_name) ` +
		`(cnpg_pg_replication_slots_active == 0 and on(namespace, pod, slot_name) ` +
		`(cnpg_pg_replication_slots_retained_bytes > 5368709120 or ` +
		`cnpg_pg_replication_slots_pg_wal_lsn_diff > 5368709120)))`
	mu.Lock()
	gotQueries := append([]string(nil), queries...)
	mu.Unlock()
	if len(gotQueries) != 5 {
		t.Fatalf("prom queries = %d (%v), want 5 (pg family, cnpg family, volume, xid, idle-in-tx)",
			len(gotQueries), gotQueries)
	}
	var hasPG, hasCNPG, hasVol, hasXID, hasIdle bool
	for _, q := range gotQueries {
		switch {
		case q == wantPG:
			hasPG = true
		case q == wantCNPG:
			hasCNPG = true
		case strings.Contains(q, "kubelet_volume_stats"):
			hasVol = true
		case strings.Contains(q, "cnpg_pg_database_xid_age") && strings.Contains(q, "pg_database_age"):
			hasXID = true
		case strings.Contains(q, "pg_stat_activity_max_tx_duration"):
			hasIdle = true
		}
	}
	if !hasPG || !hasCNPG || !hasVol || !hasXID || !hasIdle {
		t.Fatalf("missing expected batched Prom queries (pg=%v cnpg=%v vol=%v xid=%v idle=%v): %v",
			hasPG, hasCNPG, hasVol, hasXID, hasIdle, gotQueries)
	}
}

func TestPostgresWALPresenceGateSkipsPromWhenAbsent(t *testing.T) {
	var hits int
	var mu sync.Mutex
	srv, _ := probetest.PromTestServer(t, func(string) []probetest.PromTestSample {
		mu.Lock()
		hits++
		mu.Unlock()
		return nil
	})
	p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	res := probetest.Drive(t, t.Context(), p, NewPostgresWALArchiveGuardCheck(p))
	if !res.Pass {
		t.Fatalf("absent postgres cluster must pass quietly: %+v", res)
	}
	mu.Lock()
	gotHits := hits
	mu.Unlock()
	if gotHits != 0 {
		t.Fatalf("expected 0 PromQL queries when no Postgres cluster/pod present, got %d", gotHits)
	}
}

// The archiver branch is a range-function call — increase() DROPS
// __name__ — so the classifier reads slot identity: a series with a
// slot_name label (or a replication_slots name) is inactive_slot +
// slot-bloat; everything else is archiver_failing. A nameless,
// slot-less archiver sample must NOT leak into the slot-bloat gauge.
func TestPostgresWALPromArchiverClassified(t *testing.T) {
	testutil.CleanupMetric(t, postgresWALUnhealthyGauge, "db", "pg-main", "archiver_failing")
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "stat_archiver") &&
			!strings.Contains(query, "cnpg_pg_") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{
					"__name__":  "pg_stat_archiver_failed_count",
					"namespace": "db", "cluster": "pg-main"},
				Value: 3,
			}}
		}
		return nil
	})
	pod := pgPod("db", "pg-main-1", "pg-main")
	cs := fake.NewSimpleClientset(pod)
	cs.PrependReactor("get", "pods", testutil.ProbeLogReactor(
		"INFO archive-push ok\n", nil))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	res := probetest.Drive(t, t.Context(), p, NewPostgresWALArchiveGuardCheck(p))
	if res.Pass {
		t.Fatal("archiver-failure series must fail the check")
	}
	if !strings.Contains(res.Why, "archiver_failing") {
		t.Fatalf("why missing archiver_failing: %q", res.Why)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_wal_archive_unhealthy",
		map[string]string{"namespace": "db", "cluster": "pg-main",
			"reason": "archiver_failing"}); !ok || v != 1 {
		t.Fatalf("archiver_failing gauge = %v,%v want 1,true", v, ok)
	}
	if m := probetest.FindMetric(t, "node_automation_postgres_inactive_slot_wal_bloat",
		map[string]string{"namespace": "db", "cluster": "pg-main", "slot": "-"}); m != nil {
		t.Fatal("archiver sample leaked into the slot-bloat gauge")
	}
}

func TestPostgresXIDWraparoundRiskWarningCriticalAndRecovery(t *testing.T) {
	testutil.CleanupMetric(t, postgresXIDPressureGauge, "db", "pg-main", "app", "warning")
	testutil.CleanupMetric(t, postgresXIDPressureGauge, "db", "pg-main", "app", "critical")

	xidAge := 1.3e9
	failProm := false
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if failProm {
			return nil
		}
		if strings.Contains(query, "cnpg_pg_database_xid_age") && xidAge > 1.2e9 {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "db", "cluster": "pg-main", "datname": "app"},
				Value:  xidAge,
			}}
		}
		return nil
	})

	cr := cnpgCluster("db", "pg-main", time.Hour)
	// Keep ContinuousArchiving=True so only XID pressure triggers failure.
	cr.Object["status"] = map[string]any{
		"conditions": []any{map[string]any{
			"type":   "ContinuousArchiving",
			"status": "True",
		}},
	}
	pod := pgPod("db", "pg-main-1", "pg-main")
	cs := fake.NewSimpleClientset(pod)
	cs.PrependReactor("get", "pods", testutil.ProbeLogReactor("INFO ok\n", nil))
	p := probetest.NewDeps(cs, probetest.OpDyn(cr))
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	probetest.FreezeNow(p, base)
	chk := NewPostgresWALArchiveGuardCheck(p)

	// Sweep 1: 1.3e9 -> warning.
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass || !strings.Contains(res.Why, "xid_age=1300000000 (warning)") {
		t.Fatalf("expected XID warning failure, got %+v", res)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_xid_pressure",
		map[string]string{"namespace": "db", "cluster": "pg-main", "database": "app", "severity": "warning"}); !ok || v != 1 {
		t.Fatalf("expected warning gauge=1, got %v,%v", v, ok)
	}
	evs, err := cs.EventsV1().Events("db").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) == 0 || evs.Items[0].Reason != pgXIDEventReason {
		t.Fatalf("expected PostgresXIDWraparoundRisk event, got %+v (err=%v)", evs, err)
	}

	// Sweep 2: escalate to 1.6e9 -> critical (warning series must be deleted).
	xidAge = 1.6e9
	probetest.FreezeNow(p, base.Add(5*time.Minute))
	res2 := probetest.Drive(t, t.Context(), p, chk)
	if res2.Pass || !strings.Contains(res2.Why, "xid_age=1600000000 (critical)") {
		t.Fatalf("expected XID critical failure, got %+v", res2)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_xid_pressure",
		map[string]string{"namespace": "db", "cluster": "pg-main", "database": "app", "severity": "critical"}); !ok || v != 1 {
		t.Fatalf("expected critical gauge=1, got %v,%v", v, ok)
	}
	if m := probetest.FindMetric(t, "node_automation_postgres_xid_pressure",
		map[string]string{"namespace": "db", "cluster": "pg-main", "database": "app", "severity": "warning"}); m != nil {
		t.Fatalf("expected old warning series deleted on critical escalation, got %v", m)
	}

	// Sweep 3: Prometheus unreachable -> carried critical series stays alive.
	p.Cfg.HTTPContent.URL = "http://127.0.0.1:1"
	probetest.FreezeNow(p, base.Add(10*time.Minute))
	res3 := probetest.Drive(t, t.Context(), p, chk)
	if res3.Pass {
		t.Fatalf("expected carried XID critical series on transient Prometheus outage")
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_xid_pressure",
		map[string]string{"namespace": "db", "cluster": "pg-main", "database": "app", "severity": "critical"}); !ok || v != 1 {
		t.Fatalf("expected carried critical gauge=1, got %v,%v", v, ok)
	}

	// Sweep 4: Prometheus recovers and XID age < 1.2e9 -> Pass + deleted series.
	p.Cfg.HTTPContent.URL = srv.URL
	xidAge = 5e8
	probetest.FreezeNow(p, base.Add(15*time.Minute))
	res4 := probetest.Drive(t, t.Context(), p, chk)
	if !res4.Pass {
		t.Fatalf("expected Pass after vacuum reduced XID age, got %+v", res4)
	}
	if m := probetest.FindMetric(t, "node_automation_postgres_xid_pressure",
		map[string]string{"namespace": "db", "cluster": "pg-main", "database": "app", "severity": "critical"}); m != nil {
		t.Fatalf("expected XID gauge deleted after recovery, got %v", m)
	}
}

func TestPostgresIdleInTransactionLong(t *testing.T) {
	testutil.CleanupMetric(t, postgresIdleInTxLongGauge, "db", "pg-main", "analytics")

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "pg_stat_activity_max_tx_duration") {
			return []probetest.PromTestSample{{
				// Exporter reports pod label; check must resolve pod -> bounded cluster "pg-main".
				Labels: map[string]string{"namespace": "db", "pod": "pg-main-1", "datname": "analytics"},
				Value:  4200,
			}}
		}
		return nil
	})

	pod := pgPod("db", "pg-main-1", "pg-main")
	cs := fake.NewSimpleClientset(pod)
	cs.PrependReactor("get", "pods", testutil.ProbeLogReactor("INFO ok\n", nil))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	probetest.FreezeNow(p, base)

	res := probetest.Drive(t, t.Context(), p, NewPostgresWALArchiveGuardCheck(p))
	if res.Pass || !strings.Contains(res.Why, "idle_in_tx=4200s") {
		t.Fatalf("expected idle-in-transaction failure, got %+v", res)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_idle_in_tx_long",
		map[string]string{"namespace": "db", "cluster": "pg-main", "database": "analytics"}); !ok || v != 1 {
		t.Fatalf("expected idle_in_tx_long gauge=1 with bounded cluster label, got %v,%v", v, ok)
	}
	evs, err := cs.EventsV1().Events("db").List(t.Context(), metav1.ListOptions{})
	if err != nil || len(evs.Items) == 0 || evs.Items[0].Reason != pgIdleInTxEventReason {
		t.Fatalf("expected PostgresIdleInTransactionLong event, got %+v (err=%v)", evs, err)
	}
}

func TestPostgresWALArchiveGuardB7ExternalClusterLabelShadowing(t *testing.T) {
	testutil.CleanupMetric(t, postgresWALUnhealthyGauge, "db", "orders-pg", "inactive_slot")
	testutil.CleanupMetric(t, postgresWALUnhealthyGauge, "db", "orders-pg", "archiver_failing")
	testutil.CleanupMetric(t, postgresInactiveSlotWALGauge, "db", "orders-pg", "slot_a")

	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, "pg_replication_slots_retained_bytes") && !strings.Contains(query, "cnpg_pg_"):
			return []probetest.PromTestSample{{
				// VMAgent injects external cluster="prod-us-east"; cnpg_cluster / postgres_cluster must win!
				Labels: map[string]string{
					"__name__":     "pg_replication_slots_retained_bytes",
					"namespace":    "db",
					"cluster":      "prod-us-east",
					"cnpg_cluster": "orders-pg",
					"slot_name":    "slot_a",
				},
				Value: float64(8 << 30),
			}}
		case strings.Contains(query, "pg_stat_archiver_failed_count"):
			return []probetest.PromTestSample{{
				Labels: map[string]string{
					"namespace":        "db",
					"cluster":          "prod-us-east",
					"postgres_cluster": "orders-pg",
				},
				Value: 5,
			}}
		}
		return nil
	})

	pod := pgPod("db", "orders-pg-1", "orders-pg")
	cs := fake.NewSimpleClientset(pod)
	cs.PrependReactor("get", "pods", testutil.ProbeLogReactor("INFO archive-push ok\n", nil))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	probetest.FreezeNow(p, base)

	res := probetest.Drive(t, t.Context(), p, NewPostgresWALArchiveGuardCheck(p))
	if res.Pass {
		t.Fatal("expected FAIL on inactive_slot + archiver_failing")
	}
	for _, reason := range []string{"inactive_slot", "archiver_failing"} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_wal_archive_unhealthy",
			map[string]string{"namespace": "db", "cluster": "orders-pg", "reason": reason}); !ok || v != 1 {
			t.Fatalf("expected cluster=orders-pg (not prod-us-east) for reason=%s, got v=%v ok=%v", reason, v, ok)
		}
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_inactive_slot_wal_bloat",
		map[string]string{"namespace": "db", "cluster": "orders-pg", "slot": "slot_a"}); !ok || v != float64(8<<30) {
		t.Fatalf("expected inactive_slot_wal_bloat cluster=orders-pg, got v=%v ok=%v", v, ok)
	}
}

func TestPostgresWALLogReasonsRecoverWithoutPromAndDropDeletedClusters(t *testing.T) {
	t.Run("log-detected archiver_failing recovers when Prometheus is unconfigured", func(t *testing.T) {
		postgresWALUnhealthyGauge.Reset()
		var dirty atomic.Bool
		dirty.Store(true)
		cs := fake.NewSimpleClientset(pgPod("db", "orders-pg-1", "orders-pg"))
		cs.PrependReactor("get", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			if a.GetSubresource() != "log" {
				return false, nil, nil
			}
			body := "INFO archive ok\n"
			if dirty.Load() {
				body = "ERR archive command failed\n"
			}
			return true, &runtime.Unknown{Raw: []byte(body)}, nil
		})
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = ""
		p.Cfg.HTTPContent.AutoDetect = false
		p.Cfg.HTTPContent.URLExplicit = false
		base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
		probetest.FreezeNow(p, base)

		chk := NewPostgresWALArchiveGuardCheck(p)
		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatal("log-detected archiver_failing must FAIL")
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_wal_archive_unhealthy",
			map[string]string{"namespace": "db", "cluster": "orders-pg", "reason": "archiver_failing"}); !ok || v != 1 {
			t.Fatalf("expected archiver_failing gauge=1, got v=%v ok=%v", v, ok)
		}

		dirty.Store(false)
		probetest.FreezeNow(p, base.Add(5*time.Minute))
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("recovered log-detected archiver_failing latched without Prom: %+v", res)
		}
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_wal_archive_unhealthy",
			map[string]string{"namespace": "db", "cluster": "orders-pg", "reason": "archiver_failing"}); ok {
			t.Fatal("recovered log-detected archiver_failing gauge leaked")
		}
	})

	t.Run("log provenance does not latch on Prom degradation and deleted clusters drop", func(t *testing.T) {
		postgresWALUnhealthyGauge.Reset()
		var promDown atomic.Bool
		var logDirty atomic.Bool
		logDirty.Store(true)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if promDown.Load() {
				http.Error(w, "prom down", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.FormValue("query"), "stat_archiver_failed_count") {
				_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"db","cnpg_cluster":"prom-pg"},"value":[1700000000,"3"]}]}}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
		}))
		defer srv.Close()

		logPod := pgPod("db", "log-pg-1", "log-pg")
		promPod := pgPod("db", "prom-pg-1", "prom-pg")
		cs := fake.NewSimpleClientset(logPod, promPod)
		cs.PrependReactor("get", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			if a.GetSubresource() != "log" {
				return false, nil, nil
			}
			body := "INFO archive ok\n"
			if logDirty.Load() {
				body = "ERR archive command failed\n"
			}
			return true, &runtime.Unknown{Raw: []byte(body)}, nil
		})
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
		probetest.FreezeNow(p, base)

		chk := NewPostgresWALArchiveGuardCheck(p)
		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatal("expected initial FAIL")
		}

		// Prom degrades and log recovers -> log-pg must clear while prom-pg carries.
		promDown.Store(true)
		logDirty.Store(false)
		probetest.FreezeNow(p, base.Add(5*time.Minute))
		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatal("expected carried prom-pg archiver_failing to FAIL")
		}
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_wal_archive_unhealthy",
			map[string]string{"namespace": "db", "cluster": "log-pg", "reason": "archiver_failing"}); ok {
			t.Fatal("log-detected archiver_failing must not carry on Prom degradation")
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_wal_archive_unhealthy",
			map[string]string{"namespace": "db", "cluster": "prom-pg", "reason": "archiver_failing"}); !ok || v != 1 {
			t.Fatalf("expected prom-pg carried during Prom degradation, got v=%v ok=%v", v, ok)
		}

		// Delete prom-pg cluster while Prom is still down -> carried series must drop.
		_ = cs.CoreV1().Pods("db").Delete(t.Context(), "prom-pg-1", metav1.DeleteOptions{})
		probetest.FreezeNow(p, base.Add(10*time.Minute))
		if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
			t.Fatalf("deleted cluster prom-pg should have dropped from carry: %+v", res)
		}
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_wal_archive_unhealthy",
			map[string]string{"namespace": "db", "cluster": "prom-pg", "reason": "archiver_failing"}); ok {
			t.Fatal("deleted cluster prom-pg gauge leaked")
		}
	})
}

func TestPostgresWALVolumePressureHostpathVsDedicatedAndBacklog(t *testing.T) {
	cleanup := func() {
		postgresWALUnhealthyGauge.DeleteLabelValues("cnpg-db", "cnpg-shared-pg", "wal_volume_pressure")
		postgresWALUnhealthyGauge.DeleteLabelValues("cnpg-db", "cnpg-shared-pg", "archiver_failing")
	}

	mkPodAndPVC := func(scName string) (*corev1.Pod, *corev1.PersistentVolumeClaim) {
		pod := pgPod("cnpg-db", "cnpg-shared-pg-1", "cnpg-shared-pg")
		pod.Spec.Volumes = []corev1.Volume{{
			Name: "pgdata",
			VolumeSource: corev1.VolumeSource{
				PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
					ClaimName: "cnpg-shared-pg-1",
				},
			},
		}}
		pvc := &corev1.PersistentVolumeClaim{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "cnpg-db",
				Name:      "cnpg-shared-pg-1",
			},
			Spec: corev1.PersistentVolumeClaimSpec{
				StorageClassName: ptr.To(scName),
			},
		}
		return pod, pvc
	}

	t.Run("openebs-hostpath_over_60pct_healthy_archiver_passes", func(t *testing.T) {
		cleanup()
		t.Cleanup(cleanup)
		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, "kubelet_volume_stats") {
				return []probetest.PromTestSample{{
					Labels: map[string]string{
						"namespace":             "cnpg-db",
						"persistentvolumeclaim": "cnpg-shared-pg-1",
					},
					Value: 0.73,
				}}
			}
			return nil
		})
		pod, pvc := mkPodAndPVC("openebs-hostpath")
		cs := fake.NewSimpleClientset(pod, pvc)
		cs.PrependReactor("get", "pods", testutil.ProbeLogReactor("INFO archive ok\n", nil))
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()

		res := probetest.Drive(t, t.Context(), p, NewPostgresWALArchiveGuardCheck(p))
		if !res.Pass {
			t.Fatalf("healthy hostpath PVC >60%% must pass without false wal_volume_pressure: %+v", res)
		}
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_wal_archive_unhealthy",
			map[string]string{"namespace": "cnpg-db", "cluster": "cnpg-shared-pg", "reason": "wal_volume_pressure"}); ok {
			t.Fatal("wal_volume_pressure gauge emitted for healthy openebs-hostpath PVC")
		}
	})

	t.Run("custom_sc_openebs_local_provisioner_over_60pct_healthy_passes", func(t *testing.T) {
		cleanup()
		t.Cleanup(cleanup)
		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, "kubelet_volume_stats") {
				return []probetest.PromTestSample{{
					Labels: map[string]string{
						"namespace":             "cnpg-db",
						"persistentvolumeclaim": "cnpg-shared-pg-1",
					},
					Value: 0.78,
				}}
			}
			return nil
		})
		pod, pvc := mkPodAndPVC("fast-local-hostpath")
		sc := &storagev1.StorageClass{
			ObjectMeta:  metav1.ObjectMeta{Name: "fast-local-hostpath"},
			Provisioner: "openebs.io/local",
		}
		cs := fake.NewSimpleClientset(pod, pvc, sc)
		cs.PrependReactor("get", "pods", testutil.ProbeLogReactor("INFO archive ok\n", nil))
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()

		res := probetest.Drive(t, t.Context(), p, NewPostgresWALArchiveGuardCheck(p))
		if !res.Pass {
			t.Fatalf("healthy custom openebs.io/local PVC >60%% must pass: %+v", res)
		}
	})

	t.Run("openebs-hostpath_over_60pct_with_wal_ready_backlog_alerts", func(t *testing.T) {
		cleanup()
		t.Cleanup(cleanup)
		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			switch {
			case strings.Contains(query, "kubelet_volume_stats"):
				return []probetest.PromTestSample{{
					Labels: map[string]string{
						"namespace":             "cnpg-db",
						"persistentvolumeclaim": "cnpg-shared-pg-1",
					},
					Value: 0.73,
				}}
			case strings.Contains(query, "wal_archive_status"):
				return []probetest.PromTestSample{{
					Labels: map[string]string{
						"namespace": "cnpg-db",
						"pod":       "cnpg-shared-pg-1",
						"value":     "ready",
					},
					Value: 12,
				}}
			}
			return nil
		})
		pod, pvc := mkPodAndPVC("openebs-hostpath")
		cs := fake.NewSimpleClientset(pod, pvc)
		cs.PrependReactor("get", "pods", testutil.ProbeLogReactor("INFO archive ok\n", nil))
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()

		res := probetest.Drive(t, t.Context(), p, NewPostgresWALArchiveGuardCheck(p))
		if res.Pass {
			t.Fatal("hostpath PVC >60% with WAL ready backlog must fail")
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_wal_archive_unhealthy",
			map[string]string{"namespace": "cnpg-db", "cluster": "cnpg-shared-pg", "reason": "wal_volume_pressure"}); !ok || v != 1 {
			t.Fatalf("wal_volume_pressure gauge = %v,%v want 1,true", v, ok)
		}
	})

	t.Run("openebs-hostpath_over_60pct_with_archiver_failing_alerts", func(t *testing.T) {
		cleanup()
		t.Cleanup(cleanup)
		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			switch {
			case strings.Contains(query, "kubelet_volume_stats"):
				return []probetest.PromTestSample{{
					Labels: map[string]string{
						"namespace":             "cnpg-db",
						"persistentvolumeclaim": "cnpg-shared-pg-1",
					},
					Value: 0.73,
				}}
			case strings.Contains(query, "cnpg_pg_stat_archiver_failed_count"):
				return []probetest.PromTestSample{{
					Labels: map[string]string{
						"namespace":    "cnpg-db",
						"cnpg_cluster": "cnpg-shared-pg",
					},
					Value: 4,
				}}
			}
			return nil
		})
		pod, pvc := mkPodAndPVC("openebs-hostpath")
		cs := fake.NewSimpleClientset(pod, pvc)
		cs.PrependReactor("get", "pods", testutil.ProbeLogReactor("INFO archive ok\n", nil))
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()

		res := probetest.Drive(t, t.Context(), p, NewPostgresWALArchiveGuardCheck(p))
		if res.Pass {
			t.Fatal("hostpath PVC >60% with archiver_failing must fail")
		}
		for _, reason := range []string{"archiver_failing", "wal_volume_pressure"} {
			if v, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_wal_archive_unhealthy",
				map[string]string{"namespace": "cnpg-db", "cluster": "cnpg-shared-pg", "reason": reason}); !ok || v != 1 {
				t.Fatalf("%s gauge = %v,%v want 1,true", reason, v, ok)
			}
		}
	})

	t.Run("dedicated_pvc_over_60pct_healthy_archiver_alerts", func(t *testing.T) {
		cleanup()
		t.Cleanup(cleanup)
		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, "kubelet_volume_stats") {
				return []probetest.PromTestSample{{
					Labels: map[string]string{
						"namespace":             "cnpg-db",
						"persistentvolumeclaim": "cnpg-shared-pg-1",
					},
					Value: 0.73,
				}}
			}
			return nil
		})
		pod, pvc := mkPodAndPVC("ceph-block")
		sc := &storagev1.StorageClass{
			ObjectMeta:  metav1.ObjectMeta{Name: "ceph-block"},
			Provisioner: "rbd.csi.ceph.com",
		}
		cs := fake.NewSimpleClientset(pod, pvc, sc)
		cs.PrependReactor("get", "pods", testutil.ProbeLogReactor("INFO archive ok\n", nil))
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()

		res := probetest.Drive(t, t.Context(), p, NewPostgresWALArchiveGuardCheck(p))
		if res.Pass {
			t.Fatal("dedicated PVC >60% must still fire wal_volume_pressure")
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_wal_archive_unhealthy",
			map[string]string{"namespace": "cnpg-db", "cluster": "cnpg-shared-pg", "reason": "wal_volume_pressure"}); !ok || v != 1 {
			t.Fatalf("wal_volume_pressure gauge = %v,%v want 1,true", v, ok)
		}
	})

	t.Run("openebs-hostpath_over_60pct_wal_status_query_error_does_not_fabricate_and_carries_active", func(t *testing.T) {
		cleanup()
		t.Cleanup(cleanup)

		var failWALStatus atomic.Bool
		var walReadyCount atomic.Int64
		failWALStatus.Store(true)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v1/query" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = r.ParseForm()
			q := r.FormValue("query")
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.Contains(q, "wal_archive_status"):
				if failWALStatus.Load() {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				if walReadyCount.Load() > 0 {
					_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"cnpg-db","pod":"cnpg-shared-pg-1","value":"ready"},"value":[1700000000,"8"]}]}}`))
					return
				}
			case strings.Contains(q, "kubelet_volume_stats"):
				_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"cnpg-db","persistentvolumeclaim":"cnpg-shared-pg-1"},"value":[1700000000,"0.73"]}]}}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
		}))
		t.Cleanup(srv.Close)

		pod, pvc := mkPodAndPVC("openebs-hostpath")
		cs := fake.NewSimpleClientset(pod, pvc)
		cs.PrependReactor("get", "pods", testutil.ProbeLogReactor("INFO archive ok\n", nil))
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		chk := NewPostgresWALArchiveGuardCheck(p)

		// Sweep 1: healthy cluster + 500 on wal_archive_status query must NOT fabricate wal_volume_pressure.
		res1 := probetest.Drive(t, t.Context(), p, chk)
		if !res1.Pass {
			t.Fatalf("healthy hostpath PVC with wal_archive_status query error must not fabricate alert: %+v", res1)
		}
		if _, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_wal_archive_unhealthy",
			map[string]string{"namespace": "cnpg-db", "cluster": "cnpg-shared-pg", "reason": "wal_volume_pressure"}); ok {
			t.Fatal("fabricated wal_volume_pressure gauge on wal_archive_status query error")
		}

		// Sweep 2: wal_archive_status succeeds with backlog=8 -> emits wal_volume_pressure=1.
		failWALStatus.Store(false)
		walReadyCount.Store(8)
		res2 := probetest.Drive(t, t.Context(), p, chk)
		if res2.Pass {
			t.Fatal("hostpath PVC >60% with WAL backlog=8 must fail")
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_wal_archive_unhealthy",
			map[string]string{"namespace": "cnpg-db", "cluster": "cnpg-shared-pg", "reason": "wal_volume_pressure"}); !ok || v != 1 {
			t.Fatalf("wal_volume_pressure gauge = %v,%v want 1,true", v, ok)
		}

		// Sweep 3: transient 500 on wal_archive_status carries already-active wal_volume_pressure=1.
		failWALStatus.Store(true)
		res3 := probetest.Drive(t, t.Context(), p, chk)
		if res3.Pass {
			t.Fatal("active wal_volume_pressure must be carried during wal_archive_status query outage")
		}
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_wal_archive_unhealthy",
			map[string]string{"namespace": "cnpg-db", "cluster": "cnpg-shared-pg", "reason": "wal_volume_pressure"}); !ok || v != 1 {
			t.Fatalf("carried wal_volume_pressure gauge = %v,%v want 1,true", v, ok)
		}
	})
}

func TestPostgresWALPodsForbiddenScopesCarryAndDoesNotShadowCRForbidden(t *testing.T) {
	postgresWALUnhealthyGauge.Reset()
	t.Cleanup(postgresWALUnhealthyGauge.Reset)

	base := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	var podsForbidden atomic.Bool
	var crForbidden atomic.Bool
	var archiveHealthy atomic.Bool

	mkCNPG := func(healthy bool) *unstructured.Unstructured {
		condStatus := "False"
		if healthy {
			condStatus = "True"
		}
		return &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "postgresql.cnpg.io/v1",
			"kind":       "Cluster",
			"metadata":   map[string]any{"namespace": "db", "name": "pg-a"},
			"status": map[string]any{
				"conditions": []any{map[string]any{
					"type":               "ContinuousArchiving",
					"status":             condStatus,
					"lastTransitionTime": base.Add(-2 * time.Hour).Format(time.RFC3339),
				}},
			},
		}}
	}

	pod := pgPod("db", "pg-a-1", "pg-a")
	cs := fake.NewSimpleClientset(pod)
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		if podsForbidden.Load() {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", nil)
		}
		return false, nil, nil
	})
	cs.PrependReactor("get", "pods", testutil.ProbeLogReactor("FATAL: pg_wal: no space left on device\n", nil))

	dyn := probetest.OpDyn(mkCNPG(false))
	dyn.PrependReactor("list", "clusters", func(ktesting.Action) (bool, runtime.Object, error) {
		if crForbidden.Load() {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "postgresql.cnpg.io", Resource: "clusters"}, "", nil)
		}
		if archiveHealthy.Load() {
			return true, &unstructured.UnstructuredList{Items: []unstructured.Unstructured{*mkCNPG(true)}}, nil
		}
		return false, nil, nil
	})

	p := probetest.NewDeps(cs, dyn)
	probetest.FreezeNow(p, base)
	chk := NewPostgresWALArchiveGuardCheck(p)

	// Sweep 1: both archive_condition (CR) and wal_disk_full (pod log) fire.
	res1 := probetest.Drive(t, t.Context(), p, chk)
	if res1.Pass {
		t.Fatal("sweep 1 expected FAIL")
	}

	// Sweep 2: pods list 403 while CR recovers -> wal_disk_full carried, archive_condition PRUNED!
	podsForbidden.Store(true)
	archiveHealthy.Store(true)
	probetest.FreezeNow(p, base.Add(time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	if _, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_wal_archive_unhealthy",
		map[string]string{"namespace": "db", "cluster": "pg-a", "reason": "archive_condition"}); ok {
		t.Fatal("podsForbidden must NOT pin cleared archive_condition gauge")
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_wal_archive_unhealthy",
		map[string]string{"namespace": "db", "cluster": "pg-a", "reason": "wal_disk_full"}); !ok || v != 1 {
		t.Fatalf("podsForbidden must carry pod-log wal_disk_full gauge, got (%v, %v)", v, ok)
	}

	// Sweep 3: CR fails again while pods ok -> sweep 4: BOTH podsForbidden AND crForbidden -> BOTH carried!
	podsForbidden.Store(false)
	archiveHealthy.Store(false)
	probetest.FreezeNow(p, base.Add(2*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)

	podsForbidden.Store(true)
	crForbidden.Store(true)
	probetest.FreezeNow(p, base.Add(3*time.Minute))
	_ = probetest.Drive(t, t.Context(), p, chk)
	for _, reason := range []string{"archive_condition", "wal_disk_full"} {
		if v, ok := testutil.GaugeSeriesValue(t, "node_automation_postgres_wal_archive_unhealthy",
			map[string]string{"namespace": "db", "cluster": "pg-a", "reason": reason}); !ok || v != 1 {
			t.Fatalf("podsForbidden+crForbidden must carry %s, got (%v, %v)", reason, v, ok)
		}
	}
}
