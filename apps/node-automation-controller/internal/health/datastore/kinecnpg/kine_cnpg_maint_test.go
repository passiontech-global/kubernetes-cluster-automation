package kinecnpg

import (
	"context"
	"strings"
	"testing"
	"time"

	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

type chunkCall struct {
	table         string
	lo, hi        int64
	inclusiveLo   bool
	advanceMarker bool
}

type fakeDBSession struct {
	statsQueue   []kineStats
	statsIdx     int
	lockAcquire  bool
	unlocked     int
	chunks       []chunkCall
	chunkDeleted int64
	vacuumed     []string
	invalids     []string
	dropped      []string
	reindexed    []string
	closed       int
	failReindex  error
	failCompact  error
}

func (f *fakeDBSession) ReadKineStats(_ context.Context, _ string) (kineStats, error) {
	if len(f.statsQueue) == 0 {
		return kineStats{}, nil
	}
	idx := f.statsIdx
	if idx >= len(f.statsQueue) {
		idx = len(f.statsQueue) - 1
	}
	f.statsIdx++
	return f.statsQueue[idx], nil
}

func (f *fakeDBSession) TryAdvisoryLock(_ context.Context, _ int64) (bool, error) {
	return f.lockAcquire, nil
}

func (f *fakeDBSession) AdvisoryUnlock(_ context.Context, _ int64) error {
	f.unlocked++
	return nil
}

func (f *fakeDBSession) CompactChunk(_ context.Context, table string, lo, hi int64, inclusiveLo, advanceMarker bool) (int64, error) {
	if f.failCompact != nil {
		return 0, f.failCompact
	}
	f.chunks = append(f.chunks, chunkCall{
		table: table, lo: lo, hi: hi, inclusiveLo: inclusiveLo, advanceMarker: advanceMarker,
	})
	return f.chunkDeleted, nil
}

func (f *fakeDBSession) VacuumAnalyze(_ context.Context, table string) error {
	f.vacuumed = append(f.vacuumed, table)
	return nil
}

func (f *fakeDBSession) ListInvalidIndexes(_ context.Context, _ string) ([]string, error) {
	return f.invalids, nil
}

func (f *fakeDBSession) DropIndexConcurrently(_ context.Context, indexName string) error {
	f.dropped = append(f.dropped, indexName)
	return nil
}

func (f *fakeDBSession) ReindexConcurrently(_ context.Context, table string) error {
	if f.failReindex != nil {
		return f.failReindex
	}
	f.reindexed = append(f.reindexed, table)
	return nil
}

func (f *fakeDBSession) Close(_ context.Context) error {
	f.closed++
	return nil
}

func cnpgSecret(ns, name string, uri string) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Data: map[string][]byte{
			"username": []byte("kine_user"),
			"password": []byte("supersecret"),
			"dbname":   []byte("kine"),
			"uri":      []byte(uri),
		},
	}
}

func TestKineCNPGMaintEmptyTargetsPass(t *testing.T) {
	t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", "")
	d := probetest.NewDeps(fake.NewSimpleClientset(), testutil.NewDynamicClient())
	chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)
	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("empty targets must pass cleanly, got %+v", res)
	}
}

func TestKineCNPGDirectPrimaryBypassesPooler(t *testing.T) {
	const ns = "kmc-nonprod"
	const cluster = "cnpg-kine-nonprod"
	// Secret URI points at -pooler intentionally: buildConnConfig must still connect to -rw.<ns>.svc:5432!
	sec := cnpgSecret(ns, cluster+"-app", "postgres://kine_user:supersecret@cnpg-kine-nonprod-pooler-rw.kmc-nonprod.svc:5432/kine")
	cs := fake.NewSimpleClientset(sec)

	t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", ns+"/"+cluster+"?window=01:00-02:00")
	d := probetest.NewDeps(cs, testutil.NewDynamicClient())
	chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)
	probetest.FreezeNow(d, time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)) // outside window

	var gotCfg dbConnConfig
	sess := &fakeDBSession{
		statsQueue: []kineStats{{head: 5000, compactRev: 4000, rows: 1200, heapBytes: 1024, indexBytes: 512}},
	}
	chk.opener = func(_ context.Context, cfg dbConnConfig) (dbSession, error) {
		gotCfg = cfg
		return sess, nil
	}

	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("unexpected failure: %+v", res)
	}
	if gotCfg.Host != "cnpg-kine-nonprod-rw.kmc-nonprod.svc" || gotCfg.Port != "5432" {
		t.Fatalf("expected direct -rw:5432 connection, got %s:%s", gotCfg.Host, gotCfg.Port)
	}
	if strings.Contains(gotCfg.Host, "pooler") {
		t.Fatalf("must bypass pooler, got %s", gotCfg.Host)
	}
	if sess.closed != 1 {
		t.Fatalf("expected session Close() called once, got %d", sess.closed)
	}

	// Explicit pooler rw_host must be refused cleanly as Infra error.
	t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", ns+"/"+cluster+"?rw_host=cnpg-kine-nonprod-pooler-rw.kmc-nonprod.svc")
	chkPooler := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)
	resPooler := probetest.Drive(t, t.Context(), d, chkPooler)
	if resPooler.Pass || resPooler.Infra == nil || !strings.Contains(resPooler.Infra.Error(), "pooler") {
		t.Fatalf("expected pooler host rejection, got %+v", resPooler)
	}
}

func TestKineCNPGStatsAndEmergencyPacedCompaction(t *testing.T) {
	const ns = "kmc-nonprod"
	const cluster = "cnpg-kine-nonprod"
	key := ns + "/" + cluster
	testutil.CleanupMetric(t, kineCNPGRevisionHorizonGauge, key)
	testutil.CleanupMetric(t, kineCNPGTableBytesGauge, key, "heap")
	testutil.CleanupMetric(t, kineCNPGTableBytesGauge, key, "indexes")
	testutil.CleanupMetric(t, kineCNPGTableBytesGauge, key, "total")
	testutil.CleanupMetric(t, kineCNPGDeadTupleRatioGauge, key)
	testutil.CleanupMetric(t, kineCNPGActiveLocksGauge, key)
	testutil.CleanupMetric(t, kineCNPGInvalidIndexesGauge, key)
	testutil.CleanupMetric(t, kineCNPGCompactionRunsTotal, key, "ok")
	testutil.CleanupMetric(t, kineCNPGCompactionRunsTotal, key, "skipped_lock_busy")

	t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", key+"?window=off")
	t.Setenv("NODE_AUTOMATION_KINE_CNPG_RETAINED_MAX", "100000")
	t.Setenv("NODE_AUTOMATION_KINE_CNPG_WATCH_TAIL", "10000")
	t.Setenv("NODE_AUTOMATION_KINE_CNPG_CHUNK_REVS", "50000")
	t.Setenv("NODE_AUTOMATION_KINE_CNPG_MAX_CHUNKS", "10")

	sec := cnpgSecret(ns, cluster+"-app", "")
	cs := fake.NewSimpleClientset(sec)
	d := probetest.NewDeps(cs, testutil.NewDynamicClient())
	chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)

	var sleeps int
	chk.pauseSleepFn = func(context.Context, time.Duration) error {
		sleeps++
		return nil
	}

	// head=230000, compactRev=100000 -> horizon=130000 > 100000 -> target=head-10000=220000.
	// Chunks of 50000: [100000..150000], [150000..200000], [200000..220000] = 3 chunks, 2 sleeps.
	sess := &fakeDBSession{
		lockAcquire:  true,
		chunkDeleted: 4000,
		statsQueue: []kineStats{
			{head: 230000, compactRev: 100000, rows: 150000, minID: 90000, heapBytes: 40 << 20, indexBytes: 12 << 20, deadTuples: 200, liveTuples: 800, activeLock: 2},
			{head: 230000, compactRev: 100000, rows: 150000, minID: 90000, heapBytes: 40 << 20, indexBytes: 12 << 20, deadTuples: 200, liveTuples: 800, activeLock: 2},
		},
	}
	chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sess, nil }

	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("compaction sweep failed: %+v", res)
	}
	if len(sess.chunks) != 3 {
		t.Fatalf("chunks = %+v, want 3 paced chunks", sess.chunks)
	}
	if sess.chunks[0].lo != 100000 || sess.chunks[0].hi != 150000 || !sess.chunks[0].advanceMarker ||
		sess.chunks[2].lo != 200000 || sess.chunks[2].hi != 220000 {
		t.Fatalf("unexpected chunk bounds: %+v", sess.chunks)
	}
	if sleeps != 2 {
		t.Fatalf("inter-chunk sleeps = %d, want 2", sleeps)
	}
	if len(sess.vacuumed) != 1 || sess.vacuumed[0] != "kine" {
		t.Fatalf("expected VACUUM (ANALYZE) kine, got %v", sess.vacuumed)
	}
	if sess.unlocked != 1 {
		t.Fatalf("advisory unlock calls = %d, want 1", sess.unlocked)
	}
	if got := ptestutil.ToFloat64(kineCNPGRevisionHorizonGauge.WithLabelValues(key)); got != 130000 {
		t.Fatalf("revision_horizon = %v, want 130000", got)
	}
	if got := ptestutil.ToFloat64(kineCNPGDeadTupleRatioGauge.WithLabelValues(key)); got != 0.2 {
		t.Fatalf("dead_tuple_ratio = %v, want 0.2", got)
	}
	if got := ptestutil.ToFloat64(kineCNPGTableBytesGauge.WithLabelValues(key, "total")); got != float64(52<<20) {
		t.Fatalf("table_bytes{total} = %v, want %d", got, 52<<20)
	}
	if got := ptestutil.ToFloat64(kineCNPGCompactionRunsTotal.WithLabelValues(key, "ok")); got != 1 {
		t.Fatalf("compaction_runs_total{ok} = %v, want 1", got)
	}

	// Lock busy skips cleanly without error or chunk writes.
	sessBusy := &fakeDBSession{
		lockAcquire: false,
		statsQueue: []kineStats{
			{head: 250000, compactRev: 100000, rows: 150000},
		},
	}
	chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sessBusy, nil }
	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
		t.Fatalf("lock busy must skip cleanly: %+v", res)
	}
	if len(sessBusy.chunks) != 0 || len(sessBusy.vacuumed) != 0 {
		t.Fatalf("lock busy executed writes: chunks=%v vac=%v", sessBusy.chunks, sessBusy.vacuumed)
	}
	if got := ptestutil.ToFloat64(kineCNPGCompactionRunsTotal.WithLabelValues(key, "skipped_lock_busy")); got != 1 {
		t.Fatalf("compaction_runs_total{skipped_lock_busy} = %v, want 1", got)
	}
}

func TestKineCNPGWindowedReindexAndInvalidIndexCleanup(t *testing.T) {
	const nsNP, clNP = "kmc-nonprod", "cnpg-kine-nonprod"
	const nsProd, clProd = "kmc-production", "cnpg-kine-production"
	keyNP := nsNP + "/" + clNP
	keyProd := nsProd + "/" + clProd
	testutil.CleanupMetric(t, kineCNPGReindexRunsTotal, keyNP, "ok")
	testutil.CleanupMetric(t, kineCNPGReindexRunsTotal, keyProd, "ok")
	testutil.CleanupMetric(t, kineCNPGInvalidIndexesGauge, keyNP)
	testutil.CleanupMetric(t, kineCNPGInvalidIndexesGauge, keyProd)

	t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS",
		keyNP+"?window=01:00-02:00,"+keyProd+"?window=03:00-04:00")

	cs := fake.NewSimpleClientset(
		cnpgSecret(nsNP, clNP+"-app", ""),
		cnpgSecret(nsProd, clProd+"-app", ""),
	)
	d := probetest.NewDeps(cs, testutil.NewDynamicClient())
	chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)

	sessNP := &fakeDBSession{
		lockAcquire: true,
		invalids:    []string{"public.kine_name_uindex_ccnew", `"kine_old_ccold"`, "custom_invalid_idx"},
		statsQueue:  []kineStats{{head: 5000, compactRev: 4000, rows: 500, heapBytes: 50 << 20, indexBytes: 10 << 20}},
	}
	sessProd := &fakeDBSession{
		lockAcquire: true,
		statsQueue:  []kineStats{{head: 5000, compactRev: 4000, rows: 500, heapBytes: 50 << 20, indexBytes: 10 << 20}},
	}
	chk.opener = func(_ context.Context, cfg dbConnConfig) (dbSession, error) {
		if strings.Contains(cfg.Host, clNP) {
			return sessNP, nil
		}
		return sessProd, nil
	}

	// At 01:30 UTC: ONLY nonprod is in its maintenance window (production stays idle!).
	t1 := time.Date(2026, 12, 4, 1, 30, 0, 0, time.UTC)
	probetest.FreezeNow(d, t1)
	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("01:30 sweep failed: %+v", res)
	}
	if len(sessNP.reindexed) != 1 || len(sessProd.reindexed) != 0 {
		t.Fatalf("expected ONLY nonprod reindexed at 01:30 UTC, np=%v prod=%v", sessNP.reindexed, sessProd.reindexed)
	}
	if len(sessNP.dropped) != 2 || sessNP.dropped[0] != "kine_name_uindex_ccnew" || sessNP.dropped[1] != "kine_old_ccold" {
		t.Fatalf("expected only _ccnew/_ccold orphan invalid indexes dropped, got %v", sessNP.dropped)
	}

	// Second sweep inside same window (01:45 UTC): cooldown prevents duplicate REINDEX on nonprod!
	probetest.FreezeNow(d, time.Date(2026, 12, 4, 1, 45, 0, 0, time.UTC))
	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
		t.Fatalf("01:45 sweep failed: %+v", res)
	}
	if len(sessNP.reindexed) != 1 {
		t.Fatalf("expected nonprod cooldown to suppress repeat reindex, got %v", sessNP.reindexed)
	}

	// Urgent bloat on prod (>3x heap AND >1GiB) outside its 03:00 window triggers out-of-band REINDEX!
	sessProd.statsQueue = []kineStats{{head: 5000, compactRev: 4000, rows: 500, heapBytes: 200 << 20, indexBytes: 2 << 30}}
	probetest.FreezeNow(d, time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC))
	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
		t.Fatalf("urgent bloat sweep failed: %+v", res)
	}
	if len(sessProd.reindexed) != 1 {
		t.Fatalf("expected urgent index bloat on prod to trigger REINDEX outside window, got %v", sessProd.reindexed)
	}
}

func TestKineCNPGBelowHorizonRowsDebtSweep(t *testing.T) {
	const ns = "kmc-cicd"
	const cluster = "cnpg-kine-cicd"
	key := ns + "/" + cluster
	testutil.CleanupMetric(t, kineCNPGCompactionRunsTotal, key, "ok")

	t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", key+"?window=off")
	t.Setenv("NODE_AUTOMATION_KINE_CNPG_RETAINED_MAX", "100000")
	t.Setenv("NODE_AUTOMATION_KINE_CNPG_ROWS_MAX", "10000")
	t.Setenv("NODE_AUTOMATION_KINE_CNPG_WATCH_TAIL", "10000")
	t.Setenv("NODE_AUTOMATION_KINE_CNPG_CHUNK_REVS", "20000")

	d := probetest.NewDeps(fake.NewSimpleClientset(cnpgSecret(ns, cluster+"-app", "")), testutil.NewDynamicClient())
	chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)
	chk.pauseSleepFn = func(context.Context, time.Duration) error { return nil }

	// head=50000, compactRev=45000 (horizon=5000 <= retainedMax, head-tail=40000 <= compactRev),
	// YET rows=50000 > rowsMax=10000 and minID=10000 < compactRev=45000 -> sweeps [10000..45000] without advancing marker!
	sess := &fakeDBSession{
		lockAcquire: true,
		statsQueue: []kineStats{
			{head: 50000, compactRev: 45000, rows: 50000, minID: 10000},
			{head: 50000, compactRev: 45000, rows: 50000, minID: 10000},
		},
	}
	chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sess, nil }

	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("below-horizon sweep failed: %+v", res)
	}
	if len(sess.chunks) != 2 {
		t.Fatalf("expected 2 below-horizon chunks ([10000..30000], [30000..45000]), got %+v", sess.chunks)
	}
	if sess.chunks[0].advanceMarker || !sess.chunks[0].inclusiveLo || sess.chunks[1].inclusiveLo {
		t.Fatalf("unexpected below-horizon chunk flags: %+v", sess.chunks)
	}
}
