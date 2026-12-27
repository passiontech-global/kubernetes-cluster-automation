// hygiene_seqhole_test.go — W17-P0-3 unit tests for Kine HA PostgreSQL
// sequence-hole burn & transaction rollback rate telemetry.
package probe

import (
	"context"
	json "encoding/json/v2"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/envnames"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/platform/escalate"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/kinedb/kdeps"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-host-agent/internal/subsystem/kinedb/kdepstest"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/timex"
)

func seqHoleBatchOut(xactCommit, xactRollback, seqLastVal, seqMaxVal, nTupIns int64) string {
	return "rev|1000|200|290\n" +
		"idle|0\n" +
		"dead|0|290\n" +
		"xid|100000\n" +
		"wal|0\n" +
		"arch|0\n" +
		"mxid|100000\n" +
		"invidx|0\n" +
		"seq|0|0\n" +
		"idtype|20\n" +
		"seqcliff|" + strconv.FormatInt(seqLastVal, 10) + "|" + strconv.FormatInt(seqMaxVal, 10) + "|bigint\n" +
		"xmin|activity|10\n" +
		"xmin|replication|0\n" +
		"xact|" + strconv.FormatInt(xactCommit, 10) + "|" + strconv.FormatInt(xactRollback, 10) + "\n" +
		"tupins|" + strconv.FormatInt(nTupIns, 10) + "\n"
}

func TestSeqHoleFirstCycleBaselineAndIdleNoiseFloor(t *testing.T) {
	p, fr, dir := fixture(t, hygieneRules)
	// Cycle 1: large initial historical values -> first-sample baseline, NO spike!
	fr.On(kdepstest.ProbeBatchSubstr, seqHoleBatchOut(500000, 100000, 5000000, 9223372036854775807, 100000))
	res1 := p.Cycle(context.Background())
	if !res1.succeeded || !res1.hyg.xactSeen || !res1.hyg.seqHoleSeen {
		t.Fatalf("cycle 1 unexpected state: succeeded=%v hyg=%+v", res1.succeeded, res1.hyg)
	}
	if res1.hyg.xactRollbackRate != 0 || res1.hyg.seqHoleBurnRatio != 0 || res1.hyg.seqHoleStorm {
		t.Fatalf("cycle 1 baseline must not spike: hyg=%+v", res1.hyg)
	}
	if got := promtest.ToFloat64(p.d.M.XactRollbackRate); got != 0 {
		t.Fatalf("cycle 1 XactRollbackRate=%v want 0", got)
	}
	if got := promtest.ToFloat64(p.d.M.SeqHoleBurnRatio); got != 0 {
		t.Fatalf("cycle 1 SeqHoleBurnRatio=%v want 0", got)
	}

	// Cycle 2: idle noise floor (dLast=500 < 1000, dIns=0) even with 0 inserts -> ratio=0, streak=0.
	fr.On(kdepstest.ProbeBatchSubstr, seqHoleBatchOut(500100, 100000, 5000500, 9223372036854775807, 100000))
	res2 := p.Cycle(context.Background())
	if res2.hyg.seqHoleBurnRatio != 0 || res2.hyg.seqHoleStreak != 0 || res2.hyg.seqHoleStorm {
		t.Fatalf("idle noise floor failed: hyg=%+v", res2.hyg)
	}
	if res2.hyg.xactRollbackRate != 0 {
		t.Fatalf("zero rollback delta must yield rate 0, got %v", res2.hyg.xactRollbackRate)
	}

	// Cycle 3: zero total xact delta -> rate=0; healthy high volume (dLast=2000, dIns=1500 -> ratio=1.33 <= 2.0) -> no storm.
	fr.On(kdepstest.ProbeBatchSubstr, seqHoleBatchOut(500100, 100000, 5002500, 9223372036854775807, 101500))
	res3 := p.Cycle(context.Background())
	if res3.hyg.xactRollbackRate != 0 {
		t.Fatalf("zero total xact delta rate=%v want 0", res3.hyg.xactRollbackRate)
	}
	wantRatio := 2000.0 / 1500.0
	if math.Abs(res3.hyg.seqHoleBurnRatio-wantRatio) > 1e-6 {
		t.Fatalf("healthy high volume ratio=%v want %v", res3.hyg.seqHoleBurnRatio, wantRatio)
	}
	if res3.hyg.seqHoleStreak != 0 || res3.hyg.seqHoleStorm || p.d.State.Exists(seqHoleStormState) {
		t.Fatalf("healthy ratio <= 2.0 must not accumulate streak: hyg=%+v", res3.hyg)
	}

	prom := kdepstest.ReadText(t, dir, xactPromFile)
	if !strings.Contains(prom, "kine_db_xact_rollback_rate ") ||
		!strings.Contains(prom, "kine_db_sequence_hole_burn_ratio ") {
		t.Fatalf("xact prom missing new series:\n%s", prom)
	}
}

func TestSeqHoleStatsResetAndNegativeDeltaHandling(t *testing.T) {
	p, fr, _ := fixture(t, hygieneRules)
	// Seed baseline.
	fr.On(kdepstest.ProbeBatchSubstr, seqHoleBatchOut(10000, 500, 200000, 9223372036854775807, 100000))
	p.Cycle(context.Background())

	// Build 2 cycles of burn streak first.
	fr.On(kdepstest.ProbeBatchSubstr, seqHoleBatchOut(12000, 1500, 204000, 9223372036854775807, 100500))
	res := p.Cycle(context.Background())
	if res.hyg.seqHoleStreak != 1 {
		t.Fatalf("streak=%d want 1", res.hyg.seqHoleStreak)
	}
	fr.On(kdepstest.ProbeBatchSubstr, seqHoleBatchOut(14000, 2500, 208000, 9223372036854775807, 101000))
	res = p.Cycle(context.Background())
	if res.hyg.seqHoleStreak != 2 {
		t.Fatalf("streak=%d want 2", res.hyg.seqHoleStreak)
	}

	// pg_stat_reset() resets xact counters AND n_tup_ins back to 0 while kine_id_seq keeps advancing!
	// Must re-baseline cleanly with rate=0, burnRatio=0, and streak reset to 0 (no false 3rd strike!).
	fr.On(kdepstest.ProbeBatchSubstr, seqHoleBatchOut(100, 10, 212000, 9223372036854775807, 50))
	res = p.Cycle(context.Background())
	if res.hyg.xactRollbackRate != 0 || res.hyg.seqHoleBurnRatio != 0 || res.hyg.seqHoleStreak != 0 || res.hyg.seqHoleStorm {
		t.Fatalf("stats reset must re-baseline cleanly without firing: hyg=%+v", res.hyg)
	}

	// Sequence reset (last_value drops below prev) also re-baselines cleanly.
	fr.On(kdepstest.ProbeBatchSubstr, seqHoleBatchOut(1100, 110, 10, 9223372036854775807, 100))
	res = p.Cycle(context.Background())
	if res.hyg.seqHoleBurnRatio != 0 || res.hyg.seqHoleStreak != 0 || res.hyg.seqHoleStorm {
		t.Fatalf("sequence reset must re-baseline cleanly: hyg=%+v", res.hyg)
	}
	// Rollback rate computed cleanly after xact re-baseline: dCommit=1000, dRollback=100 -> 100/1100.
	wantRate := 100.0 / 1100.0
	if math.Abs(res.hyg.xactRollbackRate-wantRate) > 1e-6 {
		t.Fatalf("xactRollbackRate=%v want %v", res.hyg.xactRollbackRate, wantRate)
	}
}

func TestSeqHoleMissingSequenceOrStatsDegradesCleanly(t *testing.T) {
	p, fr, dir := fixture(t, hygieneRules)
	// Missing kine_id_seq -> seqcliff 0|0|'' and n_tup_ins=0. Existing metrics must stay healthy.
	fr.On(kdepstest.ProbeBatchSubstr,
		"rev|1000|200|290\nidle|0\ndead|0|290\nxid|100000\nwal|0\narch|0\n"+
			"mxid|100000\ninvidx|0\nseq|0|0\nidtype|0\nseqcliff|0|0|\n"+
			"xmin|activity|10\nxmin|replication|0\nxact|500|50\ntupins|0\n")
	res := p.Cycle(context.Background())
	if !res.succeeded {
		t.Fatalf("probe failed when sequence missing: %v", res.notes)
	}
	if res.hyg.seqHoleSeen {
		t.Fatalf("missing sequence must stay seqHoleSeen=false: %+v", res.hyg)
	}
	if !res.hyg.xactSeen || res.hyg.xactRollbackRate != 0 {
		t.Fatalf("xact telemetry broken when sequence missing: %+v", res.hyg)
	}
	prom := kdepstest.ReadText(t, dir, xactPromFile)
	for line := range strings.SplitSeq(prom, "\n") {
		if strings.HasPrefix(line, "kine_db_sequence_hole_burn_ratio ") {
			t.Fatalf("fabricated sequence_hole_burn_ratio when sequence missing:\n%s", prom)
		}
	}
}

func TestSeqHoleThreeCycleBurnStormEscalatesAndClears(t *testing.T) {
	var (
		mu       sync.Mutex
		payloads []escalate.SelfHealPayload
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var p escalate.SelfHealPayload
		if err := json.Unmarshal(body, &p); err == nil {
			mu.Lock()
			payloads = append(payloads, p)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	now := time.Unix(kdepstest.TestNow, 0)
	esc := escalate.New(escalate.Config{
		WebhookURL: srv.URL,
		NodeName:   "kine-db-1",
		Cooldown:   30 * time.Minute,
		Clock:      timex.NewCell(func() time.Time { return now }),
	})
	defer esc.Close()

	p, fr, dir := fixture(t, hygieneRules)
	p.d.Cfg.Escalate = esc
	p.d.Cfg.NodeName = "kine-db-1"
	p.d.Cfg.Clock.Set(func() time.Time { return now })

	// Cycle 0: baseline.
	fr.On(kdepstest.ProbeBatchSubstr, seqHoleBatchOut(10000, 100, 100000, 9223372036854775807, 50000))
	p.Cycle(context.Background())

	// Cycles 1, 2: burn ratio = 5000 / 500 = 10.0 (> 2.0), dLast = 5000 >= 1000. Below 3-cycle threshold.
	for cycle := 1; cycle <= 2; cycle++ {
		now = now.Add(2 * time.Minute)
		commit := int64(10000 + cycle*1000)
		rollback := int64(100 + cycle*4000)
		seqLast := int64(100000 + cycle*5000)
		tupIns := int64(50000 + cycle*500)
		fr.On(kdepstest.ProbeBatchSubstr, seqHoleBatchOut(commit, rollback, seqLast, 9223372036854775807, tupIns))
		res := p.Cycle(context.Background())
		if res.hyg.seqHoleStorm || p.d.State.Exists(seqHoleStormState) {
			t.Fatalf("cycle %d fired early before 3 consecutive cycles", cycle)
		}
		if math.Abs(res.hyg.seqHoleBurnRatio-10.0) > 1e-6 {
			t.Fatalf("cycle %d burnRatio=%v want 10.0", cycle, res.hyg.seqHoleBurnRatio)
		}
		if math.Abs(res.hyg.xactRollbackRate-0.8) > 1e-6 {
			t.Fatalf("cycle %d rollbackRate=%v want 0.8", cycle, res.hyg.xactRollbackRate)
		}
	}

	// Cycle 3: 3rd consecutive burn cycle -> flags KineSequenceHoleBurnStorm!
	now = now.Add(2 * time.Minute)
	fr.On(kdepstest.ProbeBatchSubstr, seqHoleBatchOut(13000, 12100, 115000, 9223372036854775807, 51500))
	res3 := p.Cycle(context.Background())
	if !res3.hyg.seqHoleStorm || res3.hyg.seqHoleStreak != 3 {
		t.Fatalf("cycle 3 did not flag storm: hyg=%+v", res3.hyg)
	}
	if !p.d.State.Exists(seqHoleStormState) {
		t.Fatal("expected state-kine-sequence-hole-burn-storm marker in GuardStateDir")
	}
	if got := promtest.ToFloat64(p.d.M.SeqHoleBurnRatio); math.Abs(got-10.0) > 1e-6 {
		t.Fatalf("prometheus SeqHoleBurnRatio=%v want 10.0", got)
	}
	if got := promtest.ToFloat64(p.d.M.XactRollbackRate); math.Abs(got-0.8) > 1e-6 {
		t.Fatalf("prometheus XactRollbackRate=%v want 0.8", got)
	}
	prom := kdepstest.ReadText(t, dir, xactPromFile)
	if !strings.Contains(prom, "kine_db_sequence_hole_burn_ratio 10") ||
		!strings.Contains(prom, "kine_db_xact_rollback_rate 0.8") {
		t.Fatalf("xact prom missing storm metrics:\n%s", prom)
	}

	// Verify Escalate delivered KineSequenceHoleBurnStorm.
	esc.Close()
	mu.Lock()
	gotPayloads := append([]escalate.SelfHealPayload(nil), payloads...)
	mu.Unlock()
	if len(gotPayloads) != 1 || gotPayloads[0].GuardrailReason != "KineSequenceHoleBurnStorm" {
		t.Fatalf("escalations=%+v want 1 KineSequenceHoleBurnStorm", gotPayloads)
	}

	// Cycle 4 (recovery): healthy inserts (dLast=1200, dIns=1100 -> ratio 1.09 <= 2.0) -> clears storm cleanly.
	now = now.Add(2 * time.Minute)
	fr.On(kdepstest.ProbeBatchSubstr, seqHoleBatchOut(15000, 12110, 116200, 9223372036854775807, 52600))
	res4 := p.Cycle(context.Background())
	if res4.hyg.seqHoleStorm || p.d.State.Exists(seqHoleStormState) {
		t.Fatalf("expected storm to clear on recovery: hyg=%+v", res4.hyg)
	}
	if streak, err := kdeps.ReadIntFile(filepath.Join(p.d.Cfg.GuardStateDir, seqHoleStreakFile)); err != nil || streak != 0 {
		t.Fatalf("streak after recovery=%d err=%v want 0", streak, err)
	}
}

func TestSeqHoleReadOnlyNeverMutatesState(t *testing.T) {
	p, fr, dir := fixture(t, hygieneRules)
	p.d.Cfg.ReadOnly = true
	fr.On(kdepstest.ProbeBatchSubstr, seqHoleBatchOut(10000, 100, 100000, 9223372036854775807, 50000))
	res := p.Cycle(context.Background())
	if !res.succeeded || !res.hyg.xactSeen || !res.hyg.seqHoleSeen {
		t.Fatalf("read-only cycle unexpected state: %+v", res.hyg)
	}
	if _, err := kdeps.ReadIntFile(filepath.Join(p.d.Cfg.GuardStateDir, seqHoleLastValFile)); err == nil {
		t.Fatal("read-only mode unexpectedly wrote last-seq-last-value")
	}
	if _, err := kdeps.ReadIntFile(filepath.Join(dir, "textfile", xactPromFile)); err == nil {
		t.Fatal("read-only mode unexpectedly wrote xact prom file")
	}
}

func TestSeqHoleStandaloneFallbackSQL(t *testing.T) {
	if !strings.Contains(probeBatchSQL("kine"), "WHERE schemaname = current_schema() AND relname='kine'") {
		t.Fatalf("probeBatchSQL missing schema-qualified tupins filter:\n%s", probeBatchSQL("kine"))
	}

	p, fr, _ := fixture(t, hygieneRules)
	const fallbackSubstr = "FROM pg_stat_database WHERE datname = current_database()"
	var seenFallbackSQL string
	origRun := p.d.Cfg.Run
	p.d.Cfg.Run = func(ctx context.Context, env, argv []string, stdin string) (string, error) {
		if strings.Contains(stdin, fallbackSubstr) {
			seenFallbackSQL = stdin
		}
		return origRun(ctx, env, argv, stdin)
	}

	// Cycle 0: baseline via batch == nil fallback.
	fr.On(fallbackSubstr, "10000|100\n50000\n100000|9223372036854775807|bigint\n")
	h0 := &hygieneResult{}
	p.hygieneSeqHoleWithBatch(context.Background(), "kine-postgres", "postgres", "secret", h0, nil, 1, func(string) {})
	if !h0.xactSeen || !h0.seqHoleSeen || h0.xactRollbackRate != 0 || h0.seqHoleBurnRatio != 0 {
		t.Fatalf("fallback baseline unexpected: %+v", h0)
	}
	if !strings.Contains(seenFallbackSQL, "WHERE schemaname = current_schema() AND relname='kine'") {
		t.Fatalf("fallback SQL missing schema-qualified tupins filter:\n%s", seenFallbackSQL)
	}

	// Cycles 1-3: fallback path via non-timeout failed batch triggers KineSequenceHoleBurnStorm.
	failedBatch := &probeBatch{err: io.ErrUnexpectedEOF}
	for cycle := 1; cycle <= 3; cycle++ {
		commit := strconv.FormatInt(int64(10000+cycle*1000), 10)
		rollback := strconv.FormatInt(int64(100+cycle*4000), 10)
		seqLast := strconv.FormatInt(int64(100000+cycle*5000), 10)
		tupIns := strconv.FormatInt(int64(50000+cycle*500), 10)
		fr.On(fallbackSubstr, commit+"|"+rollback+"\n"+tupIns+"\n"+seqLast+"|9223372036854775807|bigint\n")

		h := &hygieneResult{}
		var notes []string
		p.hygieneSeqHoleWithBatch(context.Background(), "kine-postgres", "postgres", "secret",
			h, failedBatch, 1, func(s string) { notes = append(notes, s) })
		if math.Abs(h.xactRollbackRate-0.8) > 1e-6 || math.Abs(h.seqHoleBurnRatio-10.0) > 1e-6 {
			t.Fatalf("cycle %d fallback metrics unexpected: %+v", cycle, h)
		}
		if cycle == 3 && (!h.seqHoleStorm || len(notes) == 0) {
			t.Fatalf("cycle 3 fallback did not flag storm: hyg=%+v notes=%v", h, notes)
		}
	}
}

func TestSeqHoleEmitsK8sWarningEventForCrossHostControllers(t *testing.T) {
	now := time.Unix(kdepstest.TestNow, 0)
	cs := fake.NewClientset()
	p, fr, _ := fixture(t, hygieneRules)
	p.d.Cfg.Client = cs
	p.d.Cfg.EventNamespace = "default"
	p.d.Cfg.NodeName = "kine_db.vm1"
	p.d.Cfg.Clock.Set(func() time.Time { return now })

	// Cycle 0: baseline.
	fr.On(kdepstest.ProbeBatchSubstr, seqHoleBatchOut(10000, 100, 100000, 9223372036854775807, 50000))
	p.Cycle(context.Background())

	// Cycles 1-3: 3 consecutive burn cycles emit KineSequenceHoleBurnStorm Event.
	for cycle := 1; cycle <= 3; cycle++ {
		now = now.Add(2 * time.Minute)
		fr.On(kdepstest.ProbeBatchSubstr, seqHoleBatchOut(
			int64(10000+cycle*1000), int64(100+cycle*4000),
			int64(100000+cycle*5000), 9223372036854775807, int64(50000+cycle*500),
		))
		p.Cycle(context.Background())
	}

	evs, err := cs.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 {
		t.Fatalf("expected 1 KineSequenceHoleBurnStorm event, got %d (%+v)", len(evs.Items), evs.Items)
	}
	ev := evs.Items[0]
	if ev.Reason != seqHoleEventReason || ev.Action != seqHoleEventReason || ev.Type != corev1.EventTypeWarning {
		t.Fatalf("unexpected event fields: reason=%q action=%q type=%q", ev.Reason, ev.Action, ev.Type)
	}
	if strings.Contains(ev.Name, "_") {
		t.Fatalf("event name %q contains invalid RFC-1123 underscore", ev.Name)
	}

	// Cycle 4 within 5m cooldown must NOT emit duplicate event.
	now = now.Add(2 * time.Minute)
	fr.On(kdepstest.ProbeBatchSubstr, seqHoleBatchOut(14000, 16100, 120000, 9223372036854775807, 52000))
	p.Cycle(context.Background())
	evs2, err := cs.EventsV1().Events("default").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs2.Items) != 1 {
		t.Fatalf("expected rate-limited single event, got %d", len(evs2.Items))
	}
}

func TestSeqHoleLazyKubeClientRetryAndEventNamespaceEnv(t *testing.T) {
	t.Setenv(envnames.EnvEventNamespace, "node-ops")
	envCfg := kdeps.ConfigFromEnv(kdeps.EnvDeps{})
	if envCfg.EventNamespace != "node-ops" {
		t.Fatalf("ConfigFromEnv EventNamespace = %q, want node-ops", envCfg.EventNamespace)
	}

	now := time.Unix(kdepstest.TestNow, 0)
	cs := fake.NewClientset()
	attempts := 0
	p, fr, _ := fixture(t, hygieneRules)
	p.d.Cfg.Client = nil
	p.d.Cfg.EventNamespace = envCfg.EventNamespace
	p.d.Cfg.NodeName = "kine-db-vm1"
	p.d.Cfg.Clock.Set(func() time.Time { return now })
	p.d.Cfg.KubeClientFn = func() (kubernetes.Interface, error) {
		attempts++
		if attempts == 1 {
			return nil, io.EOF // transient boot/kubeconfig unavailability
		}
		return cs, nil
	}

	// Cycle 0: baseline.
	fr.On(kdepstest.ProbeBatchSubstr, seqHoleBatchOut(10000, 100, 100000, 9223372036854775807, 50000))
	p.Cycle(context.Background())

	// Cycles 1-3: storm fires on cycle 3, KubeClientFn fails transiently (attempt 1) without spending budget.
	for cycle := 1; cycle <= 3; cycle++ {
		now = now.Add(2 * time.Minute)
		fr.On(kdepstest.ProbeBatchSubstr, seqHoleBatchOut(
			int64(10000+cycle*1000), int64(100+cycle*4000),
			int64(100000+cycle*5000), 9223372036854775807, int64(50000+cycle*500),
		))
		p.Cycle(context.Background())
	}
	if attempts != 1 {
		t.Fatalf("KubeClientFn attempts after cycle 3 = %d, want 1", attempts)
	}
	if evs, _ := cs.EventsV1().Events("node-ops").List(context.Background(), metav1.ListOptions{}); len(evs.Items) != 0 {
		t.Fatalf("expected 0 events before KubeClientFn recovered, got %d", len(evs.Items))
	}

	// Cycle 4: KubeClientFn recovers (attempt 2) and immediately emits into configured EventNamespace ("node-ops").
	now = now.Add(2 * time.Minute)
	fr.On(kdepstest.ProbeBatchSubstr, seqHoleBatchOut(14000, 16100, 120000, 9223372036854775807, 52000))
	p.Cycle(context.Background())
	if attempts != 2 {
		t.Fatalf("KubeClientFn attempts after recovery = %d, want 2", attempts)
	}
	evs, err := cs.EventsV1().Events("node-ops").List(context.Background(), metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs.Items) != 1 || evs.Items[0].Reason != seqHoleEventReason {
		t.Fatalf("expected 1 KineSequenceHoleBurnStorm event in node-ops after lazy retry, got %+v", evs.Items)
	}
}
