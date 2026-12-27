package kinecnpg

import (
	"context"
	"errors"
	"testing"
	"time"

	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

func TestKineCNPGSecret403CarriesGaugesWithoutInfraErr(t *testing.T) {
	const ns = "kmc-forbid"
	const cluster = "cnpg-kine-forbid"
	key := ns + "/" + cluster
	testutil.CleanupMetric(t, kineCNPGRevisionHorizonGauge, key)

	t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", key+"?window=off")
	cs := fake.NewSimpleClientset(cnpgSecret(ns, cluster+"-app", ""))
	deny := false
	cs.PrependReactor("get", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
		if deny {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, cluster+"-app", errors.New("rbac deny"))
		}
		return false, nil, nil
	})

	d := probetest.NewDeps(cs, testutil.NewDynamicClient())
	chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)
	sess := &fakeDBSession{
		statsQueue: []kineStats{{head: 8000, compactRev: 5000, rows: 1000}},
	}
	chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sess, nil }

	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("sweep 1 failed: %+v", res)
	}
	if got := ptestutil.ToFloat64(kineCNPGRevisionHorizonGauge.WithLabelValues(key)); got != 3000 {
		t.Fatalf("horizon = %v, want 3000", got)
	}

	deny = true
	res2 := probetest.Drive(t, t.Context(), d, chk)
	if !res2.Pass || res2.Infra != nil {
		t.Fatalf("403 Secret Get must skip cleanly without InfraErr, got %+v", res2)
	}
	if got := ptestutil.ToFloat64(kineCNPGRevisionHorizonGauge.WithLabelValues(key)); got != 3000 {
		t.Fatalf("held horizon gauge must be carried on 403, got %v", got)
	}
}

func TestKineCNPGForcedDryRunBlocksAllSQLMutations(t *testing.T) {
	const ns = "kmc-audit"
	const cluster = "cnpg-kine-audit"
	key := ns + "/" + cluster

	t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", key+"?window=01:00-02:00")
	t.Setenv("NODE_AUTOMATION_KINE_CNPG_RETAINED_MAX", "1000")
	t.Setenv("NODE_AUTOMATION_KINE_CNPG_WATCH_TAIL", "100")

	d := probetest.NewDeps(fake.NewSimpleClientset(cnpgSecret(ns, cluster+"-app", "")), testutil.NewDynamicClient())
	d.Policy = heal.NewPolicy()
	probetest.FreezeNow(d, time.Date(2026, 12, 4, 1, 30, 0, 0, time.UTC))
	chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)

	sess := &fakeDBSession{
		lockAcquire: true,
		invalids:    []invalidIndex{{schema: "public", name: "kine_idx_ccnew"}},
		statsQueue:  []kineStats{{head: 50000, compactRev: 1000, rows: 20000, heapBytes: 100 << 20, indexBytes: 2 << 30}},
	}
	chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sess, nil }

	auditorCtx := heal.WithForceDryRun(t.Context())
	if res := probetest.Drive(t, auditorCtx, d, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("forced dry-run sweep failed: %+v", res)
	}
	if len(sess.chunks) != 0 || len(sess.vacuumed) != 0 || len(sess.dropped) != 0 || len(sess.reindexed) != 0 {
		t.Fatalf("forced dry-run must block all SQL mutations: chunks=%d vac=%d drop=%d reindex=%d",
			len(sess.chunks), len(sess.vacuumed), len(sess.dropped), len(sess.reindexed))
	}

	// Defense-in-depth on pgxSession itself.
	var ps pgxSession
	if _, err := ps.CompactChunk(auditorCtx, "kine", 1, 2, false, true); !errors.Is(err, errDryRunSQLBlocked) {
		t.Fatalf("pgxSession.CompactChunk under forced dry-run = %v, want errDryRunSQLBlocked", err)
	}
	if err := ps.VacuumAnalyze(auditorCtx, "kine"); !errors.Is(err, errDryRunSQLBlocked) {
		t.Fatalf("pgxSession.VacuumAnalyze under forced dry-run = %v, want errDryRunSQLBlocked", err)
	}
	if err := ps.DropIndexConcurrently(auditorCtx, invalidIndex{name: "kine_ccnew"}); !errors.Is(err, errDryRunSQLBlocked) {
		t.Fatalf("pgxSession.DropIndexConcurrently under forced dry-run = %v, want errDryRunSQLBlocked", err)
	}
	if err := ps.ReindexConcurrently(auditorCtx, "kine"); !errors.Is(err, errDryRunSQLBlocked) {
		t.Fatalf("pgxSession.ReindexConcurrently under forced dry-run = %v, want errDryRunSQLBlocked", err)
	}
}

func TestKineCNPGPrivateCooldownAutoCAAndPoisonedSession(t *testing.T) {
	const ns = "kmc-ca"
	const cluster = "cnpg-kine-ca"
	key := ns + "/" + cluster
	_, _, caPEM := makeTestCA(t, "cnpg-cluster-ca")

	caSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: cluster + "-ca"},
		Data:       map[string][]byte{"ca.crt": caPEM},
	}
	cs := fake.NewSimpleClientset(cnpgSecret(ns, cluster+"-app", ""), caSec)

	t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", key+"?window=01:00-02:00")
	t.Setenv("NODE_AUTOMATION_KINE_CNPG_RETAINED_MAX", "1000")
	t.Setenv("NODE_AUTOMATION_KINE_CNPG_WATCH_TAIL", "100")

	d := probetest.NewDeps(cs, testutil.NewDynamicClient())
	now := time.Date(2026, 12, 4, 1, 30, 0, 0, time.UTC)
	probetest.FreezeNow(d, now)
	// Seed a 22h-old entry on shared Deps.Heals (e.g. a 24h cooldown from another check).
	d.Heals.Stamp("other-check/target", now.Add(-22*time.Hour))

	chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)

	var gotCfg dbConnConfig
	sess := &fakeDBSession{
		lockAcquire: true,
		failCompact: context.DeadlineExceeded,
		statsQueue: []kineStats{
			{head: 50000, compactRev: 1000, rows: 20000, heapBytes: 100 << 20, indexBytes: 2 << 30},
			{head: 50000, compactRev: 1000, rows: 20000, heapBytes: 100 << 20, indexBytes: 2 << 30},
		},
	}
	chk.opener = func(_ context.Context, cfg dbConnConfig) (dbSession, error) {
		gotCfg = cfg
		return sess, nil
	}

	res := probetest.Drive(t, t.Context(), d, chk)
	if res.Infra == nil {
		t.Fatalf("expected InfraErr from compaction timeout, got %+v", res)
	}
	if len(gotCfg.CACert) == 0 {
		t.Fatal("expected buildConnConfig to auto-read <cluster>-ca ca.crt")
	}
	if !d.Heals.CooledDown("other-check/target", 24*time.Hour, now) {
		t.Fatal("kine-cnpg-maint must not prune shared Deps.Heals entries")
	}
	if len(sess.reindexed) != 0 {
		t.Fatalf("poisoned session after compaction timeout must not be reused for REINDEX, got %v", sess.reindexed)
	}
	if sess.closed != 1 {
		t.Fatalf("expected poisoned session closed once, got %d", sess.closed)
	}

	// Verify 403 on <cluster>-ca Secret is skipped cleanly without failing buildConnConfig.
	cs.PrependReactor("get", "secrets", func(a ktesting.Action) (bool, runtime.Object, error) {
		if ga, ok := a.(ktesting.GetAction); ok && ga.GetName() == cluster+"-ca" {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, ga.GetName(), errors.New("denied"))
		}
		return false, nil, nil
	})
	cfgNoCA, err := chk.buildConnConfig(t.Context(), chk.targets[0])
	if err != nil {
		t.Fatalf("403 on optional <cluster>-ca secret must skip cleanly, got %v", err)
	}
	if len(cfgNoCA.CACert) != 0 {
		t.Fatalf("expected empty CACert when <cluster>-ca is 403, got %d bytes", len(cfgNoCA.CACert))
	}
}
