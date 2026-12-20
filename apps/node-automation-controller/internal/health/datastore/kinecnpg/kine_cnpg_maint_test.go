package kinecnpg

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	ptestutil "github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

type chunkCall struct {
	table         string
	lo, hi        int64
	inclusiveLo   bool
	advanceMarker bool
}

type fakeDBSession struct {
	statsQueue       []kineStats
	statsIdx         int
	lockAcquire      bool
	unlocked         int
	chunks           []chunkCall
	chunkDeleted     int64
	vacuumed         []string
	invalids         []invalidIndex
	dropped          []invalidIndex
	reindexed        []string
	closed           int
	failLock         error
	failStats        error
	failReindex      error
	failCompact      error
	failCompactAt    int
	onReindexSuccess func()
}

func (f *fakeDBSession) ReadKineStats(_ context.Context, _ string) (kineStats, error) {
	if f.failStats != nil {
		return kineStats{}, f.failStats
	}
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
	if f.failLock != nil {
		return false, f.failLock
	}
	return f.lockAcquire, nil
}

func (f *fakeDBSession) AdvisoryUnlock(_ context.Context, _ int64) error {
	f.unlocked++
	return nil
}

func (f *fakeDBSession) CompactChunk(_ context.Context, table string, lo, hi int64, inclusiveLo, advanceMarker bool) (int64, error) {
	if f.failCompact != nil && (f.failCompactAt <= 0 || len(f.chunks) >= f.failCompactAt) {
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

func (f *fakeDBSession) ListInvalidIndexes(_ context.Context, _ string) ([]invalidIndex, error) {
	return f.invalids, nil
}

func (f *fakeDBSession) DropIndexConcurrently(_ context.Context, idx invalidIndex) error {
	f.dropped = append(f.dropped, idx)
	return nil
}

func (f *fakeDBSession) ReindexConcurrently(_ context.Context, table string) error {
	if f.failReindex != nil {
		return f.failReindex
	}
	f.reindexed = append(f.reindexed, table)
	if f.onReindexSuccess != nil {
		f.onReindexSuccess()
	}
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
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	probetest.FreezeNow(d, now)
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

	// Lock busy skips cleanly without error or chunk writes (advance past compaction cooldown).
	probetest.FreezeNow(d, now.Add(kineCompactionCooldown+time.Minute))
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
		invalids: []invalidIndex{
			{schema: "public", name: "kine_name_uindex_ccnew"},
			{schema: "kine", name: "kine_old_ccold"},
			{schema: "public", name: "kine_num_ccnew1"},
			{schema: "public", name: "kine_num_ccold2"},
			{schema: "public", name: "custom_invalid_idx"},
		},
		statsQueue: []kineStats{{head: 5000, compactRev: 4000, rows: 500, heapBytes: 50 << 20, indexBytes: 10 << 20}},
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
	if len(sessNP.dropped) != 4 ||
		sessNP.dropped[0] != (invalidIndex{schema: "public", name: "kine_name_uindex_ccnew"}) ||
		sessNP.dropped[1] != (invalidIndex{schema: "kine", name: "kine_old_ccold"}) ||
		sessNP.dropped[2] != (invalidIndex{schema: "public", name: "kine_num_ccnew1"}) ||
		sessNP.dropped[3] != (invalidIndex{schema: "public", name: "kine_num_ccold2"}) {
		t.Fatalf("expected _ccnew/_ccold (including numbered) orphan invalid indexes dropped with schemas intact, got %+v", sessNP.dropped)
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

func makeTestCA(t *testing.T, cn string) (*x509.Certificate, *ecdsa.PrivateKey, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	return caCert, caKey, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
}

func makeTestLeaf(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, dnsNames []string, ips []net.IP) tls.Certificate {
	t.Helper()
	now := time.Now()
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER}),
	)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func verifyTLSHandshakeWithConfig(t *testing.T, srvCert tls.Certificate, tlsCfg *tls.Config) error {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, aerr := ln.Accept()
		if aerr != nil {
			return
		}
		if tc, ok := conn.(*tls.Conn); ok {
			_ = tc.HandshakeContext(t.Context())
		}
		_ = conn.Close()
	}()
	dialer := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 2 * time.Second}, Config: tlsCfg}
	c, err := dialer.DialContext(t.Context(), "tcp", ln.Addr().String())
	if c != nil {
		_ = c.Close()
	}
	<-done
	return err
}

func TestKineCNPGTLSConfigAndVerification(t *testing.T) {
	caCert, caKey, trustedCA := makeTestCA(t, "trusted-cnpg")
	trustedLeafNoSAN := makeTestLeaf(t, caCert, caKey, "trusted-nosan", []string{"pg-other.internal"}, nil)
	trustedLeafWithIP := makeTestLeaf(t, caCert, caKey, "trusted-san", []string{"127.0.0.1"}, []net.IP{net.ParseIP("127.0.0.1")})
	rogueCert, rogueKey, _ := makeTestCA(t, "rogue-cnpg")
	rogueLeaf := makeTestLeaf(t, rogueCert, rogueKey, "rogue-server", []string{"127.0.0.1"}, []net.IP{net.ParseIP("127.0.0.1")})

	for _, mode := range []string{"require", "verify-ca"} {
		t.Run(mode+" with Secret CA verifies chain and ignores hostname", func(t *testing.T) {
			pcfg, err := buildPGXConfig(dbConnConfig{
				Host: "127.0.0.1", Port: "5432", User: "u", Password: "p", Database: "kine",
				SSLMode: mode, CACert: trustedCA,
			})
			if err != nil {
				t.Fatalf("buildPGXConfig: %v", err)
			}
			if pcfg.TLSConfig.VerifyConnection == nil {
				t.Fatalf("%s with Secret CA must set VerifyConnection (G123)", mode)
			}
			if pcfg.TLSConfig.VerifyPeerCertificate != nil {
				t.Fatalf("%s with Secret CA must not use deprecated VerifyPeerCertificate", mode)
			}
			if !pcfg.TLSConfig.SessionTicketsDisabled {
				t.Fatalf("%s with Secret CA must set SessionTicketsDisabled", mode)
			}
			if pcfg.TLSConfig.MinVersion < tls.VersionTLS12 {
				t.Fatalf("%s MinVersion = %#x, want >= TLS 1.2", mode, pcfg.TLSConfig.MinVersion)
			}
			if err := pcfg.TLSConfig.VerifyConnection(tls.ConnectionState{}); err == nil {
				t.Fatalf("%s VerifyConnection must reject empty PeerCertificates", mode)
			}
			if err := verifyTLSHandshakeWithConfig(t, trustedLeafNoSAN, pcfg.TLSConfig); err != nil {
				t.Fatalf("%s expected trusted CA leaf without SAN to succeed, got %v", mode, err)
			}
			if err := verifyTLSHandshakeWithConfig(t, rogueLeaf, pcfg.TLSConfig); err == nil {
				t.Fatalf("%s with Secret CA must reject rogue-signed cert", mode)
			}
		})
	}

	t.Run("require without CA preserves documented skip-verify behavior", func(t *testing.T) {
		pcfg, err := buildPGXConfig(dbConnConfig{
			Host: "127.0.0.1", Port: "5432", User: "u", Password: "p", Database: "kine",
			SSLMode: "require",
		})
		if err != nil {
			t.Fatalf("buildPGXConfig: %v", err)
		}
		if err := verifyTLSHandshakeWithConfig(t, rogueLeaf, pcfg.TLSConfig); err != nil {
			t.Fatalf("require without CA should skip verification, got %v", err)
		}
	})

	t.Run("invalid CA PEM fails closed", func(t *testing.T) {
		if _, err := buildPGXConfig(dbConnConfig{
			Host: "127.0.0.1", Port: "5432", User: "u", Password: "p", Database: "kine",
			SSLMode: "require", CACert: []byte("not-a-valid-pem"),
		}); err == nil {
			t.Fatal("expected invalid CA PEM error")
		}
	})

	t.Run("verify-full enforces both CA and hostname SAN", func(t *testing.T) {
		pcfg, err := buildPGXConfig(dbConnConfig{
			Host: "127.0.0.1", Port: "5432", User: "u", Password: "p", Database: "kine",
			SSLMode: "verify-full", CACert: trustedCA,
		})
		if err != nil {
			t.Fatalf("buildPGXConfig: %v", err)
		}
		if err := verifyTLSHandshakeWithConfig(t, trustedLeafWithIP, pcfg.TLSConfig); err != nil {
			t.Fatalf("verify-full with matching IP SAN failed: %v", err)
		}
		if err := verifyTLSHandshakeWithConfig(t, trustedLeafNoSAN, pcfg.TLSConfig); err == nil {
			t.Fatal("verify-full must reject cert without matching SAN")
		}
	})
}

func TestKineCNPGDatabaseOverrideAndSQLHelpers(t *testing.T) {
	const ns = "kmc-nonprod"
	const cluster = "cnpg-kine-nonprod"
	sec := cnpgSecret(ns, cluster+"-app", "postgres://u:p@cnpg-kine-nonprod-rw.kmc-nonprod.svc:5432/kine_uri")
	sec.Data["dbname"] = []byte("kine_old")
	cs := fake.NewSimpleClientset(sec)

	t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS",
		ns+"/"+cluster+"?db=kine_new,"+ns+"/cnpg-default-db?secret="+cluster+"-app")
	d := probetest.NewDeps(cs, testutil.NewDynamicClient())
	chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)

	cfgOverride, err := chk.buildConnConfig(t.Context(), chk.targets[0])
	if err != nil {
		t.Fatalf("buildConnConfig override: %v", err)
	}
	if cfgOverride.Database != "kine_new" {
		t.Fatalf("explicit ?db= override ignored: got %q, want kine_new", cfgOverride.Database)
	}

	cfgFallback, err := chk.buildConnConfig(t.Context(), chk.targets[1])
	if err != nil {
		t.Fatalf("buildConnConfig fallback: %v", err)
	}
	if cfgFallback.Database != "kine_old" {
		t.Fatalf("Secret-first fallback broken: got %q, want kine_old", cfgFallback.Database)
	}

	if !strings.Contains(kineSizeStatsSQL, "$1::regclass AS relid") ||
		!strings.Contains(kineSizeStatsSQL, "WHERE relid = target.relid") ||
		strings.Contains(kineSizeStatsSQL, "relname = $1") {
		t.Fatalf("kineSizeStatsSQL must resolve OID once and match relid: %s", kineSizeStatsSQL)
	}

	dropSQL, err := dropInvalidIndexSQL(invalidIndex{schema: "public", name: "kine_idx_ccnew"})
	if err != nil {
		t.Fatalf("dropInvalidIndexSQL: %v", err)
	}
	if dropSQL != `DROP INDEX CONCURRENTLY IF EXISTS "public"."kine_idx_ccnew"` {
		t.Fatalf("dropInvalidIndexSQL = %q", dropSQL)
	}
}

func TestKineCNPGMaintWindowBoundaryAndCooldownOnCancel(t *testing.T) {
	const ns = "kmc-nonprod"
	const cluster = "cnpg-kine-nonprod"
	key := ns + "/" + cluster
	testutil.CleanupMetric(t, kineCNPGCompactionRunsTotal, key, "ok")
	testutil.CleanupMetric(t, kineCNPGReindexRunsTotal, key, "ok")

	t.Run("skips scheduled reindex when clock crosses window end during compaction", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", key+"?window=02:00-04:00")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_RETAINED_MAX", "1000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_WATCH_TAIL", "100")

		d := probetest.NewDeps(fake.NewSimpleClientset(cnpgSecret(ns, cluster+"-app", "")), testutil.NewDynamicClient())
		chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)
		probetest.FreezeNow(d, time.Date(2026, 12, 4, 3, 59, 0, 0, time.UTC))

		chk.pauseSleepFn = func(context.Context, time.Duration) error { return nil }
		// Advance clock past 04:00 during compaction wait (before reindex boundary check).
		sess := &fakeDBSession{
			lockAcquire: true,
			statsQueue: []kineStats{
				{head: 60000, compactRev: 1000, rows: 5000, heapBytes: 50 << 20, indexBytes: 10 << 20},
				{head: 60000, compactRev: 1000, rows: 5000, heapBytes: 50 << 20, indexBytes: 10 << 20},
			},
		}
		origSleep := chk.pauseSleepFn
		chk.pauseSleepFn = func(ctx context.Context, dur time.Duration) error {
			probetest.FreezeNow(d, time.Date(2026, 12, 4, 4, 1, 0, 0, time.UTC))
			return origSleep(ctx, dur)
		}
		chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sess, nil }

		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
			t.Fatalf("sweep failed: %+v", res)
		}
		if len(sess.reindexed) != 0 {
			t.Fatalf("scheduled reindex started after window closed at 04:01: %v", sess.reindexed)
		}

		// Urgent bloat still runs even after window closes.
		probetest.FreezeNow(d, time.Date(2026, 12, 4, 3, 59, 0, 0, time.UTC))
		sessUrgent := &fakeDBSession{
			lockAcquire: true,
			statsQueue: []kineStats{
				{head: 60000, compactRev: 1000, rows: 5000, heapBytes: 200 << 20, indexBytes: 2 << 30},
				{head: 60000, compactRev: 1000, rows: 5000, heapBytes: 200 << 20, indexBytes: 2 << 30},
			},
		}
		chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sessUrgent, nil }
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("urgent bloat sweep failed: %+v", res)
		}
		if len(sessUrgent.reindexed) != 1 {
			t.Fatalf("expected urgent bloat reindex outside window, got %v", sessUrgent.reindexed)
		}
	})

	t.Run("stamps cooldown after confirmed reindex even if parent ctx cancels", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", key+"?window=01:00-02:00")
		d := probetest.NewDeps(fake.NewSimpleClientset(cnpgSecret(ns, cluster+"-app", "")), testutil.NewDynamicClient())
		chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)
		probetest.FreezeNow(d, time.Date(2026, 12, 4, 1, 10, 0, 0, time.UTC))

		cctx, cancel := context.WithCancel(t.Context())
		sess := &fakeDBSession{
			lockAcquire:      true,
			statsQueue:       []kineStats{{head: 5000, compactRev: 4000, rows: 500, heapBytes: 50 << 20, indexBytes: 10 << 20}},
			onReindexSuccess: cancel,
		}
		chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sess, nil }

		if res := probetest.Drive(t, cctx, d, chk); !res.Pass {
			t.Fatalf("sweep 1 failed: %+v", res)
		}
		if len(sess.reindexed) != 1 {
			t.Fatalf("expected 1 reindex, got %v", sess.reindexed)
		}
		// Second sweep inside same window must honor cooldown and NOT reindex again.
		probetest.FreezeNow(d, time.Date(2026, 12, 4, 1, 20, 0, 0, time.UTC))
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("sweep 2 failed: %+v", res)
		}
		if len(sess.reindexed) != 1 {
			t.Fatalf("cooldown not stamped after cancel; reindexed %d times", len(sess.reindexed))
		}
	})
}

func TestKineCNPGBelowHorizonCursorResumeAndOversizedChunkRevs(t *testing.T) {
	const ns = "kmc-cicd"
	const cluster = "cnpg-kine-cicd"
	key := ns + "/" + cluster
	testutil.CleanupMetric(t, kineCNPGCompactionRunsTotal, key, "ok")
	testutil.CleanupMetric(t, kineCNPGCompactionRunsTotal, key, "error")

	t.Run("resumes capped history cleanup from last committed chunk without advancing marker", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", key+"?window=off")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_RETAINED_MAX", "100000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_ROWS_MAX", "10000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_WATCH_TAIL", "10000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_CHUNK_REVS", "20000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_MAX_CHUNKS", "2")

		d := probetest.NewDeps(fake.NewSimpleClientset(cnpgSecret(ns, cluster+"-app", "")), testutil.NewDynamicClient())
		chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)
		chk.pauseSleepFn = func(context.Context, time.Duration) error { return nil }
		now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
		probetest.FreezeNow(d, now)

		sess := &fakeDBSession{
			lockAcquire: true,
			statsQueue: []kineStats{
				{head: 95000, compactRev: 90000, rows: 50000, minID: 1},
				{head: 95000, compactRev: 90000, rows: 50000, minID: 1},
			},
		}
		chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sess, nil }

		// Sweep 1: [1..20001], [20001..40001] -> cursor=40001.
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("sweep 1 failed: %+v", res)
		}
		// Sweep 2 (+11m past compaction cooldown): resumes at 40001 -> [40001..60001], [60001..80001] (inclusiveLo=false!).
		probetest.FreezeNow(d, now.Add(kineCompactionCooldown+time.Minute))
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("sweep 2 failed: %+v", res)
		}
		// Sweep 3 (+22m) with chunk failure on 2nd chunk -> cursor must stop after committed [80001..90000] or fail cleanly before commit.
		if len(sess.chunks) != 4 {
			t.Fatalf("chunks = %+v, want 4", sess.chunks)
		}
		if sess.chunks[2].lo != 40001 || sess.chunks[2].hi != 60001 || sess.chunks[2].inclusiveLo || sess.chunks[2].advanceMarker {
			t.Fatalf("sweep 2 did not resume cleanly from cursor 40001: %+v", sess.chunks[2])
		}
		if sess.chunks[3].lo != 60001 || sess.chunks[3].hi != 80001 || sess.chunks[3].advanceMarker {
			t.Fatalf("unexpected chunk 3: %+v", sess.chunks[3])
		}

		// Verify failed chunk does not advance cursor.
		probetest.FreezeNow(d, now.Add(2*(kineCompactionCooldown+time.Minute)))
		sessFail := &fakeDBSession{
			lockAcquire:   true,
			failCompact:   errors.New("boom"),
			failCompactAt: 0,
			statsQueue:    []kineStats{{head: 95000, compactRev: 90000, rows: 50000, minID: 1}},
		}
		chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sessFail, nil }
		resFail := probetest.Drive(t, t.Context(), d, chk)
		if resFail.Infra == nil {
			t.Fatalf("expected infra error on failed chunk, got %+v", resFail)
		}
		if chk.historyCleanCursor[key] != 80001 {
			t.Fatalf("cursor advanced past failed chunk: got %d, want 80001", chk.historyCleanCursor[key])
		}
	})

	t.Run("clamps oversized CHUNK_REVS without int64 overflow", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", key+"?window=off")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_RETAINED_MAX", "1000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_WATCH_TAIL", "1000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_CHUNK_REVS", fmt.Sprintf("%d", int64(math.MaxInt64)))
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_MAX_CHUNKS", "5")

		d := probetest.NewDeps(fake.NewSimpleClientset(cnpgSecret(ns, cluster+"-app", "")), testutil.NewDynamicClient())
		chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)
		sess := &fakeDBSession{
			lockAcquire: true,
			statsQueue: []kineStats{
				{head: 60000, compactRev: 10000, rows: 50000, minID: 1},
				{head: 60000, compactRev: 10000, rows: 50000, minID: 1},
			},
		}
		chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sess, nil }

		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("oversized CHUNK_REVS failed: %+v", res)
		}
		if len(sess.chunks) != 1 || sess.chunks[0].lo != 10000 || sess.chunks[0].hi != 59000 {
			t.Fatalf("chunks overflowed or mis-clamped: %+v", sess.chunks)
		}
	})
}

func TestKineCNPGMaintBug09TimeoutDryRunAndMaintenanceGate(t *testing.T) {
	const ns = "kmc-nonprod"
	const cluster = "cnpg-kine-nonprod"
	key := ns + "/" + cluster
	testutil.CleanupMetric(t, kineCNPGCompactionRunsTotal, key, "ok")
	testutil.CleanupMetric(t, kineCNPGCompactionRunsTotal, key, "skipped_lock_busy")
	testutil.CleanupMetric(t, kineCNPGReindexRunsTotal, key, "ok")

	t.Run("declares 12m PerCheckTimeout via probefw.PerCheckTimeoutProvider", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", "")
		d := probetest.NewDeps(fake.NewSimpleClientset(), testutil.NewDynamicClient())
		chk := NewKineCNPGMaintCheck(d)
		prov, ok := chk.(probefw.PerCheckTimeoutProvider)
		if !ok {
			t.Fatal("KineCNPGMaintCheck must implement probefw.PerCheckTimeoutProvider")
		}
		if got := prov.PerCheckTimeout(); got != 12*time.Minute {
			t.Fatalf("PerCheckTimeout = %v, want 12m", got)
		}
	})

	t.Run("dry-run skips compaction and reindex SQL writes while preserving observation", func(t *testing.T) {
		heal.ConfigureDryRun(false, map[string]bool{CheckNameKineCNPGMaint: true})
		t.Cleanup(func() { heal.ConfigureDryRun(false, nil) })

		t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", key+"?window=01:00-02:00")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_RETAINED_MAX", "1000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_WATCH_TAIL", "100")

		d := probetest.NewDeps(fake.NewSimpleClientset(cnpgSecret(ns, cluster+"-app", "")), testutil.NewDynamicClient())
		chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)
		probetest.FreezeNow(d, time.Date(2026, 12, 4, 1, 15, 0, 0, time.UTC))

		sess := &fakeDBSession{
			lockAcquire: true,
			invalids:    []invalidIndex{{schema: "public", name: "kine_idx_ccnew"}},
			statsQueue: []kineStats{
				{head: 60000, compactRev: 1000, rows: 5000, heapBytes: 50 << 20, indexBytes: 10 << 20},
			},
		}
		chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sess, nil }

		if res := probetest.Drive(t, t.Context(), d, chk); res.Infra != nil {
			t.Fatalf("dry-run sweep returned infra err: %+v", res)
		}
		if len(sess.chunks) != 0 || len(sess.vacuumed) != 0 || len(sess.dropped) != 0 || len(sess.reindexed) != 0 {
			t.Fatalf("dry-run executed SQL writes: chunks=%d vacuum=%d dropped=%d reindex=%d",
				len(sess.chunks), len(sess.vacuumed), len(sess.dropped), len(sess.reindexed))
		}
		if !chk.lastReindexAt[key].IsZero() {
			t.Fatalf("dry-run stamped lastReindexAt: %v", chk.lastReindexAt[key])
		}
	})

	t.Run("maintenance hold defers SQL writes and allows execution once cleared", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", key+"?window=01:00-02:00")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_RETAINED_MAX", "1000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_WATCH_TAIL", "100")

		cordonedNode := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "w1"},
			Spec:       corev1.NodeSpec{Unschedulable: true},
		}
		cs := fake.NewSimpleClientset(cnpgSecret(ns, cluster+"-app", ""), cordonedNode)
		d := probetest.NewDeps(cs, testutil.NewDynamicClient())
		chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)
		probetest.FreezeNow(d, time.Date(2026, 12, 4, 1, 15, 0, 0, time.UTC))

		sess := &fakeDBSession{
			lockAcquire: true,
			statsQueue: []kineStats{
				{head: 60000, compactRev: 1000, rows: 5000, heapBytes: 50 << 20, indexBytes: 10 << 20},
			},
		}
		chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sess, nil }

		if res := probetest.Drive(t, t.Context(), d, chk); res.Infra != nil {
			t.Fatalf("held sweep returned infra err: %+v", res)
		}
		if len(sess.chunks) != 0 || len(sess.reindexed) != 0 {
			t.Fatalf("maintenance hold failed to block SQL writes: chunks=%d reindexed=%d",
				len(sess.chunks), len(sess.reindexed))
		}

		// Clear maintenance hold and re-drive: both compaction and reindex must proceed.
		n := cordonedNode.DeepCopy()
		n.Spec.Unschedulable = false
		if _, err := cs.CoreV1().Nodes().Update(t.Context(), n, metav1.UpdateOptions{}); err != nil {
			t.Fatalf("uncordon node: %v", err)
		}
		sess.statsQueue = []kineStats{
			{head: 60000, compactRev: 1000, rows: 5000, heapBytes: 50 << 20, indexBytes: 10 << 20},
			{head: 60000, compactRev: 1000, rows: 5000, heapBytes: 50 << 20, indexBytes: 10 << 20},
		}
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
			t.Fatalf("post-maintenance sweep failed: %+v", res)
		}
		if len(sess.chunks) == 0 || len(sess.reindexed) != 1 {
			t.Fatalf("expected compaction + reindex after hold cleared, got chunks=%d reindexed=%d",
				len(sess.chunks), len(sess.reindexed))
		}
	})

	t.Run("lock-busy skip refunds fleet heal budget grant", func(t *testing.T) {
		heal.ConfigureBudget(1, time.Hour)
		t.Cleanup(func() { heal.ConfigureBudget(0, 0) })

		t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", key+"?window=off")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_RETAINED_MAX", "1000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_WATCH_TAIL", "100")

		d := probetest.NewDeps(fake.NewSimpleClientset(cnpgSecret(ns, cluster+"-app", "")), testutil.NewDynamicClient())
		chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)
		now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
		probetest.FreezeNow(d, now)

		sess := &fakeDBSession{
			lockAcquire: false,
			statsQueue:  []kineStats{{head: 60000, compactRev: 1000, rows: 5000}},
		}
		chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sess, nil }

		if res := probetest.Drive(t, t.Context(), d, chk); res.Infra != nil {
			t.Fatalf("lock-busy sweep failed: %+v", res)
		}
		// Grant was refunded cleanly because TryAdvisoryLock returned false.
		proceed, unverifiable := chk.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "other", Now: now})
		if unverifiable || !proceed {
			t.Fatalf("budget grant not refunded after advisory lock busy skip (proceed=%v unverifiable=%v)", proceed, unverifiable)
		}
	})
}

func TestBuildPGXConfigSpecialCredentialChars(t *testing.T) {
	cfg := dbConnConfig{
		Host:     "cnpg-kine-rw.db.svc.cluster.local",
		Port:     "5432",
		User:     "svc:admin+user@corp",
		Password: "p:w+d/d?=#&% space!",
		Database: "kine",
		SSLMode:  "disable",
	}
	pcfg, err := buildPGXConfig(cfg)
	if err != nil {
		t.Fatalf("buildPGXConfig failed: %v", err)
	}
	if pcfg.User != cfg.User {
		t.Fatalf("parsed User = %q, want %q (plus/special chars must not turn into spaces)", pcfg.User, cfg.User)
	}
	if pcfg.Password != cfg.Password {
		t.Fatalf("parsed Password = %q, want %q", pcfg.Password, cfg.Password)
	}
	if pcfg.Database != cfg.Database {
		t.Fatalf("parsed Database = %q, want %q", pcfg.Database, cfg.Database)
	}
}

func TestKineCNPGMaintM10M11Fixes(t *testing.T) {
	const ns = "kmc-cicd"
	const cluster = "cnpg-kine-cicd"
	key := ns + "/" + cluster
	testutil.CleanupMetric(t, kineCNPGCompactionRunsTotal, key, "ok")
	testutil.CleanupMetric(t, kineCNPGReindexRunsTotal, key, "ok")

	t.Run("M10 allows sub-second NODE_AUTOMATION_KINE_CNPG_CHUNK_PAUSE", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", "")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_CHUNK_PAUSE", "250ms")
		d := probetest.NewDeps(fake.NewSimpleClientset(), testutil.NewDynamicClient())
		chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)
		if chk.chunkPause != 250*time.Millisecond {
			t.Fatalf("chunkPause = %v, want 250ms", chk.chunkPause)
		}
	})

	t.Run("M11 records 0-row history cleanup cooldown and re-arms on compactRev advance", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", key+"?window=off")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_RETAINED_MAX", "100000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_ROWS_MAX", "10000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_WATCH_TAIL", "10000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_CHUNK_REVS", "50000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_MAX_CHUNKS", "10")

		d := probetest.NewDeps(fake.NewSimpleClientset(cnpgSecret(ns, cluster+"-app", "")), testutil.NewDynamicClient())
		chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)
		chk.pauseSleepFn = func(context.Context, time.Duration) error { return nil }
		now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
		probetest.FreezeNow(d, now)

		sess := &fakeDBSession{
			lockAcquire:  true,
			chunkDeleted: 0,
			statsQueue: []kineStats{
				{head: 50000, compactRev: 45000, rows: 50000, minID: 10000},
				{head: 50000, compactRev: 45000, rows: 50000, minID: 10000},
			},
		}
		chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sess, nil }

		// Sweep 1: walks [10000..45000], deletes 0 rows -> sets cooldown, skips VACUUM.
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
			t.Fatalf("sweep 1 failed: %+v", res)
		}
		if len(sess.chunks) != 1 || len(sess.vacuumed) != 0 {
			t.Fatalf("sweep 1 expected 1 chunk + 0 vacuum on 0-row pass, got chunks=%d vac=%d", len(sess.chunks), len(sess.vacuumed))
		}

		// Sweep 2 (+5m, same compactRev): cooled down -> 0 chunks!
		probetest.FreezeNow(d, now.Add(5*time.Minute))
		sess.statsIdx = 0
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
			t.Fatalf("sweep 2 failed: %+v", res)
		}
		if len(sess.chunks) != 1 {
			t.Fatalf("expected 0-row pass cooldown to skip sweep 2 rescan, got total chunks=%d", len(sess.chunks))
		}

		// Sweep 3 (compactRev advances): re-arms and scans new range.
		probetest.FreezeNow(d, now.Add(10*time.Minute))
		sess.statsQueue = []kineStats{
			{head: 55000, compactRev: 50000, rows: 50000, minID: 10000},
			{head: 55000, compactRev: 50000, rows: 50000, minID: 10000},
		}
		sess.statsIdx = 0
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
			t.Fatalf("sweep 3 failed: %+v", res)
		}
		if len(sess.chunks) != 2 {
			t.Fatalf("expected advanced compactRev to scan again, got total chunks=%d", len(sess.chunks))
		}
	})

	t.Run("M11 skips reindex when remaining ctx deadline is below maintQueryTimeout", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", key+"?window=01:00-02:00")
		d := probetest.NewDeps(fake.NewSimpleClientset(cnpgSecret(ns, cluster+"-app", "")), testutil.NewDynamicClient())
		chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)
		probetest.FreezeNow(d, time.Date(2026, 12, 4, 1, 15, 0, 0, time.UTC))

		sess := &fakeDBSession{
			lockAcquire: true,
			statsQueue:  []kineStats{{head: 5000, compactRev: 4000, rows: 500, heapBytes: 50 << 20, indexBytes: 10 << 20}},
		}
		chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sess, nil }

		shortCtx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
		defer cancel()
		if res := probetest.Drive(t, shortCtx, d, chk); !res.Pass || res.Infra != nil {
			t.Fatalf("short-deadline sweep failed: %+v", res)
		}
		if len(sess.reindexed) != 0 {
			t.Fatalf("reindex must skip when remaining deadline < maintQueryTimeout, got %v", sess.reindexed)
		}
	})
}

func TestKineCNPGMaintH5CooldownAndZeroDeleteSkipsVacuum(t *testing.T) {
	const ns = "kmc-cicd"
	const cluster = "cnpg-kine-cicd"
	key := ns + "/" + cluster
	testutil.CleanupMetric(t, kineCNPGCompactionRunsTotal, key, "ok")

	t.Run("H5 allowSQLMaint enforces c.Heals cooldown across consecutive sweeps", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", key+"?window=off")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_RETAINED_MAX", "1000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_WATCH_TAIL", "100")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_CHUNK_REVS", "50000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_MAX_CHUNKS", "10")

		d := probetest.NewDeps(fake.NewSimpleClientset(cnpgSecret(ns, cluster+"-app", "")), testutil.NewDynamicClient())
		chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)
		chk.pauseSleepFn = func(context.Context, time.Duration) error { return nil }
		now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
		probetest.FreezeNow(d, now)

		sess := &fakeDBSession{
			lockAcquire:  true,
			chunkDeleted: 500,
			statsQueue: []kineStats{
				{head: 20000, compactRev: 1000, rows: 5000, minID: 1},
				{head: 20000, compactRev: 1000, rows: 5000, minID: 1},
			},
		}
		chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sess, nil }

		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
			t.Fatalf("sweep 1 failed: %+v", res)
		}
		if len(sess.chunks) != 1 || len(sess.vacuumed) != 1 {
			t.Fatalf("sweep 1 expected 1 chunk + 1 vacuum, got chunks=%d vac=%d", len(sess.chunks), len(sess.vacuumed))
		}

		// Sweep 2 at +5m (even if horizon grows again): cooled down via c.Heals -> 0 chunks, 0 vacuum!
		probetest.FreezeNow(d, now.Add(5*time.Minute))
		sess.statsQueue = []kineStats{
			{head: 25000, compactRev: 1000, rows: 5000, minID: 1},
			{head: 25000, compactRev: 1000, rows: 5000, minID: 1},
		}
		sess.statsIdx = 0
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
			t.Fatalf("sweep 2 failed: %+v", res)
		}
		if len(sess.chunks) != 1 || len(sess.vacuumed) != 1 {
			t.Fatalf("expected c.Heals cooldown to block sweep 2 at +5m, got chunks=%d vac=%d", len(sess.chunks), len(sess.vacuumed))
		}
	})

	t.Run("H5 skips VacuumAnalyze when totalDeleted==0 on horizon and capped below-horizon passes", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", key+"?window=off")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_RETAINED_MAX", "1000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_ROWS_MAX", "10000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_WATCH_TAIL", "100")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_CHUNK_REVS", "20000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_MAX_CHUNKS", "1")

		d := probetest.NewDeps(fake.NewSimpleClientset(cnpgSecret(ns, cluster+"-app", "")), testutil.NewDynamicClient())
		chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)
		chk.pauseSleepFn = func(context.Context, time.Duration) error { return nil }
		now := time.Date(2026, 12, 6, 11, 0, 0, 0, time.UTC)
		probetest.FreezeNow(d, now)

		// 1) Horizon compaction (advanceMarker=true) with 0 deleted rows -> must NOT run VACUUM (ANALYZE).
		sessHorizon := &fakeDBSession{
			lockAcquire:  true,
			chunkDeleted: 0,
			statsQueue: []kineStats{
				{head: 5000, compactRev: 1000, rows: 5000, minID: 1},
				{head: 5000, compactRev: 1000, rows: 5000, minID: 1},
			},
		}
		chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sessHorizon, nil }
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
			t.Fatalf("horizon 0-row sweep failed: %+v", res)
		}
		if len(sessHorizon.chunks) != 1 || len(sessHorizon.vacuumed) != 0 {
			t.Fatalf("horizon 0-row pass must skip VACUUM (ANALYZE), got chunks=%d vac=%d",
				len(sessHorizon.chunks), len(sessHorizon.vacuumed))
		}

		// 2) Capped below-horizon sweep (curLo < target, 0 rows deleted) -> must NOT run VACUUM (ANALYZE).
		probetest.FreezeNow(d, now.Add(15*time.Minute))
		sessCapped := &fakeDBSession{
			lockAcquire:  true,
			chunkDeleted: 0,
			statsQueue: []kineStats{
				{head: 95000, compactRev: 94500, rows: 500000, minID: 1},
				{head: 95000, compactRev: 94500, rows: 500000, minID: 1},
			},
		}
		chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sessCapped, nil }
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
			t.Fatalf("capped below-horizon 0-row sweep failed: %+v", res)
		}
		if len(sessCapped.chunks) != 1 || len(sessCapped.vacuumed) != 0 {
			t.Fatalf("capped 0-row pass must skip VACUUM (ANALYZE), got chunks=%d vac=%d",
				len(sessCapped.chunks), len(sessCapped.vacuumed))
		}
	})

	t.Run("H5 isolated c.Policy dry-run suppresses SQL writes without WithPolicy on ctx", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", key+"?window=01:00-02:00")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_RETAINED_MAX", "1000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_WATCH_TAIL", "100")

		d := probetest.NewDeps(fake.NewSimpleClientset(cnpgSecret(ns, cluster+"-app", "")), testutil.NewDynamicClient())
		pol := heal.NewPolicy()
		pol.ConfigureDryRun(true, nil)
		d.Policy = pol
		chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)
		probetest.FreezeNow(d, time.Date(2026, 12, 6, 1, 15, 0, 0, time.UTC))

		sess := &fakeDBSession{
			lockAcquire: true,
			invalids:    []invalidIndex{{schema: "public", name: "kine_idx_ccnew"}},
			statsQueue: []kineStats{
				{head: 60000, compactRev: 1000, rows: 5000, heapBytes: 50 << 20, indexBytes: 10 << 20},
			},
		}
		chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sess, nil }

		if res := probetest.Drive(t, t.Context(), d, chk); res.Infra != nil {
			t.Fatalf("isolated policy dry-run sweep returned infra err: %+v", res)
		}
		if len(sess.chunks) != 0 || len(sess.vacuumed) != 0 || len(sess.dropped) != 0 || len(sess.reindexed) != 0 {
			t.Fatalf("H5: isolated c.Policy dry-run executed SQL writes: chunks=%d vac=%d drop=%d reindex=%d",
				len(sess.chunks), len(sess.vacuumed), len(sess.dropped), len(sess.reindexed))
		}
	})

	t.Run("H5 pre-write TryAdvisoryLock and ReadKineStats errors refund fleet budget grant", func(t *testing.T) {
		testutil.CleanupMetric(t, kineCNPGCompactionRunsTotal, key, "error")
		testutil.CleanupMetric(t, kineCNPGReindexRunsTotal, key, "error")

		for _, tc := range []struct {
			name string
			sess *fakeDBSession
			win  string
		}{
			{
				name: "compaction TryAdvisoryLock error",
				win:  "?window=off",
				sess: &fakeDBSession{
					failLock:   errors.New("lock err"),
					statsQueue: []kineStats{{head: 60000, compactRev: 1000, rows: 5000}},
				},
			},
			{
				name: "compaction ReadKineStats under lock error",
				win:  "?window=off",
				sess: &fakeDBSession{
					lockAcquire: true,
					statsQueue:  []kineStats{{head: 60000, compactRev: 1000, rows: 5000}},
				},
			},
			{
				name: "reindex TryAdvisoryLock error",
				win:  "?window=01:00-02:00",
				sess: &fakeDBSession{
					failLock:   errors.New("reindex lock err"),
					statsQueue: []kineStats{{head: 5000, compactRev: 4000, rows: 500}},
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", key+tc.win)
				t.Setenv("NODE_AUTOMATION_KINE_CNPG_RETAINED_MAX", "1000")
				t.Setenv("NODE_AUTOMATION_KINE_CNPG_WATCH_TAIL", "100")

				d := probetest.NewDeps(fake.NewSimpleClientset(cnpgSecret(ns, cluster+"-app", "")), testutil.NewDynamicClient())
				pol := heal.NewPolicy()
				pol.ConfigureBudget(1, time.Hour)
				d.Policy = pol
				chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)
				now := time.Date(2026, 12, 6, 1, 15, 0, 0, time.UTC)
				probetest.FreezeNow(d, now)

				if tc.name == "compaction ReadKineStats under lock error" {
					call := 0
					chk.opener = func(context.Context, dbConnConfig) (dbSession, error) {
						call++
						return &wrappedFailSecondStatsSession{fakeDBSession: tc.sess, failOnCall: 2}, nil
					}
				} else {
					chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return tc.sess, nil }
				}

				res := probetest.Drive(t, t.Context(), d, chk)
				if res.Infra == nil {
					t.Fatalf("%s expected Infra error, got %+v", tc.name, res)
				}
				if proceed, _ := chk.HealAllowed(t.Context(), logr.Discard(), heal.GateOpts{Key: "verify-refund", Now: now}); !proceed {
					t.Fatalf("H5: budget grant was NOT refunded on %s", tc.name)
				}
			})
		}
	})

	t.Run("H5 capped compaction pass stamps c.Heals and runReindex enforces c.Heals cooldown", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", key+"?window=01:00-02:00")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_RETAINED_MAX", "100000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_ROWS_MAX", "10000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_WATCH_TAIL", "10000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_CHUNK_REVS", "20000")
		t.Setenv("NODE_AUTOMATION_KINE_CNPG_MAX_CHUNKS", "1")

		d := probetest.NewDeps(fake.NewSimpleClientset(cnpgSecret(ns, cluster+"-app", "")), testutil.NewDynamicClient())
		chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)
		chk.pauseSleepFn = func(context.Context, time.Duration) error { return nil }
		now := time.Date(2026, 12, 6, 1, 15, 0, 0, time.UTC)
		probetest.FreezeNow(d, now)

		sess := &fakeDBSession{
			lockAcquire:  true,
			chunkDeleted: 250,
			statsQueue: []kineStats{
				{head: 95000, compactRev: 90000, rows: 50000, minID: 1, heapBytes: 50 << 20, indexBytes: 10 << 20},
				{head: 95000, compactRev: 90000, rows: 50000, minID: 1, heapBytes: 50 << 20, indexBytes: 10 << 20},
			},
		}
		chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sess, nil }

		// Sweep 1: capped compaction [1..20001] (curLo < target=90000) + VacuumAnalyze + Reindex.
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
			t.Fatalf("sweep 1 failed: %+v", res)
		}
		if len(sess.chunks) != 1 || len(sess.vacuumed) != 1 || len(sess.reindexed) != 1 {
			t.Fatalf("sweep 1 expected 1 chunk, 1 vacuum, 1 reindex; got chunks=%d vac=%d reindex=%d",
				len(sess.chunks), len(sess.vacuumed), len(sess.reindexed))
		}

		// Sweep 2 (+5m): both capped compaction (c.Heals stamped) and reindex (c.Heals stamped) must cool down!
		probetest.FreezeNow(d, now.Add(5*time.Minute))
		sess.statsIdx = 0
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
			t.Fatalf("sweep 2 failed: %+v", res)
		}
		if len(sess.chunks) != 1 || len(sess.vacuumed) != 1 || len(sess.reindexed) != 1 {
			t.Fatalf("H5: capped compaction and reindex must enforce c.Heals cooldown at +5m, got chunks=%d vac=%d reindex=%d",
				len(sess.chunks), len(sess.vacuumed), len(sess.reindexed))
		}
	})
}

type wrappedFailSecondStatsSession struct {
	*fakeDBSession
	calls      int
	failOnCall int
}

func (w *wrappedFailSecondStatsSession) ReadKineStats(ctx context.Context, table string) (kineStats, error) {
	w.calls++
	if w.calls == w.failOnCall {
		return kineStats{}, errors.New("re-read stats error")
	}
	return w.fakeDBSession.ReadKineStats(ctx, table)
}

func TestKineCNPGMaintRaisedDefaultThresholds(t *testing.T) {
	const ns, cluster = "cnpg-kine", "kmc-defaults"
	const key = ns + "/" + cluster
	testutil.CleanupMetric(t, kineCNPGCompactionRunsTotal, key, "ok")

	t.Setenv("NODE_AUTOMATION_KINE_CNPG_TARGETS", key+"?window=off")

	d := probetest.NewDeps(fake.NewSimpleClientset(cnpgSecret(ns, cluster+"-app", "")), testutil.NewDynamicClient())
	chk := NewKineCNPGMaintCheck(d).(*KineCNPGMaintCheck)
	if chk.retainedMax != 150000 {
		t.Fatalf("default retainedMax = %d, want 150000", chk.retainedMax)
	}
	if chk.watchTail != 30000 {
		t.Fatalf("default watchTail = %d, want 30000", chk.watchTail)
	}
	chk.pauseSleepFn = func(context.Context, time.Duration) error { return nil }
	probetest.FreezeNow(d, time.Date(2026, 12, 6, 3, 0, 0, 0, time.UTC))

	// Horizon 125000 (> old 100000 default, <= new 150000 default) must NOT trigger emergency compaction.
	sessCalm := &fakeDBSession{
		lockAcquire: true,
		statsQueue: []kineStats{
			{head: 200000, compactRev: 75000, rows: 120000, minID: 75000},
		},
	}
	chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sessCalm, nil }
	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("125k horizon unexpectedly failed under 150k default: %+v", res)
	}
	if len(sessCalm.chunks) != 0 {
		t.Fatalf("expected 0 emergency compaction chunks for 125k horizon <= 150k, got %+v", sessCalm.chunks)
	}

	// Horizon 160000 (> 150000) compacts up to head - 30000 (defaultWatchTail = 30000).
	sessCompact := &fakeDBSession{
		lockAcquire:  true,
		chunkDeleted: 500,
		statsQueue: []kineStats{
			{head: 200000, compactRev: 40000, rows: 150000, minID: 40000},
			{head: 200000, compactRev: 40000, rows: 150000, minID: 40000},
		},
	}
	chk.opener = func(context.Context, dbConnConfig) (dbSession, error) { return sessCompact, nil }
	if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass || res.Infra != nil {
		t.Fatalf("160k horizon sweep failed: %+v", res)
	}
	if len(sessCompact.chunks) == 0 || sessCompact.chunks[len(sessCompact.chunks)-1].hi != 170000 {
		t.Fatalf("compaction upper bound = %+v, want final chunk hi=170000 (preserving 30000 watch tail)", sessCompact.chunks)
	}
}

type kineWarnCaptureSink struct {
	mu   sync.Mutex
	msgs []string
}

func (s *kineWarnCaptureSink) Init(logr.RuntimeInfo) {}
func (s *kineWarnCaptureSink) Enabled(int) bool      { return true }
func (s *kineWarnCaptureSink) Info(_ int, msg string, _ ...any) {
	s.mu.Lock()
	s.msgs = append(s.msgs, msg)
	s.mu.Unlock()
}
func (s *kineWarnCaptureSink) Error(_ error, msg string, _ ...any) {
	s.mu.Lock()
	s.msgs = append(s.msgs, msg)
	s.mu.Unlock()
}
func (s *kineWarnCaptureSink) WithValues(...any) logr.LogSink { return s }
func (s *kineWarnCaptureSink) WithName(string) logr.LogSink   { return s }

func TestBuildPGXConfigDirectFieldsRedactionAndUnverifiedTLSWarning(t *testing.T) {
	const (
		secretUser = "kine_secret_user"
		secretPass = "p@ss:w?rd#100%&secret!"
	)

	// 1. Direct ConnConfig field population handles URL-special characters verbatim
	// without embedding credentials in a DSN string.
	sink := &kineWarnCaptureSink{}
	pcfg, err := buildPGXConfigWithLog(logr.New(sink), dbConnConfig{
		Host:     "cnpg-kine-rw.kmc.svc",
		Port:     "5433",
		User:     secretUser,
		Password: secretPass,
		Database: "kine_db",
		SSLMode:  "require",
	})
	if err != nil {
		t.Fatalf("buildPGXConfigWithLog: %v", err)
	}
	if pcfg.Host != "cnpg-kine-rw.kmc.svc" || pcfg.Port != 5433 ||
		pcfg.User != secretUser || pcfg.Password != secretPass || pcfg.Database != "kine_db" {
		t.Fatalf("unexpected direct ConnConfig fields: host=%q port=%d user=%q pass=%q db=%q",
			pcfg.Host, pcfg.Port, pcfg.User, pcfg.Password, pcfg.Database)
	}
	// sslmode=require without ca.crt must emit a clear warning.
	warned := false
	for _, m := range sink.msgs {
		if strings.Contains(m, "sslmode=require without ca.crt") {
			warned = true
		}
	}
	if !warned {
		t.Fatalf("expected unverified TLS warning for sslmode=require without ca.crt, got logs=%v", sink.msgs)
	}

	// 2. Parse errors (invalid sslmode / invalid port) must NEVER echo user or password.
	for _, tc := range []struct {
		name string
		cfg  dbConnConfig
	}{
		{
			name: "invalid sslmode",
			cfg: dbConnConfig{
				Host: "cnpg-kine-rw.kmc.svc", Port: "5432",
				User: secretUser, Password: secretPass, Database: "kine",
				SSLMode: "totally-invalid-mode",
			},
		},
		{
			name: "invalid port",
			cfg: dbConnConfig{
				Host: "cnpg-kine-rw.kmc.svc", Port: "not-a-port",
				User: secretUser, Password: secretPass, Database: "kine",
				SSLMode: "require",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := buildPGXConfigWithLog(logr.Discard(), tc.cfg)
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			msg := err.Error()
			if strings.Contains(msg, secretUser) || strings.Contains(msg, secretPass) {
				t.Fatalf("credentials leaked in error message: %q", msg)
			}
		})
	}
}
