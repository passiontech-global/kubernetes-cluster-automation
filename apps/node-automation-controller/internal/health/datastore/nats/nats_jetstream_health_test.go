// nats_jetstream_health_test.go — coverage for the
// nats-jetstream-health check (nats-jetstream-health): the Prometheus wedge
// signals (jetstream disabled, meta leaderless, consumer ack-floor),
// the log-marker persistence window, the quorum-safe bounce, and the
// no-NATS / no-Prometheus postures.
package nats

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/probefw"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// natsSTS builds a StatefulSet carrying the canonical helm label the
// discovery step matches on.
func natsSTS(ns, name string) *appsv1.StatefulSet {
	return natsSTSScaled(ns, name, 3)
}

func natsSTSScaled(ns, name string, replicas int32) *appsv1.StatefulSet {
	return &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns, Name: name,
			Labels: map[string]string{"app.kubernetes.io/name": "nats"},
		},
		Spec: appsv1.StatefulSetSpec{Replicas: ptr.To(replicas)},
	}
}

// natsMemberPod builds a member pod of the named StatefulSet — the
// canonical label plus a controller owner ref, so the per-cluster
// quorum census groups it correctly.
func natsMemberPod(ns, stsName, name string, ready bool) *corev1.Pod {
	pod := probetest.PodWithPhase(ns, name, corev1.PodRunning, ready, time.Hour)
	pod.Labels = map[string]string{"app.kubernetes.io/name": "nats"}
	pod.OwnerReferences = []metav1.OwnerReference{{
		APIVersion: "apps/v1", Kind: "StatefulSet", Name: stsName,
		UID: types.UID("sts-" + stsName), Controller: ptr.To(true)}}
	return pod
}

// natsProber wires the prom endpoint + client into the test prober.
func natsProber(cs *fake.Clientset, srv *httptest.Server) *probefw.Deps {
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	return p
}

// natsFixture is the standard 3-member cluster every wedge test
// starts from.
func natsFixture() []runtime.Object {
	return []runtime.Object{
		natsSTS("mq", "nats"),
		natsMemberPod("mq", "nats", "nats-0", true),
		natsMemberPod("mq", "nats", "nats-1", true),
		natsMemberPod("mq", "nats", "nats-2", true),
	}
}

// No NATS StatefulSets on the cluster — absence is tolerated, the
// check passes and never pays the pods List.
func TestNatsJetstreamNoNatsPasses(t *testing.T) {
	p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
	if res := NewNatsJetstreamHealthCheck(p).(*natsJetstreamHealthCheck).
		Run(t.Context()); !res.Pass {
		t.Fatalf("no nats statefulsets must pass: %+v", res)
	}
}

// Healthy cluster, Prometheus quiet — clean pass.
func TestNatsJetstreamHealthyPasses(t *testing.T) {
	srv, _ := probetest.PromTestServer(t,
		func(string) []probetest.PromTestSample { return nil })
	cs := fake.NewSimpleClientset(natsFixture()...)
	p := natsProber(cs, srv)
	if res := NewNatsJetstreamHealthCheck(p).(*natsJetstreamHealthCheck).
		Run(t.Context()); !res.Pass {
		t.Fatalf("healthy jetstream must pass: %+v", res)
	}
}

// A member running with JetStream disabled emits immediately (the
// metric IS the state), but the bounce waits out the 10m
// persistence window — then fires with 2 other Ready members.
func TestNatsJetstreamDisabledEmitsThenHeals(t *testing.T) {
	base := time.Now()
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "jetstream_disabled") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "mq", "pod": "nats-0"},
				Value:  1}}
		}
		return nil
	})
	cs := fake.NewSimpleClientset(natsFixture()...)
	p := natsProber(cs, srv)
	probetest.FreezeNow(p, base)

	check := NewNatsJetstreamHealthCheck(p).(*natsJetstreamHealthCheck)
	res := probetest.Drive(t, t.Context(), check.Deps, check)
	if res.Pass {
		t.Fatal("jetstream_disabled member must FAIL the check")
	}
	m := probetest.FindMetric(t, "node_automation_nats_jetstream_unhealthy",
		map[string]string{"namespace": "mq", "pod": "nats-0",
			"reason": "jetstream_disabled"})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatal("jetstream_disabled gauge must emit immediately")
	}
	if _, err := cs.CoreV1().Pods("mq").
		Get(t.Context(), "nats-0", metav1.GetOptions{}); err != nil {
		t.Fatal("the bounce must wait out the persistence window")
	}

	probetest.FreezeNow(p, base.Add(11*time.Minute))
	res = probetest.Drive(t, t.Context(), check.Deps, check)
	if res.Pass {
		t.Fatal("persisted jetstream_disabled must keep failing")
	}
	if _, err := cs.CoreV1().Pods("mq").
		Get(t.Context(), "nats-0", metav1.GetOptions{}); err == nil {
		t.Fatal("wedged member must be deleted with quorum intact")
	}
	if _, err := cs.CoreV1().Pods("mq").
		Get(t.Context(), "nats-1", metav1.GetOptions{}); err != nil {
		t.Fatalf("healthy members must survive: %v", err)
	}
}

// The heal cooldown keys on the pod's CONTROLLER (kube.PodControllerKey
// — the owning StatefulSet), not the pod name: the STS recreates a
// bounced member and the wedge evidence (the Prom series and the seen
// ledger) outlives the pod, so a fresh pod name must still read as the
// SAME heal target inside the 30m window — a name-keyed stamp never
// matches the replacement and the member bounces again on the very
// next sweep. The >=2 Ready-siblings quorum census is untouched.
func TestNatsJetstreamHealCooldownKeysOnController(t *testing.T) {
	base := time.Now()
	// The wedged member's name follows the pod the sweep actually
	// sees — it changes when the STS recreates the member.
	wedged := "nats-0"
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "jetstream_disabled") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "mq", "pod": wedged},
				Value:  1}}
		}
		return nil
	})
	cs := fake.NewSimpleClientset(natsFixture()...)
	p := natsProber(cs, srv)
	check := NewNatsJetstreamHealthCheck(p).(*natsJetstreamHealthCheck)

	// Arm the 10m window, then sweep past it — nats-0 is bounced.
	probetest.FreezeNow(p, base)
	if res := probetest.Drive(t, t.Context(), check.Deps, check); res.Pass {
		t.Fatal("jetstream_disabled member must FAIL the check")
	}
	probetest.FreezeNow(p, base.Add(11*time.Minute))
	if res := probetest.Drive(t, t.Context(), check.Deps, check); res.Pass {
		t.Fatal("persisted jetstream_disabled must keep failing")
	}
	if _, err := cs.CoreV1().Pods("mq").
		Get(t.Context(), "nats-0", metav1.GetOptions{}); err == nil {
		t.Fatal("wedged member must be bounced with quorum intact")
	}
	if _, ok := check.Heals.Last(probefw.SelfHealKey(
		CheckNameNatsJetstreamHealth, "mq/nats")); !ok {
		t.Fatal("heal stamp must key on the owning StatefulSet, not the pod name")
	}

	// The STS recreates the member — under a fresh name here — and the
	// wedge signature persists on the replacement.
	wedged = "nats-0-reborn"
	reborn := natsMemberPod("mq", "nats", wedged, true)
	if _, err := cs.CoreV1().Pods("mq").
		Create(t.Context(), reborn, metav1.CreateOptions{}); err != nil {
		t.Fatalf("recreate member: %v", err)
	}
	// The replacement inherits the wedge evidence: seed its first-seen
	// entry so the 10m window reads as already lapsed — only the heal
	// cooldown can hold the bounce now (the member is Ready and both
	// siblings are up, so the quorum guard would allow it).
	check.seen.Observe("mq/"+wedged+"/jetstream_disabled",
		base.Add(-time.Hour))

	probetest.FreezeNow(p, base.Add(12*time.Minute))
	if res := probetest.Drive(t, t.Context(), check.Deps, check); res.Pass {
		t.Fatal("wedged replacement must keep the check failing")
	}
	if _, err := cs.CoreV1().Pods("mq").
		Get(t.Context(), wedged, metav1.GetOptions{}); err != nil {
		t.Fatal("controller-keyed cooldown must hold: the recreated member " +
			"must not be bounced again inside the window")
	}
	if _, err := cs.CoreV1().Pods("mq").
		Get(t.Context(), "nats-1", metav1.GetOptions{}); err != nil {
		t.Fatalf("healthy members must survive: %v", err)
	}
}

// A namespace whose meta-group lost its leader flags at namespace
// scope (empty pod label — no single culprit) and never heals a pod.
func TestNatsJetstreamMetaLeaderlessEmits(t *testing.T) {
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, "count by"):
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "mq"}, Value: 3}}
		case strings.Contains(query, "sum by"):
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "mq"}, Value: 0}}
		}
		return nil
	})
	cs := fake.NewSimpleClientset(natsFixture()...)
	p := natsProber(cs, srv)

	res := probetest.Drive(t, t.Context(), p, NewNatsJetstreamHealthCheck(p).(*natsJetstreamHealthCheck))
	if res.Pass {
		t.Fatal("leaderless meta-group must FAIL the check")
	}
	m := probetest.FindMetric(t, "node_automation_nats_jetstream_unhealthy",
		map[string]string{"namespace": "mq", "pod": "",
			"reason": "meta_leaderless"})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatal("meta_leaderless gauge must emit at namespace scope")
	}
	for _, name := range []string{"nats-0", "nats-1", "nats-2"} {
		if _, err := cs.CoreV1().Pods("mq").
			Get(t.Context(), name, metav1.GetOptions{}); err != nil {
			t.Fatalf("leaderless meta-group must not bounce pods: %v", err)
		}
	}
}

// A consumer pinned at its ack-floor stalls every delivery while
// nothing crashes — alert only, no bounce (a restart cannot move a
// consumption stall).
func TestNatsJetstreamAckFloorEmits(t *testing.T) {
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, "num_ack_pending"):
			return []probetest.PromTestSample{{
				Labels: map[string]string{
					"namespace": "mq", "pod": "nats-0",
					"stream_name": "events", "consumer_name": "worker"},
				Value: 5000}}
		case strings.Contains(query, "max_ack_pending"):
			return []probetest.PromTestSample{{
				Labels: map[string]string{
					"namespace": "mq", "pod": "nats-0",
					"stream_name": "events", "consumer_name": "worker"},
				Value: 5000}}
		}
		return nil
	})
	cs := fake.NewSimpleClientset(natsFixture()...)
	p := natsProber(cs, srv)

	res := probetest.Drive(t, t.Context(), p, NewNatsJetstreamHealthCheck(p).(*natsJetstreamHealthCheck))
	if res.Pass {
		t.Fatal("consumer ack-floor stall must FAIL the check")
	}
	m := probetest.FindMetric(t, "node_automation_nats_jetstream_unhealthy",
		map[string]string{"namespace": "mq", "pod": "nats-0",
			"reason": "consumer_ack_floor"})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatal("consumer_ack_floor gauge must emit")
	}
	if _, err := cs.CoreV1().Pods("mq").
		Get(t.Context(), "nats-0", metav1.GetOptions{}); err != nil {
		t.Fatal("ack-floor is a consumption stall — the pod must not be bounced")
	}
}

// The wedged pod's own Ready status must not count toward its
// sibling census — a cluster at 2/3 Ready drops to 1/3 (Raft quorum
// loss) if the gray-failed member is deleted.
func TestNatsJetstreamQuorumGuardSkipsHeal(t *testing.T) {
	base := time.Now()
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "jetstream_disabled") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "mq", "pod": "nats-0"},
				Value:  1}}
		}
		return nil
	})
	objs := natsFixture()
	objs[3] = natsMemberPod("mq", "nats", "nats-2", false) // 2/3 Ready
	cs := fake.NewSimpleClientset(objs...)
	p := natsProber(cs, srv)
	probetest.FreezeNow(p, base)

	check := NewNatsJetstreamHealthCheck(p).(*natsJetstreamHealthCheck)
	_ = probetest.Drive(t, t.Context(), check.Deps, check)
	probetest.FreezeNow(p, base.Add(11*time.Minute))
	res := probetest.Drive(t, t.Context(), check.Deps, check)
	if res.Pass {
		t.Fatal("persisted wedge must still FAIL the check")
	}
	if _, err := cs.CoreV1().Pods("mq").
		Get(t.Context(), "nats-0", metav1.GetOptions{}); err != nil {
		t.Fatal("otherReady=1 — the delete would break Raft quorum")
	}
}

// A wedged member's log marker carries no timestamp — the 10m
// first-seen window IS its persistence clock, so the finding (and
// the bounce) only fire once it lapses. The reactor serves the same
// marker tail to every member, so all three flag: the gauge + the
// first bounced member prove the path.
func TestNatsJetstreamLogMarkerAfterWindow(t *testing.T) {
	base := time.Now()
	cs := fake.NewSimpleClientset(natsFixture()...)
	cs.PrependReactor("get", "pods", testutil.ProbeLogReactor(
		"INFO server started\nERR raft: lost leadership\n", nil))
	p := probetest.NewDeps(cs, probetest.OpDyn()) // no prometheus — the log path stands alone
	probetest.FreezeNow(p, base)

	check := NewNatsJetstreamHealthCheck(p).(*natsJetstreamHealthCheck)
	if res := probetest.Drive(t, t.Context(), check.Deps, check); !res.Pass {
		t.Fatal("a fresh log marker must wait out its window")
	}
	probetest.FreezeNow(p, base.Add(11*time.Minute))
	res := probetest.Drive(t, t.Context(), check.Deps, check)
	if res.Pass {
		t.Fatal("a persisted log marker must FAIL the check")
	}
	m := probetest.FindMetric(t, "node_automation_nats_jetstream_unhealthy",
		map[string]string{"namespace": "mq", "pod": "nats-0",
			"reason": "raft_lost_leadership"})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatal("raft_lost_leadership gauge must emit past the window")
	}
	if _, err := cs.CoreV1().Pods("mq").
		Get(t.Context(), "nats-0", metav1.GetOptions{}); err == nil {
		t.Fatal("persisted wedge with quorum intact must bounce members")
	}
}

// natsLogReason — the marker table is pure, so the match itself is
// testable without a log stream.
func TestNatsLogReason(t *testing.T) {
	for _, tc := range []struct {
		line, want string
	}{
		{"[WRN] JetStream not enabled, cannot start", "jetstream_disabled"},
		{"raft: lost leadership for '$G > _meta_' group", "raft_lost_leadership"},
		{"[WRN] RAFT [abc] - no meta leader", "no_meta_leader"},
		{"server is ready", ""},
	} {
		if got := natsLogReason(tc.line); got != tc.want {
			t.Fatalf("natsLogReason(%q) = %q, want %q", tc.line, got, tc.want)
		}
	}
}

// ---------------------------------------------------------------------------
// stream-leaderless — stream leaderless
// ---------------------------------------------------------------------------

// The stream-leaderless stream markers map to stream_leaderless — pure table,
// no log stream needed.
func TestNatsLogReasonStreamLeaderless(t *testing.T) {
	for _, tc := range []struct{ line, want string }{
		{"[WRN] stream has no leader: events > A", "stream_leaderless"},
		{"[ERR] group has no leader", "stream_leaderless"},
		{"[INF] stream events has leader nats-0", ""},
	} {
		if got := natsLogReason(tc.line); got != tc.want {
			t.Fatalf("natsLogReason(%q) = %q, want %q", tc.line, got, tc.want)
		}
	}
}

// Healthy R=3 replicated streams: 1 leader (=1) and 2 followers (=0)
// per stream must pass cleanly with zero stream_leaderless gauges and
// zero pod bounces.
func TestNatsJetstreamStreamLeaderlessHealthyReplicatedPasses(t *testing.T) {
	testutil.CleanupMetric(t, natsJetstreamUnhealthyGauge, "mq", "", "stream_leaderless")
	for _, pod := range []string{"nats-0", "nats-1", "nats-2"} {
		testutil.CleanupMetric(t, natsJetstreamUnhealthyGauge, "mq", pod, "stream_leaderless")
	}
	base := time.Now()
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "stream_leader") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"namespace": "mq", "pod": "nats-0", "stream_name": "events"}, Value: 1},
				{Labels: map[string]string{"namespace": "mq", "pod": "nats-1", "stream_name": "events"}, Value: 0},
				{Labels: map[string]string{"namespace": "mq", "pod": "nats-2", "stream_name": "events"}, Value: 0},
				{Labels: map[string]string{"namespace": "mq", "pod": "nats-0", "stream": "orders"}, Value: 0},
				{Labels: map[string]string{"namespace": "mq", "pod": "nats-1", "stream": "orders"}, Value: 1},
				{Labels: map[string]string{"namespace": "mq", "pod": "nats-2", "stream": "orders"}, Value: 0},
			}
		}
		return nil
	})
	cs := fake.NewSimpleClientset(natsFixture()...)
	p := natsProber(cs, srv)
	probetest.FreezeNow(p, base)

	check := NewNatsJetstreamHealthCheck(p).(*natsJetstreamHealthCheck)
	if res := probetest.Drive(t, t.Context(), check.Deps, check); !res.Pass {
		t.Fatalf("healthy R=3 replicated streams must pass: %+v", res)
	}
	probetest.FreezeNow(p, base.Add(11*time.Minute))
	if res := probetest.Drive(t, t.Context(), check.Deps, check); !res.Pass {
		t.Fatalf("healthy R=3 replicated streams must pass after 11m: %+v", res)
	}
	if m := probetest.FindMetric(t, "node_automation_nats_jetstream_unhealthy",
		map[string]string{"namespace": "mq", "pod": "", "reason": "stream_leaderless"}); m != nil && m.GetGauge().GetValue() != 0 {
		t.Fatalf("unexpected namespace stream_leaderless gauge = %v", m.GetGauge().GetValue())
	}
	for _, name := range []string{"nats-0", "nats-1", "nats-2"} {
		if m := probetest.FindMetric(t, "node_automation_nats_jetstream_unhealthy",
			map[string]string{"namespace": "mq", "pod": name, "reason": "stream_leaderless"}); m != nil && m.GetGauge().GetValue() != 0 {
			t.Fatalf("healthy follower %s emitted stream_leaderless gauge", name)
		}
		if _, err := cs.CoreV1().Pods("mq").Get(t.Context(), name, metav1.GetOptions{}); err != nil {
			t.Fatalf("healthy member %s bounced: %v", name, err)
		}
	}
}

// Multi-stream partial leader loss: events has a leader (1,0,0) while
// orders has all replicas at 0 (0,0,0). Emits namespace-scoped
// stream_leaderless (pod="") without emitting per-pod gauges or
// bouncing any member. Also covers stream_name/stream/nats_stream_name
// label variants.
func TestNatsJetstreamStreamLeaderlessAllZeroEmitsNamespaceScope(t *testing.T) {
	testutil.CleanupMetric(t, natsJetstreamUnhealthyGauge, "mq", "", "stream_leaderless")
	for _, pod := range []string{"nats-0", "nats-1", "nats-2"} {
		testutil.CleanupMetric(t, natsJetstreamUnhealthyGauge, "mq", pod, "stream_leaderless")
	}
	base := time.Now()
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "stream_leader") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"namespace": "mq", "pod": "nats-0", "stream_name": "events"}, Value: 1},
				{Labels: map[string]string{"namespace": "mq", "pod": "nats-1", "stream_name": "events"}, Value: 0},
				{Labels: map[string]string{"namespace": "mq", "pod": "nats-2", "stream_name": "events"}, Value: 0},
				{Labels: map[string]string{"namespace": "mq", "pod": "nats-0", "nats_stream_name": "orders"}, Value: 0},
				{Labels: map[string]string{"namespace": "mq", "pod": "nats-1", "nats_stream_name": "orders"}, Value: 0},
				{Labels: map[string]string{"namespace": "mq", "pod": "nats-2", "nats_stream_name": "orders"}, Value: 0},
			}
		}
		return nil
	})
	cs := fake.NewSimpleClientset(natsFixture()...)
	p := natsProber(cs, srv)
	probetest.FreezeNow(p, base)

	check := NewNatsJetstreamHealthCheck(p).(*natsJetstreamHealthCheck)
	res := probetest.Drive(t, t.Context(), check.Deps, check)
	if res.Pass {
		t.Fatal("all-zero stream leader loss must FAIL the check")
	}
	if !strings.Contains(res.Why, "orders") || strings.Contains(res.Why, "events") {
		t.Fatalf("expected only leaderless stream 'orders' in Why, got %q", res.Why)
	}
	m := probetest.FindMetric(t, "node_automation_nats_jetstream_unhealthy",
		map[string]string{"namespace": "mq", "pod": "", "reason": "stream_leaderless"})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatal("stream_leaderless gauge must emit at namespace scope (pod=\"\")")
	}
	probetest.FreezeNow(p, base.Add(11*time.Minute))
	res = probetest.Drive(t, t.Context(), check.Deps, check)
	if res.Pass {
		t.Fatal("persisted all-zero stream must still FAIL")
	}
	for _, name := range []string{"nats-0", "nats-1", "nats-2"} {
		if m := probetest.FindMetric(t, "node_automation_nats_jetstream_unhealthy",
			map[string]string{"namespace": "mq", "pod": name, "reason": "stream_leaderless"}); m != nil && m.GetGauge().GetValue() != 0 {
			t.Fatalf("pod %s must not emit pod-scoped stream_leaderless from PromQL", name)
		}
		if _, err := cs.CoreV1().Pods("mq").Get(t.Context(), name, metav1.GetOptions{}); err != nil {
			t.Fatalf("Prometheus stream_leaderless must not bounce pod %s: %v", name, err)
		}
	}
}

// Series without pod/stream labels (aggregate exporters) emit at
// namespace scope — no single culprit pod, so no bounce ever fires.
func TestNatsJetstreamStreamLeaderlessNamespaceScope(t *testing.T) {
	testutil.CleanupMetric(t, natsJetstreamUnhealthyGauge, "mq", "", "stream_leaderless")
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "stream_leader") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "mq"}, Value: 0}}
		}
		return nil
	})
	cs := fake.NewSimpleClientset(natsFixture()...)
	p := natsProber(cs, srv)

	res := probetest.Drive(t, t.Context(), p, NewNatsJetstreamHealthCheck(p).(*natsJetstreamHealthCheck))
	if res.Pass {
		t.Fatal("namespace-scope stream leader loss must FAIL the check")
	}
	m := probetest.FindMetric(t, "node_automation_nats_jetstream_unhealthy",
		map[string]string{"namespace": "mq", "pod": "",
			"reason": "stream_leaderless"})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatal("stream_leaderless gauge must emit at namespace scope")
	}
	for _, name := range []string{"nats-0", "nats-1", "nats-2"} {
		if _, err := cs.CoreV1().Pods("mq").
			Get(t.Context(), name, metav1.GetOptions{}); err != nil {
			t.Fatalf("namespace-scope verdict must not bounce pods: %v", err)
		}
	}
}

// Pod-local log markers ("stream has no leader") still trigger the
// 10m persistence window, emit pod-scoped stream_leaderless, and bounce
// one wedged pod when >=2 Ready siblings remain.
func TestNatsJetstreamStreamLeaderlessLogMarkerEmitsThenHeals(t *testing.T) {
	for _, pod := range []string{"nats-0", "nats-1", "nats-2"} {
		testutil.CleanupMetric(t, natsJetstreamUnhealthyGauge, "mq", pod, "stream_leaderless")
	}
	base := time.Now()
	cs := fake.NewSimpleClientset(natsFixture()...)
	cs.PrependReactor("get", "pods", testutil.ProbeLogReactor(
		"WRN stream has no leader: events > A\n", nil))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)

	check := NewNatsJetstreamHealthCheck(p).(*natsJetstreamHealthCheck)
	if res := probetest.Drive(t, t.Context(), check.Deps, check); !res.Pass {
		t.Fatal("fresh log marker must wait out 10m persistence window")
	}
	probetest.FreezeNow(p, base.Add(11*time.Minute))
	res := probetest.Drive(t, t.Context(), check.Deps, check)
	if res.Pass {
		t.Fatal("persisted log-marker stream_leaderless must FAIL")
	}
	m := probetest.FindMetric(t, "node_automation_nats_jetstream_unhealthy",
		map[string]string{"namespace": "mq", "pod": "nats-0", "reason": "stream_leaderless"})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatal("pod-scoped stream_leaderless gauge must emit past 10m window")
	}
	if _, err := cs.CoreV1().Pods("mq").Get(t.Context(), "nats-0", metav1.GetOptions{}); err == nil {
		t.Fatal("persisted log-marker wedge with quorum intact must bounce nats-0")
	}
}

func TestNatsJetstreamStreamLeaderlessLogMarkerQuorumGuard(t *testing.T) {
	for _, pod := range []string{"nats-0", "nats-1", "nats-2"} {
		testutil.CleanupMetric(t, natsJetstreamUnhealthyGauge, "mq", pod, "stream_leaderless")
	}
	base := time.Now()
	objs := natsFixture()
	objs[3] = natsMemberPod("mq", "nats", "nats-2", false) // 2/3 Ready
	cs := fake.NewSimpleClientset(objs...)
	cs.PrependReactor("get", "pods", testutil.ProbeLogReactor(
		"WRN stream has no leader: events > A\n", nil))
	p := probetest.NewDeps(cs, probetest.OpDyn())
	probetest.FreezeNow(p, base)

	check := NewNatsJetstreamHealthCheck(p).(*natsJetstreamHealthCheck)
	_ = probetest.Drive(t, t.Context(), check.Deps, check)
	probetest.FreezeNow(p, base.Add(11*time.Minute))
	if res := probetest.Drive(t, t.Context(), check.Deps, check); res.Pass {
		t.Fatal("persisted log-marker wedge must still FAIL")
	}
	if _, err := cs.CoreV1().Pods("mq").Get(t.Context(), "nats-0", metav1.GetOptions{}); err != nil {
		t.Fatal("otherReady=1 — log-marker bounce must respect Raft quorum guard")
	}
}

// natsSTSKey resolves the StatefulSet owning a member pod — the
// per-cluster quorum-census grouping key. The controller owner ref
// wins; the "<sts>-<ordinal>" name shape is the fallback for a pod
// whose owner ref was stripped, and a dash-less name groups under
// itself so two clusters can never pool members.
func TestNatsSTSKey(t *testing.T) {
	stsOwned := func() *corev1.Pod {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: "mq", Name: "nats-1",
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "apps/v1", Kind: "StatefulSet", Name: "nats-cluster-a",
				Controller: ptr.To(true)}}}}
	}
	if got := natsSTSKey(stsOwned()); got != "mq/nats-cluster-a" {
		t.Fatalf("owner-ref key = %q, want mq/nats-cluster-a", got)
	}
	// A non-StatefulSet controller (or a non-controller ref) falls
	// through to the name shape.
	rsOwned := stsOwned()
	rsOwned.OwnerReferences[0].Kind = "ReplicaSet"
	if got := natsSTSKey(rsOwned); got != "mq/nats" {
		t.Fatalf("replicaset-owned key = %q, want mq/nats", got)
	}
	bare := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: "mq", Name: "nats-2"}}
	if got := natsSTSKey(bare); got != "mq/nats" {
		t.Fatalf("name-shape key = %q, want mq/nats", got)
	}
	// Dash-less and trailing-dash names still resolve to a stable
	// group key — never an empty or truncated one.
	for name, want := range map[string]string{
		"nats":    "mq/nats",
		"nats-":   "mq/nats",
		"a-b-c-0": "mq/a-b-c",
	} {
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
			Namespace: "mq", Name: name}}
		if got := natsSTSKey(p); got != want {
			t.Errorf("natsSTSKey(%q)=%q, want %q", name, got, want)
		}
	}
}

// Component 3 — the per-pod probe fan-out is bounded at 4 (the
// sibling log-scan checks pin the same bound in their own package's
// tests).
func TestNatsLogScanWorkerPoolBound(t *testing.T) {
	if natsLogScanWorkers != 4 {
		t.Fatalf("nats log workers = %d, want 4", natsLogScanWorkers)
	}
}

func TestNatsJetstreamQuorumDynamicFiveNodeCluster(t *testing.T) {
	for _, pod := range []string{"nats-0", "nats-1", "nats-2", "nats-3", "nats-4"} {
		testutil.CleanupMetric(t, natsJetstreamUnhealthyGauge, "mq", pod, "stream_leaderless")
	}

	t.Run("three of five ready blocks delete because two leaves under quorum", func(t *testing.T) {
		base := time.Now()
		objs := []runtime.Object{
			natsSTSScaled("mq", "nats", 5),
			natsMemberPod("mq", "nats", "nats-0", true),
			natsMemberPod("mq", "nats", "nats-1", true),
			natsMemberPod("mq", "nats", "nats-2", true),
			natsMemberPod("mq", "nats", "nats-3", false),
			natsMemberPod("mq", "nats", "nats-4", false),
		}
		cs := fake.NewSimpleClientset(objs...)
		cs.PrependReactor("get", "pods", testutil.ProbeLogReactor(
			"WRN stream has no leader: events > A\n", nil))
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, base)

		check := NewNatsJetstreamHealthCheck(p).(*natsJetstreamHealthCheck)
		_ = probetest.Drive(t, t.Context(), check.Deps, check)
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		if res := probetest.Drive(t, t.Context(), check.Deps, check); res.Pass {
			t.Fatal("persisted stream_leaderless must FAIL")
		}
		if _, err := cs.CoreV1().Pods("mq").Get(t.Context(), "nats-0", metav1.GetOptions{}); err != nil {
			t.Fatal("3/5 Ready (otherReady=2 < quorum=3) must NOT bounce nats-0")
		}
	})

	t.Run("four of five ready allows delete because three maintains quorum", func(t *testing.T) {
		base := time.Now()
		objs := []runtime.Object{
			natsSTSScaled("mq", "nats", 5),
			natsMemberPod("mq", "nats", "nats-0", true),
			natsMemberPod("mq", "nats", "nats-1", true),
			natsMemberPod("mq", "nats", "nats-2", true),
			natsMemberPod("mq", "nats", "nats-3", true),
			natsMemberPod("mq", "nats", "nats-4", false),
		}
		cs := fake.NewSimpleClientset(objs...)
		cs.PrependReactor("get", "pods", testutil.ProbeLogReactor(
			"WRN stream has no leader: events > A\n", nil))
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, base)

		check := NewNatsJetstreamHealthCheck(p).(*natsJetstreamHealthCheck)
		_ = probetest.Drive(t, t.Context(), check.Deps, check)
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		_ = probetest.Drive(t, t.Context(), check.Deps, check)
		if _, err := cs.CoreV1().Pods("mq").Get(t.Context(), "nats-0", metav1.GetOptions{}); err == nil {
			t.Fatal("4/5 Ready (otherReady=3 >= quorum=3) must bounce nats-0")
		}
	})
}

func TestNatsJetstreamQuorumFailClosedWithoutStatefulSetOrReplicas(t *testing.T) {
	for _, pod := range []string{"nats-0", "nats-1", "nats-2"} {
		testutil.CleanupMetric(t, natsJetstreamUnhealthyGauge, "mq", pod, "stream_leaderless")
	}

	t.Run("nil StatefulSet Spec.Replicas refuses delete", func(t *testing.T) {
		base := time.Now()
		stsNoReplicas := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{
			Namespace: "mq", Name: "nats",
			Labels: map[string]string{"app.kubernetes.io/name": "nats"},
		}}
		cs := fake.NewSimpleClientset(
			stsNoReplicas,
			natsMemberPod("mq", "nats", "nats-0", true),
			natsMemberPod("mq", "nats", "nats-1", true),
			natsMemberPod("mq", "nats", "nats-2", true),
		)
		cs.PrependReactor("get", "pods", testutil.ProbeLogReactor(
			"WRN stream has no leader: events > A\n", nil))
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, base)

		check := NewNatsJetstreamHealthCheck(p).(*natsJetstreamHealthCheck)
		_ = probetest.Drive(t, t.Context(), check.Deps, check)
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		_ = probetest.Drive(t, t.Context(), check.Deps, check)
		if _, err := cs.CoreV1().Pods("mq").Get(t.Context(), "nats-0", metav1.GetOptions{}); err != nil {
			t.Fatal("missing StatefulSet Spec.Replicas must fail closed")
		}
	})

	t.Run("unowned pod does not inflate Ready count or get deleted", func(t *testing.T) {
		base := time.Now()
		unowned1 := probetest.PodWithPhase("mq", "nats-1", corev1.PodRunning, true, time.Hour)
		unowned1.Labels = map[string]string{"app.kubernetes.io/name": "nats"}
		unowned0 := probetest.PodWithPhase("mq", "nats-0", corev1.PodRunning, true, time.Hour)
		unowned0.Labels = map[string]string{"app.kubernetes.io/name": "nats"}
		cs := fake.NewSimpleClientset(
			natsSTS("mq", "nats"),
			unowned0,
			unowned1,
			natsMemberPod("mq", "nats", "nats-2", true),
		)
		cs.PrependReactor("get", "pods", testutil.ProbeLogReactor(
			"WRN stream has no leader: events > A\n", nil))
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, base)

		check := NewNatsJetstreamHealthCheck(p).(*natsJetstreamHealthCheck)
		_ = probetest.Drive(t, t.Context(), check.Deps, check)
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		_ = probetest.Drive(t, t.Context(), check.Deps, check)
		if _, err := cs.CoreV1().Pods("mq").Get(t.Context(), "nats-0", metav1.GetOptions{}); err != nil {
			t.Fatal("unowned pod without StatefulSet controller ref must never be deleted")
		}
	})

	t.Run("UID-mismatched StatefulSet owner does not inflate readyBySTS", func(t *testing.T) {
		base := time.Now()
		sts := natsSTS("mq", "nats")
		sts.UID = types.UID("sts-nats")
		spoofed := natsMemberPod("mq", "nats", "nats-1", true)
		spoofed.OwnerReferences[0].UID = types.UID("stale-sts-uid")
		cs := fake.NewSimpleClientset(
			sts,
			natsMemberPod("mq", "nats", "nats-0", true),
			spoofed,
			natsMemberPod("mq", "nats", "nats-2", true),
		)
		cs.PrependReactor("get", "pods", testutil.ProbeLogReactor(
			"WRN stream has no leader: events > A\n", nil))
		p := probetest.NewDeps(cs, probetest.OpDyn())
		probetest.FreezeNow(p, base)

		check := NewNatsJetstreamHealthCheck(p).(*natsJetstreamHealthCheck)
		_ = probetest.Drive(t, t.Context(), check.Deps, check)
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		_ = probetest.Drive(t, t.Context(), check.Deps, check)
		if _, err := cs.CoreV1().Pods("mq").Get(t.Context(), "nats-0", metav1.GetOptions{}); err != nil {
			t.Fatal("UID-mismatched Ready sibling must not count toward quorum")
		}
	})
}

func TestNatsJetstreamLogRecoveryWhenPromUnconfiguredAndPromDegraded(t *testing.T) {
	for _, pod := range []string{"nats-0", "nats-1", "nats-2"} {
		testutil.CleanupMetric(t, natsJetstreamUnhealthyGauge, "mq", pod, natsReasonNoMetaLeader)
		testutil.CleanupMetric(t, natsJetstreamUnhealthyGauge, "mq", pod, natsReasonJetStreamDisabled)
	}

	t.Run("log-only alert recovers when Prometheus is unconfigured", func(t *testing.T) {
		base := time.Now()
		var dirty atomic.Bool
		dirty.Store(true)
		var call atomic.Int64
		cs := fake.NewSimpleClientset(natsFixture()...)
		cs.PrependReactor("get", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			if a.GetSubresource() != "log" {
				return false, nil, nil
			}
			n := call.Add(1)
			stamp := base.Add(time.Duration(n) * time.Second).UTC().Format(time.RFC3339)
			body := stamp + " INFO ok\n"
			if dirty.Load() {
				body = stamp + " ERR no meta leader\n"
			}
			return true, &runtime.Unknown{Raw: []byte(body)}, nil
		})

		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = ""
		p.Cfg.HTTPContent.AutoDetect = false
		p.Cfg.HTTPContent.URLExplicit = false
		probetest.FreezeNow(p, base)

		chk := NewNatsJetstreamHealthCheck(p).(*natsJetstreamHealthCheck)
		if res := probetest.Drive(t, t.Context(), chk.Deps, chk); !res.Pass {
			t.Fatalf("first sighting must wait out window: %+v", res)
		}
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		if res := probetest.Drive(t, t.Context(), chk.Deps, chk); res.Pass {
			t.Fatal("persisted log-only no_meta_leader must FAIL")
		}
		if m := probetest.FindMetric(t, "node_automation_nats_jetstream_unhealthy",
			map[string]string{"namespace": "mq", "pod": "nats-0", "reason": natsReasonNoMetaLeader}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected no_meta_leader gauge=1, got %v", m)
		}

		// Log recovers -> must clear even with Prometheus unconfigured (never latch).
		dirty.Store(false)
		probetest.FreezeNow(p, base.Add(16*time.Minute))
		if res := probetest.Drive(t, t.Context(), chk.Deps, chk); !res.Pass {
			t.Fatalf("recovered log-only alert latched with Prometheus unconfigured: %+v", res)
		}
		if m := probetest.FindMetric(t, "node_automation_nats_jetstream_unhealthy",
			map[string]string{"namespace": "mq", "pod": "nats-0", "reason": natsReasonNoMetaLeader}); m != nil {
			t.Fatalf("recovered log-only gauge remained emitted: %v", m)
		}
	})

	t.Run("log-only alert recovers during Prom outage while jetstream_disabled carries", func(t *testing.T) {
		natsJetstreamUnhealthyGauge.Reset()
		base := time.Now()
		var promDown atomic.Bool
		var logDirty atomic.Bool
		logDirty.Store(true)
		var call atomic.Int64

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if promDown.Load() {
				http.Error(w, "prom down", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.FormValue("query"), "jetstream_disabled") {
				_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"mq","pod":"nats-1"},"value":[1700000000,"1"]}]}}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
		}))
		defer srv.Close()

		// Use 1-member STS so bounce is quorum-blocked and nats-0 survives across sweeps.
		cs := fake.NewSimpleClientset(
			natsSTSScaled("mq", "nats", 1),
			natsMemberPod("mq", "nats", "nats-0", true),
			natsMemberPod("mq", "nats", "nats-1", true),
		)
		cs.PrependReactor("get", "pods", func(a ktesting.Action) (bool, runtime.Object, error) {
			if a.GetSubresource() != "log" {
				return false, nil, nil
			}
			n := call.Add(1)
			stamp := base.Add(time.Duration(n) * time.Second).UTC().Format(time.RFC3339)
			body := stamp + " INFO ok\n"
			if ga, ok := a.(ktesting.GetAction); ok && ga.GetName() == "nats-0" && logDirty.Load() {
				body = stamp + " ERR no meta leader\n"
			}
			return true, &runtime.Unknown{Raw: []byte(body)}, nil
		})

		p := natsProber(cs, srv)
		probetest.FreezeNow(p, base)
		chk := NewNatsJetstreamHealthCheck(p).(*natsJetstreamHealthCheck)
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)
		probetest.FreezeNow(p, base.Add(11*time.Minute))
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)

		// Now Prom goes down and log recovers -> no_meta_leader must clear, jetstream_disabled must carry.
		promDown.Store(true)
		logDirty.Store(false)
		probetest.FreezeNow(p, base.Add(16*time.Minute))
		res := probetest.Drive(t, t.Context(), chk.Deps, chk)
		if res.Pass {
			t.Fatal("expected carried jetstream_disabled to keep failing during Prom outage")
		}
		if m := probetest.FindMetric(t, "node_automation_nats_jetstream_unhealthy",
			map[string]string{"namespace": "mq", "pod": "nats-0", "reason": natsReasonNoMetaLeader}); m != nil {
			t.Fatalf("log-only no_meta_leader must not be carried by promDegraded: %v", m)
		}
		if m := probetest.FindMetric(t, "node_automation_nats_jetstream_unhealthy",
			map[string]string{"namespace": "mq", "pod": "nats-1", "reason": natsReasonJetStreamDisabled}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("Prom-sourced jetstream_disabled must carry during Prom outage, got %v", m)
		}
	})
}
