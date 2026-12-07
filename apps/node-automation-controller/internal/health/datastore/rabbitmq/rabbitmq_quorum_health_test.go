// rabbitmq_quorum_health_test.go — coverage for the
// rabbitmq-quorum-health check (rabbitmq-quorum-health): alarm FAIL, stuck-
// unready heal with quorum, healthy pass.
package rabbitmq

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/promq"
)

func TestRabbitMQQuorumAlarmFails(t *testing.T) {
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "file_descriptor_limit") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0"},
				Value:  1,
			}}
		}
		return nil
	})
	pods := []runtime.Object{}
	for _, n := range []string{"rabbitmq-server-0", "rabbitmq-server-1", "rabbitmq-server-2"} {
		pods = append(pods, rabbitMQMemberPod("mq", n, true))
	}
	cs := fake.NewSimpleClientset(pods...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	res := probetest.Drive(t, t.Context(), p, NewRabbitMQQuorumHealthCheck(p))
	if res.Pass {
		t.Fatalf("fd-limit alarm must fail: %+v", res)
	}
	if !strings.Contains(res.Why, "rabbitmq-server-0") ||
		!strings.Contains(res.Why, "fd_limit_alarm") {
		t.Fatalf("why missing diagnostics: %q", res.Why)
	}
}

// Restart resume: a member pod still carrying the persisted
// first-seen stamp for its alarm signal heals on the FIRST
// post-restart sweep — the in-RAM ledger is empty but the
// annotation proves the signal held past the 10m window.
func TestRabbitMQQuorumPromResumeHeals(t *testing.T) {
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "file_descriptor_limit") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0"},
				Value:  1,
			}}
		}
		return nil
	})
	base := time.Now()
	flagged := rabbitMQMemberPod("mq", "rabbitmq-server-0", true)
	flagged.Annotations = map[string]string{
		kube.AnnoFirstSeenRabbitQuorum: `{"prom/mq/rabbitmq-server-0":"` +
			base.Add(-15*time.Minute).UTC().Format(time.RFC3339) + `"}`}
	r1 := rabbitMQMemberPod("mq", "rabbitmq-server-1", true)
	r2 := rabbitMQMemberPod("mq", "rabbitmq-server-2", true)
	cs := fake.NewSimpleClientset(rabbitMQClusterSTS("mq", "rabbitmq", 3), flagged, r1, r2)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	p.Now = func() time.Time { return base }

	res := probetest.Drive(t, t.Context(), p, NewRabbitMQQuorumHealthCheck(p))
	if res.Pass {
		t.Fatal("persisted quorum window past 10m must FAIL on the first sweep")
	}
	if _, err := cs.CoreV1().Pods("mq").
		Get(t.Context(), "rabbitmq-server-0", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("resumed window must heal on the first sweep, err=%v", err)
	}
}

func TestRabbitMQQuorumStuckUnreadyHeal(t *testing.T) {
	// Prometheus dead -> pod signature still heals: unready >10m
	// with >=2 Ready siblings.
	bad := rabbitMQMemberPod("mq", "rabbitmq-server-0", false)
	bad.Status.Conditions[0].LastTransitionTime = metav1.NewTime(time.Now().Add(-15 * time.Minute))
	r1 := rabbitMQMemberPod("mq", "rabbitmq-server-1", true)
	r2 := rabbitMQMemberPod("mq", "rabbitmq-server-2", true)
	cs := fake.NewSimpleClientset(rabbitMQClusterSTS("mq", "rabbitmq", 3), bad, r1, r2)
	p := probetest.NewDeps(cs, probetest.OpDyn())

	res := probetest.Drive(t, t.Context(), p, NewRabbitMQQuorumHealthCheck(p))
	if res.Pass {
		t.Fatalf("stuck-unready quorum member must fail: %+v", res)
	}
	if _, err := cs.CoreV1().Pods("mq").Get(t.Context(), "rabbitmq-server-0", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("unready pod should be deleted with quorum intact, err=%v", err)
	}
}

// The Ready census is decremented only for a pod it actually counted
// (PodRunningReady): the pass-1 stuck-unready delete below must not
// shrink the tally the pass-2 partitioned-Ready candidate's quorum
// gate reads — and the one-heal-per-cluster guard still caps the
// sweep at a single delete.
func TestRabbitMQQuorumUnreadyDeleteKeepsReadyCensus(t *testing.T) {
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "dist_node_state") {
			// Partitioned-but-Ready member: node_state != 3.
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-3"},
				Value:  1,
			}}
		}
		return nil
	})
	base := time.Now()
	r1 := rabbitMQMemberPod("mq", "rabbitmq-server-0", true)
	r2 := rabbitMQMemberPod("mq", "rabbitmq-server-1", true)
	unready := rabbitMQMemberPod("mq", "rabbitmq-server-2", false)
	unready.Status.Conditions[0].LastTransitionTime = metav1.NewTime(
		base.Add(-15 * time.Minute))
	partitioned := rabbitMQMemberPod("mq", "rabbitmq-server-3", true)
	partitioned.Annotations = map[string]string{
		kube.AnnoFirstSeenRabbitQuorum: `{"prom/mq/rabbitmq-server-3":"` +
			base.Add(-15*time.Minute).UTC().Format(time.RFC3339) + `"}`}
	cs := fake.NewSimpleClientset(rabbitMQClusterSTS("mq", "rabbitmq", 3), r1, r2, unready, partitioned)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	p.Now = func() time.Time { return base }

	res := probetest.Drive(t, t.Context(), p, NewRabbitMQQuorumHealthCheck(p))
	if res.Pass {
		t.Fatal("stuck-unready + mnesia partition must FAIL")
	}
	if _, err := cs.CoreV1().Pods("mq").
		Get(t.Context(), "rabbitmq-server-2", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("stuck-unready member must be healed first, err=%v", err)
	}
	// The partitioned-Ready member survives: its quorum gate reads
	// the census the unready delete did not decrement, and the
	// one-per-cluster guard blocks the second same-sweep heal.
	for _, name := range []string{
		"rabbitmq-server-0", "rabbitmq-server-1", "rabbitmq-server-3"} {
		if _, err := cs.CoreV1().Pods("mq").
			Get(t.Context(), name, metav1.GetOptions{}); err != nil {
			t.Fatalf("ready census member %s must survive: %v", name, err)
		}
	}
}

// A RabbitmqCluster parked at spec.replicas:0 by the
// go-kube-downscaler — lingering alarm series and a still-present
// unready member are sleep, not quorum evidence: nothing flags,
// nothing heals.
func TestRabbitMQQuorumDownscaledClusterSkipped(t *testing.T) {
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "file_descriptor_limit") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0"},
				Value:  1,
			}}
		}
		return nil
	})
	cr := probetest.UnstructuredObj("rabbitmq.com/v1beta1", "RabbitmqCluster",
		"mq", "rabbitmq", 1, 0)
	cr.SetAnnotations(map[string]string{"downscaler/force-downtime": "true"})
	cr.Object["spec"] = map[string]any{"replicas": int64(0)}
	bad := rabbitMQMemberPod("mq", "rabbitmq-server-0", false)
	bad.Status.Conditions[0].LastTransitionTime = metav1.NewTime(time.Now().Add(-15 * time.Minute))
	r1 := rabbitMQMemberPod("mq", "rabbitmq-server-1", true)
	cs := fake.NewSimpleClientset(bad, r1)
	p := probetest.NewDeps(cs, probetest.OpDyn(cr))
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	res := probetest.Drive(t, t.Context(), p, NewRabbitMQQuorumHealthCheck(p))
	if !res.Pass {
		t.Fatalf("downscaled cluster must pass: %+v", res)
	}
	if _, err := cs.CoreV1().Pods("mq").Get(t.Context(), "rabbitmq-server-0", metav1.GetOptions{}); err != nil {
		t.Fatalf("downscaled member pod must not be healed: %v", err)
	}
}

// A pod flagged ONLY stuck_unready has no live Prom signal — an old
// prom first-seen stamp on it must be cleared so the next prom
// recurrence measures a fresh window instead of fast-tripping.
func TestRabbitClearQuietStuckUnreadyOnly(t *testing.T) {
	const key = "mq/rabbitmq-server-0"
	for _, tc := range []struct {
		name        string
		findings    map[string]bool
		wantCleared bool
	}{
		{"stuck unready only", map[string]bool{"stuck_unready": true}, true},
		{"live prom finding", map[string]bool{"dist_node_state": true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			pod := rabbitMQMemberPod("mq", "rabbitmq-server-0", true)
			pod.Annotations = map[string]string{
				kube.AnnoFirstSeenRabbitQuorum: `{"prom/` + key + `":"` +
					now.Add(-15*time.Minute).UTC().Format(time.RFC3339) + `"}`,
			}
			cs := fake.NewSimpleClientset(pod)
			p := probetest.NewDeps(cs, probetest.OpDyn())
			chk := NewRabbitMQQuorumHealthCheck(p).(*rabbitMQQuorumHealthCheck)
			chk.seen.Observe("prom/"+key, now.Add(-15*time.Minute))
			h := &rabbitHealPass{
				p:        chk,
				log:      logr.Discard(),
				now:      now,
				census:   &rabbitCensus{byName: map[string]*corev1.Pod{key: pod}},
				findings: map[string]map[string]bool{key: tc.findings},
				seenKeep: map[string]bool{},
			}
			h.clearQuiet(probetest.SweepCtx(t.Context(), p))
			got, err := cs.CoreV1().Pods("mq").Get(t.Context(), "rabbitmq-server-0", metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			stamp := got.Annotations[kube.AnnoFirstSeenRabbitQuorum]
			if tc.wantCleared && strings.Contains(stamp, "prom/") {
				t.Fatalf("stale prom stamp not cleared: %q", stamp)
			}
			if !tc.wantCleared && !strings.Contains(stamp, "prom/") {
				t.Fatalf("live prom finding lost its stamp: %q", stamp)
			}
		})
	}
}

func TestRabbitMQQuorumHealthyPasses(t *testing.T) {
	pods := []runtime.Object{
		rabbitMQMemberPod("mq", "rabbitmq-server-0", true),
		rabbitMQMemberPod("mq", "rabbitmq-server-1", true),
		rabbitMQMemberPod("mq", "rabbitmq-server-2", true),
	}
	cs := fake.NewSimpleClientset(pods...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	if res := probetest.Drive(t, t.Context(), p, NewRabbitMQQuorumHealthCheck(p)); !res.Pass {
		t.Fatalf("healthy quorum must pass: %+v", res)
	}
}

// ---------------------------------------------------------------------------
// rabbitmq-quorum-heal — the quorum-breaking delete fixes.
// ---------------------------------------------------------------------------

// Sub-bug (a): the Ready census is per RabbitmqCluster, not per
// namespace — rmq-a's unready member must NOT be healed on the
// strength of rmq-b's Ready pods sharing the namespace.
func TestRabbitMQQuorumPerClusterCensus(t *testing.T) {
	bad := rabbitMQClusterPod("mq", "rmq-a", "rmq-a-server-0", false)
	bad.Status.Conditions[0].LastTransitionTime = metav1.NewTime(
		time.Now().Add(-15 * time.Minute))
	a1 := rabbitMQClusterPod("mq", "rmq-a", "rmq-a-server-1", true)
	// rmq-a's third member is unready but only 5m — inside the
	// persistence window so it flags nothing; it still keeps rmq-a
	// at a single Ready member.
	a2 := rabbitMQClusterPod("mq", "rmq-a", "rmq-a-server-2", false)
	a2.Status.Conditions[0].LastTransitionTime = metav1.NewTime(
		time.Now().Add(-5 * time.Minute))
	b0 := rabbitMQClusterPod("mq", "rmq-b", "rmq-b-server-0", true)
	b1 := rabbitMQClusterPod("mq", "rmq-b", "rmq-b-server-1", true)
	b2 := rabbitMQClusterPod("mq", "rmq-b", "rmq-b-server-2", true)
	cs := fake.NewSimpleClientset(
		rabbitMQClusterSTS("mq", "rmq-a", 3),
		rabbitMQClusterSTS("mq", "rmq-b", 3),
		bad, a1, a2, b0, b1, b2,
	)
	p := probetest.NewDeps(cs, probetest.OpDyn())

	res := probetest.Drive(t, t.Context(), p, NewRabbitMQQuorumHealthCheck(p))
	if res.Pass {
		t.Fatal("stuck-unready member must still FAIL the check")
	}
	if _, err := cs.CoreV1().Pods("mq").Get(t.Context(), "rmq-a-server-0",
		metav1.GetOptions{}); err != nil {
		t.Fatal("rmq-a has only 1 other Ready member — the delete must " +
			"not borrow rmq-b's census (per-cluster grouping)")
	}
}

// Sub-bug (a) fallback: member pods missing the
// app.kubernetes.io/name label group by controller owner UID — a
// different StatefulSet's Ready members must not lend quorum, and a
// same-owner unready member DOES heal with 2 Ready siblings.
func TestRabbitMQQuorumOwnerFallbackCensus(t *testing.T) {
	t.Run("other owner's members do not count", func(t *testing.T) {
		bad := rabbitMQOwnedPod("mq", "x-server-0", false, "sts-a")
		bad.Status.Conditions[0].LastTransitionTime = metav1.NewTime(
			time.Now().Add(-15 * time.Minute))
		a1 := rabbitMQOwnedPod("mq", "x-server-1", true, "sts-a")
		b0 := rabbitMQOwnedPod("mq", "y-server-0", true, "sts-b")
		b1 := rabbitMQOwnedPod("mq", "y-server-1", true, "sts-b")
		b2 := rabbitMQOwnedPod("mq", "y-server-2", true, "sts-b")
		stsA := &appsv1.StatefulSet{
			ObjectMeta: metav1.ObjectMeta{Namespace: "mq", Name: "sts-a-sts", UID: "sts-a"},
			Spec:       appsv1.StatefulSetSpec{Replicas: ptr.To(int32(3))},
		}
		stsB := &appsv1.StatefulSet{
			ObjectMeta: metav1.ObjectMeta{Namespace: "mq", Name: "sts-b-sts", UID: "sts-b"},
			Spec:       appsv1.StatefulSetSpec{Replicas: ptr.To(int32(3))},
		}
		cs := fake.NewSimpleClientset(stsA, stsB, bad, a1, b0, b1, b2)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewRabbitMQQuorumHealthCheck(p).(*rabbitMQQuorumHealthCheck)

		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatal("stuck-unready member must still FAIL the check")
		}
		if _, err := cs.CoreV1().Pods("mq").Get(t.Context(), "x-server-0",
			metav1.GetOptions{}); err != nil {
			t.Fatal("owner fallback pooled another controller's Ready members")
		}
	})

	t.Run("same owner with 2 ready siblings heals", func(t *testing.T) {
		bad := rabbitMQOwnedPod("mq", "x-server-0", false, "sts-a")
		bad.Status.Conditions[0].LastTransitionTime = metav1.NewTime(
			time.Now().Add(-15 * time.Minute))
		a1 := rabbitMQOwnedPod("mq", "x-server-1", true, "sts-a")
		a2 := rabbitMQOwnedPod("mq", "x-server-2", true, "sts-a")
		stsA := &appsv1.StatefulSet{
			ObjectMeta: metav1.ObjectMeta{Namespace: "mq", Name: "sts-a-sts", UID: "sts-a"},
			Spec:       appsv1.StatefulSetSpec{Replicas: ptr.To(int32(3))},
		}
		cs := fake.NewSimpleClientset(stsA, bad, a1, a2)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewRabbitMQQuorumHealthCheck(p).(*rabbitMQQuorumHealthCheck)

		if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
			t.Fatal("stuck-unready member must FAIL the check")
		}
		if _, err := cs.CoreV1().Pods("mq").Get(t.Context(), "x-server-0",
			metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("owner-grouped pod with quorum intact should be deleted, err=%v", err)
		}
	})
}

// Sub-bug (b): a Ready-but-alarmed member must not count toward its
// own sibling census — a 3-node cluster already at 2/3 Ready drops
// to 1/3 (Raft quorum loss) if the alarmed pod is deleted.
func TestRabbitMQQuorumReadyAlarmDoesNotSelfCount(t *testing.T) {
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "memory_used_watermark") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0"},
				Value:  1,
			}}
		}
		return nil
	})
	base := time.Now()
	flagged := rabbitMQMemberPod("mq", "rabbitmq-server-0", true)
	flagged.Annotations = map[string]string{
		kube.AnnoFirstSeenRabbitQuorum: `{"prom/mq/rabbitmq-server-0":"` +
			base.Add(-15*time.Minute).UTC().Format(time.RFC3339) + `"}`}
	r1 := rabbitMQMemberPod("mq", "rabbitmq-server-1", true)
	// Third member down but only 5m — inside the persistence
	// window, flags nothing, keeps the cluster at 2/3 Ready.
	down := rabbitMQMemberPod("mq", "rabbitmq-server-2", false)
	down.Status.Conditions[0].LastTransitionTime = metav1.NewTime(
		base.Add(-5 * time.Minute))
	cs := fake.NewSimpleClientset(rabbitMQClusterSTS("mq", "rabbitmq", 3), flagged, r1, down)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	p.Now = func() time.Time { return base }

	res := probetest.Drive(t, t.Context(), p, NewRabbitMQQuorumHealthCheck(p))
	if res.Pass {
		t.Fatal("persisted alarm must FAIL the check")
	}
	if _, err := cs.CoreV1().Pods("mq").Get(t.Context(), "rabbitmq-server-0",
		metav1.GetOptions{}); err != nil {
		t.Fatal("alarmed pod deleted — 2/3 Ready drops to 1/3 (Raft " +
			"quorum loss); the target must not count toward its own census")
	}
}

// Sub-bug (c): disk_watermark_alarm NEVER deletes the pod — a
// delete cannot free the PVC and the restart replays the
// quorum-queue WAL onto a still-full disk. The check still FAILs
// and emits the alarm gauge.
func TestRabbitMQQuorumDiskWatermarkNeverHeals(t *testing.T) {
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "free_disk_space_watermark") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0"},
				Value:  1,
			}}
		}
		return nil
	})
	base := time.Now()
	flagged := rabbitMQMemberPod("mq", "rabbitmq-server-0", true)
	flagged.Annotations = map[string]string{
		kube.AnnoFirstSeenRabbitQuorum: `{"prom/mq/rabbitmq-server-0":"` +
			base.Add(-15*time.Minute).UTC().Format(time.RFC3339) + `"}`}
	r1 := rabbitMQMemberPod("mq", "rabbitmq-server-1", true)
	r2 := rabbitMQMemberPod("mq", "rabbitmq-server-2", true)
	cs := fake.NewSimpleClientset(rabbitMQClusterSTS("mq", "rabbitmq", 3), flagged, r1, r2)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	p.Now = func() time.Time { return base }

	res := probetest.Drive(t, t.Context(), p, NewRabbitMQQuorumHealthCheck(p))
	if res.Pass {
		t.Fatal("disk_watermark_alarm must FAIL the check")
	}
	if !strings.Contains(res.Why, "disk_watermark_alarm") {
		t.Fatalf("why missing the alarm reason: %q", res.Why)
	}
	if _, err := cs.CoreV1().Pods("mq").Get(t.Context(), "rabbitmq-server-0",
		metav1.GetOptions{}); err != nil {
		t.Fatal("disk_watermark_alarm must never delete — the pod " +
			"cannot free its own PVC")
	}
	m := probetest.FindMetric(t, "node_automation_rabbitmq_quorum_unhealthy",
		map[string]string{
			"namespace": "mq", "pod": "rabbitmq-server-0",
			"reason": "disk_watermark_alarm"})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatal("disk_watermark_alarm gauge must still emit")
	}
}

// Sub-bug (c) boundary: a disk_watermark_alarm stacked WITH a
// healable reason does heal — the guard excludes the disk-only
// shape, not every finding set that mentions the disk.
func TestRabbitMQQuorumDiskPlusHealableHeals(t *testing.T) {
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "free_disk_space_watermark") ||
			strings.Contains(query, "memory_used_watermark") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0"},
				Value:  1,
			}}
		}
		return nil
	})
	base := time.Now()
	flagged := rabbitMQMemberPod("mq", "rabbitmq-server-0", true)
	flagged.Annotations = map[string]string{
		kube.AnnoFirstSeenRabbitQuorum: `{"prom/mq/rabbitmq-server-0":"` +
			base.Add(-15*time.Minute).UTC().Format(time.RFC3339) + `"}`}
	r1 := rabbitMQMemberPod("mq", "rabbitmq-server-1", true)
	r2 := rabbitMQMemberPod("mq", "rabbitmq-server-2", true)
	cs := fake.NewSimpleClientset(rabbitMQClusterSTS("mq", "rabbitmq", 3), flagged, r1, r2)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	p.Now = func() time.Time { return base }

	if res := probetest.Drive(t, t.Context(), p, NewRabbitMQQuorumHealthCheck(p)); res.Pass {
		t.Fatal("stacked alarms must FAIL the check")
	}
	if _, err := cs.CoreV1().Pods("mq").Get(t.Context(), "rabbitmq-server-0",
		metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("disk+memory alarm with quorum intact should heal, err=%v", err)
	}
}

// rabbitMQClusterSTS builds the owning StatefulSet for rabbitMQClusterPod.
func rabbitMQClusterSTS(ns, cluster string, replicas int32) *appsv1.StatefulSet {
	return &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      cluster + "-server",
			UID:       types.UID("sts-" + ns + "-" + cluster),
		},
		Spec: appsv1.StatefulSetSpec{Replicas: ptr.To(replicas)},
	}
}

// rabbitMQMemberPod builds a member pod of the "rabbitmq"
// RabbitmqCluster.
func rabbitMQMemberPod(ns, name string, ready bool) *corev1.Pod {
	return rabbitMQClusterPod(ns, "rabbitmq", name, ready)
}

// rabbitMQClusterPod builds a member pod of the named
// RabbitmqCluster — the operator stamps app.kubernetes.io/name with
// the owning CR's name next to the part-of/component labels
// isRabbitMQPod matches on; the per-cluster census keys on it
// (rabbitmq-quorum-heal).
func rabbitMQClusterPod(ns, cluster, name string, ready bool) *corev1.Pod {
	pod := probetest.PodWithPhase(ns, name, corev1.PodRunning, ready, time.Hour)
	pod.Labels = map[string]string{
		"app.kubernetes.io/name":      cluster,
		"app.kubernetes.io/part-of":   "rabbitmq",
		"app.kubernetes.io/component": "rabbitmq",
	}
	pod.OwnerReferences = []metav1.OwnerReference{{
		APIVersion: "apps/v1",
		Kind:       "StatefulSet",
		Name:       cluster + "-server",
		UID:        types.UID("sts-" + ns + "-" + cluster),
		Controller: ptr.To(true),
	}}
	return pod
}

// rabbitMQOwnedPod builds a member pod WITHOUT the
// app.kubernetes.io/name label — the census falls back to
// controller-owner grouping by StatefulSet UID (rabbitmq-quorum-heal).
func rabbitMQOwnedPod(ns, name string, ready bool, ownerUID string) *corev1.Pod {
	pod := probetest.PodWithPhase(ns, name, corev1.PodRunning, ready, time.Hour)
	pod.Labels = map[string]string{
		"app.kubernetes.io/component": "rabbitmq",
	}
	pod.OwnerReferences = []metav1.OwnerReference{{
		APIVersion: "apps/v1", Kind: "StatefulSet", Name: ownerUID + "-sts",
		UID: types.UID(ownerUID), Controller: ptr.To(true)}}
	return pod
}

// quorum-raft-health — a member whose rabbitmq_raft_role series exist but sum
// to 0 has lost leadership on every replicated quorum queue: the
// quorum_leaderless reason FAILs the check, flags the gauge, and —
// deliberately NOT healable — never deletes the pod (deleting a
// member of a degraded queue membership can drop the queue under
// its own Raft quorum).
func TestRabbitMQQuorumLeaderlessFlagged(t *testing.T) {
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, "rabbitmq_raft_role"):
			// Raw role series for the leaderless member — three
			// replicated queues, every role value 0 → count 3,
			// role sum 0.
			return []probetest.PromTestSample{
				{Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0", "queue": "q1"}, Value: 0},
				{Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0", "queue": "q2"}, Value: 0},
				{Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0", "queue": "q3"}, Value: 0},
			}
		case strings.Contains(query, "raft_term"):
			return nil
		}
		return nil
	})
	pods := []runtime.Object{}
	for _, n := range []string{"rabbitmq-server-0", "rabbitmq-server-1", "rabbitmq-server-2"} {
		pods = append(pods, rabbitMQMemberPod("mq", n, true))
	}
	cs := fake.NewSimpleClientset(pods...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	res := probetest.Drive(t, t.Context(), p, NewRabbitMQQuorumHealthCheck(p))
	if res.Pass {
		t.Fatalf("quorum_leaderless must fail: %+v", res)
	}
	if !strings.Contains(res.Why, "rabbitmq-server-0") ||
		!strings.Contains(res.Why, "quorum_leaderless") {
		t.Fatalf("why missing quorum_leaderless diagnostics: %q", res.Why)
	}
	m := probetest.FindMetric(t, "node_automation_rabbitmq_quorum_unhealthy",
		map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0",
			"reason": "quorum_leaderless"})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatal("quorum_leaderless gauge must flag the leaderless member")
	}
	// Alert-only: the leaderless member must survive the sweep even
	// with quorum intact.
	if _, err := cs.CoreV1().Pods("mq").
		Get(t.Context(), "rabbitmq-server-0", metav1.GetOptions{}); err != nil {
		t.Fatal("quorum_leaderless is alert-only — the pod must not be deleted")
	}
}

// A member holding at least one raft role (sum > 0) is healthy — no
// quorum_leaderless flag even when its peers' series exist.
func TestRabbitMQQuorumLeaderWithRolesPasses(t *testing.T) {
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		switch {
		case strings.Contains(query, "rabbitmq_raft_role"):
			// Each replicated queue has a leader (=1) across the cluster;
			// rabbitmq-server-2 holds no leadership but every queue has a leader.
			return []probetest.PromTestSample{
				{Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0", "queue": "q1"}, Value: 1},
				{Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0", "queue": "q2"}, Value: 1},
				{Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0", "queue": "q3"}, Value: 0},
				{Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-1", "queue": "q3"}, Value: 1},
				{Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-2", "queue": "q1"}, Value: 0},
				{Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-2", "queue": "q2"}, Value: 0},
				{Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-2", "queue": "q3"}, Value: 0},
			}
		case strings.Contains(query, "raft_term"):
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0"},
				Value:  7}}
		}
		return nil
	})
	pods := []runtime.Object{}
	for _, n := range []string{"rabbitmq-server-0", "rabbitmq-server-1", "rabbitmq-server-2"} {
		pods = append(pods, rabbitMQMemberPod("mq", n, true))
	}
	cs := fake.NewSimpleClientset(pods...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	if res := NewRabbitMQQuorumHealthCheck(p).(*rabbitMQQuorumHealthCheck).
		Run(t.Context()); !res.Pass {
		t.Fatalf("all queues holding a leader across members must pass: %+v", res)
	}
}

func TestRabbitMQQuorumSingleLeaderlessQueueFlagsEvenWhenPeerQueueLed(t *testing.T) {
	t.Cleanup(func() {
		rabbitMQQuorumUnhealthyGauge.DeleteLabelValues("mq", "q3", "quorum_leaderless")
	})
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "rabbitmq_raft_role") {
			return []probetest.PromTestSample{
				{Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0", "queue": "q1"}, Value: 1},
				{Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0", "queue": "q3"}, Value: 0},
				{Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-1", "queue": "q3"}, Value: 0},
			}
		}
		return nil
	})
	pods := []runtime.Object{}
	for _, n := range []string{"rabbitmq-server-0", "rabbitmq-server-1", "rabbitmq-server-2"} {
		pods = append(pods, rabbitMQMemberPod("mq", n, true))
	}
	cs := fake.NewSimpleClientset(pods...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	res := probetest.Drive(t, t.Context(), p, NewRabbitMQQuorumHealthCheck(p))
	if res.Pass {
		t.Fatalf("leaderless queue q3 must fail even though rabbitmq-server-0 leads q1: %+v", res)
	}
}

// quorum-raft-health — quorum_skew pools raft terms per RabbitmqCLUSTER, never
// per namespace: a second cluster sharing the namespace must not
// judge the first cluster's terms (rabbitmq-quorum-heal hazard), and a member
// genuinely lagging its OWN cluster's max term by >= 2 flags.
func TestRabbitMQQuorumSkewClusterScoped(t *testing.T) {
	// Cluster alpha (term 10 across members) and cluster beta
	// (term 5) share namespace mq — beta must NOT flag even though
	// 10-5 >= 2 crosses namespaces.
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "raft_term") {
			terms := []probetest.PromTestSample{
				{Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-alpha-0"}, Value: 10},
				{Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-alpha-1"}, Value: 10},
				{Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-beta-0"}, Value: 5},
				{Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-beta-1"}, Value: 5},
			}
			for i := range terms {
				terms[i].Labels["pod_name"] = terms[i].Labels["pod"]
			}
			return terms
		}
		return nil
	})
	pods := []runtime.Object{}
	for _, n := range []string{"rabbitmq-alpha-0", "rabbitmq-alpha-1"} {
		pods = append(pods, rabbitMQClusterPod("mq", "alpha", n, true))
	}
	for _, n := range []string{"rabbitmq-beta-0", "rabbitmq-beta-1"} {
		pods = append(pods, rabbitMQClusterPod("mq", "beta", n, true))
	}
	cs := fake.NewSimpleClientset(pods...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	if res := NewRabbitMQQuorumHealthCheck(p).(*rabbitMQQuorumHealthCheck).
		Run(t.Context()); !res.Pass {
		t.Fatalf("cross-cluster term gap must not flag skew: %+v", res)
	}
	for _, pod := range []string{"rabbitmq-alpha-0", "rabbitmq-beta-1"} {
		if m := probetest.FindMetric(t, "node_automation_rabbitmq_quorum_unhealthy",
			map[string]string{"namespace": "mq", "pod": pod, "reason": "quorum_skew"}); m != nil {
			t.Fatalf("cross-cluster term gap must not flag %s", pod)
		}
	}
}

// A member lagging its OWN cluster's max term by >= 2 elections
// flags quorum_skew (alert-only — the pod survives the sweep).
func TestRabbitMQQuorumSkewFlagsLaggingMember(t *testing.T) {
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "raft_term") {
			terms := []probetest.PromTestSample{
				{Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0", "pod_name": "rabbitmq-server-0"}, Value: 10},
				{Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-1", "pod_name": "rabbitmq-server-1"}, Value: 10},
				{Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-2", "pod_name": "rabbitmq-server-2"}, Value: 7},
			}
			return terms
		}
		return nil
	})
	pods := []runtime.Object{}
	for _, n := range []string{"rabbitmq-server-0", "rabbitmq-server-1", "rabbitmq-server-2"} {
		pods = append(pods, rabbitMQMemberPod("mq", n, true))
	}
	cs := fake.NewSimpleClientset(pods...)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()

	res := probetest.Drive(t, t.Context(), p, NewRabbitMQQuorumHealthCheck(p))
	if res.Pass {
		t.Fatalf("an in-cluster term laggard must fail: %+v", res)
	}
	m := probetest.FindMetric(t, "node_automation_rabbitmq_quorum_unhealthy",
		map[string]string{"namespace": "mq", "pod": "rabbitmq-server-2",
			"reason": "quorum_skew"})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatal("quorum_skew gauge must flag the lagging member")
	}
	if _, err := cs.CoreV1().Pods("mq").
		Get(t.Context(), "rabbitmq-server-2", metav1.GetOptions{}); err != nil {
		t.Fatal("quorum_skew is alert-only — the pod must not be deleted")
	}
}

// ---------------------------------------------------------------------------
// heal-budget — the per-cluster heal budget.
// ---------------------------------------------------------------------------

// At most ONE member pod per RabbitmqCluster is deleted per sweep,
// even when several qualify: the first delivered delete decrements
// the Ready census AND sets the per-cluster break, so a sweep can
// never halve a cluster. Here the stuck-unready pod heals first
// (2 Ready siblings), the census drops to 1 — and the persisted
// alarm on the still-Ready member plus the second unready member
// both stay untouched this sweep.
func TestRabbitMQQuorumOnePodPerClusterPerSweep(t *testing.T) {
	srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
		if strings.Contains(query, "file_descriptor_limit") {
			return []probetest.PromTestSample{{
				Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0"},
				Value:  1,
			}}
		}
		return nil
	})
	base := time.Now()
	alarmedReady := rabbitMQMemberPod("mq", "rabbitmq-server-0", true)
	alarmedReady.Annotations = map[string]string{
		kube.AnnoFirstSeenRabbitQuorum: `{"prom/mq/rabbitmq-server-0":"` +
			base.Add(-15*time.Minute).UTC().Format(time.RFC3339) + `"}`}
	r2 := rabbitMQMemberPod("mq", "rabbitmq-server-1", true)
	unready1 := rabbitMQMemberPod("mq", "rabbitmq-server-2", false)
	unready1.Status.Conditions[0].LastTransitionTime = metav1.NewTime(
		base.Add(-15 * time.Minute))
	unready2 := rabbitMQMemberPod("mq", "rabbitmq-server-3", false)
	unready2.Status.Conditions[0].LastTransitionTime = metav1.NewTime(
		base.Add(-15 * time.Minute))
	cs := fake.NewSimpleClientset(rabbitMQClusterSTS("mq", "rabbitmq", 3), alarmedReady, r2, unready1, unready2)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.Cfg.HTTPContent.URL = srv.URL
	p.HTTPClient = srv.Client()
	p.Now = func() time.Time { return base }

	res := probetest.Drive(t, t.Context(), p, NewRabbitMQQuorumHealthCheck(p))
	if res.Pass {
		t.Fatal("the sweep must still FAIL on the findings")
	}
	deleted, alive := 0, 0
	for _, name := range []string{
		"rabbitmq-server-0", "rabbitmq-server-2", "rabbitmq-server-3"} {
		if _, err := cs.CoreV1().Pods("mq").
			Get(t.Context(), name, metav1.GetOptions{}); apierrors.IsNotFound(err) {
			deleted++
			continue
		}
		alive++
	}
	if deleted != 1 || alive != 2 {
		t.Fatalf("exactly one pod per cluster per sweep may heal: "+
			"deleted=%d alive=%d", deleted, alive)
	}
	if _, err := cs.CoreV1().Pods("mq").
		Get(t.Context(), "rabbitmq-server-2", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("the first stuck-unready candidate must be the one healed, err=%v", err)
	}
}

func TestRabbitSeriesClusterID(t *testing.T) {
	if got := rabbitSeriesClusterID(promq.Sample{Metric: map[string]string{"rabbitmq_cluster": "rmq-a", "cluster": "other"}}); got != "rmq-a" {
		t.Fatalf("got %q, want rmq-a", got)
	}
	if got := rabbitSeriesClusterID(promq.Sample{Metric: map[string]string{"instance": "10.0.0.1:15692"}}); got != "10.0.0.1:15692" {
		t.Fatalf("got %q, want 10.0.0.1:15692", got)
	}
	if got := rabbitSeriesClusterID(promq.Sample{}); got != "-" {
		t.Fatalf("got %q, want -", got)
	}
}

func TestRabbitMQB27VanishedPodNoSilentFailureAndPresenceGate(t *testing.T) {
	t.Run("B27 vanished pod Prom series does not fail check without emitting gauge", func(t *testing.T) {
		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, "file_descriptor_limit") {
				return []probetest.PromTestSample{{
					// RabbitMQ pod vanished before census, stale Prom series remains.
					Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-gone"},
					Value:  1,
				}}
			}
			return nil
		})
		// Keep one live healthy rabbitmq pod so census is non-empty and PromQL runs.
		cs := fake.NewSimpleClientset(rabbitMQMemberPod("mq", "rabbitmq-server-0", true))
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewRabbitMQQuorumHealthCheck(p).(*rabbitMQQuorumHealthCheck)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()

		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass {
			t.Fatalf("stale Prom series for already-vanished pod must NOT fail check without emitting gauge, got %+v", res)
		}
	})

	t.Run("presence gate skips PromQL when 0 RabbitMQ pods exist", func(t *testing.T) {
		var promHits atomic.Int32
		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			promHits.Add(1)
			return nil
		})
		cs := fake.NewSimpleClientset()
		p := probetest.NewDeps(cs, probetest.OpDyn())
		chk := NewRabbitMQQuorumHealthCheck(p).(*rabbitMQQuorumHealthCheck)
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()

		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("expected Pass without RabbitMQ pods, got %+v", res)
		}
		if promHits.Load() != 0 {
			t.Fatalf("expected 0 PromQL queries when 0 RabbitMQ pods exist, got %d", promHits.Load())
		}
	})
}

func TestRabbitMQQuorumDynamicFiveNodeCluster(t *testing.T) {
	t.Run("three of five ready blocks delete of alarmed-ready pod (other=2 < quorum=3)", func(t *testing.T) {
		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, "file_descriptor_limit") {
				return []probetest.PromTestSample{{
					Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0"},
					Value:  1,
				}}
			}
			return nil
		})
		base := time.Now()
		p0 := rabbitMQMemberPod("mq", "rabbitmq-server-0", true)
		p0.Annotations = map[string]string{
			kube.AnnoFirstSeenRabbitQuorum: `{"prom/mq/rabbitmq-server-0":"` +
				base.Add(-15*time.Minute).UTC().Format(time.RFC3339) + `"}`}
		u3 := rabbitMQMemberPod("mq", "rabbitmq-server-3", false)
		u3.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-2 * time.Minute))
		u4 := rabbitMQMemberPod("mq", "rabbitmq-server-4", false)
		u4.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-2 * time.Minute))
		cs := fake.NewSimpleClientset(
			rabbitMQClusterSTS("mq", "rabbitmq", 5),
			p0,
			rabbitMQMemberPod("mq", "rabbitmq-server-1", true),
			rabbitMQMemberPod("mq", "rabbitmq-server-2", true),
			u3,
			u4,
		)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		p.Now = func() time.Time { return base }

		if res := probetest.Drive(t, t.Context(), p, NewRabbitMQQuorumHealthCheck(p)); res.Pass {
			t.Fatal("alarm must FAIL")
		}
		if _, err := cs.CoreV1().Pods("mq").Get(t.Context(), "rabbitmq-server-0", metav1.GetOptions{}); err != nil {
			t.Fatalf("3/5 Ready must NOT delete alarmed-ready pod (would leave 2/5 < quorum 3), err=%v", err)
		}
	})

	t.Run("four of five ready allows delete of alarmed-ready pod (other=3 >= quorum=3)", func(t *testing.T) {
		srv, _ := probetest.PromTestServer(t, func(query string) []probetest.PromTestSample {
			if strings.Contains(query, "file_descriptor_limit") {
				return []probetest.PromTestSample{{
					Labels: map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0"},
					Value:  1,
				}}
			}
			return nil
		})
		base := time.Now()
		p0 := rabbitMQMemberPod("mq", "rabbitmq-server-0", true)
		p0.Annotations = map[string]string{
			kube.AnnoFirstSeenRabbitQuorum: `{"prom/mq/rabbitmq-server-0":"` +
				base.Add(-15*time.Minute).UTC().Format(time.RFC3339) + `"}`}
		u4 := rabbitMQMemberPod("mq", "rabbitmq-server-4", false)
		u4.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-2 * time.Minute))
		cs := fake.NewSimpleClientset(
			rabbitMQClusterSTS("mq", "rabbitmq", 5),
			p0,
			rabbitMQMemberPod("mq", "rabbitmq-server-1", true),
			rabbitMQMemberPod("mq", "rabbitmq-server-2", true),
			rabbitMQMemberPod("mq", "rabbitmq-server-3", true),
			u4,
		)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		p.Now = func() time.Time { return base }

		_ = probetest.Drive(t, t.Context(), p, NewRabbitMQQuorumHealthCheck(p))
		if _, err := cs.CoreV1().Pods("mq").Get(t.Context(), "rabbitmq-server-0", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("4/5 Ready should heal rabbitmq-server-0 (leaves 3/5 == quorum 3), err=%v", err)
		}
	})
}

func TestRabbitMQQuorumRejectsUnownedPodAndMissingSTS(t *testing.T) {
	t.Run("unowned pod with cluster label returns 0 siblings and does not inflate Ready tally", func(t *testing.T) {
		unowned := probetest.PodWithPhase("mq", "rabbitmq-server-0", corev1.PodRunning, true, time.Hour)
		unowned.Labels = map[string]string{
			"app.kubernetes.io/name":      "rabbitmq",
			"app.kubernetes.io/part-of":   "rabbitmq",
			"app.kubernetes.io/component": "rabbitmq",
		}
		if got := rabbitReadySiblings(map[string]int{"mq/rabbitmq-server": 3}, unowned); got != 0 {
			t.Fatalf("rabbitReadySiblings(unowned) = %d, want 0", got)
		}

		rsPod := probetest.PodWithPhase("mq", "rabbitmq-decoy-abc", corev1.PodRunning, true, time.Hour)
		rsPod.Labels = map[string]string{
			"app.kubernetes.io/name":      "rabbitmq",
			"app.kubernetes.io/part-of":   "rabbitmq",
			"app.kubernetes.io/component": "rabbitmq",
		}
		rsPod.OwnerReferences = []metav1.OwnerReference{{
			APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "rabbitmq-decoy-rs",
			UID: types.UID("rs-decoy"), Controller: ptr.To(true),
		}}
		if got := rabbitReadySiblings(map[string]int{"mq/rabbitmq-server": 3}, rsPod); got != 0 {
			t.Fatalf("rabbitReadySiblings(ReplicaSet-owned) = %d, want 0", got)
		}

		// Second StatefulSet carrying the same app.kubernetes.io/name=rabbitmq label must not inflate quorum.
		otherSTS := &appsv1.StatefulSet{
			ObjectMeta: metav1.ObjectMeta{Namespace: "mq", Name: "other-rabbitmq-server", UID: types.UID("sts-other")},
			Spec:       appsv1.StatefulSetSpec{Replicas: ptr.To(int32(3))},
		}
		otherPod := rabbitMQClusterPod("mq", "rabbitmq", "other-rabbitmq-server-0", true)
		otherPod.OwnerReferences[0].Name = "other-rabbitmq-server"
		otherPod.OwnerReferences[0].UID = types.UID("sts-other")

		// Stuck unready pod with only 1 real owned sibling + unowned/ReplicaSet/other-STS labeled siblings must NOT heal.
		bad := rabbitMQMemberPod("mq", "rabbitmq-server-1", false)
		bad.Status.Conditions[0].LastTransitionTime = metav1.NewTime(time.Now().Add(-15 * time.Minute))
		r2 := rabbitMQMemberPod("mq", "rabbitmq-server-2", true)
		cs := fake.NewSimpleClientset(rabbitMQClusterSTS("mq", "rabbitmq", 3), otherSTS, unowned, rsPod, otherPod, bad, r2)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		_ = probetest.Drive(t, t.Context(), p, NewRabbitMQQuorumHealthCheck(p))
		if _, err := cs.CoreV1().Pods("mq").Get(t.Context(), "rabbitmq-server-1", metav1.GetOptions{}); err != nil {
			t.Fatalf("unowned/ReplicaSet/other-STS labeled pods inflated quorum census and caused unsafe delete: %v", err)
		}
	})

	t.Run("missing owning StatefulSet or nil Spec.Replicas fails closed", func(t *testing.T) {
		bad := rabbitMQMemberPod("mq", "rabbitmq-server-0", false)
		bad.Status.Conditions[0].LastTransitionTime = metav1.NewTime(time.Now().Add(-15 * time.Minute))
		r1 := rabbitMQMemberPod("mq", "rabbitmq-server-1", true)
		r2 := rabbitMQMemberPod("mq", "rabbitmq-server-2", true)
		stsNil := &appsv1.StatefulSet{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "mq",
				Name:      "rabbitmq-server",
				UID:       types.UID("sts-mq-rabbitmq"),
			},
		}
		cs := fake.NewSimpleClientset(stsNil, bad, r1, r2)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		_ = probetest.Drive(t, t.Context(), p, NewRabbitMQQuorumHealthCheck(p))
		if _, err := cs.CoreV1().Pods("mq").Get(t.Context(), "rabbitmq-server-0", metav1.GetOptions{}); err != nil {
			t.Fatalf("nil Spec.Replicas must fail closed, err=%v", err)
		}
	})
}

func TestRabbitMQStuckUnreadyRecoveryAndDeletionWithoutProm(t *testing.T) {
	t.Run("stuck_unready recovers when Prometheus is unconfigured", func(t *testing.T) {
		rabbitMQQuorumUnhealthyGauge.Reset()
		base := time.Now()
		// 1-of-2 Ready: stuck_unready emits gauge without deleting pod.
		bad := rabbitMQClusterPod("mq", "rabbitmq", "rabbitmq-server-0", false)
		bad.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-15 * time.Minute))
		r1 := rabbitMQClusterPod("mq", "rabbitmq", "rabbitmq-server-1", true)
		cs := fake.NewSimpleClientset(rabbitMQClusterSTS("mq", "rabbitmq", 3), bad, r1)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = ""
		p.Cfg.HTTPContent.AutoDetect = false
		p.Cfg.HTTPContent.URLExplicit = false
		probetest.FreezeNow(p, base)

		chk := NewRabbitMQQuorumHealthCheck(p).(*rabbitMQQuorumHealthCheck)
		if res := probetest.Drive(t, t.Context(), chk.Deps, chk); res.Pass {
			t.Fatal("stuck_unready must FAIL")
		}
		if m := probetest.FindMetric(t, "node_automation_rabbitmq_quorum_unhealthy",
			map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0", "reason": "stuck_unready"}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("expected stuck_unready gauge=1, got %v", m)
		}

		// Pod recovers Ready -> next sweep with Prometheus unconfigured must PASS and clear gauge.
		recovered := bad.DeepCopy()
		recovered.Status.Conditions[0].Status = corev1.ConditionTrue
		recovered.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(2 * time.Minute))
		if _, err := cs.CoreV1().Pods("mq").UpdateStatus(t.Context(), recovered, metav1.UpdateOptions{}); err != nil {
			t.Fatalf("update pod status: %v", err)
		}
		probetest.FreezeNow(p, base.Add(5*time.Minute))
		if res := probetest.Drive(t, t.Context(), chk.Deps, chk); !res.Pass {
			t.Fatalf("recovered stuck_unready latched without Prometheus: %+v", res)
		}
		if m := probetest.FindMetric(t, "node_automation_rabbitmq_quorum_unhealthy",
			map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0", "reason": "stuck_unready"}); m != nil {
			t.Fatalf("recovered stuck_unready gauge leaked: %v", m)
		}
	})

	t.Run("Prom outage excludes stuck_unready and prunes deleted pods from carry", func(t *testing.T) {
		rabbitMQQuorumUnhealthyGauge.Reset()
		base := time.Now()
		var promDown atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if promDown.Load() {
				http.Error(w, "prom down", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.FormValue("query"), "file_descriptor_limit") {
				_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"mq","pod":"rabbitmq-server-1"},"value":[1700000000,"1"]},{"metric":{"namespace":"mq","pod":"rabbitmq-server-2"},"value":[1700000000,"1"]}]}}`))
				return
			}
			_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"vector","result":[]}}`))
		}))
		defer srv.Close()

		bad := rabbitMQClusterPod("mq", "rabbitmq", "rabbitmq-server-0", false)
		bad.Status.Conditions[0].LastTransitionTime = metav1.NewTime(base.Add(-15 * time.Minute))
		r1 := rabbitMQClusterPod("mq", "rabbitmq", "rabbitmq-server-1", true)
		r2 := rabbitMQClusterPod("mq", "rabbitmq", "rabbitmq-server-2", true)
		cs := fake.NewSimpleClientset(rabbitMQClusterSTS("mq", "rabbitmq", 3), bad, r1, r2)
		p := probetest.NewDeps(cs, probetest.OpDyn())
		p.Cfg.HTTPContent.URL = srv.URL
		p.HTTPClient = srv.Client()
		probetest.FreezeNow(p, base)

		chk := NewRabbitMQQuorumHealthCheck(p).(*rabbitMQQuorumHealthCheck)
		_ = probetest.Drive(t, t.Context(), chk.Deps, chk)

		// Delete rabbitmq-server-2, make rabbitmq-server-0 Ready, and fail Prom.
		_ = cs.CoreV1().Pods("mq").Delete(t.Context(), "rabbitmq-server-2", metav1.DeleteOptions{})
		rec := bad.DeepCopy()
		rec.Status.Conditions[0].Status = corev1.ConditionTrue
		_, _ = cs.CoreV1().Pods("mq").UpdateStatus(t.Context(), rec, metav1.UpdateOptions{})
		promDown.Store(true)

		probetest.FreezeNow(p, base.Add(5*time.Minute))
		res := probetest.Drive(t, t.Context(), chk.Deps, chk)
		if res.Pass {
			t.Fatal("expected live rabbitmq-server-1 fd_limit_alarm carried during Prom outage")
		}
		if m := probetest.FindMetric(t, "node_automation_rabbitmq_quorum_unhealthy",
			map[string]string{"namespace": "mq", "pod": "rabbitmq-server-0", "reason": "stuck_unready"}); m != nil {
			t.Fatalf("stuck_unready must not carry during Prom outage: %v", m)
		}
		if m := probetest.FindMetric(t, "node_automation_rabbitmq_quorum_unhealthy",
			map[string]string{"namespace": "mq", "pod": "rabbitmq-server-2", "reason": "fd_limit_alarm"}); m != nil {
			t.Fatalf("deleted pod must be pruned from carry: %v", m)
		}
		if m := probetest.FindMetric(t, "node_automation_rabbitmq_quorum_unhealthy",
			map[string]string{"namespace": "mq", "pod": "rabbitmq-server-1", "reason": "fd_limit_alarm"}); m == nil || m.GetGauge().GetValue() != 1 {
			t.Fatalf("live pod Prom alarm must carry during Prom outage, got %v", m)
		}
	})
}
