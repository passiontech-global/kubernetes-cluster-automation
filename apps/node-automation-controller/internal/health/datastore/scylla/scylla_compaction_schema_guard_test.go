// scylla_compaction_schema_guard_test.go — coverage for the
// scylla-compaction-schema-guard check: backlog gauge above the
// threshold and divergent coordinator schema versions.
package scylla

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
)

// scyllaMember builds a Ready Scylla member pod carrying the cluster
// label and the given podIP.
func scyllaMember(ns, name, cluster, ip string) *corev1.Pod {
	pod := probetest.PodWithPhase(ns, name, corev1.PodRunning, true, time.Hour)
	pod.Labels = map[string]string{scyllaClusterLabel: cluster}
	pod.Status.PodIP = ip
	return pod
}

// scyllaMetricsTransport serves per-IP :9180/metrics bodies.
func scyllaMetricsTransport(bodies map[string]string) *testutil.StubTransport {
	return &testutil.StubTransport{Fn: func(r *http.Request) (*http.Response, error) {
		ip := strings.Split(r.URL.Host, ":")[0]
		if body, ok := bodies[ip]; ok {
			return testutil.ProbeResponse(200, body), nil
		}
		return testutil.ProbeResponse(500, ""), nil
	}}
}

func TestScyllaCompactionBacklogFails(t *testing.T) {
	pod := scyllaMember("scylla", "scylla-dc1-0", "dc1", "10.0.0.1")
	cs := fake.NewSimpleClientset(pod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.HTTPClient = &http.Client{Transport: scyllaMetricsTransport(map[string]string{
		"10.0.0.1": "scylla_compaction_manager_pending_compactions{shard=\"0\"} 250\n" +
			"scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n",
	})}
	res := probetest.Drive(t, t.Context(), p, NewScyllaCompactionSchemaGuardCheck(p))
	if res.Pass {
		t.Fatalf("backlog >%d must fail: %+v", scyllaCompactionBacklogMax, res)
	}
	if !strings.Contains(res.Why, "scylla-dc1-0") {
		t.Fatalf("why missing pod: %q", res.Why)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_scylla_compaction_backlog",
		map[string]string{"namespace": "scylla", "pod": "scylla-dc1-0"}); !ok || v != 250 {
		t.Fatalf("backlog gauge = %v,%v want 250,true", v, ok)
	}
}

func TestScyllaSchemaSplitFails(t *testing.T) {
	p1 := scyllaMember("scylla", "scylla-dc1-0", "dc1", "10.0.0.1")
	p2 := scyllaMember("scylla", "scylla-dc1-1", "dc1", "10.0.0.2")
	cs := fake.NewSimpleClientset(p1, p2)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.HTTPClient = &http.Client{Transport: scyllaMetricsTransport(map[string]string{
		"10.0.0.1": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n",
		"10.0.0.2": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 9\n",
	})}
	res := probetest.Drive(t, t.Context(), p, NewScyllaCompactionSchemaGuardCheck(p))
	if res.Pass {
		t.Fatalf("divergent schema versions must fail: %+v", res)
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_scylla_schema_split",
		map[string]string{"namespace": "scylla", "cluster": "dc1"}); !ok || v != 1 {
		t.Fatalf("carried split gauge = %v,%v want 1,true", v, ok)
	}
}

func scyllaSTSMember(ns, name, cluster, ip, stsName string, ready bool) *corev1.Pod {
	pod := probetest.PodWithPhase(ns, name, corev1.PodRunning, ready, time.Hour)
	pod.UID = types.UID("uid-" + name)
	pod.Spec.NodeName = "w-" + name
	pod.Labels = map[string]string{scyllaClusterLabel: cluster}
	pod.Status.PodIP = ip
	pod.OwnerReferences = []metav1.OwnerReference{{
		APIVersion: "apps/v1",
		Kind:       "StatefulSet",
		Name:       stsName,
		UID:        types.UID("sts-" + stsName),
		Controller: ptr.To(true),
	}}
	return pod
}

func makeScyllaSTS(ns, name, cluster string, replicas int32) *appsv1.StatefulSet {
	return &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      name,
			UID:       types.UID("sts-" + name),
			Labels:    map[string]string{scyllaClusterLabel: cluster},
		},
		Spec: appsv1.StatefulSetSpec{
			Replicas: ptr.To(replicas),
		},
	}
}

func TestScyllaSchemaSplitOptInSinglePodBounceAndSafetyGuards(t *testing.T) {
	base := time.Date(2026, 12, 6, 16, 0, 0, 0, time.UTC)

	t.Run("opt-in default false leaves divergent pod untouched", func(t *testing.T) {
		testutil.CleanupMetric(t, scyllaSchemaSplitGauge, "scylla", "dc1")
		sts := makeScyllaSTS("scylla", "scylla-dc1", "dc1", 3)
		p0 := scyllaSTSMember("scylla", "scylla-dc1-0", "dc1", "10.0.0.1", "scylla-dc1", true)
		p1 := scyllaSTSMember("scylla", "scylla-dc1-1", "dc1", "10.0.0.2", "scylla-dc1", true)
		p2 := scyllaSTSMember("scylla", "scylla-dc1-2", "dc1", "10.0.0.3", "scylla-dc1", true)
		cs := fake.NewSimpleClientset(sts, p0, p1, p2)
		var deletes atomic.Int32
		cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			deletes.Add(1)
			return false, nil, nil
		})
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.HTTPClient = &http.Client{Transport: scyllaMetricsTransport(map[string]string{
			"10.0.0.1": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n",
			"10.0.0.2": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n",
			"10.0.0.3": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 9\n",
		})}
		probetest.FreezeNow(d, base)
		_ = probetest.Drive(t, t.Context(), d, NewScyllaCompactionSchemaGuardCheck(d))
		if deletes.Load() != 0 {
			t.Fatalf("default opt-in false must not delete divergent pod, got %d", deletes.Load())
		}
	})

	t.Run("enabled + >=2 divergent pods is blocked", func(t *testing.T) {
		testutil.CleanupMetric(t, scyllaSchemaSplitGauge, "scylla", "dc2")
		t.Setenv(EnvScyllaSchemaSplitHealEnabled, "true")
		sts := makeScyllaSTS("scylla", "scylla-dc2", "dc2", 5)
		p0 := scyllaSTSMember("scylla", "scylla-dc2-0", "dc2", "10.0.0.1", "scylla-dc2", true)
		p1 := scyllaSTSMember("scylla", "scylla-dc2-1", "dc2", "10.0.0.2", "scylla-dc2", true)
		p2 := scyllaSTSMember("scylla", "scylla-dc2-2", "dc2", "10.0.0.3", "scylla-dc2", true)
		p3 := scyllaSTSMember("scylla", "scylla-dc2-3", "dc2", "10.0.0.4", "scylla-dc2", true)
		p4 := scyllaSTSMember("scylla", "scylla-dc2-4", "dc2", "10.0.0.5", "scylla-dc2", true)
		cs := fake.NewSimpleClientset(sts, p0, p1, p2, p3, p4)
		var deletes atomic.Int32
		cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			deletes.Add(1)
			return false, nil, nil
		})
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.HTTPClient = &http.Client{Transport: scyllaMetricsTransport(map[string]string{
			"10.0.0.1": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n",
			"10.0.0.2": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n",
			"10.0.0.3": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n",
			"10.0.0.4": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 9\n",
			"10.0.0.5": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 9\n",
		})}
		probetest.FreezeNow(d, base)
		_ = probetest.Drive(t, t.Context(), d, NewScyllaCompactionSchemaGuardCheck(d))
		if deletes.Load() != 0 {
			t.Fatalf(">=2 divergent pods must be blocked, got %d deletes", deletes.Load())
		}
	})

	t.Run("enabled + under-quorum is blocked", func(t *testing.T) {
		testutil.CleanupMetric(t, scyllaSchemaSplitGauge, "scylla", "dc3")
		t.Setenv(EnvScyllaSchemaSplitHealEnabled, "true")
		// want=5 (quorum=3), only 2 on majority v7 -> 2 < 3 -> under quorum!
		sts := makeScyllaSTS("scylla", "scylla-dc3", "dc3", 5)
		p0 := scyllaSTSMember("scylla", "scylla-dc3-0", "dc3", "10.0.0.1", "scylla-dc3", true)
		p1 := scyllaSTSMember("scylla", "scylla-dc3-1", "dc3", "10.0.0.2", "scylla-dc3", true)
		p2 := scyllaSTSMember("scylla", "scylla-dc3-2", "dc3", "10.0.0.3", "scylla-dc3", true)
		p3 := scyllaSTSMember("scylla", "scylla-dc3-3", "dc3", "10.0.0.4", "scylla-dc3", false)
		p4 := scyllaSTSMember("scylla", "scylla-dc3-4", "dc3", "10.0.0.5", "scylla-dc3", false)
		cs := fake.NewSimpleClientset(sts, p0, p1, p2, p3, p4)
		var deletes atomic.Int32
		cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			deletes.Add(1)
			return false, nil, nil
		})
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.HTTPClient = &http.Client{Transport: scyllaMetricsTransport(map[string]string{
			"10.0.0.1": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n",
			"10.0.0.2": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n",
			"10.0.0.3": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 9\n",
		})}
		probetest.FreezeNow(d, base)
		_ = probetest.Drive(t, t.Context(), d, NewScyllaCompactionSchemaGuardCheck(d))
		if deletes.Load() != 0 {
			t.Fatalf("under-quorum cluster must be blocked, got %d deletes", deletes.Load())
		}
	})

	t.Run("single divergent pod + healthy quorum UID-deleted once, respects 2h cooldown and TargetBreaker", func(t *testing.T) {
		testutil.CleanupMetric(t, scyllaSchemaSplitGauge, "scylla", "dc-heal")
		t.Setenv(EnvScyllaSchemaSplitHealEnabled, "true")
		sts := makeScyllaSTS("scylla", "scylla-dch", "dc-heal", 3)
		p0 := scyllaSTSMember("scylla", "scylla-dch-0", "dc-heal", "10.0.0.1", "scylla-dch", true)
		p1 := scyllaSTSMember("scylla", "scylla-dch-1", "dc-heal", "10.0.0.2", "scylla-dch", true)
		p2 := scyllaSTSMember("scylla", "scylla-dch-2", "dc-heal", "10.0.0.3", "scylla-dch", true)
		cs := fake.NewSimpleClientset(sts, p0, p1, p2)

		var uidDeletes atomic.Int32
		cs.PrependReactor("delete", "pods", func(act ktesting.Action) (bool, runtime.Object, error) {
			opts := act.(ktesting.DeleteAction).GetDeleteOptions()
			if opts.Preconditions != nil && opts.Preconditions.UID != nil && *opts.Preconditions.UID != "" {
				uidDeletes.Add(1)
			}
			return false, nil, nil
		})
		pol := heal.NewPolicy()
		pol.ConfigureBudget(10, 48*time.Hour)
		pol.ConfigureTargetBreaker(1, 24*time.Hour)
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.Policy = pol
		d.HTTPClient = &http.Client{Transport: scyllaMetricsTransport(map[string]string{
			"10.0.0.1": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n",
			"10.0.0.2": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n",
			"10.0.0.3": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 9\n",
		})}
		chk := NewScyllaCompactionSchemaGuardCheck(d)

		probetest.FreezeNow(d, base)
		_ = probetest.Drive(t, t.Context(), d, chk)
		if _, err := cs.CoreV1().Pods("scylla").Get(t.Context(), "scylla-dch-2", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("expected divergent pod scylla-dch-2 deleted, err=%v", err)
		}
		if uidDeletes.Load() != 1 {
			t.Fatalf("expected 1 UIDDeleteOptions delete, got %d", uidDeletes.Load())
		}

		// Recreate divergent pod within 2h cooldown (+1h) -> 2h cooldown blocks!
		_, _ = cs.CoreV1().Pods("scylla").Create(t.Context(), scyllaSTSMember("scylla", "scylla-dch-2", "dc-heal", "10.0.0.3", "scylla-dch", true), metav1.CreateOptions{})
		probetest.FreezeNow(d, base.Add(time.Hour))
		_ = probetest.Drive(t, t.Context(), d, chk)
		if _, err := cs.CoreV1().Pods("scylla").Get(t.Context(), "scylla-dch-2", metav1.GetOptions{}); err != nil {
			t.Fatalf("2h cooldown must preserve scylla-dch-2 at +1h, err=%v", err)
		}

		// Past 2h cooldown (+2h05m) -> TargetBreaker limit=1 blocks 2nd delete!
		probetest.FreezeNow(d, base.Add(2*time.Hour+5*time.Minute))
		_ = probetest.Drive(t, t.Context(), d, chk)
		if _, err := cs.CoreV1().Pods("scylla").Get(t.Context(), "scylla-dch-2", metav1.GetOptions{}); err != nil {
			t.Fatalf("TargetBreaker must preserve scylla-dch-2 after 2h cooldown, err=%v", err)
		}
	})

	t.Run("ScopeAny blocks delete when another node is cordoned", func(t *testing.T) {
		testutil.CleanupMetric(t, scyllaSchemaSplitGauge, "scylla", "dc-any")
		t.Setenv(EnvScyllaSchemaSplitHealEnabled, "true")
		sts := makeScyllaSTS("scylla", "scylla-dca", "dc-any", 3)
		p0 := scyllaSTSMember("scylla", "scylla-dca-0", "dc-any", "10.0.0.1", "scylla-dca", true)
		p1 := scyllaSTSMember("scylla", "scylla-dca-1", "dc-any", "10.0.0.2", "scylla-dca", true)
		p2 := scyllaSTSMember("scylla", "scylla-dca-2", "dc-any", "10.0.0.3", "scylla-dca", true)
		// Node holding p0 (majority peer) is cordoned while p2's node is uncordoned -> ScopeAny must block!
		cordonedOther := &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: p0.Spec.NodeName},
			Spec: corev1.NodeSpec{
				Unschedulable: true,
				Taints: []corev1.Taint{{
					Key:       corev1.TaintNodeUnschedulable,
					Effect:    corev1.TaintEffectNoSchedule,
					TimeAdded: ptr.To(metav1.NewTime(base.Add(-5 * time.Minute))),
				}},
			},
		}
		cs := fake.NewSimpleClientset(sts, p0, p1, p2, cordonedOther)
		var deletes atomic.Int32
		cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			deletes.Add(1)
			return false, nil, nil
		})
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.HTTPClient = &http.Client{Transport: scyllaMetricsTransport(map[string]string{
			"10.0.0.1": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n",
			"10.0.0.2": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n",
			"10.0.0.3": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 9\n",
		})}
		probetest.FreezeNow(d, base)
		_ = probetest.Drive(t, t.Context(), d, NewScyllaCompactionSchemaGuardCheck(d))
		if deletes.Load() != 0 {
			t.Fatalf("ScopeAny must block Scylla pod delete when another node is cordoned, got %d deletes", deletes.Load())
		}
	})

	t.Run("failed Ready-pod metrics scrape fails closed (0 deletes, carried split gauge stays live)", func(t *testing.T) {
		testutil.CleanupMetric(t, scyllaSchemaSplitGauge, "scylla", "dc-scrape")
		t.Setenv(EnvScyllaSchemaSplitHealEnabled, "true")
		sts := makeScyllaSTS("scylla", "scylla-dcs", "dc-scrape", 3)
		p0 := scyllaSTSMember("scylla", "scylla-dcs-0", "dc-scrape", "10.0.0.1", "scylla-dcs", true)
		p1 := scyllaSTSMember("scylla", "scylla-dcs-1", "dc-scrape", "10.0.0.2", "scylla-dcs", true)
		p2 := scyllaSTSMember("scylla", "scylla-dcs-2", "dc-scrape", "10.0.0.3", "scylla-dcs", true)
		cs := fake.NewSimpleClientset(sts, p0, p1, p2)
		var deletes atomic.Int32
		cs.PrependReactor("delete", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			deletes.Add(1)
			return false, nil, nil
		})
		// p0 scrape fails (missing from transport map), p1 and p2 have differing fresh schemas,
		// or carryLast holds stale p0 while p0 endpoint fails -> heal MUST fail-closed!
		bodies := map[string]string{
			"10.0.0.1": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n",
			"10.0.0.2": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n",
			"10.0.0.3": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n",
		}
		d := probetest.NewDeps(cs, probetest.OpDyn())
		d.HTTPClient = &http.Client{Transport: scyllaMetricsTransport(bodies)}
		chk := NewScyllaCompactionSchemaGuardCheck(d)

		// Sweep 1: uniform healthy baseline populates carryLast for all 3 pods.
		probetest.FreezeNow(d, base)
		if res := probetest.Drive(t, t.Context(), d, chk); !res.Pass {
			t.Fatalf("uniform sweep 1 must pass, got %+v", res)
		}
		// Sweep 2: p1 scrape dies while p2 reports v9 -> carried p0+p1 look like 2 vs 1 if not failed closed,
		// OR p0 fails on sweep 2 -> clusterScrapeIncomplete must block deletion!
		delete(bodies, "10.0.0.2")
		bodies["10.0.0.3"] = "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 9\n"
		probetest.FreezeNow(d, base.Add(time.Minute))
		res2 := probetest.Drive(t, t.Context(), d, chk)
		if res2.Pass {
			t.Fatalf("schema split with scrape failure must keep failing verdict, got %+v", res2)
		}
		if deletes.Load() != 0 {
			t.Fatalf("failed Ready-pod scrape must fail-closed with 0 deletes, got %d", deletes.Load())
		}
	})
}

func TestScyllaUniformVersionsPass(t *testing.T) {
	p1 := scyllaMember("scylla", "scylla-dc1-0", "dc1", "10.0.0.1")
	p2 := scyllaMember("scylla", "scylla-dc1-1", "dc1", "10.0.0.2")
	cs := fake.NewSimpleClientset(p1, p2)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	p.HTTPClient = &http.Client{Transport: scyllaMetricsTransport(map[string]string{
		"10.0.0.1": "scylla_compaction_manager_pending_compactions{shard=\"0\"} 12\n" +
			"scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n",
		"10.0.0.2": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n",
	})}
	res := probetest.Drive(t, t.Context(), p, NewScyllaCompactionSchemaGuardCheck(p))
	if !res.Pass {
		t.Fatalf("uniform schema + low backlog must pass: %+v", res)
	}
}

// scylla-shard-imbalance — a pod whose busiest shard is saturated (0.99) while the
// shard-average idles (~0.43) is the hot-partition skew: tracked on
// first sight, gauge + FAIL past the 10m window.
func TestScyllaShardImbalancePersists(t *testing.T) {
	testutil.CleanupMetric(t, scyllaShardImbalanceGauge, "scylla", "scylla-dc1-0")
	base := time.Now()
	pod := scyllaMember("scylla", "scylla-dc1-0", "dc1", "10.0.0.1")
	cs := fake.NewSimpleClientset(pod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewScyllaCompactionSchemaGuardCheck(p).(*scyllaCompactionSchemaGuardCheck)
	p.Now = func() time.Time { return base }
	p.HTTPClient = &http.Client{Transport: scyllaMetricsTransport(map[string]string{
		"10.0.0.1": "scylla_reactor_utilization{shard=\"0\"} 0.99\n" +
			"scylla_reactor_utilization{shard=\"1\"} 0.20\n" +
			"scylla_reactor_utilization{shard=\"2\"} 0.10\n" +
			"scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n",
	})}

	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("first skew sighting inside the window must pass: %+v", res)
	}
	p.Now = func() time.Time {
		return base.Add(scyllaShardImbalanceMinAge + time.Minute)
	}
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("persisted shard skew did not fail the check")
	}
	m := probetest.FindMetric(t, "node_automation_scylla_shard_imbalance",
		map[string]string{"namespace": "scylla", "pod": "scylla-dc1-0"})
	if m == nil || m.GetGauge().GetValue() != 1 {
		t.Fatalf("shard imbalance gauge = %v, want 1", m)
	}
}

// A pod with every shard busy is NOT the skew signature — a
// uniformly hot pod is load, not a hot partition.
func TestScyllaUniformHotShardsNoSkew(t *testing.T) {
	base := time.Now()
	pod := scyllaMember("scylla", "scylla-dc1-0", "dc1", "10.0.0.1")
	cs := fake.NewSimpleClientset(pod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewScyllaCompactionSchemaGuardCheck(p).(*scyllaCompactionSchemaGuardCheck)
	p.Now = func() time.Time { return base }
	p.HTTPClient = &http.Client{Transport: scyllaMetricsTransport(map[string]string{
		"10.0.0.1": "scylla_reactor_utilization{shard=\"0\"} 0.99\n" +
			"scylla_reactor_utilization{shard=\"1\"} 0.98\n" +
			"scylla_reactor_utilization{shard=\"2\"} 0.99\n",
	})}
	probetest.Drive(t, t.Context(), p, chk)
	p.Now = func() time.Time {
		return base.Add(scyllaShardImbalanceMinAge + time.Minute)
	}
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("uniformly hot shards must not read as imbalance: %+v", res)
	}
}

// scylla-shard-imbalance — a stall counter climbing between sweeps is a live
// overload stall: first scrape only stores the baseline, second
// scrape with +12 read timeouts emits the delta.
func TestScyllaOverloadStallDelta(t *testing.T) {
	testutil.CleanupMetric(t, scyllaOverloadStallGauge, "scylla", "scylla-dc1-0", scyllaOverloadReasonReadTimeouts)
	pod := scyllaMember("scylla", "scylla-dc1-0", "dc1", "10.0.0.1")
	cs := fake.NewSimpleClientset(pod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewScyllaCompactionSchemaGuardCheck(p).(*scyllaCompactionSchemaGuardCheck)
	bodies := map[string]string{
		"10.0.0.1": "scylla_storage_proxy_coordinator_read_timeouts{shard=\"0\"} 40\n" +
			"scylla_database_sstable_read_queue_overloads{shard=\"0\"} 3\n",
	}
	p.HTTPClient = &http.Client{Transport: scyllaMetricsTransport(bodies)}

	// First scrape only stores the counter baseline.
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("baseline scrape must pass: %+v", res)
	}
	bodies["10.0.0.1"] = "scylla_storage_proxy_coordinator_read_timeouts{shard=\"0\"} 52\n" +
		"scylla_database_sstable_read_queue_overloads{shard=\"0\"} 3\n"
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("climbing read-timeouts must fail the check")
	}
	m := probetest.FindMetric(t, "node_automation_scylla_overload_stall",
		map[string]string{"namespace": "scylla", "pod": "scylla-dc1-0",
			"reason": scyllaOverloadReasonReadTimeouts})
	if m == nil || m.GetGauge().GetValue() != 12 {
		t.Fatalf("overload stall gauge = %v, want delta 12", m)
	}
}

// A counter that DROPPED between sweeps means the pod restarted its
// counters — no delta, no stall reading.
func TestScyllaOverloadCounterReset(t *testing.T) {
	pod := scyllaMember("scylla", "scylla-dc1-0", "dc1", "10.0.0.1")
	cs := fake.NewSimpleClientset(pod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewScyllaCompactionSchemaGuardCheck(p).(*scyllaCompactionSchemaGuardCheck)
	bodies := map[string]string{
		"10.0.0.1": "scylla_database_querier_cache_drops{shard=\"0\"} 100\n",
	}
	p.HTTPClient = &http.Client{Transport: scyllaMetricsTransport(bodies)}
	probetest.Drive(t, t.Context(), p, chk)
	bodies["10.0.0.1"] = "scylla_database_querier_cache_drops{shard=\"0\"} 4\n"
	if res := probetest.Drive(t, t.Context(), p, chk); !res.Pass {
		t.Fatalf("counter reset must pass: %+v", res)
	}
}

// An inconclusive scrape ("can't tell") must not read as resolved:
// a pod whose :9180 fetch fails keeps its backlog gauge value and
// FAIL verdict alive instead of flapping the series off for a sweep.
func TestScyllaBacklogCarryForwardOnScrapeFailure(t *testing.T) {
	testutil.CleanupMetric(t, scyllaCompactionBacklogGauge, "scylla", "scylla-dc1-0")
	pod := scyllaMember("scylla", "scylla-dc1-0", "dc1", "10.0.0.1")
	cs := fake.NewSimpleClientset(pod)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewScyllaCompactionSchemaGuardCheck(p).(*scyllaCompactionSchemaGuardCheck)
	bodies := map[string]string{
		"10.0.0.1": "scylla_compaction_manager_pending_compactions{shard=\"0\"} 250\n",
	}
	p.HTTPClient = &http.Client{Transport: scyllaMetricsTransport(bodies)}
	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatal("backlog over threshold must fail")
	}
	// The metrics endpoint dies — inconclusive, not resolved.
	delete(bodies, "10.0.0.1")
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("failed scrape must carry the backlog verdict, not read it as resolved")
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_scylla_compaction_backlog",
		map[string]string{"namespace": "scylla", "pod": "scylla-dc1-0"}); !ok || v != 250 {
		t.Fatalf("carried backlog gauge = %v,%v want 250,true", v, ok)
	}
}

// Same carry for the schema split: one member's scrape gap must not
// collapse the divergent-version census back to uniform.
func TestScyllaSchemaSplitCarryForwardOnScrapeFailure(t *testing.T) {
	testutil.CleanupMetric(t, scyllaSchemaSplitGauge, "scylla", "dc1")
	p1 := scyllaMember("scylla", "scylla-dc1-0", "dc1", "10.0.0.1")
	p2 := scyllaMember("scylla", "scylla-dc1-1", "dc1", "10.0.0.2")
	cs := fake.NewSimpleClientset(p1, p2)
	p := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewScyllaCompactionSchemaGuardCheck(p).(*scyllaCompactionSchemaGuardCheck)
	bodies := map[string]string{
		"10.0.0.1": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n",
		"10.0.0.2": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 9\n",
	}
	p.HTTPClient = &http.Client{Transport: scyllaMetricsTransport(bodies)}
	if res := probetest.Drive(t, t.Context(), p, chk); res.Pass {
		t.Fatal("divergent schema versions must fail")
	}
	// Second member's endpoint dies — its last version set carries.
	delete(bodies, "10.0.0.2")
	res := probetest.Drive(t, t.Context(), p, chk)
	if res.Pass {
		t.Fatal("failed scrape must carry the schema-split verdict")
	}
	if v, ok := testutil.GaugeSeriesValue(t, "node_automation_scylla_schema_split",
		map[string]string{"namespace": "scylla", "cluster": "dc1"}); !ok || v != 1 {
		t.Fatalf("carried split gauge = %v,%v want 1,true", v, ok)
	}
}

func TestScyllaSchemaSplitBreakerDoesNotResetWhilePodRestartingOrScrapeIncomplete(t *testing.T) {
	testutil.CleanupMetric(t, scyllaSchemaSplitGauge, "scylla", "dc-rst")
	t.Setenv(EnvScyllaSchemaSplitHealEnabled, "true")
	base := time.Date(2026, 12, 6, 16, 30, 0, 0, time.UTC)

	sts := makeScyllaSTS("scylla", "scylla-rst", "dc-rst", 3)
	p0 := scyllaSTSMember("scylla", "scylla-rst-0", "dc-rst", "10.0.0.1", "scylla-rst", true)
	p1 := scyllaSTSMember("scylla", "scylla-rst-1", "dc-rst", "10.0.0.2", "scylla-rst", true)
	p2 := scyllaSTSMember("scylla", "scylla-rst-2", "dc-rst", "10.0.0.3", "scylla-rst", true)
	cs := fake.NewSimpleClientset(sts, p0, p1, p2)

	pol := heal.NewPolicy()
	pol.ConfigureBudget(10, 48*time.Hour)
	pol.ConfigureTargetBreaker(1, 24*time.Hour)

	bodies := map[string]string{
		"10.0.0.1": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n",
		"10.0.0.2": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n",
		"10.0.0.3": "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 9\n",
	}
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.Policy = pol
	d.HTTPClient = &http.Client{Transport: scyllaMetricsTransport(bodies)}
	chk := NewScyllaCompactionSchemaGuardCheck(d)

	// 1. First divergent sweep deletes scylla-rst-2 and arms TargetBreaker (limit=1).
	probetest.FreezeNow(d, base)
	_ = probetest.Drive(t, t.Context(), d, chk)
	if _, err := cs.CoreV1().Pods("scylla").Get(t.Context(), "scylla-rst-2", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected scylla-rst-2 deleted on sweep 1, err=%v", err)
	}

	// 2a. Missing pod (deleted, not yet recreated by STS; only p0+p1 scraped at version 7) -> MUST NOT reset breaker.
	probetest.FreezeNow(d, base.Add(30*time.Minute))
	_ = probetest.Drive(t, t.Context(), d, chk)

	// 2b. Restarting pod (NotReady) -> MUST NOT reset breaker.
	p2NotReady := scyllaSTSMember("scylla", "scylla-rst-2", "dc-rst", "10.0.0.3", "scylla-rst", false)
	_, _ = cs.CoreV1().Pods("scylla").Create(t.Context(), p2NotReady, metav1.CreateOptions{})
	probetest.FreezeNow(d, base.Add(time.Hour))
	_ = probetest.Drive(t, t.Context(), d, chk)

	// 2c. Ready pod with incomplete scrape (endpoint failing) -> MUST NOT reset breaker.
	_ = cs.CoreV1().Pods("scylla").Delete(t.Context(), "scylla-rst-2", metav1.DeleteOptions{})
	p2Ready := scyllaSTSMember("scylla", "scylla-rst-2", "dc-rst", "10.0.0.3", "scylla-rst", true)
	_, _ = cs.CoreV1().Pods("scylla").Create(t.Context(), p2Ready, metav1.CreateOptions{})
	delete(bodies, "10.0.0.3")
	probetest.FreezeNow(d, base.Add(90*time.Minute))
	_ = probetest.Drive(t, t.Context(), d, chk)

	// 3. Past 2h cooldown: scylla-rst-2 becomes Ready with divergent schema 9 -> breaker MUST still block delete!
	bodies["10.0.0.3"] = "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 9\n"
	probetest.FreezeNow(d, base.Add(2*time.Hour+5*time.Minute))
	_ = probetest.Drive(t, t.Context(), d, chk)
	if _, err := cs.CoreV1().Pods("scylla").Get(t.Context(), "scylla-rst-2", metav1.GetOptions{}); err != nil {
		t.Fatalf("TargetBreaker prematurely reset during restart/incomplete scrape; deleted scylla-rst-2: %v", err)
	}

	// 4. Positive control: when all want=3 pods are Running+Ready and report uniform fresh schema 7, breaker resets cleanly.
	bodies["10.0.0.3"] = "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 7\n"
	probetest.FreezeNow(d, base.Add(2*time.Hour+10*time.Minute))
	_ = probetest.Drive(t, t.Context(), d, chk)

	bodies["10.0.0.3"] = "scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 9\n"
	probetest.FreezeNow(d, base.Add(2*time.Hour+15*time.Minute))
	_ = probetest.Drive(t, t.Context(), d, chk)
	if _, err := cs.CoreV1().Pods("scylla").Get(t.Context(), "scylla-rst-2", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("expected scylla-rst-2 deleted after true uniform 3/3 recovery reset breaker, err=%v", err)
	}
}
