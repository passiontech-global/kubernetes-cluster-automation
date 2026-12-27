package scylla

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
)

func TestScyllaLabelValueIgnoresOpenMetricsExemplar(t *testing.T) {
	line := `scylla_reactor_utilization{shard="3",cluster="main"} 0.99 # {trace_id="deadbeef",shard="wrong"} 1.0 1700000000`
	val, ok := scyllaLabelValue(line, "shard")
	if !ok || val != "3" {
		t.Fatalf("scyllaLabelValue with OpenMetrics exemplar = (%q, %v), want (\"3\", true)", val, ok)
	}
	if _, ok := scyllaLabelValue(line, "trace_id"); ok {
		t.Fatal("exemplar label trace_id must not be parsed as a metric label")
	}
}

func TestScyllaCompactionSchemaGuard403CarriesAndFoldsLedgers(t *testing.T) {
	scyllaCompactionBacklogGauge.Reset()
	t.Cleanup(scyllaCompactionBacklogGauge.Reset)

	pod := scyllaMember("scylla", "db-0", "main", "10.0.0.10")
	forbidPods := false
	cs := fake.NewSimpleClientset(pod)
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		if forbidPods {
			return true, nil, apierrors.NewForbidden(corev1.Resource("pods"), "", errors.New("rbac"))
		}
		return false, nil, nil
	})
	d := probetest.NewDeps(cs, probetest.OpDyn())
	d.HTTPClient = &http.Client{Transport: scyllaMetricsTransport(map[string]string{
		"10.0.0.10": "scylla_compaction_manager_pending_compactions{shard=\"0\"} 250\n" +
			"scylla_storage_proxy_coordinator_schema_version{shard=\"0\"} 1\n",
	})}
	chk := NewScyllaCompactionSchemaGuardCheck(d)
	if res1 := probetest.Drive(t, t.Context(), d, chk); res1.Pass {
		t.Fatalf("sweep 1 expected FAIL on compaction backlog, got %+v", res1)
	}

	forbidPods = true
	res2 := probetest.Drive(t, t.Context(), d, chk)
	if res2.Pass || !strings.Contains(res2.Why, "compaction backlog") {
		t.Fatalf("sweep 2 on 403 expected carried FAIL folding backlog ledger, got %+v", res2)
	}
}

func TestScyllaClusterHealth403PreservesFirstSeenLedger(t *testing.T) {
	base := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "scylla",
			Name:      "db-rack-0",
			UID:       "uid-db-0",
			Labels:    map[string]string{scyllaClusterLabel: "main"},
		},
		Status: corev1.PodStatus{
			Phase:      corev1.PodRunning,
			PodIP:      "10.0.0.10",
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		},
	}
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "scylla",
			Name:      "db-rack-0",
			Labels: map[string]string{
				scyllaClusterLabel: "main",
				scyllaPodNameLabel: "db-rack-0",
			},
		},
		Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.10"},
	}
	es := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "scylla",
			Name:      "db-rack-0-abc",
			Labels:    map[string]string{discoveryv1.LabelServiceName: "db-rack-0"},
		},
		Endpoints: []discoveryv1.Endpoint{{
			Addresses:  []string{"10.0.0.99"}, // mismatched IP -> member_service_desync
			Conditions: discoveryv1.EndpointConditions{Ready: ptr.To(true)},
		}},
	}
	forbidPods := false
	cs := fake.NewSimpleClientset(pod, svc, es)
	cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
		if forbidPods {
			return true, nil, apierrors.NewForbidden(corev1.Resource("pods"), "", errors.New("rbac"))
		}
		return false, nil, nil
	})
	d := probetest.NewDeps(cs, probetest.OpDyn())
	chk := NewScyllaHealthCheck(d)

	// Sweep 1 at T0: observes member_service_desync in FirstSeenLedger (not yet matured).
	probetest.FreezeNow(d, base)
	if res1 := probetest.Drive(t, t.Context(), d, chk); !res1.Pass {
		t.Fatalf("sweep 1 expected PASS while warming up, got %+v", res1)
	}
	// Sweep 2 at T+4m: AllPods 403 must preserve FirstSeenLedger entry (not prune it).
	forbidPods = true
	probetest.FreezeNow(d, base.Add(4*time.Minute))
	_ = probetest.Drive(t, t.Context(), d, chk)

	// Sweep 3 at T+11m (>=10m from T0, <10m from T+4m): must mature and FAIL immediately!
	forbidPods = false
	probetest.FreezeNow(d, base.Add(11*time.Minute))
	res3 := probetest.Drive(t, t.Context(), d, chk)
	if res3.Pass {
		t.Fatalf("expected preserved FirstSeenLedger to mature at T+11m after transient 403, got %+v", res3)
	}
}
