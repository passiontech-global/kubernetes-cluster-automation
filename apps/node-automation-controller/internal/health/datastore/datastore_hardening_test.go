package datastore

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
)

func TestDatastoreWedgeGuardForcedDryRunNoRedirectExternalNameAndTLSMismatch(t *testing.T) {
	t.Cleanup(func() { dsWedgeGauge.Reset() })

	t.Run("rejects ServiceTypeExternalName and narrows kafkaReadyNS", func(t *testing.T) {
		extSvc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "logging", Name: "elasticsearch-ext"},
			Spec:       corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "169.254.169.254"},
		}
		if dsWedgeIsESService(extSvc) {
			t.Fatal("ServiceTypeExternalName must be rejected")
		}
		opPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kafka", Name: "strimzi-cluster-operator-abc"},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
		}
		expPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kafka", Name: "kafka-exporter-0"},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
		}
		brokerPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "kafka", Name: "events-kafka-0"},
			Status:     corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}},
		}
		if dsWedgeIsKafkaBrokerPod(opPod) || dsWedgeIsKafkaBrokerPod(expPod) {
			t.Fatal("operator/exporter pods must not count as Kafka brokers")
		}
		if !dsWedgeIsKafkaBrokerPod(brokerPod) {
			t.Fatal("events-kafka-0 must count as a Kafka broker")
		}
	})

	t.Run("disables redirects and respects forced dry-run on ES unblock PUT", func(t *testing.T) {
		t.Setenv("NODE_AUTOMATION_ES_UNBLOCK_ENABLED", "true")
		var redirectFollowed atomic.Int32
		redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			redirectFollowed.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(redirectTarget.Close)

		esRedirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, redirectTarget.URL, http.StatusFound)
		}))
		t.Cleanup(esRedirectSrv.Close)

		p := probetest.NewDeps(fake.NewSimpleClientset(), probetest.OpDyn())
		p.HTTPClient = esRedirectSrv.Client()
		chk := &dsWedgeGuardCheck{}
		if _, err := chk.fetchESReadOnlyIndices(t.Context(), p, esRedirectSrv.URL); err == nil {
			t.Fatal("expected 302 redirect to fail without following")
		}
		if redirectFollowed.Load() != 0 {
			t.Fatalf("redirect was followed %d times, want 0", redirectFollowed.Load())
		}

		// Forced dry-run (-mode=auditor) blocks ES PUT.
		var putCount atomic.Int32
		esSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut {
				putCount.Add(1)
				w.WriteHeader(http.StatusOK)
				return
			}
			_, _ = fmt.Fprint(w, `{"logs":{"settings":{"index":{"blocks":{"read_only_allow_delete":"true"}}}}}`)
		}))
		t.Cleanup(esSrv.Close)

		promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"logging","persistentvolumeclaim":"es-data-0"},"value":[1700000000,"0.50"]}]}}`)
		}))
		t.Cleanup(promSrv.Close)

		esSvc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "logging", Name: "elasticsearch-http"},
			Spec:       corev1.ServiceSpec{ClusterIP: "10.96.0.50", Selector: map[string]string{"app": "es"}},
		}
		esPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "logging", Name: "es-0", Labels: map[string]string{"app": "es"}},
			Spec: corev1.PodSpec{Volumes: []corev1.Volume{{
				Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "es-data-0"}},
			}}},
		}
		p2 := probetest.NewDeps(fake.NewSimpleClientset(esSvc, esPod), probetest.OpDyn())
		p2.Policy = heal.NewPolicy()
		p2.Cfg.HTTPContent.URL = promSrv.URL
		p2.HTTPClient = promSrv.Client()
		c2, st := newDatastoreWedgeGuardForTest(p2)
		st.esEndpoints = []dsWedgeESEndpoint{{ns: "logging", svcName: "elasticsearch-http", baseURL: esSrv.URL, svc: esSvc}}

		auditorCtx := heal.WithForceDryRun(t.Context())
		_ = probetest.Drive(t, auditorCtx, p2, c2)
		_ = probetest.Drive(t, auditorCtx, p2, c2)
		if putCount.Load() != 0 {
			t.Fatalf("forced dry-run must suppress ES PUT, got %d", putCount.Load())
		}
	})

	t.Run("TLS or auth mismatch skips ES probe without InfraErr", func(t *testing.T) {
		esAuthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}))
		t.Cleanup(esAuthSrv.Close)

		promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"logging","persistentvolumeclaim":"es-data-0"},"value":[1700000000,"0.50"]}]}}`)
		}))
		t.Cleanup(promSrv.Close)

		esSvc := &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "logging", Name: "elasticsearch-auth"},
			Spec:       corev1.ServiceSpec{ClusterIP: "10.96.0.51", Selector: map[string]string{"app": "es"}},
		}
		esPod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: "logging", Name: "es-0", Labels: map[string]string{"app": "es"}},
			Spec: corev1.PodSpec{Volumes: []corev1.Volume{{
				Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "es-data-0"}},
			}}},
		}
		p := probetest.NewDeps(fake.NewSimpleClientset(esSvc, esPod), probetest.OpDyn())
		p.Cfg.HTTPContent.URL = promSrv.URL
		p.HTTPClient = promSrv.Client()
		chk, st := newDatastoreWedgeGuardForTest(p)
		st.esEndpoints = []dsWedgeESEndpoint{{ns: "logging", svcName: "elasticsearch-auth", baseURL: esAuthSrv.URL, svc: esSvc}}

		res := probetest.Drive(t, t.Context(), p, chk)
		if !res.Pass || res.Infra != nil {
			t.Fatalf("ES 401/TLS mismatch must skip gracefully without FAIL/InfraErr, got %+v", res)
		}
	})
}

func TestStatefulQuorumGateFailClosedOn403AndNilRabbitSTSReplicas(t *testing.T) {
	resetStatefulQuorumGauges(t)

	t.Run("fails closed when AllCRDs returns 403 Forbidden", func(t *testing.T) {
		resetStatefulQuorumGauges(t)
		cs := fake.NewClientset(makeStatefulCPNode("cp-1", false))
		dyn := statefulQuorumTestDyn()
		dyn.PrependReactor("list", "customresourcedefinitions", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "apiextensions.k8s.io", Resource: "customresourcedefinitions"}, "", errors.New("forbidden"))
		})
		d := probetest.NewDeps(cs, dyn)
		d.Policy = heal.NewPolicy()
		probetest.FreezeNow(d, time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC))

		res := probetest.Drive(t, context.Background(), d, NewStatefulQuorumGate(d))
		if res.Pass || res.Infra == nil {
			t.Fatalf("AllCRDs 403 must fail closed, got %+v", res)
		}
		if safe, _ := d.Policy.IsStatefulDrainSafe(); safe {
			t.Fatal("AllCRDs 403 must set IsStatefulDrainSafe=false")
		}
		if got := testutil.ToFloat64(clusterStatefulDrainSafeGauge); got != 0 {
			t.Fatalf("cluster gauge = %v, want 0", got)
		}
	})

	t.Run("fails closed when installed engine CRD list returns 403 Forbidden", func(t *testing.T) {
		resetStatefulQuorumGauges(t)
		cs := fake.NewClientset(makeStatefulCPNode("cp-1", false))
		dyn := statefulQuorumTestDyn(crdMarker("postgresql.cnpg.io", "clusters", "Cluster"))
		dyn.PrependReactor("list", "clusters", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "postgresql.cnpg.io", Resource: "clusters"}, "", errors.New("forbidden"))
		})
		d := probetest.NewDeps(cs, dyn)
		d.Policy = heal.NewPolicy()
		probetest.FreezeNow(d, time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC))

		res := probetest.Drive(t, context.Background(), d, NewStatefulQuorumGate(d))
		if res.Pass || res.Infra == nil {
			t.Fatalf("listEngineCRs 403 must fail closed, got %+v", res)
		}
		if safe, reasons := d.Policy.IsStatefulDrainSafe(); safe || len(reasons) == 0 {
			t.Fatalf("listEngineCRs 403 must set IsStatefulDrainSafe=false, got safe=%v reasons=%v", safe, reasons)
		}
		if got := testutil.ToFloat64(clusterStatefulDrainSafeGauge); got != 0 {
			t.Fatalf("cluster gauge = %v, want 0", got)
		}
	})

	t.Run("treats nil sts.Spec.Replicas as 1 for RabbitMQ CR", func(t *testing.T) {
		resetStatefulQuorumGauges(t)
		cs := fake.NewClientset(
			makeStatefulCPNode("cp-1", false),
			&appsv1.StatefulSet{
				ObjectMeta: metav1.ObjectMeta{Namespace: "rmq", Name: "bus-server"},
				Spec:       appsv1.StatefulSetSpec{Replicas: nil},
				Status:     appsv1.StatefulSetStatus{ReadyReplicas: 0},
			},
		)
		rabbitCR := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "rabbitmq.com/v1beta1",
			"kind":       "RabbitmqCluster",
			"metadata":   map[string]any{"namespace": "rmq", "name": "bus"},
		}}
		dyn := statefulQuorumTestDyn(
			crdMarker("rabbitmq.com", "rabbitmqclusters", "RabbitmqCluster"),
			rabbitCR,
		)
		d := probetest.NewDeps(cs, dyn)
		d.Policy = heal.NewPolicy()
		probetest.FreezeNow(d, time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC))

		res := probetest.Drive(t, context.Background(), d, NewStatefulQuorumGate(d))
		if res.Pass || !strings.Contains(res.Why, "under_replicated(0/1)") {
			t.Fatalf("nil sts.Spec.Replicas must default to 1 and flag under_replicated(0/1), got %+v", res)
		}
	})

	t.Run("Wave 3 Ceph per-OSD nearfull and PG storm veto stateful quorum gate", func(t *testing.T) {
		resetStatefulQuorumGauges(t)
		promSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.FormValue("query")
			w.Header().Set("Content-Type", "application/json")
			switch {
			case strings.Contains(q, "ceph_osd_stat_bytes_used"):
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"rook-ceph","ceph_daemon":"osd.7"},"value":[1700000000,"0.88"]}]}}`)
			case strings.Contains(q, "ceph_pg_peering"):
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"namespace":"rook-ceph"},"value":[1700000000,"4"]}]}}`)
			default:
				_, _ = fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
			}
		}))
		t.Cleanup(promSrv.Close)

		cephCR := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "ceph.rook.io/v1",
			"kind":       "CephCluster",
			"metadata":   map[string]any{"namespace": "rook-ceph", "name": "rook-ceph"},
			"status":     map[string]any{"phase": "Ready", "ceph": map[string]any{"health": "HEALTH_OK"}},
		}}
		cs := fake.NewClientset(makeStatefulCPNode("cp-1", false))
		dyn := statefulQuorumTestDyn(
			crdMarker("ceph.rook.io", "cephclusters", "CephCluster"),
			cephCR,
		)
		d := probetest.NewDeps(cs, dyn)
		d.Policy = heal.NewPolicy()
		d.Cfg.HTTPContent.URL = promSrv.URL
		d.HTTPClient = promSrv.Client()
		probetest.FreezeNow(d, time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC))

		res := probetest.Drive(t, context.Background(), d, NewStatefulQuorumGate(d))
		if res.Pass {
			t.Fatal("expected Ceph per-OSD nearfull + PG storm to veto stateful quorum gate")
		}
		if safe, reasons := d.Policy.IsStatefulDrainSafe(); safe {
			t.Fatalf("expected IsStatefulDrainSafe=false, got reasons=%v", reasons)
		}
		if !strings.Contains(res.Why, "osd_nearfull(osd.7)") || !strings.Contains(res.Why, "pg_peering_backfill_storm") {
			t.Fatalf("expected osd_nearfull(osd.7) and pg_peering_backfill_storm in Why, got %q", res.Why)
		}
		_ = k8smeta.GVRCNPGCluster
	})
}
