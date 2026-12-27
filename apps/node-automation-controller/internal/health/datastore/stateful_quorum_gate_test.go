// stateful_quorum_gate_test.go — unit tests for P07 stateful-quorum-maintenance-gate.
package datastore

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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
	dynamicfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/health/probetest"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/heal"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/k8smeta"
	"github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/platform/kube"
	internaltestutil "github.com/passiontech-global/kubernetes-cluster-automation/apps/node-automation-controller/internal/testutil"
	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/nodecond"
)

func statefulQuorumTestDyn(objs ...runtime.Object) *dynamicfake.FakeDynamicClient {
	kinds := maps.Clone(internaltestutil.DynListKinds())
	kinds[k8smeta.GVRCustomResourceDefinition] = "CustomResourceDefinitionList"
	kinds[statefulQuorumGVRCephCluster] = "CephClusterList"
	return internaltestutil.NewFakeDyn(kinds, objs...)
}

func crdMarker(group, plural, kind string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "apiextensions.k8s.io/v1",
		"kind":       "CustomResourceDefinition",
		"metadata":   map[string]any{"name": plural + "." + group},
		"spec": map[string]any{
			"group": group,
			"names": map[string]any{
				"plural": plural,
				"kind":   kind,
			},
		},
	}}
}

func makeStatefulCPNode(name string, etcdDegraded bool) *corev1.Node {
	n := &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: map[string]string{"node-role.kubernetes.io/control-plane": ""},
		},
		Status: corev1.NodeStatus{
			Conditions: []corev1.NodeCondition{
				{Type: corev1.NodeReady, Status: corev1.ConditionTrue},
			},
		},
	}
	if etcdDegraded {
		n.Status.Conditions = append(n.Status.Conditions, corev1.NodeCondition{
			Type:   corev1.NodeConditionType(nodecond.EtcdQuorumDegraded),
			Status: corev1.ConditionTrue,
		})
	}
	return n
}

func makeCNPGCluster(ns, name string, instances, ready int64, phase string, labels, annos map[string]string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "postgresql.cnpg.io/v1",
		"kind":       "Cluster",
		"metadata": map[string]any{
			"namespace":   ns,
			"name":        name,
			"labels":      stringMapAny(labels),
			"annotations": stringMapAny(annos),
		},
		"spec": map[string]any{"instances": instances},
		"status": map[string]any{
			"instances":      instances,
			"readyInstances": ready,
			"phase":          phase,
		},
	}}
}

func stringMapAny(in map[string]string) map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func resetStatefulQuorumGauges(t *testing.T) {
	t.Helper()
	statefulDrainSafeGauge.Reset()
	clusterStatefulDrainSafeGauge.Set(0)
	t.Cleanup(func() {
		statefulDrainSafeGauge.Reset()
		clusterStatefulDrainSafeGauge.Set(0)
	})
}

func TestStatefulQuorumGatePresenceGatedZeroExtraCalls(t *testing.T) {
	resetStatefulQuorumGauges(t)

	cs := fake.NewClientset(makeStatefulCPNode("cp-1", false))
	dyn := statefulQuorumTestDyn()
	var listCalls []string
	dyn.PrependReactor("list", "*", func(a ktesting.Action) (bool, runtime.Object, error) {
		listCalls = append(listCalls, a.GetResource().Group+"/"+a.GetResource().Resource)
		return false, nil, nil
	})

	d := probetest.NewDeps(cs, dyn)
	d.Policy = heal.NewPolicy()
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	probetest.FreezeNow(d, now)

	chk := NewStatefulQuorumGate(d)
	res := probetest.Drive(t, context.Background(), d, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("expected clean Pass, got %+v", res)
	}
	// Only apiextensions CRDs should have been listed dynamically.
	if len(listCalls) != 1 || listCalls[0] != "apiextensions.k8s.io/customresourcedefinitions" {
		t.Fatalf("expected only CRD list call when engines absent, got %v", listCalls)
	}
	if got := testutil.ToFloat64(clusterStatefulDrainSafeGauge); got != 1 {
		t.Fatalf("cluster gauge = %v, want 1", got)
	}
	if safe, _ := d.Policy.IsStatefulDrainSafe(); !safe {
		t.Fatal("expected Policy.IsStatefulDrainSafe() == true")
	}

	cm, err := cs.CoreV1().ConfigMaps(statefulQuorumConfigMapNS).Get(context.Background(), statefulQuorumConfigMapName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected advisory ConfigMap to be created: %v", err)
	}
	if cm.Data["safe"] != "true" {
		t.Fatalf("ConfigMap safe = %q, want true", cm.Data["safe"])
	}
}

func TestStatefulQuorumGateMultiEngineDegradation(t *testing.T) {
	resetStatefulQuorumGauges(t)

	cs := fake.NewClientset(
		makeStatefulCPNode("cp-1", true),
		&appsv1.StatefulSet{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "messaging",
				Name:      "nats",
				Labels:    map[string]string{"app.kubernetes.io/name": "nats"},
			},
			Spec:   appsv1.StatefulSetSpec{Replicas: ptr.To(int32(3))},
			Status: appsv1.StatefulSetStatus{ReadyReplicas: 2},
		},
	)

	cnpgOK := makeCNPGCluster("db", "pg-ok", 3, 3, "Cluster in healthy state", nil, nil)
	cnpgBackup := makeCNPGCluster("db", "pg-backup", 3, 3, "Cluster in healthy state", nil, nil)
	backupCR := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "postgresql.cnpg.io/v1",
		"kind":       "Backup",
		"metadata":   map[string]any{"namespace": "db", "name": "bk-1"},
		"spec":       map[string]any{"cluster": map[string]any{"name": "pg-backup"}},
		"status":     map[string]any{"phase": "running"},
	}}
	perconaPXC := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "pxc.percona.com/v1",
		"kind":       "PerconaXtraDBCluster",
		"metadata":   map[string]any{"namespace": "db", "name": "pxc-1"},
		"status":     map[string]any{"state": "initializing", "ready": int64(2), "size": int64(3)},
	}}
	scyllaCR := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "scylla.scylladb.com/v1",
		"kind":       "ScyllaCluster",
		"metadata":   map[string]any{"namespace": "scylla", "name": "sc-1"},
		"status": map[string]any{
			"racks": map[string]any{
				"rack-a": map[string]any{"members": int64(3), "readyMembers": int64(2)},
			},
		},
	}}
	rabbitCR := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "rabbitmq.com/v1beta1",
		"kind":       "RabbitmqCluster",
		"metadata":   map[string]any{"namespace": "rmq", "name": "rmq-1"},
		"status": map[string]any{
			"conditions": []any{
				map[string]any{"type": "AllReplicasReady", "status": "False"},
			},
		},
	}}
	cephCR := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "ceph.rook.io/v1",
		"kind":       "CephCluster",
		"metadata":   map[string]any{"namespace": "rook-ceph", "name": "rook-ceph"},
		"status": map[string]any{
			"phase": "Ready",
			"ceph":  map[string]any{"health": "HEALTH_ERR"},
		},
	}}
	lhVol := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "longhorn.io/v1beta2",
		"kind":       "Volume",
		"metadata":   map[string]any{"namespace": "longhorn-system", "name": "vol-1"},
		"status":     map[string]any{"robustness": "degraded"},
	}}

	dyn := statefulQuorumTestDyn(
		crdMarker("postgresql.cnpg.io", "clusters", "Cluster"),
		crdMarker("postgresql.cnpg.io", "backups", "Backup"),
		crdMarker("pxc.percona.com", "perconaxtradbclusters", "PerconaXtraDBCluster"),
		crdMarker("scylla.scylladb.com", "scyllaclusters", "ScyllaCluster"),
		crdMarker("rabbitmq.com", "rabbitmqclusters", "RabbitmqCluster"),
		crdMarker("ceph.rook.io", "cephclusters", "CephCluster"),
		crdMarker("longhorn.io", "volumes", "Volume"),
		cnpgOK, cnpgBackup, backupCR, perconaPXC, scyllaCR, rabbitCR, cephCR, lhVol,
	)

	d := probetest.NewDeps(cs, dyn)
	d.Policy = heal.NewPolicy()
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	probetest.FreezeNow(d, now)

	chk := NewStatefulQuorumGate(d)
	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass || res.Infra != nil {
		t.Fatalf("expected Pass=false Infra=nil, got %+v", res)
	}
	if got := testutil.ToFloat64(clusterStatefulDrainSafeGauge); got != 0 {
		t.Fatalf("cluster gauge = %v, want 0", got)
	}
	if safe, reasons := d.Policy.IsStatefulDrainSafe(); safe || len(reasons) < 7 {
		t.Fatalf("expected unsafe with >=7 engine reasons, got safe=%v reasons=%v", safe, reasons)
	}

	assertGauge := func(engine, ns, cluster string, want float64) {
		t.Helper()
		if got := testutil.ToFloat64(statefulDrainSafeGauge.WithLabelValues(engine, ns, cluster)); got != want {
			t.Fatalf("gauge(%s,%s,%s) = %v, want %v", engine, ns, cluster, got, want)
		}
	}
	assertGauge("etcd", "kube-system", "cp-1", 0)
	assertGauge("cnpg", "db", "pg-ok", 1)
	assertGauge("cnpg", "db", "pg-backup", 0)
	assertGauge("percona-pxc", "db", "pxc-1", 0)
	assertGauge("scylla", "scylla", "sc-1", 0)
	assertGauge("rabbitmq", "rmq", "rmq-1", 0)
	assertGauge("nats", "messaging", "nats", 0)
	assertGauge("rook-ceph", "rook-ceph", "rook-ceph", 0)
	assertGauge("longhorn", "longhorn-system", "vol-1", 0)
}

func TestStatefulQuorumGateHysteresisAndRecovery(t *testing.T) {
	resetStatefulQuorumGauges(t)

	cpBad := makeStatefulCPNode("cp-1", true)
	cpGood := makeStatefulCPNode("cp-1", false)
	cs := fake.NewClientset(cpBad)
	dyn := statefulQuorumTestDyn()

	d := probetest.NewDeps(cs, dyn)
	d.Policy = heal.NewPolicy()
	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	probetest.FreezeNow(d, base)

	chk := NewStatefulQuorumGate(d)

	// t=0: etcd degraded -> unsafe immediately.
	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected unsafe at t=0")
	}
	if safe, _ := d.Policy.IsStatefulDrainSafe(); safe {
		t.Fatal("expected IsStatefulDrainSafe=false at t=0")
	}

	// Recover etcd at t=2m -> starts 10m continuous quorum hysteresis.
	if _, err := cs.CoreV1().Nodes().Update(context.Background(), cpGood, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	probetest.FreezeNow(d, base.Add(2*time.Minute))
	res = probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected hysteresis hold at t=2m (0m clean)")
	}
	if safe, reasons := d.Policy.IsStatefulDrainSafe(); safe || len(reasons) == 0 || !strings.Contains(reasons[0], "quorum_stabilizing") {
		t.Fatalf("expected quorum_stabilizing veto at t=2m, got (%v, %v)", safe, reasons)
	}

	// Still <10m clean at t=11m (9m clean) -> still held.
	probetest.FreezeNow(d, base.Add(11*time.Minute))
	res = probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected hysteresis hold at t=11m (9m clean < 10m)")
	}

	// Flap back to degraded at t=11m30s -> resets hysteresis timer!
	if _, err := cs.CoreV1().Nodes().Update(context.Background(), cpBad, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	probetest.FreezeNow(d, base.Add(11*time.Minute+30*time.Second))
	_ = probetest.Drive(t, context.Background(), d, chk)

	// Recover again at t=12m -> clean window starts at 12m, must hold until 22m.
	if _, err := cs.CoreV1().Nodes().Update(context.Background(), cpGood, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	probetest.FreezeNow(d, base.Add(12*time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)

	probetest.FreezeNow(d, base.Add(21*time.Minute))
	res = probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected hold at t=21m (only 9m since re-recovery at 12m)")
	}

	probetest.FreezeNow(d, base.Add(22*time.Minute))
	res = probetest.Drive(t, context.Background(), d, chk)
	if !res.Pass {
		t.Fatalf("expected safe after 10m continuous clean quorum at t=22m, got %+v", res)
	}
	if safe, _ := d.Policy.IsStatefulDrainSafe(); !safe {
		t.Fatal("expected IsStatefulDrainSafe=true at t=22m")
	}
	if got := testutil.ToFloat64(clusterStatefulDrainSafeGauge); got != 1 {
		t.Fatalf("cluster gauge = %v, want 1", got)
	}
}

func TestStatefulQuorumGate24hStaleVetoEscalationAndOptOut(t *testing.T) {
	resetStatefulQuorumGauges(t)

	var mu sync.Mutex
	var events []heal.EscalationEvent
	escCh := make(chan heal.EscalationEvent, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ev heal.EscalationEvent
		if err := json.UnmarshalRead(r.Body, &ev); err == nil {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
			escCh <- ev
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cs := fake.NewClientset(makeStatefulCPNode("cp-1", false))
	cnpgBroken := makeCNPGCluster("test-ns", "broken-db", 3, 1, "Failing over", nil, nil)
	dyn := statefulQuorumTestDyn(
		crdMarker("postgresql.cnpg.io", "clusters", "Cluster"),
		cnpgBroken,
	)

	d := probetest.NewDeps(cs, dyn)
	d.Policy = heal.NewPolicy()
	base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	probetest.FreezeNow(d, base)
	if err := d.Policy.ConfigureEscalation(heal.EscalationConfig{
		WebhookURL: srv.URL,
		Now:        func() time.Time { return d.Now() },
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		d.Policy.ShutdownEscalation(context.Background())
	})

	chk := NewStatefulQuorumGate(d)

	// t=0: broken DB blocks, no stale escalation yet.
	res := probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected unsafe at t=0")
	}

	// t=24h: stale veto triggers critical escalation.
	probetest.FreezeNow(d, base.Add(24*time.Hour))
	res = probetest.Drive(t, context.Background(), d, chk)
	if res.Pass {
		t.Fatal("expected unsafe at t=24h")
	}

	select {
	case <-escCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for stale veto escalation")
	}
	d.Policy.ShutdownEscalation(context.Background())
	mu.Lock()
	if len(events) != 1 || events[0].GuardrailReason != "stateful_quorum_veto_stale" || events[0].Severity != "critical" {
		t.Fatalf("events = %+v, want 1 critical stateful_quorum_veto_stale", events)
	}
	if events[0].SourceModule != CheckNameStatefulQuorumGate {
		t.Fatalf("SourceModule = %q, want %q", events[0].SourceModule, CheckNameStatefulQuorumGate)
	}
	mu.Unlock()

	// Opt-out annotation on the broken test DB clears the veto on recovery/immediate opt-out.
	cnpgExempt := makeCNPGCluster("test-ns", "broken-db", 3, 1, "Failing over", nil, map[string]string{
		kube.AnnoStatefulQuorumGate: "ignore",
	})
	if _, err := dyn.Resource(k8smeta.GVRCNPGCluster).Namespace("test-ns").Update(context.Background(), cnpgExempt, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	probetest.FreezeNow(d, base.Add(24*time.Hour+5*time.Minute))
	_ = probetest.Drive(t, context.Background(), d, chk)
	probetest.FreezeNow(d, base.Add(24*time.Hour+15*time.Minute))
	res = probetest.Drive(t, context.Background(), d, chk)
	if !res.Pass {
		t.Fatalf("expected clean Pass once test DB opted out and 10m hysteresis elapsed, got %+v", res)
	}
}

func TestStatefulQuorumGateCriticalSelectorOnly(t *testing.T) {
	resetStatefulQuorumGauges(t)
	t.Setenv(envStatefulQuorumCriticalOnly, "true")

	cs := fake.NewClientset(makeStatefulCPNode("cp-1", false))
	nonCritical := makeCNPGCluster("dev", "dev-db", 3, 1, "Failing over", nil, nil)
	critical := makeCNPGCluster("prod", "prod-db", 3, 3, "Cluster in healthy state", map[string]string{
		labelStatefulQuorum: "critical",
	}, nil)
	dyn := statefulQuorumTestDyn(
		crdMarker("postgresql.cnpg.io", "clusters", "Cluster"),
		nonCritical, critical,
	)

	d := probetest.NewDeps(cs, dyn)
	d.Policy = heal.NewPolicy()
	probetest.FreezeNow(d, time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC))

	chk := NewStatefulQuorumGate(d)
	res := probetest.Drive(t, context.Background(), d, chk)
	if !res.Pass {
		t.Fatalf("expected Pass when only non-critical DB is degraded under CRITICAL_ONLY=true, got %+v", res)
	}
	if got := testutil.ToFloat64(clusterStatefulDrainSafeGauge); got != 1 {
		t.Fatalf("cluster gauge = %v, want 1", got)
	}
}

func TestStatefulQuorumGate403ForbiddenConfigMapGraceful(t *testing.T) {
	resetStatefulQuorumGauges(t)

	cs := fake.NewClientset(makeStatefulCPNode("cp-1", false))
	cs.PrependReactor("create", "configmaps", func(ktesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "configmaps"}, statefulQuorumConfigMapName, errors.New("forbidden"))
	})
	dyn := statefulQuorumTestDyn()

	d := probetest.NewDeps(cs, dyn)
	d.Policy = heal.NewPolicy()
	probetest.FreezeNow(d, time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC))

	chk := NewStatefulQuorumGate(d)
	res := probetest.Drive(t, context.Background(), d, chk)
	if !res.Pass || res.Infra != nil {
		t.Fatalf("403 Forbidden on advisory ConfigMap must keep check green and Infra=nil, got %+v", res)
	}
	if got := testutil.ToFloat64(clusterStatefulDrainSafeGauge); got != 1 {
		t.Fatalf("cluster gauge = %v, want 1", got)
	}
}

func TestStatefulQuorumGateFailClosedOmitEmptyAndNotReadyCP(t *testing.T) {
	resetStatefulQuorumGauges(t)

	t.Run("fails closed on core node list error and CNPG Backup 500 error", func(t *testing.T) {
		resetStatefulQuorumGauges(t)
		cs := fake.NewClientset(makeStatefulCPNode("cp-1", false))
		cnpgOK := makeCNPGCluster("db", "pg-ok", 3, 3, "Cluster in healthy state", nil, nil)
		dyn := statefulQuorumTestDyn(
			crdMarker("postgresql.cnpg.io", "clusters", "Cluster"),
			crdMarker("postgresql.cnpg.io", "backups", "Backup"),
			cnpgOK,
		)
		var failBackups, failNodes bool
		dyn.PrependReactor("list", "backups", func(ktesting.Action) (bool, runtime.Object, error) {
			if failBackups {
				return true, nil, apierrors.NewInternalError(errors.New("backup api error"))
			}
			return false, nil, nil
		})
		cs.PrependReactor("list", "nodes", func(ktesting.Action) (bool, runtime.Object, error) {
			if failNodes {
				return true, nil, apierrors.NewInternalError(errors.New("nodes api error"))
			}
			return false, nil, nil
		})

		d := probetest.NewDeps(cs, dyn)
		d.Policy = heal.NewPolicy()
		base := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
		probetest.FreezeNow(d, base)
		chk := NewStatefulQuorumGate(d)

		// Initially safe.
		res := probetest.Drive(t, context.Background(), d, chk)
		if !res.Pass {
			t.Fatalf("expected initial Pass, got %+v", res)
		}

		// CNPG Backup list 500 -> must fail closed even though previously clusterSafe=true!
		failBackups = true
		probetest.FreezeNow(d, base.Add(2*time.Minute))
		resBackup := probetest.Drive(t, context.Background(), d, chk)
		if resBackup.Pass || resBackup.Infra == nil {
			t.Fatalf("CNPG Backup 500 must fail check with Infra error, got %+v", resBackup)
		}
		if safe, reasons := d.Policy.IsStatefulDrainSafe(); safe || len(reasons) == 0 || !strings.Contains(reasons[0], "scan_unverifiable") {
			t.Fatalf("CNPG Backup 500 must fail closed drain safety, got safe=%v reasons=%v", safe, reasons)
		}
		if got := testutil.ToFloat64(clusterStatefulDrainSafeGauge); got != 0 {
			t.Fatalf("cluster gauge = %v, want 0", got)
		}

		// Recover and verify 10m hysteresis brings it back to safe, then test core node list error.
		failBackups = false
		probetest.FreezeNow(d, base.Add(3*time.Minute))
		_ = probetest.Drive(t, context.Background(), d, chk)
		probetest.FreezeNow(d, base.Add(14*time.Minute))
		if resOK := probetest.Drive(t, context.Background(), d, chk); !resOK.Pass {
			t.Fatalf("expected Pass after recovery hysteresis, got %+v", resOK)
		}

		failNodes = true
		probetest.FreezeNow(d, base.Add(15*time.Minute))
		resNodes := probetest.Drive(t, context.Background(), d, chk)
		if resNodes.Infra == nil {
			t.Fatalf("expected Infra error on core node list failure, got %+v", resNodes)
		}
		if safe, reasons := d.Policy.IsStatefulDrainSafe(); safe || len(reasons) == 0 || !strings.Contains(reasons[0], "scan_unverifiable") {
			t.Fatalf("core node list failure must fail closed drain safety, got safe=%v reasons=%v", safe, reasons)
		}
		if got := testutil.ToFloat64(clusterStatefulDrainSafeGauge); got != 0 {
			t.Fatalf("cluster gauge = %v, want 0", got)
		}
	})

	t.Run("detects omitempty zero-ready outages, Scylla slice replacingMembers, and NotReady CP nodes", func(t *testing.T) {
		resetStatefulQuorumGauges(t)
		notReadyCP := makeStatefulCPNode("cp-dead", false)
		notReadyCP.Status.Conditions[0].Status = corev1.ConditionFalse

		cnpgZero := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "postgresql.cnpg.io/v1",
			"kind":       "Cluster",
			"metadata":   map[string]any{"namespace": "db", "name": "pg-zero"},
			"spec":       map[string]any{"instances": int64(3)},
			"status":     map[string]any{"instances": int64(3), "phase": "Cluster in healthy state"},
		}}
		pxcZero := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "pxc.percona.com/v1",
			"kind":       "PerconaXtraDBCluster",
			"metadata":   map[string]any{"namespace": "db", "name": "pxc-zero"},
			"status":     map[string]any{"state": "ready", "size": int64(3)},
		}}
		scyllaMapZero := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "scylla.scylladb.com/v1",
			"kind":       "ScyllaCluster",
			"metadata":   map[string]any{"namespace": "scylla", "name": "sc-map"},
			"status": map[string]any{
				"racks": map[string]any{
					"rack-b": map[string]any{"members": int64(3)},
					"rack-a": map[string]any{"members": int64(3)},
				},
			},
		}}
		scyllaSliceReplacing := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "scylla.scylladb.com/v1",
			"kind":       "ScyllaCluster",
			"metadata":   map[string]any{"namespace": "scylla", "name": "sc-slice"},
			"status": map[string]any{
				"racks": []any{
					map[string]any{"name": "us-east", "members": int64(3), "readyMembers": int64(3), "replacingMembers": int64(1)},
				},
			},
		}}

		cs := fake.NewClientset(notReadyCP)
		dyn := statefulQuorumTestDyn(
			crdMarker("postgresql.cnpg.io", "clusters", "Cluster"),
			crdMarker("pxc.percona.com", "perconaxtradbclusters", "PerconaXtraDBCluster"),
			crdMarker("scylla.scylladb.com", "scyllaclusters", "ScyllaCluster"),
			cnpgZero, pxcZero, scyllaMapZero, scyllaSliceReplacing,
		)
		d := probetest.NewDeps(cs, dyn)
		d.Policy = heal.NewPolicy()
		probetest.FreezeNow(d, time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC))

		res := probetest.Drive(t, context.Background(), d, NewStatefulQuorumGate(d))
		if res.Pass {
			t.Fatal("expected unsafe verdict for NotReady CP node and 0/N omitempty outages")
		}
		for _, substr := range []string{
			"etcd:kube-system/cp-dead(cp_node_not_ready)",
			"cnpg:db/pg-zero(under_replicated(0/3))",
			"percona-pxc:db/pxc-zero(under_replicated(0/3))",
			"scylla:scylla/sc-map(rack_rack-a(0/3)+rack_rack-b(0/3))",
			"scylla:scylla/sc-slice(rack_us-east_replacing(1))",
		} {
			if !strings.Contains(res.Why, substr) {
				t.Fatalf("expected %q in Why = %q", substr, res.Why)
			}
		}
	})

	t.Run("criticalOnly fails closed when namespace list errors", func(t *testing.T) {
		resetStatefulQuorumGauges(t)
		t.Setenv(envStatefulQuorumCriticalOnly, "true")
		cs := fake.NewClientset()
		cs.PrependReactor("list", "namespaces", func(ktesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("namespace list failed")
		})
		d := probetest.NewDeps(cs, statefulQuorumTestDyn())
		d.Policy = heal.NewPolicy()
		probetest.FreezeNow(d, time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC))

		res := probetest.Drive(t, context.Background(), d, NewStatefulQuorumGate(d))
		if res.Pass || res.Infra == nil {
			t.Fatalf("criticalOnly + namespace list error must fail closed with Infra error, got %+v", res)
		}
		if safe, reasons := d.Policy.IsStatefulDrainSafe(); safe || len(reasons) == 0 {
			t.Fatalf("expected drain safety fail-closed, got safe=%v reasons=%v", safe, reasons)
		}
	})

	t.Run("varying transient scan errors do not grow st.lastUnsafeReasons without bound", func(t *testing.T) {
		resetStatefulQuorumGauges(t)
		now := time.Date(2026, 12, 27, 15, 0, 0, 0, time.UTC)
		var attempt atomic.Int32
		cs := fake.NewClientset(makeStatefulCPNode("cp-1", true))
		cs.PrependReactor("list", "pods", func(ktesting.Action) (bool, runtime.Object, error) {
			n := attempt.Add(1)
			return true, nil, fmt.Errorf("transient timeout #%d", n)
		})
		d := probetest.NewDeps(cs, statefulQuorumTestDyn())
		d.Policy = heal.NewPolicy()
		chk := NewStatefulQuorumGate(d)

		for i := range 5 {
			probetest.FreezeNow(d, now.Add(time.Duration(i)*time.Minute))
			_ = probetest.Drive(t, context.Background(), d, chk)
		}
		_, reasons := d.Policy.IsStatefulDrainSafe()
		if len(reasons) != 1 {
			t.Fatalf("expected bounded 1 current scan_unverifiable reason across 5 varying errors, got %d: %v", len(reasons), reasons)
		}
	})
}
